// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Physical frames + per-NUMA-node frame allocator.
//!
//! Wave-2 subset of `memory/` spec §3 with Wave-3 NUMA awareness:
//! per-node buddy allocators classified by SRAT memory-range attribution.
//!
//! Layout:
//! - One cache-line-aligned buddy-zone lock per NUMA node
//!   (`MAX_NUMA_NODES`). Boot inits flat (everything goes to zone 0);
//!   `rebalance_to_topology` redistributes the remaining frames once SRAT
//!   data is available.
//! - `alloc_frame()` consults the current CPU's NUMA node first
//!   (looked up via the weak-link `narf_cpu_to_node` hook), then falls back
//!   nearest-node-first. Order-0 traffic is batched through per-CPU/per-node
//!   caches sized from the node and its CPUs (see "Per-CPU frame caches"),
//!   published once buddy metadata capacity is frozen and every boot frame
//!   has a free-state word.
//! - `alloc_frame_on(node)` is the explicit-node entry point.
//! - `free_frame(f)` uses `narf_phys_to_node` to return the frame
//!   to its rightful node bin.
//!
//! Cycle avoidance: this crate cannot depend on `narf-acpi`
//! (narf-acpi pulls in `narf_memory::PhysAddr`). The hooks below are
//! the standard weakly-linked surface — narf-frame provides
//! `#[no_mangle]` definitions calling into narf-acpi at boot.

use core::alloc::Layout;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use alloc::vec::Vec;
use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};
use narf_lib::percpu::current_cpu;
use narf_lib::sync::IrqSafeSpinLock;

use crate::alloc_lock::{AllocGuard, AllocLock};
use crate::buddy::{self, BuddyZone, MAX_ORDER};
use crate::vmstat::{count_event, NodeItem, PageKind, VmEvent};
use crate::PhysAddr;

/// Page size in bytes. x86_64 / aarch64 both use 4 KiB as the base size.
pub const PAGE_SIZE: u64 = 4096;
/// Log2 of the page size; handy for shifts.
pub const PAGE_SHIFT: u32 = 12;

/// Maximum NUMA nodes we track. Mirrors `narf_acpi::MAX_NUMA_NODES`
/// — kept independent so this crate doesn't pull in narf-acpi.
pub const MAX_NUMA_NODES: usize = 16;
/// Number of buddy orders exposed by `/proc/buddyinfo` (orders 0..=MAX_ORDER).
pub const BUDDY_ORDER_COUNT: usize = MAX_ORDER as usize + 1;

/// Linux-compatible per-node NUMA allocation event counters.
///
/// Values count base pages, not allocation calls.  `numa_foreign` is
/// attributed to the intended node; all other fields are attributed to
/// the node that supplied the page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NumaNodeStats {
    pub numa_hit: u64,
    pub numa_miss: u64,
    pub numa_foreign: u64,
    pub interleave_hit: u64,
    pub local_node: u64,
    pub other_node: u64,
}

struct AtomicNumaNodeStats {
    numa_hit: AtomicU64,
    numa_miss: AtomicU64,
    numa_foreign: AtomicU64,
    interleave_hit: AtomicU64,
    local_node: AtomicU64,
    other_node: AtomicU64,
}

impl AtomicNumaNodeStats {
    const fn new() -> Self {
        Self {
            numa_hit: AtomicU64::new(0),
            numa_miss: AtomicU64::new(0),
            numa_foreign: AtomicU64::new(0),
            interleave_hit: AtomicU64::new(0),
            local_node: AtomicU64::new(0),
            other_node: AtomicU64::new(0),
        }
    }
}

static NUMA_STATS: [[AtomicNumaNodeStats; buddy::NUM_ZONES]; MAX_NUMA_NODES] =
    [const { [const { AtomicNumaNodeStats::new() }; buddy::NUM_ZONES] }; MAX_NUMA_NODES];

/// Return a coherent-enough lock-free snapshot of one node's monotonic
/// allocation counters. Individual fields may advance during the read.
pub fn numa_node_stats(node: usize) -> NumaNodeStats {
    let [low, high] =
        [buddy::Zone::Dma32, buddy::Zone::Normal].map(|zone| numa_zone_stats(node, zone));
    NumaNodeStats {
        numa_hit: low.numa_hit.wrapping_add(high.numa_hit),
        numa_miss: low.numa_miss.wrapping_add(high.numa_miss),
        numa_foreign: low.numa_foreign.wrapping_add(high.numa_foreign),
        interleave_hit: low.interleave_hit.wrapping_add(high.interleave_hit),
        local_node: low.local_node.wrapping_add(high.local_node),
        other_node: low.other_node.wrapping_add(high.other_node),
    }
}

/// [`numa_node_stats`] of one zone (`zone_numa_event_state`).
pub fn numa_zone_stats(node: usize, zone: buddy::Zone) -> NumaNodeStats {
    let Some(s) = NUMA_STATS.get(node).map(|zones| &zones[zone.index()]) else {
        return NumaNodeStats::default();
    };
    NumaNodeStats {
        numa_hit: s.numa_hit.load(Ordering::Relaxed),
        numa_miss: s.numa_miss.load(Ordering::Relaxed),
        numa_foreign: s.numa_foreign.load(Ordering::Relaxed),
        interleave_hit: s.interleave_hit.load(Ordering::Relaxed),
        local_node: s.local_node.load(Ordering::Relaxed),
        other_node: s.other_node.load(Ordering::Relaxed),
    }
}

/// The allocator gives out the block of `1 << order` pages that begins with frame `first`
/// of node `actual`, for a request that began at `preferred` (`PGALLOC` and
/// `zone_statistics`, which counts a block once).
fn account_allocation(preferred: usize, actual: usize, first: u64, order: u8) {
    let zone = buddy::Zone::of_frame(first);
    let event = match zone {
        buddy::Zone::Dma32 => VmEvent::PgallocDma32,
        buddy::Zone::Normal => VmEvent::PgallocNormal,
    };
    count_event(event, 1 << order);
    zone_statistics(preferred, actual, zone, 1);
}

/// [`zone_statistics`] for huge pages, which the pools for them gave out.
pub(crate) fn account_numa_allocation(preferred: usize, actual: usize, pages: u64) {
    let actual = actual.min(MAX_NUMA_NODES - 1);
    zone_statistics(preferred, actual, strict_zone(actual), pages);
}

/// `zone_statistics`: count `n` allocations from `zone` of node `actual` that began at node
/// `preferred`.
fn zone_statistics(preferred: usize, actual: usize, zone: buddy::Zone, n: u64) {
    let preferred = preferred.min(MAX_NUMA_NODES - 1);
    let actual = actual.min(MAX_NUMA_NODES - 1);
    let stats = &NUMA_STATS[actual][zone.index()];
    if actual == preferred {
        stats.numa_hit.fetch_add(n, Ordering::Relaxed);
    } else {
        stats.numa_miss.fetch_add(n, Ordering::Relaxed);
        NUMA_STATS[preferred][strict_zone(preferred).index()]
            .numa_foreign
            .fetch_add(n, Ordering::Relaxed);
    }
    if actual == current_cpu_node().min(MAX_NUMA_NODES - 1) {
        stats.local_node.fetch_add(n, Ordering::Relaxed);
    } else {
        stats.other_node.fetch_add(n, Ordering::Relaxed);
    }
}

/// Record an interleave selection that was satisfied by its intended node, in the zone
/// that a request for that node begins with.
pub(crate) fn account_interleave_hit(node: usize, pages: u64) {
    let node = node.min(MAX_NUMA_NODES - 1);
    NUMA_STATS[node][strict_zone(node).index()]
        .interleave_hit
        .fetch_add(pages, Ordering::Relaxed);
}

/// A 4 KiB physical frame, identified by its starting physical address.
///
/// The wrapper enforces page alignment at construction time and is
/// `#[repr(transparent)]` so conversion to/from `PhysAddr` is free.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PhysFrame(PhysAddr);

impl PhysFrame {
    /// Wrap an already-aligned `PhysAddr`. Panics on misaligned input in
    /// debug; truncates in release (callers should use `containing`).
    pub const fn new(addr: PhysAddr) -> Self {
        debug_assert!(
            addr.raw() & (PAGE_SIZE - 1) == 0,
            "PhysFrame::new requires a page-aligned PhysAddr"
        );
        Self(addr)
    }

    /// Round `addr` down to a page boundary and wrap.
    pub const fn containing(addr: PhysAddr) -> Self {
        Self(PhysAddr::new(addr.raw() & !(PAGE_SIZE - 1)))
    }

    /// Starting physical address of this frame.
    #[inline]
    pub const fn start_address(self) -> PhysAddr {
        self.0
    }

    /// Frame number (phys >> PAGE_SHIFT).
    #[inline]
    pub const fn number(self) -> u64 {
        self.0.raw() >> PAGE_SHIFT
    }
}

impl fmt::Debug for PhysFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PhysFrame({:#018x})", self.0.raw())
    }
}

/// Reasons a frame-alloc call can fail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameAllocError {
    /// No free frames remain in any usable region.
    Exhausted,
    /// A user-backing allocation was refused to preserve the kernel's
    /// protected minimum free-memory reserve.
    ReservePressure(crate::reclaim::ReclaimTicket),
    /// Allocator not initialised yet (`init_from_map` hasn't run).
    Uninitialised,
    /// The currently-installed `FrameAlloc` impl does not support
    /// this operation (e.g. `BumpFrameAlloc::free_frame`).
    NotSupported,
    /// `install_frame_alloc` was called with an authority cap whose
    /// epoch has been revoked.
    AuthorityRevoked,
}

impl From<CapError> for FrameAllocError {
    fn from(_: CapError) -> Self {
        FrameAllocError::AuthorityRevoked
    }
}

/// Global frame-accounting metadata. Buddy free lists are deliberately kept
/// out of this object: each NUMA node has an independent cache-line-aligned
/// lock, so allocations on unrelated nodes do not serialize.
#[derive(Debug)]
pub struct FrameAllocator {
    /// Managed base pages per node, frozen when topology rebalance
    /// completes. Unlike the zone free counts this does not decrease on
    /// allocation, so it is suitable for sysfs MemTotal reporting.
    node_total_frames: [AtomicUsize; MAX_NUMA_NODES],
    /// Managed base pages per (node, zone): the zone dimension of
    /// `node_total_frames`, set at the same points (donation,
    /// rebalance, hotplug online/offline) and likewise frozen
    /// against allocation. Lets the boot-shape test and `/proc`
    /// readers check the Dma32/Normal split accounts for every
    /// managed frame.
    node_total_frames_zoned: [[AtomicUsize; buddy::NUM_ZONES]; MAX_NUMA_NODES],
    /// Free base pages per node, including frames held in per-CPU caches.
    /// Successful ownership handoff updates this once per allocation/free, so
    /// watermark checks do not have to lock and walk every buddy zone.
    node_free_frames: [AtomicUsize; MAX_NUMA_NODES],
    initialised: AtomicBool,
    total_frames: AtomicUsize,
    reserved_frames: AtomicUsize,
    /// Set after `rebalance_to_topology` completes; alloc + free
    /// honour per-node zones from this point on. Pre-flag, every
    /// allocation comes out of zones[0].
    numa_aware: AtomicBool,
}

static ALLOC: FrameAllocator = FrameAllocator {
    node_total_frames: [const { AtomicUsize::new(0) }; MAX_NUMA_NODES],
    node_total_frames_zoned: [const { [const { AtomicUsize::new(0) }; buddy::NUM_ZONES] };
        MAX_NUMA_NODES],
    node_free_frames: [const { AtomicUsize::new(0) }; MAX_NUMA_NODES],
    initialised: AtomicBool::new(false),
    total_frames: AtomicUsize::new(0),
    reserved_frames: AtomicUsize::new(0),
    numa_aware: AtomicBool::new(false),
};

#[inline]
fn account_allocated_frames(node: usize, pages: usize) {
    let previous = ALLOC.node_free_frames[node].fetch_sub(pages, Ordering::Relaxed);
    debug_assert!(
        previous >= pages,
        "free-frame accounting underflow on node {node}: {previous} < {pages}"
    );
}

#[inline]
fn account_freed_frames(node: usize, pages: usize) {
    count_event(VmEvent::Pgfree, pages as u64);
    let previous = ALLOC.node_free_frames[node].fetch_add(pages, Ordering::Relaxed);
    // A free that lifts the node back to its high-watermark share
    // wakes allocation waiters parked for it (deferred; see
    // `reclaim::note_free_above_high`). Crossing-only, so a node
    // already above high does not wake on every free.
    // Cheap gate first: a node's high share never exceeds the
    // summed high band, so a free that starts above that cannot
    // be a crossing and pays no share division.
    if (previous as u64) >= crate::reclaim::watermark_high() {
        return;
    }
    let high = crate::reclaim::watermark_high_node(node);
    if high != 0 && (previous as u64) < high && (previous + pages) as u64 >= high {
        crate::reclaim::note_free_above_high(node);
    }
}

/// Lock-free copy of one buddy zone's page counters, for readers that only
/// need the numbers: the watermark and lowmem-reserve gates every allocation
/// consults, kswapd's reclaim goal, the per-CPU cache sizing.
///
/// The zone's own bookkeeping (`BuddyZone::free_frame_count`,
/// `BuddyZone::total_frames`) changes only under the zone lock, and every
/// holder republishes both counters as it releases the lock
/// ([`ZoneLockGuard`]'s `Drop`). A reader therefore sees exactly the values a
/// lock holder left behind — the state it would have read by taking the lock
/// just after that holder — without taking it. This is Linux's
/// `zone_page_state(zone, NR_FREE_PAGES)` / `zone_managed_pages(zone)`, which
/// `zone_watermark_fast` reads as plain atomics and never under `zone->lock`
/// (mm/page_alloc.c, include/linux/vmstat.h).
///
/// Kept on its own cache line so readers on other CPUs do not share a line
/// with the lock word or the free lists.
#[repr(align(64))]
struct ZoneCounters {
    /// Base pages on the zone's buddy free lists (per-CPU caches excluded).
    free: AtomicUsize,
    /// Base pages the zone manages.
    total: AtomicUsize,
}

impl ZoneCounters {
    #[inline]
    fn publish(&self, zone: &BuddyZone) {
        // A hold that changed nothing (a statistics read, a refused
        // allocation) leaves the line clean for the readers.
        let free = zone.free_frame_count();
        if self.free.load(Ordering::Relaxed) != free {
            self.free.store(free, Ordering::Release);
        }
        let total = zone.total_frames();
        if self.total.load(Ordering::Relaxed) != total {
            self.total.store(total, Ordering::Release);
        }
    }
}

/// One buddy zone behind its lock, with the lock-free counter copy readers
/// use instead of the lock. The zone is reachable only through [`Self::lock`],
/// [`Self::lock_nested`], [`Self::lock_atomic`] and [`Self::try_lock`], whose
/// guard republishes the counters on release, so no path can change a zone and
/// leave the copy stale.
#[repr(C, align(64))]
struct BuddyZoneLock {
    zone: AllocLock<BuddyZone>,
    counters: ZoneCounters,
}

impl BuddyZoneLock {
    const fn new_in_zone(zone: buddy::Zone) -> Self {
        Self {
            zone: AllocLock::new(BuddyZone::live_in_zone(zone)),
            counters: ZoneCounters {
                free: AtomicUsize::new(0),
                total: AtomicUsize::new(0),
            },
        }
    }

    #[inline]
    #[track_caller]
    fn lock(&self) -> ZoneLockGuard<'_> {
        self.lock_nested(0)
    }

    /// [`Self::lock`] with another zone's lock held. See
    /// [`AllocLock::lock_nested`].
    #[inline]
    #[track_caller]
    fn lock_nested(&self, nest: u8) -> ZoneLockGuard<'_> {
        ZoneLockGuard {
            zone: self.zone.lock_nested(nest),
            counters: &self.counters,
        }
    }

    #[inline]
    fn try_lock(&self) -> Option<ZoneLockGuard<'_>> {
        self.zone.try_lock().map(|zone| ZoneLockGuard {
            zone,
            counters: &self.counters,
        })
    }

    /// See [`AllocLock::lock_atomic`].
    #[inline]
    #[track_caller]
    fn lock_atomic(&self) -> Option<ZoneLockGuard<'_>> {
        self.zone.lock_atomic().map(|zone| ZoneLockGuard {
            zone,
            counters: &self.counters,
        })
    }

    /// Base pages on the zone's buddy free lists, as the last lock holder
    /// left them. Lock-free.
    #[inline]
    fn free_frames(&self) -> usize {
        self.counters.free.load(Ordering::Acquire)
    }

    /// Base pages the zone manages, as the last lock holder left them.
    /// Lock-free.
    #[inline]
    fn total_frames(&self) -> usize {
        self.counters.total.load(Ordering::Acquire)
    }
}

/// A held buddy-zone lock. Republishes the zone's counters into its
/// [`ZoneCounters`] before the lock is released.
struct ZoneLockGuard<'a> {
    zone: AllocGuard<'a, BuddyZone>,
    counters: &'a ZoneCounters,
}

impl core::ops::Deref for ZoneLockGuard<'_> {
    type Target = BuddyZone;
    #[inline]
    fn deref(&self) -> &BuddyZone {
        &self.zone
    }
}

impl core::ops::DerefMut for ZoneLockGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BuddyZone {
        &mut self.zone
    }
}

impl Drop for ZoneLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Runs before the field drop that releases the lock: the published
        // pair is this hold's final state, and no later holder's.
        self.counters.publish(&self.zone);
    }
}

/// One independently locked buddy free-list per NUMA node and address
/// zone. The alignment prevents the lock words for adjacent nodes from
/// sharing a cache line. Indexing is `[node][zone]`: the two zones of a
/// node are independent locks, so a Dma32 allocation never contends with
/// a Normal one on the same node, and a frame is filed by its address
/// into exactly one of them (see [`buddy::Zone`]).
static ZONES: [[BuddyZoneLock; buddy::NUM_ZONES]; MAX_NUMA_NODES] = [const {
    [
        const { BuddyZoneLock::new_in_zone(buddy::Zone::Dma32) },
        const { BuddyZoneLock::new_in_zone(buddy::Zone::Normal) },
    ]
}; MAX_NUMA_NODES];
static REBALANCE_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// One hold of a node's zone lock on an allocation or free path.
///
/// In the kernel-test build the guard measures what its hold did — blocks
/// freed, blocks allocated and buddy-lookup steps, read from the zone's own
/// counters under the lock — and folds that into per-node maxima on release, so
/// the scale tests can state how much work one interrupts-off section of the
/// allocator is allowed to do. Everywhere else it is the bare lock guard.
struct ZoneGuard {
    zone: ZoneLockGuard<'static>,
    #[cfg(feature = "kernel-test")]
    node: usize,
    #[cfg(feature = "kernel-test")]
    entry: buddy::ZoneOpStats,
}

impl core::ops::Deref for ZoneGuard {
    type Target = BuddyZone;
    #[inline]
    fn deref(&self) -> &BuddyZone {
        &self.zone
    }
}

impl core::ops::DerefMut for ZoneGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut BuddyZone {
        &mut self.zone
    }
}

#[cfg(feature = "kernel-test")]
impl Drop for ZoneGuard {
    fn drop(&mut self) {
        // Runs before the field drop that releases the lock, so the deltas
        // belong to this hold alone.
        let now = self.zone.op_stats();
        let stats = &ZONE_HOLD_STATS[self.node];
        stats.acquisitions.fetch_add(1, Ordering::Relaxed);
        stats
            .max_frees
            .fetch_max(now.frees - self.entry.frees, Ordering::Relaxed);
        stats
            .max_allocs
            .fetch_max(now.allocs - self.entry.allocs, Ordering::Relaxed);
        stats
            .max_find_steps
            .fetch_max(now.find_steps - self.entry.find_steps, Ordering::Relaxed);
    }
}

/// [`lock_zone`] for an allocation that may come from anywhere: `None` only on
/// top of a holder on this CPU, or in a panic ([`AllocLock::lock_atomic`]).
#[inline]
#[track_caller]
fn lock_zone_atomic(node: usize, zone: buddy::Zone) -> Option<ZoneGuard> {
    let zone = ZONES[node][zone.index()].lock_atomic()?;
    Some(ZoneGuard {
        #[cfg(feature = "kernel-test")]
        entry: zone.op_stats(),
        #[cfg(feature = "kernel-test")]
        node,
        zone,
    })
}

/// Take (`node`, `zone`)'s zone lock for an allocation or free.
#[inline]
fn lock_zone(node: usize, zone: buddy::Zone) -> ZoneGuard {
    let zone = ZONES[node][zone.index()].lock();
    ZoneGuard {
        #[cfg(feature = "kernel-test")]
        entry: zone.op_stats(),
        #[cfg(feature = "kernel-test")]
        node,
        zone,
    }
}

/// Per-node record of zone-lock holds taken through [`lock_zone`].
#[cfg(feature = "kernel-test")]
struct ZoneHoldStats {
    acquisitions: AtomicU64,
    max_frees: AtomicU64,
    max_allocs: AtomicU64,
    max_find_steps: AtomicU64,
}

#[cfg(feature = "kernel-test")]
static ZONE_HOLD_STATS: [ZoneHoldStats; MAX_NUMA_NODES] = [const {
    ZoneHoldStats {
        acquisitions: AtomicU64::new(0),
        max_frees: AtomicU64::new(0),
        max_allocs: AtomicU64::new(0),
        max_find_steps: AtomicU64::new(0),
    }
}; MAX_NUMA_NODES];

/// Per-frame free-state words for every frame the allocator manages: the
/// buddy zones mirror their free lists into it, and the per-CPU frame caches
/// link their frames through it. See "Per-frame free state" in `buddy.rs`.
static FRAME_INDEX: buddy::FrameStateIndex = buddy::FrameStateIndex::new();

/// Frees refused because the frame's state word said it was already free (the
/// head of a free buddy block, or resident in a per-CPU cache): a double free.
/// The second free is dropped — accepting it would hand the same frame to two
/// owners, or loop a cache's list back on itself. Stays 0 in a correct kernel.
static DOUBLE_FREES_REFUSED: AtomicU64 = AtomicU64::new(0);

/// The RAM a hibernation snapshot covers, as sorted, merged, page-aligned
/// `[start_pfn, end_pfn)` ranges: every boot range known to be RAM (usable,
/// the kernel image and modules, ACPI reclaimable and NVS) and every online
/// hot-plugged block. Linux saves only `E820_TYPE_RAM` and restores NVS
/// separately (`suspend_nvs_save`). Here NVS travels in the image instead,
/// with the same effect, and the resume's memory-map check makes the
/// layout the same.
pub fn saveable_ram_ranges() -> Vec<(u64, u64)> {
    let mut bytes: Vec<(u64, u64)> = BOOT_KNOWN_RAM.lock().iter().copied().collect();
    bytes.extend(BOOT_MEMORY_RANGES.lock().iter().copied());
    bytes.extend(
        HOTPLUG_RANGES
            .lock()
            .iter()
            .filter(|range| range.online)
            .map(|range| (range.start, range.len)),
    );
    let mut pfns: Vec<(u64, u64)> = bytes
        .into_iter()
        .filter_map(|(start, len)| {
            let end = start.checked_add(len)? >> PAGE_SHIFT;
            let start = start.div_ceil(PAGE_SIZE);
            (start < end).then_some((start, end))
        })
        .collect();
    pfns.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(pfns.len());
    for (start, end) in pfns {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// A hibernation snapshot's walk (`saveable_page` over a range): call
/// `save(pfn)` for each frame of `[start_pfn, end_pfn)` the allocator does
/// not hold free. A free block is skipped from its head, so its interior
/// frames are never saved. A frame in a per-CPU cache is free. A frame with
/// no state word (outside every managed section) or with an empty word that
/// no free block covers (never handed out, such as an excluded range) is
/// saved.
///
/// Lock-free and allocation-free, so it can run with interrupts off. The
/// answer is exact only while nothing else allocates or frees: the caller
/// is the only CPU running, with interrupts masked.
pub fn for_each_saveable_frame(start_pfn: u64, end_pfn: u64, mut save: impl FnMut(u64)) {
    let mut pfn = start_pfn;
    // A range may begin inside a free block whose head lies before it.
    for order in 1..=buddy::MAX_ORDER {
        let head = pfn & !((1u64 << order) - 1);
        if head == pfn {
            continue;
        }
        if let Some(run) = FRAME_INDEX.free_run(head) {
            if run > pfn - head {
                pfn = head + run;
                break;
            }
        }
    }
    while pfn < end_pfn {
        match FRAME_INDEX.free_run(pfn) {
            Some(run) if run > 0 => pfn += run,
            _ => {
                save(pfn);
                pfn += 1;
            }
        }
    }
}

/// Number of frees the allocator has refused as double frees since boot.
pub fn double_frees_refused() -> u64 {
    DOUBLE_FREES_REFUSED.load(Ordering::Relaxed)
}

/// Bytes in a full [`ReportBuf`]. A failed allocation reports from the end of the
/// kernel's deepest call path (`build/frame-worst-path.txt`), so this counts
/// in full towards it.
const REPORT_BYTES: usize = 1472;

/// Fixed-size text sink: the failure report below runs when memory is
/// exhausted, so it must not allocate.
struct ReportBuf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> fmt::Write for ReportBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.bytes.len() - self.len;
        let take = s.len().min(room);
        self.bytes[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// The same sink over a borrowed buffer, for reports formatted
/// straight into the pending console slot instead of a stack buffer
/// on the frame gate's worst path.
struct ReportSlice<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl fmt::Write for ReportSlice<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.bytes.len() - self.len;
        let take = s.len().min(room);
        self.bytes[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// Write the allocator's free state for every online node: free and cached
/// page totals, free blocks per order and migratetype as the zone lists hold
/// them, and refused double frees. Takes each zone lock with `try_lock` only,
/// so it is safe from any context, including one that already holds a zone
/// lock (that zone is then reported as busy). Allocates nothing.
pub fn write_free_state(out: &mut impl fmt::Write) -> fmt::Result {
    #[cfg(feature = "cgroup")]
    let (denials, denied_pid) = crate::cgroup_charge::denials();
    #[cfg(not(feature = "cgroup"))]
    let (denials, denied_pid) = (0usize, 0usize);
    write!(
        out,
        "frame: free state, double frees refused {}, cgroup charges refused {denials} \
         (last pid {denied_pid}), early ceiling {:#x}",
        double_frees_refused(),
        EARLY_PHYS_CEILING.load(Ordering::Relaxed),
    )?;
    let last = LAST_BLOCK_FAILURE.load(Ordering::Relaxed);
    if last != 0 {
        let reason = match last >> 8 {
            BLOCK_FAIL_CHARGE => "cgroup charge refused",
            BLOCK_FAIL_RESERVE => "it would have taken the atomic reserve",
            BLOCK_FAIL_BUSY => "a zone's lock was taken, in an NMI or a panic",
            _ => "no block in any zone",
        };
        write!(
            out,
            "\nframe: last block allocation failure: order {}, {reason}",
            last & 0xff
        )?;
    }
    let mut nodes = online_node_mask() | 1;
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        nodes &= nodes - 1;
        if node >= MAX_NUMA_NODES {
            break;
        }
        write!(
            out,
            "\nframe: node {node}: total {} free {} cached {} pairs {}",
            ALLOC.node_total_frames[node].load(Ordering::Relaxed),
            ALLOC.node_free_frames[node].load(Ordering::Relaxed),
            node_cache_free(node),
            node_pair_cache_free(node),
        )?;
        // Sum both address zones; the per-zone split is Lane C's
        // observability work (`/proc/buddyinfo`).
        let mut listed = 0usize;
        let mut blocks = [[0usize; BUDDY_ORDER_COUNT]; buddy::NUM_MIGRATE_TYPES];
        let mut busy = false;
        for zone_entry in ZONES[node].iter() {
            let Some(zone) = zone_entry.try_lock() else {
                busy = true;
                break;
            };
            listed += zone.free_frame_count();
            for (mt, blocks_mt) in blocks.iter_mut().enumerate() {
                for order in 0..=MAX_ORDER {
                    blocks_mt[order as usize] +=
                        zone.free_block_count_mt(order, buddy::MigrateType::from_index(mt));
                }
            }
        }
        if busy {
            write!(out, "; zone busy")?;
            continue;
        }
        write!(out, "; listed {listed}")?;
        for (mt, blocks_mt) in blocks.iter().enumerate() {
            let kind = buddy::MigrateType::from_index(mt);
            write!(out, "\nframe: node {node} {kind:?} blocks/order:")?;
            for order in 0..=MAX_ORDER {
                write!(out, " {}", blocks_mt[order as usize])?;
            }
        }
    }
    Ok(())
}

/// The context of a failed allocation, as Linux `warn_alloc` prints the mode:
/// what the caller may do decides which memory it is offered. `block` is what
/// the heap answered: null, or a block that is not aligned as `layout` wants.
#[cold]
#[inline(never)]
fn write_failure_context(out: &mut impl fmt::Write, layout: Layout, block: *mut u8) -> fmt::Result {
    let flags = crate::context::alloc_flags();
    writeln!(
        out,
        "frame: heap allocation of {} bytes (align {}) failed on CPU {}, mode {flags}, \
         in IRQ {}, spinlocks held {}, domain {}",
        layout.size(),
        layout.align(),
        narf_lib::percpu::current_cpu(),
        narf_lib::context::in_irq(),
        narf_lib::sync::plain_spinlocks_held().unwrap_or(0)
            + narf_lib::sync::irq_safe_locks_held().unwrap_or(0),
        narf_lib::assert::current_domain().raw(),
    )?;
    if !block.is_null() {
        writeln!(out, "frame: the heap's block at {block:p} is misaligned")?;
    }
    Ok(())
}

/// Report a failed heap allocation on the console, once per `REPORT_LIMIT`
/// failures since boot, with its context and the allocator's free state, so
/// the next "memory allocation failed" panic says where the memory was.
pub(crate) fn report_allocation_failure(layout: Layout, block: *mut u8) {
    const REPORT_LIMIT: u64 = 4;
    static REPORTS: AtomicU64 = AtomicU64::new(0);
    if REPORTS.fetch_add(1, Ordering::Relaxed) >= REPORT_LIMIT {
        return;
    }
    let mut buf = ReportBuf {
        bytes: [0; REPORT_BYTES],
        len: 0,
    };
    let _ = write_failure_context(&mut buf, layout, block);
    let domain = narf_lib::assert::current_domain();
    if crate::slab::domain::enabled() && crate::slab::domain::has_own_slab(domain) {
        let _ = crate::slab::domain::write_quota(&mut buf, domain);
    }
    let _ = write_free_state(&mut buf);
    let _ = fmt::Write::write_str(&mut buf, "\n");
    console_write(&buf.bytes[..buf.len]);
}

/// A formatted allocator report that could not be printed without
/// waiting for the console. One slot: reports are already
/// rate-limited to a handful since boot, and a second report
/// arriving while one is pending is counted and dropped rather
/// than queued without bound.
#[derive(Copy, Clone, Debug)]
struct PendingConsoleReport {
    bytes: [u8; REPORT_BYTES],
    len: usize,
    occupied: bool,
}

static PENDING_CONSOLE_REPORT: narf_lib::sync::IrqSafeSpinLock<PendingConsoleReport> =
    narf_lib::sync::IrqSafeSpinLock::new(PendingConsoleReport {
        bytes: [0; REPORT_BYTES],
        len: 0,
        occupied: false,
    });
static CONSOLE_REPORTS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Reports dropped because the console stayed busy and the pending
/// slot was taken. Diagnostic only.
pub fn console_reports_dropped() -> u64 {
    CONSOLE_REPORTS_DROPPED.load(Ordering::Relaxed)
}

/// Print an allocator report without ever waiting for the console.
///
/// These reports run from `GlobalAlloc` failure and from refused
/// frees — contexts that may hold any kernel lock, including one a
/// console holder is waiting on, or the console lock itself when
/// the allocation happened inside console output. The blocking
/// `narf_printk` there is an ABBA/self deadlock. So: try the
/// console once (`narf_printk_try` takes the log-store and console
/// locks with try-lock only); if either is held, stash the
/// formatted text for [`flush_pending_console_report`], which the
/// deferred-free drain runs from the executor pump. Trying inline
/// first keeps the common case — and the imminent alloc-failure
/// panic — printing immediately.
fn console_write(bytes: &[u8]) {
    if bytes.is_empty() || console_try_write(bytes) {
        return;
    }
    // Straight into the pending slot: a second report-sized buffer in
    // this frame counted in full on the frame gate's worst path,
    // under the caller's own report buffer.
    match PENDING_CONSOLE_REPORT.try_lock() {
        Some(mut slot) if !slot.occupied => {
            let len = bytes.len().min(REPORT_BYTES);
            slot.bytes[..len].copy_from_slice(&bytes[..len]);
            slot.len = len;
            slot.occupied = true;
        }
        _ => {
            CONSOLE_REPORTS_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Retry a deferred allocator report. Called by the deferred-free
/// drain (executor pump, no lock held); still try-lock only, so a
/// busy console simply leaves the report pending for the next
/// drain instead of waiting behind whoever holds it.
pub fn flush_pending_console_report() {
    let pending = match PENDING_CONSOLE_REPORT.try_lock() {
        Some(mut slot) if slot.occupied => {
            slot.occupied = false;
            *slot
        }
        _ => return,
    };
    if !console_try_write(&pending.bytes[..pending.len]) {
        if let Some(mut slot) = PENDING_CONSOLE_REPORT.try_lock() {
            if !slot.occupied {
                *slot = pending;
                slot.occupied = true;
                return;
            }
        }
        CONSOLE_REPORTS_DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(target_os = "none")]
fn console_try_write(bytes: &[u8]) -> bool {
    extern "C" {
        /// The kernel's non-blocking console write
        /// (`modules/src/kabi.rs`), linked into every kernel image.
        /// Deliberately not a KSYMTAB export: it exists for this
        /// allocator report path, not as module ABI.
        fn narf_printk_try(ptr: *const u8, len: usize) -> i32;
    }
    // SAFETY: `bytes` is a live slice for the duration of the call, and
    // `narf_printk_try` only reads `len` bytes from `ptr`. The text is
    // UTF-8 except possibly a final code point cut by the buffer
    // bound, which it rejects as a whole rather than misreading; a
    // rejection is reported as printed so a malformed report is not
    // retried forever.
    unsafe { narf_printk_try(bytes.as_ptr(), bytes.len()) != -11 }
}

#[cfg(not(target_os = "none"))]
fn console_try_write(_bytes: &[u8]) -> bool {
    true
}

#[cold]
fn note_double_free() {
    DOUBLE_FREES_REFUSED.fetch_add(1, Ordering::Relaxed);
}

/// A free refused because the frame's state says it cannot be freed as asked
/// (Linux `bad_page`): count it, and report the first few on the console with
/// the frame, the order and the reason. The memory stays with whoever holds
/// it — never on a free list twice.
#[cold]
fn note_refused_free(frame: u64, order: u8, refusal: buddy::FreeRefusal) {
    note_double_free();
    const REPORT_LIMIT: u64 = 16;
    static REPORTS: AtomicU64 = AtomicU64::new(0);
    if REPORTS.fetch_add(1, Ordering::Relaxed) >= REPORT_LIMIT {
        return;
    }
    // Format straight into the pending console slot: a stack report
    // buffer here counted in full on the frame gate's worst path,
    // whose tail runs through this report. If the slot is taken or
    // locked, the report is counted and dropped, as a second pending
    // report already is.
    let Some(mut slot) = PENDING_CONSOLE_REPORT.try_lock() else {
        CONSOLE_REPORTS_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if slot.occupied {
        CONSOLE_REPORTS_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let held = match refusal {
        buddy::FreeRefusal::OrderMismatch(held) => held,
        _ => order,
    };
    let mut buf = ReportSlice {
        bytes: &mut slot.bytes,
        len: 0,
    };
    let _ = fmt::Write::write_fmt(
        &mut buf,
        format_args!(
            "frame: refused free of phys {:#x} order {order}: {} (held order {held})\n",
            frame << PAGE_SHIFT,
            refusal.describe(),
        ),
    );
    #[cfg(feature = "frame-alloc-audit")]
    {
        if let Some((allocated, alloc_site, free_site)) =
            buddy::frame_audit_state(PhysAddr::new(frame << PAGE_SHIFT))
        {
            let _ = fmt::Write::write_fmt(
                &mut buf,
                format_args!(
                    "frame:   audit: allocated {allocated}, alloc site {}:{}, last free {}:{}\n",
                    alloc_site.0, alloc_site.1, free_site.0, free_site.1,
                ),
            );
        }
    }
    // Last use of `buf` ends its borrow of the slot bytes.
    slot.len = buf.len;
    // Try the console while still holding the slot, so the common
    // case prints at once; `console_try_write` only try-locks the
    // log and console, never this slot, so a refused free inside
    // console output drops its report above instead of deadlocking.
    // A busy console leaves the report pending for the drain.
    if console_try_write(&slot.bytes[..slot.len]) {
        slot.len = 0;
    } else {
        slot.occupied = true;
    }
}

/// Whether the instruction caches are known to hold what the frame at `phys`
/// contains (`PG_dcache_clean`). See [`crate::icache`].
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn icache_synced(phys: PhysAddr) -> bool {
    FRAME_INDEX.icache_synced(phys.raw() >> PAGE_SHIFT)
}

/// Say of the frame at `phys`, which the caller holds, what [`icache_synced`] tells.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn set_icache_synced(phys: PhysAddr, synced: bool) {
    FRAME_INDEX.set_icache_synced(phys.raw() >> PAGE_SHIFT, synced);
}

/// Turn a live order-`order` block into `2^order` order-0 frames that may be
/// freed one at a time (Linux `split_page`). `false`, changing nothing, when
/// `frame` does not head a live block of that order.
pub fn split_block(frame: PhysFrame, order: u8) -> bool {
    FRAME_INDEX.split_allocated(buddy::frame_no(frame), order)
}

// ── Per-CPU frame caches ────────────────────────────────────────────────
//
// Each CPU keeps, per NUMA node, a list of free order-0 frames and a list of
// free UNMOVABLE order-1 blocks in front of that node's buddy zone, so the
// common allocation and free touch only the CPU's own lock. The shape is
// Linux's per-CPU pagesets (`struct per_cpu_pages`, mm/page_alloc.c):
//
// * The lists are intrusive — each cached frame's state word links to the
//   next — so a cache has no capacity of its own; how much it may hold is a
//   number (`high`), not an array size.
// * `batch`, the unit of every exchange with the zone, comes from the zone's
//   size (`zone_cache_batch`, Linux `zone_batchsize`).
// * `high`, the page count at which a cache starts giving frames back, floats
//   between `high_min` (the node's low watermark shared out over its CPUs)
//   and `high_max` (an eighth of the node shared out the same way) — Linux
//   `zone_highsize` and the `pcp->high` auto-tuning in `nr_pcp_alloc` /
//   `nr_pcp_high`: it grows while a CPU keeps refilling or keeps freeing more
//   than it holds, and shrinks back while the node is short of memory.
// * A refill takes `batch << alloc_factor` frames under ONE zone-lock hold,
//   the factor doubling per consecutive refill up to `CACHE_BATCH_SCALE_MAX`
//   (Linux `nr_pcp_alloc`, `rmqueue_bulk`). A trim returns up to
//   `free_count` frames, `batch` per zone-lock hold (Linux `nr_pcp_free`,
//   `free_pcppages_bulk`).
//
// So under fork/exit churn a CPU takes the zone lock about once per `batch`
// frames it moves through the zone, and not at all for churn that fits under
// `high`. The cache this replaces held 16 frames and refilled 8 at a time on
// every machine, which is one zone-lock acquisition per 8 frames from every
// CPU — on a one-node machine, all through one lock.
//
// Interrupts-off bounds. The zone, cache and drain locks all mask
// interrupts, so each bound below is also a bound on one interrupts-off
// section of the allocator's own making, in frames, every frame O(orders):
//
// * a zone-lock hold that frees: at most `FRAME_RETURN_CHUNK` (64) blocks;
// * a zone-lock hold that refills: at most `batch << CACHE_BATCH_SCALE_MAX`
//   frames (63 << 5 = 2016 at most);
// * a cache-lock hold on a free: one chunk linked (64 frames) plus one trim,
//   which returns at most `free_count` frames — again `batch <<
//   CACHE_BATCH_SCALE_MAX` plus a chunk — across several zone-lock holds;
// * a coordinated drain (`with_node_zone_caches_drained`,
//   `with_node_cache_bypassed`): the drain lock is held only for the drain
//   phase (first cache to last), never across the caller's closure —
//   compaction migrates pages there, taking region/pt locks and allocating,
//   and holding an IRQ-masking lock across that both stalls interrupts and
//   AB-BA deadlocks against a cross-node compaction. The bypass itself is a
//   refcounted atomic published before the drain phase and dropped after
//   the closure, so caches stay bypassed without the lock.
//   `predrain_node_caches` empties them first in slices with every lock
//   dropped in between, which leaves the coordinated pass only what was
//   freed in the meantime; the ceiling on that, if every CPU refilled its
//   cache to `high` in the gap, is the caches' whole budget (an eighth of
//   the node).
//
// A caller that frees a large region while holding its own interrupts-off
// lock is outside these bounds: the allocator releases every lock of its own
// between batches, but cannot unmask interrupts on the caller's behalf.
//
// Not taken from Linux: per-migratetype lists (NARF's order-0 frames are all
// served from the UNMOVABLE partition, as before), orders 2-3 and THP on the
// lists, trimming from the cold end (the lists are singly linked, so a trim
// takes the most recently cached frames that are not the ones just freed),
// and the periodic `decay_pcp_high` — nothing in this crate runs on a timer.
// Frames an idle CPU leaves in its cache stay counted as free and are
// recovered by the drain a failed allocation performs (`alloc_order0_on`,
// `alloc_pages_on_inner`).

/// Refill and trim batches scale up to `batch << CACHE_BATCH_SCALE_MAX`
/// (Linux `CONFIG_PCP_BATCH_SCALE_MAX`, default 5). It is the knob that
/// bounds the work of one refill's zone-lock hold.
const CACHE_BATCH_SCALE_MAX: u32 = 5;
/// A node's caches may together hold at most this fraction of the node
/// (Linux `MIN_PERCPU_PAGELIST_HIGH_FRACTION`).
const CACHE_HIGH_FRACTION: usize = 8;
/// Maximum final-owner returns published during one cache/zone transaction,
/// and the most blocks one zone-lock hold gives back to the buddy.
/// The fixed bound keeps IRQ-masked work finite and permits stack-backed spill
/// storage: freeing memory must not allocate memory after ownership reaches 0.
const FRAME_RETURN_CHUNK: usize = 64;

/// Order-0 frames one per-CPU cache refill or trim moves, from the size of
/// the zone it fronts: about 0.025% of the zone, at most 256 KiB, clamped to a
/// `2^n - 1` value (Linux `zone_batchsize`). 63 for any zone of 1 GiB or more;
/// 1 — no caching to speak of — for a zone under 32 MiB.
fn zone_cache_batch(managed_frames: usize) -> usize {
    let batch = (managed_frames >> 12).min((256usize << 10) / PAGE_SIZE as usize);
    if batch <= 1 {
        return 1;
    }
    let scaled = batch + batch / 2;
    (1usize << (usize::BITS - 1 - scaled.leading_zeros())) - 1
}

/// Page count at which one CPU's cache starts returning frames, when
/// `pool_frames` is the amount the node's caches may hold between them and
/// `cpus` CPUs share it; never less than four batches (Linux `zone_highsize`).
fn zone_cache_high(pool_frames: usize, cpus: usize, batch: usize) -> usize {
    (pool_frames / cpus.max(1)).max(batch << 2)
}

/// One node's cache sizing, shared by every CPU's cache for that node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct CacheTuning {
    batch: usize,
    high_min: usize,
    high_max: usize,
}

/// A node's published [`CacheTuning`] with the inputs it was derived from, so
/// a slow path notices when the node's size, its low watermark or the CPU
/// count has changed and derives it again. Linux recomputes at the events
/// themselves (`zone_pcp_update` on memory and CPU hotplug, on watermark
/// changes); this crate is not told about CPU bring-up, so it compares.
struct NodeCacheTuning {
    batch: AtomicUsize,
    high_min: AtomicUsize,
    high_max: AtomicUsize,
    managed: AtomicUsize,
    low_watermark: AtomicUsize,
    cpus: AtomicUsize,
}

impl NodeCacheTuning {
    const fn new() -> Self {
        Self {
            batch: AtomicUsize::new(0),
            high_min: AtomicUsize::new(0),
            high_max: AtomicUsize::new(0),
            managed: AtomicUsize::new(usize::MAX),
            low_watermark: AtomicUsize::new(0),
            cpus: AtomicUsize::new(0),
        }
    }
}

static FRAME_CACHE_TUNING: [NodeCacheTuning; MAX_NUMA_NODES] =
    [const { NodeCacheTuning::new() }; MAX_NUMA_NODES];

/// CPUs that share `node`'s cache budget: the CPUs on the node, or every CPU
/// when the node has none of its own (Linux `zone_highsize`'s
/// `nr_split_cpus`).
fn node_cache_cpus(node: usize, cpus: usize) -> usize {
    let local = cpus_of_node(node, cpus);
    if local == 0 {
        cpus.max(1)
    } else {
        local
    }
}

/// How many of the first `cpus` CPUs are on `node`.
fn cpus_of_node(node: usize, cpus: usize) -> usize {
    (0..cpus as u32)
        .filter(|&cpu| {
            // SAFETY: narf-frame provides the `#[no_mangle]` definition.
            unsafe { narf_cpu_to_node(cpu) as usize == node }
        })
        .count()
}

/// Whether a CPU is on `node` (`node_state(node, N_CPU)`).
pub(crate) fn node_has_cpus(node: usize) -> bool {
    cpus_of_node(node, narf_lib::smp::cpu_id_bound()) != 0
}

/// Pure sizing: the tuning for a node of `managed` frames whose share of the
/// low watermark is `low_watermark` pages, split over `cpus` CPUs.
fn derive_cache_tuning(managed: usize, low_watermark: usize, cpus: usize) -> CacheTuning {
    let batch = zone_cache_batch(managed);
    let high_min = zone_cache_high(low_watermark, cpus, batch);
    let high_max = zone_cache_high(managed / CACHE_HIGH_FRACTION, cpus, batch).max(high_min);
    CacheTuning {
        batch,
        high_min,
        high_max,
    }
}

/// `node`'s current cache sizing. Called on the slow paths only (a refill or
/// a trim, which are about to take the zone lock anyway); a few loads when
/// nothing has changed. Two CPUs re-deriving at once store the same values.
fn cache_tuning(node: usize) -> CacheTuning {
    let published = &FRAME_CACHE_TUNING[node];
    let managed = ALLOC.node_total_frames[node].load(Ordering::Relaxed);
    let low_watermark = crate::reclaim::watermark_low_node(node) as usize;
    let cpus = narf_lib::smp::cpu_count().max(1) as usize;
    if published.managed.load(Ordering::Relaxed) != managed
        || published.low_watermark.load(Ordering::Relaxed) != low_watermark
        || published.cpus.load(Ordering::Relaxed) != cpus
    {
        let tuning = derive_cache_tuning(managed, low_watermark, node_cache_cpus(node, cpus));
        published.batch.store(tuning.batch, Ordering::Relaxed);
        published.high_min.store(tuning.high_min, Ordering::Relaxed);
        published.high_max.store(tuning.high_max, Ordering::Relaxed);
        published.managed.store(managed, Ordering::Relaxed);
        published
            .low_watermark
            .store(low_watermark, Ordering::Relaxed);
        published.cpus.store(cpus, Ordering::Relaxed);
        return tuning;
    }
    // A reader racing a re-derivation may combine fields of two tunings.
    // Every use clamps (`high` into `[high_min, high_max]`, batches to at
    // least 1), so a mixed triple costs at most one oddly sized batch.
    let batch = published.batch.load(Ordering::Relaxed).max(1);
    let high_min = published.high_min.load(Ordering::Relaxed);
    CacheTuning {
        batch,
        high_min,
        high_max: published.high_max.load(Ordering::Relaxed).max(high_min),
    }
}

/// What `/proc/zoneinfo` shows of a CPU's cache of free frames of one zone, in pages.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PageSet {
    /// Pages in the cache (`pcp->count`).
    pub count: usize,
    /// With how many it gives pages back (`pcp->high`), and the bounds of that.
    pub high: usize,
    pub high_min: usize,
    pub high_max: usize,
    /// Pages that go in or out together (`pcp->batch`).
    pub batch: usize,
}

/// The cache that `cpu` has of free frames of `zone` on `node`. Takes that cache's lock.
pub fn page_set(cpu: usize, node: usize, zone: buddy::Zone) -> PageSet {
    let Some(cache) = FRAME_CACHES.get(cpu).filter(|_| node < MAX_NUMA_NODES) else {
        return PageSet::default();
    };
    let tuning = cache_tuning(node);
    let local = cache.0.lock().nodes[node][zone.index()];
    PageSet {
        count: local.count,
        high: local.high.clamp(tuning.high_min, tuning.high_max),
        high_min: tuning.high_min,
        high_max: tuning.high_max,
        batch: tuning.batch,
    }
}

/// One CPU's cache of one node's free frames (Linux `struct per_cpu_pages`).
/// Guarded by the owning CPU's `FRAME_CACHES` lock.
#[derive(Copy, Clone)]
struct NodeFrameCache {
    /// Order-0 frames, most recently freed first, each frame's state word
    /// naming the next (`buddy::cached_state`).
    frames: u64,
    /// Complete UNMOVABLE order-1 blocks, linked the same way through each
    /// block's first frame. Small kernel buffers above the slab's 4 KiB limit
    /// repeatedly allocate and free these.
    pairs: u64,
    /// Blocks on `pairs`.
    pair_count: usize,
    /// Base pages on both lists: frames plus two per pair (`pcp->count`).
    count: usize,
    /// Auto-tuned ceiling for `count` (`pcp->high`); clamped into the node's
    /// `[high_min, high_max]` on every slow path.
    high: usize,
    /// `count` at which the next free takes the slow path: `high`, or less
    /// while the node is short of memory. 0 until the first free computes it.
    trim_at: usize,
    /// Pages freed in the current streak — halved by every allocation, and
    /// no longer counted up once it reaches `free_cap` (`pcp->free_count`).
    /// It is the number of pages a trim returns.
    free_count: usize,
    /// `batch << CACHE_BATCH_SCALE_MAX` as of the last slow path, kept here so
    /// the fast path need not read the node's sizing.
    free_cap: usize,
    /// log2 of the refill multiplier; grows per refill, halves per free
    /// (`pcp->alloc_factor`).
    alloc_factor: u8,
}

impl NodeFrameCache {
    const fn new() -> Self {
        Self {
            frames: buddy::NO_FRAME,
            pairs: buddy::NO_FRAME,
            pair_count: 0,
            count: 0,
            high: 0,
            trim_at: 0,
            free_count: 0,
            free_cap: 0,
            alloc_factor: 0,
        }
    }

    /// Order-0 frames on the `frames` list.
    #[inline]
    fn frame_count(&self) -> usize {
        self.count - 2 * self.pair_count
    }
}

/// Link `frame` onto a cache list through its state word. `false`, leaving
/// the list untouched, when the word is not 0: the frame is already free.
#[inline]
fn cache_list_push(head: &mut u64, frame: u64, word: &AtomicU64) -> bool {
    if word.load(Ordering::Relaxed) != 0 {
        return false;
    }
    word.store(buddy::cached_state(*head), Ordering::Relaxed);
    *head = frame;
    true
}

/// Unlink and return the first frame of a cache list, clearing its state
/// word (the frame is about to be owned by a caller, or handed to the zone).
#[inline]
fn cache_list_pop(head: &mut u64) -> Option<u64> {
    let frame = *head;
    if frame == buddy::NO_FRAME {
        return None;
    }
    // A frame only gets onto a list through `cache_list_push`, which needs
    // its state word, and words are never removed. Anything else in the word
    // means allocator metadata was overwritten; following the link would hand
    // out an arbitrary frame.
    let word = FRAME_INDEX.slot(frame);
    let next = word.and_then(|word| buddy::cached_next(word.load(Ordering::Relaxed)));
    let (Some(word), Some(next)) = (word, next) else {
        panic!("frame cache list corrupted at frame {frame:#x}");
    };
    word.store(0, Ordering::Relaxed);
    *head = next;
    Some(frame)
}

struct CpuFrameCache {
    /// Per-CPU free-frame cache, split by (node, zone): the two zones
    /// of a node have separate lists, so a cache can never hand a
    /// Normal caller a cached Dma32 frame (or vice versa). Splitting —
    /// rather than tagging entries — makes the zone structural: there
    /// is no tag to lose or misread on the pop path.
    nodes: [[NodeFrameCache; buddy::NUM_ZONES]; MAX_NUMA_NODES],
}

impl CpuFrameCache {
    const fn new() -> Self {
        Self {
            nodes: [[NodeFrameCache::new(); buddy::NUM_ZONES]; MAX_NUMA_NODES],
        }
    }
}

#[repr(align(64))]
struct CpuFrameCacheLock(IrqSafeSpinLock<CpuFrameCache>);

impl CpuFrameCacheLock {
    const fn new() -> Self {
        Self(IrqSafeSpinLock::new(CpuFrameCache::new()))
    }
}

static FRAME_CACHES: [CpuFrameCacheLock; narf_lib::percpu::MAX_CPUS] =
    [const { CpuFrameCacheLock::new() }; narf_lib::percpu::MAX_CPUS];
// Order-0 frames held in per-CPU caches, per (node, zone). The ordinary
// per-node free-page totals already include them.
static FRAME_CACHE_FREE: [[AtomicUsize; buddy::NUM_ZONES]; MAX_NUMA_NODES] =
    [const { [const { AtomicUsize::new(0) }; buddy::NUM_ZONES] }; MAX_NUMA_NODES];
// Counts free order-1 blocks, not base pages, per (node, zone). The ordinary
// per-node free-page totals already include both frames in every cached pair.
static PAIR_CACHE_FREE: [[AtomicUsize; buddy::NUM_ZONES]; MAX_NUMA_NODES] =
    [const { [const { AtomicUsize::new(0) }; buddy::NUM_ZONES] }; MAX_NUMA_NODES];

/// Order-0 frames held in per-CPU caches for `node`, both zones.
fn node_cache_free(node: usize) -> usize {
    (0..buddy::NUM_ZONES)
        .map(|z| FRAME_CACHE_FREE[node][z].load(Ordering::Relaxed))
        .sum()
}

/// Cached order-1 blocks for `node`, both zones.
fn node_pair_cache_free(node: usize) -> usize {
    (0..buddy::NUM_ZONES)
        .map(|z| PAIR_CACHE_FREE[node][z].load(Ordering::Relaxed))
        .sum()
}
#[cfg(feature = "kernel-test")]
static PAIR_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
/// Order-1 pair frees `free_block` installed into a per-CPU cache or
/// directly into a zone (kernel-test only): the pair path's own return
/// count, so `smoke_order1_frame_cache_spill_and_drain` can assert every
/// freed pair landed exactly once without reading the node-wide
/// `node_free` counter — which moves with any traffic on the node, and
/// the second CPU is live while kernel tests run (see #3067). A pair
/// the cache refuses (`AlreadyFree`) or the zone refuses is not counted,
/// so a dropped free fails the test as `installed < wanted`.
#[cfg(feature = "kernel-test")]
static PAIR_CACHE_FREES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static FRAME_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static FRAME_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static FRAME_CACHE_REFILLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static FRAME_CACHE_SPILLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
static FRAME_CACHE_BATCH_FREE_LOCKS: AtomicU64 = AtomicU64::new(0);
static FRAME_CACHE_ENABLED: AtomicBool = AtomicBool::new(false);

#[repr(align(64))]
struct FrameCacheDrain {
    lock: IrqSafeSpinLock<()>,
    /// Refcounted cache bypass: > 0 while a drain/compaction closure runs.
    /// Published (incremented) before the drain phase takes `lock`, so a
    /// cache operation that observes it under its cache lock goes straight
    /// to the zone, and one that observed 0 is drained by the phase that
    /// follows. The lock is therefore only needed for the drain phase
    /// itself, not across the closure.
    bypass_depth: AtomicUsize,
    /// CPU holding `lock`, plus one; 0 when free. Lets a re-entrant drain on
    /// the same CPU be caught instead of spinning forever with interrupts
    /// off (the lock is IRQ-safe and not re-entrant).
    owner: AtomicUsize,
}

impl FrameCacheDrain {
    const fn new() -> Self {
        Self {
            lock: IrqSafeSpinLock::new(()),
            bypass_depth: AtomicUsize::new(0),
            owner: AtomicUsize::new(0),
        }
    }

    /// Whether the calling CPU holds this drain lock. Exact while it does:
    /// the lock masks interrupts, so the holder cannot migrate.
    fn held_by_this_cpu(&self) -> bool {
        self.owner.load(Ordering::Relaxed) == narf_lib::percpu::current_cpu() + 1
    }

    /// Take the drain lock for the drain phase only. Lock order:
    /// drain -> per-CPU cache -> zone. Never held across a caller closure,
    /// so a nested drain (compaction allocating, which drains again) takes
    /// it afresh rather than self-deadlocking; re-entry inside the drain
    /// phase itself is still caught.
    fn lock(&self) -> FrameCacheDrainGuard<'_> {
        assert!(
            !self.held_by_this_cpu(),
            "re-entrant frame-cache drain phase on one node would self-deadlock"
        );
        let guard = self.lock.lock();
        self.owner
            .store(narf_lib::percpu::current_cpu() + 1, Ordering::Relaxed);
        FrameCacheDrainGuard {
            drain: self,
            _guard: guard,
        }
    }

    /// Try the drain lock without spinning. Cross-node callers (a
    /// compaction of one node allocating from another, an allocator
    /// fallback draining a remote node) use this: if the remote node's
    /// drain phase is contended they fail/skip that node instead of
    /// spinning IRQ-off in an AB-BA against the other node's compaction.
    fn try_lock(&self) -> Option<FrameCacheDrainGuard<'_>> {
        if self.held_by_this_cpu() {
            return None;
        }
        let guard = self.lock.try_lock()?;
        self.owner
            .store(narf_lib::percpu::current_cpu() + 1, Ordering::Relaxed);
        Some(FrameCacheDrainGuard {
            drain: self,
            _guard: guard,
        })
    }

    fn bypassed(&self) -> bool {
        self.bypass_depth.load(Ordering::Acquire) > 0
    }
}

/// RAII published bypass for one node: increments the depth on creation
/// (before any drain phase) and decrements on drop, including panic paths,
/// so the bypass outlives the closure but never leaks.
struct FrameCacheBypass {
    node: usize,
}

impl FrameCacheBypass {
    fn publish(node: usize) -> Self {
        FRAME_CACHE_DRAIN[node]
            .bypass_depth
            .fetch_add(1, Ordering::AcqRel);
        Self { node }
    }
}

impl Drop for FrameCacheBypass {
    fn drop(&mut self) {
        FRAME_CACHE_DRAIN[self.node]
            .bypass_depth
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct FrameCacheDrainGuard<'a> {
    drain: &'a FrameCacheDrain,
    _guard: narf_lib::sync::IrqSafeSpinLockGuard<'a, ()>,
}

impl Drop for FrameCacheDrainGuard<'_> {
    fn drop(&mut self) {
        // Cleared before the lock guard field drops and releases the lock.
        self.drain.owner.store(0, Ordering::Relaxed);
    }
}

static FRAME_CACHE_DRAIN: [FrameCacheDrain; MAX_NUMA_NODES] =
    [const { FrameCacheDrain::new() }; MAX_NUMA_NODES];
static FRAME_CACHE_HOTPLUG_BYPASS: [AtomicBool; MAX_NUMA_NODES] =
    [const { AtomicBool::new(false) }; MAX_NUMA_NODES];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct HotplugRange {
    start: u64,
    len: u64,
    node: usize,
    online: bool,
    /// An `online_memory_range` transaction owns this range but has not
    /// donated it yet: it is preparing the buddy free-list capacity for
    /// the post-donation total with the registry and zone locks released
    /// (the preparation allocates). A pending range refuses overlapping
    /// online/offline transactions, is not yet online for topology
    /// purposes, and keeps the node's frame-cache bypass on.
    pending: bool,
}

static HOTPLUG_RANGES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<HotplugRange>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static BOOT_MEMORY_RANGES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// Immutable after boot. A direct-map split consults this while holding
/// `CPA_LOCK`, which growth under `BOOT_MEMORY_RANGES` may itself need.
static BOOT_MEMORY_END: AtomicU64 = AtomicU64::new(0);

/// Boot usable-RAM ranges `(start, len)` as donated to the
/// allocator — the e820 usable entries a kexec loader stamps
/// into the next kernel's zero page (#4274). Reserved/NVS
/// ranges are not recorded here; the loader adds the low
/// reserved hole itself.
pub fn boot_memory_ranges() -> Vec<(u64, u64)> {
    BOOT_MEMORY_RANGES.lock().iter().copied().collect()
}
/// Known RAM, including kernel/ACPI ranges never donated to the allocator.
static BOOT_KNOWN_RAM: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static BOOT_KNOWN_RAM_SET: AtomicBool = AtomicBool::new(false);
static ONLINE_NODE_MASK: AtomicU64 = AtomicU64::new(1);
static MEMORY_HOTPLUG_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install a post-commit observer for memory-block topology changes.
///
/// The callback runs after allocator and hotplug-registry locks are released,
/// so it may safely query [`memory_blocks`]. Installation is expected once
/// during sysfs initialisation.
pub fn install_memory_hotplug_hook(hook: fn()) {
    MEMORY_HOTPLUG_HOOK.store(hook as usize, Ordering::Release);
}

fn notify_memory_hotplug() {
    let raw = MEMORY_HOTPLUG_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: only `install_memory_hotplug_hook` stores a function pointer.
        let hook: fn() = unsafe { core::mem::transmute(raw) };
        hook();
    }
}

/// Linux-compatible logical memory-block size. Linux's generic default is
/// 128 MiB; keeping this fixed makes block ids stable across hotplug events.
pub const MEMORY_BLOCK_SIZE: u64 = 128 * 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemoryBlock {
    pub id: u64,
    pub start: u64,
    pub node: usize,
    pub online: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryHotplugError {
    Uninitialised,
    InvalidRange,
    InvalidNode,
    Overlap,
    MetadataCapacity,
    Busy,
    NotOnline,
}

/// A subset of the bootloader memory map: just what the allocator needs.
/// Consumers typically pass `BootInfo::memory_map` via `narf_boot`.
#[derive(Copy, Clone, Debug)]
pub struct UsableRegion {
    pub start: PhysAddr,
    pub len: u64,
}

/// Clip `regions` to the physical range below `limit`: a region wholly at or
/// above `limit` is dropped, one straddling it is cut at `limit`, and empty
/// results are left out. Returns the kept regions and the number of bytes
/// dropped.
///
/// aarch64 uses this to keep the frame allocator inside the TTBR1 linear map
/// (`[0, KERNEL_DIRECT_MAP_PHYS_END)`, a fixed window built by `boot.S`):
/// [`PhysAddr::kernel_ptr`] cannot reach a frame above it, so donating one
/// would fault on its first touch. Linux's arm64 `arm64_memblock_init`
/// likewise removes from memblock the memory its linear region cannot cover,
/// rather than hand it to the page allocator.
pub fn clip_regions_below(regions: &[UsableRegion], limit: u64) -> (Vec<UsableRegion>, u64) {
    let mut kept = Vec::with_capacity(regions.len());
    let mut dropped = 0u64;
    for r in regions {
        let start = r.start.raw();
        let end = start.saturating_add(r.len);
        let kept_end = end.min(limit);
        if start < kept_end {
            kept.push(UsableRegion {
                start: r.start,
                len: kept_end - start,
            });
            dropped = dropped.saturating_add(end - kept_end);
        } else {
            dropped = dropped.saturating_add(end - start);
        }
    }
    (kept, dropped)
}

/// Physical range carved out of the memory map for the bootstrap arena, as
/// `(phys, len)`; `(0, 0)` when the fixed `.bss` array is big enough.
static CARVE_PHYS: AtomicU64 = AtomicU64::new(0);
static CARVE_LEN: AtomicUsize = AtomicUsize::new(0);

/// Bytes the pre-slab buddy reservation will want, from the frame count alone.
///
/// Mirrors `BuddyZone::reservation_bytes` summed over zones, which is possible
/// before the zones exist because the total is distribution-independent:
/// `Σ over orders (frames >> order)` is ~2·frames however the frames are split,
/// and each entry costs 8 bytes in each of the `NUM_MIGRATE_TYPES` partitions.
/// So ~32 bytes per 4 KiB frame, plus the same 25% margin and slack
/// `ensure_bootstrap_headroom` applies.
fn projected_reservation_bytes(total_frames: usize) -> usize {
    let per_frame = 2 * core::mem::size_of::<u64>() * crate::buddy::NUM_MIGRATE_TYPES;
    let need = total_frames.saturating_mul(per_frame);
    // The same margin `ensure_bootstrap_headroom` applies, and no more: this
    // number decides WHETHER to carve, so padding it here would make small
    // machines reserve a range they never needed. A 1 GiB boot projects ~11 MiB
    // against a 12 MiB `.bss` array and must come out with no carve at all,
    // exactly as before this existed.
    need.saturating_add(need / 4).saturating_add(1 << 20)
}

/// Pick a contiguous physical range to host the bootstrap arena, or `None` when
/// the fixed `.bss` array already covers the projected reservation.
///
/// Why a carve-out and not more buddy donations: the arena is a bump allocator,
/// so a single allocation has to fit inside ONE region. The largest free-list
/// Vec is `(zone_frames + 64) * 8` bytes — 32 MiB + 512 for a 16 GiB zone — and
/// a buddy donation can never exceed `1 << MAX_ORDER` frames, i.e. 32 MiB. So a
/// 32 GiB machine failed with "memory allocation of 33554944 bytes failed" no
/// matter how many donations were allowed: the request was 512 bytes larger than
/// the biggest block the buddy can ever hand out. Taking the range before the
/// buddy is populated is what makes an arbitrarily large contiguous arena
/// possible, and is how Linux sources per-page metadata (memblock, pre-buddy).
///
/// Carves from the END of the largest usable region: the low addresses hold the
/// kernel image, the initrd and the firmware tables, and every exclude the
/// caller passed is honoured anyway.
fn plan_bootstrap_carve(
    usable: &[UsableRegion],
    exclude: &[(u64, u64)],
    total_frames: usize,
) -> Option<(u64, usize)> {
    let target = projected_reservation_bytes(total_frames);
    if target <= crate::heap::HEAP_CAPACITY {
        // Small machine: the `.bss` array covers it, so change nothing.
        return None;
    }
    // Slack is added to the SIZE, not to the decision above: once a carve is
    // happening, leave room for the per-zone per-order constants and the other
    // pre-slab bump users (per-CPU init, driver probe).
    let want = (target - crate::heap::HEAP_CAPACITY + (32 << 20)).next_multiple_of(2 << 20);

    let mut best: Option<(u64, usize)> = None;
    for r in usable {
        let start = (r.start.raw() + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = (r.start.raw() + r.len) & !(PAGE_SIZE - 1);
        if end <= start || (end - start) as usize <= want {
            continue;
        }
        // Take the tail, 2 MiB aligned.
        let base = (end - want as u64) & !((2 << 20) - 1);
        if base < start {
            continue;
        }
        // Reject if it meets anything the caller already reserved. Checked per
        // page because an exclude may sit anywhere inside the tail.
        let mut clear = true;
        let mut a = base;
        while a < base + want as u64 {
            if is_excluded(a, exclude) {
                clear = false;
                break;
            }
            a += PAGE_SIZE;
        }
        if !clear {
            continue;
        }
        if best.is_none_or(|(_, len)| want > len) {
            best = Some((base, want));
        }
    }
    best
}

/// The carved bootstrap-arena range, if one was reserved by `init_from_map`.
pub fn bootstrap_carve() -> Option<(u64, usize)> {
    let len = CARVE_LEN.load(Ordering::Acquire);
    (len != 0).then(|| (CARVE_PHYS.load(Ordering::Acquire), len))
}

/// Initialise the frame allocator from a slice of usable regions. `exclude`
/// is a list of half-open byte ranges that must NOT be handed out — the
/// kernel image itself, the boot-info structure, the PVH hvm_start_info,
/// and so on.
///
/// Frames go into bin 0 unconditionally — NUMA topology is not yet
/// known at this point in boot. Call `rebalance_to_topology` after
/// SRAT has been parsed to redistribute.
///
/// # Safety
/// - Must be called exactly once, before any `alloc_frame` / `free_frame`.
/// - Each `UsableRegion` must be real, kernel-reachable physical RAM;
///   violating this hands out bogus frames that will fault on first
///   touch. On aarch64 the part of `usable` at or above the TTBR1 linear
///   map's end ([`crate::addr::direct_map_phys_end`]) is not reachable and
///   is dropped here (see [`clip_regions_below`]), so a map listing RAM
///   above 2 GiB is still safe to pass.
pub unsafe fn init_from_map(usable: &[UsableRegion], exclude: &[(u64, u64)]) {
    // aarch64: the linear map is a fixed window, so RAM above it is never
    // donated (the boot path already clips, and says how much it dropped;
    // this keeps the allocator's own invariant for any other caller).
    #[cfg(target_arch = "aarch64")]
    let (in_window, _) = clip_regions_below(usable, crate::addr::direct_map_phys_end());
    #[cfg(target_arch = "aarch64")]
    let usable: &[UsableRegion] = &in_window;
    {
        let mut ranges = BOOT_MEMORY_RANGES.lock();
        ranges.clear();
        ranges.extend(usable.iter().filter_map(|region| {
            let start = region.start.raw() & !(PAGE_SIZE - 1);
            let end = region.start.raw().checked_add(region.len)?;
            (start < end).then_some((start, end - start))
        }));
        let end = ranges
            .iter()
            .map(|&(start, len)| start + len)
            .max()
            .unwrap_or(0);
        BOOT_MEMORY_END.store(end, Ordering::Release);
    }
    // The default allocation zone (see `default_zone`): Normal exists
    // only where a donated range extends above 4 GiB.
    NORMAL_HAS_RAM.store(
        usable.iter().any(|r| {
            r.start
                .raw()
                .checked_add(r.len)
                .is_some_and(|end| end > buddy::Zone::DMA32_LIMIT_BYTES)
        }),
        Ordering::Release,
    );
    // Count the frames first so the arena carve-out can be sized from them, then
    // treat the carve as one more excluded range: it must never reach the buddy,
    // because the bump arena hands out pointers into it that are never freed.
    // Counted arithmetically, not by walking every page: this runs before the
    // two passes below, which are already O(frames), and a 1 TiB machine has
    // 268M of them — no reason to add a third walk just to get a total.
    let frame_count: usize = usable
        .iter()
        .map(|r| {
            let first = (r.start.raw() + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            let last = (r.start.raw() + r.len) & !(PAGE_SIZE - 1);
            last.checked_sub(first)
                .map_or(0, |span| (span / PAGE_SIZE) as usize)
        })
        .sum();
    let carve = plan_bootstrap_carve(usable, exclude, frame_count);
    let mut eff_exclude: Vec<(u64, u64)> = exclude.to_vec();
    if let Some((base, len)) = carve {
        CARVE_PHYS.store(base, Ordering::Release);
        CARVE_LEN.store(len, Ordering::Release);
        eff_exclude.push((base, base + len as u64));
    }
    let exclude: &[(u64, u64)] = &eff_exclude;

    let mut total = 0usize;
    let mut reserved = 0usize;
    // Both zones of node 0, locked in zone order. Early boot is all
    // below 4 GiB, so the Dma32 zone is populated at donation time and
    // Normal starts empty until the direct map covers high RAM — but the
    // split is a property of each frame's address from the start, not a
    // later carve-out: every donated range is split at the 4 GiB
    // boundary and each half goes to its own zone.
    let mut zone0_dma = ZONES[0][buddy::Zone::Dma32.index()].lock();
    let mut zone0_normal = ZONES[0][buddy::Zone::Normal.index()].lock_nested(1);
    // First pass: count total + reserved frames for stats.
    for r in usable {
        let start = r.start.raw();
        let end = start + r.len;
        let first = (start + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let last = end & !(PAGE_SIZE - 1);
        let mut a = first;
        while a + PAGE_SIZE <= last {
            total += 1;
            if is_excluded(a, exclude) {
                reserved += 1;
            }
            a += PAGE_SIZE;
        }
    }
    // Second pass: donate sub-ranges that don't overlap any
    // excluded range. Each exclude is (lo_byte, hi_byte) — a
    // half-open byte range. Sub-divide each region accordingly
    // so the buddy gets contiguous sub-ranges to coalesce.
    for r in usable {
        let region_start = (r.start.raw() + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let region_end = (r.start.raw() + r.len) & !(PAGE_SIZE - 1);
        if region_start >= region_end {
            continue;
        }
        // Split at the zone boundary so no donated block straddles
        // 4 GiB (a block never may — see `buddy::Zone`).
        let split = region_start.max(buddy::Zone::DMA32_LIMIT_BYTES);
        if region_start < split.min(region_end) {
            donate_around_excludes(&mut zone0_dma, region_start, split.min(region_end), exclude);
        }
        if split < region_end {
            donate_around_excludes(&mut zone0_normal, split, region_end, exclude);
        }
    }
    for node in 0..MAX_NUMA_NODES {
        ALLOC.node_total_frames[node].store(0, Ordering::Relaxed);
        ALLOC.node_free_frames[node].store(0, Ordering::Relaxed);
        for zone in 0..buddy::NUM_ZONES {
            ALLOC.node_total_frames_zoned[node][zone].store(0, Ordering::Relaxed);
        }
    }
    let dma_free = zone0_dma.free_frame_count();
    let normal_free = zone0_normal.free_frame_count();
    let free = dma_free + normal_free;
    ALLOC.node_total_frames[0].store(free, Ordering::Relaxed);
    ALLOC.node_total_frames_zoned[0][buddy::Zone::Dma32.index()].store(dma_free, Ordering::Relaxed);
    ALLOC.node_total_frames_zoned[0][buddy::Zone::Normal.index()]
        .store(normal_free, Ordering::Relaxed);
    ALLOC.node_free_frames[0].store(free, Ordering::Relaxed);
    ALLOC.total_frames.store(total, Ordering::Relaxed);
    ALLOC.reserved_frames.store(reserved, Ordering::Relaxed);
    ALLOC.numa_aware.store(false, Ordering::Relaxed);
    drop(zone0_dma);
    drop(zone0_normal);
    // Opt the LIVE allocator's zones into frame-alloc-audit (no-op unless
    // the feature is set). Standalone unit-test `BuddyZone`s never call
    // this, so their synthetic frame numbers stay out of the global audit
    // bitmap (which would otherwise false-positive on their fabricated
    // 0x100-style frames).
    #[cfg(feature = "frame-alloc-audit")]
    for zones in &ZONES {
        for zone in zones {
            zone.lock().enable_audit();
        }
    }
    // Publish only after every free list and accounting field is complete.
    ALLOC.initialised.store(true, Ordering::Release);
    // Zone locks are released before installing the default `FrameAlloc` —
    // `install_frame_alloc_default` takes its own lock and we don't want to
    // risk an unrelated future reentrancy regression.
    install_frame_alloc_default();
    // NOTE: we deliberately do NOT promote the global allocator to
    // the slab here, and we do not pre-reserve buddy Vec capacity
    // until after `rebalance_to_topology` has redistributed frames
    // to their proper NUMA zones. `reserve_for_slab_promotion()`
    // does the per-zone reservation just before promote_to_slab —
    // sized to the actual zone contents, not the worst-case
    // total. Both are called from bare_main once ACPI is up.
}

/// Pre-reserve buddy Vec capacity in every populated zone so that
/// split / coalesce pushes never realloc-grow at runtime. Critical
/// for deadlock-avoidance once the slab is the global allocator:
/// a Vec growth would route through slab → buddy → the same zone lock
/// (already held by the buddy) → recursive deadlock.
///
/// Call this once, AFTER `rebalance_to_topology` has populated
/// each zone, and BEFORE `crate::heap::promote_to_slab()` flips
/// the global allocator. While we're still on bump, the
/// reservation allocations themselves don't recurse.
pub fn reserve_for_slab_promotion() {
    // The reservation below runs one zone at a time and, on a large
    // machine, wants far more than the fixed 12 MiB `.bss` bootstrap
    // arena holds — ~32 bytes/frame, so ~1.5 GiB was the hard ceiling
    // before this path existed and an 8 GiB boot died right here. Buddy
    // frames are already live, so top the bootstrap arena up from the
    // buddy FIRST, without holding the lock, then reserve.
    //
    // (This comment said 16 bytes/frame, halving the real cost: the
    // per-order capacity is reserved once per migratetype and there are
    // two. The same error in `heap.rs` is what sized the spill capacity
    // for ~25 GiB while claiming 64.)
    // Hand the arena its carved-out range first, if there is one. Done here
    // rather than in `init_from_map` because the arena needs a mapped VA and the
    // direct map only exists after `init_mmu`; the range is already excluded
    // from the buddy, so nothing else can have taken it in between.
    if let Some((base, len)) = bootstrap_carve() {
        let vbase = PhysAddr::new(base).kernel_mut_ptr::<u8>();
        // SAFETY: excluded from every donation in `init_from_map`, so it is RAM
        // owned by nobody else, and reachable through the live direct map. The
        // bump arena never frees, which matches the carve being permanent.
        unsafe {
            crate::heap::add_bootstrap_spill(vbase, len);
        }
    }
    let need: usize = ZONES
        .iter()
        .flat_map(|zones| zones.iter())
        .map(|zone| zone.lock().reservation_bytes())
        .sum();
    ensure_bootstrap_headroom(need);

    for zones in &ZONES {
        for zone in zones {
            zone.lock().reserve_growth_capacity();
        }
    }
    // Give every boot frame a state word, then have each zone mirror its free
    // lists into them: from here a buddy lookup is one load instead of a scan
    // of the free list. The sections come out of the buddy (8 bytes per frame
    // of RAM, in 128 MiB granules), so they are taken before any zone is
    // indexed and need nothing from the bootstrap arena beyond one small
    // table per 512 GiB. A section that cannot be allocated just leaves its
    // frames on the scanning path.
    let boot_ranges = BOOT_MEMORY_RANGES.lock().clone();
    for &(start, len) in &boot_ranges {
        let first = start >> PAGE_SHIFT;
        let end = start.saturating_add(len).saturating_add(PAGE_SIZE - 1) >> PAGE_SHIFT;
        cover_frames_with_state(first, end.saturating_sub(first), None);
    }
    // Every frame not on a free list now is allocated with an order nobody
    // recorded: mark them all, then let each zone write its free blocks'
    // words (and clear their interiors) over that.
    FRAME_INDEX.fill(buddy::STATE_LEGACY);
    for (node, zones) in ZONES.iter().enumerate() {
        for zone in zones {
            zone.lock().enable_index(&FRAME_INDEX, node);
        }
    }
    // `frame-poison-check`: every free frame holds the poison from here on,
    // and is verified as it is handed out. Boot is single-threaded here, so
    // nothing is freed between a zone's poisoning and the switch.
    #[cfg(feature = "frame-poison-check")]
    {
        for zones in &ZONES {
            for zone in zones {
                zone.lock().poison_free_blocks();
            }
        }
        FRAME_INDEX.enable_content_check();
    }
    // Free-list Vecs can no longer grow recursively through the slab, and
    // cached frames have state words to be linked through. This is the safe
    // publication point for the per-CPU caches even on UMA machines that
    // never publish `numa_aware`.
    FRAME_CACHE_ENABLED.store(true, Ordering::Release);
}

/// Give every frame of `[first_frame, first_frame + count)` a state word,
/// installing whichever index sections are missing. Returns
/// `(covered, installed)`: whether the whole range now has words, and whether
/// any section was newly installed (a zone that might already list frames of
/// it then needs [`BuddyZone::sync_index`]).
///
/// Each section's words are allocated on `node` when the caller names one (a
/// hot-plugged range, whose node the topology tables do not know yet), else
/// on the node the section's own first frame belongs to.
///
/// Allocates from the buddy and from the heap: never call it under a zone or
/// frame-cache lock.
fn cover_frames_with_state(first_frame: u64, count: u64, node: Option<usize>) -> (bool, bool) {
    if count == 0 {
        return (true, false);
    }
    let mut covered = true;
    let mut installed = false;
    let last = (first_frame + (count - 1)) >> buddy::STATE_SECTION_SHIFT;
    for section in (first_frame >> buddy::STATE_SECTION_SHIFT)..=last {
        if FRAME_INDEX.has_section(section) {
            continue;
        }
        let home = node
            .unwrap_or_else(|| phys_to_node(section << (buddy::STATE_SECTION_SHIFT + PAGE_SHIFT)));
        let Some((block, words)) = alloc_state_section(home) else {
            covered = false;
            continue;
        };
        // When the index declines `words` it keeps no copy of the reference,
        // and this function does not use it again: freeing the block below
        // leaves nothing that can reach its memory.
        if FRAME_INDEX.install_section(section, words) {
            installed = true;
            // Whoever names the node has plugged the memory in.
            STATE_SECTIONS[usize::from(node.is_some())].fetch_add(1, Ordering::Relaxed);
        } else {
            // Out of table memory, or a racing caller installed the section
            // first (`has_section` tells which). The frames go back.
            free_block(block, STATE_SECTION_ORDER, buddy::MigrateType::Unmovable);
            covered &= FRAME_INDEX.has_section(section);
        }
    }
    (covered, installed)
}

/// Sections of state words: those that boot made, and those for memory that was plugged
/// in later.
static STATE_SECTIONS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// `nr_memmap_pages` and `nr_memmap_boot_pages`: pages that hold what the kernel knows of
/// each frame, for memory that was plugged in and for that of boot.
pub fn memmap_pages() -> (u64, u64) {
    let [boot, plugged] = [0, 1].map(|i| STATE_SECTIONS[i].load(Ordering::Relaxed));
    let pages = |sections: u64| sections << STATE_SECTION_ORDER;
    (pages(plugged), pages(boot) + cow::table_pages())
}

/// Bytes of state words in one index section, and the buddy order that
/// holds exactly that many.
const STATE_SECTION_BYTES: usize = buddy::STATE_SECTION_FRAMES * core::mem::size_of::<AtomicU64>();
const STATE_SECTION_ORDER: u8 = (STATE_SECTION_BYTES / PAGE_SIZE as usize).trailing_zeros() as u8;
const _: () = assert!(STATE_SECTION_BYTES == (PAGE_SIZE as usize) << STATE_SECTION_ORDER);
const _: () = assert!(STATE_SECTION_ORDER <= MAX_ORDER);

/// One section's worth of zeroed state words, in frames taken from the buddy
/// (preferring `node`), together with the block that backs them.
fn alloc_state_section(node: usize) -> Option<(PhysFrame, &'static [AtomicU64])> {
    let block = alloc_pages_on_inner_zoned(
        node,
        default_zone(),
        STATE_SECTION_ORDER,
        buddy::MigrateType::Unmovable,
    )
    .ok()?;
    let words = block.start_address().kernel_mut_ptr::<AtomicU64>();
    // SAFETY: `block` is `1 << STATE_SECTION_ORDER` contiguous frames the
    // buddy just handed out, so this code is their only owner; `words` is
    // their direct-map (or boot identity-map) address, valid and writable
    // for the kernel's lifetime — the same footing as the bootstrap-arena
    // donation in `ensure_bootstrap_headroom`. The block is exactly
    // `STATE_SECTION_BYTES` long (asserted above) and page-aligned, which
    // satisfies `AtomicU64`'s alignment; an all-zero `AtomicU64` is a valid
    // value. The slice is created only after the bytes are initialised and is
    // only ever shared (never `&mut`). `'static` holds because the block is
    // freed in exactly one case — `cover_frames_with_state`, when
    // `install_section` declined the slice and so kept no reference to it —
    // and the slice is not touched again after that.
    let words = unsafe {
        core::ptr::write_bytes(words, 0, buddy::STATE_SECTION_FRAMES);
        core::slice::from_raw_parts(words.cast_const(), buddy::STATE_SECTION_FRAMES)
    };
    Some((block, words))
}

/// Make sure the bootstrap bump arena can satisfy `need` more bytes,
/// donating buddy-allocated RAM to it when the `.bss` array falls short.
///
/// Runs while the global allocator is still the bump arena (pre
/// `promote_to_slab`), so the donated frames' bookkeeping doesn't
/// recurse into the slab. Each donation is one buddy allocation of up
/// to `1 << MAX_ORDER` frames; a handful covers a very large machine.
fn ensure_bootstrap_headroom(need: usize) {
    // A margin over the bare reservation: `reserve_exact` strands the
    // free lists' pre-existing (doubling-grown) buffers, and boot has
    // other bump users still to come (per-CPU init, driver probe).
    let target = need.saturating_add(need / 4).saturating_add(1 << 20);
    let mut have = crate::heap::bootstrap_remaining();
    if have >= target {
        return;
    }

    const MAX_CHUNK_ORDER: u8 = MAX_ORDER; // 1 << 13 frames = 32 MiB
    let mut guard = 0;
    while have < target {
        let deficit = target - have;
        // Smallest order whose block covers the remaining deficit,
        // capped at the buddy's largest allocation.
        let want_frames = deficit.div_ceil(PAGE_SIZE as usize).max(1);
        let mut order = 0u8;
        while order < MAX_CHUNK_ORDER && (1usize << order) < want_frames {
            order += 1;
        }
        // `alloc_pages_on` already falls back across NUMA nodes when
        // node 0 can't satisfy the order.
        let Ok(base) = alloc_pages_on(0, order) else {
            // Can't grow the arena. The reservation may still fit what
            // we already have; if not, the existing OOM panic reports it
            // — no worse than before this path existed.
            crate::heap::set_bootstrap_shortfall(target.saturating_sub(have));
            return;
        };
        let bytes = (1usize << order) * PAGE_SIZE as usize;
        let vbase = base.start_address().kernel_mut_ptr::<u8>();
        // SAFETY: `base` is `1<<order` contiguous frames just handed out
        // by the buddy (so owned by us, mapped, writable), and `vbase` is
        // its identity or direct-map VA, valid for the kernel's lifetime.
        // The bump arena never frees, matching the donation's
        // leak-forever contract.
        let donated = unsafe { crate::heap::add_bootstrap_spill(vbase, bytes) };
        if !donated {
            // All spill slots full — we've donated as much as the arena can
            // track. Record the shortfall before giving up: this used to return
            // silently, and the boot then died in `handle_alloc_error` with
            // nothing pointing at MAX_SPILL_REGIONS as the limit. That is how a
            // 32 GiB machine failed to boot while the sizing comment claimed 64.
            crate::heap::set_bootstrap_shortfall(target.saturating_sub(have));
            return;
        }
        have += bytes;
        guard += 1;
        if guard > crate::heap::MAX_SPILL_REGIONS + 4 {
            // Defensive: never spin. Tied to the slot count, which is the real
            // limit — a bare 64 here silently capped donations below the slot
            // capacity once that count was raised past it.
            crate::heap::set_bootstrap_shortfall(target.saturating_sub(have));
            break;
        }
    }
}

/// Donate the byte range `[start, end)` to `zone`, splitting around
/// any excluded sub-ranges. Aligns each sub-range to page boundaries
/// before donating.
fn donate_around_excludes(zone: &mut BuddyZone, start: u64, end: u64, exclude: &[(u64, u64)]) {
    // Walk left to right, emitting sub-ranges between excludes.
    let mut cursor = start;
    // Collect overlapping excludes, sorted by start.
    let mut hits: Vec<(u64, u64)> = exclude
        .iter()
        .copied()
        .filter(|&(lo, hi)| hi > start && lo < end)
        .map(|(lo, hi)| (lo.max(start), hi.min(end)))
        .collect();
    hits.sort_by_key(|&(lo, _)| lo);
    for (lo, hi) in hits {
        // Round excluded range OUT to page boundaries (anything
        // touching an excluded byte is fully reserved).
        let lo_page = lo & !(PAGE_SIZE - 1);
        let hi_page = (hi + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        if cursor < lo_page {
            donate_range(zone, cursor, lo_page);
        }
        cursor = hi_page.max(cursor);
    }
    if cursor < end {
        donate_range(zone, cursor, end);
    }
}

/// Lowest phys address the buddy is allowed to hand out. The first
/// MiB of physical RAM is conventionally reserved on x86 — it
/// contains the BIOS data area, the IVT (real-mode), the EBDA,
/// the SMP AP trampoline (0x8000), VGA framebuffer remnants, and
/// other firmware-owned regions. Even though the bootloader
/// memory map sometimes marks it "Available", handing it out as
/// a real allocation collides with these uses (most painfully:
/// the AP trampoline at 0x8000).
///
/// The previous Vec-based frame allocator masked this because
/// `Vec::pop` returned high frames first; the buddy, splitting
/// from any order, can return low frames early. Skip the first
/// MiB unconditionally.
pub(crate) const LOW_RESERVED_BYTES: u64 = 0x100000;

/// Donate `[start, end)` (page-aligned) to `zone` as a single contiguous run.
/// Skips the first MiB of phys (BIOS / SMP trampoline territory).
fn donate_range(zone: &mut BuddyZone, start: u64, end: u64) {
    debug_assert_eq!(start & (PAGE_SIZE - 1), 0);
    debug_assert_eq!(end & (PAGE_SIZE - 1), 0);
    if end <= start {
        return;
    }
    let start = start.max(LOW_RESERVED_BYTES);
    if end <= start {
        return;
    }
    let first_frame = start >> PAGE_SHIFT;
    let frame_count = (end - start) >> PAGE_SHIFT;
    zone.donate(first_frame, frame_count);
}

fn is_excluded(addr: u64, exclude: &[(u64, u64)]) -> bool {
    exclude.iter().any(|&(lo, hi)| addr >= lo && addr < hi)
}

/// Redistribute frames currently in zones[0] across per-NUMA-node
/// zones according to the firmware's SRAT. Call this once after ACPI
/// SRAT has been parsed (`narf_acpi::parse_srat`). Idempotent —
/// repeated calls are no-ops.
///
/// The buddy is per-zone; we move whole free blocks based on the
/// node of their starting frame. (A multi-frame block crossing a
/// node boundary stays with its starting node — rare in practice
/// since SRAT memory ranges are typically aligned to large
/// boundaries.)
pub fn rebalance_to_topology() {
    let _transition = REBALANCE_LOCK.lock();
    debug_assert!(
        !FRAME_CACHE_ENABLED.load(Ordering::Acquire),
        "NUMA rebalance must precede frame-cache publication"
    );
    if ALLOC.numa_aware.load(Ordering::Acquire) || !ALLOC.initialised.load(Ordering::Acquire) {
        return;
    }
    // Move blocks from zones[0] to their proper node zones, one address
    // zone at a time — a block never changes zones in the move (see
    // `BuddyZone::drain_into`). Always lock the lower node first.
    // Rebalance is a boot-time, pre-SMP transition; publishing
    // `numa_aware` after every move makes the completed topology visible
    // atomically to later hot paths. Only boot RAM is in these lists.
    // Use the SRAT directly because hotplug takes its registry lock
    // before either zone, including when growing the registry.
    for z in 0..buddy::NUM_ZONES {
        for (target, target_zones) in ZONES.iter().enumerate().skip(1) {
            let mut src = ZONES[0][z].lock();
            let mut dst = target_zones[z].lock_nested(1);
            src.drain_into(&mut dst, |frame_no| {
                let phys = frame_no << PAGE_SHIFT;
                firmware_node(phys) == target
            });
        }
    }
    for (node, zones) in ZONES.iter().enumerate() {
        let mut total = 0usize;
        for (zi, zone) in zones.iter().enumerate() {
            let zone_total = zone.lock().free_frame_count();
            ALLOC.node_total_frames_zoned[node][zi].store(zone_total, Ordering::Relaxed);
            total += zone_total;
        }
        ALLOC.node_total_frames[node].store(total, Ordering::Relaxed);
        ALLOC.node_free_frames[node].store(total, Ordering::Relaxed);
    }
    let mut online = 0u64;
    for node in 0..MAX_NUMA_NODES {
        if ALLOC.node_total_frames[node].load(Ordering::Relaxed) != 0 {
            online |= 1u64 << node;
        }
    }
    ONLINE_NODE_MASK.store(online.max(1), Ordering::Release);
    ALLOC.numa_aware.store(true, Ordering::Release);
}

/// Whether `node`'s frame caches must stay bypassed: a hotplug range is
/// online there, or an online transaction is pending (its frames are not
/// donated yet, but the bypass it published must not be cleared under
/// it). Caller holds the registry lock.
fn hotplug_bypass_needed(ranges: &[HotplugRange], node: usize) -> bool {
    ranges
        .iter()
        .any(|range| range.node == node && (range.online || range.pending))
}

/// Undo a pending online claim after a refusal: a reused (previously
/// offlined) range stays registered offline, a fresh one is removed, and
/// the node's frame-cache bypass is recomputed from what remains.
fn rollback_pending_hotplug(start: u64, len: u64, reused: bool, node: usize) {
    let mut ranges = HOTPLUG_RANGES.lock();
    if let Some(index) = ranges
        .iter()
        .position(|range| range.start == start && range.len == len && range.pending)
    {
        if reused {
            ranges[index].pending = false;
        } else {
            ranges.remove(index);
        }
    }
    // Stored under the registry lock so it serializes against a
    // concurrent claim's bypass publish: a stale `false` landing after
    // that claim set the bypass would re-enable caching on a node whose
    // pending range is about to be donated.
    let bypass = hotplug_bypass_needed(&ranges, node);
    FRAME_CACHE_HOTPLUG_BYPASS[node].store(bypass, Ordering::Release);
}

/// Dynamically add a real, kernel-addressable RAM range to one NUMA node.
///
/// # Safety
/// The caller must prove the range is RAM, is mapped in the kernel direct
/// map, and does not overlap boot RAM, MMIO, or any previously managed range.
pub unsafe fn online_memory_range(
    start: PhysAddr,
    len: u64,
    node: usize,
) -> Result<(), MemoryHotplugError> {
    if node >= MAX_NUMA_NODES {
        return Err(MemoryHotplugError::InvalidNode);
    }
    if len == 0
        || start.raw() & (PAGE_SIZE - 1) != 0
        || len & (PAGE_SIZE - 1) != 0
        || start.raw().checked_add(len).is_none()
    {
        return Err(MemoryHotplugError::InvalidRange);
    }
    // aarch64: a frame above the fixed TTBR1 linear map is unreachable
    // through `kernel_ptr`, exactly as at boot (`init_from_map`).
    #[cfg(target_arch = "aarch64")]
    if start.raw() + len > crate::addr::direct_map_phys_end() {
        return Err(MemoryHotplugError::InvalidRange);
    }
    let first_frame = start.raw() >> PAGE_SHIFT;
    let frame_count = len >> PAGE_SHIFT;
    // The new frames need state words before the buddy can list them in O(1).
    // Installing a section allocates (buddy frames, possibly a heap table) and
    // may free again, and a free can consult the hot-plug registry for the
    // frame's node — so it happens here, before that registry is locked. A
    // range refused further down keeps its words; they describe no free frame
    // and cost nothing but their memory.
    let mut new_sections = false;
    if ALLOC.initialised.load(Ordering::Acquire) {
        let (covered, installed) = cover_frames_with_state(first_frame, frame_count, Some(node));
        if !covered {
            return Err(MemoryHotplugError::MetadataCapacity);
        }
        new_sections = installed;
        // The lists that its pages will be on, and their links.
        if !cow::cover_with_links(first_frame, frame_count) || !crate::lru::node_added(node) {
            return Err(MemoryHotplugError::MetadataCapacity);
        }
    }
    // Claim the range as pending, then release the registry: preparing
    // the buddy capacity below allocates, and an allocation (or the free
    // of a retired free-list buffer) can consult this registry for a
    // frame's node, so neither may run under its lock. The pending mark
    // is what keeps a concurrent transaction off this range meanwhile.
    let reused = {
        let mut ranges = HOTPLUG_RANGES.lock();
        let end = start.raw() + len;
        let existing = ranges
            .iter()
            .position(|range| range.start < end && start.raw() < range.start + range.len);
        if let Some(index) = existing {
            let range = ranges[index];
            if range.start != start.raw()
                || range.len != len
                || range.node != node
                || range.online
                || range.pending
            {
                return Err(MemoryHotplugError::Overlap);
            }
            ranges[index].pending = true;
            true
        } else {
            ranges.push(HotplugRange {
                start: start.raw(),
                len,
                node,
                online: false,
                pending: true,
            });
            false
        }
    };
    // Runtime ranges must remain wholly visible to `remove_free_range`.
    // Disable page caching on this node before the new frames are donated;
    // an in-flight cache operation that began earlier can only see pre-existing
    // boot frames because the range is not in the buddy yet. The node's
    // caches are emptied in the same pass: with caching off, frames left in
    // them would never be allocated again.
    FRAME_CACHE_HOTPLUG_BYPASS[node].store(true, Ordering::Release);
    drain_bypassed_node_caches(node);

    if !ALLOC.initialised.load(Ordering::Acquire) {
        rollback_pending_hotplug(start.raw(), len, reused, node);
        return Err(MemoryHotplugError::Uninitialised);
    }
    // A hotplug range may straddle 4 GiB; split it at the boundary and
    // donate each half to its own zone.
    //
    // The donation grows each zone's `total_frames`, and the free lists
    // must already hold the growth-free capacity for that post-donation
    // total before the first new frame can be allocated and freed back:
    // a free-list `Vec` growing under the zone lock routes through the
    // slab, which can call back into the buddy and take the same lock.
    // Boot reserved that capacity for the boot total only, so a hotplug
    // that merely fit its own donation pushes (the old gate) left every
    // later split/free push able to grow a list under the lock — and a
    // zone with no boot RAM, which reserved nothing, could not accept a
    // donation at all. So: snapshot each zone's capacity deficits for
    // the projected total under its lock, allocate the replacement
    // buffers with no allocator lock held, then install and donate in
    // one registry -> zone lock hold that allocates nothing. A
    // concurrent donation that grew a zone past the prepared capacity
    // is caught by the satisfied check in that hold and re-prepared;
    // a refusal leaves nothing half-donated.
    let end_frame = first_frame + frame_count;
    let dma_end = end_frame.min(buddy::Zone::DMA32_LIMIT_FRAME);
    let normal_start = first_frame.max(buddy::Zone::DMA32_LIMIT_FRAME);
    let dma_frames = dma_end.saturating_sub(first_frame);
    let normal_frames = end_frame.saturating_sub(normal_start);
    loop {
        let (dma_deficits, normal_deficits) = {
            let zone_dma = ZONES[node][buddy::Zone::Dma32.index()].lock();
            let zone_normal = ZONES[node][buddy::Zone::Normal.index()].lock_nested(1);
            let deficits = |zone: &buddy::BuddyZone, frames: u64| {
                if frames == 0 {
                    [[0usize; buddy::NUM_ORDERS]; buddy::NUM_MIGRATE_TYPES]
                } else {
                    zone.growth_capacity_deficits(
                        zone.total_frame_count().saturating_add(frames as usize),
                    )
                }
            };
            (
                deficits(&zone_dma, dma_frames),
                deficits(&zone_normal, normal_frames),
            )
        };
        let prepared = (
            buddy::PreparedGrowthCapacity::allocate(dma_deficits),
            buddy::PreparedGrowthCapacity::allocate(normal_deficits),
        );
        let (prepared_dma, prepared_normal) = match prepared {
            (Some(dma), Some(normal)) => (dma, normal),
            (dma, normal) => {
                // Drop before the rollback takes the registry lock:
                // freeing these buffers can consult it.
                drop(dma);
                drop(normal);
                rollback_pending_hotplug(start.raw(), len, reused, node);
                return Err(MemoryHotplugError::MetadataCapacity);
            }
        };

        let mut ranges = HOTPLUG_RANGES.lock();
        let mut zone_dma = ZONES[node][buddy::Zone::Dma32.index()].lock();
        let mut zone_normal = ZONES[node][buddy::Zone::Normal.index()].lock_nested(1);
        let retired_dma = zone_dma.install_growth_capacity(prepared_dma);
        let retired_normal = zone_normal.install_growth_capacity(prepared_normal);
        let capacity_ready = (dma_frames == 0
            || zone_dma.growth_capacity_satisfied(
                zone_dma
                    .total_frame_count()
                    .saturating_add(dma_frames as usize),
            ))
            && (normal_frames == 0
                || zone_normal.growth_capacity_satisfied(
                    zone_normal
                        .total_frame_count()
                        .saturating_add(normal_frames as usize),
                ));
        if !capacity_ready {
            // A concurrent donation grew a zone past what was prepared.
            // Retired buffers drop only once every lock is released:
            // freeing them can return frames to the buddy.
            drop(zone_dma);
            drop(zone_normal);
            drop(ranges);
            drop(retired_dma);
            drop(retired_normal);
            continue;
        }
        let can_donate = (dma_frames == 0
            || zone_dma.can_donate_without_growth(first_frame, dma_frames))
            && (normal_frames == 0
                || zone_normal.can_donate_without_growth(normal_start, normal_frames));
        if !can_donate {
            drop(zone_dma);
            drop(zone_normal);
            drop(ranges);
            drop(retired_dma);
            drop(retired_normal);
            rollback_pending_hotplug(start.raw(), len, reused, node);
            return Err(MemoryHotplugError::MetadataCapacity);
        }
        // Publish online before donating, with the registry held through
        // the donation so an offline cannot observe a half-donated range.
        let claimed = ranges
            .iter_mut()
            .find(|range| range.start == start.raw() && range.len == len && range.pending);
        debug_assert!(claimed.is_some(), "pending hotplug claim vanished");
        if let Some(range) = claimed {
            range.online = true;
            range.pending = false;
        }
        if dma_frames != 0 {
            zone_dma.donate(first_frame, dma_frames);
        }
        if normal_frames != 0 {
            zone_normal.donate(normal_start, normal_frames);
        }
        if new_sections {
            // Nothing should already list a frame of a section that had no words
            // until now; if something does, bring it into the index rather than
            // leave it on the scanning path. O(free blocks), once per new section.
            zone_dma.sync_index();
            zone_normal.sync_index();
        }
        account_freed_frames(node, frame_count as usize);
        ALLOC.node_total_frames[node].fetch_add(frame_count as usize, Ordering::Relaxed);
        // The range was split at 4 GiB above; credit each half to its zone.
        if dma_frames != 0 {
            ALLOC.node_total_frames_zoned[node][buddy::Zone::Dma32.index()]
                .fetch_add(dma_frames as usize, Ordering::Relaxed);
        }
        if normal_frames != 0 {
            ALLOC.node_total_frames_zoned[node][buddy::Zone::Normal.index()]
                .fetch_add(normal_frames as usize, Ordering::Relaxed);
        }
        ALLOC
            .total_frames
            .fetch_add(frame_count as usize, Ordering::Relaxed);
        ONLINE_NODE_MASK.fetch_or(1u64 << node, Ordering::AcqRel);
        drop(zone_dma);
        drop(zone_normal);
        drop(ranges);
        // Retired free-list buffers free slab memory, which can return
        // frames to the buddy and consult the registry: drop them last,
        // with no allocator lock held.
        drop(retired_dma);
        drop(retired_normal);
        crate::reclaim::recompute_watermarks_after_hotplug();
        crate::commit::memory_changed(true);
        crate::move_room::node_added();
        crate::reclaim::run_kswapd(node);
        notify_memory_hotplug();
        return Ok(());
    }
}

/// Remove an exact hotplug range after proving every frame is free.
///
/// A busy range is left online and returns [`MemoryHotplugError::Busy`].
pub fn offline_memory_range(start: PhysAddr, len: u64) -> Result<usize, MemoryHotplugError> {
    if len == 0 || start.raw() & (PAGE_SIZE - 1) != 0 || len & (PAGE_SIZE - 1) != 0 {
        return Err(MemoryHotplugError::InvalidRange);
    }
    let mut ranges = HOTPLUG_RANGES.lock();
    let Some(index) = ranges
        .iter()
        .position(|range| range.start == start.raw() && range.len == len && range.online)
    else {
        return Err(MemoryHotplugError::NotOnline);
    };
    let range = ranges[index];
    let first_frame = start.raw() >> PAGE_SHIFT;
    let frame_count = len >> PAGE_SHIFT;
    // The range may straddle 4 GiB (online split it across zones);
    // remove each half from its own zone. If the second half cannot
    // be removed, the first half is re-donated, so a Busy range is
    // left exactly as it was (its frames re-seed Movable, as a fresh
    // donation would).
    let end_frame = first_frame + frame_count;
    let dma_end = end_frame.min(buddy::Zone::DMA32_LIMIT_FRAME);
    let normal_start = first_frame.max(buddy::Zone::DMA32_LIMIT_FRAME);
    let mut removed_dma = false;
    if first_frame < dma_end {
        let mut zone = ZONES[range.node][buddy::Zone::Dma32.index()].lock();
        if !zone.remove_free_range(first_frame, dma_end - first_frame) {
            return Err(MemoryHotplugError::Busy);
        }
        removed_dma = true;
    }
    if normal_start < end_frame {
        // Let go before the lower zone's is taken again: `online_memory_range`
        // takes that one first and this one with it.
        let removed_normal = ZONES[range.node][buddy::Zone::Normal.index()]
            .lock()
            .remove_free_range(normal_start, end_frame - normal_start);
        if !removed_normal {
            if removed_dma {
                let mut zone = ZONES[range.node][buddy::Zone::Dma32.index()].lock();
                zone.donate(first_frame, dma_end - first_frame);
            }
            return Err(MemoryHotplugError::Busy);
        }
    }
    account_allocated_frames(range.node, frame_count as usize);
    let remaining = ALLOC.node_total_frames[range.node]
        .fetch_sub(frame_count as usize, Ordering::Relaxed)
        - frame_count as usize;
    // The range was split at 4 GiB above; debit each half from its zone.
    if first_frame < dma_end {
        ALLOC.node_total_frames_zoned[range.node][buddy::Zone::Dma32.index()]
            .fetch_sub((dma_end - first_frame) as usize, Ordering::Relaxed);
    }
    if normal_start < end_frame {
        ALLOC.node_total_frames_zoned[range.node][buddy::Zone::Normal.index()]
            .fetch_sub((end_frame - normal_start) as usize, Ordering::Relaxed);
    }
    ALLOC
        .total_frames
        .fetch_sub(frame_count as usize, Ordering::Relaxed);
    ranges[index].online = false;
    let bypass = hotplug_bypass_needed(&ranges, range.node);
    FRAME_CACHE_HOTPLUG_BYPASS[range.node].store(bypass, Ordering::Release);
    if remaining == 0 {
        ONLINE_NODE_MASK.fetch_and(!(1u64 << range.node), Ordering::AcqRel);
    }
    drop(ranges);
    crate::reclaim::recompute_watermarks_after_hotplug();
    crate::commit::memory_changed(false);
    notify_memory_hotplug();
    Ok(range.node)
}

pub fn online_node_mask() -> u64 {
    ONLINE_NODE_MASK.load(Ordering::Acquire)
}

/// `node` if it is online, and so has a kswapd, or else the first node that is.
/// The CPUs of a node without memory have their reclaim done there.
pub(crate) fn reclaim_node(node: usize) -> usize {
    match online_node_mask() {
        0 => 0,
        mask if node < MAX_NUMA_NODES && mask & (1 << node) != 0 => node,
        mask => mask.trailing_zeros() as usize,
    }
}

pub fn online_node_count() -> u32 {
    let mask = online_node_mask();
    if mask == 0 {
        1
    } else {
        64 - mask.leading_zeros()
    }
}

/// Node ids present in an online mask, ascending, capped at
/// `MAX_NUMA_NODES`. Sparse proximity domains (e.g. nodes 0 and 16
/// after dense remapping gaps, or a mask with holes) yield only the
/// present ids — iterating `0..online_node_count()` instead spawns
/// phantom per-node workers for empty nodes (#3822 remainder). An
/// empty mask yields node 0, matching `online_node_count`'s floor.
pub fn online_nodes_from_mask(mask: u64) -> Vec<usize> {
    let mask = if mask == 0 { 1 } else { mask };
    (0..MAX_NUMA_NODES)
        .filter(|node| mask & (1u64 << node) != 0)
        .collect()
}

/// Currently-online node ids; see [`online_nodes_from_mask`].
pub fn online_nodes() -> Vec<usize> {
    online_nodes_from_mask(online_node_mask())
}

/// Allocate one 4 KiB frame. NUMA-aware: prefers the current CPU's
/// node, falls back round-robin to other nodes when the local bin
/// is empty. Dispatches through the installed `FrameAlloc`.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn alloc_frame() -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    let preferred = current_cpu_node();
    alloc_frame_on_inner(preferred)
}

/// Whether an allocation is servicing the kernel or a userspace mapping.
///
/// The `min` watermark is a reserve the kernel must always be able to draw on:
/// a `Kernel` allocation may take the pool down into it so kernel/atomic work
/// (page tables, slab, fork/teardown metadata) never fails under memory
/// pressure. A `User` allocation (demand fault, COW, stack growth, brk,
/// mmap-populate, page migration) is refused — surfacing as `-ENOMEM` to
/// userspace — once granting it would breach the reserve, so userspace cannot
/// starve the kernel. This is NARF's analogue of Linux's `ALLOC_WMARK_MIN`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum AllocContext {
    /// Kernel/atomic allocation — may consume the `min` reserve. A task that may wait
    /// for memory does so before ([`crate::slowpath`]).
    Kernel,
    /// The same while its caller waits: it leaves the `min` reserve intact, as plain
    /// `GFP_KERNEL` of Linux does.
    KernelWaits,
    /// Memory of the kernel whose amount a program decides, and which the kernel
    /// can do without: page cache, the buffers of a pipe or a device. It leaves
    /// the `min` reserve intact, as an allocation of Linux with plain
    /// `GFP_KERNEL` does. Not charged to a memory cgroup here.
    KernelAboveMin,
    /// Userspace-backing allocation — must leave the `min` reserve intact.
    User,
    /// Userspace-backing allocation of a copy-on-write break. It leaves the `min`
    /// reserve intact like `User`, and waits for reclaim (Linux `wp_page_copy`).
    /// Only its memory-cgroup charge is forced.
    UserReserve,
    /// Like `User`, for a page whose memory-cgroup charge the caller makes
    /// itself: one read back from swap belongs to the cgroup it was swapped out
    /// of, not to the current task's, and a tmpfs page is charged as shmem.
    UserUncharged,
}

impl AllocContext {
    /// Mobility class for anti-fragmentation grouping. Kernel allocations
    /// are UNMOVABLE (page tables, slab, DMA hold raw physical pointers);
    /// user-backing allocations are MOVABLE (the pages that WOULD be
    /// migratable and that free back in bulk on process teardown). See the
    /// migratetype design note in `buddy.rs`.
    #[inline]
    pub fn migrate_type(self) -> buddy::MigrateType {
        match self {
            AllocContext::Kernel | AllocContext::KernelWaits | AllocContext::KernelAboveMin => {
                buddy::MigrateType::Unmovable
            }
            AllocContext::User | AllocContext::UserReserve | AllocContext::UserUncharged => {
                buddy::MigrateType::Movable
            }
        }
    }

    /// Whether the allocation may take the free pages below `min` (Linux
    /// `ALLOC_NO_WATERMARKS`).
    #[inline]
    fn may_use_reserve(self) -> bool {
        self == AllocContext::Kernel
    }
}

/// Pages of a zone's reserve kept for atomic allocations alone (Linux's
/// `ALLOC_HARDER` headroom below `min`): a non-atomic kernel allocation may
/// draw the reserve down to this floor, no further, so an IRQ/spinlock
/// allocation still finds frames while kswapd/OOM works. Capped at a
/// quarter of `min`; inert while watermarks are unset.
const ATOMIC_RESERVE_PAGES: u64 = 64;

fn atomic_reserve_floor(zone: buddy::Zone) -> u64 {
    let min = crate::reclaim::watermark_min_zone(zone);
    ATOMIC_RESERVE_PAGES.min(min / 4)
}

/// In-flight reserve claims per zone, and per (node, zone) for strict-node
/// allocations. The gate used to be check-then-allocate: every CPU could
/// pass `free > min` concurrently and collectively drain far below `min`
/// (or below the atomic headroom) before any of them allocated. A claim
/// atomically reserves `pages` of headroom above the caller's floor for
/// the duration of the allocation attempt; it is released when the attempt
/// ends, by which time a success has already lowered the free count, so
/// the accounting is conservative in the overlap and exact at rest.
static RESERVE_CLAIMS: [AtomicUsize; buddy::NUM_ZONES] =
    [const { AtomicUsize::new(0) }; buddy::NUM_ZONES];
static RESERVE_CLAIMS_NODE: [[AtomicUsize; buddy::NUM_ZONES]; MAX_NUMA_NODES] =
    [const { [const { AtomicUsize::new(0) }; buddy::NUM_ZONES] }; MAX_NUMA_NODES];

/// RAII reserve claim; inert when `pages` is 0 (atomic/memalloc/unset
/// watermarks). Held across the allocation attempt it gates.
struct ReserveClaim {
    counter: Option<&'static AtomicUsize>,
    pages: usize,
}

impl ReserveClaim {
    const INERT: Self = Self {
        counter: None,
        pages: 0,
    };
}

impl Drop for ReserveClaim {
    fn drop(&mut self) {
        if let Some(counter) = self.counter {
            counter.fetch_sub(self.pages, Ordering::AcqRel);
        }
    }
}

/// Atomically claim `pages` of headroom: succeeds iff
/// `free >= floor + already_claimed + pages`, checked and claimed in one
/// CAS loop so concurrent claimants cannot overshoot the floor together.
/// `free` is re-read each retry; a stale-high read can only over-claim by
/// what concurrent successes took in the same window, which their own
/// claims already accounted for.
fn try_reserve_claim_on(
    counter: &'static AtomicUsize,
    free: impl Fn() -> u64,
    pages: usize,
    floor: u64,
) -> Option<ReserveClaim> {
    if pages == 0 || floor == 0 {
        return Some(ReserveClaim::INERT);
    }
    let mut claimed = counter.load(Ordering::Acquire);
    loop {
        if free() < floor + claimed as u64 + pages as u64 {
            return None;
        }
        match counter.compare_exchange_weak(
            claimed,
            claimed + pages,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ReserveClaim {
                    counter: Some(counter),
                    pages,
                })
            }
            Err(now) => claimed = now,
        }
    }
}

/// Claim `pages` in `zone` above `floor`, falling back to the Dma32
/// stand-in leg (above `min(Dma32)` plus the lowmem reserve) when the
/// requested zone is Normal and that leg is open — the same zonelist the
/// allocation itself will walk.
fn claim_zone_headroom(zone: buddy::Zone, pages: usize, floor: u64) -> Option<ReserveClaim> {
    if let Some(claim) = try_reserve_claim_on(
        &RESERVE_CLAIMS[zone.index()],
        || zone_free(zone) as u64,
        pages,
        floor,
    ) {
        return Some(claim);
    }
    if zone == buddy::Zone::Normal {
        let order = pages.trailing_zeros() as u8;
        if pages.is_power_of_two() && crate::reclaim::dma32_can_stand_in(order) {
            let dma_floor = crate::reclaim::watermark_min_zone(buddy::Zone::Dma32)
                + crate::reclaim::lowmem_reserve_pages();
            return try_reserve_claim_on(
                &RESERVE_CLAIMS[buddy::Zone::Dma32.index()],
                || zone_free(buddy::Zone::Dma32) as u64,
                pages,
                dma_floor,
            );
        }
    }
    None
}

/// Central reserve gate for a `pages`-page allocation. Returns the claim
/// to hold across the attempt, or `ReservePressure`/`Exhausted` (and wakes
/// the reclaimer) when granting it would breach the caller's floor:
/// user/kernel-above-min allocations leave `min` intact, non-atomic kernel
/// allocations leave the atomic headroom, atomic and memalloc-scope
/// allocations may draw to zero. Enforced once, here, so every allocation
/// entry inherits the same policy.
#[inline]
fn reserve_permits(
    ctx: AllocContext,
    node: usize,
    pages: usize,
) -> Result<ReserveClaim, FrameAllocError> {
    reserve_permits_zoned(ctx, node, default_zone(), pages, true)
}

/// `claim` for a caller that leaves the reserve below `min` alone. A task with a real-time
/// or a deadline policy may have half of that (`ALLOC_MIN_RESERVE` in
/// `alloc_flags_slowpath`).
#[inline]
fn claim_above_min(min: u64, claim: impl Fn(u64) -> Option<ReserveClaim>) -> Option<ReserveClaim> {
    claim(min).or_else(|| {
        if crate::slowpath::is_realtime() {
            claim(min - min / 2)
        } else {
            None
        }
    })
}

/// Zone-aware central reserve gate. The watermarks consulted are the
/// REQUESTED zone's. The request draws from the zone the early-phys ceiling
/// maps it to: while the ceiling is in force a Normal request is served
/// from Dma32, the only mapped RAM, so the Dma32 watermarks are the ones
/// that apply.
///
/// `any_zone` is for a caller that then takes the pages from whichever zone is
/// above its mark ([`alloc_order0_by_zone`]). One that takes them from `zone`
/// alone passes `false`: what Dma32 has to spare says nothing about `zone`
/// (Linux `get_page_from_freelist` asks for each zone's own mark). It is
/// refused with `Exhausted` and may ask for another zone.
fn reserve_permits_zoned(
    ctx: AllocContext,
    node: usize,
    zone: buddy::Zone,
    pages: usize,
    any_zone: bool,
) -> Result<ReserveClaim, FrameAllocError> {
    let node = node.min(MAX_NUMA_NODES - 1);
    let zone = effective_zone(zone);
    let flags = crate::context::alloc_flags();
    if flags.contains(crate::context::AllocFlags::MEMALLOC) {
        // Reclaim itself: draw the reserve to zero, never wake or request.
        return Ok(ReserveClaim::INERT);
    }
    // Start background balancing at the low watermark rather than waiting
    // to collide with the protected minimum. `wake_kswapd` only pends a
    // bit when a lock may be held, so this is safe under allocator locks.
    let low = crate::reclaim::under_low_watermark_node_zone(node, zone);
    if low {
        crate::reclaim::wake_kswapd_at_low_mark(node, zone);
    }
    if flags.contains(crate::context::AllocFlags::ATOMIC) {
        return Ok(ReserveClaim::INERT);
    }
    let claim = |floor| {
        if any_zone {
            claim_zone_headroom(zone, pages, floor)
        } else {
            try_reserve_claim_on(
                &RESERVE_CLAIMS[zone.index()],
                || zone_free(zone) as u64,
                pages,
                floor,
            )
        }
    };
    let claim = if ctx.may_use_reserve() {
        claim(atomic_reserve_floor(zone))
    } else {
        claim_above_min(crate::reclaim::watermark_min_zone(zone), claim)
    };
    if let Some(claim) = claim {
        return Ok(claim);
    }
    // The claim failed: this allocation would breach its floor. Ask for
    // the memory back now — OOM-authorized only for a sleepable kernel
    // allocation living on its reserve (Linux goes to the OOM killer at
    // this mark; it looks again before it kills), a waiter ticket for a
    // user allocation, a plain request otherwise.
    if ctx.may_use_reserve() {
        note_block_failure(pages.trailing_zeros() as u8, BLOCK_FAIL_RESERVE);
        if flags.may_reclaim() && crate::reclaim::zone_is_short(zone) {
            crate::reclaim::request_reclaim_with_oom_in(reclaim_node(node), zone, pages);
        } else {
            crate::reclaim::request_reclaim_in(reclaim_node(node), zone, pages);
        }
        return Err(FrameAllocError::Exhausted);
    }
    if !any_zone {
        crate::reclaim::request_reclaim_in(reclaim_node(node), zone, pages);
        return Err(FrameAllocError::Exhausted);
    }
    Err(pressure_ticket(node, ctx))
}

/// [`reserve_permits_zoned`]. Memory of the kernel that it refuses, whose user can do
/// without, has its caller take clean cache back in place first, if that may.
fn reserve_or_reclaim(
    ctx: AllocContext,
    node: usize,
    zone: buddy::Zone,
    pages: usize,
    any_zone: bool,
) -> Result<ReserveClaim, FrameAllocError> {
    use crate::direct_reclaim::InPlaceFor;

    let claim = reserve_permits_zoned(ctx, node, zone, pages, any_zone);
    if claim.is_err()
        && ctx == AllocContext::KernelAboveMin
        && crate::direct_reclaim::reclaim_in_place(node, InPlaceFor::Pages) != 0
    {
        return reserve_permits_zoned(ctx, node, zone, pages, any_zone);
    }
    claim
}

/// Strict-node variant of the gate: the claim is against the node's own
/// share of the floor and its own free pages, so a strict allocation
/// cannot drain its node below the share while other nodes look healthy.
fn reserve_permits_strict(ctx: AllocContext, node: usize) -> Result<ReserveClaim, FrameAllocError> {
    let node = node.min(MAX_NUMA_NODES - 1);
    let zone = strict_zone(node);
    let flags = crate::context::alloc_flags();
    if flags.contains(crate::context::AllocFlags::MEMALLOC)
        || flags.contains(crate::context::AllocFlags::ATOMIC)
    {
        return Ok(ReserveClaim::INERT);
    }
    if crate::reclaim::under_low_watermark_node(node) {
        crate::reclaim::wake_kswapd_at_low_mark(node, zone);
    }
    let min = crate::reclaim::watermark_min_node_zone(node, zone);
    let claim = |floor| {
        try_reserve_claim_on(
            &RESERVE_CLAIMS_NODE[node][zone.index()],
            || node_zone_free(node, zone) as u64,
            1,
            floor,
        )
    };
    let claim = if ctx.may_use_reserve() {
        claim(atomic_reserve_floor(zone).min(min / 4))
    } else {
        claim_above_min(min, claim)
    };
    claim.ok_or_else(|| {
        crate::reclaim::request_reclaim(node, 1);
        FrameAllocError::Exhausted
    })
}

/// The error of an allocation for a program that found no memory. The ticket in
/// it is for a cycle of reclaim, which ends in the OOM killer if it frees
/// nothing and the caller waits for it. Not so for a task that waits in a scope of a
/// filesystem or of I/O, for which nobody is killed (`__GFP_FS` in `out_of_memory`). A
/// [`AllocContext::KernelAboveMin`] page is refused there, and waited for outside.
#[cold]
fn pressure_ticket(node: usize, ctx: AllocContext) -> FrameAllocError {
    let may_kill = ctx != AllocContext::KernelWaits || crate::context::alloc_flags().may_enter_fs();
    let node = reclaim_node(node);
    // A page of any node will do, and the kswapd of a node reclaims there alone
    // (Linux `wake_all_kswapds`, and `shrink_zones` along the zonelist).
    let mut others = online_node_mask() & !(1 << node);
    while others != 0 {
        crate::reclaim::request_reclaim(others.trailing_zeros() as usize, 1);
        others &= others - 1;
    }
    crate::reclaim::request_reclaim_ticket(node, 1, may_kill)
        .map_or(FrameAllocError::Exhausted, FrameAllocError::ReservePressure)
}

/// Allocate one CPU-local frame for a userspace mapping, honouring the `min`
/// watermark reserve. Mirrors [`alloc_frame`] but with `User` context.
pub fn alloc_user_frame() -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    alloc_frame_on_inner_ctx(current_cpu_node(), AllocContext::User)
}

/// Allocate one CPU-local `Movable` frame for a copy-on-write break; see
/// [`AllocContext::UserReserve`]. A cgroup's limit does not refuse it, the `min`
/// watermark does: the write waits for reclaim then, and is never a SIGSEGV.
pub fn alloc_user_frame_urgent() -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    alloc_frame_on_inner_ctx(current_cpu_node(), AllocContext::UserReserve)
}

/// Reserve-respecting `User`-context variant of [`alloc_frame_on`].
pub fn alloc_frame_on_ctx(node: usize, ctx: AllocContext) -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    alloc_frame_on_inner_ctx(node, ctx)
}

/// Reserve-respecting variant of [`alloc_frame_anywhere`].
pub fn alloc_frame_anywhere_ctx(ctx: AllocContext) -> Result<PhysFrame, FrameAllocError> {
    let node = current_cpu_node();
    make_room_first(node, default_zone(), 1, ctx);
    let _claim = reserve_permits(ctx, node, 1)?;
    let charge = charge_user_alloc(ctx, node, PAGE_SIZE)?;
    let r = with_installed(|a| a.alloc_frame_anywhere());
    commit_user_charge(charge, &r, PAGE_SIZE);
    r
}

/// `User`-context strict per-node allocation of a page-migration destination.
///
/// Not charged to any memory cgroup: the page being migrated already is, and
/// the caller moves that charge to the new frame with
/// [`transfer_frame_memcg`] (Linux `mem_cgroup_migrate`). Charging the
/// destination to whoever runs the migration — compaction, NUMA balancing,
/// `move_pages` — would bill a cgroup for a page it does not own.
pub fn alloc_user_frame_on_strict(node: usize) -> Result<PhysFrame, FrameAllocError> {
    alloc_frame_on_strict_inner(node, node, AllocContext::User, false)
}

/// Bytes of user memory (anonymous and file pages) charged to memory cgroups
/// right now; 0 without the `cgroup` feature.
pub fn user_charged_bytes() -> u64 {
    #[cfg(feature = "cgroup")]
    {
        crate::cgroup_charge::user_charged_bytes()
    }
    #[cfg(not(feature = "cgroup"))]
    {
        0
    }
}

/// Move what is known of a migrating page from `old` to `new`: what it holds, and
/// the memory cgroup it is charged to. Call once the destination exists; the old
/// frame's final free then uncharges nothing, and the new frame's uncharges the
/// original cgroup.
pub fn transfer_frame_memcg(old: PhysAddr, new: PhysAddr) {
    count_event(VmEvent::PgmigrateSuccess, 1);
    let word = if crate::ksm::is_merged(old) {
        crate::ksm_pages::migrate(old, new)
    } else {
        cow::transfer_frame_memcg(old, new)
    };
    let Some((id, kind)) = crate::vmstat::split_frame_word(word) else {
        return;
    };
    count_staying(old, word, -1);
    count_staying(new, word, 1);
    // Migration moves one base page, and its counts with it.
    let (from, to) = (phys_to_node(old.raw()), phys_to_node(new.raw()));
    crate::vmstat::count_kind(from, old, kind, -1);
    crate::vmstat::count_kind(to, new, kind, 1);
    #[cfg(feature = "cgroup")]
    if from != to {
        crate::cgroup_charge::page_stat(id, from, kind, -(PAGE_SIZE as i64));
        crate::cgroup_charge::page_stat(id, to, kind, PAGE_SIZE as i64);
    }
    #[cfg(not(feature = "cgroup"))]
    let _ = id;
    crate::rmap::count_mapped(new);
}

/// A memory-cgroup charge taken for an allocation that has not happened yet: the
/// charged cgroup, 0 for none, or `None` when the memory is not a program's.
#[derive(Copy, Clone)]
struct UserCharge(Option<u32>);

impl UserCharge {
    /// Whether an allocation for `ctx` is memory of a program.
    fn is_for(ctx: AllocContext) -> bool {
        matches!(ctx, AllocContext::User | AllocContext::UserReserve)
    }
}

/// Charge a user allocation of `bytes` to the current task's memory cgroup
/// before it is made (Linux charges at fault time, `mem_cgroup_charge`).
/// A kernel allocation charges nothing here, as one without `__GFP_ACCOUNT` on
/// Linux: no cgroup can refuse one, the heap's included. Who asks for a stack
/// or a page table of a task has it charged afterwards ([`crate::kmem`]).
///
/// A refused user charge asks kswapd to reclaim from the cgroup that hit its
/// `memory.max` ([`crate::memcg`]), which ends in an OOM kill inside that
/// cgroup when nothing can be reclaimed, and returns `ReservePressure`, so a
/// faulting task waits for that and retries instead of taking SIGSEGV. A copy-on-write break (`UserReserve`)
/// is force-charged past the limit, as Linux does for allocations that must
/// not fail.
#[cfg(feature = "cgroup")]
fn charge_user_alloc(
    ctx: AllocContext,
    node: usize,
    bytes: u64,
) -> Result<UserCharge, FrameAllocError> {
    if !UserCharge::is_for(ctx) {
        return Ok(UserCharge(None));
    }
    let force = ctx == AllocContext::UserReserve;
    match crate::cgroup_charge::charge_current(bytes, force) {
        Ok((id, _)) => Ok(UserCharge(Some(id))),
        Err((id, pid)) => Err(memcg_limit_hit(node, id, pid, bytes)),
    }
}

/// `memory.max` of cgroup `id` refused `bytes` to `pid`: have memory reclaimed
/// there. The error to return carries the ticket of that.
#[cfg(feature = "cgroup")]
fn memcg_limit_hit(node: usize, id: u32, pid: u64, bytes: u64) -> FrameAllocError {
    crate::memcg::request_limit_reclaim(node, id, pid, bytes.div_ceil(PAGE_SIZE))
        .map_or(FrameAllocError::Exhausted, FrameAllocError::ReservePressure)
}

/// Allocate a page for contents read back from swap. It is charged to memory
/// cgroup `id`, which it was charged to when it was swapped out (Linux
/// `mem_cgroup_swapin_charge_folio`), and to the current task's only when `id`
/// is 0 or offline.
///
/// `ahead` is the page's distance from the one that is needed. A page that is
/// only read ahead does not have its cgroup reclaimed when that is at its
/// `memory.max`.
pub(crate) fn alloc_swapped_in(id: u32, ahead: usize) -> Result<PhysFrame, FrameAllocError> {
    let needed = ahead == 0;
    let node = current_cpu_node();
    #[cfg(feature = "cgroup")]
    let charge = {
        let pid = crate::cgroup_charge::current_charge_pid().unwrap_or(0);
        let charged = match crate::cgroup_charge::charge_memcg(id, PAGE_SIZE) {
            Ok(0) => crate::cgroup_charge::charge_current(PAGE_SIZE, false),
            Ok(id) => Ok((id, pid)),
            Err(id) => Err((id, pid)),
        };
        match charged {
            Ok((id, _)) => UserCharge(Some(id)),
            Err((id, pid)) if needed => return Err(memcg_limit_hit(node, id, pid, PAGE_SIZE)),
            Err(_) => return Err(FrameAllocError::Exhausted),
        }
    };
    #[cfg(not(feature = "cgroup"))]
    let charge = {
        let _ = (id, needed);
        UserCharge(Some(0))
    };
    let frame = crate::mempolicy::alloc_frame_policied_uncharged(node, ahead as u64);
    commit_user_charge(charge, &frame, PAGE_SIZE);
    frame
}

#[cfg(not(feature = "cgroup"))]
#[inline]
fn charge_user_alloc(
    ctx: AllocContext,
    _node: usize,
    _bytes: u64,
) -> Result<UserCharge, FrameAllocError> {
    Ok(UserCharge(UserCharge::is_for(ctx).then_some(0)))
}

/// Finish a charge taken by [`charge_user_alloc`]: record it on the block's
/// head frame when the allocation succeeded, refund it when it failed.
#[inline]
fn commit_user_charge(charge: UserCharge, result: &Result<PhysFrame, FrameAllocError>, bytes: u64) {
    let Some(id) = charge.0 else {
        return;
    };
    match result {
        Ok(frame) => record_user_block(frame.start_address(), id, PageKind::Anon, bytes),
        #[cfg(feature = "cgroup")]
        Err(_) => crate::cgroup_charge::uncharge_memcg(id, bytes),
        #[cfg(not(feature = "cgroup"))]
        Err(_) => {}
    }
}

/// Charge a `1 << order` block the caller has just allocated with kernel
/// context to the current task's memory cgroup, as user memory: a page-cache
/// folio a task reads or faults in, a shmem/tmpfs page (Linux
/// `mem_cgroup_charge` on the new folio). On `Err` nothing was charged and
/// the caller must free the block and fail its operation (ENOMEM); a refusal
/// also queues an OOM kill inside the cgroup at its limit. The block's final
/// free (`free_frame` / `free_pages`) uncharges the same cgroup. A task with
/// no memory cgroup, and kernel threads, charge nothing.
///
/// A cgroup at its limit first gives up clean page cache of its own, if it has
/// any; that needs no waiting.
pub fn charge_frame_to_current(frame: PhysFrame, order: u8) -> Result<(), FrameAllocError> {
    charge_frame_to_current_as(frame, order, false)
}

/// [`charge_frame_to_current`] for a tmpfs or shared-anonymous page, which
/// `memory.stat` counts under both `file` and `shmem` (Linux `NR_SHMEM`).
pub fn charge_shmem_frame_to_current(frame: PhysFrame, order: u8) -> Result<(), FrameAllocError> {
    charge_frame_to_current_as(frame, order, true)
}

/// [`charge_shmem_frame_to_current`] for a graphics buffer; see [`count_as_shmem`].
pub fn charge_graphics_frame_to_current(
    frame: PhysFrame,
    order: u8,
) -> Result<(), FrameAllocError> {
    charge_shmem_frame_to_current(frame, order)?;
    mark_graphics(frame.start_address());
    count_event(VmEvent::UnevictablePgculled, 1 << order);
    Ok(())
}

/// Allocate the page of a tmpfs file or a memfd. It is user memory: it leaves
/// the kernel the `min` reserve, and the current task's memory cgroup is charged
/// for it, as shmem. The caller zeroes it. A refusal has asked for reclaim, which
/// [`crate::reclaim::wait_to_retry`] waits for. `position` is the page's place
/// in an interleave cycle, the inode number plus the page index, and `file`
/// the policy the file has for it (Linux `shmem_get_pgoff_policy`).
///
/// The page never goes to swap (`mapping_set_unevictable`). [`crate::shmem`] makes those
/// that do.
pub fn alloc_shmem_frame(
    file: Option<crate::RangePolicy>,
    position: u64,
) -> Result<PhysFrame, FrameAllocError> {
    let frame = alloc_charged_shmem_frame(file, position)?;
    count_event(VmEvent::UnevictablePgculled, 1);
    Ok(frame)
}

/// The part of [`alloc_shmem_frame`] before anything is said of swap.
pub(crate) fn alloc_charged_shmem_frame(
    file: Option<crate::RangePolicy>,
    position: u64,
) -> Result<PhysFrame, FrameAllocError> {
    let frame = crate::mempolicy::alloc_shmem_frame(file, position)?;
    if let Err(error) = charge_shmem_frame_to_current(frame, 0) {
        free_frame(frame);
        return Err(error);
    }
    Ok(frame)
}

/// [`alloc_frame`] for memory whose amount a program decides; see
/// [`AllocContext::KernelAboveMin`]. A task that may sleep waits for it like for any page
/// of the kernel, unless it is in a scope of a filesystem or of I/O: nobody waits for
/// memory that can be refused.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn alloc_frame_above_min() -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    crate::slowpath::might_reclaim();
    let node = current_cpu_node();
    let first = alloc_frame_on_inner_ctx(node, AllocContext::KernelAboveMin);
    if first.is_ok() || !crate::context::alloc_flags().may_enter_fs() {
        return first;
    }
    let Some(waiter) = crate::slowpath::waiter() else {
        return first;
    };
    let wanted = crate::slowpath::Wanted {
        node: reclaim_node(node),
        order: 0,
        low: false,
    };
    crate::slowpath::alloc(waiter, wanted, &mut |_| {
        alloc_frame_on_inner_ctx(node, AllocContext::KernelAboveMin)
    })
}

/// `1 << order` contiguous pages like [`alloc_frame_above_min`]. A refused block
/// of more than one page has only asked for reclaim: take a smaller one.
pub fn alloc_pages_above_min(order: u8) -> Result<PhysFrame, FrameAllocError> {
    if order == 0 {
        return alloc_frame_above_min();
    }
    alloc_pages_on_ctx(current_cpu_node(), order, AllocContext::KernelAboveMin)
}

fn charge_frame_to_current_as(
    frame: PhysFrame,
    order: u8,
    shmem: bool,
) -> Result<(), FrameAllocError> {
    let bytes = PAGE_SIZE << order;
    let kind = if shmem {
        PageKind::Shmem
    } else {
        PageKind::File
    };
    #[cfg(feature = "cgroup")]
    let id = {
        let mut charged = crate::cgroup_charge::charge_current(bytes, false);
        // Not for tmpfs, whose callers hold the file's lock: a fault there waits
        // for reclaim instead.
        if let (Err((id, _)), PageKind::File) = (charged, kind) {
            if crate::memcg::reclaim_file_at_limit(id, 1 << order) != 0 {
                charged = crate::cgroup_charge::charge_current(bytes, false);
            }
        }
        match charged {
            Ok((id, _)) => id,
            Err((id, pid)) => return Err(memcg_limit_hit(current_cpu_node(), id, pid, bytes)),
        }
    };
    #[cfg(not(feature = "cgroup"))]
    let id = 0;
    record_user_block(frame.start_address(), id, kind, bytes);
    Ok(())
}

/// The `1 << order` block at `frame` holds `kind` until it is freed, and no memory
/// cgroup is charged for it.
pub(crate) fn count_uncharged(frame: PhysFrame, order: u8, kind: PageKind) {
    record_user_block(frame.start_address(), 0, kind, PAGE_SIZE << order);
}

/// [`count_uncharged`] for a graphics buffer, whose pages are those of a file in
/// tmpfs on Linux (`drm_gem_get_pages`).
pub fn count_as_shmem(frame: PhysFrame, order: u8) {
    count_uncharged(frame, order, PageKind::Shmem);
    mark_graphics(frame.start_address());
    count_event(VmEvent::UnevictablePgculled, 1 << order);
}

/// The page of shared memory at `head` is one of a graphics buffer. It never went to swap
/// ([`crate::vmstat::SHMEM_STAYS`]), so it stays on its list.
fn mark_graphics(head: PhysAddr) {
    cow::change_frame_word(head, |word| {
        (word != 0).then_some(crate::vmstat::of_graphics(word))
    });
}

/// `pages` pages at `phys` with the word `word` begin or cease to be there. Counts them if
/// they are of shared memory that stays out of swap.
fn count_staying(phys: PhysAddr, word: u32, pages: i64) {
    use crate::vmstat::{split_frame_word, NodeItem, SHMEM_STAYS};
    let Some((id, PageKind::Shmem)) = split_frame_word(word) else {
        return;
    };
    if word & SHMEM_STAYS != 0 {
        let node = phys_to_node(phys.raw());
        crate::vmstat::mod_node_of(phys, NodeItem::ShmemStays, pages);
        crate::memcg::count_file_use_of(id, node, crate::memcg::FileUse::ShmemStays, pages);
    }
}

/// Whether the page of shared memory at `phys` stays out of swap, from now on. One that
/// does is not active either. A page that no file has keeps what it was.
pub(crate) fn set_shmem_stays(phys: PhysAddr, stays: bool) {
    use crate::vmstat::{ACTIVE, SHMEM_STAYS};
    fn stay(word: u32) -> Option<u32> {
        (word & SHMEM_STAYS == 0).then_some((word | SHMEM_STAYS) & !ACTIVE)
    }
    fn go(word: u32) -> Option<u32> {
        (word & SHMEM_STAYS != 0).then_some(word & !SHMEM_STAYS)
    }
    if kind_is_shmem(phys) {
        if let Some((before, after)) = crate::lru::change_word(phys, if stays { stay } else { go })
        {
            count_staying(phys, before, -1);
            count_staying(phys, after, 1);
        }
    }
}

fn kind_is_shmem(phys: PhysAddr) -> bool {
    crate::vmstat::kind_of(phys) == Some(PageKind::Shmem)
}

/// The page at `phys`, which was read back from swap, is one of shared memory from now on,
/// and may go to swap again (`shmem_update_stats`). Nobody else has it.
pub(crate) fn turn_into_shmem(phys: PhysAddr) {
    use crate::vmstat::{frame_word, split_frame_word};
    fn turn(word: u32) -> Option<u32> {
        let (_, kind) = split_frame_word(word)?;
        let to = frame_word(0, PageKind::Shmem);
        let kept = !(frame_word(0, PageKind::Anon) | crate::vmstat::LAZYFREE);
        (kind == PageKind::Anon).then_some((word & kept) | to)
    }
    let Some((before, _)) = crate::lru::change_word(phys, turn) else {
        return;
    };
    let node = phys_to_node(phys.raw());
    for (kind, pages) in [(PageKind::Anon, -1), (PageKind::Shmem, 1)] {
        crate::vmstat::count_kind(node, phys, kind, pages);
        #[cfg(feature = "cgroup")]
        if let Some((id, _)) = split_frame_word(before) {
            crate::cgroup_charge::page_stat(id, node, kind, pages * PAGE_SIZE as i64);
        }
    }
    #[cfg(not(feature = "cgroup"))]
    let _ = before;
}

/// The folio of `pages` pages at `head` is new and gets `word`. It is on its way to the list
/// that this names from then on ([`crate::lru`]).
#[inline]
fn set_new_word(head: PhysAddr, word: u32, pages: u64, key: crate::lru::FileKey) {
    crate::lru::prepare(head, pages, key);
    cow::set_frame_memcg(head, (word & !crate::vmstat::LRU) | crate::vmstat::PENDING);
    crate::lru::add(head, pages);
}

/// Record on `head` that its `bytes` block holds `kind` and is charged to memory
/// cgroup `id` (0 for none), and count it on the block's node.
fn record_user_block(head: PhysAddr, id: u32, kind: PageKind, bytes: u64) {
    let mut word = crate::vmstat::frame_word(id, kind);
    if kind == PageKind::Shmem {
        // Until its file says otherwise.
        word |= crate::vmstat::SHMEM_STAYS;
        count_staying(head, word, (bytes / PAGE_SIZE) as i64);
    }
    set_new_word(head, word, bytes / PAGE_SIZE, [0; 3]);
    let node = phys_to_node(head.raw());
    crate::vmstat::count_kind(node, head, kind, (bytes / PAGE_SIZE) as i64);
    #[cfg(feature = "cgroup")]
    crate::cgroup_charge::page_stat(id, node, kind, bytes as i64);
}

/// The `bytes` block at `head` is being freed: take it off its list, count it no more, and
/// return the memory-cgroup charge recorded on it. Allocation-free.
#[inline]
fn uncharge_freed_block(head: PhysAddr, bytes: u64) {
    let word = cow::take_frame_memcg(head);
    crate::lru::remove_all([(head, word)]);
    uncharge_freed_word(head, word, bytes);
}

/// The part of [`uncharge_freed_block`] once the block is on no list. `word` was its word.
#[inline]
fn uncharge_freed_word(head: PhysAddr, word: u32, bytes: u64) {
    let Some((id, kind)) = crate::vmstat::split_frame_word(word) else {
        if word != 0 {
            crate::kmem::uncharge_frame(head, word, bytes / PAGE_SIZE);
        }
        return;
    };
    count_staying(head, word, -((bytes / PAGE_SIZE) as i64));
    let node = phys_to_node(head.raw());
    crate::vmstat::count_kind(node, head, kind, -((bytes / PAGE_SIZE) as i64));
    #[cfg(feature = "cgroup")]
    if id != 0 {
        crate::cgroup_charge::page_stat(id, node, kind, -(bytes as i64));
        crate::cgroup_charge::uncharge_memcg(id, bytes);
    }
    #[cfg(not(feature = "cgroup"))]
    let _ = id;
}

/// Phys-address ceiling for early boot. While set, alloc_frame*
/// returns only frames whose physical address is strictly below
/// this value. Reason: pre-MMU-init code (per-domain PML4 setup,
/// init_mmu's own page tables, anything that writes through
/// `phys.kernel_mut_ptr::<T>()`) only works when phys is in the
/// boot.S identity map (currently 0..4 GiB). On systems with
/// the q35 PCI-hole RAM split (real Zen2 laptops with 16 GiB,
/// QEMU q35 with -m ≥ 4G) usable RAM straddles 4 GiB; an
/// unconstrained allocator would hand out high frames and
/// trigger a #PF on first access.
///
/// Default 4 GiB. Cleared (set to 0 = unlimited) by
/// `release_early_ceiling()` once a kernel direct map covers
/// all RAM — typically after MMU init + a high-mem ioremap pass.
pub(crate) static EARLY_PHYS_CEILING: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(4u64 << 30);

/// Upper bound a physical address handed out by the frame allocator must stay
/// under, for the CURRENT stage of boot.
///
/// [`EARLY_PHYS_CEILING`] while it is in force, and the top of boot-donated RAM
/// once [`release_early_ceiling`] has lifted it. Both answer the same question —
/// "is this address one the kernel can actually reach?" — and which one applies
/// changes when the direct map comes up.
///
/// Exists because several tests hardcoded `4 GiB`, which was only ever the
/// ceiling's DEFAULT value. Once the direct map covers all RAM the ceiling is
/// deliberately cleared and frames above 4 GiB are both legal and reachable, so
/// those tests failed on any host with more than 4 GiB of RAM while the code was
/// behaving correctly. A count-derived bound (`total_frames * PAGE_SIZE`) is not
/// a substitute: RAM is not contiguous from 0, so a frame legitimately above
/// that size still sits in usable RAM.
pub fn phys_alloc_ceiling() -> u64 {
    let early = EARLY_PHYS_CEILING.load(core::sync::atomic::Ordering::Acquire);
    if early != 0 {
        return early;
    }
    managed_phys_end()
}

/// End of the physical window the kernel can actually reach through
/// [`PhysAddr::kernel_ptr`], for the CURRENT stage of boot — the bound the
/// SEC-F2 ACPI table-window check (`acpi::check_table_window`) validates
/// firmware table pointers against.
///
/// This is deliberately NOT [`phys_alloc_ceiling`]. That is the top of
/// boot-donated *Usable* RAM, which the frame allocator may hand out — but
/// firmware tables live in ACPI-reclaimable RAM above it, and the high-half
/// direct map covers them anyway: on x86_64 `init_mmu` fills every chunk's
/// PDPT with all 512 x 1-GiB entries, so the map spans `[0, dmap_chunks *
/// 512 GiB)` regardless of installed RAM. Bounding the check by the
/// allocator ceiling therefore rejects every table deterministically (all
/// of SRAT/MADT/MCFG/FADT/... skipped with `OutOfMappedWindow`, 0 PCIe
/// devices bound — main b59be050, CI run 42309866130); the direct-map
/// extent is the correct bound.
///
/// Stages, x86_64: direct-map extent once `init_mmu` publishes it, else
/// [`EARLY_PHYS_CEILING`] (4 GiB — the pre-`init_mmu` identity map covers
/// `[0, 4 GiB)`). Other arches: [`phys_alloc_ceiling`] unchanged — there is
/// no ACPI production consumer there (aarch64 uses DT for PCIe) and the
/// TTBR1 window covers all managed RAM (`init_from_map` drops RAM above it).
///
/// Fail-closed: 0 (nothing published yet — direct map not live and the
/// early ceiling already released) rejects every table.
pub fn mapped_window_end() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let end = crate::addr::direct_map_phys_end();
        if end != 0 {
            return end;
        }
        EARLY_PHYS_CEILING.load(core::sync::atomic::Ordering::Acquire)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        phys_alloc_ceiling()
    }
}

/// Allow the allocator to return frames at any physical address.
/// Call once a kernel direct map covers all installed RAM.
pub fn release_early_ceiling() {
    EARLY_PHYS_CEILING.store(0, core::sync::atomic::Ordering::Release);
}

/// Pop a frame from `zone` whose phys address is below the early
/// ceiling. Returns None if no qualifying block is available at
/// order 0. Uses the buddy zone's `alloc_below` which honors the
/// ceiling at the frame-number level.
fn alloc_below_ceiling(zone: &mut BuddyZone) -> Option<PhysFrame> {
    let ceil_frame = buddy::early_ceiling_frame();
    let frame_no = if ceil_frame == u64::MAX {
        zone.alloc(0)?
    } else {
        zone.alloc_below(0, ceil_frame)?
    };
    Some(buddy::frame_from_no(frame_no))
}

#[inline]
fn frame_cache_bypassed(node: usize) -> bool {
    FRAME_CACHE_DRAIN[node].bypassed() || FRAME_CACHE_HOTPLUG_BYPASS[node].load(Ordering::Acquire)
}

/// Take one order-0 frame straight from (`node`, `zone`)'s zone: the path
/// while the caches are unpublished or bypassed for the node.
fn alloc_order0_from_zone(node: usize, zone: buddy::Zone) -> Option<PhysFrame> {
    let frame = alloc_below_ceiling(&mut lock_zone(node, zone))?;
    account_allocated_frames(node, 1);
    Some(frame)
}

/// `node` is below its share of the high watermark (Linux `ZONE_BELOW_HIGH`):
/// its caches stop growing and start handing their ceiling back.
#[inline]
fn node_below_high(node: usize) -> bool {
    crate::reclaim::reclaim_goal_node(node) != 0
}

/// `node` is below its share of the low watermark, where its reclaimer runs
/// (the condition Linux tracks as `ZONE_RECLAIM_ACTIVE`): its caches keep
/// only a few batches.
#[inline]
fn node_reclaiming(node: usize) -> bool {
    crate::reclaim::under_low_watermark_node(node)
}

/// Frames to take from the zone to refill an empty cache, the one the caller
/// is waiting for included (Linux `nr_pcp_alloc`). Each consecutive refill
/// doubles the batch, up to `batch << CACHE_BATCH_SCALE_MAX` and never past
/// what fits under `high`; `high` itself grows by the batch, since a larger
/// cache would have saved this trip to the zone — unless the node is short.
fn cache_refill_count(local: &mut NodeFrameCache, tuning: CacheTuning, node: usize) -> usize {
    local.high = local.high.clamp(tuning.high_min, tuning.high_max);
    // The node's sizing may have shrunk since the last free computed its
    // trigger (a CPU count learned later in boot, memory taken offline).
    local.trim_at = local.trim_at.min(local.high);
    if local.high < tuning.batch {
        return 1;
    }
    let batch = tuning.batch << local.alloc_factor;
    if tuning.high_min != tuning.high_max && !node_below_high(node) {
        local.high = (local.high + batch).min(tuning.high_max);
    }
    let room = local
        .high
        .saturating_sub(local.count)
        .saturating_sub(tuning.batch)
        .max(tuning.batch);
    if batch <= room && u32::from(local.alloc_factor) < CACHE_BATCH_SCALE_MAX {
        local.alloc_factor += 1;
    }
    batch.min(room)
}

/// Order-0 allocator front-end. Once the frame-state index is live, each CPU
/// keeps a list of free frames per (node, zone) and refills it with a whole
/// batch under one zone-lock acquisition. The per-CPU lock also masks local
/// IRQs, preventing same-CPU re-entry from duplicating a frame. The cache
/// list is zone-split, so a refill draws only from `zone`'s buddy lists.
///
/// Whether the request may have the pages below `min` is decided before, by
/// [`reserve_permits`]; the frames that a refill puts in the cache go on
/// counting as free there.
fn alloc_order0_on(node: usize, zone: buddy::Zone) -> Option<PhysFrame> {
    let node = node.min(MAX_NUMA_NODES - 1);
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) || frame_cache_bypassed(node) {
        return alloc_order0_from_zone(node, zone);
    }

    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let mut cache = FRAME_CACHES[cpu].0.lock();
    // A drain may have begun between the optimistic check and taking this
    // CPU's lock. Bypass under that transition so the drainer cannot miss a
    // newly cached frame.
    if frame_cache_bypassed(node) {
        drop(cache);
        return alloc_order0_from_zone(node, zone);
    }
    let local = &mut cache.nodes[node][zone.index()];
    // An allocation interrupts a streak of frees (Linux `rmqueue_pcplist`).
    local.free_count >>= 1;
    if let Some(frame) = cache_list_pop(&mut local.frames) {
        FRAME_INDEX.mark_allocated(frame, 0, node);
        local.count -= 1;
        FRAME_CACHE_FREE[node][zone.index()].fetch_sub(1, Ordering::Relaxed);
        account_allocated_frames(node, 1);
        #[cfg(feature = "kernel-test")]
        FRAME_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        buddy::audit_cached_alloc(frame);
        return Some(buddy::frame_from_no(frame));
    }

    #[cfg(feature = "kernel-test")]
    FRAME_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    let want = cache_refill_count(local, cache_tuning(node), node);
    let mut buddy_zone = lock_zone(node, zone);
    let Some(first) = alloc_below_ceiling(&mut buddy_zone) else {
        drop(buddy_zone);
        drop(cache);
        return alloc_order0_after_drain(node, zone);
    };
    let mut refilled = 0usize;
    for _ in 1..want {
        let Some(extra) = alloc_below_ceiling(&mut buddy_zone) else {
            break;
        };
        let frame = buddy::frame_no(extra);
        // The zone marked it allocated; it is free again, in this cache.
        let linked = FRAME_INDEX.slot(frame).is_some_and(|word| {
            word.store(0, Ordering::Relaxed);
            cache_list_push(&mut local.frames, frame, word)
        });
        if !linked {
            // No state word to link it through (no index section covers the
            // frame), so it cannot be cached: hand it straight back and
            // settle for what the refill has.
            buddy_zone.free(frame, 0);
            break;
        }
        buddy::audit_cached_free(frame);
        refilled += 1;
    }
    drop(buddy_zone);
    local.count += refilled;
    FRAME_CACHE_FREE[node][zone.index()].fetch_add(refilled, Ordering::Relaxed);
    #[cfg(feature = "kernel-test")]
    FRAME_CACHE_REFILLS.fetch_add(1, Ordering::Relaxed);
    account_allocated_frames(node, 1);
    Some(first)
}

/// (`node`, `zone`)'s zone has no order-0 frame. Before the zone is reported
/// exhausted, return to the zone whatever its per-CPU caches hold — every
/// CPU's, an idle CPU's included — and try once more. Linux drains the
/// per-CPU lists the same way before an allocation fails (`drain_all_pages`
/// on the direct-reclaim retry). Without this, memory parked in other CPUs'
/// caches would turn into allocation failures while still being counted free.
///
/// The caller holds no allocator lock. Skipped, with no lock taken, when the
/// zone's caches are empty.
#[cold]
fn alloc_order0_after_drain(node: usize, zone: buddy::Zone) -> Option<PhysFrame> {
    if FRAME_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed) == 0
        && PAIR_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed) == 0
    {
        return None;
    }
    let frame = with_node_zone_caches_drained(node, zone, alloc_below_ceiling)?;
    account_allocated_frames(node, 1);
    Some(frame)
}

/// What became of a block offered to the calling CPU's cache.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CacheFree {
    /// The cache holds it now.
    Cached,
    /// Not cacheable — caching is off for the node, or the frame has no
    /// state word. The caller returns it directly to the node's zone.
    Declined,
    /// The free was refused (already free, a tail, not allocated, wrong
    /// order): dropped, counted and reported.
    AlreadyFree,
}

/// The page count at or above which `local` must give frames back right now,
/// after adjusting its ceiling (Linux `nr_pcp_high`); `held` is what the cache
/// will hold once the frames being freed are linked. Also sets `trim_at`, the
/// count at which a later free re-evaluates.
fn cache_high_mark(
    local: &mut NodeFrameCache,
    tuning: CacheTuning,
    node: usize,
    held: usize,
) -> usize {
    local.high = local.high.clamp(tuning.high_min, tuning.high_max);
    let high = local.high;
    let streak = local.free_count.max(tuning.batch);
    if node_reclaiming(node) {
        // The node's reclaimer is running: keep only a few batches here.
        local.high = high.saturating_sub(streak).max(tuning.high_min);
        local.trim_at = (tuning.batch << 2).min(local.high);
        return local.trim_at;
    }
    if tuning.high_min == tuning.high_max {
        local.trim_at = high;
        return high;
    }
    if node_below_high(node) {
        // Short of memory but not reclaiming yet: lower the ceiling a streak
        // at a time and trim down towards the floor.
        local.high = high.saturating_sub(streak).max(tuning.high_min);
        local.trim_at = tuning.high_min;
        return held.max(tuning.high_min);
    }
    if held >= high {
        // The streak being freed did not fit; make room for the next one.
        let need = local.free_count + tuning.batch;
        if local.high < need {
            local.high = need.clamp(tuning.high_min, tuning.high_max);
        }
    }
    local.trim_at = local.high;
    high
}

/// Book `incoming` base pages about to be linked onto `local`, trimming the
/// cache first if they would take it to its mark. Caller holds the CPU's
/// cache lock and links the frames afterwards.
///
/// The trim comes BEFORE the link so that what a free just put in the cache
/// is still there for the next allocation — the lists are singly linked and a
/// trim takes from the front. (Linux links first and trims from the back;
/// either way the frames just freed are the ones that stay.)
#[inline]
fn cache_make_room(
    local: &mut NodeFrameCache,
    node: usize,
    zone: buddy::Zone,
    incoming: usize,
    pairs_first: bool,
) {
    // A free interrupts a run of refills (Linux `free_frozen_page_commit`).
    local.alloc_factor >>= 1;
    if local.free_count < local.free_cap {
        local.free_count += incoming;
    }
    if local.count + incoming >= local.trim_at {
        cache_trim(local, node, zone, incoming, pairs_first);
    }
}

/// Slow half of [`cache_make_room`]: re-read the node's sizing and its memory
/// pressure, and if the cache would be over its mark return a streak's worth
/// of pages — between one batch and all but one batch (Linux `nr_pcp_free`).
fn cache_trim(
    local: &mut NodeFrameCache,
    node: usize,
    zone: buddy::Zone,
    incoming: usize,
    pairs_first: bool,
) {
    let tuning = cache_tuning(node);
    local.free_cap = tuning.batch << CACHE_BATCH_SCALE_MAX;
    let held = local.count + incoming;
    let high = cache_high_mark(local, tuning, node, held);
    if held < high {
        return;
    }
    let pages = if high < tuning.batch {
        1
    } else {
        local
            .free_count
            .clamp(tuning.batch, (high - tuning.batch).max(tuning.batch))
    };
    cache_spill(local, node, zone, pages, tuning.batch, pairs_first);
}

/// Return up to `pages` base pages from `local` to (`node`, `zone`)'s zone,
/// at most `batch` pages — and never more than `FRAME_RETURN_CHUNK` blocks —
/// per zone-lock hold (Linux `free_pcppages_bulk`, called once per batch).
/// `pairs_first` picks the list to start on; the other is used once it is
/// empty.
///
/// Caller holds the CPU's cache lock and keeps it until this returns, so a
/// frame taken off a list is in the zone before any drainer can look: the
/// drain/hot-remove protocol relies on a free frame never being in neither
/// place. The zone lock, though, is released between batches, so other CPUs
/// get a turn at it however much is being returned.
fn cache_spill(
    local: &mut NodeFrameCache,
    node: usize,
    zone: buddy::Zone,
    pages: usize,
    batch: usize,
    pairs_first: bool,
) {
    let per_hold = batch.clamp(1, FRAME_RETURN_CHUNK);
    let mut left = pages.min(local.count);
    while left != 0 {
        let mut buddy_zone = lock_zone(node, zone);
        let mut budget = per_hold.min(left);
        let mut frames = 0usize;
        let mut pairs = 0usize;
        while budget != 0 {
            if local.pair_count != 0 && (pairs_first || local.frame_count() == 0) {
                let Some(block) = cache_list_pop(&mut local.pairs) else {
                    break;
                };
                local.pair_count -= 1;
                local.count -= 2;
                buddy_zone.free_cached(block, 1);
                pairs += 1;
                budget = budget.saturating_sub(2);
            } else {
                let Some(frame) = cache_list_pop(&mut local.frames) else {
                    break;
                };
                local.count -= 1;
                buddy_zone.free_cached(frame, 0);
                frames += 1;
                budget -= 1;
            }
        }
        drop(buddy_zone);
        FRAME_CACHE_FREE[node][zone.index()].fetch_sub(frames, Ordering::Relaxed);
        PAIR_CACHE_FREE[node][zone.index()].fetch_sub(pairs, Ordering::Relaxed);
        #[cfg(feature = "kernel-test")]
        FRAME_CACHE_SPILLS.fetch_add(1, Ordering::Relaxed);
        let moved = frames + 2 * pairs;
        if moved == 0 {
            break;
        }
        left = left.saturating_sub(moved);
    }
}

/// Test-only: route this CPU's order-0 frees into another CPU's cache, to
/// strand free pages on remote CPUs the way a busy machine does.
#[cfg(feature = "kernel-test")]
static TEST_FREE_CACHE_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The CPU whose cache an order-0 free lands in: the caller's own.
#[inline]
fn free_cache_cpu() -> usize {
    #[cfg(feature = "kernel-test")]
    {
        let forced = TEST_FREE_CACHE_CPU.load(Ordering::Relaxed);
        if forced != usize::MAX {
            return forced.min(narf_lib::percpu::MAX_CPUS - 1);
        }
    }
    narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)
}

/// Return every CPU's cached free frames, on every node, to the buddy zones
/// so they can coalesce (Linux `drain_all_pages(NULL)`). The allocation slow
/// path runs this before it gives up; Linux drains the same way from
/// `__alloc_pages_direct_reclaim` before the final retry. A high-order
/// request can never be served from order-0 cache entries, so the drain
/// is what lets their buddies merge back into the block it needs.
///
/// Takes each node's drain lock and every CPU's cache lock in turn; the
/// caller holds no allocator lock.
pub fn drain_all_frame_caches() {
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let mut nodes = online_node_mask() | 1;
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        nodes &= nodes - 1;
        if node >= MAX_NUMA_NODES {
            break;
        }
        if node_cache_free(node) == 0 && node_pair_cache_free(node) == 0 {
            continue;
        }
        // The zone is irrelevant here (`f` ignores it); the drain
        // covers both zones under the node's bypass.
        with_node_zone_caches_drained(node, buddy::Zone::Dma32, |_| ());
    }
}

/// Cache an order-0 free on the calling CPU, on (`node`, `zone`)'s list:
/// the frame's zone is its address, so it can only ever land in its own
/// zone's cache.
fn free_order0_to_cache(node: usize, zone: buddy::Zone, frame: u64) -> CacheFree {
    let node = node.min(MAX_NUMA_NODES - 1);
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) || frame_cache_bypassed(node) {
        return CacheFree::Declined;
    }
    let Some(word) = FRAME_INDEX.slot(frame) else {
        return CacheFree::Declined;
    };
    let cpu = free_cache_cpu();
    let mut cache = FRAME_CACHES[cpu].0.lock();
    if frame_cache_bypassed(node) {
        return CacheFree::Declined;
    }
    let local = &mut cache.nodes[node][zone.index()];
    // The audit (when compiled in) names a double free at its source before
    // the refusal below can hide it.
    buddy::audit_cached_free(frame);
    // Checked before any trim: a trim could move the earlier copy of a
    // doubly-freed frame out of this cache and make it unrecognisable.
    if let Err(refusal) = FRAME_INDEX.claim_free(frame, 0) {
        note_refused_free(frame, 0, refusal);
        return CacheFree::AlreadyFree;
    }
    cache_make_room(local, node, zone, 1, false);
    let linked = cache_list_push(&mut local.frames, frame, word);
    debug_assert!(linked);
    local.count += 1;
    FRAME_CACHE_FREE[node][zone.index()].fetch_add(1, Ordering::Relaxed);
    CacheFree::Cached
}

/// Claim a complete UNMOVABLE order-1 block from (`node`, `zone`)'s cache.
/// Misses retain the ordinary buddy path; this cache only holds blocks
/// returned by their previous owners.
fn alloc_cached_pair(node: usize, zone: buddy::Zone) -> Option<PhysFrame> {
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) || frame_cache_bypassed(node) {
        return None;
    }
    let cpu = current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let mut cache = FRAME_CACHES[cpu].0.lock();
    if frame_cache_bypassed(node) {
        return None;
    }
    let local = &mut cache.nodes[node][zone.index()];
    let frame = cache_list_pop(&mut local.pairs)?;
    FRAME_INDEX.mark_allocated(frame, 1, node);
    local.pair_count -= 1;
    local.count -= 2;
    local.free_count >>= 1;
    PAIR_CACHE_FREE[node][zone.index()].fetch_sub(1, Ordering::Relaxed);
    account_allocated_frames(node, 2);
    buddy::audit_cached_alloc(frame);
    buddy::audit_cached_alloc(frame + 1);
    #[cfg(feature = "kernel-test")]
    PAIR_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
    Some(buddy::frame_from_no(frame))
}

/// Return a complete UNMOVABLE order-1 block to (`node`, `zone`)'s cache.
/// The CPU cache stays locked until every pair a trim displaces is visible
/// in the buddy, matching the base-page drain and hot-remove exclusion
/// protocol. No allocation occurs after owner release.
fn free_pair_to_cache(node: usize, zone: buddy::Zone, frame: u64) -> CacheFree {
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) || frame_cache_bypassed(node) {
        return CacheFree::Declined;
    }
    let Some(frame_next) = frame.checked_add(1) else {
        return CacheFree::Declined;
    };
    let (Some(word), Some(_)) = (FRAME_INDEX.slot(frame), FRAME_INDEX.slot(frame_next)) else {
        return CacheFree::Declined;
    };
    let cpu = current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let mut cache = FRAME_CACHES[cpu].0.lock();
    if frame_cache_bypassed(node) {
        return CacheFree::Declined;
    }
    let local = &mut cache.nodes[node][zone.index()];
    buddy::audit_cached_free(frame);
    buddy::audit_cached_free(frame + 1);
    // The block must be a live order-1 block, freed by its head; claiming it
    // clears both words. Checked before any trim, as for a base page.
    if let Err(refusal) = FRAME_INDEX.claim_free(frame, 1) {
        note_refused_free(frame, 1, refusal);
        return CacheFree::AlreadyFree;
    }
    cache_make_room(local, node, zone, 2, true);
    let linked = cache_list_push(&mut local.pairs, frame, word);
    debug_assert!(linked);
    local.pair_count += 1;
    local.count += 2;
    PAIR_CACHE_FREE[node][zone.index()].fetch_add(1, Ordering::Relaxed);
    CacheFree::Cached
}

/// Caller holds this CPU's cache lock, with the node's bypass already
/// published. Both lists of one zone go back to that zone, cache -> zone
/// as always, in zone-lock holds of at most `FRAME_RETURN_CHUNK` blocks.
fn drain_cpu_zone_cache(cache: &mut CpuFrameCache, node: usize, zone: buddy::Zone) {
    let local = &mut cache.nodes[node][zone.index()];
    if local.count == 0 {
        return;
    }
    cache_spill(local, node, zone, usize::MAX, FRAME_RETURN_CHUNK, false);
    local.free_count = 0;
    local.alloc_factor = 0;
}

/// Caller holds this CPU's cache lock, with the node's bypass already
/// published. Both zones' lists go back to their zones, cache -> zone as
/// always, in zone-lock holds of at most `FRAME_RETURN_CHUNK` blocks.
fn drain_cpu_node_cache(cache: &mut CpuFrameCache, node: usize) {
    for z in 0..buddy::NUM_ZONES {
        drain_cpu_zone_cache(cache, node, buddy::Zone::from_index(z));
    }
}

/// One zone-lock hold per zone returning up to `FRAME_RETURN_CHUNK`
/// final-owner order-0 frames directly to their zones. A chunk may mix
/// zones (an address-space teardown frees whatever it held); each frame
/// goes to the zone its address names. Returns how many it took.
fn free_order0_chunk_direct(node: usize, frames: &[u64]) -> usize {
    debug_assert!(frames.len() <= FRAME_RETURN_CHUNK);
    if frames.is_empty() {
        return 0;
    }
    let mut freed = 0usize;
    for z in 0..buddy::NUM_ZONES {
        let zone = buddy::Zone::from_index(z);
        let mut guard = lock_zone(node, zone);
        for &frame in frames {
            if buddy::Zone::of_frame(frame) != zone {
                continue;
            }
            match guard.try_free_checked(frame, 0, buddy::MigrateType::Unmovable) {
                Ok(()) => freed += 1,
                Err(refusal) => note_refused_free(frame, 0, refusal),
            }
        }
    }
    freed
}

/// Publish a bounded set of final-owner order-0 frames for one NUMA node, and
/// return how many were taken (a frame that is already free is dropped).
///
/// No allocation is permitted here: callers have already removed the final
/// ownership reference, so allocator progress must not depend on obtaining a
/// fresh frame. The frames are linked onto the calling CPU's cache in one
/// cache-lock transaction; if they would take the cache to its mark, a trim
/// makes room first in the same transaction, a batch per zone-lock hold, and
/// the cache lock is kept until the displaced frames are installed in the
/// buddy zone. That cache -> zone lock coupling is required so a concurrent
/// drain/hot-remove transaction cannot observe the frames in neither
/// location.
fn free_order0_chunk_to_zone(node: usize, frames: &[u64]) -> usize {
    debug_assert!(frames.len() <= FRAME_RETURN_CHUNK);
    if frames.is_empty() {
        return 0;
    }
    let node = node.min(MAX_NUMA_NODES - 1);
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) || frame_cache_bypassed(node) {
        return free_order0_chunk_direct(node, frames);
    }

    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let mut cache = FRAME_CACHES[cpu].0.lock();
    #[cfg(feature = "kernel-test")]
    FRAME_CACHE_BATCH_FREE_LOCKS.fetch_add(1, Ordering::Relaxed);
    // A coordinated drain may have published bypass after the optimistic
    // check. Match the scalar path by publishing directly to the zone.
    if frame_cache_bypassed(node) {
        drop(cache);
        return free_order0_chunk_direct(node, frames);
    }

    // Split the chunk by zone: each zone's frames go onto that zone's
    // cache list, so a cached frame never changes zones.
    let mut direct = [0u64; FRAME_RETURN_CHUNK];
    let mut direct_len = 0usize;
    let mut cached = 0usize;
    for (z, local) in cache.nodes[node].iter_mut().enumerate() {
        let zone = buddy::Zone::from_index(z);
        let zone_count = frames
            .iter()
            .filter(|&&frame| buddy::Zone::of_frame(frame) == zone)
            .count();
        if zone_count == 0 {
            continue;
        }
        // Room for this zone's frames first (see `cache_make_room`); a
        // chunk that turns out to hold uncacheable frames merely trimmed
        // a little early.
        cache_make_room(local, node, zone, zone_count, false);
        // Frames no index section covers cannot be linked; they go to the zone.
        let mut cached_zone = 0usize;
        for &frame in frames {
            if buddy::Zone::of_frame(frame) != zone {
                continue;
            }
            let Some(word) = FRAME_INDEX.slot(frame) else {
                direct[direct_len] = frame;
                direct_len += 1;
                continue;
            };
            buddy::audit_cached_free(frame);
            match FRAME_INDEX.claim_free(frame, 0) {
                Ok(()) => {
                    let linked = cache_list_push(&mut local.frames, frame, word);
                    debug_assert!(linked);
                    cached_zone += 1;
                }
                Err(refusal) => note_refused_free(frame, 0, refusal),
            }
        }
        local.count += cached_zone;
        FRAME_CACHE_FREE[node][z].fetch_add(cached_zone, Ordering::Relaxed);
        cached += cached_zone;
    }
    drop(cache);
    cached + free_order0_chunk_direct(node, &direct[..direct_len])
}

/// Best-effort first pass of a coordinated drain: move what `node`'s caches
/// hold into the zone in bounded slices, with every lock dropped between
/// slices. The coordinated drain proper runs with interrupts off from its
/// first lock to its last (the drain lock is IRQ-safe and held throughout),
/// so the work it has to do there should be what was cached since this pass
/// rather than everything the caches could hold.
///
/// Takes no drain lock and publishes no bypass: it is an ordinary cache ->
/// zone trim performed on each CPU's cache in turn, which any CPU may do.
/// Frames freed concurrently simply stay for the coordinated pass.
fn predrain_node_caches(node: usize) {
    if node_cache_free(node) == 0 && node_pair_cache_free(node) == 0 {
        return;
    }
    let tuning = cache_tuning(node);
    let slice = tuning.batch << CACHE_BATCH_SCALE_MAX;
    // Enough slices to empty a cache at its ceiling; a CPU refilling its cache
    // faster than that is left to the coordinated pass.
    let passes = tuning.high_max / slice + 2;
    for cpu_cache in &FRAME_CACHES {
        for _ in 0..passes {
            let mut cache = cpu_cache.0.lock();
            let mut any = false;
            for z in 0..buddy::NUM_ZONES {
                let local = &mut cache.nodes[node][z];
                if local.count == 0 {
                    continue;
                }
                any = true;
                cache_spill(
                    local,
                    node,
                    buddy::Zone::from_index(z),
                    slice,
                    FRAME_RETURN_CHUNK,
                    false,
                );
            }
            if !any {
                break;
            }
        }
    }
}

/// Publish `node`'s cache bypass and drain every CPU's cache for it into
/// the zones, holding the drain lock only for that phase. Returns the
/// bypass guard (kept across the caller's closure) and whether the drain
/// phase ran. With `try_only`, a contended drain lock skips the phase
/// (caches stay bypassed but undrained, so a reserving caller simply races
/// and fails cleanly) instead of spinning — the cross-node rule.
fn publish_bypass_and_drain(node: usize, try_only: bool) -> (FrameCacheBypass, bool) {
    predrain_node_caches(node);
    // Publish before the drain phase: a cache operation observing the
    // bypass under its cache lock goes straight to the zone, and one that
    // observed no bypass is emptied by the phase below.
    let bypass = FrameCacheBypass::publish(node);
    let drain = &FRAME_CACHE_DRAIN[node];
    if drain.held_by_this_cpu() {
        // Inside another drain phase of this node (not a closure: closures
        // no longer hold the lock). The outer phase is emptying the caches.
        return (bypass, false);
    }
    let guard = if try_only {
        match drain.try_lock() {
            Some(guard) => guard,
            None => return (bypass, false),
        }
    } else {
        drain.lock()
    };
    for cpu_cache in &FRAME_CACHES {
        let mut cache = cpu_cache.0.lock();
        drain_cpu_node_cache(&mut cache, node);
    }
    drop(guard);
    (bypass, true)
}

/// Drain every CPU's cache for one node — both address zones — and run
/// `f` on (`node`, `zone`)'s lock while new cache entries are bypassed.
/// The bypass is node-wide, so the drain covers both zones even though
/// `f` only needs one of them; frames return to their own zones.
/// Lock order is drain -> per-CPU cache -> zone, and the drain lock is
/// dropped before `f` runs; ordinary paths take at most one per-CPU cache
/// before the zone and never take a drain lock.
fn with_node_zone_caches_drained<R>(
    node: usize,
    zone: buddy::Zone,
    f: impl FnOnce(&mut BuddyZone) -> R,
) -> R {
    let node = node.min(MAX_NUMA_NODES - 1);
    let (_bypass, _drained) = publish_bypass_and_drain(node, false);
    f(&mut lock_zone(node, zone))
}

/// [`with_node_zone_caches_drained`] for a node other than the caller's
/// own (allocator cross-node fallback): if that node's drain phase is
/// contended, return `None` without spinning IRQ-off against a compaction
/// or drain running there — the caller treats the node as a miss.
fn with_node_zone_caches_drained_try<R>(
    node: usize,
    zone: buddy::Zone,
    f: impl FnOnce(&mut BuddyZone) -> R,
) -> Option<R> {
    let node = node.min(MAX_NUMA_NODES - 1);
    let (_bypass, drained) = publish_bypass_and_drain(node, true);
    if !drained {
        return None;
    }
    Some(f(&mut lock_zone(node, zone)))
}

/// Drain every CPU's cache for `node` into the zone and run `f` with the
/// per-CPU cache BYPASSED — holding neither the zone lock nor the drain
/// lock across `f`, so `f` may itself allocate / free / reserve frames,
/// take region and page-table locks, and compact another node.
///
/// This is what memory compaction needs: draining makes every currently-free
/// frame visible in the zone free lists (so `reserve_frame_range` can hold it),
/// and the bypass routes `f`'s own allocs/frees straight to the zone (so a
/// just-migrated frame is immediately reservable and a destination allocation
/// never comes from the cache). The node's allocations run cache-cold for the
/// duration; keep `f` bounded.
///
/// The drain phase is try-locked: compaction entered from another node's
/// compaction (or racing a drain of this node) does not spin on the drain
/// lock — it runs `f` with the bypass published but caches possibly
/// undrained, and its reservations fail cleanly as raced/unmovable.
pub fn with_node_cache_bypassed<R>(node: usize, f: impl FnOnce() -> R) -> R {
    let node = node.min(MAX_NUMA_NODES - 1);
    let (_bypass, _drained) = publish_bypass_and_drain(node, true);
    f()
}

/// Second half of publishing a PERSISTENT (hot-plug) bypass for `node`: wait
/// for every cache operation that may have observed the old bypass value, and
/// return what the node's caches hold to the zone. With caching off for the
/// node nothing would ever take those frames out again, so leaving them would
/// strand up to a cache's `high` per CPU for as long as the node has a
/// hot-plugged range online. The caller publishes the bypass first, then
/// calls this before making newly hot-plugged frames visible in the buddy.
fn drain_bypassed_node_caches(node: usize) {
    debug_assert!(frame_cache_bypassed(node));
    for cpu_cache in &FRAME_CACHES {
        let mut cache = cpu_cache.0.lock();
        drain_cpu_node_cache(&mut cache, node);
    }
}

/// Allocate one 4 KiB frame, preferring `node`'s zone. Dispatches
/// through the installed `FrameAlloc` impl — see `install_frame_alloc`.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn alloc_frame_on(node: usize) -> Result<PhysFrame, FrameAllocError> {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_alloc_caller(core::panic::Location::caller());
    alloc_frame_on_inner(node)
}

/// Allocate one frame from `node`'s zone ONLY — no cross-node
/// fallback. Returns `Exhausted` if `node` has no free frame.
/// Used by `MPOL_BIND` enforcement, which must never spill outside
/// the bound nodemask. Still applies the cgroup charge.
pub fn alloc_frame_on_strict(node: usize) -> Result<PhysFrame, FrameAllocError> {
    alloc_frame_on_strict_for(node, node)
}

/// Strict allocation from `node` while attributing hit/miss against
/// `preferred`. Mempolicy uses this when a hard allowed mask requires
/// explicit fallback attempts.
pub(crate) fn alloc_frame_on_strict_for(
    node: usize,
    preferred: usize,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_frame_on_strict_for_ctx(node, preferred, AllocContext::Kernel)
}

/// Reserve-aware core of the strict per-node path. All but `Kernel` allocations
/// are refused, as `Exhausted`, at the node's share of the `min` watermark.
pub(crate) fn alloc_frame_on_strict_for_ctx(
    node: usize,
    preferred: usize,
    ctx: AllocContext,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_frame_on_strict_inner(node, preferred, ctx, true)
}

/// [`alloc_frame_on_strict_for_ctx`], with the memory-cgroup charge of a user
/// allocation made only when `charge` is set (a migration destination
/// inherits its source's charge instead).
fn alloc_frame_on_strict_inner(
    node: usize,
    preferred: usize,
    ctx: AllocContext,
    charge: bool,
) -> Result<PhysFrame, FrameAllocError> {
    let node = node.min(MAX_NUMA_NODES - 1);
    // Atomic claim against the node's own share of the floor (the old
    // check-then-allocate let every CPU pass `nodes_are_short` together
    // and drain the node below its share). Whoever asks may have another
    // node to go to, so nobody is asked to kill.
    let _claim = reserve_permits_strict(ctx, node)?;
    let charge_ctx = if charge { ctx } else { AllocContext::Kernel };
    let charged = charge_user_alloc(charge_ctx, node, PAGE_SIZE)?;
    let r = buddy_alloc_frame_on_strict(node, preferred, ctx);
    commit_user_charge(charged, &r, PAGE_SIZE);
    if r.is_err() {
        // A strict-node miss may be local fragmentation rather than global
        // exhaustion, so request a background pass without arming OOM.
        crate::reclaim::request_reclaim(node, 1);
    }
    r
}

/// The zone a request for `node` alone begins with: the default one, or Dma32
/// on a node whose memory is all below 4 GiB. A policy may name just that node,
/// and its memory is then not the low end of anything (Linux
/// `setup_per_zone_lowmem_reserve` counts the higher zones of the same node).
pub(crate) fn strict_zone(node: usize) -> buddy::Zone {
    let only_low = node_zone_total(node, buddy::Zone::Normal) == 0
        && node_zone_total(node, buddy::Zone::Dma32) != 0;
    if only_low {
        buddy::Zone::Dma32
    } else {
        default_zone()
    }
}

/// Whether user memory that must lie on `node` can have a page of `zone` there: it
/// stays above the node's share of the `min` watermark, since other nodes have a
/// share of their own (Linux has the marks for each zone of a node).
fn node_has_room(node: usize, zone: buddy::Zone) -> bool {
    node_zone_free(node, zone) as u64 > crate::reclaim::watermark_min_node_zone(node, zone)
}

/// Whether `node`'s Dma32 may serve a request for `node` that begins with `first`:
/// above the `min` watermark and the reserve for 32-bit devices.
fn node_dma32_can_stand_in(node: usize, first: buddy::Zone) -> bool {
    first == buddy::Zone::Normal
        && crate::reclaim::dma32_can_stand_in(0)
        && node_has_room(node, buddy::Zone::Dma32)
}

/// Whether Dma32 of `node` may serve a request for `node`, and stays above its low mark
/// then: the zone that comes after the node's own Normal in a zonelist.
pub(crate) fn dma32_is_above_low(node: usize) -> bool {
    node_dma32_can_stand_in(node, strict_zone(node))
        && crate::reclaim::is_above_low(node, buddy::Zone::Dma32, 1)
}

/// Whether none of `nodes` has a page for user memory that must lie on them
/// ([`alloc_frame_on_strict_for_ctx`]).
pub(crate) fn nodes_are_short(nodes: u64) -> bool {
    (0..MAX_NUMA_NODES)
        .filter(|node| (nodes >> node) & 1 != 0)
        .all(|node| {
            let zone = strict_zone(node);
            !node_has_room(node, zone) && !node_dma32_can_stand_in(node, zone)
        })
}

/// Strict per-node buddy allocation: only `node` is consulted, its first zone and
/// then the zone below it, as Linux walks one node's part of the zonelist. Dma32
/// keeps its reserve for 32-bit devices when it is the second choice. What is below
/// the `min` watermark is for a `ctx` that may use the reserve.
fn buddy_alloc_frame_on_strict(
    node: usize,
    preferred: usize,
    ctx: AllocContext,
) -> Result<PhysFrame, FrameAllocError> {
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return Err(FrameAllocError::Uninitialised);
    }
    let node = if ALLOC.numa_aware.load(Ordering::Acquire) {
        node.min(MAX_NUMA_NODES - 1)
    } else if node == 0 {
        0
    } else {
        return Err(FrameAllocError::Exhausted);
    };
    let first = strict_zone(node);
    let mut frame = None;
    if node_has_room(node, first) {
        frame = alloc_order0_on(node, first);
    }
    if frame.is_none() && node_dma32_can_stand_in(node, first) {
        frame = alloc_order0_on(node, buddy::Zone::Dma32);
    }
    if frame.is_none() && ctx.may_use_reserve() {
        frame = alloc_order0_on(node, first);
    }
    let frame = frame.ok_or(FrameAllocError::Exhausted)?;
    account_allocation(preferred, node, buddy::frame_no(frame), 0);
    Ok(frame)
}

/// Take a page with `from` out of the default zone or, on a machine with RAM
/// above 4 GiB, out of Dma32 while that has more than its own `min` and the
/// reserve for 32-bit devices ([`crate::reclaim::dma32_can_stand_in`]): the two
/// zones of Linux's zonelist. Dma32 comes first once `Normal` is at its `min`.
fn alloc_order0_by_zone(
    mut from: impl FnMut(buddy::Zone) -> Option<PhysFrame>,
) -> Option<PhysFrame> {
    let zone = default_zone();
    let normal = zone == buddy::Zone::Normal;
    let at_min = normal && crate::reclaim::zone_alloc_breaches_min(zone, 0);
    if at_min && crate::reclaim::dma32_can_stand_in(0) {
        if let Some(frame) = from(buddy::Zone::Dma32) {
            return Some(frame);
        }
    }
    if let Some(frame) = from(zone) {
        return Some(frame);
    }
    if normal && !at_min && crate::reclaim::dma32_can_stand_in(0) {
        return from(buddy::Zone::Dma32);
    }
    None
}

/// A page of `zone` from `preferred`, or else from the other nodes, nearest first
/// by NUMA distance (Linux's local-then-nearest policy). First comes one above its share
/// of the `low` mark, then one above that of `min` (`get_page_from_freelist` goes
/// through the nodes once for each). A node that is down to `min` comes last, or nothing
/// would be left there for those who may use no other.
fn alloc_order0_near(preferred: usize, zone: buddy::Zone) -> Option<PhysFrame> {
    let take = |node: usize| {
        let frame = alloc_order0_on(node, zone)?;
        account_allocation(preferred, node, buddy::frame_no(frame), 0);
        Some(frame)
    };
    let above_low = |node: usize| crate::reclaim::is_above_low(node, zone, 1);
    let alone = || online_node_mask() & !(1 << preferred) == 0;
    if above_low(preferred) || (node_has_room(preferred, zone) && alone()) {
        if let Some(frame) = take(preferred) {
            return Some(frame);
        }
    }
    let mut order = [0usize; MAX_NUMA_NODES];
    let count = fallback_order(preferred, &mut order);
    let others = &order[..count];
    let nodes = || core::iter::once(preferred).chain(others.iter().copied());
    nodes()
        .filter(|&node| above_low(node))
        .chain(nodes().filter(|&node| node_has_room(node, zone)))
        .chain(nodes())
        .find_map(take)
}

/// Core of `alloc_frame` / `alloc_frame_on` — does the cgroup charge +
/// buddy dispatch. Kept separate (and NOT `#[track_caller]`) so the two
/// public entry points each capture their OWN caller's source location
/// for the `frame-alloc-audit` alloc-site map, instead of one shadowing
/// the other.
fn alloc_frame_on_inner(node: usize) -> Result<PhysFrame, FrameAllocError> {
    alloc_or_wait(node, default_zone(), 0, |ctx| {
        alloc_frame_on_inner_ctx(node, ctx)
    })
}

/// An allocation of the kernel from `zone`, which `attempt` makes for a context. If it
/// would go below the `min` mark, or there is no such block, a task that may sleep makes
/// room and waits first ([`crate::slowpath`]). The others have the reserve at once.
#[inline]
fn alloc_or_wait(
    node: usize,
    zone: buddy::Zone,
    order: u8,
    mut attempt: impl FnMut(AllocContext) -> Result<PhysFrame, FrameAllocError>,
) -> Result<PhysFrame, FrameAllocError> {
    crate::slowpath::might_reclaim();
    let refused = if crate::reclaim::zone_alloc_breaches_min(zone, order) {
        None
    } else {
        match attempt(AllocContext::Kernel) {
            Err(FrameAllocError::Exhausted) => Some(FrameAllocError::Exhausted),
            answer => return answer,
        }
    };
    let Some(waiter) = crate::slowpath::waiter() else {
        return match refused {
            Some(error) => Err(error),
            None => attempt(AllocContext::Kernel),
        };
    };
    let wanted = crate::slowpath::Wanted {
        node: reclaim_node(node),
        order,
        low: zone == buddy::Zone::Dma32 && default_zone() == buddy::Zone::Normal,
    };
    crate::slowpath::alloc(waiter, wanted, &mut attempt)
}

/// A block for which scattered pages will do as well: whoever could wait for one gets it
/// only if it is there, above the `min` mark (`kmalloc_gfp_adjust`).
pub(crate) fn alloc_pages_if_there(node: usize, order: u8) -> Result<PhysFrame, FrameAllocError> {
    if crate::reclaim::zone_alloc_breaches_min(default_zone(), order)
        && crate::slowpath::waiter().is_some()
    {
        crate::reclaim::request_reclaim(reclaim_node(node), 1 << order);
        return Err(FrameAllocError::Exhausted);
    }
    alloc_pages_on_ctx(node, order, AllocContext::Kernel)
}

/// How many empty slab frames to reclaim back to the buddy when a frame
/// allocation fails, before retrying. One frame would unstick the immediate
/// allocation, but reclaiming a small batch amortises the (rare, failure-path)
/// shrink across the next allocations and gives the buddy contiguous runs to
/// coalesce for higher-order retries.
const SLAB_DIRECT_RECLAIM_PAGES: usize = 512;

/// With `vm.zone_reclaim_mode` set, have the task make room near `node` for `pages` pages
/// of `zone` that it allocates for `ctx`. What may use the reserve does so later: the heap
/// grows with its own locks held ([`crate::reclaim::make_room_for_heap`]).
#[inline]
fn make_room_first(node: usize, zone: buddy::Zone, pages: usize, ctx: AllocContext) {
    use crate::reclaim::{heap_grows, make_room_near, node_reclaim_enabled, Reach};
    if !node_reclaim_enabled() {
        return;
    }
    if ctx.may_use_reserve() {
        heap_grows(node, zone, pages);
    } else {
        make_room_near(node, u64::MAX, Some(zone), pages, Reach::Inside);
    }
}

/// Reserve-aware core of `alloc_frame` / `alloc_frame_on`. `User` allocations
/// are refused (and the reclaimer woken) once they would breach the `min`
/// watermark reserve; `Kernel` allocations may consume it.
pub(crate) fn alloc_frame_on_inner_ctx(
    node: usize,
    ctx: AllocContext,
) -> Result<PhysFrame, FrameAllocError> {
    crate::leaf_lock::assert_none_held("frame allocation");
    let flags = crate::context::alloc_flags();
    make_room_first(node, default_zone(), 1, ctx);
    let _claim = reserve_or_reclaim(ctx, node, default_zone(), 1, true)?;
    // Memory-cgroup accounting: a user page is charged to the current task's
    // cgroup before the allocation commits, and the charge is recorded on
    // the frame so its final free uncharges the same cgroup. Kernel
    // allocations (`alloc_frame`, the heap) are not charged.
    let charge = charge_user_alloc(ctx, node, PAGE_SIZE)?;
    let mut r = with_installed(|a| a.alloc_frame_on(node));
    if r.is_err() {
        // The slab grows one size-class at a time and parks emptied frames in
        // that class's own central free list instead of returning them to the
        // buddy. A churny workload (e.g. a fork storm's COW/rmap/page-table
        // allocations) can sequester most of RAM in one class, so this buddy
        // allocation fails although the memory is free — just trapped in the
        // slab. Pull empty slab frames back to the buddy and retry once before
        // surfacing the failure. Slab-only (never the anon/address-space
        // shrinkers). The reclaim is context-gated: under `pt_lock`, a
        // spinlock, or in IRQ context it defers to background reclaim and
        // returns 0 (domain reclaim unmaps, which takes `pt_lock` — inline
        // reclaim there deadlocks against the holder), so this retry simply
        // does not happen and the failure surfaces. Linux does the
        // analogous direct reclaim of slab caches before failing an allocation.
        // Skipped under Atomic/memalloc flags: the caller holds a lock that keeps the
        // CPU, or is reclaim itself.
        if flags.may_reclaim()
            && crate::slab::reclaim_empty_frames_to_buddy(SLAB_DIRECT_RECLAIM_PAGES) > 0
        {
            r = with_installed(|a| a.alloc_frame_on(node));
        }
    }
    if r.is_err() && ctx.may_use_reserve() && default_zone() == buddy::Zone::Normal {
        // A heap that gets nothing ends in a panic, so what Dma32 keeps for 32-bit
        // devices comes last (Linux `ALLOC_NO_WATERMARKS`).
        r = alloc_pages_on_inner_zoned(node, buddy::Zone::Dma32, 0, ctx.migrate_type());
    }
    commit_user_charge(charge, &r, PAGE_SIZE);
    if r.is_err() && !flags.contains(crate::context::AllocFlags::MEMALLOC) {
        if ctx.may_use_reserve() {
            note_block_failure(0, BLOCK_FAIL_BUDDY);
            // What a kernel allocation wants beyond the reserve has been asked
            // for in `reserve_permits`.
            crate::reclaim::request_reclaim(reclaim_node(node), 1);
        } else if matches!(r, Err(FrameAllocError::Exhausted)) {
            // The reserve check passed, but other CPUs took the pages since. A
            // fault waits for reclaim and tries again.
            r = Err(pressure_ticket(node, ctx));
        }
    }
    r
}

/// Allocate a frame from any node. Useful for boot-time allocations
/// that don't care about locality. Dispatches through the installed
/// `FrameAlloc` impl.
pub fn alloc_frame_anywhere() -> Result<PhysFrame, FrameAllocError> {
    // Kernel memory: not charged to any cgroup. Still gated by the reserve
    // claim (atomic headroom for a non-atomic caller); inert at boot while
    // watermarks are unset.
    let _claim = reserve_permits(AllocContext::Kernel, current_cpu_node(), 1)?;
    with_installed(|a| a.alloc_frame_anywhere())
}

/// Buddy-backed implementation of `alloc_frame_on`. The default
/// `BuddyFrameAlloc::alloc_frame_on` delegates here; alternative
/// `FrameAlloc` impls (e.g. `BumpFrameAlloc`) own their own paths
/// and never touch the buddy.
fn buddy_alloc_frame_on(node: usize) -> Result<PhysFrame, FrameAllocError> {
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return Err(FrameAllocError::Uninitialised);
    }

    if !ALLOC.numa_aware.load(Ordering::Acquire) {
        // Pre-rebalance: everything's in zones[0].
        let frame = alloc_order0_by_zone(|zone| alloc_order0_on(0, zone))
            .ok_or(FrameAllocError::Exhausted)?;
        account_allocation(node, 0, buddy::frame_no(frame), 0);
        return Ok(frame);
    }

    let preferred = node.min(MAX_NUMA_NODES - 1);
    alloc_order0_by_zone(|zone| alloc_order0_near(preferred, zone))
        .ok_or(FrameAllocError::Exhausted)
}

/// Buddy-backed implementation of `alloc_frame_anywhere`.
fn buddy_alloc_frame_anywhere() -> Result<PhysFrame, FrameAllocError> {
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return Err(FrameAllocError::Uninitialised);
    }
    let preferred = current_cpu_node().min(MAX_NUMA_NODES - 1);
    alloc_order0_by_zone(|zone| {
        (0..MAX_NUMA_NODES).find_map(|node| {
            let frame = alloc_order0_on(node, zone)?;
            account_allocation(preferred, node, buddy::frame_no(frame), 0);
            Some(frame)
        })
    })
    .ok_or(FrameAllocError::Exhausted)
}

/// Allocate a contiguous block of `1 << order` frames. `order=0`
/// is one frame (same as `alloc_frame_on`); `order=10` is 4 MiB.
/// Phase-1 buddy allocator entry point.
pub fn alloc_pages_on(node: usize, order: u8) -> Result<PhysFrame, FrameAllocError> {
    // Default higher-order allocations to the kernel/UNMOVABLE class.
    alloc_or_wait(node, default_zone(), order, |ctx| {
        alloc_pages_on_ctx(node, order, ctx)
    })
}

/// GFP_ATOMIC page allocation: ask the preferred node's zone and then the
/// other nodes', nearest first, draw the atomic reserve headroom, and never
/// sleep, reclaim, compact or drain. It waits for a zone's lock that another
/// CPU holds, as Linux `rmqueue_buddy` does, since a zone that was passed over
/// for being busy may be the one with memory. `None` when no zone has a block,
/// and on top of a holder of a zone's lock on this CPU (an NMI) or in a panic
/// when that lock is taken.
/// This is the DMA-reachable atomic building block; coherent-pool
/// refills that must not block should preallocate in sleepable
/// context and draw this only as a bounded fallback.
pub fn try_alloc_pages_atomic(order: u8) -> Option<PhysFrame> {
    try_alloc_pages_atomic_zoned(default_zone(), order)
}

/// [`try_alloc_pages_atomic`] from an explicit zone (e.g. Dma32 for a
/// masked DMA request).
pub fn try_alloc_pages_atomic_zoned(zone: buddy::Zone, order: u8) -> Option<PhysFrame> {
    crate::leaf_lock::assert_none_held("frame allocation");
    if order > MAX_ORDER || !ALLOC.initialised.load(Ordering::Acquire) {
        return None;
    }
    let zone = effective_zone(zone);
    let preferred = current_cpu_node().min(MAX_NUMA_NODES - 1);
    let numa_aware = ALLOC.numa_aware.load(Ordering::Acquire);
    let ceil = buddy::early_ceiling_frame();
    let mt = buddy::MigrateType::Unmovable;
    let mut nodes = [0usize; MAX_NUMA_NODES];
    let n = atomic_nodes(preferred, numa_aware, &mut nodes);
    let mut reason = BLOCK_FAIL_BUDDY;
    for &node in &nodes[..n] {
        let Some(mut buddy_zone) = lock_zone_atomic(node, zone) else {
            reason = BLOCK_FAIL_BUSY;
            continue;
        };
        let hit = if ceil == u64::MAX {
            buddy_zone.alloc_mt(order, mt)
        } else {
            buddy_zone.alloc_below_mt(order, ceil, mt)
        };
        if let Some(no) = hit {
            drop(buddy_zone);
            account_allocated_frames(node, 1usize << order);
            account_allocation(preferred, node, no, order);
            return Some(buddy::frame_from_no(no));
        }
    }
    note_block_failure(order, reason);
    crate::reclaim::request_reclaim(preferred, 1usize << order);
    None
}

/// The nodes that [`try_alloc_pages_atomic_zoned`] asks, in order: `preferred`
/// first and then the others, nearest first (Linux's zonelist begins with the
/// node's own zones, for `GFP_ATOMIC` too). Before the topology is known node 0
/// holds everything. Returns how many it wrote.
fn atomic_nodes(preferred: usize, numa_aware: bool, nodes: &mut [usize; MAX_NUMA_NODES]) -> usize {
    if !numa_aware {
        nodes[0] = 0;
        return 1;
    }
    nodes[0] = preferred;
    1 + fallback_order(preferred, &mut nodes[1..])
}

/// GFP-flag page allocation: atomic flags (or an atomic context)
/// take [`try_alloc_pages_atomic`]; otherwise the sleepable ladder
/// under the ambient scope the flags install.
pub fn alloc_pages_gfp(
    order: u8,
    flags: crate::context::Gfp,
) -> Result<PhysFrame, FrameAllocError> {
    if flags.is_atomic() || crate::context::is_atomic_context() {
        return try_alloc_pages_atomic(order).ok_or(FrameAllocError::Exhausted);
    }
    let _scope = crate::context::MemallocScope::enter(flags);
    alloc_pages(order)
}

/// Allocate a contiguous `1 << order` block from the default (`Normal`
/// when the machine has RAM above 4 GiB, else `Dma32` — see
/// `default_zone`) zone, on the current CPU's node with cross-node
/// fallback. (`heap-migration.md` §3.4: `alloc_pages` defaults to the
/// default zone, not to `Normal` unconditionally.)
pub fn alloc_pages(order: u8) -> Result<PhysFrame, FrameAllocError> {
    alloc_pages_on(current_cpu_node(), order)
}

/// Allocate a contiguous `1 << order` block from `zone`, on the current
/// CPU's node with cross-node fallback. Devices that need 32-bit DMA
/// addresses request [`buddy::Zone::Dma32`] explicitly; ordinary
/// allocations use [`alloc_pages`] (the default zone — `Normal` on
/// machines with RAM above 4 GiB, `Dma32` otherwise) and never take
/// frames from a zone they did not ask for. Free with [`free_pages`].
pub fn alloc_pages_zoned(zone: buddy::Zone, order: u8) -> Result<PhysFrame, FrameAllocError> {
    alloc_pages_on_zoned(current_cpu_node(), zone, order)
}

/// [`alloc_pages_on`] from `zone` instead of the default zone.
pub fn alloc_pages_on_zoned(
    node: usize,
    zone: buddy::Zone,
    order: u8,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_or_wait(node, zone, order, |ctx| {
        alloc_pages_on_ctx_zoned(node, zone, order, ctx)
    })
}

/// Allocate a contiguous `1 << order` block, classified for
/// anti-fragmentation grouping by `ctx` (Kernel → UNMOVABLE, User →
/// MOVABLE). The multi-frame buddy path files the block — and any
/// split-off buddies — into the matching migratetype partition so
/// unmovable and movable contiguous regions don't fragment each other.
/// A block that the default zone does not have may come from Dma32, as in
/// [`alloc_order0_by_zone`].
pub fn alloc_pages_on_ctx(
    node: usize,
    order: u8,
    ctx: AllocContext,
) -> Result<PhysFrame, FrameAllocError> {
    // Memory that is free in Dma32 comes before reclaim: `__alloc_pages_slowpath` begins
    // once no zone of the list has any.
    let last = !crate::reclaim::dma32_can_stand_in(order);
    let block = alloc_block_from(node, default_zone(), order, ctx, last);
    if matches!(block, Err(FrameAllocError::Exhausted)) && crate::reclaim::dma32_can_stand_in(order)
    {
        return alloc_block_from(node, buddy::Zone::Dma32, order, ctx, true);
    }
    block
}

/// [`alloc_pages_on_ctx`] from `zone` instead of the default zone. The
/// retry ladder (slab reclaim, cache drain, direct compaction) stays
/// within `zone`: a Dma32 request fails rather than falling back to
/// Normal, like Linux's `GFP_DMA32`.
pub fn alloc_pages_on_ctx_zoned(
    node: usize,
    zone: buddy::Zone,
    order: u8,
    ctx: AllocContext,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_block_from(node, zone, order, ctx, true)
}

/// [`alloc_pages_on_ctx_zoned`]. `last`: the caller has no other zone to ask, so that
/// memory which can be refused is reclaimed for in place ([`reserve_or_reclaim`]).
fn alloc_block_from(
    node: usize,
    zone: buddy::Zone,
    order: u8,
    ctx: AllocContext,
    last: bool,
) -> Result<PhysFrame, FrameAllocError> {
    crate::leaf_lock::assert_none_held("frame allocation");
    if order > MAX_ORDER {
        return Err(FrameAllocError::Exhausted);
    }
    let flags = crate::context::alloc_flags();
    make_room_first(node, zone, 1 << order, ctx);
    // One atomic claim for the whole block against the caller's floor in
    // `zone`, which is where the block comes from. A
    // non-kernel block that only fails the claim because slab frames are
    // parked gets the slab-reclaim retry `block_leaves_min` used to give
    // the plain check, then claims again.
    let claim = if last {
        reserve_or_reclaim(ctx, node, zone, 1usize << order, false)
    } else {
        reserve_permits_zoned(ctx, node, zone, 1usize << order, false)
    };
    let _claim = match claim {
        Ok(claim) => claim,
        Err(error) => {
            // A failed Normal claim can still be served by Dma32. Try
            // that zone before entering direct slab reclaim as well.
            if last
                && !ctx.may_use_reserve()
                && flags.may_reclaim()
                && crate::slab::reclaim_empty_frames_to_buddy(SLAB_DIRECT_RECLAIM_PAGES) > 0
            {
                reserve_permits_zoned(ctx, node, zone, 1usize << order, false)?
            } else {
                return Err(error);
            }
        }
    };
    // Memory-cgroup accounting: a user block is charged whole before it is
    // allocated and the charge is recorded on its head frame; a kernel block
    // is not charged.
    let charge_bytes = PAGE_SIZE << order;
    let charge = match charge_user_alloc(ctx, node, charge_bytes) {
        Ok(charge) => charge,
        Err(error) => {
            note_block_failure(order, BLOCK_FAIL_CHARGE);
            return Err(error);
        }
    };
    let r = alloc_pages_on_inner_zoned(node, zone, order, ctx.migrate_type());
    // Return empty slab frames to the buddy before trying anything more
    // expensive: the slab hoards emptied frames per size-class rather than
    // freeing them to the buddy (see `slab::reclaim_empty_frames_to_buddy`), so
    // a higher-order allocation can fail on a system that is mostly free. The
    // reclaim is context-gated (IRQ / spinlock / x86 IRQ-masked callers defer
    // to background reclaim instead of unmapping domain pages under a lock
    // they may hold); slab grow no longer masks IRQs across `alloc_frame`,
    // so a lock-free heap grow still unsticks inline. The freed frames
    // additionally give compaction more room to coalesce.
    let r = if r.is_err()
        && flags.may_reclaim()
        && crate::slab::reclaim_empty_frames_to_buddy(SLAB_DIRECT_RECLAIM_PAGES) > 0
    {
        alloc_pages_on_inner_zoned(node, zone, order, ctx.migrate_type())
    } else {
        r
    };
    // Direct compaction: a higher-order allocation that ran out of contiguous
    // blocks may succeed after migrating movable pages together. Compact this
    // node once and retry before giving up. `direct_compact` itself rejects
    // IRQ-masked callers, so allocations made under an IRQ-safe metadata lock
    // fall through to their caller's non-contiguous/failure path rather than
    // recursively entering migration while that metadata is locked.
    // Every node's per-CPU caches, not only the preferred node's (which the
    // inner path drained already): a NUMA fallback or a block whose buddies
    // sit in another node's caches needs them back in the zones too. The
    // drain takes every CPU's cache lock and each zone lock in turn, so it
    // is gated exactly like compaction below: a caller holding an IRQ-safe
    // metadata lock (an IOMMU paging lock, a DMA registry) whose peer holds
    // a cache/zone lock and waits for that metadata would otherwise close
    // a deadlock cycle. Gated callers fail fast (Linux `GFP_ATOMIC` never
    // drains or compacts) and their caller retries from sleepable context.
    // An atomic/memalloc allocation likewise does not pay the drain under
    // its caller's lock.
    let r = if r.is_err() && flags.may_reclaim() && drain_compaction_gate_open() {
        drain_all_frame_caches();
        alloc_pages_on_inner_zoned(node, zone, order, ctx.migrate_type())
    } else {
        r
    };
    let r = retry_after_direct_compaction(r, node, zone, order, ctx.migrate_type());
    if r.is_err() {
        note_block_failure(order, BLOCK_FAIL_BUDDY);
        note_masked_alloc_failure(zone, order);
    }
    commit_user_charge(charge, &r, charge_bytes);
    r
}

/// Why the most recent page allocation of the kernel failed, or one of
/// `alloc_pages_on_ctx`: the cgroup charge was refused, no zone had a block
/// after all that the caller may do for one, the block would have come out of
/// the reserve for atomic callers, or a zone's lock was taken where an atomic
/// caller cannot wait for it.
const BLOCK_FAIL_CHARGE: u64 = 1;
const BLOCK_FAIL_BUDDY: u64 = 2;
const BLOCK_FAIL_RESERVE: u64 = 3;
const BLOCK_FAIL_BUSY: u64 = 4;
/// `reason << 8 | order` of the last failed block allocation; 0 = none yet.
static LAST_BLOCK_FAILURE: AtomicU64 = AtomicU64::new(0);

#[cold]
fn note_block_failure(order: u8, reason: u64) {
    LAST_BLOCK_FAILURE.store(reason << 8 | u64::from(order), Ordering::Relaxed);
}

/// Masked-allocation failures since boot, per (zone, order): how many
/// times a request that could only be served from `zone` found no block
/// of `order` there after the full retry ladder (slab reclaim, cache
/// drain, compaction). `alloc_pages_below` counts here only when the
/// mask admits Dma32 alone (a wider limit could also be served from
/// Normal, so its failure is not attributable to one zone);
/// `alloc_pages_on_ctx_zoned` counts under its requested zone. Read
/// via [`masked_alloc_failures`]; the Dma32-exhaustion fixture asserts
/// it moves. (Design §2.8: no in-tree counter reported below-mask
/// free-block counts before this.)
static MASKED_ALLOC_FAILURES: [[AtomicU64; BUDDY_ORDER_COUNT]; buddy::NUM_ZONES] =
    [const { [const { AtomicU64::new(0) }; BUDDY_ORDER_COUNT] }; buddy::NUM_ZONES];

/// Masked-allocation failures for `zone` at `order` since boot.
/// `order > MAX_ORDER` reads 0.
pub fn masked_alloc_failures(zone: buddy::Zone, order: u8) -> u64 {
    if order as usize >= BUDDY_ORDER_COUNT {
        return 0;
    }
    MASKED_ALLOC_FAILURES[zone.index()][order as usize].load(Ordering::Relaxed)
}

#[cold]
fn note_masked_alloc_failure(zone: buddy::Zone, order: u8) {
    if (order as usize) < BUDDY_ORDER_COUNT {
        MASKED_ALLOC_FAILURES[zone.index()][order as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether the `alloc_pages` slow path may drain per-CPU frame caches
/// or run direct compaction: only from a context that holds no IRQ-safe
/// spinlock and is not servicing an IRQ/trap. Both operations take
/// locks a peer may hold while waiting for a lock this caller holds
/// (cache/zone locks for the drain; region/rmap locks — and further
/// allocation — for compaction), so running either under a metadata
/// lock is a lock-order inversion waiting for the right peer. This is
/// the `GFP_ATOMIC` boundary: gated allocations fail fast instead.
/// `may_hold_spinlock` is the precise predicate where locks are
/// counted (aarch64) and the IRQ-mask approximation where they are
/// not (x86_64: IRQs off means a lock may be held).
fn drain_compaction_gate_open() -> bool {
    let open = !crate::context::inline_reclaim_unsafe() && !narf_lib::context::in_trap_handler();
    if !open {
        DRAIN_COMPACTION_GATED.fetch_add(1, Ordering::Relaxed);
    }
    open
}

/// Slow-path drain/compaction attempts refused by
/// [`drain_compaction_gate_open`] since boot. A rising count under a
/// workload that then fails allocations is the signal that a caller
/// is allocating contiguous pages under a lock and should move the
/// allocation out (claim/install) instead.
static DRAIN_COMPACTION_GATED: AtomicU64 = AtomicU64::new(0);

/// Read [`DRAIN_COMPACTION_GATED`].
pub fn drain_compaction_gated() -> u64 {
    DRAIN_COMPACTION_GATED.load(Ordering::Relaxed)
}

/// If a higher-order allocation failed, run synchronous direct compaction on
/// `node` and retry the allocation once.
fn retry_after_direct_compaction(
    r: Result<PhysFrame, FrameAllocError>,
    node: usize,
    zone: buddy::Zone,
    order: u8,
    mt: buddy::MigrateType,
) -> Result<PhysFrame, FrameAllocError> {
    if r.is_ok() || order == 0 || !drain_compaction_gate_open() {
        return r;
    }
    let node = node.min(MAX_NUMA_NODES - 1);
    let Some(moved) = crate::migrate::try_direct_compact(node, order as usize) else {
        return r;
    };
    count_event(VmEvent::Compactstall, 1);
    let r = if moved > 0 {
        alloc_pages_on_inner_zoned(node, zone, order, mt)
    } else {
        r
    };
    let end = if r.is_ok() {
        VmEvent::Compactsuccess
    } else {
        VmEvent::Compactfail
    };
    count_event(end, 1);
    r
}

/// Whether any managed RAM sits at or above 4 GiB, set once in
/// `init_from_map` from the boot-donated ranges. The default allocation
/// zone depends on it (see `default_zone`).
static NORMAL_HAS_RAM: AtomicBool = AtomicBool::new(true);

/// The zone ordinary (default) allocations draw from: `Normal` when the
/// machine has RAM above 4 GiB, `Dma32` when it does not — there the
/// Normal zone is empty by construction and a Normal default would fail
/// every allocation (red main 2026-12-05: every boot panicked on the
/// first heap allocation after slab promotion on 1–2 GiB guests, where
/// all RAM is below 4 GiB). While the early-phys ceiling is in force the
/// direct map covers only sub-4 GiB RAM, so the default is Dma32 there
/// too — the scalar path never applied `effective_zone`, which is why the
/// aarch64 boot failed with the ceiling still in force while the
/// multi-frame path would have remapped. Explicit
/// `alloc_pages_zoned(Normal)` requests stay strict and are unaffected:
/// only the default changes, so zone isolation still holds and
/// `smoke_zone_isolation` still skips on small guests. Hotplug that
/// later adds RAM above 4 GiB does not move the default; that is
/// conservative (a Dma32 frame serves every consumer) and matches the
/// pre-zoning allocator, which drew from one pool.
pub(crate) fn default_zone() -> buddy::Zone {
    if buddy::early_ceiling_frame() != u64::MAX || !NORMAL_HAS_RAM.load(Ordering::Acquire) {
        buddy::Zone::Dma32
    } else {
        buddy::Zone::Normal
    }
}

/// The zone an allocation from `zone` actually draws from right now.
/// While the early-phys ceiling is in force the direct map covers only
/// sub-4 GiB RAM, so a Normal request is served from Dma32 — the only
/// mapped RAM — exactly as the pre-zone allocator served every request
/// below the ceiling. Once the ceiling lifts (`release_early_ceiling`,
/// after `init_mmu`), Normal serves from Normal and Dma32 is reserved
/// for 32-bit DMA. Dma32 requests are unaffected either way.
fn effective_zone(zone: buddy::Zone) -> buddy::Zone {
    if zone == buddy::Zone::Normal && buddy::early_ceiling_frame() != u64::MAX {
        buddy::Zone::Dma32
    } else {
        zone
    }
}

fn alloc_pages_on_inner_zoned(
    node: usize,
    zone: buddy::Zone,
    order: u8,
    mt: buddy::MigrateType,
) -> Result<PhysFrame, FrameAllocError> {
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return Err(FrameAllocError::Uninitialised);
    }
    let zone = effective_zone(zone);
    let preferred = node.min(MAX_NUMA_NODES - 1);
    let numa_aware = ALLOC.numa_aware.load(Ordering::Acquire);
    let zone_idx = if numa_aware { preferred } else { 0 };
    if order == 0 {
        let frame = if numa_aware {
            alloc_order0_near(preferred, zone)
        } else {
            let frame = alloc_order0_on(0, zone);
            if let Some(frame) = frame {
                account_allocation(preferred, 0, buddy::frame_no(frame), 0);
            }
            frame
        };
        return frame.ok_or(FrameAllocError::Exhausted);
    }
    let ceil = buddy::early_ceiling_frame();
    let try_alloc = |z: &mut BuddyZone| -> Option<u64> {
        if ceil == u64::MAX {
            z.alloc_mt(order, mt)
        } else {
            z.alloc_below_mt(order, ceil, mt)
        }
    };
    if order == 1 && mt == buddy::MigrateType::Unmovable {
        if let Some(frame) = alloc_cached_pair(zone_idx, zone) {
            account_allocation(preferred, zone_idx, buddy::frame_no(frame), 1);
            return Ok(frame);
        }
    }
    let first_try = {
        let mut buddy_zone = lock_zone(zone_idx, zone);
        try_alloc(&mut buddy_zone)
    };
    if let Some(no) = first_try.or_else(|| {
        drain_compaction_gate_open()
            .then(|| with_node_zone_caches_drained(zone_idx, zone, |z| try_alloc(z)))
            .flatten()
    }) {
        account_allocated_frames(zone_idx, 1usize << order);
        account_allocation(preferred, zone_idx, no, order);
        return Ok(buddy::frame_from_no(no));
    }
    if !numa_aware {
        return Err(FrameAllocError::Exhausted);
    }
    // Nearest-first cross-node fallback (see buddy_alloc_frame_on).
    let mut fallback_nodes = [0usize; MAX_NUMA_NODES];
    let n = fallback_order(preferred, &mut fallback_nodes);
    for &i in &fallback_nodes[..n] {
        if order == 1 && mt == buddy::MigrateType::Unmovable {
            if let Some(frame) = alloc_cached_pair(i, zone) {
                account_allocation(preferred, i, buddy::frame_no(frame), 1);
                return Ok(frame);
            }
        }
        let first_try = {
            let mut buddy_zone = lock_zone(i, zone);
            try_alloc(&mut buddy_zone)
        };
        // Cross-node drain is try-locked: a contended remote drain phase
        // (compaction running there) makes this node a miss rather than
        // spinning IRQ-off against it. The drain/compaction gate applies
        // first: under an IRQ-safe metadata lock even a try drain takes
        // cache/zone locks a peer may hold while waiting for that lock.
        if let Some(no) = first_try.or_else(|| {
            drain_compaction_gate_open()
                .then(|| with_node_zone_caches_drained_try(i, zone, |z| try_alloc(z)).flatten())
                .flatten()
        }) {
            account_allocated_frames(i, 1usize << order);
            account_allocation(preferred, i, no, order);
            return Ok(buddy::frame_from_no(no));
        }
    }
    Err(FrameAllocError::Exhausted)
}

/// Allocate a contiguous kernel (UNMOVABLE) block of `1 << order`
/// frames lying entirely at or below physical address `limit_phys`
/// (inclusive: every byte of the block is `<= limit_phys`), searching
/// every online node's zone. This is the frame-level half of Linux's
/// `dma_set_coherent_mask` + `dma_alloc_coherent` contract for a
/// device whose coherent DMA mask is `limit_phys` (e.g. 32-bit masks:
/// `limit_phys = 0xffff_ffff`).
///
/// Serves from the Dma32 zone of each node; a limit that admits frames
/// at or above 4 GiB also tries the Normal zone of each node. A 32-bit
/// request therefore never dips into Normal, and never returns a frame
/// above the limit.
///
/// Returns `Exhausted` — never a frame above the limit — when no block
/// fits, including when `limit_phys` lies below all managed RAM. The
/// early boot ceiling, if still in force, is honoured too. Free with
/// [`free_pages`].
pub fn alloc_pages_below(order: u8, limit_phys: u64) -> Result<PhysFrame, FrameAllocError> {
    alloc_pages_below_on(current_cpu_node(), order, limit_phys)
}

/// [`alloc_pages_below`] preferring `preferred` node (Linux
/// `dev_to_node` for a DMA device, the current CPU's node
/// otherwise): the preferred node is tried first and the rest in
/// NUMA-distance order, instead of ascending node id — a masked
/// coherent allocation for a device on node 1 no longer lands on
/// node 0 merely because it sorts first.
///
/// A task that may sleep reclaims and waits a number of times before it is refused, but
/// has no process killed for memory that has to lie below a limit.
pub fn alloc_pages_below_on(
    preferred: usize,
    order: u8,
    limit_phys: u64,
) -> Result<PhysFrame, FrameAllocError> {
    crate::slowpath::might_reclaim();
    let first = alloc_pages_below_once(preferred, order, limit_phys);
    if order > MAX_ORDER || !matches!(first, Err(FrameAllocError::Exhausted)) {
        return first;
    }
    let Some(waiter) = crate::slowpath::waiter() else {
        return first;
    };
    let wanted = crate::slowpath::Wanted {
        node: reclaim_node(preferred),
        order,
        low: limit_phys < managed_phys_end(),
    };
    crate::slowpath::alloc(waiter, wanted, &mut |_| {
        alloc_pages_below_once(preferred, order, limit_phys)
    })
}

/// One attempt of [`alloc_pages_below_on`].
fn alloc_pages_below_once(
    preferred: usize,
    order: u8,
    limit_phys: u64,
) -> Result<PhysFrame, FrameAllocError> {
    if order > MAX_ORDER {
        return Err(FrameAllocError::Exhausted);
    }
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return Err(FrameAllocError::Uninitialised);
    }
    // One past the last frame number whose final byte is <= limit_phys.
    let mut ceil = (limit_phys >> PAGE_SHIFT).saturating_add(1);
    if limit_phys & (PAGE_SIZE - 1) != PAGE_SIZE - 1 {
        // A partial last page cannot hold a whole frame.
        ceil -= 1;
    }
    ceil = ceil.min(buddy::early_ceiling_frame());
    if ceil == 0 {
        return Err(FrameAllocError::Exhausted);
    }
    // Kernel (DMA) memory: not charged to any cgroup.
    let preferred = preferred.min(MAX_NUMA_NODES - 1);
    let mt = AllocContext::Kernel.migrate_type();
    let try_alloc = |z: &mut BuddyZone| z.alloc_below_mt(order, ceil, mt);
    // A Normal block's first frame is at or above the Dma32 limit, so
    // the Normal zone can only serve when the ceiling admits such a
    // frame. A 32-bit mask never reaches it.
    let try_normal = ceil > buddy::Zone::DMA32_LIMIT_FRAME;
    let flags = crate::context::alloc_flags();
    let pages = 1usize << order;
    // Atomic headroom claim for the whole block, held across the scan: a
    // wide-mask request leaves Normal's `min` intact (device buffers are
    // `GFP_KERNEL`), a true 32-bit request may draw Dma32's reserve but
    // leaves the atomic headroom. Atomic/memalloc callers claim nothing.
    // Without the claim, concurrent masked allocations check-then-allocate
    // past both floors together.
    let _claim = if flags.contains(crate::context::AllocFlags::ATOMIC)
        || flags.contains(crate::context::AllocFlags::MEMALLOC)
    {
        ReserveClaim::INERT
    } else {
        let (claim_zone, floor) = if try_normal {
            (
                buddy::Zone::Normal,
                crate::reclaim::watermark_min_zone(buddy::Zone::Normal),
            )
        } else {
            (buddy::Zone::Dma32, atomic_reserve_floor(buddy::Zone::Dma32))
        };
        match claim_zone_headroom(claim_zone, pages, floor) {
            Some(claim) => claim,
            None => {
                crate::reclaim::request_reclaim(preferred, pages);
                if !try_normal {
                    note_masked_alloc_failure(buddy::Zone::Dma32, order);
                }
                return Err(FrameAllocError::Exhausted);
            }
        }
    };
    // Try Dma32 first, then Normal (when eligible), on one node, with a
    // cache drain before giving up on the node.
    let try_node = |node: usize, drain: bool| -> Option<u64> {
        for z in 0..buddy::NUM_ZONES {
            let zone = buddy::Zone::from_index(z);
            if zone == buddy::Zone::Normal && !try_normal {
                continue;
            }
            // Lowmem reserve, Dma32 leg: a request that could be served
            // from Normal must not take Dma32 frames once Dma32 free
            // would breach min + the reserve — it takes Normal instead.
            // A true 32-bit request (no Normal leg) is never gated: the
            // reserve is the DMA32 consumers' to use.
            if zone == buddy::Zone::Dma32
                && try_normal
                && crate::reclaim::dma32_leg_blocked_by_reserve(order)
            {
                continue;
            }
            // Normal leg: a device's buffer leaves the `min` reserve of the
            // zone alone, as with Linux's GFP_KERNEL.
            if zone == buddy::Zone::Normal
                && crate::reclaim::zone_alloc_breaches_min(buddy::Zone::Normal, order)
            {
                continue;
            }
            let first_try = try_alloc(&mut lock_zone(node, zone));
            // Own node's drain blocks; a remote node's is try-locked so a
            // compaction/drain there is a miss, not an IRQ-off spin. Either
            // drain is gated: under an IRQ-safe metadata lock it takes
            // cache/zone locks a peer may hold while waiting for that lock,
            // so a gated caller gets no drain at all, not the try variant.
            let hit = if drain && first_try.is_none() && drain_compaction_gate_open() {
                if node == preferred {
                    with_node_zone_caches_drained(node, zone, |zb| try_alloc(zb))
                } else {
                    with_node_zone_caches_drained_try(node, zone, |zb| try_alloc(zb)).flatten()
                }
            } else {
                first_try
            };
            if let Some(no) = hit {
                return Some(no);
            }
        }
        None
    };
    // Zone 0 holds everything until `rebalance_to_topology` runs.
    // The node scan repeats while slab reclaim makes progress: one
    // bounded reclaim (`SLAB_DIRECT_RECLAIM_PAGES`) can leave
    // reclaimable frames behind, so a single pass can report
    // `Exhausted` while a later call — reclaiming the next batch —
    // succeeds. That made a masked-allocation failure unstable: on
    // the 1 GiB aarch64 guest (CI run 47671819735) the Dma32
    // order-8 drain's terminal failure was followed by a successful
    // order-8 allocation from the next call's fresh reclaim. The scan
    // therefore repeats — but capped: masked allocations run under device
    // locks, and reclaim-to-exhaustion made their latency (and IRQ-off
    // drain work) proportional to everything the slab had parked. After
    // `MAX_BELOW_RECLAIM_PASSES` the failure is reported and kswapd is
    // woken to keep reclaiming; a retry then succeeds. Each pass
    // re-checks the buddy first, so a block freed into place exits
    // immediately. No slab reclaim at all under NoFs/NoIo/Atomic/memalloc.
    // Preferred node first, then nearest-first fallback; offline
    // nodes are skipped (node 0 always counts, as before, for the
    // pre-topology state where everything sits there).
    const MAX_BELOW_RECLAIM_PASSES: usize = 8;
    let mut scan = [0usize; MAX_NUMA_NODES];
    scan[0] = preferred;
    let scan_len = 1 + fallback_order(preferred, &mut scan[1..]);
    for _pass in 0..MAX_BELOW_RECLAIM_PASSES {
        let online = online_node_mask() | 1;
        let mut reclaimed = false;
        for &node in &scan[..scan_len] {
            if online & (1u64 << node) == 0 {
                continue;
            }
            if let Some(no) = try_node(node, false).or_else(|| try_node(node, true)) {
                account_allocated_frames(node, 1usize << order);
                account_allocation(preferred, node, no, order);
                return Ok(buddy::frame_from_no(no));
            }
            // The slab hoards emptied frames per size class instead of freeing
            // them to the buddy (see `slab::reclaim_empty_frames_to_buddy`), so
            // a masked allocation can fail while free memory sits parked in the
            // slab — the same trap `alloc_pages_on_ctx` and
            // `alloc_frame_on_inner_ctx` already close with a direct-reclaim
            // retry. Reclaimed frames land in the per-CPU caches (`free_frame`
            // routes order-0 frees there), so drain them into the zone before
            // retrying; without the drain the retry would look in the same
            // empty zone and fail again.
            if flags.may_reclaim()
                && crate::slab::reclaim_empty_frames_to_buddy(SLAB_DIRECT_RECLAIM_PAGES) > 0
            {
                reclaimed = true;
                if let Some(no) = try_node(node, true) {
                    account_allocated_frames(node, 1usize << order);
                    account_allocation(preferred, node, no, order);
                    return Ok(buddy::frame_from_no(no));
                }
            }
        }
        if !reclaimed {
            break;
        }
    }
    // Every failure wakes the reclaimer (not only a reserve refusal: a
    // plain Dma32 exhaustion previously woke nobody, so the reserve stayed
    // drained until some other allocation happened to ask). The request
    // pends a wake bit safely under the caller's lock.
    if !flags.contains(crate::context::AllocFlags::MEMALLOC) {
        crate::reclaim::request_reclaim(preferred, pages);
    }
    // A 32-bit mask admits Dma32 alone, so this is a Dma32 exhaustion:
    // count it. A wider limit could have been served from either zone,
    // so its failure is not attributable to one zone and is not counted
    // here.
    if !try_normal {
        note_masked_alloc_failure(buddy::Zone::Dma32, order);
    }
    Err(FrameAllocError::Exhausted)
}

/// Free a contiguous block of `1 << order` frames previously returned
/// from `alloc_pages_on` (the kernel/UNMOVABLE default).
pub fn free_pages(frame: PhysFrame, order: u8) {
    free_pages_ctx(frame, order, AllocContext::Kernel);
}

/// Free a contiguous block classified by `ctx`, so the block returns to
/// the migratetype partition it was allocated from. A block allocated via
/// [`alloc_pages_on_ctx`] MUST be freed with the matching `ctx`: NARF has
/// no per-frame migratetype record (no pageblock bitmap yet), so the
/// caller supplies the mobility, and a mismatch would misfile the block
/// into the wrong partition (harmless for correctness — the free lists
/// only group, they don't gate reuse — but it would blur the grouping).
pub fn free_pages_ctx(frame: PhysFrame, order: u8, ctx: AllocContext) {
    if order > MAX_ORDER {
        return;
    }
    free_block(frame, order, ctx.migrate_type());
}

/// Return a `1 << order` block to its node: the body of [`free_pages_ctx`],
/// and the release for blocks taken with `alloc_pages_on_inner` and so never
/// charged to a memory cgroup (their record is empty, so nothing is
/// uncharged) unless [`crate::kmem`] did it.
fn free_block(frame: PhysFrame, order: u8, mt: buddy::MigrateType) {
    crate::leaf_lock::assert_none_held("frame free");
    let phys = frame.start_address().raw();
    if phys >= LOW_RESERVED_BYTES {
        // Return whatever memory-cgroup charge the block's allocation
        // recorded (none for kernel memory) to the cgroup it was charged
        // to. Before publication: after the block reaches a cache/free
        // list another CPU may reallocate and recharge it, and a later
        // take would steal the new owner's record. The take is a swap,
        // so a refused double free reads back 0.
        uncharge_freed_block(frame.start_address(), PAGE_SIZE << order);
    }
    if phys < LOW_RESERVED_BYTES {
        // Refusing the free is safer than corrupting the buddy by
        // pushing a frame that was never legitimately donated.
        // (donate_range masks below 1 MiB at boot; any lower phys
        // here came from a stale page-table addr or bad pointer.)
        return;
    }
    let node = phys_to_node(phys);
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return;
    }
    let zone_idx = if ALLOC.numa_aware.load(Ordering::Acquire) {
        node
    } else {
        0
    };
    let frame_no = buddy::frame_no(frame);
    // The zone is the frame's address: a Dma32 block returns to the
    // Dma32 zone (and its cache), a Normal block to Normal.
    let zone = buddy::Zone::of_frame(frame_no);
    let cached = match order {
        0 => free_order0_to_cache(zone_idx, zone, frame_no),
        1 if mt == buddy::MigrateType::Unmovable => free_pair_to_cache(zone_idx, zone, frame_no),
        _ => CacheFree::Declined,
    };
    match cached {
        CacheFree::Cached => {
            account_freed_frames(zone_idx, 1usize << order);
            // The pair path's own return count (kernel-test only):
            // `free_block` is the single funnel for `free_pages(...,
            // 1)`, so this mirrors its `account_freed_frames` credit
            // 1:1 — an installed pair reached a cache or a zone.
            #[cfg(feature = "kernel-test")]
            if order == 1 {
                PAIR_CACHE_FREES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // Dropped and counted by the cache.
        CacheFree::AlreadyFree => {}
        CacheFree::Declined => {
            match lock_zone(zone_idx, zone).try_free_checked(frame_no, order, mt) {
                Ok(()) => {
                    account_freed_frames(zone_idx, 1usize << order);
                    #[cfg(feature = "kernel-test")]
                    if order == 1 {
                        PAIR_CACHE_FREES.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(refusal) => note_refused_free(frame_no, order, refusal),
            }
        }
    }
}

/// Return a previously-allocated frame to the pool. Dispatches
/// through the installed `FrameAlloc`. The default buddy impl
/// routes the frame to its NUMA node's zone; alternative impls
/// (e.g. `BumpFrameAlloc`) may treat this as a no-op or return
/// `NotSupported` via their `try_*` variant.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn free_frame(f: PhysFrame) {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_free_caller(core::panic::Location::caller());
    if let Some(a) = current_alloc() {
        a.free_frame(f);
    }
}

/// Reserve a fully-free physical frame range: pull it out of the buddy free
/// lists so a later allocation can't hand it out. Returns `false` WITHOUT
/// mutation if any frame in the range is already allocated. The range must lie
/// within a single NUMA node's zone (a buddy block always does).
///
/// Memory compaction uses this to hold migration destinations OUTSIDE the block
/// it is evacuating (and to re-hold each just-migrated frame), so migration
/// never lands a page back in the block being freed. Balance with
/// [`free_movable_range`].
pub fn reserve_frame_range(base: PhysAddr, count: u64) -> bool {
    // Misaligned, low-reserved, wrapping, or zone-crossing ranges are
    // refused whole — never silently truncated to a frame boundary.
    if count == 0 || base.raw() & (PAGE_SIZE - 1) != 0 || base.raw() < LOW_RESERVED_BYTES {
        return false;
    }
    let node = node_for_phys(base.raw());
    let first_frame = base.raw() >> 12;
    let Some(last_frame) = first_frame.checked_add(count - 1) else {
        return false;
    };
    // A compaction range is one buddy block, which never straddles the
    // 4 GiB boundary, so the whole range is in one zone.
    if buddy::Zone::of_frame(first_frame) != buddy::Zone::of_frame(last_frame) {
        return false;
    }
    let zone = buddy::Zone::of_frame(first_frame);
    let removed = lock_zone(node, zone).remove_free_range(first_frame, count);
    if removed {
        // Handed out like allocations, one order-0 frame each: compaction
        // frees them that way (`free_movable_range`).
        for offset in 0..count {
            FRAME_INDEX.mark_allocated(first_frame + offset, 0, node);
        }
        // Exact-range reservation claims free pages just like allocation.
        // Compaction may publish them as live migration destinations; leaving
        // their audit bits free makes that owner's eventual release look like
        // a double free. Hot-remove uses remove_free_range directly instead.
        #[cfg(feature = "frame-alloc-audit")]
        for offset in 0..count {
            buddy::audit_cached_alloc(first_frame + offset);
        }
        account_allocated_frames(node, count as usize);
    }
    removed
}

/// Return a range previously taken with [`reserve_frame_range`] (or a run of
/// freshly-evacuated frames) to the buddy as MOVABLE order-0 frames, coalescing
/// with free buddies. Compaction releases a fully-evacuated block this way so it
/// coalesces up to a higher order. The whole run must lie in one node's zone.
pub fn free_movable_range(base: PhysAddr, count: u64) {
    // Misaligned, low-reserved, wrapping, or zone-crossing ranges are
    // refused whole (leaked) — never truncated to a frame boundary.
    if count == 0 || base.raw() & (PAGE_SIZE - 1) != 0 || base.raw() < LOW_RESERVED_BYTES {
        return;
    }
    let node = node_for_phys(base.raw());
    let first_frame = base.raw() >> 12;
    let Some(end) = first_frame.checked_add(count) else {
        return;
    };
    // A compaction run is one buddy block, which never straddles the
    // 4 GiB boundary, so the whole run is in one zone.
    if buddy::Zone::of_frame(first_frame) != buddy::Zone::of_frame(end - 1) {
        return;
    }
    // A frame leaving here must not keep a memory-cgroup record: the
    // next owner would otherwise uncharge a cgroup it was never
    // charged to. Taken before publication (swap semantics: a refused
    // frame's record reads back 0 for its real owner's free only if
    // nobody recharged it meanwhile — the pre-existing contract).
    for frame in first_frame..end {
        uncharge_freed_block(PhysAddr::new(frame << PAGE_SHIFT), PAGE_SIZE);
    }
    let mut freed = 0usize;
    let mut next = first_frame;
    let zone = buddy::Zone::of_frame(first_frame);
    // `FRAME_RETURN_CHUNK` frames per zone-lock hold, like every other free.
    // Compaction's own runs are a few frames and stay one hold, as before.
    while next < end {
        let stop = end.min(next + FRAME_RETURN_CHUNK as u64);
        let mut guard = lock_zone(node, zone);
        for frame in next..stop {
            match guard.try_free_checked(frame, 0, buddy::MigrateType::Movable) {
                Ok(()) => freed += 1,
                Err(refusal) => note_refused_free(frame, 0, refusal),
            }
        }
        drop(guard);
        next = stop;
    }
    account_freed_frames(node, freed);
}

/// Invalid compaction ranges are refused whole: misaligned,
/// low-reserved, wrapping, and zone-crossing inputs reserve nothing
/// and free nothing (previously misaligned bases were silently
/// truncated and zone crossing was a debug-only assert).
fn smoke_frame_invalid_ranges_are_refused() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if !allocator_initialised() {
        return TestResult::Skip("allocator not initialised");
    }
    // Misaligned base.
    if reserve_frame_range(PhysAddr::new(0x10_0800), 4) {
        return TestResult::Fail("misaligned reserve accepted");
    }
    // Low-reserved base.
    if reserve_frame_range(PhysAddr::new(0x8000), 4) {
        return TestResult::Fail("low-reserved reserve accepted");
    }
    // Wrapping count.
    if reserve_frame_range(PhysAddr::new(0x10_0000), u64::MAX) {
        return TestResult::Fail("wrapping reserve accepted");
    }
    // Zone-crossing: last Dma32 frame plus one Normal frame.
    let crossing = PhysAddr::new((1u64 << 32) - PAGE_SIZE);
    if reserve_frame_range(crossing, 2) {
        return TestResult::Fail("zone-crossing reserve accepted");
    }
    // The free side refuses the same shapes without freeing anything.
    free_movable_range(PhysAddr::new(0x10_0800), 4);
    free_movable_range(crossing, 2);
    free_movable_range(PhysAddr::new(0x10_0000), u64::MAX);
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_frame_invalid_ranges_are_refused);

/// Whether `init_from_map` has published the buddy. Boot-time carvers (the
/// hugepage pool) use it to tell their one pre-buddy call from later ones.
pub(crate) fn allocator_initialised() -> bool {
    ALLOC.initialised.load(Ordering::Acquire)
}

/// Hand a range that `init_from_map` excluded as reserved (a boot-carved
/// hugepage) to the buddy: Linux `mm/page_alloc.c::free_reserved_area`. The
/// range moves from `Reserved` to managed RAM — `MemTotal` already counts it.
///
/// Each naturally aligned block goes through the checked free, so a frame the
/// buddy already lists or another owner holds is refused rather than listed
/// twice. Returns whether every frame was released; a partial release keeps
/// the accounting of what was released.
pub(crate) fn release_reserved_range(base: PhysAddr, len: u64) -> bool {
    if len == 0 || base.raw() & (PAGE_SIZE - 1) != 0 || len & (PAGE_SIZE - 1) != 0 {
        return false;
    }
    if !ALLOC.initialised.load(Ordering::Acquire) || base.raw() < LOW_RESERVED_BYTES {
        return false;
    }
    let first_frame = base.raw() >> PAGE_SHIFT;
    let count = len >> PAGE_SHIFT;
    let zone = buddy::Zone::of_frame(first_frame);
    if buddy::Zone::of_frame(first_frame + count - 1) != zone {
        return false;
    }
    // Words for every frame first: this allocates, so no zone lock is held.
    let (covered, _) = cover_frames_with_state(first_frame, count, None);
    if !covered {
        return false;
    }
    let node = phys_to_node(base.raw());
    let zone_idx = if ALLOC.numa_aware.load(Ordering::Acquire) {
        node
    } else {
        0
    };
    let mut freed = 0usize;
    let mut next = first_frame;
    let end = first_frame + count;
    while next < end {
        let mut order = MAX_ORDER;
        while order > 0 && (next & ((1u64 << order) - 1) != 0 || next + (1u64 << order) > end) {
            order -= 1;
        }
        let mut guard = lock_zone(zone_idx, zone);
        match guard.try_free_checked(next, order, buddy::MigrateType::Movable) {
            Ok(()) => freed += 1usize << order,
            Err(refusal) => note_refused_free(next, order, refusal),
        }
        drop(guard);
        next += 1u64 << order;
    }
    account_freed_frames(zone_idx, freed);
    ALLOC.node_total_frames[zone_idx].fetch_add(freed, Ordering::Relaxed);
    ALLOC.node_total_frames_zoned[zone_idx][zone.index()].fetch_add(freed, Ordering::Relaxed);
    let _ = ALLOC
        .reserved_frames
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |r| {
            Some(r.saturating_sub(freed))
        });
    if freed > 0 {
        crate::reclaim::recompute_watermarks_after_hotplug();
    }
    freed as u64 == count
}

/// Return a vector of independently owned base frames through the installed
/// allocator. Alternative allocators inherit the scalar default; the buddy
/// implementation batches COW-refcount shard acquisition before returning
/// only last-owner frames to its NUMA caches/free lists.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn free_frame_batch(frames: &[PhysFrame]) {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_free_caller(core::panic::Location::caller());
    if let Some(allocator) = current_alloc() {
        allocator.free_frame_batch(frames);
    }
}

/// Free base frames addressed directly as `PhysAddr`, without first collecting
/// a region-sized `Vec<PhysFrame>`. Semantically identical to
/// [`free_frame_batch`] but allocation-free, so address-space teardown can hand
/// its backing list straight in even when memory is exhausted. Zero and
/// low-reserved entries are skipped, matching the `PhysFrame` path.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub fn free_phys_batch(phys_list: &[PhysAddr]) {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_free_caller(core::panic::Location::caller());
    if current_alloc().is_some() {
        buddy_free_phys_batch(phys_list);
    }
}

/// Return a batch whose frames are known to have exactly one owner and are not
/// present in the COW registry. Page-table teardown uses this after detaching
/// the final inactive root and removing every table ownership registration.
///
/// # Safety
/// Every input frame must be exclusively owned by the caller. In particular,
/// it must have no COW reference-count entry and no live page-table registry
/// entry. Violating this contract can make a still-owned frame reusable.
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub(crate) unsafe fn free_unique_frame_batch(frames: &[PhysFrame]) {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_free_caller(core::panic::Location::caller());
    if let Some(allocator) = current_alloc() {
        // SAFETY: forwarded from this function's caller contract.
        unsafe { allocator.free_unique_frame_batch(frames) };
    }
}

/// Allocation-free physical-address counterpart to
/// [`free_unique_frame_batch`]. Address-space teardown uses this for private
/// regions that have never acquired the `COW` provenance bit, so consulting
/// and sorting through the COW registry cannot change the ownership verdict.
/// Returns how many frames reached a cache or a zone.
///
/// # Safety
/// Every non-zero, non-reserved input frame must be exclusively owned by the
/// caller and absent from the COW and page-table ownership registries.
// Only caller today is `smoke_free_unique_phys_batch_spans_windows_without_leak`
// below, so this is dead outside the kernel-test build. The doc above says
// address-space teardown uses it; no such call site exists yet, so the `allow`
// is deliberately scoped to the non-test configs — the kernel-test build still
// dead-code-checks it, and wiring the documented teardown user will not need
// the attribute touched.
#[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
#[cfg_attr(feature = "frame-alloc-audit", track_caller)]
pub(crate) unsafe fn free_unique_phys_batch(phys_list: &[PhysAddr]) -> usize {
    #[cfg(feature = "frame-alloc-audit")]
    crate::buddy::audit_note_free_caller(core::panic::Location::caller());
    if current_alloc().is_none() {
        return 0;
    }
    // SAFETY: forwarded from this function's caller contract.
    unsafe { buddy_free_unique_phys_batch(phys_list) }
}

/// Buddy-backed implementation of `free_frame`.
///
/// COW interaction: if the frame has a refcount > 1 (multiple
/// `Arc<AddressSpace>`s share it via `clone_for_fork`), this call
/// only decrements — the actual return-to-bin happens when the
/// last reference drops. Frames that were never refcounted
/// (default for everything outside the COW path) are returned
/// immediately as before.
fn buddy_free_frame(f: PhysFrame) {
    crate::leaf_lock::assert_none_held("frame free");
    // Refuse low-mem phys before any state mutation. Frames below
    // `LOW_RESERVED_BYTES` are never legitimately donated to the
    // buddy (see `donate_range`), so any caller handing one to
    // `free_frame` has a bad source phys — typically a page-table
    // entry whose `addr()` mask resolved to a sentinel.
    if f.start_address().raw() < LOW_RESERVED_BYTES {
        return;
    }
    let left = cow::dec_ref(f.start_address());
    if left > 0 {
        // Other ASes still reference this frame; don't return it.
        if left == 1 {
            crate::swap_cache::reference_dropped(f.start_address());
        }
        return;
    }
    buddy_return_unreferenced_frame(f);
}

/// Return a frame after the caller has established that no COW owner remains.
/// This is the common accounting/scrub/NUMA path for scalar and batched free.
fn buddy_return_unreferenced_frame(f: PhysFrame) {
    buddy_prepare_unreferenced_frame(f.start_address());
    let Some((zone_idx, zone, frame_no)) = buddy_unreferenced_route(f) else {
        return;
    };
    match free_order0_to_cache(zone_idx, zone, frame_no) {
        CacheFree::Cached => account_freed_frames(zone_idx, 1),
        // Dropped and counted by the cache.
        CacheFree::AlreadyFree => {}
        CacheFree::Declined => {
            match lock_zone(zone_idx, zone).try_free_checked(
                frame_no,
                0,
                buddy::MigrateType::Unmovable,
            ) {
                Ok(()) => account_freed_frames(zone_idx, 1),
                Err(refusal) => note_refused_free(frame_no, 0, refusal),
            }
        }
    }
}

/// Complete work that must precede publication of a final-owner frame.
fn buddy_prepare_unreferenced_frame(phys: PhysAddr) {
    assert_unmapped(phys);
    // Memory-cgroup uncharge: only here, where the frame is genuinely
    // returned to the buddy — i.e. the COW refcount has reached 0 — does
    // it balance the single charge taken when the page was allocated. The
    // intermediate `dec_ref > 0` frees above (fork-shared pages) take no
    // uncharge, matching the fact that `clone_for_fork` `inc_ref`s
    // rather than re-allocating (no second charge was ever taken). The
    // charge goes back to the cgroup recorded on the frame, whichever task
    // is running now; a kernel frame has one only from `kmem`.
    uncharge_freed_block(phys, PAGE_SIZE);
    // Optional scrub of the frame's contents on its way back to the
    // buddy. The frame's COW refcount just hit 0 and it is NOT yet on
    // any free list, so we hold exclusive access — no lock needed and
    // no allocator can hand it out mid-scrub.
    scrub_freed_frame(phys);
}

/// [`buddy_prepare_unreferenced_frame`] for many. As in `folios_put_refs`, up to
/// [`crate::lru::BATCH`] of them leave the lists of reclaim under one hold of the lock, if
/// they are on those of one cgroup and node.
#[inline(never)]
fn buddy_prepare_unreferenced_frames(released: &[PhysAddr]) {
    for part in released.chunks(crate::lru::BATCH) {
        let mut words = [0u32; crate::lru::BATCH];
        for (word, &phys) in words.iter_mut().zip(part) {
            assert_unmapped(phys);
            *word = cow::take_frame_memcg(phys);
        }
        crate::lru::remove_all(part.iter().copied().zip(words));
        for (&phys, word) in part.iter().zip(words) {
            uncharge_freed_word(phys, word, PAGE_SIZE);
            scrub_freed_frame(phys);
        }
    }
}

/// A frame that nobody has any more is mapped nowhere.
#[inline]
fn assert_unmapped(phys: PhysAddr) {
    // DEBUG_VM analogue of Linux `free_pages_prepare`'s "nonzero mapcount"
    // `bad_page` check (mm/page_alloc.c): a frame genuinely returning to the
    // buddy (COW refcount just reached 0) must have no reverse-map owners. A
    // surviving owner means some unmap/teardown path returned the frame without
    // a paired `rmap::remove`, so the next allocation of this frame inherits a
    // stale (root, va) owner and corrupts every reverse-map-driven decision
    // (TLB shootdown, page migration, COW split) — and, in the test suite,
    // makes any rmap-sensitive test later handed the frame flake (the
    // long-standing shared-alias/mremap test flakiness).
    //
    // Perf: this takes the frame's rmap shard lock on every buddy free, so it
    // must NOT run in release. Gated exactly like Linux's DEBUG_VM: on under
    // `debug_assertions` (debug builds) and compiled out of release so
    // production pays nothing. `rmap-free-audit` additionally force-enables it
    // in a release-mode build (the default kernel-test suite runs release) for a
    // targeted hunt. Every teardown/reclaim path now retires its rmap owners
    // before returning a frame, so the whole memory suite runs clean under this
    // check — it stands as the permanent regression guard for the class.
    #[cfg(any(debug_assertions, feature = "rmap-free-audit"))]
    {
        let owners = crate::rmap::owner_count(phys);
        if owners != 0 {
            let mut first_va = u64::MAX;
            let mut first_root = 0u64;
            crate::rmap::for_each_owner(phys, |o| {
                if first_va == u64::MAX {
                    first_va = o.va.as_u64();
                    first_root = o.root.raw();
                }
            });
            // Capture the free-path return-address chain into the panic
            // message BEFORE panic! runs — the panic/format machinery would
            // otherwise bury the culprit under its own frames (the generic
            // stack-word scan only saw fmt/unwind frames). Walk our own stack
            // upward and collect words that look like kernel return addresses;
            // symbolize offline: static = runtime - kaslr_slide, then
            // `addr2line -e narf-frame`.
            let mut chain = alloc::string::String::new();
            {
                use core::fmt::Write as _;
                // Address of a stack local ≈ current rsp — portable, no asm.
                let anchor = 0u64;
                let sp = core::ptr::addr_of!(anchor) as u64;
                let mut hits = 0u32;
                for i in 0..256u64 {
                    if hits >= 40 {
                        break;
                    }
                    // SAFETY: reads our own stack within a bounded window.
                    let w = unsafe { core::ptr::read_volatile((sp + i * 8) as *const u64) };
                    if (0xffff_ffff_8000_0000..0xffff_ffff_ffff_0000).contains(&w) {
                        let _ = write!(chain, " {w:#x}");
                        hits += 1;
                    }
                }
            }
            panic!(
                "buddy free of {phys:?} with {owners} live rmap owner(s) \
                 (first root={first_root:#x} va={first_va:#x}): a teardown/free \
                 path returned this frame without rmap::remove (Linux bad_page: \
                 nonzero mapcount) chain:{chain}"
            );
        }
    }
    #[cfg(not(any(debug_assertions, feature = "rmap-free-audit")))]
    let _ = phys;
}

/// Resolve the allocator destination after final-owner accounting/scrub:
/// the NUMA node, the address zone the frame's address names, and the
/// frame number.
fn buddy_unreferenced_route(f: PhysFrame) -> Option<(usize, buddy::Zone, u64)> {
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return None;
    }
    let zone_idx = if ALLOC.numa_aware.load(Ordering::Acquire) {
        phys_to_node(f.start_address().raw())
    } else {
        0
    };
    let frame_no = buddy::frame_no(f);
    Some((zone_idx, buddy::Zone::of_frame(frame_no), frame_no))
}

/// Window size for the allocation-free batched free path. A whole
/// address-space teardown is processed in fixed windows of this many frames
/// so the transient stack storage is bounded regardless of the region size —
/// freeing memory must never allocate memory proportional to the amount being
/// freed. Each window still amortises COW-shard lock acquisition (one lock per
/// touched shard per window) and publishes through `FRAME_RETURN_CHUNK` spills.
/// Two such windows are on the deepest call path of the kernel, which
/// `build/frame-worst-path.txt` bounds.
const FREE_BATCH_WINDOW: usize = 64;

/// Return one window (`<= FREE_BATCH_WINDOW`) of already-filtered final-owner
/// candidates. No heap allocation occurs: released frames are collected into a
/// stack buffer, scrubbed, then published through fixed-size cache/zone chunks.
fn free_final_owner_window(valid: &[PhysAddr]) -> usize {
    debug_assert!(valid.len() <= FREE_BATCH_WINDOW);
    let mut released = [PhysAddr::new(0); FREE_BATCH_WINDOW];
    let mut released_len = 0usize;
    cow::dec_ref_batch_each(valid, |phys| {
        released[released_len] = phys;
        released_len += 1;
    });
    free_released_window(&released[..released_len])
}

/// The frames of a window each lost a reference. Those of the swap cache may be of no use
/// to anybody now. This is apart from the window so that it adds nothing to the deepest
/// path of the stack.
fn references_dropped(frames: &[PhysAddr]) {
    if crate::swap_cache::has_pages() {
        for &phys in frames {
            crate::swap_cache::reference_dropped(phys);
        }
    }
}

/// Prepare and publish one bounded window whose unique ownership is already
/// established. No COW registry lookup or allocation occurs here. Returns
/// how many of the window's frames reached a cache or a zone (a frame the
/// zone refuses is dropped, never counted).
fn free_released_window(released: &[PhysAddr]) -> usize {
    debug_assert!(released.len() <= FREE_BATCH_WINDOW);
    // From here no allocation is permitted: every entry has already lost its
    // final owner. Complete scalar-equivalent accounting/scrub with the COW
    // shard locks dropped, then publish through fixed-size stack chunks.
    buddy_prepare_unreferenced_frames(released);
    if !ALLOC.initialised.load(Ordering::Acquire) {
        return 0;
    }

    // Resolve each frame's node once (this used to be redone for every one of
    // the `MAX_NUMA_NODES` passes), and visit only the nodes that occur: a
    // window nearly always belongs to a single node.
    const _: () = assert!(MAX_NUMA_NODES <= u64::BITS as usize);
    let mut nodes = [0u8; FREE_BATCH_WINDOW];
    let mut present = 1u64;
    if ALLOC.numa_aware.load(Ordering::Acquire) {
        present = 0;
        for (slot, phys) in nodes.iter_mut().zip(released) {
            let node = phys_to_node(phys.raw());
            *slot = node as u8;
            present |= 1u64 << node;
        }
    }
    let mut total = 0usize;
    while present != 0 {
        let node = present.trailing_zeros() as usize;
        present &= present - 1;
        let mut chunk = [0u64; FRAME_RETURN_CHUNK];
        let mut chunk_len = 0usize;
        for (&phys, &frame_node) in released.iter().zip(&nodes) {
            if usize::from(frame_node) != node {
                continue;
            }
            chunk[chunk_len] = buddy::frame_no(PhysFrame::new(phys));
            chunk_len += 1;
            if chunk_len == FRAME_RETURN_CHUNK {
                let freed = free_order0_chunk_to_zone(node, &chunk);
                account_freed_frames(node, freed);
                total += freed;
                chunk_len = 0;
            }
        }
        let freed = free_order0_chunk_to_zone(node, &chunk[..chunk_len]);
        account_freed_frames(node, freed);
        total += freed;
    }
    total
}

/// Free a batch of order-0 frames through the bounded window machinery,
/// returning how many reached a cache or a zone. A shortfall means the
/// batch itself dropped a frame (a COW reference that never released, a
/// refused free, a sub-1 MiB address filtered above) — the count is the
/// batch path's own accounting, unlike `node_free`, which is node-wide
/// and moves with unrelated traffic on a live SMP guest.
fn buddy_free_frame_batch(frames: &[PhysFrame]) -> usize {
    let mut valid = [PhysAddr::new(0); FREE_BATCH_WINDOW];
    let mut valid_len = 0usize;
    let mut freed = 0usize;
    for frame in frames {
        let phys = frame.start_address();
        if phys.raw() < LOW_RESERVED_BYTES {
            continue;
        }
        valid[valid_len] = phys;
        valid_len += 1;
        if valid_len == FREE_BATCH_WINDOW {
            freed += free_final_owner_window(&valid[..valid_len]);
            references_dropped(&valid[..valid_len]);
            valid_len = 0;
        }
    }
    if valid_len != 0 {
        freed += free_final_owner_window(&valid[..valid_len]);
        references_dropped(&valid[..valid_len]);
    }
    freed
}

/// Free a batch of physical frames addressed directly (no `PhysFrame`
/// wrapper). Shares the allocation-free window machinery so an address-space
/// teardown can hand its backing list straight in without first collecting a
/// region-sized `Vec<PhysFrame>` — that intermediate allocation is exactly
/// what failed under memory pressure. Returns what
/// [`buddy_free_frame_batch`] does.
pub(crate) fn buddy_free_phys_batch(phys_list: &[PhysAddr]) -> usize {
    let mut valid = [PhysAddr::new(0); FREE_BATCH_WINDOW];
    let mut valid_len = 0usize;
    let mut freed = 0usize;
    for &phys in phys_list {
        if phys.raw() < LOW_RESERVED_BYTES {
            continue;
        }
        valid[valid_len] = phys;
        valid_len += 1;
        if valid_len == FREE_BATCH_WINDOW {
            freed += free_final_owner_window(&valid[..valid_len]);
            references_dropped(&valid[..valid_len]);
            valid_len = 0;
        }
    }
    if valid_len != 0 {
        freed += free_final_owner_window(&valid[..valid_len]);
        references_dropped(&valid[..valid_len]);
    }
    freed
}

/// Batch unique physical frames without consulting the COW registry. Returns
/// what [`buddy_free_frame_batch`] does.
///
/// # Safety
/// Forwarded from [`free_unique_phys_batch`].
#[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
unsafe fn buddy_free_unique_phys_batch(phys_list: &[PhysAddr]) -> usize {
    let mut valid = [PhysAddr::new(0); FREE_BATCH_WINDOW];
    let mut valid_len = 0usize;
    let mut freed = 0usize;
    for &phys in phys_list {
        if phys.raw() < LOW_RESERVED_BYTES {
            continue;
        }
        valid[valid_len] = phys;
        valid_len += 1;
        if valid_len == FREE_BATCH_WINDOW {
            freed += free_released_window(&valid);
            valid_len = 0;
        }
    }
    if valid_len != 0 {
        freed += free_released_window(&valid[..valid_len]);
    }
    freed
}

/// Optionally overwrite a frame's bytes as it returns to the buddy
/// allocator. Compiled out (zero cost) unless a scrub feature is set:
///
/// - `frame-zero-on-free`: fill with zeros. Info-leak hardening — a
///   freed frame's stale data (which may be another task's user memory
///   or kernel heap) can't be observed by the next owner of the frame.
/// - `frame-poison-on-free`: fill with a recognizable non-canonical
///   poison word (`0xDEAD_BEEF_DEAD_BEEF`). A use-after-free or
///   uninitialised-pointer read of a recycled frame then faults on an
///   obviously-diagnostic value (`cr2`/registers spell `deadbeef`)
///   instead of whatever stale bytes happened to land there — the
///   "marginal-buddy" execve `#PF` that reads the freed `tcp_congestion`
///   name ("cubic") as a pointer is exactly this class. Poison takes
///   precedence when both features are enabled.
///
/// Both add a 4 KiB write to the genuine-free path (after the COW
/// refcount reaches 0), so they are opt-in debug/hardening aids rather
/// than always-on.
#[inline]
fn scrub_freed_frame(phys: PhysAddr) {
    #[cfg(any(feature = "frame-poison-on-free", feature = "frame-zero-on-free"))]
    {
        #[cfg(feature = "frame-poison-on-free")]
        const FILL: u64 = 0xDEAD_BEEF_DEAD_BEEF;
        #[cfg(all(feature = "frame-zero-on-free", not(feature = "frame-poison-on-free")))]
        const FILL: u64 = 0;
        let dst = phys.kernel_mut_ptr::<u64>();
        // SAFETY: exclusive access per the caller's contract (refcount 0,
        // not yet on a free list). `kernel_mut_ptr` resolves through the
        // kernel direct map (identity low-4-GiB + high-half RAM window),
        // valid for any donated RAM frame. Writes stay within the 4 KiB
        // frame. `write_volatile` keeps the fill from being elided as a
        // dead store into about-to-be-freed memory.
        unsafe {
            for i in 0..(PAGE_SIZE as usize / 8) {
                core::ptr::write_volatile(dst.add(i), FILL);
            }
        }
    }
    let _ = phys;
}

/// Page-table-frame registry. Every PT / PD / PDPT / PML4 page allocated for a
/// user `AddressSpace` is recorded here and unregistered when reclaimed.
/// `free_user_pml4_tree` uses membership to distinguish AS-private tables from
/// kernel-shared entries copied into a fresh root; it must never free the
/// latter.
///
/// Sized for the LIVE page-table-frame working set across all
/// concurrently-mapped user address spaces — NOT the cumulative count.
/// Entries are cleared on each AS's teardown (`__pagetable_unregister`
/// via `free_user_pml4_tree`), so a correctly-drained registry only ever
/// holds the page-table pages of currently-live ASes (a handful of
/// processes × their sparse user mappings). For every frame with a flat
/// per-frame slot the registration is a bit in that slot (Linux `PG_table`):
/// register, unregister and lookup are one atomic each and leave nothing
/// behind. The fixed open-addressed atomic hash table below serves only the
/// frames without a slot (hot-plugged RAM, and boot before the flat table
/// exists); its unregistrations leave tombstones, which is why it must not be
/// the path for every page table — under process churn each frame that was
/// ever a page table left one, the vacant slots ran out, and each operation
/// probed up to the whole table. A flat linear scan made sparse MAP_FIXED/mremap table
/// construction quadratic and overflowed after 16 K live tables.
const PT_REGISTRY_LEN: usize = 131072;
const PT_REGISTRY_TOMBSTONE: u64 = 1;
static PT_REGISTRY: [core::sync::atomic::AtomicU64; PT_REGISTRY_LEN] = {
    const Z: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    [Z; PT_REGISTRY_LEN]
};
/// PT registry range for FRAME_TCB tagging.
pub fn pt_registry_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(PT_REGISTRY) as u64,
        core::mem::size_of_val(&PT_REGISTRY) as u64,
    )
}

/// Hash-registry slots examined by register/unregister/is_registered
/// (kernel-test builds), for the registry scale test.
#[cfg(feature = "kernel-test")]
static PT_REGISTRY_PROBES: AtomicU64 = AtomicU64::new(0);

#[inline]
fn note_pt_probe() {
    #[cfg(feature = "kernel-test")]
    PT_REGISTRY_PROBES.fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn pagetable_registry_start(phys: u64) -> usize {
    debug_assert!(PT_REGISTRY_LEN.is_power_of_two());
    (((phys >> PAGE_SHIFT).wrapping_mul(0x9E37_79B9_7F4A_7C15)) as usize) & (PT_REGISTRY_LEN - 1)
}

#[doc(hidden)]
pub fn __pagetable_register(phys: u64) {
    use core::sync::atomic::Ordering;
    debug_assert!(phys > PT_REGISTRY_TOMBSTONE && phys & (PAGE_SIZE - 1) == 0);
    // O(1) mark in the frame's own slot (Linux `PG_table`); the hash table
    // below serves only frames without one.
    if cow::set_page_table_mark(phys, true) {
        return;
    }
    let start = pagetable_registry_start(phys);
    'retry: loop {
        let mut first_tombstone = None;
        for distance in 0..PT_REGISTRY_LEN {
            let index = (start + distance) & (PT_REGISTRY_LEN - 1);
            let value = PT_REGISTRY[index].load(Ordering::Acquire);
            note_pt_probe();
            if value == phys {
                return;
            }
            if value == PT_REGISTRY_TOMBSTONE {
                first_tombstone.get_or_insert(index);
                continue;
            }
            if value != 0 {
                continue;
            }
            let target = first_tombstone.unwrap_or(index);
            let expected = if target == index {
                0
            } else {
                PT_REGISTRY_TOMBSTONE
            };
            if PT_REGISTRY[target]
                .compare_exchange(expected, phys, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                count_registered_table(phys, 1);
                return;
            }
            continue 'retry;
        }
        if let Some(target) = first_tombstone {
            if PT_REGISTRY[target]
                .compare_exchange(
                    PT_REGISTRY_TOMBSTONE,
                    phys,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                count_registered_table(phys, 1);
                return;
            }
            continue;
        }
        // Full of live entries. Never evict another root's ownership marker.
        PT_REGISTRY_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
        return;
    }
}

/// Move every hash-registry entry that now has a flat slot into that slot's
/// page-table mark, and clear the table if nothing else is left in it. Runs
/// once, as the flat table is published during boot, before any user address
/// space exists.
fn move_pagetable_registry_into_marks() {
    let mut remaining = 0usize;
    for slot in &PT_REGISTRY {
        let value = slot.load(Ordering::Acquire);
        if value <= PT_REGISTRY_TOMBSTONE {
            continue;
        }
        if cow::set_page_table_mark(value, true) {
            slot.store(PT_REGISTRY_TOMBSTONE, Ordering::Release);
        } else {
            remaining += 1;
            count_page_table(value, 1);
        }
    }
    if remaining == 0 {
        // Only tombstones left: an empty table probes nothing.
        for slot in &PT_REGISTRY {
            slot.store(0, Ordering::Release);
        }
    }
}

/// `phys` is a page table now (1), or is one no more (-1): `NR_PAGETABLE` of its node.
fn count_page_table(phys: u64, tables: i64) {
    // A direct-map split can run while the hotplug registry grows.
    // Newly donated RAM has no boot descriptor, but its page-table
    // allocation records the node before the frame is handed out.
    let node = cow::cached_node_for_phys(phys)
        .or_else(|| {
            let word = FRAME_INDEX.slot(phys >> PAGE_SHIFT)?;
            buddy::allocation_node(word.load(Ordering::Acquire))
        })
        .unwrap_or_else(|| phys_to_node(phys));
    crate::vmstat::mod_node(node, NodeItem::PageTables, tables);
}

/// [`count_page_table`] for a frame in the hash registry. While the flat table is not
/// there, the node of a frame may not be known yet: the tables of the boot are counted
/// as they move out of the registry.
fn count_registered_table(phys: u64, tables: i64) {
    if cow::flat_table_is_live() {
        count_page_table(phys, tables);
    }
}

/// Page-table frames there are, for `/proc/meminfo`'s `PageTables`.
pub fn page_table_frames() -> usize {
    crate::vmstat::node_pages(None, NodeItem::PageTables) as usize
}

/// Count of `__pagetable_register` calls that found no free slot. Stays
/// 0 in healthy operation; a non-zero value means address spaces are
/// leaking page tables faster than they're reclaimed.
pub static PT_REGISTRY_OVERFLOWS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[doc(hidden)]
pub fn __pagetable_unregister(phys: u64) {
    use core::sync::atomic::Ordering;
    if cow::set_page_table_mark(phys, false) {
        return;
    }
    let start = pagetable_registry_start(phys);
    for distance in 0..PT_REGISTRY_LEN {
        let slot = &PT_REGISTRY[(start + distance) & (PT_REGISTRY_LEN - 1)];
        let value = slot.load(Ordering::Acquire);
        note_pt_probe();
        if value == 0 {
            return;
        }
        if value == phys {
            let taken = slot.compare_exchange(
                phys,
                PT_REGISTRY_TOMBSTONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if taken.is_ok() {
                count_registered_table(phys, -1);
            }
            return;
        }
    }
}

#[doc(hidden)]
pub fn __pagetable_is_registered(phys: u64) -> bool {
    use core::sync::atomic::Ordering;
    if let Some(marked) = cow::page_table_mark(phys) {
        return marked;
    }
    let start = pagetable_registry_start(phys);
    for distance in 0..PT_REGISTRY_LEN {
        let value = PT_REGISTRY[(start + distance) & (PT_REGISTRY_LEN - 1)].load(Ordering::Acquire);
        note_pt_probe();
        if value == phys {
            return true;
        }
        if value == 0 {
            return false;
        }
    }
    false
}

/// Registering and unregistering page tables must cost the same however many
/// distinct frames have been page tables before, and must leave the registry
/// as it found it. Process churn makes every page-table frame ever used pass
/// through here once; a registry that keeps a trace of each one (a tombstone
/// in an open-addressed table) slows down for good. Linux keeps the
/// page-table mark in the page itself (`PG_table`).
#[cfg(feature = "kernel-test")]
fn smoke_pagetable_registry_churn_is_constant() -> narf_kernel_test::TestResult {
    use alloc::format;
    use narf_kernel_test::TestResult;

    const FRAMES: usize = 4096;
    const ROUNDS: usize = 4;
    let occupancy = || {
        PT_REGISTRY
            .iter()
            .filter(|slot| slot.load(Ordering::Relaxed) != 0)
            .count()
    };
    let mut frames = Vec::new();
    if frames.try_reserve_exact(FRAMES).is_err() {
        return TestResult::Skip("no memory for the frame list");
    }
    for _ in 0..FRAMES {
        match alloc_frame() {
            Ok(frame) => frames.push(frame),
            Err(_) => break,
        }
    }
    if frames.len() != FRAMES {
        free_frame_batch(&frames);
        return TestResult::Skip("not enough frames");
    }
    let before = occupancy();
    let probes_before = PT_REGISTRY_PROBES.load(Ordering::Relaxed);
    let mut lost = false;
    for _ in 0..ROUNDS {
        for frame in &frames {
            __pagetable_register(frame.start_address().raw());
        }
        lost |= frames
            .iter()
            .any(|frame| !__pagetable_is_registered(frame.start_address().raw()));
        for frame in &frames {
            __pagetable_unregister(frame.start_address().raw());
        }
        lost |= frames
            .iter()
            .any(|frame| __pagetable_is_registered(frame.start_address().raw()));
    }
    let probes = PT_REGISTRY_PROBES.load(Ordering::Relaxed) - probes_before;
    let after = occupancy();
    free_frame_batch(&frames);
    let operations = (ROUNDS * FRAMES * 4) as u64;
    if lost {
        return TestResult::Fail("a registered page table was not found, or stayed found");
    }
    if after != before || probes > operations {
        return TestResult::Fail(alloc::boxed::Box::leak(
            format!(
                "registry churn of {FRAMES} frames x {ROUNDS}: occupied slots {before} -> {after}; \
                 {probes} slot probes for {operations} operations"
            )
            .into_boxed_str(),
        ));
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_pagetable_registry_churn_is_constant);

/// Free pages stranded in OTHER CPUs' caches must come back for a high-order
/// request. An order-6 block is split and its 64 pages are freed into 32
/// different CPUs. caches; the block is then not in the zone (an exact-range
/// reservation of it fails). The slow path's drain returns every cached page
/// to the zone, the buddies merge, and the same reservation succeeds.
#[cfg(feature = "kernel-test")]
fn smoke_frame_drain_returns_remote_cpu_pages_for_high_order() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const ORDER: u8 = 6;
    const PAGES: u64 = 1 << ORDER;
    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return TestResult::Skip("per-CPU frame caches are off");
    }
    let Ok(block) = alloc_pages_on(current_cpu_node(), ORDER) else {
        return TestResult::Skip("no order-6 block");
    };
    if !split_block(block, ORDER) {
        free_pages(block, ORDER);
        return TestResult::Fail("split_block refused a live order-6 block");
    }
    let base = block.start_address();
    for i in 0..PAGES {
        // 32 caches at the top of the CPU range: no running CPU allocates
        // from them, so nothing but the drain can take these pages back out.
        let cpu = narf_lib::percpu::MAX_CPUS - 1 - (i % 32) as usize;
        TEST_FREE_CACHE_CPU.store(cpu, Ordering::Relaxed);
        free_frame(PhysFrame::new(PhysAddr::new(base.raw() + i * PAGE_SIZE)));
    }
    TEST_FREE_CACHE_CPU.store(usize::MAX, Ordering::Relaxed);
    // Stranded: the pages are free but not in the zone.
    if reserve_frame_range(base, PAGES) {
        free_movable_range(base, PAGES);
        return TestResult::Fail("frees bypassed the per-CPU caches; scenario not built");
    }
    drain_all_frame_caches();
    if !reserve_frame_range(base, PAGES) {
        return TestResult::Fail("drained pages did not return to the zone as one block");
    }
    free_movable_range(base, PAGES);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_frame_drain_returns_remote_cpu_pages_for_high_order
);

/// `frame-poison-check`: a freed block holds the poison on every frame, and
/// is handed out again (verified) without complaint.
#[cfg(all(feature = "kernel-test", feature = "frame-poison-check"))]
fn smoke_frame_poison_fills_freed_blocks() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const POISON: u64 = 0xDEAD_BEEF_DEAD_BEEF;
    let words = (PAGE_SIZE / 8) as usize;
    let node = current_cpu_node();
    for order in [0u8, 2] {
        let Ok(block) = alloc_pages_on(node, order) else {
            return TestResult::Skip("no block available");
        };
        let base = block.start_address().kernel_mut_ptr::<u64>();
        let len = words << order;
        // SAFETY: the block was just allocated and is owned here.
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(base.add(i), i as u64);
            }
        }
        free_pages(block, order);
        // Reading a free block is harmless; nobody may write it.
        // SAFETY: direct-map RAM; only read.
        let poisoned = (0..len).all(|i| unsafe { core::ptr::read_volatile(base.add(i)) } == POISON);
        if !poisoned {
            return TestResult::Fail("a freed block does not hold the poison");
        }
        // The next hand-outs verify the poison, this block's frames among
        // them once they come round again.
        let Ok(again) = alloc_pages_on(node, order) else {
            return TestResult::Skip("no block available");
        };
        free_pages(again, order);
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", feature = "frame-poison-check"))]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_frame_poison_fills_freed_blocks);

/// Per-frame reference counting for the COW-fork path.
///
/// `clone_for_fork` shares the parent's frames with the child by
/// `inc_ref`-ing every frame and marking the PTEs read-only on
/// both sides. The first user-mode write to such a page faults;
/// the page-fault handler invokes `cow_split_on_write` which
/// allocates a fresh frame, memcpys the bytes, repoints the
/// faulting AS's PTE at the new frame, and `dec_ref`s the old
/// shared frame. When the count drops back to 1, the surviving
/// AS is the sole owner and subsequent writes don't fault.
///
/// Frames not registered here behave as if their refcount is 0:
/// `free_frame` returns them immediately, matching the
/// pre-existing single-owner semantics. The map is populated
/// only for frames that go through `inc_ref`.
pub mod cow {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

    use narf_lib::sync::IrqSafeSpinLock;

    use crate::PhysAddr;

    // COW refcounts are consulted on EVERY frame free (`dec_ref`) and every
    // fork'd shared page (`inc_ref`), so a single global lock bounced one cache
    // line between every CPU freeing memory. Shard 64-way by phys page number
    // (same transform as the signal / futex tables); a frame always maps to one
    // shard, but unrelated frames on other CPUs no longer contend.
    const REFCOUNT_SHARDS: usize = 64;

    #[repr(align(64))]
    struct RefShard {
        map: IrqSafeSpinLock<Option<RefTable>>,
    }

    enum RefSlot {
        Vacant,
        Tombstone,
        Occupied {
            key: u64,
            count: u32,
            transition_epoch: u32,
        },
    }

    /// Open-addressed physical-frame refcount index.
    ///
    /// COW retains already serialize on the frame's shard. A B-tree therefore
    /// bought no concurrency while making every page retain/drop logarithmic.
    /// Linux keeps the refcount directly beside each `struct page`; this sparse
    /// table gives NARF the same average O(1) lookup without allocating metadata
    /// proportional to the machine's highest physical address.
    struct RefTable {
        slots: narf_lib::tcb_arena::TcbVec<RefSlot>,
        len: usize,
        tombstones: usize,
        batch_epoch: u32,
    }

    impl RefTable {
        fn new() -> Self {
            Self {
                slots: narf_lib::tcb_arena::TcbVec::new(),
                len: 0,
                tombstones: 0,
                batch_epoch: 0,
            }
        }

        #[inline]
        fn hash(key: u64) -> usize {
            // SplitMix64 finalizer over the frame number. Low frame-number
            // bits selected the shard, so mix before indexing the table.
            let mut value = key >> super::PAGE_SHIFT;
            value ^= value >> 30;
            value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value ^= value >> 27;
            value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
            (value ^ (value >> 31)) as usize
        }

        fn find(&self, key: u64) -> Option<usize> {
            if self.slots.is_empty() {
                return None;
            }
            let mask = self.slots.len() - 1;
            let mut index = Self::hash(key) & mask;
            for _ in 0..self.slots.len() {
                match &self.slots[index] {
                    RefSlot::Vacant => return None,
                    RefSlot::Occupied { key: existing, .. } if *existing == key => {
                        return Some(index);
                    }
                    RefSlot::Tombstone | RefSlot::Occupied { .. } => {}
                }
                index = (index + 1) & mask;
            }
            None
        }

        fn insertion_slot(&self, key: u64) -> usize {
            let mask = self.slots.len() - 1;
            let mut index = Self::hash(key) & mask;
            let mut first_tombstone = None;
            for _ in 0..self.slots.len() {
                match &self.slots[index] {
                    RefSlot::Vacant => return first_tombstone.unwrap_or(index),
                    RefSlot::Tombstone => {
                        first_tombstone.get_or_insert(index);
                    }
                    RefSlot::Occupied { key: existing, .. } => {
                        assert_ne!(*existing, key, "duplicate COW refcount insertion");
                    }
                }
                index = (index + 1) & mask;
            }
            first_tombstone.expect("COW refcount table has no insertion slot")
        }

        fn rehash(&mut self, capacity: usize) {
            debug_assert!(capacity.is_power_of_two());
            let mut slots = narf_lib::tcb_arena::TcbVec::new();
            slots.reserve(capacity);
            for _ in 0..capacity {
                slots.push(RefSlot::Vacant);
            }
            let old = core::mem::replace(&mut self.slots, slots);
            self.len = 0;
            self.tombstones = 0;
            for slot in old {
                if let RefSlot::Occupied {
                    key,
                    count,
                    transition_epoch,
                } = slot
                {
                    self.insert_rehashed(key, count, transition_epoch);
                }
            }
        }

        fn insert_rehashed(&mut self, key: u64, count: u32, transition_epoch: u32) {
            let index = self.insertion_slot(key);
            self.slots[index] = RefSlot::Occupied {
                key,
                count,
                transition_epoch,
            };
            self.len += 1;
        }

        fn prepare_insert(&mut self) {
            const INITIAL_CAPACITY: usize = 16;
            if self.slots.is_empty() {
                self.rehash(INITIAL_CAPACITY);
                return;
            }
            // Keep one quarter of the table genuinely vacant so a missing-key
            // probe terminates quickly. Rebuild in place if tombstones alone
            // crossed the ceiling.
            let occupied_after_insert = self.len + self.tombstones + 1;
            let load_ceiling = self.slots.len() - self.slots.len() / 4;
            if occupied_after_insert >= load_ceiling {
                let capacity = if self.len + 1 < self.slots.len() / 2 {
                    self.slots.len()
                } else {
                    self.slots
                        .len()
                        .checked_mul(2)
                        .expect("COW refcount table capacity overflow")
                };
                self.rehash(capacity);
            }
        }

        fn count(&self, key: u64) -> u32 {
            let Some(index) = self.find(key) else {
                return 0;
            };
            match &self.slots[index] {
                RefSlot::Occupied { count, .. } => *count,
                RefSlot::Vacant | RefSlot::Tombstone => unreachable!(),
            }
        }

        /// Add one owner and return the count before the addition. A missing
        /// row has one implicit original owner, matching the old map contract.
        fn increment(&mut self, key: u64) -> u32 {
            if let Some(index) = self.find(key) {
                let RefSlot::Occupied { count, .. } = &mut self.slots[index] else {
                    unreachable!();
                };
                let previous = *count;
                *count = (*count).saturating_add(1); // saturate: a wrapped count would free a live frame
                return previous;
            }
            self.prepare_insert();
            let index = self.insertion_slot(key);
            if matches!(self.slots[index], RefSlot::Tombstone) {
                self.tombstones -= 1;
            }
            self.slots[index] = RefSlot::Occupied {
                key,
                count: 2,
                transition_epoch: 0,
            };
            self.len += 1;
            1
        }

        /// Begin one locked batch. The epoch lets duplicate aliases observe a
        /// sole-to-shared transition made by an earlier occurrence without a
        /// second allocation or a linear search through transitioned keys.
        fn begin_batch(&mut self) -> u32 {
            self.batch_epoch = self.batch_epoch.wrapping_add(1);
            if self.batch_epoch == 0 {
                for slot in &mut self.slots {
                    if let RefSlot::Occupied {
                        transition_epoch, ..
                    } = slot
                    {
                        *transition_epoch = 0;
                    }
                }
                self.batch_epoch = 1;
            }
            self.batch_epoch
        }

        /// Add one batch owner and return whether this key transitioned from
        /// sole-owned in the current batch. Every duplicate occurrence sees
        /// the same answer so every writable parent alias is write-protected.
        fn increment_batch(&mut self, key: u64, epoch: u32) -> bool {
            if let Some(index) = self.find(key) {
                let RefSlot::Occupied {
                    count,
                    transition_epoch,
                    ..
                } = &mut self.slots[index]
                else {
                    unreachable!();
                };
                if *count <= 1 {
                    *transition_epoch = epoch;
                }
                *count = (*count).saturating_add(1); // saturate: a wrapped count would free a live frame
                return *transition_epoch == epoch;
            }
            self.prepare_insert();
            let index = self.insertion_slot(key);
            if matches!(self.slots[index], RefSlot::Tombstone) {
                self.tombstones -= 1;
            }
            self.slots[index] = RefSlot::Occupied {
                key,
                count: 2,
                transition_epoch: epoch,
            };
            self.len += 1;
            true
        }

        /// Drop one explicit owner. `rollback` removes a `2 -> 1` row because
        /// the speculative child never became an owner; ordinary teardown
        /// retains count 1 until the original owner itself is freed.
        fn decrement(&mut self, key: u64, rollback: bool) -> Option<(u32, u32)> {
            let index = self.find(key)?;
            let previous = match &self.slots[index] {
                RefSlot::Occupied { count, .. } => *count,
                RefSlot::Vacant | RefSlot::Tombstone => unreachable!(),
            };
            let next = previous.saturating_sub(1);
            if previous <= 1 || (rollback && previous == 2) {
                self.slots[index] = RefSlot::Tombstone;
                self.len -= 1;
                self.tombstones += 1;
            } else if let RefSlot::Occupied { count, .. } = &mut self.slots[index] {
                *count = next;
            } else {
                unreachable!();
            }
            Some((previous, next))
        }
    }

    impl RefShard {
        const fn new() -> Self {
            Self {
                map: IrqSafeSpinLock::new(None),
            }
        }
    }

    static REFCOUNTS: [RefShard; REFCOUNT_SHARDS] = [const { RefShard::new() }; REFCOUNT_SHARDS];

    #[inline]
    fn ref_shard(phys: u64) -> usize {
        // Frames are page-aligned; the low 12 bits are always zero.
        ((phys >> 12) as usize) & (REFCOUNT_SHARDS - 1)
    }

    // ── Flat PFN-indexed fast path ─────────────────────────────────────
    //
    // Linux keeps the COW share count directly in `struct page`; the
    // sharded hash above makes every fork and every teardown pay
    // hash+probe+shard-lock per resident page — the dominant cost of a
    // fork+exit cycle. `init_flat_table` (boot, after the slab heap is
    // live) backs one cache-line-isolated slot per boot-managed frame via
    // `valloc` (64 bytes per 4 KiB page, 1.6% of RAM, comparable to Linux's
    // `struct page`). Fork/exit updates refcounts from many CPUs at once;
    // packing eight unrelated frames into one cache line made independent
    // address spaces serialize through false sharing. After publication every
    // in-range key still uses a single lock-free atomic. Keys outside the boot
    // RAM range (memory hotplug) and pre-init callers keep the sharded-hash
    // path; a key is in exactly one of the two structures, decided solely by
    // its address.
    //
    // Entry layout: low 32 bits = owner count (0 = unregistered, i.e.
    // one implicit sole owner; 1 is stored after a share drops back to a
    // sole owner, matching the hash table's retained count-1 row), high
    // 32 bits = the `inc_ref_batch` epoch that observed the frame's most
    // recent sole→shared transition, so a duplicate alias in the same
    // batch also reports "newly shared" and every parent alias gets
    // write-protected.
    #[repr(align(64))]
    struct FlatCowSlot {
        state: AtomicU64,
        // Holds for a device or a guest (`FOLL_PIN`). Fork copies such a page
        // for the child, so it must tell them from other owners.
        pins: AtomicU32,
        // Physical provenance is independent of COW/pin ownership and survives
        // reuse. Zero means unknown; registered RAM stores node + 1. This fits
        // in the existing padding, keeping the 64-byte descriptor unchanged.
        // The top bit is the frame's page-table mark (`PAGE_TABLE_BIT`, Linux
        // `PG_table`); the node lives in the low byte (`NODE_MASK`); the bits
        // between count the holds without a pin (`GET_MASK`, `FOLL_GET`).
        node_plus_one: AtomicU32,
        // Independent slab bookkeeping. Zeroed before publication, protected
        // exclusively by the owning slab size-class lock, never by COW locks. While the
        // frame holds a page of a program or of a file it is the links of its list
        // (`page_links`).
        slab: core::cell::UnsafeCell<crate::slab::FrameState>,
    }
    // SAFETY: ownership/pins/provenance use their original atomics. Only slab
    // accesses `slab`, under the frame's owning class lock; an allocated frame
    // cannot change classes until every object is central and it is detached.
    unsafe impl Sync for FlatCowSlot {}
    const _: () = assert!(core::mem::size_of::<FlatCowSlot>() == 64);
    const _: () = assert!(core::mem::align_of::<FlatCowSlot>() == 64);

    static FLAT: AtomicPtr<FlatCowSlot> = AtomicPtr::new(core::ptr::null_mut());
    static FLAT_FRAMES: AtomicUsize = AtomicUsize::new(0);
    static FLAT_EPOCH: AtomicU32 = AtomicU32::new(0);

    // ── What a user frame holds, and its memory cgroup (Linux `folio->memcg_data`) ──
    //
    // One word per boot-managed frame, beside the flat COW table and published with
    // it: what the page holds and the memory cgroup it was charged to
    // (`vmstat::frame_word`), so its final free uncharges that cgroup rather than
    // whoever is running then. 0 is kernel memory. Frames outside the flat range
    // (hot-plugged RAM) use the sharded `SPILL_MEMCG` maps.
    // A word is written when its frame is charged, right after allocation and
    // before the frame is published to anyone else, and cleared by the single
    // final free; both are plain atomic swaps.
    static MEMCG_WORDS: AtomicPtr<AtomicU32> = AtomicPtr::new(core::ptr::null_mut());
    static MEMCG_FRAMES: AtomicUsize = AtomicUsize::new(0);
    /// In the order of the frames.
    type MemcgMap = narf_lib::tcb_arena::TcbVec<(u64, u32)>;
    static SPILL_MEMCG: [IrqSafeSpinLock<Option<MemcgMap>>; REFCOUNT_SHARDS] =
        [const { IrqSafeSpinLock::new(None) }; REFCOUNT_SHARDS];

    /// Where the word of `phys` is in `map`, or where it would come.
    fn spill_place(map: &MemcgMap, phys: PhysAddr) -> Result<usize, usize> {
        map.binary_search_by_key(&phys.raw(), |&(frame, _)| frame)
    }

    fn memcg_word(key: u64) -> Option<&'static AtomicU32> {
        let ptr = MEMCG_WORDS.load(Ordering::Acquire);
        let index = (key >> super::PAGE_SHIFT) as usize;
        if ptr.is_null() || index >= MEMCG_FRAMES.load(Ordering::Relaxed) {
            return None;
        }
        // SAFETY: the published array is permanent and holds `MEMCG_FRAMES`
        // initialized words; `index` is bounds-checked above.
        Some(unsafe { &*ptr.add(index) })
    }

    /// Pages of the tables with an entry for each frame of boot.
    pub(super) fn table_pages() -> u64 {
        let table = |frames: &AtomicUsize, entry: usize| {
            (frames.load(Ordering::Relaxed) * entry).div_ceil(super::PAGE_SIZE as usize) as u64
        };
        let block = LATER_FRAMES * core::mem::size_of::<crate::lru::PageLinks>();
        table(&FLAT_FRAMES, core::mem::size_of::<FlatCowSlot>())
            + table(&MEMCG_FRAMES, core::mem::size_of::<AtomicU32>())
            + table(&LATER_BLOCKS, block)
    }

    /// Record `id`, a `vmstat::frame_word`, for `phys`, the head of a block of a
    /// program. The frame must be freshly allocated and not yet visible to any other
    /// owner.
    pub(crate) fn set_frame_memcg(phys: PhysAddr, id: u32) {
        if id == 0 {
            return;
        }
        if let Some(word) = memcg_word(phys.raw()) {
            word.store(id, Ordering::Release);
            return;
        }
        let mut guard = SPILL_MEMCG[ref_shard(phys.raw())].lock();
        let map = guard.get_or_insert_with(MemcgMap::new);
        match spill_place(map, phys) {
            Ok(at) => map[at].1 = id,
            Err(at) => map.insert(at, (phys.raw(), id)),
        }
    }

    /// Take (and clear) the word of `phys`; 0 if it has none.
    /// Allocation-free.
    pub(crate) fn take_frame_memcg(phys: PhysAddr) -> u32 {
        if let Some(word) = memcg_word(phys.raw()) {
            return word.swap(0, Ordering::AcqRel);
        }
        SPILL_MEMCG[ref_shard(phys.raw())]
            .lock()
            .as_mut()
            .and_then(|map| spill_place(map, phys).ok().map(|at| map.remove(at).1))
            .unwrap_or(0)
    }

    /// The memory cgroup `phys` is charged to, without changing it; 0 if none.
    #[cfg(feature = "cgroup")]
    pub fn frame_memcg(phys: PhysAddr) -> u32 {
        crate::vmstat::split_frame_word(frame_memcg_word(phys)).map_or(0, |(id, _)| id)
    }

    /// The word of `phys`, without changing it; 0 if it has none.
    pub(crate) fn frame_memcg_word(phys: PhysAddr) -> u32 {
        if let Some(word) = memcg_word(phys.raw()) {
            return word.load(Ordering::Acquire);
        }
        SPILL_MEMCG[ref_shard(phys.raw())]
            .lock()
            .as_ref()
            .and_then(|map| spill_place(map, phys).ok().map(|at| map[at].1))
            .unwrap_or(0)
    }

    /// Set flags in the word of `phys` as `change` says, or leave it if that gives `None`.
    /// Returns the word before and after.
    pub(crate) fn change_frame_word(
        phys: PhysAddr,
        change: fn(u32) -> Option<u32>,
    ) -> Option<(u32, u32)> {
        let before = if let Some(word) = memcg_word(phys.raw()) {
            word.fetch_update(Ordering::AcqRel, Ordering::Acquire, change)
                .ok()?
        } else {
            let mut guard = SPILL_MEMCG[ref_shard(phys.raw())].lock();
            let map = guard.as_mut()?;
            let at = spill_place(map, phys).ok()?;
            let slot = &mut map[at];
            let before = slot.1;
            slot.1 = change(before)?;
            before
        };
        change(before).map(|after| (before, after))
    }

    /// Move the word of `old` to `new` (page migration: Linux
    /// `mem_cgroup_migrate`). The new frame inherits the old one's cgroup and
    /// the old frame's final free then uncharges nothing. The page leaves its list, and
    /// comes on it anew in the new frame (`folio_migrate_flags`, `folio_add_lru`). Returns
    /// the word.
    pub(crate) fn transfer_frame_memcg(old: PhysAddr, new: PhysAddr) -> u32 {
        let word = take_frame_memcg(old);
        if word & crate::vmstat::KIND_BITS == 0 {
            set_frame_memcg(new, word);
        } else {
            let key = crate::lru::remove(old, word);
            super::set_new_word(new, word, 1, key);
        }
        word
    }

    /// Give `phys` the word `after`, if it has `before` now.
    pub(crate) fn replace_frame_word(phys: PhysAddr, before: u32, after: u32) -> bool {
        if let Some(word) = memcg_word(phys.raw()) {
            return word
                .compare_exchange(before, after, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        }
        let mut guard = SPILL_MEMCG[ref_shard(phys.raw())].lock();
        let slot = (guard.as_mut())
            .and_then(|map| {
                let at = spill_place(map, phys).ok()?;
                map.get_mut(at)
            })
            .filter(|(_, word)| *word == before);
        if let Some((_, word)) = slot {
            *word = after;
            true
        } else {
            false
        }
    }

    /// Allocate the per-frame memcg words for `frames` boot frames. Same
    /// timing contract as [`init_flat_table`]: before any user page exists.
    fn init_memcg_words(frames: usize) {
        if !MEMCG_WORDS.load(Ordering::Acquire).is_null() {
            return;
        }
        let bytes = frames * core::mem::size_of::<AtomicU32>();
        let Some(ptr) = crate::vmalloc::valloc(bytes) else {
            return;
        };
        // SAFETY: `valloc` returned `bytes` of exclusively owned, mapped
        // kernel memory; zero it before publication (all-zero is a valid
        // `AtomicU32`).
        unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, bytes) };
        MEMCG_FRAMES.store(frames, Ordering::Relaxed);
        MEMCG_WORDS.store(ptr.as_ptr() as *mut AtomicU32, Ordering::Release);
    }

    const FLAT_COUNT_MASK: u64 = 0xFFFF_FFFF;

    /// The holds on a frame without a flat slot.
    #[derive(Clone, Copy, Default)]
    struct SpillHolds {
        pins: u32,
        gets: u32,
    }
    type HoldMap = alloc::collections::BTreeMap<u64, SpillHolds>;
    static SPILL_HOLDS: [IrqSafeSpinLock<Option<HoldMap>>; REFCOUNT_SHARDS] =
        [const { IrqSafeSpinLock::new(None) }; REFCOUNT_SHARDS];

    /// Change the holds of `key` in one step. Allocates only for the first.
    fn spill_update(key: u64, change: impl FnOnce(&mut SpillHolds)) {
        let mut guard = SPILL_HOLDS[ref_shard(key)].lock();
        let map = guard.get_or_insert_with(HoldMap::new);
        let holds = map.entry(key).or_default();
        change(holds);
        if holds.pins == 0 && holds.gets == 0 {
            map.remove(&key);
        }
    }

    fn spill_holds(key: u64) -> SpillHolds {
        SPILL_HOLDS[ref_shard(key)]
            .lock()
            .as_ref()
            .and_then(|map| map.get(&key).copied())
            .unwrap_or_default()
    }

    /// One hold less, of which there has to be one.
    fn one_less(holds: &mut u32) {
        *holds = holds.checked_sub(1).expect("registered user-page hold");
    }

    #[inline]
    fn flat_entry(key: u64) -> Option<&'static FlatCowSlot> {
        let ptr = FLAT.load(Ordering::Acquire);
        let index = (key >> super::PAGE_SHIFT) as usize;
        if ptr.is_null() || index >= FLAT_FRAMES.load(Ordering::Relaxed) {
            return None;
        }
        // SAFETY: the published PFN array is permanent and bounds-checked.
        Some(unsafe { &*ptr.add(index) })
    }

    fn flat_pins(key: u64) -> Option<&'static AtomicU32> {
        flat_entry(key).map(|slot| &slot.pins)
    }

    /// Permanent metadata only; callers require their slab class lock before
    /// dereferencing the interior-mutability cell. Early/out-of-range frames
    /// return None and keep the legacy slab central path.
    pub(crate) fn slab_frame_state(
        phys: PhysAddr,
    ) -> Option<&'static core::cell::UnsafeCell<crate::slab::FrameState>> {
        flat_entry(phys.raw()).map(|slot| &slot.slab)
    }

    // The lists of pages keep their links in the part of the descriptor that a frame of the
    // heap has for its bookkeeping: a frame is one or the other, and each leaves zeroes
    // behind (Linux has both in one union of `struct page`).
    const _: () = assert!(
        core::mem::size_of::<crate::lru::PageLinks>()
            <= core::mem::size_of::<crate::slab::FrameState>()
    );
    const _: () = assert!(
        core::mem::align_of::<crate::lru::PageLinks>()
            <= core::mem::align_of::<crate::slab::FrameState>()
    );

    /// The links of the page in the frame at `phys`. Only for a frame that holds a page of
    /// a program or of a file, as its word says. `None` for a frame without a descriptor.
    #[inline]
    pub(crate) fn page_links(phys: PhysAddr) -> Option<&'static crate::lru::PageLinks> {
        match flat_entry(phys.raw()) {
            // SAFETY: the table is permanent, the part is large enough for the links and
            // aligned for them, and any bytes are valid ones, which are all atomics. The
            // heap has no frame that holds such a page.
            Some(slot) => Some(unsafe { &*slot.slab.get().cast::<crate::lru::PageLinks>() }),
            None => later_links(phys),
        }
    }

    /// Frames that share a block of [`LATER_LINKS`]: 128 MiB of them.
    const LATER_SHIFT: u32 = 15;
    const LATER_FRAMES: usize = 1 << LATER_SHIFT;
    const LATER_ROW: usize = 512;
    type LaterRow = [AtomicPtr<crate::lru::PageLinks>; LATER_ROW];
    /// The links of frames that came after the table (hot-plugged RAM), by block. Made
    /// before a page of the block is given out, and kept.
    static LATER_LINKS: [AtomicPtr<LaterRow>; LATER_ROW] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; LATER_ROW];
    static LATER_BLOCKS: AtomicUsize = AtomicUsize::new(0);

    fn later_links(phys: PhysAddr) -> Option<&'static crate::lru::PageLinks> {
        let frame = (phys.raw() >> super::PAGE_SHIFT) as usize;
        let block = frame >> LATER_SHIFT;
        let row = LATER_LINKS.get(block / LATER_ROW)?.load(Ordering::Acquire);
        // SAFETY: only `cover_with_links` stores there, a row that is kept for good.
        let links = unsafe { row.as_ref() }?[block % LATER_ROW].load(Ordering::Acquire);
        if links.is_null() {
            return None;
        }
        // SAFETY: the same for a block, which has the links of `LATER_FRAMES` frames.
        Some(unsafe { &*links.add(frame % LATER_FRAMES) })
    }

    /// `bytes` bytes of zeroes in `slot`, unless it has something already. `false` without
    /// memory for them.
    fn zeroes_in<T>(slot: &AtomicPtr<T>, bytes: usize) -> bool {
        if !slot.load(Ordering::Acquire).is_null() {
            return true;
        }
        let Some(made) = crate::vmalloc::valloc(bytes) else {
            return false;
        };
        // SAFETY: `valloc` gave so many bytes that nobody else has.
        unsafe { core::ptr::write_bytes(made.as_ptr(), 0, bytes) };
        let null = core::ptr::null_mut();
        let new = made.as_ptr().cast();
        if (slot.compare_exchange(null, new, Ordering::AcqRel, Ordering::Acquire)).is_err() {
            // SAFETY: from `valloc` above with this size, and never published.
            unsafe { crate::vmalloc::vfree(made, bytes) };
        }
        true
    }

    /// Make links for the `count` frames from `first` on, as far as they have none. `false`
    /// if there is no memory for them. Allocates: no lock may be held.
    pub(super) fn cover_with_links(first: u64, count: u64) -> bool {
        // Without the table nothing has links yet, and all of boot memory gets them there.
        let known = FLAT_FRAMES.load(Ordering::Acquire) as u64;
        let (first, end) = (first.max(known), first + count);
        if known == 0 || first >= end {
            return true;
        }
        for block in (first as usize >> LATER_SHIFT)..=((end - 1) as usize >> LATER_SHIFT) {
            let Some(row) = LATER_LINKS.get(block / LATER_ROW) else {
                return false;
            };
            if !zeroes_in(row, core::mem::size_of::<LaterRow>()) {
                return false;
            }
            // SAFETY: as in `later_links`; null pointers are zeroes.
            let Some(row) = (unsafe { row.load(Ordering::Acquire).as_ref() }) else {
                return false;
            };
            let slot = &row[block % LATER_ROW];
            let there = !slot.load(Ordering::Acquire).is_null();
            let bytes = LATER_FRAMES * core::mem::size_of::<crate::lru::PageLinks>();
            if !zeroes_in(slot, bytes) {
                return false;
            }
            if !there {
                LATER_BLOCKS.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    /// Constant-time lookup for registered boot RAM. No ownership counter changes,
    /// topology locks, or heap allocation occur on this path.
    #[inline]
    pub(super) fn cached_node_for_phys(key: u64) -> Option<usize> {
        (flat_entry(key)?.node_plus_one.load(Ordering::Relaxed) & NODE_MASK)
            .checked_sub(1)
            .map(|node| node as usize)
    }

    /// Page-table mark in `FlatCowSlot::node_plus_one` (Linux `PG_table`).
    const PAGE_TABLE_BIT: u32 = 1 << 31;
    /// The node plus one in `FlatCowSlot::node_plus_one`.
    const NODE_MASK: u32 = 0xFF;
    const _: () = assert!(super::MAX_NUMA_NODES < NODE_MASK as usize);
    /// One hold without a pin in `FlatCowSlot::node_plus_one`, and all of them.
    const GET_UNIT: u32 = NODE_MASK + 1;
    const GET_MASK: u32 = !(PAGE_TABLE_BIT | NODE_MASK);
    /// Where [`get_ref`] refuses: half of what fits. The rest is for pins on
    /// their way out ([`unpin_ref`]), which can't be refused.
    const GET_LIMIT: u32 = 1 << 30;

    /// Mark or unmark `key` as a page-table frame in its flat slot, in O(1).
    /// `false` when the frame has no flat slot (hot-plugged RAM, or before
    /// the table is published); the caller then uses the hash registry.
    pub(super) fn set_page_table_mark(key: u64, on: bool) -> bool {
        let Some(slot) = flat_entry(key) else {
            return false;
        };
        if on {
            let prev = slot
                .node_plus_one
                .fetch_or(PAGE_TABLE_BIT, Ordering::AcqRel);
            if prev & PAGE_TABLE_BIT == 0 {
                super::count_page_table(key, 1);
            }
        } else {
            let prev = slot
                .node_plus_one
                .fetch_and(!PAGE_TABLE_BIT, Ordering::AcqRel);
            if prev & PAGE_TABLE_BIT != 0 {
                super::count_page_table(key, -1);
            }
        }
        true
    }

    /// The page-table mark of `key`; `None` when it has no flat slot.
    pub(crate) fn page_table_mark(key: u64) -> Option<bool> {
        flat_entry(key).map(|slot| slot.node_plus_one.load(Ordering::Acquire) & PAGE_TABLE_BIT != 0)
    }

    /// `node_stat_mod_folio` of `NR_FOLL_PIN_ACQUIRED` or `NR_FOLL_PIN_RELEASED`.
    pub(crate) fn count_pin(phys: PhysAddr, event: crate::vmstat::VmEvent) {
        crate::vmstat::count_node_event(super::phys_to_node(phys.raw()), event, 1);
    }

    /// Retain RAM independently of its mappings (`FOLL_PIN`). The caller holds
    /// the mapping lock so fork cannot observe the count increment before pin
    /// publication.
    pub(crate) fn pin_ref(phys: PhysAddr) {
        inc_ref(phys);
        count_pin(phys, crate::vmstat::VmEvent::FollPinAcquired);
        if let Some(pins) = flat_pins(phys.raw()) {
            // Saturate, never wrap to "unpinned" under a live pin.
            let _ = pins.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_add(1))
            });
        } else {
            spill_update(phys.raw(), |holds| {
                holds.pins = holds.pins.saturating_add(1)
            });
        }
    }

    /// Undo [`pin_ref`]. The pin becomes a hold without one, and that is then
    /// released like any other.
    ///
    /// So the pin is gone before its owner count is. Any other owner may be
    /// the one that returns the frame, and the next user of the frame must not
    /// find the marker of a pin that ended: [`sharers`] takes it for an
    /// exclusive page. A fork that comes in between sees the hold, which has
    /// it write-protect the page as a plain owner count might not.
    pub(crate) fn unpin_ref(phys: PhysAddr) {
        count_pin(phys, crate::vmstat::VmEvent::FollPinReleased);
        if let Some(slot) = flat_entry(phys.raw()) {
            slot.node_plus_one.fetch_add(GET_UNIT, Ordering::AcqRel);
            let previous = slot.pins.fetch_sub(1, Ordering::AcqRel);
            assert_ne!(previous, 0, "unbalanced user-page pin");
        } else {
            spill_update(phys.raw(), |holds| {
                holds.gets += 1;
                one_less(&mut holds.pins);
            });
        }
        put_ref(phys);
    }

    /// [`pin_ref`] for a holder that only reads and does not need the page to
    /// stay the mapping's (`FOLL_GET`, a pipe buffer): fork shares the page
    /// like any other. `false`, and nothing held, when the count is full, as
    /// `try_get_folio` fails.
    pub(crate) fn get_ref(phys: PhysAddr) -> bool {
        if let Some(slot) = flat_entry(phys.raw()) {
            let counted =
                slot.node_plus_one
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                        if word & GET_MASK >= GET_LIMIT {
                            None
                        } else {
                            Some(word + GET_UNIT)
                        }
                    });
            if counted.is_err() {
                return false;
            }
        } else {
            spill_update(phys.raw(), |holds| holds.gets += 1);
        }
        inc_ref(phys);
        true
    }

    /// Undo [`get_ref`]. Releases the owner before the marker: a fork which
    /// sees no marker must also see the completed owner decrement; otherwise it
    /// could mistake a remaining hold for an already-COW mapping.
    pub(crate) fn put_ref(phys: PhysAddr) {
        super::free_frame(super::PhysFrame::new(phys));
        if let Some(slot) = flat_entry(phys.raw()) {
            let previous = slot.node_plus_one.fetch_sub(GET_UNIT, Ordering::AcqRel);
            assert_ne!(previous & GET_MASK, 0, "unbalanced user-page hold");
        } else {
            spill_update(phys.raw(), |holds| one_less(&mut holds.gets));
        }
    }

    /// How many hold the frame beside its mappings, with [`pin_ref`] or [`get_ref`]:
    /// [`count`] has them too.
    pub(crate) fn holds(phys: PhysAddr) -> u32 {
        let (pins, gets) = match flat_entry(phys.raw()) {
            Some(slot) => {
                let word = slot.node_plus_one.load(Ordering::Acquire);
                (
                    slot.pins.load(Ordering::Acquire),
                    (word & GET_MASK) / GET_UNIT,
                )
            }
            None => {
                let holds = spill_holds(phys.raw());
                (holds.pins, holds.gets)
            }
        };
        pins.saturating_add(gets)
    }

    /// Whether anyone holds the frame beside its mappings, with [`pin_ref`] or
    /// [`get_ref`]. Reclaim and migration leave such a frame where it is.
    pub(crate) fn is_pinned(phys: PhysAddr) -> bool {
        is_dma_pinned(phys) || is_got(phys)
    }

    /// Whether [`pin_ref`] holds the frame (`folio_maybe_dma_pinned`).
    pub(crate) fn is_dma_pinned(phys: PhysAddr) -> bool {
        match flat_pins(phys.raw()) {
            Some(pins) => pins.load(Ordering::Acquire) != 0,
            None => spill_holds(phys.raw()).pins != 0,
        }
    }

    /// Whether [`get_ref`] holds the frame.
    pub(crate) fn is_got(phys: PhysAddr) -> bool {
        match flat_entry(phys.raw()) {
            Some(slot) => slot.node_plus_one.load(Ordering::Acquire) & GET_MASK != 0,
            None => spill_holds(phys.raw()).gets != 0,
        }
    }

    #[inline]
    fn flat_slot(key: u64) -> Option<&'static AtomicU64> {
        flat_entry(key).map(|slot| &slot.state)
    }

    /// Reserve a batch epoch. Epoch 0 is reserved for non-batch
    /// increments so a fresh slot can never alias a live batch.
    /// Wraparound can only turn "already shared" into a spurious "newly
    /// shared" for a duplicate alias — one redundant write-protect,
    /// never a missed one.
    fn flat_next_epoch() -> u32 {
        let mut epoch = FLAT_EPOCH.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if epoch == 0 {
            epoch = FLAT_EPOCH.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        }
        epoch
    }

    /// Add one owner. Returns `(previous_count, newly_shared)` where a
    /// missing registration reports the implicit sole owner `1`, exactly
    /// like `RefTable::increment` / `increment_batch`.
    fn flat_increment(slot: &AtomicU64, epoch: u32) -> (u32, bool) {
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            let count = cur as u32;
            let (next, previous, newly) = if count <= 1 {
                ((u64::from(epoch) << 32) | 2, count.max(1), true)
            } else {
                let stored_epoch = (cur >> 32) as u32;
                (
                    // Saturate, never wrap: a wrapped count would
                    // report sole ownership of a shared frame.
                    (cur & !FLAT_COUNT_MASK) | u64::from(count.saturating_add(1)),
                    count,
                    epoch != 0 && stored_epoch == epoch,
                )
            };
            match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return (previous, newly),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Drop one owner. `None` when the frame was never registered.
    /// Mirrors `RefTable::decrement`: an ordinary drop from 1 (and a
    /// rollback drop from 2) returns the slot to the implicit
    /// sole-owner representation. The stored epoch is cleared — it only
    /// carries meaning within the `inc_ref_batch` call that wrote it,
    /// and the VMA transaction serializes that batch against any
    /// decrement of the same frames.
    fn flat_decrement(slot: &AtomicU64, rollback: bool) -> Option<(u32, u32)> {
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            let count = cur as u32;
            if count == 0 {
                return None;
            }
            let next_count = count.saturating_sub(1);
            let next = if count <= 1 || (rollback && count == 2) {
                0
            } else {
                u64::from(next_count)
            };
            match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some((count, next_count)),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Whether [`init_flat_table`] has published the table.
    pub(super) fn flat_table_is_live() -> bool {
        !FLAT.load(Ordering::Acquire).is_null()
    }

    /// One-time boot initialisation of the flat PFN-indexed table.
    ///
    /// Must run after the slab heap and `init_from_map` are live and
    /// BEFORE the first user address space exists: any refcount already
    /// registered for an in-range key is migrated under its shard lock,
    /// but concurrent COW traffic during the migration itself is not
    /// supported (there is none — user tasks spawn much later in boot).
    /// A failed `valloc` leaves the sharded hash serving everything.
    pub fn init_flat_table() {
        if !FLAT.load(Ordering::Acquire).is_null() {
            return;
        }
        let limit = super::managed_phys_end();
        if limit == 0 {
            return;
        }
        let frames = (limit >> super::PAGE_SHIFT) as usize;
        let bytes = frames * core::mem::size_of::<FlatCowSlot>();
        let Some(ptr) = crate::vmalloc::valloc(bytes) else {
            return;
        };
        // SAFETY: `valloc` returned `bytes` of exclusively-owned,
        // frame-backed kernel memory; zero it before publication.
        unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, bytes) };
        let base = ptr.as_ptr() as *mut FlatCowSlot;
        // Only known boot RAM gets a cached node. PFN holes stay unknown so
        // later hotplug cannot inherit a fabricated node-0 classification.
        // Resolve before publication, while boot topology is authoritative;
        // no user address space exists yet. A byte address within a frame has
        // the same node as its page-aligned start.
        // Machines without an SRAT never run rebalance. Once the frame
        // caches go live, every boot frame there belongs to node 0. Record
        // that too, so e.g. registering a page table during a direct-map
        // split under CPA_LOCK need not take the hotplug lock. A caller
        // before either publication still leaves provenance unknown.
        let caches_live = super::FRAME_CACHE_ENABLED.load(Ordering::Acquire);
        let rebalanced = super::ALLOC.numa_aware.load(Ordering::Acquire);
        let boot_ranges = if rebalanced || caches_live {
            super::BOOT_MEMORY_RANGES.lock().clone()
        } else {
            narf_lib::tcb_arena::TcbVec::new()
        };
        for (start, len) in boot_ranges {
            let first = (start.saturating_add(super::PAGE_SIZE - 1) >> super::PAGE_SHIFT) as usize;
            let end = ((start.saturating_add(len) >> super::PAGE_SHIFT) as usize).min(frames);
            for index in first..end {
                let node = if rebalanced {
                    super::firmware_node((index as u64) << super::PAGE_SHIFT)
                } else {
                    0
                };
                // SAFETY: valloc owns `frames` initialized entries.
                unsafe { &*base.add(index) }
                    .node_plus_one
                    .store(node as u32 + 1, Ordering::Relaxed);
            }
        }
        for shard in &REFCOUNTS {
            let mut guard = shard.map.lock();
            if let Some(table) = guard.as_mut() {
                for slot in &mut table.slots {
                    if let RefSlot::Occupied { key, count, .. } = *slot {
                        let index = (key >> super::PAGE_SHIFT) as usize;
                        if index < frames {
                            // SAFETY: `base` holds `frames` entries.
                            unsafe { &*base.add(index) }
                                .state
                                .store(u64::from(count), Ordering::Relaxed);
                            *slot = RefSlot::Tombstone;
                            table.len -= 1;
                            table.tombstones += 1;
                        }
                    }
                }
            }
        }
        init_memcg_words(frames);
        FLAT_FRAMES.store(frames, Ordering::Relaxed);
        FLAT.store(base, Ordering::Release);
        // Page tables registered before the table existed (kernel tables
        // built during boot) move from the hash registry to their marks.
        super::move_pagetable_registry_into_marks();
    }

    /// Increment the refcount on `phys`. Returns the new count.
    /// First call (frame previously had count 0 / unregistered)
    /// inserts a count of 2 — the implicit "1" for the original
    /// owner plus the "1" for the new sharer. Subsequent
    /// `inc_ref`s add one each.
    pub fn inc_ref(phys: PhysAddr) -> u32 {
        let key = phys.raw();
        if let Some(slot) = flat_slot(key) {
            let (previous, _) = flat_increment(slot, 0);
            return previous.wrapping_add(1);
        }
        let mut g = REFCOUNTS[ref_shard(key)].map.lock();
        let map = g.get_or_insert_with(RefTable::new);
        // Bump from N to N+1; "first share" promotes the implicit
        // owner from `1` (representing the original sole owner) to
        // `2` (original + new sharer).
        map.increment(key).wrapping_add(1)
    }

    /// [`inc_ref`] for a caller that has no reference and does not know whether anybody
    /// has: `false` if the frame has no count, as one that is free (`folio_try_get`). It
    /// may be somebody else's by then, so the caller looks what it is after this.
    pub(crate) fn inc_ref_if_counted(phys: PhysAddr) -> bool {
        let key = phys.raw();
        if let Some(slot) = flat_slot(key) {
            let more = |state: u64| {
                let count = state as u32;
                (count != 0)
                    .then(|| (state & !FLAT_COUNT_MASK) | u64::from(count.saturating_add(1)))
            };
            return slot
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, more)
                .is_ok();
        }
        let mut guard = REFCOUNTS[ref_shard(key)].map.lock();
        match guard.as_mut() {
            Some(map) if map.count(key) != 0 => {
                map.increment(key);
                true
            }
            _ => false,
        }
    }

    /// Increment the COW reference for every non-zero frame in `frames`.
    ///
    /// Frames are grouped by refcount shard before any lock is taken, so a
    /// fork of an N-page address space acquires each touched shard once rather
    /// than disabling IRQs around N independent lock acquisitions. The return
    /// bitmap preserves input order and marks every occurrence of a frame that
    /// transitioned from sole-owned to shared during this batch. Fork uses it
    /// to write-protect only newly shared parent leaves.
    ///
    /// Duplicate addresses are intentional: each occurrence represents
    /// another owner and therefore contributes one reference. If a sole-owned
    /// frame occurs more than once, every occurrence is marked so every parent
    /// alias loses WRITE before the child can observe it.
    pub fn inc_ref_batch(frames: &[PhysAddr]) -> Vec<bool> {
        if !FLAT.load(Ordering::Acquire).is_null() {
            let epoch = flat_next_epoch();
            let mut newly_shared = alloc::vec![false; frames.len()];
            // Out-of-range (hotplug) keys fall back to the sharded hash;
            // they still need the hash's own batch-epoch machinery so
            // duplicate aliases are all marked.
            let mut spill: Vec<(u64, usize)> = Vec::new();
            for (index, phys) in frames.iter().enumerate() {
                let key = phys.raw();
                if key == 0 {
                    continue;
                }
                if let Some(slot) = flat_slot(key) {
                    let (_, newly) = flat_increment(slot, epoch);
                    newly_shared[index] = newly;
                } else {
                    spill.push((key, index));
                }
            }
            for (shard, refcounts) in REFCOUNTS.iter().enumerate() {
                let mut guard = None;
                let mut hash_epoch = 0;
                for &(key, index) in &spill {
                    if ref_shard(key) != shard {
                        continue;
                    }
                    let g = guard.get_or_insert_with(|| refcounts.map.lock());
                    let map = g.get_or_insert_with(RefTable::new);
                    if hash_epoch == 0 {
                        hash_epoch = map.begin_batch();
                    }
                    if map.increment_batch(key, hash_epoch) {
                        newly_shared[index] = true;
                    }
                }
            }
            return newly_shared;
        }
        let mut newly_shared = alloc::vec![false; frames.len()];
        let mut counts = [0usize; REFCOUNT_SHARDS];
        for phys in frames {
            let key = phys.raw();
            if key != 0 {
                counts[ref_shard(key)] += 1;
            }
        }
        let nonzero = counts.iter().sum();
        let mut next = [0usize; REFCOUNT_SHARDS];
        let mut offset = 0usize;
        for (shard, count) in counts.iter().copied().enumerate() {
            next[shard] = offset;
            offset += count;
        }
        let mut entries = alloc::vec![(0u64, 0usize); nonzero];
        for (index, phys) in frames.iter().enumerate() {
            let key = phys.raw();
            if key == 0 {
                continue;
            }
            let shard = ref_shard(key);
            entries[next[shard]] = (key, index);
            next[shard] += 1;
        }

        let mut start = 0usize;
        for (shard, count) in counts.into_iter().enumerate() {
            if count == 0 {
                continue;
            }
            let shard_entries = &entries[start..start + count];
            let mut guard = REFCOUNTS[shard].map.lock();
            let map = guard.get_or_insert_with(RefTable::new);
            // Keep the counting-partition's input order. Sorting every shard
            // made a repeated fork pay O(pages log pages) even though the
            // common case contains no aliases and every refcount row already
            // exists. Linux increments each struct-page refcount directly;
            // doing the same ordered walk here leaves the operation linear.
            //
            // The table's batch epoch remembers a transition made by an
            // earlier alias without allocating or searching a second vector.
            // Every occurrence still gets its own reference and bitmap bit.
            let epoch = map.begin_batch();
            for &(key, input_index) in shard_entries {
                if map.increment_batch(key, epoch) {
                    newly_shared[input_index] = true;
                }
            }
            start += count;
        }
        debug_assert_eq!(start, nonzero);
        newly_shared
    }

    /// One fork's incremental COW retain pass.
    ///
    /// [`inc_ref_batch`]'s slice shape forces the caller to materialize
    /// every resident private frame in a side vector before any retain
    /// happens; this cursor gives the same batch semantics one frame at a
    /// time so fork can retain while it walks its regions. The flat-table
    /// epoch is reserved lazily on the first retain, and duplicate aliases
    /// of a frame whose sole→shared transition happened in this pass all
    /// report newly-shared, exactly like [`inc_ref_batch`]'s bitmap. Keys
    /// outside the flat table (memory hotplug, pre-init callers) take
    /// their shard lock per call and track this pass's transitions in a
    /// linear spill list — both are cold by construction, so the common
    /// fork never leaves the lock-free flat path.
    pub(crate) struct ForkRetain {
        flat_epoch: u32,
        spill_transitioned: Vec<u64>,
    }

    pub(crate) fn begin_fork_retain() -> ForkRetain {
        ForkRetain {
            flat_epoch: 0,
            spill_transitioned: Vec::new(),
        }
    }

    impl ForkRetain {
        /// Add one COW owner for the resident frame `phys` and report
        /// whether the frame is newly shared — its sole→shared transition
        /// happened during this pass (every duplicate alias of such a frame
        /// also reports true, so each writable parent alias gets
        /// write-protected). Failed forks undo these retains with
        /// [`rollback_inc_ref_batch`] over the frames retained so far.
        pub(crate) fn retain(&mut self, phys: PhysAddr) -> bool {
            let key = phys.raw();
            debug_assert_ne!(key, 0, "COW retain requires a resident frame");
            // First, so that the page counts as newly shared.
            crate::swap_cache::before_sharing(phys);
            if let Some(slot) = flat_slot(key) {
                if self.flat_epoch == 0 {
                    self.flat_epoch = flat_next_epoch();
                }
                return flat_increment(slot, self.flat_epoch).1;
            }
            let previous = {
                let mut guard = REFCOUNTS[ref_shard(key)].map.lock();
                guard.get_or_insert_with(RefTable::new).increment(key)
            };
            if previous <= 1 {
                self.spill_transitioned.push(key);
                true
            } else {
                self.spill_transitioned.contains(&key)
            }
        }
    }

    /// Undo speculative retains previously added by [`inc_ref_batch`] or
    /// [`ForkRetain::retain`].
    ///
    /// Fork uses this only for private frames whose child VMAs
    /// were never published.  The original owner is therefore still live: a
    /// count that falls from two to one is removed from the table, restoring
    /// the implicit sole-owner representation, and no frame is released. A page that KSM
    /// merged keeps its count of one, by which ksmd knows that it is there.
    /// Duplicate inputs remain distinct retains and are rolled back in full.
    /// This path allocates nothing and takes each touched shard at most once.
    pub(crate) fn rollback_inc_ref_batch(frames: &[PhysAddr]) {
        for (shard, refcounts) in REFCOUNTS.iter().enumerate() {
            let mut guard = None;
            for &phys in frames {
                let key = phys.raw();
                if key == 0 || ref_shard(key) != shard {
                    continue;
                }
                let implicit = !crate::ksm::is_merged(phys);
                if let Some(slot) = flat_slot(key) {
                    let (previous, _) = flat_decrement(slot, implicit)
                        .expect("speculative COW retain must remain registered");
                    assert!(previous > 1, "cannot roll back the original COW owner");
                    continue;
                }
                let g = guard.get_or_insert_with(|| refcounts.map.lock());
                let map = g
                    .as_mut()
                    .expect("speculative COW retain must have a refcount table");
                let (previous, _) = map
                    .decrement(key, implicit)
                    .expect("speculative COW retain must remain registered");
                assert!(previous > 1, "cannot roll back the original COW owner");
            }
        }
    }

    /// Decrement the refcount on `phys`. Returns the new count
    /// (post-decrement). If `phys` was never `inc_ref`'d, returns
    /// 0 — `free_frame` then returns the frame to the bin
    /// directly, matching pre-COW semantics.
    pub fn dec_ref(phys: PhysAddr) -> u32 {
        let key = phys.raw();
        if let Some(slot) = flat_slot(key) {
            return flat_decrement(slot, false).map_or(0, |(_, next)| next);
        }
        let mut g = REFCOUNTS[ref_shard(key)].map.lock();
        let map = match g.as_mut() {
            Some(m) => m,
            None => return 0,
        };
        // We want the post-decrement value. If the count is
        // already 1, drop the entry entirely so an unregistered
        // frame's next `free_frame` doesn't have to look it up.
        map.decrement(key, false).map_or(0, |(_, next)| next)
    }

    /// Drop one owner for every non-zero input and return exactly the frames
    /// whose final COW owner was removed (or which were never registered).
    ///
    /// Results preserve input order within each shard only; callers must treat
    /// them as an ownership set, not as a positional mask. Duplicate inputs
    /// are processed as distinct owner drops. Each touched shard is locked
    /// once, eliminating per-page IRQ disable/restore cycles during teardown.
    pub fn dec_ref_batch(frames: &[PhysAddr]) -> Vec<PhysAddr> {
        if !FLAT.load(Ordering::Acquire).is_null() {
            let mut releasable = Vec::with_capacity(frames.len());
            for &phys in frames {
                let key = phys.raw();
                if key == 0 {
                    continue;
                }
                match flat_slot(key) {
                    Some(slot) => match flat_decrement(slot, false) {
                        Some((previous, _)) if previous > 1 => {}
                        _ => releasable.push(phys),
                    },
                    None => {
                        // Hotplug key: sharded-hash drop (rare path).
                        let mut guard = REFCOUNTS[ref_shard(key)].map.lock();
                        match guard.as_mut().and_then(|map| map.decrement(key, false)) {
                            Some((previous, _)) if previous > 1 => {}
                            _ => releasable.push(phys),
                        }
                    }
                }
            }
            return releasable;
        }
        let mut by_shard: [Vec<usize>; REFCOUNT_SHARDS] = core::array::from_fn(|_| Vec::new());
        for (index, phys) in frames.iter().enumerate() {
            let key = phys.raw();
            if key != 0 {
                by_shard[ref_shard(key)].push(index);
            }
        }

        // Reserve before any refcount reaches zero. Growing this vector while
        // holding a COW shard after final-owner removal would make teardown's
        // forward progress depend on a recursive frame allocation.
        let mut releasable = Vec::with_capacity(frames.len());
        for (shard, indices) in by_shard.into_iter().enumerate() {
            if indices.is_empty() {
                continue;
            }
            let mut guard = REFCOUNTS[shard].map.lock();
            for index in indices {
                let phys = frames[index];
                let Some(map) = guard.as_mut() else {
                    releasable.push(phys);
                    continue;
                };
                let key = phys.raw();
                let Some((previous, _)) = map.decrement(key, false) else {
                    releasable.push(phys);
                    continue;
                };
                if previous <= 1 {
                    releasable.push(phys);
                }
            }
        }
        releasable
    }

    /// Drop one owner for every non-zero input, invoking `on_release(phys)`
    /// for each frame whose final COW owner was removed (or which was never
    /// registered). Unlike [`dec_ref_batch`] this allocates nothing: the
    /// caller supplies the sink, so freeing memory never depends on a
    /// recursive allocation. That is a hard requirement for the teardown and
    /// OOM-reaper paths, which run precisely when memory is exhausted.
    ///
    /// The caller supplies at most one allocator teardown window. A fixed-size
    /// counting sort groups that window by shard in O(frames + shards), then
    /// each touched shard is locked exactly once. `on_release` runs while the
    /// shard lock is held, so it must only record the address (e.g. into a
    /// stack buffer) — it must not take the zone/cache locks, which would
    /// invert the established lock order.
    /// Callers scrub/publish released frames after this returns.
    ///
    /// Out of line: inlined into `free_final_owner_window`, the counting
    /// sort's shard tables and ordered window sat under that frame on the
    /// frame gate's worst direct-call path (both arches, ci 52894117421),
    /// even though this stage is finished before the released window is
    /// published through the deep free chain.
    #[inline(never)]
    pub(super) fn dec_ref_batch_each(frames: &[PhysAddr], mut on_release: impl FnMut(PhysAddr)) {
        assert!(
            frames.len() <= super::FREE_BATCH_WINDOW,
            "COW decrement batch exceeds allocator teardown window"
        );
        if !FLAT.load(Ordering::Acquire).is_null() {
            // Allocation-free by construction: one lock-free atomic per
            // in-range frame, a single transient shard lock per hotplug
            // frame.
            for &phys in frames {
                let key = phys.raw();
                if key == 0 {
                    continue;
                }
                match flat_slot(key) {
                    Some(slot) => match flat_decrement(slot, false) {
                        Some((previous, _)) if previous > 1 => {}
                        _ => on_release(phys),
                    },
                    None => {
                        let mut guard = REFCOUNTS[ref_shard(key)].map.lock();
                        match guard.as_mut().and_then(|map| map.decrement(key, false)) {
                            Some((previous, _)) if previous > 1 => {}
                            _ => on_release(phys),
                        }
                    }
                }
            }
            return;
        }
        // The window is at most `FREE_BATCH_WINDOW` frames, so shard
        // counts and offsets fit a `u16`; word-sized tables would double
        // this frame for values that never reach three digits.
        let mut counts = [0u16; REFCOUNT_SHARDS];
        for &phys in frames {
            if phys.raw() != 0 {
                counts[ref_shard(phys.raw())] += 1;
            }
        }
        let mut next = [0u16; REFCOUNT_SHARDS];
        let mut total = 0u16;
        for (shard, count) in counts.iter().copied().enumerate() {
            next[shard] = total;
            total += count;
        }
        let mut ordered = [PhysAddr::new(0); super::FREE_BATCH_WINDOW];
        for &phys in frames {
            if phys.raw() == 0 {
                continue;
            }
            let shard = ref_shard(phys.raw());
            ordered[usize::from(next[shard])] = phys;
            next[shard] += 1;
        }

        let mut start = 0usize;
        for (shard, count) in counts.into_iter().enumerate() {
            let count = usize::from(count);
            if count == 0 {
                continue;
            }
            let mut guard = REFCOUNTS[shard].map.lock();
            for &phys in &ordered[start..start + count] {
                let Some(map) = guard.as_mut() else {
                    on_release(phys);
                    continue;
                };
                let key = phys.raw();
                let Some((previous, _)) = map.decrement(key, false) else {
                    on_release(phys);
                    continue;
                };
                if previous <= 1 {
                    on_release(phys);
                }
            }
            start += count;
        }
        debug_assert_eq!(start, usize::from(total));
    }

    /// Read-only peek at a frame's refcount. Returns 0 if the
    /// frame was never registered; otherwise the current count.
    pub fn count(phys: PhysAddr) -> u32 {
        let key = phys.raw();
        if let Some(slot) = flat_slot(key) {
            return slot.load(Ordering::Acquire) as u32;
        }
        REFCOUNTS[ref_shard(key)]
            .map
            .lock()
            .as_ref()
            .map_or(0, |map| map.count(key))
    }

    /// [`count`] without the reference of the swap cache: how many mappings, and whoever
    /// else holds the page, there are.
    pub(crate) fn count_beside_cache(phys: PhysAddr) -> u32 {
        let count = count(phys);
        if count > 1 && crate::swap_cache::is_cached(phys) {
            count - 1
        } else {
            count
        }
    }

    /// Snapshot COW counts in the same order as `frames`.
    ///
    /// Each touched shard is locked once, so page-table construction can
    /// derive permissions for a complete region without one IRQ-disabling
    /// lock acquisition per leaf. Zero/unregistered frames report zero and
    /// duplicate inputs receive identical snapshots.
    pub fn count_batch(frames: &[PhysAddr]) -> Vec<u32> {
        if !FLAT.load(Ordering::Acquire).is_null() {
            let mut counts = alloc::vec![0; frames.len()];
            for (index, phys) in frames.iter().enumerate() {
                let key = phys.raw();
                if key == 0 {
                    continue;
                }
                counts[index] = match flat_slot(key) {
                    Some(slot) => slot.load(Ordering::Acquire) as u32,
                    None => REFCOUNTS[ref_shard(key)]
                        .map
                        .lock()
                        .as_ref()
                        .map_or(0, |map| map.count(key)),
                };
            }
            return counts;
        }
        let mut counts = alloc::vec![0; frames.len()];
        let mut by_shard: [Vec<usize>; REFCOUNT_SHARDS] = core::array::from_fn(|_| Vec::new());
        for (index, phys) in frames.iter().enumerate() {
            let key = phys.raw();
            if key != 0 {
                by_shard[ref_shard(key)].push(index);
            }
        }

        for (shard, indices) in by_shard.into_iter().enumerate() {
            if indices.is_empty() {
                continue;
            }
            let guard = REFCOUNTS[shard].map.lock();
            let Some(map) = guard.as_ref() else {
                continue;
            };
            for index in indices {
                let key = frames[index].raw();
                counts[index] = map.count(key);
            }
        }
        counts
    }

    /// The owners that a write to a private page must not reach: [`count`],
    /// but one for a page that is pinned.
    ///
    /// A pinned private page belongs to one mapping (Linux `PageAnonExclusive`
    /// on a `FOLL_PIN` page). Pinning unshares it first, and fork, KSM,
    /// migration and reclaim leave a pinned page alone. What else [`count`]
    /// has are holds on that same page, and the mapping writes to it in place
    /// so that both sides of the pin keep seeing the same memory
    /// (`wp_can_reuse_anon_folio`). A page held only with [`get_ref`] counts
    /// its holder: that one keeps the bytes and gets the old page.
    ///
    /// The caller holds the region lock of the mapping, which excludes a new
    /// pin of its page. A pin that ends meanwhile may cost a needless copy.
    ///
    /// A page that KSM merged always has more than one, also when a single mapping is
    /// left: it stays as it is until it is freed (`folio_test_ksm` there).
    pub(crate) fn sharers(phys: PhysAddr) -> u32 {
        sharers_of(phys, count(phys))
    }

    /// [`sharers`] for every frame of `frames`, in the same order.
    pub(crate) fn sharers_batch(frames: &[PhysAddr]) -> Vec<u32> {
        let mut counts = count_batch(frames);
        for (count, phys) in counts.iter_mut().zip(frames) {
            *count = sharers_of(*phys, *count);
        }
        counts
    }

    /// Looks for a pin only at more than one owner: a page that is not shared
    /// needs no second look, nor the lock of a hot-plugged frame's marker.
    #[inline]
    fn sharers_of(phys: PhysAddr, count: u32) -> u32 {
        if crate::ksm::is_merged(phys) {
            count.max(2)
        } else if count > 1 && is_dma_pinned(phys) {
            1
        } else {
            count
        }
    }

    /// Test hook — drop every recorded refcount. Tests that
    /// exercise inc/dec sequences should call this to start from
    /// a clean slate.
    #[doc(hidden)]
    pub fn __test_clear() {
        let ptr = FLAT.load(Ordering::Acquire);
        if !ptr.is_null() {
            let frames = FLAT_FRAMES.load(Ordering::Relaxed);
            for index in 0..frames {
                // SAFETY: `ptr` holds `frames` published entries.
                unsafe { &*ptr.add(index) }
                    .state
                    .store(0, Ordering::Relaxed);
            }
        }
        for s in &REFCOUNTS {
            *s.map.lock() = None;
        }
    }

    /// Both grow under their own shard's lock, and freeing a block may ask
    /// `SPILL_MEMCG` for its charge.
    fn smoke_cow_shards_can_grow_under_their_lock() -> narf_kernel_test::TestResult {
        #[cfg(feature = "cgroup")]
        match crate::tcb_arena::grows_under(|| SPILL_MEMCG[0].lock()) {
            narf_kernel_test::TestResult::Pass => {}
            other => return other,
        }
        crate::tcb_arena::grows_under(|| REFCOUNTS[0].map.lock())
    }
    narf_kernel_test::kernel_test_in!(
        "memory/tcb_arena",
        smoke_cow_shards_can_grow_under_their_lock
    );

    // Always compiled so this exercises the same table implementation used by
    // the in-kernel test image rather than a hosted-only substitute.
    mod tests {
        use super::RefTable;
        use narf_kernel_test::{kernel_test_in, TestResult};

        /// smaps and allocator return paths must not take the hotplug registry
        /// lock for a registered frame. Compare with the firmware bridge, then
        /// hold that registry while checking both whole-frame and byte lookups.
        fn smoke_frame_node_metadata_bypasses_topology_locks() -> TestResult {
            let Ok(frame) = super::super::alloc_frame() else {
                return TestResult::Fail("no frame for NUMA metadata smoke");
            };
            let phys = frame.start_address().raw();
            let cached = super::cached_node_for_phys(phys);
            // SAFETY: the linked frame bridge is the uncached topology oracle.
            let expected = unsafe { super::super::narf_phys_to_node(phys) } as usize;
            let result = match cached {
                None if !super::flat_table_is_live() => {
                    TestResult::Skip("boot node metadata is unavailable")
                }
                None => TestResult::Fail("allocated boot frame lacks NUMA provenance"),
                Some(node) if node != expected => {
                    TestResult::Fail("cached NUMA node differs from the topology bridge")
                }
                Some(node) => {
                    if super::cached_node_for_phys(u64::MAX).is_some() {
                        super::super::free_frame(frame);
                        return TestResult::Fail("unknown PFN acquired fabricated provenance");
                    }
                    let _ranges = super::super::HOTPLUG_RANGES.lock();
                    if [0, 1, super::super::PAGE_SIZE - 1]
                        .into_iter()
                        .all(|offset| {
                            super::super::node_for_phys(phys + offset) == node
                            // SAFETY: the allocated frame stays live.
                            && unsafe { super::super::narf_phys_node(phys + offset) } == node
                        })
                    {
                        TestResult::Pass
                    } else {
                        TestResult::Fail("frame-node lookup lost registered provenance")
                    }
                }
            };
            super::super::free_frame(frame);
            result
        }
        kernel_test_in!(
            "memory/numa",
            smoke_frame_node_metadata_bypasses_topology_locks
        );

        fn smoke_cow_refcount_hash_index_grows_through_tombstones() -> TestResult {
            let mut table = RefTable::new();
            for page in 1..=192u64 {
                if table.increment(page << super::super::PAGE_SHIFT) != 1 {
                    return TestResult::Fail("fresh COW hash entry was not implicit owner 1");
                }
            }
            for page in (2..=192u64).step_by(2) {
                let key = page << super::super::PAGE_SHIFT;
                if table.decrement(key, false) != Some((2, 1))
                    || table.decrement(key, false) != Some((1, 0))
                {
                    return TestResult::Fail("COW hash decrement lost owner cardinality");
                }
            }
            for page in 193..=320u64 {
                table.increment(page << super::super::PAGE_SHIFT);
            }
            let old_survived = (1..=192u64).all(|page| {
                table.count(page << super::super::PAGE_SHIFT) == if page & 1 == 0 { 0 } else { 2 }
            });
            let new_visible =
                (193..=320u64).all(|page| table.count(page << super::super::PAGE_SHIFT) == 2);
            if !old_survived || !new_visible || table.len != 224 {
                return TestResult::Fail("COW hash growth lost a live key across tombstones");
            }

            // Rollback of the only speculative share returns to the implicit
            // owner representation and must preserve neighboring probe chains.
            let rollback_key = 256u64 << super::super::PAGE_SHIFT;
            if table.decrement(rollback_key, true) != Some((2, 1))
                || table.count(rollback_key) != 0
                || table.count(255u64 << super::super::PAGE_SHIFT) != 2
                || table.count(257u64 << super::super::PAGE_SHIFT) != 2
            {
                return TestResult::Fail("COW rollback broke the hash probe chain");
            }
            TestResult::Pass
        }
        kernel_test_in!(
            "memory/cow",
            smoke_cow_refcount_hash_index_grows_through_tombstones
        );

        /// End-to-end owner-count transitions through the PUBLIC cow API
        /// on a real allocated frame. In the boot kernel this exercises
        /// the flat PFN-indexed fast path (`init_flat_table` ran); when
        /// the flat table is absent it exercises the sharded hash — the
        /// contract is identical either way.
        fn smoke_cow_public_api_owner_transitions() -> TestResult {
            let Ok(frame) = super::super::alloc_frame() else {
                return TestResult::Fail("no frame available for COW smoke");
            };
            let phys = frame.start_address();
            let result = (|| {
                if super::count(phys) != 0 {
                    return TestResult::Fail("fresh frame already had a COW count");
                }
                if super::inc_ref(phys) != 2 {
                    return TestResult::Fail("first share must report two owners");
                }
                if super::dec_ref(phys) != 1 {
                    return TestResult::Fail("share drop must report the sole owner");
                }
                if super::count(phys) != 1 {
                    return TestResult::Fail("retained sole-owner row lost");
                }
                // Duplicate aliases in one batch: both occurrences must
                // report the sole→shared transition.
                let newly = super::inc_ref_batch(&[phys, phys]);
                if newly != alloc::vec![true, true] {
                    return TestResult::Fail("batch duplicate missed a newly-shared mark");
                }
                if super::count(phys) != 3 {
                    return TestResult::Fail("batch owners not all recorded");
                }
                // An already-shared frame in a later batch is NOT newly
                // shared.
                if super::inc_ref_batch(&[phys]) != alloc::vec![false] {
                    return TestResult::Fail("already-shared frame reported a transition");
                }
                if !super::dec_ref_batch(&[phys, phys]).is_empty() {
                    return TestResult::Fail("non-final owner drop reported releasable");
                }
                if super::count_batch(&[phys]) != alloc::vec![2] {
                    return TestResult::Fail("count_batch disagrees after batch drops");
                }
                // Drop to a single explicit share, then roll it back:
                // a 2 -> 1 rollback restores the implicit sole-owner
                // representation (count reads 0 = unregistered).
                if super::dec_ref(phys) != 1 || super::count(phys) != 1 {
                    return TestResult::Fail("owner drop to retained sole owner failed");
                }
                if super::inc_ref(phys) != 2 {
                    return TestResult::Fail("re-share of retained sole owner failed");
                }
                super::rollback_inc_ref_batch(&[phys]);
                if super::count(phys) != 0 {
                    return TestResult::Fail("rollback did not restore the implicit owner");
                }
                TestResult::Pass
            })();
            // The frame's count is back to unregistered on every path
            // above that reaches a verdict late; free unconditionally.
            super::super::free_frame(super::super::PhysFrame::new(phys));
            result
        }
        kernel_test_in!("memory/cow", smoke_cow_public_api_owner_transitions);
    }
}

/// Snapshot of allocator usage. Dispatches through the installed
/// `FrameAlloc`. Returns a zeroed `FrameStats` if no allocator
/// has been installed yet (pre-init).
pub fn stats() -> FrameStats {
    current_alloc().map(|a| a.stats()).unwrap_or(FrameStats {
        total: 0,
        free: 0,
        reserved: 0,
    })
}

/// `totalram_pages`: the pages the allocator manages.
#[inline]
pub(crate) fn managed_pages() -> u64 {
    ALLOC.total_frames.load(Ordering::Relaxed) as u64
}

/// The managed RAM ranges `(start, len)` the buddy allocator was seeded
/// with, plus hot-plugged ones (a snapshot).
pub(crate) fn managed_ram_ranges() -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = BOOT_MEMORY_RANGES.lock().iter().copied().collect();
    ranges.extend(
        HOTPLUG_RANGES
            .lock()
            .iter()
            .filter(|range| range.online)
            .map(|range| (range.start, range.len)),
    );
    ranges
}

/// One past the highest boot-donated RAM byte, or 0 before `init_from_map`.
/// This sizes the flat COW refcount table. Hotplug can later donate above
/// this bound and those frames use the sharded-hash COW path.
pub(crate) fn managed_phys_end() -> u64 {
    BOOT_MEMORY_END.load(Ordering::Acquire)
}

/// Buddy-backed implementation of `stats`.
fn buddy_stats() -> FrameStats {
    // The online mask is published after each node's counters and cleared
    // only after its final range has left the allocator. Sparse iteration
    // therefore preserves the aggregate while avoiding 16 cache-line reads
    // on the overwhelmingly common one-node system.
    let mut nodes = online_node_mask();
    let mut free = 0usize;
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        free = free.saturating_add(ALLOC.node_free_frames[node].load(Ordering::Relaxed));
        nodes &= nodes - 1;
    }
    FrameStats {
        total: ALLOC.total_frames.load(Ordering::Relaxed),
        free,
        reserved: ALLOC.reserved_frames.load(Ordering::Relaxed),
    }
}

/// Per-node free-frame count. Returns 0 when `node` is out of range
/// or the allocator hasn't been initialised.
pub fn node_free(node: usize) -> usize {
    if node >= MAX_NUMA_NODES {
        return 0;
    }
    ALLOC.node_free_frames[node].load(Ordering::Relaxed)
}

/// Stable number of allocator-managed base pages assigned to `node`.
///
/// The snapshot is established at SRAT-driven rebalance, after early
/// reserved/boot allocations have been removed from the buddy pool.
pub fn node_total(node: usize) -> usize {
    if node >= MAX_NUMA_NODES {
        return 0;
    }
    ALLOC.node_total_frames[node].load(Ordering::Relaxed)
}

/// Nodes that can hold buddy frames: online nodes, plus node 0 (which
/// holds everything until `rebalance_to_topology` runs) — the same set
/// `alloc_pages_below` scans.
fn frame_node_mask() -> u64 {
    online_node_mask() | 1
}

/// Managed base pages in `zone`, summed over every node holding frames.
/// Lock-free: reads each zone's published counter ([`ZoneCounters`]).
pub fn zone_total(zone: buddy::Zone) -> usize {
    let mut total = 0;
    let mut nodes = frame_node_mask();
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        nodes &= nodes - 1;
        if node >= MAX_NUMA_NODES {
            break;
        }
        total += ZONES[node][zone.index()].total_frames();
    }
    total
}

/// Free base pages in `zone`: buddy free lists plus the per-CPU caches
/// (order-0 frames and order-1 pairs) that already hold the zone's
/// frames — the same accounting `node_free_blocks` uses per node.
/// Cached frames count as free here, as in Linux where pcp pages count
/// toward the zone's free pages; the reserve gates therefore see the
/// same free count the allocator can actually hand out.
///
/// Lock-free, like Linux's `zone_page_state(z, NR_FREE_PAGES)`: this runs
/// in the reserve gate of every frame allocation, where taking the zone
/// lock for a counter would put one global lock on every CPU's fast path.
pub fn zone_free(zone: buddy::Zone) -> usize {
    let mut free = 0;
    let mut nodes = frame_node_mask();
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        nodes &= nodes - 1;
        if node >= MAX_NUMA_NODES {
            break;
        }
        free += ZONES[node][zone.index()].free_frames();
        free += FRAME_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed);
        free += 2 * PAIR_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed);
    }
    free
}

/// Frames [`alloc_frame`] can hand out before the zone it draws from is down
/// to its `high` watermark plus the lowmem reserve; every free frame while both
/// are unset. For large requests, which can do without: user memory is refused
/// at `min` only, so this reaches 0 first. Lock-free, a snapshot.
pub(crate) fn frames_above_high_watermark() -> usize {
    let zone = default_zone();
    let floor = crate::reclaim::watermark_high_zone(zone)
        .saturating_add(crate::reclaim::lowmem_reserve_pages());
    zone_free(zone).saturating_sub(floor as usize)
}

/// Managed base pages in (`node`, `zone`). Lock-free ([`ZoneCounters`]).
pub fn node_zone_total(node: usize, zone: buddy::Zone) -> usize {
    if node >= MAX_NUMA_NODES {
        return 0;
    }
    ZONES[node][zone.index()].total_frames()
}

/// Free base pages in (`node`, `zone`) — buddy free lists plus that
/// node's per-CPU caches for the zone. Lock-free ([`ZoneCounters`]).
pub fn node_zone_free(node: usize, zone: buddy::Zone) -> usize {
    if node >= MAX_NUMA_NODES {
        return 0;
    }
    ZONES[node][zone.index()].free_frames()
        + FRAME_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed)
        + 2 * PAIR_CACHE_FREE[node][zone.index()].load(Ordering::Relaxed)
}

/// Managed base pages for `node`'s `zone`, the zone dimension of
/// [`node_total`]. Frozen against allocation like `node_total`;
/// the two zones of a node sum to `node_total(node)`.
pub fn node_total_zoned(node: usize, zone: buddy::Zone) -> usize {
    if node >= MAX_NUMA_NODES {
        return 0;
    }
    ALLOC.node_total_frames_zoned[node][zone.index()].load(Ordering::Relaxed)
}

/// Snapshot the number of free buddy blocks at every order for `node`.
/// Sums both address zones (see [`node_free_blocks_zoned`] for the
/// per-zone split); the shape is unchanged for `/proc/buddyinfo`.
pub fn node_free_blocks(node: usize) -> [usize; BUDDY_ORDER_COUNT] {
    let mut counts = [0usize; BUDDY_ORDER_COUNT];
    if node >= MAX_NUMA_NODES {
        return counts;
    }
    for zone in [buddy::Zone::Dma32, buddy::Zone::Normal] {
        for (order, count) in node_free_blocks_zoned(node, zone).iter().enumerate() {
            counts[order] += count;
        }
    }
    counts
}

/// Snapshot the number of free buddy blocks at every order for one
/// (`node`, `zone`). Order 0 counts the per-CPU cached frames of
/// that zone and order 1 its cached pairs, exactly as
/// [`node_free_blocks`] does for the whole node; higher orders are
/// the zone's free lists alone. `/proc/buddyinfo` prints one line
/// per zone from this.
pub fn node_free_blocks_zoned(node: usize, zone: buddy::Zone) -> [usize; BUDDY_ORDER_COUNT] {
    let mut counts = [0usize; BUDDY_ORDER_COUNT];
    if node >= MAX_NUMA_NODES {
        return counts;
    }
    let zi = zone.index();
    let zone = ZONES[node][zi].lock();
    for (order, count) in counts.iter_mut().enumerate() {
        *count = zone.free_block_count(order as u8);
    }
    counts[0] += FRAME_CACHE_FREE[node][zi].load(Ordering::Relaxed);
    counts[1] += PAIR_CACHE_FREE[node][zi].load(Ordering::Relaxed);
    counts
}

/// Snapshot the number of free buddy blocks at every order for one
/// (`node`, `zone`) in migratetype `mt`'s partition. `/proc/pagetypeinfo`
/// prints one row per zone and migratetype from this.
///
/// Per-CPU cached frames are deliberately NOT counted here: the caches
/// do not record a block's migratetype, and Linux's `pagetypeinfo`
/// likewise counts free-list blocks only, not its per-CPU pagesets.
/// The counts therefore undercount free pages by the cached frames
/// (visible in `/proc/buddyinfo` orders 0–1 instead).
pub fn node_free_blocks_zoned_mt(
    node: usize,
    zone: buddy::Zone,
    mt: buddy::MigrateType,
) -> [usize; BUDDY_ORDER_COUNT] {
    let mut counts = [0usize; BUDDY_ORDER_COUNT];
    if node >= MAX_NUMA_NODES {
        return counts;
    }
    let zone = ZONES[node][zone.index()].lock();
    for (order, count) in counts.iter_mut().enumerate() {
        *count = zone.free_block_count_mt(order as u8, mt);
    }
    counts
}

/// True once `rebalance_to_topology` has run.
pub fn is_numa_aware() -> bool {
    ALLOC.numa_aware.load(Ordering::Acquire)
}

/// Diagnostic: walk every zone's free lists and confirm no frame
/// appears in more than one block. Returns `Ok(())` on success or
/// `Err((zone, frame_no, order_a, order_b))` describing the first
/// overlap found. Intended for smoke-test instrumentation, not hot
/// paths — O(N log N) per zone in total free-block count.
pub fn validate_no_overlap() -> Result<(), (usize, u64, u8, u8)> {
    for (i, zones) in ZONES.iter().enumerate() {
        for zone in zones {
            if let Err((f, oa, ob)) = zone.lock().validate_no_overlap() {
                return Err((i, f, oa, ob));
            }
        }
    }
    Ok(())
}

fn smoke_buddy_zone_locks_are_independent() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    // Every (node, zone) lock sits on its own cache line, and locking
    // one never blocks another — including the two zones of the same
    // node, which are independent locks by construction.
    let addrs = [
        core::ptr::addr_of!(ZONES[0][0]) as usize,
        core::ptr::addr_of!(ZONES[0][1]) as usize,
        core::ptr::addr_of!(ZONES[1][0]) as usize,
        core::ptr::addr_of!(ZONES[1][1]) as usize,
    ];
    for (i, &a) in addrs.iter().enumerate() {
        if a & 63 != 0 {
            return TestResult::Fail("buddy zone lock is not cache-line aligned");
        }
        for &b in &addrs[i + 1..] {
            if b.saturating_sub(a) < 64 {
                return TestResult::Fail("buddy zone locks share a cache line");
            }
        }
    }
    let _held = ZONES[0][0].lock();
    if ZONES[0][1].try_lock().is_none() {
        return TestResult::Fail("locking one zone blocks the other zone of the same node");
    }
    if ZONES[1][0].try_lock().is_none() {
        return TestResult::Fail("locking one buddy zone blocks another node");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_buddy_zone_locks_are_independent);

/// The lock-free counters the watermark gates read are the zone's own: under
/// a zone's lock, with every earlier holder's release behind us, the
/// published pair equals the zone's bookkeeping. A path that changed a zone
/// without republishing (boot seeding, the NUMA rebalance, hot-add) would
/// leave the gates comparing a stale free count against the watermarks.
#[cfg(feature = "kernel-test")]
fn smoke_zone_counters_match_the_zone_under_its_lock() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let mut managed = 0usize;
    for zones in ZONES.iter() {
        for entry in zones.iter() {
            let zone = entry.lock();
            if entry.free_frames() != zone.free_frame_count() {
                return TestResult::Fail("published free count differs from the zone's");
            }
            if entry.total_frames() != zone.total_frames() {
                return TestResult::Fail("published managed count differs from the zone's");
            }
            managed += zone.total_frames();
        }
    }
    if managed == 0 {
        return TestResult::Fail("no buddy zone manages any frame");
    }
    // The readers built on the counters agree with a locked walk.
    for zone in [buddy::Zone::Dma32, buddy::Zone::Normal] {
        let mut total = 0usize;
        let mut nodes = frame_node_mask();
        while nodes != 0 {
            let node = nodes.trailing_zeros() as usize;
            nodes &= nodes - 1;
            if node >= MAX_NUMA_NODES {
                break;
            }
            total += ZONES[node][zone.index()].lock().total_frames();
            if node_zone_total(node, zone) != ZONES[node][zone.index()].lock().total_frames() {
                return TestResult::Fail("node_zone_total differs from the locked zone");
            }
        }
        if zone_total(zone) != total {
            return TestResult::Fail("zone_total differs from the locked zones");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_zone_counters_match_the_zone_under_its_lock
);

/// `alloc_pages_below` (Linux `dma_set_coherent_mask` semantics): every
/// byte of the block is <= the limit, and a limit no RAM satisfies is an
/// error rather than a high frame.
fn smoke_alloc_pages_below_honours_mask() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    const DMA32: u64 = 0xffff_ffff;
    for order in [0u8, 1, 4, 7] {
        let frame = match alloc_pages_below(order, DMA32) {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("no DMA32 block although RAM starts below 4 GiB"),
        };
        let start = frame.start_address().raw();
        let last = start + (PAGE_SIZE << order) - 1;
        free_pages(frame, order);
        if last > DMA32 {
            return TestResult::Fail("alloc_pages_below returned bytes above the mask");
        }
        if start & ((PAGE_SIZE << order) - 1) != 0 {
            return TestResult::Fail("alloc_pages_below block not naturally aligned");
        }
    }
    // A limit inside the 1 MiB the buddy never manages: no frame can
    // satisfy it, so the call must fail instead of handing out RAM
    // above the mask.
    for limit in [0u64, 0xfff, 0x1000, LOW_RESERVED_BYTES - 1] {
        if alloc_pages_below(0, limit).is_ok() {
            return TestResult::Fail("alloc_pages_below satisfied a mask below managed RAM");
        }
    }
    // A mask ending mid-page cannot hold that page.
    let lowest = match alloc_pages_below(0, DMA32) {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("DMA32 order-0 allocation failed"),
    };
    let lo = lowest.start_address().raw();
    free_pages(lowest, 0);
    if let Ok(f) = alloc_pages_below(0, lo + 0x7ff) {
        let end = f.start_address().raw() + PAGE_SIZE - 1;
        free_pages(f, 0);
        if end > lo + 0x7ff {
            return TestResult::Fail("partial last page counted as allocatable");
        }
    }
    if alloc_pages_below(MAX_ORDER + 1, DMA32).is_ok() {
        return TestResult::Fail("order above MAX_ORDER accepted");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_alloc_pages_below_honours_mask);

/// Reserve claims are atomic: concurrent claimants cannot overshoot the
/// floor together, and dropping a claim returns its headroom.
fn smoke_reserve_claim_headroom_is_atomic() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    // free 110, floor 100: exactly 10 pages of claimable headroom.
    let first = try_reserve_claim_on(&COUNTER, || 110, 8, 100);
    if first.is_none() {
        return TestResult::Fail("first claim within headroom refused");
    }
    if try_reserve_claim_on(&COUNTER, || 110, 4, 100).is_some() {
        return TestResult::Fail("claims overshot the floor together");
    }
    // Held to the end: a claim that is not kept is given back at once.
    let last = try_reserve_claim_on(&COUNTER, || 110, 2, 100);
    if last.is_none() {
        return TestResult::Fail("claim exactly to the floor refused");
    }
    drop(first);
    if COUNTER.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("dropping a claim did not return its headroom");
    }
    drop(last);
    if COUNTER.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("the last claim left headroom behind");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_reserve_claim_headroom_is_atomic);

/// The compaction drain lock is not held across the closure: nesting a
/// bypass of the same node (compaction allocating, which drains again)
/// and of another node (cross-node compaction) both run instead of
/// self-deadlocking or AB-BA spinning, and the bypass stays published
/// for the whole closure.
fn smoke_cache_bypass_nests_without_drain_lock() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let node = current_cpu_node().min(MAX_NUMA_NODES - 1);
    let other = (node + 1) % MAX_NUMA_NODES;
    let inner = with_node_cache_bypassed(node, || {
        if !frame_cache_bypassed(node) {
            return 0;
        }
        let same = with_node_cache_bypassed(node, || 3);
        let cross = with_node_cache_bypassed(other, || 4);
        same + cross
    });
    if inner != 7 {
        return TestResult::Fail("nested cache bypass did not run");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_cache_bypass_nests_without_drain_lock);

/// Memalloc scope flags nest and restore. NoFs and NoIo say what reclaim may not do,
/// and the reclaim scope forbids it.
fn smoke_memalloc_scope_flags_nest() -> narf_kernel_test::TestResult {
    use crate::context::{alloc_flags, in_memalloc_scope, AllocFlags, MemallocScope};
    use narf_kernel_test::TestResult;
    if in_memalloc_scope() {
        return TestResult::Skip("already in a memalloc scope");
    }
    {
        let _nofs = MemallocScope::nofs();
        let flags = alloc_flags();
        if !flags.contains(AllocFlags::NO_FS) || flags.may_enter_fs() {
            return TestResult::Fail("NoFs scope did not keep reclaim out of a filesystem");
        }
        if !flags.may_reclaim() || !flags.may_start_io() {
            return TestResult::Fail("NoFs scope forbids reclaim that enters no filesystem");
        }
        {
            let _noio = MemallocScope::noio();
            let flags = alloc_flags();
            if !flags.may_reclaim() || flags.may_start_io() || flags.may_enter_fs() {
                return TestResult::Fail("NoIo scope allows I/O, or forbids all reclaim");
            }
        }
        if !alloc_flags().may_wait() {
            return TestResult::Fail("NoFs scope forbids to wait");
        }
        {
            let _on_top = MemallocScope::no_wait();
            if alloc_flags().may_wait() || !alloc_flags().may_reclaim() {
                return TestResult::Fail("work on top of a waiting task may wait");
            }
        }
        {
            let _reclaim = MemallocScope::reclaim();
            let flags = alloc_flags();
            if !flags.contains(AllocFlags::MEMALLOC)
                || !flags.contains(AllocFlags::NO_IO)
                || flags.may_reclaim()
            {
                return TestResult::Fail("reclaim scope flags missing");
            }
        }
        if alloc_flags().contains(AllocFlags::MEMALLOC) {
            return TestResult::Fail("nested scope did not restore flags");
        }
    }
    if in_memalloc_scope() || alloc_flags().contains(AllocFlags::NO_FS) {
        return TestResult::Fail("memalloc scope leaked");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_memalloc_scope_flags_nest);

/// The `alloc_pages` drain/compaction gate: closed while an IRQ-safe
/// lock is held and in IRQ context, so a contiguous allocation made
/// under a metadata lock fails fast instead of taking every CPU's
/// cache lock (drain) or region locks (compaction) against a peer
/// waiting for that metadata lock.
fn smoke_alloc_pages_drain_compaction_gate() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let before = drain_compaction_gated();
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    {
        let _guard = lock.lock();
        if drain_compaction_gate_open() {
            return TestResult::Fail("gate open under an IRQ-safe lock");
        }
    }
    narf_lib::context::enter_irq();
    let open_in_irq = drain_compaction_gate_open();
    narf_lib::context::exit_irq();
    if open_in_irq {
        return TestResult::Fail("gate open in IRQ context");
    }
    if drain_compaction_gated() <= before {
        return TestResult::Fail("gated attempts not counted");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_alloc_pages_drain_compaction_gate);

/// Early-phys-ceiling release canary (zone-isolation 3rd sighting, CI run
/// 47671819735): the aarch64 MMU-handoff path never called
/// `release_early_ceiling()`, so the ceiling stayed in force for the whole
/// boot, `effective_zone(Normal)` remapped every Normal request to Dma32,
/// and explicit Normal requests silently served sub-4 GiB frames, which
/// `smoke_zone_isolation` caught. The ceiling must be released once the
/// direct map is live on both arches; assert it directly so a future
/// handoff regression fails here with the mechanism named, instead of
/// surfacing as a zone-isolation failure.
#[cfg(feature = "kernel-test")]
fn smoke_early_ceiling_released_after_mmu_handoff() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if buddy::early_ceiling_frame() != u64::MAX {
        return TestResult::Fail("early phys ceiling still in force after MMU handoff");
    }
    // TCB arena growth can split a direct-map leaf under this lock.
    // Its split counter must be able to consult the ceiling there.
    let ranges = BOOT_MEMORY_RANGES.lock();
    let expected = ranges
        .iter()
        .map(|&(start, len)| start + len)
        .max()
        .unwrap_or(0);
    if phys_alloc_ceiling() != expected {
        return TestResult::Fail("the physical ceiling differs from the boot RAM map");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_early_ceiling_released_after_mmu_handoff
);

/// Zone isolation (Phase 1 foundation): a Normal allocation under
/// pressure, while Dma32 has room, must never hand out a Dma32 frame.
/// The batch interleaves Dma32 cache fills with Normal allocations so
/// the split per-CPU caches are exercised — a cache handing a Normal
/// caller a cached Dma32 frame would fail here, not silently.
///
/// On a guest with no RAM above 4 GiB the pressure half cannot run:
/// Normal allocations fail fast and the test skips once fewer than 128
/// Normal order-0 frames were obtained. The Dma32 side is asserted
/// unconditionally. The test therefore gates for real on the 8 GiB
/// large-memory CI job and passes trivially (skip) on small guests.
#[cfg(feature = "kernel-test")]
fn smoke_zone_isolation() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    const DMA32: u64 = 0xffff_ffff;
    const NORMAL_ORDER0: usize = 512;
    const NORMAL_PAIRS: usize = 64;
    const MIN_NORMAL_ORDER0: usize = 128;
    // Cap the batch at a quarter of the free RAM so the suite keeps
    // running room; the loops stop early on `Exhausted` either way.
    let free_total: usize = (0..MAX_NUMA_NODES).map(node_free).sum();
    let cap = free_total / 4;

    let mut dma32_held: Vec<PhysFrame> = Vec::new();
    let mut normal_held: Vec<PhysFrame> = Vec::new();
    let mut normal_pairs: Vec<PhysFrame> = Vec::new();
    if dma32_held.try_reserve_exact(64).is_err()
        || normal_held.try_reserve_exact(NORMAL_ORDER0).is_err()
        || normal_pairs.try_reserve_exact(NORMAL_PAIRS).is_err()
    {
        return TestResult::Skip("cannot reserve the probe holdings");
    }
    // Dma32 side: fill this CPU's cache with Dma32 frames first, so the
    // Normal allocations below run while Dma32 cache entries exist.
    for _ in 0..64 {
        match alloc_pages_below(0, DMA32) {
            Ok(f) => dma32_held.push(f),
            Err(_) => break,
        }
    }
    for f in dma32_held.drain(..32.min(dma32_held.len())) {
        free_pages(f, 0);
    }
    // Normal side, order 0 then order-1 pairs, with a Dma32 cache
    // refill interleaved halfway through each batch.
    let mut normal_count = 0usize;
    for i in 0..NORMAL_ORDER0.min(cap) {
        if i == NORMAL_ORDER0 / 2 {
            for _ in 0..32 {
                match alloc_pages_below(0, DMA32) {
                    Ok(f) => {
                        free_pages(f, 0);
                    }
                    Err(_) => break,
                }
            }
        }
        match alloc_pages_zoned(buddy::Zone::Normal, 0) {
            Ok(f) => {
                if f.start_address().raw() < buddy::Zone::DMA32_LIMIT_BYTES {
                    for f in normal_held {
                        free_pages(f, 0);
                    }
                    for f in dma32_held {
                        free_pages(f, 0);
                    }
                    return TestResult::Fail(
                        "Normal order-0 allocation returned a frame below 4 GiB",
                    );
                }
                normal_held.push(f);
                normal_count += 1;
            }
            Err(_) => break,
        }
    }
    for i in 0..NORMAL_PAIRS.min(cap / 2) {
        if i == NORMAL_PAIRS / 2 {
            for _ in 0..16 {
                match alloc_pages_below(0, DMA32) {
                    Ok(f) => {
                        free_pages(f, 0);
                    }
                    Err(_) => break,
                }
            }
        }
        match alloc_pages_zoned(buddy::Zone::Normal, 1) {
            Ok(f) => {
                if f.start_address().raw() < buddy::Zone::DMA32_LIMIT_BYTES {
                    for f in normal_held {
                        free_pages(f, 0);
                    }
                    for f in normal_pairs {
                        free_pages(f, 1);
                    }
                    for f in dma32_held {
                        free_pages(f, 0);
                    }
                    return TestResult::Fail(
                        "Normal order-1 allocation returned a frame below 4 GiB",
                    );
                }
                normal_pairs.push(f);
            }
            Err(_) => break,
        }
    }
    for f in normal_held {
        free_pages(f, 0);
    }
    for f in normal_pairs {
        free_pages(f, 1);
    }
    for f in dma32_held {
        free_pages(f, 0);
    }
    if normal_count < MIN_NORMAL_ORDER0 {
        return TestResult::Skip("no RAM above 4 GiB in this guest");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_zone_isolation);

/// Default-zone canary (red main 2026-12-05): on a guest with no RAM
/// above 4 GiB the Normal zone is empty, so the default allocation
/// paths (`alloc_frame`, `alloc_pages`) must serve from Dma32. Before
/// the fix both failed here with `Exhausted` — the first heap allocation
/// after slab promotion panicked every boot on 1–2 GiB guests. Explicit
/// `alloc_pages_zoned(Normal)` is NOT covered here: it stays strict by
/// design and is `smoke_zone_isolation`'s subject.
#[cfg(feature = "kernel-test")]
fn smoke_default_zone_serves_low_ram() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    let Ok(frame) = alloc_frame() else {
        return TestResult::Fail("default order-0 allocation failed with free RAM");
    };
    let pages = alloc_pages(0);
    free_pages(frame, 0);
    let Ok(block) = pages else {
        return TestResult::Fail("default alloc_pages(0) failed with free RAM");
    };
    free_pages(block, 0);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_default_zone_serves_low_ram);

/// Lowmem-reserve sizing (Phase 1, Lane B): the reserve is
/// `max(64 MiB, Normal/256)` and each zone's band is ordered
/// (`min < low < high`) and sized from its own total; an empty zone
/// has `min` 0. No state is mutated.
#[cfg(feature = "kernel-test")]
fn smoke_lowmem_reserve_sizing() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    // Reset the bands from the allocator's live per-zone totals
    // first: other tests drive the watermarks with fake totals and
    // restore only approximately (the sqrt scale is not linear), so
    // establish the exact boot state before asserting it. The reset
    // also re-derives the reserve, so the pre-test reserve is saved
    // and restored after the assertions (a `lowmem_reserve=` boot
    // override must survive this test; the reserve assertion below
    // verifies the auto size, which is what boot installs without
    // an override).
    let saved_reserve = crate::reclaim::lowmem_reserve_pages();
    crate::reclaim::init_watermarks_from_allocator();
    let normal_total = zone_total(buddy::Zone::Normal);
    let expected = crate::reclaim::LOWMEM_RESERVE_FLOOR_PAGES
        .max(normal_total as u64 / crate::reclaim::LOWMEM_RESERVE_RATIO);
    if crate::reclaim::lowmem_reserve_pages() != expected {
        crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
        return TestResult::Fail("lowmem reserve is not max(64 MiB, Normal/256)");
    }
    crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
    let expect_min = |total: usize| -> u64 {
        if total == 0 {
            return 0;
        }
        (total as u64).isqrt().saturating_mul(4).clamp(512, 65_536)
    };
    for zone in [buddy::Zone::Dma32, buddy::Zone::Normal] {
        let (min, low, high) = (
            crate::reclaim::watermark_min_zone(zone),
            crate::reclaim::watermark_low_zone(zone),
            crate::reclaim::watermark_high_zone(zone),
        );
        if min != expect_min(zone_total(zone)) {
            return TestResult::Fail("per-zone min is not sized from its own total");
        }
        if zone_total(zone) == 0 {
            if min != 0 {
                return TestResult::Fail("empty zone must have min watermark 0");
            }
        } else if !(min < low && low < high) {
            return TestResult::Fail("per-zone watermarks must be strictly min<low<high");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_lowmem_reserve_sizing);

/// User memory, and kernel memory whose amount a program decides, stop at the
/// `min` watermark of the zone they come from, once Dma32 has nothing to spare;
/// memory that the kernel cannot do without goes on being given.
#[cfg(feature = "kernel-test")]
fn smoke_min_watermark_keeps_the_kernels_reserve() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    let zone = default_zone();
    let min = crate::reclaim::watermark_min_zone(zone);
    if min == 0 || (zone_free(zone) as u64) < min + 8192 {
        return TestResult::Skip("not enough free memory above the watermark");
    }
    let mut held: Vec<PhysFrame> = Vec::new();
    if held.try_reserve_exact(4096 + 128).is_err() {
        return TestResult::Skip("no room to remember the pages");
    }
    // What the slab keeps in empty pages would come back in between.
    // Explicit shrink, not gated direct reclaim: the harness may run
    // IRQ-masked, where `reclaim_empty_frames_to_buddy` now defers.
    let _ = crate::slab::shrink();
    // Move the mark up to 32 pages below what is free, rather than fill the
    // machine down to it.
    let mark = zone_free(zone) as u64 - 32;
    let saved_reserve = crate::reclaim::lowmem_reserve_pages();
    crate::reclaim::__set_lowmem_reserve_pages_for_test(1 << 40);
    let saved = crate::reclaim::__test_swap_watermark_min(zone, mark);
    let result = smoke_min_watermark_inner(zone, mark, &mut held);
    crate::reclaim::__test_swap_watermark_min(zone, saved);
    crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
    for frame in held {
        free_frame(frame);
    }
    // Requests that nobody waits for any more.
    for node in 0..MAX_NUMA_NODES {
        let _ = crate::reclaim::take_reclaim_request(node);
    }
    result
}

#[cfg(feature = "kernel-test")]
fn smoke_min_watermark_inner(
    zone: buddy::Zone,
    mark: u64,
    held: &mut Vec<PhysFrame>,
) -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let refusal = loop {
        match alloc_frame_on_ctx(current_cpu_node(), AllocContext::UserUncharged) {
            Ok(frame) => held.push(frame),
            Err(error) => break error,
        }
        if held.len() > 4096 {
            return TestResult::Fail("user memory does not stop at the min watermark");
        }
    };
    // Other CPUs may free or take some pages in between.
    if (zone_free(zone) as u64) + 4096 < mark {
        return TestResult::Fail("user memory went below the min watermark");
    }
    if !matches!(refusal, FrameAllocError::ReservePressure(_)) {
        return TestResult::Fail("a refusal at the watermark asks for no reclaim");
    }
    // This also leaves a margin for pages that other CPUs free.
    for _ in 0..64 {
        match alloc_frame() {
            Ok(frame) => held.push(frame),
            Err(_) => return TestResult::Fail("the kernel cannot use its reserve"),
        }
    }
    if !crate::reclaim::user_alloc_would_breach_reserve() {
        return TestResult::Fail("the OOM killer sees memory where none is given");
    }
    if let Ok(frame) = alloc_frame_above_min() {
        held.push(frame);
        return TestResult::Fail("memory for a program was taken out of the reserve");
    }
    if let Ok(block) = alloc_pages_above_min(4) {
        free_pages(block, 4);
        return TestResult::Fail("a block for a program was taken out of the reserve");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_min_watermark_keeps_the_kernels_reserve
);

/// While `Normal` is at its `min`, a page comes from Dma32, as long as that keeps
/// its own `min` and its reserve; nobody waits and nobody is killed for it. After
/// that a request for one node alone is refused as well.
#[cfg(feature = "kernel-test")]
fn smoke_dma32_helps_out_above_its_reserve() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    if default_zone() != buddy::Zone::Normal {
        return TestResult::Skip("no RAM above 4 GiB in this guest");
    }
    if crate::reclaim::watermark_min_zone(buddy::Zone::Dma32) == 0
        || crate::reclaim::reserve_headroom(buddy::Zone::Dma32) < 1024
    {
        return TestResult::Skip("not enough free memory below 4 GiB");
    }
    let is_low = |frame: PhysFrame| frame.start_address().raw() < buddy::Zone::DMA32_LIMIT_BYTES;
    let high = u64::from(u32::MAX);
    let saved = crate::reclaim::__test_swap_watermark_min(buddy::Zone::Normal, high);
    let short = crate::reclaim::user_alloc_would_breach_reserve();
    let page = alloc_frame_on_ctx(current_cpu_node(), AllocContext::UserUncharged);
    let stalls = || crate::vmstat::events(VmEvent::AllocstallNormal);
    let stalls_before = stalls();
    let block = alloc_pages_above_min(2);
    let stalled = stalls() != stalls_before;
    // Once Dma32 has only its reserve left, the request is refused.
    let saved_reserve = crate::reclaim::lowmem_reserve_pages();
    crate::reclaim::__set_lowmem_reserve_pages_for_test(1 << 40);
    let refused = alloc_frame_on_ctx(current_cpu_node(), AllocContext::UserUncharged);
    let node = (0..MAX_NUMA_NODES)
        .find(|&node| node_zone_total(node, buddy::Zone::Normal) != 0)
        .unwrap_or(0);
    let bound = alloc_frame_on_strict_for_ctx(node, node, AllocContext::UserUncharged);
    let node_short = nodes_are_short(1 << node);
    crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
    crate::reclaim::__test_swap_watermark_min(buddy::Zone::Normal, saved);
    if let Ok(frame) = page {
        free_frame(frame);
    }
    if let Ok(frame) = block {
        free_pages(frame, 2);
    }
    for frame in [refused, bound].into_iter().flatten() {
        free_frame(frame);
    }
    // Requests that nobody waits for any more.
    for node in 0..MAX_NUMA_NODES {
        let _ = crate::reclaim::take_reclaim_request(node);
    }
    if short || !page.is_ok_and(is_low) {
        return TestResult::Fail("a page was not taken from below 4 GiB");
    }
    if !block.is_ok_and(is_low) {
        return TestResult::Fail("a block was not taken from below 4 GiB");
    }
    if stalled {
        return TestResult::Fail("a task reclaimed for a block that Dma32 has");
    }
    if refused.is_ok() {
        return TestResult::Fail("the reserve for 32-bit devices was used up");
    }
    if bound.is_ok() || !node_short {
        return TestResult::Fail("a bound page was taken from a node at its min watermark");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_dma32_helps_out_above_its_reserve);

/// A page that may come from any node is not taken from one that is below its share of
/// `low`, or down to that of `min`, while another has more.
#[cfg(feature = "kernel-test")]
fn smoke_node_at_its_min_is_passed_over() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.numa_aware.load(Ordering::Acquire) {
        return TestResult::Skip("the nodes are not set up");
    }
    let zone = default_zone();
    // What a node has free, as a mark for the whole zone of which that would be its
    // share.
    let mark = |node: usize| {
        let share = node_zone_free(node, zone) as u64;
        share * zone_total(zone) as u64 / node_zone_total(node, zone) as u64
    };
    let nodes = move || (0..MAX_NUMA_NODES).filter(move |&node| node_zone_total(node, zone) != 0);
    let (Some(full), Some(roomy)) = (
        nodes().min_by_key(|&n| mark(n)),
        nodes().max_by_key(|&n| mark(n)),
    ) else {
        return TestResult::Skip("no memory in the default zone");
    };
    let (low, high) = (mark(full), mark(roomy));
    if high - low < 8192 {
        return TestResult::Skip("no two nodes that differ in free memory");
    }
    // In the middle, since other CPUs take and free pages meanwhile. Dma32 has
    // nothing to spare, or it would serve the request.
    let saved_reserve = crate::reclaim::lowmem_reserve_pages();
    crate::reclaim::__set_lowmem_reserve_pages_for_test(1 << 40);
    let middle = low + (high - low) / 2;
    let saved_low = crate::reclaim::__test_swap_watermark_low(zone, middle);
    let between = alloc_frame_on(full);
    let saved = crate::reclaim::__test_swap_watermark_min(zone, middle);
    let page = alloc_frame_on(full);
    let block = alloc_pages_on(full, 0);
    crate::reclaim::__test_swap_watermark_min(zone, saved);
    crate::reclaim::__test_swap_watermark_low(zone, saved_low);
    crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
    let mut passed_over = true;
    for frame in [between, page, block] {
        let Ok(frame) = frame else {
            passed_over = false;
            continue;
        };
        passed_over &= phys_to_node(frame.start_address().raw()) != full;
        free_frame(frame);
    }
    // Requests that nobody waits for any more.
    for node in 0..MAX_NUMA_NODES {
        let _ = crate::reclaim::take_reclaim_request(node);
    }
    if passed_over {
        TestResult::Pass
    } else {
        TestResult::Fail("a node that is low served a request that another could serve")
    }
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_node_at_its_min_is_passed_over);

/// Lowmem-reserve Dma32 leg (Phase 1, Lane B): a masked allocation
/// that could be served from Normal must not take Dma32 frames once
/// Dma32 free would breach min + the reserve — it takes Normal
/// instead — while a true 32-bit request still succeeds from Dma32.
///
/// The reserve is inflated to straddle the two zones' headroom, so the
/// test only runs where that straddle exists (boot consumes low RAM
/// first, so Dma32 free is normally well below Normal free); where it
/// does not, the test skips rather than asserting a guest-dependent
/// shape. The saved reserve is restored on every exit path.
#[cfg(feature = "kernel-test")]
fn smoke_lowmem_reserve_blocks_wide_mask_dma32_leg() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    if zone_total(buddy::Zone::Normal) == 0 {
        return TestResult::Skip("no RAM above 4 GiB in this guest");
    }
    let saved_reserve = crate::reclaim::lowmem_reserve_pages();
    let result = smoke_lowmem_reserve_blocks_wide_mask_dma32_leg_inner();
    crate::reclaim::__set_lowmem_reserve_pages_for_test(saved_reserve);
    result
}

#[cfg(feature = "kernel-test")]
fn smoke_lowmem_reserve_blocks_wide_mask_dma32_leg_inner() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const DMA32: u64 = 0xffff_ffff;
    let dma32_free = zone_free(buddy::Zone::Dma32) as u64;
    let dma32_min = crate::reclaim::watermark_min_zone(buddy::Zone::Dma32);
    let normal_free = zone_free(buddy::Zone::Normal) as u64;
    let normal_min = crate::reclaim::watermark_min_zone(buddy::Zone::Normal);
    // Block the Dma32 leg with 1024 pages of margin against concurrent
    // Dma32 frees, while leaving the Normal leg at least 2 pages of
    // headroom so the wide request can still be granted from Normal.
    let need = dma32_free.saturating_sub(dma32_min) + 1024;
    if need + 2 > normal_free.saturating_sub(normal_min) {
        return TestResult::Skip("cannot straddle the two zones' reserve headroom");
    }
    crate::reclaim::__set_lowmem_reserve_pages_for_test(need);

    // Wide mask: must skip Dma32 and succeed from Normal.
    let wide = match alloc_pages_below(0, u64::MAX) {
        Ok(f) => f,
        Err(_) => {
            return TestResult::Fail("wide-mask allocation failed with Normal headroom");
        }
    };
    if wide.start_address().raw() < buddy::Zone::DMA32_LIMIT_BYTES {
        free_pages(wide, 0);
        return TestResult::Fail("wide-mask allocation took a Dma32 frame below the reserve");
    }
    free_pages(wide, 0);
    // True 32-bit mask: must still succeed from Dma32 — the reserve is
    // the DMA32 consumers' to use, and a 32-bit request fails fast
    // rather than falling back.
    let narrow = match alloc_pages_below(0, DMA32) {
        Ok(f) => f,
        Err(_) => {
            return TestResult::Fail("32-bit allocation failed while Dma32 had room");
        }
    };
    if narrow.start_address().raw() >= buddy::Zone::DMA32_LIMIT_BYTES {
        free_pages(narrow, 0);
        return TestResult::Fail("32-bit allocation returned a frame above 4 GiB");
    }
    free_pages(narrow, 0);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_lowmem_reserve_blocks_wide_mask_dma32_leg
);

/// Dma32 exhaustion, fragmented-region shape (Phase 1 Lane C): after
/// draining Dma32's large runs, `alloc_pages_below(order 8)` must fail
/// while `alloc_pages_below(order 0)` still succeeds — the step-172
/// shape, where a 1 MiB refill fails in a low region that still has
/// single pages. Also asserts the masked-allocation failure counter
/// moves: the drain's terminal failure and the explicit order-8
/// failure both count under Dma32/order 8.
///
/// Construction, in order (each step's determinism is load-bearing):
/// 1. Reserve one order-0 Dma32 frame first. It is the guaranteed
///    order-0 witness: freeing it into the per-CPU cache cannot
///    coalesce it back into an order-8 block (caches hold order-0/1
///    only), and the masked allocator drains the cache on retry, so
///    the order-0 request after the drain succeeds through it even
///    when the buddy holds no smaller fragment at all.
/// 2. Drain order-8 Dma32 blocks until `Exhausted`, holding them.
///    The drain's own terminal failure proves no order-8 block can be
///    formed even after draining the caches and reclaiming empty slab
///    frames, so the explicit order-8 check below is a
///    re-confirmation, not a hope. (At most 2^12 such blocks exist:
///    the whole Dma32 range is 2^20 frames.)
/// 3. Assert order-8 fails, then free the witness and assert order-0
///    succeeds. The order matters: the witness is freed only after
///    the order-8 check, so no merge chain it could start can rescue
///    an order-8 allocation.
/// 4. Assert the Dma32/order-8 failure counter grew across the drain
///    and the explicit check (a delta, not an absolute — other tests
///    may legitimately fail masked allocations too).
///
/// Everything held is freed before returning, on every path.
#[cfg(feature = "kernel-test")]
fn smoke_dma32_exhaustion_fragmented_shape() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    const DMA32: u64 = 0xffff_ffff;
    // The witness first: one order-0 Dma32 frame held through the drain.
    let witness = match alloc_pages_below(0, DMA32) {
        Ok(f) => f,
        Err(_) => return TestResult::Skip("no free Dma32 frame for the witness"),
    };
    let failures_before = masked_alloc_failures(buddy::Zone::Dma32, 8);
    // Drain Dma32's order-8 blocks to exhaustion, holding them.
    let mut held: Vec<PhysFrame> = Vec::new();
    if held.try_reserve_exact(1 << 12).is_err() {
        free_pages(witness, 0);
        return TestResult::Skip("cannot reserve the probe holding");
    }
    let mut drained = 0usize;
    while let Ok(f) = alloc_pages_below(8, DMA32) {
        held.push(f);
        drained += 1;
    }
    if drained == 0 {
        // No order-8 block existed to drain: the fragmented shape is
        // already the steady state, but the fixture cannot prove the
        // order-0 half without a drained block to lean on.
        free_pages(witness, 0);
        return TestResult::Skip("no Dma32 order-8 block to drain");
    }
    // Order-8 must fail now: the drain proved no such block can be
    // formed, and nothing has been freed since.
    let order8 = alloc_pages_below(8, DMA32);
    // Free the witness into the per-CPU cache, then order-0 must succeed.
    free_pages(witness, 0);
    let order0 = alloc_pages_below(0, DMA32);
    let failures_after = masked_alloc_failures(buddy::Zone::Dma32, 8);
    // Cleanup before judging: free the probe order-0 first, then the drain.
    if let Ok(f) = order0 {
        free_pages(f, 0);
    }
    for f in held {
        free_pages(f, 8);
    }
    if order8.is_ok() {
        return TestResult::Fail(
            "alloc_pages_below(order 8) succeeded after draining Dma32's large runs",
        );
    }
    if order0.is_err() {
        return TestResult::Fail(
            "alloc_pages_below(order 0) failed in the fragmented Dma32 region",
        );
    }
    if failures_after <= failures_before {
        return TestResult::Fail(
            "masked-allocation failure counter did not move across the Dma32 exhaustion",
        );
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_dma32_exhaustion_fragmented_shape);

/// Boot-shape (Phase 1 Lane C): the Dma32/Normal split established at
/// donation must account for every managed frame. Per node, the two
/// zones' managed totals sum to the node's total; Dma32's total never
/// exceeds the 4 GiB range (2^20 frames); node 0 — which always holds
/// low RAM — has a non-empty Dma32 zone. On a guest with RAM above
/// 4 GiB the Normal zone must be non-empty too, else the test skips
/// (a small guest legitimately has no Normal zone).
///
/// Limitation, stated honestly: the allocator does not retain the boot
/// memory map after donation (the boot crate keeps it privately, with
/// no public accessor), so this is a conservation + bounds check on
/// the split, not a literal per-region e820 comparison. It still gates
/// the failure that matters here — a donation bug filing frames into
/// the wrong zone, or dropping a zone's frames from the totals, fails
/// the sum or the bound.
#[cfg(feature = "kernel-test")]
fn smoke_zone_split_matches_boot_map() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    let mut normal_total = 0usize;
    for node in 0..MAX_NUMA_NODES {
        let total = node_total(node);
        if total == 0 {
            continue;
        }
        let dma = node_total_zoned(node, buddy::Zone::Dma32);
        let normal = node_total_zoned(node, buddy::Zone::Normal);
        if dma + normal != total {
            return TestResult::Fail("zone managed totals do not sum to the node total");
        }
        if dma > (buddy::Zone::DMA32_LIMIT_FRAME as usize) {
            return TestResult::Fail("Dma32 managed total exceeds the 4 GiB range");
        }
        normal_total += normal;
    }
    if node_total_zoned(0, buddy::Zone::Dma32) == 0 {
        return TestResult::Fail("node 0 has no managed Dma32 frames");
    }
    if normal_total == 0 {
        return TestResult::Skip("no RAM above 4 GiB in this guest");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_zone_split_matches_boot_map);

/// `alloc_pages_below` must see frames the slab is parking, not only the
/// buddy: a masked allocation whose buddy (and per-CPU caches) hold nothing
/// in range must reclaim empty slab frames and retry before reporting
/// `Exhausted` — the direct-reclaim retry `alloc_pages_on_ctx` and
/// `alloc_frame_on_inner_ctx` already do. Proved with a one-frame domain:
/// a probe frame is moved into the slab (a forced class growth pops it
/// from this CPU's frame cache), the domain is narrowed to that frame
/// alone so the buddy provably holds nothing in it, and the masked
/// allocation must still return exactly the probe frame.
fn smoke_alloc_pages_below_reclaims_slab_frames() -> narf_kernel_test::TestResult {
    use core::alloc::Layout;
    use core::ptr::NonNull;
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("buddy allocator not initialised");
    }
    const DMA32: u64 = 0xffff_ffff;
    // Class 6: 1024-byte blocks, 4 per frame — the slab smoke's parking
    // class. Enough blocks that the class must grow fresh frames no
    // matter how many free blocks earlier tests left behind.
    const BLOCKS: usize = 16384;
    let layout = match Layout::from_size_align(1024, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };
    // Bookkeeping first: no heap allocation may run between freeing the
    // probe and forcing the slab growth below.
    let mut held: Vec<NonNull<u8>> = Vec::new();
    if held.try_reserve_exact(BLOCKS).is_err() {
        return TestResult::Skip("cannot reserve the probe holdings");
    }
    // 1. A probe frame below the mask.
    let probe = match alloc_pages_below(0, DMA32) {
        Ok(f) => f,
        Err(_) => return TestResult::Skip("no DMA32 frame for the probe"),
    };
    let probe_phys = probe.start_address().raw();
    let node = phys_to_node(probe_phys);
    // 2. Drain the caches, then free the probe: it lands in this CPU's
    // frame cache (or, on a trim, at the head of the zone's order-0
    // list) — either way the next slab growth takes it first.
    with_node_zone_caches_drained(
        node,
        buddy::Zone::of_frame(probe_phys >> PAGE_SHIFT),
        |_| (),
    );
    free_pages(probe, 0);
    // 3. Force slab growth. The first growth pops the probe from the
    // cache (or zone) into the slab; the rest grow further frames. Every
    // block is freed below, so each grown frame — the probe's included —
    // ends up fully free and reclaimable. This runs with IRQs live:
    // `slab::alloc` asserts a sleepable context in debug builds.
    for _ in 0..BLOCKS {
        match crate::slab::alloc(layout) {
            Ok(p) => held.push(p),
            Err(_) => {
                for q in held.iter() {
                    // SAFETY: allocated just above with `layout`.
                    unsafe { crate::slab::dealloc(*q, layout) };
                }
                return TestResult::Skip("slab growth failed");
            }
        }
    }
    for q in held.iter() {
        // SAFETY: allocated above with `layout`, held live since.
        unsafe { crate::slab::dealloc(*q, layout) };
    }
    drop(held);
    // 4 + 5. IRQs masked from here: nothing may move the probe between
    // the dry-check and the call under test. Dry-check: the one-frame
    // domain must be empty in the buddy and the caches, so the probe is
    // provably slab-parked. The drain also moves any cached frame into
    // the zone, where `alloc_below` would see it — a hit here means the
    // growth never took the probe, and the test cannot prove anything.
    narf_lib::sync::without_interrupts(|| {
        let probe_frame = probe_phys >> PAGE_SHIFT;
        let in_buddy =
            with_node_zone_caches_drained(node, buddy::Zone::of_frame(probe_frame), |zone| {
                zone.alloc_below(0, probe_frame + 1)
            });
        if let Some(found) = in_buddy {
            free_pages(buddy::frame_from_no(found), 0);
            return TestResult::Skip("slab growth did not take the probe frame");
        }
        // The masked allocation over the one-frame domain must reclaim
        // the slab and return exactly the probe frame.
        let limit = probe_phys + PAGE_SIZE - 1;
        match alloc_pages_below(0, limit) {
            Ok(f) => {
                let got = f.start_address().raw();
                free_pages(f, 0);
                if got != probe_phys {
                    return TestResult::Fail(
                        "masked allocation returned a frame outside its one-frame domain",
                    );
                }
                TestResult::Pass
            }
            Err(_) => {
                TestResult::Fail("masked allocation did not reclaim the slab-parked probe frame")
            }
        }
    })
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_alloc_pages_below_reclaims_slab_frames);

/// The node the frame-cache tests allocate on: this CPU's node when it has
/// memory, else the first node that does. A node can have none at all — in
/// the kernel-test VM the kernel image covers every frame of node 0 — and an
/// allocation "on" it then comes from another node, which is not what these
/// tests measure.
#[cfg(feature = "kernel-test")]
fn test_node_with_memory() -> usize {
    if !ALLOC.numa_aware.load(Ordering::Acquire) {
        return 0;
    }
    let local = current_cpu_node();
    if node_total(local) != 0 {
        return local;
    }
    (0..MAX_NUMA_NODES)
        .find(|&node| node_total(node) != 0)
        .unwrap_or(local)
}

#[cfg(feature = "kernel-test")]
fn smoke_order0_frame_cache_round_trip() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return TestResult::Skip("frame caches not published");
    }
    let node = test_node_with_memory();
    if FRAME_CACHE_HOTPLUG_BYPASS[node].load(Ordering::Acquire) {
        return TestResult::Skip("runtime hotplug intentionally bypasses frame cache");
    }
    let free_before = node_free(node);
    let hits_before = FRAME_CACHE_HITS.load(Ordering::Relaxed);
    let first = match alloc_pages_on(node, 0) {
        Ok(frame) => frame,
        Err(_) => return TestResult::Skip("no order-0 frame available"),
    };
    if node_free(node).saturating_add(1) != free_before {
        free_pages(first, 0);
        return TestResult::Fail("order-0 allocation did not decrement free accounting");
    }
    free_pages(first, 0);
    let second = match alloc_pages_on(node, 0) {
        Ok(frame) => frame,
        Err(_) => return TestResult::Fail("cached order-0 frame was not reusable"),
    };
    free_pages(second, 0);
    if FRAME_CACHE_HITS.load(Ordering::Relaxed) <= hits_before {
        return TestResult::Fail("order-0 round trip missed the per-CPU cache");
    }
    if node_free(node) != free_before {
        return TestResult::Fail("frame cache changed free-page accounting");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_order0_frame_cache_round_trip);

#[cfg(feature = "kernel-test")]
fn smoke_order1_frame_cache_ownership_and_accounting() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return TestResult::Skip("frame caches not published");
    }
    narf_lib::sync::without_interrupts(|| {
        let node = if ALLOC.numa_aware.load(Ordering::Acquire) {
            current_cpu_node()
        } else {
            0
        };
        if frame_cache_bypassed(node) {
            return TestResult::Skip("frame cache bypass is active");
        }
        let before = node_free(node);
        let first = match alloc_pages_on(node, 1) {
            Ok(frame) => frame,
            Err(_) => return TestResult::Fail("cannot allocate an order-1 block"),
        };
        let address = first.start_address().raw();
        if ALLOC.numa_aware.load(Ordering::Acquire) && phys_to_node(address) != node {
            free_pages(first, 1);
            return TestResult::Skip("order-1 allocation used a fallback node");
        }
        let charged = node_free(node).saturating_add(2) == before;
        free_pages(first, 1);
        let hits = PAIR_CACHE_HITS.load(Ordering::Relaxed);
        let second = match alloc_pages_on(node, 1) {
            Ok(frame) => frame,
            Err(_) => return TestResult::Fail("cached order-1 block was not reusable"),
        };
        let reused = second.start_address().raw() == address
            && PAIR_CACHE_HITS.load(Ordering::Relaxed) > hits;
        let other = match alloc_pages_on(node, 1) {
            Ok(frame) => frame,
            Err(_) => {
                free_pages(second, 1);
                return TestResult::Fail("cannot allocate a second live pair");
            }
        };
        let distinct = other.start_address().raw() != second.start_address().raw();
        let pair_mask = PAGE_SIZE * 2 - 1;
        let aligned = address & pair_mask == 0 && other.start_address().raw() & pair_mask == 0;
        free_pages(other, 1);
        free_pages(second, 1);
        if !charged || node_free(node) != before {
            return TestResult::Fail("pair cache changed free-page accounting");
        }
        if !reused || !distinct || !aligned {
            return TestResult::Fail("pair cache lost alignment or exclusive ownership");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_order1_frame_cache_ownership_and_accounting
);

#[cfg(feature = "kernel-test")]
fn smoke_order1_frame_cache_spill_and_drain() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return TestResult::Skip("frame caches not published");
    }
    narf_lib::sync::without_interrupts(|| {
        let node = test_node_with_memory();
        if frame_cache_bypassed(node) {
            return TestResult::Skip("frame cache bypass is active");
        }
        // Enough pairs that freeing them all must take this CPU's cache past
        // its ceiling, wherever `high` has floated to.
        let tuning = cache_tuning(node);
        let wanted = tuning.high_max / 2 + 2 * tuning.batch + 1;
        let mut held: Vec<u64> = Vec::new();
        if node_free(node) / 4 < 2 * wanted || held.try_reserve_exact(wanted).is_err() {
            return TestResult::Skip("not enough free memory to overfill the pair cache");
        }
        for _ in 0..wanted {
            match alloc_pages_on(node, 1) {
                Ok(frame) => held.push(frame.start_address().raw()),
                Err(_) => break,
            }
        }
        if held.len() != wanted {
            for &physical in &held {
                free_pages(PhysFrame::new(PhysAddr::new(physical)), 1);
            }
            return TestResult::Fail("cannot allocate enough pairs to exercise spill");
        }
        // Judge the accounting on the pair path's own return count,
        // not the node-wide `node_free` counter: `node_free` moves
        // with any traffic on the node, and the second CPU is live
        // while kernel tests run — on aarch64 its AP starts the
        // generic timer and the executor (frame/src/aarch64/smp.rs),
        // so a tick or a woken task can allocate or free inside the
        // measurement window, while x86_64 APs take no periodic timer.
        // That is the #3067 failure mode, which asserted the batch
        // path's own return count instead: run 48227195878 failed this
        // test twice on the 1 GiB aarch64 guest with the spill/drain
        // mechanics themselves exonerated — spill and drain only move
        // pages between the per-CPU caches and the buddy and never
        // touch `node_free_frames`, and the drain's overlap check
        // below passed — so the counter moved under the test. The
        // frees below install exactly one pair each
        // (`PAIR_CACHE_FREES`), and spill/drain only move installed
        // pairs between the caches and the buddy, so any other value
        // is a real miscount in the free path. Snapshot the count
        // before the frees below; the judgment itself sits after the
        // drain, still before the bypassed allocation below, whose own
        // retry ladder could install another pair and move the count.
        let frees_before = PAIR_CACHE_FREES.load(Ordering::Relaxed);
        for &physical in &held {
            free_pages(PhysFrame::new(PhysAddr::new(physical)), 1);
        }
        let cpu = current_cpu();
        let cached_pages: usize = FRAME_CACHES[cpu].0.lock().nodes[node]
            .iter()
            .map(|zone| zone.count)
            .sum();
        let bounded = cached_pages <= tuning.high_max && cached_pages < 2 * wanted;
        let cached_before = node_pair_cache_free(node);
        let drained = with_node_zone_caches_drained(node, buddy::Zone::Normal, |zone| {
            node_pair_cache_free(node) == 0
                && node_cache_free(node) == 0
                && zone.validate_no_overlap().is_ok()
        });
        if !bounded || cached_before == 0 || !drained {
            return TestResult::Fail("pair spill/drain did not preserve the bypass protocol");
        }
        // Every freed pair installed exactly once (into a cache or a
        // zone); a pair the cache or the zone refused is not counted,
        // so a dropped free fails here as `installed != wanted`.
        // The `drained` check above already proved the installed
        // pairs reached the buddy (caches empty, no overlap), so
        // together the two checks cover the whole free + spill +
        // drain window without reading the node-wide counter.
        if PAIR_CACHE_FREES.load(Ordering::Relaxed) - frees_before != wanted as u64 {
            return TestResult::Fail("pair spill/drain did not install every freed pair");
        }
        let bypassed = with_node_cache_bypassed(node, || {
            let frame = match alloc_pages_on(node, 1) {
                Ok(frame) => frame,
                Err(_) => return false,
            };
            free_pages(frame, 1);
            node_pair_cache_free(node) == 0
        });
        if !bypassed {
            return TestResult::Fail("pair spill/drain did not preserve the bypass protocol");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_order1_frame_cache_spill_and_drain);

/// Sparse online masks yield only present node ids (no phantom
/// workers for holes); an empty mask floors to node 0 (#3822).
#[cfg(feature = "kernel-test")]
fn smoke_online_nodes_from_mask_skips_holes() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if online_nodes_from_mask(0) != [0] {
        return TestResult::Fail("empty online mask does not floor to node 0");
    }
    if online_nodes_from_mask(0b101) != [0, 2] {
        return TestResult::Fail("sparse online mask includes a hole node");
    }
    if online_nodes_from_mask(1u64 << 15) != [15] {
        return TestResult::Fail("high sparse node id missing from online list");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_online_nodes_from_mask_skips_holes);

/// A higher-order allocation made inside `with_node_cache_bypassed` on a node
/// whose zone has no block of that order must return — from another node or
/// as `Exhausted` — instead of re-taking the node's drain lock its caller
/// holds. That re-entry spun forever with interrupts off whenever NUMA node 0
/// started with no free frames (the kernel-test VM's kernel image can cover
/// all of node 0). A node with no memory at all is the zone that is sure to
/// have no block.
#[cfg(feature = "kernel-test")]
fn smoke_bypassed_node_high_order_alloc_returns() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.numa_aware.load(Ordering::Acquire) {
        return TestResult::Skip("allocator is not NUMA-aware; every node maps to zone 0");
    }
    let Some(empty) = (0..MAX_NUMA_NODES)
        .rev()
        .find(|&node| node_total(node) == 0)
    else {
        return TestResult::Skip("every NUMA slot has memory");
    };
    let free_before: usize = (0..MAX_NUMA_NODES).map(node_free).sum();
    for order in [1u8, 4, MAX_ORDER] {
        let result = with_node_cache_bypassed(empty, || alloc_pages_on(empty, order));
        if let Ok(block) = result {
            if phys_to_node(block.start_address().raw()) == empty {
                free_pages(block, order);
                return TestResult::Fail("a node with no memory supplied a block");
            }
            free_pages(block, order);
        }
    }
    let free_after: usize = (0..MAX_NUMA_NODES).map(node_free).sum();
    if free_after != free_before {
        return TestResult::Fail("bypassed allocation changed free-page accounting");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory/frame", smoke_bypassed_node_high_order_alloc_returns);

#[cfg(feature = "kernel-test")]
fn smoke_order0_frame_cache_batch_free_is_bounded() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
        return TestResult::Skip("frame caches not published");
    }
    let node = if ALLOC.numa_aware.load(Ordering::Acquire) {
        current_cpu_node().min(MAX_NUMA_NODES - 1)
    } else {
        0
    };
    if frame_cache_bypassed(node) {
        return TestResult::Skip("frame cache drain/hotplug bypass is active");
    }

    const FRAMES: usize = FRAME_RETURN_CHUNK + 1;
    // Reserve the collection before allocating: the Vec's own slab block
    // comes out of the same pool this test measures (65 PhysFrames = 520
    // bytes, 1024-byte slab class), so a fresh slab page taken mid-loop
    // would read as a batch-free leak. The order-1 spill test reserves
    // for the same reason.
    //
    // The assertion below is the batch path's own return count, not the
    // node-wide `node_free` counter the test used to compare before and
    // after: `node_free` moves with any traffic on the node, and the
    // second CPU is live while kernel tests run — on aarch64 its AP
    // starts the generic timer and the executor (frame/src/aarch64/
    // smp.rs), so a tick or a woken task can allocate or free inside
    // the measurement window, while x86_64 APs take no periodic timer.
    // Run 47609033313 failed this test twice with `double frees
    // refused 0` printed right after each failure, which exonerates
    // the batch path's claim/try-free drops and points at that
    // unrelated traffic; the return count is immune to it, and a
    // frame the batch itself drops (COW non-release, refused free,
    // sub-1 MiB filter) still fails as `freed < FRAMES`.
    let mut frames = Vec::with_capacity(FRAMES);
    for _ in 0..FRAMES {
        let frame = match alloc_pages_on(node, 0) {
            Ok(frame) => frame,
            Err(_) => {
                buddy_free_frame_batch(&frames);
                return TestResult::Skip("not enough order-0 frames for batch-free smoke");
            }
        };
        let release_node = if ALLOC.numa_aware.load(Ordering::Acquire) {
            phys_to_node(frame.start_address().raw())
        } else {
            0
        };
        if release_node != node {
            frames.push(frame);
            buddy_free_frame_batch(&frames);
            return TestResult::Skip("allocation fell back to another NUMA node");
        }
        frames.push(frame);
    }

    let locks_before = FRAME_CACHE_BATCH_FREE_LOCKS.load(Ordering::Relaxed);
    let freed = buddy_free_frame_batch(&frames);
    let locks = FRAME_CACHE_BATCH_FREE_LOCKS
        .load(Ordering::Relaxed)
        .saturating_sub(locks_before);
    if locks != 2 {
        return TestResult::Fail("batch free did not use bounded cache transactions");
    }
    if freed != FRAMES {
        return TestResult::Fail("batch free did not return every frame");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_order0_frame_cache_batch_free_is_bounded
);

/// Allocate one window of frames and a bit and give them back through `free`.
/// It must return every frame, and leave the node as many free pages as it
/// found.
///
/// The node's count also moves with whatever else allocates: the other CPUs
/// are live while kernel tests run, as in
/// [`smoke_order0_frame_cache_batch_free_is_bounded`]. So a changed count is
/// measured again; a frame that `free` loses changes it every time.
#[cfg(feature = "kernel-test")]
fn windowed_free_restores_accounting(
    free: impl Fn(&[PhysAddr]) -> usize,
) -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if !ALLOC.initialised.load(Ordering::Acquire) {
        return TestResult::Skip("allocator not initialised");
    }
    let node = if ALLOC.numa_aware.load(Ordering::Acquire) {
        current_cpu_node().min(MAX_NUMA_NODES - 1)
    } else {
        0
    };

    const FRAMES: usize = FREE_BATCH_WINDOW + 8;
    // The list comes out of the pool this measures: it may take a fresh slab
    // page, so allocate it before the first count.
    let mut phys: Vec<PhysAddr> = Vec::with_capacity(FRAMES);
    for _ in 0..16 {
        phys.clear();
        let free_before = node_free(node);
        for _ in 0..FRAMES {
            let Ok(frame) = alloc_pages_on(node, 0) else {
                free(&phys);
                return TestResult::Skip("not enough order-0 frames for windowed free smoke");
            };
            let address = frame.start_address();
            if ALLOC.numa_aware.load(Ordering::Acquire) && phys_to_node(address.raw()) != node {
                phys.push(address);
                free(&phys);
                return TestResult::Skip("allocation fell back to another NUMA node");
            }
            if cow::count(address) != 0 {
                free(&phys);
                free_pages(frame, 0);
                return TestResult::Fail("fresh unique frame had COW ownership");
            }
            phys.push(address);
        }
        if free(&phys) != FRAMES {
            return TestResult::Fail("windowed batch free did not return every frame");
        }
        if node_free(node) == free_before {
            // A stranded window would leak frames; confirm the pool handed
            // them back.
            return match alloc_pages_on(node, 0) {
                Ok(frame) => {
                    free_pages(frame, 0);
                    TestResult::Pass
                }
                Err(_) => TestResult::Fail("frames not reusable after windowed free"),
            };
        }
    }
    TestResult::Fail("windowed batch free changed free-page accounting")
}

/// A teardown larger than one `FREE_BATCH_WINDOW` must free every frame with
/// no allocation proportional to the batch size (the region-sized `Vec` that
/// used to sit on this path panicked the kernel under memory pressure). This
/// exercises the multi-window path of `free_phys_batch` across the window
/// boundary and asserts free-page accounting is fully restored and the frames
/// are reusable — a leak or a stranded window would fail both.
#[cfg(feature = "kernel-test")]
fn smoke_free_phys_batch_spans_windows_without_leak() -> narf_kernel_test::TestResult {
    windowed_free_restores_accounting(buddy_free_phys_batch)
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_free_phys_batch_spans_windows_without_leak
);

/// Private non-COW teardown may bypass the COW registry, but it must retain
/// the ordinary batch path's filtering, windowing, accounting, and reuse
/// behavior. Cross a window boundary so a dropped tail cannot hide.
#[cfg(feature = "kernel-test")]
fn smoke_free_unique_phys_batch_spans_windows_without_leak() -> narf_kernel_test::TestResult {
    windowed_free_restores_accounting(|phys| {
        // SAFETY: every frame is a fresh, unique allocation of the helper's,
        // with no alias, COW reference or page-table owner.
        unsafe { free_unique_phys_batch(phys) }
    })
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_free_unique_phys_batch_spans_windows_without_leak
);

/// Scale tests: how much zone-lock traffic and how much work per zone-lock hold
/// the allocator costs as the machine and the workload grow.
///
/// Everything here is a counter read from the allocator's own bookkeeping
/// (`ZoneOpStats`, `ZONE_HOLD_STATS`), never a clock: the tests assert shapes —
/// constant work per frame, a bounded hold, one lock acquisition per batch —
/// that hold on any host speed. A failure carries the measured counters in its
/// reason, and `scale_counter_report` prints the same counters when the
/// assertions pass (the memory crate has no console of its own; a harness
/// reason string is the only output channel a test here has).
#[cfg(feature = "kernel-test")]
mod scale_tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A zone-lock hold may return at most this many blocks to the buddy.
    const HOLD_FREE_LIMIT: u64 = FRAME_RETURN_CHUNK as u64;
    /// Buddy-lookup steps one freed block may cost: one probe per order it can
    /// coalesce through, with a factor of two of slack.
    const STEPS_PER_FREE_LIMIT: u64 = 2 * (MAX_ORDER as u64 + 1);
    /// Buddy-lookup steps one zone-lock hold may cost.
    const HOLD_STEP_LIMIT: u64 = HOLD_FREE_LIMIT * (MAX_ORDER as u64 + 1);

    const UNMEASURED: u64 = u64::MAX;
    static LIST_STEPS: [AtomicU64; 2] = [const { AtomicU64::new(UNMEASURED) }; 2];
    static LARGE_FREE: [[AtomicU64; 4]; 4] =
        [const { [const { AtomicU64::new(UNMEASURED) }; 4] }; 4];
    static CHURN: [AtomicU64; 3] = [const { AtomicU64::new(UNMEASURED) }; 3];

    fn fail(reason: String) -> TestResult {
        TestResult::Fail(Box::leak(reason.into_boxed_str()))
    }

    /// The node the calling CPU allocates from, provided its frame cache is in
    /// use (a drain or a hot-plugged range turns caching off for a node).
    fn scale_node() -> Result<usize, TestResult> {
        if !FRAME_CACHE_ENABLED.load(Ordering::Acquire) {
            return Err(TestResult::Skip("frame caches not published"));
        }
        // This CPU's node, or the first node with memory when it has none
        // (node 0 can be all kernel image in the test VM).
        let node = test_node_with_memory().min(MAX_NUMA_NODES - 1);
        if frame_cache_bypassed(node) {
            return Err(TestResult::Skip("frame cache bypass is active"));
        }
        Ok(node)
    }

    fn release(frames: &[PhysAddr]) {
        free_phys_batch(frames);
    }

    /// Take `count` order-0 frames that all belong to `node`. `None` (with
    /// everything handed back) when the node cannot supply them.
    fn take_frames(node: usize, count: usize) -> Option<Vec<PhysAddr>> {
        let mut frames = Vec::new();
        frames.try_reserve_exact(count).ok()?;
        let numa = ALLOC.numa_aware.load(Ordering::Acquire);
        for _ in 0..count {
            let Ok(frame) = alloc_pages_on(node, 0) else {
                release(&frames);
                return None;
            };
            let phys = frame.start_address();
            if numa && phys_to_node(phys.raw()) != node {
                free_pages(frame, 0);
                release(&frames);
                return None;
            }
            frames.push(phys);
        }
        Some(frames)
    }

    /// Leave a quarter of the node's free memory alone: the suite shares it.
    fn affordable(node: usize, count: usize) -> bool {
        node_free(node) / 4 >= count
    }

    fn drain(node: usize) {
        // The zone is irrelevant here (`f` ignores it); the drain
        // covers both zones under the node's bypass.
        with_node_zone_caches_drained(node, buddy::Zone::Dma32, |_| ());
    }

    fn op_stats(node: usize) -> buddy::ZoneOpStats {
        let mut total = buddy::ZoneOpStats::default();
        for zone in &ZONES[node] {
            let stats = zone.lock().op_stats();
            total.frees += stats.frees;
            total.allocs += stats.allocs;
            total.find_steps += stats.find_steps;
        }
        total
    }

    fn reset_holds(node: usize) {
        let stats = &ZONE_HOLD_STATS[node];
        stats.acquisitions.store(0, Ordering::Relaxed);
        stats.max_frees.store(0, Ordering::Relaxed);
        stats.max_allocs.store(0, Ordering::Relaxed);
        stats.max_find_steps.store(0, Ordering::Relaxed);
    }

    /// Deterministic Fisher-Yates over a xorshift stream.
    fn shuffle(frames: &mut [PhysAddr]) {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for i in (1..frames.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            frames.swap(i, (state % (i as u64 + 1)) as usize);
        }
    }

    /// Buddy-lookup steps per freed frame with `count / 2` order-0 blocks
    /// already on the free list: free one frame of every buddy pair (its
    /// partner is still held, so it cannot coalesce and stays listed), then
    /// free the partners and count what finding each buddy cost.
    fn measure_list_steps(node: usize, count: usize) -> Option<u64> {
        let mut frames = take_frames(node, count)?;
        frames.sort_unstable();
        for phys in frames
            .iter()
            .filter(|phys| (phys.raw() >> PAGE_SHIFT) & 1 == 0)
        {
            free_pages(PhysFrame::new(*phys), 0);
        }
        drain(node);
        let before = op_stats(node);
        for phys in frames
            .iter()
            .filter(|phys| (phys.raw() >> PAGE_SHIFT) & 1 == 1)
        {
            free_pages(PhysFrame::new(*phys), 0);
        }
        drain(node);
        let after = op_stats(node);
        let frees = (after.frees - before.frees).max(1);
        Some((after.find_steps - before.find_steps) / frees)
    }

    const LIST_SIZES: [usize; 2] = [4096, 16384];

    fn list_steps(node: usize) -> Option<[u64; 2]> {
        let mut out = [0u64; 2];
        for (index, &count) in LIST_SIZES.iter().enumerate() {
            let cached = LIST_STEPS[index].load(Ordering::Relaxed);
            out[index] = if cached != UNMEASURED {
                cached
            } else {
                if !affordable(node, count) {
                    return None;
                }
                let steps = measure_list_steps(node, count)?;
                LIST_STEPS[index].store(steps, Ordering::Relaxed);
                steps
            };
        }
        Some(out)
    }

    /// Returning a block to the buddy must cost the same however long the
    /// free lists are. The soak's interrupts-off lockups sat in
    /// `BuddyZone::free_inner`, not spinning on a lock: every free searched its
    /// order's free list for the buddy, so a large free was quadratic.
    fn scale_buddy_free_cost_is_independent_of_list_length() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let Some(steps) = list_steps(node) else {
            return TestResult::Skip("not enough free order-0 frames on this node");
        };
        if steps
            .iter()
            .any(|&per_free| per_free > STEPS_PER_FREE_LIMIT)
        {
            return fail(format!(
                "buddy lookup steps per freed frame: {} with {} order-0 blocks listed, {} with {} \
                 (limit {STEPS_PER_FREE_LIMIT})",
                steps[0],
                LIST_SIZES[0] / 2,
                steps[1],
                LIST_SIZES[1] / 2,
            ));
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_buddy_free_cost_is_independent_of_list_length
    );

    /// `(frames, max blocks freed in one zone-lock hold, max lookup steps in
    /// one hold, lookup steps per freed block)` for one batched free of `count`
    /// order-0 frames, in address order or shuffled.
    fn measure_large_free(node: usize, count: usize, shuffled: bool) -> Option<[u64; 4]> {
        let mut frames = take_frames(node, count)?;
        frames.sort_unstable();
        if shuffled {
            shuffle(&mut frames);
        }
        // Whatever the allocations above left in the caches goes back first,
        // so the holds measured below are this free's own.
        drain(node);
        reset_holds(node);
        let before = op_stats(node);
        release(&frames);
        drain(node);
        let after = op_stats(node);
        let holds = &ZONE_HOLD_STATS[node];
        let frees = (after.frees - before.frees).max(1);
        Some([
            count as u64,
            holds.max_frees.load(Ordering::Relaxed),
            holds.max_find_steps.load(Ordering::Relaxed),
            (after.find_steps - before.find_steps) / frees,
        ])
    }

    /// 64 MiB, and 1 GiB or as much of it as a quarter of the node's free
    /// memory allows, each in address order and shuffled.
    const LARGE_FREE_LABELS: [&str; 4] = [
        "64 MiB ascending",
        "64 MiB shuffled",
        "large ascending",
        "large shuffled",
    ];

    fn large_free(node: usize) -> Option<[[u64; 4]; 4]> {
        const SMALL: usize = (64 << 20) >> PAGE_SHIFT;
        const LARGE: usize = (1 << 30) >> PAGE_SHIFT;
        let mut out = [[0u64; 4]; 4];
        for (index, row) in out.iter_mut().enumerate() {
            if LARGE_FREE[index][0].load(Ordering::Relaxed) != UNMEASURED {
                for (slot, cached) in row.iter_mut().zip(&LARGE_FREE[index]) {
                    *slot = cached.load(Ordering::Relaxed);
                }
                continue;
            }
            let count = if index < 2 {
                SMALL
            } else {
                LARGE.min(node_free(node) / 4)
            };
            if !affordable(node, count) {
                return None;
            }
            *row = measure_large_free(node, count, index % 2 == 1)?;
            for (cached, value) in LARGE_FREE[index].iter().zip(row.iter()) {
                cached.store(*value, Ordering::Relaxed);
            }
        }
        Some(out)
    }

    /// A large region freed in one call — what `munmap` and exit hand to
    /// `free_phys_batch` — must reach the buddy in bounded pieces: each
    /// zone-lock hold (interrupts off) returns a bounded number of blocks and
    /// costs a bounded number of buddy-lookup steps, in either address order.
    fn scale_large_free_is_bounded_per_zone_lock_hold() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let Some(rows) = large_free(node) else {
            return TestResult::Skip("not enough free order-0 frames on this node");
        };
        for (label, row) in LARGE_FREE_LABELS.iter().zip(rows.iter()) {
            let [frames, max_frees, max_steps, steps_per_free] = *row;
            if max_frees > HOLD_FREE_LIMIT
                || max_steps > HOLD_STEP_LIMIT
                || steps_per_free > STEPS_PER_FREE_LIMIT
            {
                return fail(format!(
                    "{label} free of {frames} frames: one zone-lock hold freed up to {max_frees} \
                     blocks (limit {HOLD_FREE_LIMIT}) in up to {max_steps} lookup steps (limit \
                     {HOLD_STEP_LIMIT}); {steps_per_free} steps per freed block (limit \
                     {STEPS_PER_FREE_LIMIT})"
                ));
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_large_free_is_bounded_per_zone_lock_hold
    );

    const CHURN_FRAMES: usize = 1024;
    const CHURN_ROUNDS: usize = 64;

    /// `(frame operations, zone-lock acquisitions, largest refill)` for a
    /// fork+exit shaped churn: a process's worth of frames taken one at a time
    /// and handed back, half the rounds as one batch (exit) and half one frame
    /// at a time (COW breaks, page-table frees).
    fn measure_churn(node: usize) -> Option<[u64; 3]> {
        if CHURN[0].load(Ordering::Relaxed) != UNMEASURED {
            return Some([
                CHURN[0].load(Ordering::Relaxed),
                CHURN[1].load(Ordering::Relaxed),
                CHURN[2].load(Ordering::Relaxed),
            ]);
        }
        if !affordable(node, CHURN_FRAMES) {
            return None;
        }
        drain(node);
        reset_holds(node);
        for round in 0..CHURN_ROUNDS {
            let frames = take_frames(node, CHURN_FRAMES)?;
            if round % 2 == 0 {
                release(&frames);
            } else {
                for phys in &frames {
                    free_pages(PhysFrame::new(*phys), 0);
                }
            }
        }
        let holds = &ZONE_HOLD_STATS[node];
        let out = [
            (2 * CHURN_FRAMES * CHURN_ROUNDS) as u64,
            holds.acquisitions.load(Ordering::Relaxed),
            holds.max_allocs.load(Ordering::Relaxed),
        ];
        for (cached, value) in CHURN.iter().zip(out.iter()) {
            cached.store(*value, Ordering::Relaxed);
        }
        Some(out)
    }

    /// Under fork/exit churn a CPU may take its node's zone lock at most once
    /// per batch of frames, where the batch is sized from the zone the way
    /// Linux sizes `pcp->batch`. The soak spent 65% of its vCPU samples
    /// spinning for this lock: a 16-frame cache refilled 8 at a time takes it
    /// every 8 frames whatever the machine.
    fn scale_zone_lock_traffic_follows_the_zone_batch() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let batch = zone_cache_batch(node_total(node)) as u64;
        let Some([operations, acquisitions, max_refill]) = measure_churn(node) else {
            return TestResult::Skip("not enough free order-0 frames on this node");
        };
        let limit = operations / batch;
        if acquisitions > limit {
            return fail(format!(
                "{acquisitions} zone-lock acquisitions for {operations} frame allocations and \
                 frees ({} per 1000); the zone's batch is {batch}, so the limit is {limit} ({} \
                 per 1000); largest refill {max_refill} frames",
                acquisitions * 1000 / operations,
                limit * 1000 / operations,
            ));
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_zone_lock_traffic_follows_the_zone_batch
    );

    /// A frame served from this CPU's cache takes no zone lock at all: not for
    /// the frame, and not for the counters its reserve gate compares against
    /// the zone's watermarks and lowmem reserve. Linux reads those counters as
    /// atomics (`zone_watermark_fast` -> `zone_page_state`, mm/page_alloc.c),
    /// so `zone->lock` is taken once per pcp batch and never per page. Reading
    /// them under the zone lock instead cost every user allocation four
    /// acquisitions of one global lock and every kernel allocation three.
    ///
    /// The hold counter is per node, not per CPU, so another CPU allocating
    /// from the same node can add to it; the quietest of a few attempts is the
    /// figure that belongs to this CPU's allocations.
    fn scale_cached_order0_alloc_takes_no_zone_lock() -> TestResult {
        const FRAMES: usize = 8;
        const ATTEMPTS: usize = 16;
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        if !affordable(node, FRAMES) {
            return TestResult::Skip("not enough free order-0 frames on this node");
        }
        let holds = &ZONE_HOLD_STATS[node];
        let mut least = u64::MAX;
        for _ in 0..ATTEMPTS {
            // Leave at least `FRAMES` of the node's frames in this CPU's
            // cache, so the allocations below need no refill.
            let Some(primed) = take_frames(node, FRAMES) else {
                return TestResult::Skip("not enough free order-0 frames on this node");
            };
            for phys in &primed {
                free_pages(PhysFrame::new(*phys), 0);
            }
            let before = holds.acquisitions.load(Ordering::Relaxed);
            let mut taken = [PhysAddr::new(0); FRAMES];
            let mut count = 0usize;
            for (i, slot) in taken.iter_mut().enumerate() {
                let ctx = if i % 2 == 0 {
                    AllocContext::User
                } else {
                    AllocContext::Kernel
                };
                let Ok(frame) = alloc_frame_on_inner_ctx(node, ctx) else {
                    break;
                };
                *slot = frame.start_address();
                count += 1;
            }
            let acquisitions = holds.acquisitions.load(Ordering::Relaxed) - before;
            for phys in &taken[..count] {
                free_pages(PhysFrame::new(*phys), 0);
            }
            if count != FRAMES {
                return TestResult::Skip("the reserve gate refused an order-0 allocation");
            }
            least = least.min(acquisitions);
            if least == 0 {
                return TestResult::Pass;
            }
        }
        fail(format!(
            "{least} zone-lock acquisitions for {FRAMES} cached order-0 allocations in the \
             quietest of {ATTEMPTS} attempts; a cached allocation must take none"
        ))
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_cached_order0_alloc_takes_no_zone_lock
    );

    /// Frames parked in per-CPU caches must stay reachable for a higher-order
    /// allocation: a drain has to put every one of them back in the buddy,
    /// coalesced. Split an order-10 block into its 1024 frames, free them one
    /// at a time (which parks them in the cache), then require the whole block
    /// to be free in the buddy once the node's caches are bypassed — the same
    /// step a failed higher-order allocation takes before it retries.
    fn scale_cached_frames_drain_back_to_a_high_order_block() -> TestResult {
        const ORDER: u8 = 10;
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let free_before = node_free(node);
        let Ok(block) = alloc_pages_on(node, ORDER) else {
            return TestResult::Skip("no order-10 block available");
        };
        let base = block.start_address();
        if ALLOC.numa_aware.load(Ordering::Acquire) && phys_to_node(base.raw()) != node {
            free_pages(block, ORDER);
            return TestResult::Skip("order-10 allocation fell back to another node");
        }
        let frames = 1u64 << ORDER;
        if !split_block(block, ORDER) {
            free_pages(block, ORDER);
            return TestResult::Fail("a live order-10 block could not be split");
        }
        for index in 0..frames {
            free_pages(
                PhysFrame::new(PhysAddr::new(base.raw() + index * PAGE_SIZE)),
                0,
            );
        }
        if node_free(node) != free_before {
            return TestResult::Fail("freeing a split block changed free-page accounting");
        }
        let whole = with_node_cache_bypassed(node, || {
            let reserved = reserve_frame_range(base, frames);
            if reserved {
                free_movable_range(base, frames);
            }
            reserved
        });
        if !whole {
            return TestResult::Fail(
                "frames freed into the per-CPU cache did not all return to the buddy on drain",
            );
        }
        if node_free(node) != free_before {
            return TestResult::Fail("drain and reserve changed free-page accounting");
        }
        match alloc_pages_on(node, ORDER) {
            Ok(again) => free_pages(again, ORDER),
            Err(_) => return TestResult::Fail("order-10 allocation failed after the drain"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_cached_frames_drain_back_to_a_high_order_block
    );

    /// The cache sizing is a function of the zone, its low watermark and the
    /// CPUs sharing it — Linux's `zone_batchsize` / `zone_highsize` numbers —
    /// and the live tuning is that function of the live machine.
    fn scale_frame_cache_sizing_follows_the_zone_and_cpu_count() -> TestResult {
        use narf_kernel_test::kt_assert;
        let tuning = |batch, high_min, high_max| CacheTuning {
            batch,
            high_min,
            high_max,
        };
        // The 4 GiB / 12-CPU soak guest: batch 63, 428..10922 pages per CPU.
        kt_assert!(derive_cache_tuning(1 << 20, 5144, 12) == tuning(63, 428, 10922));
        // A 512 MiB node shared by 8 CPUs.
        kt_assert!(derive_cache_tuning(1 << 17, 1280, 8) == tuning(31, 160, 2048));
        // More CPUs on the same node: the floor becomes four batches.
        kt_assert!(derive_cache_tuning(1 << 20, 5144, 64) == tuning(63, 252, 2048));
        // A 16 MiB zone does not batch at all.
        kt_assert!(derive_cache_tuning(4096, 64, 4) == tuning(1, 16, 128));
        // The ceiling never drops below the floor, whatever the watermark.
        kt_assert!(derive_cache_tuning(1 << 20, 1 << 19, 1) == tuning(63, 1 << 19, 1 << 19));
        kt_assert!(zone_cache_batch(usize::MAX) == 63 && zone_cache_batch(0) == 1);

        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let cpus = narf_lib::smp::cpu_count().max(1) as usize;
        let expected = derive_cache_tuning(
            node_total(node),
            crate::reclaim::watermark_low_node(node) as usize,
            node_cache_cpus(node, cpus),
        );
        let live = cache_tuning(node);
        if live != expected {
            return fail(format!(
                "node {node} cache tuning {live:?} is not {expected:?} ({} frames, {cpus} CPUs)",
                node_total(node),
            ));
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_frame_cache_sizing_follows_the_zone_and_cpu_count
    );

    /// A frame's state word follows it: order and node while allocated, a cache link
    /// while a per-CPU cache holds it, never a cache link once the cache has
    /// been drained — and every zone's words agree with its free lists.
    fn scale_free_state_words_follow_the_frame() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let lists_agree = || {
            ZONES.iter().all(|node_zones| {
                node_zones
                    .iter()
                    .all(|zone| zone.lock().validate_index().is_ok())
            })
        };
        if !lists_agree() {
            return TestResult::Fail("a zone's state words disagree with its free lists");
        }
        let Ok(frame) = alloc_pages_on(node, 0) else {
            return TestResult::Skip("no order-0 frame available");
        };
        let Some(word) = FRAME_INDEX.slot(buddy::frame_no(frame)) else {
            free_pages(frame, 0);
            return TestResult::Fail("a boot-RAM frame has no state word");
        };
        let allocated = word.load(Ordering::Relaxed);
        if ALLOC.numa_aware.load(Ordering::Acquire)
            && phys_to_node(frame.start_address().raw()) != node
        {
            free_pages(frame, 0);
            return TestResult::Skip("allocation fell back to another NUMA node");
        }
        // Interrupts off so the CPU, and with it the cache, cannot change
        // between the free and the look at the word.
        let (freed, bypassed) = narf_lib::sync::without_interrupts(|| {
            free_pages(frame, 0);
            (word.load(Ordering::Relaxed), frame_cache_bypassed(node))
        });
        drain(node);
        let drained = word.load(Ordering::Relaxed);
        if allocated != buddy::alloc_head_state(0, node) {
            return TestResult::Fail("order-0 allocation lost its order or NUMA node");
        }
        if bypassed {
            return TestResult::Skip("a drain bypassed the frame cache during the test");
        }
        if buddy::cached_next(freed).is_none() {
            return TestResult::Fail("a frame freed into the per-CPU cache is not marked cached");
        }
        if buddy::cached_next(drained).is_some() {
            return TestResult::Fail("a frame is still marked cached after the cache was drained");
        }
        if !lists_agree() {
            return TestResult::Fail("state words disagree with the free lists after a drain");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_free_state_words_follow_the_frame
    );

    /// The step an order-0 allocation takes when its zone has nothing left:
    /// the node's per-CPU caches are drained into the zone and the allocation
    /// is retried there, so memory parked in caches cannot turn into an
    /// allocation failure. Emptying a zone for real would starve the rest of
    /// the suite, so the step is driven directly.
    fn scale_empty_zone_allocation_reaches_cached_frames() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let Some(frames) = take_frames(node, FRAME_RETURN_CHUNK) else {
            return TestResult::Skip("not enough free order-0 frames on this node");
        };
        // Read once the vector holding the frames exists, so its own backing
        // allocation is not mistaken for a leak.
        let free_before = node_free(node) + frames.len();
        let outcome = narf_lib::sync::without_interrupts(|| {
            release(&frames);
            let cpu = current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
            let parked: usize = FRAME_CACHES[cpu].0.lock().nodes[node]
                .iter()
                .map(|zone| zone.count)
                .sum();
            // The frames came from the default zone (`take_frames` uses
            // the default path), so the drain-and-retry runs in the zone
            // the first frame's address names.
            let zone = frames
                .first()
                .map(|f| buddy::Zone::of_phys(f.raw()))
                .unwrap_or(buddy::Zone::Normal);
            let frame = alloc_order0_after_drain(node, zone);
            let left: usize = FRAME_CACHES[cpu].0.lock().nodes[node]
                .iter()
                .map(|zone| zone.count)
                .sum();
            (parked, frame, left)
        });
        let (parked, frame, left) = outcome;
        if let Some(frame) = frame {
            free_pages(frame, 0);
        }
        if parked == 0 {
            return TestResult::Skip("freed frames did not stay in the per-CPU cache");
        }
        if frame.is_none() {
            return TestResult::Fail("no frame although the per-CPU cache held some");
        }
        if left != 0 {
            return TestResult::Fail("the drain left frames in the calling CPU's cache");
        }
        if node_free(node) != free_before {
            return TestResult::Fail("drain-and-retry changed free-page accounting");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/frame/scale",
        scale_empty_zone_allocation_reaches_cached_frames
    );

    /// A frame that is already free must not be accepted again, whether a
    /// per-CPU cache or a buddy free list holds it: the second free is dropped
    /// and counted, and free-page accounting does not move. (With
    /// `frame-alloc-audit` the audit panics at the offending free instead, so
    /// the refusal is not reachable there.)
    #[cfg(not(feature = "frame-alloc-audit"))]
    fn scale_double_free_is_refused_and_counted() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let numa = ALLOC.numa_aware.load(Ordering::Acquire);
        let free_before = node_free(node);
        let Ok(frame) = alloc_pages_on(node, 0) else {
            return TestResult::Skip("no order-0 frame available");
        };
        if numa && phys_to_node(frame.start_address().raw()) != node {
            free_pages(frame, 0);
            return TestResult::Skip("allocation fell back to another NUMA node");
        }
        let number = buddy::frame_no(frame);
        free_pages(frame, 0);
        // A per-CPU cache holds it now, unless a drain on another CPU got in
        // between — then it is in the buddy, possibly coalesced beyond
        // recognition, and offering it again would be a real double free.
        let held = FRAME_INDEX
            .slot(number)
            .is_some_and(|word| buddy::cached_next(word.load(Ordering::Relaxed)).is_some());
        if !held {
            return TestResult::Skip("the freed frame did not stay in a per-CPU cache");
        }
        // Offer it again, both ways a second free could arrive. The frame
        // came from the default zone (`alloc_pages_on`), so both offers
        // run in the zone its address names.
        let refused = double_frees_refused();
        if free_order0_to_cache(node, buddy::Zone::of_frame(number), number)
            != CacheFree::AlreadyFree
            || double_frees_refused() != refused + 1
        {
            return TestResult::Fail("the per-CPU cache accepted a frame it already held");
        }
        if lock_zone(node, buddy::Zone::of_frame(number)).try_free_mt(
            number,
            0,
            buddy::MigrateType::Unmovable,
        ) {
            return TestResult::Fail("the zone accepted a frame a per-CPU cache holds");
        }

        // A frame on a buddy free list. Free the first half of an order-1
        // block with the cache bypassed: its buddy is still held, so it stays
        // the head of an order-0 block until the second half follows.
        let Ok(pair) = alloc_pages_on(node, 1) else {
            return TestResult::Skip("no order-1 block available on this node");
        };
        let base = pair.start_address();
        if numa && phys_to_node(base.raw()) != node {
            free_pages(pair, 1);
            return TestResult::Skip("order-1 allocation fell back to another NUMA node");
        }
        let second = PhysFrame::new(PhysAddr::new(base.raw() + PAGE_SIZE));
        if !split_block(pair, 1) {
            free_pages(pair, 1);
            return TestResult::Fail("a live order-1 block could not be split");
        }
        let accepted_again = with_node_cache_bypassed(node, || {
            free_pages(pair, 0);
            // The pair came from the default zone (`alloc_pages_on`).
            let accepted = lock_zone(node, buddy::Zone::of_frame(buddy::frame_no(pair)))
                .try_free_mt(buddy::frame_no(pair), 0, buddy::MigrateType::Unmovable);
            free_pages(second, 0);
            accepted
        });
        if accepted_again {
            return TestResult::Fail("the zone accepted a frame already on its free list");
        }
        if node_free(node) != free_before {
            return TestResult::Fail("a refused double free changed free-page accounting");
        }
        TestResult::Pass
    }
    #[cfg(not(feature = "frame-alloc-audit"))]
    kernel_test_in!(
        "memory/frame/scale",
        scale_double_free_is_refused_and_counted
    );

    /// Print the counters the tests above assert on. Always a `Skip`: it
    /// asserts nothing, and a reason string is the only way a test in this
    /// crate can put numbers in the harness log.
    fn scale_counter_report() -> TestResult {
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let tuning = cache_tuning(node);
        let mut report = format!(
            "harness counters, node {node} ({} frames, {} CPUs, batch {}, high {}..{}):",
            node_total(node),
            narf_lib::smp::cpu_count(),
            tuning.batch,
            tuning.high_min,
            tuning.high_max,
        );
        if let Some(steps) = list_steps(node) {
            report.push_str(&format!(
                " lookup steps/free {} @{} listed, {} @{} listed;",
                steps[0],
                LIST_SIZES[0] / 2,
                steps[1],
                LIST_SIZES[1] / 2,
            ));
        }
        if let Some(rows) = large_free(node) {
            for (label, row) in LARGE_FREE_LABELS.iter().zip(rows.iter()) {
                report.push_str(&format!(
                    " {label} {} frames: max {} frees/hold, max {} steps/hold, {} steps/free;",
                    row[0], row[1], row[2], row[3],
                ));
            }
        }
        if let Some([operations, acquisitions, max_refill]) = measure_churn(node) {
            report.push_str(&format!(
                " churn {operations} frame ops: {acquisitions} zone-lock acquisitions ({} per \
                 1000), largest refill {max_refill}",
                acquisitions * 1000 / operations,
            ));
        }
        TestResult::Skip(Box::leak(report.into_boxed_str()))
    }
    kernel_test_in!("memory/frame/scale", scale_counter_report);

    /// The allocator's free state as a test failure reason.
    fn fail_with_state(what: &str) -> TestResult {
        let mut state = String::new();
        let _ = write_free_state(&mut state);
        fail(format!("{what}; {state}"))
    }

    /// Unmovable order-2, -4 and -8 blocks must be available whenever free
    /// memory is ample, both straight away and after order-0 churn has gone
    /// through the per-CPU caches and back in shuffled order. A soak of the
    /// cache rework failed a 16 KiB (order-2) heap allocation with 15 GiB
    /// free, 17 s after boot.
    fn scale_high_orders_survive_order0_churn() -> TestResult {
        const ORDERS: [u8; 3] = [2, 4, 8];
        let node = match scale_node() {
            Ok(node) => node,
            Err(skip) => return skip,
        };
        let try_orders = |label: &str| -> Option<TestResult> {
            for round in 0..64 {
                for order in ORDERS {
                    // Leave a quarter of the node alone, as everywhere here.
                    if node_free(node) / 4 < (1 << order) * 64 {
                        return Some(TestResult::Skip("not enough free memory on this node"));
                    }
                    match alloc_pages_on(node, order) {
                        Ok(block) => free_pages(block, order),
                        Err(_) => {
                            return Some(fail_with_state(&format!(
                                "{label}: order-{order} unmovable allocation failed in round \
                                 {round} with {} frames free",
                                node_free(node)
                            )))
                        }
                    }
                }
            }
            None
        };
        if let Some(result) = try_orders("before churn") {
            return result;
        }
        let count = (node_free(node) / 8).min(1 << 18);
        let Some(mut frames) = take_frames(node, count) else {
            return TestResult::Skip("not enough free order-0 frames on this node");
        };
        shuffle(&mut frames);
        // Half back one at a time (through this CPU's cache), half batched.
        let half = frames.len() / 2;
        for phys in &frames[..half] {
            free_pages(PhysFrame::new(*phys), 0);
        }
        release(&frames[half..]);
        drop(frames);
        if let Some(result) = try_orders("after churn") {
            return result;
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/frame/scale", scale_high_orders_survive_order0_churn);
}

#[derive(Copy, Clone, Debug)]
pub struct FrameStats {
    pub total: usize,
    pub free: usize,
    pub reserved: usize,
}

// ── Weak-link hooks for NUMA topology lookup ────────────────────────
//
// narf-memory cannot depend on narf-acpi (would form a cycle —
// narf-acpi already uses narf_memory::PhysAddr). The kernel binary
// (narf-frame) provides `#[no_mangle]` definitions that call into
// narf-acpi; tests and other binaries that don't care about NUMA
// can provide stubs returning 0.

#[cfg(target_os = "none")]
extern "Rust" {
    /// SRAT only, without consulting the hotplug registry.
    fn narf_srat_memory_node(addr: u64) -> u32;
    /// Look up the NUMA node a physical address belongs to. Returns
    /// `0` when topology is unknown or the address is outside any
    /// SRAT memory range.
    fn narf_phys_to_node(addr: u64) -> u32;
    /// Look up the NUMA node hosting a logical CPU. Returns `0`
    /// when topology is unknown.
    fn narf_cpu_to_node(cpu: u32) -> u32;
    /// NUMA distance from node `from` to node `to` (Linux's
    /// `node_distance`, scaled so local == 10). Returns the SLIT
    /// matrix entry when available, else 10 (same node) / 20
    /// (cross-node). Used to order the allocator's cross-node
    /// fallback nearest-first.
    fn narf_node_distance(from: u32, to: u32) -> u32;
    /// Number of NUMA nodes in the firmware-described topology
    /// (frame's bridge over the SRAT parse). Independent of the
    /// allocator's rebalance state; the bridge floors the result
    /// at 1 (no SRAT described → single node).
    fn narf_numa_node_count() -> u32;
}

// Host-side crate tests do not link the kernel binary that owns the ACPI
// bridge above. Give them the documented no-topology behavior so every crate
// that transitively links narf-memory gets the same deterministic fallback.
// These definitions are excluded from kernel targets, where silently
// replacing firmware topology would be incorrect.
#[cfg(not(target_os = "none"))]
unsafe fn narf_srat_memory_node(_addr: u64) -> u32 {
    0
}

#[cfg(not(target_os = "none"))]
unsafe fn narf_phys_to_node(_addr: u64) -> u32 {
    0
}

#[cfg(not(target_os = "none"))]
unsafe fn narf_cpu_to_node(_cpu: u32) -> u32 {
    0
}

#[cfg(not(target_os = "none"))]
unsafe fn narf_node_distance(from: u32, to: u32) -> u32 {
    if from == to {
        10
    } else {
        20
    }
}

#[cfg(not(target_os = "none"))]
unsafe fn narf_numa_node_count() -> u32 {
    1
}

/// Number of NUMA nodes in the firmware-described topology, via the
/// weak ACPI bridge. Unlike [`online_node_count`], this reflects
/// what firmware described whether or not the allocator has
/// rebalanced onto it, so callers can distinguish "no multi-node
/// topology exists" from "rebalance did not happen". Returns `1`
/// when topology is unknown (no SRAT parsed, or the host stub).
pub fn firmware_node_count() -> u32 {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    unsafe { narf_numa_node_count() }.max(1)
}

/// Resolve a physical address to an allocator NUMA-node index.
///
/// Kept crate-visible for address-space page migration; external consumers
/// should use higher-level allocation and policy APIs.
#[inline]
pub(crate) unsafe fn narf_phys_node(addr: u64) -> usize {
    if let Some(node) = cow::cached_node_for_phys(addr) {
        return node;
    }
    // SAFETY: narf-frame provides the topology hook in kernel binaries.
    unsafe { narf_phys_to_node(addr) as usize }.min(MAX_NUMA_NODES - 1)
}

/// Distance from node `from` to node `to`, via the weak ACPI hook.
/// Clamps to a sane non-zero default (10 local / 20 remote) when the
/// hook is the no-topology stub.
#[inline]
pub(crate) fn node_distance(from: usize, to: usize) -> u32 {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    let d = unsafe { narf_node_distance(from as u32, to as u32) };
    if d == 0 {
        if from == to {
            10
        } else {
            20
        }
    } else {
        d
    }
}

/// Build the cross-node fallback search order for `preferred`: every
/// *other* node, sorted nearest-first by NUMA distance, ties broken by
/// ascending node index for determinism. Returns the count written into
/// `out` (always `MAX_NUMA_NODES - 1`).
pub(crate) fn fallback_order(preferred: usize, out: &mut [usize]) -> usize {
    let mut n = 0;
    for i in 0..MAX_NUMA_NODES {
        if i != preferred {
            out[n] = i;
            n += 1;
        }
    }
    // Insertion sort by (distance, index); n <= 15 so this is cheap and
    // avoids any alloc on the hot path.
    for a in 1..n {
        let mut b = a;
        while b > 0 {
            let cur = out[b];
            let prev = out[b - 1];
            let dc = node_distance(preferred, cur);
            let dp = node_distance(preferred, prev);
            if dc < dp || (dc == dp && cur < prev) {
                out.swap(b, b - 1);
                b -= 1;
            } else {
                break;
            }
        }
    }
    n
}

#[inline]
fn phys_to_node(addr: u64) -> usize {
    if let Some(node) = cow::cached_node_for_phys(addr) {
        return node;
    }
    hotplug_node_for_phys(addr).unwrap_or_else(|| firmware_node(addr))
}

/// The node that the firmware's tables have for `addr`.
fn firmware_node(addr: u64) -> usize {
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    let n = unsafe { narf_srat_memory_node(addr) } as usize;
    if n < MAX_NUMA_NODES {
        n
    } else {
        0
    }
}

pub fn node_for_phys(addr: u64) -> usize {
    phys_to_node(addr)
}

/// [`node_for_phys`] for a holder of an [`AllocLock`], which waits for no other lock.
/// `None` for memory that the boot did not know, if the list of what was plugged in is in
/// use, or if that does not have it either and there is more than one node: the tables of
/// the firmware are behind a lock too.
pub(crate) fn try_node_for_phys(addr: u64) -> Option<usize> {
    if let Some(node) = cow::cached_node_for_phys(addr) {
        return Some(node);
    }
    let plugged = plugged_node_in(&HOTPLUG_RANGES.try_lock()?, addr);
    let online = online_node_mask();
    plugged.or_else(|| {
        online
            .is_power_of_two()
            .then(|| online.trailing_zeros() as usize)
    })
}

/// The memory that lies on `node`, as `(start, end)` in ascending order, for a walk
/// over its frames. Nodes change at blocks of memory, so a frame next to such a
/// border has to be asked with [`node_for_phys`].
pub fn node_ranges(node: usize) -> Vec<(u64, u64)> {
    let mut known = managed_ram_ranges();
    known.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (start, len) in known {
        let end = start.saturating_add(len) & !(PAGE_SIZE - 1);
        let mut at = start.next_multiple_of(PAGE_SIZE);
        while at < end {
            let next = next_memory_block(at).min(end);
            if phys_to_node(at) == node || phys_to_node(next - 1) == node {
                match ranges.last_mut() {
                    Some(last) if last.1 >= at => last.1 = last.1.max(next),
                    _ => ranges.push((at, next)),
                }
            }
            at = next;
        }
    }
    ranges
}

/// Where a zone of a node lies, in pages.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneSpan {
    /// The number of its first page (`zone_start_pfn`); 0 for a zone without memory.
    pub start: u64,
    /// From there to its last page (`spanned_pages`).
    pub spanned: u64,
    /// Without the holes in between (`present_pages`): what the allocator manages, and
    /// what the kernel and the firmware took before.
    pub present: u64,
}

/// Call `run` with the first page and the end of each piece of memory that `node` has in
/// `zone`, in order.
fn each_present_run(node: usize, zone: buddy::Zone, mut run: impl FnMut(u64, u64)) {
    let mut known = managed_ram_ranges();
    known.extend(BOOT_KNOWN_RAM.lock().iter().copied());
    known.sort_unstable();
    let (low, high) = match zone {
        buddy::Zone::Dma32 => (0, buddy::Zone::DMA32_LIMIT_BYTES),
        buddy::Zone::Normal => (buddy::Zone::DMA32_LIMIT_BYTES, u64::MAX),
    };
    // The ranges overlap: what the allocator has is known RAM too. Page 0 never counts
    // (`trim_bios_range`).
    let mut seen = 1;
    for (start, len) in known {
        let end = start.saturating_add(len).min(high) >> PAGE_SHIFT;
        let mut at = start.max(low).div_ceil(PAGE_SIZE).max(seen);
        while at < end {
            let next = (next_memory_block(at << PAGE_SHIFT) >> PAGE_SHIFT).min(end);
            if phys_to_node(at << PAGE_SHIFT) == node {
                run(at, next);
            }
            at = next;
        }
        seen = seen.max(end);
    }
}

/// How many page blocks of `zone` on `node` there are of each type, by
/// [`buddy::MigrateType::index`] (`pagetypeinfo_showblockcount_print`).
pub fn page_block_counts(node: usize, zone: buddy::Zone) -> [u64; buddy::NUM_MIGRATE_TYPES] {
    use crate::page_blocks::{type_of, PAGE_BLOCK_ORDER};

    let mut counts = [0; buddy::NUM_MIGRATE_TYPES];
    // Two pieces of memory may be in one block.
    let mut next = 0;
    each_present_run(node, zone, |start, end| {
        let first = (start >> PAGE_BLOCK_ORDER).max(next);
        next = end.div_ceil(1 << PAGE_BLOCK_ORDER);
        for block in first..next {
            counts[type_of(block << PAGE_BLOCK_ORDER).index()] += 1;
        }
    });
    counts
}

/// Where the memory of `zone` lies that `node` has.
pub fn zone_span(node: usize, zone: buddy::Zone) -> ZoneSpan {
    let managed = node_zone_total(node, zone) as u64;
    if managed == 0 {
        return ZoneSpan::default();
    }
    let mut span: Option<(u64, u64)> = None;
    let mut present = 0;
    each_present_run(node, zone, |start, end| {
        present += end - start;
        span = Some((span.map_or(start, |(first, _)| first), end));
    });
    let (first, end) = span.unwrap_or_default();
    let present = present.max(managed);
    ZoneSpan {
        start: first,
        spanned: (end - first).max(present),
        present,
    }
}

/// Where the block of memory after the one of `addr` begins. Nodes change at such
/// blocks, so a walk for the pages of one node goes on there after a page of
/// another.
pub const fn next_memory_block(addr: u64) -> u64 {
    (addr / MEMORY_BLOCK_SIZE)
        .saturating_add(1)
        .saturating_mul(MEMORY_BLOCK_SIZE)
}

/// Register boot-identified RAM independently of allocator donation.
///
/// # Safety
/// Once on the BSP, before `init_from_map`; every supplied range must be
/// known RAM (usable, kernel, ACPI reclaimable or NVS), never a generic
/// Reserved range that could be MMIO. Registration does not free any page.
pub unsafe fn register_boot_ram(regions: &[UsableRegion]) {
    assert!(!ALLOC.initialised.load(Ordering::Acquire));
    assert!(!BOOT_KNOWN_RAM_SET.swap(true, Ordering::AcqRel));
    let mut ranges = BOOT_KNOWN_RAM.lock();
    ranges.extend(regions.iter().filter_map(|region| {
        let start = region.start.raw() & !(PAGE_SIZE - 1);
        let end = region.start.raw().checked_add(region.len)?;
        (start < end).then_some((start, end - start))
    }));
}

#[cfg(feature = "kernel-test")]
pub(crate) fn known_boot_ram_for_test() -> Vec<(u64, u64)> {
    BOOT_KNOWN_RAM.lock().iter().copied().collect()
}

/// Whether the page containing `phys` is known System RAM: usable boot
/// ranges, kernel/ACPI RAM registered by `register_boot_ram`, or any hotplug
/// range ever registered, online or not. An offlined block stays RAM because
/// its direct-map alias outlives the offline. Ambiguous Reserved boot entries
/// are not classified as RAM: they may be device MMIO.
///
/// This is the authority [`crate::memtype`] uses to refuse non-WB user aliases
/// of known RAM. Registry locks are taken separately, with no allocation,
/// so it is callable under a page-table root lock.
pub fn is_system_ram(phys: PhysAddr) -> bool {
    let page = phys.raw() & !(PAGE_SIZE - 1);
    let in_range = |start: u64, len: u64| page >= start && page - start < len;
    // These registries hold `TcbVec`s: growing one under its lock takes
    // the TCB arena lock, whose growth takes page-table locks, and this
    // is asked under page-table locks. Never wait for a registry lock
    // here; on contention answer conservatively that it is RAM, which
    // is the safe side for every caller (a non-WB alias is refused, a
    // stolen-memory placement avoids it, an icache sync proceeds).
    let known = BOOT_KNOWN_RAM.try_lock();
    let boot = BOOT_MEMORY_RANGES.try_lock();
    let hotplug = HOTPLUG_RANGES.try_lock();
    if known.is_none() || boot.is_none() || hotplug.is_none() {
        return true;
    }
    if known
        .as_ref()
        .is_some_and(|ranges| ranges.iter().any(|&(start, len)| in_range(start, len)))
    {
        return true;
    }
    if boot
        .as_ref()
        .is_some_and(|ranges| ranges.iter().any(|&(start, len)| in_range(start, len)))
    {
        return true;
    }
    hotplug
        .as_ref()
        .is_some_and(|ranges| ranges.iter().any(|range| in_range(range.start, range.len)))
}

/// Whether any known System RAM intersects `[start, start + len)`.
/// Large ioremap leaves use this conservative range test so a 2 MiB leaf
/// never changes the cache type of even one RAM page within the leaf.
pub(crate) fn system_ram_intersects(start: u64, len: u64) -> bool {
    let Some(end) = start.checked_add(len) else {
        return true;
    };
    let overlaps = |range_start: u64, range_len: u64| {
        range_start < end && start < range_start.saturating_add(range_len)
    };
    // As in [`is_system_ram`]: never wait for a registry lock that a
    // `TcbVec` growth may hold on the way to a page-table lock.
    let known = BOOT_KNOWN_RAM.try_lock();
    let boot = BOOT_MEMORY_RANGES.try_lock();
    let hotplug = HOTPLUG_RANGES.try_lock();
    if known.is_none() || boot.is_none() || hotplug.is_none() {
        return true;
    }
    if known
        .as_ref()
        .is_some_and(|ranges| ranges.iter().any(|&(s, n)| overlaps(s, n)))
        || boot
            .as_ref()
            .is_some_and(|ranges| ranges.iter().any(|&(s, n)| overlaps(s, n)))
    {
        return true;
    }
    hotplug
        .as_ref()
        .is_some_and(|ranges| ranges.iter().any(|r| overlaps(r.start, r.len)))
}

/// Whether `[start, start + len)` touches RAM the kernel uses: its image,
/// a range donated to the allocator, or hotplugged memory. Unlike
/// [`system_ram_intersects`], ACPI RAM the firmware kept does not count.
pub(crate) fn kernel_ram_intersects(start: u64, len: u64) -> bool {
    let Some(end) = start.checked_add(len) else {
        return true;
    };
    let (image_start, image_end) = crate::kaslr::image_phys_bounds();
    if image_start < end && start < image_end {
        return true;
    }
    let overlaps = |range_start: u64, range_len: u64| {
        range_start < end && start < range_start.saturating_add(range_len)
    };
    if BOOT_MEMORY_RANGES
        .lock()
        .iter()
        .any(|&(s, n)| overlaps(s, n))
    {
        return true;
    }
    HOTPLUG_RANGES
        .lock()
        .iter()
        .any(|r| overlaps(r.start, r.len))
}

pub fn hotplug_node_for_phys(addr: u64) -> Option<usize> {
    plugged_node_in(&HOTPLUG_RANGES.lock(), addr)
}

fn plugged_node_in(ranges: &[HotplugRange], addr: u64) -> Option<usize> {
    ranges
        .iter()
        .find(|range| addr >= range.start && addr < range.start + range.len)
        .map(|range| range.node)
}

/// Inclusive `[lo, hi]` frame-number span containing all of `node`'s managed
/// frames, or `None` if the node has none. This is the physical range the
/// compaction dual-scanner sweeps between.
///
/// The span is an OUTER bound, not an exact membership test: where firmware /
/// hotplug ranges interleave nodes it may include holes or foreign-node frames.
/// Callers step frame-by-frame and re-check [`node_for_phys`] (and free /
/// movable state), so an over-approximate span only costs a few skipped frames.
pub fn node_frame_bounds(node: usize) -> Option<(u64, u64)> {
    // One range at a time: `phys_to_node` locks `HOTPLUG_RANGES`, so we must not hold it (or
    // `BOOT_MEMORY_RANGES`) across the sample, and compaction, which asks, must not allocate.
    let boot = |index: usize| BOOT_MEMORY_RANGES.lock().get(index).copied();
    let hotplug = |index: usize| {
        let ranges = HOTPLUG_RANGES.lock();
        let range = ranges.get(index)?;
        Some((range.start, if range.online { range.len } else { 0 }))
    };

    let mut lo = u64::MAX;
    let mut hi = 0u64;
    let mut seen = false;
    let mut consider = |start: u64, len: u64| {
        if len == 0 {
            return;
        }
        let end = start.saturating_add(len);
        // SRAT- and hotplug-derived ranges are node-homogeneous; sample the node
        // at the range start rather than per frame.
        if phys_to_node(start) != node {
            return;
        }
        let first = (start + PAGE_SIZE - 1) >> 12; // first fully-contained frame
        let last = (end >> 12).saturating_sub(1); // last fully-contained frame
        if last < first {
            return;
        }
        lo = lo.min(first);
        hi = hi.max(last);
        seen = true;
    };

    for (start, len) in (0..).map_while(boot).chain((0..).map_while(hotplug)) {
        consider(start, len);
    }
    seen.then_some((lo, hi))
}

/// Snapshot Linux-style logical memory blocks from authoritative boot RAM and
/// currently-online hotplug ranges. A block is listed once even when adjacent
/// firmware ranges overlap it.
pub fn memory_blocks() -> Vec<MemoryBlock> {
    let boot = BOOT_MEMORY_RANGES.lock().clone();
    let hotplug = HOTPLUG_RANGES.lock().clone();
    memory_blocks_from_ranges(&boot, &hotplug)
}

fn memory_blocks_from_ranges(boot: &[(u64, u64)], hotplug: &[HotplugRange]) -> Vec<MemoryBlock> {
    let mut ids = Vec::new();
    for &(start, len) in boot {
        let first = start / MEMORY_BLOCK_SIZE;
        let last = start.saturating_add(len).saturating_sub(1) / MEMORY_BLOCK_SIZE;
        for id in first..=last {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    for range in hotplug {
        let first = range.start / MEMORY_BLOCK_SIZE;
        let last = range.start.saturating_add(range.len).saturating_sub(1) / MEMORY_BLOCK_SIZE;
        for id in first..=last {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    ids.into_iter()
        .map(|id| {
            let start = id * MEMORY_BLOCK_SIZE;
            let sample = boot
                .iter()
                .filter_map(|&(base, len)| {
                    (start < base + len && base < start + MEMORY_BLOCK_SIZE)
                        .then_some(start.max(base))
                })
                .chain(hotplug.iter().filter_map(|range| {
                    (start < range.start + range.len && range.start < start + MEMORY_BLOCK_SIZE)
                        .then_some(start.max(range.start))
                }))
                .min()
                .unwrap_or(start);
            let node = hotplug
                .iter()
                .find(|range| {
                    start < range.start + range.len && range.start < start + MEMORY_BLOCK_SIZE
                })
                .map(|range| range.node)
                .unwrap_or_else(|| phys_to_node(sample));
            MemoryBlock {
                id,
                start,
                node,
                online: boot
                    .iter()
                    .any(|&(base, len)| start < base + len && base < start + MEMORY_BLOCK_SIZE)
                    || hotplug.iter().any(|range| {
                        range.online
                            && start < range.start + range.len
                            && range.start < start + MEMORY_BLOCK_SIZE
                    }),
            }
        })
        .collect()
}

fn smoke_memory_blocks_persist_offline_topology() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let base = 8 * MEMORY_BLOCK_SIZE;
    let ranges = [
        HotplugRange {
            start: base,
            len: MEMORY_BLOCK_SIZE / 2,
            node: 3,
            online: false,
            pending: false,
        },
        HotplugRange {
            start: base + MEMORY_BLOCK_SIZE,
            len: MEMORY_BLOCK_SIZE,
            node: 4,
            online: true,
            pending: false,
        },
    ];
    let blocks = memory_blocks_from_ranges(&[], &ranges);
    let offline = blocks.iter().find(|block| block.id == 8);
    let online = blocks.iter().find(|block| block.id == 9);
    if offline.is_none_or(|block| block.online || block.node != 3)
        || online.is_none_or(|block| !block.online || block.node != 4)
    {
        TestResult::Fail("offline identity or live state was not preserved")
    } else {
        TestResult::Pass
    }
}
narf_kernel_test::kernel_test_in!("memory/numa", smoke_memory_blocks_persist_offline_topology);

#[inline]
pub fn current_cpu_node() -> usize {
    let cpu = narf_lib::percpu::current_cpu() as u32;
    // SAFETY: narf-frame provides the `#[no_mangle]` definition.
    let n = unsafe { narf_cpu_to_node(cpu) } as usize;
    if n < MAX_NUMA_NODES {
        n
    } else {
        0
    }
}

/// The NUMA node hosting the current CPU (the "local" node for
/// locality-first allocation). Public wrapper over `current_cpu_node`
/// so the mempolicy + fault paths can resolve their `local` argument.
#[inline]
pub fn local_node() -> usize {
    current_cpu_node()
}

// ── Pluggable FrameAlloc framework ─────────────────────────────────
//
// Wave-A of the pluggable-policy pass. Mirrors `power::install_governor`
// (`power/src/lib.rs::538`) shape-for-shape, with one principled
// deviation: the frame allocator lives *below* the heap on some
// boot paths (the bootstrap-bump arena is in `.bss`, but a future
// no-bootstrap-heap build would init frames before `Box`). The slot
// therefore stores a `&'static dyn FrameAlloc` rather than a
// `Box<dyn FrameAlloc>`. Installation is cap-gated on
// `Cap<MemAlloc, Grant>`.

/// A pluggable frame allocator. Owns the single-frame allocation
/// surface; multi-frame buddy ops (`alloc_pages_on`, `free_pages`)
/// stay on the concrete buddy and are not part of the trait.
pub trait FrameAlloc: Send + Sync {
    /// Stable identifier (e.g. `"buddy"`, `"bump"`).
    fn name(&self) -> &'static str;
    /// Allocate one 4 KiB frame, preferring `node`'s zone.
    fn alloc_frame_on(&self, node: usize) -> Result<PhysFrame, FrameAllocError>;
    /// Allocate one 4 KiB frame from any node.
    fn alloc_frame_anywhere(&self) -> Result<PhysFrame, FrameAllocError>;
    /// Return a frame to the pool. Impls that don't support freeing
    /// (e.g. `BumpFrameAlloc`) may treat this as a no-op.
    fn free_frame(&self, frame: PhysFrame);
    /// Return multiple independently owned base frames. The default preserves
    /// compatibility for simple allocators; implementations may coalesce
    /// metadata locking while retaining scalar ownership semantics.
    fn free_frame_batch(&self, frames: &[PhysFrame]) {
        for frame in frames {
            self.free_frame(*frame);
        }
    }
    /// Return frames for which the caller has already proved unique ownership.
    /// Simple allocators retain their ordinary batch semantics; allocators with
    /// separate shared-owner metadata may bypass those lookups.
    ///
    /// # Safety
    /// Every frame must be exclusively owned by the caller and absent from any
    /// allocator-specific shared-owner registry.
    unsafe fn free_unique_frame_batch(&self, frames: &[PhysFrame]) {
        self.free_frame_batch(frames);
    }
    /// Snapshot of allocator usage.
    fn stats(&self) -> FrameStats;
    /// Whether this is the shipped buddy, which needs no pointer load.
    #[doc(hidden)]
    fn is_shipped_buddy(&self, _: crate::sealed::Seal) -> bool {
        false
    }
}

/// Cap-marker for `install_frame_alloc`. The runtime kind variant
/// is reserved at `CapKind::MemAlloc = 0x0200` (see Wave 0).
#[derive(Copy, Clone, Debug)]
pub struct MemAlloc;
impl CapType for MemAlloc {
    const KIND: CapKind = CapKind::MemAlloc;
}

/// The default, today's per-NUMA buddy allocator wrapped behind the
/// `FrameAlloc` seam. Zero-sized: the actual state lives in the
/// module-private cache-line-aligned per-zone `BuddyZone` locks.
#[derive(Copy, Clone, Debug, Default)]
pub struct BuddyFrameAlloc;

impl FrameAlloc for BuddyFrameAlloc {
    fn name(&self) -> &'static str {
        "buddy"
    }
    fn alloc_frame_on(&self, node: usize) -> Result<PhysFrame, FrameAllocError> {
        buddy_alloc_frame_on(node)
    }
    fn alloc_frame_anywhere(&self) -> Result<PhysFrame, FrameAllocError> {
        buddy_alloc_frame_anywhere()
    }
    fn free_frame(&self, frame: PhysFrame) {
        buddy_free_frame(frame);
    }
    fn free_frame_batch(&self, frames: &[PhysFrame]) {
        buddy_free_frame_batch(frames);
    }
    unsafe fn free_unique_frame_batch(&self, frames: &[PhysFrame]) {
        for frame in frames {
            buddy_return_unreferenced_frame(*frame);
        }
    }
    fn stats(&self) -> FrameStats {
        buddy_stats()
    }
    fn is_shipped_buddy(&self, _: crate::sealed::Seal) -> bool {
        true
    }
}

/// The shipped `FrameAlloc` default. Installed by
/// `install_frame_alloc_default` during `init_from_map`.
pub static BUDDY_FRAME_ALLOC: BuddyFrameAlloc = BuddyFrameAlloc;

/// Linear-cursor frame allocator over a pre-reserved region. Useful
/// for early-boot diagnostics and as the seam-exercising alternative
/// to `BuddyFrameAlloc`. `free_frame` is unsupported; the cursor
/// advances and never rewinds.
#[derive(Debug)]
pub struct BumpFrameAlloc {
    start: u64,
    end: u64,
    next: AtomicU64,
}

impl BumpFrameAlloc {
    /// Const-construct a bump allocator over `[start, end)`. The
    /// caller is responsible for ensuring the region is genuinely
    /// reserved (e.g. excluded from the buddy donation list) — this
    /// type performs no overlap check with the buddy zones.
    pub const fn new_const(start: PhysAddr, end: PhysAddr) -> Self {
        Self {
            start: start.raw(),
            end: end.raw(),
            next: AtomicU64::new(start.raw()),
        }
    }

    /// Total bytes managed by this bump (`end - start`).
    pub const fn capacity_bytes(&self) -> u64 {
        self.end - self.start
    }

    /// Reset the cursor to `start`. Test/diagnostic hook — there's
    /// no safe way to reset a bump allocator whose frames are still
    /// referenced, so callers must guarantee no live frames exist.
    #[doc(hidden)]
    pub fn __test_reset(&self) {
        self.next.store(self.start, Ordering::SeqCst);
    }
}

impl FrameAlloc for BumpFrameAlloc {
    fn name(&self) -> &'static str {
        "bump"
    }
    fn alloc_frame_on(&self, _node: usize) -> Result<PhysFrame, FrameAllocError> {
        self.alloc_frame_anywhere()
    }
    fn alloc_frame_anywhere(&self) -> Result<PhysFrame, FrameAllocError> {
        // Bump cursor by PAGE_SIZE, fail when we'd cross `end`.
        let mut cur = self.next.load(Ordering::Acquire);
        loop {
            if cur >= self.end || self.end - cur < PAGE_SIZE {
                return Err(FrameAllocError::Exhausted);
            }
            let next = cur + PAGE_SIZE;
            match self
                .next
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(PhysFrame::new(PhysAddr::new(cur))),
                Err(observed) => cur = observed,
            }
        }
    }
    fn free_frame(&self, _frame: PhysFrame) {
        // Bump allocators don't free. No-op; explicit-failure callers
        // should use a typed wrapper that returns `NotSupported`.
    }
    fn stats(&self) -> FrameStats {
        let used = self.next.load(Ordering::Acquire).saturating_sub(self.start);
        let total = (self.end - self.start) / PAGE_SIZE;
        let used_frames = used / PAGE_SIZE;
        FrameStats {
            total: total as usize,
            free: (total - used_frames) as usize,
            reserved: 0,
        }
    }
}

// `&'static dyn FrameAlloc` is a fat pointer (data + vtable), so an AtomicPtr
// cannot publish an arbitrary implementation. Keep the authoritative object
// behind the lock, but bypass that globally shared cache line for the shipped
// buddy: its static identity needs no pointer load. Custom implementations are
// deliberately cold and retain the locked fallback.
static FRAME_ALLOC_SLOT: IrqSafeSpinLock<Option<&'static dyn FrameAlloc>> =
    IrqSafeSpinLock::new(None);

const FRAME_ALLOC_NONE: u8 = 0;
const FRAME_ALLOC_BUDDY: u8 = 1;
const FRAME_ALLOC_CUSTOM: u8 = 2;
static FRAME_ALLOC_KIND: AtomicU8 = AtomicU8::new(FRAME_ALLOC_NONE);

/// By its type: neither the address of an allocator without fields nor that of
/// its vtable, of which there can be several, says which one it is.
#[inline]
fn is_default_buddy(alloc: &'static dyn FrameAlloc) -> bool {
    alloc.is_shipped_buddy(crate::sealed::Seal)
}

/// Install a `FrameAlloc` impl. Cap-gated on `Cap<MemAlloc, Grant>`.
/// The previous installed allocator is replaced; callers are
/// responsible for ensuring no frames allocated under the old impl
/// will be freed under the new one (the buddy and the bump don't
/// share a free-list).
pub fn install_frame_alloc(
    cap: &Cap<MemAlloc, Grant>,
    alloc: &'static dyn FrameAlloc,
) -> Result<(), FrameAllocError> {
    cap.check_live()?;
    let mut slot = FRAME_ALLOC_SLOT.lock();
    if is_default_buddy(alloc) {
        *slot = Some(alloc);
        // Publish the lock-free identity only after the authoritative slot.
        FRAME_ALLOC_KIND.store(FRAME_ALLOC_BUDDY, Ordering::Release);
    } else {
        // Divert new readers through the lock before changing the fat pointer.
        // A reader that observed BUDDY earlier linearizes before this install;
        // a reader that observes CUSTOM waits for `slot` and sees `alloc`.
        FRAME_ALLOC_KIND.store(FRAME_ALLOC_CUSTOM, Ordering::Release);
        *slot = Some(alloc);
    }
    Ok(())
}

/// Internal: install `BUDDY_FRAME_ALLOC` without a cap check. Called
/// once at the end of `init_from_map` to plant the default before
/// any allocation. There is no public uncap'd install.
fn install_frame_alloc_default() {
    let mut slot = FRAME_ALLOC_SLOT.lock();
    if slot.is_none() {
        *slot = Some(&BUDDY_FRAME_ALLOC);
        FRAME_ALLOC_KIND.store(FRAME_ALLOC_BUDDY, Ordering::Release);
    }
}

/// Snapshot the active `FrameAlloc`'s `name()`. Returns `"none"`
/// when no allocator has been installed yet (`init_from_map`
/// hasn't run).
pub fn current_frame_alloc_name() -> &'static str {
    current_alloc().map(|a| a.name()).unwrap_or("none")
}

/// Snapshot the currently-installed `FrameAlloc`. Returns `None`
/// pre-init.
#[inline]
fn current_alloc() -> Option<&'static dyn FrameAlloc> {
    match FRAME_ALLOC_KIND.load(Ordering::Acquire) {
        FRAME_ALLOC_BUDDY => Some(&BUDDY_FRAME_ALLOC),
        FRAME_ALLOC_CUSTOM => *FRAME_ALLOC_SLOT.lock(),
        FRAME_ALLOC_NONE => None,
        _ => unreachable!("invalid frame allocator kind"),
    }
}

/// Dispatch helper: thread the installed allocator into `f` or
/// return `Uninitialised` if none is live.
#[inline]
fn with_installed<R, F>(f: F) -> Result<R, FrameAllocError>
where
    F: FnOnce(&'static dyn FrameAlloc) -> Result<R, FrameAllocError>,
{
    match current_alloc() {
        Some(a) => f(a),
        None => Err(FrameAllocError::Uninitialised),
    }
}

/// Regression: the caller's own node was left out, so on a machine with one
/// node and an SRAT an allocation under a lock found no page at all.
fn smoke_atomic_pages_come_from_the_own_node_first() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    for preferred in 0..MAX_NUMA_NODES {
        let mut nodes = [0usize; MAX_NUMA_NODES];
        let n = atomic_nodes(preferred, true, &mut nodes);
        let seen = nodes[..n].iter().fold(0u64, |mask, &node| mask | 1 << node);
        if nodes[0] != preferred {
            return TestResult::Fail("an atomic allocation does not ask its own node first");
        }
        if n != MAX_NUMA_NODES || seen.count_ones() as usize != n {
            return TestResult::Fail("an atomic allocation does not ask every node once");
        }
    }
    let mut nodes = [0usize; MAX_NUMA_NODES];
    if atomic_nodes(MAX_NUMA_NODES - 1, false, &mut nodes) != 1 || nodes[0] != 0 {
        return TestResult::Fail("before the topology is known, node 0 has the memory");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_atomic_pages_come_from_the_own_node_first
);

/// Regression: an allocation under a lock passed a zone over when its lock was
/// taken for longer than 4096 looks, and failed with that zone's memory free.
fn smoke_atomic_page_waits_for_a_zone_held_elsewhere() -> narf_kernel_test::TestResult {
    use crate::alloc_lock::tests::{got_by_waiting, may_wait, ASK_AGAIN, REFUSED};
    fn ask(node: u64) -> u64 {
        if !may_wait() {
            return ASK_AGAIN;
        }
        match lock_zone_atomic(node as usize, default_zone()) {
            Some(_zone) => 1,
            None => REFUSED,
        }
    }
    let node = current_cpu_node().min(MAX_NUMA_NODES - 1);
    match got_by_waiting(|| lock_zone(node, default_zone()), ask, node as u64) {
        Ok(_) => narf_kernel_test::TestResult::Pass,
        Err(result) => result,
    }
}
narf_kernel_test::kernel_test_in!(
    "memory/frame",
    smoke_atomic_page_waits_for_a_zone_held_elsewhere
);

fn smoke_hotplug_ranges_can_grow_under_their_lock() -> narf_kernel_test::TestResult {
    crate::tcb_arena::grows_under(|| HOTPLUG_RANGES.lock())
}
narf_kernel_test::kernel_test_in!(
    "memory/tcb_arena",
    smoke_hotplug_ranges_can_grow_under_their_lock
);

/// Whoever holds a lock of the allocator is told the node of a frame at once, or that it
/// cannot be told now. It does not wait for the list of the memory that was plugged in.
fn smoke_node_of_a_frame_without_a_wait() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    // No memory is there, so the boot does not know it.
    const NOWHERE: u64 = 1 << 51;
    let Ok(frame) = alloc_frame() else {
        return TestResult::Skip("no memory");
    };
    let phys = frame.start_address().raw();
    let by_boot = cow::cached_node_for_phys(phys).is_some();
    let ranges = HOTPLUG_RANGES.lock();
    let (nowhere, here) = (try_node_for_phys(NOWHERE), try_node_for_phys(phys));
    let plugged = plugged_node_in(&ranges, phys).is_some();
    drop(ranges);
    let (node, later) = (phys_to_node(phys), try_node_for_phys(phys));
    free_frame(frame);
    let online = online_node_mask();
    let known = if by_boot || plugged {
        Some(node)
    } else {
        (online.count_ones() == 1).then(|| online.trailing_zeros() as usize)
    };
    if nowhere.is_some() || (by_boot && here != Some(node)) {
        return TestResult::Fail("the node of a frame is not told as it is while the list is used");
    }
    if later != known {
        return TestResult::Fail("the node of a frame is another one without a wait");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/frame", smoke_node_of_a_frame_without_a_wait);

fn smoke_boot_ranges_can_grow_under_their_lock() -> narf_kernel_test::TestResult {
    // One lock at a time, as in the kernel: of two guards the first one to go
    // would turn interrupts on with the other lock still held.
    match crate::tcb_arena::grows_under(|| BOOT_MEMORY_RANGES.lock()) {
        narf_kernel_test::TestResult::Pass => {
            crate::tcb_arena::grows_under(|| BOOT_KNOWN_RAM.lock())
        }
        other => other,
    }
}
narf_kernel_test::kernel_test_in!(
    "memory/tcb_arena",
    smoke_boot_ranges_can_grow_under_their_lock
);
