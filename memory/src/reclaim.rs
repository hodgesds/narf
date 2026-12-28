// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Page-reclaim subsystem — Stage-1 LRU tracking + foreground reclaim.
//!
//! # Why this exists
//!
//! Up through the buddy + slab landing, NARF had exactly one path off
//! the "we're out of memory" cliff: the owning task drops a buffer and
//! `free_frame` returns the page to the buddy. There is no mechanism
//! for *the kernel* to reclaim a page that is still nominally owned
//! (and merely cold) when another path needs the memory. The only
//! response to pressure is OOM.
//!
//! This module installs the tracking + foreground-reclaim scaffolding
//! a real reclaimer needs:
//!
//!   1. Owners *register* pages they're willing to give back under
//!      pressure, supplying a per-page **reclaim handler** the
//!      subsystem can invoke when it wants the page back. The handler
//!      is what knows how to write back dirty contents, decrement a
//!      refcount, drop a cache entry, etc. — this module never
//!      mutates the page contents itself.
//!   2. Per-page metadata carries an `accessed` bit (intended to be
//!      sampled from the architectural PTE-A bit by a periodic sweep)
//!      and a `dirty` bit (PTE-D). Stage-1 doesn't ship the PTE walk;
//!      callers / a future periodic pump push the bits in via
//!      `mark_accessed` / `mark_dirty`.
//!   3. Pages live on one of two LRU lists — `active` and `inactive`.
//!      A periodic *sweep* (`reclaim_sweep`) demotes
//!      not-recently-accessed `active` pages to `inactive` and clears
//!      the accessed bit; `mark_accessed` promotes back. The sweep
//!      also ages each page so callers can prioritise truly cold
//!      content first.
//!   4. `reclaim_target_pages(n)` walks the front of each node's
//!      `inactive` shard list (oldest first) and calls each page's
//!      `reclaim_fn`; `reclaim_target_pages_node` scopes that to one
//!      NUMA node's shard, spilling only when it cannot satisfy the
//!      target. Pages that
//!      report `Freed` are dropped from tracking, the rest stay
//!      tracked with their handler's outcome recorded.
//!
//! # Allocation context
//!
//! Global allocation may happen while an arbitrary subsystem lock is held, so
//! it never invokes reclaim callbacks or sleeps. Allocation failures publish a
//! bounded, per-node request through `request_reclaim`; the scheduler-owned
//! kswapd task consumes it and drives the reclaim APIs below. Existing explicit
//! callers remain outside `GlobalAlloc` and must independently uphold their
//! lock and execution-context contract; migrating cgroup charging is separate
//! follow-up work.
//!
//! # Why active/inactive instead of CLOCK or LRFU
//!
//! Two-list active/inactive is the EELRU shape (Smaragdakis, Kaplan,
//! Wilson, SIGMETRICS 1999): pages graduate to `active` only after
//! a *second* reference, which gives strong scan resistance against
//! one-shot workloads (a streaming `read()` of a huge file does not
//! evict the working set). The trade-off — accuracy under
//! mixed-frequency workloads — is exactly what LRFU (Kim et al.,
//! IEEE Trans. Computers 2001) is designed to address, but LRFU
//! needs a tunable λ and continuous CRF math that doesn't fit a
//! cold-path stage-1 implementation. CLOCK-Pro (Jiang + Zhang,
//! USENIX 2005) is similar in shape but uses a circular structure
//! with three hands; for our purposes that's strictly more
//! implementation surface for the same approximation quality.
//!
//! Lists are per-NUMA-node shards (`VecDeque<PageHandle>` each);
//! handles encode node+generation+slot index, so routing and slot
//! lookup are O(1) and stale handles cannot alias reused slots.
//! Promotion/demotion list removal is still O(n) within a shard;
//! intrusive list pointers are the next shape if shard sizes grow
//! (tracker #3822 remainder).
//!
//! # Clean-room provenance
//!
//! Algorithm references (cited; no Linux/BSD source consulted):
//!
//!   - Tanenbaum, A. S. & Bos, H. (2014). *Modern Operating Systems*
//!     (4th ed.), §3.4 — LRU page replacement, working-set model.
//!     Pearson.
//!   - Kim, J. M., Choi, J., Lee, D., Noh, S. H., Min, S. L., Cho,
//!     Y. & Kim, C. S. (2001). "LRFU: A Spectrum of Policies that
//!     Subsumes the Least Recently Used and Least Frequently Used
//!     Policies." *IEEE Trans. Computers*, 50(12), 1352–1361.
//!   - Smaragdakis, Y., Kaplan, S. F. & Wilson, P. R. (1999). "EELRU:
//!     Simple and Effective Adaptive Page Replacement."
//!     *SIGMETRICS* '99, 122–133.
//!   - Jiang, S. & Zhang, X. (2005). "CLOCK-Pro: An Effective
//!     Improvement of the CLOCK Replacement." *USENIX ATC* '05.
//!
//! # TODO (for the agent merging `lib.rs`)
//!
//! `lib.rs` must add `pub mod reclaim;` — this file is otherwise
//! unreachable. See the header note here for the one-line addition.

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbDeque, TcbVec};

use crate::buddy::{Zone, NUM_ZONES};
use crate::vmstat::{count_event, VmEvent};
use crate::{PhysAddr, VirtAddr};

// ── Free-memory watermarks (Linux-shaped, per zone) ─────────────
//
// `min`/`low`/`high`, in pages, sized PER ADDRESS ZONE from that
// zone's own total RAM at boot (Linux `struct zone._watermark[]`,
// `include/linux/mmzone.h:959`). They are the per-zone pressure
// signal a real reclaimer keys off:
//   * free ≥ high  — comfortable; background reclaim (kswapd) stops here.
//   * free < low   — reclaim should run (foreground/background).
//   * free < min   — emergency: direct reclaim before an allocation may
//                    fail; below this is OOM territory.
// Zero until `init_watermarks` runs; the accessors treat an unset
// watermark as "no reclaim" so a pre-boot / unconfigured kernel never
// spuriously reclaims.
//
// Sizing mirrors Linux's shape (min scales with √RAM, clamped to a
// band; low = 5/4·min; high = 3/2·min) without consulting its source —
// the same `derive_band` math the single global triple used before
// zoning (Phase 1, Lane B), now applied per zone.
//
// The pre-zone global accessors (`watermark_min()` et al.) are kept as
// cross-zone aggregates — `min_free_kbytes` is the sum of per-zone
// mins, as in Linux's `setup_per_zone_wmarks` — so `/proc/sys/vm` and
// the existing tests keep their meaning. Zone-scoped decisions
// (reserve gates, kswapd wakeups) use the `_zone` variants.

static WMARK_MIN: [AtomicU64; NUM_ZONES] = [const { AtomicU64::new(0) }; NUM_ZONES];
static WMARK_LOW: [AtomicU64; NUM_ZONES] = [const { AtomicU64::new(0) }; NUM_ZONES];
static WMARK_HIGH: [AtomicU64; NUM_ZONES] = [const { AtomicU64::new(0) }; NUM_ZONES];
/// Usable page count per zone, recorded at `init_watermarks` so the
/// low/high band can be re-derived whenever `min` or the scale factor
/// changes at runtime.
static WMARK_TOTAL_PAGES: [AtomicU64; NUM_ZONES] = [const { AtomicU64::new(0) }; NUM_ZONES];
/// Whether `min` came from the `vm.min_free_kbytes` override rather
/// than auto-sizing. A hotplug recompute re-derives the band from
/// the new totals but must not silently drop an operator's `min`
/// (Linux `setup_per_zone_wmarks` likewise keeps `min_free_kbytes`
/// across memory hotplug, redistributing it over the new zones).
static WMARK_MIN_OVERRIDDEN: AtomicBool = AtomicBool::new(false);
/// The overridden `min` total, redistributed on hotplug.
static WMARK_MIN_OVERRIDE_PAGES: AtomicU64 = AtomicU64::new(0);

/// Lower clamp on `min` (pages): keep at least ~2 MiB free even on
/// tiny memories so an allocation storm always has a little headroom.
const WMARK_MIN_FLOOR_PAGES: u64 = 512;
/// Upper clamp on `min` (pages): cap the reserve at ~256 MiB so a huge
/// machine doesn't hold back an absurd amount of otherwise-usable RAM.
const WMARK_MIN_CEIL_PAGES: u64 = 65_536;

/// `vm.watermark_scale_factor` analogue, in units of 1/10000 of total RAM.
/// It sets the gap between adjacent watermarks — `gap = max(min/4,
/// total·scale/10000)` — so a larger factor WIDENS the reclaim band and kswapd
/// sheds a bigger batch per wake (fewer, larger passes). Linux defaults to 10
/// (0.1%) and clamps to [1, 3000].
const WMARK_SCALE_DEFAULT: u64 = 10;
const WMARK_SCALE_MIN: u64 = 1;
const WMARK_SCALE_MAX: u64 = 3000;
static WMARK_SCALE_FACTOR: AtomicU64 = AtomicU64::new(WMARK_SCALE_DEFAULT);

/// `min` for a zone of `total_pages` pages: `clamp(4·√total, floor,
/// ceil)` — the pre-zone boot sizing, per zone. An empty zone (no
/// managed pages) gets `min` 0: a zone with no RAM has nothing to
/// protect, and a floored `min` would make every check on it report a
/// breach.
fn zone_min_for(total_pages: u64) -> u64 {
    if total_pages == 0 {
        return 0;
    }
    total_pages
        .isqrt()
        .saturating_mul(4)
        .clamp(WMARK_MIN_FLOOR_PAGES, WMARK_MIN_CEIL_PAGES)
}

/// Boot entry point: install per-zone watermarks + the lowmem reserve
/// from the frame allocator's live per-zone totals (managed pages
/// only — reserved/boot frames are not in any zone, so they must not
/// size the bands). Prefer this at boot; [`init_watermarks`] is the
/// compat entry that splits a given total by live proportions.
pub fn init_watermarks_from_allocator() {
    init_watermarks_zoned(
        crate::frame::zone_total(Zone::Dma32),
        crate::frame::zone_total(Zone::Normal),
    );
    crate::commit::init();
}

/// Re-derive the watermarks (and the auto lowmem reserve) after
/// memory hotplug changed the managed totals: online/offline of a
/// range, or a reserved range released to the buddy. Without this
/// the bands stay sized for the boot machine — a node added at
/// runtime gets no reserve share, and a node removed leaves `min`
/// claiming pages that no longer exist. Operator overrides survive:
/// a `vm.min_free_kbytes` total is redistributed over the new zone
/// totals, and a `lowmem_reserve=` cmdline value is kept (only the
/// auto reserve re-derives). No-op before boot init installs the
/// first band, so early hotplug-shaped donations stay inert.
/// Allocation-free; call with no zone/hotplug lock held.
pub fn recompute_watermarks_after_hotplug() {
    if WMARK_TOTAL_PAGES
        .iter()
        .all(|t| t.load(Ordering::Relaxed) == 0)
        && watermark_min() == 0
    {
        return;
    }
    let dma32 = crate::frame::zone_total(Zone::Dma32) as u64;
    let normal = crate::frame::zone_total(Zone::Normal) as u64;
    WMARK_TOTAL_PAGES[Zone::Dma32.index()].store(dma32, Ordering::Relaxed);
    WMARK_TOTAL_PAGES[Zone::Normal.index()].store(normal, Ordering::Relaxed);
    if WMARK_MIN_OVERRIDDEN.load(Ordering::Relaxed) {
        // Redistribute the operator's total over the new totals;
        // `set_min_free_pages` re-records the same override.
        set_min_free_pages(WMARK_MIN_OVERRIDE_PAGES.load(Ordering::Relaxed));
    } else {
        install_zone_watermarks(Zone::Dma32, dma32);
        install_zone_watermarks(Zone::Normal, normal);
    }
    if !LOWMEM_RESERVE_OVERRIDDEN.load(Ordering::Relaxed) {
        init_lowmem_reserve(normal as usize);
    }
}

/// Compute + install the free-memory watermarks from the total usable
/// page count. Call once, at boot, after the frame allocator reports
/// its total. The total is split across zones by the allocator's live
/// per-zone totals, so each zone's band is sized from its own RAM;
/// when the allocator reports no zone totals yet (unit-test context)
/// the whole total is treated as Normal, the pre-zone behaviour.
/// Boot code should prefer [`init_watermarks_from_allocator`], which
/// sizes from managed pages exactly instead of splitting a total that
/// may include reserved frames; this entry stays for callers that only
/// know a total (and for tests that drive the watermarks with a fake
/// total to force a pressure state).
pub fn init_watermarks(total_pages: usize) {
    let dma32 = crate::frame::zone_total(Zone::Dma32) as u64;
    let normal = crate::frame::zone_total(Zone::Normal) as u64;
    let (dma32_pages, normal_pages) = if dma32 + normal == 0 {
        (0, total_pages as u64)
    } else {
        let total = total_pages as u64;
        let dma32_pages = total.saturating_mul(dma32) / (dma32 + normal);
        (dma32_pages, total - dma32_pages)
    };
    init_watermarks_zoned(dma32_pages as usize, normal_pages as usize);
}

/// Install per-zone watermarks from explicit per-zone totals.
/// [`init_watermarks`] is the boot entry point; this is the direct
/// form for callers that already know the split.
pub fn init_watermarks_zoned(dma32_pages: usize, normal_pages: usize) {
    WMARK_MIN_OVERRIDDEN.store(false, Ordering::Relaxed);
    install_zone_watermarks(Zone::Dma32, dma32_pages as u64);
    install_zone_watermarks(Zone::Normal, normal_pages as u64);
    // The lowmem reserve is sized from the Normal total; install the
    // auto size here so one boot call arms both the watermarks and the
    // reserve. The `lowmem_reserve=` cmdline override replaces it after.
    init_lowmem_reserve(normal_pages);
}

/// Install one zone's band from its total: `min` per [`zone_min_for`],
/// then low/high per [`derive_band`] at the current scale factor.
fn install_zone_watermarks(zone: Zone, total_pages: u64) {
    WMARK_TOTAL_PAGES[zone.index()].store(total_pages, Ordering::Relaxed);
    WMARK_MIN[zone.index()].store(zone_min_for(total_pages), Ordering::Relaxed);
    recompute_low_high_zone(zone);
}

/// Runtime override of the `min` free-page reserve — the analogue of
/// Linux's `vm.min_free_kbytes` sysctl. The total is distributed
/// across zones in proportion to their totals (remainder to Normal),
/// mirroring Linux's `setup_per_zone_wmarks`; `low`/`high` are
/// re-derived per zone (see [`derive_band`]), so tuning this one knob
/// shifts the whole reclaim band. Each zone's share is clamped to the
/// same [floor, ceil] band as the boot auto-sizing, except a zone with
/// no managed pages, which keeps `min` 0. The distributed sum can
/// exceed the requested total when a tiny zone's share rounds up to the
/// floor; realistic guests round-trip exactly. Intended to back a future
/// `/proc/sys/vm/min_free_kbytes` write.
pub fn set_min_free_pages(min_pages: u64) {
    WMARK_MIN_OVERRIDE_PAGES.store(min_pages, Ordering::Relaxed);
    WMARK_MIN_OVERRIDDEN.store(true, Ordering::Relaxed);
    let total = min_pages.clamp(
        WMARK_MIN_FLOOR_PAGES,
        WMARK_MIN_CEIL_PAGES * NUM_ZONES as u64,
    );
    let dma32_total = WMARK_TOTAL_PAGES[Zone::Dma32.index()].load(Ordering::Relaxed);
    let normal_total = WMARK_TOTAL_PAGES[Zone::Normal.index()].load(Ordering::Relaxed);
    let grand = dma32_total + normal_total;
    let dma32_share = if grand == 0 {
        0
    } else {
        total.saturating_mul(dma32_total) / grand
    };
    set_min_free_pages_zone(Zone::Dma32, dma32_share, dma32_total);
    set_min_free_pages_zone(Zone::Normal, total - dma32_share, normal_total);
}

/// Install one zone's share of a [`set_min_free_pages`] total.
fn set_min_free_pages_zone(zone: Zone, share: u64, zone_total: u64) {
    let min = if zone_total == 0 {
        0
    } else {
        share.clamp(WMARK_MIN_FLOOR_PAGES, WMARK_MIN_CEIL_PAGES)
    };
    WMARK_MIN[zone.index()].store(min, Ordering::Relaxed);
    recompute_low_high_zone(zone);
}

/// Runtime override of the watermark scale factor — the analogue of Linux's
/// `vm.watermark_scale_factor`. Clamped to [1, 3000]; re-derives low/high from
/// the live `min` + total RAM. Intended to back a future
/// `/proc/sys/vm/watermark_scale_factor` write.
pub fn set_watermark_scale_factor(factor: u64) {
    WMARK_SCALE_FACTOR.store(
        factor.clamp(WMARK_SCALE_MIN, WMARK_SCALE_MAX),
        Ordering::Relaxed,
    );
    recompute_low_high();
}

/// The current watermark scale factor.
pub fn watermark_scale_factor() -> u64 {
    WMARK_SCALE_FACTOR.load(Ordering::Relaxed)
}

/// Re-derive and install `low`/`high` for every zone from the live
/// `min`, total pages, and scale factor. Called whenever any input changes.
fn recompute_low_high() {
    recompute_low_high_zone(Zone::Dma32);
    recompute_low_high_zone(Zone::Normal);
}

/// Re-derive and install `low`/`high` for one zone.
fn recompute_low_high_zone(zone: Zone) {
    let (_, low, high) = derive_band(
        WMARK_MIN[zone.index()].load(Ordering::Relaxed),
        WMARK_TOTAL_PAGES[zone.index()].load(Ordering::Relaxed),
        WMARK_SCALE_FACTOR.load(Ordering::Relaxed),
    );
    WMARK_LOW[zone.index()].store(low, Ordering::Relaxed);
    WMARK_HIGH[zone.index()].store(high, Ordering::Relaxed);
}

/// Pure watermark-band math (no global state), mirroring Linux's
/// `__setup_per_zone_wmarks`: `gap = max(min/4, total·scale/10000)`,
/// `low = min + gap`, `high = min + 2·gap`. The `min/4` floor keeps a usable
/// band on small RAM; the `total·scale` term dominates on large RAM. Split out
/// so it can be unit-tested without perturbing the live watermarks.
fn derive_band(min: u64, total_pages: u64, scale: u64) -> (u64, u64, u64) {
    let gap = (min / 4).max(total_pages.saturating_mul(scale) / 10_000);
    (
        min,
        min.saturating_add(gap),
        min.saturating_add(gap.saturating_mul(2)),
    )
}

/// Full band from total RAM at the default scale factor. Pure; used by the
/// watermark unit tests. [`init_watermarks`] applies the same math per zone.
fn compute_watermarks(total_pages: usize) -> (u64, u64, u64) {
    let total = total_pages as u64;
    let min = total
        .isqrt()
        .saturating_mul(4)
        .clamp(WMARK_MIN_FLOOR_PAGES, WMARK_MIN_CEIL_PAGES);
    derive_band(min, total, WMARK_SCALE_DEFAULT)
}

/// The `min` (emergency) free-page watermark for `zone`, or 0 if unconfigured.
pub fn watermark_min_zone(zone: Zone) -> u64 {
    WMARK_MIN[zone.index()].load(Ordering::Relaxed)
}
/// The `low` (start-reclaim) free-page watermark for `zone`, or 0 if unconfigured.
pub fn watermark_low_zone(zone: Zone) -> u64 {
    WMARK_LOW[zone.index()].load(Ordering::Relaxed)
}
/// The `high` (stop-reclaim) free-page watermark for `zone`, or 0 if unconfigured.
pub fn watermark_high_zone(zone: Zone) -> u64 {
    WMARK_HIGH[zone.index()].load(Ordering::Relaxed)
}

/// Test-only hook: install a raw `min` mark for `zone` and return the displaced
/// one, which the caller must put back. `low` and `high` stay.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_swap_watermark_min(zone: Zone, pages: u64) -> u64 {
    WMARK_MIN[zone.index()].swap(pages, Ordering::Relaxed)
}

/// Test-only hook: install a raw `high` mark for `zone` and return the
/// displaced one, which the caller must put back. `min` and `low` stay.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_swap_watermark_high(zone: Zone, pages: u64) -> u64 {
    WMARK_HIGH[zone.index()].swap(pages, Ordering::Relaxed)
}

/// The `min` (emergency) free-page watermark summed over zones — the
/// `min_free_kbytes` view (Linux sums per-zone mins the same way).
/// 0 when unconfigured.
pub fn watermark_min() -> u64 {
    watermark_min_zone(Zone::Dma32) + watermark_min_zone(Zone::Normal)
}
/// The `low` (start-reclaim) free-page watermark summed over zones, or 0 if unconfigured.
pub fn watermark_low() -> u64 {
    watermark_low_zone(Zone::Dma32) + watermark_low_zone(Zone::Normal)
}
/// The `high` (stop-reclaim) free-page watermark summed over zones, or 0 if unconfigured.
pub fn watermark_high() -> u64 {
    watermark_high_zone(Zone::Dma32) + watermark_high_zone(Zone::Normal)
}

/// A NUMA node's proportional share of a global watermark, sized by its
/// fraction of managed RAM. Pure (no globals) so it is unit-testable; mirrors
/// Linux distributing per-zone watermarks by zone size. `0` when the global
/// watermark or the grand total is `0`.
fn node_watermark_share(global: u64, node_total: u64, grand_total: u64) -> u64 {
    if global == 0 || grand_total == 0 {
        return 0;
    }
    global.saturating_mul(node_total) / grand_total
}

/// Node `node`'s share of a live per-zone watermark, from the frame
/// allocator's per-node-per-zone totals.
fn node_share_of_zone(global: u64, node: usize, zone: Zone) -> u64 {
    node_watermark_share(
        global,
        crate::frame::node_zone_total(node, zone) as u64,
        crate::frame::zone_total(zone) as u64,
    )
}

/// NUMA `node`'s share of `zone`'s `min` watermark (`0` when unset).
pub fn watermark_min_node_zone(node: usize, zone: Zone) -> u64 {
    node_share_of_zone(watermark_min_zone(zone), node, zone)
}

/// NUMA `node`'s share of `zone`'s `low` watermark (`0` when unset).
pub fn watermark_low_node_zone(node: usize, zone: Zone) -> u64 {
    node_share_of_zone(watermark_low_zone(zone), node, zone)
}

/// NUMA `node`'s share of `zone`'s `high` watermark (`0` when unset).
pub fn watermark_high_node_zone(node: usize, zone: Zone) -> u64 {
    node_share_of_zone(watermark_high_zone(zone), node, zone)
}

/// NUMA `node`'s share of the `min` watermark, summed over zones (`0` when unset).
pub fn watermark_min_node(node: usize) -> u64 {
    watermark_min_node_zone(node, Zone::Dma32) + watermark_min_node_zone(node, Zone::Normal)
}

/// NUMA `node`'s share of the `low` watermark, summed over zones (`0` when unset).
pub fn watermark_low_node(node: usize) -> u64 {
    watermark_low_node_zone(node, Zone::Dma32) + watermark_low_node_zone(node, Zone::Normal)
}

/// NUMA `node`'s share of the `high` watermark, summed over zones (`0` when unset).
pub fn watermark_high_node(node: usize) -> u64 {
    watermark_high_node_zone(node, Zone::Dma32) + watermark_high_node_zone(node, Zone::Normal)
}

/// True when NUMA `node`'s free pages in ANY zone have fallen below
/// that zone's share of its `low` watermark — the per-zone signal that
/// its `kswapd<node>` should reclaim. `false` when watermarks are unset.
pub fn under_low_watermark_node(node: usize) -> bool {
    under_low_watermark_node_zone(node, Zone::Dma32)
        || under_low_watermark_node_zone(node, Zone::Normal)
}

/// True when NUMA `node`'s free pages in `zone` have fallen below that
/// zone's share of its `low` watermark. `false` when watermarks are unset.
pub fn under_low_watermark_node_zone(node: usize, zone: Zone) -> bool {
    let low = watermark_low_node_zone(node, zone);
    low != 0 && (crate::frame::node_zone_free(node, zone) as u64) < low
}

/// Test-only hook: drive NUMA `node` under its `low` watermark by
/// installing a raw `low` band just above the node's free pages in
/// every zone it has RAM in, returning the displaced band for
/// [`__test_restore_watermark_lows`]. The public sizing knobs cannot
/// express this state: `init_watermarks`/`set_min_free_pages` clamp
/// `min` to the floor/ceiling band, so on a machine with more free
/// pages than the ceiling their `low` can never exceed free — a test
/// that "drives the node under low" through them asserts a pressure
/// state that does not exist. Only `low` moves; `min`, `high`, the
/// recorded totals, and the scale factor keep their live values, so
/// restoring the returned band restores the exact prior state.
#[doc(hidden)]
pub fn __test_drive_node_under_low_watermark(node: usize) -> [u64; NUM_ZONES] {
    let mut saved = [0u64; NUM_ZONES];
    for zone in [Zone::Dma32, Zone::Normal] {
        saved[zone.index()] = WMARK_LOW[zone.index()].load(Ordering::Relaxed);
        let node_total = crate::frame::node_zone_total(node, zone) as u64;
        let zone_total = crate::frame::zone_total(zone) as u64;
        if node_total == 0 || zone_total == 0 {
            continue;
        }
        // The node's share of `low` is `low * node_total / zone_total`;
        // size `low` so that share lands one page above the node's
        // free pages in this zone, and no higher.
        let node_free = crate::frame::node_zone_free(node, zone) as u64;
        let low = (node_free + 1).saturating_mul(zone_total) / node_total + 1;
        WMARK_LOW[zone.index()].store(low, Ordering::Relaxed);
    }
    saved
}

/// Test-only hook: restore the raw `low` band displaced by
/// [`__test_drive_node_under_low_watermark`].
#[doc(hidden)]
pub fn __test_restore_watermark_lows(saved: [u64; NUM_ZONES]) {
    for zone in [Zone::Dma32, Zone::Normal] {
        WMARK_LOW[zone.index()].store(saved[zone.index()], Ordering::Relaxed);
    }
}

/// Pages NUMA `node`'s kswapd should reclaim to lift every zone back
/// to its share of the `high` watermark (`0` once all zones are
/// at/above their shares).
pub fn reclaim_goal_node(node: usize) -> usize {
    reclaim_goal_node_zone(node, Zone::Dma32) + reclaim_goal_node_zone(node, Zone::Normal)
}

/// Pages NUMA `node`'s kswapd should reclaim to lift `zone` back to
/// its share of the `high` watermark (`0` once it is at/above that share).
pub fn reclaim_goal_node_zone(node: usize, zone: Zone) -> usize {
    watermark_high_node_zone(node, zone)
        .saturating_sub(crate::frame::node_zone_free(node, zone) as u64) as usize
}

// ── Lowmem reserve (Linux `lowmem_reserve` analogue) ─────────────
//
// An allocation that could be served from Normal must not drain the low
// zone's headroom: Dma32 refuses it once the zone's free pages would fall
// to or below `min + reserve` (Linux `mm/page_alloc.c:3653,3715`,
// `__zone_watermark_ok` with `lowmem_reserve`; `setup_per_zone_lowmem_reserve`,
// `:6492`). In its own zone an allocation has no such reserve to keep, as in
// Linux, where `lowmem_reserve[Normal]` of the Normal zone is 0: user memory
// stops there at `min`, and memory the kernel cannot do without goes below.
//
// Sizing (Phase 1 decision, design §6 item 1):
// `reserve = max(64 MiB, Normal_pages / 256)`: a share of the memory above
// Dma32, whose requests it holds back — the 1/256 ratio is
// Linux's `sysctl_lowmem_reserve_ratio` default (`mm/page_alloc.c:232`);
// the 64 MiB floor is the design's own example for "enough for a wifi
// card's rings + a QMI session". Sized for the ACTIVE device set
// (rings + QMI-class sessions for the bound hardware), NOT for every
// compiled-in module: modules allocate DMA/low memory lazily, only
// when probed/bound/loaded (Phase 1 record — the lazy-allocation
// census found 0 eager consumers), so the reserve never has to cover
// unused compiled-in modules.
//
// Tunable via the `lowmem_reserve=<MiB>` boot cmdline (`0` or absent =
// auto).

/// Boot cmdline key for the lowmem-reserve override, in MiB
/// (`lowmem_reserve=<MiB>`; `0` = auto-sized).
pub const LOWMEM_RESERVE_CMDLINE_KEY: &str = "lowmem_reserve";
/// Floor on the lowmem reserve: 64 MiB in pages (4 KiB pages).
pub const LOWMEM_RESERVE_FLOOR_PAGES: u64 = 16_384;
/// `lowmem_reserve` ratio: reserve is at least `Normal_pages / 256`
/// (Linux's `sysctl_lowmem_reserve_ratio` default).
pub const LOWMEM_RESERVE_RATIO: u64 = 256;
/// Parse clamp on `lowmem_reserve=<MiB>`: 1 TiB of reserve is already
/// absurd; the clamp only stops a typo overflowing the page count.
const LOWMEM_RESERVE_MAX_MIB: u64 = 1_048_576;

/// The lowmem reserve in pages. 0 until [`init_watermarks`] installs
/// the auto size (or the cmdline override applies); the gates treat an
/// unset reserve exactly like the unset watermarks — inert.
static LOWMEM_RESERVE_PAGES: AtomicU64 = AtomicU64::new(0);
/// Whether the reserve came from `lowmem_reserve=` (kept across a
/// hotplug recompute) rather than auto-sizing.
static LOWMEM_RESERVE_OVERRIDDEN: AtomicBool = AtomicBool::new(false);

/// The current lowmem reserve in pages (0 when unconfigured).
pub fn lowmem_reserve_pages() -> u64 {
    LOWMEM_RESERVE_PAGES.load(Ordering::Relaxed)
}

/// Install the auto-sized reserve from the memory above Dma32, whose requests it
/// holds back (Linux `setup_per_zone_lowmem_reserve`):
/// `max(64 MiB, Normal_pages / 256)`. Called by [`init_watermarks`];
/// the cmdline override ([`set_lowmem_reserve_mib`]) replaces it after.
pub fn init_lowmem_reserve(normal_pages: usize) {
    LOWMEM_RESERVE_PAGES.store(
        LOWMEM_RESERVE_FLOOR_PAGES.max(normal_pages as u64 / LOWMEM_RESERVE_RATIO),
        Ordering::Relaxed,
    );
}

/// Boot-cmdline override for the lowmem reserve, in MiB. `0` re-derives
/// the auto size from the live Normal total; any other value installs
/// exactly that many MiB (clamped to [`LOWMEM_RESERVE_MAX_MIB`]).
pub fn set_lowmem_reserve_mib(mib: u64) {
    if mib == 0 {
        LOWMEM_RESERVE_OVERRIDDEN.store(false, Ordering::Relaxed);
        init_lowmem_reserve(crate::frame::zone_total(Zone::Normal));
        return;
    }
    LOWMEM_RESERVE_OVERRIDDEN.store(true, Ordering::Relaxed);
    LOWMEM_RESERVE_PAGES.store(
        mib.min(LOWMEM_RESERVE_MAX_MIB)
            .saturating_mul(1024 * 1024 / crate::PAGE_SIZE),
        Ordering::Relaxed,
    );
}

/// Pages still takeable from `zone` before its free pages would breach
/// `min(zone) + reserve` — the headroom the reserve gates on.
/// `usize::MAX` when the zone's `min` watermark is unset (gates inert
/// until [`init_watermarks`] runs), so pre-boot allocations never trip.
pub fn reserve_headroom(zone: Zone) -> usize {
    let min = watermark_min_zone(zone);
    if min == 0 {
        return usize::MAX;
    }
    (crate::frame::zone_free(zone) as u64).saturating_sub(min + lowmem_reserve_pages()) as usize
}

/// `true` when `zone` cannot give `2^order` pages without falling below its
/// `min` watermark: `__zone_watermark_ok(z, order, min_wmark_pages(z), ..)` for
/// an allocation without a claim on the reserves. `false` while watermarks are
/// unset.
pub fn zone_alloc_breaches_min(zone: Zone, order: u8) -> bool {
    let min = watermark_min_zone(zone);
    min != 0 && (crate::frame::zone_free(zone) as u64) < min + (1u64 << order)
}

/// `true` when a masked allocation that could be served from Normal
/// must not take Dma32 frames: granting `2^order` pages from Dma32
/// would leave its free pages at or below `min(Dma32) + reserve`.
/// A true 32-bit request (no Normal leg) is never blocked by this: the
/// reserve is the DMA32 consumers' to use. `false` while watermarks are unset.
/// There is no guard for a tiny zone: when `min + reserve` covers all of Dma32 the
/// wide-mask request still has its Normal leg to take, so blocking the
/// Dma32 leg costs it nothing — while letting it through would spend
/// the very frames the reserve exists to keep for DMA32 consumers
/// (the config-shard shape, where Dma32 is mostly free and an inflated
/// reserve therefore covers the zone). True 32-bit requests are
/// unaffected either way: they never consult this gate.
pub fn dma32_leg_blocked_by_reserve(order: u8) -> bool {
    let min = watermark_min_zone(Zone::Dma32);
    if min == 0 {
        return false;
    }
    reserve_headroom(Zone::Dma32) <= (1usize << order)
}

/// Test-only: install an explicit reserve in pages, bypassing the MiB
/// cmdline form. Kernel tests drive the reserve to the floor to prove
/// the gates trip; callers must restore the saved value — the runner
/// executes tests sequentially, so a leaked test reserve would gate
/// every later test's Normal allocations.
#[doc(hidden)]
pub fn __set_lowmem_reserve_pages_for_test(pages: u64) {
    LOWMEM_RESERVE_PAGES.store(pages, Ordering::Relaxed);
}

// ── Swappiness (vm.swappiness analogue) ────────────────────────────
//
// The single knob that balances kswapd's reclaim pressure between the file
// cache and anonymous (swap-backed) memory. On a scale of 0..=200, higher
// values push more of the reclaim target onto anonymous pages (swap out
// aggressively), lower values favour dropping clean file cache first.
// kswapd reads this to split its per-pass target: `anon_share = target *
// swappiness / 200`, `file_share = target - anon_share`. Linux defaults to
// 60 and (since it raised the ceiling for the cost model) clamps to
// [0, 200]. `memory` can't depend on `filesystem`, so the sysctl handler
// for `/proc/sys/vm/swappiness` drives this knob just like `min_free_kbytes`
// drives `set_min_free_pages`.

/// Upper clamp on swappiness — Linux's `vm.swappiness` ceiling.
const SWAPPINESS_MAX: u64 = 200;
/// A swappiness for one pass alone (`swappiness=max`): nothing but anonymous memory
/// goes, however little of it there is.
pub const SWAPPINESS_ANON_ONLY: u64 = SWAPPINESS_MAX + 1;
/// Default swappiness, matching Linux's `vm.swappiness` default.
const SWAPPINESS_DEFAULT: u64 = 60;
static SWAPPINESS: AtomicU64 = AtomicU64::new(SWAPPINESS_DEFAULT);

/// Runtime override of the reclaim swappiness — the analogue of Linux's
/// `vm.swappiness` sysctl. Clamped to [0, 200]. kswapd reads this via
/// [`swappiness`] to split its reclaim target between file cache and
/// anonymous memory. Intended to back `/proc/sys/vm/swappiness`.
pub fn set_swappiness(value: u64) {
    SWAPPINESS.store(value.min(SWAPPINESS_MAX), Ordering::Relaxed);
}

/// The current swappiness (0..=200; default 60). kswapd uses this to weight
/// anonymous vs. file-cache reclaim per pass.
pub fn swappiness() -> u64 {
    SWAPPINESS.load(Ordering::Relaxed)
}

/// Pure balance math (no global state): split a reclaim `target` into
/// `(anon_share, file_share)` for the given `swappiness`. `anon_share =
/// target * swappiness / 200`, `file_share = target - anon_share`, so the
/// two always sum to `target` and a swappiness of 0 asks for no anon reclaim
/// up front (kswapd's SPILL fallback still swaps anon if the file cache is
/// exhausted). Split out so it can be unit-tested without touching kswapd.
pub fn split_reclaim_target(target: usize, swappiness: u64) -> (usize, usize) {
    let sw = swappiness.min(SWAPPINESS_MAX) as usize;
    let anon_share = target.saturating_mul(sw) / (SWAPPINESS_MAX as usize);
    let file_share = target - anon_share;
    (anon_share, file_share)
}

// ── Parallel kswapd workers per node (slice D, #3822) ─────────────
//
// Daniel's direction (2026-12-14): multiple kswapd workers per NUMA
// node, count configurable, work partitioned by hashing address
// ranges across workers so scans are disjoint by construction.
// Linux runs one kswapd per pgdat and gets reclaim parallelism from
// direct reclaim in allocating tasks. So does NARF for the memory of
// programs (`crate::direct_reclaim`). The allocator itself, whose
// caller may hold any lock, has the heap give back empty frames at
// most and publishes a request, so for the kernel's own memory the
// parallelism lives in kswapd. That is deliberately beyond the Linux
// shape.
//
// Partitioning: an address maps to one of KSWAPD_HASH_BUCKETS buckets
// via Fibonacci hashing of its page frame number; buckets are dealt
// to workers in contiguous ranges. More buckets than workers (256
// vs ≤16) keeps ranges balanced to ±1 bucket and makes a live
// resize a bucket-range remap, not a rehash: addresses never change
// bucket, only bucket→worker ownership changes, and ownership is
// snapshotted per goal generation (below) so in-flight work always
// finishes under the assignment it started with. The next
// generation is published only after the previous one drains
// (leader barrier in frame), so two assignments never scan at once.

/// Hard cap on kswapd workers per node. Bounds parked task stacks
/// and bucket-range granularity; explicit configuration clamps here.
pub const KSWAPD_THREADS_MAX: usize = 16;
/// Default cap when the count is automatic: min(node CPUs, this).
/// Explicit configuration may go up to [`KSWAPD_THREADS_MAX`].
pub const KSWAPD_THREADS_DEFAULT_CAP: usize = 8;
/// Hash buckets dealt across a node's workers. A power of two well
/// above the worker cap: balance ±1 bucket, resize = range remap.
pub const KSWAPD_HASH_BUCKETS: usize = 256;

/// Build-time default from the TOML `[mm] kswapd_threads_per_node`
/// config (cargo-narf exports it as this env var; see
/// build/cargo-narf configs) or a direct build env override.
/// `0`/absent/unparseable = automatic (node CPUs, capped).
const KSWAPD_THREADS_BUILD: usize = parse_usize_const(option_env!("NARF_KSWAPD_THREADS_PER_NODE"));

const fn parse_usize_const(raw: Option<&str>) -> usize {
    let Some(raw) = raw else { return 0 };
    let bytes = raw.as_bytes();
    let mut value = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return 0;
        }
        value = value.saturating_mul(10).saturating_add((b - b'0') as usize);
        i += 1;
    }
    value
}

/// Configured workers per node: 0 = automatic. Boot cmdline
/// `kswapd_threads=<n>` overrides the build default at spawn;
/// `vm.kswapd_threads_per_node` overrides both at runtime.
static KSWAPD_THREADS: AtomicUsize = AtomicUsize::new(KSWAPD_THREADS_BUILD);
/// Bumped on every runtime resize; workers re-read the effective
/// count at each goal generation, so a resize takes effect on the
/// next pass without disturbing in-flight claims.
static KSWAPD_THREADS_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Resize hook installed by frame: spawn any newly-needed workers
/// and wake the node's pool. Called after the knob changes.
static KSWAPD_RESIZE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Parse a kswapd thread-count knob value (cmdline/sysctl/TOML
/// share this): decimal, `0` = automatic. `None` on garbage.
pub fn parse_kswapd_threads(raw: &str) -> Option<usize> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<usize>().ok()
}

/// Clamp an explicit count to [1, KSWAPD_THREADS_MAX]; 0 stays 0
/// (automatic). Clamping is disclosed: sysctl reads back the
/// clamped value.
pub fn clamp_kswapd_threads(value: usize) -> usize {
    if value == 0 {
        0
    } else {
        value.clamp(1, KSWAPD_THREADS_MAX)
    }
}

/// Effective workers for a node with `node_cpus` online CPUs:
/// explicit config clamped, else min(node CPUs, default cap),
/// at least 1.
pub fn kswapd_threads_effective(node_cpus: usize) -> usize {
    let configured = KSWAPD_THREADS.load(Ordering::Relaxed);
    if configured != 0 {
        return clamp_kswapd_threads(configured);
    }
    node_cpus.clamp(1, KSWAPD_THREADS_DEFAULT_CAP)
}

/// The raw configured value (0 = automatic), for sysctl readback.
pub fn kswapd_threads_configured() -> usize {
    KSWAPD_THREADS.load(Ordering::Relaxed)
}

/// Runtime resize (`vm.kswapd_threads_per_node`): store the clamped
/// value, bump the epoch, and run frame's hook to spawn/wake
/// workers. Shrinking never kills a worker: excess workers finish
/// their claimed chunk, then park and stop claiming until a later
/// resize or generation includes them again.
pub fn set_kswapd_threads_per_node(value: usize) {
    KSWAPD_THREADS.store(clamp_kswapd_threads(value), Ordering::Release);
    KSWAPD_THREADS_EPOCH.fetch_add(1, Ordering::AcqRel);
    let hook = KSWAPD_RESIZE_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: stored by set_kswapd_resize_hook from a live fn().
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
}

/// Install frame's spawn/wake hook for runtime resizes.
pub fn set_kswapd_resize_hook(hook: fn()) {
    KSWAPD_RESIZE_HOOK.store(hook as usize, Ordering::Release);
}

/// Current resize epoch (diagnostics/fixtures).
pub fn kswapd_threads_epoch() -> u64 {
    KSWAPD_THREADS_EPOCH.load(Ordering::Acquire)
}

/// Hash bucket for an address: Fibonacci (multiplicative) hashing
/// of the page frame number, top bits taken. Multiplicative mixing
/// breaks stride aliasing — contiguous or power-of-two-strided
/// ranges (the common anon/file layout) spread across buckets
/// instead of piling onto one worker the way `pfn % workers` would.
pub fn kswapd_hash_bucket(addr: u64) -> usize {
    let pfn = addr >> 12;
    let mixed = pfn.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed >> (64 - KSWAPD_HASH_BUCKETS.trailing_zeros())) as usize
}

/// Worker owning `bucket` when `workers` workers split the bucket
/// space into contiguous ranges (balanced to ±1 bucket).
pub fn kswapd_bucket_owner(bucket: usize, workers: usize) -> usize {
    let workers = workers.clamp(1, KSWAPD_THREADS_MAX);
    (bucket.min(KSWAPD_HASH_BUCKETS - 1) * workers) / KSWAPD_HASH_BUCKETS
}

/// True when `worker` (of `workers`) owns `addr`'s bucket — the
/// disjointness predicate every partitioned scan filters by.
pub fn kswapd_worker_owns_addr(addr: u64, worker: usize, workers: usize) -> bool {
    kswapd_bucket_owner(kswapd_hash_bucket(addr), workers) == worker
}

/// Exact partition of `total` across workers: shares differ by at
/// most 1 and always sum to `total` (goal accounting stays exact
/// even before dynamic claiming).
pub fn kswapd_partition_target(total: usize, worker: usize, workers: usize) -> usize {
    let workers = workers.clamp(1, KSWAPD_THREADS_MAX);
    if worker >= workers {
        return 0;
    }
    total / workers + usize::from(worker < total % workers)
}

// Per-node goal accounting for one reclaim generation. The leader
// (worker 0) publishes the pass goal; every worker dynamically
// claims chunks so a fast worker takes more and a slow/parked one
// never strands its static share. Claims are exact: the sum of
// granted chunks never exceeds the published goal, and the leader
// barrier (remaining == 0 && active == 0) is the only point where
// OOM/ticket completion may run.
struct NodeGoal {
    remaining: AtomicUsize,
    active: AtomicUsize,
    freed: AtomicUsize,
    workers: AtomicUsize,
    generation: AtomicU64,
}
impl NodeGoal {
    const NEW: Self = Self {
        remaining: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        freed: AtomicUsize::new(0),
        workers: AtomicUsize::new(1),
        generation: AtomicU64::new(0),
    };
}
static KSWAPD_GOALS: [NodeGoal; crate::frame::MAX_NUMA_NODES] =
    [const { NodeGoal::NEW }; crate::frame::MAX_NUMA_NODES];

/// Publish a new goal generation for `node`; returns its
/// generation id. Caller (leader) must have drained the previous
/// generation first.
pub fn kswapd_publish_goal(node: usize, goal_pages: usize, workers: usize) -> u64 {
    let Some(g) = KSWAPD_GOALS.get(node) else {
        return 0;
    };
    g.workers
        .store(workers.clamp(1, KSWAPD_THREADS_MAX), Ordering::Release);
    g.freed.store(0, Ordering::Release);
    g.active.store(0, Ordering::Release);
    g.remaining.store(goal_pages, Ordering::Release);
    g.generation.fetch_add(1, Ordering::AcqRel) + 1
}

/// Worker-count snapshot of the current generation — helpers
/// partition by this, not the live knob, so a mid-generation
/// resize cannot make two assignments scan at once.
pub fn kswapd_goal_workers(node: usize) -> usize {
    KSWAPD_GOALS
        .get(node)
        .map_or(1, |g| g.workers.load(Ordering::Acquire))
}

/// Claim up to `want` pages of `node`'s current goal. Granted
/// chunks across all workers sum to at most the published goal.
pub fn kswapd_claim_goal(node: usize, want: usize) -> usize {
    let Some(g) = KSWAPD_GOALS.get(node) else {
        return 0;
    };
    let mut remaining = g.remaining.load(Ordering::Acquire);
    loop {
        if remaining == 0 || want == 0 {
            return 0;
        }
        let grant = want.min(remaining);
        match g.remaining.compare_exchange_weak(
            remaining,
            remaining - grant,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                g.active.fetch_add(1, Ordering::AcqRel);
                return grant;
            }
            Err(actual) => remaining = actual,
        }
    }
}

/// Finish a claimed chunk, reporting pages actually freed.
/// Callers must finish only chunks `kswapd_claim_goal` granted
/// (a zero grant claimed nothing); the active count saturates
/// at zero so a stray finish can never wrap it and wedge the
/// drained barrier shut for the rest of the generation.
pub fn kswapd_finish_claim(node: usize, freed: usize) {
    if let Some(g) = KSWAPD_GOALS.get(node) {
        g.freed.fetch_add(freed, Ordering::AcqRel);
        let _ = g
            .active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                Some(active.saturating_sub(1))
            });
    }
}

/// True when the current generation is fully claimed and every
/// claim has finished — the leader barrier.
pub fn kswapd_goal_drained(node: usize) -> bool {
    KSWAPD_GOALS.get(node).is_some_and(|g| {
        g.remaining.load(Ordering::Acquire) == 0 && g.active.load(Ordering::Acquire) == 0
    })
}

/// Pages freed by all workers in the current generation.
pub fn kswapd_goal_freed(node: usize) -> usize {
    KSWAPD_GOALS
        .get(node)
        .map_or(0, |g| g.freed.load(Ordering::Acquire))
}

/// `true` when free memory in ANY zone has fallen below that zone's
/// `low` watermark — the signal that reclaim should run. `false` when
/// watermarks are unset.
pub fn under_low_watermark() -> bool {
    under_low_watermark_zone(Zone::Dma32) || under_low_watermark_zone(Zone::Normal)
}

/// `true` when free memory in `zone` has fallen below its `low` watermark.
/// `false` when watermarks are unset.
pub fn under_low_watermark_zone(zone: Zone) -> bool {
    let low = watermark_low_zone(zone);
    low != 0 && (crate::frame::zone_free(zone) as u64) < low
}

/// `true` when free memory in ANY zone is below its `min` (emergency)
/// watermark — the point at which an allocation path should reclaim
/// before failing.
pub fn under_min_watermark() -> bool {
    under_min_watermark_zone(Zone::Dma32) || under_min_watermark_zone(Zone::Normal)
}

/// `true` when free memory in `zone` is below its `min` watermark.
/// `false` when watermarks are unset.
pub fn under_min_watermark_zone(zone: Zone) -> bool {
    let min = watermark_min_zone(zone);
    min != 0 && (crate::frame::zone_free(zone) as u64) < min
}

/// `true` when a userspace-backing allocation is refused right now, to keep the
/// `min` watermark reserve for the kernel. Returns `false` (never blocks) when
/// watermarks are unset. The OOM killer asks this before it kills.
pub fn user_alloc_would_breach_reserve() -> bool {
    zone_is_short(crate::frame::default_zone())
}

/// Whether an allocation of user memory that is limited to `constraint` is refused
/// right now: by [`user_alloc_would_breach_reserve`], or because none of its nodes
/// has a page for it.
pub fn user_memory_is_short(constraint: Constraint) -> bool {
    match constraint.nodes() {
        None => user_alloc_would_breach_reserve(),
        Some(nodes) => crate::frame::nodes_are_short(nodes),
    }
}

/// `true` when a page of user memory asked from `zone` is refused, to keep the
/// `min` watermark reserve for the kernel: `zone` has no page above its `min`,
/// and Dma32 cannot help out.
pub(crate) fn zone_is_short(zone: Zone) -> bool {
    zone_alloc_breaches_min(zone, 0) && !(zone == Zone::Normal && dma32_can_stand_in(0))
}

/// Whether `2^order` pages of an ordinary allocation, which come from `Normal`,
/// may be taken from Dma32: more is free there than its `min` and the lowmem
/// reserve (`__zone_watermark_ok` with `lowmem_reserve`, for the next zone of
/// the zonelist).
pub(crate) fn dma32_can_stand_in(order: u8) -> bool {
    crate::frame::default_zone() == Zone::Normal
        && watermark_min_zone(Zone::Dma32) != 0
        && !dma32_leg_blocked_by_reserve(order)
}

// ── kswapd/reaper kthread wake hook ────────────────────────────────
//
// `memory` cannot depend on the scheduler, so the kernel binary installs a
// `fn()` that wakes the parked reclaimer kthread. The allocator calls
// `wake_kswapd()` when it pushes a userspace allocation against the reserve, so
// reclaim/OOM runs under load rather than only when a CPU happens to idle.

static KSWAPD_WAKE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// One atomic request word keeps the target, completion sequence, and OOM
/// authorization at one linearization point. 31 target bits cover 8 TiB of
/// base pages, and the bit above them asks for a cycle without a target; the
/// 30-bit sequence is ample because fewer than 2^29 requests can be outstanding
/// while wrap ordering remains unambiguous. One bit marks OOM authority that remains valid only while a fault waiter owns a consumed
/// ticket, preventing a handled/retired allocation failure from killing a
/// later unrelated process.
const RECLAIM_PAGE_MASK: u64 = (1 << 31) - 1;
const RECLAIM_CYCLE_BIT: u64 = 1 << 31;
const RECLAIM_SEQUENCE_SHIFT: u32 = 32;
const RECLAIM_SEQUENCE_MAX: u64 = 0x3fff_ffff;
const RECLAIM_SEQUENCE_MASK: u64 = RECLAIM_SEQUENCE_MAX << RECLAIM_SEQUENCE_SHIFT;
const RECLAIM_OOM_WAITER_BIT: u64 = 1 << 62;
const RECLAIM_OOM_BIT: u64 = 1 << 63;

/// Requested reclaim work for each NUMA node. Multiple producers coalesce to
/// the largest outstanding page target and OR their OOM authorization; the
/// node's sole kswapd consumes both fields in one swap.
static RECLAIM_REQUESTS: [AtomicU64; crate::frame::MAX_NUMA_NODES] =
    [const { AtomicU64::new(0) }; crate::frame::MAX_NUMA_NODES];

/// Which nodes a refused allocation could have used (Linux `enum oom_constraint`).
/// While they are full it does not help that another node has memory, and an OOM
/// kill for it looks at the tasks that can have memory there.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Constraint {
    /// All nodes with memory.
    None,
    /// The nodes of this mask, by the task's `cpuset.mems`.
    Cpuset(u64),
    /// The nodes of this mask, by an `MPOL_BIND` policy.
    MemoryPolicy(u64),
}

impl Constraint {
    /// The mask of nodes; `None` for all.
    pub const fn nodes(self) -> Option<u64> {
        match self {
            Self::None => None,
            Self::Cpuset(nodes) | Self::MemoryPolicy(nodes) => Some(nodes),
        }
    }
}

/// Exact completion identity for one allocation-pressure request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReclaimTicket {
    pub node: usize,
    pub sequence: u32,
    /// A memory cgroup's limit refused the charge, not the allocator. Its
    /// request ends in room or in an OOM kill there, so the fault is retried
    /// however often others take the room first.
    pub memcg: bool,
    /// The nodes that the allocation is limited to.
    pub constraint: Constraint,
}

/// One atomically consumed background-reclaim request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReclaimRequest {
    /// Largest coalesced base-page target.
    pub target_pages: usize,
    /// Whether at least one coalesced allocation failure authorized OOM policy.
    pub oom_authorized: bool,
    /// OOM authority came only from a user fault and expires if no waiter owns
    /// a ticket consumed by this cycle.
    pub oom_requires_waiter: bool,
    /// Newest request coalesced into this cycle. Completing it also completes
    /// every older ticket consumed by the same atomic take.
    pub ticket: Option<ReclaimTicket>,
}

impl ReclaimRequest {
    const NONE: Self = Self {
        target_pages: 0,
        oom_authorized: false,
        oom_requires_waiter: false,
        ticket: None,
    };
}

fn publish_reclaim_request(
    node: usize,
    pages: usize,
    authorize_oom: bool,
    oom_requires_waiter: bool,
) -> Option<ReclaimTicket> {
    if pages == 0 {
        return None;
    }
    let pages = (pages as u64).min(RECLAIM_PAGE_MASK);
    publish_reclaim_work(node, pages, authorize_oom, oom_requires_waiter)
}

/// Ask for one cycle of the kswapd of `node` that frees nothing by itself: it
/// works off the requests of memory cgroups ([`crate::memcg`]), which must not
/// cost other cgroups any memory.
pub(crate) fn request_cycle_ticket(node: usize) -> Option<ReclaimTicket> {
    publish_reclaim_work(node, RECLAIM_CYCLE_BIT, false, false)
}

/// `work` is a target in pages, or [`RECLAIM_CYCLE_BIT`].
fn publish_reclaim_work(
    node: usize,
    work: u64,
    authorize_oom: bool,
    oom_requires_waiter: bool,
) -> Option<ReclaimTicket> {
    // Reclaim itself (kswapd / OOM reap, `PF_MEMALLOC`) must not request
    // reclaim or OOM: it is already running, and an OOM authorized by its
    // own metadata allocation would kill to satisfy the reclaimer. An
    // atomic allocation likewise never authorizes OOM (`GFP_ATOMIC` has no
    // direct-reclaim/OOM leg); its plain request still wakes kswapd.
    let flags = crate::context::alloc_flags();
    if flags.contains(crate::context::AllocFlags::MEMALLOC) {
        return None;
    }
    // Inferred atomicity (a lock happens to be held) does not strip an
    // explicit authorization: publishing is atomic-safe and the waiter
    // waits outside the lock. IRQ context and an explicit atomic scope do.
    let authorize_oom = authorize_oom
        && !narf_lib::context::in_irq()
        && !crate::context::explicit_alloc_flags().contains(crate::context::AllocFlags::ATOMIC);
    let oom_requires_waiter = oom_requires_waiter && authorize_oom;
    let request = RECLAIM_REQUESTS.get(node)?;
    let oom = if authorize_oom { RECLAIM_OOM_BIT } else { 0 };
    let previous = request
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            let target = (current & RECLAIM_PAGE_MASK).max(work & RECLAIM_PAGE_MASK);
            let cycle = (current | work) & RECLAIM_CYCLE_BIT;
            let sequence = (current & RECLAIM_SEQUENCE_MASK) >> RECLAIM_SEQUENCE_SHIFT;
            let next = if sequence == RECLAIM_SEQUENCE_MAX {
                1
            } else {
                sequence + 1
            };
            let current_oom = current & RECLAIM_OOM_BIT != 0;
            let combined_oom = current_oom || authorize_oom;
            let requires_waiter = (!current_oom || current & RECLAIM_OOM_WAITER_BIT != 0)
                && (!authorize_oom || oom_requires_waiter);
            let waiter_bit = if combined_oom && requires_waiter {
                RECLAIM_OOM_WAITER_BIT
            } else {
                0
            };
            Some(
                oom | (current & RECLAIM_OOM_BIT)
                    | waiter_bit
                    | (next << RECLAIM_SEQUENCE_SHIFT)
                    | cycle
                    | target,
            )
        })
        .ok()?;
    let previous_sequence = (previous & RECLAIM_SEQUENCE_MASK) >> RECLAIM_SEQUENCE_SHIFT;
    let sequence = if previous_sequence == RECLAIM_SEQUENCE_MAX {
        1
    } else {
        previous_sequence + 1
    } as u32;
    wake_kswapd(node);
    Some(ReclaimTicket {
        node,
        sequence,
        memcg: false,
        constraint: Constraint::None,
    })
}

/// Ask the background reclaimer for up to `pages` base pages on `node`.
///
/// Requests are allocation-free, non-blocking, and coalesced by maximum rather
/// than addition so a burst of failures cannot manufacture an unbounded debt.
/// A zero-sized or out-of-range request is ignored.
pub fn request_reclaim(node: usize, pages: usize) {
    let _ = publish_reclaim_request(node, pages, false, false);
}

/// Publish background work for a genuinely failed allocation and authorize OOM
/// policy if its reclaim pass makes no progress. Target and authorization are
/// one atomic update, including when an ordinary request is already pending.
pub fn request_reclaim_with_oom(node: usize, pages: usize) {
    let _ = publish_reclaim_request(node, pages, true, false);
}

/// Publish allocation-pressure work and return its exact completion identity.
/// The ticket lets a page-fault waiter ignore completion of an older kswapd
/// cycle that happened to overlap its failed allocation. An allocation that is
/// limited to some nodes puts its [`Constraint`] into the ticket.
pub(crate) fn request_reclaim_ticket(
    node: usize,
    pages: usize,
    authorize_oom: bool,
) -> Option<ReclaimTicket> {
    publish_reclaim_request(node, pages, authorize_oom, authorize_oom)
}

/// Wait until an allocation of user memory that was refused with `error` is worth
/// another try: for the reclaim cycle it asked for, after `waits` such waits.
/// `false` when it asked for none, when the caller cannot wait, or when it is to
/// give up: after a fatal signal, or at a memory cgroup's limit after
/// `MAX_RECLAIM_RETRIES`. For free memory it waits however long it takes, as an
/// allocation of a single page does in Linux. Before it waits for kswapd the task
/// reclaims itself ([`crate::direct_reclaim`]). Call it with no lock held.
pub fn wait_to_retry(error: crate::FrameAllocError, waits: u32) -> bool {
    wait_for_room(error, waits, true)
}

fn wait_for_room(error: crate::FrameAllocError, waits: u32, may_swap: bool) -> bool {
    let crate::FrameAllocError::ReservePressure(ticket) = error else {
        return false;
    };
    // The hook looks at the rest of what keeps a task from sleeping.
    !crate::context::may_hold_spinlock() && wait_for_cycle(ticket, waits, may_swap)
}

/// How often a system call waited for a page that something else then has to take
/// (a file's write, below its locks), and how often there was one and others took
/// it first.
#[derive(Debug, Default)]
pub struct PageWaits {
    waits: u32,
    tries: u32,
}

impl PageWaits {
    /// `probe`: whether there is a page now. If not, wait for reclaim
    /// ([`wait_to_retry`]). `false`: give up. Call it with no spinlock held.
    ///
    /// The task drops caches itself, but leaves swapping to kswapd: the file can be
    /// what a loop device keeps its data in, and the swap area be on that device.
    pub fn again(&mut self, probe: Result<(), crate::FrameAllocError>) -> bool {
        const MAX_TRIES: u32 = 16;
        match probe {
            Ok(()) => {
                self.tries += 1;
                self.tries <= MAX_TRIES
            }
            Err(error) => {
                self.tries = 0;
                self.waits = self.waits.saturating_add(1);
                wait_for_room(error, self.waits - 1, false)
            }
        }
    }
}

/// `fn(ticket, waits, may_swap) -> again`: reclaim for the allocation that was refused
/// with `ticket`, or wait for its cycle to complete, after `waits` such calls. `false`
/// when the caller cannot wait, or is to give up. `may_swap` is
/// [`crate::direct_reclaim::Caller::may_swap`].
pub type LimitWaitHook = fn(ReclaimTicket, u32, bool) -> bool;

static LIMIT_WAIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the hook that waits at a memory cgroup's limit, and for free memory
/// above the reserve ([`alloc_user_frame_waiting`]).
pub fn set_limit_wait_hook(hook: LimitWaitHook) {
    LIMIT_WAIT_HOOK.store(hook as usize, Ordering::Release);
}

/// Reclaim or wait with the installed hook for `ticket`, after `waits` such
/// waits. Whether to try again.
fn wait_for_cycle(ticket: ReclaimTicket, waits: u32, may_swap: bool) -> bool {
    let hook = LIMIT_WAIT_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return false;
    }
    // SAFETY: only `set_limit_wait_hook` stores, a `LimitWaitHook`.
    let hook: LimitWaitHook = unsafe { core::mem::transmute(hook) };
    hook(ticket, waits, may_swap)
}

/// Bring in a user page for the kernel itself, outside a page fault. While a
/// memory cgroup's limit, the reserve or a full node of the memory policy
/// refuses it, wait for reclaim there and try again, at a cgroup's limit for a
/// number of times only (`MAX_RECLAIM_RETRIES`), as the allocation and the charge
/// do in Linux. Call it with no lock held.
pub(crate) fn retry_at_limit(
    mut attempt: impl FnMut() -> Result<(), crate::AddressSpaceError>,
) -> Result<(), crate::AddressSpaceError> {
    let mut waits = 0;
    loop {
        let result = attempt();
        let ticket = match result {
            Err(crate::AddressSpaceError::ReclaimPressure(ticket)) => ticket,
            _ => return result,
        };
        if !wait_for_cycle(ticket, waits, true) {
            return result;
        }
        waits += 1;
    }
}

/// Get a page with `attempt` for a system call that fills pages before a program
/// can touch them (`shmget`, a mapping of a file read at `mmap`). While what the
/// page needs is full, a node of the memory policy or a memory cgroup, wait for
/// reclaim there and try again as a page fault does, at a cgroup's limit for a
/// number of times only. Call it with no lock held.
pub fn alloc_waiting(
    mut attempt: impl FnMut() -> Result<crate::PhysFrame, crate::FrameAllocError>,
) -> Result<crate::PhysFrame, crate::FrameAllocError> {
    let mut waits = 0;
    loop {
        match attempt() {
            Err(error) if wait_to_retry(error, waits) => waits += 1,
            done => return done,
        }
    }
}

/// [`crate::frame::alloc_user_frame`] for a user page that a system call
/// prepares before a program can touch it, as `execve` does for the new one.
/// When the reserve or a memory cgroup's limit refuses it, wait for reclaim and
/// try again as a page fault does, at a cgroup's limit for a number of times only.
/// Call it with no spinlock held.
pub fn alloc_user_frame_waiting() -> Result<crate::PhysFrame, crate::FrameAllocError> {
    let mut waits = 0;
    loop {
        let result = crate::frame::alloc_user_frame();
        let Err(crate::FrameAllocError::ReservePressure(ticket)) = result else {
            return result;
        };
        if !wait_for_cycle(ticket, waits, true) {
            return result;
        }
        waits += 1;
    }
}

/// Consume the coalesced target and its OOM authorization for `node` in one
/// atomic operation. Only that node's kswapd should call this.
pub fn take_reclaim_request(node: usize) -> ReclaimRequest {
    let packed = RECLAIM_REQUESTS
        .get(node)
        .and_then(|request| {
            request
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    Some(current & RECLAIM_SEQUENCE_MASK)
                })
                .ok()
        })
        .unwrap_or(0);
    let target_pages = (packed & RECLAIM_PAGE_MASK) as usize;
    let sequence = ((packed & RECLAIM_SEQUENCE_MASK) >> RECLAIM_SEQUENCE_SHIFT) as u32;
    ReclaimRequest {
        target_pages,
        oom_authorized: packed & RECLAIM_OOM_BIT != 0,
        oom_requires_waiter: packed & RECLAIM_OOM_WAITER_BIT != 0,
        ticket: (target_pages != 0 || packed & RECLAIM_CYCLE_BIT != 0).then_some(ReclaimTicket {
            node,
            sequence,
            memcg: false,
            constraint: Constraint::None,
        }),
    }
}

mod reclaim_request_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{
        request_cycle_ticket, request_reclaim, request_reclaim_ticket, request_reclaim_with_oom,
        take_reclaim_request, ReclaimRequest,
    };

    fn smoke_reclaim_requests_coalesce_and_consume() -> TestResult {
        const NODE: usize = crate::frame::MAX_NUMA_NODES - 2;

        let _ = take_reclaim_request(NODE);
        request_reclaim(NODE, 2);
        request_reclaim(NODE, 7);
        request_reclaim(NODE, 3);
        request_reclaim(NODE, 0);
        let first = take_reclaim_request(NODE);
        if first.target_pages != 7
            || first.oom_authorized
            || first.oom_requires_waiter
            || first
                .ticket
                .is_none_or(|ticket| ticket.node != NODE || ticket.sequence == 0)
        {
            return TestResult::Fail("reclaim requests did not coalesce by maximum");
        }
        if take_reclaim_request(NODE) != ReclaimRequest::NONE {
            return TestResult::Fail("reclaim request was not consumed exactly once");
        }

        let ticket = request_cycle_ticket(NODE);
        let cycle = take_reclaim_request(NODE);
        if ticket.is_none() || cycle.ticket != ticket || cycle.target_pages != 0 {
            return TestResult::Fail("a cycle without a target was not requested as one");
        }

        let Some(fault_ticket) = request_reclaim_ticket(NODE, 5, true) else {
            return TestResult::Fail("user-fault reclaim request did not return a ticket");
        };
        let fault = take_reclaim_request(NODE);
        if fault.target_pages != 5
            || !fault.oom_authorized
            || !fault.oom_requires_waiter
            || fault.ticket != Some(fault_ticket)
        {
            return TestResult::Fail("user-fault OOM authority was not waiter-scoped");
        }

        request_reclaim(crate::frame::MAX_NUMA_NODES, 9);
        if take_reclaim_request(crate::frame::MAX_NUMA_NODES) != ReclaimRequest::NONE {
            return TestResult::Fail("out-of-range reclaim request was retained");
        }

        // Reproduce the state that made separate target/flag atomics racy: an
        // ordinary request is already pending when an OOM-authorized producer
        // publishes. One packed swap must return their coalesced target and
        // authorization together; neither may leak into the next request.
        request_reclaim(NODE, 2);
        request_reclaim_with_oom(NODE, 4);
        let authorized = take_reclaim_request(NODE);
        if authorized.target_pages != 4
            || !authorized.oom_authorized
            || authorized.oom_requires_waiter
            || authorized
                .ticket
                .is_none_or(|ticket| ticket.node != NODE || ticket.sequence == 0)
        {
            return TestResult::Fail("OOM authorization was not paired with its request");
        }
        request_reclaim(NODE, 3);
        let ordinary = take_reclaim_request(NODE);
        if ordinary.target_pages != 3
            || ordinary.oom_authorized
            || ordinary.oom_requires_waiter
            || ordinary
                .ticket
                .is_none_or(|ticket| ticket.node != NODE || ticket.sequence == 0)
        {
            return TestResult::Fail("OOM authorization leaked into the next request");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_requests_coalesce_and_consume
    );

    /// A page that others keep taking is tried for a number of times, and that count
    /// has nothing to do with how often there was no page.
    fn smoke_reclaim_page_waits_end_when_others_keep_the_page() -> TestResult {
        const TRIES: usize = 16;
        let mut waits = super::PageWaits::default();
        let tries = |waits: &mut super::PageWaits| (0..100).position(|_| !waits.again(Ok(())));
        if tries(&mut waits) != Some(TRIES) {
            return TestResult::Fail("a page that is there was not tried for 16 times");
        }
        // Nothing to wait for: this gives up, and the count begins again.
        if waits.again(Err(crate::FrameAllocError::Exhausted)) {
            return TestResult::Fail("a refusal without a ticket was waited for");
        }
        if tries(&mut waits) != Some(TRIES) {
            return TestResult::Fail("misses count as tries");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_page_waits_end_when_others_keep_the_page
    );

    /// `wake_kswapd` under a lock only pends the node's bit — the hook
    /// (waker lock + scheduler wake) runs at the deferred drain, never
    /// under the caller's lock. Inside a memalloc scope neither a wake
    /// nor a reclaim/OOM request is published at all.
    fn smoke_wake_kswapd_pends_under_lock() -> TestResult {
        use core::sync::atomic::{AtomicUsize, Ordering};
        const NODE: usize = crate::frame::MAX_NUMA_NODES - 1;
        static WAKES: AtomicUsize = AtomicUsize::new(0);
        fn counting_hook(_node: usize) {
            WAKES.fetch_add(1, Ordering::AcqRel);
        }
        fn noop_hook(_node: usize) {}
        super::set_kswapd_wake_hook(counting_hook);
        super::drain_pending_kswapd_wakes();
        let before = WAKES.load(Ordering::Acquire);
        {
            let lock = narf_lib::sync::IrqSafeSpinLock::new(());
            let _guard = lock.lock();
            super::wake_kswapd(NODE);
            if super::__kswapd_wake_pending_for_test() & (1u64 << NODE) == 0 {
                super::set_kswapd_wake_hook(noop_hook);
                return TestResult::Fail("wake under lock did not pend the bit");
            }
            if WAKES.load(Ordering::Acquire) != before {
                super::set_kswapd_wake_hook(noop_hook);
                return TestResult::Fail("wake hook ran under the caller's lock");
            }
        }
        super::drain_pending_kswapd_wakes();
        if WAKES.load(Ordering::Acquire) != before + 1
            || super::__kswapd_wake_pending_for_test() & (1u64 << NODE) != 0
        {
            super::set_kswapd_wake_hook(noop_hook);
            return TestResult::Fail("deferred drain did not wake exactly once");
        }
        // Memalloc scope: no wake, no request, no OOM authorization.
        let _ = take_reclaim_request(NODE);
        {
            let _scope = crate::context::MemallocScope::reclaim();
            super::wake_kswapd(NODE);
            request_reclaim_with_oom(NODE, 4);
            if super::__kswapd_wake_pending_for_test() & (1u64 << NODE) != 0 {
                super::set_kswapd_wake_hook(noop_hook);
                return TestResult::Fail("memalloc scope woke kswapd");
            }
        }
        if take_reclaim_request(NODE) != ReclaimRequest::NONE {
            super::set_kswapd_wake_hook(noop_hook);
            return TestResult::Fail("memalloc scope published a reclaim request");
        }
        super::set_kswapd_wake_hook(noop_hook);
        TestResult::Pass
    }

    kernel_test_in!("memory/reclaim", smoke_wake_kswapd_pends_under_lock);
}

// ── Overcommit policy (vm.overcommit_memory analogue) ──────────────────
//
// Neither the `min` reserve nor the OOM killer depends on this knob: as in
// Linux, a program that touches memory the machine does not have waits for
// reclaim, and for the OOM killer when reclaim frees nothing, in every mode.

/// `vm.overcommit_memory` values.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum OvercommitMode {
    Heuristic = 0,
    Always = 1,
    Never = 2,
}

/// Boot value for the Linux-compatible overcommit policy.
pub const DEFAULT_OVERCOMMIT_MODE: OvercommitMode = OvercommitMode::Heuristic;

static OVERCOMMIT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(DEFAULT_OVERCOMMIT_MODE as u8);

/// Set the overcommit mode from a raw sysctl value (0/1/2). Out-of-range
/// values are ignored. What the modes do is in [`crate::commit`].
pub fn set_overcommit_mode(raw: u8) {
    if raw <= 2 {
        OVERCOMMIT.store(raw, Ordering::Relaxed);
        if raw == OvercommitMode::Never as u8 {
            crate::commit::sync();
        }
    }
}

/// The current overcommit mode.
pub fn overcommit_mode() -> OvercommitMode {
    match OVERCOMMIT.load(Ordering::Relaxed) {
        0 => OvercommitMode::Heuristic,
        1 => OvercommitMode::Always,
        _ => OvercommitMode::Never,
    }
}

#[cfg(feature = "kernel-test")]
fn smoke_overcommit_boot_default_matches_linux() -> narf_kernel_test::TestResult {
    if DEFAULT_OVERCOMMIT_MODE == OvercommitMode::Heuristic {
        narf_kernel_test::TestResult::Pass
    } else {
        narf_kernel_test::TestResult::Fail("boot overcommit policy is not Linux heuristic mode")
    }
}

#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "memory/reclaim",
    smoke_overcommit_boot_default_matches_linux
);

// ── Reclaim of the local node before another is used (vm.zone_reclaim_mode) ──

/// `RECLAIM_ZONE`: reclaim there at all.
const RECLAIM_ZONE: u32 = 1 << 0;
/// `RECLAIM_WRITE`: write dirty pages out.
const RECLAIM_WRITE: u32 = 1 << 1;
/// `RECLAIM_UNMAP`: unmap pages and swap them out.
const RECLAIM_UNMAP: u32 = 1 << 2;

static ZONE_RECLAIM_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `vm.zone_reclaim_mode`; 0 is off, as at boot.
#[inline]
pub fn zone_reclaim_mode() -> u32 {
    ZONE_RECLAIM_MODE.load(Ordering::Relaxed)
}

/// Set `vm.zone_reclaim_mode`. Linux takes any number and looks at the three bits
/// it knows.
pub fn set_zone_reclaim_mode(mode: u32) {
    ZONE_RECLAIM_MODE.store(mode, Ordering::Relaxed);
}

/// `vm.min_unmapped_ratio`: how many hundredths of a node its unmapped cache must
/// exceed before `zone_reclaim_mode` reclaims there.
static MIN_UNMAPPED_RATIO: AtomicU64 = AtomicU64::new(1);

/// The live `vm.min_unmapped_ratio`.
pub fn min_unmapped_ratio() -> u64 {
    MIN_UNMAPPED_RATIO.load(Ordering::Relaxed)
}

/// Set `vm.min_unmapped_ratio`, at most 100.
pub fn set_min_unmapped_ratio(percent: u64) {
    MIN_UNMAPPED_RATIO.store(percent.min(100), Ordering::Relaxed);
}

/// `vm.min_slab_ratio`: the same for what the heap could give back there.
static MIN_SLAB_RATIO: AtomicU64 = AtomicU64::new(5);

/// The live `vm.min_slab_ratio`.
pub fn min_slab_ratio() -> u64 {
    MIN_SLAB_RATIO.load(Ordering::Relaxed)
}

/// Set `vm.min_slab_ratio`, at most 100.
pub fn set_min_slab_ratio(percent: u64) {
    MIN_SLAB_RATIO.store(percent.min(100), Ordering::Relaxed);
}

/// The nodes that [`node_reclaim`] works on (`PGDAT_RECLAIM_LOCKED`), as a mask.
static NODES_IN_RECLAIM: AtomicU64 = AtomicU64::new(0);

/// Whether `node`, which `ctx` is for, has more cache of some kind than
/// [`node_reclaim`] leaves there (`NODE_RECLAIM_FULL` if not).
fn node_has_cache_to_spare(ctx: &ReclaimCtx, node: usize) -> bool {
    let hundredth = crate::frame::node_total(node) as u64 / 100;
    let has_over = |holds, ratio: u64| shrinkable_pages_of(ctx, holds) as u64 > hundredth * ratio;
    has_over(Holds::File, min_unmapped_ratio()) || has_over(Holds::Heap, min_slab_ratio())
}

/// `__node_reclaim`: have `reclaim` make the pass of `ctx` over `node`, if that has more
/// cache than is left there. Returns the pages freed; `None` when another task makes
/// such a pass there now.
pub(crate) fn reclaim_alone(
    ctx: &ReclaimCtx,
    node: usize,
    reclaim: impl FnOnce() -> usize,
) -> Option<usize> {
    let bit = 1u64 << node;
    if NODES_IN_RECLAIM.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return None;
    }
    let freed = if node_has_cache_to_spare(ctx, node) {
        // `memalloc_noreclaim_save`: what this allocates does not reclaim.
        let _scope = crate::context::MemallocScope::reclaim();
        reclaim()
    } else {
        0
    };
    NODES_IN_RECLAIM.fetch_and(!bit, Ordering::AcqRel);
    Some(freed)
}

/// `node_reclaim`: with `vm.zone_reclaim_mode` set, make room on `node`, which
/// `zone` ran low on, before the allocation goes to another node, if it has more
/// cache than `vm.min_unmapped_ratio` or `vm.min_slab_ratio` leaves there. For a caller
/// that holds no lock; does nothing for others. Takes clean cache at once, and leaves
/// what it must write or unmap to the flusher and to kswapd. Returns the pages freed.
#[cold]
#[inline(never)]
pub fn node_reclaim(node: usize, zone: Zone) -> usize {
    /// `SWAP_CLUSTER_MAX`.
    const PAGES: usize = 32;
    let mode = zone_reclaim_mode() & (RECLAIM_ZONE | RECLAIM_WRITE | RECLAIM_UNMAP);
    // Nothing to do but for the node of a task that may wait (`NODE_RECLAIM_NOSCAN`).
    if mode == 0
        || node >= crate::frame::MAX_NUMA_NODES
        // The CPUs of another node make room there themselves.
        || (node != crate::frame::local_node() && crate::frame::node_has_cpus(node))
        || !under_low_watermark_node_zone(node, zone)
        || narf_lib::context::in_irq()
        || crate::context::may_hold_spinlock()
        || !crate::context::alloc_flags().may_reclaim()
    {
        return 0;
    }
    let ctx = ReclaimCtx {
        flags: ReclaimFlags::DIRECT.union(ReclaimFlags::NO_SWAP),
        ..ReclaimCtx::for_node(node, PAGES)
    };
    let reclaimed = reclaim_alone(&ctx, node, || {
        let freed = shrink_all_ctx(&ctx);
        count_event(
            if freed != 0 {
                VmEvent::ZoneReclaimSuccess
            } else {
                VmEvent::ZoneReclaimFailed
            },
            1,
        );
        freed
    });
    let Some(freed) = reclaimed else {
        return 0;
    };
    if freed < PAGES {
        if mode & RECLAIM_WRITE != 0 {
            wake_flushers();
        }
        if mode & RECLAIM_UNMAP != 0 {
            request_reclaim(node, PAGES);
        }
    }
    freed
}

/// `vm.min_slab_ratio` and `vm.min_unmapped_ratio` each decide for their own kind of
/// cache whether a node is reclaimed from before another is used.
fn smoke_reclaim_node_ratios() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    fn cached(_ctx: &ReclaimCtx) -> usize {
        // Two hundredths of the node, whatever its size.
        crate::frame::node_total(crate::frame::local_node()) / 100 * 2
    }
    fn free_all(_ctx: &ReclaimCtx, pages: usize) -> usize {
        pages
    }
    let node = crate::frame::local_node();
    let ctx = ReclaimCtx::for_node(node, 32);
    let (unmapped, slab) = (min_unmapped_ratio(), min_slab_ratio());
    let mut wrong = None;
    if slab != 5 {
        wrong = Some("vm.min_slab_ratio is not 5 at boot");
    }
    for (holds, name) in [(Holds::File, "ratio-file"), (Holds::Heap, "ratio-heap")] {
        let before = shrinkable_pages_of(&ctx, holds) as u64;
        let of_other = |holds| match holds {
            Holds::File => Holds::Heap,
            _ => Holds::File,
        };
        let other = shrinkable_pages_of(&ctx, of_other(holds)) as u64;
        if !__register_shrinker_first_for_test(Shrinker {
            name,
            holds,
            count: cached,
            scan: free_all,
        }) {
            wrong = Some("test shrinker registry was full");
            break;
        }
        let grown = shrinkable_pages_of(&ctx, holds) as u64;
        let others = shrinkable_pages_of(&ctx, of_other(holds)) as u64;
        // One hundredth for this kind, and all of the node for the other.
        let (file, heap) = match holds {
            Holds::File => (1, 100),
            _ => (100, 1),
        };
        set_min_unmapped_ratio(file);
        set_min_slab_ratio(heap);
        let over = node_has_cache_to_spare(&ctx, node);
        set_min_unmapped_ratio(100);
        set_min_slab_ratio(100);
        let none = node_has_cache_to_spare(&ctx, node);
        __unregister_shrinker_for_test(name);
        let least = cached(&ctx) as u64;
        if grown < before / 2 + least || others > other + least / 2 {
            wrong = Some("a cache counts as another kind");
        } else if !over || none {
            wrong = Some("the ratio of a kind of cache does not decide");
        }
    }
    set_min_unmapped_ratio(unmapped);
    set_min_slab_ratio(slab);
    wrong.map_or(TestResult::Pass, TestResult::Fail)
}
narf_kernel_test::kernel_test_in!("memory/reclaim", smoke_reclaim_node_ratios);

/// Nodes whose kswapd wake is pending: bit `node` set means a wake was
/// requested but the hook has not run for it yet. `wake_kswapd` only sets
/// the bit when the caller may hold a lock (or is in IRQ) — the hook takes
/// the waker lock and wakes through the scheduler, so running it under an
/// allocator/filesystem lock inverts against kswapd's own lock order. The
/// deferred-work drain (`Work::KswapdWake`, run by the scheduler with no
/// lock held) or the next lock-free `wake_kswapd` runs the hook for every
/// pending bit. No wake is lost: every setter either drains or raises the
/// deferred work, and a bit set after a drain's swap is drained/raised by
/// its own setter.
static KSWAPD_WAKE_PENDING: AtomicU64 = AtomicU64::new(0);

/// Install the reclaimer wake hook (the kernel binary passes a `fn(usize)` that
/// wakes the parked `kswapd<node>` kthread for the given NUMA node). Call once
/// at boot. Also registers the deferred drain for wakes requested under a
/// lock, and flushes any wake pended before the hook existed.
pub fn set_kswapd_wake_hook(hook: fn(usize)) {
    KSWAPD_WAKE_HOOK.store(hook as usize, Ordering::Release);
    narf_lib::deferred_wake::set_work(
        narf_lib::deferred_wake::Work::KswapdWake,
        drain_pending_kswapd_wakes,
    );
    drain_pending_kswapd_wakes();
}

/// Run the wake hook for every pending node. Called with no lock held: by a
/// lock-free `wake_kswapd`, by the scheduler's deferred-work drain, and at
/// hook install. Bits pended before a hook exists stay pended.
pub fn drain_pending_kswapd_wakes() {
    let p = KSWAPD_WAKE_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return;
    }
    // SAFETY: `p` was stored by `set_kswapd_wake_hook` from a live
    // `fn(usize)`, and `fn(usize)` and `usize` are the same width here.
    let hook: fn(usize) = unsafe { core::mem::transmute::<usize, fn(usize)>(p) };
    let mut pending = KSWAPD_WAKE_PENDING.swap(0, Ordering::AcqRel);
    while pending != 0 {
        let node = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        if node < crate::frame::MAX_NUMA_NODES {
            hook(node);
        }
    }
}

/// Test-only: pending kswapd wake bits (see [`KSWAPD_WAKE_PENDING`]).
#[doc(hidden)]
pub fn __kswapd_wake_pending_for_test() -> u64 {
    KSWAPD_WAKE_PENDING.load(Ordering::Acquire)
}

/// Wake the parked `kswapd<node>` kthread for NUMA `node`, if one is installed.
/// Safe from any context, including under a spinlock and in IRQ: there it
/// only sets the node's pending bit and raises deferred work — the hook
/// itself (waker lock + scheduler wake) never runs under the caller's lock.
/// A lock-free caller drains pending bits inline. Inside a memalloc scope
/// (kswapd/OOM itself) this is a no-op: the reclaimer is already awake.
/// The allocator passes its local (pressured) node so only that node's
/// kswapd is roused.
pub fn wake_kswapd(node: usize) {
    if node >= crate::frame::MAX_NUMA_NODES
        || crate::context::alloc_flags().contains(crate::context::AllocFlags::MEMALLOC)
    {
        return;
    }
    KSWAPD_WAKE_PENDING.fetch_or(1u64 << node, Ordering::AcqRel);
    if narf_lib::context::in_irq() || crate::context::may_hold_spinlock() {
        narf_lib::deferred_wake::raise_work(narf_lib::deferred_wake::Work::KswapdWake);
    } else {
        drain_pending_kswapd_wakes();
    }
}

/// Nodes whose free memory crossed back above the high watermark
/// on a free since the last drain. The free path only sets a bit
/// and raises deferred work — it may hold a zone lock, so it must
/// not wake waiters (scheduler locks) inline.
static FREE_ABOVE_HIGH_NODES: AtomicU64 = AtomicU64::new(0);

/// Record that `node`'s free pages crossed its high-watermark
/// share upward. Allocation waiters parked for that node are
/// woken by the deferred-work handler (installed by the frame
/// crate) so they retry against the freed memory instead of
/// waiting for a kswapd cycle — and its OOM authority — that the
/// free made unnecessary. Atomic-only; safe under any lock.
pub(crate) fn note_free_above_high(node: usize) {
    if node < crate::frame::MAX_NUMA_NODES {
        FREE_ABOVE_HIGH_NODES.fetch_or(1u64 << node, Ordering::Release);
        narf_lib::deferred_wake::raise_work(narf_lib::deferred_wake::Work::AllocWaiters);
    }
}

/// Test-only: publish a free-above-high crossing for `node`.
#[doc(hidden)]
pub fn __test_note_free_above_high(node: usize) {
    note_free_above_high(node);
}

/// Take the pending free-above-high node mask (deferred handler).
pub fn take_free_above_high_nodes() -> u64 {
    FREE_ABOVE_HIGH_NODES.swap(0, Ordering::AcqRel)
}

/// Whether `node`'s free pages are at or above its high-watermark
/// share (false while watermarks are unset). A waiter registering
/// after the crossing wake already drained rechecks this, closing
/// the lost-wake window between its failed allocation and parking.
pub fn node_above_high(node: usize) -> bool {
    // Per zone, not just the node total: a node can sit above its
    // total high share while the zone an allocation needs is
    // below its own, and a waiter told to retry on the total
    // alone would spin between failed attempts and this recheck.
    [Zone::Dma32, Zone::Normal].iter().all(|&zone| {
        let high = watermark_high_node_zone(node, zone);
        high == 0 || crate::frame::node_zone_free(node, zone) as u64 >= high
    }) && watermark_high_node(node) != 0
}

/// Wake EVERY online node's `kswapd<node>`. Used on genuine GLOBAL kernel
/// exhaustion (not a single node's reserve breach): all nodes are pressured, so
/// each node's kswapd should reclaim its own node in parallel and drain the OOM
/// backlog. No-op before the kthreads are spawned.
pub fn wake_all_kswapd() {
    // Iterate the online mask's bits, not `0..count`: sparse
    // proximity domains (nodes {0, 2}) would wake a phantom
    // node 1 and miss node 2 (#3822). Allocation-free, since
    // this runs on global exhaustion; empty mask floors to
    // node 0, matching `online_node_count`.
    let mut mask = crate::frame::online_node_mask() | 1;
    while mask != 0 {
        let node = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if node < crate::frame::MAX_NUMA_NODES {
            wake_kswapd(node);
        }
    }
}

/// Pages a reclaim pass should aim to free to reach the `high`
/// watermark in every zone, or 0 if all zones are at/above it (or
/// unconfigured).
pub fn reclaim_goal_pages() -> usize {
    reclaim_goal_zone(Zone::Dma32) + reclaim_goal_zone(Zone::Normal)
}

/// Pages a reclaim pass should aim to free to reach `zone`'s `high`
/// watermark, or 0 if already at/above it (or unconfigured).
pub fn reclaim_goal_zone(zone: Zone) -> usize {
    watermark_high_zone(zone).saturating_sub(crate::frame::zone_free(zone) as u64) as usize
}

// ── PSS-sized range reclaim planning ──────────────────────────────────────

/// Fixed-point units in one resident page of proportional-set-size (PSS).
///
/// Integer fixed point keeps reclaim planning deterministic and usable in
/// `no_std`: a private page contributes `PSS_UNITS_PER_PAGE`, while one alias
/// of a page with mapcount four contributes one quarter of that value.
pub const PSS_UNITS_PER_PAGE: u64 = 4096;

/// One cold, virtually-contiguous range offered to the reclaim planner.
///
/// `pages` is the number of resident mappings in the run. `mapcount` is the
/// average number of aliases per backing page and controls PSS sizing.
/// `expected_free_pages` is deliberately separate: it is the number of
/// physical pages reverse-map accounting predicts will actually become free
/// if the complete range is evicted. A shared alias with other live mappings
/// therefore has `expected_free_pages == 0`; a reverse-map group that removes
/// every alias may report the number of unique backing pages instead.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReclaimRangeCandidate {
    /// Architecture page-table root naming the address space.
    pub address_space_root: PhysAddr,
    /// First page-aligned virtual address in the resident run.
    pub base: VirtAddr,
    /// Resident virtual pages in the contiguous run.
    pub pages: usize,
    /// Average mapping count of each backing page; zero is treated as one.
    pub mapcount: u32,
    /// Conservative physical-page yield if the entire run is evicted.
    pub expected_free_pages: usize,
    /// LRU age; smaller values are colder and are considered first.
    pub age: u8,
    /// Pinned/wired ranges are never selected.
    pub locked: bool,
}

/// A prefix of a candidate selected for one swap/reclaim submission.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PlannedReclaimRange {
    pub address_space_root: PhysAddr,
    pub base: VirtAddr,
    pub pages: usize,
    pub mapcount: u32,
    pub estimated_pss_units: u64,
    pub expected_free_pages: usize,
}

/// Result of one range-planning pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimBatchPlan {
    /// Cold ranges in execution order, bounded by the caller's page cap.
    pub ranges: Vec<PlannedReclaimRange>,
    /// Watermark-derived physical-page goal supplied by the caller.
    pub target_free_pages: usize,
    /// PSS target corresponding to `target_free_pages`.
    pub target_pss_units: u64,
    /// Sum of proportional resident size selected.
    pub selected_pss_units: u64,
    /// Conservative number of physical pages the selection should release.
    pub expected_free_pages: usize,
    /// Resident mappings examined, including ineligible ranges.
    pub scanned_pages: usize,
}

#[inline]
fn pss_units(pages: usize, mapcount: u32) -> u64 {
    let mappings = u64::from(mapcount.max(1));
    let scaled = (pages as u128).saturating_mul(PSS_UNITS_PER_PAGE as u128);
    (scaled / u128::from(mappings)).min(u128::from(u64::MAX)) as u64
}

#[inline]
fn proportional_yield(take: usize, candidate: &ReclaimRangeCandidate) -> usize {
    if take == candidate.pages {
        return candidate.expected_free_pages.min(candidate.pages);
    }
    take.saturating_mul(candidate.expected_free_pages) / candidate.pages.max(1)
}

/// Plan a cold-range reclaim batch using PSS and a physical-yield guard.
///
/// Candidates are ordered by age, then by expected physical yield. The
/// planner accumulates proportional resident size but never treats PSS as
/// proof that memory will be released: only `expected_free_pages` advances
/// the watermark goal. Selection stops at the physical goal, the equivalent
/// PSS target, or `max_selected_pages`, whichever bound is reached first.
///
/// This function performs policy only; it does not touch page tables or issue
/// I/O. Keeping the planner pure makes the expensive rmap/PTE scan separable
/// from the swap transaction and straightforward to test.
pub fn plan_reclaim_ranges(
    candidates: &[ReclaimRangeCandidate],
    target_free_pages: usize,
    max_selected_pages: usize,
) -> ReclaimBatchPlan {
    let target_pss_units = (target_free_pages as u128)
        .saturating_mul(PSS_UNITS_PER_PAGE as u128)
        .min(u128::from(u64::MAX)) as u64;
    let mut plan = ReclaimBatchPlan {
        target_free_pages,
        target_pss_units,
        ..ReclaimBatchPlan::default()
    };
    if target_free_pages == 0 || max_selected_pages == 0 {
        return plan;
    }

    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_unstable_by(|left, right| {
        let left = &candidates[*left];
        let right = &candidates[*right];
        left.age
            .cmp(&right.age)
            .then_with(|| {
                // Compare yield ratios without floating point. Higher yield
                // sorts first; u128 prevents overflow for hostile metadata.
                let lhs =
                    (left.expected_free_pages as u128).saturating_mul(right.pages.max(1) as u128);
                let rhs =
                    (right.expected_free_pages as u128).saturating_mul(left.pages.max(1) as u128);
                rhs.cmp(&lhs)
            })
            .then_with(|| left.base.as_u64().cmp(&right.base.as_u64()))
    });

    let mut selected_pages = 0usize;
    for index in order {
        let candidate = &candidates[index];
        plan.scanned_pages = plan.scanned_pages.saturating_add(candidate.pages);
        if candidate.locked
            || candidate.pages == 0
            || candidate.expected_free_pages == 0
            || candidate.base.as_u64() & 0xfff != 0
        {
            continue;
        }
        if plan.expected_free_pages >= target_free_pages
            || plan.selected_pss_units >= target_pss_units
            || selected_pages >= max_selected_pages
        {
            break;
        }

        let capacity = max_selected_pages - selected_pages;
        let remaining_free = target_free_pages - plan.expected_free_pages;
        // Conservative ceil: select enough of a uniformly-reclaimable range
        // to cover the remaining physical target, then clamp to the batch.
        let by_free = remaining_free
            .saturating_mul(candidate.pages)
            .saturating_add(candidate.expected_free_pages - 1)
            / candidate.expected_free_pages;
        let remaining_pss = target_pss_units - plan.selected_pss_units;
        let by_pss = ((remaining_pss as u128)
            .saturating_mul(u128::from(candidate.mapcount.max(1)))
            .saturating_add(PSS_UNITS_PER_PAGE as u128 - 1)
            / PSS_UNITS_PER_PAGE as u128)
            .min(usize::MAX as u128) as usize;
        let take = candidate
            .pages
            .min(capacity)
            .min(by_free.max(1))
            .min(by_pss.max(1));
        if take == 0 {
            break;
        }

        let range_pss = pss_units(take, candidate.mapcount);
        let range_yield = proportional_yield(take, candidate);
        plan.ranges.push(PlannedReclaimRange {
            address_space_root: candidate.address_space_root,
            base: candidate.base,
            pages: take,
            mapcount: candidate.mapcount.max(1),
            estimated_pss_units: range_pss,
            expected_free_pages: range_yield,
        });
        selected_pages = selected_pages.saturating_add(take);
        plan.selected_pss_units = plan.selected_pss_units.saturating_add(range_pss);
        plan.expected_free_pages = plan.expected_free_pages.saturating_add(range_yield);
    }
    plan
}

/// Build one bounded reclaim plan from the live high-watermark deficit.
pub fn plan_watermark_reclaim(
    candidates: &[ReclaimRangeCandidate],
    max_selected_pages: usize,
) -> ReclaimBatchPlan {
    plan_reclaim_ranges(candidates, reclaim_goal_pages(), max_selected_pages)
}

// ── Reclaim context (Linux `struct shrink_control`) ───────────────
//
// Every reclaim pass now carries WHO it is reclaiming for: the NUMA
// node whose watermark/request woke kswapd, the memcg being charged
// (root until memcg charging exists), the page target, and flags.
// Global caches that cannot yet scope by node/memcg ignore the
// fields; the per-shrinker scan token below stops concurrent
// node-scoped passes from overscanning them meanwhile. Node-aware
// shrinker instances replace the token later without another
// signature change.

/// Flags on a [`ReclaimCtx`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct ReclaimFlags(u32);

impl ReclaimFlags {
    /// No node/memcg scope: reclaim anywhere (drop_caches, legacy
    /// callers). Set exactly when `node` is `None` via constructors.
    pub const GLOBAL: ReclaimFlags = ReclaimFlags(1 << 0);
    /// Background pass from a per-node kswapd.
    pub const KSWAPD: ReclaimFlags = ReclaimFlags(1 << 1);
    /// Reclaim by the task that needs the memory: [`crate::direct_reclaim`],
    /// [`node_reclaim`], and what lowers the limit of a memory cgroup. GlobalAlloc
    /// only publishes a request and never reclaims inline (see
    /// `GLOBAL_ALLOC_RUNS_SHRINKERS`).
    pub const DIRECT: ReclaimFlags = ReclaimFlags(1 << 2);
    /// `drop_caches`: shed everything reclaimable, not a target.
    pub const DROP_CACHES: ReclaimFlags = ReclaimFlags(1 << 3);
    /// Nothing may be swapped out: only pages that need no swap space go. With
    /// [`Self::DIRECT`] the pass writes nothing at all itself.
    pub const NO_SWAP: ReclaimFlags = ReclaimFlags(1 << 4);
    /// The last try before the pass's caller gives up: pages in active use go
    /// too, and every place that may hold a page is looked at.
    pub const LAST_TRY: ReclaimFlags = ReclaimFlags(1 << 5);
    /// A program asked for it, nobody is short of memory (`memory.reclaim`).
    pub const PROACTIVE: ReclaimFlags = ReclaimFlags(1 << 6);

    /// Empty flag set.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }
    /// Raw bits, for diagnostics.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
    /// Are any of `other`'s bits set in `self`?
    #[inline]
    pub const fn contains(self, other: ReclaimFlags) -> bool {
        (self.0 & other.0) == other.0
    }
    /// Bitwise-or, returning a new flag set.
    #[inline]
    pub const fn union(self, other: ReclaimFlags) -> ReclaimFlags {
        ReclaimFlags(self.0 | other.0)
    }
}

/// One reclaim pass's scope. Plain data, no locks; safe to copy
/// into shrinker/anon callbacks. Lock ordering: registry lock is
/// released before scan tokens are claimed, tokens are released
/// after `scan` returns, and no reclaim lock is held across any
/// callback. Callbacks must not re-enter `shrink_all*` /
/// `try_to_free*` (the token makes the inner pass skip busy
/// shrinkers rather than deadlock, but it will free nothing).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReclaimCtx {
    /// NUMA node being reclaimed for; `None` = global (any node).
    pub node: Option<usize>,
    /// Memory cgroup being reclaimed for, with those below it;
    /// 0 = global.
    pub memcg: u64,
    /// Pages this pass should free at most.
    pub target_pages: usize,
    /// Pass flags.
    pub flags: ReclaimFlags,
}

impl ReclaimCtx {
    /// Global pass (drop_caches, legacy target-only callers).
    pub const fn global(target_pages: usize) -> Self {
        Self {
            node: None,
            memcg: 0,
            target_pages,
            flags: ReclaimFlags::GLOBAL,
        }
    }

    /// Per-node kswapd pass for `node`.
    pub const fn for_node(node: usize, target_pages: usize) -> Self {
        Self {
            node: Some(node),
            memcg: 0,
            target_pages,
            flags: ReclaimFlags::KSWAPD,
        }
    }

    /// Reclaim from memory cgroup `memcg` and those below it.
    pub const fn for_memcg(memcg: u32, target_pages: usize) -> Self {
        Self {
            node: None,
            memcg: memcg as u64,
            target_pages,
            flags: ReclaimFlags::empty(),
        }
    }

    /// Same scope, different target (swappiness shares, spill).
    pub const fn with_target(mut self, target_pages: usize) -> Self {
        self.target_pages = target_pages;
        self
    }

    /// The last try in the same scope before the caller gives up
    /// ([`ReclaimFlags::LAST_TRY`]).
    pub const fn last_try(mut self) -> Self {
        self.flags = self.flags.union(ReclaimFlags::LAST_TRY);
        self
    }

    /// True when this pass may reclaim from any node.
    pub const fn is_global(self) -> bool {
        self.node.is_none()
    }
}

/// Once around an address space in several scans, from where the last reclaim
/// scan ended.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AnonWalk {
    /// Where the walk began, and where it goes on; `None` before the first scan.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) at: Option<(u64, u64)>,
    /// It passed the top of the address space and comes from below.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) wrapped: bool,
    /// It is back where it began: everything was looked at.
    pub done: bool,
}

/// Which pages of an address space a scan for reclaim candidates takes, and how
/// many it looks at, all under one hold of the region lock.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AnonScan {
    /// Only pages charged to this memory cgroup or to one below it; 0 = any.
    pub memcg: u32,
    /// Only pages on this NUMA node; `None` = any.
    pub node: Option<usize>,
    /// Also pages used since the last scan, which are spared otherwise.
    pub used: bool,
    /// Pages to look at.
    pub max_pages: usize,
    /// The flags of the pass that the scan is for, by which its pages count
    /// ([`crate::vmstat::ReclaimTally`]).
    pub by: ReclaimFlags,
}

impl AnonScan {
    /// Unused pages of any cgroup, wherever they are.
    pub const ALL: Self = Self {
        memcg: 0,
        node: None,
        used: false,
        max_pages: usize::MAX,
        by: ReclaimFlags::empty(),
    };

    /// The counter for the pages that the scan looks at.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn tally(&self) -> crate::vmstat::ReclaimTally {
        let ctx = ReclaimCtx {
            flags: self.by,
            ..ReclaimCtx::for_memcg(self.memcg, 0)
        };
        crate::vmstat::ReclaimTally::new(&ctx, false)
    }

    /// Whether to look at the page in frame `phys` at all.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn covers(&self, phys: PhysAddr) -> bool {
        self.node.is_none_or(|node| {
            // SAFETY: the kernel provides the topology hook, and `phys` is a page's.
            let at = unsafe { crate::frame::narf_phys_node(phys.raw()) };
            at == node
        })
    }

    /// Whether to take a page whose accessed bit was as given; `None` is a page
    /// without a leaf.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn takes(&self, accessed: Option<bool>) -> bool {
        match accessed {
            Some(accessed) => self.used || !accessed,
            None => false,
        }
    }
}

// ── Shrinker registry (Linux `struct shrinker`) ────────────────────
//
// The per-page frame LRU below (`register_page` / `reclaim_target_pages`)
// reclaims frames whose owner handed the subsystem a PhysAddr. But most
// NARF caches hold reclaimable state on the *heap* (e.g. the filesystem
// page cache's `Arc<[u8; PAGE_SIZE]>` entries, dentry/inode caches), not
// as registered frames. A shrinker is the general Linux mechanism for
// those: a subsystem registers a `{count, scan}` pair; under pressure the
// reclaimer asks each how much it holds and tells it to shed a slice,
// applying pressure *proportional* to each shrinker's size so a big cache
// gives back more than a small one.
//
// Callbacks are plain `fn` pointers (no captured state): a subsystem
// registers module-level functions that act on its own global cache
// registry. This keeps the registry `'static` and lock-simple.

/// What the pages of a [`Shrinker`] are.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Holds {
    /// Cached pages of files, which `vm.min_unmapped_ratio` is about.
    File,
    /// Memory of the kernel heap (`SLAB_RECLAIM_ACCOUNT`), which
    /// `vm.min_slab_ratio` is about. It counts as reclaimable slab.
    Heap,
    /// Neither.
    Other,
}

/// A registered reclaimable cache.
#[derive(Copy, Clone, Debug)]
pub struct Shrinker {
    /// Stable identifier for diagnostics (`"page-cache"`, `"dentry"`, …).
    pub name: &'static str,
    /// What the pages are.
    pub holds: Holds,
    /// Upper bound on the number of reclaimable base pages the cache
    /// holds within `ctx`'s scope. Node-blind caches report their
    /// global total for every ctx (the scan token prevents the
    /// resulting overscan from becoming concurrent double-scans).
    pub count: fn(&ReclaimCtx) -> usize,
    /// Try to free at most `nr_pages` base pages within `ctx`'s
    /// scope; returns the number actually freed. A callback must
    /// never free or report more than its argument.
    pub scan: fn(&ReclaimCtx, usize) -> usize,
}

/// Max concurrently-registered shrinkers. A fixed array (not a `Vec`)
/// keeps the whole registry — registration AND reclaim — allocation-free
/// so `shrink_all` is safe to call from the allocation-failure / OOM
/// path, where allocating (as a `Vec` snapshot would) is exactly what
/// must not happen. The kernel has a handful of caches; 16 is ample.
const MAX_SHRINKERS: usize = 16;

static SHRINKERS: IrqSafeSpinLock<[Option<Shrinker>; MAX_SHRINKERS]> =
    IrqSafeSpinLock::new([None; MAX_SHRINKERS]);

/// Per-slot scan tokens. A shrinker claimed by one reclaim pass is
/// skipped (not queued) by concurrent passes until its `scan`
/// returns, so N per-node kswapds no longer overscan the same
/// global cache N ways. The token guards `scan` only — never
/// `count`, never another shrinker's scan — and is claimed after
/// the registry lock is dropped and released after `scan`.
/// This is the interim mechanism until shrinkers register per-node
/// instances and can be scanned concurrently per node.
static SHRINKER_SCAN_TOKENS: [AtomicBool; MAX_SHRINKERS] =
    [const { AtomicBool::new(false) }; MAX_SHRINKERS];

fn claim_scan_token(slot: usize) -> bool {
    SHRINKER_SCAN_TOKENS[slot]
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

fn release_scan_token(slot: usize) {
    SHRINKER_SCAN_TOKENS[slot].store(false, Ordering::Release);
}

/// Register a shrinker. Idempotent by name — re-registering the same
/// name replaces the entry rather than duplicating it, so a subsystem
/// that re-initialises doesn't get scanned twice. Silently ignored if
/// the fixed registry is full (raise `MAX_SHRINKERS` if that ever bites).
pub fn register_shrinker(s: Shrinker) {
    let mut g = SHRINKERS.lock();
    // Replace a same-named entry if present.
    for slot in g.iter_mut() {
        if matches!(slot, Some(e) if e.name == s.name) {
            *slot = Some(s);
            return;
        }
    }
    // Otherwise take the first empty slot.
    for slot in g.iter_mut() {
        if slot.is_none() {
            *slot = Some(s);
            return;
        }
    }
}

/// Total reclaimable base pages across all registered shrinkers,
/// global scope.
pub fn shrinkable_pages() -> usize {
    shrinkable_pages_ctx(&ReclaimCtx::global(0))
}

/// Total reclaimable base pages across all registered shrinkers
/// within `ctx`'s scope.
pub fn shrinkable_pages_ctx(ctx: &ReclaimCtx) -> usize {
    let snap = *SHRINKERS.lock();
    snap.iter()
        .flatten()
        .map(|s| (s.count)(ctx))
        .fold(0usize, |a, c| a.saturating_add(c))
}

/// Reclaimable base pages of the shrinkers whose pages are `holds`, within `ctx`'s
/// scope. Allocation-free.
pub fn shrinkable_pages_of(ctx: &ReclaimCtx, holds: Holds) -> usize {
    let snap = *SHRINKERS.lock();
    snap.iter()
        .flatten()
        .filter(|s| s.holds == holds)
        .map(|s| (s.count)(ctx))
        .fold(0usize, |a, c| a.saturating_add(c))
}

/// Compatibility alias for callers that predate the page-denominated
/// shrinker contract.
pub fn shrinkable_objects() -> usize {
    shrinkable_pages()
}

/// Drive all shrinkers to free at most `target_pages` base pages, distributing the
/// pressure in proportion to each shrinker's current size (Linux's
/// proportional-pressure model). Returns the total number of base pages
/// actually freed, which can fall short of but never exceeds `target_pages`.
///
/// Allocation-free: the registry array is copied out under the lock
/// (it is `Copy`), then the lock is dropped before invoking any `scan`
/// — a shrinker's `scan` may take its own locks, and must never run
/// while the registry lock is held. This is why the whole path avoids
/// `Vec`: `shrink_all` is callable while memory is scarce. The
/// callback contract is strict: every `scan(n)` must itself cap physical
/// release and its report at `n`; the defensive clamp below prevents a broken
/// callback from corrupting the caller's accounting, but cannot undo excess
/// physical release.
pub fn shrink_all(target_pages: usize) -> usize {
    shrink_all_ctx(&ReclaimCtx::global(target_pages))
}

/// [`shrink_all`] with an explicit scope: kswapd passes its node,
/// drop_caches passes global. Shrinkers already being scanned by a
/// concurrent pass are skipped via their scan token; proportional
/// shares are computed over the shrinkers this pass actually
/// claimed, so a busy shrinker does not eat this pass's budget
/// (the busy pass is already shedding it).
pub fn shrink_all_ctx(ctx: &ReclaimCtx) -> usize {
    if ctx.target_pages == 0 {
        return 0;
    }
    let snap = *SHRINKERS.lock();
    shrink_snapshot(&snap, ctx)
}

/// Worker-partitioned [`shrink_all_ctx`]: this worker scans only
/// shrinker slots it owns (`slot % workers == worker`), so parallel
/// kswapd workers never scan the same cache concurrently.
/// Proportional shares are computed over the owned subset. Composes
/// with the per-shrinker scan tokens: slot ownership partitions
/// kswapd workers, and the token still guards against non-kswapd
/// callers (drop_caches, another node's pass) scanning a slot this
/// worker holds.
pub fn shrink_all_worker(ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
    if ctx.target_pages == 0 || worker >= workers.max(1) {
        return 0;
    }
    let workers = workers.clamp(1, KSWAPD_THREADS_MAX);
    let mut snap = *SHRINKERS.lock();
    for (slot, entry) in snap.iter_mut().enumerate() {
        if slot % workers != worker {
            *entry = None;
        }
    }
    shrink_snapshot(&snap, ctx)
}

/// A write of `what` to `vm.drop_caches` (`drop_caches_sysctl_handler`): with 1 the
/// clean pages of files go, with 2 what the caches of the kernel can give back
/// ([`drop_slab`]), and with 3 both. The kernel log says who did it, until somebody
/// writes 4. Returns the base pages released.
///
/// Sleepable task context with no locks held: the caches take their own.
pub fn drop_caches(what: u64) -> usize {
    static QUIET: AtomicBool = AtomicBool::new(false);
    let mut freed = 0;
    if what & 1 != 0 {
        freed += drop_all_that(|holds| holds == Holds::File);
        count_event(VmEvent::DropPagecache, 1);
    }
    if what & 2 != 0 {
        freed += drop_slab();
        count_event(VmEvent::DropSlab, 1);
    }
    if !QUIET.load(Ordering::Relaxed) {
        crate::commit::log(crate::commit::Message::DroppedCaches { what });
    }
    QUIET.fetch_or(what & 4 != 0, Ordering::Relaxed);
    freed
}

/// `mm/vmscan.c::drop_slab`: run every registered shrinker, but those of files'
/// pages, until a pass frees nothing, then return every empty
/// heap frame to the buddy ([`crate::slab::shrink`]) — the objects those
/// shrinkers freed only leave `Slab` once their frames do. Returns the base
/// pages released. Global scope: drop_caches sheds every node.
///
/// Sleepable task context with no locks held: the shrinkers take their own
/// locks and the slab release calls the buddy.
pub fn drop_slab() -> usize {
    drop_all_that(|holds| holds != Holds::File).saturating_add(crate::slab::shrink())
}

/// Run the shrinkers whose pages are `wanted` until a pass frees nothing.
fn drop_all_that(wanted: fn(Holds) -> bool) -> usize {
    // Linux repeats `drop_slab_node` while a pass frees more than a trickle;
    // a fixed cap keeps a cache that refills as fast as it is shrunk from
    // pinning the writer.
    const MAX_PASSES: usize = 16;
    let mut freed = 0usize;
    for _ in 0..MAX_PASSES {
        let probe = ReclaimCtx {
            flags: ReclaimFlags::GLOBAL.union(ReclaimFlags::DROP_CACHES),
            ..ReclaimCtx::global(0)
        };
        let mut snap = *SHRINKERS.lock();
        let mut reclaimable = 0usize;
        for entry in &mut snap {
            *entry = entry.filter(|shrinker| wanted(shrinker.holds));
            if let Some(shrinker) = entry {
                reclaimable = reclaimable.saturating_add((shrinker.count)(&probe));
            }
        }
        if reclaimable == 0 {
            break;
        }
        let n = shrink_snapshot(&snap, &probe.with_target(reclaimable));
        freed = freed.saturating_add(n);
        if n == 0 {
            break;
        }
    }
    freed
}

fn shrink_snapshot(snap: &[Option<Shrinker>; MAX_SHRINKERS], ctx: &ReclaimCtx) -> usize {
    let target_pages = ctx.target_pages;
    if target_pages == 0 {
        return 0;
    }
    // Count every shrinker WITHOUT its scan token: `count` is a
    // read-only size probe, and holding the token across it (and
    // across every earlier shrinker's scan, as claiming all tokens
    // up front did) made one slow count/scan exclude concurrent
    // passes from shrinkers this pass had not even reached. The
    // token now guards `scan` alone — the only callback that
    // mutates the cache — claimed immediately before it and
    // released immediately after.
    let mut counts = [0usize; MAX_SHRINKERS];
    let mut total = 0usize;
    for (slot, entry) in snap.iter().enumerate() {
        let Some(shrinker) = entry else {
            continue;
        };
        // Peek (never hold) the token: a shrinker a concurrent
        // pass is already scanning is excluded from the shares,
        // so it does not eat this pass's budget. The claim before
        // `scan` below is the authoritative check; a token taken
        // between peek and claim just skips that shrinker.
        if SHRINKER_SCAN_TOKENS[slot].load(Ordering::Acquire) {
            continue;
        }
        counts[slot] = (shrinker.count)(ctx);
        total = total.saturating_add(counts[slot]);
    }
    let mut freed = 0usize;
    for (slot, entry) in snap.iter().enumerate() {
        let Some(shrinker) = entry else {
            continue;
        };
        if freed >= target_pages || counts[slot] == 0 || total == 0 {
            continue;
        }
        if !claim_scan_token(slot) {
            // A concurrent pass is scanning this one; its share
            // stays in the remaining budget for later shrinkers.
            continue;
        }
        // A snapshot entry unregistered since the snapshot may
        // still be scanned once: the callbacks are `'static` and
        // the cache is global, so the scan only frees reclaimable
        // pages — it cannot touch freed state.
        // Proportional share, at least 1 so a small cache still
        // contributes; clamped to the remaining budget.
        let remaining = target_pages - freed;
        let share = (((target_pages as u128) * (counts[slot] as u128) / (total as u128)) as usize)
            .max(1)
            .min(remaining);
        let scanned = (shrinker.scan)(ctx, share);
        debug_assert!(scanned <= share, "shrinker exceeded its page budget");
        freed += scanned.min(share);
        release_scan_token(slot);
        // Those of files count their pages themselves.
        if shrinker.holds != Holds::File {
            count_event(VmEvent::SlabsScanned, share as u64);
        }
    }
    freed
}

/// Test-only: unregister one named shrinker without disturbing live
/// production reclaimers.
#[doc(hidden)]
pub fn __unregister_shrinker_for_test(name: &str) -> bool {
    let mut g = SHRINKERS.lock();
    for slot in g.iter_mut() {
        if matches!(slot, Some(s) if s.name == name) {
            *slot = None;
            return true;
        }
    }
    false
}

/// Test-only: register a scoped mock at the front of the scan order without
/// removing or overwriting any production entry. This makes a one-page test
/// target deterministic while preserving the live registry; callers must pair
/// it with [`__unregister_shrinker_for_test`]. Returns `false` when all slots
/// are live.
#[doc(hidden)]
pub fn __register_shrinker_first_for_test(s: Shrinker) -> bool {
    let mut g = SHRINKERS.lock();
    // Re-registration is still idempotent by name. Clearing the old position
    // creates the empty slot used by the stable right shift below.
    for slot in g.iter_mut() {
        if matches!(slot, Some(existing) if existing.name == s.name) {
            *slot = None;
            break;
        }
    }
    let Some(empty) = g.iter().position(Option::is_none) else {
        return false;
    };
    for index in (1..=empty).rev() {
        g[index] = g[index - 1];
    }
    g[0] = Some(s);
    true
}

/// Test-only compatibility cleanup. Remove only explicitly test-named
/// shrinkers; never erase production entries such as the slab or page-cache
/// shrinkers. New tests should prefer [`__unregister_shrinker_for_test`].
#[doc(hidden)]
pub fn __reset_shrinkers_for_test() {
    let mut g = SHRINKERS.lock();
    for slot in g.iter_mut() {
        if matches!(slot, Some(s) if s.name.ends_with("-test")) {
            *slot = None;
        }
    }
}

/// Test-only: clear the per-page frame LRU (slots + both lists + stats) so a
/// test's registered pages never leak into another test. Mirrors
/// [`__reset_shrinkers_for_test`]; both exist because the reclaim unit tests
/// share the global shard/`SHRINKERS` statics and the in-kernel test runner
/// executes them sequentially without forking.
#[doc(hidden)]
pub fn __reset_lru_for_test() {
    for node in 0..MAX_LRU_SHARDS {
        let mut state = shard(node).lock();
        state.slots.clear();
        state.active.clear();
        state.inactive.clear();
        state.inflight = 0;
        state.reclaim_count = 0;
        state.reclaim_attempts = 0;
        state.sweep_count = 0;
    }
}

/// Whether `GlobalAlloc::alloc` may run shrinkers (or any other reclaim
/// callback) inline. It does not: a failed global allocation only publishes
/// a background request (`heap::alloc_once_or_request`).
///
/// This is a cross-crate invariant, not a tuning knob. Caches that allocate
/// while holding the very lock their shrinker takes — the filesystem page
/// cache (`narf_filesystem::page_cache`) — `const`-assert it is `false`, so
/// changing the allocator to reclaim inline must flip this flag, which in
/// turn refuses to compile those caches until their lock discipline is
/// revisited. The behaviour itself is pinned by
/// `heap::allocation_failure_tests::smoke_global_alloc_failure_has_no_inline_reclaim_or_retry`,
/// which checks this flag against what the allocator actually did.
pub const GLOBAL_ALLOC_RUNS_SHRINKERS: bool = false;

/// Free up to `target` reclaimable pages for a policy-aware caller under
/// pressure. Returns the number freed.
///
/// ALLOCATION-FREE: kswapd and legacy explicit charge paths can enter while
/// memory is scarce. `GlobalAlloc::alloc` never calls this function because it
/// may run while a shrinker-owned lock is held. Both arms are allocation-free:
///   1. the per-page frame LRU (`reclaim_target_pages`) — reclaims the
///      oldest cold tracked frames first (proper aging), and
///   2. the shrinker path (`shrink_all`) for the remaining deficit —
///      count/scan reclaimers such as the page cache.
///
/// The frame LRU runs first so per-page aging decides eviction order
/// before the coarser shrinkers run; with no frames registered it simply
/// returns 0 and the shrinkers carry the whole target.
pub fn try_to_free(target: usize) -> usize {
    try_to_free_ctx(&ReclaimCtx::global(target))
}

/// [`try_to_free`] with an explicit scope. Both arms are
/// ctx-scoped: a node-scoped pass drains its own LRU shard first
/// (spilling to other shards only when home cannot satisfy the
/// target, per [`reclaim_target_pages_node`]), and the shrinker
/// arm is scan-token serialized. A global pass walks every shard.
pub fn try_to_free_ctx(ctx: &ReclaimCtx) -> usize {
    // Direct reclaim runs under the memalloc scope (Linux `PF_MEMALLOC`
    // during shrink): its allocations may draw the reserve and must not
    // re-enter reclaim, request OOM, or wake kswapd.
    let _scope = crate::context::MemallocScope::reclaim();
    let target = ctx.target_pages;
    if target == 0 {
        return 0;
    }
    let freed = match ctx.node {
        Some(node) => reclaim_target_pages_node(node, target),
        None => reclaim_target_pages(target),
    };
    if freed >= target {
        return freed;
    }
    let freed = freed + shrink_all_ctx(&ctx.with_target(target - freed));
    if freed < target {
        // The clean caches did not cover the target, so what is left of the
        // page cache is dirty or under writeback: have it written, and a
        // later pass can free it.
        wake_flushers();
    }
    freed
}

/// Whether the free pages of the nodes in `constraint` and what could be freed,
/// `unwritten` pages of files among them, are enough for user memory, so that more
/// reclaim is worth it before a process is killed (the watermark check of Linux
/// `should_reclaim_retry`).
pub fn could_reclaim_enough(constraint: Constraint, unwritten: usize) -> bool {
    let zone = crate::frame::default_zone();
    // With `LAST_TRY`: a cache whose lock is taken just now must not read as empty.
    let ctx = ReclaimCtx::global(0).last_try();
    let reclaimable = match constraint.nodes() {
        None => shrinkable_pages_ctx(&ctx),
        Some(nodes) => (0..crate::frame::MAX_NUMA_NODES)
            .filter(|node| (nodes >> node) & 1 != 0)
            .map(|node| {
                let node = Some(node);
                shrinkable_pages_ctx(&ReclaimCtx { node, ..ctx })
            })
            .fold(0usize, usize::saturating_add),
    };
    let reclaimable = reclaimable.saturating_add(unwritten);
    let (free, min) = match constraint.nodes() {
        None => (crate::frame::zone_free(zone), watermark_min_zone(zone)),
        Some(nodes) => (0..crate::frame::MAX_NUMA_NODES)
            .filter(|node| (nodes >> node) & 1 != 0)
            .map(|node| {
                let zone = crate::frame::strict_zone(node);
                (
                    crate::frame::node_zone_free(node, zone),
                    watermark_min_node_zone(node, zone),
                )
            })
            .fold((0, 0), |sum, node| (sum.0 + node.0, sum.1 + node.1)),
    };
    reclaimable != 0 && free.saturating_add(reclaimable) as u64 > min
}

/// The last look for up to `target` pages before the OOM killer is asked: on all
/// nodes, in every cache as a whole, and among pages in active use too (Linux
/// `do_try_to_free_pages` at priority 0). With a `constraint`, as many pages on
/// each of its nodes. Returns the number freed, with a `constraint` on its nodes.
/// For kswapd: it does I/O and may allocate.
pub fn reclaim_last_try(constraint: Constraint, target: usize) -> usize {
    let mut ctx = ReclaimCtx::global(target).last_try();
    ctx.flags = ctx.flags.union(ReclaimFlags::KSWAPD);
    if !crate::swap::has_free_slots() {
        // Pages userspace gave up with MADV_FREE still go.
        ctx.flags = ctx.flags.union(ReclaimFlags::NO_SWAP);
    }
    let Some(nodes) = constraint.nodes() else {
        let freed = try_to_free_ctx(&ctx);
        return freed + reclaim_anon_pages_ctx(&ctx.with_target(target.saturating_sub(freed)));
    };
    // Not every cache knows the node of what it holds, so what counts of them is
    // what the node has more than before.
    (0..crate::frame::MAX_NUMA_NODES)
        .filter(|node| (nodes >> node) & 1 != 0)
        .map(|node| {
            let before = crate::frame::node_free(node);
            ctx.node = Some(node);
            let cache = try_to_free_ctx(&ctx);
            let cache = cache.min(crate::frame::node_free(node).saturating_sub(before));
            cache + reclaim_anon_pages_ctx(&ctx.with_target(target.saturating_sub(cache)))
        })
        .sum()
}

/// Worker-partitioned [`try_to_free_ctx`]: frame-LRU candidates are
/// filtered to this worker's hash buckets and shrinkers to its
/// owned slots, so `workers` kswapd threads reclaim disjoint sets
/// in parallel. `ctx` is the node's kswapd scope (a global ctx
/// partitions node 0's shard). Only worker 0 wakes flushers (one
/// wake per pass, not one per worker).
pub fn try_to_free_worker(ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
    let _scope = crate::context::MemallocScope::reclaim();
    let target = ctx.target_pages;
    if target == 0 || worker >= workers.max(1) {
        return 0;
    }
    let node = ctx.node.unwrap_or(0);
    let freed = reclaim_target_pages_worker(node, target, worker, workers);
    if freed >= target {
        return freed;
    }
    let freed = freed + shrink_all_worker(&ctx.with_target(target - freed), worker, workers);
    if freed < target && worker == 0 {
        wake_flushers();
    }
    freed
}

// ── Flusher wake (dirty page cache) ────────────────────────────────
//
// Reclaim frees only clean cache pages. Linux `shrink_inactive_list` calls
// `wakeup_flusher_threads(WB_REASON_VMSCAN)` when the pages it isolated were
// dirty and not yet queued for I/O; here the page-cache shrinker does not
// offer dirty pages at all, so reclaim coming up short is that signal. The
// writeback machinery lives above this crate (`narf_filesystem::writeback`)
// and registers the wake.

static FLUSHER_WAKE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the hook that starts writeback of dirty page-cache pages on every
/// backing device. It runs on the reclaim path: it must not allocate, wait,
/// or take a lock reclaim's caller may hold.
pub fn set_flusher_wake_hook(hook: fn()) {
    FLUSHER_WAKE_HOOK.store(hook as usize, Ordering::Release);
}

/// Start writeback of dirty page-cache pages, if a hook is installed. Called
/// by [`try_to_free`] when it could not free its target.
pub fn wake_flushers() {
    let p = FLUSHER_WAKE_HOOK.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: `p` was stored by `set_flusher_wake_hook` from a live
        // `fn()`, and `fn()` and `usize` are the same width here.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(p) };
        hook();
    }
}

// ── Pluggable anonymous-memory reclaim (swap) ──────────────────────
//
// `try_to_free` (frame LRU + shrinkers) reclaims in-kernel caches. Anonymous
// USER pages can only be reclaimed by swapping them out, which requires
// enumerating resident user address spaces and issuing swap I/O — knowledge
// this crate lacks (it has no task/scheduler dependency). Mirroring the
// `oom::OomKiller` seam, an upper layer implements `AnonReclaimer` and
// registers it; kswapd calls `reclaim_anon_pages` under watermark pressure.
//
// Unlike `try_to_free`, this runs in kthread (kswapd) context and MAY
// allocate (it builds candidate lists), so it must NEVER be called from the
// allocation-failure path.

/// Pluggable anonymous-memory reclaimer. Implemented by a layer that can
/// enumerate resident user address spaces (the task/scheduler layer) and
/// installed with [`register_anon_reclaimer`]. An out-of-tree crate can
/// supply a different swap policy the same way. See
/// [`AddressSpace::collect_anon_reclaim_candidates`](crate::address_space::AddressSpace::collect_anon_reclaim_candidates)
/// and [`plan_reclaim_ranges`] for the pieces an implementation composes.
pub trait AnonReclaimer: Send + Sync {
    /// Swap out cold anonymous pages toward `ctx.target_pages`,
    /// scoped to `ctx.node`/`ctx.memcg` where the policy can; return
    /// the number of physical pages actually released. Runs in
    /// kswapd (kthread) context and may allocate; must never be
    /// called from the allocation-failure path.
    fn reclaim_anon(&self, ctx: &ReclaimCtx) -> usize;

    /// Worker-partitioned anon reclaim: swap out only ranges whose
    /// address hash bucket this worker owns, toward
    /// `ctx.target_pages`. Default keeps the whole scan on worker 0
    /// (correct, unparallel) until a policy implements the bucket
    /// filter; the in-tree policy does.
    fn reclaim_anon_worker(&self, ctx: &ReclaimCtx, worker: usize, _workers: usize) -> usize {
        if worker == 0 {
            self.reclaim_anon(ctx)
        } else {
            0
        }
    }
}

static ANON_RECLAIMER: IrqSafeSpinLock<Option<&'static dyn AnonReclaimer>> =
    IrqSafeSpinLock::new(None);

/// Install the anonymous-reclaim policy. Intended to be called once at boot;
/// last registration wins.
pub fn register_anon_reclaimer(reclaimer: &'static dyn AnonReclaimer) {
    *ANON_RECLAIMER.lock() = Some(reclaimer);
}

/// True once an anon reclaimer is installed.
pub fn anon_reclaimer_armed() -> bool {
    ANON_RECLAIMER.lock().is_some()
}

/// Ask the installed policy to swap out up to `target_pages` cold anonymous
/// pages; returns the number of physical pages released, or 0 if no policy is
/// installed. kswapd calls this after `try_to_free` when still under the
/// watermark. Safe to call in kthread context (may allocate).
pub fn reclaim_anon_pages(target_pages: usize) -> usize {
    reclaim_anon_pages_ctx(&ReclaimCtx::global(target_pages))
}

/// [`reclaim_anon_pages`] with an explicit scope; kswapd passes
/// its node, and the policy takes pages that lie there alone.
pub fn reclaim_anon_pages_ctx(ctx: &ReclaimCtx) -> usize {
    let _scope = crate::context::MemallocScope::reclaim();
    if ctx.target_pages == 0 {
        return 0;
    }
    // `&'static dyn AnonReclaimer` is Copy, so drop the registry lock before
    // calling into the (possibly allocating) policy.
    let reclaimer = match *ANON_RECLAIMER.lock() {
        Some(r) => r,
        None => return 0,
    };
    reclaimer.reclaim_anon(ctx)
}

/// Worker-partitioned [`reclaim_anon_pages_ctx`] for parallel
/// kswapd: `ctx` carries the node scope and this chunk's target.
pub fn reclaim_anon_pages_worker(ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
    let _scope = crate::context::MemallocScope::reclaim();
    if ctx.target_pages == 0 || worker >= workers.max(1) {
        return 0;
    }
    let reclaimer = match *ANON_RECLAIMER.lock() {
        Some(r) => r,
        None => return 0,
    };
    reclaimer.reclaim_anon_worker(ctx, worker, workers)
}

/// Test-only: clear the installed anon reclaimer so a test's mock never leaks
/// into another test or the live kernel.
#[doc(hidden)]
pub fn __reset_anon_reclaimer_for_test() {
    *ANON_RECLAIMER.lock() = None;
}

/// `AnonReclaimer` seam tests. Always compiled so they register + run under
/// `cargo narf test test`. A mock reclaimer verifies target forwarding, the
/// released-page return, and the unregistered no-op; the registry is cleared
/// after so the mock never leaks into the live kernel.
mod anon_reclaimer_tests {
    use super::{
        __reset_anon_reclaimer_for_test, anon_reclaimer_armed, reclaim_anon_pages,
        reclaim_anon_pages_ctx, register_anon_reclaimer, AnonReclaimer, ReclaimCtx,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static SEEN_TARGET: AtomicUsize = AtomicUsize::new(0);
    static SEEN_NODE: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// Reports it released `min(target, 7)` pages and records the target it saw.
    struct MockAnon;
    impl AnonReclaimer for MockAnon {
        fn reclaim_anon(&self, ctx: &ReclaimCtx) -> usize {
            SEEN_TARGET.store(ctx.target_pages, Ordering::Relaxed);
            SEEN_NODE.store(ctx.node.unwrap_or(usize::MAX), Ordering::Relaxed);
            ctx.target_pages.min(7)
        }
    }
    static MOCK: MockAnon = MockAnon;

    fn smoke_reclaim_anon_dispatch() -> TestResult {
        __reset_anon_reclaimer_for_test();
        let result = (|| {
            // Unregistered: dispatch is a no-op regardless of target.
            if anon_reclaimer_armed() || reclaim_anon_pages(100) != 0 {
                return TestResult::Fail("unregistered anon reclaim should free nothing");
            }
            register_anon_reclaimer(&MOCK);
            if !anon_reclaimer_armed() {
                return TestResult::Fail("register_anon_reclaimer did not arm the seam");
            }
            // Zero target short-circuits before dispatch.
            SEEN_TARGET.store(usize::MAX, Ordering::Relaxed);
            if reclaim_anon_pages(0) != 0 || SEEN_TARGET.load(Ordering::Relaxed) != usize::MAX {
                return TestResult::Fail("zero-target must short-circuit before dispatch");
            }
            // Non-zero: target is forwarded and the released count is returned.
            if reclaim_anon_pages(100) != 7 || SEEN_TARGET.load(Ordering::Relaxed) != 100 {
                return TestResult::Fail("dispatch did not forward target / return released");
            }
            if reclaim_anon_pages(3) != 3 {
                return TestResult::Fail("dispatch did not return min(target, released)");
            }
            // Node scope is forwarded through the ctx (kswapd path).
            if reclaim_anon_pages_ctx(&ReclaimCtx::for_node(3, 100)) != 7
                || SEEN_NODE.load(Ordering::Relaxed) != 3
            {
                return TestResult::Fail("ctx node not forwarded to anon reclaimer");
            }
            TestResult::Pass
        })();
        __reset_anon_reclaimer_for_test();
        result
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_anon_dispatch);
}

/// Swappiness-knob tests. Always compiled so they register + run under
/// `cargo narf test test`. Exercise the default, the [0, 200] clamp, a
/// set/get round-trip, and the pure `split_reclaim_target` balance math;
/// the live value is restored afterwards so the boot default is unperturbed.
mod swappiness_tests {
    use super::{set_swappiness, split_reclaim_target, swappiness, SWAPPINESS_DEFAULT};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_reclaim_swappiness_default_and_roundtrip() -> TestResult {
        let saved = swappiness();
        let result = (|| {
            set_swappiness(SWAPPINESS_DEFAULT);
            if swappiness() != SWAPPINESS_DEFAULT {
                return TestResult::Fail("swappiness default should be 60");
            }
            // Round-trip an in-range value.
            set_swappiness(100);
            if swappiness() != 100 {
                return TestResult::Fail("swappiness set/get should round-trip 100");
            }
            // Boundary values pass through unclamped.
            set_swappiness(0);
            if swappiness() != 0 {
                return TestResult::Fail("swappiness should accept 0");
            }
            set_swappiness(200);
            if swappiness() != 200 {
                return TestResult::Fail("swappiness should accept the 200 ceiling");
            }
            // Above the ceiling clamps down to 200.
            set_swappiness(1000);
            if swappiness() != 200 {
                return TestResult::Fail("swappiness above 200 must clamp to 200");
            }
            TestResult::Pass
        })();
        set_swappiness(saved);
        result
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_swappiness_default_and_roundtrip
    );

    fn smoke_reclaim_swappiness_split_math() -> TestResult {
        // The two shares always sum to the target.
        for &(target, sw) in &[(1000usize, 60u64), (1000, 0), (1000, 200), (37, 90)] {
            let (anon, file) = split_reclaim_target(target, sw);
            if anon + file != target {
                return TestResult::Fail("anon_share + file_share must equal target");
            }
        }
        // swappiness=0 asks for no anon up front; all pressure on file cache.
        let (anon0, file0) = split_reclaim_target(1000, 0);
        if anon0 != 0 || file0 != 1000 {
            return TestResult::Fail("swappiness=0 should put the whole target on file cache");
        }
        // swappiness=200 asks for the whole target as anon.
        let (anon200, file200) = split_reclaim_target(1000, 200);
        if anon200 != 1000 || file200 != 0 {
            return TestResult::Fail("swappiness=200 should put the whole target on anon");
        }
        // Default 60: anon = 1000*60/200 = 300, file = 700.
        let (anon60, file60) = split_reclaim_target(1000, 60);
        if anon60 != 300 || file60 != 700 {
            return TestResult::Fail("swappiness=60 should split 300 anon / 700 file");
        }
        // Above-ceiling swappiness is clamped by the split too.
        let (anon_big, _) = split_reclaim_target(1000, 10_000);
        if anon_big != 1000 {
            return TestResult::Fail("split must clamp swappiness to 200");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_swappiness_split_math);
}

/// Watermark-math tests. Always compiled (not `#[cfg(test)]`) so they
/// register in the in-kernel `narf.tests` section and actually run under
/// `cargo narf test test` — unlike the host-only `#[cfg(test)] mod tests`
/// below. They exercise the pure `compute_watermarks`, so they never
/// touch the live boot-installed watermark globals.
mod watermark_tests {
    use super::{
        compute_watermarks, derive_band, node_watermark_share, WMARK_MIN_CEIL_PAGES,
        WMARK_MIN_FLOOR_PAGES,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_reclaim_watermarks_ordered_and_scaled() -> TestResult {
        // 1 GiB = 262144 pages: min = clamp(4·√262144, ..) = 4·512 = 2048. At
        // the default scale the min/4 floor dominates (total·10/10000 = 262 <
        // 512), so low = 5/4·min, high = 3/2·min.
        let (min, low, high) = compute_watermarks(262_144);
        if min != 2048 {
            return TestResult::Fail("min for 1 GiB should be 2048 pages");
        }
        if low != min * 5 / 4 || high != min * 3 / 2 {
            return TestResult::Fail("low/high must be 5/4·min and 3/2·min at 1 GiB");
        }
        if !(min < low && low < high) {
            return TestResult::Fail("watermarks must be strictly min<low<high");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_watermarks_ordered_and_scaled
    );

    fn smoke_reclaim_watermarks_clamped() -> TestResult {
        // Tiny memory clamps min up to the floor.
        let (min_small, _, _) = compute_watermarks(16);
        if min_small != WMARK_MIN_FLOOR_PAGES {
            return TestResult::Fail("tiny RAM must clamp min to the floor");
        }
        // Huge (but non-overflowing) memory clamps min down to the ceiling and
        // stays ordered. 1<<40 pages: min = 4·2^20 → clamped to the ceiling.
        let (min_huge, low_huge, high_huge) = compute_watermarks(1usize << 40);
        if min_huge != WMARK_MIN_CEIL_PAGES {
            return TestResult::Fail("huge RAM must clamp min to the ceiling");
        }
        if !(min_huge < low_huge && low_huge < high_huge) {
            return TestResult::Fail("clamped watermarks must still be ordered");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_watermarks_clamped);

    fn smoke_reclaim_watermarks_band_math() -> TestResult {
        // The pure band math the min/scale overrides re-derive from. Where the
        // min/4 floor dominates (small total term), low=5/4·min, high=3/2·min.
        let (min, low, high) = derive_band(4096, 262_144, 10);
        if min != 4096 || low != 5120 || high != 6144 {
            return TestResult::Fail("min/4-dominated band should be 4096/5120/6144");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_watermarks_band_math);

    fn smoke_reclaim_watermark_scale_factor() -> TestResult {
        // On large RAM the total·scale/10000 term dominates the min/4 floor, so
        // a bigger scale factor widens the reclaim band (Linux's
        // vm.watermark_scale_factor). 16 GiB = 4194304 pages, min = ceiling
        // (65536): scale 10 → gap = max(16384, 4194) = 16384 (floor); scale
        // 100 → gap = max(16384, 41943) = 41943 (scale wins).
        let (min, total) = (WMARK_MIN_CEIL_PAGES, 4_194_304u64);
        let (_, low10, high10) = derive_band(min, total, 10);
        let (_, low100, high100) = derive_band(min, total, 100);
        if !(low100 > low10 && high100 > high10) {
            return TestResult::Fail("a larger scale factor must raise low/high");
        }
        // high−low == gap, so a larger scale must widen the band.
        if high100 - low100 <= high10 - low10 {
            return TestResult::Fail("a larger scale factor must widen the low..high band");
        }
        if !(min < low100 && low100 < high100) {
            return TestResult::Fail("scaled watermarks must stay ordered");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_watermark_scale_factor);

    fn smoke_reclaim_node_watermark_share() -> TestResult {
        // A node's share of a global watermark is proportional to its fraction
        // of managed RAM: a 25%-of-RAM node gets 25% of the watermark, and the
        // shares of a full partition sum back to the global value.
        if node_watermark_share(1000, 250, 1000) != 250 {
            return TestResult::Fail("25%-of-RAM node should get 25% of the watermark");
        }
        let a = node_watermark_share(1000, 250, 1000);
        let b = node_watermark_share(1000, 750, 1000);
        if a + b != 1000 {
            return TestResult::Fail("per-node shares of a full partition must sum to global");
        }
        // Degenerate inputs are 0 (unset watermark / empty machine), never a
        // divide-by-zero.
        if node_watermark_share(0, 250, 1000) != 0 || node_watermark_share(1000, 250, 0) != 0 {
            return TestResult::Fail("zero global or zero grand-total must yield 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_node_watermark_share);
}

/// Pure range-planner tests, registered in the in-kernel test image.
mod range_planner_tests {
    use super::{plan_reclaim_ranges, ReclaimRangeCandidate, PSS_UNITS_PER_PAGE};
    use crate::{PhysAddr, VirtAddr};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn candidate(
        base: u64,
        pages: usize,
        mapcount: u32,
        expected_free_pages: usize,
        age: u8,
        locked: bool,
    ) -> ReclaimRangeCandidate {
        ReclaimRangeCandidate {
            address_space_root: PhysAddr::new(0x1000),
            base: VirtAddr::new(base),
            pages,
            mapcount,
            expected_free_pages,
            age,
            locked,
        }
    }

    fn smoke_reclaim_range_plan_private_target() -> TestResult {
        let candidates = [
            candidate(0x40_0000, 8, 1, 8, 5, false),
            candidate(0x50_0000, 8, 1, 8, 0, false),
        ];
        let plan = plan_reclaim_ranges(&candidates, 4, 16);
        if plan.ranges.len() != 1 || plan.ranges[0].base != VirtAddr::new(0x50_0000) {
            return TestResult::Fail("planner must select the coldest range first");
        }
        if plan.ranges[0].pages != 4
            || plan.expected_free_pages != 4
            || plan.selected_pss_units != 4 * PSS_UNITS_PER_PAGE
        {
            return TestResult::Fail("private range should stop exactly at the target");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_range_plan_private_target);

    fn smoke_reclaim_range_plan_pss_sizes_shared_scan() -> TestResult {
        // Eight mapped pages with mapcount four account for two pages of PSS.
        // Reverse-map coverage predicts that evicting the whole range releases
        // two unique physical pages, so both stop conditions agree at 8 VAs.
        let candidates = [candidate(0x60_0000, 8, 4, 2, 0, false)];
        let plan = plan_reclaim_ranges(&candidates, 2, 16);
        if plan.ranges.len() != 1 || plan.ranges[0].pages != 8 {
            return TestResult::Fail("PSS sizing should retain the complete shared scan");
        }
        if plan.selected_pss_units != 2 * PSS_UNITS_PER_PAGE || plan.expected_free_pages != 2 {
            return TestResult::Fail("PSS and physical-yield accounting diverged");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_range_plan_pss_sizes_shared_scan
    );

    fn smoke_reclaim_range_plan_skips_phantom_yield() -> TestResult {
        let candidates = [
            // A single shared alias has PSS but cannot release its backing.
            candidate(0x70_0000, 16, 4, 0, 0, false),
            candidate(0x80_0000, 4, 1, 4, 1, true),
            candidate(0x90_0001, 4, 1, 4, 2, false),
            candidate(0xa0_0000, 4, 1, 4, 3, false),
        ];
        let plan = plan_reclaim_ranges(&candidates, 3, 64);
        if plan.ranges.len() != 1 || plan.ranges[0].base != VirtAddr::new(0xa0_0000) {
            return TestResult::Fail("planner selected locked, unaligned, or zero-yield range");
        }
        if plan.expected_free_pages != 3 || plan.scanned_pages != 28 {
            return TestResult::Fail("planner target or scan accounting is wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_range_plan_skips_phantom_yield
    );
}

/// Shrinker-registry tests. Always compiled so they register + run under
/// `cargo narf test test`. The proportional scan is exercised against a private
/// snapshot so live production shrinkers are neither invoked nor removed.
mod shrinker_tests {
    use super::{
        __register_shrinker_first_for_test, __reset_shrinkers_for_test,
        __unregister_shrinker_for_test, claim_scan_token, drop_caches, register_shrinker,
        release_scan_token, shrink_snapshot, Holds, ReclaimCtx, Shrinker, MAX_SHRINKERS,
    };
    use crate::vmstat::{events, VmEvent};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static MOCK_AVAIL: AtomicUsize = AtomicUsize::new(0);

    fn mock_count(_ctx: &ReclaimCtx) -> usize {
        MOCK_AVAIL.load(Ordering::Relaxed)
    }

    fn mock_scan(_ctx: &ReclaimCtx, nr: usize) -> usize {
        let mut freed = 0usize;
        while freed < nr {
            let cur = MOCK_AVAIL.load(Ordering::Relaxed);
            if cur == 0 {
                break;
            }
            let take = core::cmp::min(nr - freed, cur);
            if MOCK_AVAIL
                .compare_exchange(cur, cur - take, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                freed += take;
            }
        }
        freed
    }

    /// 1 written to `vm.drop_caches` drops the pages of files, and 2 what the caches of
    /// the kernel have.
    fn smoke_drop_caches_by_kind() -> TestResult {
        for (what, holds, other, event) in [
            (1, Holds::File, Holds::Heap, VmEvent::DropPagecache),
            (2, Holds::Heap, Holds::File, VmEvent::DropSlab),
        ] {
            let before = events(event);
            let mut left = [0usize; 2];
            for (left, holds) in left.iter_mut().zip([holds, other]) {
                MOCK_AVAIL.store(50, Ordering::Relaxed);
                if !__register_shrinker_first_for_test(Shrinker {
                    name: "drop-caches-test",
                    holds,
                    count: mock_count,
                    scan: mock_scan,
                }) {
                    return TestResult::Fail("test shrinker registry was full");
                }
                drop_caches(what);
                __unregister_shrinker_for_test("drop-caches-test");
                *left = MOCK_AVAIL.load(Ordering::Relaxed);
            }
            if left != [0, 50] {
                return TestResult::Fail("vm.drop_caches does not tell the caches apart");
            }
            if events(event) != before + 2 {
                return TestResult::Fail("a write to vm.drop_caches is not counted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_drop_caches_by_kind);

    fn smoke_reclaim_shrinker_page_budget() -> TestResult {
        MOCK_AVAIL.store(100, Ordering::Relaxed);
        let mock = Shrinker {
            name: "memory-mock-test",
            holds: Holds::Other,
            count: mock_count,
            scan: mock_scan,
        };
        let mut snap = [None; MAX_SHRINKERS];
        snap[0] = Some(mock);
        if shrink_snapshot(&snap, &ReclaimCtx::global(30)) != 30
            || MOCK_AVAIL.load(Ordering::Relaxed) != 70
        {
            return TestResult::Fail("30-page shrink budget was not enforced exactly");
        }
        // An over-large target may drain the cache, but the reported return is
        // still the number of base pages actually released.
        if shrink_snapshot(&snap, &ReclaimCtx::global(1000)) != 70
            || MOCK_AVAIL.load(Ordering::Relaxed) != 0
        {
            return TestResult::Fail("over-target page shrink did not report actual release");
        }
        if shrink_snapshot(&snap, &ReclaimCtx::global(0)) != 0 {
            return TestResult::Fail("zero page budget should be a no-op");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_shrinker_page_budget);

    fn production_count(_ctx: &ReclaimCtx) -> usize {
        1
    }

    fn production_scan(_ctx: &ReclaimCtx, nr: usize) -> usize {
        nr.min(1)
    }

    fn smoke_reclaim_test_cleanup_preserves_live_registry() -> TestResult {
        const LIVE: &str = "memory-production-sentinel";
        const TEST: &str = "memory-registry-test";
        register_shrinker(Shrinker {
            name: LIVE,
            holds: Holds::Other,
            count: production_count,
            scan: production_scan,
        });
        if !__register_shrinker_first_for_test(Shrinker {
            name: TEST,
            holds: Holds::Other,
            count: mock_count,
            scan: mock_scan,
        }) {
            let _ = __unregister_shrinker_for_test(LIVE);
            return TestResult::Fail("test registry had no free slot");
        }
        // Compatibility cleanup may remove test-owned names, but must leave
        // every production name in place.
        __reset_shrinkers_for_test();
        let live_survived = __unregister_shrinker_for_test(LIVE);
        let test_survived = __unregister_shrinker_for_test(TEST);
        if !live_survived {
            return TestResult::Fail("test cleanup erased a live production shrinker");
        }
        if test_survived {
            return TestResult::Fail("test cleanup left its scoped mock registered");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_test_cleanup_preserves_live_registry
    );

    static SECOND_AVAIL: AtomicUsize = AtomicUsize::new(0);
    static SECOND_SHARE: AtomicUsize = AtomicUsize::new(0);

    fn second_count(_ctx: &ReclaimCtx) -> usize {
        SECOND_AVAIL.load(Ordering::Relaxed)
    }

    fn second_scan(_ctx: &ReclaimCtx, nr: usize) -> usize {
        SECOND_SHARE.store(nr, Ordering::Relaxed);
        let freed = nr.min(SECOND_AVAIL.load(Ordering::Relaxed));
        SECOND_AVAIL.fetch_sub(freed, Ordering::Relaxed);
        freed
    }

    // Scan token: a shrinker claimed by a concurrent pass is
    // skipped, shares are proportional over claimed shrinkers
    // only, and normal proportional splitting resumes after release.
    fn smoke_reclaim_shrinker_scan_token_and_proportional() -> TestResult {
        MOCK_AVAIL.store(75, Ordering::Relaxed);
        SECOND_AVAIL.store(25, Ordering::Relaxed);
        SECOND_SHARE.store(0, Ordering::Relaxed);
        let mut snap = [None; MAX_SHRINKERS];
        snap[0] = Some(Shrinker {
            name: "memory-mock-test",
            holds: Holds::Other,
            count: mock_count,
            scan: mock_scan,
        });
        snap[1] = Some(Shrinker {
            name: "memory-second-test",
            holds: Holds::Other,
            count: second_count,
            scan: second_scan,
        });
        // Simulate a concurrent pass holding slot 0's token: this
        // pass must skip it entirely and give slot 1 the full
        // target (proportional over claimed = 25/25).
        if !claim_scan_token(0) {
            return TestResult::Fail("scan token slot 0 unexpectedly held");
        }
        let freed = shrink_snapshot(&snap, &ReclaimCtx::for_node(1, 10));
        release_scan_token(0);
        if freed != 10 || MOCK_AVAIL.load(Ordering::Relaxed) != 75 {
            return TestResult::Fail("busy shrinker was not skipped");
        }
        if SECOND_SHARE.load(Ordering::Relaxed) != 10 {
            return TestResult::Fail("skipped shrinker ate proportional budget");
        }
        // Released: 75:15 remaining, target 36 -> shares 30 and 6.
        SECOND_AVAIL.store(15, Ordering::Relaxed);
        let freed = shrink_snapshot(&snap, &ReclaimCtx::for_node(0, 36));
        if freed != 36
            || MOCK_AVAIL.load(Ordering::Relaxed) != 45
            || SECOND_AVAIL.load(Ordering::Relaxed) != 9
        {
            return TestResult::Fail("proportional shares broken after token release");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_shrinker_scan_token_and_proportional
    );
}

/// Frame-LRU ↔ `try_to_free` integration tests. Always compiled so they
/// register + run under `cargo narf test test`. (The crate's `#[cfg(test)] mod
/// tests` cannot link on the host — it references kernel-only symbols such
/// as `__text_start` — so those host-only tests never execute anywhere;
/// this module gives the direct-reclaim path real in-kernel coverage.)
/// Exercises the allocation-free `reclaim_target_pages` batch path through
/// the `try_to_free` entry point, including the multi-batch loop. Resets only
/// its private fake LRU pages; live shrinkers remain registered and untouched.
mod frame_lru_tests {
    use super::{
        __reset_lru_for_test, lru_stats, lru_stats_node, mark_accessed, reclaim_goal_node,
        reclaim_target_pages, reclaim_target_pages_node, register_page, try_to_free,
        unregister_page, PageEntry, PageHandle, PhysAddr, ReclaimFn, ReclaimOutcome,
    };
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn handler_always_freed(_phys: PhysAddr) -> ReclaimOutcome {
        ReclaimOutcome::Freed
    }

    fn mk_entry(phys_raw: u64, reclaim_fn: ReclaimFn) -> PageEntry {
        PageEntry::new(PhysAddr::new(phys_raw), reclaim_fn).with_node(0)
    }

    fn smoke_try_to_free_drains_frame_lru() -> TestResult {
        __reset_lru_for_test();
        // More pages than one BATCH (8) so try_to_free must loop the
        // allocation-free batch path across a batch boundary.
        for i in 0..10 {
            let _ = register_page(mk_entry(0x30_0000 + i * 0x1000, handler_always_freed));
        }
        let result = (|| {
            if lru_stats().inactive != 10 {
                return TestResult::Fail("setup: expected 10 inactive pages");
            }
            // With no shrinkers registered the whole target comes from the
            // frame LRU. Ask for 2 — get exactly 2; the shrinker arm isn't
            // reached because the LRU already satisfies the target.
            if try_to_free(2) != 2 {
                return TestResult::Fail("try_to_free did not free 2 from the frame LRU");
            }
            if lru_stats().total != 8 {
                return TestResult::Fail("try_to_free left the wrong tracked count");
            }
            // Ask for exactly the remaining pages, spanning the 8-page batch
            // boundary without applying pressure to unrelated live shrinkers.
            if try_to_free(8) != 8 {
                return TestResult::Fail("try_to_free did not drain across batches");
            }
            if lru_stats().total != 0 {
                return TestResult::Fail("frame LRU not fully drained");
            }
            // Zero target is a no-op.
            if try_to_free(0) != 0 {
                return TestResult::Fail("try_to_free(0) should be a no-op");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!("memory/reclaim", smoke_try_to_free_drains_frame_lru);

    /// Registration growth is preallocated outside the shard lock:
    /// after registering past the initial capacity, both lists and
    /// the slot buffer hold room for every tracked page, so list
    /// transfers never reallocate under the lock.
    fn smoke_lru_register_preallocates_growth() -> TestResult {
        __reset_lru_for_test();
        let mut handles = [PageHandle::NONE; 40];
        for (i, handle) in handles.iter_mut().enumerate() {
            *handle = register_page(mk_entry(
                0x40_0000 + i as u64 * 0x1000,
                handler_always_freed,
            ));
        }
        let room = {
            let state = super::shard(0).lock();
            state.slots.capacity() >= state.slots.len()
                && state.active.capacity() >= state.slots.len()
                && state.inactive.capacity() >= state.slots.len()
        };
        for handle in handles {
            super::mark_accessed(handle);
        }
        let stats = lru_stats_node(0);
        __reset_lru_for_test();
        if !room {
            return TestResult::Fail("LRU buffers do not cover the tracked pages");
        }
        if stats.active != 40 || stats.total != 40 {
            return TestResult::Fail("LRU promotion lost pages");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_lru_register_preallocates_growth);

    /// A hotplug recompute re-derives the band from the live zone
    /// totals and keeps an operator `min` override instead of
    /// silently returning to auto-sizing.
    fn smoke_hotplug_watermark_recompute_keeps_override() -> TestResult {
        use super::{
            init_watermarks_from_allocator, lowmem_reserve_pages,
            recompute_watermarks_after_hotplug, set_min_free_pages, watermark_high, watermark_low,
            watermark_min, WMARK_TOTAL_PAGES,
        };
        let saved_reserve = lowmem_reserve_pages();
        set_min_free_pages(2048);
        recompute_watermarks_after_hotplug();
        let totals_live = WMARK_TOTAL_PAGES[super::Zone::Dma32.index()].load(Ordering::Relaxed)
            == crate::frame::zone_total(super::Zone::Dma32) as u64
            && WMARK_TOTAL_PAGES[super::Zone::Normal.index()].load(Ordering::Relaxed)
                == crate::frame::zone_total(super::Zone::Normal) as u64;
        let band = (watermark_min(), watermark_low(), watermark_high());
        // Restore the boot band and reserve for later tests.
        init_watermarks_from_allocator();
        super::__set_lowmem_reserve_pages_for_test(saved_reserve);
        if !totals_live {
            return TestResult::Fail("hotplug recompute did not adopt live zone totals");
        }
        if band.0 < 2048 || band.1 <= band.0 || band.2 <= band.1 {
            return TestResult::Fail("hotplug recompute dropped the min override");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_hotplug_watermark_recompute_keeps_override
    );

    // ── Oldest-first orientation + callback-window routing ────
    //
    // Registration order A, B, C must reclaim A first (front of
    // inactive), not C. The pre-fix pop_back evicted newest first.
    static ORDER: [AtomicU64; 4] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    static ORDER_LEN: AtomicUsize = AtomicUsize::new(0);

    fn handler_record_order(phys: PhysAddr) -> ReclaimOutcome {
        let i = ORDER_LEN.fetch_add(1, Ordering::Relaxed);
        if i < ORDER.len() {
            ORDER[i].store(phys.raw(), Ordering::Relaxed);
        }
        ReclaimOutcome::Freed
    }

    fn smoke_reclaim_oldest_first_abc() -> TestResult {
        __reset_lru_for_test();
        ORDER_LEN.store(0, Ordering::Relaxed);
        let _a = register_page(mk_entry(0xA0_0000, handler_record_order));
        let _b = register_page(mk_entry(0xB0_0000, handler_record_order));
        let _c = register_page(mk_entry(0xC0_0000, handler_record_order));
        let result = (|| {
            if reclaim_target_pages(1) != 1 {
                return TestResult::Fail("reclaim 1 should free 1");
            }
            if ORDER[0].load(Ordering::Relaxed) != 0xA0_0000 {
                return TestResult::Fail("oldest (A) must be reclaimed first");
            }
            if reclaim_target_pages(2) != 2 {
                return TestResult::Fail("reclaim 2 should free B and C");
            }
            if ORDER[1].load(Ordering::Relaxed) != 0xB0_0000
                || ORDER[2].load(Ordering::Relaxed) != 0xC0_0000
            {
                return TestResult::Fail("reclaim order must be A, B, C");
            }
            if lru_stats().total != 0 {
                return TestResult::Fail("all pages should be gone");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_oldest_first_abc);

    // Re-entrant handlers: the handler receives only `phys`, so the
    // fixture stashes its own handle in a static before reclaiming.
    static REENTRANT_HANDLE: AtomicU64 = AtomicU64::new(0);
    static REENTRANT_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn reentrant_handle() -> PageHandle {
        PageHandle(REENTRANT_HANDLE.load(Ordering::Relaxed))
    }

    fn handler_accessed_then_dirty(_phys: PhysAddr) -> ReclaimOutcome {
        REENTRANT_CALLS.fetch_add(1, Ordering::Relaxed);
        mark_accessed(reentrant_handle());
        ReclaimOutcome::Dirty
    }

    fn handler_accessed_then_freed(_phys: PhysAddr) -> ReclaimOutcome {
        REENTRANT_CALLS.fetch_add(1, Ordering::Relaxed);
        mark_accessed(reentrant_handle());
        ReclaimOutcome::Freed
    }

    fn handler_unregister_then_dirty(_phys: PhysAddr) -> ReclaimOutcome {
        REENTRANT_CALLS.fetch_add(1, Ordering::Relaxed);
        unregister_page(reentrant_handle());
        ReclaimOutcome::Dirty
    }

    fn smoke_reclaim_reentrant_mark_accessed() -> TestResult {
        __reset_lru_for_test();
        REENTRANT_CALLS.store(0, Ordering::Relaxed);
        let h = register_page(mk_entry(0xD0_0000, handler_accessed_then_dirty));
        REENTRANT_HANDLE.store(h.raw(), Ordering::Relaxed);
        let result = (|| {
            // Dirty survivor accessed during callback: promoted to
            // active exactly once, not on both lists.
            if reclaim_target_pages(1) != 0 {
                return TestResult::Fail("dirty page must not count as freed");
            }
            let st = lru_stats();
            if st.active != 1 || st.inactive != 0 || st.total != 1 {
                return TestResult::Fail("accessed survivor must be active-only, once");
            }
            // And it must not be re-selected from inactive.
            if reclaim_target_pages(1) != 0 || REENTRANT_CALLS.load(Ordering::Relaxed) != 1 {
                return TestResult::Fail("promoted page must not be re-reclaimed");
            }
            unregister_page(h);
            if lru_stats().total != 0 {
                return TestResult::Fail("unregister after promotion must drop it");
            }
            // Accessed-then-Freed: no phantom left on active.
            let h2 = register_page(mk_entry(0xD0_1000, handler_accessed_then_freed));
            REENTRANT_HANDLE.store(h2.raw(), Ordering::Relaxed);
            if reclaim_target_pages(1) != 1 {
                return TestResult::Fail("freed page should count");
            }
            let st = lru_stats();
            if st.active != 0 || st.inactive != 0 || st.total != 0 {
                return TestResult::Fail("freed page left a phantom handle");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_reentrant_mark_accessed);

    fn smoke_reclaim_reentrant_unregister() -> TestResult {
        __reset_lru_for_test();
        REENTRANT_CALLS.store(0, Ordering::Relaxed);
        let h = register_page(mk_entry(0xE0_0000, handler_unregister_then_dirty));
        REENTRANT_HANDLE.store(h.raw(), Ordering::Relaxed);
        let _other = register_page(mk_entry(0xE0_1000, handler_always_freed));
        let result = (|| {
            // Oldest is the re-entrant page: Dirty + unregister
            // during callback drops the slot, never re-queues.
            if reclaim_target_pages(1) != 0 {
                return TestResult::Fail("dirty+unregistered must not count as freed");
            }
            let st = lru_stats();
            if st.total != 1 || st.inactive != 1 || st.active != 0 {
                return TestResult::Fail("unregistered survivor left phantom/duplicate");
            }
            // Next reclaim frees the other page; handler runs once.
            if reclaim_target_pages(1) != 1 {
                return TestResult::Fail("remaining page should free");
            }
            if REENTRANT_CALLS.load(Ordering::Relaxed) != 1 || lru_stats().total != 0 {
                return TestResult::Fail("double reclaim_fn or leftover page");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_reentrant_unregister);

    fn mk_entry_node(phys_raw: u64, node: usize, reclaim_fn: ReclaimFn) -> PageEntry {
        PageEntry::new(PhysAddr::new(phys_raw), reclaim_fn).with_node(node)
    }

    // Node-scoped reclaim drains its own shard first and touches
    // another node only when home cannot satisfy the target.
    fn smoke_reclaim_node_shard_isolation_and_spill() -> TestResult {
        __reset_lru_for_test();
        let _n0a = register_page(mk_entry_node(0x10_0000, 0, handler_always_freed));
        let _n0b = register_page(mk_entry_node(0x10_1000, 0, handler_always_freed));
        let _n1a = register_page(mk_entry_node(0x11_0000, 1, handler_always_freed));
        let result = (|| {
            if lru_stats_node(0).total != 2 || lru_stats_node(1).total != 1 {
                return TestResult::Fail("attribution did not shard by node");
            }
            // Node 1 target 1: frees its own, node 0 untouched.
            if reclaim_target_pages_node(1, 1) != 1 {
                return TestResult::Fail("node1 reclaim should free 1");
            }
            if lru_stats_node(0).total != 2 || lru_stats_node(1).total != 0 {
                return TestResult::Fail("node1 reclaim touched node0 shard");
            }
            // Node 1 again: home empty, spills to node 0.
            if reclaim_target_pages_node(1, 1) != 1 || lru_stats_node(0).total != 1 {
                return TestResult::Fail("empty home shard must spill");
            }
            // Per-node watermark goal: an empty/unknown node has no
            // RAM share, so its goal is 0; node 0's goal is finite
            // and reclaiming toward it never over-frees the shard.
            if reclaim_goal_node(usize::MAX / 2) != 0 {
                return TestResult::Fail("unknown node goal must be 0");
            }
            let goal = reclaim_goal_node(0);
            let freed = reclaim_target_pages_node(0, goal.max(1));
            if freed > 1 || lru_stats().total != 1 - freed {
                return TestResult::Fail("goal-scoped reclaim over-freed");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_node_shard_isolation_and_spill
    );

    static NESTED_CALLS: AtomicUsize = AtomicUsize::new(0);
    static NESTED_FREED_OTHER: AtomicUsize = AtomicUsize::new(0);
    static NESTED_FREED_SELF: AtomicUsize = AtomicUsize::new(0);

    // While node 0's page is in-flight, reclaim node 1 (progress on
    // another shard, no global lock) and re-enter node 0 (must not
    // re-select the in-flight page: no double reclaim_fn).
    fn handler_nested_cross_node(_phys: PhysAddr) -> ReclaimOutcome {
        NESTED_CALLS.fetch_add(1, Ordering::Relaxed);
        NESTED_FREED_OTHER.store(reclaim_target_pages_node(1, 1), Ordering::Relaxed);
        NESTED_FREED_SELF.store(reclaim_target_pages_node(0, 1), Ordering::Relaxed);
        ReclaimOutcome::Freed
    }

    fn smoke_reclaim_shards_concurrent_progress_no_double() -> TestResult {
        __reset_lru_for_test();
        NESTED_CALLS.store(0, Ordering::Relaxed);
        let _n0 = register_page(mk_entry_node(0x12_0000, 0, handler_nested_cross_node));
        let _n1 = register_page(mk_entry_node(0x12_1000, 1, handler_always_freed));
        let result = (|| {
            if reclaim_target_pages_node(0, 1) != 1 {
                return TestResult::Fail("outer node0 reclaim should free 1");
            }
            if NESTED_FREED_OTHER.load(Ordering::Relaxed) != 1 {
                return TestResult::Fail("nested node1 reclaim made no progress");
            }
            if NESTED_FREED_SELF.load(Ordering::Relaxed) != 0 {
                return TestResult::Fail("in-flight page re-selected (double reclaim)");
            }
            if NESTED_CALLS.load(Ordering::Relaxed) != 1 || lru_stats().total != 0 {
                return TestResult::Fail("handler ran twice or pages leaked");
            }
            TestResult::Pass
        })();
        __reset_lru_for_test();
        result
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_shards_concurrent_progress_no_double
    );
}

/// Reclaim handler outcome. The owner reports back what happened
/// when we asked it to give the page up.
///
/// We treat these the same way EELRU §4 describes the
/// "non-resident referenced" / "resident referenced" cases: the
/// subsystem trusts the owner's report and updates list membership
/// (or refuses to retry for a while) accordingly.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReclaimOutcome {
    /// Page was successfully reclaimed: handler dropped its
    /// reference and the underlying frame is now free (or has been
    /// promised to be freed before the next sweep). The subsystem
    /// drops the page from tracking.
    Freed,
    /// Page is dirty — handler needs to write it back first. The
    /// subsystem leaves the page on `inactive` but flagged DIRTY so
    /// a future writeback pass can drain it.
    Dirty,
    /// Page is wired / pinned right now (DMA in flight, page-table
    /// page, kernel-stack page, etc.). The subsystem leaves it on
    /// the list — a pin is presumed transient and a later sweep
    /// will retry.
    Locked,
    /// Owner can't free the page directly but is willing to have
    /// the kernel hand it to the installed `Pager` for paging-out.
    /// Wave C of the pluggable-policy pass: the reclaim loop calls
    /// `pager::page_out_via_installed(phys, flags)`; on `Ok` the
    /// page is considered handed off. See `crate::pager` for the
    /// trait contract.
    ///
    /// The loop does **not** free the frame or maintain a
    /// `(owner, phys) → SwapSlot` side-table: without reverse
    /// mappings it cannot retire the owner's translations or tell
    /// the owner where the bytes went, so freeing would be a
    /// use-after-free. A slot minted by a real pager is therefore
    /// discarded immediately rather than leaked, and the page
    /// stays tracked for a later sweep.
    ///
    /// The **live**, batched swap path now lives in `crate::swap` plus
    /// `AddressSpace::swap_out_reclaim_plan`: it writes a selected run in one
    /// backend call, transfers Region/PTE ownership, invalidates once, and
    /// faults consecutive leaves back through `swap_in_batch`. This per-phys
    /// seam still lacks reverse mappings; callers with rmap/VMA context feed
    /// `plan_reclaim_ranges` and the AddressSpace executor.
    DeferToPager,
}

/// Signature of a page-reclaim handler. Receives the page's
/// physical address; returns what happened. The handler is called
/// from a context that holds **no** reclaim-subsystem locks (we
/// drop the list lock before invoking), so the handler is free to
/// acquire its own locks, allocate from the slab, etc. — but it
/// must not call back into this module synchronously or it will
/// deadlock against the outer `reclaim_target_pages` loop on the
/// stats counters.
///
/// The handler is `fn`, not `Fn`, so handlers live in `.rodata`
/// and the page-entry struct stays `Copy`. Owners that need per-
/// page state encode it in the page itself (e.g. a header at the
/// start of the page) or in a side-table keyed by `phys`.
pub type ReclaimFn = fn(phys: PhysAddr) -> ReclaimOutcome;

/// Bit flags on a tracked page. Designed to be sampled from the
/// PTE A/D bits by an arch-specific sweep, but Stage-1 leaves the
/// PTE walk to the caller and accepts pushed bits.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageFlags(u8);

impl PageFlags {
    /// Page was accessed since the last sweep. PTE-A on x86_64,
    /// PTE-AF on aarch64. Promotion signal.
    pub const ACCESSED: PageFlags = PageFlags(1 << 0);
    /// Page was written since the last sweep. PTE-D. Pages with
    /// DIRTY set must go through writeback before they can be
    /// `Freed` by their handler.
    pub const DIRTY: PageFlags = PageFlags(1 << 1);
    /// Page is currently pinned. The reclaimer will skip locked
    /// pages on the inactive scan.
    pub const LOCKED: PageFlags = PageFlags(1 << 2);
    /// Page is on the `active` list (vs `inactive`). Kept in flags
    /// rather than computed so a handler reading flags out-of-band
    /// can tell at a glance.
    pub const ON_ACTIVE: PageFlags = PageFlags(1 << 3);
    /// Internal: isolated for an in-flight `reclaim_fn` callback,
    /// on neither list. `mark_accessed`/`unregister_page` during
    /// the callback record intent; the outcome router applies it.
    pub const RECLAIMING: PageFlags = PageFlags(1 << 4);
    /// Internal: `unregister_page` ran during the callback; slot
    /// is dropped at outcome time, handle never re-queued.
    pub const PENDING_UNREGISTER: PageFlags = PageFlags(1 << 5);

    /// Empty flag set.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }
    /// Raw bits, for diagnostics.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }
    /// Are any of `other`'s bits set in `self`?
    #[inline]
    pub const fn contains(self, other: PageFlags) -> bool {
        (self.0 & other.0) == other.0
    }
    /// Bitwise-or, returning a new flag set.
    #[inline]
    pub const fn union(self, other: PageFlags) -> PageFlags {
        PageFlags(self.0 | other.0)
    }
    /// Clear the bits in `other` from `self`.
    #[inline]
    pub const fn without(self, other: PageFlags) -> PageFlags {
        PageFlags(self.0 & !other.0)
    }
}

impl core::ops::BitOr for PageFlags {
    type Output = PageFlags;
    #[inline]
    fn bitor(self, rhs: PageFlags) -> PageFlags {
        self.union(rhs)
    }
}

/// One tracked page. Constructed via [`PageEntry::new`] (node
/// derived from the physical address) and handed to
/// `register_page`. Once registered, callers manipulate it via the
/// returned `PageHandle`.
#[derive(Copy, Clone, Debug)]
pub struct PageEntry {
    /// Physical address of the page (4 KiB-aligned).
    pub phys: PhysAddr,
    /// Reclaim handler. See `ReclaimFn`.
    pub reclaim_fn: ReclaimFn,
    /// Current flags. Boot value is typically `empty()` (cold) or
    /// `ACCESSED` (newly faulted in).
    pub flags: PageFlags,
    /// Aging counter. Decremented by `reclaim_sweep` on pages that
    /// didn't see an access this sweep; reset to `INITIAL_AGE` on
    /// access.
    pub age: u8,
    /// NUMA node this page belongs to — attribution at registration
    /// time, selecting the LRU shard. `register_page` clamps an
    /// out-of-range node to the phys-derived node.
    pub node: usize,
    /// Memcg this page is charged to; 0 = root. Attribution only
    /// until memcg-scoped reclaim lands (tracker #3822 remainder);
    /// recorded now so the shard layout doesn't change again.
    pub memcg: u64,
}

impl PageEntry {
    /// Cold entry for `phys`, attributed to the node that owns the
    /// frame (`frame::node_for_phys`) and the root memcg.
    pub fn new(phys: PhysAddr, reclaim_fn: ReclaimFn) -> Self {
        Self {
            phys,
            reclaim_fn,
            flags: PageFlags::empty(),
            age: INITIAL_AGE,
            node: crate::frame::node_for_phys(phys.raw()),
            memcg: 0,
        }
    }

    /// Override node attribution (e.g. a cache that knows its pages
    /// were allocated on a specific node).
    pub fn with_node(mut self, node: usize) -> Self {
        self.node = node;
        self
    }

    /// Override memcg attribution.
    pub fn with_memcg(mut self, memcg: u64) -> Self {
        self.memcg = memcg;
        self
    }
}

/// Default age assigned when a page joins the LRU or is observed
/// to be `ACCESSED`. The sweep decrements toward zero.
pub const INITIAL_AGE: u8 = 7;

/// Demotion threshold — pages with `age == 0` are demoted from
/// `active` to `inactive` on the next sweep.
pub const DEMOTE_AT_AGE: u8 = 0;

/// Number of LRU shards: one per NUMA node (Linux lruvec-per-node,
/// minus the memcg dimension until charging lands).
pub const MAX_LRU_SHARDS: usize = crate::frame::MAX_NUMA_NODES;

// Handle encoding reserves 4 node bits.
const _: () = assert!(MAX_LRU_SHARDS <= 16);

/// Opaque handle that identifies a registered page.
///
/// Encoding: `[node:4][generation:28][slot index:32]`. The node
/// bits route `mark_accessed` / `unregister_page` straight to the
/// owning shard lock — no global lookup — and the generation
/// invalidates stale handles when a slot is reused, so a handle
/// that races reclaim can never alias a different page.
/// `PageHandle::NONE` (generation 0) never refers to a page.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct PageHandle(u64);

const HANDLE_INDEX_BITS: u32 = 32;
const HANDLE_GEN_BITS: u32 = 28;
const HANDLE_GEN_SHIFT: u32 = HANDLE_INDEX_BITS;
const HANDLE_NODE_SHIFT: u32 = HANDLE_INDEX_BITS + HANDLE_GEN_BITS;
const HANDLE_GEN_MASK: u64 = (1u64 << HANDLE_GEN_BITS) - 1;

impl PageHandle {
    /// Sentinel handle that never refers to a registered page.
    pub const NONE: PageHandle = PageHandle(0);

    /// Raw representation. For diagnostics only; do not rely on
    /// the encoding.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Shard (NUMA node) this handle routes to, if well-formed.
    #[inline]
    pub const fn node(self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let node = (self.0 >> HANDLE_NODE_SHIFT) as usize;
        if node < MAX_LRU_SHARDS {
            Some(node)
        } else {
            None
        }
    }

    const fn encode(node: usize, generation: u32, index: usize) -> Self {
        PageHandle(
            ((node as u64) << HANDLE_NODE_SHIFT)
                | (((generation as u64) & HANDLE_GEN_MASK) << HANDLE_GEN_SHIFT)
                | (index as u64 & 0xffff_ffff),
        )
    }

    const fn index(self) -> usize {
        (self.0 & 0xffff_ffff) as usize
    }

    const fn generation(self) -> u32 {
        ((self.0 >> HANDLE_GEN_SHIFT) & HANDLE_GEN_MASK) as u32
    }
}

/// Internal slot record. `entry: None` is a free slot; the
/// generation is retained so reuse bumps it and stale handles
/// stop matching. Slots are addressed O(1) by the handle's index.
#[derive(Copy, Clone, Debug)]
struct Slot {
    generation: u32,
    entry: Option<PageEntry>,
}

/// One node's LRU shard. Per-node kswapds reclaim from their own
/// shard under its lock only; a global pass walks shards one at a
/// time and never holds two shard locks at once.
#[derive(Debug)]
struct ReclaimState {
    slots: TcbVec<Slot>,
    /// Hot list: newest at the back, oldest at the front.
    active: TcbDeque<PageHandle>,
    /// Cold list: reclaim candidates. Front = oldest =
    /// `reclaim_target_pages*` consumes from here; registrations
    /// and reclaim survivors join the back (newest cold).
    inactive: TcbDeque<PageHandle>,
    /// Pages isolated for an in-flight reclaim callback (on
    /// neither list).
    inflight: usize,
    reclaim_count: u64,
    reclaim_attempts: u64,
    sweep_count: u64,
}

impl ReclaimState {
    const fn new() -> Self {
        Self {
            slots: TcbVec::new(),
            active: TcbDeque::new(),
            inactive: TcbDeque::new(),
            inflight: 0,
            reclaim_count: 0,
            reclaim_attempts: 0,
            sweep_count: 0,
        }
    }

    /// O(1) slot lookup by handle index + generation.
    fn find(&self, handle: PageHandle) -> Option<usize> {
        let idx = handle.index();
        let slot = self.slots.get(idx)?;
        if slot.generation == handle.generation() && slot.entry.is_some() {
            Some(idx)
        } else {
            None
        }
    }

    fn entry_mut(&mut self, handle: PageHandle) -> Option<&mut PageEntry> {
        let idx = self.find(handle)?;
        self.slots[idx].entry.as_mut()
    }

    fn stats(&self) -> LruStats {
        LruStats {
            active: self.active.len(),
            inactive: self.inactive.len(),
            total: self.active.len() + self.inactive.len() + self.inflight,
            reclaim_count: self.reclaim_count,
            reclaim_attempts: self.reclaim_attempts,
            sweep_count: self.sweep_count,
        }
    }
}

/// The per-node LRU shards.
static SHARDS: [IrqSafeSpinLock<ReclaimState>; MAX_LRU_SHARDS] =
    [const { IrqSafeSpinLock::new(ReclaimState::new()) }; MAX_LRU_SHARDS];

fn shard(node: usize) -> &'static IrqSafeSpinLock<ReclaimState> {
    &SHARDS[node.min(MAX_LRU_SHARDS - 1)]
}

/// Statistics snapshot returned by `lru_stats` / `lru_stats_node`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LruStats {
    /// Pages on the `active` list(s) right now.
    pub active: usize,
    /// Pages on the `inactive` list(s) right now.
    pub inactive: usize,
    /// Total tracked pages (active + inactive + in-flight).
    pub total: usize,
    /// Successful reclaims since boot (handler returned `Freed`).
    pub reclaim_count: u64,
    /// `reclaim_fn` invocations since boot.
    pub reclaim_attempts: u64,
    /// Sweeps run since boot.
    pub sweep_count: u64,
}

impl ReclaimState {
    /// Room for one more registration without allocating under the
    /// shard lock: a free slot (or slot-buffer room) plus list room.
    /// Both lists are kept at least as capacious as the slot count,
    /// so every later transfer between them (`mark_accessed`, the
    /// sweep, the reclaim outcome router) also pushes into claimed
    /// room and never reallocates under the lock.
    fn register_room(&self) -> bool {
        let slots = self.slots.len() + 1;
        (self.slots.iter().any(|s| s.entry.is_none()) || self.slots.capacity() >= slots)
            && self.active.capacity() >= slots
            && self.inactive.capacity() >= slots
    }

    fn growth_target(&self) -> usize {
        let slots = self.slots.len() + 1;
        (self.slots.capacity() * 2)
            .max(self.active.capacity() * 2)
            .max(self.inactive.capacity() * 2)
            .max(slots)
            .max(8)
    }

    /// Swap in spare buffers allocated outside the shard lock.
    fn install_spares(
        &mut self,
        mut slots: TcbVec<Slot>,
        mut active: TcbDeque<PageHandle>,
        mut inactive: TcbDeque<PageHandle>,
    ) {
        if slots.capacity() > self.slots.capacity() {
            slots.extend(self.slots.iter().copied());
            self.slots = slots;
        }
        if active.capacity() > self.active.capacity() {
            active.extend(self.active.iter().copied());
            self.active = active;
        }
        if inactive.capacity() > self.inactive.capacity() {
            inactive.extend(self.inactive.iter().copied());
            self.inactive = inactive;
        }
    }
}

/// Register `entry` on its node's shard, at the back of `inactive`
/// (newest cold; reclaim consumes oldest first). Returns the
/// handle the caller stashes for `mark_accessed` /
/// `unregister_page`.
///
/// Growth never allocates under the shard lock: when the shard is
/// full, spare buffers are allocated with the lock dropped and
/// swapped in, then registration retries into claimed room (see
/// [`ReclaimState::register_room`]). Callers may therefore register
/// while holding locks reclaim must not nest under, as long as the
/// spare allocation itself is legal in their context.
pub fn register_page(entry: PageEntry) -> PageHandle {
    let node = if entry.node < MAX_LRU_SHARDS {
        entry.node
    } else {
        crate::frame::node_for_phys(entry.phys.raw()).min(MAX_LRU_SHARDS - 1)
    };
    let entry = PageEntry {
        node,
        flags: entry
            .flags
            .without(PageFlags::ON_ACTIVE)
            .without(PageFlags::RECLAIMING)
            .without(PageFlags::PENDING_UNREGISTER),
        ..entry
    };
    // The room check and the insert share one lock hold, so a
    // racing registration cannot take the last room between them;
    // only the spare allocation happens outside the lock.
    loop {
        let target = {
            let mut state = shard(node).lock();
            if state.register_room() {
                // Reuse a free slot (generation bump invalidates
                // stale handles) or take the claimed slot-buffer
                // room. Neither push can reallocate.
                let idx = match state.slots.iter().position(|s| s.entry.is_none()) {
                    Some(idx) => {
                        let generation = state.slots[idx].generation.wrapping_add(1).max(1);
                        // Generation 0 is NONE; never issue it.
                        let generation = if generation as u64 & HANDLE_GEN_MASK == 0 {
                            1
                        } else {
                            generation
                        };
                        state.slots[idx] = Slot {
                            generation,
                            entry: Some(entry),
                        };
                        idx
                    }
                    None => {
                        state.slots.push(Slot {
                            generation: 1,
                            entry: Some(entry),
                        });
                        state.slots.len() - 1
                    }
                };
                let handle = PageHandle::encode(node, state.slots[idx].generation, idx);
                state.inactive.push_back(handle);
                return handle;
            }
            state.growth_target()
        };
        let mut slots = TcbVec::new();
        slots.reserve(target);
        let active = TcbDeque::with_capacity(target);
        let inactive = TcbDeque::with_capacity(target);
        shard(node).lock().install_spares(slots, active, inactive);
    }
}

/// Drop `handle` from its shard. Idempotent; stale handles (slot
/// reused, generation mismatch) are no-ops. During an in-flight
/// reclaim callback this records `PENDING_UNREGISTER` and the
/// outcome router drops the slot — never a phantom re-queue.
pub fn unregister_page(handle: PageHandle) {
    let Some(node) = handle.node() else {
        return;
    };
    let mut state = shard(node).lock();
    let Some(idx) = state.find(handle) else {
        return;
    };
    let entry = state.slots[idx].entry.as_mut().expect("find checked");
    if entry.flags.contains(PageFlags::RECLAIMING) {
        entry.flags = entry.flags.union(PageFlags::PENDING_UNREGISTER);
        return;
    }
    let on_active = entry.flags.contains(PageFlags::ON_ACTIVE);
    state.slots[idx].entry = None;
    let list = if on_active {
        &mut state.active
    } else {
        &mut state.inactive
    };
    if let Some(pos) = list.iter().position(|h| *h == handle) {
        list.remove(pos);
    }
}

/// Mark a page as recently accessed: sets `ACCESSED`, resets age,
/// promotes `inactive` → back of `active` (or refreshes recency
/// on `active`). During an in-flight reclaim callback, records
/// the access only; the outcome router promotes a survivor.
pub fn mark_accessed(handle: PageHandle) {
    let Some(node) = handle.node() else {
        return;
    };
    let mut state = shard(node).lock();
    let Some(entry) = state.entry_mut(handle) else {
        return;
    };
    entry.flags = entry.flags.union(PageFlags::ACCESSED);
    entry.age = INITIAL_AGE;
    if entry.flags.contains(PageFlags::RECLAIMING) {
        return;
    }
    let was_on_active = entry.flags.contains(PageFlags::ON_ACTIVE);
    if !was_on_active {
        if let Some(pos) = state.inactive.iter().position(|h| *h == handle) {
            state.inactive.remove(pos);
        }
        if let Some(entry) = state.entry_mut(handle) {
            entry.flags = entry.flags.union(PageFlags::ON_ACTIVE);
        }
        state.active.push_back(handle);
    } else if let Some(pos) = state.active.iter().position(|h| *h == handle) {
        state.active.remove(pos);
        state.active.push_back(handle);
    }
}

/// Mark a page as dirty (PTE-D observed set).
pub fn mark_dirty(handle: PageHandle) {
    if let Some(node) = handle.node() {
        let mut state = shard(node).lock();
        if let Some(entry) = state.entry_mut(handle) {
            entry.flags = entry.flags.union(PageFlags::DIRTY);
        }
    }
}

/// Mark a page as locked (currently pinned). Locked pages are
/// skipped by reclaim (handler not invoked).
pub fn mark_locked(handle: PageHandle, locked: bool) {
    if let Some(node) = handle.node() {
        let mut state = shard(node).lock();
        if let Some(entry) = state.entry_mut(handle) {
            entry.flags = if locked {
                entry.flags.union(PageFlags::LOCKED)
            } else {
                entry.flags.without(PageFlags::LOCKED)
            };
        }
    }
}

/// One aging sweep over every shard. Allocation-free: each list
/// is rotated in place (pop front, push back / migrate), exactly
/// `len` steps, with O(1) slot lookup — no snapshot `Vec`s under
/// the lock and no O(n²) find. Shards are swept one lock at a
/// time. Returns pages moved between lists.
pub fn reclaim_sweep() -> usize {
    let mut moved = 0usize;
    for node in 0..MAX_LRU_SHARDS {
        moved += sweep_shard(node);
    }
    moved
}

/// Sweep one node's shard (see [`reclaim_sweep`]).
pub fn reclaim_sweep_node(node: usize) -> usize {
    if node >= MAX_LRU_SHARDS {
        return 0;
    }
    sweep_shard(node)
}

fn sweep_shard(node: usize) -> usize {
    let mut state = shard(node).lock();
    state.sweep_count = state.sweep_count.wrapping_add(1);
    let mut moved = 0usize;

    // Active: clear ACCESSED/refresh age, else age; demote at 0.
    for _ in 0..state.active.len() {
        let Some(handle) = state.active.pop_front() else {
            break;
        };
        let Some(entry) = state.entry_mut(handle) else {
            continue; // phantom: drop
        };
        if entry.flags.contains(PageFlags::RECLAIMING) {
            continue; // in-flight: outcome router owns it
        }
        if entry.flags.contains(PageFlags::ACCESSED) {
            entry.flags = entry.flags.without(PageFlags::ACCESSED);
            entry.age = INITIAL_AGE;
        } else if entry.age > 0 {
            entry.age -= 1;
        }
        if entry.age == DEMOTE_AT_AGE && !entry.flags.contains(PageFlags::ACCESSED) {
            entry.flags = entry.flags.without(PageFlags::ON_ACTIVE);
            state.inactive.push_back(handle);
            moved += 1;
        } else {
            state.active.push_back(handle);
        }
    }

    // Inactive: ACCESSED promotes, else age in place.
    for _ in 0..state.inactive.len() {
        let Some(handle) = state.inactive.pop_front() else {
            break;
        };
        let Some(entry) = state.entry_mut(handle) else {
            continue;
        };
        if entry.flags.contains(PageFlags::RECLAIMING) {
            continue;
        }
        if entry.flags.contains(PageFlags::ACCESSED) {
            entry.flags = entry
                .flags
                .without(PageFlags::ACCESSED)
                .union(PageFlags::ON_ACTIVE);
            entry.age = INITIAL_AGE;
            state.active.push_back(handle);
            moved += 1;
        } else {
            if entry.age > 0 {
                entry.age -= 1;
            }
            state.inactive.push_back(handle);
        }
    }
    moved
}

/// Reclaim up to `n` pages from any shard, oldest-first within
/// each shard, in bounded per-shard quanta so one node's cold
/// list cannot monopolize a global pass. Allocation-free.
pub fn reclaim_target_pages(n: usize) -> usize {
    const QUANTUM: usize = 8;
    let mut freed = 0usize;
    while freed < n {
        let mut progress = false;
        for node in 0..MAX_LRU_SHARDS {
            if freed >= n {
                break;
            }
            let got = reclaim_from_shard(node, QUANTUM.min(n - freed), None);
            if got > 0 {
                progress = true;
                freed += got;
            }
        }
        if !progress {
            break;
        }
    }
    freed
}

/// Worker-partitioned frame-LRU reclaim for NUMA `node`: the home
/// shard first (spilling to other shards only once it cannot
/// satisfy the target, like [`reclaim_target_pages_node`]), but
/// only candidates whose physical-address hash bucket this worker
/// owns are isolated, so parallel workers' candidate sets are
/// disjoint by construction (and the shard lock still pops each
/// handle at most once). Non-owned candidates stay queued for
/// their owner.
pub fn reclaim_target_pages_worker(node: usize, n: usize, worker: usize, workers: usize) -> usize {
    if n == 0 || node >= MAX_LRU_SHARDS || worker >= workers.max(1) {
        return 0;
    }
    let partition = Some((worker, workers.clamp(1, KSWAPD_THREADS_MAX)));
    let mut freed = reclaim_from_shard(node, n, partition);
    if freed >= n {
        return freed;
    }
    for other in 0..MAX_LRU_SHARDS {
        if freed >= n {
            break;
        }
        if other == node {
            continue;
        }
        freed += reclaim_from_shard(other, n - freed, partition);
    }
    freed
}

/// Reclaim up to `n` pages for NUMA `node`: its own shard first,
/// oldest-first; other shards are touched only once the home
/// shard cannot satisfy the target (spill in node order; SLIT
/// distance ordering is tracker remainder). This is the scoped
/// work a per-node kswapd runs. Allocation-free; concurrent
/// passes on different shards progress independently (separate
/// locks, no lock held across `reclaim_fn`).
pub fn reclaim_target_pages_node(node: usize, n: usize) -> usize {
    if n == 0 || node >= MAX_LRU_SHARDS {
        return 0;
    }
    let mut freed = reclaim_from_shard(node, n, None);
    if freed >= n {
        return freed;
    }
    for other in 0..MAX_LRU_SHARDS {
        if freed >= n {
            break;
        }
        if other == node {
            continue;
        }
        freed += reclaim_from_shard(other, n - freed, None);
    }
    freed
}

/// Batched reclaim from one shard. Candidates are isolated under
/// the shard lock (`RECLAIMING`, `ACCESSED` cleared so outcome-
/// time `ACCESSED` means accessed-during-callback), handlers run
/// with no lock held, and the outcome router is the only place a
/// handle re-enters a list: accessed survivor → `active`, plain
/// survivor → back of `inactive`, `Freed`/pending-unregister →
/// slot dropped, never re-queued. With a worker `partition`,
/// candidates outside the worker's hash buckets are skipped in
/// place (never isolated), so parallel workers stay disjoint.
fn reclaim_from_shard(node: usize, n: usize, partition: Option<(usize, usize)>) -> usize {
    if n == 0 {
        return 0;
    }
    const BATCH: usize = 8;
    type Candidate = (PageHandle, PhysAddr, PageFlags, ReclaimFn, bool);
    let mut freed = 0usize;
    while freed < n {
        let take = BATCH.min(n - freed);
        let mut cand: [Option<Candidate>; BATCH] = [None; BATCH];
        let mut cand_len = 0usize;
        {
            let mut state = shard(node).lock();
            // Scan from the front (oldest) for candidates; with a
            // partition, skip other workers' buckets in place
            // (before isolating, so non-owned entries are untouched).
            let mut scanned = 0usize;
            while cand_len < take && scanned < state.inactive.len() {
                let pos = scanned;
                let handle = *state.inactive.get(pos).expect("scanned in range");
                let Some(idx) = state.find(handle) else {
                    state.inactive.remove(pos);
                    continue; // phantom: drop, keep filling
                };
                let entry = state.slots[idx].entry.expect("find checked");
                if entry.flags.contains(PageFlags::RECLAIMING) {
                    // Another reclaimer isolated it; it should not
                    // be on a list at all. Drop the stale entry
                    // rather than double-invoking its handler.
                    state.inactive.remove(pos);
                    continue;
                }
                if let Some((worker, workers)) = partition {
                    if !kswapd_worker_owns_addr(entry.phys.as_u64(), worker, workers) {
                        scanned += 1;
                        continue;
                    }
                }
                // Isolate: mark in-flight and clear ACCESSED so an
                // ACCESSED bit at outcome time unambiguously means
                // "accessed during the callback".
                let entry_mut = state.slots[idx].entry.as_mut().expect("find checked");
                entry_mut.flags = entry_mut
                    .flags
                    .union(PageFlags::RECLAIMING)
                    .without(PageFlags::ACCESSED)
                    .without(PageFlags::ON_ACTIVE);
                let entry = *entry_mut;
                state.inactive.remove(pos);
                let locked = entry.flags.contains(PageFlags::LOCKED);
                cand[cand_len] = Some((handle, entry.phys, entry.flags, entry.reclaim_fn, locked));
                cand_len += 1;
                state.inflight += 1;
            }
        }
        if cand_len == 0 {
            break;
        }

        let mut outc: [Option<(PageHandle, ReclaimOutcome)>; BATCH] = [None; BATCH];
        for (slot, out) in cand.iter().zip(outc.iter_mut()) {
            let Some((handle, phys, flags, reclaim_fn, locked)) = *slot else {
                continue;
            };
            let outcome = if locked {
                ReclaimOutcome::Locked
            } else {
                reclaim_fn(phys)
            };
            if outcome == ReclaimOutcome::DeferToPager {
                // No rmap side-table exists for this seam, so the
                // frame cannot be freed and the owner cannot be
                // handed the slot. Discard a minted slot instead of
                // leaking the pager's backing copy; the page stays
                // tracked and a later sweep retries. Live eviction
                // with ownership transfer is the `crate::swap`
                // AddressSpace executor, not this per-phys seam.
                if let Ok(slot) = crate::pager::page_out_via_installed(phys, flags) {
                    crate::pager::discard_via_installed(slot);
                }
            }
            *out = Some((handle, outcome));
        }

        let mut batch_freed = 0usize;
        {
            let mut state = shard(node).lock();
            for out in outc.iter() {
                let Some((handle, outcome)) = *out else {
                    continue;
                };
                state.reclaim_attempts = state.reclaim_attempts.wrapping_add(1);
                state.inflight = state.inflight.saturating_sub(1);
                let Some(idx) = state.find(handle) else {
                    continue; // slot gone: never re-queue a phantom
                };
                let flags = state.slots[idx].entry.expect("find checked").flags;
                let pending_unregister = flags.contains(PageFlags::PENDING_UNREGISTER);
                let accessed_during = flags.contains(PageFlags::ACCESSED);
                if outcome == ReclaimOutcome::Freed {
                    state.reclaim_count = state.reclaim_count.wrapping_add(1);
                    batch_freed += 1;
                }
                if pending_unregister || outcome == ReclaimOutcome::Freed {
                    state.slots[idx].entry = None;
                    if let Some(pos) = state.active.iter().position(|h| *h == handle) {
                        state.active.remove(pos);
                    }
                    if let Some(pos) = state.inactive.iter().position(|h| *h == handle) {
                        state.inactive.remove(pos);
                    }
                    continue;
                }
                let mut flags = flags
                    .without(PageFlags::RECLAIMING)
                    .without(PageFlags::PENDING_UNREGISTER);
                flags = match outcome {
                    ReclaimOutcome::Dirty => flags.union(PageFlags::DIRTY),
                    ReclaimOutcome::Locked => flags.union(PageFlags::LOCKED),
                    _ => flags,
                };
                let entry = state.slots[idx].entry.as_mut().expect("find checked");
                if accessed_during {
                    entry.flags = flags
                        .without(PageFlags::ACCESSED)
                        .union(PageFlags::ON_ACTIVE);
                    state.active.push_back(handle);
                } else {
                    entry.flags = flags.without(PageFlags::ON_ACTIVE);
                    state.inactive.push_back(handle);
                }
            }
        }
        freed += batch_freed;
        if batch_freed == 0 {
            break; // survivors only: rotating them frees nothing
        }
    }
    freed
}

/// Aggregate LRU statistics across all shards (one lock at a time).
pub fn lru_stats() -> LruStats {
    let mut total = LruStats::default();
    for node in 0..MAX_LRU_SHARDS {
        let s = shard(node).lock().stats();
        total.active += s.active;
        total.inactive += s.inactive;
        total.total += s.total;
        total.reclaim_count += s.reclaim_count;
        total.reclaim_attempts += s.reclaim_attempts;
        total.sweep_count += s.sweep_count;
    }
    total
}

/// LRU statistics for one node's shard.
pub fn lru_stats_node(node: usize) -> LruStats {
    if node >= MAX_LRU_SHARDS {
        return LruStats::default();
    }
    shard(node).lock().stats()
}

/// Periodic-sweep entry point for sleep-pump registration.
pub fn reclaim_sweep_pump() {
    let _scope = crate::context::MemallocScope::reclaim();
    let _ = reclaim_sweep();
}

// Test-only helper: wipe global state so each test starts clean.
// Real boot path doesn't need this (state starts empty); tests
// need it because they run in-process and share the static.
#[cfg(test)]
fn reset_for_test() {
    __reset_lru_for_test();
}

#[cfg(test)]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // The unit tests share the global shard statics, so we must
    // serialise them. Kernel-tests run sequentially (the runner
    // doesn't fork or parallelise), so a `reset_for_test()` at
    // the top of each test is sufficient.

    // ── Test handlers ────────────────────────────────────────

    fn handler_always_freed(_phys: PhysAddr) -> ReclaimOutcome {
        ReclaimOutcome::Freed
    }
    fn handler_always_dirty(_phys: PhysAddr) -> ReclaimOutcome {
        ReclaimOutcome::Dirty
    }
    fn handler_always_locked(_phys: PhysAddr) -> ReclaimOutcome {
        ReclaimOutcome::Locked
    }

    fn mk_entry(phys_raw: u64, reclaim_fn: ReclaimFn) -> PageEntry {
        PageEntry::new(PhysAddr::new(phys_raw), reclaim_fn).with_node(0)
    }

    // ── 1. register / unregister round-trip ──────────────────

    fn smoke_reclaim_register_unregister_roundtrip() -> TestResult {
        reset_for_test();
        let stats_before = lru_stats();
        if stats_before.total != 0 {
            return TestResult::Fail("state not clean before test");
        }

        let h = register_page(mk_entry(0x1000, handler_always_freed));
        let stats_after = lru_stats();
        if stats_after.total != 1 || stats_after.inactive != 1 || stats_after.active != 0 {
            return TestResult::Fail("register_page did not land page on inactive");
        }
        if h == PageHandle::NONE {
            return TestResult::Fail("register_page returned NONE handle");
        }

        unregister_page(h);
        let stats_final = lru_stats();
        if stats_final.total != 0 || stats_final.inactive != 0 {
            return TestResult::Fail("unregister_page didn't drop the page");
        }

        // Idempotent re-call of unregister is safe.
        unregister_page(h);

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_register_unregister_roundtrip
    );

    // ── 2. mark_accessed moves inactive → active ─────────────

    fn smoke_reclaim_mark_accessed_promotes() -> TestResult {
        reset_for_test();
        let h = register_page(mk_entry(0x2000, handler_always_freed));
        let before = lru_stats();
        if before.inactive != 1 || before.active != 0 {
            return TestResult::Fail("setup: page not on inactive");
        }

        mark_accessed(h);
        let after = lru_stats();
        if after.active != 1 || after.inactive != 0 {
            return TestResult::Fail("mark_accessed did not promote to active");
        }

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_mark_accessed_promotes);

    // ── 3. sweep ages pages + demotes idle active ────────────

    fn smoke_reclaim_sweep_ages_and_demotes() -> TestResult {
        reset_for_test();
        let h = register_page(mk_entry(0x3000, handler_always_freed));
        mark_accessed(h);
        // Page now on active with age = INITIAL_AGE and ACCESSED set.

        // First sweep clears the ACCESSED bit + refreshes age (so
        // age stays high after first sweep).
        let _ = reclaim_sweep();
        let s1 = lru_stats();
        if s1.active != 1 || s1.inactive != 0 {
            return TestResult::Fail("page demoted too early — first sweep");
        }

        // Subsequent sweeps without re-access decrement age once
        // ACCESSED is clear; after INITIAL_AGE further sweeps the
        // page should be on inactive.
        for _ in 0..(INITIAL_AGE as usize + 1) {
            let _ = reclaim_sweep();
        }
        let s2 = lru_stats();
        if s2.inactive != 1 || s2.active != 0 {
            return TestResult::Fail("idle page never demoted to inactive");
        }
        if s2.sweep_count == 0 {
            return TestResult::Fail("sweep_count not incremented");
        }

        unregister_page(h);
        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_sweep_ages_and_demotes);

    // ── 4. reclaim_target_pages frees up to n clean pages ────

    fn smoke_reclaim_target_pages_frees_n() -> TestResult {
        reset_for_test();
        // Register 5 always-freed pages — they all land on inactive.
        for i in 0..5 {
            let _ = register_page(mk_entry(0x10_0000 + i * 0x1000, handler_always_freed));
        }
        if lru_stats().inactive != 5 {
            return TestResult::Fail("setup: expected 5 inactive pages");
        }

        // Ask for 3 — should get exactly 3.
        let freed = reclaim_target_pages(3);
        if freed != 3 {
            return TestResult::Fail("reclaim_target_pages did not return n");
        }
        let after = lru_stats();
        if after.total != 2 || after.inactive != 2 {
            return TestResult::Fail("freed pages still tracked");
        }
        if after.reclaim_count != 3 {
            return TestResult::Fail("reclaim_count not incremented correctly");
        }

        // Ask for many more than remain — should cap at remaining.
        let freed2 = reclaim_target_pages(100);
        if freed2 != 2 {
            return TestResult::Fail("reclaim did not cap at available");
        }
        if lru_stats().total != 0 {
            return TestResult::Fail("not all pages cleared");
        }

        // Zero is a no-op.
        if reclaim_target_pages(0) != 0 {
            return TestResult::Fail("reclaim(0) should be a no-op");
        }

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_target_pages_frees_n);

    // ── 5. Dirty + Locked outcomes leave pages tracked ───────

    fn smoke_reclaim_dirty_locked_outcomes() -> TestResult {
        reset_for_test();
        let h_dirty = register_page(mk_entry(0x20_0000, handler_always_dirty));
        let h_locked = register_page(mk_entry(0x20_1000, handler_always_locked));
        let h_freed = register_page(mk_entry(0x20_2000, handler_always_freed));

        let freed = reclaim_target_pages(3);
        if freed != 1 {
            return TestResult::Fail("expected exactly 1 page actually freed");
        }
        let stats = lru_stats();
        // The two non-Freed pages should still be tracked.
        if stats.total != 2 {
            return TestResult::Fail("dirty/locked pages were dropped");
        }
        // reclaim_attempts should reflect all three calls.
        if stats.reclaim_attempts < 3 {
            return TestResult::Fail("reclaim_attempts undercounted");
        }
        if stats.reclaim_count != 1 {
            return TestResult::Fail("reclaim_count over/undercounted");
        }

        // Confirm the dirty page is flagged DIRTY now. We can't
        // peek at internal slots from outside, so the indirect
        // assertion is: the page is still on `inactive`.
        if stats.inactive != 2 {
            return TestResult::Fail("retained pages not on inactive");
        }

        unregister_page(h_dirty);
        unregister_page(h_locked);
        // h_freed was already dropped, unregister is a no-op.
        unregister_page(h_freed);

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_dirty_locked_outcomes);

    // ── 6. Stats counters move monotonically ─────────────────

    fn smoke_reclaim_stats_counters_track_activity() -> TestResult {
        reset_for_test();
        let s0 = lru_stats();
        if s0.reclaim_count != 0 || s0.reclaim_attempts != 0 || s0.sweep_count != 0 {
            return TestResult::Fail("counters not zero after reset");
        }

        // Run a sweep — sweep_count ticks even with no pages.
        let _ = reclaim_sweep();
        let _ = reclaim_sweep();
        let s1 = lru_stats();
        if s1.sweep_count != 2 {
            return TestResult::Fail("sweep_count did not advance");
        }

        // Register one freed-able page, reclaim it, both counters
        // should bump.
        let _ = register_page(mk_entry(0x30_0000, handler_always_freed));
        let freed = reclaim_target_pages(1);
        if freed != 1 {
            return TestResult::Fail("reclaim of single page failed");
        }
        let s2 = lru_stats();
        if s2.reclaim_attempts != 1 {
            return TestResult::Fail("reclaim_attempts did not bump");
        }
        if s2.reclaim_count != 1 {
            return TestResult::Fail("reclaim_count did not bump");
        }

        // pump variant runs cleanly + still ticks sweep_count.
        reclaim_sweep_pump();
        let s3 = lru_stats();
        if s3.sweep_count != s2.sweep_count + 1 {
            return TestResult::Fail("reclaim_sweep_pump did not delegate");
        }

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_reclaim_stats_counters_track_activity
    );

    // ── 7. Bonus: mark_accessed on an inactive page during scan ─

    fn smoke_reclaim_promote_back_via_sweep() -> TestResult {
        reset_for_test();
        let h = register_page(mk_entry(0x40_0000, handler_always_freed));
        // Page is on inactive. Mark accessed manually (simulating
        // the PTE-A push path) — that promotes immediately. To
        // exercise the sweep's promotion logic instead, we'd want
        // to set the ACCESSED bit without going through
        // mark_accessed. Since the API doesn't expose that, the
        // best we can do here is verify the round-trip in the
        // other direction: a page on inactive that gets
        // mark_accessed lands on active, then a long idle run
        // demotes it again.
        mark_accessed(h);
        if lru_stats().active != 1 {
            return TestResult::Fail("mark_accessed didn't promote");
        }

        // Idle for many sweeps — should land back on inactive.
        for _ in 0..(INITIAL_AGE as usize + 2) {
            let _ = reclaim_sweep();
        }
        if lru_stats().inactive != 1 {
            return TestResult::Fail("page didn't return to inactive after idle");
        }

        // Now reclaim works again.
        let freed = reclaim_target_pages(1);
        if freed != 1 {
            return TestResult::Fail("inactive page not reclaimed");
        }

        reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_promote_back_via_sweep);
}

/// Parallel-kswapd partition/knob/goal fixtures (slice D, #3822).
mod parallel_kswapd_tests {
    use super::{
        clamp_kswapd_threads, kswapd_bucket_owner, kswapd_claim_goal, kswapd_finish_claim,
        kswapd_goal_drained, kswapd_goal_freed, kswapd_hash_bucket, kswapd_partition_target,
        kswapd_publish_goal, kswapd_threads_configured, kswapd_threads_effective,
        kswapd_worker_owns_addr, parse_kswapd_threads, set_kswapd_threads_per_node,
        KSWAPD_HASH_BUCKETS, KSWAPD_THREADS_DEFAULT_CAP, KSWAPD_THREADS_MAX,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_kswapd_partition_disjoint_coverage() -> TestResult {
        // Every bucket has exactly one owner for every worker count,
        // ranges balanced to +-1 bucket.
        for workers in 1..=KSWAPD_THREADS_MAX {
            let mut counts = [0usize; KSWAPD_THREADS_MAX];
            for bucket in 0..KSWAPD_HASH_BUCKETS {
                let owner = kswapd_bucket_owner(bucket, workers);
                if owner >= workers {
                    return TestResult::Fail("bucket owner out of range");
                }
                counts[owner] += 1;
            }
            let (min, max) = (
                *counts[..workers].iter().min().unwrap(),
                *counts[..workers].iter().max().unwrap(),
            );
            if max - min > 1 || counts[..workers].iter().sum::<usize>() != KSWAPD_HASH_BUCKETS {
                return TestResult::Fail("bucket ranges unbalanced or incomplete");
            }
            // Address-level: exactly one owner per address, including
            // power-of-two strides that would alias under pfn%workers.
            for i in 0..4096u64 {
                for addr in [i << 12, (i << 21) + 0x1000, i.wrapping_mul(0x10_0000)] {
                    let owners = (0..workers)
                        .filter(|w| kswapd_worker_owns_addr(addr, *w, workers))
                        .count();
                    if owners != 1 {
                        return TestResult::Fail("address must have exactly one owner");
                    }
                }
            }
        }
        // Stride spread: 256 pages at 2MiB stride must not pile
        // onto a few buckets (the `pfn % workers` failure mode).
        // A uniform hash of 256 pages into 256 buckets hits only
        // ~162 distinct buckets in expectation, so distinct-count
        // alone cannot demand near-256; the pile-up bound is the
        // real invariant (actual: 149 distinct, max load 2).
        let mut loads = [0usize; KSWAPD_HASH_BUCKETS];
        for i in 0..256u64 {
            loads[kswapd_hash_bucket(i << 21)] += 1;
        }
        if loads.iter().filter(|load| **load > 0).count() < KSWAPD_HASH_BUCKETS / 2
            || loads.iter().max().copied().unwrap_or(0) > 4
        {
            return TestResult::Fail("fibonacci hash must spread strided pages");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_kswapd_partition_disjoint_coverage);

    fn smoke_kswapd_knob_parse_clamp_effective() -> TestResult {
        if parse_kswapd_threads("4") != Some(4)
            || parse_kswapd_threads("0") != Some(0)
            || parse_kswapd_threads(" 8 ") != Some(8)
            || parse_kswapd_threads("").is_some()
            || parse_kswapd_threads("-1").is_some()
            || parse_kswapd_threads("4x").is_some()
        {
            return TestResult::Fail("knob parse");
        }
        if clamp_kswapd_threads(0) != 0
            || clamp_kswapd_threads(1) != 1
            || clamp_kswapd_threads(999) != KSWAPD_THREADS_MAX
        {
            return TestResult::Fail("knob clamp");
        }
        let saved = kswapd_threads_configured();
        let result = (|| {
            set_kswapd_threads_per_node(0);
            if kswapd_threads_effective(1) != 1
                || kswapd_threads_effective(4) != 4
                || kswapd_threads_effective(64) != KSWAPD_THREADS_DEFAULT_CAP
                || kswapd_threads_effective(0) != 1
            {
                return TestResult::Fail("automatic effective count");
            }
            set_kswapd_threads_per_node(999);
            if kswapd_threads_configured() != KSWAPD_THREADS_MAX
                || kswapd_threads_effective(2) != KSWAPD_THREADS_MAX
            {
                return TestResult::Fail("explicit clamp readback");
            }
            set_kswapd_threads_per_node(3);
            if kswapd_threads_effective(64) != 3 {
                return TestResult::Fail("explicit effective count");
            }
            TestResult::Pass
        })();
        set_kswapd_threads_per_node(saved);
        result
    }
    kernel_test_in!("memory/reclaim", smoke_kswapd_knob_parse_clamp_effective);

    fn smoke_kswapd_goal_claims_exact() -> TestResult {
        // Partition shares sum exactly for awkward totals.
        for total in [0usize, 1, 7, 100, 4097] {
            for workers in 1..=KSWAPD_THREADS_MAX {
                let sum: usize = (0..workers)
                    .map(|w| kswapd_partition_target(total, w, workers))
                    .sum();
                if sum != total {
                    return TestResult::Fail("partition shares must sum to total");
                }
            }
        }
        // Dynamic claims: simulated workers drain a goal exactly,
        // never overshoot, barrier only after all finishes. The
        // goal exceeds the initial claims' total want (1548), so
        // every initial claim is granted in full and the dynamic
        // loop below really runs; finishing a zero grant would
        // finish a claim that was never made.
        let node = crate::frame::MAX_NUMA_NODES - 1;
        kswapd_publish_goal(node, 2000, 8);
        let mut granted = 0usize;
        let mut claims = [0usize; 8];
        for (i, claim) in claims.iter_mut().enumerate() {
            *claim = kswapd_claim_goal(node, 64 + i * 37);
            if *claim != 64 + i * 37 {
                return TestResult::Fail("initial claim not granted in full");
            }
            granted += *claim;
        }
        while granted < 2000 {
            let g = kswapd_claim_goal(node, 128);
            if g == 0 {
                return TestResult::Fail("goal stranded before drain");
            }
            granted += g;
            kswapd_finish_claim(node, g);
        }
        if granted != 2000 || kswapd_claim_goal(node, 1) != 0 {
            return TestResult::Fail("claims must grant exactly the goal");
        }
        if kswapd_goal_drained(node) {
            return TestResult::Fail("barrier before finishes");
        }
        for claim in claims {
            kswapd_finish_claim(node, claim);
        }
        if !kswapd_goal_drained(node) || kswapd_goal_freed(node) != 2000 {
            return TestResult::Fail("drained goal accounting");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_kswapd_goal_claims_exact);
}

/// Per-node kswapd scoping core: a node outside the online mask has no
/// worker and is refused (sparse-node phantom guard), free memory at or
/// above the high watermark sleeps, between low and high is a light wake,
/// and below low is a full reclaim pass for that node only.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KswapdScopeInput {
    /// node.
    pub node: u32,
    /// online mask.
    pub online_mask: u32,
    /// free pct.
    pub free_pct: u32,
    /// low pct.
    pub low_pct: u32,
    /// high pct.
    pub high_pct: u32,
}

/// Outcome of the per-node kswapd wake scope decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KswapdScopeDecision {
    /// WakeFull.
    WakeFull,
    /// WakeLight.
    WakeLight,
    /// Sleep.
    Sleep,
    /// RefuseOfflineNode.
    RefuseOfflineNode,
}

/// Decide the kswapd scope outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_kswapd_scope(input: KswapdScopeInput) -> KswapdScopeDecision {
    if input.node >= 32 || (input.online_mask >> input.node) & 1 == 0 {
        return KswapdScopeDecision::RefuseOfflineNode;
    }
    if input.free_pct >= input.high_pct {
        return KswapdScopeDecision::Sleep;
    }
    if input.free_pct >= input.low_pct {
        return KswapdScopeDecision::WakeLight;
    }
    KswapdScopeDecision::WakeFull
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn kswapd_scope_decision_code(decision: KswapdScopeDecision) -> u32 {
    match decision {
        KswapdScopeDecision::WakeFull => 0,
        KswapdScopeDecision::WakeLight => 1,
        KswapdScopeDecision::Sleep => 2,
        KswapdScopeDecision::RefuseOfflineNode => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn kswapd_scope_is_refusal(decision: KswapdScopeDecision) -> bool {
    matches!(decision, KswapdScopeDecision::RefuseOfflineNode)
}

#[cfg(feature = "kernel-test")]
mod kswapd_scope_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_kswapd_scope_wave3700() -> TestResult {
        if decide_kswapd_scope(KswapdScopeInput {
            node: 1,
            online_mask: 5,
            free_pct: 1,
            low_pct: 10,
            high_pct: 20,
        }) != KswapdScopeDecision::RefuseOfflineNode
        {
            return TestResult::Fail("kswapd-scope decision wrong");
        }
        if decide_kswapd_scope(KswapdScopeInput {
            node: 32,
            online_mask: 4294967295,
            free_pct: 1,
            low_pct: 10,
            high_pct: 20,
        }) != KswapdScopeDecision::RefuseOfflineNode
        {
            return TestResult::Fail("kswapd-scope decision wrong");
        }
        if decide_kswapd_scope(KswapdScopeInput {
            node: 2,
            online_mask: 5,
            free_pct: 25,
            low_pct: 10,
            high_pct: 20,
        }) != KswapdScopeDecision::Sleep
        {
            return TestResult::Fail("kswapd-scope decision wrong");
        }
        if decide_kswapd_scope(KswapdScopeInput {
            node: 2,
            online_mask: 5,
            free_pct: 15,
            low_pct: 10,
            high_pct: 20,
        }) != KswapdScopeDecision::WakeLight
        {
            return TestResult::Fail("kswapd-scope decision wrong");
        }
        if decide_kswapd_scope(KswapdScopeInput {
            node: 0,
            online_mask: 5,
            free_pct: 5,
            low_pct: 10,
            high_pct: 20,
        }) != KswapdScopeDecision::WakeFull
        {
            return TestResult::Fail("kswapd-scope decision wrong");
        }
        if kswapd_scope_decision_code(KswapdScopeDecision::WakeFull) != 0 {
            return TestResult::Fail("kswapd-scope decision code wrong");
        }
        if !kswapd_scope_is_refusal(KswapdScopeDecision::RefuseOfflineNode) {
            return TestResult::Fail("kswapd-scope refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/src", smoke_kswapd_scope_wave3700);
}

// ── Scoped multithreaded reclaim remainder (#3822) ──────────────────
// Late-online node spawn/routing, per-node shrinker scan tokens and
// anon-reclaim node scoping: the work a kswapd does is scoped to
// the node that woke it (Linux kswapd-per-pgdat shape). Helper
// threads are admitted only on measured stall, never by default —
// helpers without scoped work just overscan faster.
pub mod scoped_reclaim {
    /// Nodes that came online since the last spawn pass and have no
    /// kswapd yet. Sparse masks are handled bit-wise: phantom
    /// workers for offline nodes are never spawned.
    pub fn nodes_needing_kswapd(online_mask: u64, spawned_mask: u64) -> u64 {
        online_mask & !spawned_mask
    }

    /// Route a reclaim request: to the node's own kswapd when one is
    /// spawned, else to node 0's (boot floor), never to a phantom.
    pub fn route_node(node: u32, spawned_mask: u64) -> u32 {
        if node < 64 && spawned_mask & (1u64 << node) != 0 {
            node
        } else {
            0
        }
    }

    /// Per-shrinker scan token: a shrinker already being scanned for
    /// one node is skipped (not queued) by concurrent callers, so
    /// proportional shares are computed over claimed shrinkers only.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct ScanTokens {
        claimed: u32,
    }

    impl ScanTokens {
        pub fn try_claim(&mut self, shrinker: u32) -> bool {
            if shrinker >= 32 {
                return false;
            }
            let bit = 1u32 << shrinker;
            if self.claimed & bit != 0 {
                return false;
            }
            self.claimed |= bit;
            true
        }

        pub fn release(&mut self, shrinker: u32) {
            if shrinker < 32 {
                self.claimed &= !(1u32 << shrinker);
            }
        }

        pub fn claimed_count(&self) -> u32 {
            self.claimed.count_ones()
        }
    }

    /// Anon reclaim scope: a node-scoped ctx scans only aspaces with
    /// pages on that node; the global ctx (drop_caches) scans all.
    pub fn anon_in_scope(ctx_node: Option<u32>, aspace_node_mask: u64) -> bool {
        match ctx_node {
            None => true,
            Some(n) => n < 64 && aspace_node_mask & (1u64 << n) != 0,
        }
    }

    /// Bounded helper pool admission: only when scoped work is
    /// already in place AND measured kswapd stall exceeds the
    /// threshold. Per-CPU kswapd is rejected outright.
    pub fn helper_pool_admissible(
        scoped_work: bool,
        stall_ms: u64,
        threshold_ms: u64,
        per_cpu: bool,
    ) -> bool {
        scoped_work && !per_cpu && stall_ms > threshold_ms
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn late_online_and_routing() {
            // Sparse nodes {0,2} online, only node 0 spawned.
            assert_eq!(nodes_needing_kswapd(0b101, 0b001), 0b100);
            assert_eq!(nodes_needing_kswapd(0b101, 0b101), 0);
            assert_eq!(route_node(2, 0b101), 2);
            assert_eq!(route_node(1, 0b101), 0);
            assert_eq!(route_node(99, 0b101), 0);
        }
        #[test]
        fn tokens_scope_and_helpers() {
            let mut tokens = ScanTokens::default();
            assert!(tokens.try_claim(3));
            assert!(!tokens.try_claim(3));
            assert!(tokens.try_claim(4));
            assert_eq!(tokens.claimed_count(), 2);
            tokens.release(3);
            assert!(tokens.try_claim(3));
            assert!(!tokens.try_claim(32));
            assert!(anon_in_scope(None, 0));
            assert!(anon_in_scope(Some(2), 0b100));
            assert!(!anon_in_scope(Some(1), 0b100));
            assert!(helper_pool_admissible(true, 500, 100, false));
            assert!(!helper_pool_admissible(false, 500, 100, false));
            assert!(!helper_pool_admissible(true, 50, 100, false));
            assert!(!helper_pool_admissible(true, 500, 100, true));
        }
    }
}

fn smoke_lru_shard_can_grow_under_its_lock() -> narf_kernel_test::TestResult {
    crate::tcb_arena::grows_under(|| shard(0).lock())
}
narf_kernel_test::kernel_test_in!("memory/tcb_arena", smoke_lru_shard_can_grow_under_its_lock);
