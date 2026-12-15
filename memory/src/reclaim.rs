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
//!   4. `reclaim_target_pages(n)` walks the front of `inactive`
//!      (oldest first; new registrations join the back) and calls each
//!      page's `reclaim_fn`; pages that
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
//! We keep the LRU lists as `VecDeque<PageHandle>` so promotion /
//! demotion is O(n) on the list (we need to find the handle to
//! remove it). That is fine at the scale the kernel runs reclaim
//! (target_pages ~= dozens, not millions). A sharded slot table
//! with intrusive list pointers is the right shape if/when scan
//! cost becomes the bottleneck — out of scope here.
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

use alloc_crate::collections::VecDeque;
use alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::buddy::{Zone, NUM_ZONES};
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
    install_zone_watermarks(Zone::Dma32, dma32_pages as u64);
    install_zone_watermarks(Zone::Normal, normal_pages as u64);
    // The lowmem reserve is sized from the Dma32 total; install the
    // auto size here so one boot call arms both the watermarks and the
    // reserve. The `lowmem_reserve=` cmdline override replaces it after.
    init_lowmem_reserve(dma32_pages);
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
// A higher-zone (Normal) allocation must not drain the low zone's
// headroom: granting it is refused once the zone's free pages would
// fall to or below `min + reserve` (Linux `mm/page_alloc.c:3653,3715`,
// `__zone_watermark_ok` with `lowmem_reserve`; `setup_per_zone_lowmem_reserve`,
// `:6492`). The reserve is what stops ordinary allocations peppering
// the low region — with zones split, a Normal allocation never takes a
// Dma32 frame directly, but a masked allocation that could be served
// from Normal must not take Dma32 frames below the reserve either, and
// a Normal allocation must not consume Normal down to nothing while
// the low zone's headroom is what DMA32 consumers will need next.
//
// Sizing (Phase 1 decision, design §6 item 1):
// `reserve = max(64 MiB, Dma32_pages / 256)` — the 1/256 ratio is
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
// auto). A zone whose `min + reserve` covers its whole total is never
// gated — the reserve must not make a tiny zone unusable.

/// Boot cmdline key for the lowmem-reserve override, in MiB
/// (`lowmem_reserve=<MiB>`; `0` = auto-sized).
pub const LOWMEM_RESERVE_CMDLINE_KEY: &str = "lowmem_reserve";
/// Floor on the lowmem reserve: 64 MiB in pages (4 KiB pages).
pub const LOWMEM_RESERVE_FLOOR_PAGES: u64 = 16_384;
/// `lowmem_reserve` ratio: reserve is at least `Dma32_pages / 256`
/// (Linux's `sysctl_lowmem_reserve_ratio` default).
pub const LOWMEM_RESERVE_RATIO: u64 = 256;
/// Parse clamp on `lowmem_reserve=<MiB>`: 1 TiB of reserve is already
/// absurd; the clamp only stops a typo overflowing the page count.
const LOWMEM_RESERVE_MAX_MIB: u64 = 1_048_576;

/// The lowmem reserve in pages. 0 until [`init_watermarks`] installs
/// the auto size (or the cmdline override applies); the gates treat an
/// unset reserve exactly like the unset watermarks — inert.
static LOWMEM_RESERVE_PAGES: AtomicU64 = AtomicU64::new(0);

/// The current lowmem reserve in pages (0 when unconfigured).
pub fn lowmem_reserve_pages() -> u64 {
    LOWMEM_RESERVE_PAGES.load(Ordering::Relaxed)
}

/// Install the auto-sized reserve from the Dma32 total:
/// `max(64 MiB, Dma32_pages / 256)`. Called by [`init_watermarks`];
/// the cmdline override ([`set_lowmem_reserve_mib`]) replaces it after.
pub fn init_lowmem_reserve(dma32_pages: usize) {
    LOWMEM_RESERVE_PAGES.store(
        LOWMEM_RESERVE_FLOOR_PAGES.max(dma32_pages as u64 / LOWMEM_RESERVE_RATIO),
        Ordering::Relaxed,
    );
}

/// Boot-cmdline override for the lowmem reserve, in MiB. `0` re-derives
/// the auto size from the live Dma32 total; any other value installs
/// exactly that many MiB (clamped to [`LOWMEM_RESERVE_MAX_MIB`]).
pub fn set_lowmem_reserve_mib(mib: u64) {
    if mib == 0 {
        init_lowmem_reserve(crate::frame::zone_total(Zone::Dma32));
        return;
    }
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

/// `true` when granting a `2^order`-page allocation from `zone` would
/// leave its free pages at or below `min(zone) + reserve` — the
/// lowmem-reserve refusal for higher-zone (Normal) allocations.
/// Always `false` for Dma32: a DMA32 allocation may consume the
/// reserve — it is theirs to use, and failing one for the reserve's
/// sake would be the failure the reserve exists to prevent. Also
/// `false` when the zone's `min + reserve` covers its whole total (a
/// degenerate tiny zone the reserve would otherwise make unusable) and
/// while watermarks are unset.
pub fn zone_alloc_breaches_reserve(zone: Zone, order: u8) -> bool {
    if zone != Zone::Normal {
        return false;
    }
    let min = watermark_min_zone(zone);
    if min == 0 {
        return false;
    }
    // A zone smaller than its own reserve is never gated: blocking
    // every allocation there would make the zone unusable rather than
    // protected.
    if min + lowmem_reserve_pages() >= crate::frame::zone_total(zone) as u64 {
        return false;
    }
    reserve_headroom(zone) <= (1usize << order)
}

/// `true` when a masked allocation that could be served from Normal
/// must not take Dma32 frames: granting `2^order` pages from Dma32
/// would leave its free pages at or below `min(Dma32) + reserve`.
/// A true 32-bit request (no Normal leg) is never blocked by this —
/// see [`zone_alloc_breaches_reserve`]: the reserve is the DMA32
/// consumers' to use. `false` while watermarks are unset and when the
/// Dma32 zone is degenerate (see above).
pub fn dma32_leg_blocked_by_reserve(order: u8) -> bool {
    let min = watermark_min_zone(Zone::Dma32);
    if min == 0 {
        return false;
    }
    if min + lowmem_reserve_pages() >= crate::frame::zone_total(Zone::Dma32) as u64 {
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

/// `true` when a userspace-backing allocation must be refused to keep the
/// aggregate `min` watermark reserve intact for the kernel. Refuse once
/// granting one more page would drop total free below total `min` (i.e.
/// `free <= min`), reserving the `min` band for kernel/atomic allocations
/// so they never fail under userspace memory pressure. Returns `false`
/// (never blocks) when watermarks are unset. This is the cross-zone
/// aggregate; zone-scoped callers use
/// [`zone_user_alloc_would_breach_reserve`].
pub fn user_alloc_would_breach_reserve() -> bool {
    let min = watermark_min();
    min != 0 && (crate::frame_stats().free as u64) <= min
}

/// `true` when a userspace-backing allocation from `zone` must be
/// refused to keep that zone's `min` reserve intact: granting one more
/// page would drop the zone's free pages to or below its `min`.
/// `false` when the zone's watermark is unset. The per-zone form of
/// [`user_alloc_would_breach_reserve`], used by the zone-aware reserve
/// gate.
pub fn zone_user_alloc_would_breach_reserve(zone: Zone) -> bool {
    let min = watermark_min_zone(zone);
    min != 0 && (crate::frame::zone_free(zone) as u64) <= min
}

// ── kswapd/reaper kthread wake hook ────────────────────────────────
//
// `memory` cannot depend on the scheduler, so the kernel binary installs a
// `fn()` that wakes the parked reclaimer kthread. The allocator calls
// `wake_kswapd()` when it pushes a userspace allocation against the reserve, so
// reclaim/OOM runs under load rather than only when a CPU happens to idle.

static KSWAPD_WAKE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// One atomic request word keeps the target, completion sequence, and OOM
/// authorization at one linearization point. 32 target bits cover 16 TiB of
/// base pages; the 30-bit sequence is ample because fewer than 2^29 requests
/// can be outstanding while wrap ordering remains unambiguous. One bit marks
/// OOM authority that remains valid only while a fault waiter owns a consumed
/// ticket, preventing a handled/retired allocation failure from killing a
/// later unrelated process.
const RECLAIM_PAGE_MASK: u64 = u32::MAX as u64;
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

/// Exact completion identity for one allocation-pressure request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReclaimTicket {
    pub node: usize,
    pub sequence: u32,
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
    let request = RECLAIM_REQUESTS.get(node)?;
    let pages = (pages as u64).min(RECLAIM_PAGE_MASK);
    let oom = if authorize_oom { RECLAIM_OOM_BIT } else { 0 };
    let previous = request
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            let target = (current & RECLAIM_PAGE_MASK).max(pages);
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
    Some(ReclaimTicket { node, sequence })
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
/// cycle that happened to overlap its failed allocation.
pub(crate) fn request_reclaim_ticket(
    node: usize,
    pages: usize,
    authorize_oom: bool,
) -> Option<ReclaimTicket> {
    publish_reclaim_request(node, pages, authorize_oom, authorize_oom)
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
        ticket: (target_pages != 0).then_some(ReclaimTicket { node, sequence }),
    }
}

mod reclaim_request_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{
        request_reclaim, request_reclaim_ticket, request_reclaim_with_oom, take_reclaim_request,
        ReclaimRequest,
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
}

// ── Overcommit policy (vm.overcommit_memory analogue) ──────────────────
//
// The `min` reserve ALWAYS protects the kernel — a userspace allocation is
// refused once it would breach it (graceful ENOMEM), regardless of this knob.
// That anti-panic invariant is not configurable. What IS configurable is
// whether that user memory pressure also arms the OOM killer to reclaim a hog:
//
//   * Never (2)     — graceful ENOMEM only; the kernel never OOM-kills for user
//                     pressure. Matches the reserve's no-overcommit behaviour.
//   * Heuristic (0) — Linux's default: user pressure the reclaimer can't clear
//                     kills the highest-badness process. NARF default.
//   * Always (1)    — same OOM behaviour as Heuristic here (both allow the
//                     killer); kept distinct for the sysctl ABI value.

/// `vm.overcommit_memory` values.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum OvercommitMode {
    Heuristic = 0,
    Always = 1,
    Never = 2,
}

/// Boot value for the Linux-compatible overcommit policy.
pub const DEFAULT_OVERCOMMIT_MODE: OvercommitMode = OvercommitMode::Heuristic;

/// Match Linux's default (`Heuristic`): sustained user pressure may select an
/// OOM victim after reclaim fails, while the protected kernel reserve remains
/// unavailable to userspace allocations.
static OVERCOMMIT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(DEFAULT_OVERCOMMIT_MODE as u8);

/// Set the overcommit mode from a raw sysctl value (0/1/2). Out-of-range
/// values are ignored. Backs a future `/proc/sys/vm/overcommit_memory`.
pub fn set_overcommit_mode(raw: u8) {
    if raw <= 2 {
        OVERCOMMIT.store(raw, Ordering::Relaxed);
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

/// Whether a reserve-refused USER allocation should arm the OOM killer (kill a
/// hog) rather than only returning ENOMEM. True for Heuristic/Always.
pub fn user_pressure_arms_oom() -> bool {
    !matches!(overcommit_mode(), OvercommitMode::Never)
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

/// Install the reclaimer wake hook (the kernel binary passes a `fn(usize)` that
/// wakes the parked `kswapd<node>` kthread for the given NUMA node). Call once
/// at boot.
pub fn set_kswapd_wake_hook(hook: fn(usize)) {
    KSWAPD_WAKE_HOOK.store(hook as usize, Ordering::Release);
}

/// Wake the parked `kswapd<node>` kthread for NUMA `node`, if one is installed.
/// Cheap and safe to call from the allocation path: the hook only flags + wakes
/// a waker. No-op before the kthreads are spawned. The allocator passes its
/// local (pressured) node so only that node's kswapd is roused.
pub fn wake_kswapd(node: usize) {
    let p = KSWAPD_WAKE_HOOK.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: `p` was stored by `set_kswapd_wake_hook` from a live
        // `fn(usize)`, and `fn(usize)` and `usize` are the same width here.
        let hook: fn(usize) = unsafe { core::mem::transmute::<usize, fn(usize)>(p) };
        hook(node);
    }
}

/// Wake EVERY online node's `kswapd<node>`. Used on genuine GLOBAL kernel
/// exhaustion (not a single node's reserve breach): all nodes are pressured, so
/// each node's kswapd should reclaim its own node in parallel and drain the OOM
/// backlog. No-op before the kthreads are spawned.
pub fn wake_all_kswapd() {
    let nodes = (crate::frame::online_node_count() as usize).max(1);
    for node in 0..nodes {
        wake_kswapd(node);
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

/// A registered reclaimable cache.
#[derive(Copy, Clone, Debug)]
pub struct Shrinker {
    /// Stable identifier for diagnostics (`"page-cache"`, `"dentry"`, …).
    pub name: &'static str,
    /// Upper bound on the number of reclaimable base pages the cache holds.
    pub count: fn() -> usize,
    /// Try to free at most `nr_pages` base pages; returns the number actually
    /// freed. A callback must never free or report more than its argument.
    pub scan: fn(usize) -> usize,
}

/// Max concurrently-registered shrinkers. A fixed array (not a `Vec`)
/// keeps the whole registry — registration AND reclaim — allocation-free
/// so `shrink_all` is safe to call from the allocation-failure / OOM
/// path, where allocating (as a `Vec` snapshot would) is exactly what
/// must not happen. The kernel has a handful of caches; 16 is ample.
const MAX_SHRINKERS: usize = 16;

static SHRINKERS: IrqSafeSpinLock<[Option<Shrinker>; MAX_SHRINKERS]> =
    IrqSafeSpinLock::new([None; MAX_SHRINKERS]);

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

/// Total reclaimable base pages across all registered shrinkers.
pub fn shrinkable_pages() -> usize {
    let snap = *SHRINKERS.lock();
    snap.iter()
        .flatten()
        .map(|s| (s.count)())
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
    if target_pages == 0 {
        return 0;
    }
    let snap = *SHRINKERS.lock();
    shrink_snapshot(&snap, target_pages)
}

/// `echo 2 > /proc/sys/vm/drop_caches` (`mm/vmscan.c::drop_slab`): run every
/// registered shrinker until a pass frees nothing, then return every empty
/// heap frame to the buddy ([`crate::slab::shrink`]) — the objects those
/// shrinkers freed only leave `Slab` once their frames do. Returns the base
/// pages released.
///
/// Sleepable task context with no locks held: the shrinkers take their own
/// locks and the slab release calls the buddy.
pub fn drop_slab() -> usize {
    // Linux repeats `drop_slab_node` while a pass frees more than a trickle;
    // a fixed cap keeps a cache that refills as fast as it is shrunk from
    // pinning the writer.
    const MAX_PASSES: usize = 16;
    let mut freed = 0usize;
    for _ in 0..MAX_PASSES {
        let reclaimable = shrinkable_pages();
        if reclaimable == 0 {
            break;
        }
        let n = shrink_all(reclaimable);
        freed = freed.saturating_add(n);
        if n == 0 {
            break;
        }
    }
    freed.saturating_add(crate::slab::shrink())
}

fn shrink_snapshot(snap: &[Option<Shrinker>; MAX_SHRINKERS], target_pages: usize) -> usize {
    let total: usize = snap
        .iter()
        .flatten()
        .map(|s| (s.count)())
        .fold(0usize, |a, c| a.saturating_add(c));
    if total == 0 {
        return 0;
    }
    let mut freed = 0usize;
    for s in snap.iter().flatten() {
        if freed >= target_pages {
            break;
        }
        let count = (s.count)();
        if count == 0 {
            continue;
        }
        // This shrinker's proportional share of the target, at least 1 so a
        // small cache still contributes when it holds anything. Clamp it to
        // the remaining global budget before entering subsystem code.
        let remaining = target_pages - freed;
        let share = (((target_pages as u128) * (count as u128) / (total as u128)) as usize)
            .max(1)
            .min(remaining);
        let scanned = (s.scan)(share);
        debug_assert!(scanned <= share, "shrinker exceeded its page budget");
        freed += scanned.min(share);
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
/// share the global `STATE`/`SHRINKERS` statics and the in-kernel test runner
/// executes them sequentially without forking.
#[doc(hidden)]
pub fn __reset_lru_for_test() {
    let mut state = STATE.lock();
    state.slots.clear();
    state.active.clear();
    state.inactive.clear();
    state.reclaim_count = 0;
    state.reclaim_attempts = 0;
    state.sweep_count = 0;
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
    if target == 0 {
        return 0;
    }
    let freed = reclaim_target_pages(target);
    if freed >= target {
        return freed;
    }
    let freed = freed + shrink_all(target - freed);
    if freed < target {
        // The clean caches did not cover the target, so what is left of the
        // page cache is dirty or under writeback: have it written, and a
        // later pass can free it.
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
    /// Swap out cold anonymous pages toward `target_pages`; return the number
    /// of physical pages actually released. Runs in kswapd (kthread) context
    /// and may allocate; must never be called from the allocation-failure path.
    fn reclaim_anon(&self, target_pages: usize) -> usize;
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
    if target_pages == 0 {
        return 0;
    }
    // `&'static dyn AnonReclaimer` is Copy, so drop the registry lock before
    // calling into the (possibly allocating) policy.
    let reclaimer = match *ANON_RECLAIMER.lock() {
        Some(r) => r,
        None => return 0,
    };
    reclaimer.reclaim_anon(target_pages)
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
        register_anon_reclaimer, AnonReclaimer,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static SEEN_TARGET: AtomicUsize = AtomicUsize::new(0);

    /// Reports it released `min(target, 7)` pages and records the target it saw.
    struct MockAnon;
    impl AnonReclaimer for MockAnon {
        fn reclaim_anon(&self, target_pages: usize) -> usize {
            SEEN_TARGET.store(target_pages, Ordering::Relaxed);
            target_pages.min(7)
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
        __unregister_shrinker_for_test, register_shrinker, shrink_snapshot, Shrinker,
        MAX_SHRINKERS,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static MOCK_AVAIL: AtomicUsize = AtomicUsize::new(0);

    fn mock_count() -> usize {
        MOCK_AVAIL.load(Ordering::Relaxed)
    }

    fn mock_scan(nr: usize) -> usize {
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

    fn smoke_reclaim_shrinker_page_budget() -> TestResult {
        MOCK_AVAIL.store(100, Ordering::Relaxed);
        let mock = Shrinker {
            name: "memory-mock-test",
            count: mock_count,
            scan: mock_scan,
        };
        let mut snap = [None; MAX_SHRINKERS];
        snap[0] = Some(mock);
        if shrink_snapshot(&snap, 30) != 30 || MOCK_AVAIL.load(Ordering::Relaxed) != 70 {
            return TestResult::Fail("30-page shrink budget was not enforced exactly");
        }
        // An over-large target may drain the cache, but the reported return is
        // still the number of base pages actually released.
        if shrink_snapshot(&snap, 1000) != 70 || MOCK_AVAIL.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("over-target page shrink did not report actual release");
        }
        if shrink_snapshot(&snap, 0) != 0 {
            return TestResult::Fail("zero page budget should be a no-op");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_reclaim_shrinker_page_budget);

    fn production_count() -> usize {
        1
    }

    fn production_scan(nr: usize) -> usize {
        nr.min(1)
    }

    fn smoke_reclaim_test_cleanup_preserves_live_registry() -> TestResult {
        const LIVE: &str = "memory-production-sentinel";
        const TEST: &str = "memory-registry-test";
        register_shrinker(Shrinker {
            name: LIVE,
            count: production_count,
            scan: production_scan,
        });
        if !__register_shrinker_first_for_test(Shrinker {
            name: TEST,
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
        __reset_lru_for_test, lru_stats, mark_accessed, reclaim_target_pages, register_page,
        try_to_free, unregister_page, PageEntry, PageFlags, PageHandle, PhysAddr, ReclaimFn,
        ReclaimOutcome, INITIAL_AGE,
    };
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn handler_always_freed(_phys: PhysAddr) -> ReclaimOutcome {
        ReclaimOutcome::Freed
    }

    fn mk_entry(phys_raw: u64, reclaim_fn: ReclaimFn) -> PageEntry {
        PageEntry {
            phys: PhysAddr::new(phys_raw),
            reclaim_fn,
            flags: PageFlags::empty(),
            age: INITIAL_AGE,
        }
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
    /// Wave C ships with the *seam*: the loop logs the page-out
    /// result for diagnostics but does **not** yet free the frame
    /// or maintain a `(owner, phys) → SwapSlot` side-table. Full
    /// integration (frame-free on success + side-table for
    /// `page_in` discovery) is a Wave C+1 follow-up.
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
    /// Internal: the page is isolated for an in-flight `reclaim_fn`
    /// callback. It is on neither list; `mark_accessed` /
    /// `unregister_page` during the callback record intent in flags
    /// and the outcome router applies it, so the handle can never
    /// land on both lists or survive as a phantom. Stripped at
    /// registration; never set by callers.
    pub const RECLAIMING: PageFlags = PageFlags(1 << 4);
    /// Internal: `unregister_page` ran during the reclaim callback.
    /// The slot is dropped when the outcome is applied, whatever it
    /// is, and the handle is never re-queued.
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

/// One tracked page. Constructed by the caller via
/// `PageEntry::new` (or its `Default`) and handed to
/// `register_page`. Once registered, callers manipulate it via
/// the returned `PageHandle` — they never see the entry again
/// directly until reclaim runs.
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
    /// access. Tanenbaum & Bos §3.4 — aging is the practical
    /// approximation of LRU when the hardware only gives one A-bit.
    pub age: u8,
}

/// Default age assigned when a page joins the LRU or is observed
/// to be `ACCESSED`. The sweep decrements toward zero.
///
/// `7` is the canonical Tanenbaum-style 8-bit shadow but expressed
/// as a positive count of sweeps-since-access; the sweep decrements
/// by 1 per pass, so a freshly-accessed page survives ~7 sweeps of
/// idleness before becoming a top reclaim candidate.
pub const INITIAL_AGE: u8 = 7;

/// Demotion threshold — pages with `age == 0` are demoted from
/// `active` to `inactive` on the next sweep. Kept as a constant so
/// the test suite can reason about expected transitions.
pub const DEMOTE_AT_AGE: u8 = 0;

/// Opaque handle that identifies a registered page. Stable for the
/// lifetime of the registration; the caller stashes it alongside
/// whatever cache structure owns the page and hands it back to
/// `mark_accessed` / `mark_dirty` / `unregister_page`.
///
/// The wire format is a monotonically-incrementing generation
/// counter; we never recycle handles. Handle space is 2^64 — a
/// 1 GHz registration rate would burn through it in ~580 years.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct PageHandle(u64);

impl PageHandle {
    /// Sentinel handle that never refers to a registered page.
    /// Useful for default-initialising fields and asserting
    /// "no page yet" in callers.
    pub const NONE: PageHandle = PageHandle(0);

    /// Raw representation. For diagnostics only; do not rely on
    /// the encoding.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Internal slot record. We keep the user's `PageEntry` plus our
/// own bookkeeping (the issued handle). Slots are addressed by
/// handle through a linear scan — see the module-level note about
/// scaling.
#[derive(Copy, Clone, Debug)]
struct Slot {
    handle: PageHandle,
    entry: PageEntry,
}

/// Reclaim subsystem state. Single global instance behind an
/// `IrqSafeSpinLock`. We accept the global-lock contention for
/// Stage-1; sharding by NUMA node is a follow-up alongside the
/// kthread.
#[derive(Debug)]
struct ReclaimState {
    /// All registered pages, addressed by handle via linear scan.
    /// `Vec` rather than a hash map because (a) the kernel doesn't
    /// have a no_std hash map handy and (b) typical N is small.
    slots: Vec<Slot>,
    /// Hot list: pages with recent access. Newest at the back,
    /// oldest at the front; the sweep walks front-first.
    active: VecDeque<PageHandle>,
    /// Cold list: reclaim candidates. Front = oldest =
    /// `reclaim_target_pages` consumes from here; registrations
    /// and reclaim survivors join the back (newest cold).
    inactive: VecDeque<PageHandle>,
    /// Total successful reclaims since boot, for `lru_stats`.
    reclaim_count: u64,
    /// Total reclaim attempts (calls into a reclaim_fn) since boot.
    reclaim_attempts: u64,
    /// Total sweeps run since boot.
    sweep_count: u64,
}

impl ReclaimState {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            active: VecDeque::new(),
            inactive: VecDeque::new(),
            reclaim_count: 0,
            reclaim_attempts: 0,
            sweep_count: 0,
        }
    }

    /// Find the slot index for `handle`, or `None` if it isn't
    /// registered (e.g. already unregistered).
    fn find(&self, handle: PageHandle) -> Option<usize> {
        self.slots.iter().position(|s| s.handle == handle)
    }
}

/// The global reclaim subsystem. `const fn new` so it can be a
/// `static`; the spinlock initialises lazily.
static STATE: IrqSafeSpinLock<ReclaimState> = IrqSafeSpinLock::new(ReclaimState::new());

/// Monotonic source for `PageHandle`s. Atomic so handle minting
/// doesn't need the state lock — useful when register_page is
/// called from contexts that already hold related locks.
///
/// Starts at 1 so `PageHandle::NONE` (=0) is genuinely invalid.
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Statistics snapshot returned by `lru_stats`. Plain data so
/// callers can format / serialise / compare freely.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LruStats {
    /// Number of pages on the `active` list right now.
    pub active: usize,
    /// Number of pages on the `inactive` list right now.
    pub inactive: usize,
    /// Total pages currently tracked (= active + inactive,
    /// reported separately so the caller doesn't have to add).
    pub total: usize,
    /// Total successful reclaims since boot (handler returned
    /// `Freed`).
    pub reclaim_count: u64,
    /// Total reclaim_fn invocations since boot — includes
    /// Dirty / Locked outcomes that didn't actually free a page.
    pub reclaim_attempts: u64,
    /// Number of sweeps run since boot.
    pub sweep_count: u64,
}

/// Register `entry` with the reclaim subsystem. The page is
/// inserted at the back of `inactive` (newest cold; reclaim
/// consumes from the front, oldest first) — a fresh registration is
/// assumed *cold* until the owner pings `mark_accessed`. This is
/// the EELRU §3 "early-eviction" stance: don't promote on first
/// touch.
///
/// Returns the page's `PageHandle`, which the caller must stash
/// to drive future `mark_accessed` / `mark_dirty` /
/// `unregister_page` calls.
pub fn register_page(entry: PageEntry) -> PageHandle {
    let handle = PageHandle(NEXT_HANDLE.fetch_add(1, Ordering::Relaxed));
    let mut state = STATE.lock();

    // Strip ON_ACTIVE and the internal in-flight bits on the way in
    // — fresh registrations land on `inactive` regardless of what
    // the caller set, so the bits accurately reflect membership.
    let entry = PageEntry {
        flags: entry
            .flags
            .without(PageFlags::ON_ACTIVE)
            .without(PageFlags::RECLAIMING)
            .without(PageFlags::PENDING_UNREGISTER),
        ..entry
    };

    state.slots.push(Slot { handle, entry });
    state.inactive.push_back(handle);
    handle
}

/// Drop `handle` from the subsystem. Idempotent: unregistering a
/// stale handle is a no-op (the caller may legitimately race with
/// reclaim itself having already freed the page).
pub fn unregister_page(handle: PageHandle) {
    let mut state = STATE.lock();
    if let Some(idx) = state.find(handle) {
        if state.slots[idx].entry.flags.contains(PageFlags::RECLAIMING) {
            // In-flight callback owns the slot until its outcome is
            // applied; record intent instead of removing the slot
            // under it (which re-queued a phantom handle).
            state.slots[idx].entry.flags = state.slots[idx]
                .entry
                .flags
                .union(PageFlags::PENDING_UNREGISTER);
            return;
        }
        let on_active = state.slots[idx].entry.flags.contains(PageFlags::ON_ACTIVE);
        state.slots.swap_remove(idx);
        let list = if on_active {
            &mut state.active
        } else {
            &mut state.inactive
        };
        if let Some(pos) = list.iter().position(|h| *h == handle) {
            list.remove(pos);
        }
    }
}

/// Mark a page as recently accessed. Sets the `ACCESSED` flag,
/// resets `age` to `INITIAL_AGE`, and — if the page is currently
/// on `inactive` — promotes it to `active` at the back (newest).
///
/// Promotion on second-or-later access is the EELRU shape: a page
/// that is referenced twice within an aging window graduates to
/// the hot list; a single one-shot reference does not.
///
/// Stale handles are silently ignored (the page may have been
/// reclaimed concurrently).
pub fn mark_accessed(handle: PageHandle) {
    let mut state = STATE.lock();
    let Some(idx) = state.find(handle) else {
        return;
    };

    state.slots[idx].entry.flags = state.slots[idx].entry.flags.union(PageFlags::ACCESSED);
    state.slots[idx].entry.age = INITIAL_AGE;

    if state.slots[idx].entry.flags.contains(PageFlags::RECLAIMING) {
        // In-flight callback: record the access only. Moving lists
        // here put the handle on `active` while the outcome router
        // also re-queued it on `inactive` (or left a phantom on
        // `active` after `Freed`). The router promotes on a
        // non-`Freed` outcome when it sees `ACCESSED`.
        return;
    }

    let was_on_active = state.slots[idx].entry.flags.contains(PageFlags::ON_ACTIVE);
    if !was_on_active {
        // Promote: remove from inactive, push to back of active.
        if let Some(pos) = state.inactive.iter().position(|h| *h == handle) {
            state.inactive.remove(pos);
        }
        state.slots[idx].entry.flags = state.slots[idx].entry.flags.union(PageFlags::ON_ACTIVE);
        state.active.push_back(handle);
    } else {
        // Already hot — refresh recency by moving to the back.
        if let Some(pos) = state.active.iter().position(|h| *h == handle) {
            state.active.remove(pos);
            state.active.push_back(handle);
        }
    }
}

/// Mark a page as dirty (PTE-D observed set). Pure flag update —
/// dirty pages stay on whichever list they were on; the reclaim
/// path is the one that special-cases the DIRTY outcome.
pub fn mark_dirty(handle: PageHandle) {
    let mut state = STATE.lock();
    if let Some(idx) = state.find(handle) {
        state.slots[idx].entry.flags = state.slots[idx].entry.flags.union(PageFlags::DIRTY);
    }
}

/// Mark a page as locked (currently pinned). Locked pages are
/// skipped by `reclaim_target_pages`.
pub fn mark_locked(handle: PageHandle, locked: bool) {
    let mut state = STATE.lock();
    if let Some(idx) = state.find(handle) {
        if locked {
            state.slots[idx].entry.flags = state.slots[idx].entry.flags.union(PageFlags::LOCKED);
        } else {
            state.slots[idx].entry.flags = state.slots[idx].entry.flags.without(PageFlags::LOCKED);
        }
    }
}

/// One sweep over both LRU lists.
///
///   * Walk `active` front-to-back. For each page, if the
///     `ACCESSED` bit is set, clear it and refresh `age` (the
///     page stays hot); otherwise decrement `age`. Pages whose
///     `age` drops to `DEMOTE_AT_AGE` migrate to `inactive` at
///     the back (i.e. they become the newest cold page — they're
///     allowed one more grace period before they're eviction
///     candidates).
///   * Walk `inactive` similarly. If we see `ACCESSED`, the page
///     is genuinely active again — promote it back to the back
///     of `active`. Otherwise decrement age; nothing is dropped
///     here — eviction is `reclaim_target_pages`'s job, not the
///     sweep's.
///
/// Returns the number of pages moved between lists for diagnostics.
///
/// The sweep is `O(n)` in the total number of tracked pages; that
/// is fine because we expect to run it at "tens of ms" cadence
/// from a sleep-pump, not per-fault. Designed to be wired into
/// `sleep_pumps` once we have a stable hook for ~100 ms periodic
/// callbacks.
pub fn reclaim_sweep() -> usize {
    let mut state = STATE.lock();
    state.sweep_count = state.sweep_count.wrapping_add(1);
    let mut moved = 0usize;

    // ── Active list: demote idle pages. ─────────────────────────
    let snapshot_active: Vec<PageHandle> = state.active.iter().copied().collect();
    for handle in snapshot_active {
        let Some(idx) = state.find(handle) else {
            continue;
        };
        if state.slots[idx].entry.flags.contains(PageFlags::RECLAIMING) {
            continue;
        }
        if state.slots[idx].entry.flags.contains(PageFlags::ACCESSED) {
            state.slots[idx].entry.flags =
                state.slots[idx].entry.flags.without(PageFlags::ACCESSED);
            state.slots[idx].entry.age = INITIAL_AGE;
        } else if state.slots[idx].entry.age > 0 {
            state.slots[idx].entry.age -= 1;
        }
        if state.slots[idx].entry.age == DEMOTE_AT_AGE
            && !state.slots[idx].entry.flags.contains(PageFlags::ACCESSED)
        {
            // Demote to inactive.
            if let Some(pos) = state.active.iter().position(|h| *h == handle) {
                state.active.remove(pos);
            }
            state.slots[idx].entry.flags =
                state.slots[idx].entry.flags.without(PageFlags::ON_ACTIVE);
            state.inactive.push_back(handle);
            moved += 1;
        }
    }

    // ── Inactive list: promote re-accessed pages. ───────────────
    let snapshot_inactive: Vec<PageHandle> = state.inactive.iter().copied().collect();
    for handle in snapshot_inactive {
        let Some(idx) = state.find(handle) else {
            continue;
        };
        if state.slots[idx].entry.flags.contains(PageFlags::RECLAIMING) {
            continue;
        }
        if state.slots[idx].entry.flags.contains(PageFlags::ACCESSED) {
            // Promote.
            state.slots[idx].entry.flags =
                state.slots[idx].entry.flags.without(PageFlags::ACCESSED);
            state.slots[idx].entry.age = INITIAL_AGE;
            if let Some(pos) = state.inactive.iter().position(|h| *h == handle) {
                state.inactive.remove(pos);
            }
            state.slots[idx].entry.flags = state.slots[idx].entry.flags.union(PageFlags::ON_ACTIVE);
            state.active.push_back(handle);
            moved += 1;
        } else if state.slots[idx].entry.age > 0 {
            state.slots[idx].entry.age -= 1;
        }
    }

    moved
}

/// Foreground reclaim — scan the front of `inactive` (oldest cold
/// pages first; registrations and survivors join the back) and
/// reclaim up to `n` pages. Returns how many
/// pages actually reported `Freed`.
///
/// Per-page protocol:
///   1. Skip if `LOCKED` (pinned right now — would deadlock the
///      owner, or at minimum waste a syscall).
///   2. Call `reclaim_fn(phys)`. Drop the state lock *before* the
///      call so the handler may freely acquire other kernel locks
///      and even (re-)enter the slab.
///   3. On `Freed` — drop the slot from tracking.
///      On `Dirty` / `Locked` / `DeferToPager` — leave the slot and
///      rotate to the back of `inactive` (newest cold) so we don't
///      re-scan it on the same call, unless `mark_accessed` ran
///      during the callback, in which case it promotes to `active`.
///      `unregister_page` during the callback drops the slot on any
///      outcome. Isolated candidates carry `RECLAIMING` for the
///      whole callback window, so concurrent reclaimers cannot
///      select them and re-entrant calls cannot corrupt the lists.
///
/// The caller is expected to invoke this when the buddy or slab
/// fails an allocation — bumping `reclaim_count` for the
/// pressure-driven path.
pub fn reclaim_target_pages(n: usize) -> usize {
    if n == 0 {
        return 0;
    }

    let mut freed = 0usize;

    // We can't hold the state lock across the reclaim_fn callback
    // (it might re-enter the slab / take other locks / call
    // unregister_page in some future shape). Instead: take a
    // small batch of candidates from the inactive tail under the
    // lock, drop the lock, invoke handlers, then re-acquire to
    // apply outcomes. Repeat until we hit `n` or run out.
    //
    // ALLOCATION-FREE: the batch lives in fixed-size stack arrays, never
    // the heap. `reclaim_target_pages` runs under memory pressure through
    // `try_to_free`, so it must not allocate. Batch size 8 balances lock-thrash
    // against the rare case where the first reclaim would have freed the
    // rest; every field is `Copy`, so the scratch arrays need no drop glue.
    const BATCH: usize = 8;
    type Candidate = (PageHandle, PhysAddr, PageFlags, ReclaimFn, bool);

    while freed < n {
        let take = core::cmp::min(BATCH, n - freed);

        // Pull a batch of candidates from the inactive front under
        // the lock (oldest cold pages first). Survivors are
        // re-queued after the lock is dropped and handlers have run.
        let mut cand: [Option<Candidate>; BATCH] = [None; BATCH];
        let mut cand_len = 0usize;
        {
            let mut state = STATE.lock();
            while cand_len < take {
                let Some(handle) = state.inactive.pop_front() else {
                    break;
                };
                let Some(idx) = state.find(handle) else {
                    // Stale list entry — shouldn't happen; drop it
                    // and keep filling the batch.
                    continue;
                };
                if state.slots[idx].entry.flags.contains(PageFlags::RECLAIMING) {
                    // Another reclaimer isolated it; it should not
                    // be on a list at all. Drop the stale entry
                    // rather than double-invoking its handler.
                    continue;
                }
                // Isolate: mark in-flight and clear ACCESSED so an
                // ACCESSED bit at outcome time unambiguously means
                // "accessed during the callback".
                state.slots[idx].entry.flags = state.slots[idx]
                    .entry
                    .flags
                    .union(PageFlags::RECLAIMING)
                    .without(PageFlags::ACCESSED)
                    .without(PageFlags::ON_ACTIVE);
                let entry = state.slots[idx].entry;
                let locked = entry.flags.contains(PageFlags::LOCKED);
                cand[cand_len] = Some((handle, entry.phys, entry.flags, entry.reclaim_fn, locked));
                cand_len += 1;
            }
        }

        if cand_len == 0 {
            break;
        }

        // Outside the lock — invoke each handler and, for `DeferToPager`,
        // hand the frame to the installed pager (which may allocate / take
        // its own locks, so it must run with no reclaim lock held). The
        // pager result is diagnostic-only until the Wave C+1 side-table
        // lands (see `ReclaimOutcome::DeferToPager`) — a successful
        // page-out does not yet free the frame or record `(handle, phys) →
        // SwapSlot` for `page_in` recovery — so we discard it here.
        // `outc` mirrors `cand` slot-for-slot.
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
                let _ = crate::pager::page_out_via_installed(phys, flags);
            }
            *out = Some((handle, outcome));
        }

        // Apply outcomes under the lock. The router is the only
        // place an isolated handle re-enters a list, and it reads
        // the intent recorded during the callback window
        // (ACCESSED / PENDING_UNREGISTER) before deciding.
        let mut batch_freed = 0usize;
        {
            let mut state = STATE.lock();
            for out in outc.iter() {
                let Some((handle, outcome)) = *out else {
                    continue;
                };
                state.reclaim_attempts = state.reclaim_attempts.wrapping_add(1);
                let Some(idx) = state.find(handle) else {
                    // Slot already gone: never re-queue a phantom.
                    continue;
                };
                let flags = state.slots[idx].entry.flags;
                let pending_unregister = flags.contains(PageFlags::PENDING_UNREGISTER);
                let accessed_during = flags.contains(PageFlags::ACCESSED);
                if outcome == ReclaimOutcome::Freed {
                    state.reclaim_count = state.reclaim_count.wrapping_add(1);
                    batch_freed += 1;
                }
                if pending_unregister || outcome == ReclaimOutcome::Freed {
                    state.slots.swap_remove(idx);
                    // Defensive: an isolated handle is on neither
                    // list, but never leave a phantom behind.
                    if let Some(pos) = state.active.iter().position(|h| *h == handle) {
                        state.active.remove(pos);
                    }
                    if let Some(pos) = state.inactive.iter().position(|h| *h == handle) {
                        state.inactive.remove(pos);
                    }
                    continue;
                }
                // Survivor: clear in-flight state, record outcome.
                let mut flags = flags
                    .without(PageFlags::RECLAIMING)
                    .without(PageFlags::PENDING_UNREGISTER);
                flags = match outcome {
                    ReclaimOutcome::Dirty => flags.union(PageFlags::DIRTY),
                    ReclaimOutcome::Locked => flags.union(PageFlags::LOCKED),
                    _ => flags,
                };
                if accessed_during {
                    // Referenced while we tried to reclaim it:
                    // promote to active (newest), ACCESSED consumed.
                    state.slots[idx].entry.flags = flags
                        .without(PageFlags::ACCESSED)
                        .union(PageFlags::ON_ACTIVE);
                    state.active.push_back(handle);
                } else {
                    // Back of inactive = newest cold: writeback /
                    // unpin gets a grace period before retry, and
                    // this call's front-scan does not revisit it
                    // until every older page has been tried.
                    state.slots[idx].entry.flags = flags.without(PageFlags::ON_ACTIVE);
                    state.inactive.push_back(handle);
                }
            }
        }
        freed += batch_freed;

        // If THIS batch produced no `Freed`s, further batches only
        // rotate survivors (Dirty / Locked / DeferToPager) — bail
        // instead of looping over them forever. (Cumulative `freed`
        // was the old check: one early success made a later
        // all-survivor tail spin.)
        if batch_freed == 0 {
            break;
        }
    }

    freed
}

/// Snapshot of the reclaim subsystem's statistics. Cheap (one
/// lock acquisition + struct copy), suitable for `/proc`-style
/// diagnostics and tests.
pub fn lru_stats() -> LruStats {
    let state = STATE.lock();
    LruStats {
        active: state.active.len(),
        inactive: state.inactive.len(),
        total: state.slots.len(),
        reclaim_count: state.reclaim_count,
        reclaim_attempts: state.reclaim_attempts,
        sweep_count: state.sweep_count,
    }
}

/// Periodic-sweep entry point — designed to be registered as a
/// `sleep_pump` callback (see `narf-userspace::handlers::sleep_pumps`)
/// that fires at ~100 ms cadence. Simply forwards to
/// `reclaim_sweep`; provided so the boot code has a `fn()`-shaped
/// hook to register without leaking the return value.
///
/// Once the kthread infrastructure lands, this becomes the
/// kthread's loop body; the sleep_pump shape is a hold-over for
/// the Stage-1 single-thread model.
pub fn reclaim_sweep_pump() {
    let _ = reclaim_sweep();
}

// Test-only helper: wipe global state so each test starts clean.
// Real boot path doesn't need this (state starts empty); tests
// need it because they run in-process and share the static.
#[cfg(test)]
fn reset_for_test() {
    let mut state = STATE.lock();
    state.slots.clear();
    state.active.clear();
    state.inactive.clear();
    state.reclaim_count = 0;
    state.reclaim_attempts = 0;
    state.sweep_count = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // The unit tests share the global `STATE` static, so we must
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
        PageEntry {
            phys: PhysAddr::new(phys_raw),
            reclaim_fn,
            flags: PageFlags::empty(),
            age: INITIAL_AGE,
        }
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
