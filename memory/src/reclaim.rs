// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When memory is short: the marks that say so, the requests to kswapd, and what gives
//! memory back.
//!
//! Pages of programs and of files come from the lists of [`crate::lru`], by way of
//! [`crate::vmscan`]. What the caches of the kernel hold in the heap comes from the shrinkers
//! that are registered here. [`try_to_free_ctx`] asks both, each for its part.
//!
//! # Allocation context
//!
//! Global allocation may happen while an arbitrary subsystem lock is held, so
//! it never sleeps, and with a spinlock held it invokes no reclaim callback.
//! Without one it has clean pages of files dropped before it fails
//! ([`crate::direct_reclaim`]). Allocation failures publish a
//! bounded, per-node request through `request_reclaim`; the scheduler-owned
//! kswapd task consumes it and drives the reclaim APIs below. Existing explicit
//! callers remain outside `GlobalAlloc` and must independently uphold their
//! lock and execution-context contract.

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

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

/// Test-only hook: install a raw `low` mark for `zone` and return the displaced
/// one, which the caller must put back. `min` and `high` stay.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_swap_watermark_low(zone: Zone, pages: u64) -> u64 {
    WMARK_LOW[zone.index()].swap(pages, Ordering::Relaxed)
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

/// The first sleep of kswapd is so short (`HZ/10` in `kswapd_try_to_sleep`).
const KSWAPD_SHORT_SLEEP_NS: u64 = 100_000_000;

/// `kswapd_try_to_sleep` counts sleeps of a kswapd that were none: with `settled`, its
/// node was at the high mark when it went to sleep, or there was nothing left to take, and
/// then one from which it was woken after `slept_ns`, too soon.
pub fn count_kswapd_sleep(settled: bool, slept_ns: u64) {
    if !settled {
        count_event(VmEvent::KswapdHighWmarkHitQuickly, 1);
    } else if slept_ns < KSWAPD_SHORT_SLEEP_NS {
        count_event(VmEvent::KswapdLowWmarkHitQuickly, 1);
    }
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

// ── Parallel kswapd workers per node (slice D, #3822) ─────────────
//
// Multiple kswapd workers per NUMA node, count configurable.
// Linux runs one kswapd per pgdat and gets reclaim parallelism from
// direct reclaim in allocating tasks. So does NARF for the memory of
// programs (`crate::direct_reclaim`). The allocator itself, whose
// caller may hold any lock, has the heap give back empty frames at
// most and publishes a request, so for the kernel's own memory the
// parallelism lives in kswapd. That is deliberately beyond the Linux
// shape.
//
// Workers need no partition: who takes a page off its list has it alone.

/// Hard cap on kswapd workers per node. Bounds parked task stacks
/// and bucket-range granularity; explicit configuration clamps here.
pub const KSWAPD_THREADS_MAX: usize = 16;
/// Default cap when the count is automatic: min(node CPUs, this).
/// Explicit configuration may go up to [`KSWAPD_THREADS_MAX`].
pub const KSWAPD_THREADS_DEFAULT_CAP: usize = 8;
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
    // waits outside the lock. IRQ context and an explicit atomic scope do, and one of a
    // filesystem or of I/O, whose reclaim was not a full one (`out_of_memory`).
    let authorize_oom = authorize_oom
        && !narf_lib::context::in_irq()
        && crate::context::explicit_alloc_flags().may_enter_fs();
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
    crate::context::alloc_flags().may_wait() && wait_for_cycle(ticket, waits, may_swap)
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
    make_room_first(RoomFor::Task);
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
    make_room_first(RoomFor::Task);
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

mod node;
pub(crate) use node::{
    has_room, heap_grows, is_above_low, make_room_for_heap, make_room_near, node_reclaim_enabled,
    reclaim_alone, Reach,
};
pub use node::{
    make_room_first, make_room_outside, min_slab_ratio, min_unmapped_ratio, node_reclaim_unmaps,
    set_make_room_hook, set_min_slab_ratio, set_min_unmapped_ratio, set_node_files_hook,
    set_node_reclaim_distance, set_zone_reclaim_mode, zone_reclaim_mode, NodeFiles, RoomFor,
};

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
    /// `node_reclaim`, and what lowers the limit of a memory cgroup.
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
    /// Pages that a program has mapped stay, and nobody is asked to unmap them
    /// (`may_unmap` of a `scan_control`).
    pub const NO_UNMAP: ReclaimFlags = ReclaimFlags(1 << 7);
    /// The one who needs the memory holds something of a filesystem: a cache that would
    /// enter one to give memory back stays as it is (no `__GFP_FS` in a `scan_control`,
    /// which `super_cache_scan` asks for).
    pub const NO_FS: ReclaimFlags = ReclaimFlags(1 << 8);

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
    pub(crate) fn tally(&self) -> crate::vmstat::ReclaimTally {
        let ctx = ReclaimCtx {
            flags: self.by,
            ..ReclaimCtx::for_memcg(self.memcg, 0)
        };
        crate::vmstat::ReclaimTally::new(&ctx, false)
    }

    /// Whether to look at the page in frame `phys` at all.
    pub(crate) fn covers(&self, phys: PhysAddr) -> bool {
        self.node.is_none_or(|node| {
            // SAFETY: the kernel provides the topology hook, and `phys` is a page's.
            let at = unsafe { crate::frame::narf_phys_node(phys.raw()) };
            at == node
        })
    }

    /// Whether to take a page whose accessed bit was as given; `None` is a page without a
    /// leaf.
    pub(crate) fn takes(&self, accessed: Option<bool>) -> bool {
        accessed.is_some_and(|accessed| self.used || !accessed)
    }
}

// ── Shrinker registry (Linux `struct shrinker`) ────────────────────
//
// The lists of pages (`crate::lru`) have what programs and files have in memory. Most
// caches of the kernel hold reclaimable state on the *heap*, like dentries and inodes.
// A shrinker is the general Linux mechanism for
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
    /// Cached pages of files. Reclaim finds them on their lists ([`crate::lru`]), so only
    /// [`drop_caches`] asks for them here.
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

/// The base pages that could be freed without swap: those of files on the lists
/// ([`crate::vmscan`]), and what the shrinkers have of objects. Global scope.
pub fn shrinkable_pages() -> usize {
    let ctx = ReclaimCtx {
        flags: ReclaimFlags::GLOBAL.union(ReclaimFlags::NO_SWAP),
        ..ReclaimCtx::global(0)
    };
    shrinkable_pages_ctx(&ctx).saturating_add(crate::vmscan::reclaimable_pages(&ctx))
}

/// Total reclaimable base pages across all registered shrinkers but those of files' pages,
/// within `ctx`'s scope.
pub fn shrinkable_pages_ctx(ctx: &ReclaimCtx) -> usize {
    let snap = *SHRINKERS.lock();
    snap.iter()
        .flatten()
        .filter(|s| s.holds != Holds::File)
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

/// Free up to about `target_pages` of what [`shrinkable_pages`] counts, but for the pages
/// that programs have mapped: [`try_to_free`] by its older name.
pub fn shrink_all(target_pages: usize) -> usize {
    try_to_free(target_pages)
}

/// Drive all shrinkers but those of files' pages to free at most the target of `ctx`,
/// distributing the pressure in proportion to each shrinker's current size (Linux's
/// proportional-pressure model). Returns the total number of base pages
/// actually freed, which can fall short of but never exceeds the target.
///
/// Shrinkers already being scanned by a
/// concurrent pass are skipped via their scan token; proportional
/// shares are computed over the shrinkers this pass actually
/// claimed, so a busy shrinker does not eat this pass's budget
/// (the busy pass is already shedding it).
///
/// Allocation-free: the registry array is copied out under the lock
/// (it is `Copy`), then the lock is dropped before invoking any `scan`
/// — a shrinker's `scan` may take its own locks, and must never run
/// while the registry lock is held. This is why the whole path avoids
/// `Vec`: it is callable while memory is scarce. The
/// callback contract is strict: every `scan(n)` must itself cap physical
/// release and its report at `n`; the defensive clamp below prevents a broken
/// callback from corrupting the caller's accounting, but cannot undo excess
/// physical release.
pub fn shrink_all_ctx(ctx: &ReclaimCtx) -> usize {
    if ctx.target_pages == 0 {
        return 0;
    }
    let mut snap = *SHRINKERS.lock();
    for entry in &mut snap {
        *entry = entry.filter(|shrinker| shrinker.holds != Holds::File);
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
    // What a shrinker allocates does not reclaim again.
    let _scope = crate::context::MemallocScope::reclaim();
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

/// Whether `GlobalAlloc::alloc` may run shrinkers (or any other reclaim
/// callback) while its caller holds a spinlock. It does not: such an allocation
/// that fails only publishes a background request. Without one it asks the caches
/// of files for clean pages first ([`crate::direct_reclaim`]).
///
/// This is a cross-crate invariant, not a tuning knob. Caches that allocate
/// while holding the very lock their shrinker takes — the filesystem page
/// cache (`narf_filesystem::page_cache`) — `const`-assert it is `false`. Such a
/// lock has to be a spinlock of `narf_lib`, since those are counted. The
/// behaviour itself is pinned by
/// `heap::allocation_failure_tests::smoke_heap_reclaims_nothing_under_a_spinlock`,
/// which checks this flag against what the allocator actually did.
pub const GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK: bool = false;

/// Free up to about `target` pages, wherever they are, but swap nothing out and unmap
/// nothing. Returns the number freed. Allocation-free.
pub fn try_to_free(target: usize) -> usize {
    let flags = ReclaimFlags::GLOBAL
        .union(ReclaimFlags::NO_SWAP)
        .union(ReclaimFlags::NO_UNMAP);
    try_to_free_ctx(&ReclaimCtx {
        flags,
        ..ReclaimCtx::global(target)
    })
}

/// Free up to about the target of `ctx` of what it covers: pages on the lists
/// ([`crate::vmscan`]), and objects in the caches of the kernel. What may be swapped out or
/// unmapped, and so what the caller may hold, its flags say.
pub fn try_to_free_ctx(ctx: &ReclaimCtx) -> usize {
    free_by(ctx, swappiness())
}

/// [`try_to_free_ctx`] by another `swappiness` than the global one.
pub(crate) fn free_by(ctx: &ReclaimCtx, swappiness: u64) -> usize {
    // Direct reclaim runs under the memalloc scope (Linux `PF_MEMALLOC`
    // during shrink): its allocations may draw the reserve and must not
    // re-enter reclaim, request OOM, or wake kswapd.
    let _scope = crate::context::MemallocScope::reclaim();
    let target = ctx.target_pages;
    if target == 0 {
        return 0;
    }
    // `shrink_slab` puts as much pressure on the objects as there is on the lists, so they
    // have a share by what there is of each.
    let objects = if swappiness == SWAPPINESS_ANON_ONLY {
        0
    } else {
        shrinkable_pages_ctx(ctx)
    };
    let mut freed = 0;
    if objects != 0 {
        let all = objects.saturating_add(crate::vmscan::reclaimable_pages(ctx));
        let share = (target as u128 * objects as u128).div_ceil(all as u128) as usize;
        freed += shrink_all_ctx(&ctx.with_target(share));
    }
    if freed < target {
        let pages = crate::vmscan::shrink(&ctx.with_target(target - freed), swappiness);
        freed += pages.freed;
        if pages.dirty && freed < target {
            // What is left is dirty: have it written, and a later pass can free it.
            wake_flushers();
        }
    }
    if freed < target && objects != 0 {
        freed += shrink_all_ctx(&ctx.with_target(target - freed));
    }
    freed
}

/// The free pages of `node`, and the high marks of its zones together, as
/// `prepare_scan_control` wants them.
pub(crate) fn free_and_high_pages(node: usize) -> (u64, u64) {
    (
        crate::frame::node_free(node) as u64,
        watermark_high_node(node),
    )
}

/// Whether the free pages of the nodes in `constraint` and what could be freed,
/// `unwritten` pages of files among them, are enough for user memory, so that more
/// reclaim is worth it before a process is killed (the watermark check of Linux
/// `should_reclaim_retry`).
pub fn could_reclaim_enough(constraint: Constraint, unwritten: usize) -> bool {
    let zone = crate::frame::default_zone();
    // With `LAST_TRY`: a cache whose lock is taken just now must not read as empty.
    let ctx = ReclaimCtx::global(0).last_try();
    // `zone_reclaimable_pages`, and what the caches of the kernel have.
    let pages_of = |ctx: &ReclaimCtx| {
        shrinkable_pages_ctx(ctx).saturating_add(crate::vmscan::reclaimable_pages(ctx))
    };
    let reclaimable = match constraint.nodes() {
        None => pages_of(&ctx),
        Some(nodes) => (0..crate::frame::MAX_NUMA_NODES)
            .filter(|node| (nodes >> node) & 1 != 0)
            .map(|node| {
                let node = Some(node);
                pages_of(&ReclaimCtx { node, ..ctx })
            })
            .fold(0usize, usize::saturating_add),
    };
    // Those are on the lists too, unless they are off them just now.
    let reclaimable = reclaimable.max(unwritten);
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
    let Some(nodes) = constraint.nodes() else {
        return try_to_free_ctx(&ctx);
    };
    // Not every cache knows the node of what it holds, so what counts of them is
    // what the node has more than before.
    (0..crate::frame::MAX_NUMA_NODES)
        .filter(|node| (nodes >> node) & 1 != 0)
        .map(|node| {
            let before = crate::frame::node_free(node);
            ctx.node = Some(node);
            let freed = try_to_free_ctx(&ctx);
            freed.min(crate::frame::node_free(node).saturating_sub(before))
        })
        .sum()
}

// ── Flusher wake (dirty page cache) ────────────────────────────────
//
// Reclaim frees only clean cache pages. Linux `shrink_inactive_list` calls
// `wakeup_flusher_threads(WB_REASON_VMSCAN)` when the pages it isolated were
// dirty and not yet queued for I/O, and so does [`crate::vmscan`]. The
// writeback machinery lives above this crate (`narf_filesystem::writeback`)
// and registers the wake.

/// One for the caches of the filesystems, and one for that of the mapped files whose
/// filesystem has none.
static FLUSHER_WAKE_HOOKS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

/// Install a hook that starts writeback of dirty page-cache pages on every
/// backing device that it knows. It runs on the reclaim path: it must not allocate,
/// wait, or take a lock reclaim's caller may hold. One that is there already is not
/// installed again.
pub fn set_flusher_wake_hook(hook: fn()) {
    let hook = hook as usize;
    for slot in &FLUSHER_WAKE_HOOKS {
        match slot.compare_exchange(0, hook, Ordering::AcqRel, Ordering::Acquire) {
            Err(other) if other != hook => {}
            _ => return,
        }
    }
}

/// Start writeback of dirty page-cache pages, where a hook is installed. Called
/// when a pass met dirty pages alone, or could not free its target for them.
pub fn wake_flushers() {
    for slot in &FLUSHER_WAKE_HOOKS {
        let hook = slot.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: `set_flusher_wake_hook` stored it from a live `fn()`, and
            // `fn()` and `usize` are the same width here.
            let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
            hook();
        }
    }
}

/// Swappiness-knob tests. Always compiled so they register + run under
/// `cargo narf test test`. Exercise the default, the [0, 200] clamp, a
/// set/get round-trip; the live value is restored afterwards so the boot default is unperturbed.
mod swappiness_tests {
    use super::{set_swappiness, swappiness, SWAPPINESS_DEFAULT};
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

    /// A sleep of kswapd counts if its node was not at the high mark, or it was woken too
    /// soon.
    fn smoke_kswapd_counts_sleeps_that_were_none() -> TestResult {
        let counted = || {
            [
                VmEvent::KswapdLowWmarkHitQuickly,
                VmEvent::KswapdHighWmarkHitQuickly,
            ]
            .map(events)
        };
        for (settled, slept_ns, low, high) in [
            (true, 0, 1, 0),
            (true, super::KSWAPD_SHORT_SLEEP_NS, 0, 0),
            (false, 0, 0, 1),
            (false, u64::MAX, 0, 1),
        ] {
            let before = counted();
            super::count_kswapd_sleep(settled, slept_ns);
            if counted() != [before[0] + low, before[1] + high] {
                return TestResult::Fail("kswapd_*_wmark_hit_quickly count other sleeps");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/reclaim", smoke_kswapd_counts_sleeps_that_were_none);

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

/// Parallel-kswapd partition/knob/goal fixtures (slice D, #3822).
mod parallel_kswapd_tests {
    use super::{
        clamp_kswapd_threads, kswapd_claim_goal, kswapd_finish_claim, kswapd_goal_drained,
        kswapd_goal_freed, kswapd_partition_target, kswapd_publish_goal, kswapd_threads_configured,
        kswapd_threads_effective, parse_kswapd_threads, set_kswapd_threads_per_node,
        KSWAPD_THREADS_DEFAULT_CAP, KSWAPD_THREADS_MAX,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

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
