// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002, Linus Torvalds.
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Copyright (C) 2011, SUSE, Jan Kara <jack@suse.cz>
// Linux sources for portions of this file:
// - mm/page-writeback.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/mm/page-writeback.c
//   Original authors: Andrew Morton, Peter Zijlstra, Wu Fengguang
// - lib/flex_proportions.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/lib/flex_proportions.c
//   Original authors: Jan Kara
// Modified for NARF, 2026-12-09. The dirty limits, the per-device share of
// them, the position-ratio control line, the bandwidth and ratelimit
// feedback, the pause computation and the `/proc/sys/vm` handlers are
// adapted from those files. The per-task throttle slots, the lazily aged
// proportions and the dirtyable-memory reading are NARF's own.

//! Dirty-page throttling: Linux `mm/page-writeback.c`.
//!
//! The amount of dirty page cache is bounded by two thresholds computed from
//! dirtyable memory: past the *background* threshold the flusher writes
//! until it is under again, and as the total approaches the *dirty*
//! threshold each task that dirties pages is paused in
//! [`balance_dirty_pages_ratelimited`] for long enough that it dirties no
//! faster than its device writes. The thresholds come from the live
//! `/proc/sys/vm` knobs: `dirty_ratio` or `dirty_bytes`, and
//! `dirty_background_ratio` or `dirty_background_bytes`.
//!
//! Nothing here takes a lock on the path of an unthrottled writer: the
//! counters are per-CPU, the per-task state is three atomics and the limits
//! are recomputed from atomics.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, HZ};

use super::{
    global_node_page_state, BackingDevInfo, NodeStat, PerCpuCounters, WbInode, WbReason, WbStat,
    PERCPU_BATCH,
};
use crate::page_cache::PAGE_SIZE;
use crate::FsError;

// ── The knobs ───────────────────────────────────────────────────────────

/// `dirty_background_ratio`: percent of dirtyable memory at which the
/// flusher starts.
static DIRTY_BACKGROUND_RATIO: AtomicU64 = AtomicU64::new(10);
/// `dirty_background_bytes`: the same as a byte count; 0 uses the ratio.
static DIRTY_BACKGROUND_BYTES: AtomicU64 = AtomicU64::new(0);
/// `vm_dirty_ratio`: percent of dirtyable memory at which a writer is made
/// to do its own waiting.
static VM_DIRTY_RATIO: AtomicU64 = AtomicU64::new(20);
/// `vm_dirty_bytes`: the same as a byte count; 0 uses the ratio.
static VM_DIRTY_BYTES: AtomicU64 = AtomicU64::new(0);
/// `dirty_writeback_interval`, in centiseconds: how often the flusher runs.
static DIRTY_WRITEBACK_INTERVAL: AtomicU64 = AtomicU64::new(5 * 100);
/// `dirty_expire_interval`, in centiseconds: how long an inode may stay
/// dirty before the periodic pass writes it.
static DIRTY_EXPIRE_INTERVAL: AtomicU64 = AtomicU64::new(30 * 100);
/// `ratelimit_pages`: pages one CPU may dirty before the task that pushed it
/// past is sent to check the limits.
static RATELIMIT_PAGES: AtomicU64 = AtomicU64::new(32);

/// `dirty_bytes_min`: the least `dirty_bytes` accepts.
const DIRTY_BYTES_MIN: u64 = 2 * PAGE_SIZE as u64;

pub fn dirty_background_ratio() -> u64 {
    DIRTY_BACKGROUND_RATIO.load(Ordering::Relaxed)
}

pub fn dirty_background_bytes() -> u64 {
    DIRTY_BACKGROUND_BYTES.load(Ordering::Relaxed)
}

pub fn dirty_ratio() -> u64 {
    VM_DIRTY_RATIO.load(Ordering::Relaxed)
}

pub fn dirty_bytes() -> u64 {
    VM_DIRTY_BYTES.load(Ordering::Relaxed)
}

/// `dirty_writeback_centisecs`.
pub fn dirty_writeback_interval() -> u64 {
    DIRTY_WRITEBACK_INTERVAL.load(Ordering::Relaxed)
}

/// `dirty_expire_centisecs`.
pub fn dirty_expire_interval() -> u64 {
    DIRTY_EXPIRE_INTERVAL.load(Ordering::Relaxed)
}

/// `dirty_background_ratio_handler`: 0..=100; setting it retires
/// `dirty_background_bytes`.
pub fn set_dirty_background_ratio(ratio: u64) -> Result<(), FsError> {
    if ratio > 100 {
        return Err(FsError::InvalidData);
    }
    DIRTY_BACKGROUND_RATIO.store(ratio, Ordering::Relaxed);
    DIRTY_BACKGROUND_BYTES.store(0, Ordering::Relaxed);
    Ok(())
}

/// `dirty_background_bytes_handler`: at least 1, and no more pages than fit
/// in 32 bits (`-ERANGE`); setting it retires `dirty_background_ratio`.
pub fn set_dirty_background_bytes(bytes: u64) -> Result<(), FsError> {
    if bytes == 0 {
        return Err(FsError::InvalidData);
    }
    if bytes.div_ceil(PAGE_SIZE as u64) > u64::from(u32::MAX) {
        return Err(FsError::OutOfRange);
    }
    DIRTY_BACKGROUND_BYTES.store(bytes, Ordering::Relaxed);
    DIRTY_BACKGROUND_RATIO.store(0, Ordering::Relaxed);
    Ok(())
}

/// `dirty_ratio_handler`: 0..=100; a changed value retires `dirty_bytes` and
/// recomputes the per-CPU ratelimit.
pub fn set_dirty_ratio(ratio: u64) -> Result<(), FsError> {
    if ratio > 100 {
        return Err(FsError::InvalidData);
    }
    if VM_DIRTY_RATIO.swap(ratio, Ordering::Relaxed) != ratio {
        VM_DIRTY_BYTES.store(0, Ordering::Relaxed);
        writeback_set_ratelimit();
    }
    Ok(())
}

/// `dirty_bytes_handler`: at least two pages, and no more pages than fit in
/// 32 bits (`-ERANGE`); a changed value retires `dirty_ratio` and recomputes
/// the per-CPU ratelimit.
pub fn set_dirty_bytes(bytes: u64) -> Result<(), FsError> {
    if bytes < DIRTY_BYTES_MIN {
        return Err(FsError::InvalidData);
    }
    if bytes == VM_DIRTY_BYTES.load(Ordering::Relaxed) {
        return Ok(());
    }
    if bytes.div_ceil(PAGE_SIZE as u64) > u64::from(u32::MAX) {
        return Err(FsError::OutOfRange);
    }
    VM_DIRTY_BYTES.store(bytes, Ordering::Relaxed);
    writeback_set_ratelimit();
    VM_DIRTY_RATIO.store(0, Ordering::Relaxed);
    Ok(())
}

/// `dirty_writeback_centisecs_handler`: 0 disables periodic writeback, and
/// any change wakes the flushers so the new interval takes effect now
/// rather than after the old one.
pub fn set_dirty_writeback_interval(centisecs: u64) -> Result<(), FsError> {
    if centisecs > i32::MAX as u64 {
        return Err(FsError::InvalidData);
    }
    if DIRTY_WRITEBACK_INTERVAL.swap(centisecs, Ordering::Relaxed) != centisecs {
        super::wakeup_flusher_threads(WbReason::Periodic);
    }
    Ok(())
}

/// `dirty_expire_centisecs`: a non-negative `int`.
pub fn set_dirty_expire_interval(centisecs: u64) -> Result<(), FsError> {
    if centisecs > i32::MAX as u64 {
        return Err(FsError::InvalidData);
    }
    DIRTY_EXPIRE_INTERVAL.store(centisecs, Ordering::Relaxed);
    Ok(())
}

// ── Constants ───────────────────────────────────────────────────────────

/// `MAX_PAUSE`: sleep at most 200 ms at a time in `balance_dirty_pages`.
const MAX_PAUSE: u64 = if HZ / 5 > 1 { HZ / 5 } else { 1 };
/// `DIRTY_POLL_THRESH`: try to keep `balance_dirty_pages` call intervals
/// above this many pages (128 KiB) for good CPU efficiency.
const DIRTY_POLL_THRESH: u64 = 128 >> (12 - 10);
/// `BANDWIDTH_INTERVAL`: estimate write bandwidth at 200 ms intervals.
pub(crate) const BANDWIDTH_INTERVAL: u64 = MAX_PAUSE;
const RATELIMIT_CALC_SHIFT: u32 = 10;
/// `VM_COMPLETIONS_PERIOD_LEN`: how quickly the per-device share of
/// writeout adapts.
const VM_COMPLETIONS_PERIOD_LEN: u64 = 3 * HZ;
/// `INIT_BW`: a new device is assumed to write 100 MiB/s, in pages.
pub(crate) const INIT_BW: u64 = 100 << (20 - 12);
/// `DIRTY_SCOPE`: dirty throttling starts this fraction below the limit.
pub(crate) const DIRTY_SCOPE: u64 = 8;

/// `wb_stat_error`: the most a cheap counter read can be off by.
fn wb_stat_error() -> u64 {
    u64::from(narf_lib::smp::cpu_count().max(1)) * PERCPU_BATCH as u64
}

fn ilog2(value: u64) -> u64 {
    u64::from(value.max(1).ilog2())
}

// ── lib/flex_proportions.c ──────────────────────────────────────────────

/// `struct fprop_global`: all writeout completions, aged by halving every
/// period.
struct FpropGlobal {
    events: PerCpuCounters<1>,
    period: AtomicU32,
    /// `seqcount`: odd while a period change is in progress.
    sequence: AtomicU32,
}

/// `struct fprop_local_percpu`: one device's completions.
#[derive(Debug)]
pub(crate) struct FpropLocal {
    events: AtomicI64,
    /// The global period these events were last aged to.
    period: AtomicU32,
    lock: IrqSafeSpinLock<()>,
}

impl FpropLocal {
    pub(crate) const fn new() -> Self {
        Self {
            events: AtomicI64::new(0),
            period: AtomicU32::new(0),
            lock: IrqSafeSpinLock::new(()),
        }
    }
}

impl FpropGlobal {
    /// `fprop_new_period`: declare `periods` new periods. Returns `false`
    /// once aging has zeroed everything. The caller serialises period
    /// changes.
    fn new_period(&self, periods: u64) -> bool {
        // One event is always assumed, so a period never has none.
        let mut events = self.events.sum(0) + 1;
        if events <= 1 {
            return false;
        }
        self.sequence.fetch_add(1, Ordering::AcqRel);
        if periods < 64 {
            events -= events >> periods;
        }
        // Subtract rather than set, so events between the sum and here are
        // kept.
        self.events.add(0, -events);
        self.period
            .fetch_add(periods.min(u64::from(u32::MAX)) as u32, Ordering::AcqRel);
        self.sequence.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// `fprop_reflect_period_percpu`: age `local` to the current period.
    fn reflect_period(&self, local: &FpropLocal) {
        let period = self.period.load(Ordering::Acquire);
        if local.period.load(Ordering::Acquire) == period {
            return;
        }
        let _guard = local.lock.lock();
        let seen = local.period.load(Ordering::Acquire);
        if seen == period {
            return;
        }
        let behind = period.wrapping_sub(seen);
        if behind < 64 {
            let value = local.events.load(Ordering::Relaxed);
            local
                .events
                .fetch_add(-value + (value >> behind), Ordering::Relaxed);
        } else {
            local.events.store(0, Ordering::Relaxed);
        }
        local.period.store(period, Ordering::Release);
    }

    /// `__fprop_add_percpu`: `nr` events of `local`'s type happened.
    fn add(&self, local: &FpropLocal, nr: i64) {
        self.reflect_period(local);
        local.events.fetch_add(nr, Ordering::Relaxed);
        self.events.add(0, nr);
    }

    /// `fprop_fraction_percpu`: `local`'s share as `(numerator,
    /// denominator)`, the fraction at most 1 and the denominator non-zero.
    fn fraction(&self, local: &FpropLocal) -> (u64, u64) {
        let (num, den) = loop {
            let seq = self.sequence.load(Ordering::Acquire);
            if seq & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            self.reflect_period(local);
            let num = local.events.load(Ordering::Relaxed).max(0) as u64;
            let den = self.events.read_positive(0) + 1;
            if self.sequence.load(Ordering::Acquire) == seq {
                break (num, den);
            }
        };
        if den <= num {
            (num, num.max(1))
        } else {
            (num, den)
        }
    }
}

// ── The global dirty domain ─────────────────────────────────────────────

/// `struct wb_domain`: the one global domain (there are no memory-cgroup
/// domains).
struct WbDomain {
    lock: IrqSafeSpinLock<()>,
    completions: FpropGlobal,
    /// Jiffies at which the completions next age; 0 while nothing is being
    /// written and aging is off.
    period_time: AtomicU64,
    dirty_limit_tstamp: AtomicU64,
    /// `dom->dirty_limit`: the dirty threshold, tracking a lowered one down
    /// slowly so that writers are not stalled while dirty pages drain.
    dirty_limit: AtomicU64,
}

static GLOBAL_WB_DOMAIN: WbDomain = WbDomain {
    lock: IrqSafeSpinLock::new(()),
    completions: FpropGlobal {
        events: PerCpuCounters::new(),
        period: AtomicU32::new(0),
        sequence: AtomicU32::new(0),
    },
    period_time: AtomicU64::new(0),
    dirty_limit_tstamp: AtomicU64::new(0),
    dirty_limit: AtomicU64::new(0),
};

/// `global_wb_domain.dirty_limit`.
pub(crate) fn global_dirty_limit() -> u64 {
    GLOBAL_WB_DOMAIN.dirty_limit.load(Ordering::Relaxed)
}

/// `writeout_period`, run when its time has come rather than from a timer:
/// age the completions by the periods that have passed.
fn age_completions(dom: &WbDomain) {
    let due = dom.period_time.load(Ordering::Relaxed);
    let now = jiffies();
    if due == 0 || now < due {
        return;
    }
    let Some(_guard) = dom.lock.try_lock() else {
        return;
    };
    let due = dom.period_time.load(Ordering::Relaxed);
    if due == 0 || now < due {
        return;
    }
    let missed = (now - due) / VM_COMPLETIONS_PERIOD_LEN;
    if dom.completions.new_period(missed + 1) {
        dom.period_time.store(
            due + (missed + 1) * VM_COMPLETIONS_PERIOD_LEN,
            Ordering::Relaxed,
        );
    } else {
        // Aging has zeroed all fractions: stop until the next writeout.
        dom.period_time.store(0, Ordering::Relaxed);
    }
}

/// `__wb_writeout_add`: `nr` pages finished writeback on `wb`.
pub(crate) fn wb_writeout_add(wb: &BackingDevInfo, nr: i64) {
    let dom = &GLOBAL_WB_DOMAIN;
    age_completions(dom);
    dom.completions.add(&wb.completions, nr);
    // First event after aging was turned off?
    if dom.period_time.load(Ordering::Relaxed) == 0 {
        dom.period_time.store(
            (jiffies() + VM_COMPLETIONS_PERIOD_LEN).max(1),
            Ordering::Relaxed,
        );
    }
}

/// `global_dirtyable_memory`: the memory that may hold dirty page cache —
/// free pages above the reserve plus the page cache itself.
fn global_dirtyable_memory() -> u64 {
    let free = narf_memory::frame_stats().free as u64;
    let reserve = narf_memory::reclaim::watermark_high();
    // Never 0, so the limits cannot divide by it.
    free.saturating_sub(reserve) + global_node_page_state(NodeStat::FilePages) + 1
}

/// `struct dirty_throttle_control`.
#[derive(Default)]
struct Dtc {
    avail: u64,
    dirty: u64,
    thresh: u64,
    bg_thresh: u64,
    wb_dirty: u64,
    wb_thresh: u64,
    wb_bg_thresh: u64,
    pos_ratio: u64,
    dirty_exceeded: bool,
}

/// `domain_dirty_avail`.
fn domain_dirty_avail(dtc: &mut Dtc, include_writeback: bool) {
    dtc.avail = global_dirtyable_memory();
    dtc.dirty = global_node_page_state(NodeStat::FileDirty);
    if include_writeback {
        dtc.dirty += global_node_page_state(NodeStat::Writeback);
    }
}

/// `domain_dirty_limits`: the background and dirty thresholds, in pages,
/// from the knobs and the dirtyable memory.
fn domain_dirty_limits(dtc: &mut Dtc) {
    let page = PAGE_SIZE as u64;
    let bytes = dirty_bytes();
    let bg_bytes = dirty_background_bytes();
    // The ratios, scaled by a page so a percentage keeps its fraction.
    let ratio = dirty_ratio() * page / 100;
    let bg_ratio = dirty_background_ratio() * page / 100;
    let mut thresh = if bytes != 0 {
        bytes.div_ceil(page)
    } else {
        ratio * dtc.avail / page
    };
    let mut bg_thresh = if bg_bytes != 0 {
        bg_bytes.div_ceil(page)
    } else {
        bg_ratio * dtc.avail / page
    };
    // Dirty throttling logic assumes the limits in page units fit into
    // 32 bits.
    thresh = thresh.min(u64::from(u32::MAX));
    // The background threshold must stay below the dirty one, or the
    // flusher would never be woken before writers are throttled.
    if bg_thresh >= thresh {
        bg_thresh = thresh / 2;
    }
    dtc.thresh = thresh;
    dtc.bg_thresh = bg_thresh;
}

/// `global_dirty_limits`: `(background, dirty)` thresholds in pages.
pub fn global_dirty_limits() -> (u64, u64) {
    let mut dtc = Dtc {
        avail: global_dirtyable_memory(),
        ..Dtc::default()
    };
    domain_dirty_limits(&mut dtc);
    (dtc.bg_thresh, dtc.thresh)
}

/// `writeback_set_ratelimit`: size the per-CPU ratelimit so that all CPUs
/// together cannot overshoot the dirty threshold by much between checks.
pub(crate) fn writeback_set_ratelimit() {
    let (_, dirty_thresh) = global_dirty_limits();
    GLOBAL_WB_DOMAIN
        .dirty_limit
        .store(dirty_thresh, Ordering::Relaxed);
    let cpus = u64::from(narf_lib::smp::cpu_count().max(1));
    RATELIMIT_PAGES.store((dirty_thresh / (cpus * 32)).max(16), Ordering::Relaxed);
}

/// `dirty_freerun_ceiling`: below this many dirty pages nobody is
/// throttled.
fn dirty_freerun_ceiling(thresh: u64, bg_thresh: u64) -> u64 {
    (thresh + bg_thresh) / 2
}

/// `hard_dirty_limit`.
fn hard_dirty_limit(thresh: u64) -> u64 {
    thresh.max(global_dirty_limit())
}

/// `__wb_calc_thresh`: `wb`'s share of `thresh`, in proportion to its share
/// of recent writeout. A device that has written nothing lately still gets
/// an eighth of the room left, so it can ramp up.
fn wb_calc_thresh(wb: &BackingDevInfo, dirty: u64, thresh: u64) -> u64 {
    age_completions(&GLOBAL_WB_DOMAIN);
    let (numerator, denominator) = GLOBAL_WB_DOMAIN.completions.fraction(&wb.completions);
    let mut wb_thresh =
        (u128::from(thresh) * u128::from(numerator) / u128::from(denominator)) as u64;
    if thresh > dirty {
        wb_thresh = wb_thresh.max((thresh - dirty) / 8);
    }
    // No device is limited to less than the whole (`bdi->max_ratio` is 100%).
    wb_thresh.min(thresh)
}

/// `wb_dirty_limits`.
fn wb_dirty_limits(wb: &BackingDevInfo, dtc: &mut Dtc) {
    dtc.wb_thresh = wb_calc_thresh(wb, dtc.dirty, dtc.thresh);
    dtc.wb_bg_thresh = if dtc.thresh != 0 {
        (u128::from(dtc.wb_thresh) * u128::from(dtc.bg_thresh) / u128::from(dtc.thresh)) as u64
    } else {
        0
    };
    // With the threshold this low the cheap counters' error would decide
    // the outcome: read them exactly.
    dtc.wb_dirty = if dtc.wb_thresh < 2 * wb_stat_error() {
        wb.stat_sum(WbStat::Reclaimable) + wb.stat_sum(WbStat::Writeback)
    } else {
        wb.stat(WbStat::Reclaimable) + wb.stat(WbStat::Writeback)
    };
}

/// `wb_over_bg_thresh`: whether background writeback of `wb` should run.
pub(crate) fn wb_over_bg_thresh(wb: &BackingDevInfo) -> bool {
    let mut dtc = Dtc::default();
    domain_dirty_avail(&mut dtc, false);
    domain_dirty_limits(&mut dtc);
    if dtc.dirty > dtc.bg_thresh {
        return true;
    }
    let wb_bg_thresh = wb_calc_thresh(wb, dtc.dirty, dtc.bg_thresh);
    let wb_dirty = if wb_bg_thresh < 2 * wb_stat_error() {
        wb.stat_sum(WbStat::Reclaimable)
    } else {
        wb.stat(WbStat::Reclaimable)
    };
    wb_dirty > wb_bg_thresh
}

/// `pos_ratio_polynom`: the control line as a fixed-point factor in
/// `0..=2`: 1 at the setpoint, falling to 0 at the limit.
fn pos_ratio_polynom(setpoint: u64, dirty: u64, limit: u64) -> i64 {
    let x = ((setpoint as i64 - dirty as i64) << RATELIMIT_CALC_SHIFT)
        / ((limit.saturating_sub(setpoint) | 1) as i64);
    let mut pos_ratio = x;
    pos_ratio = pos_ratio.saturating_mul(x) >> RATELIMIT_CALC_SHIFT;
    pos_ratio = pos_ratio.saturating_mul(x) >> RATELIMIT_CALC_SHIFT;
    pos_ratio = pos_ratio.saturating_add(1 << RATELIMIT_CALC_SHIFT);
    pos_ratio.clamp(0, 2 << RATELIMIT_CALC_SHIFT)
}

/// `wb_position_ratio`: how far the dirty pages are from where they should
/// be, as the factor a dirtier's rate is scaled by.
fn wb_position_ratio(wb: &BackingDevInfo, dtc: &mut Dtc) {
    let write_bw = wb.avg_write_bandwidth();
    let freerun = dirty_freerun_ceiling(dtc.thresh, dtc.bg_thresh);
    let limit = hard_dirty_limit(dtc.thresh);
    dtc.pos_ratio = 0;
    if dtc.dirty >= limit {
        return;
    }
    // Global setpoint and the global control line.
    let setpoint = (freerun + limit) / 2;
    let mut pos_ratio = pos_ratio_polynom(setpoint, dtc.dirty, limit) as u64;
    // The device's own control line: a negative-feedback line through its
    // setpoint, so each device's dirty pages settle around its share.
    let wb_thresh = dtc.wb_thresh.min(dtc.thresh);
    let x = (wb_thresh << 16) / (dtc.thresh | 1);
    let wb_setpoint = ((u128::from(setpoint) * u128::from(x)) >> 16) as u64;
    let span = ((u128::from(dtc.thresh - wb_thresh + 8 * write_bw) * u128::from(x)) >> 16) as u64;
    let x_intercept = wb_setpoint + span;
    if dtc.wb_dirty < x_intercept - span / 4 {
        pos_ratio = (u128::from(pos_ratio) * u128::from(x_intercept - dtc.wb_dirty)
            / u128::from((x_intercept - wb_setpoint) | 1)) as u64;
    } else {
        pos_ratio /= 4;
    }
    // A device far below its threshold may ramp up faster, so a small
    // device is not starved by the global line.
    let x_intercept = wb_thresh / 2;
    if dtc.wb_dirty < x_intercept {
        if dtc.wb_dirty > x_intercept / 8 {
            pos_ratio = pos_ratio * x_intercept / dtc.wb_dirty;
        } else {
            pos_ratio *= 8;
        }
    }
    dtc.pos_ratio = pos_ratio;
}

/// `wb_update_write_bandwidth`: fold the pages written over `elapsed`
/// jiffies into the estimate. `bw_lock` held.
fn wb_update_write_bandwidth(wb: &BackingDevInfo, elapsed: u64, written: u64) {
    let period = (3 * HZ).next_power_of_two();
    let mut avg = wb.bw.avg_write_bandwidth.load(Ordering::Relaxed);
    let old = wb.bw.write_bandwidth.load(Ordering::Relaxed);
    let mut bw = written.saturating_sub(wb.bw.written_stamp.load(Ordering::Relaxed)) * HZ;
    if elapsed > period {
        bw /= elapsed;
        avg = bw;
    } else {
        bw += old * (period - elapsed);
        bw >>= ilog2(period);
        // One more level of smoothing, to filter out sudden spikes.
        if avg > old && old >= bw {
            avg -= (avg - old) >> 3;
        }
        if avg < old && old <= bw {
            avg += (old - avg) >> 3;
        }
    }
    wb.bw.write_bandwidth.store(bw, Ordering::Relaxed);
    wb.bw
        .avg_write_bandwidth
        .store(avg.max(1), Ordering::Relaxed);
}

/// `domain_update_dirty_limit`: let the global limit follow the threshold,
/// up at once and down slowly.
fn domain_update_dirty_limit(dtc: &Dtc, now: u64) {
    let dom = &GLOBAL_WB_DOMAIN;
    if now < dom.dirty_limit_tstamp.load(Ordering::Relaxed) + BANDWIDTH_INTERVAL {
        return;
    }
    let _guard = dom.lock.lock();
    if now < dom.dirty_limit_tstamp.load(Ordering::Relaxed) + BANDWIDTH_INTERVAL {
        return;
    }
    let mut limit = dom.dirty_limit.load(Ordering::Relaxed);
    let mut thresh = dtc.thresh;
    if limit < thresh {
        // Follow up at once.
        limit = thresh;
    } else {
        // Follow down slowly, and never below the dirty pages there are.
        thresh = thresh.max(dtc.dirty);
        if limit > thresh {
            limit -= (limit - thresh) >> 5;
        }
    }
    dom.dirty_limit.store(limit, Ordering::Relaxed);
    dom.dirty_limit_tstamp.store(now, Ordering::Relaxed);
}

/// `wb_update_dirty_ratelimit`: steer the base rate one dirtier is held to
/// towards the rate at which dirtying balances writeout. `bw_lock` held.
fn wb_update_dirty_ratelimit(wb: &BackingDevInfo, dtc: &Dtc, dirtied: u64, elapsed: u64) {
    let freerun = dirty_freerun_ceiling(dtc.thresh, dtc.bg_thresh);
    let limit = hard_dirty_limit(dtc.thresh);
    let setpoint = (freerun + limit) / 2;
    let write_bw = wb.avg_write_bandwidth();
    let mut dirty_ratelimit = wb.bw.dirty_ratelimit.load(Ordering::Relaxed);
    let last_balanced = wb.bw.balanced_dirty_ratelimit.load(Ordering::Relaxed);
    // The dirty rate will match the writeout rate in the long term, but
    // over this interval it is what it was.
    let dirty_rate =
        dirtied.saturating_sub(wb.bw.dirtied_stamp.load(Ordering::Relaxed)) * HZ / elapsed;
    // The rate the tasks were actually held to; +1 so it cannot stay stuck
    // at 0.
    let task_ratelimit = ((dirty_ratelimit * dtc.pos_ratio) >> RATELIMIT_CALC_SHIFT) + 1;
    // With N tasks each dirtying at `task_ratelimit` the dirty rate is
    // N × that, so the rate that balances `write_bw` is this:
    let balanced =
        ((u128::from(task_ratelimit) * u128::from(write_bw) / u128::from(dirty_rate | 1)) as u64)
            .min(write_bw);
    // Step towards the balanced rate only when the position control agrees
    // on the direction, so the two do not fight each other.
    let mut step = 0;
    if dtc.dirty < setpoint {
        let x = last_balanced.min(balanced).min(task_ratelimit);
        if dirty_ratelimit < x {
            step = x - dirty_ratelimit;
        }
    } else {
        let x = last_balanced.max(balanced).max(task_ratelimit);
        if dirty_ratelimit > x {
            step = dirty_ratelimit - x;
        }
    }
    // Do not adjust fast: the closer to the balanced rate, the finer the
    // step.
    let shift = dirty_ratelimit / (2 * step + 1);
    step = if shift < 64 {
        (step >> shift).div_ceil(8)
    } else {
        0
    };
    if dirty_ratelimit < balanced {
        dirty_ratelimit += step;
    } else {
        dirty_ratelimit = dirty_ratelimit.saturating_sub(step);
    }
    wb.bw
        .dirty_ratelimit
        .store(dirty_ratelimit.max(1), Ordering::Relaxed);
    wb.bw
        .balanced_dirty_ratelimit
        .store(balanced, Ordering::Relaxed);
}

/// `__wb_update_bandwidth`.
fn update_bandwidth(wb: &BackingDevInfo, ratelimit: Option<&Dtc>) {
    let now = jiffies();
    let _guard = wb.bw_lock.lock();
    let elapsed = now
        .saturating_sub(wb.bw.time_stamp.load(Ordering::Relaxed))
        .max(1);
    let dirtied = wb.stat(WbStat::Dirtied);
    let written = wb.stat(WbStat::Written);
    if let Some(dtc) = ratelimit {
        domain_update_dirty_limit(dtc, now);
        wb_update_dirty_ratelimit(wb, dtc, dirtied, elapsed);
    }
    wb_update_write_bandwidth(wb, elapsed, written);
    wb.bw.dirtied_stamp.store(dirtied, Ordering::Relaxed);
    wb.bw.written_stamp.store(written, Ordering::Relaxed);
    wb.bw.time_stamp.store(now, Ordering::Relaxed);
}

/// `wb_update_bandwidth`.
pub(crate) fn wb_update_bandwidth(wb: &BackingDevInfo) {
    update_bandwidth(wb, None);
}

/// `wb_bandwidth_estimate_start`: writeback is starting on an idle device;
/// restart the estimate from now so the idle time does not count against
/// it.
pub(crate) fn wb_bandwidth_estimate_start(wb: &BackingDevInfo) {
    let now = jiffies();
    let elapsed = now.saturating_sub(wb.bw.time_stamp.load(Ordering::Relaxed));
    if elapsed > HZ && wb.stat_sum(WbStat::Writeback) == 0 {
        let _guard = wb.bw_lock.lock();
        wb.bw
            .dirtied_stamp
            .store(wb.stat(WbStat::Dirtied), Ordering::Relaxed);
        wb.bw
            .written_stamp
            .store(wb.stat(WbStat::Written), Ordering::Relaxed);
        wb.bw.time_stamp.store(now, Ordering::Relaxed);
    }
}

/// `dirty_poll_interval`: after dirtying this many pages a task rechecks
/// the limits — fewer the nearer the threshold, so it cannot be overshot by
/// much.
fn dirty_poll_interval(dirty: u64, thresh: u64) -> u64 {
    if thresh > dirty {
        1 << (ilog2(thresh - dirty) >> 1)
    } else {
        1
    }
}

/// `wb_max_pause`: the longest one sleep may be for this device: at most
/// 200 ms, less when the device would go idle meanwhile.
fn wb_max_pause(wb: &BackingDevInfo, wb_dirty: u64) -> u64 {
    let bw = wb.avg_write_bandwidth();
    let t = wb_dirty / (1 + bw / (1 + HZ / 8).next_power_of_two()) + 1;
    t.min(MAX_PAUSE)
}

/// `wb_min_pause`: the shortest sleep worth taking, and with it the pages
/// the task may dirty before its next check.
fn wb_min_pause(
    wb: &BackingDevInfo,
    max_pause: u64,
    task_ratelimit: u64,
    dirty_ratelimit: u64,
) -> (u64, u64) {
    let hi = ilog2(wb.avg_write_bandwidth());
    let lo = ilog2(wb.bw.dirty_ratelimit.load(Ordering::Relaxed));
    let hz_pow2 = HZ.next_power_of_two();
    // Target 10 ms on one dd; more when there are many dirtiers, for fewer
    // context switches.
    let mut t = (HZ / 100).max(1);
    if hi > lo {
        t += (hi - lo) * (10 * HZ) / 1024;
    }
    t = t.min(1 + max_pause / 2);
    let mut pages = dirty_ratelimit * t / hz_pow2;
    // A slow device would otherwise be polled every few pages: prefer a
    // longer pause over a tiny interval.
    if pages < DIRTY_POLL_THRESH {
        t = max_pause;
        pages = dirty_ratelimit * t / hz_pow2;
        if pages > DIRTY_POLL_THRESH {
            pages = DIRTY_POLL_THRESH;
            t = HZ * DIRTY_POLL_THRESH / dirty_ratelimit.max(1);
        }
    }
    let pause = HZ * pages / (task_ratelimit + 1);
    if pause > max_pause {
        t = max_pause;
        pages = task_ratelimit * t / hz_pow2;
    }
    // The minimal pause is half the target, to leave room for the think
    // time compensation.
    let min_pause = if pages >= DIRTY_POLL_THRESH {
        1 + t / 2
    } else {
        t
    };
    (min_pause, pages)
}

// ── Per-task and per-CPU ratelimit state ────────────────────────────────

/// The `task_struct` fields of the throttle: `nr_dirtied`,
/// `nr_dirtied_pause`, `dirty_paused_when`.
///
/// The filesystem layer has no task structure to keep them in, so they live
/// in owner-tagged slots of a fixed table: a task claims the slot its id
/// hashes to (linear probe on a taken slot), and the slot is released when
/// the task exits ([`release_task_throttle`], wired to the userspace
/// thread-exit observers). Two live tasks never share a slot, so an
/// unrelated task's dirtying cannot throttle this one. A task that finds
/// the table full, or that runs outside any task (id 0), uses the shared
/// overflow slot — the only case where throttle state is shared, and only
/// among tasks that could not claim a slot.
#[repr(align(64))]
struct TaskThrottle {
    /// The claiming task's id plus one; 0 when the slot is free.
    owner: AtomicU64,
    /// Pages dirtied since the last check of the limits.
    nr_dirtied: AtomicI64,
    /// Check the limits after dirtying this many.
    nr_dirtied_pause: AtomicI64,
    /// Jiffies at which the last pause ended (or would have).
    dirty_paused_when: AtomicU64,
}

const TASK_SLOTS: usize = 256;

static TASK_THROTTLE: [TaskThrottle; TASK_SLOTS] = [const {
    TaskThrottle {
        owner: AtomicU64::new(0),
        nr_dirtied: AtomicI64::new(0),
        nr_dirtied_pause: AtomicI64::new(DIRTY_POLL_THRESH as i64),
        dirty_paused_when: AtomicU64::new(0),
    }
}; TASK_SLOTS];

/// The shared slot for a caller outside any task and for a task that finds
/// the table full (see [`TaskThrottle`]).
static OVERFLOW_THROTTLE: TaskThrottle = TaskThrottle {
    owner: AtomicU64::new(0),
    nr_dirtied: AtomicI64::new(0),
    nr_dirtied_pause: AtomicI64::new(DIRTY_POLL_THRESH as i64),
    dirty_paused_when: AtomicU64::new(0),
};

/// The tag a task claims a slot with: its id plus one, so 0 stays free.
fn task_tag(task: u64) -> u64 {
    task.wrapping_add(1)
}

fn task_home(task: u64) -> usize {
    (task.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize
}

fn current_throttle() -> &'static TaskThrottle {
    let task = crate::killable::current_task();
    if task == 0 {
        return &OVERFLOW_THROTTLE;
    }
    let tag = task_tag(task);
    let mut index = task_home(task);
    for _ in 0..TASK_SLOTS {
        let slot = &TASK_THROTTLE[index];
        let owner = slot.owner.load(Ordering::Acquire);
        if owner == tag {
            return slot;
        }
        if owner == 0
            && slot
                .owner
                .compare_exchange(0, tag, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return slot;
        }
        index = (index + 1) % TASK_SLOTS;
    }
    &OVERFLOW_THROTTLE
}

/// Release `task`'s throttle slot (thread exit): the slot's counters go
/// back to their initial values and the slot is free for another task. A
/// task that never claimed a slot, or that only ever used the overflow
/// slot, releases nothing. Called from the userspace thread-exit
/// observers; harmless to call for a task with no slot.
pub fn release_task_throttle(task: u64) {
    if task == 0 {
        return;
    }
    let tag = task_tag(task);
    let mut index = task_home(task);
    // The whole table: a slot between home and the owner's may have been
    // freed after the owner claimed, so no free slot proves the owner is
    // not further along.
    for _ in 0..TASK_SLOTS {
        let slot = &TASK_THROTTLE[index];
        if slot.owner.load(Ordering::Acquire) == tag {
            // Counters first, ownership last: a task that claims the slot
            // after this store sees the reset values.
            slot.nr_dirtied.store(0, Ordering::Relaxed);
            slot.nr_dirtied_pause
                .store(DIRTY_POLL_THRESH as i64, Ordering::Relaxed);
            slot.dirty_paused_when.store(0, Ordering::Relaxed);
            slot.owner.store(0, Ordering::Release);
            return;
        }
        index = (index + 1) % TASK_SLOTS;
    }
}

/// `bdp_ratelimits`: pages dirtied on this CPU since a task last checked
/// the limits. It catches many tasks each dirtying a little.
#[repr(align(64))]
struct CpuRatelimit(AtomicI64);

static BDP_RATELIMITS: [CpuRatelimit; MAX_CPUS] =
    [const { CpuRatelimit(AtomicI64::new(0)) }; MAX_CPUS];

fn this_cpu_ratelimit() -> &'static AtomicI64 {
    &BDP_RATELIMITS[current_cpu().min(MAX_CPUS - 1)].0
}

/// The task half of `folio_account_dirtied`: `current->nr_dirtied` and
/// `bdp_ratelimits`.
pub(crate) fn task_account_dirtied(nr: i64) {
    current_throttle()
        .nr_dirtied
        .fetch_add(nr, Ordering::Relaxed);
    this_cpu_ratelimit().fetch_add(nr, Ordering::Relaxed);
}

/// `balance_dirty_pages`: the calling task dirtied `pages_dirtied` pages
/// since it was last here. While dirty memory is under the freerun ceiling
/// this only starts background writeback when due; above it the task sleeps
/// for as long as it takes its device to write what it dirtied.
async fn balance_dirty_pages(wb: &TcbArc<BackingDevInfo>, task: &TaskThrottle, pages_dirtied: u64) {
    loop {
        let mut now = jiffies();
        let mut dtc = Dtc::default();
        let nr_dirty = global_node_page_state(NodeStat::FileDirty);
        domain_dirty_avail(&mut dtc, true);
        domain_dirty_limits(&mut dtc);
        // In laptop mode writeback would wait for the limit; otherwise
        // start background writeout at the background threshold.
        if !wb.writeback_in_progress() && nr_dirty > dtc.bg_thresh {
            wb.start_background_writeback();
        }
        // Throttle only when the dirty pages are over the freerun ceiling.
        if dtc.dirty <= dirty_freerun_ceiling(dtc.thresh, dtc.bg_thresh) {
            let interval = dirty_poll_interval(dtc.dirty, dtc.thresh);
            task.dirty_paused_when.store(now, Ordering::Relaxed);
            task.nr_dirtied.store(0, Ordering::Relaxed);
            task.nr_dirtied_pause
                .store(interval as i64, Ordering::Relaxed);
            break;
        }
        // Start background writeback: over the freerun ceiling nothing is
        // gained by leaving it to the periodic pass.
        if !wb.writeback_in_progress() {
            wb.start_background_writeback();
        }
        wb_dirty_limits(wb, &mut dtc);
        dtc.dirty_exceeded = dtc.wb_dirty > dtc.wb_thresh && dtc.dirty > dtc.thresh;
        wb_position_ratio(wb, &mut dtc);
        wb.dirty_exceeded
            .store(dtc.dirty_exceeded, Ordering::Relaxed);
        if now > wb.bw.time_stamp.load(Ordering::Relaxed) + BANDWIDTH_INTERVAL {
            update_bandwidth(wb, Some(&dtc));
        }
        // What this task may dirty per second, by where the dirty pages are.
        let dirty_ratelimit = wb.bw.dirty_ratelimit.load(Ordering::Relaxed);
        let task_ratelimit = (dirty_ratelimit * dtc.pos_ratio) >> RATELIMIT_CALC_SHIFT;
        let max_pause = wb_max_pause(wb, dtc.wb_dirty);
        let (min_pause, nr_dirtied_pause) =
            wb_min_pause(wb, max_pause, task_ratelimit, dirty_ratelimit);
        let pause = if task_ratelimit == 0 {
            max_pause
        } else {
            let period = (HZ * pages_dirtied / task_ratelimit) as i64;
            let mut pause = period;
            let paused_when = task.dirty_paused_when.load(Ordering::Relaxed);
            if paused_when != 0 {
                pause -= now as i64 - paused_when as i64;
            }
            // For less than the minimum, skip the sleep and credit the
            // time: the task is dirtying slower than it is allowed to.
            if pause < min_pause as i64 {
                if pause < -(HZ as i64) {
                    task.dirty_paused_when.store(now, Ordering::Relaxed);
                    task.nr_dirtied.store(0, Ordering::Relaxed);
                } else if period != 0 {
                    task.dirty_paused_when
                        .fetch_add(period as u64, Ordering::Relaxed);
                    task.nr_dirtied.store(0, Ordering::Relaxed);
                } else if task.nr_dirtied_pause.load(Ordering::Relaxed) <= pages_dirtied as i64 {
                    task.nr_dirtied_pause
                        .fetch_add(pages_dirtied as i64, Ordering::Relaxed);
                }
                break;
            }
            let mut pause = pause as u64;
            if pause > max_pause {
                // For being too far behind, keep part of the debt.
                now += (pause - max_pause).min(max_pause);
                pause = max_pause;
            }
            pause
        };
        wb.last_bdp_sleep.store(jiffies(), Ordering::Relaxed);
        // TASK_KILLABLE: a fatal signal ends the sleep.
        let killed = crate::killable::killable(narf_time::sleep_jiffies(pause))
            .await
            .is_none();
        task.dirty_paused_when.store(now + pause, Ordering::Relaxed);
        task.nr_dirtied.store(0, Ordering::Relaxed);
        task.nr_dirtied_pause
            .store(nr_dirtied_pause as i64, Ordering::Relaxed);
        // Typically "dirty < thresh": the task has paid for its pages.
        if task_ratelimit != 0 {
            break;
        }
        // A device with next to nothing dirty must stay usable while
        // another one (an unresponsive server) holds the system over the
        // limit.
        if dtc.wb_dirty <= wb_stat_error() {
            break;
        }
        if killed || crate::killable::current_killed() {
            break;
        }
    }
}

/// `balance_dirty_pages_ratelimited`: call after dirtying page-cache folios
/// of `inode`, with no filesystem lock held that writeback needs. Usually a
/// few atomic reads; every `nr_dirtied_pause` pages it checks the dirty
/// limits, starts background writeback past the background threshold and
/// makes the caller wait once dirty memory nears the dirty threshold.
pub async fn balance_dirty_pages_ratelimited(inode: &TcbArc<WbInode>) {
    let wb = inode.bdi();
    let task = current_throttle();
    let mut ratelimit = task.nr_dirtied_pause.load(Ordering::Relaxed);
    if wb.dirty_exceeded.load(Ordering::Relaxed) {
        ratelimit = ratelimit.min(32 >> (12 - 10));
    }
    let cpu = this_cpu_ratelimit();
    let nr_dirtied = task.nr_dirtied.load(Ordering::Relaxed);
    if nr_dirtied >= ratelimit {
        cpu.store(0, Ordering::Relaxed);
    } else if cpu.load(Ordering::Relaxed) >= RATELIMIT_PAGES.load(Ordering::Relaxed) as i64 {
        // Many tasks each dirtying a little: this one checks for them all.
        cpu.store(0, Ordering::Relaxed);
        ratelimit = 0;
    }
    if nr_dirtied >= ratelimit {
        balance_dirty_pages(wb, task, nr_dirtied.max(0) as u64).await;
    }
}

/// The current task's throttle state, for a test that models two tasks:
/// `(nr_dirtied, nr_dirtied_pause, dirty_paused_when)`.
#[doc(hidden)]
pub fn __task_throttle_for_test() -> (i64, i64, u64) {
    let slot = current_throttle();
    (
        slot.nr_dirtied.load(Ordering::Relaxed),
        slot.nr_dirtied_pause.load(Ordering::Relaxed),
        slot.dirty_paused_when.load(Ordering::Relaxed),
    )
}

/// Forget the calling task's dirtied-page count and pause history (tests):
/// its next call to [`balance_dirty_pages_ratelimited`] behaves like a new
/// task's.
#[doc(hidden)]
pub fn __reset_current_task_throttle() {
    let task = current_throttle();
    task.nr_dirtied.store(0, Ordering::Relaxed);
    task.nr_dirtied_pause
        .store(DIRTY_POLL_THRESH as i64, Ordering::Relaxed);
    task.dirty_paused_when.store(0, Ordering::Relaxed);
    this_cpu_ratelimit().store(0, Ordering::Relaxed);
}

/// The `/proc/sys/vm` dirty knobs as they stand, for a test to put back.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct KnobSnapshot {
    background_ratio: u64,
    background_bytes: u64,
    ratio: u64,
    bytes: u64,
    writeback_interval: u64,
    expire_interval: u64,
}

/// Snapshot the dirty knobs (tests).
#[doc(hidden)]
pub fn __knobs_for_test() -> KnobSnapshot {
    KnobSnapshot {
        background_ratio: dirty_background_ratio(),
        background_bytes: dirty_background_bytes(),
        ratio: dirty_ratio(),
        bytes: dirty_bytes(),
        writeback_interval: dirty_writeback_interval(),
        expire_interval: dirty_expire_interval(),
    }
}

/// Put the dirty knobs back as [`__knobs_for_test`] found them (tests).
/// Unlike the setters this restores a ratio and its byte count together.
#[doc(hidden)]
pub fn __restore_knobs_for_test(saved: KnobSnapshot) {
    DIRTY_BACKGROUND_RATIO.store(saved.background_ratio, Ordering::Relaxed);
    DIRTY_BACKGROUND_BYTES.store(saved.background_bytes, Ordering::Relaxed);
    VM_DIRTY_RATIO.store(saved.ratio, Ordering::Relaxed);
    VM_DIRTY_BYTES.store(saved.bytes, Ordering::Relaxed);
    DIRTY_WRITEBACK_INTERVAL.store(saved.writeback_interval, Ordering::Relaxed);
    DIRTY_EXPIRE_INTERVAL.store(saved.expire_interval, Ordering::Relaxed);
    writeback_set_ratelimit();
}
