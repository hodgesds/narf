// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): kernel/sched/fair.c
//   (sysctl_sched_migration_cost, sysctl_sched_base_slice, task_hot,
//   __setparam_fair), kernel/sched/core.c (sysctl_sched_nr_migrate) and
//   kernel/sched/sched.h (SCHED_NR_MIGRATE_BREAK).
//   https://github.com/torvalds/linux/blob/v7.4-rc6/kernel/sched/fair.c

//! The executor's Linux scheduler tunables, as runtime values the hot paths
//! read with relaxed loads (`/sys/kernel/debug/sched/` writes them; the
//! cycles getters also read the calibrated ns→cycles scale, so
//! `base_slice_cycles` in default mode is three relaxed loads, not one):
//!
//! - `migration_cost_ns` (`sysctl_sched_migration_cost`, 500 µs): how long
//!   after it last ran a task counts as cache-hot, so a steal or push leaves
//!   it where it is. `u32::MAX` (Linux's `-1`) makes every task hot; 0 none.
//! - `nr_migrate` (`sysctl_sched_nr_migrate`, `SCHED_NR_MIGRATE_BREAK` = 32
//!   without PREEMPT_RT): the most tasks one idle-balance pass moves. 0 stops
//!   idle balancing.
//! - `base_slice_ns` (`sysctl_sched_base_slice`): the time slice of every
//!   task without a custom `sched_setattr` slice. Unset,
//!   [`DEFAULT_BASE_SLICE_NS`] (2.5 ms), converted with the calibrated TSC
//!   scale on each read, so the default is the same wall time on every CPU
//!   model; a write is clamped to the range Linux gives a custom fair slice
//!   (`__setparam_fair`: 0.1 ms to 100 ms), the bound NARF's tick / CPL3
//!   preemption needs to stay meaningful. Before TSC calibration
//!   `ns_to_cycles` is the identity, so the enforced cycles are the raw
//!   ns count until the scale lands — see [`base_slice_cycles`].
//!
//! `tunable_scaling` (`sysctl_sched_tunable_scaling`) scales the base
//! slice by the online CPU count, Linux `get_update_sysctl_factor`
//! shape: `0` NONE (factor 1, the boot default), `1` LOG
//! (`1 + ilog2(min(online, 8))`), `2` LINEAR (online count). The
//! effective slice is clamped to [`MAX_SLICE_NS`]. Linux's own default
//! is LOG over a 0.70 ms base (2.8 ms on eight or more CPUs); NARF
//! keeps NONE over its fixed 2.5 ms until written.
//!
//! `default_class` is the `SchedClass` a spawn that asks for
//! `SchedClass::Default` (the unspecified class) actually gets,
//! written via `sched/classes`. `Realtime` is refused: realtime is
//! admission-only (`spawn_realtime*`), never a default.
//!
//! NOTE: this fair base slice (2.5 ms) is a user task's EEVDF request
//! slice — its virtual deadline is `ve + slice * NICE_0_LOAD / weight`
//! and wake protection honours it — as in Linux, where the EEVDF slice
//! *is* `sysctl_sched_base_slice`. The separate `EEVDF_BASE_SLICE`
//! horizon (`DEFAULT_SLICE_CYCLES / 16`, ~625 µs at 3.3 GHz) in
//! `scheduler/src/lib.rs` remains the kernel-task request and the
//! bounded sleeper-credit width.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::deadline::ParamError;
use crate::priority::SchedClass;

/// `sysctl_sched_migration_cost`'s default, ns.
pub const DEFAULT_MIGRATION_COST_NS: u32 = 500_000;
/// `SCHED_NR_MIGRATE_BREAK` (not PREEMPT_RT): `sysctl_sched_nr_migrate`'s
/// default.
pub const SCHED_NR_MIGRATE_BREAK: u32 = 32;
/// `__setparam_fair`'s slice bounds, ns (`NSEC_PER_MSEC / 10`,
/// `NSEC_PER_MSEC * 100`).
pub const MIN_SLICE_NS: u64 = 100_000;
pub const MAX_SLICE_NS: u64 = 100_000_000;
/// The base slice until `sched/base_slice_ns` is written, ns.
pub const DEFAULT_BASE_SLICE_NS: u64 = 2_500_000;

static MIGRATION_COST_NS: AtomicU32 = AtomicU32::new(DEFAULT_MIGRATION_COST_NS);
static NR_MIGRATE: AtomicU32 = AtomicU32::new(SCHED_NR_MIGRATE_BREAK);
/// The written base slice, ns; 0 until a write.
static BASE_SLICE_NS: AtomicU64 = AtomicU64::new(0);
/// The written base slice, TSC cycles; 0 until a write, when the default is
/// converted on each read (the TSC scale is calibrated after this is
/// initialised, so a cycle count cannot be fixed at compile time).
static BASE_SLICE_CYCLES: AtomicU64 = AtomicU64::new(0);

/// `sysctl_sched_migration_cost`, ns.
pub fn migration_cost_ns() -> u32 {
    MIGRATION_COST_NS.load(Ordering::Relaxed)
}

/// Store `sysctl_sched_migration_cost` (any `u32`, as `debugfs_u32_set`).
pub fn set_migration_cost_ns(ns: u32) {
    MIGRATION_COST_NS.store(ns, Ordering::Relaxed);
}

/// The cache-hot window in TSC cycles the steal and push paths compare
/// with: `u64::MAX` when every task is hot (`-1`), 0 when none is.
#[inline]
pub fn migration_cost_cycles() -> u64 {
    match MIGRATION_COST_NS.load(Ordering::Relaxed) {
        u32::MAX => u64::MAX,
        ns => narf_time::ns_to_cycles(u64::from(ns)),
    }
}

/// `sysctl_sched_nr_migrate`.
pub fn nr_migrate() -> u32 {
    NR_MIGRATE.load(Ordering::Relaxed)
}

/// Store `sysctl_sched_nr_migrate` (any `u32`, as `debugfs_u32_set`).
pub fn set_nr_migrate(n: u32) {
    NR_MIGRATE.store(n, Ordering::Relaxed);
}

/// The default of [`llc_size_bias_pct`]: a quarter of the CPUs.
pub const DEFAULT_LLC_SIZE_BIAS_PCT: u32 = 25;
static LLC_SIZE_BIAS_PCT: AtomicU32 = AtomicU32::new(DEFAULT_LLC_SIZE_BIAS_PCT);

/// How far the size of a last-level cache may outweigh the number of idle
/// CPUs when a new thread is placed on a machine whose caches differ in size,
/// in percent of the smaller group's CPUs. 0 turns it off. Not in Linux.
#[inline]
pub fn llc_size_bias_pct() -> u32 {
    LLC_SIZE_BIAS_PCT.load(Ordering::Relaxed)
}

/// Store [`llc_size_bias_pct`]; `false` and no change past 100.
pub fn set_llc_size_bias_pct(pct: u32) -> bool {
    if pct > 100 {
        return false;
    }
    LLC_SIZE_BIAS_PCT.store(pct, Ordering::Relaxed);
    true
}

/// `sysctl_sched_base_slice`, ns: the effective slice a task without a
/// custom slice runs with (written value × `tunable_scaling` factor).
pub fn base_slice_ns() -> u64 {
    let raw = match BASE_SLICE_NS.load(Ordering::Relaxed) {
        0 => DEFAULT_BASE_SLICE_NS,
        ns => ns,
    };
    raw.saturating_mul(scaling_factor()).min(MAX_SLICE_NS)
}

/// Set the base slice to `ns` clamped to [`MIN_SLICE_NS`]..=[`MAX_SLICE_NS`];
/// returns the value stored. Tasks pick it up at their next dispatch.
pub fn set_base_slice_ns(ns: u64) -> u64 {
    let ns = ns.clamp(MIN_SLICE_NS, MAX_SLICE_NS);
    let cycles = narf_time::ns_to_cycles(ns).max(1);
    BASE_SLICE_CYCLES.store(cycles, Ordering::Relaxed);
    BASE_SLICE_NS.store(ns, Ordering::Relaxed);
    ns
}

/// The base slice in TSC cycles (dispatch path: one relaxed load for the
/// stored value, plus the calibrated ns→cycles scale — two more relaxed
/// loads — while the default is in effect).
///
/// Before `calibrate_clocks()` runs, `ns_to_cycles` is the identity
/// (`time/src/wall.rs`: mult = 1, shift = 0), so the default reads back
/// as 2,500,000 cycles — ~0.53 ms on a 4.69 GHz TSC, ~0.76 ms at 3.3 GHz —
/// while [`base_slice_ns`] still reports 2,500,000 ns. Boot closes that
/// window before any user task can poll: on x86_64 `frame` calibrates in
/// `init_hpet_and_calibrate_tsc` before the initcall stages (and
/// `run_stage` re-attempts it at the top of every stage); on aarch64 the
/// counter is calibrated from `CNTFRQ_EL0` early in boot; user tasks only
/// start after the stages (`boot_userspace_init`) and first poll in
/// `run_until_empty`. If every calibration source fails, boot logs
/// `tsc: calibration failed — running in raw-tick units` and continues
/// with `cycles_per_ns` stuck at 1, so the enforced slice stays short
/// indefinitely while the knob reports 2.5 ms; the per-poll re-read
/// self-corrects if calibration lands later. Kernel stackful tasks are
/// unaffected (they use `DEFAULT_SLICE_CYCLES`, not this).
#[inline]
pub fn base_slice_cycles() -> u64 {
    if scaling_factor() == 1 {
        return match BASE_SLICE_CYCLES.load(Ordering::Relaxed) {
            0 => narf_time::ns_to_cycles(DEFAULT_BASE_SLICE_NS).max(1),
            cycles => cycles,
        };
    }
    narf_time::ns_to_cycles(base_slice_ns()).max(1)
}

/// `sysctl_sched_tunable_scaling`: 0 NONE, 1 LOG, 2 LINEAR.
static TUNABLE_SCALING: AtomicU32 = AtomicU32::new(0);
/// The class an unspecified (`SchedClass::Default`) spawn gets, as a
/// `SchedClass::rank`. Never `Realtime` (refused at write).
static DEFAULT_CLASS: AtomicU8 = AtomicU8::new(SchedClass::Default.rank());

/// `sysctl_sched_tunable_scaling`.
pub fn tunable_scaling() -> u32 {
    TUNABLE_SCALING.load(Ordering::Relaxed)
}

/// Store `sysctl_sched_tunable_scaling`; values past LINEAR are refused
/// (`false`, no state change), as Linux's `sched_scaling_write` bounds
/// the write to `SCHED_TUNABLESCALING_END`.
pub fn set_tunable_scaling(mode: u32) -> bool {
    if mode > 2 {
        return false;
    }
    TUNABLE_SCALING.store(mode, Ordering::Relaxed);
    true
}

/// The factor `tunable_scaling` applies to the base slice at the
/// current online CPU count (Linux `get_update_sysctl_factor`).
fn scaling_factor() -> u64 {
    let online = (narf_lib::smp::online_bitmap().count() as u64).max(1);
    match tunable_scaling() {
        1 => 1 + online.min(8).ilog2() as u64,
        2 => online,
        _ => 1,
    }
}

/// The class a spawn asking for `SchedClass::Default` gets
/// (`sched/classes`).
pub fn default_class() -> SchedClass {
    SchedClass::from_rank(DEFAULT_CLASS.load(Ordering::Relaxed))
}

/// Set the default class. `Realtime` and `Deadline` are refused
/// (`false`, no state change): both require explicit admission
/// (a budget authority / a DL reservation), so neither can ever be
/// what an unspecified spawn silently receives.
pub fn set_default_class(class: SchedClass) -> bool {
    if matches!(class, SchedClass::Realtime | SchedClass::Deadline) {
        return false;
    }
    DEFAULT_CLASS.store(class.rank(), Ordering::Relaxed);
    true
}

/// Put the base slice back to the executor default (smokes).
#[doc(hidden)]
pub fn __reset_base_slice() {
    // Same store order as `set_base_slice_ns` (cycles, then ns) so a
    // concurrent reader never observes the two getters skewed in opposite
    // directions across a set and a reset.
    BASE_SLICE_CYCLES.store(0, Ordering::Relaxed);
    BASE_SLICE_NS.store(0, Ordering::Relaxed);
}

/// `sysctl_sched_rt_period_us` default (Linux `kernel/sched/rt.c`).
pub const DEFAULT_RT_PERIOD_US: u64 = 1_000_000;
/// `sysctl_sched_rt_runtime_us` default: all of the period. The deadline servers
/// keep time for the ordinary tasks.
pub const DEFAULT_RT_RUNTIME_US: i64 = 1_000_000;

static RT_PERIOD_US: AtomicU64 = AtomicU64::new(DEFAULT_RT_PERIOD_US);
static RT_RUNTIME_US: AtomicI64 = AtomicI64::new(DEFAULT_RT_RUNTIME_US);

/// `kernel.sched_rt_period_us`: the period of `sched_rt_runtime_us`.
pub fn rt_period_us() -> u64 {
    RT_PERIOD_US.load(Ordering::Relaxed)
}

/// `kernel.sched_rt_runtime_us`: how much of each CPU SCHED_DEADLINE tasks and
/// the deadline servers may reserve per period (`dl_b->bw`), or `-1` for any
/// amount. SCHED_FIFO and SCHED_RR tasks are not limited by it: the server keeps
/// time for the ordinary ones ([`crate::deadline`]). Linux has it so too, unless
/// it is built with `CONFIG_RT_GROUP_SCHED`.
pub fn rt_runtime_us() -> i64 {
    RT_RUNTIME_US.load(Ordering::Relaxed)
}

/// Store `sched_rt_period_us`, from 1 to `INT_MAX` and not below a runtime that
/// is set (`sched_rt_handler`).
pub fn set_rt_period_us(us: u64) -> Result<(), ParamError> {
    set_rt_limits(us, rt_runtime_us())
}

/// Store `sched_rt_runtime_us`: `-1` for no limit, or up to the period.
pub fn set_rt_runtime_us(us: i64) -> Result<(), ParamError> {
    set_rt_limits(rt_period_us(), us)
}

/// `sched_rt_global_validate` and `sched_dl_global_validate`. A refused value
/// changes nothing.
fn set_rt_limits(period: u64, runtime: i64) -> Result<(), ParamError> {
    let valid = period != 0
        && i32::try_from(period).is_ok()
        && (runtime == -1 || u64::try_from(runtime).is_ok_and(|runtime| runtime <= period));
    if !valid {
        return Err(ParamError::Invalid);
    }
    if !crate::deadline::within(period, runtime) {
        return Err(ParamError::Busy);
    }
    RT_PERIOD_US.store(period, Ordering::Relaxed);
    RT_RUNTIME_US.store(runtime, Ordering::Relaxed);
    crate::deadline::refresh_bandwidth();
    Ok(())
}

/// Restore the defaults (smokes that wrote the sysctls).
#[doc(hidden)]
pub fn __reset_rt_limits() {
    RT_PERIOD_US.store(DEFAULT_RT_PERIOD_US, Ordering::Relaxed);
    RT_RUNTIME_US.store(DEFAULT_RT_RUNTIME_US, Ordering::Relaxed);
    crate::deadline::refresh_bandwidth();
}

/// `sysctl_sched_cfs_bandwidth_slice` default (Linux `kernel/sched/fair.c`).
pub const DEFAULT_CFS_BANDWIDTH_SLICE_US: u64 = 5_000;

static CFS_BANDWIDTH_SLICE_US: AtomicU64 = AtomicU64::new(DEFAULT_CFS_BANDWIDTH_SLICE_US);

/// `kernel.sched_cfs_bandwidth_slice_us`: the CPU time that one run takes from
/// a `cpu.max` pool at once.
pub fn cfs_bandwidth_slice_us() -> u64 {
    CFS_BANDWIDTH_SLICE_US.load(Ordering::Relaxed)
}

/// Store `sched_cfs_bandwidth_slice_us`, 1 to `INT_MAX` (`proc_dointvec_minmax`).
/// Anything else is refused (`false`, no state change).
pub fn set_cfs_bandwidth_slice_us(us: u64) -> bool {
    if us == 0 || i32::try_from(us).is_err() {
        return false;
    }
    CFS_BANDWIDTH_SLICE_US.store(us, Ordering::Relaxed);
    true
}
