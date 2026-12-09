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
//! LINUX-GAP: Linux's default is `sysctl_sched_base_slice` = 0.70 ms scaled
//! by `1 + ilog2(min(online CPUs, 8))` (`SCHED_TUNABLESCALING_LOG`, 2.8 ms on
//! eight or more CPUs), verified against torvalds/linux v7.4-rc6
//! `kernel/sched/fair.c` (`sysctl_sched_base_slice = 700000ULL`). NARF
//! does not scale (`tunable_scaling` reads 0) and uses a fixed 2.5 ms.
//!
//! NOTE: this fair base slice (2.5 ms) is a different value from the EEVDF
//! virtual-deadline horizon `EEVDF_BASE_SLICE` (`DEFAULT_SLICE_CYCLES / 16`,
//! ~625 µs at 3.3 GHz) in `scheduler/src/lib.rs`, which is a batching
//! hysteresis, not a run-time slice; in Linux the EEVDF slice *is*
//! `sysctl_sched_base_slice`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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

/// `sysctl_sched_base_slice`, ns: the slice a task without a custom slice
/// runs with.
pub fn base_slice_ns() -> u64 {
    match BASE_SLICE_NS.load(Ordering::Relaxed) {
        0 => DEFAULT_BASE_SLICE_NS,
        ns => ns,
    }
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
    match BASE_SLICE_CYCLES.load(Ordering::Relaxed) {
        0 => narf_time::ns_to_cycles(DEFAULT_BASE_SLICE_NS).max(1),
        cycles => cycles,
    }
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
