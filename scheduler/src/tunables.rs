// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): kernel/sched/fair.c
//   (sysctl_sched_migration_cost, sysctl_sched_base_slice, task_hot,
//   __setparam_fair), kernel/sched/core.c (sysctl_sched_nr_migrate) and
//   kernel/sched/sched.h (SCHED_NR_MIGRATE_BREAK).
//   https://github.com/torvalds/linux/blob/v7.4-rc6/kernel/sched/fair.c

//! The executor's Linux scheduler tunables, as runtime values the hot paths
//! read with one relaxed load (`/sys/kernel/debug/sched/` writes them):
//!
//! - `migration_cost_ns` (`sysctl_sched_migration_cost`, 500 µs): how long
//!   after it last ran a task counts as cache-hot, so a steal or push leaves
//!   it where it is. `u32::MAX` (Linux's `-1`) makes every task hot; 0 none.
//! - `nr_migrate` (`sysctl_sched_nr_migrate`, `SCHED_NR_MIGRATE_BREAK` = 32
//!   without PREEMPT_RT): the most tasks one idle-balance pass moves. 0 stops
//!   idle balancing.
//! - `base_slice_ns` (`sysctl_sched_base_slice`): the time slice of every
//!   task without a custom `sched_setattr` slice. Unset, the executor's
//!   `stackful::DEFAULT_SLICE_CYCLES`; a write is clamped to the range Linux
//!   gives a custom fair slice (`__setparam_fair`: 0.1 ms to 100 ms), the
//!   bound NARF's tick / CPL3 preemption needs to stay meaningful.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::stackful::DEFAULT_SLICE_CYCLES;

/// `sysctl_sched_migration_cost`'s default, ns.
pub const DEFAULT_MIGRATION_COST_NS: u32 = 500_000;
/// `SCHED_NR_MIGRATE_BREAK` (not PREEMPT_RT): `sysctl_sched_nr_migrate`'s
/// default.
pub const SCHED_NR_MIGRATE_BREAK: u32 = 32;
/// `__setparam_fair`'s slice bounds, ns (`NSEC_PER_MSEC / 10`,
/// `NSEC_PER_MSEC * 100`).
pub const MIN_SLICE_NS: u64 = 100_000;
pub const MAX_SLICE_NS: u64 = 100_000_000;

static MIGRATION_COST_NS: AtomicU32 = AtomicU32::new(DEFAULT_MIGRATION_COST_NS);
static NR_MIGRATE: AtomicU32 = AtomicU32::new(SCHED_NR_MIGRATE_BREAK);
/// The written base slice, ns; 0 until a write.
static BASE_SLICE_NS: AtomicU64 = AtomicU64::new(0);
/// The base slice the executor runs, TSC cycles.
static BASE_SLICE_CYCLES: AtomicU64 = AtomicU64::new(DEFAULT_SLICE_CYCLES);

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
        0 => narf_time::cycles_to_ns(DEFAULT_SLICE_CYCLES),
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

/// The base slice in TSC cycles (dispatch path: one relaxed load).
#[inline]
pub fn base_slice_cycles() -> u64 {
    BASE_SLICE_CYCLES.load(Ordering::Relaxed)
}

/// Put the base slice back to the executor default (smokes).
#[doc(hidden)]
pub fn __reset_base_slice() {
    BASE_SLICE_NS.store(0, Ordering::Relaxed);
    BASE_SLICE_CYCLES.store(DEFAULT_SLICE_CYCLES, Ordering::Relaxed);
}
