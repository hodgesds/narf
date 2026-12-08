// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs NARF honours, after Linux 7.4-rc6
//! `kernel/sched/debug.c::sched_init_debug`:
//!
//! - `features` (0644) — `sched_feat_show` / `sched_feat_write` over the
//!   scheduler features NARF has: `NEXT_BUDDY` (the executor's `wake_next`)
//!   and `WAKEUP_PREEMPTION` (`wake_preempt`), in `features.h` order.
//! - `base_slice_ns` (0644) — `sysctl_sched_base_slice`, a
//!   `debugfs_create_u32`: 0.75 ms (`normalized_sysctl_sched_base_slice`)
//!   times the `tunable_scaling` factor of the online CPU count, recomputed
//!   when that count changes (`update_sysctl`). It is the fair-class slice
//!   `sched_getattr` reports as `sched_runtime` and
//!   `sched_rr_get_interval` as the interval.
//! - `tunable_scaling` (0644) — `sysctl_sched_tunable_scaling`: 0 none,
//!   1 log (default), 2 linear; a write renormalizes the base slice
//!   (`sched_update_scaling`).
//!
//! LINUX-GAP: the executor's fair-share slice is its own
//! (`DEFAULT_SLICE_CYCLES`, `EEVDF_BASE_SLICE`); following `base_slice_ns`
//! there is an executor-core change. `migration_cost_ns` and `nr_migrate`
//! (the executor's steal path has a fixed 500 µs cache-hot window and moves
//! one task per steal), `verbose`, `preempt`, `latency_warn_*`, `domains/`,
//! `debug`, `fair_server/` and `numa_balancing/` are not exposed.

use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::FsError;

/// A feature: its name, whether it is on, and how to turn it on and off.
type Feature = (&'static str, fn() -> bool, fn(), fn());

/// The features NARF honours, in `kernel/sched/features.h` order.
const FEATURES: [Feature; 2] = [
    (
        "NEXT_BUDDY",
        narf_scheduler::wake_next_enabled,
        narf_scheduler::enable_wake_next,
        narf_scheduler::disable_wake_next,
    ),
    (
        "WAKEUP_PREEMPTION",
        narf_scheduler::wake_preempt_enabled,
        narf_scheduler::enable_wake_preempt,
        narf_scheduler::disable_wake_preempt,
    ),
];

/// `sched_feat_show`: each feature, `NO_` when off, space-terminated.
pub(super) fn features_read() -> String {
    let mut out = String::new();
    for (name, enabled, _, _) in FEATURES {
        if !enabled() {
            out.push_str("NO_");
        }
        out.push_str(name);
        out.push(' ');
    }
    out.push('\n');
    out
}

/// `sched_feat_write`: one feature name, `NO_` to clear it; the first 63
/// bytes, stripped. Unknown names are `EINVAL`.
pub(super) fn features_write(buf: &[u8]) -> Result<(), FsError> {
    let buf = &buf[..buf.len().min(63)];
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    let (neg, name) = match text.strip_prefix("NO_") {
        Some(name) => (true, name),
        None => (false, text),
    };
    let (_, _, enable, disable) = FEATURES
        .iter()
        .find(|(n, ..)| *n == name)
        .ok_or(FsError::InvalidData)?;
    if neg {
        disable();
    } else {
        enable();
    }
    Ok(())
}

/// `SCHED_TUNABLESCALING_NONE` / `_LOG` / `_LINEAR` / `_END`.
const SCALING_LOG: u32 = 1;
const SCALING_LINEAR: u32 = 2;
const SCALING_END: u32 = 3;

/// `sysctl_sched_tunable_scaling`.
static TUNABLE_SCALING: AtomicU32 = AtomicU32::new(SCALING_LOG);
/// `normalized_sysctl_sched_base_slice`.
static NORMALIZED_BASE_SLICE: AtomicU32 = AtomicU32::new(750_000);
/// `sysctl_sched_base_slice`, valid for [`SLICE_CPUS`] online CPUs; 0
/// before the first read.
static BASE_SLICE: AtomicU32 = AtomicU32::new(0);
/// The `min(num_online_cpus(), 8)` [`BASE_SLICE`] was last computed for.
static SLICE_CPUS: AtomicU32 = AtomicU32::new(0);

/// `min(num_online_cpus(), 8)`, at least 1.
fn scaling_cpus() -> u32 {
    narf_scheduler::online_cpu_set()
        .bits()
        .count_ones()
        .clamp(1, 8)
}

/// `get_update_sysctl_factor`.
fn factor(cpus: u32) -> u32 {
    match TUNABLE_SCALING.load(Ordering::Relaxed) {
        0 => 1,
        SCALING_LINEAR => cpus,
        _ => 1 + cpus.ilog2(),
    }
}

/// `sysctl_sched_base_slice` in ns, with `update_sysctl` applied when the
/// online CPU count changed since it was last set.
pub fn sched_base_slice_ns() -> u64 {
    let cpus = scaling_cpus();
    if SLICE_CPUS.swap(cpus, Ordering::AcqRel) != cpus {
        let normalized = NORMALIZED_BASE_SLICE.load(Ordering::Relaxed);
        BASE_SLICE.store(factor(cpus).wrapping_mul(normalized), Ordering::Relaxed);
    }
    u64::from(BASE_SLICE.load(Ordering::Relaxed))
}

/// `debugfs_u32_get`: `%llu\n`.
pub(super) fn base_slice_read() -> String {
    alloc::format!("{}\n", sched_base_slice_ns())
}

/// `simple_attr_write` + `debugfs_u32_set`: a base-0 `kstrtoull` of the
/// first 23 bytes, truncated to `u32`.
pub(super) fn base_slice_write(buf: &[u8]) -> Result<(), FsError> {
    let buf = &buf[..buf.len().min(23)];
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let value = crate::fsopts::kstrtou64(text, 0).ok_or(FsError::InvalidData)?;
    // Settle the CPU count first so the write is not undone by a stale one.
    let _ = sched_base_slice_ns();
    BASE_SLICE.store(value as u32, Ordering::Relaxed);
    Ok(())
}

/// `sched_scaling_show`.
pub(super) fn tunable_scaling_read() -> String {
    alloc::format!("{}\n", TUNABLE_SCALING.load(Ordering::Relaxed))
}

/// `sched_scaling_write`: a base-10 `kstrtouint` below
/// `SCHED_TUNABLESCALING_END`, then `sched_update_scaling`.
pub(super) fn tunable_scaling_write(buf: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let scaling = crate::fsopts::kstrtouint(text, 10).ok_or(FsError::InvalidData)?;
    if scaling >= SCALING_END {
        return Err(FsError::InvalidData);
    }
    let current = sched_base_slice_ns() as u32;
    TUNABLE_SCALING.store(scaling, Ordering::Relaxed);
    NORMALIZED_BASE_SLICE.store(current / factor(scaling_cpus()), Ordering::Relaxed);
    Ok(())
}

#[path = "sched_linux_tests.rs"]
mod tests;
