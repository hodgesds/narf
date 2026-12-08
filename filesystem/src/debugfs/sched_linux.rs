// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs NARF honours, after Linux 7.4-rc6
//! `kernel/sched/debug.c::sched_init_debug`:
//!
//! - `features` (0644) — `sched_feat_show` / `sched_feat_write` over the
//!   scheduler features NARF has: `NEXT_BUDDY` (the executor's `wake_next`)
//!   and `WAKEUP_PREEMPTION` (`wake_preempt`), in `features.h` order.
//! - `base_slice_ns` (0444) — the fair-class slice every task without a
//!   custom `sched_setattr` slice runs with: the executor's
//!   `DEFAULT_SLICE_CYCLES` in ns, the slice its tick / CPL3 preemption
//!   enforces (`sched_getattr` reports it as `sched_runtime` and
//!   `sched_rr_get_interval` as the interval). Linux's file is a 0644
//!   `debugfs_create_u32`; NARF's slice is a constant of the executor core,
//!   so the file is read-only rather than a store nothing follows.
//! - `tunable_scaling` (0444) — `sysctl_sched_tunable_scaling`, `0`
//!   (`SCHED_TUNABLESCALING_NONE`): the slice above does not grow with the
//!   online CPU count.
//!
//! LINUX-GAP: writable `base_slice_ns` / `tunable_scaling` need the
//! executor core to read its default slice from a tunable instead of
//! `DEFAULT_SLICE_CYCLES` (TCB). `migration_cost_ns` and `nr_migrate`
//! (the executor's steal path has a fixed 500 µs cache-hot window and moves
//! one task per steal), `verbose`, `preempt`, `latency_warn_*`, `domains/`,
//! `debug`, `fair_server/` and `numa_balancing/` are not exposed.

use alloc::string::String;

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

/// The fair-class slice in ns: what the executor's tick / CPL3 preemption
/// gives a task with no custom slice (`stackful::DEFAULT_SLICE_CYCLES`).
pub fn sched_base_slice_ns() -> u64 {
    narf_time::cycles_to_ns(narf_scheduler::stackful::DEFAULT_SLICE_CYCLES)
}

/// `debugfs_u32_get`: `%llu\n`.
pub(super) fn base_slice_read() -> String {
    alloc::format!("{}\n", sched_base_slice_ns())
}

/// `sched_scaling_show`: `SCHED_TUNABLESCALING_NONE`.
pub(super) fn tunable_scaling_read() -> String {
    String::from("0\n")
}

#[path = "sched_linux_tests.rs"]
mod tests;
