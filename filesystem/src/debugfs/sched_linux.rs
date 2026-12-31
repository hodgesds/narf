// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Linux-named `sched/` knobs NARF honours, after Linux 7.4-rc6
//! `kernel/sched/debug.c::sched_init_debug`:
//!
//! - `features` (0644) — `sched_feat_show` / `sched_feat_write` over the
//!   scheduler features NARF has: `NEXT_BUDDY` (the executor's `wake_next`)
//!   and `WAKEUP_PREEMPTION` (`wake_preempt`), in `features.h` order.
//! - `base_slice_ns` (0644) — `sysctl_sched_base_slice`, the fair-class
//!   slice every task without a custom `sched_setattr` slice runs with
//!   (`narf_scheduler::tunables`): `DEFAULT_BASE_SLICE_NS` (2.5 ms) until
//!   written, the slice its tick / CPL3 preemption enforces
//!   (`sched_getattr` reports it as `sched_runtime` and
//!   `sched_rr_get_interval` as the interval).
//! - `tunable_scaling` (0644) — `sysctl_sched_tunable_scaling`: `0`
//!   NONE (boot default), `1` LOG, `2` LINEAR; scales the effective
//!   base slice by the online CPU count (Linux
//!   `get_update_sysctl_factor`). Past LINEAR is `EINVAL`.
//! - `migration_cost_ns` (0644) — `sysctl_sched_migration_cost`, the
//!   cache-hot window the executor's steal and push paths honour.
//! - `nr_migrate` (0644) — `sysctl_sched_nr_migrate`, the most tasks one
//!   idle-balance pass moves.
//!
//! The 0644 `u32` files are `debugfs_create_u32`: `debugfs_u32_get` reads
//! `%llu\n`; a write is `simple_attr_write` (the first 23 bytes, `kstrtoull`
//! base 0, `EINVAL` / `ERANGE`), stored truncated to `u32`.
//!
//! LINUX-GAP: a `base_slice_ns` write is clamped to 0.1–100 ms (the range
//! `__setparam_fair` allows a custom slice), and the file reads back the
//! effective (scaled, clamped) value the executor runs: Linux stores
//! any `u32` and reads back the unscaled base. `verbose`, `preempt`,
//! `latency_warn_*`, `domains/`, `debug` and `numa_balancing/` are not
//! exposed.

use alloc::string::String;

use crate::FsError;

/// A feature: its name, whether it is on, and how to turn it on and off.
type Feature = (&'static str, fn() -> bool, fn(), fn());

/// The features NARF honours, in `kernel/sched/features.h` order.
const FEATURES: [Feature; 3] = [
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
    // Gaming/latency mode (NARF extension): drop the EEVDF protected slice so a
    // woken eligible peer preempts at once. DEFAULT OFF — keeps NARF's
    // throughput-favoring default; opt in for low wakeup latency.
    (
        "PREEMPT_SHORT",
        narf_scheduler::preempt_short_enabled,
        narf_scheduler::enable_preempt_short,
        narf_scheduler::disable_preempt_short,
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
/// gives a task with no custom slice (`sched/base_slice_ns`).
pub fn sched_base_slice_ns() -> u64 {
    narf_scheduler::tunables::base_slice_ns()
}

/// `debugfs_u32_get`: `%llu\n`.
pub(super) fn base_slice_read() -> String {
    alloc::format!("{}\n", sched_base_slice_ns())
}

/// `debugfs_u32_set` on `sysctl_sched_base_slice`, then the executor's
/// clamp (module LINUX-GAP).
pub(super) fn base_slice_write(buf: &[u8]) -> Result<(), FsError> {
    let ns = attr_write_u32(buf)?;
    narf_scheduler::tunables::set_base_slice_ns(u64::from(ns));
    Ok(())
}

/// `debugfs_u32_get` on `sysctl_sched_migration_cost`.
pub(super) fn migration_cost_read() -> String {
    alloc::format!("{}\n", narf_scheduler::tunables::migration_cost_ns())
}

/// `debugfs_u32_set` on `sysctl_sched_migration_cost`.
pub(super) fn migration_cost_write(buf: &[u8]) -> Result<(), FsError> {
    narf_scheduler::tunables::set_migration_cost_ns(attr_write_u32(buf)?);
    Ok(())
}

/// `debugfs_u32_get` on `sysctl_sched_nr_migrate`.
pub(super) fn nr_migrate_read() -> String {
    alloc::format!("{}\n", narf_scheduler::tunables::nr_migrate())
}

/// `debugfs_u32_set` on `sysctl_sched_nr_migrate`.
pub(super) fn nr_migrate_write(buf: &[u8]) -> Result<(), FsError> {
    narf_scheduler::tunables::set_nr_migrate(attr_write_u32(buf)?);
    Ok(())
}

/// [`attr_write`] into `debugfs_u32_set`: truncated to `u32` as
/// `*(u32 *)data = val` does.
fn attr_write_u32(buf: &[u8]) -> Result<u32, FsError> {
    attr_write(buf).map(|v| v as u32)
}

/// `fs/libfs.c::simple_attr_write`: the first 23 bytes (`set_buf[24]`,
/// NUL-terminated) through `kstrtoull(.., 0, ..)`.
pub(super) fn attr_write(buf: &[u8]) -> Result<u64, FsError> {
    let buf = &buf[..buf.len().min(23)];
    let buf = buf.split(|&b| b == 0).next().unwrap_or(&[]);
    kstrtoull0(buf)
}

/// `lib/kstrtox.c::kstrtoull(s, 0, ..)`: an optional `+`, the
/// `_parse_integer_fixup_radix` base (`0x` + a hex digit: 16, `0`: 8, else
/// 10), at least one digit, one optional newline. Overflow is `ERANGE`
/// (checked before the trailing text), anything else `EINVAL`.
fn kstrtoull0(buf: &[u8]) -> Result<u64, FsError> {
    let s = buf.strip_prefix(b"+").unwrap_or(buf);
    let (base, digits) = match s {
        [b'0', x, d, ..] if (*x | 0x20) == b'x' && d.is_ascii_hexdigit() => (16, &s[2..]),
        [b'0', ..] => (8, s),
        _ => (10, s),
    };
    parse_integer(digits, base)
}

/// `kstrtoull_from_user(.., 10, ..)`, which copies this many bytes at most.
pub(super) fn kstrtoull10(buf: &[u8]) -> Result<u64, FsError> {
    let buf = &buf[..buf.len().min(66)];
    parse_integer(buf.strip_prefix(b"+").unwrap_or(buf), 10)
}

/// `_parse_integer` and the checks of `_kstrtoull`.
fn parse_integer(digits: &[u8], base: u64) -> Result<u64, FsError> {
    let mut value: u64 = 0;
    let mut overflow = false;
    let mut n = 0;
    for &c in digits {
        let d = match c {
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'f' => u64::from(c - b'a' + 10),
            b'A'..=b'F' => u64::from(c - b'A' + 10),
            _ => break,
        };
        if d >= base {
            break;
        }
        match value.checked_mul(base).and_then(|v| v.checked_add(d)) {
            Some(v) => value = v,
            None => overflow = true,
        }
        n += 1;
    }
    if overflow {
        return Err(FsError::OutOfRange);
    }
    match &digits[n..] {
        _ if n == 0 => Err(FsError::InvalidData),
        [] | [b'\n'] => Ok(value),
        _ => Err(FsError::InvalidData),
    }
}

/// `sched_scaling_show`: the live `sysctl_sched_tunable_scaling`.
pub(super) fn tunable_scaling_read() -> String {
    alloc::format!("{}\n", narf_scheduler::tunables::tunable_scaling())
}

/// `sched_scaling_write`: `debugfs_create_u32` parse, bounded to
/// `SCHED_TUNABLESCALING_END`; past LINEAR is `EINVAL`, no state change.
pub(super) fn tunable_scaling_write(buf: &[u8]) -> Result<(), FsError> {
    let mode = attr_write_u32(buf)?;
    if narf_scheduler::tunables::set_tunable_scaling(mode) {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

#[path = "sched_linux_tests.rs"]
pub(super) mod tests;
