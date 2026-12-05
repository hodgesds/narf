// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux semantic reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
// fs/namei.c::path_openat, fs/stat.c::vfs_statx, and
// fs/namespace.c::do_mount/path_mount/__do_loopback/do_reconfigure_mnt.
// This NARF-only cold diagnostic copies no Linux implementation. It observes
// existing failures; the referenced lookup/namespace results are unchanged.
// NARF source: https://github.com/hodgesds/narf, userspace/src/handlers/
// at 207e833c0; callers already own the selected normalized pathname.

//! Bounded diagnostics for the unresolved systemd pressure-path namespace
//! failure. Called only after a lookup/mount operation has already failed.
use core::sync::atomic::{AtomicU32, Ordering};

const LIMIT: u32 = 32;
const PATH_BYTES: usize = 384;
static RECORDS: AtomicU32 = AtomicU32::new(0);

fn selected(enabled: bool, errno: i64, path: &str) -> bool {
    enabled && matches!(errno, 2 | -2) && path.rsplit('/').next() == Some("memory.pressure")
}

fn reserve(records: &AtomicU32) -> Option<u32> {
    records
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < LIMIT).then_some(n + 1)
        })
        .ok()
        .map(|n| n + 1)
}

fn bounded(path: &str) -> &str {
    let mut n = path.len().min(PATH_BYTES);
    while !path.is_char_boundary(n) {
        n -= 1;
    }
    &path[..n]
}

/// `errno` may be the existing positive errno or its negative wire value.
/// `related` is an already-decoded bind source/target anchor, never a new
/// lookup. No success, unrelated failure, or syscall-dispatch path calls here.
#[cold]
#[inline(never)]
pub(super) fn report(
    stage: &'static str,
    errno: i64,
    path: &str,
    flags: u64,
    related: Option<&str>,
) {
    // The exact basename/errno check comes before consulting boot arguments.
    // No enabled flag is consulted on successful syscalls or the hot dispatch.
    if !selected(true, errno, path) {
        return;
    }
    let enabled = narf_boot::cmdline()
        .split_whitespace()
        .any(|word| word == "pressure_ns_diag");
    if !selected(enabled, errno, path) {
        return;
    }
    let Some(record) = reserve(&RECORDS) else {
        return;
    };
    let staging = path.starts_with("/run/systemd/mount-rootfs/");
    // Writer enters the normal kmsg store, so existing host/journal capture
    // persists this record. ConsoleOnlyWriter would bypass that store.
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "PRESSURE_NS n={record} task={} stage={stage} errno={errno} flags={flags:#x} staging={staging} path={:?} related={:?}",
        super::current_task_id(),
        bounded(path),
        related.map(bounded)
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pressure_namespace_diagnostic_is_exact_and_bounded() -> TestResult {
        let path =
            "/run/systemd/mount-rootfs/sys/fs/cgroup/system.slice/polkit.service/memory.pressure";
        if !selected(true, 2, path) || !selected(true, -2, "memory.pressure") {
            return TestResult::Fail("fatal pressure ENOENT was not admitted");
        }
        for path in [
            "memory.pressure.old",
            "notmemory.pressure",
            "memory.pressure/child",
            "memory.pressure/",
        ] {
            if selected(true, 2, path) {
                return TestResult::Fail("unrelated pathname admitted");
            }
        }
        if selected(false, 2, path) || selected(true, 0, path) || selected(true, 13, path) {
            return TestResult::Fail("disabled/success/different errno admitted");
        }
        let records = AtomicU32::new(0);
        for expected in 1..=LIMIT {
            if reserve(&records) != Some(expected) {
                return TestResult::Fail("diagnostic lost bounded record reservation");
            }
        }
        if reserve(&records).is_some() || records.load(Ordering::Relaxed) != LIMIT {
            return TestResult::Fail("diagnostic exceeded its global record cap");
        }
        let text = alloc::format!("{}é", "x".repeat(PATH_BYTES - 1));
        if bounded(&text).len() != PATH_BYTES - 1 {
            return TestResult::Fail("diagnostic split a UTF-8 path component");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/namespace-diagnostics",
        smoke_pressure_namespace_diagnostic_is_exact_and_bounded
    );
}
