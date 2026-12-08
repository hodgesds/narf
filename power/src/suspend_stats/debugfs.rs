// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/suspend_stats` (0444), after Linux 7.4-rc6
//! `kernel/power/main.c::suspend_stats_show` / `pm_debugfs_init`: the
//! counts, then each failure ring newest first.

use alloc::string::String;
use core::fmt::Write as _;

use super::{SuspendStats, SuspendStep, REC_FAILED_NUM};

impl SuspendStats {
    /// `suspend_stats_show`.
    pub fn debugfs_text(&self) -> String {
        let mut out = String::new();
        let _ = write!(out, "success: {}\nfail: {}\n", self.success, self.fail);
        for step in SuspendStep::ALL {
            let _ = writeln!(out, "failed_{}: {}", step.name(), self.failures(step));
        }
        // Newest first: `last` is the ring slot before the next write.
        let ring = |next: usize| {
            let last = Self::newest(next);
            (0..REC_FAILED_NUM).map(move |i| (last + REC_FAILED_NUM - i) % REC_FAILED_NUM)
        };
        out.push_str("failures:\n");
        for (i, index) in ring(self.last_failed_dev).enumerate() {
            let lead = if i == 0 {
                "  last_failed_dev:\t"
            } else {
                "\t\t\t"
            };
            let _ = writeln!(out, "{lead}{}", self.failed_devs[index]);
        }
        for (i, index) in ring(self.last_failed_errno).enumerate() {
            let lead = if i == 0 {
                "  last_failed_errno:\t"
            } else {
                "\t\t\t"
            };
            let _ = writeln!(out, "{lead}{}", self.errno[index]);
        }
        for (i, index) in ring(self.last_failed_step).enumerate() {
            let lead = if i == 0 {
                "  last_failed_step:\t"
            } else {
                "\t\t\t"
            };
            let raw = self.failed_steps[index];
            let name = SuspendStep::ALL
                .into_iter()
                .find(|s| *s as u8 == raw)
                .map_or("", SuspendStep::name);
            let _ = writeln!(out, "{lead}{name}");
        }
        out
    }
}

/// `pm_debugfs_init`.
pub(crate) fn register() {
    use narf_filesystem::debugfs::{DebugDir, DebugFile};
    let _ = DebugDir::root().create_file(
        "suspend_stats",
        DebugFile::show(0o444, |out| {
            out.push_str(&super::snapshot().debugfs_text());
            Ok(())
        }),
    );
}

#[path = "debugfs_tests.rs"]
mod tests;
