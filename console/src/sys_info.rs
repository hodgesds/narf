// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: lib/sys_info.c, include/linux/sys_info.h

//! `sys_info`: what a panic prints about the system besides its own report.
//!
//! The mask is Linux's, and so are the names. NARF can print the free memory
//! and the log once more. The other bits are kept and shown, and the panic says
//! which of them it has no report for: listing tasks, timers or locks takes
//! locks that a stopped CPU may hold.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::PriorityWriter;

/// `SYS_INFO_MEM`
const MEM: u64 = 1 << 1;
/// `SYS_INFO_PANIC_CONSOLE_REPLAY`: for a panic only, and without a name.
pub(crate) const CONSOLE_REPLAY: u64 = 1 << 5;

/// `si_names`, by bit.
const NAMES: [&str; 8] = [
    "tasks",
    "mem",
    "timers",
    "locks",
    "ftrace",
    "",
    "all_bt",
    "blocked_tasks",
];

/// `kernel_si_mask` (`kernel.kernel_sys_info`): printed when a caller asks for
/// nothing in particular.
static DEFAULT_MASK: AtomicU64 = AtomicU64::new(0);

pub fn default_sys_info() -> u64 {
    DEFAULT_MASK.load(Ordering::Relaxed)
}

pub fn set_default_sys_info(mask: u64) {
    DEFAULT_MASK.store(mask, Ordering::Relaxed);
}

/// `sys_info_parse_param`: the mask of a comma-separated list of names. An
/// unknown name is passed over, an empty one ends the list.
pub fn parse_sys_info(names: &str) -> u64 {
    names
        .split(',')
        .take_while(|name| !name.is_empty())
        .filter_map(|name| NAMES.iter().position(|known| *known == name))
        .fold(0, |mask, bit| mask | 1 << bit)
}

/// The names in a mask, as `sysctl_sys_info_handler` shows them.
#[derive(Copy, Clone, Debug)]
pub struct SysInfoNames(pub u64);

impl fmt::Display for SysInfoNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (bit, name) in NAMES.iter().enumerate() {
            if self.0 & 1 << bit != 0 && !name.is_empty() {
                write!(f, "{separator}{name}")?;
                separator = ",";
            }
        }
        Ok(())
    }
}

/// `sys_info(mask)`. Takes no lock it would have to wait for, and does not
/// allocate.
pub(crate) fn sys_info(mask: u64) {
    let mask = if mask == 0 { default_sys_info() } else { mask };
    let mut out = PriorityWriter::<4>;
    if mask & MEM != 0 {
        let _ = narf_memory::frame::write_free_state(&mut out);
        let _ = out.write_str("\n");
    }
    let missing = SysInfoNames(mask & !MEM);
    if missing.0 & !CONSOLE_REPLAY & 0xff != 0 {
        let _ = writeln!(out, "sys_info: no report for {missing}");
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The names and bits of `panic_sys_info=`.
    fn smoke_sys_info_names() -> TestResult {
        for (names, mask, shown) in [
            ("", 0, ""),
            ("mem", 0x2, "mem"),
            ("blocked_tasks,tasks", 0x81, "tasks,blocked_tasks"),
            ("timers,nonsense,all_bt", 0x44, "timers,all_bt"),
            // `strsep` stops at an empty name.
            ("mem,,tasks", 0x2, "mem"),
            ("locks,ftrace", 0x18, "locks,ftrace"),
        ] {
            if parse_sys_info(names) != mask {
                return TestResult::Fail("a list of names was read differently from Linux");
            }
            if alloc::format!("{}", SysInfoNames(mask)) != shown {
                return TestResult::Fail("a mask was shown differently from Linux");
            }
        }
        // The replay has no name.
        if !alloc::format!("{}", SysInfoNames(CONSOLE_REPLAY)).is_empty() {
            return TestResult::Fail("the console replay was shown as a name");
        }
        TestResult::Pass
    }
    kernel_test_in!("console/sys_info", smoke_sys_info_names);
}
