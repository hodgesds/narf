// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `perf_breakpoint.rs` needs to know of an arm64 CPU: it has breakpoint
//! and watchpoint registers, which are counted apart, and gets past an
//! instruction that hit one by a step (`narf_arch::aarch64::debug`).
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `arch/arm64/kernel/hw_breakpoint.c`: `hw_breakpoint_slots`,
//!   `hw_breakpoint_arch_parse`

use super::*;
use narf_arch::aarch64::debug;
use narf_linux_perf_uapi::HW_BREAKPOINT_RW;

/// `TYPE_INST` and `TYPE_DATA`.
pub(super) const KINDS: usize = 2;
/// The breakpoints that one CPU can have, of both kinds.
pub(super) const REGISTERS: usize = 2 * debug::MAX_SLOTS;

/// `find_slot_idx`.
pub(super) fn kind_of(bp_type: u32) -> usize {
    usize::from(bp_type & HW_BREAKPOINT_RW != 0)
}

/// `hw_breakpoint_slots`.
pub(super) fn slots_of(kind: usize) -> usize {
    let (breakpoints, watchpoints, _) = debug::slots();
    [breakpoints, watchpoints][kind]
}

/// How many breakpoints of `kind` each thread that is or was traced has.
pub(super) fn ptrace_breakpoints(kind: usize) -> BTreeMap<u64, usize> {
    crate::ptrace::hwdebug::breakpoints(kind == 1)
}

/// `hw_breakpoint_parse` for `attr`. A kernel address is refused, as no debug
/// exception is taken in the kernel.
pub(super) fn parse(attr: &PerfEventAttr) -> Result<PerfBreakpoint, i64> {
    let (addr, len) = (attr.bp_addr_or_config1, attr.bp_len_or_config2);
    let (addr, control, select) = crate::ptrace::hwdebug::parse_perf(attr.bp_type, addr, len)?;
    Ok(PerfBreakpoint {
        addr,
        control,
        mask: u64::from(select),
    })
}

/// The running task hit the breakpoints `numbers` of this CPU in user mode, with
/// the registers `state`. In the exception's handler with interrupts masked.
pub(in crate::perf_event) fn on_user_hits(
    numbers: u32,
    state: &narf_interrupts::InterruptedUserState,
) {
    let _ = report_user_hits(numbers, false, state);
}

/// The settings of `arch_build_bp_info` and `hw_breakpoint_arch_parse`, which
/// registers a type needs, and the address that a sample gets.
fn smoke_perf_breakpoint_registers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_linux_perf_uapi::{HW_BREAKPOINT_R, HW_BREAKPOINT_W, HW_BREAKPOINT_X};
    for (bp_type, addr, len, expected) in [
        // An instruction is four bytes, however long it is said to be.
        (HW_BREAKPOINT_X, 0x1000, 8, Ok((0x1000, 0, 0xf))),
        (HW_BREAKPOINT_W, 0x1000, 8, Ok((0x1000, 2, 0xff))),
        (HW_BREAKPOINT_R, 0x1006, 2, Ok((0x1000, 1, 0xc0))),
        (HW_BREAKPOINT_RW, 0x1003, 1, Ok((0x1000, 3, 0x08))),
        // Past the eight bytes that one register can watch.
        (HW_BREAKPOINT_W, 0x1004, 8, Err(EINVAL)),
        (HW_BREAKPOINT_W, 0x1000, 9, Err(EINVAL)),
        (HW_BREAKPOINT_W | HW_BREAKPOINT_X, 0x1000, 4, Err(EINVAL)),
        (HW_BREAKPOINT_W, 0xffff_0000_0000_0000, 8, Err(EINVAL)),
    ] {
        let attr = PerfEventAttr {
            bp_type,
            bp_addr_or_config1: addr,
            bp_len_or_config2: len,
            ..PerfEventAttr::default()
        };
        let parsed = parse(&attr);
        if parsed.map(|bp| (bp.addr, bp.control, bp.mask)) != expected {
            return TestResult::Fail("a breakpoint has the wrong register settings");
        }
        if parsed.is_ok_and(|bp| bp.first_byte() != addr) {
            return TestResult::Fail("a sample would not have the breakpoint's address");
        }
    }
    if [HW_BREAKPOINT_X, HW_BREAKPOINT_R, HW_BREAKPOINT_W].map(kind_of) != [0, 1, 1] {
        return TestResult::Fail("a breakpoint is counted among the watchpoints, or otherwise");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_breakpoint",
    smoke_perf_breakpoint_registers
);
