// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The parts of the panic path that can be tested without dying.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `panic=`, `oops=panic` and their sysctls, read as Linux reads them.
fn smoke_panic_command_line() -> TestResult {
    for (line, timeout, on_oops) in [
        ("", None, None),
        ("quiet root=/dev/sda2", None, None),
        ("panic=10", Some(10), None),
        ("panic=-1 oops=panic", Some(-1), Some(1)),
        ("panic=0x1e", Some(30), None),
        ("panic=010", Some(8), None),
        ("panic=5 panic=7", Some(7), None),
        // No int: Linux ignores the parameter.
        ("panic=5 panic=soon", Some(5), None),
        (
            "panic= panic=--1 panic=4294967296 panic=08 panic",
            None,
            None,
        ),
        ("oops=ignore panicky=3 mypanic=4", None, None),
        ("sysctl.kernel.panic=20 panic=5", Some(20), None),
        ("sysctl/kernel/panic=20", Some(20), None),
        ("sysctl.kernel/panic_on_oops=0 oops=panic", None, Some(0)),
        ("panic=5 -- panic=9", Some(5), None),
    ] {
        let read = PanicParams::parse(line.split_ascii_whitespace());
        if read != (PanicParams { timeout, on_oops }) {
            return TestResult::Fail("a panic parameter was read differently from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_command_line);

/// `panic_timeout`: 0 stays, negative restarts at once, positive waits.
fn smoke_panic_restart_decision() -> TestResult {
    for (timeout, expected) in [
        (0, PanicRestart::Never),
        (-1, PanicRestart::Now),
        (i32::MIN, PanicRestart::Now),
        (1, PanicRestart::After(1)),
        (i32::MAX, PanicRestart::After(i32::MAX as u32)),
    ] {
        if panic_restart(timeout) != expected {
            return TestResult::Fail("panic_timeout decided differently from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_restart_decision);

/// The report buffer keeps the message for the last line, cuts what does not
/// fit at a character, and takes nothing after the cut.
fn smoke_panic_report_buffer() -> TestResult {
    let mut w = ReportWriter;
    let whole = write_message(&mut w, format_args!("probe {}", 7)).is_ok()
        && report() == "Kernel panic - not syncing: probe 7\n"
        && panic_message() == "probe 7";
    // Two-byte characters from an odd offset end one byte short of the end.
    if (REPORT_BYTES - w.len()) % 2 == 0 {
        let _ = fmt::Write::write_str(&mut w, ".");
    }
    while fmt::Write::write_str(&mut w, "é").is_ok() {}
    let full = w.len();
    let cut = full == REPORT_BYTES - 1 && report().ends_with('é') && panic_message() == "probe 7";
    // SAFETY: the test runs alone and no reference into the cell is alive.
    unsafe {
        let r = &mut *REPORT.0.get();
        r.len = 0;
        r.message = (0, 0);
    }
    if !whole {
        return TestResult::Fail("the panic message was not kept apart");
    }
    if !cut {
        return TestResult::Fail("a full report was not cut at a character");
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_report_buffer);
