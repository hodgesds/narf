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
        let expected = PanicParams {
            timeout,
            on_oops,
            ..PanicParams::default()
        };
        if read != expected {
            return TestResult::Fail("a panic parameter was read differently from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_command_line);

/// What a panic prints besides its report: `panic_print=`, `panic_sys_info=`,
/// `panic_console_replay` and their sysctls.
fn smoke_panic_print_command_line() -> TestResult {
    let read = |line: &str| PanicParams::parse(line.split_ascii_whitespace());
    for (line, print, by_number) in [
        ("panic_print=0x22", Some(0x22), true),
        ("panic-print=2", Some(2), true),
        ("panic_print=-1", None, true),
        ("panic_sys_info=mem,tasks", Some(3), false),
        ("panic_print=2 panic_sys_info=tasks", Some(1), true),
        ("panic_sys_info=tasks panic_print=2", Some(2), true),
        ("panic_sys_info", None, false),
        (
            "sysctl.kernel.panic_sys_info=mem panic_print=1",
            Some(2),
            true,
        ),
        ("sysctl.kernel.panic_print=32", Some(32), true),
    ] {
        let params = read(line);
        if params.print != print || params.print_deprecated != by_number {
            return TestResult::Fail("panic_print was read differently from Linux");
        }
    }
    for (line, replay) in [
        ("", None),
        ("panic_console_replay", Some(true)),
        ("panic_console_replay=on", Some(true)),
        ("panic_console_replay=N", Some(false)),
        ("panic_console_replay panic_console_replay=?", Some(true)),
    ] {
        if read(line).console_replay != replay {
            return TestResult::Fail("panic_console_replay was read differently from Linux");
        }
    }
    if read("sysctl.kernel.kernel_sys_info=mem").sys_info != Some(2) {
        return TestResult::Fail("kernel.kernel_sys_info was not read");
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_print_command_line);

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

/// The delays that the restart hook of the test below was given, plus one.
static DELAYS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
static DELAY_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The restart step calls the hook with the seconds to wait, or not at all.
fn smoke_panic_restart_hook() -> TestResult {
    let probe: PanicRestartHook = |delay| {
        let at = DELAY_COUNT.fetch_add(1, Ordering::AcqRel);
        if let Some(slot) = DELAYS.get(at) {
            slot.store(delay + 1, Ordering::Release);
        }
    };
    let installed = PANIC_RESTART_HOOK.swap(probe as usize, Ordering::AcqRel);
    for timeout in [0, -1, 7] {
        restart_for(timeout);
    }
    PANIC_RESTART_HOOK.store(0, Ordering::Release);
    // Without a hook the step ends too.
    restart_for(-1);
    PANIC_RESTART_HOOK.store(installed, Ordering::Release);
    let calls = DELAY_COUNT.swap(0, Ordering::AcqRel);
    let delays = DELAYS.each_ref().map(|d| d.swap(0, Ordering::AcqRel));
    if calls != 2 || delays != [1, 8, 0] {
        return TestResult::Fail("the restart does not follow panic_timeout");
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_restart_hook);

/// The steps come in `vpanic`'s order. The report is out before anything that
/// can stall, and in the log before the log is saved.
fn smoke_panic_step_order() -> TestResult {
    let at = |name: &str| STEPS.iter().position(|step| step.0 == name);
    for (first, then) in [
        ("serial port", "screen"),
        ("screen", "oops dump"),
        // The oops is dumped without the panic's own lines.
        ("oops dump", "kernel log"),
        ("kernel log", "notifiers"),
        ("notifiers", "sys_info"),
        ("sys_info", "panic dump"),
        ("panic dump", "console replay"),
        ("panic dump", "boot log"),
        ("console replay", "boot log"),
        ("boot log", "restart"),
        ("restart", "end line"),
        // The hypervisor exit is last: it must not pre-empt `panic=`.
        ("restart", "hypervisor"),
        ("end line", "hypervisor"),
    ] {
        match (at(first), at(then)) {
            (Some(first), Some(then)) if first < then => {}
            _ => return TestResult::Fail("the steps of a panic are in the wrong order"),
        }
    }
    if at("hypervisor") != Some(STEPS.len() - 1) {
        return TestResult::Fail("the hypervisor exit is not the last step");
    }
    if !hypervisor_exit_allowed(0) || hypervisor_exit_allowed(-1) || hypervisor_exit_allowed(7) {
        return TestResult::Fail("the hypervisor exit is not gated on panic=");
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_step_order);

static NEXT_TEST_STEP: AtomicUsize = AtomicUsize::new(0);
/// The steps taken, one decimal digit each.
static TAKEN: AtomicU32 = AtomicU32::new(0);

fn take(step: u32) {
    let _ = TAKEN.fetch_update(Ordering::AcqRel, Ordering::Acquire, |t| Some(t * 10 + step));
}

static TEST_STEPS: [(&str, fn()); 4] = [
    ("one", || take(1)),
    ("fails", || {
        take(2);
        // What a fault or a panic in this step does: it comes back in, and the
        // rest runs on top of the failed step.
        take_steps(&TEST_STEPS, &NEXT_TEST_STEP);
        take(5);
    }),
    ("three", || take(3)),
    ("four", || take(4)),
];

/// A step that fails is not taken again and makes way for the ones after it,
/// and each step is taken once.
fn smoke_panic_failed_step_makes_way() -> TestResult {
    take_steps(&TEST_STEPS, &NEXT_TEST_STEP);
    let taken = TAKEN.swap(0, Ordering::AcqRel);
    // Coming in once more finds nothing left.
    take_steps(&TEST_STEPS, &NEXT_TEST_STEP);
    let again = TAKEN.swap(0, Ordering::AcqRel);
    NEXT_TEST_STEP.store(0, Ordering::Release);
    if taken != 12345 {
        return TestResult::Fail("the steps after a failed one were not each taken once");
    }
    if again != 0 {
        return TestResult::Fail("a step was taken twice");
    }
    TestResult::Pass
}
kernel_test_in!("console/panic", smoke_panic_failed_step_makes_way);

/// Two CPUs that take a fatal exception at once both know that their trap text
/// is a report: the second does not make the first wait for a lock again.
fn smoke_panic_fatal_report_per_cpu() -> TestResult {
    narf_lib::sync::without_interrupts(|| {
        let me = narf_lib::percpu::current_cpu();
        let other = narf_lib::percpu::MAX_CPUS - 1;
        if in_fatal_report() {
            return TestResult::Fail("no fatal report is being printed");
        }
        FATAL_REPORT.set(me, Ordering::AcqRel);
        FATAL_REPORT.set(other, Ordering::AcqRel);
        let mine = in_fatal_report() && may_not_wait();
        FATAL_REPORT.clear(me, Ordering::AcqRel);
        let others = in_fatal_report();
        FATAL_REPORT.clear(other, Ordering::AcqRel);
        if !mine {
            return TestResult::Fail("another CPU's fatal report replaced this one's");
        }
        if others {
            return TestResult::Fail("another CPU's fatal report counts as this one's");
        }
        TestResult::Pass
    })
}
kernel_test_in!("console/panic", smoke_panic_fatal_report_per_cpu);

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
