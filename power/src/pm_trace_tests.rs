// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The trace's encoding against Linux's, and what a suspend leaves behind. The
//! machine's clock is not touched: the writer is the test's.

use super::*;
use crate::device_pm::{self, DevicePmError, DevicePmOps};
use narf_lib::tcb_arena::TcbArc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const fn time(year: u16, month: u8, day: u8, hour: u8, minute: u8) -> MagicTime {
    MagicTime {
        year,
        month,
        day,
        hour,
        minute,
    }
}

/// `set_magic_time`, `read_magic_time` and `hash_string`: the values are those
/// of Linux's functions.
fn smoke_pm_trace_encodes_as_linux_does() -> TestResult {
    let cases = [
        ((0, 0, 0), time(1900, 1, 1, 0, 0)),
        ((3, 500, 700), time(1903, 1, 17, 20, 39)),
        ((15, 996, 1008), time(1967, 12, 1, 23, 57)),
    ];
    for ((user, step, device), at) in cases {
        if MagicTime::encode(user, step, device) != at {
            return TestResult::Fail("the date for a trace is not Linux's");
        }
        // The RTC gives a year up to 69 back as 20xx, and the hang may have
        // been up to three minutes ago.
        let read = MagicTime {
            year: at.year + 100,
            minute: at.minute + 2,
            ..at
        };
        if split(read.decode()) != (user, step, device) {
            return TestResult::Fail("the trace did not come back from the clock");
        }
    }
    if device_hash("i8042") != 505 || device_hash("0000:00:01.0") != 508 {
        return TestResult::Fail("a device's hash is not Linux's");
    }
    if hash_string(807, "drivers/base/power/main.c", FILEHASH) != 20 {
        return TestResult::Fail("a line's hash is not Linux's");
    }
    let unique = |step: &Step| STEPS.iter().filter(|s| s.hash() == step.hash()).count() == 1;
    if !STEPS.iter().all(unique) {
        return TestResult::Fail("two steps leave the same trace");
    }
    TestResult::Pass
}
kernel_test_in!("power/pm_trace", smoke_pm_trace_encodes_as_linux_does);

static WRITTEN: IrqSafeSpinLock<Vec<MagicTime>> = IrqSafeSpinLock::new(Vec::new());

struct Device;
impl DevicePmOps for Device {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Err(DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// Each callback leaves its trace before and after, the latter with the error,
/// and the clock is no clock until the suspend is over. Off, nothing is
/// written.
fn smoke_pm_trace_marks_device_callbacks() -> TestResult {
    const NAME: &str = "narf-trace.0";
    if enabled() || !rtc_valid() {
        return TestResult::Skip("a trace is being taken");
    }
    let _registry = device_pm::__test_isolate_registry();
    device_pm::register_device_pm_ops(NAME, TcbArc::new(Device));
    WRITTEN.lock().clear();
    let writer = WRITER.lock().replace(|at| WRITTEN.lock().push(*at));
    let _ = device_pm::suspend_all_devices();
    let off = WRITTEN.lock().is_empty() && rtc_valid();
    // Without `set_enabled`'s warning on the console.
    ENABLED.store(true, Ordering::Release);
    let _ = device_pm::suspend_all_devices();
    let during = rtc_valid();
    ENABLED.store(false, Ordering::Release);
    post_suspend();
    let after = rtc_valid();
    *WRITER.lock() = writer;
    let written = core::mem::take(&mut *WRITTEN.lock());
    let step = |done| Step::find("suspend", done).map_or(0, Step::hash);
    // `(unsigned)-EIO % USERHASH`.
    let expected = [
        MagicTime::encode(0, step(false), device_hash(NAME)),
        MagicTime::encode(11, step(true), device_hash(NAME)),
    ];
    if !off {
        return TestResult::Fail("a trace was written with pm_trace off");
    }
    if written != expected {
        return TestResult::Fail("a callback did not leave its two traces");
    }
    if during || !after {
        return TestResult::Fail("the clock counts as one while it holds a trace");
    }
    TestResult::Pass
}
kernel_test_in!("power/pm_trace", smoke_pm_trace_marks_device_callbacks);
