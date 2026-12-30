// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The suspend-to-idle loop against modelled platform operations: the order of
//! `suspend_enter`, and an interrupt that is no reason to wake up. The bounded
//! entry never halts and never reaches the machine's own operations.

use super::*;
use crate::device_pm::{self, DevicePmError, DevicePmOps};
use crate::pm_debug::{self, PmTestLevel};
use alloc::vec::Vec;
use core::sync::atomic::Ordering::SeqCst;
use narf_bus::wakeup_count::{pm_system_wakeup, pm_wakeup_clear};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

/// What ran, in order.
static LOG: IrqSafeSpinLock<Vec<&'static str>> = IrqSafeSpinLock::new(Vec::new());
/// Wakeups the modelled platform still turns down.
static REFUSALS: AtomicU32 = AtomicU32::new(0);
static STEPS: AtomicU32 = AtomicU32::new(0);

fn log(what: &'static str) {
    LOG.lock().push(what);
}

struct Device;
impl DevicePmOps for Device {
    fn suspend(&self) -> Result<(), DevicePmError> {
        if !suspend::pm_suspend_no_platform() {
            log("via firmware");
        }
        log("suspend");
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        log("late");
        Ok(())
    }
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        log("noirq");
        Ok(())
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        log("resume_noirq");
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        log("early");
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        log("resume");
        Ok(())
    }
}

const PLATFORM: S2idleOps = S2idleOps {
    prepare: || log("prepare"),
    wake: || {
        if !narf_bus::wakeup_count::pm_wakeup_pending() {
            return false;
        }
        if REFUSALS.load(SeqCst) == 0 {
            log("wake");
            return true;
        }
        REFUSALS.fetch_sub(1, SeqCst);
        log("back to sleep");
        pm_wakeup_clear();
        false
    },
    restore: || log("restore"),
};

/// An interrupt on every step.
fn interrupt() {
    STEPS.fetch_add(1, SeqCst);
    pm_system_wakeup();
}

/// One bounded suspend-to-idle of [`Device`] on [`PLATFORM`]: its result, how
/// it ended and what ran.
fn run(level: PmTestLevel) -> (Result<(), SuspendError>, ParkExit, Vec<&'static str>) {
    let _registry = device_pm::__test_isolate_registry();
    suspend::__test_reset();
    __test_reset();
    __test_arm_s2idle();
    pm_debug::__reset_for_test();
    pm_debug::__test_set_delay_ms(0);
    pm_debug::set_test_level(level);
    __test_set_ops(Some(PLATFORM));
    __test_set_park_step_hook(Some(interrupt));
    device_pm::register_device_pm_ops("s2idle-order", TcbArc::new(Device));
    LOG.lock().clear();
    STEPS.store(0, SeqCst);
    pm_wakeup_clear();
    let cap: Cap<Power, narf_capabilities::Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let (result, exit) = __test_suspend_to_idle_bounded(&cap, 8);
    pm_wakeup_clear();
    pm_debug::__reset_for_test();
    __test_reset();
    (result, exit, core::mem::take(&mut *LOG.lock()))
}

/// The platform's operations sit where `suspend_enter` has them, and a wakeup
/// that the platform turns down puts the CPU back to sleep.
fn smoke_s2idle_loop_asks_the_platform() -> TestResult {
    REFUSALS.store(2, SeqCst);
    let (result, exit, log) = run(PmTestLevel::None);
    if result.is_err() || exit != ParkExit::WakeEvent {
        return TestResult::Fail("the third wakeup did not end the sleep");
    }
    if STEPS.load(SeqCst) != 3 {
        return TestResult::Fail("a wakeup the platform turned down ended the sleep");
    }
    let order = [
        "suspend",
        "late",
        "prepare",
        "noirq",
        "back to sleep",
        "back to sleep",
        "wake",
        "resume_noirq",
        "restore",
        "early",
        "resume",
    ];
    if log != order {
        return TestResult::Fail("the platform's steps are not where suspend_enter has them");
    }
    if suspend::pm_suspend_no_platform() {
        return TestResult::Fail("the suspend left its target state behind");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_s2idle_loop_asks_the_platform);

/// `pm_test`: `devices` ends before the late phase and stays off the platform,
/// `platform` prepares and restores it, and neither reaches the loop.
fn smoke_s2idle_pm_test_levels() -> TestResult {
    REFUSALS.store(0, SeqCst);
    let (devices, devices_exit, devices_log) = run(PmTestLevel::Devices);
    let steps = STEPS.load(SeqCst);
    let (platform, platform_exit, platform_log) = run(PmTestLevel::Platform);
    if devices.is_err() || platform.is_err() || steps + STEPS.load(SeqCst) != 0 {
        return TestResult::Fail("a pm_test run failed or reached the loop");
    }
    if (devices_exit, platform_exit) != (ParkExit::NotParked, ParkExit::NotParked) {
        return TestResult::Fail("a pm_test run parked");
    }
    if devices_log != ["suspend", "resume"] {
        return TestResult::Fail("pm_test devices went past the devices' suspend");
    }
    let platform_order = [
        "suspend",
        "late",
        "prepare",
        "noirq",
        "resume_noirq",
        "restore",
        "early",
        "resume",
    ];
    if platform_log != platform_order {
        return TestResult::Fail("pm_test platform must prepare and restore the platform");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_s2idle_pm_test_levels);

/// A dispatch vector no owner uses during kernel tests.
const VECTOR: u8 = 0xe5;
static SERVED: AtomicU32 = AtomicU32::new(0);
/// Interrupts served at once, in the noirq resume and in the early resume.
static AT_NOIRQ: AtomicU32 = AtomicU32::new(0);
static AT_EARLY: AtomicU32 = AtomicU32::new(0);

/// A device whose interrupt comes in each phase of its resume.
struct InterruptedDevice;
impl InterruptedDevice {
    fn interrupt() -> u32 {
        let before = SERVED.load(SeqCst);
        narf_interrupts::on_irq(VECTOR);
        SERVED.load(SeqCst) - before
    }
}
impl DevicePmOps for InterruptedDevice {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        AT_NOIRQ.store(Self::interrupt(), SeqCst);
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        AT_EARLY.store(Self::interrupt(), SeqCst);
        Ok(())
    }
}

/// Suspend [`InterruptedDevice`] by `sleep`: the interrupts it was served in
/// its noirq resume and in its early resume, or `None` if the sleep did not run.
fn interrupted(
    sleep: impl FnOnce(&Cap<Power, narf_capabilities::Invoke>) -> bool,
) -> Option<(u32, u32)> {
    let _registry = device_pm::__test_isolate_registry();
    suspend::__test_reset();
    __test_reset();
    __test_arm_s2idle();
    pm_debug::__reset_for_test();
    device_pm::register_device_pm_ops("s2idle-irq", TcbArc::new(InterruptedDevice));
    narf_interrupts::install_handler_named(VECTOR, "s2idle-test", 0, |_| {
        SERVED.fetch_add(1, SeqCst);
        narf_interrupts::IrqStatus::Handled
    });
    // The vector is no line of any controller.
    narf_interrupts::dispatch::set_hw_mask(
        VECTOR,
        narf_interrupts::dispatch::HwMask {
            kind: "s2idle-test",
            mask: |_, _| {},
            cookie: 0,
        },
    );
    AT_NOIRQ.store(u32::MAX, SeqCst);
    AT_EARLY.store(u32::MAX, SeqCst);
    pm_wakeup_clear();
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let ran = sleep(&cap);
    narf_interrupts::remove_handler(VECTOR, "s2idle-test", 0);
    narf_interrupts::dispatch::clear_hw_mask(VECTOR);
    pm_debug::__reset_for_test();
    __test_reset();
    ran.then(|| (AT_NOIRQ.load(SeqCst), AT_EARLY.load(SeqCst)))
}

/// `dpm_resume_noirq` ends with `resume_device_irqs`: an interrupt that came
/// before is held back, and a driver's early resume has its interrupts again.
fn smoke_s2idle_resume_has_its_interrupts() -> TestResult {
    let served = interrupted(|cap| {
        let (result, exit) = __test_suspend_to_idle_bounded(cap, 1);
        result.is_ok() && exit == ParkExit::BoundExhausted
    });
    match served {
        None => TestResult::Fail("the sleep did not run"),
        Some((0, 1)) => TestResult::Pass,
        Some((0, _)) => TestResult::Fail("the early resume did not have its interrupt"),
        Some(_) => TestResult::Fail("a handler ran before its device's noirq resume was done"),
    }
}
kernel_test_in!("power/s2idle", smoke_s2idle_resume_has_its_interrupts);

/// S3 holds the device interrupts back at the same place, but for the ACPI one,
/// whose events must still end the suspend. No line stays masked afterwards.
fn smoke_s3_resume_has_its_interrupts() -> TestResult {
    let s3 = |cap: &Cap<Power, narf_capabilities::Invoke>| {
        pm_debug::__test_set_delay_ms(0);
        pm_debug::set_test_level(PmTestLevel::Platform);
        suspend::claim_suspend_transition()
            .and_then(|()| suspend::suspend_devices_and_enter_claimed(cap))
            .is_ok()
    };
    let served = interrupted(s3);
    let masked = narf_interrupts::is_masked(VECTOR);
    #[cfg(target_arch = "x86_64")]
    let served_sci = {
        // The one its handler is installed on, whatever the FADT names.
        let sci = narf_acpi::sci_vector();
        narf_acpi::record_sci_vector(VECTOR);
        let served = interrupted(s3);
        narf_acpi::record_sci_vector(sci.unwrap_or(0));
        served
    };
    match served {
        None => return TestResult::Fail("the suspend did not run"),
        Some((0, 1)) => {}
        Some((0, _)) => return TestResult::Fail("the early resume did not have its interrupt"),
        Some(_) => {
            return TestResult::Fail("a handler ran before its device's noirq resume was done")
        }
    }
    if masked {
        return TestResult::Fail("a line stayed masked after the resume");
    }
    #[cfg(target_arch = "x86_64")]
    if served_sci != Some((1, 1)) {
        return TestResult::Fail("the ACPI interrupt was held back");
    }
    TestResult::Pass
}
kernel_test_in!("power/suspend", smoke_s3_resume_has_its_interrupts);
