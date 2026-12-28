// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DesignWare controllers at run time and in a sleep of the system, over the
//! register model. None has an ACPI device.

use super::*;
use crate::amd_fch::AmdFchI2c;
use crate::dw_model::{DwModel, VirtualTarget};
use crate::lpss::LpssI2c;
use crate::{I2cBus, I2cOp};
use alloc::string::ToString;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;
use narf_power::runtime_pm::ManualEnv;

const ADDR: u8 = 0x2c;
const IC_TAR: u64 = 0x04;
const IC_FS_SCL_HCNT: u64 = 0x1c;
const LPSS_RESETS: u64 = 0x204;
const LPSS_IDLE_LTR: u64 = 0x214;

/// Write `value` to register 0x10 of the target.
fn store(bus: &dyn I2cBus, value: u8) -> Result<(), I2cError> {
    narf_scheduler::block_on_spin(bus.transfer(ADDR, &mut [I2cOp::Write(&[0x10, value])]))
}

fn model() -> DwModel {
    let model = DwModel::new();
    model.attach(VirtualTarget::new(ADDR, 1));
    model
}

/// What a controller without power forgets.
fn lose(model: &DwModel, off: u64) {
    // SAFETY: a register of the model.
    unsafe { model.write32(off, 0) };
}

fn fch_pm(model: &DwModel) -> Result<DwPm<AmdFchI2c<DwModel>>, I2cError> {
    let name = "smoke-dw-pm-fch".to_string();
    let controller = AmdFchI2c::with_regs(name, PhysAddr::new(0), 1024, None, model.clone());
    controller.enable()?;
    Ok(pm(controller))
}

fn pm<C: DwSleep>(controller: C) -> DwPm<C> {
    DwPm {
        controller: Arc::new(controller),
        power: Power::default(),
        smart_suspend: true,
        direct_complete: false,
    }
}

/// `i2c_dw_suspend` and `i2c_dw_resume`: the controller is off in the sleep and
/// takes no transfer. Afterwards it works again, though it has lost its
/// registers.
fn smoke_dw_sleep_stops_and_restores_the_controller() -> TestResult {
    let model = model();
    let Ok(pm) = fch_pm(&model) else {
        return TestResult::Fail("enable failed against the DW model");
    };
    let bus = &*pm.controller;
    if store(bus, 1).is_err() {
        return TestResult::Fail("a transfer before the sleep failed");
    }
    let timing = model.stored_reg(IC_FS_SCL_HCNT);
    if pm.suspend_late().is_err() {
        return TestResult::Fail("an idle controller did not suspend");
    }
    let off = model.stored_reg(IC_ENABLE) == 0;
    let refused = store(bus, 2) == Err(I2cError::Suspended);
    lose(&model, IC_FS_SCL_HCNT);
    lose(&model, IC_TAR);
    if pm.resume_early().is_err() {
        return TestResult::Fail("the resume failed");
    }
    let again = store(bus, 3);
    if !off || !refused {
        return TestResult::Fail("the controller still ran in the sleep");
    }
    if timing == 0 || model.stored_reg(IC_FS_SCL_HCNT) != timing {
        return TestResult::Fail("the resume did not program the bus speed");
    }
    if again.is_err() || model.target_reg(ADDR, 0x10) != 3 {
        return TestResult::Fail("a transfer after the sleep did not reach the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers-i2c",
    smoke_dw_sleep_stops_and_restores_the_controller
);

/// A transfer that keeps the bus fails the suspend after a limited wait, and the
/// controller goes on.
fn smoke_dw_sleep_waits_for_a_transfer_with_a_limit() -> TestResult {
    let model = model();
    let Ok(pm) = fch_pm(&model) else {
        return TestResult::Fail("enable failed against the DW model");
    };
    let Some(transfer) = pm.controller.bus().try_lock() else {
        return TestResult::Fail("a new bus is held");
    };
    let result = pm.suspend_late();
    drop(transfer);
    if result != Err(DevicePmError::Busy) {
        return TestResult::Fail("the controller was stopped under a transfer");
    }
    if store(&*pm.controller, 1).is_err() {
        return TestResult::Fail("the failed suspend left the bus unusable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers-i2c",
    smoke_dw_sleep_waits_for_a_transfer_with_a_limit
);

/// `intel_lpss_suspend` and `intel_lpss_resume`: the controller is in reset in
/// the sleep, and its private registers come back.
fn smoke_lpss_sleep_keeps_the_private_registers() -> TestResult {
    let model = model();
    let name = "smoke-dw-pm-lpss".to_string();
    let controller = LpssI2c::with_regs(name, PhysAddr::new(0), 1024, None, model.clone());
    if controller.probe_component_type().is_err() || controller.enable().is_err() {
        return TestResult::Fail("bring-up failed against the DW model");
    }
    // SAFETY: a register of the model.
    unsafe { model.write32(LPSS_IDLE_LTR, 0x1234) };
    let pm = pm(controller);
    if pm.suspend_late().is_err() {
        return TestResult::Fail("an idle controller did not suspend");
    }
    let in_reset = model.stored_reg(LPSS_RESETS) == 0;
    lose(&model, LPSS_IDLE_LTR);
    if pm.resume_early().is_err() {
        return TestResult::Fail("the resume failed");
    }
    if !in_reset {
        return TestResult::Fail("the controller was not put into reset");
    }
    if model.stored_reg(LPSS_RESETS) != 7 || model.stored_reg(LPSS_IDLE_LTR) != 0x1234 {
        return TestResult::Fail("the private registers were lost");
    }
    if store(&*pm.controller, 5).is_err() {
        return TestResult::Fail("a transfer after the sleep failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_lpss_sleep_keeps_the_private_registers);

/// A controller with runtime power management on a clock of its own, idle now.
fn runtime_pm() -> Result<(DwModel, DwPm<AmdFchI2c<DwModel>>, Arc<ManualEnv>), &'static str> {
    let model = model();
    let pm = fch_pm(&model).map_err(|_| "enable failed against the DW model")?;
    let env = ManualEnv::new();
    let rpm = enable_runtime("smoke-dw-pm", &pm.controller, &pm.power, env.clone());
    rpm.mark_last_busy();
    let _ = rpm.put();
    block_on_spin(env.run_pending());
    Ok((model, pm, env))
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// `i2c_dw_runtime_suspend` and `i2c_dw_runtime_resume`: the controller stops one
/// second after the last transfer, and the next one starts it again.
fn smoke_dw_runtime_suspends_after_a_second() -> TestResult {
    verdict((|| {
        let (model, pm, env) = runtime_pm()?;
        let bus = &*pm.controller;
        let running = || model.stored_reg(IC_ENABLE) & 1 != 0;
        let later = |ms| {
            env.advance_ms(ms);
            block_on_spin(env.run_pending());
        };
        later(600);
        store(bus, 1).map_err(|_| "a transfer failed")?;
        later(600);
        if !running() {
            return Err("the controller stopped before its time");
        }
        later(400);
        if running() {
            return Err("an idle controller goes on");
        }
        lose(&model, IC_FS_SCL_HCNT);
        lose(&model, IC_TAR);
        store(bus, 2).map_err(|_| "a transfer did not start the controller")?;
        if !running() || model.target_reg(ADDR, 0x10) != 2 {
            return Err("a transfer to a stopped controller was lost");
        }
        if model.stored_reg(IC_FS_SCL_HCNT) == 0 {
            return Err("the bus speed was not programmed again");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-i2c", smoke_dw_runtime_suspends_after_a_second);

/// A runtime-suspended controller without anything to say to its ACPI device runs
/// for the sleep, stops with the others, and works afterwards. No runtime suspend
/// comes in between.
fn smoke_dw_runtime_and_sleep_go_together() -> TestResult {
    verdict((|| {
        let (model, pm, env) = runtime_pm()?;
        let bus = &*pm.controller;
        let rpm = pm.runtime().ok_or("no runtime PM")?.clone();
        env.advance_ms(1000);
        block_on_spin(env.run_pending());
        if !pm.runtime_suspended() {
            return Err("an idle controller did not stop");
        }
        block_on_spin(pm.prepare_suspend()).map_err(|_| "the first phase failed")?;
        let direct = pm.prepare().map_err(|_| "prepare failed")?;
        pm.suspend().map_err(|_| "suspend failed")?;
        if direct || rpm.status() != RpmStatus::Active {
            return Err("the controller has to run for the devices behind it");
        }
        env.advance_ms(5000);
        block_on_spin(env.run_pending());
        store(bus, 1).map_err(|_| "a device could not use the bus in its suspend")?;
        pm.suspend_late().map_err(|_| "suspend_late failed")?;
        if model.stored_reg(IC_ENABLE) != 0 || store(bus, 2) != Err(I2cError::Suspended) {
            return Err("the controller still ran in the sleep");
        }
        pm.resume_early().map_err(|_| "resume_early failed")?;
        store(bus, 3).map_err(|_| "a transfer after the sleep failed")?;
        pm.complete();
        block_on_spin(pm.resume_from_suspend()).map_err(|_| "the last phase failed")?;
        if rpm.state().usage_count != 0 || rpm.state().disable_depth != 0 {
            return Err("the sleep left runtime PM blocked");
        }
        env.advance_ms(1000);
        block_on_spin(env.run_pending());
        if !pm.runtime_suspended() {
            return Err("no runtime suspend after the sleep");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-i2c", smoke_dw_runtime_and_sleep_go_together);

/// `dev_pm_skip_suspend`: a controller that stays runtime-suspended is not touched
/// in the late phase, takes no transfer, and runs again after the sleep.
fn smoke_dw_runtime_suspended_controller_stays_so() -> TestResult {
    verdict((|| {
        let (model, pm, env) = runtime_pm()?;
        let bus = &*pm.controller;
        env.advance_ms(1000);
        block_on_spin(env.run_pending());
        lose(&model, IC_FS_SCL_HCNT);
        let touched = || model.stored_reg(IC_FS_SCL_HCNT) != 0;
        pm.suspend_late().map_err(|_| "suspend_late failed")?;
        if store(bus, 1).is_ok() || touched() {
            return Err("a transfer started the controller in the sleep");
        }
        pm.resume_early().map_err(|_| "resume_early failed")?;
        if !touched() || pm.runtime_suspended() {
            return Err("the controller does not run after the sleep");
        }
        store(bus, 2).map_err(|_| "a transfer after the sleep failed")
    })())
}
kernel_test_in!(
    "drivers-i2c",
    smoke_dw_runtime_suspended_controller_stays_so
);
