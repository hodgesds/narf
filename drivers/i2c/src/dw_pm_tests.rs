// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DesignWare controllers in a sleep of the system, over the register model.

use super::*;
use crate::amd_fch::AmdFchI2c;
use crate::dw_model::{DwModel, VirtualTarget};
use crate::lpss::LpssI2c;
use crate::{I2cBus, I2cOp};
use alloc::string::ToString;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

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
    Ok(DwPm {
        controller: Arc::new(controller),
        acpi: None,
    })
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
    let pm = DwPm {
        controller: Arc::new(controller),
        acpi: None,
    };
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
