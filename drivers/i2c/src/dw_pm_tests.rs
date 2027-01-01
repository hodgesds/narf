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
use core::sync::atomic::AtomicU32;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;
use narf_memory::PhysAddr;
use narf_power::iosf_mbi::Semaphore;
use narf_power::runtime_pm::ManualEnv;

const ADDR: u8 = 0x2c;
const IC_TAR: u64 = 0x04;
const IC_FS_SCL_HCNT: u64 = 0x1c;
const LPSS_RESETS: u64 = 0x204;
const LPSS_IDLE_LTR: u64 = 0x214;
const BYT_SW_LTR: u64 = 0x810;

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
        noirq: false,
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

/// A P-Unit that gives the bus away unless it is told to `refuse`.
#[derive(Default)]
struct Punit {
    refuse: AtomicBool,
    requests: AtomicU32,
    returns: AtomicU32,
}

struct PunitLink(Arc<Punit>);

impl Semaphore for PunitLink {
    fn request(&self) -> bool {
        self.0.requests.fetch_add(1, Ordering::Relaxed);
        !self.0.refuse.load(Ordering::Relaxed)
    }
    fn granted(&self) -> bool {
        true
    }
    fn give_back(&self) {
        self.0.returns.fetch_add(1, Ordering::Relaxed);
    }
}

impl Punit {
    /// The requests since the last call, or `None` if the P-Unit lacks the bus.
    fn requests(&self) -> Option<u32> {
        let requests = self.requests.swap(0, Ordering::Relaxed);
        (requests == self.returns.swap(0, Ordering::Relaxed)).then_some(requests)
    }
}

fn bay_trail(
    model: &DwModel,
    punit: Option<&Arc<Punit>>,
) -> Result<DwPm<LpssI2c<DwModel>>, &'static str> {
    let name = "smoke-dw-pm-byt".to_string();
    let controller = LpssI2c::with_regs(name, PhysAddr::new(0), 4096, None, model.clone())
        .bay_trail_for_test(punit.map(|punit| PmicBus::new(Box::new(PunitLink(punit.clone())))));
    controller
        .probe_component_type()
        .and_then(|()| controller.enable())
        .map_err(|_| "bring-up failed against the DW model")?;
    let mut pm = pm(controller);
    pm.smart_suspend = false;
    pm.noirq = true;
    Ok(pm)
}

/// `i2c-designware-baytrail.c`: each transfer gets the bus from the P-Unit and
/// gives it back, also when it fails. Without the bus there is no transfer.
fn smoke_dw_punit_shares_the_bus() -> TestResult {
    verdict((|| {
        let model = model();
        let punit = Arc::new(Punit::default());
        let pm = bay_trail(&model, Some(&punit))?;
        let bus = &*pm.controller;
        store(bus, 1).map_err(|_| "a transfer failed")?;
        if punit.requests() != Some(1) || model.target_reg(ADDR, 0x10) != 1 {
            return Err("a transfer did not get the bus once");
        }
        let absent = block_on_spin(bus.transfer(ADDR + 1, &mut [I2cOp::Write(&[0])]));
        if absent != Err(I2cError::Nack) || punit.requests() != Some(1) {
            return Err("the bus did not go back after an error");
        }
        punit.refuse.store(true, Ordering::Relaxed);
        if store(bus, 2) != Err(I2cError::Timeout) || model.target_reg(ADDR, 0x10) != 1 {
            return Err("a transfer without the bus");
        }
        punit.refuse.store(false, Ordering::Relaxed);
        if punit.requests() != Some(1) {
            return Err("the refused request was not taken back");
        }
        // shared_with_punit: the controller goes on, and is programmed again.
        pm.suspend_late().map_err(|_| "suspend_late failed")?;
        pm.suspend_noirq().map_err(|_| "suspend_noirq failed")?;
        if model.stored_reg(IC_ENABLE) & 1 == 0 || punit.requests() != Some(0) {
            return Err("the suspend touched a controller that the P-Unit shares");
        }
        pm.resume_noirq().map_err(|_| "resume_noirq failed")?;
        if punit.requests() != Some(1) {
            return Err("the resume did not ask for the bus");
        }
        store(bus, 3).map_err(|_| "a transfer after the sleep failed")
    })())
}
kernel_test_in!("drivers-i2c", smoke_dw_punit_shares_the_bus);

/// `resume_from_noirq`: a controller of Bay Trail runs until the interrupts are
/// off, and again before they are on. Its private registers come back.
fn smoke_dw_bay_trail_sleeps_in_the_noirq_phase() -> TestResult {
    verdict((|| {
        let model = model();
        let pm = bay_trail(&model, None)?;
        let bus = &*pm.controller;
        // SAFETY: a register of the model.
        unsafe { model.write32(BYT_SW_LTR, 0x1234) };
        pm.suspend_late().map_err(|_| "suspend_late failed")?;
        store(bus, 1).map_err(|_| "the firmware could not use the bus in the late phase")?;
        pm.suspend_noirq().map_err(|_| "suspend_noirq failed")?;
        if model.stored_reg(IC_ENABLE) != 0 || store(bus, 2) != Err(I2cError::Suspended) {
            return Err("the controller still ran in the sleep");
        }
        lose(&model, BYT_SW_LTR);
        lose(&model, 0x804);
        pm.resume_noirq().map_err(|_| "resume_noirq failed")?;
        store(bus, 3).map_err(|_| "a transfer before the interrupts are on failed")?;
        pm.resume_early().map_err(|_| "resume_early failed")?;
        if model.stored_reg(BYT_SW_LTR) != 0x1234 || model.stored_reg(0x804) != 0b11 {
            return Err("the private registers were lost");
        }
        // The image of a hibernation is written with the driver's own callbacks.
        pm.freeze_late().map_err(|_| "freeze_late failed")?;
        pm.freeze_noirq().map_err(|_| "freeze_noirq failed")?;
        if model.stored_reg(IC_ENABLE) != 0 {
            return Err("the controller ran while the image was made");
        }
        pm.thaw_noirq().map_err(|_| "thaw_noirq failed")?;
        pm.thaw_early().map_err(|_| "thaw_early failed")?;
        store(bus, 4).map_err(|_| "a transfer after the image failed")
    })())
}
kernel_test_in!("drivers-i2c", smoke_dw_bay_trail_sleeps_in_the_noirq_phase);

/// The model of a controller, its power management and the clock of that.
type RuntimePm = (DwModel, DwPm<AmdFchI2c<DwModel>>, TcbArc<ManualEnv>);

/// A controller with runtime power management on a clock of its own, idle now.
fn runtime_pm() -> Result<RuntimePm, &'static str> {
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
