// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The general ACPI PM domain (`power/acpi`) against a firmware model.

use super::*;
use crate::acpi_device_pm::tests::{exec, int, path, pkg, Call, Model, Obj, Target};
use crate::acpi_device_pm::{acpi_pm_start, ACPI_STATE_S3};
use narf_aml::Value;
use narf_kernel_test::{kernel_test_in, TestResult};

const DEV: &str = "\\_SB.I2CA";
const PS0: &str = "\\_SB.I2CA._PS0";
const PS3: &str = "\\_SB.I2CA._PS3";
const PRW: &str = "\\_SB.I2CA._PRW";
const GPE: u32 = 5;

fn companion(more: &[(&str, Obj)]) -> (Arc<Model>, AcpiCompanion) {
    let mut objects = alloc::vec![(DEV, Obj::Device), (PS0, Obj::Method), (PS3, Obj::Method)];
    objects.extend_from_slice(more);
    let model = Model::new(&objects, &[]);
    let pm = Arc::new(AcpiPm::new(model.clone()));
    (model, AcpiCompanion::with_pm(pm, DEV))
}

/// `acpi_dev_suspend` and `acpi_dev_resume`: `_PS3` and `_PS0`, and with `wakeup`
/// the GPE of the device around them.
fn smoke_power_acpi_dev_suspend_and_resume() -> TestResult {
    let (model, plain) = companion(&[]);
    if plain.suspend(true, Wake::default()) != Ok(()) || model.taken() != [exec(PS3, &[])] {
        return TestResult::Fail("a device without _PRW");
    }
    if plain.resume() != Ok(()) || model.taken() != [exec(PS0, &[])] {
        return TestResult::Fail("_PS0 on the way back");
    }
    let prw = pkg(&[Value::Integer(u64::from(GPE)), Value::Integer(4)]);
    let (model, waking) = companion(&[(PRW, prw)]);
    let _ = waking.device();
    let _ = model.taken();
    if waking.suspend(true, Wake::default()) != Ok(())
        || model.taken() != [Call::GpeOn(GPE), exec(PS3, &[])]
    {
        return TestResult::Fail("the wake GPE of a runtime suspend");
    }
    if waking.resume() != Ok(()) || model.taken() != [exec(PS0, &[]), Call::GpeOff(GPE)] {
        return TestResult::Fail("the wake GPE stayed on");
    }
    if waking.suspend(false, Wake::default()) != Ok(()) || model.taken() != [exec(PS3, &[])] {
        return TestResult::Fail("a device that may not wake got its GPE");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_dev_suspend_and_resume);

/// `acpi_dev_needs_resume`: a device that is off stays so for suspend-to-idle, but
/// not with its GPE armed. For S3 it has to be in the state that S3 asks for.
fn smoke_power_acpi_dev_needs_resume() -> TestResult {
    let _target = Target;
    let prw = pkg(&[Value::Integer(u64::from(GPE)), Value::Integer(4)]);
    let (_, armed) = companion(&[(PRW, prw)]);
    let _ = armed.suspend(true, Wake::default());
    if !armed.needs_resume(Wake::default()) {
        return TestResult::Fail("an armed GPE has to go off before the sleep");
    }
    // Without power resources a device stays in D3hot. With them it reaches D3cold.
    let (_, hot) = companion(&[]);
    let resource = || pkg(&[path("\\_SB.PR01")]);
    let model = Model::new(
        &[
            (DEV, Obj::Device),
            (PS0, Obj::Method),
            (PS3, Obj::Method),
            ("\\_SB.I2CA._PR0", resource()),
            ("\\_SB.I2CA._PR3", resource()),
            ("\\_SB.PR01._STA", int(1)),
            ("\\_SB.PR01._ON", Obj::Method),
            ("\\_SB.PR01._OFF", Obj::Method),
        ],
        &[("\\_SB.PR01", 0, 0)],
    );
    let cold = AcpiCompanion::with_pm(Arc::new(AcpiPm::new(model)), DEV);
    for device in [&hot, &cold] {
        if device.suspend(true, Wake::default()) != Ok(()) || device.needs_resume(Wake::default()) {
            return TestResult::Fail("suspend-to-idle resumed a device that is off");
        }
    }
    acpi_pm_start(ACPI_STATE_S3);
    if !hot.needs_resume(Wake::default()) || cold.needs_resume(Wake::default()) {
        return TestResult::Fail("S3 does not compare the states");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_dev_needs_resume);

/// `acpi_device_fix_up_power`: `_PS0` runs for a device that only counts as on.
fn smoke_power_acpi_fix_up_power() -> TestResult {
    let (model, plain) = companion(&[]);
    plain.attach(None);
    if !model.taken().is_empty() {
        return TestResult::Fail("a device in D0 was powered on");
    }
    plain.fix_up_power();
    if model.taken() != [exec(PS0, &[])] {
        return TestResult::Fail("_PS0 did not run");
    }
    let (model, known) = companion(&[("\\_SB.I2CA._PSC", int(0))]);
    known.fix_up_power();
    if !model.taken().is_empty() {
        return TestResult::Fail("a device that knows its state was changed");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_fix_up_power);
