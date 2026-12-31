// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The power of a HID-over-I2C device against a firmware model.

use super::*;
use alloc::string::ToString;
use alloc::vec;
use narf_bus::wakeup;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::acpi_device_pm::AcpiPm;

const PATH: &str = "\\_SB.I2CA.TPL0";

/// A touchscreen with `_PS0`, `_PS3` and `_DSM`. Its log has what ran.
struct Touchscreen {
    log: IrqSafeSpinLock<Vec<String>>,
}

impl Touchscreen {
    /// What ran since the last call, as the names of the methods.
    fn ran(&self) -> String {
        core::mem::take(&mut *self.log.lock()).join(" ")
    }
}

impl AcpiFirmware for Touchscreen {
    fn devices(&self) -> Vec<String> {
        vec![PATH.to_string()]
    }
    fn exists(&self, path: &str) -> bool {
        path.strip_prefix(PATH)
            .is_some_and(|rest| matches!(rest, "" | "._PS0" | "._PS3"))
    }
    fn evaluate(&self, path: &str) -> Result<Option<Value>, ()> {
        Ok((path == "\\GPLI").then_some(Value::Integer(0x55)))
    }
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, ()> {
        let name = path.rsplit('.').next().unwrap_or(path);
        let args: Vec<u64> = args.iter().map(Value::as_integer).collect();
        match name {
            "_PS0" | "_PS3" => self.log.lock().push(name.to_string()),
            "SGRA" => self.log.lock().push(format!("{name}{args:x?}")),
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn evaluate_dsm(
        &self,
        device: &str,
        guid: [u8; 16],
        revision: u64,
        function: u64,
    ) -> Option<Value> {
        self.log.lock().push("_DSM".to_string());
        (device == PATH && guid == DSM_GUID && revision == 1 && function == 1)
            .then_some(Value::Integer(0x20))
    }
    fn power_resource(&self, _path: &str) -> Option<(u8, u16)> {
        None
    }
    fn setup_gpe_for_wake(&self, _gpe: u32) -> bool {
        false
    }
    fn enable_gpe(&self, _gpe: u32) -> bool {
        false
    }
    fn disable_gpe(&self, _gpe: u32) {}
    fn set_gpe_wake_mask(&self, _gpe: u32, _enable: bool) {}
    fn disable_all_gpes(&self) {}
}

fn probe(irq_route: bool) -> (Arc<Touchscreen>, Arc<I2cHidAcpi>, Option<u16>) {
    let firmware = Arc::new(Touchscreen {
        log: IrqSafeSpinLock::new(Vec::new()),
    });
    let pm = Arc::new(AcpiPm::new(firmware.clone()));
    let companion = AcpiCompanion::with_pm(pm, PATH);
    let (device, descriptor) =
        I2cHidAcpi::probe("NARF2514:00", companion, firmware.clone(), irq_route);
    (firmware, device, descriptor)
}

/// The probe reads the address of the descriptor, runs `_PS0` and gives the
/// interrupt back. A sleep takes the power, the resume brings it, and the machine
/// goes off with the device off.
fn smoke_i2c_hid_acpi_power() -> TestResult {
    let (firmware, device, descriptor) = probe(true);
    if descriptor != Some(0x20) || firmware.ran() != "_DSM _PS0 SGRA[55, 1]" {
        return TestResult::Fail("the probe is not that of i2c_hid_acpi_probe");
    }
    let slept = device.suspend().is_ok() && device.suspend_late().is_ok();
    if !slept || firmware.ran() != "_PS3" {
        return TestResult::Fail("the late suspend did not take the power");
    }
    if device.resume_early().is_err() || !firmware.ran().is_empty() {
        return TestResult::Fail("the power came back before the normal phase");
    }
    if device.resume().is_err() || firmware.ran() != "_PS0 SGRA[55, 1]" {
        return TestResult::Fail("the resume did not bring the power");
    }
    if device.freeze_late().is_err() || device.thaw().is_err() || firmware.ran() != "SGRA[55, 1]" {
        return TestResult::Fail("the image was made without the device");
    }
    let off = device.poweroff_late().is_ok() && firmware.ran() == "_PS3";
    let on = device.restore_early().is_ok() && device.restore().is_ok();
    if !off || !on || firmware.ran() != "_PS0 _DSM SGRA[55, 1]" {
        return TestResult::Fail("the restore does not run the _DSM on a device with power");
    }
    device.companion.power_off();
    if firmware.ran() != "_PS3" {
        return TestResult::Fail("i2c_hid_acpi_shutdown_tail");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input/i2c-hid-pm", smoke_i2c_hid_acpi_power);

/// A device that may wake the system by its interrupt and has no `_S0W` still goes
/// into the deepest state that is allowed, but its interrupt route is left alone.
/// An unbound device has no power.
fn smoke_i2c_hid_acpi_wakeup_and_unbind() -> TestResult {
    let hook = wakeup::__test_swap_class_hook(None);
    let client = wakeup::i2c_wakeup_device("i2c-NARF2514:00");
    wakeup::i2c_device_init_wakeup(client, true);
    let (firmware, device, _) = probe(true);
    let _ = firmware.ran();
    device.bind(Some(client));
    let known = DEVICES.lock().iter().any(|d| Arc::ptr_eq(d, &device));
    let slept = device.suspend_late().is_ok() && firmware.ran() == "_PS3";
    let woke = device.resume().is_ok() && firmware.ran() == "_PS0";
    device.unbind();
    let forgotten = !DEVICES.lock().iter().any(|d| Arc::ptr_eq(d, &device));
    wakeup::i2c_device_init_wakeup(client, false);
    wakeup::__test_swap_class_hook(hook);
    if !known || !forgotten {
        return TestResult::Fail("the list of the bound devices");
    }
    if !slept || !woke {
        return TestResult::Fail("the sleep of a device that may wake the system");
    }
    if firmware.ran() != "_PS3" {
        return TestResult::Fail("the unbound device still has power");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/i2c-hid-pm",
    smoke_i2c_hid_acpi_wakeup_and_unbind
);

/// `i2c_hid_acpi_irq_route_dmi`.
fn smoke_i2c_hid_acpi_irq_route_machines() -> TestResult {
    let machine = |vendor: &str, board: &str| Dmi {
        sys_vendor: vendor.to_string(),
        board_name: board.to_string(),
        ..Dmi::default()
    };
    for board in ["8D9F", "8DA0", "8DA1"] {
        if !needs_irq_route("ELAN2514", &machine("HP", board)) {
            return TestResult::Fail("a listed machine does not match");
        }
    }
    if needs_irq_route("ELAN2514", &machine("HP", "8D9F1"))
        || needs_irq_route("ELAN2514", &machine("Dell Inc.", "8D9F"))
        || needs_irq_route("ELAN2513", &machine("HP", "8D9F"))
    {
        return TestResult::Fail("another machine or touchscreen matches");
    }
    let (firmware, _device, _) = probe(false);
    if firmware.ran() != "_DSM _PS0" {
        return TestResult::Fail("the interrupt route of another machine was changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input/i2c-hid-pm",
    smoke_i2c_hid_acpi_irq_route_machines
);
