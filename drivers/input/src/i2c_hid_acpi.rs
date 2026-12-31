// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the firmware does for a HID-over-I2C device: its descriptor address and
//! its power (Linux v7.4 `drivers/hid/i2c-hid/i2c-hid-acpi.c`, with the ACPI PM
//! domain of the I2C client, `drivers/acpi/device_pm.c`).
//!
//! The device is powered on before the probe. In a sleep it goes into the
//! deepest state that its wakeup setting allows, after the driver sent
//! SET_POWER(SLEEP) (`i2c_hid_pm`). It is powered on again before the driver
//! sends SET_POWER(ON). `i2c_hid_pm` runs before and after all of the callbacks
//! here, as it needs the I2C bus.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use narf_lib::tcb_arena::TcbArc;

use narf_aml::Value;
use narf_bus::wakeup::{device_may_wakeup, pm_wakeup_event, WakeupDevice};
use narf_drivers_platform::amd_pmc_quirks::Dmi;
use narf_lib::sync::{shared_arc, OnceLock, SharedRegistryLock};
use narf_power::acpi_device_pm::AcpiFirmware;
use narf_power::acpi_pm_domain::{AcpiCompanion, Wake};
use narf_power::device_pm::{DevicePmError, DevicePmOps};

/// `i2c_hid_guid` (`drivers/hid/i2c-hid/i2c-hid-acpi.h`),
/// 3CDFF6F7-4267-4555-AD05-B30A3D8938DE as a buffer.
const DSM_GUID: [u8; 16] = [
    0xF7, 0xF6, 0xDF, 0x3C, 0x67, 0x42, 0x55, 0x45, 0xAD, 0x05, 0xB3, 0x0A, 0x3D, 0x89, 0x38, 0xDE,
];
const DSM_REVISION: u64 = 1;
/// "HID descriptor address".
const DSM_DESCRIPTOR: u64 = 1;

/// The devices that a driver has.
static DEVICES: SharedRegistryLock<Vec<Arc<I2cHidAcpi>>> = SharedRegistryLock::new(Vec::new());

/// `struct i2c_hid_acpi`.
pub(crate) struct I2cHidAcpi {
    /// `dev_name(&client->dev)`.
    name: String,
    companion: AcpiCompanion,
    firmware: Arc<dyn AcpiFirmware>,
    /// `ops.power_up` is `i2c_hid_acpi_restore_irq_route`.
    irq_route: bool,
    /// The I2C client, if its interrupt can wake the system.
    wakeup: OnceLock<WakeupDevice>,
}

impl fmt::Debug for I2cHidAcpi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("I2cHidAcpi")
            .field("name", &self.name)
            .field("companion", &self.companion)
            .field("irq_route", &self.irq_route)
            .finish_non_exhaustive()
    }
}

impl I2cHidAcpi {
    /// `i2c_hid_acpi_probe` up to `i2c_hid_core_power_up`, with
    /// `acpi_dev_pm_attach` before it. Also returns the address of the HID
    /// descriptor, `None` without a usable `_DSM`.
    pub(crate) fn probe(
        client_name: &str,
        companion: AcpiCompanion,
        firmware: Arc<dyn AcpiFirmware>,
        irq_route: bool,
    ) -> (Arc<Self>, Option<u16>) {
        let device = shared_arc(Self {
            name: format!("i2c-{client_name}"),
            companion,
            firmware,
            irq_route,
            wakeup: OnceLock::new(),
        });
        // acpi_pm_notify_work_func.
        let notified = Arc::downgrade(&device);
        device.companion.attach(Some(Arc::new(move || {
            let device = notified.upgrade();
            if let Some(wakeup) = device.as_ref().and_then(|device| device.wakeup.get()) {
                pm_wakeup_event(*wakeup, 0);
            }
        })));
        let descriptor = device.descriptor();
        device.companion.fix_up_power();
        device.power_up();
        (device, descriptor)
    }

    /// The driver has the device from here on. `wakeup` is the client, if its
    /// interrupt can wake the system.
    pub(crate) fn bind(self: &Arc<Self>, wakeup: Option<WakeupDevice>) {
        if let Some(wakeup) = wakeup {
            let _ = self.wakeup.set(wakeup);
        }
        DEVICES.lock().push(self.clone());
        narf_power::device_pm::register_device_pm_ops(
            &self.name,
            TcbArc::new(I2cHidPm(self.clone())),
        );
    }

    /// `i2c_hid_core_remove` and `acpi_dev_pm_detach`: the device is powered off.
    pub(crate) fn unbind(self: &Arc<Self>) {
        narf_power::device_pm::unregister_device_pm(&self.name);
        DEVICES.lock().retain(|device| !Arc::ptr_eq(device, self));
        self.companion.detach();
    }

    /// `i2c_hid_acpi_get_descriptor`.
    fn descriptor(&self) -> Option<u16> {
        let path = self.companion.path();
        match self
            .firmware
            .evaluate_dsm(path, DSM_GUID, DSM_REVISION, DSM_DESCRIPTOR)?
        {
            Value::Integer(address) => u16::try_from(address).ok().filter(|a| *a != 0),
            _ => None,
        }
    }

    /// `i2c_hid_core_power_up`.
    fn power_up(&self) {
        if self.irq_route {
            self.restore_irq_route();
        }
    }

    /// `i2c_hid_acpi_restore_irq_route`: `_ON` of the power resource took the
    /// interrupt pad away from the IO-APIC. The firmware has a method that gives it
    /// back. A failure is only reported.
    fn restore_irq_route(&self) {
        let Ok(Some(Value::Integer(pad))) = self.firmware.evaluate("\\GPLI") else {
            return;
        };
        let args = [Value::Integer(pad), Value::Integer(1)];
        if self.firmware.execute("\\_SB.SGRA", &args) != Ok(true) {
            use fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "{}: failed to restore interrupt routing",
                self.companion.path()
            );
        }
    }

    fn may_wakeup(&self) -> bool {
        self.wakeup.get().is_some_and(|w| device_may_wakeup(*w))
    }

    /// What `i2c_hid_core_resume` does before the first transfer.
    fn core_resume(&self) {
        if !self.may_wakeup() {
            self.power_up();
        }
    }

    /// `acpi_dev_resume`.
    fn full_power(&self) -> Result<(), DevicePmError> {
        self.companion
            .resume()
            .map_err(|_| DevicePmError::DriverError)
    }
}

/// `i2c_hid_core_pm` in `acpi_general_pm_domain`. As i2c-hid has no early resume,
/// the domain powers its device on in the normal phase.
/// Arena-backed `DevicePmOps` handle; the device stays in the plain-`Arc`
/// registry.
struct I2cHidPm(Arc<I2cHidAcpi>);

impl DevicePmOps for I2cHidPm {
    fn domain(&self) -> narf_lib::id::DomainId {
        DevicePmOps::domain(self.0.as_ref())
    }
    fn suspend(&self) -> Result<(), DevicePmError> {
        DevicePmOps::suspend(self.0.as_ref())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        DevicePmOps::suspend_late(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        DevicePmOps::resume(self.0.as_ref())
    }
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        DevicePmOps::freeze_late(self.0.as_ref())
    }
    fn thaw(&self) -> Result<(), DevicePmError> {
        DevicePmOps::thaw(self.0.as_ref())
    }
    fn restore_early(&self) -> Result<(), DevicePmError> {
        DevicePmOps::restore_early(self.0.as_ref())
    }
    fn restore(&self) -> Result<(), DevicePmError> {
        DevicePmOps::restore(self.0.as_ref())
    }
}

impl DevicePmOps for I2cHidAcpi {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }

    fn suspend_late(&self) -> Result<(), DevicePmError> {
        let wake = Wake {
            may_wakeup: self.may_wakeup(),
            irq: self.wakeup.get().is_some(),
        };
        self.companion
            .suspend(wake.may_wakeup, wake)
            .map_err(|_| DevicePmError::DriverError)
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        self.full_power()?;
        self.core_resume();
        Ok(())
    }

    /// The domain leaves the power alone while the image is made.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        Ok(())
    }

    fn thaw(&self) -> Result<(), DevicePmError> {
        self.core_resume();
        Ok(())
    }

    fn restore_early(&self) -> Result<(), DevicePmError> {
        self.full_power()
    }

    /// With `i2c_hid_acpi_restore_sequence`: some devices answer only after the
    /// `_DSM` ran.
    fn restore(&self) -> Result<(), DevicePmError> {
        let _ = self.descriptor();
        self.core_resume();
        Ok(())
    }
}

/// `i2c_hid_core_shutdown_tail` of every device.
pub(crate) fn shutdown_tail() {
    let devices = DEVICES.lock().clone();
    for device in &devices {
        device.companion.power_off();
    }
}

/// Whether `_ON` breaks the interrupt route of the touchscreen: ELAN2514 on the
/// machines of `i2c_hid_acpi_irq_route_dmi`.
pub(crate) fn needs_irq_route(acpi_hid: &str, dmi: &Dmi) -> bool {
    acpi_hid == "ELAN2514"
        && dmi.sys_vendor.contains("HP")
        && matches!(dmi.board_name.as_str(), "8D9F" | "8DA0" | "8DA1")
}

#[cfg(feature = "kernel-test")]
#[path = "i2c_hid_acpi_tests.rs"]
mod tests;
