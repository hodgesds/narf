// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The general ACPI PM domain: what the core does with the ACPI companion of a
//! platform, I2C or SPI device around the PM callbacks of its driver (Linux v7.4
//! `drivers/acpi/device_pm.c`, `acpi_general_pm_domain`).
//!
//! A driver holds an [`AcpiCompanion`] and calls it where the domain would run:
//!
//! | Linux | here |
//! |---|---|
//! | `acpi_dev_pm_attach` before the probe | [`AcpiCompanion::attach`] |
//! | `acpi_dev_pm_detach` after the unbind | [`AcpiCompanion::detach`] |
//! | `acpi_subsys_runtime_suspend`, `_suspend_late` | [`AcpiCompanion::suspend`] after the driver |
//! | `acpi_subsys_runtime_resume`, `_resume_early` | [`AcpiCompanion::resume`] before the driver |
//! | `acpi_subsys_suspend` | [`AcpiCompanion::needs_resume`] |

use alloc::string::String;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use crate::acpi_device_pm::{
    acpi_target_system_state, AcpiDevice, AcpiPm, WakeNotify, ACPI_STATE_D0, ACPI_STATE_D3_COLD,
    ACPI_STATE_S0,
};

const EAGAIN: i32 = 11;

/// How a device may wake the system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wake {
    /// `device_may_wakeup(dev)`.
    pub may_wakeup: bool,
    /// `dev->power.wakeirq`.
    pub irq: bool,
}

/// `ACPI_COMPANION(dev)` of a device in the domain. The errors are those of
/// Linux, negative.
#[derive(Clone, Debug)]
pub struct AcpiCompanion {
    pm: Arc<AcpiPm>,
    path: String,
}

impl AcpiCompanion {
    /// The ACPI device at `path` in the namespace of the machine.
    pub fn new(path: &str) -> Self {
        Self::with_pm(AcpiPm::firmware(), path)
    }

    /// The device at `path` in the namespace that `pm` has.
    pub fn with_pm(pm: Arc<AcpiPm>, path: &str) -> Self {
        Self {
            pm,
            path: String::from(path),
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn device(&self) -> Option<TcbArc<AcpiDevice>> {
        self.pm.device(&self.path)
    }

    /// `acpi_dev_pm_attach` with `power_on`. `notify` runs when the device signals
    /// that it wants to be resumed (`acpi_pm_notify_work_func`).
    pub fn attach(&self, notify: Option<WakeNotify>) {
        if let Some((device, notify)) = self.device().filter(|d| d.can_wakeup()).zip(notify) {
            self.pm.acpi_add_pm_notifier(&device, notify);
        }
        let _ = self.resume();
    }

    /// `acpi_dev_pm_detach` with `power_off`.
    pub fn detach(&self) {
        let Some(device) = self.device() else {
            return;
        };
        self.pm.acpi_remove_pm_notifier(&device);
        self.pm.acpi_device_wakeup_disable(&device);
        let _ = self.low_power(&device, Wake::default(), ACPI_STATE_S0);
    }

    /// `acpi_dev_pm_low_power`: the deepest state that `target` allows.
    fn low_power(&self, device: &AcpiDevice, wake: Wake, target: u8) -> Result<(), i32> {
        if !device.power_manageable() {
            return Ok(());
        }
        let (_, deepest) =
            self.pm
                .acpi_dev_pm_get_state_irq(device, wake.may_wakeup, wake.irq, target)?;
        result(self.pm.acpi_device_set_power(device, deepest))
    }

    /// `acpi_dev_suspend(dev, wakeup)`. With `wakeup` the device may signal by its
    /// GPE that it wants to run again, if it has one.
    pub fn suspend(&self, wakeup: bool, wake: Wake) -> Result<(), i32> {
        let Some(device) = self.device() else {
            return Ok(());
        };
        let target = acpi_target_system_state();
        let wakeup = wakeup && device.can_wakeup();
        if wakeup && self.pm.acpi_device_wakeup_enable(&device, target) != 0 {
            return Err(-EAGAIN);
        }
        let entered = self.low_power(&device, wake, target);
        if entered.is_err() && wakeup {
            self.pm.acpi_device_wakeup_disable(&device);
        }
        entered
    }

    /// `acpi_dev_resume`.
    pub fn resume(&self) -> Result<(), i32> {
        let Some(device) = self.device() else {
            return Ok(());
        };
        // acpi_dev_pm_full_power.
        let powered = if device.power_manageable() {
            result(self.pm.acpi_device_set_power(&device, ACPI_STATE_D0))
        } else {
            Ok(())
        };
        self.pm.acpi_device_wakeup_disable(&device);
        powered
    }

    /// `acpi_dev_needs_resume` for a runtime-suspended device: whether it has to run
    /// before the system sleeps, as its state does not fit.
    pub fn needs_resume(&self, wake: Wake) -> bool {
        let Some(device) = self.device() else {
            return true;
        };
        let armed = |w: crate::acpi_device_pm::DeviceWakeup| {
            w.valid && wake.may_wakeup != (w.prepare_count != 0)
        };
        if device.wakeup().is_some_and(armed) {
            return true;
        }
        let target = acpi_target_system_state();
        if target == ACPI_STATE_S0 {
            return false;
        }
        device.dsw_present()
            || !self
                .pm
                .acpi_dev_pm_get_state_irq(&device, wake.may_wakeup, wake.irq, target)
                .is_ok_and(|(_, deepest)| deepest == device.power_state())
    }

    /// `acpi_device_fix_up_power`: run `_PS0` for a device that only seems to be on
    /// already.
    pub fn fix_up_power(&self) {
        if let Some(device) = self.device() {
            let _ = self.pm.acpi_device_fix_up_power(&device);
        }
    }

    /// `acpi_device_set_power(adev, ACPI_STATE_D3_COLD)`.
    pub fn power_off(&self) {
        if let Some(device) = self.device() {
            let _ = self.pm.acpi_device_set_power(&device, ACPI_STATE_D3_COLD);
        }
    }
}

fn result(error: i32) -> Result<(), i32> {
    if error == 0 {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_pm_domain_tests.rs"]
mod tests;
