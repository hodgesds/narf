// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DesignWare controllers in a sleep of the system: `i2c_dw_dev_pm_ops`
//! (`drivers/i2c/busses/i2c-designware-common.c`), with what the ACPI PM domain
//! does around it for a platform device (`acpi_subsys_suspend_late`,
//! `acpi_subsys_resume_early`, `drivers/acpi/device_pm.c`).
//!
//! The devices on the bus still use it in their own suspend. So a controller
//! stops in the late phase, and runs again in the early one, before their
//! resume. A transfer in between fails ([`I2cError::Suspended`]).
//!
//! LINUX-GAP: these controllers have no runtime power management, so
//! `i2c_dw_prepare` has nothing to decide.

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::mutex::{Mutex as AsyncMutex, MutexGuard};
use narf_power::acpi_device_pm::{acpi_target_system_state, AcpiDevice, AcpiPm, ACPI_STATE_D0};
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::dw::DwRegs;
use crate::I2cError;

const IC_INTR_MASK: u64 = 0x30;
const IC_RAW_INTR_STAT: u64 = 0x34;
const IC_CLR_INTR: u64 = 0x40;
const IC_ENABLE: u64 = 0x6c;
const IC_STATUS: u64 = 0x70;
const IC_ENABLE_STATUS: u64 = 0x9c;
const ENABLE_ENABLE: u32 = 1 << 0; // linux: DW_IC_ENABLE_ENABLE
const ENABLE_ABORT: u32 = 1 << 1; // linux: DW_IC_ENABLE_ABORT
const INTR_MST_ON_HOLD: u32 = 1 << 13; // linux: DW_IC_INTR_MST_ON_HOLD
const STATUS_HOLD_TX_EMPTY: u32 = 1 << 7; // linux: DW_IC_STATUS_MASTER_HOLD_TX_FIFO_EMPTY

/// How long a transfer in progress may keep the bus. Its own waits end sooner on
/// a device that answers.
const TRANSFER_MS: u64 = 100;

/// `i2c_mark_adapter_suspended`: the adapter's `I2C_ALF_IS_SUSPENDED` and
/// `I2C_ALF_SUSPEND_REPORTED`.
#[derive(Debug)]
pub(crate) struct AdapterSleep {
    suspended: AtomicBool,
    reported: AtomicBool,
}

impl AdapterSleep {
    pub(crate) const fn new() -> Self {
        Self {
            suspended: AtomicBool::new(false),
            reported: AtomicBool::new(false),
        }
    }

    /// `__i2c_check_suspended`, by the holder of the bus.
    pub(crate) fn check(&self, name: &str) -> Result<(), I2cError> {
        use core::fmt::Write as _;
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.reported.swap(true, Ordering::Relaxed) {
            let _ = writeln!(narf_console::Writer, "i2c {name}: Transfer while suspended");
        }
        Err(I2cError::Suspended)
    }

    fn mark(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::Release);
    }
}

/// A driver of a DesignWare controller, for [`DwPm`].
pub(crate) trait DwSleep: Send + Sync {
    /// The mutex that a transfer holds.
    fn bus(&self) -> &AsyncMutex<()>;
    fn sleep(&self) -> &AdapterSleep;
    /// Stop the controller, by the holder of the bus.
    fn stop(&self);
    /// `i2c_dw_init`: program the controller, which may have lost its registers.
    /// An error when it does not answer.
    fn start(&self) -> Result<(), I2cError>;
}

/// `i2c_dw_disable`: end what holds the bus, turn the controller off and leave no
/// interrupt pending. Each wait has a limit.
pub(crate) fn disable<R: DwRegs>(regs: &R) {
    // SAFETY: fixed registers of the controller's window; the caller holds the
    // bus.
    let read = |off: u64| unsafe { regs.read32(off) };
    // SAFETY: as above.
    let write = |off: u64, value: u32| unsafe { regs.write32(off, value) };
    if read(IC_RAW_INTR_STAT) & INTR_MST_ON_HOLD != 0 || read(IC_STATUS) & STATUS_HOLD_TX_EMPTY != 0
    {
        write(IC_ENABLE, ENABLE_ENABLE);
        // Ten periods at 400 kHz, before the bit counts as set.
        responsive_spin_until(|| false, Deadline::after_us(25));
        write(IC_ENABLE, ENABLE_ENABLE | ENABLE_ABORT);
        responsive_spin_until(
            || read(IC_ENABLE) & ENABLE_ABORT == 0,
            Deadline::after_us(100),
        );
    }
    write(IC_ENABLE, 0);
    responsive_spin_until(|| read(IC_ENABLE_STATUS) & 1 == 0, Deadline::after_ms(25));
    write(IC_INTR_MASK, 0);
    let _ = read(IC_CLR_INTR);
}

/// The sleep callbacks of a controller. `acpi` is its ACPI device, when that
/// controls its power.
pub(crate) struct DwPm<C> {
    pub(crate) controller: Arc<C>,
    pub(crate) acpi: Option<String>,
}

impl<C: DwSleep> DwPm<C> {
    /// The bus, once the transfer in progress is over.
    fn hold_bus(&self) -> Option<MutexGuard<'_, ()>> {
        let mut bus = None;
        responsive_spin_until(
            || {
                bus = self.controller.bus().try_lock();
                bus.is_some()
            },
            Deadline::after_ms(TRANSFER_MS),
        );
        bus
    }

    /// `i2c_dw_suspend`.
    fn stop(&self) -> Result<(), DevicePmError> {
        let _bus = self.hold_bus().ok_or(DevicePmError::Busy)?;
        self.controller.sleep().mark(true);
        self.controller.stop();
        Ok(())
    }

    /// `i2c_dw_resume`. A controller that does not answer stays marked as
    /// suspended, so that transfers fail at once.
    fn start(&self) -> Result<(), DevicePmError> {
        // No transfer runs now, and none can start.
        let _bus = self.hold_bus();
        self.controller
            .start()
            .map_err(|_| DevicePmError::DriverError)?;
        self.controller.sleep().mark(false);
        Ok(())
    }

    /// The ACPI device, if it controls the power of the controller.
    fn power(&self) -> Option<(Arc<AcpiPm>, Arc<AcpiDevice>)> {
        let path = self.acpi.as_deref()?;
        let pm = AcpiPm::firmware();
        let device = pm.device(path).filter(|d| d.power_manageable())?;
        Some((pm, device))
    }

    /// `acpi_dev_suspend`: the deepest state that the sleep allows.
    fn power_down(&self) -> i32 {
        let Some((pm, device)) = self.power() else {
            return 0;
        };
        match pm.acpi_dev_pm_get_state(&device, false, acpi_target_system_state()) {
            Ok((_, deepest)) => pm.acpi_device_set_power(&device, deepest),
            Err(error) => error,
        }
    }

    /// `acpi_dev_resume`. A failure shows in [`DwSleep::start`].
    fn power_up(&self) {
        if let Some((pm, device)) = self.power() {
            let _ = pm.acpi_device_set_power(&device, ACPI_STATE_D0);
        }
    }
}

impl<C: DwSleep> DevicePmOps for DwPm<C> {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        self.stop()?;
        if self.power_down() != 0 {
            // The core does not resume a device whose suspend failed.
            self.power_up();
            let _ = self.start();
            return Err(DevicePmError::DriverError);
        }
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        self.power_up();
        self.start()
    }
    /// The image is written with the power on.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        self.stop()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "dw_pm_tests.rs"]
mod tests;
