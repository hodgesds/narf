// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PCI serial ports in a system sleep: `pciserial_suspend_one` and
//! `pciserial_resume_one` (`drivers/tty/serial/8250/8250_pci.c`), with
//! `uart_suspend_port` and `uart_resume_port` (`serial_core.c`).
//!
//! They are here because the serial drivers lie below this crate.

use alloc::format;
use alloc::sync::Arc;

use narf_bus::BusDevice;
use narf_drivers_serial::pci_serial;
use narf_drivers_serial::uart_8250::{LineSettings, Uart8250};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::device_pm::{device_pm_add_device, register_device_pm_ops, DevicePmError, DevicePmOps};

/// `uart_suspend_port` looks three times, 10 ms apart, whether the transmitter
/// is empty.
const DRAIN_MS: u64 = 30;

struct PortSleep {
    uart: Uart8250,
    settings: IrqSafeSpinLock<Option<LineSettings>>,
}

impl DevicePmOps for PortSleep {
    fn suspend(&self) -> Result<(), DevicePmError> {
        let settings = self.uart.suspend();
        // What does not leave in time is lost, as in Linux.
        responsive_spin_until(|| self.uart.is_drained(), Deadline::after_ms(DRAIN_MS));
        self.uart.shutdown();
        *self.settings.lock() = Some(settings);
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        if let Some(settings) = self.settings.lock().take() {
            self.uart.resume(&settings);
        }
        Ok(())
    }
}

fn register(uart: Uart8250, device: BusDevice) {
    let name = format!("pci-serial-{:?}", device.addr);
    let port = PortSleep {
        uart,
        settings: IrqSafeSpinLock::new(None),
    };
    register_device_pm_ops(&name, Arc::new(port));
    device_pm_add_device(&name, device.addr);
}

/// Give every PCI serial port its sleep callbacks.
pub fn start() {
    pci_serial::set_port_pm(register);
}

mod tests {
    use super::*;
    use narf_drivers_serial::uart_8250::{UartType, UART_CLOCK_HZ};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::PhysAddr;

    /// A port in a sleep has no interrupt and no modem line on, and comes back
    /// with the speed and the format that the tty had set.
    fn smoke_pci_serial_sleep_keeps_the_line_settings() -> TestResult {
        // Plain memory in place of the registers, so DLL reads as RBR and DLM as
        // IER. The transmitter is empty.
        let mut registers = [0x0c_u8, 0x01, 0, 0x1b, 0x0b, 0x60, 0, 0];
        let window = registers.as_mut_ptr();
        // SAFETY: `registers` outlives every use of `window`.
        let get = |reg: usize| unsafe { window.add(reg).read_volatile() };
        let mut uart = Uart8250::new_mmio(PhysAddr::new(window as u64), None, 0, UART_CLOCK_HZ);
        uart.uart_type = UartType::Uart16550A;
        let port = PortSleep {
            uart,
            settings: IrqSafeSpinLock::new(None),
        };
        if port.suspend().is_err() || (get(1), get(2), get(3), get(4)) != (0, 0, 0x1b, 0) {
            return TestResult::Fail("the port was not shut down");
        }
        let want = LineSettings {
            divisor: 0x000c,
            ier: 1,
            lcr: 0x1b,
            mcr: 0x0b,
        };
        if *port.settings.lock() != Some(want) {
            return TestResult::Fail("the settings were not kept");
        }
        for reg in 0..5 {
            // SAFETY: as above.
            unsafe { window.add(reg).write_volatile(0) };
        }
        if port.resume().is_err()
            || (get(0), get(1), get(2), get(3), get(4)) != (0x0c, 1, 0xc7, 0x1b, 0x0b)
        {
            return TestResult::Fail("the port came back with other settings");
        }
        // Nothing to undo: a resume without a suspend writes nothing.
        // SAFETY: as above.
        unsafe { window.add(3).write_volatile(0) };
        if port.resume().is_err() || get(3) != 0 {
            return TestResult::Fail("a second resume programmed the port");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/serial_pm",
        smoke_pci_serial_sleep_keeps_the_line_settings
    );
}
