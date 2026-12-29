// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The serial ports in a system sleep, and those of an Intel LPSS at run time.
//!
//! - PCI: `pciserial_suspend_one` and `pciserial_resume_one`
//!   (`drivers/tty/serial/8250/8250_pci.c`).
//! - LPSS: `dw8250_suspend`, `dw8250_resume`, `dw8250_runtime_suspend` and
//!   `dw8250_runtime_resume` (`8250_dw.c`), in the power domain of
//!   [`crate::acpi_lpss`]. A port that nobody has open sleeps (`dw8250_do_pm`).
//!
//! Both use `uart_suspend_port` and `uart_resume_port` (`serial_core.c`).
//!
//! They are here because the serial drivers lie below this crate.

use alloc::format;
use alloc::sync::Arc;

use narf_bus::BusDevice;
use narf_drivers_serial::intel_lpss::{Generation, IntelLpssUart, LPSS_UART_HIDS};
use narf_drivers_serial::pci_serial;
use narf_drivers_serial::registry::{self, PortPower};
use narf_drivers_serial::uart_8250::{LineSettings, Uart8250};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::ioremap::{ioremap, MmioAttrs};
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::acpi_lpss::{
    self, Described, Description, PlatformDriver, PlatformPm, PowerDomain, Private, Registers,
};
use crate::acpi_pm_domain::AcpiCompanion;
use crate::device_pm::{device_pm_add_device, register_device_pm_ops, DevicePmError, DevicePmOps};
use crate::runtime_pm::{RpmEnv, SchedulerEnv};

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

impl PortSleep {
    fn new(uart: Uart8250) -> Self {
        Self {
            uart,
            settings: IrqSafeSpinLock::new(None),
        }
    }
}

fn register(uart: Uart8250, device: BusDevice) {
    let name = format!("pci-serial-{:?}", device.addr);
    register_device_pm_ops(&name, Arc::new(PortSleep::new(uart)));
    device_pm_add_device(&name, device.addr);
}

/// Give every PCI serial port its sleep callbacks.
pub fn start() {
    pci_serial::set_port_pm(register);
}

/// A port of an LPSS.
struct LpssPort {
    lpss: IntelLpssUart,
    port: PortSleep,
}

impl PlatformDriver for LpssPort {
    /// `dw8250_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.port.suspend()
    }
    /// `dw8250_resume`.
    fn resume(&self) -> Result<(), DevicePmError> {
        self.port.resume()
    }
    /// `dw8250_runtime_suspend`. Linux sets the line up again in the next open.
    /// Here the port keeps what it had.
    fn runtime_suspend(&self) {
        let _ = self.port.suspend();
        self.lpss.clock_off();
    }
    /// `dw8250_runtime_resume`.
    fn runtime_resume(&self) {
        self.lpss.clock_on();
        let _ = self.port.resume();
    }
}

impl PortPower for PlatformPm<LpssPort> {
    fn get(&self) {
        PlatformPm::get(self);
    }
    fn put(&self) {
        PlatformPm::put(self);
    }
}

/// Where the registers of a port are mapped, for good.
struct Mapped(u64);

impl Registers for Mapped {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: a register inside the live mapping of the port.
        unsafe { narf_arch::mmio::read32(self.0 + offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: as in `read32`.
        unsafe { narf_arch::mmio::write32(self.0 + offset, value) }
    }
}

/// `dw8250_probe` for the port at `va` in `domain`, which has power. `None` if
/// there is no port.
///
/// # Safety
/// As [`IntelLpssUart::new`].
unsafe fn add_port(
    name: &str,
    va: u64,
    generation: Generation,
    domain: PowerDomain,
    env: Arc<dyn RpmEnv>,
) -> Option<(Arc<LpssPort>, Arc<PlatformPm<LpssPort>>)> {
    // SAFETY: the caller's promise.
    let mut lpss = unsafe { IntelLpssUart::new(va, generation) };
    if !lpss.init() {
        let _ = domain.suspend(false);
        return None;
    }
    let port = PortSleep::new(lpss.uart().clone());
    let port = Arc::new(LpssPort { lpss, port });
    let pm = Arc::new(PlatformPm::new(name, port.clone(), domain, env));
    Some((port, pm))
}

fn probe_lpss_port(device: &Described) -> Option<()> {
    let description = Description::of(device.hid);
    let private = description.private?;
    if device.base % 4 != 0 || device.len < private.window() {
        return None;
    }
    // SAFETY: the window that the firmware gives to this port, whose only driver
    // this is.
    let mapping = unsafe { ioremap(device.base, device.len, MmioAttrs::Device) }.ok()?;
    let va = mapping.va();
    let registers: Arc<dyn Registers> = Arc::new(Mapped(va));
    let acpi = AcpiCompanion::new(&device.path);
    let domain = PowerDomain::new(acpi, description, &registers);
    domain.activate(device.base).ok()?;
    let generation = match private {
        Private::Atom => Generation::Atom,
        Private::Skylake => Generation::Skylake,
    };
    // SAFETY: the mapping has the private registers, and is kept.
    let (port, pm) =
        unsafe { add_port(&device.path, va, generation, domain, Arc::new(SchedulerEnv)) }?;
    pm.register();
    registry::set_power(port.port.uart.base, pm.clone());
    port.lpss.publish(&device.path, device.base);
    // `serial8250_register_8250_port` leaves a closed port off.
    pm.get();
    pm.put();
    Some(())
}

/// Find the serial ports of an LPSS.
pub fn probe_lpss() {
    for device in acpi_lpss::find(LPSS_UART_HIDS) {
        let _ = probe_lpss_port(&device);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::acpi_lpss::tests::{domain, Memory};
    use crate::runtime_pm::ManualEnv;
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
        let port = PortSleep::new(uart);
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

    /// `dw8250_runtime_suspend` and `dw8250_suspend` with their ways back: a port
    /// that nobody has open has neither clock nor power, and the next user finds it
    /// as it was. In a sleep of the system so does a port in use.
    fn smoke_lpss_serial_sleeps_unused_and_with_the_system() -> TestResult {
        // The registers of the port, four bytes apart, and its clock.
        const LINE: [u64; 4] = [0x00, 0x0c, 0x10, 0x800];
        const RUNNING: [u32; 4] = [54, 0x03, 0x0b, 0x8001_0003];
        let memory = Memory::new();
        // The transmitter is empty.
        memory.write32(0x14, 0x60);
        let (model, domain) = domain("80860F0A", &memory);
        let env = ManualEnv::new();
        let name = "smoke-lpss-serial";
        // SAFETY: `memory` is a register file that outlives the port.
        let port = unsafe { add_port(name, memory.base(), Generation::Atom, domain, env.clone()) };
        let Some((_, pm)) = port else {
            return TestResult::Fail("no port in the model");
        };
        let line = || LINE.map(|register| memory.read32(register));
        if line() != RUNNING || memory.read32(0x808) != 1 << 3 || memory.read32(0x820) != 1 << 1 {
            return TestResult::Fail("not set up as in Linux");
        }

        pm.get();
        pm.put();
        let _ = model.taken();
        narf_scheduler::block_on_spin(env.run_pending());
        let off = memory.read32(0x800) == 0x0001_0002 && memory.read32(0x10) == 0;
        if !off || !pm.runtime_suspended() || model.taken().len() != 1 {
            return TestResult::Fail("a closed port goes on");
        }
        memory.forget();
        memory.write32(0x14, 0x60);
        pm.get();
        if line() != RUNNING || pm.runtime_suspended() {
            return TestResult::Fail("an opened port has lost its line");
        }

        let _ = model.taken();
        let down = pm.suspend().is_ok() && pm.suspend_late().is_ok();
        let quiet = memory.read32(0x10) == 0 && model.taken().len() == 1;
        memory.forget();
        let up = pm.resume_early().is_ok() && pm.resume().is_ok();
        if !down || !quiet || !up || line() != RUNNING {
            return TestResult::Fail("a sleep of the system lost the line");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/serial_pm",
        smoke_lpss_serial_sleeps_unused_and_with_the_system
    );
}
