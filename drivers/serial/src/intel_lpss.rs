// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The serial ports in the low power subsystem (LPSS) of Intel chips: a
//! DesignWare 8250 with private registers for its clock and its reset.
//!
//! Linux v7.4: `drivers/tty/serial/8250/8250_dw.c` for the port, and
//! `drivers/acpi/x86/lpss.c` (up to Cherry Trail and Broadwell) or
//! `drivers/mfd/intel-lpss.c` (from Skylake on) for what is around it.
//!
//! `narf_power::serial_pm` finds the ports, as they need power before their first
//! register can be read, and gives them to this module.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use core::fmt::Write as _;

use narf_memory::PhysAddr;

use crate::registry::{self, UartFamily, UartInfo};
use crate::serdev::{self, ControllerNode};
use crate::uart_8250::{Uart8250, UartBase};

/// The serial ports of `acpi_lpss_device_ids` and `intel_lpss_acpi_ids`.
pub const LPSS_UART_HIDS: &[&str] = &[
    "INT33C4", "INT33C5", // Lynx Point
    "INT3434", "INT3435",  // Wildcat Point
    "80860F0A", // Bay Trail
    "8086228A", // Cherry Trail
    "INT3448", "INT3449", "INT344A", // Sunrise Point
    "INT34B8", "INT34B9", "INT34BA", // Cannon Lake
];

/// The speed that the probe sets.
const BAUD: u32 = 115_200;
/// `reg-shift`.
const REG_SHIFT: u8 = 2;

// The private registers, from their first one on.
/// The clock: its gate, the divider `m / n`, and what takes the divider over
/// (`register_device_clock`, `intel_lpss_register_clock_divider`).
const CLOCK_GATE: u32 = 1 << 0;
const CLOCK_DIVIDE_BY_1: u32 = 1 << 1 | 1 << 16;
const CLOCK_UPDATE: u32 = 1 << 31;
/// `LPSS_GENERAL`, `LPSS_GENERAL_UART_RTS_OVRD`.
const GENERAL: u64 = 0x08;
const GENERAL_UART_RTS_OVRD: u32 = 1 << 3;
/// `LPSS_TX_INT`, `LPSS_TX_INT_MASK`.
const TX_INT: u64 = 0x20;
const TX_INT_MASK: u32 = 1 << 1;
/// `LPSS_UART_CPR`, `LPSS_UART_CPR_AFCE`: from the start of the device.
const UART_CPR: u64 = 0xf4;
const UART_CPR_AFCE: u32 = 1 << 4;

/// Which chip a port is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    /// `drivers/acpi/x86/lpss.c`: private registers at 0x800, 100 MHz.
    Atom,
    /// `spt_uart_info`: private registers at 0x200, 120 MHz.
    Skylake,
}

/// One port. It has power while a method runs.
#[derive(Debug)]
pub struct IntelLpssUart {
    /// Where its registers are mapped.
    va: u64,
    generation: Generation,
    uart: Uart8250,
}

impl IntelLpssUart {
    /// The port whose registers are mapped at `va`.
    ///
    /// # Safety
    /// The mapping covers the port's private registers, stays, and is nobody
    /// else's.
    pub unsafe fn new(va: u64, generation: Generation) -> Self {
        let clock_hz = match generation {
            Generation::Atom => 100_000_000,
            Generation::Skylake => 120_000_000,
        };
        Self {
            va,
            generation,
            uart: Uart8250::new_mmio(PhysAddr::new(va), None, REG_SHIFT, clock_hz),
        }
    }

    fn private(&self) -> u64 {
        match self.generation {
            Generation::Atom => 0x800,
            Generation::Skylake => 0x200,
        }
    }

    /// Change the bits of `mask` in the register at `offset`.
    fn modify(&self, offset: u64, mask: u32, value: u32) {
        // SAFETY: a register inside the mapping that `new` was promised.
        unsafe {
            let old = narf_arch::mmio::read32(self.va + offset);
            narf_arch::mmio::write32(self.va + offset, old & !mask | value & mask);
        }
    }

    /// Set the port up, running, at the default speed. `false` if there is none.
    pub fn init(&mut self) -> bool {
        self.modify(self.private(), u32::MAX, CLOCK_DIVIDE_BY_1);
        self.clock_on();
        if self.generation == Generation::Atom {
            // lpss_uart_setup.
            self.modify(self.private() + TX_INT, TX_INT_MASK, TX_INT_MASK);
            // SAFETY: as in `modify`.
            let features = unsafe { narf_arch::mmio::read32(self.va + UART_CPR) };
            if features & UART_CPR_AFCE == 0 {
                self.modify(
                    self.private() + GENERAL,
                    GENERAL_UART_RTS_OVRD,
                    GENERAL_UART_RTS_OVRD,
                );
            }
        }
        self.uart.init(BAUD)
    }

    /// `clk_prepare_enable(data->clk)`.
    pub fn clock_on(&self) {
        self.modify(self.private(), CLOCK_GATE, CLOCK_GATE);
        self.modify(self.private(), CLOCK_UPDATE, CLOCK_UPDATE);
    }

    /// `clk_disable_unprepare(data->clk)`.
    pub fn clock_off(&self) {
        self.modify(self.private(), CLOCK_UPDATE, 0);
        self.modify(self.private(), CLOCK_GATE, 0);
    }

    /// The 8250 in it.
    pub fn uart(&self) -> &Uart8250 {
        &self.uart
    }

    /// `serial8250_register_8250_port`: the port at the address `phys` of the bus,
    /// which the firmware calls `path`, can be used.
    pub fn publish(&self, path: &str, phys: u64) {
        let _ = writeln!(
            narf_console::Writer,
            "  lpss-uart: {path} at MMIO={phys:#x} {:?}",
            self.uart.uart_type
        );
        let base = UartBase::Mmio(PhysAddr::new(phys));
        registry::register(UartInfo {
            base,
            reg_shift: REG_SHIFT,
            clock_hz: self.uart.clock_hz,
            irq: None,
            name: Box::leak(String::from(path).into_boxed_str()),
            baud: BAUD,
            kind: UartFamily::Uart8250,
            virt: Some(self.va),
        });
        serdev::controller_add(base, ControllerNode::Acpi(path.to_string()));
    }
}
