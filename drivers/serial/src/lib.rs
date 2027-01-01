// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Serial drivers for NARF.
//!
//! Provides the 8250/16550 UART driver for standard PC serial ports
//! (COM1-COM4 at 0x3F8/0x2F8/0x3E8/0x2E8) and ACPI PNP0501
//! enumeration for non-legacy ports.
//!
//! Linux references:
//! - `drivers/tty/serial/8250/8250_port.c` (Alan Cox, et al. — GPL-2.0)
//! - `drivers/tty/serial/8250/8250_core.c`
//!
//! ## Initialization
//!
//! On bare-metal x86_64 the COM1 UART at 0x3F8 is typically available
//! immediately after reset. `Uart8250::new(0x3F8, Some(4))` constructs
//! a handle for COM1 on IRQ 4. Call `.init()` to program FIFO + baud
//! then `.write(b)` / `.read()` for single-byte I/O.
//!
//! Early console (`earlycon`) path in the boot crate should call
//! `uart_8250::init_early_console()` which probes COM1 and programs
//! it for 115200 baud without full IRQ setup.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

/// BCM2835/BCM2711 mini-UART (`brcm,bcm2835-aux-uart`,
/// Pi 4): polled AUX UART, clock from the aux gate
/// provider, registered as `UartFamily::Bcm2835Aux`.
pub mod bcm2835_aux_uart;
pub mod exynos_uart;
pub mod intel_lpss;
/// PCI-attached 8250/16550 ports, found by class match.
#[cfg(target_arch = "x86_64")]
pub mod pci_serial;
pub mod pl011;
pub mod probe;
pub mod registry;
/// Devices wired to a UART and the drivers that bind them.
pub mod serdev;
pub mod uart_8250;

mod tests;

/// Stage::Subsys initcalls for the serial crate.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "serial-8250", || {
        uart_8250::register_legacy_uarts();
        InitResult::Ok
    });
    #[cfg(target_arch = "x86_64")]
    narf_init::register(Stage::Subsys, "serial-pci", || {
        pci_serial::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "serial-acpi", || {
        probe::enumerate_acpi_uarts();
        InitResult::Ok
    });
    #[cfg(not(feature = "bcm2835-aux-uart-module-only"))]
    narf_init::register(Stage::Subsys, "serial-bcm2835-aux-uart", || {
        bcm2835_aux_uart::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "serial-pl011", || {
        pl011::register_initcalls();
        InitResult::Ok
    });
    // Exynos UART (GS201/panther): claim the compatibles at
    // Subsys; the Device walk binds enabled DT nodes.
    narf_init::register(Stage::Subsys, "serial-exynos-uart-dt", || {
        exynos_uart::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "serial-exynos-uart", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}
