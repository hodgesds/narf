// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Global UART registry.
//!
//! Drivers call [`register`] at probe time; the console / TTY layer
//! calls [`uarts`] to iterate registered devices.
//!
//! An entry describes the port's register file truthfully: its base in
//! the address space it actually lives in ([`UartBase`]) plus the
//! register stride and input clock the probe used. Earlier revisions
//! described every port by a 16-bit I/O base, which forced two lies:
//! PCI MMIO ports were left out of the registry entirely (they have no
//! I/O base) and Intel LPSS ports were published under a truncated
//! low-16-bits shim of their MMIO address. A consumer that built a tty
//! backend from the shim would poke the wrong ports, so the registry
//! now carries the real base and the MMIO exclusion is gone.
//!
//! The base names the port. An MMIO entry also carries the window its
//! probe claimed (`regs`): the kernel maps no MMIO at its physical
//! address, so a consumer that rebuilds a handle from an entry uses that
//! window, and an MMIO entry without one cannot be driven.

extern crate alloc;

use alloc::vec::Vec;
use narf_bus::MmioRegion;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbArc;

use crate::uart_8250::{Uart8250, UartBase};

/// Which UART hardware family a registry entry describes.
///
/// The registry publishes descriptors only; consumers rebuild a
/// handle from the entry. A PL011 and an 8250 share the data
/// register at offset 0 but nothing else, so a consumer that
/// rebuilt a PL011 entry as an 8250 would poll the wrong status
/// register (LSR at +5 instead of FR at +0x18) — the kind tells it
/// which handle to build.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UartFamily {
    /// 8250/16550-family UART: ISA COM, PCI serial, Intel LPSS,
    /// ACPI PNP0501. Byte I/O, LSR at offset +5.
    Uart8250,
    /// ARM PrimeCell PL011 UART: MMIO, 32-bit registers, FR at
    /// offset 0x18. See `crate::pl011`.
    Pl011,
    /// BCM2835/BCM2711 mini-UART: MMIO, 16550 layout at
    /// 4-byte stride for the first eight registers, then
    /// CNTL/STAT/BAUD extras a plain 8250 handle would
    /// misprogram (the divisor is the BAUD register, not
    /// DLAB). See `crate::bcm2835_aux_uart`.
    Bcm2835Aux,
    /// Samsung Exynos UART: MMIO, 32-bit registers,
    /// UTRSTAT at offset 0x10, UBRDIV/UFRACVAL baud
    /// divisor. See `crate::exynos_uart`.
    Exynos,
}

/// Registered UART descriptor.
#[derive(Clone, Debug)]
pub struct UartInfo {
    /// Register-file base: I/O port for legacy/PCI I/O-space ports,
    /// physical MMIO address for PCI MMIO and Intel LPSS ports.
    pub base: UartBase,
    /// Register stride (log2). 0 = 1 byte, 2 = 4 bytes (LPSS).
    pub reg_shift: u8,
    /// Input clock frequency in Hz the probe programmed against;
    /// 0 when the platform states no rate (a devicetree PL011 whose
    /// clock provider carries no `clock-frequency`).
    pub clock_hz: u32,
    /// IRQ line (ISA-style), if assigned.
    pub irq: Option<u8>,
    /// Human-readable name (e.g. "COM1").
    pub name: &'static str,
    /// Baud rate currently programmed; 0 when the probe did not
    /// program the port and does not know its rate.
    pub baud: u32,
    /// Which UART hardware family this entry describes — the
    /// handle a consumer rebuilds from it.
    pub kind: UartFamily,
    /// The register window the port's probe claimed. `None` for a
    /// port-I/O UART; an MMIO entry without one cannot be driven.
    pub regs: Option<MmioRegion>,
}

/// The power of a port that sleeps while nobody has it open (`uart_change_pm`).
pub trait PortPower: Send + Sync {
    /// The port runs when this returns.
    fn get(&self);
    fn put(&self);
}

type Powered = (UartBase, TcbArc<dyn PortPower>);
static POWER: SharedRegistryLock<Vec<Powered>> = SharedRegistryLock::new(Vec::new());

/// The port whose handles have the address `base` needs `power` to be used.
pub fn set_power(base: UartBase, power: TcbArc<dyn PortPower>) {
    POWER.lock().push((base, power));
}

fn power(uart: &Uart8250) -> Option<TcbArc<dyn PortPower>> {
    let ports = POWER.lock();
    let port = ports.iter().find(|(base, _)| *base == uart.base);
    port.map(|(_, power)| power.clone())
}

/// A user of the port `uart` came, who has not accessed it yet: a handle from
/// [`Uart8250::from_entry`] may be of a port that sleeps. It may wait for the
/// port's power.
pub fn opened(uart: &Uart8250) {
    if let Some(power) = power(uart) {
        power.get();
    }
}

/// A user of [`opened`] went.
pub fn closed(uart: &Uart8250) {
    if let Some(power) = power(uart) {
        power.put();
    }
}

static REGISTRY: IrqSafeSpinLock<Vec<UartInfo>> = IrqSafeSpinLock::new(Vec::new());

/// Register a UART device.
pub fn register(info: UartInfo) {
    REGISTRY.lock().push(info);
}

/// Drop the entry at `base` published under `name`, if any (a
/// loadable module's port on unload). Name+base both must match, so
/// one publisher cannot withdraw another's entry at the same base.
pub fn unregister(base: UartBase, name: &str) {
    REGISTRY
        .lock()
        .retain(|u| !(u.base == base && u.name == name));
}

/// Return a snapshot of all registered UARTs.
pub fn uarts() -> Vec<UartInfo> {
    let g = REGISTRY.lock();
    g.clone()
}

/// Number of registered UARTs.
pub fn count() -> usize {
    REGISTRY.lock().len()
}
