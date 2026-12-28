// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI PNP0501 UART enumeration.
//!
//! Reference: `linux/drivers/tty/serial/8250/8250_acpi.c`
//! (Heikki Krogerus, Andy Shevchenko — GPL-2.0-or-later).
//! ACPI PNPID "PNP0501" is the standard PC COM port device ID.
//!
//! ## Discovery
//!
//! `narf_aml::pnp::pnp_devices` walks the AML namespace for devices
//! whose `_HID` equals "PNP0501" and evaluates `_CRS` (Current
//! Resource Settings) to get the I/O base address and IRQ for each.
//! This module converts each result to a `Uart8250` entry in the
//! serial registry.
//!
//! The SPCR table's console UART is registered here too
//! (`register_spcr_uart`, #3222): on an ACPI-booted aarch64
//! machine there may be no AML PNP0501 device and no devicetree,
//! so SPCR is the only description of the firmware console port
//! (Linux `drivers/acpi/spcr.c` `acpi_parse_spcr`).
//!
//! Non-legacy ports (PCI serial cards) use a class-code match
//! (PCI class 0x07 / subclass 0x00 / prog-if 0x02) — that path
//! lands when the PCI driver framework supports class-code probing.

use crate::registry;
use crate::serdev::{self, ControllerNode};
use crate::uart_8250::{claim_port, Uart8250, UartBase, UART_CLOCK_HZ};

/// ACPI PNP ID for standard COM ports.
pub const PNP_COM_ID: &str = "PNP0501";

/// Registry name for ACPI-enumerated UARTs.
const ACPI_UART_NAME: &str = "acpi-pnp0501";

/// Walk the ACPI namespace for PNP0501 devices and register any found
/// UART ports.
///
/// Graceful fallback: when the AML namespace hasn't been built yet
/// (Stage::Subsys runs before Stage::Acpi on some init orderings)
/// `pnp_devices` returns an empty list and this is a no-op apart
/// from the banner. Devices whose I/O base is already registered
/// (the legacy probe claims COM1–COM4 first) are skipped so one
/// physical port never gets two registry entries.
pub fn enumerate_acpi_uarts() {
    use core::fmt::Write as _;
    let mut found = 0usize;
    for dev in narf_aml::pnp::pnp_devices(PNP_COM_ID) {
        let Some(base) = dev.io_base else {
            continue;
        };
        // Also for a port the legacy probe has: this is its companion.
        serdev::controller_add(UartBase::Io(base), ControllerNode::Acpi(dev.path.clone()));
        if registry::uarts()
            .iter()
            .any(|u| u.base == UartBase::Io(base))
        {
            continue;
        }
        let Some(ports) = claim_port(base) else {
            continue;
        };
        let mut uart = Uart8250::new(base, dev.irq);
        if !uart.init(115_200) {
            continue;
        }
        ports.keep();
        let _ = writeln!(
            narf_console::Writer,
            "  serial-acpi: {} at 0x{:03X} irq={:?} {:?}",
            PNP_COM_ID,
            base,
            dev.irq,
            uart.uart_type
        );
        registry::register(registry::UartInfo {
            base: UartBase::Io(base),
            reg_shift: 0,
            clock_hz: UART_CLOCK_HZ,
            irq: dev.irq,
            name: ACPI_UART_NAME,
            baud: 115_200,
            kind: registry::UartFamily::Uart8250,
            regs: None,
        });
        found += 1;
    }
    if found == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "  serial-acpi: no {} UARTs enumerated",
            PNP_COM_ID
        );
    }
    register_aml_pl011s();
    register_spcr_uart();
}

/// AML device discovery for the ARM PL011 (`ARMH0011`, #3222):
/// on an ACPI-booted aarch64 machine the DSDT describes the UART
/// as an AML device with an MMIO `_CRS` window + GSI, not as a
/// PNP0501 I/O port. Register each present one (the registry
/// dedupes by base, so the SPCR registration after this and any
/// DT registration of the same port stay single). Clock 0: AML
/// states no UARTCLK here and none is invented.
pub fn register_aml_pl011s() {
    #[cfg(target_arch = "aarch64")]
    {
        use core::fmt::Write as _;
        for dev in narf_aml::pnp::acpi_devices("ARMH0011") {
            let Some(base) = dev.mmio_base else {
                continue;
            };
            // SPCR names the console port.
            if narf_acpi::spcr_info().is_none_or(|spcr| spcr.base != base) {
                serdev::controller_add(
                    UartBase::Mmio(narf_memory::PhysAddr::new(base)),
                    ControllerNode::Acpi(dev.path.clone()),
                );
            }
            if crate::pl011::register_pl011(
                base,
                crate::pl011::PL011_MAP_LEN,
                0,
                115_200,
                "acpi-armh0011",
            ) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  serial-acpi: ARMH0011 PL011 at {base:#x} gsi={:?} ({})",
                    dev.gsi,
                    dev.path
                );
            }
        }
    }
}

/// SPCR interface types NARF can drive (ACPI DBG2 subtype space,
/// shared with SPCR): full 16550, 16550 subset, ARM PL011.
/// Anything else is refused by name rather than guessed at.
pub const SPCR_IFACE_16550: u8 = 0x00;
pub const SPCR_IFACE_16550_SUBSET: u8 = 0x01;
pub const SPCR_IFACE_PL011: u8 = 0x03;
/// GAS address-space ids: system memory / system I/O.
pub const GAS_SYSTEM_MEMORY: u8 = 0;
pub const GAS_SYSTEM_IO: u8 = 1;

/// What an SPCR entry describes, in registry terms.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpcrUart {
    /// I/O-space 16550 at `base`, firmware baud (0 = preconfigured).
    Io16550 { base: u16, baud: u32 },
    /// MMIO PL011 at `base`, firmware baud (0 = preconfigured).
    MmioPl011 { base: u64, baud: u32 },
}

/// SPCR baud-rate code to baud (Linux `acpi_parse_spcr`): 0 is
/// the preconfigured state, 3/4/6/7 are 9600/19200/57600/115200;
/// every other code is refused, not approximated.
pub fn spcr_baud(code: u8) -> Option<u32> {
    match code {
        0 => Some(0),
        3 => Some(9_600),
        4 => Some(19_200),
        6 => Some(57_600),
        7 => Some(115_200),
        _ => None,
    }
}

/// Classify an SPCR entry. `None` for an interface type, address
/// space, base, or baud code NARF cannot honour truthfully —
/// notably MMIO 16550 (register stride is not in SPCR, so a
/// registry entry would guess) and I/O-space PL011.
pub fn classify_spcr(info: narf_acpi::SpcrInfo) -> Option<SpcrUart> {
    let baud = spcr_baud(info.baud_code)?;
    if info.base == 0 {
        return None;
    }
    match (info.iface, info.addr_space_id) {
        (SPCR_IFACE_16550 | SPCR_IFACE_16550_SUBSET, GAS_SYSTEM_IO) => {
            let base = u16::try_from(info.base).ok()?;
            Some(SpcrUart::Io16550 { base, baud })
        }
        (SPCR_IFACE_PL011, GAS_SYSTEM_MEMORY) => Some(SpcrUart::MmioPl011 {
            base: info.base,
            baud,
        }),
        _ => None,
    }
}

/// Register the SPCR console UART, when boot parsed one
/// (`narf_acpi::spcr_info`) and no earlier probe claimed the
/// same base. Registration only: the firmware line settings are
/// kept, exactly as the DT PL011 registration keeps them.
pub fn register_spcr_uart() {
    use core::fmt::Write as _;
    let Some(info) = narf_acpi::spcr_info() else {
        return;
    };
    let Some(uart) = classify_spcr(info) else {
        let _ = writeln!(
            narf_console::Writer,
            "  serial-acpi: SPCR iface={} space={} base={:#x} baud_code={} not registrable",
            info.iface,
            info.addr_space_id,
            info.base,
            info.baud_code
        );
        return;
    };
    match uart {
        SpcrUart::Io16550 { base, baud } => {
            if registry::uarts()
                .iter()
                .any(|u| u.base == UartBase::Io(base))
            {
                return;
            }
            let Some(ports) = claim_port(base) else {
                return;
            };
            let irq = u8::try_from(info.gsi).ok().filter(|_| info.gsi != 0);
            let mut port = Uart8250::new(base, irq);
            if !port.init(if baud == 0 { 115_200 } else { baud }) {
                return;
            }
            ports.keep();
            registry::register(registry::UartInfo {
                base: UartBase::Io(base),
                reg_shift: 0,
                clock_hz: UART_CLOCK_HZ,
                irq,
                name: "acpi-spcr",
                baud,
                kind: registry::UartFamily::Uart8250,
                regs: None,
            });
            let _ = writeln!(
                narf_console::Writer,
                "  serial-acpi: SPCR 16550 at 0x{base:03X} baud={baud}"
            );
        }
        SpcrUart::MmioPl011 { base, baud } => {
            #[cfg(target_arch = "aarch64")]
            {
                // Clock 0: SPCR states no UARTCLK and none is
                // invented; the firmware baud stands.
                if crate::pl011::register_pl011(
                    base,
                    crate::pl011::PL011_MAP_LEN,
                    0,
                    baud,
                    "acpi-spcr",
                ) {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  serial-acpi: SPCR PL011 at {base:#x} baud={baud}"
                    );
                }
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let _ = (base, baud);
            }
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod spcr_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn info(iface: u8, space: u8, base: u64, baud_code: u8) -> narf_acpi::SpcrInfo {
        narf_acpi::SpcrInfo {
            iface,
            base,
            addr_space_id: space,
            gsi: 33,
            baud_code,
            pci_device_id: 0,
        }
    }

    fn smoke_spcr_classification() -> TestResult {
        // QEMU virt / SBSA shape: PL011 MMIO at 115200.
        if classify_spcr(info(3, 0, 0x0900_0000, 7))
            != Some(SpcrUart::MmioPl011 {
                base: 0x0900_0000,
                baud: 115_200,
            })
        {
            return TestResult::Fail("SPCR PL011 classification wrong");
        }
        // PC shape: 16550 in I/O space, preconfigured baud.
        if classify_spcr(info(0, 1, 0x3f8, 0))
            != Some(SpcrUart::Io16550 {
                base: 0x3f8,
                baud: 0,
            })
        {
            return TestResult::Fail("SPCR 16550 classification wrong");
        }
        if classify_spcr(info(1, 1, 0x2f8, 3))
            != Some(SpcrUart::Io16550 {
                base: 0x2f8,
                baud: 9_600,
            })
        {
            return TestResult::Fail("SPCR subset/baud classification wrong");
        }
        // Refusals: MMIO 16550 (stride unknown), I/O PL011,
        // unknown iface, zero base, unlisted baud code, I/O
        // base past the 16-bit port space.
        for bad in [
            info(0, 0, 0x0900_0000, 7),
            info(3, 1, 0x3f8, 7),
            info(0x0d, 0, 0x0900_0000, 7),
            info(3, 0, 0, 7),
            info(3, 0, 0x0900_0000, 5),
            info(0, 1, 0x1_0000, 7),
        ] {
            if classify_spcr(bad).is_some() {
                return TestResult::Fail("unregistrable SPCR accepted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/serial/probe", smoke_spcr_classification);
}
