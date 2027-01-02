// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015 Intel Corporation
// Linux sources for portions of this file:
// - drivers/bluetooth/hci_bcm.c (GPL-2.0-or-later): bcm_acpi_match,
//   bcm_resource, bcm_acpi_probe, acpi_bcm_int_first_gpios,
//   acpi_bcm_int_last_gpios, bcm_gpio_set_power, bcm_serdev_probe.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/bluetooth/hci_bcm.c
//   Original authors: Intel Corporation
// Modified for NARF (Rust rewrite). 2026-12-22.
// Linux kernel credits: see LICENSES.md.

//! The serdev drivers that bind Bluetooth controllers behind a UART.
//!
//! The serdev core creates a device for each chip the Devicetree or the
//! ACPI tables place behind a UART. Two drivers take the Bluetooth ones and
//! put an H4 transport on the port:
//!
//! - `bluetooth-h4`, a Devicetree node [`discovery_bind_baud`] accepts;
//! - `hci_bcm`, the Broadcom ACPI IDs, at the rate of the device's
//!   `UartSerialBus`, once the `shutdown` and `device-wakeup` GPIOs of its
//!   `_CRS` are driven high.
//!
//! A UART named by `bt-h5=` stays with H5, and with `bt-h4=` the operator
//! picks the port, so [`register`] is not called at all.
//!
//! LINUX-GAP: no firmware patch, no switch to the faster operating rate
//! and no host-wake runtime PM for Broadcom; the GPIOs, clocks and
//! supplies of a Devicetree node are not driven; the ACPI Bluetooth chips
//! that need H5, IBS or a vendor download first (Realtek, Qualcomm, Intel)
//! have no driver here.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_aml::resource::ResourceItem;
use narf_aml::serial_bus::resolve_resource_source;
use narf_bus::ProbeError;
use narf_drivers_gpio::{GpioController, GpioDirection, GpioError};
use narf_drivers_serial::registry::UartInfo;
use narf_drivers_serial::serdev::{self, SerdevDevice, SerdevDriver};

use crate::h4_transport::{bind_entry, discovery_bind_baud};

/// `bcm_acpi_match`.
const BCM_ACPI_IDS: &[&str] = &[
    "BCM2E00", "BCM2E01", "BCM2E02", "BCM2E03", "BCM2E04", "BCM2E05", "BCM2E06", "BCM2E07",
    "BCM2E08", "BCM2E09", "BCM2E0A", "BCM2E0B", "BCM2E0C", "BCM2E0D", "BCM2E0E", "BCM2E0F",
    "BCM2E10", "BCM2E11", "BCM2E12", "BCM2E13", "BCM2E14", "BCM2E15", "BCM2E16", "BCM2E17",
    "BCM2E18", "BCM2E19", "BCM2E1A", "BCM2E1B", "BCM2E1C", "BCM2E1D", "BCM2E1F", "BCM2E20",
    "BCM2E21", "BCM2E22", "BCM2E23", "BCM2E24", "BCM2E25", "BCM2E26", "BCM2E27", "BCM2E28",
    "BCM2E29", "BCM2E2A", "BCM2E2B", "BCM2E2C", "BCM2E2D", "BCM2E2E", "BCM2E2F", "BCM2E30",
    "BCM2E31", "BCM2E32", "BCM2E33", "BCM2E34", "BCM2E35", "BCM2E36", "BCM2E37", "BCM2E38",
    "BCM2E39", "BCM2E3A", "BCM2E3B", "BCM2E3C", "BCM2E3D", "BCM2E3E", "BCM2E3F", "BCM2E40",
    "BCM2E41", "BCM2E42", "BCM2E43", "BCM2E44", "BCM2E45", "BCM2E46", "BCM2E47", "BCM2E48",
    "BCM2E49", "BCM2E4A", "BCM2E4B", "BCM2E4C", "BCM2E4D", "BCM2E4E", "BCM2E4F", "BCM2E50",
    "BCM2E51", "BCM2E52", "BCM2E53", "BCM2E54", "BCM2E55", "BCM2E56", "BCM2E57", "BCM2E58",
    "BCM2E59", "BCM2E5A", "BCM2E5B", "BCM2E5C", "BCM2E5D", "BCM2E5E", "BCM2E5F", "BCM2E60",
    "BCM2E61", "BCM2E62", "BCM2E63", "BCM2E64", "BCM2E65", "BCM2E66", "BCM2E67", "BCM2E68",
    "BCM2E69", "BCM2E6B", "BCM2E6D", "BCM2E6E", "BCM2E6F", "BCM2E70", "BCM2E71", "BCM2E72",
    "BCM2E73", "BCM2E74", "BCM2E75", "BCM2E76", "BCM2E77", "BCM2E78", "BCM2E79", "BCM2E7A",
    "BCM2E7B", "BCM2E7C", "BCM2E7D", "BCM2E7E", "BCM2E7F", "BCM2E80", "BCM2E81", "BCM2E82",
    "BCM2E83", "BCM2E84", "BCM2E85", "BCM2E86", "BCM2E87", "BCM2E88", "BCM2E89", "BCM2E8A",
    "BCM2E8B", "BCM2E8C", "BCM2E8D", "BCM2E8E", "BCM2E90", "BCM2E92", "BCM2E93", "BCM2E94",
    "BCM2E95", "BCM2E96", "BCM2E97", "BCM2E98", "BCM2E99", "BCM2E9A", "BCM2E9B", "BCM2E9C",
    "BCM2E9D", "BCM2E9F", "BCM2EA0", "BCM2EA1", "BCM2EA2", "BCM2EA3", "BCM2EA4", "BCM2EA5",
    "BCM2EA6", "BCM2EA7", "BCM2EA8", "BCM2EA9", "BCM2EAA", "BCM2EAB", "BCM2EAC",
];

/// `usleep_range(100000, 120000)` after either change: the chip powers off,
/// or powers on and leaves reset.
const BCM_POWER_NS: u64 = 100_000_000;

/// A Devicetree Bluetooth module on plain H4.
pub const H4_DRIVER: SerdevDriver = SerdevDriver {
    name: "bluetooth-h4",
    matches: |dev| of_baud(dev).is_some(),
    probe: probe_of,
};

/// `bcm_serdev_driver`, for ACPI devices.
pub const BCM_DRIVER: SerdevDriver = SerdevDriver {
    name: "hci_bcm",
    matches: |dev| dev.matches(BCM_ACPI_IDS, &[]),
    probe: probe_bcm,
};

/// Register the drivers. Returns how many devices they bound.
/// Nitrous first: its port belongs to the sequencing model
/// (#5694), never to plain H4 discovery.
pub fn register() -> usize {
    crate::nitrous_serdev::register()
        + serdev::register_driver(H4_DRIVER)
        + serdev::register_driver(BCM_DRIVER)
}

fn of_baud(dev: &SerdevDevice) -> Option<u32> {
    let child = dev.of_child()?;
    let compatible: Vec<&str> = child.compatible.iter().map(String::as_str).collect();
    discovery_bind_baud(&compatible, child.u32("max-speed"))
}

/// The device's UART, unless `bt-h5=` names it.
fn uart_of(dev: &SerdevDevice) -> Result<UartInfo, ProbeError> {
    let uart = dev
        .uart()
        .ok_or(ProbeError::Other("the UART is not registered"))?;
    if crate::h5_transport::boot_bind_name(narf_boot::args()) == Some(uart.name) {
        return Err(ProbeError::NotForThisDriver);
    }
    Ok(uart)
}

fn bind(uart: &UartInfo, baud: u32) -> Result<(), ProbeError> {
    match bind_entry(uart, baud) {
        Ok(_) => Ok(()),
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  bluetooth: no H4 on {} ({e:?})",
                uart.name
            );
            Err(ProbeError::BadDevice)
        }
    }
}

fn probe_of(dev: &Arc<SerdevDevice>) -> Result<(), ProbeError> {
    let baud = of_baud(dev).ok_or(ProbeError::NotForThisDriver)?;
    bind(&uart_of(dev)?, baud)
}

fn probe_bcm(dev: &Arc<SerdevDevice>) -> Result<(), ProbeError> {
    let acpi = dev.acpi().ok_or(ProbeError::NotForThisDriver)?;
    let baud = dev
        .acpi_baud()
        .filter(|&baud| baud != 0)
        .ok_or(ProbeError::BadDevice)?;
    let uart = uart_of(dev)?;
    let gpios = bcm_gpios(&acpi.resources);
    // Both lines have to resolve before either is driven.
    let shutdown = line(&acpi.handle, gpios.shutdown)?;
    let device_wakeup = line(&acpi.handle, gpios.device_wakeup)?;
    power_on(&[shutdown, device_wakeup]).map_err(|_| ProbeError::BadDevice)?;
    bind(&uart, baud)
}

/// A GPIO by the `ResourceSource` that names its controller.
type GpioRef<'a> = (&'a str, u16);

/// The output GPIOs of a Broadcom `_CRS`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct BcmGpios<'a> {
    shutdown: Option<GpioRef<'a>>,
    device_wakeup: Option<GpioRef<'a>>,
}

/// `bcm_acpi_probe`'s mapping. The GPIOs are device wakeup, shutdown, host
/// wakeup, unless the first one is the host wakeup interrupt: then device
/// wakeup and shutdown follow it.
fn bcm_gpios(resources: &[ResourceItem]) -> BcmGpios<'_> {
    let has_irq = resources.iter().any(|item| match item {
        ResourceItem::Irq { mask, .. } => *mask != 0,
        ResourceItem::ExtendedIrq { gsis, .. } => !gsis.is_empty(),
        _ => false,
    });
    // `None` holds the place of an interrupt, which is never driven.
    let gpios: Vec<Option<GpioRef<'_>>> = resources
        .iter()
        .filter_map(|item| match item {
            ResourceItem::GpioIo {
                pins,
                resource_source,
                ..
            } => Some(pins.first().map(|&pin| (resource_source.as_str(), pin))),
            ResourceItem::GpioInt { .. } => Some(None),
            _ => None,
        })
        .collect();
    let at = |index: usize| gpios.get(index).copied().flatten();
    if !has_irq && gpios.first() == Some(&None) {
        BcmGpios {
            device_wakeup: at(1),
            shutdown: at(2),
        }
    } else {
        BcmGpios {
            device_wakeup: at(0),
            shutdown: at(1),
        }
    }
}

type Line = Option<(Arc<dyn GpioController>, u16)>;

/// The controller and pin of `gpio`; `None` when the device has no such
/// line. A controller that has not registered leaves the device unbound.
fn line(scope: &str, gpio: Option<GpioRef<'_>>) -> Result<Line, ProbeError> {
    let Some((source, pin)) = gpio else {
        return Ok(None);
    };
    let controller = resolve_resource_source(scope, source)
        .and_then(|path| narf_drivers_gpio::registry::find(&path))
        .ok_or(ProbeError::Other("its GPIO controller is not registered"))?;
    if pin >= controller.pin_count() {
        return Err(ProbeError::BadDevice);
    }
    Ok(Some((controller, pin)))
}

/// `bcm_get_resources` requests the lines low, then `bcm_gpio_set_power`
/// drives shutdown and device wakeup high, in that order.
fn power_on(lines: &[Line; 2]) -> Result<(), GpioError> {
    if lines.iter().all(Option::is_none) {
        return Ok(());
    }
    for (controller, pin) in lines.iter().flatten() {
        match controller.set_direction(*pin, GpioDirection::Output) {
            // Firmware fixed the direction.
            Ok(()) | Err(GpioError::Unsupported) => {}
            Err(e) => return Err(e),
        }
        controller.set_pin(*pin, false)?;
    }
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(BCM_POWER_NS));
    for (controller, pin) in lines.iter().flatten() {
        controller.set_pin(*pin, true)?;
    }
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(BCM_POWER_NS));
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "serdev_driver_tests.rs"]
mod tests;
