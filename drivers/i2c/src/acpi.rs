// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI I2C enumeration: drivers/i2c/i2c-core-acpi.c
// (i2c_acpi_register_devices, i2c_acpi_add_device, i2c_acpi_get_info,
// i2c_acpi_do_lookup, i2c_acpi_fill_info, i2c_acpi_register_device,
// i2c_acpi_get_irq, i2c_acpi_add_irq_resource) and drivers/acpi/scan.c
// (acpi_device_enumeration_by_parent, acpi_dev_ready_for_enumeration).
// Linux kernel credits: see LICENSES.md.

//! I2C clients for ACPI devices.
//!
//! When an adapter with an ACPI companion registers,
//! [`register_devices`] creates a client for every ACPI device whose
//! first usable `I2cSerialBus` resource names that companion
//! (`i2c_acpi_register_devices`). A device is skipped as Linux skips it:
//! not present and not functional, `LNXVIDEO`, one of the ids
//! `acpi_device_enumeration_by_parent` leaves to a platform driver, or
//! one that already has a client. The client is named after the ACPI
//! device and bound to it; its interrupt is the first `Interrupt` / `IRQ`
//! descriptor in `_CRS`, else the first `GpioInt` (`i2c_acpi_get_irq`).
//!
//! The `_CRS` of every device is evaluated once, the first time an
//! adapter with a companion registers, with no lock held; `_STA` is the
//! value the namespace scan recorded.
//!
//! LINUX-GAP: no `_DEP` (`honor_deps`) wait; a 10-bit address gets no
//! client (the core addresses 7-bit targets only); a `PRP0001` device is
//! named after its ACPI device, not its `compatible`; the DMI
//! `acpi_quirk_skip_i2c_client_enumeration` table is not ported.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_aml::acpi_scan::{AcpiDevice, BusType};
use narf_aml::resource::ResourceItem;
use narf_lib::sync::IrqSafeSpinLock;

use crate::client::{AcpiBoardInfo, AcpiIrq};
use crate::registry::I2cAdapter;

/// `ignore_serial_bus_ids` (`acpi_device_enumeration_by_parent`): devices
/// with `SerialBus` resources that a platform driver enumerates instead
/// (serial-multi-instantiate and the like).
const IGNORE_SERIAL_BUS_IDS: [&str; 16] = [
    "AWDZ8399", "BSG1160", "BSG2150", "CSC3551", "CSC3554", "CSC3556", "CSC3557", "INT33FE",
    "INT3515", "TXNW2781", "CLSA0100", "CLSA0101", "CLSA0102", "MSHW0028", "BCM4752", "LNV4752",
];

/// `ACPI_VIDEO_HID` (`acpi_dev_is_video_device`).
const ACPI_VIDEO_HID: &str = "LNXVIDEO";

/// One ACPI device `i2c_acpi_do_lookup` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiI2cDevice {
    /// The adapter's companion the `I2cSerialBus` names
    /// (`lookup.adapter_handle`).
    pub adapter: String,
    /// `I2cSerialBus` `SlaveAddress`.
    pub addr: u16,
    /// `AccessMode` is 10-bit (`I2C_CLIENT_TEN`).
    pub ten_bit: bool,
    /// `ConnectionSpeed`.
    pub speed: u32,
    /// Name, companion and interrupt.
    pub info: AcpiBoardInfo,
}

static DEVICES: IrqSafeSpinLock<Option<Arc<Vec<AcpiI2cDevice>>>> = IrqSafeSpinLock::new(None);

/// A NameSeg as the namespace stores it: trailing `_` padding dropped.
fn seg(s: &str) -> &str {
    let t = s.trim_end_matches('_');
    if t.is_empty() {
        &s[..1.min(s.len())]
    } else {
        t
    }
}

/// `acpi_get_handle(scope, path)` as a namespace path: `path` absolute or
/// relative to `scope` (`^` climbs, no search up the tree), `None` when no
/// such object exists.
pub fn resolve_resource_source(scope: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let rest = match path.strip_prefix('\\') {
        Some(abs) => abs,
        None => {
            parts.extend(
                scope
                    .trim_start_matches('\\')
                    .split('.')
                    .filter(|s| !s.is_empty()),
            );
            let mut rel = path;
            while let Some(up) = rel.strip_prefix('^') {
                parts.pop()?;
                rel = up;
            }
            rel
        }
    };
    parts.extend(rest.split('.').filter(|s| !s.is_empty()).map(seg));
    if parts.is_empty() {
        return None;
    }
    let mut out = String::from("\\");
    out.push_str(&parts.join("."));
    narf_aml::find_node(&out).map(|_| out)
}

/// `i2c_acpi_add_irq_resource`, then `acpi_dev_gpio_irq_wake_get(adev, 0)`.
pub fn irq_from_resources(items: &[ResourceItem]) -> Option<AcpiIrq> {
    let first_interrupt = items.iter().find_map(|item| match item {
        ResourceItem::Irq { mask, flags } if *mask != 0 => Some(AcpiIrq::Gsi {
            gsi: mask.trailing_zeros(),
            // IRQ descriptor information byte, bit 5: Wake Capability.
            wake_capable: flags.is_some_and(|f| f & 0x20 != 0),
        }),
        // Extended Interrupt flags: bit 0 consumer, bit 4 Wake Capability.
        ResourceItem::ExtendedIrq { flags, gsis } if flags & 0x01 != 0 => {
            gsis.first().map(|&gsi| AcpiIrq::Gsi {
                gsi,
                wake_capable: flags & 0x10 != 0,
            })
        }
        _ => None,
    });
    first_interrupt.or_else(|| {
        items.iter().find_map(|item| match item {
            ResourceItem::GpioInt {
                pins,
                resource_source,
                wake,
                ..
            } => pins.first().map(|&pin| AcpiIrq::Gpio {
                controller: resource_source.clone(),
                pin,
                wake_capable: *wake,
            }),
            _ => None,
        })
    })
}

/// `i2c_acpi_do_lookup` for `dev` with its `_CRS` decoded as `items`, and
/// `resolve` standing in for `acpi_get_handle`: the device's first
/// `I2cSerialBus` whose `ResourceSource` resolves and whose address is not
/// zero. `None` for a device Linux does not enumerate on I2C.
pub fn lookup(
    dev: &AcpiDevice,
    items: &[ResourceItem],
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<AcpiI2cDevice> {
    if !enumerable(dev) {
        return None;
    }
    let handle = dev.handle.as_deref()?;
    let (adapter, addr, ten_bit, speed) = items.iter().find_map(|item| match item {
        ResourceItem::I2cSerialBus {
            slave_address,
            addr_10bit,
            connection_speed,
            resource_source,
            ..
        } if *slave_address != 0 => resolve(handle, resource_source)
            .map(|adapter| (adapter, *slave_address, *addr_10bit, *connection_speed)),
        _ => None,
    })?;
    Some(AcpiI2cDevice {
        adapter,
        addr,
        ten_bit,
        speed,
        info: AcpiBoardInfo {
            name: dev.name.clone(),
            handle: String::from(handle),
            irq: irq_from_resources(items),
        },
    })
}

/// The checks before `_CRS`: a `Device` object, present or functional
/// (`acpi_dev_ready_for_enumeration`), not `LNXVIDEO`, not left to a
/// platform driver (`ignore_serial_bus_ids`).
fn enumerable(dev: &AcpiDevice) -> bool {
    dev.bus_type == BusType::Device
        && dev.handle.is_some()
        && dev.status & 0x9 != 0
        && !dev
            .ids
            .iter()
            .any(|id| id == ACPI_VIDEO_HID || IGNORE_SERIAL_BUS_IDS.contains(&id.as_str()))
}

/// Every ACPI device with a usable `I2cSerialBus`, from the namespace
/// scan; `_CRS` runs on the first call only (with no lock held).
pub fn devices() -> Arc<Vec<AcpiI2cDevice>> {
    if let Some(found) = DEVICES.lock().clone() {
        return found;
    }
    let scanned = narf_aml::acpi_scan::acpi_bus_scan();
    let found: Vec<AcpiI2cDevice> = scanned
        .iter()
        .filter(|dev| enumerable(dev))
        .filter_map(|dev| {
            let items = narf_aml::prt_crs::evaluate_crs_for(dev.handle.as_deref()?).ok()?;
            lookup(dev, &items, resolve_resource_source)
        })
        .collect();
    DEVICES.lock().get_or_insert(Arc::new(found)).clone()
}

/// `i2c_acpi_register_devices(adapter)`: a client for each device in
/// `devices` behind `adapter`'s ACPI companion that has none yet. Nothing
/// for an adapter without a companion.
pub fn register_devices_from(adapter: &Arc<I2cAdapter>, devices: &[AcpiI2cDevice]) {
    let Some(companion) = adapter.bus().acpi_companion() else {
        return;
    };
    for dev in devices.iter().filter(|d| d.adapter == companion) {
        // acpi_device_enumerated: one client per ACPI device.
        if crate::client::find_acpi_client(&dev.info.handle).is_some() {
            continue;
        }
        let addr = match u8::try_from(dev.addr) {
            Ok(a) if !dev.ten_bit => a,
            _ => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-{}: {}: 10-bit or wide address {:#x}, no client",
                    adapter.nr(),
                    dev.info.handle,
                    dev.addr
                );
                continue;
            }
        };
        // i2c_new_client_device failing (-EINVAL, -EBUSY) leaves the
        // device without a client.
        if let Err(e) = crate::client::new_acpi_client_device(adapter.bus(), addr, dev.info.clone())
        {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-{}: {}: no client at {:#04x} ({:?})",
                adapter.nr(),
                dev.info.handle,
                addr,
                e
            );
        }
    }
}

/// `i2c_acpi_register_devices(adapter)` over the whole namespace.
pub fn register_devices(adapter: &Arc<I2cAdapter>) {
    if adapter.bus().acpi_companion().is_none() {
        return;
    }
    register_devices_from(adapter, &devices());
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_tests.rs"]
mod tests;
