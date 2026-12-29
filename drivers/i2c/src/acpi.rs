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
//! value the namespace scan recorded. A selected device owner that runs
//! `_INI` later can pass its refreshed resources to [`register_device`];
//! a zero address in the early snapshot must not permanently hide it.
//!
//! LINUX-GAP: no `_DEP` (`honor_deps`) wait; a 10-bit address gets no
//! client (the core addresses 7-bit targets only); a `PRP0001` device is
//! named after its ACPI device, not its `compatible`; the DMI
//! `acpi_quirk_skip_i2c_client_enumeration` table is not ported.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_aml::acpi_scan::AcpiDevice;
use narf_aml::resource::ResourceItem;
use narf_aml::serial_bus::{self, enumerated_by_parent, SerialBusKind};
pub use narf_aml::serial_bus::{irq_from_resources, resolve_resource_source};
use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};

use crate::client::{AcpiBoardInfo, I2cClient};
use crate::registry::I2cAdapter;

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

static DEVICES: SharedRegistryLock<Option<Arc<Vec<AcpiI2cDevice>>>> = SharedRegistryLock::new(None);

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
    enumerated_by_parent(dev) && dev.present()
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
    let found = with_shared_alloc(|| Arc::new(found.clone()));
    DEVICES.lock().get_or_insert(found).clone()
}

/// `i2c_acpi_register_devices(adapter)`: a client for each device in
/// `devices` behind `adapter`'s ACPI companion that has none yet. Nothing
/// for an adapter without a companion.
pub fn register_devices_from(adapter: &Arc<I2cAdapter>, devices: &[AcpiI2cDevice]) {
    let Some(companion) = adapter.bus().acpi_companion() else {
        return;
    };
    for dev in devices.iter().filter(|d| d.adapter == companion) {
        // acpi_device_enumerated: one device per ACPI node, whichever bus
        // core created it.
        if crate::client::find_acpi_client(&dev.info.handle).is_some()
            || serial_bus::enumerated(&dev.info.handle).is_some()
        {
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
        match crate::client::new_acpi_client_device(adapter.bus(), addr, dev.info.clone()) {
            Ok(_) => {
                serial_bus::set_enumerated(&dev.info.handle, SerialBusKind::I2c);
            }
            Err(e) => {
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
}

/// `i2c_acpi_register_devices(adapter)` over the whole namespace.
pub fn register_devices(adapter: &Arc<I2cAdapter>) {
    if adapter.bus().acpi_companion().is_none() {
        return;
    }
    register_devices_from(adapter, &devices());
}

/// Retry enumeration of one selected device after its owner ran `_INI`.
///
/// `items` must be that device's freshly evaluated `_CRS`. Reuse the
/// scanned ACPI object's stable name, the normal address/IRQ checks and
/// the registered adapter whose companion the resource names. Existing
/// clients are returned unchanged; unrelated devices are not evaluated.
/// Linux runs `_INI` before I2C enumeration (ACPICA nsinit.c); NARF's
/// selected-device initialization can happen later in i2c-hid binding.
pub fn register_device(handle: &str, items: &[ResourceItem]) -> Option<Arc<I2cClient>> {
    if let Some(client) = crate::client::find_acpi_client(handle) {
        return Some(client);
    }
    let scanned = narf_aml::acpi_scan::acpi_bus_scan();
    let index = narf_aml::acpi_scan::find(&scanned, handle)?;
    let mut dev = scanned[index].clone();
    dev.status = narf_aml::device_status(handle).ok()?;
    register_device_from(&dev, items, resolve_resource_source)
}

fn register_device_from(
    dev: &AcpiDevice,
    items: &[ResourceItem],
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<Arc<I2cClient>> {
    let handle = dev.handle.as_deref()?;
    if let Some(client) = crate::client::find_acpi_client(handle) {
        return Some(client);
    }
    let found = lookup(dev, items, resolve)?;
    let adapter = crate::registry::adapters()
        .into_iter()
        .find(|a| a.bus().acpi_companion().as_deref() == Some(found.adapter.as_str()))?;
    register_devices_from(&adapter, core::slice::from_ref(&found));
    crate::client::find_acpi_client(handle)
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_tests.rs"]
mod tests;
