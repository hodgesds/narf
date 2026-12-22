// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2016-2017 Linaro Ltd., Rob Herring <robh@kernel.org>
// Linux sources for portions of this file:
// - drivers/tty/serdev/core.c (GPL-2.0-only): serdev_controller_add,
//   of_serdev_register_devices, acpi_serdev_register_devices,
//   acpi_serdev_parse_resource, acpi_serdev_add_device,
//   serdev_device_add, serdev_device_match.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/tty/serdev/core.c
//   Original authors: Rob Herring
// Modified for NARF (Rust rewrite). 2026-12-22.
// Linux kernel credits: see LICENSES.md.

//! Devices wired to a UART (`serdev`) and the drivers that bind them.
//!
//! A chip behind a UART, such as a Bluetooth controller, cannot be probed
//! for, so firmware describes it. Each UART driver hands its port and the
//! port's firmware node to [`controller_add`]. A port gets one
//! [`SerdevDevice`]:
//!
//! - the first enabled Devicetree child with a `compatible`
//!   (`of_serdev_register_devices`), or
//! - the present ACPI device whose `UartSerialBus` resource names the port
//!   (`acpi_serdev_register_devices`).
//!
//! A port with a device is the driver's: it gets no `/dev/ttyS<N>`
//! ([`owns`]), as Linux gives it none.
//!
//! Ports register while the ACPI namespace is not yet scanned, so devices
//! appear when the first driver registers ([`register_driver`]) or
//! [`enumerate`] is called. Ports added after that get their device at
//! once.
//!
//! The console UART never becomes a controller: its bytes belong to the
//! console.
//!
//! A probe that has to wait for a provider is retried by
//! [`probe_deferred`], which every `narf_bus::probe_all_dt` walk runs.
//!
//! LINUX-GAP: no `/sys/bus/serial`; no DMI table of tablets whose UART
//! devices are bogus (`acpi_quirk_skip_serdev_enumeration`); no Apple
//! `baud` property; PCI UARTs have no companion here, so devices behind
//! them are not found; ports a loadable module publishes are not
//! controllers.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::acpi_scan::AcpiDevice;
use narf_aml::resource::ResourceItem;
use narf_aml::serial_bus::{self, AcpiIdentity, SerialBusKind};
use narf_bus::of_bus::{OfChild, OfNode};
use narf_bus::ProbeError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::registry::{self, UartInfo};
use crate::uart_8250::{UartBase, COM1_BASE};

/// `serdev_acpi_devices_blacklist`.
const ACPI_BLACKLIST: [&str; 2] = ["INT3511", "INT3512"];

/// The firmware node of a UART.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerNode {
    Of(OfNode),
    /// Namespace path of the ACPI companion.
    Acpi(String),
}

/// An ACPI device behind a UART.
#[derive(Clone, Debug)]
pub struct AcpiSerdev {
    /// Namespace path of the UART its `UartSerialBus` names.
    pub controller: String,
    /// `acpi_dev_name(adev)`.
    pub name: String,
    pub handle: String,
    pub identity: AcpiIdentity,
    /// The device's `_CRS`.
    pub resources: Vec<ResourceItem>,
}

/// The firmware node a device came from.
#[derive(Clone, Debug)]
pub enum SerdevFirmware {
    Of(OfChild),
    Acpi(AcpiSerdev),
}

/// One device behind a UART (`struct serdev_device`).
#[derive(Debug)]
pub struct SerdevDevice {
    name: String,
    uart: UartBase,
    firmware: SerdevFirmware,
    /// The bound driver's name.
    driver: IrqSafeSpinLock<Option<&'static str>>,
    /// A probe is running or a driver is bound.
    busy: AtomicBool,
    /// A driver was turned away while `busy` was set: offer the device
    /// again.
    again: AtomicBool,
    /// A probe is waiting for a provider ([`ProbeError::Other`]).
    waiting: AtomicBool,
}

impl SerdevDevice {
    /// `serial<N>-0`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The UART's registry entry.
    pub fn uart(&self) -> Option<UartInfo> {
        registry::uarts().into_iter().find(|u| u.base == self.uart)
    }

    /// The device's Devicetree node and properties.
    pub fn of_child(&self) -> Option<&OfChild> {
        match &self.firmware {
            SerdevFirmware::Of(child) => Some(child),
            SerdevFirmware::Acpi(_) => None,
        }
    }

    /// The device's ACPI companion.
    pub fn acpi(&self) -> Option<&AcpiSerdev> {
        match &self.firmware {
            SerdevFirmware::Acpi(dev) => Some(dev),
            SerdevFirmware::Of(_) => None,
        }
    }

    /// The baud rate of the last `UartSerialBus`
    /// (`sb->default_baud_rate`); `None` for a Devicetree device.
    pub fn acpi_baud(&self) -> Option<u32> {
        self.acpi()?
            .resources
            .iter()
            .rev()
            .find_map(|item| match item {
                ResourceItem::UartSerialBus { baud_rate, .. } => Some(*baud_rate),
                _ => None,
            })
    }

    /// `serdev_device_match`: the ACPI table, then the Devicetree one.
    pub fn matches(&self, acpi_ids: &[&str], of_ids: &[&str]) -> bool {
        match &self.firmware {
            SerdevFirmware::Acpi(dev) => dev.identity.matches(acpi_ids, of_ids),
            SerdevFirmware::Of(child) => child
                .compatible
                .iter()
                .any(|c| of_ids.contains(&c.as_str())),
        }
    }

    /// The name of the driver bound to the device.
    pub fn driver(&self) -> Option<&'static str> {
        *self.driver.lock()
    }
}

/// One serdev driver (`struct serdev_device_driver`).
#[derive(Copy, Clone)]
pub struct SerdevDriver {
    /// Driver name; the registration key.
    pub name: &'static str,
    /// Whether the driver handles the device, usually
    /// [`SerdevDevice::matches`] over its tables.
    pub matches: fn(&SerdevDevice) -> bool,
    pub probe: fn(&Arc<SerdevDevice>) -> Result<(), ProbeError>,
}

impl core::fmt::Debug for SerdevDriver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SerdevDriver")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
struct Controller {
    uart: UartBase,
    node: ControllerNode,
    /// Only one device per controller, as in Linux.
    device: Option<Arc<SerdevDevice>>,
}

/// Indexed by controller number.
static CONTROLLERS: IrqSafeSpinLock<Vec<Controller>> = IrqSafeSpinLock::new(Vec::new());
static DRIVERS: IrqSafeSpinLock<Vec<SerdevDriver>> = IrqSafeSpinLock::new(Vec::new());
/// Set once devices may be created.
static ENUMERATED: AtomicBool = AtomicBool::new(false);
static ACPI_DEVICES: IrqSafeSpinLock<Option<Arc<Vec<AcpiSerdev>>>> = IrqSafeSpinLock::new(None);

/// `serdev_controller_add`: the UART at `uart` is described by `node`.
/// A UART added twice, or the console's COM1, is ignored. May run AML and
/// device probes once devices exist: call it with no spinlock held.
pub fn controller_add(uart: UartBase, node: ControllerNode) {
    if uart == UartBase::Io(COM1_BASE) {
        return;
    }
    let nr = {
        let mut controllers = CONTROLLERS.lock();
        if controllers.iter().any(|c| c.uart == uart) {
            return;
        }
        controllers.push(Controller {
            uart,
            node,
            device: None,
        });
        controllers.len() - 1
    };
    if ENUMERATED.load(Ordering::Acquire) {
        enumerate_controller(nr);
    }
}

/// Create the devices behind every UART added so far; later UARTs get
/// theirs as they are added. Runs AML; call it with no spinlock held.
pub fn enumerate() {
    if ENUMERATED.swap(true, Ordering::AcqRel) {
        return;
    }
    let count = CONTROLLERS.lock().len();
    for nr in 0..count {
        enumerate_controller(nr);
    }
}

fn enumerate_controller(nr: usize) {
    let Some(node) = CONTROLLERS.lock().get(nr).map(|c| c.node.clone()) else {
        return;
    };
    match node {
        ControllerNode::Of(node) => {
            for child in narf_bus::of_bus::available_children(node.blob, &node.path) {
                // A child without a compatible is not a device.
                if !child.compatible.is_empty() {
                    device_add(nr, SerdevFirmware::Of(child));
                }
            }
        }
        ControllerNode::Acpi(path) => {
            for dev in acpi_devices().iter().filter(|d| d.controller == path) {
                if serial_bus::set_enumerated(&dev.handle, SerialBusKind::Uart) {
                    device_add(nr, SerdevFirmware::Acpi(dev.clone()));
                }
            }
        }
    }
}

/// `serdev_device_add`, then a probe of the drivers that match.
fn device_add(nr: usize, firmware: SerdevFirmware) {
    let device = {
        let mut controllers = CONTROLLERS.lock();
        let Some(controller) = controllers.get_mut(nr) else {
            return;
        };
        if controller.device.is_some() {
            None
        } else {
            let device = Arc::new(SerdevDevice {
                name: format!("serial{nr}-0"),
                uart: controller.uart,
                firmware,
                driver: IrqSafeSpinLock::new(None),
                busy: AtomicBool::new(false),
                again: AtomicBool::new(false),
                waiting: AtomicBool::new(false),
            });
            controller.device = Some(device.clone());
            Some(device)
        }
    };
    let Some(device) = device else {
        let _ = writeln!(
            narf_console::Writer,
            "  serdev: serial{nr}: controller busy"
        );
        return;
    };
    let drivers = DRIVERS.lock().clone();
    attach(&device, &drivers);
    let _ = writeln!(
        narf_console::Writer,
        "  serdev: {}: {}, driver {}",
        device.name,
        match &device.firmware {
            SerdevFirmware::Of(child) => &child.node.path,
            SerdevFirmware::Acpi(dev) => &dev.handle,
        },
        device.driver().unwrap_or("none")
    );
}

/// `serdev_device_driver_register`: register (or replace, keyed by name) a
/// driver and offer it the devices no driver has. Creates the devices if
/// nothing has yet. Returns how many it bound.
pub fn register_driver(driver: SerdevDriver) -> usize {
    narf_bus::register_deferred_probe("serdev", probe_deferred);
    enumerate();
    {
        let mut drivers = DRIVERS.lock();
        match drivers.iter_mut().find(|d| d.name == driver.name) {
            Some(slot) => *slot = driver,
            None => drivers.push(driver),
        }
    }
    devices().iter().filter(|d| attach(d, &[driver])).count()
}

/// Every device, by controller number.
pub fn devices() -> Vec<Arc<SerdevDevice>> {
    CONTROLLERS
        .lock()
        .iter()
        .filter_map(|c| c.device.clone())
        .collect()
}

/// Whether the UART at `uart` has a device behind it, which makes the port
/// that device's driver's and not a tty.
pub fn owns(uart: UartBase) -> bool {
    CONTROLLERS
        .lock()
        .iter()
        .any(|c| c.uart == uart && c.device.is_some())
}

/// Offer every device whose probe waits for a provider to the drivers again
/// (`deferred_probe_work_func`). Returns how many bound.
pub fn probe_deferred() -> usize {
    let drivers = DRIVERS.lock().clone();
    devices()
        .iter()
        .filter(|d| d.waiting.swap(false, Ordering::AcqRel) && attach(d, &drivers))
        .count()
}

/// Probe the drivers that match, in registration order, until one takes
/// the device. No lock is held across a probe; a driver that arrives during
/// one is offered the device after it. A probe must not register drivers or
/// retry deferred ones itself.
fn attach(device: &Arc<SerdevDevice>, drivers: &[SerdevDriver]) -> bool {
    let mut offer = drivers.to_vec();
    loop {
        if device.busy.swap(true, Ordering::SeqCst) {
            // Someone else is probing or has bound the device. Leave word
            // for them, then look again: a prober that gave up before it
            // could see the word has cleared `busy` by now.
            device.again.store(true, Ordering::SeqCst);
            if device.busy.load(Ordering::SeqCst) {
                return false;
            }
            continue;
        }
        if probe(device, &offer) {
            return true;
        }
        device.busy.store(false, Ordering::SeqCst);
        if !device.again.swap(false, Ordering::SeqCst) {
            return false;
        }
        offer = DRIVERS.lock().clone();
    }
}

/// Try the drivers that match. The caller holds `busy`.
fn probe(device: &Arc<SerdevDevice>, drivers: &[SerdevDriver]) -> bool {
    for driver in drivers.iter().filter(|d| (d.matches)(device)) {
        match (driver.probe)(device) {
            Ok(()) => {
                *device.driver.lock() = Some(driver.name);
                return true;
            }
            Err(ProbeError::NotForThisDriver) => {}
            Err(e) => {
                if matches!(e, ProbeError::Other(_)) {
                    device.waiting.store(true, Ordering::Release);
                }
                let _ = writeln!(
                    narf_console::Writer,
                    "  {}: {}: probe failed ({:?})",
                    driver.name,
                    device.name,
                    e
                );
            }
        }
    }
    false
}

// ── ACPI ────────────────────────────────────────────────────────────

/// `acpi_serdev_check_resources` over the `_CRS` of `dev`, with `resolve`
/// standing in for `acpi_get_handle`: the UART of the last
/// `UartSerialBus` that resolves. `None` for a device Linux makes no
/// serdev device for.
pub fn lookup(
    dev: &AcpiDevice,
    items: &[ResourceItem],
    resolve: impl Fn(&str, &str) -> Option<String>,
) -> Option<String> {
    if !enumerable(dev) {
        return None;
    }
    let handle = dev.handle.as_deref()?;
    items.iter().rev().find_map(|item| match item {
        ResourceItem::UartSerialBus {
            resource_source, ..
        } => resolve(handle, resource_source),
        _ => None,
    })
}

fn enumerable(dev: &AcpiDevice) -> bool {
    serial_bus::enumerated_by_parent(dev)
        && serial_bus::status_present(dev)
        && !dev
            .ids
            .iter()
            .any(|id| ACPI_BLACKLIST.contains(&id.as_str()))
}

/// The devices of `scanned` behind a UART. Runs `_CRS`, and `_DSD` for a
/// `PRP0001` device.
pub fn acpi_devices_of(scanned: &[AcpiDevice]) -> Vec<AcpiSerdev> {
    scanned
        .iter()
        .filter(|dev| enumerable(dev))
        .filter_map(|dev| {
            let handle = dev.handle.as_deref()?;
            let resources = narf_aml::prt_crs::evaluate_crs_for(handle).ok()?;
            let controller = lookup(dev, &resources, serial_bus::resolve_resource_source)?;
            Some(AcpiSerdev {
                controller,
                name: dev.name.clone(),
                handle: String::from(handle),
                identity: AcpiIdentity::of(dev),
                resources,
            })
        })
        .collect()
}

/// [`acpi_devices_of`] the machine, evaluated on the first call only.
fn acpi_devices() -> Arc<Vec<AcpiSerdev>> {
    if let Some(found) = ACPI_DEVICES.lock().clone() {
        return found;
    }
    let found = Arc::new(acpi_devices_of(&narf_aml::acpi_scan::acpi_bus_scan()));
    ACPI_DEVICES.lock().get_or_insert(found).clone()
}

// ── Test support ────────────────────────────────────────────────────

/// Test-only: the controllers, drivers and the ACPI scan, taken out so a
/// smoke starts empty.
#[doc(hidden)]
#[derive(Debug)]
pub struct TestState {
    controllers: Vec<Controller>,
    drivers: Vec<SerdevDriver>,
    acpi: Option<Arc<Vec<AcpiSerdev>>>,
    enumerated: bool,
}

/// Test-only: forget every controller, device and driver.
#[doc(hidden)]
pub fn __take_for_test() -> TestState {
    let controllers = core::mem::take(&mut *CONTROLLERS.lock());
    for dev in controllers.iter().filter_map(|c| c.device.as_ref()?.acpi()) {
        serial_bus::clear_enumerated(&dev.handle, SerialBusKind::Uart);
    }
    TestState {
        controllers,
        drivers: core::mem::take(&mut *DRIVERS.lock()),
        acpi: ACPI_DEVICES.lock().take(),
        enumerated: ENUMERATED.swap(false, Ordering::AcqRel),
    }
}

/// Test-only: put back what [`__take_for_test`] took, dropping what the
/// smoke added.
#[doc(hidden)]
pub fn __restore_for_test(state: TestState) {
    let _ = __take_for_test();
    for dev in state
        .controllers
        .iter()
        .filter_map(|c| c.device.as_ref()?.acpi())
    {
        serial_bus::set_enumerated(&dev.handle, SerialBusKind::Uart);
    }
    *CONTROLLERS.lock() = state.controllers;
    *DRIVERS.lock() = state.drivers;
    *ACPI_DEVICES.lock() = state.acpi;
    ENUMERATED.store(state.enumerated, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
#[path = "serdev_tests.rs"]
mod tests;
