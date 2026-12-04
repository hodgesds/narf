// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MEI client bus — the driver side of Linux `drivers/misc/mei/bus.c`.
//!
//! ## Reference
//!
//! Linux v7.3-rc4 `drivers/misc/mei/bus.c` (`mei_cldev_driver_register`,
//! `mei_cl_device_find` / `mei_cl_device_match`, `mei_cl_device_probe`,
//! `mei_cl_device_remove`, `mei_cl_bus_rescan`,
//! `mei_cl_bus_remove_devices`) and `init.c::mei_stop` /
//! `mei_restart`, which remove every client device before the link goes
//! down and rescan once it is back.
//!
//! ## What it does
//!
//! A client driver names the firmware client it serves by protocol UUID
//! (`struct mei_cl_device_id` with `MEI_CL_VERSION_ANY`) and gives a
//! probe and a remove. Once a HECI interface is up, every registered
//! driver whose UUID the firmware enumerated is probed with that
//! interface and the client's address and properties; the probe links,
//! maps and connects its own host client through the
//! [`MeiDevice`] client API (`mei_cldev_*`). A driver registered after
//! the interface came up is probed at registration (driver core
//! `driver_register` → `bus_for_each_dev`). Suspend removes every bound
//! driver before the link is held in reset; resume probes them again on
//! the new link. A probe that fails leaves the driver unbound until the
//! next rescan.
//!
//! The GSC proxy and HDCP clients predate this bus and keep their own
//! bind/unbind calls from the PCI driver; new clients (the iwlwifi WLAN
//! client, `narf-drivers-wireless-iwlmei`) register here.
//!
//! ## NARF restrictions
//!
//! - One HECI interface: the PCI driver binds the first HECI-1 function
//!   it finds ([`crate::mei::probe`]), so a client driver is bound at
//!   most once.
//! - Probe and remove run in the caller's context (PCI probe, the
//!   device-PM callbacks, or [`register_driver`]); they may block on the
//!   client API's bounded waits but must not wait on the executor.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::mei::{BarRegs, MeClientInfo, MeiDevice, MeiUuid};

/// The production HECI device client drivers bind to.
pub type MeiDev = MeiDevice<BarRegs>;

/// `struct mei_cl_driver` with a one-entry `id_table`.
#[derive(Debug)]
pub struct MeiClDriver {
    /// `name` (`KBUILD_MODNAME`).
    pub name: &'static str,
    /// The firmware client's protocol UUID (`MEI_CL_VERSION_ANY`).
    pub uuid: MeiUuid,
    /// `probe`: the interface and the matched firmware client.
    /// `Err(-errno)` leaves the driver unbound.
    pub probe: fn(&Arc<MeiDev>, MeClientInfo) -> Result<(), i32>,
    /// `remove`: the interface is about to go down (suspend) or the
    /// driver is being unregistered. Called only after a successful
    /// probe.
    pub remove: fn(),
}

struct Bus {
    drivers: Vec<&'static MeiClDriver>,
    /// Drivers whose probe succeeded on the current interface.
    bound: Vec<&'static str>,
    /// The interface drivers bind to, while it is up.
    device: Option<Arc<MeiDev>>,
}

static BUS: IrqSafeSpinLock<Bus> = IrqSafeSpinLock::new(Bus {
    drivers: Vec::new(),
    bound: Vec::new(),
    device: None,
});

/// `mei_cldev_driver_register`: add `driver`, and probe it now if an
/// interface is up and carries its UUID. Registering a name twice is
/// ignored.
pub fn register_driver(driver: &'static MeiClDriver) {
    let device = {
        let mut bus = BUS.lock();
        if bus.drivers.iter().any(|d| d.name == driver.name) {
            return;
        }
        bus.drivers.push(driver);
        bus.device.clone()
    };
    if let Some(dev) = device {
        try_probe(&dev, driver);
    }
}

/// `mei_cldev_driver_unregister`: remove a bound driver, then forget it.
pub fn unregister_driver(name: &str) {
    let (driver, was_bound) = {
        let mut bus = BUS.lock();
        let Some(pos) = bus.drivers.iter().position(|d| d.name == name) else {
            return;
        };
        let driver = bus.drivers.remove(pos);
        let was_bound = bus.bound.contains(&name);
        bus.bound.retain(|n| *n != name);
        (driver, was_bound)
    };
    if was_bound {
        (driver.remove)();
    }
}

/// `true` while `name`'s probe has succeeded on the current interface.
pub fn is_bound(name: &str) -> bool {
    BUS.lock().bound.contains(&name)
}

/// `mei_cl_device_find` + `mei_cl_device_probe` for one driver.
fn try_probe(dev: &Arc<MeiDev>, driver: &'static MeiClDriver) {
    let Some(client) = dev.me_client_by_uuid(&driver.uuid) else {
        return;
    };
    if BUS.lock().bound.contains(&driver.name) {
        return;
    }
    if (driver.probe)(dev, client).is_ok() {
        let mut bus = BUS.lock();
        // The interface may have gone away while the probe ran.
        if bus.device.as_ref().is_some_and(|d| Arc::ptr_eq(d, dev)) {
            bus.bound.push(driver.name);
            return;
        }
        drop(bus);
        (driver.remove)();
    }
}

/// `mei_cl_bus_rescan`: `dev` is the enabled interface; probe every
/// registered driver its firmware carries.
pub(crate) fn rescan(dev: &Arc<MeiDev>) {
    let drivers = {
        let mut bus = BUS.lock();
        bus.device = Some(dev.clone());
        bus.drivers.clone()
    };
    for driver in drivers {
        try_probe(dev, driver);
    }
}

/// `mei_cl_bus_remove_devices`: remove every bound driver (newest
/// first) and forget the interface. Runs before the link goes down.
pub(crate) fn remove_all() {
    let removed: Vec<&'static MeiClDriver> = {
        let mut bus = BUS.lock();
        bus.device = None;
        let bound = core::mem::take(&mut bus.bound);
        bound
            .iter()
            .rev()
            .filter_map(|name| bus.drivers.iter().copied().find(|d| d.name == *name))
            .collect()
    };
    for driver in removed {
        (driver.remove)();
    }
}

#[doc(hidden)]
/// Test-only: forget every driver, binding and interface.
pub fn __reset_for_test() {
    let mut bus = BUS.lock();
    bus.drivers.clear();
    bus.bound.clear();
    bus.device = None;
}
