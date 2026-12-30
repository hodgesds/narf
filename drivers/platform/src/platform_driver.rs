// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux source for portions of this file:
// - drivers/base/bus.c, drivers/base/dd.c, drivers/base/platform.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/master/drivers/base
//   Original authors: Patrick Mochel, Greg Kroah-Hartman and others
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! The part of the driver core that binds platform devices to their driver and
//! takes them off it again, at boot and through
//! `/sys/bus/platform/drivers/<driver>/{bind,unbind}`.
//!
//! A driver names its devices when it registers ([`platform_driver_register`]).
//! A device keeps its place on the bus while no driver has it, so that it can be
//! bound again.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_drivers_extcon::fwnode::relative_link;
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_store_attr, kobject_add_uevent_attr,
    kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::{wait_sync, FsError};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_power::device_pm::{self, DevicePmOps};

use crate::firmware_attributes::sysfs_streq;

const EBUSY: i32 = 16;
pub(crate) const ENODEV: i32 = 19;

/// Why a probe failed: Linux's error, and what to print.
pub(crate) type ProbeError = (i32, &'static str);

/// `platform_driver.probe` of one device.
type Probe<D> = Box<dyn Fn() -> Result<D, ProbeError> + Send + Sync>;

/// What a driver keeps for a device it is bound to (`dev_get_drvdata`).
pub(crate) trait DriverData: DevicePmOps + Sized + 'static {
    /// `driver.dev_groups`: put the driver's files in the device's directory.
    fn add_groups(this: &TcbArc<Self>, node: &Kobject);

    /// `device_remove`: take the files out again. A file operation that is still
    /// running must not reach the device once this returns.
    fn remove(&self, node: &Kobject);
}

/// A `struct platform_device` with the driver that may have it.
pub(crate) struct PlatformDevice<D> {
    name: String,
    modalias: String,
    node: TcbArc<Kobject>,
    probe: Probe<D>,
    /// `device_lock`, and the driver's data while the device is bound.
    data: Mutex<Option<TcbArc<D>>>,
}

impl<D: DriverData> PlatformDevice<D> {
    /// The device at `node`, which no driver has yet.
    pub(crate) fn new(node: TcbArc<Kobject>, modalias: String, probe: Probe<D>) -> Self {
        let device = Self {
            name: String::from(node.name()),
            modalias,
            node,
            probe,
            data: Mutex::new(None),
        };
        device.set_uevent(None);
        device
    }

    fn lock(&self) -> MutexGuard<'_, Option<TcbArc<D>>> {
        (self.data.try_lock()).unwrap_or_else(|| wait_sync(self.data.lock()))
    }

    /// `dev_uevent`: a bound device names its driver.
    fn set_uevent(&self, driver: Option<&str>) {
        let mut body = String::new();
        if let Some(driver) = driver {
            let _ = writeln!(body, "DRIVER={driver}");
        }
        let _ = writeln!(body, "MODALIAS={}", self.modalias);
        kobject_add_uevent_attr(&self.node, body);
    }

    /// `device_driver_attach`: probe the device, and bind it when that succeeds.
    fn attach(&self, driver: &Kobject) -> Result<(), i32> {
        let mut data = self.lock();
        if data.is_some() {
            return Err(EBUSY);
        }
        let bound = match (self.probe)() {
            Ok(bound) => TcbArc::new(bound),
            // `call_driver_probe`: no word about a device that is not there.
            Err((ENODEV, _)) => return Err(ENODEV),
            Err((errno, why)) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "{} {}: {why}, probe failed with error -{errno}",
                    driver.name(),
                    self.name
                );
                return Err(errno);
            }
        };
        driver.add_symlink(self.name.clone(), relative_link(driver, &self.node));
        (self.node).add_symlink("driver", relative_link(&self.node, driver));
        self.set_uevent(Some(driver.name()));
        D::add_groups(&bound, &self.node);
        device_pm::register_device_pm_ops(&self.name, bound.clone());
        *data = Some(bound);
        kobject_emit_uevent(&self.node, UeventAction::Bind);
        Ok(())
    }

    /// `device_driver_detach`: take the driver off the device and drop what it
    /// kept for it.
    fn detach(&self, driver: &Kobject) -> Result<(), i32> {
        let mut data = self.lock();
        let bound = data.take().ok_or(ENODEV)?;
        driver.remove_symlink(&self.name);
        self.node.remove_symlink("driver");
        device_pm::unregister_device_pm(&self.name);
        bound.remove(&self.node);
        self.set_uevent(None);
        kobject_emit_uevent(&self.node, UeventAction::Unbind);
        Ok(())
    }
}

/// `platform_driver_register`: publish the driver `name` and bind it to those of
/// its `devices` that it can drive. Whether it has any is the answer.
pub(crate) fn platform_driver_register<D: DriverData>(
    name: &'static str,
    devices: Vec<PlatformDevice<D>>,
) -> bool {
    let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
    let driver = get_or_create_child(&get_or_create_child(&bus, "drivers"), name);
    let mut bound = false;
    for device in &devices {
        bound |= device.attach(&driver).is_ok();
    }
    let devices = Arc::new(devices);
    add_driver_file(&driver, "bind", &devices, PlatformDevice::attach);
    add_driver_file(&driver, "unbind", &devices, PlatformDevice::detach);
    bound
}

/// `bind_store` and `unbind_store`: run `op` on the device whose name is written.
fn add_driver_file<D: DriverData>(
    driver: &TcbArc<Kobject>,
    file: &'static str,
    devices: &Arc<Vec<PlatformDevice<D>>>,
    op: fn(&PlatformDevice<D>, &Kobject) -> Result<(), i32>,
) {
    let (dir, devices) = (TcbArc::downgrade(driver), devices.clone());
    kobject_add_store_attr(driver, file, 0o200, move |buf: &[u8]| {
        let driver = dir.upgrade().ok_or(FsError::NoDevice)?;
        let device = (devices.iter())
            .find(|device| sysfs_streq(&device.name, buf))
            .ok_or(FsError::NoDevice)?;
        op(device, &driver).map_err(|errno| match errno {
            ENODEV => FsError::NoDevice,
            EBUSY => FsError::Busy,
            _ => FsError::InvalidData,
        })
    });
}
