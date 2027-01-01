// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2024, Advanced Micro Devices, Inc.
// Linux source for portions of this file:
// - drivers/platform/x86/amd/x3d_vcache.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/platform/x86/amd/x3d_vcache.c
//   Original authors: Basavaraj Natikar, Mario Limonciello
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-24.

//! AMD 3D V-Cache optimizer: which die of a part with extra L3 on one of its
//! dies the firmware ranks first.
//!
//! The firmware exposes the ACPI device `AMDI0101`, whose `_DSM` function 1
//! takes the mode: "frequency" ranks the cores of the faster die first,
//! "cache" those of the die with the larger L3. The firmware then changes the
//! ranking of the cores and notifies the ACPI processors, upon which the
//! cpufreq driver reads it again and hands it to the scheduler
//! (`narf_power::amd_pstate::update_limits`, `sched_set_itmt_core_prio`). This
//! driver only sets the mode: at probe, on a write to `amd_x3d_mode`, and again
//! after a system sleep. Unbinding it leaves the firmware's mode as it is.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_aml::{SharedString, Value};
use narf_filesystem::sysfs::{kobject_add_fallible_writable_attr, kobject_remove_attr, Kobject};
use narf_filesystem::{wait_sync, FsError};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_power::device_pm::{DevicePmError, DevicePmOps};

use crate::firmware_attributes::sysfs_match_string;
use crate::platform_driver::{
    platform_driver_register, DriverData, PlatformDevice, ProbeError, ENODEV,
};

/// `amd_3d_vcache_driver.driver.name`.
pub const DRIVER_NAME: &str = "amd_x3d_vcache";
/// `amd_x3d_acpi_ids`.
const DEVICE_ID: &str = "AMDI0101";
/// `module_param(x3d_mode, charp, 0)` of the module `amd_3d_vcache`.
const MODE_PARAM: &str = "amd_3d_vcache.x3d_mode";
/// `DEVICE_ATTR_RW(amd_x3d_mode)`.
const MODE_ATTR: &str = "amd_x3d_mode";

const DSM_REVISION_ID: u64 = 0;
const DSM_SET_X3D_MODE: u64 = 1;

/// `x3d_guid`, dff8e55f-bcfd-46fb-ba0a-efd0450f34ee, as ACPI stores it.
const X3D_GUID: [u8; 16] = [
    0x5f, 0xe5, 0xf8, 0xdf, 0xfd, 0xbc, 0xfb, 0x46, 0xba, 0x0a, 0xef, 0xd0, 0x45, 0x0f, 0x34, 0xee,
];

/// `amd_x3d_mode_strings`, indexed by `enum amd_x3d_mode_type`.
const MODE_STRINGS: [&str; 2] = ["frequency", "cache"];

const EINVAL: i32 = 22;

/// The device's `_DSM` method under [`X3D_GUID`].
trait Dsm: Send + Sync {
    /// `acpi_evaluate_dsm`: `None` when the call fails or returns nothing.
    fn evaluate(&self, function: u64, argument: Value) -> Option<Value>;
}

/// [`Dsm`] of the ACPI device at this path.
struct AmlDsm(SharedString);

impl Dsm for AmlDsm {
    fn evaluate(&self, function: u64, argument: Value) -> Option<Value> {
        narf_aml::eval::evaluate_dsm(&self.0, X3D_GUID, DSM_REVISION_ID, function, argument).ok()
    }
}

/// `acpi_check_dsm(handle, &x3d_guid, 0, BIT(DSM_SET_X3D_MODE))`: function 0
/// answers with the functions that exist, as an integer or as up to eight
/// bytes.
fn check_dsm(dsm: &dyn Dsm) -> bool {
    let mask = match dsm.evaluate(0, Value::Package(narf_aml::shared_vec())) {
        Some(Value::Integer(mask)) => mask,
        Some(Value::Buffer(bytes)) => (bytes.iter().take(8).enumerate())
            .fold(0, |mask, (i, &byte)| mask | (u64::from(byte) << (i * 8))),
        _ => return false,
    };
    let wanted = 1 | (1 << DSM_SET_X3D_MODE);
    mask & wanted == wanted
}

/// `struct amd_x3d_dev`.
struct X3dDev {
    dsm: Box<dyn Dsm>,
    /// `curr_mode`, an index of [`MODE_STRINGS`]. Held while the firmware
    /// changes the mode. `None` once the driver is off the device.
    mode: Mutex<Option<usize>>,
}

impl X3dDev {
    /// `amd_x3d_probe`, up to the attribute: `mode` is the module parameter.
    /// The error is Linux's, and what it prints.
    fn probe(dsm: Box<dyn Dsm>, mode: &str) -> Result<Self, ProbeError> {
        if !check_dsm(dsm.as_ref()) {
            return Err((ENODEV, "no _DSM to set the mode"));
        }
        // `match_string`: the whole word.
        let Some(mode) = MODE_STRINGS.iter().position(|name| *name == mode) else {
            return Err((EINVAL, "invalid mode"));
        };
        let data = Self {
            dsm,
            mode: Mutex::new(Some(0)),
        };
        match data.mode_switch(mode) {
            Ok(()) => Ok(data),
            Err(_) => Err((EINVAL, "failed to evaluate _DSM")),
        }
    }

    /// Only waits when the lock is taken: a resume runs where it cannot sleep,
    /// with everything stopped that could hold it.
    fn lock(&self) -> MutexGuard<'_, Option<usize>> {
        (self.mode.try_lock()).unwrap_or_else(|| wait_sync(self.mode.lock()))
    }

    /// `amd_x3d_mode_switch`. A failure keeps the old mode.
    fn mode_switch(&self, new_state: usize) -> Result<(), FsError> {
        let mut mode = self.lock();
        if mode.is_none() {
            return Err(FsError::NoDevice);
        }
        // The argument is the integer itself, not a package of it.
        let argument = Value::Integer(new_state as u64);
        if self.dsm.evaluate(DSM_SET_X3D_MODE, argument).is_none() {
            return Err(FsError::InvalidData);
        }
        *mode = Some(new_state);
        Ok(())
    }

    /// `amd_x3d_get_mode`.
    fn mode(&self) -> Option<usize> {
        *self.lock()
    }

    /// `amd_x3d_mode_store`.
    fn store(&self, buf: &[u8]) -> Result<(), FsError> {
        let mode = sysfs_match_string(&MODE_STRINGS, buf).ok_or(FsError::InvalidData)?;
        self.mode_switch(mode)
    }

    /// `amd_x3d_mode_show`.
    fn show(&self) -> Result<String, FsError> {
        let mode = self.mode().ok_or(FsError::NoDevice)?;
        Ok(alloc::format!("{}\n", MODE_STRINGS[mode]))
    }
}

impl DevicePmOps for X3dDev {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }

    /// `amd_x3d_resume_handler`: the firmware has forgotten the mode.
    fn resume(&self) -> Result<(), DevicePmError> {
        let Some(mode) = self.mode() else {
            return Ok(());
        };
        self.mode_switch(mode)
            .map_err(|_| DevicePmError::DriverError)
    }
}

impl DriverData for X3dDev {
    /// `amd_x3d_groups`.
    fn add_groups(this: &TcbArc<Self>, node: &Kobject) {
        let (show, store) = (this.clone(), this.clone());
        kobject_add_fallible_writable_attr(
            node,
            MODE_ATTR,
            move || show.show(),
            move |buf: &[u8]| store.store(buf),
        );
    }

    fn remove(&self, node: &Kobject) {
        kobject_remove_attr(node, MODE_ATTR);
        // Waits for a write that is under way, and ends one that comes late.
        *self.lock() = None;
    }
}

/// `module_platform_driver(amd_3d_vcache_driver)`: bind every present
/// `AMDI0101`. The attribute is at
/// `/sys/bus/platform/drivers/amd_x3d_vcache/AMDI0101:00/amd_x3d_mode`.
pub fn probe_all() -> narf_init::InitResult {
    use crate::intel_scu_ipc::{
        acpi_device_name, acpi_device_present, acpi_modalias, acpi_platform_device_node,
    };

    let mode = narf_boot::args()
        .value(MODE_PARAM)
        .unwrap_or(MODE_STRINGS[0]);
    let mut devices = Vec::new();
    for device in narf_aml::find_all_devices_by_hid(DEVICE_ID) {
        if !acpi_device_present(&device.path) {
            continue;
        }
        let name = acpi_device_name(&device.path, DEVICE_ID);
        let modalias = acpi_modalias(&device.path, DEVICE_ID);
        let node = acpi_platform_device_node(&device.path, &name, DRIVER_NAME, &modalias);
        let path = device.path.clone();
        let probe = move || X3dDev::probe(Box::new(AmlDsm(path.clone())), mode);
        devices.push(PlatformDevice::new(node, modalias, Box::new(probe)));
    }
    if !devices.is_empty() && platform_driver_register(DRIVER_NAME, devices) {
        narf_init::InitResult::Ok
    } else {
        narf_init::InitResult::NotPresent
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_filesystem::sysfs::{get_or_create_child, get_root, SysKobjDir};
    use narf_filesystem::DirOps;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_power::device_pm;

    /// Firmware that answers function 0 with `functions` and records the
    /// modes it is given; `broken` makes the call fail.
    struct Firmware {
        functions: Value,
        broken: IrqSafeSpinLock<bool>,
        modes: IrqSafeSpinLock<Vec<Value>>,
    }

    impl Firmware {
        fn new(functions: Value) -> Arc<Self> {
            Arc::new(Self {
                functions,
                broken: IrqSafeSpinLock::new(false),
                modes: IrqSafeSpinLock::new(Vec::new()),
            })
        }

        fn last_mode(&self) -> Option<Value> {
            self.modes.lock().last().cloned()
        }
    }

    struct Model(Arc<Firmware>);

    impl Dsm for Model {
        fn evaluate(&self, function: u64, argument: Value) -> Option<Value> {
            if function == 0 {
                return Some(self.0.functions.clone());
            }
            if function != DSM_SET_X3D_MODE || *self.0.broken.lock() {
                return None;
            }
            self.0.modes.lock().push(argument);
            Some(Value::Integer(0))
        }
    }

    fn probe(fw: &Arc<Firmware>, mode: &str) -> Result<X3dDev, i32> {
        X3dDev::probe(Box::new(Model(fw.clone())), mode).map_err(|(errno, _)| errno)
    }

    /// The probe sets the mode of the module parameter, and refuses a device
    /// without the function or a word that is no mode.
    fn smoke_amd_x3d_probe() -> TestResult {
        let fw = Firmware::new(Value::Buffer(narf_aml::shared_vec_of([0b11])));
        let Ok(data) = probe(&fw, "cache") else {
            return TestResult::Fail("the device did not bind");
        };
        if fw.last_mode() != Some(Value::Integer(1)) || data.show().as_deref() != Ok("cache\n") {
            return TestResult::Fail("the parameter's mode was not set");
        }
        if probe(&fw, "Cache").err() != Some(EINVAL) {
            return TestResult::Fail("an unknown mode was accepted");
        }
        for functions in [
            Value::Buffer(narf_aml::shared_vec_of([0b01])),
            Value::Buffer(narf_aml::shared_vec_of([0b10])),
            Value::Buffer(narf_aml::shared_vec()),
            Value::Package(narf_aml::shared_vec()),
        ] {
            if probe(&Firmware::new(functions), "cache").err() != Some(ENODEV) {
                return TestResult::Fail("a _DSM without the function was accepted");
            }
        }
        if probe(&Firmware::new(Value::Integer(0b11)), "frequency").is_err() {
            return TestResult::Fail("an integer answer of function 0 was refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/amd_x3d_vcache", smoke_amd_x3d_probe);

    /// `amd_x3d_mode` reads the mode in force and a write changes it; a call
    /// that fails keeps the old one, and a resume sets it again.
    fn smoke_amd_x3d_mode_attribute() -> TestResult {
        let fw = Firmware::new(Value::Buffer(narf_aml::shared_vec_of([0b11, 0])));
        let Ok(data) = probe(&fw, "frequency") else {
            return TestResult::Fail("the device did not bind");
        };
        let data = TcbArc::new(data);
        let node = Kobject::new_root("test-amd-x3d");
        <X3dDev as DriverData>::add_groups(&data, &node);
        let read = || node.attr_show(MODE_ATTR);
        let write = |text: &str| node.attr_store(MODE_ATTR, text.as_bytes());
        if read().as_deref() != Some("frequency\n") {
            return TestResult::Fail("the default mode is not shown");
        }
        if write("cache\n") != Some(Ok(()))
            || read().as_deref() != Some("cache\n")
            || fw.last_mode() != Some(Value::Integer(1))
        {
            return TestResult::Fail("the mode was not switched");
        }
        if write("quiet\n") != Some(Err(FsError::InvalidData))
            || write("") != Some(Err(FsError::InvalidData))
            || fw.modes.lock().len() != 2
        {
            return TestResult::Fail("an unknown mode reached the firmware");
        }
        *fw.broken.lock() = true;
        if write("frequency") != Some(Err(FsError::InvalidData))
            || read().as_deref() != Some("cache\n")
            || data.resume().is_ok()
        {
            return TestResult::Fail("a failed switch changed the mode");
        }
        *fw.broken.lock() = false;
        if data.resume().is_err() || fw.modes.lock().len() != 3 {
            return TestResult::Fail("the mode was not set again after a sleep");
        }
        if fw.last_mode() != Some(Value::Integer(1)) {
            return TestResult::Fail("another mode was set after a sleep");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/amd_x3d_vcache",
        smoke_amd_x3d_mode_attribute
    );

    /// `unbind` takes the driver off the device, with its file, its links and its
    /// part in a system sleep; `bind` probes the device again, which sets the mode
    /// of the module parameter.
    fn smoke_amd_x3d_unbind_and_bind() -> TestResult {
        const DRIVER: &str = "narf_x3d_test";
        const DEVICE: &str = "NARFX3D:00";
        let _registry = device_pm::__test_isolate_registry();
        let devices = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
        let node = get_or_create_child(&devices, DEVICE);
        let fw = Firmware::new(Value::Integer(0b11));
        let model = fw.clone();
        let probe = move || X3dDev::probe(Box::new(Model(model.clone())), "frequency");
        let modalias = String::from("acpi:NARFX3D:");
        let device = PlatformDevice::new(node.clone(), modalias, Box::new(probe));
        let bound = platform_driver_register(DRIVER, Vec::from([device]));
        let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
        let drivers = get_or_create_child(&bus, "drivers");
        let driver = get_or_create_child(&drivers, DRIVER);

        let (dir, device_dir) = (
            SysKobjDir {
                kobj: driver.clone(),
            },
            SysKobjDir { kobj: node.clone() },
        );
        let write = |dir: &SysKobjDir, file: &str, text: &str| match dir.lookup(file) {
            Some(file) => wait_sync(file.write(0, text.as_bytes())).map(|_| ()),
            None => Err(FsError::NotFound),
        };
        // What there is of the binding, all of it or nothing.
        let is_bound = || {
            driver.get_symlink(DEVICE).as_deref() == Some("../../../../devices/platform/NARFX3D:00")
                && node.get_symlink("driver").as_deref()
                    == Some("../../../bus/platform/drivers/narf_x3d_test")
                && node.attr_show("uevent").as_deref()
                    == Some("DRIVER=narf_x3d_test\nMODALIAS=acpi:NARFX3D:\n")
                && node.has_attr(MODE_ATTR)
                && device_pm::device_count() == 1
        };
        let is_unbound = || {
            driver.get_symlink(DEVICE).is_none()
                && node.get_symlink("driver").is_none()
                && node.attr_show("uevent").as_deref() == Some("MODALIAS=acpi:NARFX3D:\n")
                && !node.has_attr(MODE_ATTR)
                && device_pm::device_count() == 0
        };
        let result = (|| {
            if !bound || !is_bound() {
                return Err("the device was not bound");
            }
            if ["bind", "unbind"].map(|file| driver.attr_mode(file)) != [Some(0o200); 2] {
                return Err("bind and unbind are not for root to write alone");
            }
            if write(&dir, "bind", DEVICE) != Err(FsError::Busy) {
                return Err("a bound device was bound again");
            }
            for name in ["NARFX3D:0", "NARFX3D:01", ""] {
                if write(&dir, "unbind", name) != Err(FsError::NoDevice)
                    || write(&dir, "bind", name) != Err(FsError::NoDevice)
                {
                    return Err("an unknown device was taken");
                }
            }
            if write(&device_dir, MODE_ATTR, "cache") != Ok(()) {
                return Err("the mode was not switched");
            }
            let open = device_dir.lookup(MODE_ATTR).ok_or("the mode has no file")?;

            if write(&dir, "unbind", "NARFX3D:00\n") != Ok(()) || !is_unbound() {
                return Err("something of the binding is left");
            }
            if write(&dir, "unbind", DEVICE) != Err(FsError::NoDevice) {
                return Err("a device without a driver was unbound");
            }
            let gone = || {
                wait_sync(open.read(0, &mut [0; 16])) == Err(FsError::NoDevice)
                    && wait_sync(open.write(0, b"frequency")) == Err(FsError::NoDevice)
            };
            if !gone() || fw.last_mode() != Some(Value::Integer(1)) {
                return Err("an open file still reaches the device");
            }

            *fw.broken.lock() = true;
            let refused = write(&dir, "bind", DEVICE);
            *fw.broken.lock() = false;
            if refused != Err(FsError::InvalidData) || !is_unbound() {
                return Err("a device was bound whose probe failed");
            }
            if write(&dir, "bind", "NARFX3D:00\n") != Ok(()) || !is_bound() {
                return Err("the device was not bound again");
            }
            if node.attr_show(MODE_ATTR).as_deref() != Some("frequency\n")
                || fw.last_mode() != Some(Value::Integer(0))
            {
                return Err("the parameter's mode was not set again");
            }
            if !gone() {
                return Err("a file of the old binding reaches the new one");
            }
            Ok(())
        })();
        drivers.remove_child(DRIVER);
        devices.remove_child(DEVICE);
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!(
        "drivers/platform/amd_x3d_vcache",
        smoke_amd_x3d_unbind_and_bind
    );

    /// A write that got hold of the driver before it was unbound does not reach the
    /// firmware afterwards, nor does the end of a system sleep.
    fn smoke_amd_x3d_late_write() -> TestResult {
        let fw = Firmware::new(Value::Integer(0b11));
        let Ok(data) = probe(&fw, "cache") else {
            return TestResult::Fail("the device did not bind");
        };
        data.remove(&Kobject::new_root("test-amd-x3d-late"));
        if data.store(b"frequency") != Err(FsError::NoDevice)
            || data.show() != Err(FsError::NoDevice)
            || data.resume().is_err()
            || fw.modes.lock().len() != 1
        {
            return TestResult::Fail("the device was used after it was unbound");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/amd_x3d_vcache", smoke_amd_x3d_late_write);
}
