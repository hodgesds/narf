// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Thermal composition — hand controllable hwmon fan channels to the
//! `narf_power::thermal` active-cooling governor as cooling devices.
//!
//! Before this module, [`crate::HwmonDevice::set_fan`] had no
//! production caller anywhere in the tree (#909): the drivers could
//! drive fan PWM, but nothing in the running kernel ever asked them
//! to. The governor in `power/` drives every registered
//! [`CoolingDevice`] with a 0–255 level — exactly the duty contract
//! `set_fan` documents — so each hwmon fan channel whose driver
//! reports [`crate::HwmonDevice::supports_fan_control`] is registered
//! here at `Stage::Late` (after all driver probes, alongside the
//! sysfs bridge population). The userspace path to the same drivers
//! is the writable `pwm<n>` sysfs attribute (see `sysfs_bridge`).
//!
//! A device registered after that initcall (a PCI function probed or
//! hot-plugged later, Linux `hwmon_device_register_with_info` at any
//! time) has its fans handed over at registration, and
//! `registry::unregister_device` takes them back
//! (`thermal_cooling_device_unregister`), so the governor never drives
//! a removed device.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_console::Writer;
use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};
use narf_power::bootstrap_thermal_authority;
use narf_power::thermal::{register_cooling_device, unregister_cooling_device, CoolingDevice};

use crate::registry::HwmonId;
use crate::HwmonDevice;

/// `register_hwmon_cooling_devices` has run: later registrations hand
/// their fans over themselves.
static COOLING_READY: AtomicBool = AtomicBool::new(false);

/// One hwmon device's handed-over cooling devices.
type HandedFans = (HwmonId, Vec<Arc<dyn CoolingDevice>>);

/// The cooling devices handed over per hwmon device, for
/// `thermal_cooling_device_unregister` when it goes away.
static HANDED: SharedRegistryLock<Vec<HandedFans>> = SharedRegistryLock::new(Vec::new());

/// A [`CoolingDevice`] backed by one controllable hwmon fan channel.
///
/// `set_level` forwards the governor's 0–255 level straight to
/// [`HwmonDevice::set_fan`] for the channel's label; the bool result
/// is dropped because the `CoolingDevice` surface is infallible (a
/// channel that stops answering simply stops cooling — the governor
/// has no error channel, matching `drivers/platform`'s `AcpiFan`).
#[derive(Debug)]
pub struct HwmonCoolingDevice {
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: String,
}

impl HwmonCoolingDevice {
    /// Wrap the fan channel `label` of `dev` as a cooling device.
    pub fn new(dev: Arc<dyn HwmonDevice + Send + Sync>, label: &str) -> Self {
        Self {
            dev,
            label: String::from(label),
        }
    }
}

impl CoolingDevice for HwmonCoolingDevice {
    fn name(&self) -> &'static str {
        // Role name, like `AcpiFan`'s "acpi-fan": the per-device
        // identity (chip + channel) is in the `Debug` representation.
        "hwmon-fan"
    }

    fn set_level(&self, level: u8) {
        let _ = self.dev.set_fan(&self.label, level);
    }

    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
}

/// Register every controllable hwmon fan channel as a thermal
/// cooling device.
///
/// Called from the `hwmon-cooling` `Stage::Late` initcall. The
/// thermal registry is initialised at `Stage::PostCore`, so
/// registration can only fail if that bring-up did not happen; each
/// failure is logged with its device and channel (never silently
/// swallowed — the #907 rule the platform fan driver follows), and
/// the final count is reported either way.
pub fn register_hwmon_cooling_devices() {
    // Pairs with `device_registered`: a device registered from here on
    // either is in the snapshot below or sees the flag (or both; the
    // per-id bookkeeping makes the hand-over idempotent).
    COOLING_READY.store(true, Ordering::SeqCst);
    let mut registered: u32 = 0;
    for (id, dev) in crate::registry::devices_with_ids() {
        registered += hand_over(id, &dev);
    }
    let _ = writeln!(
        Writer,
        "  hwmon: {} fan channel(s) registered as thermal cooling devices",
        registered
    );
}

/// Register every controllable fan channel of `dev` (once per id) and
/// remember them for [`device_unregistered`]. Returns the count.
fn hand_over(id: HwmonId, dev: &Arc<dyn HwmonDevice + Send + Sync>) -> u32 {
    if HANDED.lock().iter().any(|(i, _)| *i == id) {
        return 0;
    }
    let cap = bootstrap_thermal_authority();
    let mut handed: Vec<Arc<dyn CoolingDevice>> = Vec::new();
    for label in dev.list_labels() {
        if !dev.supports_fan_control(label) {
            continue;
        }
        let cooling: Arc<dyn CoolingDevice> =
            with_shared_alloc(|| Arc::new(HwmonCoolingDevice::new(dev.clone(), label)));
        match register_cooling_device(&cap, cooling.clone()) {
            Ok(()) => handed.push(cooling),
            Err(e) => {
                let _ = writeln!(
                    Writer,
                    "  hwmon: cooling registration failed for {}/{}: {:?}",
                    dev.name(),
                    label,
                    e
                );
            }
        }
    }
    let n = handed.len() as u32;
    HANDED.lock().push((id, handed));
    n
}

/// A device registered after [`register_hwmon_cooling_devices`] ran
/// (`registry::register_device`): hand its fans to the governor now.
pub(crate) fn device_registered(id: HwmonId, dev: &Arc<dyn HwmonDevice + Send + Sync>) {
    if COOLING_READY.load(Ordering::SeqCst) {
        hand_over(id, dev);
    }
}

/// `registry::unregister_device`: unregister the device's cooling
/// devices (Linux `thermal_cooling_device_unregister`), so the governor
/// stops driving a removed device and drops its references.
pub(crate) fn device_unregistered(id: HwmonId) {
    let handed = {
        let mut g = HANDED.lock();
        match g.iter().position(|(i, _)| *i == id) {
            Some(at) => g.swap_remove(at).1,
            None => return,
        }
    };
    let cap = bootstrap_thermal_authority();
    for cooling in handed {
        let _ = unregister_cooling_device(&cap, &cooling);
    }
}

/// Forget the hand-over state (`registry::__reset_devices_for_test`).
pub(crate) fn reset() {
    COOLING_READY.store(false, Ordering::SeqCst);
    HANDED.lock().clear();
}
