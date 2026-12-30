// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ACPI buttons and lids as wakeup devices, and what they do around a
//! system sleep: Linux `drivers/acpi/button.c` (`acpi_button_probe`,
//! `acpi_pm_wakeup_event`, `acpi_button_suspend`, `acpi_button_resume`).
//!
//! Each has a platform device whose `power/wakeup` file says whether it may
//! wake the system, which it may by default. A press or a lid that opens is a
//! wakeup event: it ends suspend-to-idle, and any suspend that has not
//! finished if userspace asked for that. While the buttons are suspended a
//! press is nothing more than that. Without this rule the press that wakes the
//! machine would also shut it down. They stay suspended until every device has
//! resumed: no task that handles a press runs before that, so what came by then
//! is handled first. LINUX-GAP: Linux's buttons resume with the other devices,
//! as its workers serve the events meanwhile.
//!
//! The wake GPE of a button that has one is armed for the sleep, as
//! `acpi_general_pm_domain` does for the platform device (`acpi_dev_suspend`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_aml::acpi_scan;
use narf_bus::wakeup::{self, WakeupDevice};
use narf_lib::sync::SharedRegistryLock;
use narf_power::acpi_device_pm::AcpiPm;
use narf_power::device_pm::{self, DevicePmError, DevicePmOps};

/// `button_device_ids`: the ids with a namespace object, and those of the fixed buttons.
const HIDS: [&str; 5] = [
    "PNP0C0C",
    "PNP0C0D",
    "PNP0C0E",
    acpi_scan::ACPI_BUTTON_HID_POWERF,
    acpi_scan::ACPI_BUTTON_HID_SLEEPF,
];

/// `Notify(<button>, 0x02)`: the button woke the system (ACPI 6.5 §5.6.6).
pub(crate) const NOTIFY_WAKE: u64 = 0x02;

/// One button or lid.
#[derive(Clone, Debug)]
struct Device {
    /// Its namespace object; `None` for a fixed button.
    path: Option<String>,
    hid: &'static str,
    wakeup: WakeupDevice,
}

static DEVICES: SharedRegistryLock<Vec<Device>> = SharedRegistryLock::new(Vec::new());

fn leak(name: &str) -> &'static str {
    Box::leak(String::from(name).into_boxed_str())
}

/// `acpi_button_probe` for every button and lid: a platform device that may
/// wake the system. Runs once, after the ACPI scan.
pub(crate) fn init() {
    let mut devices = Vec::new();
    for dev in acpi_scan::acpi_bus_scan().iter().filter(|d| d.present()) {
        let Some(id) = dev.ids.first() else {
            continue;
        };
        let Some(hid) = HIDS.into_iter().find(|hid| *hid == id.as_str()) else {
            continue;
        };
        let name = leak(&dev.name);
        let wakeup = WakeupDevice::Platform(name);
        match &dev.handle {
            Some(path) => {
                if let Some(node) =
                    narf_filesystem::sysfs::acpi_bus::acpi_platform_device(path, "acpi-button")
                {
                    narf_filesystem::sysfs::pm_wakeup_attr_group(&node, wakeup, true);
                }
                // Reads the wake GPE from `_PRW` now, not while suspending.
                let _ = AcpiPm::firmware().device(path);
            }
            None => narf_filesystem::sysfs::add_acpi_fixed_button(name, hid),
        }
        let _ = wakeup::platform_device_init_wakeup(name);
        devices.push(Device {
            path: dev.handle.clone(),
            hid,
            wakeup,
        });
    }
    if !devices.is_empty() {
        *DEVICES.lock() = devices;
        device_pm::register_device_pm_ops("acpi-button", TcbArc::new(ButtonPm));
    }
}

fn find(matches: impl Fn(&Device) -> bool) -> Option<WakeupDevice> {
    DEVICES.lock().iter().find(|d| matches(d)).map(|d| d.wakeup)
}

/// `acpi_pm_wakeup_event(button->dev)` for the button or lid at `path`.
pub(crate) fn wakeup_event(path: &str) {
    if let Some(device) = find(|d| d.path.as_deref() == Some(path)) {
        wakeup::acpi_pm_wakeup_dev_event(device);
    }
}

/// [`wakeup_event`] for the fixed button with the id `hid`.
pub(crate) fn fixed_wakeup_event(hid: &str) {
    if let Some(device) = find(|d| d.path.is_none() && d.hid == hid) {
        wakeup::acpi_pm_wakeup_dev_event(device);
    }
}

/// `acpi_pm_set_device_wakeup` for every button that may wake the system.
fn set_wake_gpes(enable: bool) {
    let devices = DEVICES.lock().clone();
    let pm = AcpiPm::firmware();
    for device in &devices {
        let Some(path) = &device.path else {
            continue;
        };
        if !enable || wakeup::device_may_wakeup(device.wakeup) {
            // A button without `_PRW` has no GPE of its own to arm.
            let _ = pm.acpi_pm_set_device_wakeup(pm.device(path).as_deref(), enable);
        }
    }
}

/// `acpi_button_pm`, for all of them.
#[derive(Debug)]
struct ButtonPm;

impl DevicePmOps for ButtonPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        set_wake_gpes(true);
        narf_aml::buttons::set_suspended(true);
        Ok(())
    }

    /// A hibernation image is written with the system awake: no GPE to arm.
    fn freeze(&self) -> Result<(), DevicePmError> {
        narf_aml::buttons::set_suspended(true);
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        set_wake_gpes(false);
        Ok(())
    }

    fn complete(&self) {
        // Nothing to undo in a transition that ended before this one's suspend.
        if !narf_aml::buttons::suspended() {
            return;
        }
        end_suspend(crate::ec::serve_events);
        // A lid may have moved without a notification.
        crate::lid::resume();
        narf_aml::buttons::refresh_lid_state();
        #[cfg(not(feature = "acpi-input-module-only"))]
        narf_drivers_platform_acpi_input::builtin::resume_lids();
        narf_power::button::report_wakeup();
    }
}

/// `button->suspended = false`, once `serve` has run the events that came while
/// it was set.
fn end_suspend(serve: impl FnOnce()) {
    serve();
    narf_aml::buttons::set_suspended(false);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::buttons::{button_notify, power_press_count, Button};
    use narf_aml::buttons::{set_suspended, suspended};
    use narf_bus::wakeup_count::{pm_wakeup_clear, pm_wakeup_pending};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The press that ends suspend-to-idle is a wakeup event and no press; a
    /// button that may not wake the system does neither.
    fn smoke_button_press_wakes_and_is_not_reported() -> TestResult {
        const NAME: &str = "narf-button.0";
        const PATH: &str = "\\_SB.NARF";
        let wakeup = WakeupDevice::Platform(NAME);
        if wakeup::events_check_enabled() || suspended() || wakeup::acpi_s2idle_wakeup() {
            return TestResult::Skip("a suspend is in progress");
        }
        let hook = wakeup::__test_swap_class_hook(None);
        if wakeup::platform_device_init_wakeup(NAME).is_err() {
            let _ = wakeup::wakeup_store(wakeup, b"enabled");
        }
        let device = Device {
            path: Some(String::from(PATH)),
            hid: "PNP0C0C",
            wakeup,
        };
        let saved = core::mem::replace(&mut *DEVICES.lock(), alloc::vec![device]);
        let presses = power_press_count();
        let wakes = |value: u64| {
            pm_wakeup_clear();
            button_notify(Button::Power, PATH, value);
            let woke = pm_wakeup_pending();
            pm_wakeup_clear();
            woke
        };
        set_suspended(true);
        wakeup::set_acpi_s2idle_wakeup(true);
        let pressed = wakes(0x80);
        let woken_by = wakes(NOTIFY_WAKE);
        let other = wakes(0x81);
        let _ = wakeup::wakeup_store(wakeup, b"disabled");
        let disabled = wakes(0x80);
        wakeup::set_acpi_s2idle_wakeup(false);
        // A second press, whose event nobody ran before the devices resumed.
        end_suspend(|| button_notify(Button::Power, PATH, 0x80));
        let awake = !suspended();
        let reported = power_press_count() != presses;
        *DEVICES.lock() = saved;
        wakeup::__test_swap_class_hook(hook);
        if !pressed || !woken_by {
            return TestResult::Fail("a button did not wake the system");
        }
        if other || disabled {
            return TestResult::Fail("a button that may not wake the system did");
        }
        if reported {
            return TestResult::Fail("a press during the sleep or the resume was reported");
        }
        if !awake {
            return TestResult::Fail("the buttons did not resume");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/buttons",
        smoke_button_press_wakes_and_is_not_reported
    );
}
