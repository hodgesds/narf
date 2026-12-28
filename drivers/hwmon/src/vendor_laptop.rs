// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Vendor-laptop hwmon devices (#4119): ThinkPad fan level as
//! `pwm1` and HP WMI HDD temperature as `temp1_input`, published
//! through the hwmon registry/sysfs bridge like every other
//! hwmon device. Channel naming/conversion goes through the
//! shared publication model in
//! `narf_drivers_platform::vendor_hwmon`.
//!
//! Honesty bounds, from the platform drivers themselves:
//! ThinkPad HFSP is a set-level field, not a tachometer, so no
//! `fan1_input` RPM is published and no EC temperature offsets
//! are invented per model family; the HP HDD query faults
//! (no value) when firmware does not answer.

extern crate alloc;

use alloc::vec::Vec;

#[cfg(target_arch = "x86_64")]
use narf_drivers_platform::vendor_hwmon::{thinkpad_level_pwm, thinkpad_pwm_level};

use crate::{registry, HwmonDevice};

/// ThinkPad hwmon: `pwm1` over the EC HFSP fan level.
#[derive(Debug)]
pub struct ThinkpadHwmon;

impl HwmonDevice for ThinkpadHwmon {
    fn name(&self) -> &str {
        "thinkpad"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        // No per-family EC temperature offsets are grounded; a
        // fabricated temp channel would be worse than none.
        None
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        // HFSP is not a tachometer (see thinkpad_acpi docs).
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, label: &str, level: u8) -> bool {
        if label != "fan1" {
            return false;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = level;
            false
        }
        #[cfg(target_arch = "x86_64")]
        {
            use narf_drivers_platform::thinkpad_acpi::{set_fan_level, FanLevel};
            let level = match thinkpad_pwm_level(u32::from(level)) {
                0 => FanLevel::Auto,
                1 => FanLevel::L1,
                2 => FanLevel::L2,
                3 => FanLevel::L3,
                4 => FanLevel::L4,
                5 => FanLevel::L5,
                6 => FanLevel::L6,
                7 => FanLevel::L7,
                _ => FanLevel::FullSpeed,
            };
            set_fan_level(level);
            true
        }
    }

    fn read_pwm(&self, label: &str) -> Option<u8> {
        if label != "fan1" {
            return None;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            None
        }
        #[cfg(target_arch = "x86_64")]
        {
            let level = narf_drivers_platform::thinkpad_acpi::fan_level() as u32;
            u8::try_from(thinkpad_level_pwm(level)).ok()
        }
    }

    fn supports_fan_control(&self, label: &str) -> bool {
        label == "fan1"
    }

    fn list_labels(&self) -> Vec<&str> {
        alloc::vec!["fan1"]
    }
}

/// HP WMI hwmon: `temp1_input` is the HDD temperature query
/// (Linux `hp_wmi_hwmon`), faulting when firmware refuses.
#[derive(Debug)]
pub struct HpWmiHwmon;

impl HwmonDevice for HpWmiHwmon {
    fn name(&self) -> &str {
        "hp_wmi"
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label != "temp1" {
            return None;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            None
        }
        #[cfg(target_arch = "x86_64")]
        {
            narf_drivers_platform::hp_wmi::hdd_temp_millidegree().ok()
        }
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    fn list_labels(&self) -> Vec<&str> {
        alloc::vec!["temp1"]
    }
}

/// Register both vendor-laptop hwmon devices. Registration is
/// unconditional like dell_smm's registry entry; reads fault on
/// firmware that does not answer, and the ThinkPad level write
/// is an EC field write the platform driver already performs.
pub fn register_vendor_laptop_hwmon() {
    registry::register(registry::RegisteredSensor {
        name: "thinkpad",
        description: "ThinkPad fan level (pwm1)",
        bus_loc: "acpi",
    });
    registry::register_device(narf_lib::sync::shared_arc(ThinkpadHwmon));
    registry::register(registry::RegisteredSensor {
        name: "hp_wmi",
        description: "HP WMI HDD temperature",
        bus_loc: "wmi",
    });
    registry::register_device(narf_lib::sync::shared_arc(HpWmiHwmon));
}
