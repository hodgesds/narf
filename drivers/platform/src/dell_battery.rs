// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dell battery charge control: `charge_types`,
//! `charge_control_start_threshold` and `charge_control_end_threshold` on
//! the primary battery, through the dell-smbios token calls.
//!
//! Port of Linux drivers/platform/x86/dell/dell-laptop.c's battery hook:
//! `battery_modes`, `dell_battery_set_mode`, `dell_battery_read`,
//! `dell_battery_mode_is_active`, `dell_battery_set_custom_charge_start` /
//! `_end` (the 50–95 / 55–100 clamps and the 5% gap), the three
//! `DEVICE_ATTR_RW` handlers, `dell_battery_supported` (`BAT0` only),
//! `battery_get_supported_modes`, `dell_battery_init`, and `dell_init`'s
//! `dell_device_table` gate. Every token call is `CLASS_TOKEN_READ` or
//! `CLASS_TOKEN_WRITE` with `SELECT_TOKEN_STD`, input[0] the token's
//! location and input[1] the value (the token's own value to select a
//! mode); the reading is output[1]. Nothing is cached: each access is a
//! firmware call, as in Linux.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::FsError;
use narf_power::power_supply_ext::{
    self as ext, bit, kstrtoint, kstrtouint, CHARGE_TYPE_ADAPTIVE, CHARGE_TYPE_CUSTOM,
    CHARGE_TYPE_FAST, CHARGE_TYPE_STANDARD, CHARGE_TYPE_TRICKLE,
};

use crate::battery_charge::{add_rw_attr, remove_attrs};
use crate::battery_hook::{acpi_bid, Battery, BatteryHook, HookId};
use crate::dell_smbios::errno::{EINVAL, EIO, ENODEV, ENOENT, ENXIO};
use crate::dell_smbios::{DellSmbios, CLASS_TOKEN_READ, SELECT_TOKEN_STD, USE_TVAL};

/// dell-smbios.h battery tokens.
pub const BAT_PRI_AC_MODE_TOKEN: u16 = 0x0341;
pub const BAT_ADAPTIVE_MODE_TOKEN: u16 = 0x0342;
pub const BAT_CUSTOM_MODE_TOKEN: u16 = 0x0343;
pub const BAT_STANDARD_MODE_TOKEN: u16 = 0x0346;
pub const BAT_EXPRESS_MODE_TOKEN: u16 = 0x0347;
pub const BAT_CUSTOM_CHARGE_START: u16 = 0x0349;
pub const BAT_CUSTOM_CHARGE_END: u16 = 0x034A;

/// `battery_modes`: token → `POWER_SUPPLY_CHARGE_TYPE_*`, in Linux's order.
const BATTERY_MODES: [(u16, i32); 5] = [
    (BAT_PRI_AC_MODE_TOKEN, CHARGE_TYPE_TRICKLE),
    (BAT_EXPRESS_MODE_TOKEN, CHARGE_TYPE_FAST),
    (BAT_STANDARD_MODE_TOKEN, CHARGE_TYPE_STANDARD),
    (BAT_ADAPTIVE_MODE_TOKEN, CHARGE_TYPE_ADAPTIVE),
    (BAT_CUSTOM_MODE_TOKEN, CHARGE_TYPE_CUSTOM),
];

const CHARGE_START_MIN: i32 = 50;
const CHARGE_START_MAX: i32 = 95;
const CHARGE_END_MIN: i32 = 55;
const CHARGE_END_MAX: i32 = 100;
const CHARGE_MIN_DIFF: i32 = 5;

/// `dell_battery_attrs`.
pub const ATTRS: [&str; 3] = [
    "charge_control_start_threshold",
    "charge_control_end_threshold",
    "charge_types",
];

/// A Linux errno as the sysfs error.
fn fs_err(errno: i32) -> FsError {
    match errno {
        ENODEV => FsError::NoDevice,
        ENXIO => FsError::NoDeviceAddress,
        EINVAL => FsError::InvalidData,
        ENOENT => FsError::NotFound,
        61 => FsError::NoData,
        _ => ext::eio(),
    }
}

/// The charge-control half of dell-laptop over a bound dell-smbios layer.
#[derive(Debug)]
pub struct DellBattery {
    smbios: Arc<DellSmbios>,
    /// `battery_supported_modes`.
    supported_modes: u32,
}

impl DellBattery {
    /// `battery_get_supported_modes`: a mode is offered when the token
    /// table carries its token.
    pub fn new(smbios: Arc<DellSmbios>) -> Self {
        let supported_modes = BATTERY_MODES
            .iter()
            .filter(|(token, _)| smbios.find_token(*token).is_some())
            .fold(0, |m, (_, ct)| m | bit(*ct));
        Self {
            smbios,
            supported_modes,
        }
    }

    /// `battery_supported_modes`.
    pub fn supported_modes(&self) -> u32 {
        self.supported_modes
    }

    /// `dell_battery_set_mode`: write the mode token's own value.
    fn set_mode(&self, tokenid: u16) -> Result<(), i32> {
        self.smbios.set_std_token_value(tokenid, USE_TVAL)
    }

    /// `dell_battery_read`: output[1] of the token read, EIO past INT_MAX.
    pub fn read(&self, tokenid: u16) -> Result<i32, i32> {
        let out =
            self.smbios
                .send_request_for_tokenid(CLASS_TOKEN_READ, SELECT_TOKEN_STD, tokenid, 0)?;
        i32::try_from(out[1]).map_err(|_| EIO)
    }

    /// `dell_battery_mode_is_active`: the read equals the token's value.
    fn mode_is_active(&self, tokenid: u16) -> bool {
        let Ok(ret) = self.read(tokenid) else {
            return false;
        };
        self.smbios
            .find_token(tokenid)
            .is_some_and(|t| t.value == ret as u16)
    }

    /// `dell_battery_set_custom_charge_start`.
    fn set_custom_charge_start(&self, start: i32) -> Result<(), i32> {
        let mut start = start.clamp(CHARGE_START_MIN, CHARGE_START_MAX);
        let end = self.read(BAT_CUSTOM_CHARGE_END)?;
        if end - start < CHARGE_MIN_DIFF {
            start = end - CHARGE_MIN_DIFF;
        }
        self.smbios
            .set_std_token_value(BAT_CUSTOM_CHARGE_START, start as u32)
    }

    /// `dell_battery_set_custom_charge_end`.
    fn set_custom_charge_end(&self, end: i32) -> Result<(), i32> {
        let mut end = end.clamp(CHARGE_END_MIN, CHARGE_END_MAX);
        let start = self.read(BAT_CUSTOM_CHARGE_START)?;
        if end - start < CHARGE_MIN_DIFF {
            end = start + CHARGE_MIN_DIFF;
        }
        self.smbios
            .set_std_token_value(BAT_CUSTOM_CHARGE_END, end as u32)
    }

    /// `charge_types_show`: the first supported mode that is active, EIO
    /// when none is.
    pub fn charge_types_show(&self) -> Result<String, FsError> {
        for (token, charge_type) in BATTERY_MODES {
            if self.supported_modes & bit(charge_type) == 0 || !self.mode_is_active(token) {
                continue;
            }
            return ext::charge_types_show(self.supported_modes, charge_type);
        }
        Err(ext::eio())
    }

    /// `charge_types_store`.
    pub fn charge_types_store(&self, buf: &str) -> Result<(), FsError> {
        let charge_type = ext::charge_types_parse(self.supported_modes, buf)?;
        let (token, _) = BATTERY_MODES
            .iter()
            .find(|(_, ct)| *ct == charge_type)
            .ok_or(FsError::NotFound)?;
        self.set_mode(*token).map_err(fs_err)
    }

    /// `charge_control_start_threshold_show`.
    pub fn start_show(&self) -> Result<String, FsError> {
        let start = self.read(BAT_CUSTOM_CHARGE_START).map_err(fs_err)?;
        if start > CHARGE_START_MAX {
            return Err(ext::eio());
        }
        Ok(format!("{start}\n"))
    }

    /// `charge_control_start_threshold_store`: `kstrtoint`, 0–100.
    pub fn start_store(&self, buf: &str) -> Result<(), FsError> {
        let start = kstrtoint(buf)?;
        if !(0..=100).contains(&start) {
            return Err(FsError::InvalidData);
        }
        self.set_custom_charge_start(start).map_err(fs_err)
    }

    /// `charge_control_end_threshold_show`.
    pub fn end_show(&self) -> Result<String, FsError> {
        let end = self.read(BAT_CUSTOM_CHARGE_END).map_err(fs_err)?;
        if end > CHARGE_END_MAX {
            return Err(ext::eio());
        }
        Ok(format!("{end}\n"))
    }

    /// `charge_control_end_threshold_store`: `kstrtouint` into an `int`
    /// (so a value past INT_MAX is negative), 0–100.
    pub fn end_store(&self, buf: &str) -> Result<(), FsError> {
        let end = kstrtouint(buf)? as i32;
        if !(0..=100).contains(&end) {
            return Err(FsError::InvalidData);
        }
        self.set_custom_charge_end(end).map_err(fs_err)
    }
}

/// `dell_battery_hook` ("Dell Primary Battery Extension").
#[derive(Debug)]
pub struct Hook(pub Arc<DellBattery>);

impl BatteryHook for Hook {
    fn name(&self) -> &'static str {
        "Dell Primary Battery Extension"
    }

    /// `dell_battery_add`: only the primary battery (`BAT0`); any other is
    /// accepted without attributes so the hook is not unloaded.
    fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
        let bid = acpi_bid(battery);
        if bid != "BAT0" {
            return Ok(());
        }
        let d = &self.0;
        let (a, b) = (d.clone(), d.clone());
        add_rw_attr(
            &battery.kobj,
            ATTRS[0],
            bid,
            move |_| a.start_show(),
            move |_, buf| b.start_store(buf),
        );
        let (a, b) = (d.clone(), d.clone());
        add_rw_attr(
            &battery.kobj,
            ATTRS[1],
            bid,
            move |_| a.end_show(),
            move |_, buf| b.end_store(buf),
        );
        let (a, b) = (d.clone(), d.clone());
        add_rw_attr(
            &battery.kobj,
            ATTRS[2],
            bid,
            move |_| a.charge_types_show(),
            move |_, buf| b.charge_types_store(buf),
        );
        Ok(())
    }

    /// `dell_battery_remove`.
    fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
        if acpi_bid(battery) == "BAT0" {
            remove_attrs(&battery.kobj, &ATTRS);
        }
        Ok(())
    }
}

/// `dell_battery_init` over `smbios`: register the hook when any mode
/// token exists.
pub fn register(smbios: Arc<DellSmbios>) -> Option<HookId> {
    let battery = DellBattery::new(smbios);
    if battery.supported_modes() == 0 {
        return None;
    }
    Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
        Arc::new(battery),
    ))))
}

/// `dell_device_table`: a Dell laptop by `DMI_SYS_VENDOR` and
/// `DMI_CHASSIS_TYPE` (both `DMI_MATCH`, a substring match; the chassis
/// type is the decimal of byte 5 & 0x7f).
pub fn dell_device_table_matches(sys_vendor: &str, chassis_type: Option<u8>) -> bool {
    let Some(chassis) = chassis_type else {
        return false;
    };
    let chassis = format!("{}", chassis & 0x7f);
    let any = |list: &[&str]| list.iter().any(|c| chassis.contains(c));
    (sys_vendor.contains("Dell Inc.") && any(&["8", "9", "10", "30", "31", "32"]))
        || (sys_vendor.contains("Dell Computer Corporation") && any(&["8"]))
}

/// The first SMBIOS type-3 structure long enough to carry the chassis
/// type (`dmi_save_type(dm, DMI_CHASSIS_TYPE, 5)`).
fn chassis_type() -> Option<u8> {
    narf_firmware_smbios::raw_structures_of_type(3)
        .iter()
        .find_map(|s| s.formatted().get(5).copied())
}

/// dell-laptop's battery half of `dell_init`: on a `dell_device_table`
/// machine with the dell-smbios layer bound, `dell_battery_init`.
pub fn init() -> Option<HookId> {
    let dmi = crate::amd_pmc_quirks::read_dmi();
    if !dell_device_table_matches(&dmi.sys_vendor, chassis_type()) {
        return None;
    }
    register(crate::dell_smbios::get()?)
}

#[cfg(feature = "kernel-test")]
#[path = "dell_battery_tests.rs"]
mod tests;
