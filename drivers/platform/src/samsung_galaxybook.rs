// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Samsung Galaxy Book battery charge limit: the `samsung-galaxybook`
//! power-supply extension's `charge_control_end_threshold`.
//!
//! Port of the battery half of Linux drivers/platform/x86/
//! samsung-galaxybook.c: `galaxybook_acpi_method` (the 21-byte `sawb`
//! buffer through the device's `CSFI` method, with its length, `rflg` and
//! `gunm` checks), `galaxybook_enable_acpi_feature`, `galaxybook_acpi_init`
//! (`SDLS(1)`, then the power-management feature), the
//! `charge_control_end_threshold_acpi_get` / `_set` calls,
//! `galaxybook_battery_ext_property_get` / `_set` (0 stored for "no
//! limit", reported as 100), and `galaxybook_battery_threshold_init`
//! ("Samsung Galaxy Book Battery Extension" on every battery). The
//! driver binds by ACPI HID (`galaxybook_device_ids`) from its own
//! initcall, independent of samsung-laptop's SMBIOS vendor gate.
//!
//! LINUX-GAP: only the battery extension is ported. The ACPI notify
//! handler and the notification enable (`GB_SASB_NOTIFICATIONS`), the
//! platform profile (`CSXI` performance modes), the keyboard backlight,
//! the hotkeys / i8042 filter and the firmware attributes are not, and
//! `SDLS(0)` is never run (NARF does not unbind platform drivers).

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_aml::Value;
use narf_filesystem::FsError;
use narf_power::power_supply_ext::{self as ext, PowerSupplyExt, Prop};

use crate::battery_hook::{method_path, AcpiMethods, Battery, BatteryHook, HookId};
use narf_lib::tcb_arena::TcbArc;

/// `DRIVER_NAME`, the extension's name.
pub const DRIVER_NAME: &str = "samsung-galaxybook";
/// `galaxybook_device_ids`.
pub const DEVICE_IDS: [&str; 6] = [
    "SAM0426", "SAM0427", "SAM0428", "SAM0429", "SAM0430", "SAMB430",
];

const GB_ACPI_METHOD_ENABLE: &str = "SDLS";
const GB_ACPI_METHOD_ENABLE_ON: u64 = 1;
const GB_ACPI_METHOD_SETTINGS: &str = "CSFI";

/// `GB_SAWB_LEN_SETTINGS`.
pub const GB_SAWB_LEN_SETTINGS: usize = 0x15;
const GB_SAWB_RFLG_POS: usize = 4;
const GB_SAWB_GB_GUNM_POS: usize = 5;
const GB_SAFN: u16 = 0x5843;
const GB_SASB_POWER_MANAGEMENT: u16 = 0x7a;
const GB_RFLG_SUCCESS: u8 = 0xaa;
const GB_GUNM_FAIL: u8 = 0xff;
const GB_GUNM_FEATURE_ENABLE: u8 = 0xbb;
const GB_GUNM_FEATURE_ENABLE_SUCCESS: u8 = 0xdd;
const GB_GUDS_FEATURE_ENABLE: u8 = 0xaa;
const GB_GUDS_FEATURE_ENABLE_SUCCESS: u8 = 0xcc;
const GB_GUNM_POWER_MANAGEMENT: u8 = 0x82;
const GB_GUDS_BATTERY_CHARGE_CONTROL: u8 = 0xe9;
const GB_GUDS_BATTERY_CHARGE_CONTROL_GET: u8 = 0x91;
const GB_GUDS_BATTERY_CHARGE_CONTROL_SET: u8 = 0x90;

const EIO: i32 = 5;
const ENXIO: i32 = 6;
const ENODEV: i32 = 19;
const EPROTO: i32 = 71;

/// `struct sawb` as the firmware sees it: `safn`, `sasb`, `rflg`, then
/// `gunm` and `guds[]` from byte 5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sawb(pub [u8; GB_SAWB_LEN_SETTINGS]);

impl Sawb {
    /// A zeroed buffer with `safn` / `sasb` / `gunm` set.
    pub fn new(sasb: u16, gunm: u8) -> Self {
        let mut b = [0u8; GB_SAWB_LEN_SETTINGS];
        b[0..2].copy_from_slice(&GB_SAFN.to_le_bytes());
        b[2..4].copy_from_slice(&sasb.to_le_bytes());
        b[GB_SAWB_GB_GUNM_POS] = gunm;
        Self(b)
    }

    pub fn gunm(&self) -> u8 {
        self.0[GB_SAWB_GB_GUNM_POS]
    }

    /// `guds[i]`.
    pub fn guds(&self, i: usize) -> u8 {
        self.0[GB_SAWB_GB_GUNM_POS + 1 + i]
    }

    pub fn set_guds(&mut self, i: usize, v: u8) {
        self.0[GB_SAWB_GB_GUNM_POS + 1 + i] = v;
    }
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "{DRIVER_NAME}: {args}");
}

/// One bound Galaxy Book device.
pub struct Galaxybook {
    acpi: Arc<dyn AcpiMethods>,
    /// The ACPI device's path.
    device: String,
}

impl core::fmt::Debug for Galaxybook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Galaxybook")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Galaxybook {
    pub fn new(acpi: Arc<dyn AcpiMethods>, device: &str) -> Self {
        Self {
            acpi,
            device: String::from(device),
        }
    }

    /// `galaxybook_acpi_method`: `buf` through `method`; the reply must be
    /// a buffer of the same length (EPROTO), with `rflg` success and no
    /// `gunm` failure (ENXIO); it replaces `buf`.
    fn acpi_method(&self, method: &str, buf: &mut Sawb) -> Result<(), i32> {
        let path = method_path(&self.device, method);
        let reply = match self
            .acpi
            .evaluate(&path, &[Value::Buffer(narf_aml::shared_bytes(&buf.0))])
        {
            Ok(Some(Value::Buffer(b))) => b,
            _ => {
                log(format_args!("failed to execute method {method}"));
                return Err(EIO);
            }
        };
        if reply.len() != GB_SAWB_LEN_SETTINGS {
            log(format_args!(
                "failed to execute {method}; response length mismatch"
            ));
            return Err(EPROTO);
        }
        if reply[GB_SAWB_RFLG_POS] != GB_RFLG_SUCCESS {
            log(format_args!(
                "failed to execute {method}; device did not respond with success code 0x{GB_RFLG_SUCCESS:x}"
            ));
            return Err(ENXIO);
        }
        if reply[GB_SAWB_GB_GUNM_POS] == GB_GUNM_FAIL {
            log(format_args!(
                "failed to execute {method}; device responded with failure code 0x{GB_GUNM_FAIL:x}"
            ));
            return Err(ENXIO);
        }
        buf.0.copy_from_slice(&reply);
        Ok(())
    }

    /// `galaxybook_enable_acpi_feature`.
    pub fn enable_acpi_feature(&self, sasb: u16) -> Result<(), i32> {
        let mut buf = Sawb::new(sasb, GB_GUNM_FEATURE_ENABLE);
        buf.set_guds(0, GB_GUDS_FEATURE_ENABLE);
        self.acpi_method(GB_ACPI_METHOD_SETTINGS, &mut buf)?;
        if buf.gunm() != GB_GUNM_FEATURE_ENABLE_SUCCESS
            && buf.guds(0) != GB_GUDS_FEATURE_ENABLE_SUCCESS
        {
            return Err(ENODEV);
        }
        Ok(())
    }

    /// `galaxybook_acpi_init`, its battery-relevant steps: `SDLS(1)` (the
    /// probe fails without it), then the power-management feature (a
    /// failure is only logged).
    pub fn acpi_init(&self) -> Result<(), i32> {
        self.acpi
            .evaluate(
                &method_path(&self.device, GB_ACPI_METHOD_ENABLE),
                &[Value::Integer(GB_ACPI_METHOD_ENABLE_ON)],
            )
            .map_err(|_| EIO)?;
        if self.enable_acpi_feature(GB_SASB_POWER_MANAGEMENT).is_err() {
            log(format_args!(
                "failed to initialize ACPI power management features; many features of this driver will not be available"
            ));
        }
        Ok(())
    }

    /// `charge_control_end_threshold_acpi_get`: the raw firmware value.
    pub fn end_threshold_acpi_get(&self) -> Result<u8, i32> {
        let mut buf = Sawb::new(GB_SASB_POWER_MANAGEMENT, GB_GUNM_POWER_MANAGEMENT);
        buf.set_guds(0, GB_GUDS_BATTERY_CHARGE_CONTROL);
        buf.set_guds(1, GB_GUDS_BATTERY_CHARGE_CONTROL_GET);
        self.acpi_method(GB_ACPI_METHOD_SETTINGS, &mut buf)?;
        Ok(buf.guds(1))
    }

    /// `charge_control_end_threshold_acpi_set`.
    pub fn end_threshold_acpi_set(&self, value: u8) -> Result<(), i32> {
        let mut buf = Sawb::new(GB_SASB_POWER_MANAGEMENT, GB_GUNM_POWER_MANAGEMENT);
        buf.set_guds(0, GB_GUDS_BATTERY_CHARGE_CONTROL);
        buf.set_guds(1, GB_GUDS_BATTERY_CHARGE_CONTROL_SET);
        buf.set_guds(2, value);
        self.acpi_method(GB_ACPI_METHOD_SETTINGS, &mut buf)
    }
}

fn fs_err(errno: i32) -> FsError {
    match errno {
        ENXIO => FsError::NoDeviceAddress,
        ENODEV => FsError::NoDevice,
        EPROTO => FsError::Protocol,
        _ => ext::eio(),
    }
}

impl PowerSupplyExt for Galaxybook {
    fn name(&self) -> &'static str {
        DRIVER_NAME
    }

    fn properties(&self) -> &[Prop] {
        &[Prop::ChargeControlEndThreshold]
    }

    /// `galaxybook_battery_ext_property_get`: 0 ("no limit") reads 100.
    fn get_property(&self, _supply: &str, prop: Prop) -> Result<i32, FsError> {
        if prop != Prop::ChargeControlEndThreshold {
            return Err(FsError::InvalidData);
        }
        let value = self.end_threshold_acpi_get().map_err(fs_err)?;
        Ok(if value == 0 { 100 } else { i32::from(value) })
    }

    /// `galaxybook_battery_ext_property_set`: the value is taken as a
    /// `u8` (Linux's truncation), must be 1–100, and 100 is sent as 0.
    fn set_property(&self, _supply: &str, prop: Prop, value: i32) -> Result<(), FsError> {
        if prop != Prop::ChargeControlEndThreshold {
            return Err(FsError::InvalidData);
        }
        let value = value as u8;
        if !(1..=100).contains(&value) {
            return Err(FsError::InvalidData);
        }
        let value = if value == 100 { 0 } else { value };
        self.end_threshold_acpi_set(value).map_err(fs_err)
    }

    fn property_is_writeable(&self, _supply: &str, prop: Prop) -> bool {
        prop == Prop::ChargeControlEndThreshold
    }
}

/// The galaxybook `battery_hook`: the extension on every battery.
#[derive(Debug)]
pub struct Hook(pub TcbArc<Galaxybook>);

impl BatteryHook for Hook {
    fn name(&self) -> &'static str {
        "Samsung Galaxy Book Battery Extension"
    }

    /// `galaxybook_battery_add`.
    fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
        ext::register_extension(&battery.name, self.0.clone())
    }

    /// `galaxybook_battery_remove`.
    fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
        ext::unregister_extension(&battery.name, DRIVER_NAME);
        Ok(())
    }
}

/// `galaxybook_battery_threshold_init`: the hook registers once the
/// threshold reads.
pub fn battery_threshold_init(gb: TcbArc<Galaxybook>) -> Option<HookId> {
    if let Err(e) = gb.end_threshold_acpi_get() {
        log(format_args!(
            "failed to get initial battery charge end threshold, error -{e}"
        ));
        return None;
    }
    Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
        gb,
    ))))
}

/// `galaxybook_probe` for the device at `device` (battery half).
pub fn probe(acpi: Arc<dyn AcpiMethods>, device: &str) -> Result<Option<HookId>, i32> {
    let gb = TcbArc::new(Galaxybook::new(acpi, device));
    if let Err(e) = gb.acpi_init() {
        log(format_args!("failed to initialize ACPI device: -{e}"));
        return Err(e);
    }
    Ok(battery_threshold_init(gb))
}

/// `galaxybook_platform_driver`: bind every present ACPI device with a
/// `galaxybook_device_ids` HID (the driver's `acpi_match_table`), each
/// through `galaxybook_probe`. A bound device is the platform device
/// `<HID>:<instance>`, parented and bound to its ACPI node as
/// `acpi_create_platform_device` does.
///
/// LINUX-GAP: Linux enumerates the platform device whether or not a
/// driver binds; NARF publishes it only once the probe succeeds.
pub fn galaxybook_probe_all() -> narf_init::InitResult {
    use crate::intel_scu_ipc::{
        acpi_device_name, acpi_device_present, acpi_modalias, acpi_platform_device_node,
    };
    let mut bound = 0usize;
    for hid in DEVICE_IDS {
        for node in narf_aml::find_all_devices_by_hid(hid) {
            if !acpi_device_present(&node.path) {
                continue;
            }
            let name = acpi_device_name(&node.path, hid);
            match probe(Arc::new(crate::battery_hook::AmlMethods), &node.path) {
                Ok(_) => {
                    let modalias = acpi_modalias(&node.path, hid);
                    acpi_platform_device_node(&node.path, &name, DRIVER_NAME, &modalias);
                    bound += 1;
                }
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "{DRIVER_NAME} {name}: probe with driver {DRIVER_NAME} failed with error -{e}"
                    );
                }
            }
        }
    }
    if bound == 0 {
        narf_init::InitResult::NotPresent
    } else {
        narf_init::InitResult::Ok
    }
}

#[cfg(feature = "kernel-test")]
#[path = "samsung_galaxybook_tests.rs"]
mod tests;
