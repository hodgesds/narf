// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Battery charge control: the vendor battery hooks.
//!
//! Each backend is a port of the Linux platform driver's battery hook and
//! reads and writes the firmware's own state on every access; nothing is
//! cached unless the Linux driver caches it (asus-wmi, which has no read
//! method; hp-wmi, which caches the last behaviour it wrote).
//!
//! | Backend | Linux source | Attributes |
//! |---|---|---|
//! | [`thinkpad`] | lenovo/thinkpad_acpi.c (HKEY `BCTG`/`BCCS`/`BCSG`/`BCSS`/`BDSG`/`BDSS`/`BICG`/`BICS`) | start/end thresholds (+ `charge_start_threshold`/`charge_stop_threshold` aliases), `charge_behaviour` |
//! | [`system76`] | system76_acpi.c (EC `GBCT`/`SBCT`) | start/end thresholds |
//! | [`asus`] | asus-wmi.c (WMI `DEVS` on `ASUS_WMI_DEVID_RSOC`) | end threshold |
//! | [`ideapad`] | lenovo/ideapad-laptop.c (VPC `GBMD`/`SBMC`) | `charge_types` extension |
//! | [`hp`] | hp/hp-wmi.c (`HPWMI_BATTERY_CHARGE_MODE`) | `charge_behaviour` extension |
//! | [`acer`] | acer-wmi-battery.c (WMI methods 19/20/21) | `temp`, `charge_types` extension |
//! | `crate::dell_battery` | dell/dell-laptop.c (dell-smbios tokens over WMI) | start/end thresholds, `charge_types` |
//! | `crate::samsung_galaxybook` | samsung-galaxybook.c (`CSFI` `sawb` buffer) | end threshold extension |
//!
//! Not ported: samsung-laptop's `battery_life_extender` (the SABI SMI
//! interface; `samsung_laptop.rs` only encodes commands).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_aml::Value;
use narf_filesystem::sysfs::{
    kobject_add_fallible_attr, kobject_add_writable_attr, kobject_remove_attr, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::power_supply_ext::{
    self as ext, bit, eio, kstrtouint, kstrtoul, PowerSupplyExt, Prop,
};

use crate::battery_hook::{acpi_bid, method_path, AcpiMethods, Battery, BatteryHook};
use narf_lib::tcb_arena::TcbArc;

/// `Debug` naming the type only: the backends hold a firmware handle.
macro_rules! opaque_debug {
    ($($t:ident),*) => {
        $(impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(stringify!($t))
            }
        })*
    };
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "{args}");
}

/// One `DEVICE_ATTR_RW` of a hook's attribute group on `kobj`; `show` and
/// `store` get the battery's ACPI name.
pub(crate) fn add_rw_attr<S, T>(kobj: &Kobject, name: &'static str, bid: &str, show: S, store: T)
where
    S: Fn(&str) -> Result<String, FsError> + Send + Sync + 'static,
    T: Fn(&str, &str) -> Result<(), FsError> + Send + Sync + 'static,
{
    let store_bid = String::from(bid);
    kobject_add_writable_attr(kobj, name, String::new, move |buf| {
        let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        store(&store_bid, s)
    });
    let bid = String::from(bid);
    kobject_add_fallible_attr(kobj, name, move || show(&bid));
}

/// `device_remove_groups`.
pub(crate) fn remove_attrs(kobj: &Kobject, names: &[&str]) {
    for name in names {
        kobject_remove_attr(kobj, name);
    }
}

/// `int` errno ordering for `min(ret, ...)` (ENODEV -19 < EIO -5).
fn errno_of(e: &FsError) -> i32 {
    match e {
        FsError::NoDevice => -19,
        FsError::InvalidData => -22,
        _ => -5,
    }
}

fn min_err(a: Result<(), FsError>, b: Result<(), FsError>) -> Result<(), FsError> {
    match (a, b) {
        (Ok(()), r) | (r, Ok(())) => r,
        (Err(x), Err(y)) => Err(if errno_of(&y) < errno_of(&x) { y } else { x }),
    }
}

// ── ThinkPad ──────────────────────────────────────────────────────────

/// lenovo/thinkpad_acpi.c "Battery Wear Control Driver".
pub mod thinkpad {
    use super::*;

    const GET_START: &str = "BCTG";
    const SET_START: &str = "BCCS";
    const GET_STOP: &str = "BCSG";
    const SET_STOP: &str = "BCSS";
    const GET_DISCHARGE: &str = "BDSG";
    const SET_DISCHARGE: &str = "BDSS";
    const GET_INHIBIT: &str = "BICG";
    const SET_INHIBIT: &str = "BICS";

    const BAT_PRIMARY: usize = 1;
    const BAT_SECONDARY: usize = 2;
    /// `METHOD_ERR`: the firmware's error flag in a response.
    const METHOD_ERR: u32 = 1 << 31;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum What {
        ThresholdStart,
        ThresholdStop,
        ForceDischarge,
        InhibitCharge,
    }

    /// `struct tpacpi_battery_data`.
    #[derive(Copy, Clone, Debug, Default)]
    struct Data {
        charge_start: i32,
        start_support: bool,
        charge_stop: i32,
        stop_support: bool,
        charge_behaviours: u32,
    }

    /// `struct tpacpi_battery_driver_data`.
    #[derive(Debug, Default)]
    struct State {
        batteries: [Data; 3],
        individual_addressing: bool,
    }

    opaque_debug!(Thinkpad);

    /// The HKEY battery methods of one machine.
    pub struct Thinkpad {
        acpi: Arc<dyn AcpiMethods>,
        hkey: String,
        /// `tp_features.battery_force_primary` (`battery_quirk_table`).
        force_primary: bool,
        /// `msleep(ms)` for `tpacpi_battery_set_validate`.
        msleep: fn(u64),
        state: IrqSafeSpinLock<State>,
    }

    /// The attribute group (`tpacpi_battery_attrs`).
    pub const ATTRS: [&str; 5] = [
        "charge_control_start_threshold",
        "charge_control_end_threshold",
        "charge_start_threshold",
        "charge_stop_threshold",
        "charge_behaviour",
    ];

    impl Thinkpad {
        pub fn new(
            acpi: Arc<dyn AcpiMethods>,
            hkey: &str,
            force_primary: bool,
            msleep: fn(u64),
        ) -> Arc<Self> {
            Arc::new(Self {
                acpi,
                hkey: String::from(hkey),
                force_primary,
                msleep,
                state: IrqSafeSpinLock::new(State::default()),
            })
        }

        fn data(&self, battery: usize) -> Data {
            self.state.lock().batteries[battery]
        }

        /// `tpacpi_battery_acpi_eval`: `acpi_evalf(hkey, &response,
        /// method, "dd", param)`, failing on `METHOD_ERR`.
        fn acpi_eval(&self, method: &str, param: i32) -> Result<i32, ()> {
            let path = method_path(&self.hkey, method);
            let Ok(v) = self
                .acpi
                .evaluate_integer(&path, &[i64::from(param) as u64])
            else {
                log(format_args!("thinkpad_acpi: {method}: evaluate failed"));
                return Err(());
            };
            let response = v as i32;
            if response as u32 & METHOD_ERR != 0 {
                log(format_args!(
                    "thinkpad_acpi: {method} evaluated but flagged as error"
                ));
                return Err(());
            }
            Ok(response)
        }

        /// `tpacpi_battery_get`.
        fn get(&self, what: What, battery: usize) -> Result<i32, FsError> {
            let data = self.data(battery);
            let nodev = |_| FsError::NoDevice;
            match what {
                What::ThresholdStart => {
                    if !data.start_support {
                        return Err(FsError::NoDevice);
                    }
                    Ok(self.acpi_eval(GET_START, battery as i32).map_err(nodev)? & 0xFF)
                }
                What::ThresholdStop => {
                    if !data.stop_support {
                        return Err(FsError::NoDevice);
                    }
                    // 0 is the firmware default: charge to 100%.
                    match self.acpi_eval(GET_STOP, battery as i32).map_err(nodev)? & 0xFF {
                        0 => Ok(100),
                        v => Ok(v),
                    }
                }
                What::ForceDischarge => Ok(self
                    .acpi_eval(GET_DISCHARGE, battery as i32)
                    .map_err(nodev)?
                    & 0x01),
                What::InhibitCharge => {
                    Ok(self.acpi_eval(GET_INHIBIT, battery as i32).map_err(nodev)? & 0x01)
                }
            }
        }

        /// `tpacpi_battery_set`.
        fn set(&self, what: What, battery: usize, value: i32) -> Result<(), FsError> {
            // The value in the low 8 bits, the battery in bits 8-9.
            // BCSS encodes the user-visible 100% as zero (EC default).
            // Keep the logical value for set_validate: get() decodes
            // that zero back to 100 before comparing the read-back.
            let wire_value = if what == What::ThresholdStop && value == 100 {
                0
            } else {
                value
            };
            let param = wire_value | (battery as i32) << 8;
            let (method, param) = match what {
                What::ThresholdStart => (SET_START, param),
                What::ThresholdStop => (SET_STOP, param),
                What::ForceDischarge => (SET_DISCHARGE, param),
                // Battery in bits 4-5; break on AC detach; effective time
                // 0xFFFF (forever) in bits 8-23.
                What::InhibitCharge => (SET_INHIBIT, value | (battery as i32) << 4 | 0xFFFF << 8),
            };
            self.acpi_eval(method, param).map(|_| ()).map_err(|_| {
                log(format_args!(
                    "thinkpad_acpi: failed to set {what:?} on battery {battery}"
                ));
                FsError::NoDevice
            })
        }

        /// `tpacpi_battery_set_validate`: write, read back, wait 500 ms
        /// and read once more before giving up with EIO. NARF also
        /// applies this to thresholds; upstream's threshold stores call
        /// the plain setter. Reference: [Linux thinkpad_acpi.c](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/platform/x86/lenovo/thinkpad_acpi.c).
        fn set_validate(&self, what: What, battery: usize, value: i32) -> Result<(), FsError> {
            self.set(what, battery, value).map_err(|e| {
                // Preserve the threshold store's existing errno for a
                // rejected BCSS command, distinct from a read-back mismatch.
                if what == What::ThresholdStop {
                    FsError::InvalidData
                } else {
                    e
                }
            })?;
            if self.get(what, battery)? == value {
                return Ok(());
            }
            (self.msleep)(500);
            if self.get(what, battery)? == value {
                return Ok(());
            }
            Err(eio())
        }

        /// `tpacpi_battery_probe`.
        fn probe(&self, battery: usize) -> Result<(), ()> {
            self.state.lock().batteries[battery] = Data::default();
            let has = |m: &str| self.acpi.has_method(&method_path(&self.hkey, m));
            let fail = |what: &str| {
                log(format_args!(
                    "thinkpad_acpi: Error probing battery {what}{battery}"
                ));
            };
            if has(GET_START) {
                let ret = self
                    .acpi_eval(GET_START, battery as i32)
                    .inspect_err(|_| fail(""))?;
                let mut st = self.state.lock();
                if ret & 1 << 9 != 0 {
                    st.individual_addressing = true;
                }
                if ret & 1 << 8 == 0 {
                    return Err(());
                }
                st.batteries[battery].start_support = true;
                drop(st);
                let start = self
                    .get(What::ThresholdStart, battery)
                    .map_err(|_| fail(""))?;
                self.state.lock().batteries[battery].charge_start = start;
            }
            if has(GET_STOP) {
                let ret = self
                    .acpi_eval(GET_STOP, battery as i32)
                    .inspect_err(|_| fail("stop; "))?;
                if ret & 1 << 8 == 0 {
                    return Err(());
                }
                self.state.lock().batteries[battery].stop_support = true;
                let stop = self
                    .get(What::ThresholdStop, battery)
                    .map_err(|_| fail("stop: "))?;
                self.state.lock().batteries[battery].charge_stop = stop;
            }
            if has(GET_DISCHARGE) {
                let ret = self
                    .acpi_eval(GET_DISCHARGE, battery as i32)
                    .inspect_err(|_| fail("discharge; "))?;
                if ret & 1 << 8 != 0 {
                    self.state.lock().batteries[battery].charge_behaviours |=
                        bit(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE);
                }
            }
            if has(GET_INHIBIT) {
                let ret = self
                    .acpi_eval(GET_INHIBIT, battery as i32)
                    .inspect_err(|_| fail("inhibit charge; "))?;
                if ret & 1 << 5 != 0 {
                    self.state.lock().batteries[battery].charge_behaviours |=
                        bit(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE);
                }
            }
            let data = {
                let mut st = self.state.lock();
                st.batteries[battery].charge_behaviours |= bit(ext::CHARGE_BEHAVIOUR_AUTO);
                st.batteries[battery]
            };
            log(format_args!(
                "thinkpad_acpi: battery {battery} registered (start {}, stop {}, behaviours: {:#x})",
                data.charge_start, data.charge_stop, data.charge_behaviours
            ));
            Ok(())
        }

        /// `tpacpi_battery_get_id`.
        fn get_id(&self, name: &str) -> usize {
            if name == "BAT0" || self.force_primary {
                return BAT_PRIMARY;
            }
            if name == "BAT1" {
                return BAT_SECONDARY;
            }
            log(format_args!(
                "thinkpad_acpi: unknown battery {name}, assuming primary"
            ));
            BAT_PRIMARY
        }

        /// The battery the threshold calls address: per name with
        /// individual addressing, else the primary.
        fn addressed(&self, name: &str) -> usize {
            if self.state.lock().individual_addressing {
                self.get_id(name)
            } else {
                BAT_PRIMARY
            }
        }

        /// `tpacpi_battery_store`.
        fn store(&self, what: What, name: &str, buf: &str) -> Result<(), FsError> {
            let battery = self.addressed(name);
            let value = kstrtoul(buf)?;
            let data = self.data(battery);
            match what {
                What::ThresholdStart => {
                    if !data.start_support {
                        return Err(FsError::NoDevice);
                    }
                    if value > 99 || value > data.charge_stop as u64 {
                        return Err(FsError::InvalidData);
                    }
                    self.set_validate(What::ThresholdStart, battery, value as i32)?;
                    self.state.lock().batteries[battery].charge_start = value as i32;
                    Ok(())
                }
                What::ThresholdStop => {
                    if !data.stop_support {
                        return Err(FsError::NoDevice);
                    }
                    if !(1..=100).contains(&value) || value < data.charge_start as u64 {
                        return Err(FsError::InvalidData);
                    }
                    self.set_validate(What::ThresholdStop, battery, value as i32)?;
                    self.state.lock().batteries[battery].charge_stop = value as i32;
                    Ok(())
                }
                _ => Err(FsError::InvalidData),
            }
        }

        /// `tpacpi_battery_show`.
        fn show(&self, what: What, name: &str) -> Result<String, FsError> {
            let battery = self.addressed(name);
            let v = self.get(what, battery).map_err(|_| FsError::NoDevice)?;
            Ok(format!("{v}\n"))
        }

        /// `charge_behaviour_show`.
        fn behaviour_show(&self, name: &str) -> Result<String, FsError> {
            let battery = self.get_id(name);
            let available = self.data(battery).charge_behaviours;
            let mut active = ext::CHARGE_BEHAVIOUR_AUTO;
            if available & bit(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE) != 0
                && self
                    .get(What::ForceDischarge, battery)
                    .map_err(|_| FsError::NoDevice)?
                    != 0
            {
                active = ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE;
            } else if available & bit(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE) != 0
                && self
                    .get(What::InhibitCharge, battery)
                    .map_err(|_| FsError::NoDevice)?
                    != 0
            {
                active = ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE;
            }
            ext::charge_behaviour_show(available, active)
        }

        /// `charge_behaviour_store`.
        fn behaviour_store(&self, name: &str, buf: &str) -> Result<(), FsError> {
            let battery = self.get_id(name);
            let available = self.data(battery).charge_behaviours;
            let selected = ext::charge_behaviour_parse(available, buf)?;
            let has = |b: i32| available & bit(b) != 0;
            let (discharge, inhibit) = (What::ForceDischarge, What::InhibitCharge);
            match selected {
                ext::CHARGE_BEHAVIOUR_AUTO => {
                    let mut ret = Ok(());
                    if has(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE) {
                        ret = self.set_validate(discharge, battery, 0);
                    }
                    if has(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE) {
                        ret = min_err(ret, self.set_validate(inhibit, battery, 0));
                    }
                    ret
                }
                ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE => {
                    let mut ret = Ok(());
                    if has(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE) {
                        ret = self.set_validate(inhibit, battery, 0);
                    }
                    min_err(ret, self.set_validate(discharge, battery, 1))
                }
                ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE => {
                    let mut ret = Ok(());
                    if has(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE) {
                        ret = self.set_validate(discharge, battery, 0);
                    }
                    min_err(ret, self.set_validate(inhibit, battery, 1))
                }
                _ => Err(FsError::InvalidData),
            }
        }
    }

    /// `battery_hook` ("ThinkPad Battery Extension").
    #[derive(Debug)]
    pub struct Hook(pub Arc<Thinkpad>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "ThinkPad Battery Extension"
        }

        /// `tpacpi_battery_add`.
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            let bid = acpi_bid(battery);
            let id = self.0.get_id(bid);
            self.0.probe(id).map_err(|_| FsError::NoDevice)?;
            let kobj = &battery.kobj;
            for (name, what) in [
                ("charge_control_start_threshold", What::ThresholdStart),
                ("charge_control_end_threshold", What::ThresholdStop),
                ("charge_start_threshold", What::ThresholdStart),
                ("charge_stop_threshold", What::ThresholdStop),
            ] {
                let (a, b) = (self.0.clone(), self.0.clone());
                add_rw_attr(
                    kobj,
                    name,
                    bid,
                    move |n| a.show(what, n),
                    move |n, buf| b.store(what, n, buf),
                );
            }
            let (a, b) = (self.0.clone(), self.0.clone());
            add_rw_attr(
                kobj,
                "charge_behaviour",
                bid,
                move |n| a.behaviour_show(n),
                move |n, buf| b.behaviour_store(n, buf),
            );
            Ok(())
        }

        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            remove_attrs(&battery.kobj, &ATTRS);
            Ok(())
        }
    }

    /// `tpacpi_parse_fw_id`: the BIOS model id of a ThinkPad BIOS
    /// version string (`xxyTkkWW` → `TPID(x, x)`, `xxxyTkkW` →
    /// `TPID3(x, x, x)`).
    pub fn bios_model(version: &str) -> Option<u32> {
        let s = version.as_bytes();
        if s.len() < 8
            || !s[..8]
                .iter()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            return None;
        }
        let (a, b, c) = (u32::from(s[0]), u32::from(s[1]), u32::from(s[2]));
        if s[3] == b'T' || s[3] == b'N' {
            Some(a << 8 | b)
        } else if s[4] == b'T' || s[4] == b'N' {
            Some(a << 16 | b << 8 | c)
        } else {
            None
        }
    }

    /// `battery_quirk_table`: models whose primary battery is `BAT1`
    /// break individual addressing.
    pub fn force_primary(vendor_lenovo: bool, bios_version: &str) -> bool {
        const fn tpid(a: u8, b: u8) -> u32 {
            (a as u32) << 8 | b as u32
        }
        const fn tpid3(a: u8, b: u8, c: u8) -> u32 {
            (a as u32) << 16 | (b as u32) << 8 | c as u32
        }
        const QUIRKS: [u32; 8] = [
            tpid(b'G', b'8'),        // ThinkPad X131e
            tpid(b'8', b'F'),        // Thinkpad X120e
            tpid(b'J', b'7'),        // B5400
            tpid(b'J', b'I'),        // Thinkpad 11e
            tpid3(b'R', b'0', b'B'), // Thinkpad 11e gen 3
            tpid3(b'R', b'0', b'C'), // Thinkpad 13
            tpid3(b'R', b'0', b'J'), // Thinkpad 13 gen 2
            tpid3(b'R', b'0', b'K'), // Thinkpad 11e gen 4 celeron BIOS
        ];
        vendor_lenovo && bios_model(bios_version).is_some_and(|m| QUIRKS.contains(&m))
    }

    /// Linux `msleep` from a sysfs store: a timer-wheel sleep, through
    /// `wait_sync`, which parks the writing task (no lock is held here;
    /// `Kobject::attr_store` drops its map lock before calling in).
    fn msleep(ms: u64) {
        narf_filesystem::wait_sync(narf_time::msleep(ms));
    }

    /// `tpacpi_battery_init`: register the hook for the HKEY device at
    /// `hkey`.
    pub fn register(hkey: &str) -> crate::battery_hook::HookId {
        let dmi = crate::amd_pmc_quirks::read_dmi();
        let lenovo = ["LENOVO", "NEC"]
            .iter()
            .any(|v| dmi.sys_vendor.contains(v) || dmi.board_vendor.contains(v));
        let tp = Thinkpad::new(
            Arc::new(crate::battery_hook::AmlMethods),
            hkey,
            force_primary(lenovo, &dmi.bios_version),
            msleep,
        );
        crate::battery_hook::battery_hook_register(Arc::new(Hook(tp)))
    }
}

// ── System76 ──────────────────────────────────────────────────────────

/// system76_acpi.c: the open EC's `GBCT`/`SBCT` thresholds.
pub mod system76 {
    use super::*;

    /// `BATTERY_THRESHOLD_INVALID`.
    const THRESHOLD_INVALID: u64 = 0xFF;
    const THRESHOLD_START: u64 = 0;
    const THRESHOLD_END: u64 = 1;

    pub const ATTRS: [&str; 2] = [
        "charge_control_start_threshold",
        "charge_control_end_threshold",
    ];

    opaque_debug!(System76);

    pub struct System76 {
        acpi: Arc<dyn AcpiMethods>,
        /// `ec_get_handle()`: the boot EC, when there is one.
        ec: Option<String>,
    }

    impl System76 {
        pub fn new(acpi: Arc<dyn AcpiMethods>, ec: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                acpi,
                ec: ec.map(String::from),
            })
        }

        /// `battery_get_threshold`.
        fn get(&self, which: u64) -> Result<String, FsError> {
            let ec = self.ec.as_deref().ok_or(FsError::NoDevice)?;
            let v = self
                .acpi
                .evaluate_integer(&method_path(ec, "GBCT"), &[which])
                .map_err(|_| eio())?;
            if v == THRESHOLD_INVALID {
                return Err(FsError::InvalidData);
            }
            Ok(format!("{}\n", v as i32))
        }

        /// `battery_set_threshold`.
        fn set(&self, which: u64, buf: &str) -> Result<(), FsError> {
            let ec = self.ec.as_deref().ok_or(FsError::NoDevice)?;
            let value = kstrtouint(buf)?;
            if value > 100 {
                return Err(FsError::InvalidData);
            }
            self.acpi
                .evaluate(
                    &method_path(ec, "SBCT"),
                    &[Value::Integer(which), Value::Integer(u64::from(value))],
                )
                .map(|_| ())
                .map_err(|_| eio())
        }
    }

    /// `system76_battery_hook` ("System76 Battery Extension").
    #[derive(Debug)]
    pub struct Hook(pub Arc<System76>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "System76 Battery Extension"
        }

        /// `system76_battery_add`: the EC drives one battery, `BAT0`.
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            if acpi_bid(battery) != "BAT0" {
                return Err(FsError::NoDevice);
            }
            for (name, which) in [(ATTRS[0], THRESHOLD_START), (ATTRS[1], THRESHOLD_END)] {
                let (a, b) = (self.0.clone(), self.0.clone());
                add_rw_attr(
                    &battery.kobj,
                    name,
                    acpi_bid(battery),
                    move |_| a.get(which),
                    move |_, buf| b.set(which, buf),
                );
            }
            Ok(())
        }

        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            remove_attrs(&battery.kobj, &ATTRS);
            Ok(())
        }
    }

    /// `system76_battery_init`, run by the probe of the System76 ACPI
    /// device at `device` when it has an open EC (`NFAN`).
    pub fn register(device: &str) -> Option<crate::battery_hook::HookId> {
        let acpi: Arc<dyn AcpiMethods> = Arc::new(crate::battery_hook::AmlMethods);
        if !acpi.has_method(&method_path(device, "NFAN")) {
            return None;
        }
        let ec = narf_aml::find_all_devices_by_hid("PNP0C09")
            .first()
            .map(|d| d.path.clone());
        let s76 = System76::new(acpi, ec.as_deref());
        Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
            s76,
        ))))
    }
}

// ── ASUS ──────────────────────────────────────────────────────────────

/// asus-wmi.c "Battery": the end threshold through `DEVS` on
/// `ASUS_WMI_DEVID_RSOC`.
pub mod asus {
    use super::*;

    use crate::asus_wmi::{evaluate_method3_on, AsusWmiError, DSTS_PRESENCE_BIT, METHODID_DEVS};

    /// `ASUS_WMI_DEVID_RSOC`.
    pub const DEVID_RSOC: u32 = 0x0012_0057;
    const ATTR: &str = "charge_control_end_threshold";

    opaque_debug!(Asus);

    pub struct Asus {
        acpi: Arc<dyn AcpiMethods>,
        /// The `ASUS_WMI_MGMT_GUID` method (`WMxx`).
        wmi_method: String,
        /// `asus->dsts_id`.
        dsts_id: u32,
        /// `charge_end_threshold`: the firmware has no read method.
        end_threshold: AtomicI32,
    }

    impl Asus {
        pub fn new(acpi: Arc<dyn AcpiMethods>, wmi_method: &str, dsts_id: u32) -> Arc<Self> {
            Arc::new(Self {
                acpi,
                wmi_method: String::from(wmi_method),
                dsts_id,
                end_threshold: AtomicI32::new(-1),
            })
        }

        /// `asus_wmi_evaluate_method`, errors as errnos.
        fn evaluate(&self, method_id: u32, arg0: u32, arg1: u32) -> Result<u32, FsError> {
            evaluate_method3_on(&*self.acpi, &self.wmi_method, method_id, arg0, arg1, 0).map_err(
                |e| match e {
                    AsusWmiError::Io => eio(),
                    AsusWmiError::NoDevice => FsError::NoDevice,
                },
            )
        }

        /// `asus_wmi_set_devstate`.
        fn set_devstate(&self, dev_id: u32, ctrl: u32) -> Result<u32, FsError> {
            self.evaluate(METHODID_DEVS, dev_id, ctrl)
        }

        /// `asus_wmi_dev_is_present`.
        pub fn dev_is_present(&self, dev_id: u32) -> bool {
            match self.evaluate(self.dsts_id, dev_id, 0) {
                Ok(v) if v != u32::MAX => v & DSTS_PRESENCE_BIT != 0,
                _ => false,
            }
        }

        fn show(&self) -> Result<String, FsError> {
            match self.end_threshold.load(Ordering::Acquire) {
                v @ 0..=100 => Ok(format!("{v}\n")),
                _ => Err(FsError::NoData),
            }
        }

        fn store(&self, buf: &str) -> Result<(), FsError> {
            let value = kstrtouint(buf)?;
            if value > 100 {
                return Err(FsError::InvalidData);
            }
            if self.set_devstate(DEVID_RSOC, value)? != 1 {
                return Err(eio());
            }
            self.end_threshold.store(value as i32, Ordering::Release);
            Ok(())
        }
    }

    /// `battery_hook` ("ASUS Battery Extension").
    #[derive(Debug)]
    pub struct Hook(pub Arc<Asus>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "ASUS Battery Extension"
        }

        /// `asus_wmi_battery_add`: the method addresses no battery, so
        /// only the first one's names are taken; the threshold is reset
        /// to 100 (the firmware keeps it until power-off, and cannot be
        /// read).
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            if !["BAT0", "BAT1", "BATC", "BATT"].contains(&acpi_bid(battery)) {
                return Err(FsError::NoDevice);
            }
            let (a, b) = (self.0.clone(), self.0.clone());
            add_rw_attr(
                &battery.kobj,
                ATTR,
                acpi_bid(battery),
                move |_| a.show(),
                move |_, buf| b.store(buf),
            );
            self.0.end_threshold.store(100, Ordering::Release);
            let ret = match self.0.set_devstate(DEVID_RSOC, 100) {
                Err(e) => {
                    log(format_args!(
                        "asus_wmi: Failed to reset battery charge threshold"
                    ));
                    Err(e)
                }
                Ok(rv) if rv != 1 => {
                    log(format_args!(
                        "asus_wmi: Error in battery charge threshold reset"
                    ));
                    Err(eio())
                }
                Ok(_) => Ok(()),
            };
            if ret.is_err() {
                kobject_remove_attr(&battery.kobj, ATTR);
            }
            ret
        }

        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            kobject_remove_attr(&battery.kobj, ATTR);
            Ok(())
        }
    }

    /// `asus_wmi_battery_init`, from the asus-wmi probe with the
    /// management method `wm` and its DSTS id: the hook registers when
    /// `RSOC` is present.
    pub fn register(wm: &str, dsts_id: u32) -> Option<crate::battery_hook::HookId> {
        let asus = Asus::new(Arc::new(crate::battery_hook::AmlMethods), wm, dsts_id);
        if !asus.dev_is_present(DEVID_RSOC) {
            return None;
        }
        Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
            asus,
        ))))
    }
}

// ── IdeaPad ───────────────────────────────────────────────────────────

/// lenovo/ideapad-laptop.c: `charge_types` from the VPC device's
/// `GBMD` / `SBMC`.
pub mod ideapad {
    use super::*;

    const GBMD_RAPID_CHARGE_STATE_BIT: u32 = 2;
    const GBMD_CONSERVATION_STATE_BIT: u32 = 5;
    const GBMD_RAPID_CHARGE_SUPPORTED_BIT: u32 = 17;
    const SBMC_CONSERVATION_ON: u64 = 3;
    const SBMC_CONSERVATION_OFF: u64 = 5;
    const SBMC_RAPID_CHARGE_ON: u64 = 7;
    const SBMC_RAPID_CHARGE_OFF: u64 = 8;

    opaque_debug!(Ideapad);

    /// `ideapad_battery_ext_v1` / `_v2`.
    pub struct Ideapad {
        acpi: Arc<dyn AcpiMethods>,
        vpc: String,
        /// `priv->features.rapid_charge`.
        rapid_charge: bool,
    }

    impl Ideapad {
        pub fn new(acpi: Arc<dyn AcpiMethods>, vpc: &str, rapid_charge: bool) -> TcbArc<Self> {
            TcbArc::new(Self {
                acpi,
                vpc: String::from(vpc),
                rapid_charge,
            })
        }

        /// `eval_gbmd`.
        fn gbmd(&self) -> Result<u64, FsError> {
            self.acpi
                .evaluate_integer(&method_path(&self.vpc, "GBMD"), &[])
                .map_err(|_| eio())
        }

        /// `exec_sbmc`.
        fn sbmc(&self, arg: u64) -> Result<(), FsError> {
            self.acpi
                .evaluate(&method_path(&self.vpc, "SBMC"), &[Value::Integer(arg)])
                .map(|_| ())
                .map_err(|_| eio())
        }
    }

    impl PowerSupplyExt for Ideapad {
        fn name(&self) -> &'static str {
            "ideapad_laptop"
        }
        fn properties(&self) -> &[Prop] {
            &[Prop::ChargeTypes]
        }
        fn charge_types(&self) -> u32 {
            let v1 = bit(ext::CHARGE_TYPE_STANDARD) | bit(ext::CHARGE_TYPE_LONGLIFE);
            if self.rapid_charge {
                v1 | bit(ext::CHARGE_TYPE_FAST)
            } else {
                v1
            }
        }

        /// `ideapad_psy_ext_get_prop`.
        fn get_property(&self, _supply: &str, _prop: Prop) -> Result<i32, FsError> {
            let result = self.gbmd()?;
            let is_rapid = self.rapid_charge && result & 1 << GBMD_RAPID_CHARGE_STATE_BIT != 0;
            let is_conservation = result & 1 << GBMD_CONSERVATION_STATE_BIT != 0;
            if is_rapid && is_conservation {
                log(format_args!(
                    "ideapad_laptop: unexpected charge_types: both [Fast] and [Long_Life] are enabled"
                ));
                return Err(FsError::InvalidData);
            }
            Ok(if is_rapid {
                ext::CHARGE_TYPE_FAST
            } else if is_conservation {
                ext::CHARGE_TYPE_LONGLIFE
            } else {
                ext::CHARGE_TYPE_STANDARD
            })
        }

        /// `ideapad_psy_ext_set_prop`.
        fn set_property(&self, _supply: &str, _prop: Prop, value: i32) -> Result<(), FsError> {
            let (op1, op2) = match value {
                ext::CHARGE_TYPE_FAST if self.rapid_charge => {
                    (SBMC_CONSERVATION_OFF, SBMC_RAPID_CHARGE_ON)
                }
                ext::CHARGE_TYPE_LONGLIFE => (SBMC_RAPID_CHARGE_OFF, SBMC_CONSERVATION_ON),
                ext::CHARGE_TYPE_STANDARD => (SBMC_RAPID_CHARGE_OFF, SBMC_CONSERVATION_OFF),
                _ => return Err(FsError::InvalidData),
            };
            // Without rapid charge, op1 is RAPID_CHARGE_OFF: skipped.
            if self.rapid_charge {
                self.sbmc(op1)?;
            }
            self.sbmc(op2)
        }

        fn property_is_writeable(&self, _supply: &str, _prop: Prop) -> bool {
            true
        }
    }

    /// `battery_hook` ("Ideapad Battery Extension").
    #[derive(Debug)]
    pub struct Hook(pub TcbArc<Ideapad>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "Ideapad Battery Extension"
        }
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::register_extension(&battery.name, self.0.clone())
        }
        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::unregister_extension(&battery.name, self.0.name());
            Ok(())
        }
    }

    /// `ideapad_check_features`: the hook registers when the VPC device
    /// at `vpc` has `GBMD` and `SBMC` and `GBMD` evaluates.
    pub fn register(vpc: &str) -> Option<crate::battery_hook::HookId> {
        let acpi: Arc<dyn AcpiMethods> = Arc::new(crate::battery_hook::AmlMethods);
        if !acpi.has_method(&method_path(vpc, "GBMD"))
            || !acpi.has_method(&method_path(vpc, "SBMC"))
        {
            return None;
        }
        let val = acpi.evaluate_integer(&method_path(vpc, "GBMD"), &[]).ok()?;
        let rapid = val & 1 << GBMD_RAPID_CHARGE_SUPPORTED_BIT != 0;
        let ideapad = Ideapad::new(acpi, vpc, rapid);
        Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
            ideapad,
        ))))
    }
}

// ── HP ────────────────────────────────────────────────────────────────

/// hp/hp-wmi.c "charge control": `charge_behaviour` through
/// `HPWMI_BATTERY_CHARGE_MODE`.
pub mod hp {
    use super::*;
    use crate::hp_wmi::{build_bios_args, encode_outsize_for_pvsz, HpWmiCommand, HpWmiVerb};

    const CHARGE_MODE_AUTO: u32 = 0x00;
    const CHARGE_MODE_FORCE_DISCHARGE: u32 = 0x02;
    const CHARGE_MODE_INHIBIT: u32 = 0x05;

    opaque_debug!(Hp);

    /// `hp_wmi_charge_extension`.
    pub struct Hp {
        acpi: Arc<dyn AcpiMethods>,
        /// The BIOS GUID's `WMxx` method.
        wmi_method: String,
        /// `hp_wmi_charge_behaviour`: the last behaviour set (the
        /// firmware's read reports charging state, not the policy).
        behaviour: AtomicI32,
    }

    impl Hp {
        pub fn new(acpi: Arc<dyn AcpiMethods>, wmi_method: &str) -> TcbArc<Self> {
            TcbArc::new(Self {
                acpi,
                wmi_method: String::from(wmi_method),
                behaviour: AtomicI32::new(ext::CHARGE_BEHAVIOUR_AUTO),
            })
        }

        /// `hp_wmi_perform_query` for the charge mode: `Ok(Err(code))`
        /// for a nonzero `bios_return.return_code` (a positive return in
        /// Linux).
        fn query(
            &self,
            verb: HpWmiVerb,
            input: &[u8],
            output: &mut [u8],
        ) -> Result<Result<(), u32>, FsError> {
            let args = build_bios_args(verb, HpWmiCommand::BatteryChargeMode, input)
                .ok_or(FsError::InvalidData)?;
            let mid = encode_outsize_for_pvsz(output.len()).ok_or(FsError::InvalidData)?;
            let reply = self
                .acpi
                .evaluate(
                    &self.wmi_method,
                    &[
                        Value::Integer(0),
                        Value::Integer(u64::from(mid)),
                        Value::Buffer(narf_aml::shared_bytes(&args)),
                    ],
                )
                .map_err(|_| eio())?;
            let Some(Value::Buffer(buf)) = reply else {
                return Err(FsError::InvalidData);
            };
            if buf.len() < 8 {
                return Err(FsError::InvalidData);
            }
            let code = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if code != 0 {
                return Ok(Err(code));
            }
            let n = (buf.len() - 8).min(output.len());
            output[..n].copy_from_slice(&buf[8..8 + n]);
            output[n..].fill(0);
            Ok(Ok(()))
        }

        /// `hp_wmi_charge_mode_read`.
        pub fn mode_read(&self) -> Result<u32, FsError> {
            let mut out = [0u8; 4];
            // LINUX-GAP: `zero_if_sup(val)` sends no input on firmware
            // that rejects one; NARF's hp_wmi always sends the word.
            self.query(HpWmiVerb::Read, &[0; 4], &mut out)?
                .map_err(|_| FsError::InvalidData)?;
            Ok(u32::from_le_bytes(out) & 0xFF)
        }

        /// `hp_wmi_charge_mode_write`.
        fn mode_write(&self, mode: u32) -> Result<(), FsError> {
            let word = (mode << 8) & 0xFF00;
            self.query(HpWmiVerb::Write, &word.to_le_bytes(), &mut [])?
                .map_err(|_| FsError::InvalidData)
        }
    }

    /// `hp_wmi_charge_mode_to_behaviour`.
    pub fn mode_to_behaviour(mode: u32) -> Option<i32> {
        match mode {
            // 0x01 is "charging", not a policy.
            0x00 | 0x01 => Some(ext::CHARGE_BEHAVIOUR_AUTO),
            // Also reported on battery alone; kept so a persisted AC
            // policy survives a reboot.
            0x02 => Some(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE),
            0x04..=0x06 => Some(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE),
            _ => None,
        }
    }

    impl PowerSupplyExt for Hp {
        fn name(&self) -> &'static str {
            "hp-wmi-charge-control"
        }
        fn properties(&self) -> &[Prop] {
            &[Prop::ChargeBehaviour]
        }
        fn charge_behaviours(&self) -> u32 {
            bit(ext::CHARGE_BEHAVIOUR_AUTO)
                | bit(ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE)
                | bit(ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE)
        }
        fn get_property(&self, _supply: &str, prop: Prop) -> Result<i32, FsError> {
            if prop != Prop::ChargeBehaviour {
                return Err(FsError::InvalidData);
            }
            Ok(self.behaviour.load(Ordering::Acquire))
        }
        /// `hp_wmi_charge_set_behaviour`.
        fn set_property(&self, _supply: &str, prop: Prop, value: i32) -> Result<(), FsError> {
            if prop != Prop::ChargeBehaviour {
                return Err(FsError::InvalidData);
            }
            let mode = match value {
                ext::CHARGE_BEHAVIOUR_AUTO => CHARGE_MODE_AUTO,
                ext::CHARGE_BEHAVIOUR_INHIBIT_CHARGE => CHARGE_MODE_INHIBIT,
                ext::CHARGE_BEHAVIOUR_FORCE_DISCHARGE => CHARGE_MODE_FORCE_DISCHARGE,
                _ => return Err(FsError::InvalidData),
            };
            self.mode_write(mode)?;
            self.behaviour.store(value, Ordering::Release);
            Ok(())
        }
        fn property_is_writeable(&self, _supply: &str, prop: Prop) -> bool {
            prop == Prop::ChargeBehaviour
        }
    }

    /// `hp_wmi_charge_battery_hook` ("HP WMI charge control").
    #[derive(Debug)]
    pub struct Hook(pub TcbArc<Hp>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "HP WMI charge control"
        }
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::register_extension(&battery.name, self.0.clone())
        }
        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::unregister_extension(&battery.name, self.0.name());
            Ok(())
        }
    }

    /// `hp_wmi_charge_control_quirks`: boards known to implement it.
    pub fn quirk_match(board_vendor: &str, board_name: &str) -> bool {
        board_vendor.contains("HP") && ["8C17", "8C15"].iter().any(|b| board_name.contains(b))
    }

    /// Seed the cached behaviour from the firmware (it keeps inhibit
    /// across reboot) and register; nothing when the read fails.
    pub fn setup(hp: TcbArc<Hp>) -> Option<crate::battery_hook::HookId> {
        let behaviour = mode_to_behaviour(hp.mode_read().ok()?)?;
        hp.behaviour.store(behaviour, Ordering::Release);
        Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
            hp,
        ))))
    }

    /// `hp_wmi_charge_control_setup` for the BIOS GUID `guid`.
    pub fn register(guid: &narf_aml::wmi::WmiGuid) -> Option<crate::battery_hook::HookId> {
        let dmi = crate::amd_pmc_quirks::read_dmi();
        if !quirk_match(&dmi.board_vendor, &dmi.board_name) {
            return None;
        }
        let hp = Hp::new(
            Arc::new(crate::battery_hook::AmlMethods),
            &guid.method_path()?,
        );
        setup(hp)
    }
}

// ── Acer ──────────────────────────────────────────────────────────────

/// acer-wmi-battery.c: battery `temp` and, on known models, the health
/// mode as `charge_types`.
pub mod acer {
    use super::*;

    pub const BATTERY_GUID: &str = "79772EC5-04B1-4BFD-843C-61E7F77B6CC9";
    const BATTERY_INDEX: u8 = 0x1;
    const HEALTH_MODE: u8 = 1;
    /// `ABSOLUTE_ZERO_MILLICELSIUS / MILLIDEGREE_PER_DECIDEGREE`.
    const ABSOLUTE_ZERO_DECIDEGREE: i32 = -273_150 / 100;

    opaque_debug!(Acer);

    pub struct Acer {
        acpi: Arc<dyn AcpiMethods>,
        wmi_method: String,
        /// `health_mode`: the `_v2` extension with `charge_types`.
        health_mode: bool,
    }

    impl Acer {
        pub fn new(
            acpi: Arc<dyn AcpiMethods>,
            wmi_method: &str,
            health_mode: bool,
        ) -> TcbArc<Self> {
            TcbArc::new(Self {
                acpi,
                wmi_method: String::from(wmi_method),
                health_mode,
            })
        }

        /// `wmidev_invoke_method(wdev, 0, method_id, in, out, min_size)`.
        fn invoke(
            &self,
            method_id: u32,
            input: &[u8],
            min_size: usize,
        ) -> Result<Vec<u8>, FsError> {
            let out = self
                .acpi
                .evaluate(
                    &self.wmi_method,
                    &[
                        Value::Integer(0),
                        Value::Integer(u64::from(method_id)),
                        Value::Buffer(narf_aml::shared_bytes(input)),
                    ],
                )
                .map_err(|_| eio())?;
            let data = match out {
                None if min_size != 0 => return Err(FsError::NoData),
                None => Vec::new(),
                Some(Value::Buffer(b)) => b.into_iter().collect(),
                Some(Value::Integer(v)) => (v as u32).to_le_bytes().to_vec(),
                Some(_) => return Err(FsError::InvalidData),
            };
            if data.len() < min_size {
                return Err(FsError::NoData);
            }
            Ok(data)
        }

        /// `acer_wmi_battery_get_information`.
        fn get_information(&self, index: u32, battery: u32) -> Result<u32, FsError> {
            let mut args = [0u8; 8];
            args[0..4].copy_from_slice(&index.to_le_bytes());
            args[4..8].copy_from_slice(&battery.to_le_bytes());
            let out = self.invoke(19, &args, 4)?;
            Ok(u32::from_le_bytes([out[0], out[1], out[2], out[3]]))
        }

        /// `acer_wmi_battery_get_health_control_status`.
        fn health_control_status(&self) -> Result<bool, FsError> {
            let out = self.invoke(20, &[BATTERY_INDEX, 0x1, 0, 0], 8)?;
            if out[0] & HEALTH_MODE == 0 {
                return Err(FsError::InvalidData);
            }
            Ok(out[3] > 0)
        }

        /// `acer_wmi_battery_set_health_control`.
        fn set_health_control(&self, function: u8, status: bool) -> Result<(), FsError> {
            let out = self.invoke(
                21,
                &[BATTERY_INDEX, function, status as u8, 0, 0, 0, 0, 0],
                4,
            )?;
            if u16::from_le_bytes([out[0], out[1]]) != 0 {
                return Err(eio());
            }
            Ok(())
        }
    }

    impl PowerSupplyExt for Acer {
        fn name(&self) -> &'static str {
            "acer-wmi-battery"
        }
        fn properties(&self) -> &[Prop] {
            if self.health_mode {
                &[Prop::Temp, Prop::ChargeTypes]
            } else {
                &[Prop::Temp]
            }
        }
        fn charge_types(&self) -> u32 {
            if self.health_mode {
                bit(ext::CHARGE_TYPE_STANDARD) | bit(ext::CHARGE_TYPE_LONGLIFE)
            } else {
                0
            }
        }
        fn get_property(&self, _supply: &str, prop: Prop) -> Result<i32, FsError> {
            match prop {
                Prop::ChargeTypes => Ok(if self.health_control_status()? {
                    ext::CHARGE_TYPE_LONGLIFE
                } else {
                    ext::CHARGE_TYPE_STANDARD
                }),
                Prop::Temp => {
                    let value = self.get_information(0x8, u32::from(BATTERY_INDEX))?;
                    if value > u32::from(u16::MAX) {
                        return Err(FsError::OutOfRange);
                    }
                    Ok(value as i32 + ABSOLUTE_ZERO_DECIDEGREE)
                }
                _ => Err(FsError::InvalidData),
            }
        }
        fn set_property(&self, _supply: &str, prop: Prop, value: i32) -> Result<(), FsError> {
            match prop {
                Prop::ChargeTypes if self.health_mode => {
                    self.set_health_control(HEALTH_MODE, value == ext::CHARGE_TYPE_LONGLIFE)
                }
                _ => Err(FsError::InvalidData),
            }
        }
        fn property_is_writeable(&self, _supply: &str, prop: Prop) -> bool {
            self.health_mode && prop == Prop::ChargeTypes
        }
    }

    /// The hook ("Acer Battery Extension").
    #[derive(Debug)]
    pub struct Hook(pub TcbArc<Acer>);

    impl BatteryHook for Hook {
        fn name(&self) -> &'static str {
            "Acer Battery Extension"
        }
        fn add_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::register_extension(&battery.name, self.0.clone())
        }
        fn remove_battery(&self, battery: &Battery) -> Result<(), FsError> {
            ext::unregister_extension(&battery.name, self.0.name());
            Ok(())
        }
    }

    /// `acer_wmi_battery_health_mode_table` (`DMI_MATCH` substrings of
    /// the product name, sys vendor "Acer").
    pub fn health_mode(sys_vendor: &str, product_name: &str) -> bool {
        const PRODUCTS: [&str; 17] = [
            "Aspire A315-24PT",
            "Aspire A315-44P",
            "Aspire A315-510P",
            "Aspire A315-58G",
            "Aspire A315-59",
            "Aspire A715-42G",
            "Nitro AN515-57",
            "Nitro AN515-58",
            "Nitro AN517-54",
            "Nitro ANV15-51",
            "Predator PHN16-71",
            "Swift SF314-34",
            "Swift SF314-43",
            "Swift SFE16-44",
            "Swift SFG16-72",
            "Swift SFX14-71G",
            "Swift SFX16-61G",
        ];
        sys_vendor.contains("Acer") && PRODUCTS.iter().any(|p| product_name.contains(p))
    }

    /// `acer_wmi_battery_probe` for the battery GUID `guid`.
    pub fn register(guid: &narf_aml::wmi::WmiGuid) -> Option<crate::battery_hook::HookId> {
        let dmi = crate::amd_pmc_quirks::read_dmi();
        let acer = Acer::new(
            Arc::new(crate::battery_hook::AmlMethods),
            &guid.method_path()?,
            health_mode(&dmi.sys_vendor, &dmi.product_name),
        );
        Some(crate::battery_hook::battery_hook_register(Arc::new(Hook(
            acer,
        ))))
    }
}
