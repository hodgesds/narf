// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! hid-generic: input devices from a HID report descriptor alone, whatever
//! carries the reports.
//!
//! It takes the devices a transport hands it with [`HidDevice::bind`], which
//! is what USB HID does on every host controller, and `/dev/uhid`. I2C-HID
//! and the USB touch pads and tablets have drivers of their own. As in Linux
//! (`HID_QUIRK_INPUT_PER_APP`) each application collection becomes an evdev
//! node, except that consumer and system controls join the keyboard's.
//!
//! The usage tables and the event rules are Linux
//! `drivers/hid/hid-input.c` (`hidinput_configure_usage`,
//! `hidinput_hid_event`) and the walk over a report is
//! `drivers/hid/hid-core.c` (`hid_report_raw_event`, `hid_input_field`).
//! Touch screens, touch pads and pens are decoded by the code I2C-HID uses
//! ([`crate::i2c_hid_touch`]). What a single maker's devices do differently is
//! in `special`. Sony's controllers go to [`crate::playstation`].
//!
//! LINUX-GAPs:
//! - no force feedback through the PID page;
//! - touch devices are read as I2C-HID reads them. There are as many fingers
//!   as one report has places for, a touch screen's frame is one report, a
//!   touch pad's buttons follow the Win8 rule whatever its class, and
//!   `ABS_MT_TOOL_TYPE`, a hovering class's `ABS_MT_DISTANCE` and a pen's
//!   `BTN_TOOL_RUBBER` are declared whether the descriptor has them or not.
//!   There is no `MSC_TIMESTAMP`, `ABS_MT_ORIENTATION`, `ABS_MT_TOOL_X`,
//!   `ABS_MT_TOOL_Y` or `ABS_DISTANCE`. A contact that turns into a palm as
//!   it lifts just lifts, where Linux reports the palm first;
//! - what a touch device says of its contact maximum and its button type does
//!   not change the node it already has;
//! - a node for each report and application of a touch device, also for the
//!   mouse that Linux leaves out with a touch screen older than Win8;
//! - each usage of a D-pad field is mapped, where Linux maps the first;
//! - at most 127 steps of volume knobs are taken from one report;
//! - a device has one battery, the first its descriptor has.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use async_trait::async_trait;

use narf_hid::descriptor::{Field, FieldFlags, FieldKind, ReportDescriptor};
use narf_hid::quirks::{self, Id};
use narf_hid::{pen, ptp, touchscreen, HidGroup};
use narf_input::evdev::{
    key, led, msc, prop, rel, DeviceCaps, DeviceId, DeviceNode, DeviceOutputs, EvdevEvent,
    EventType, InputId, Keymap, OutputSink, ROUTER,
};
use narf_input::hid_device::{self, HidDevice, HidDriver, HidInfo, ReportType};
use narf_input::{abs, btn, push_key, AxisInfo, KeyCode};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use crate::hid_mt_features::{
    self as mt_features, ButtonType, LatencyMode, MtFeatureError, MtFeatureIo, MtModeArgs,
    ReportMode,
};
use crate::hid_multitouch::{
    lookup_class, mt_class_for_device, quirks_with_confidence, MtClass, MtQuirks,
    STICKY_FINGERS_TIMEOUT_MS,
};
use crate::i2c_hid_touch::{
    add_mt_distance_axis, build_pen_caps, build_ptp_caps, build_touchscreen_caps,
    pump_pen_report_to_evdev, pump_ptp_report_to_evdev, pump_touchscreen_frame_to_evdev,
    PenPumpState, PtpPumpState, TouchPumpState,
};

mod apple;
mod battery;
mod codes;
mod keys;
mod microsoft;
mod scroll;
mod special;
pub mod tests;
mod wheels;

use battery::Battery;
use scroll::Multiplier;
use special::Special;

/// Offer this driver to devices whose transport asks for one.
pub fn register_initcalls() {
    hid_device::set_probe(probe);
    narf_init::register(narf_init::Stage::Subsys, "hid-apple-params", || {
        apple::register_module_params();
        narf_init::InitResult::Ok
    });
}

/// A usage as Linux writes it: the page above, the id below.
const fn full(page: u16, id: u16) -> u32 {
    ((page as u32) << 16) | id as u32
}

// Usage pages.
const GENERIC_DESKTOP: u16 = 0x01;
const SIMULATION: u16 = 0x02;
const KEYBOARD: u16 = 0x07;
const LEDS: u16 = 0x08;
const DEVICE_CONTROLS: u16 = 0x06;
const BUTTON: u16 = 0x09;
const TELEPHONY: u16 = 0x0b;
const CONSUMER: u16 = 0x0c;
const DIGITIZER: u16 = 0x0d;
const PHYSICAL_INTERFACE: u16 = 0x0f;
const BATTERY: u16 = 0x85;
const CAMERA: u16 = 0x90;
const HP_VENDOR: u16 = 0xff7f;
const HP_VENDOR_2: u16 = 0xff01;

// Collections.
const GD_POINTER: u32 = full(GENERIC_DESKTOP, 0x01);
const GD_MOUSE: u32 = full(GENERIC_DESKTOP, 0x02);
const GD_JOYSTICK: u32 = full(GENERIC_DESKTOP, 0x04);
const GD_GAMEPAD: u32 = full(GENERIC_DESKTOP, 0x05);
const GD_KEYBOARD: u32 = full(GENERIC_DESKTOP, 0x06);
const GD_KEYPAD: u32 = full(GENERIC_DESKTOP, 0x07);
const GD_MULTIAXIS: u32 = full(GENERIC_DESKTOP, 0x08);
const GD_WIRELESS_RADIO: u32 = full(GENERIC_DESKTOP, 0x0c);
const GD_SYSTEM_MULTIAXIS: u32 = full(GENERIC_DESKTOP, 0x0e);
const GD_SYSTEM_CONTROL: u32 = full(GENERIC_DESKTOP, 0x80);
const CONSUMER_CONTROL: u32 = full(CONSUMER, 0x01);
const PROGRAMMABLE_BUTTONS: (u16, u16) = (CONSUMER, 0x03);
const DG_DIGITIZER: u32 = full(DIGITIZER, 0x01);
const DG_PEN: u32 = full(DIGITIZER, 0x02);
const DG_TOUCHSCREEN: u32 = full(DIGITIZER, 0x04);
const DG_TOUCHPAD: u32 = full(DIGITIZER, 0x05);
const DG_WHITEBOARD: u32 = full(DIGITIZER, 0x06);
const DG_STYLUS: u32 = full(DIGITIZER, 0x20);

// Usages of a pen's tool.
const DG_TIP_PRESSURE: u32 = full(DIGITIZER, 0x30);
const DG_IN_RANGE: u32 = full(DIGITIZER, 0x32);
const DG_INVERT: u32 = full(DIGITIZER, 0x3c);
const DG_TIP_SWITCH: u32 = full(DIGITIZER, 0x42);
const DG_ERASER: u32 = full(DIGITIZER, 0x45);

// Usages of a battery.
const DC_BATTERY_STRENGTH: u32 = full(DEVICE_CONTROLS, 0x20);
const BATTERY_CHARGING: u32 = full(BATTERY, 0x44);
const BATTERY_CHARGE: u32 = full(BATTERY, 0x65);

/// `HID_UP_KEYBOARD + 1`: too many keys are down to tell which.
const ERROR_ROLL_OVER: u32 = full(KEYBOARD, 0x01);

/// The button of the wireless radio extension.
const RADIO_BUTTON: u32 = full(GENERIC_DESKTOP, 0xc6);

/// `HID_MAX_USAGES`: of one field.
const MAX_FIELD_USAGES: usize = 12288;
/// Of all fields together, to bound what a descriptor can ask for.
const MAX_USAGES: usize = 1 << 15;

/// `IS_INPUT_APPLICATION`.
fn is_input_application(usage: u32) -> bool {
    (GD_POINTER..=GD_MULTIAXIS).contains(&usage)
        || (DG_DIGITIZER..=DG_WHITEBOARD).contains(&usage)
        || matches!(
            usage,
            GD_SYSTEM_CONTROL | GD_WIRELESS_RADIO | CONSUMER_CONTROL
        )
}

/// `field->application`.
fn application(field: &Field) -> u32 {
    let (page, id) = field.as_linux.application;
    full(page, id)
}

/// `field->physical`.
fn physical(field: &Field) -> u32 {
    let (page, id) = field.as_linux.physical;
    full(page, id)
}

/// `hidinput_usages_priorities`: what a report says of a pen's tool counts
/// before the rest of it, and in this order. 0 is for every other usage.
fn priority(hid: u32) -> u8 {
    match hid {
        DG_ERASER => 5,
        DG_INVERT => 4,
        DG_TIP_SWITCH => 3,
        DG_TIP_PRESSURE => 2,
        DG_IN_RANGE => 1,
        _ => 0,
    }
}

/// The usage each element of a variable field has, or each value of an array
/// one can mean. "Duplicate the last usage we parsed if we have excess
/// values." Usages in excess are declared all the same.
fn usages(field: &Field) -> Vec<u32> {
    let mut list: Vec<u32> = field
        .as_linux
        .usage_ranges
        .iter()
        .flat_map(|&(page, first, last)| (first..=last).map(move |id| full(page, id)))
        .take(MAX_FIELD_USAGES)
        .collect();
    let values = field.report_count as usize;
    if field.flags.contains(FieldFlags::VARIABLE) && list.len() < values {
        if let Some(&last) = list.last() {
            list.resize(values, last);
        }
    }
    list
}

/// `hidinput_calc_abs_res`: units per millimetre of a position, per radian
/// of an angle.
fn resolution(field: &Field, axis: u16) -> i32 {
    let (min, max) = field.as_linux.logical_range;
    let mut logical = i64::from(max) - i64::from(min);
    let (min, max) = field.as_linux.physical_range;
    let mut physical = i64::from(max) - i64::from(min);
    if logical <= 0 || physical <= 0 {
        return 0;
    }
    let mut exponent = field.unit_exp;
    match axis {
        abs::ABS_X | abs::ABS_Y | abs::ABS_Z => match field.unit {
            // Centimetres.
            0x11 => exponent = exponent.saturating_add(1),
            // Inches.
            0x13 => {
                physical *= 254;
                exponent = exponent.saturating_sub(1);
            }
            _ => return 0,
        },
        abs::ABS_RX
        | abs::ABS_RY
        | abs::ABS_RZ
        | abs::ABS_WHEEL
        | abs::ABS_TILT_X
        | abs::ABS_TILT_Y => match field.unit {
            // Degrees.
            0x14 => {
                logical *= 573;
                exponent = exponent.saturating_add(1);
            }
            // Radians.
            0x12 => {}
            _ => return 0,
        },
        _ => return 0,
    }
    let extent = if exponent < 0 {
        &mut logical
    } else {
        &mut physical
    };
    for _ in 0..exponent.unsigned_abs() {
        *extent *= 10;
        if *extent > i64::from(i32::MAX) {
            return 0;
        }
    }
    i32::try_from((logical + physical / 2) / physical).unwrap_or(0)
}

// ── What usages mean ──────────────────────────────────────────────────

/// What a usage reports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Target {
    Nothing,
    /// The keycode the usage has unless `EVIOCSKEYCODE` gave it another.
    Key(u16),
    /// A keycode of its own for a usage whose scancode stands for another
    /// key.
    Fixed(u16),
    Rel(u16),
    /// A wheel, in whole detents and in 120ths.
    Wheel {
        detents: u16,
        hi_res: u16,
    },
    Abs(u16),
    /// A volume knob that says how far it was turned.
    Volume,
    /// A hat switch, by position.
    Hat,
    /// One direction of a D-pad that has a button for each.
    Dpad {
        axis: u16,
        sign: i32,
    },
    Serial,
    /// The charge of the battery.
    Charge,
    /// Whether the battery is charging.
    Charging,
    /// For the device's own driver ([`Special::event`]) to say.
    Vendor,
}

#[derive(Copy, Clone, Debug)]
struct Usage {
    /// The scancode: what `MSC_SCAN` says and `EVIOCSKEYCODE` names.
    hid: u32,
    target: Target,
    /// Of a wheel: which Resolution Multiplier is for it, and how far it was
    /// turned since the last whole detent.
    multiplier: Option<usize>,
    left_over: i32,
}

/// One LED of an output report.
#[derive(Copy, Clone, Debug)]
struct Led {
    code: u16,
    report_id: u8,
    /// Its bit in the report, after the id.
    bit: usize,
}

/// An evdev node being put together (`struct hid_input`).
struct Draft {
    application: u32,
    /// The report it was made for.
    report_id: u8,
    /// Only the report it was made for goes there: its events are not from
    /// fields.
    closed: bool,
    /// `hdev->quirks`, with what its own usages add.
    flags: u32,
    caps: DeviceCaps,
    keymap: Keymap,
    leds: Vec<Led>,
    /// Its keys repeat (`EV_REP`).
    repeats: bool,
    /// Usages that would have the same code all have it.
    repeated_usages: bool,
}

impl Draft {
    /// `hidinput_configure_usage`, for usage `index` of an input field.
    fn configure(
        &mut self,
        special: Option<&dyn Special>,
        field: &Field,
        hid: u32,
        index: usize,
    ) -> Target {
        if let Some(target) = special.and_then(|s| s.map(self, field, hid, index)) {
            return target;
        }
        let target = self.map(field, hid);
        let page = (hid >> 16) as u16;
        if target != Target::Nothing || !matches!(page, KEYBOARD | BUTTON | CONSUMER) {
            return target;
        }
        // A key nobody knows can be given a code with EVIOCSKEYCODE, unless
        // another element has the same usage and is the key.
        let rows = self.keymap.entries().len();
        self.keymap.push(hid, key::KEY_RESERVED);
        if self.keymap.entries().len() > rows {
            Target::Key(key::KEY_RESERVED)
        } else {
            Target::Nothing
        }
    }

    fn map(&mut self, field: &Field, hid: u32) -> Target {
        let relative = field.flags.contains(FieldFlags::RELATIVE);
        let id = hid as u16;
        match (hid >> 16) as u16 {
            KEYBOARD => {
                self.repeats = true;
                match keys::KEYBOARD.get(usize::from(id)) {
                    Some(0) => Target::Nothing,
                    Some(&code) => self.key(hid, u16::from(code)),
                    None => self.spare_key(hid, key::KEY_UNKNOWN),
                }
            }
            BUTTON => match button_code(field, id) {
                Some(code) => self.spare_key(hid, code),
                None => Target::Nothing,
            },
            SIMULATION => match id {
                0xba => self.spare_abs(field, abs::ABS_RUDDER),
                0xbb => self.spare_abs(field, abs::ABS_THROTTLE),
                0xc4 => self.spare_abs(field, abs::ABS_GAS),
                0xc5 => self.spare_abs(field, abs::ABS_BRAKE),
                0xc8 => self.spare_abs(field, abs::ABS_WHEEL),
                _ => Target::Nothing,
            },
            GENERIC_DESKTOP => self.generic_desktop(field, hid, relative),
            DIGITIZER => self.digitizer(field, hid),
            CONSUMER => match id {
                0 => Target::Nothing,
                0xe0 if relative => {
                    self.abs(field, abs::ABS_VOLUME);
                    self.caps.add_key(key::KEY_VOLUMEUP);
                    self.caps.add_key(key::KEY_VOLUMEDOWN);
                    Target::Volume
                }
                0xe0 => self.abs(field, abs::ABS_VOLUME),
                // AC Pan.
                0x238 => self.wheel(rel::REL_HWHEEL, rel::REL_HWHEEL_HI_RES),
                _ => self.key(hid, keys::consumer(id).unwrap_or(key::KEY_UNKNOWN)),
            },
            TELEPHONY => match keys::telephony(id) {
                Some(code) => self.key(hid, code),
                None => Target::Nothing,
            },
            PHYSICAL_INTERFACE if id == 0xa4 => self.key(hid, btn::BTN_DEAD),
            CAMERA => match id {
                0x20 => self.key(hid, keys::CAMERA_FOCUS),
                0x21 => self.key(hid, keys::CAMERA),
                _ => Target::Nothing,
            },
            page @ (HP_VENDOR | HP_VENDOR_2) => {
                self.repeats = true;
                match keys::hp_vendor(page == HP_VENDOR_2, id) {
                    Some(code) => self.key(hid, code),
                    None => Target::Nothing,
                }
            }
            DEVICE_CONTROLS if hid == DC_BATTERY_STRENGTH => Target::Charge,
            BATTERY if hid == BATTERY_CHARGE => Target::Charge,
            BATTERY if hid == BATTERY_CHARGING => Target::Charging,
            // Undefined, force feedback, custom, and the vendor pages of
            // Microsoft and Logitech.
            0x00 | PHYSICAL_INTERFACE | LEDS | 0xff | 0xff00 | 0xff09 | 0xff43 | 0xffbc => {
                Target::Nothing
            }
            _ => self.unknown(field, hid, relative),
        }
    }

    fn generic_desktop(&mut self, field: &Field, hid: u32, relative: bool) -> Target {
        let id = hid as u16;
        if let Some(code) = keys::system_control(id) {
            return self.key(hid, code);
        }
        // "Some lazy vendors declare 255 usages for System Control, leading
        // to the creation of ABS_X|Y axis and too many others."
        let control = matches!(id, 0x80..=0x9f);
        if matches!(id, 0xa0..=0xbf) || (!control && application(field) == GD_SYSTEM_CONTROL) {
            return Target::Nothing;
        }
        let code = id & 0xf;
        match id {
            // X, Y, Z, Rx, Ry, Rz.
            0x30..=0x35 if relative => self.spare_rel(code),
            0x30..=0x35 => self.abs(field, code),
            // Wheel.
            0x38 if relative => self.wheel(rel::REL_WHEEL, rel::REL_WHEEL_HI_RES),
            // Slider, Dial, Wheel.
            0x36..=0x37 if relative => self.spare_rel(code),
            0x36..=0x38 => self.spare_abs(field, code),
            0x39 => {
                if self.hat() {
                    Target::Hat
                } else {
                    Target::Nothing
                }
            }
            0x3d => self.key(hid, btn::BTN_START),
            0x3e => self.key(hid, btn::BTN_SELECT),
            // D-pad Up, Down, Right, Left. Only the first of them finds the
            // hat free, and the others belong with it.
            0x90..=0x93 => {
                self.hat();
                let (axis, sign) = match id {
                    0x90 => (abs::ABS_HAT0Y, -1),
                    0x91 => (abs::ABS_HAT0Y, 1),
                    0x92 => (abs::ABS_HAT0X, 1),
                    _ => (abs::ABS_HAT0X, -1),
                };
                Target::Dpad { axis, sign }
            }
            0xc6 if application(field) == GD_WIRELESS_RADIO => self.key(hid, keys::RFKILL),
            _ => self.unknown(field, hid, relative),
        }
    }

    fn digitizer(&mut self, field: &Field, hid: u32) -> Target {
        match application(field) {
            DG_DIGITIZER => self.caps.add_prop(prop::POINTER),
            DG_PEN => self.caps.add_prop(prop::DIRECT),
            _ => {}
        }
        match hid as u16 {
            0x00 => Target::Nothing,
            0x3b => Target::Charge,
            0x30 => {
                if !self.caps.keybit.get(btn::BTN_TOUCH) {
                    self.flags |= quirks::NOTOUCH;
                    self.caps.add_key(btn::BTN_TOUCH);
                }
                self.abs(field, abs::ABS_PRESSURE)
            }
            0x32 => {
                let tool = match (physical(field), application(field)) {
                    // Puck.
                    (0x000d_0021, _) => btn::BTN_TOOL_MOUSE,
                    // Finger.
                    (0x000d_0022, _) | (0, DG_TOUCHSCREEN | DG_TOUCHPAD) => btn::BTN_TOOL_FINGER,
                    _ => btn::BTN_TOOL_PEN,
                };
                self.spare_key(hid, tool)
            }
            0x3c => {
                self.flags &= !quirks::NOINVERT;
                self.key(hid, btn::BTN_TOOL_RUBBER)
            }
            0x3d => self.abs(field, abs::ABS_TILT_X),
            0x3e => self.abs(field, abs::ABS_TILT_Y),
            // Touch, Tip Switch, Secondary Tip Switch.
            0x33 | 0x42 | 0x43 => {
                self.flags &= !quirks::NOTOUCH;
                self.key(hid, btn::BTN_TOUCH)
            }
            // "This event is reported when eraser tip touches the surface."
            0x45 => {
                if !self.caps.keybit.get(btn::BTN_TOOL_RUBBER) {
                    self.flags |= quirks::NOINVERT;
                    self.caps.add_key(btn::BTN_TOOL_RUBBER);
                }
                self.key(hid, btn::BTN_TOUCH)
            }
            0x44 => self.key(hid, btn::BTN_STYLUS),
            // Tablet Pick, Secondary Barrel Switch.
            0x46 | 0x5a => self.key(hid, btn::BTN_STYLUS2),
            0x5b | 0x6e => {
                self.caps.add_msc(msc::MSC_SERIAL);
                Target::Serial
            }
            _ => self.unknown(field, hid, field.flags.contains(FieldFlags::RELATIVE)),
        }
    }

    /// `unknown:`, by the shape of the field.
    fn unknown(&mut self, field: &Field, hid: u32, relative: bool) -> Target {
        if field.report_size == 1 {
            self.spare_key(hid, btn::BTN_0)
        } else if relative {
            self.spare_rel(rel::REL_MISC)
        } else {
            self.spare_abs(field, abs::ABS_MISC)
        }
    }

    /// `map_key_clear`.
    fn key(&mut self, hid: u32, code: u16) -> Target {
        self.caps.add_key(code);
        self.keymap.push(hid, code);
        Target::Key(code)
    }

    /// The code for a second usage that would have `code` too: none, or the
    /// next free one for a device whose usages repeat on purpose.
    fn spare(&self, code: u16, last: u16, taken: impl Fn(u16) -> bool) -> Option<u16> {
        if self.repeated_usages || !taken(code) {
            return Some(code);
        }
        if self.flags & quirks::INCREMENT_USAGE_ON_DUPLICATE == 0 {
            return None;
        }
        (code..=last).find(|&code| !taken(code))
    }

    /// `map_key`, and like it the ones below: a code already in use is not
    /// given to a second usage.
    fn spare_key(&mut self, hid: u32, code: u16) -> Target {
        match self.spare(code, key::KEY_MAX, |code| self.caps.keybit.get(code)) {
            Some(free) if free == code => self.key(hid, code),
            Some(free) => {
                self.caps.add_key(free);
                Target::Fixed(free)
            }
            None => Target::Nothing,
        }
    }

    fn spare_rel(&mut self, code: u16) -> Target {
        match self.spare(code, REL_MAX, |code| self.caps.relbit.get(code)) {
            Some(code) => {
                self.caps.add_rel(code);
                Target::Rel(code)
            }
            None => Target::Nothing,
        }
    }

    fn wheel(&mut self, detents: u16, hi_res: u16) -> Target {
        self.caps.add_rel(detents);
        match self.spare_rel(hi_res) {
            Target::Rel(code) if code == hi_res => Target::Wheel { detents, hi_res },
            other => other,
        }
    }

    /// `map_abs_clear`, and the axis's range.
    fn abs(&mut self, field: &Field, code: u16) -> Target {
        let (min, max) = if self.flags & quirks::BADPAD != 0 && is_position(code) {
            BADPAD_RANGE
        } else {
            field.as_linux.logical_range
        };
        // "(b - a) >> 8, (b - a) >> 4"
        let range = i64::from(max) - i64::from(min);
        let (fuzz, flat) = match application(field) {
            GD_GAMEPAD | GD_JOYSTICK => (range >> 8, range >> 4),
            _ => (0, 0),
        };
        self.set_axis(
            code,
            AxisInfo {
                min,
                max,
                fuzz: i32::try_from(fuzz).unwrap_or(0),
                flat: i32::try_from(flat).unwrap_or(0),
                res: resolution(field, code),
            },
        );
        Target::Abs(code)
    }

    fn spare_abs(&mut self, field: &Field, code: u16) -> Target {
        match self.spare(code, ABS_MAX, |code| self.caps.absbit.get(code)) {
            Some(code) => self.abs(field, code),
            None => Target::Nothing,
        }
    }

    fn set_axis(&mut self, code: u16, info: AxisInfo) {
        self.caps.abs_info.retain(|(axis, _)| *axis != code);
        self.caps.add_abs_info(code, info);
    }

    /// Declare the hat's two axes; whether they were free.
    fn hat(&mut self) -> bool {
        if self.caps.absbit.get(abs::ABS_HAT0X) {
            return false;
        }
        for axis in [abs::ABS_HAT0X, abs::ABS_HAT0Y] {
            self.set_axis(
                axis,
                AxisInfo {
                    min: -1,
                    max: 1,
                    ..AxisInfo::default()
                },
            );
        }
        true
    }

    /// `hidinput_configure_usage`, for an output field: "only LED usages are
    /// supported".
    fn configure_leds(&mut self, field: &Field) {
        if !field.flags.contains(FieldFlags::VARIABLE)
            || field.flags.contains(FieldFlags::CONSTANT)
            || field.report_size == 0
        {
            return;
        }
        let elements = field.report_count as usize;
        for (index, hid) in usages(field).into_iter().enumerate().take(elements) {
            let code = match hid {
                0x0008_0001 => led::LED_NUML,
                0x0008_0002 => led::LED_CAPSL,
                0x0008_0003 => led::LED_SCROLLL,
                0x0008_0004 => led::LED_COMPOSE,
                0x0008_0005 => led::LED_KANA,
                0x0008_0009 => led::LED_MUTE,
                0x0008_0019 => led::LED_MAIL,
                0x0008_0027 => led::LED_SLEEP,
                0x0008_004b => led::LED_MISC,
                0x0008_004c => led::LED_SUSPEND,
                0x0008_004d => led::LED_CHARGING,
                _ => continue,
            };
            if self.caps.ledbit.get(code) {
                continue;
            }
            self.caps.add_led(code);
            self.leds.push(Led {
                code,
                report_id: field.report_id,
                bit: field.bit_offset as usize + index * field.report_size as usize,
            });
        }
    }
}

/// `REL_MAX` and `ABS_MAX`.
const REL_MAX: u16 = 0x0f;
const ABS_MAX: u16 = 0x3f;

/// The range of a pad that states a wrong one (`HID_QUIRK_BADPAD`).
const BADPAD_RANGE: (i32, i32) = (0, 255);

fn is_position(axis: u16) -> bool {
    matches!(axis, abs::ABS_X | abs::ABS_Y)
}

/// The key of button `id` (`case HID_UP_BUTTON`).
fn button_code(field: &Field, id: u16) -> Option<u16> {
    let index = id.checked_sub(1)?;
    let base = |collection| match collection {
        GD_MOUSE | GD_POINTER => Some(btn::BTN_LEFT),
        GD_JOYSTICK => Some(btn::BTN_TRIGGER),
        GD_GAMEPAD => Some(btn::BTN_SOUTH),
        _ => None,
    };
    let code = match application(field) {
        // The rest are BTN_TRIGGER_HAPPY1 on.
        GD_JOYSTICK | GD_GAMEPAD if index > 0xf => keys::TRIGGER_HAPPY.checked_add(index - 0x10)?,
        CONSUMER_CONTROL if field.collection_path.contains(&PROGRAMMABLE_BUTTONS) => {
            if index < keys::MACROS {
                keys::MACRO1 + index
            } else {
                keys::TRIGGER_HAPPY.checked_add(index - keys::MACROS)?
            }
        }
        application => base(application)
            .or_else(|| base(physical(field)))
            .unwrap_or(btn::BTN_0)
            .checked_add(index)?,
    };
    (code <= key::KEY_MAX).then_some(code)
}

/// `hid->name`, and for a device of several applications which one this is.
fn node_name(info: &HidInfo, parsed: &ReportDescriptor, application: u32) -> String {
    let suffix = match application {
        _ if parsed.top_level_apps.len() < 2 => None,
        GD_KEYBOARD => Some("Keyboard"),
        GD_KEYPAD => Some("Keypad"),
        GD_MOUSE => Some("Mouse"),
        DG_PEN => Some("Stylus"),
        DG_STYLUS => Some("Pen"),
        DG_TOUCHSCREEN => Some("Touchscreen"),
        DG_TOUCHPAD => Some("Touchpad"),
        GD_SYSTEM_CONTROL => Some("System Control"),
        CONSUMER_CONTROL => Some("Consumer Control"),
        GD_WIRELESS_RADIO => Some("Wireless Radio Control"),
        GD_SYSTEM_MULTIAXIS => Some("System Multi Axis"),
        _ => None,
    };
    match suffix {
        Some(suffix) if !info.name.ends_with(suffix) => format!("{} {suffix}", info.name),
        _ => info.name.clone(),
    }
}

// ── Binding ───────────────────────────────────────────────────────────

/// How a report is taken apart.
enum Decoder {
    Fields(Vec<InputField>),
    Touchscreen(Box<(touchscreen::TouchscreenProfile, TouchPumpState)>),
    Touchpad(Box<(ptp::PtpProfile, PtpPumpState)>),
    Pen(Box<(pen::PenProfile, PenPumpState)>),
}

struct InputField {
    /// Its place in the report, with the range as Linux reads it.
    layout: Field,
    usages: Vec<Usage>,
    /// `field->value`.
    previous: Vec<i32>,
    /// `field->new_value`, while a report is looked at. Empty if the report
    /// has none for it.
    new: Vec<i32>,
}

struct InputReport {
    id: u8,
    /// Its length without the id.
    len: usize,
    /// Which node it reports to.
    node: usize,
    decoder: Decoder,
    /// The elements with a [`priority`], by field and usage, in the order
    /// they count.
    first: Vec<(usize, usize)>,
    pen: PenTool,
}

/// What a pen has at the surface (`report->tool`).
#[derive(Copy, Clone, Debug, Default)]
struct PenTool {
    /// A `BTN_TOOL_*`, 0 for none.
    tool: u16,
    active: bool,
    /// Which of `NOTOUCH`, `NOINVERT`, `X_INVERT` and `Y_INVERT` hold.
    flags: u32,
}

impl InputReport {
    /// Whether it says something of the battery.
    fn is_of_battery(&self) -> bool {
        let Decoder::Fields(fields) = &self.decoder else {
            return false;
        };
        fields
            .iter()
            .flat_map(|field| &field.usages)
            .any(|usage| matches!(usage.target, Target::Charge | Target::Charging))
    }

    /// Whether fingers are down that a lost report could leave there.
    fn holds_fingers(&self) -> bool {
        match &self.decoder {
            Decoder::Touchscreen(touch) => touch.1.sticky_armed(),
            Decoder::Touchpad(touch) => touch.1.sticky_armed(),
            Decoder::Fields(_) | Decoder::Pen(_) => false,
        }
    }
}

/// What decoding works on. Whoever decodes takes it out of its lock, because
/// a report can be long and the lock keeps interrupts off.
struct Work {
    /// `None` while it is taken.
    reports: Option<Vec<InputReport>>,
    /// Reports that came meanwhile, for whoever has it.
    waiting: VecDeque<Vec<u8>>,
}

/// Most reports kept waiting.
const MAX_WAITING: usize = 32;

/// A bound device.
struct HidGeneric {
    /// Whether input reports start with an id.
    numbered: bool,
    nodes: Vec<(DeviceId, Arc<DeviceNode>)>,
    work: IrqSafeSpinLock<Work>,
    multipliers: Arc<Vec<Multiplier>>,
    battery: Option<Battery>,
    settings: Settings,
    /// The LEDs of each node.
    leds: Vec<Arc<Leds>>,
    /// The device's own driver. Whoever decodes takes it too.
    special: IrqSafeSpinLock<Option<Box<dyn Special>>>,
    this: Weak<Self>,
    /// [`Self::release_lost_fingers`] runs.
    watching: AtomicBool,
}

impl Drop for HidGeneric {
    /// `hidinput_disconnect`. The input core lets go of the keys that are down.
    fn drop(&mut self) {
        for (id, _) in &self.nodes {
            ROUTER.unregister_device(*id);
        }
    }
}

/// What a device has to be told before its reports are as the driver reads
/// them, and again after a reset.
struct Settings {
    hid: Arc<HidDevice>,
    parsed: ReportDescriptor,
    /// `hdev->quirks`.
    flags: u32,
    /// The mode of a touch device.
    touch: Option<u8>,
    multipliers: Arc<Vec<Multiplier>>,
}

impl Settings {
    /// Send them, in tasks.
    fn send(&self) {
        let (hid, parsed) = (&self.hid, &self.parsed);
        if let Some(mode) = self.touch {
            // Built-in domain scoping (#4011 S4): HID service tasks
            // declare DRIVER_3 ("input"); they talk to their own device
            // over its transport and the input core's FRAME-heap state.
            narf_scheduler::spawn_in_domain(
                set_touch_modes(hid.clone(), parsed.clone(), mode),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
        if !self.multipliers.is_empty() {
            narf_scheduler::spawn_in_domain(
                scroll::raise(
                    hid.clone(),
                    parsed.clone(),
                    self.multipliers.clone(),
                    self.flags,
                ),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
    }
}

/// `hid_generic_probe` and `hidinput_connect`.
pub(crate) fn probe(hid: &Arc<HidDevice>) -> Option<Arc<dyn HidDriver>> {
    // `hid_generic_match`: not a device that has a driver of its own, even
    // if that one then does not take it.
    if crate::playstation::handles(hid.info()) {
        return crate::playstation::probe(hid);
    }
    let info = hid.info();
    let parsed = narf_hid::parse(&info.report_descriptor).ok()?;
    let special = special::of(info);
    let flags = quirk_flags(hid) | special.as_ref().map_or(0, |s| s.quirks());
    let for_input = parsed
        .top_level_apps
        .iter()
        .map(|&(page, id)| full(page, id))
        .chain(
            parsed
                .fields
                .iter()
                .flat_map(|f| [application(f), physical(f)]),
        )
        .any(is_input_application);
    if !for_input && flags & quirks::HIDINPUT_FORCE == 0 {
        return None;
    }

    let may_ask = flags & quirks::NOGET == 0;
    let multipliers = Arc::new(Multiplier::all(&parsed));
    let mut battery = feature_battery(hid, &parsed, may_ask);
    let group = narf_hid::scan_group(&parsed, info.vendor as u16, info.product as u16);
    let sharing = if flags & quirks::MULTI_INPUT != 0 {
        Sharing::Report
    } else if special.is_none() || flags & quirks::INPUT_PER_APP != 0 {
        Sharing::Application
    } else {
        Sharing::Device
    };
    let mut touch = None;
    let mut drafts: Vec<Draft> = Vec::new();
    let mut reports = Vec::new();
    let mut room = MAX_USAGES;
    for (kind, id) in report_ids(&parsed) {
        if kind == FieldKind::Output && flags & quirks::SKIP_OUTPUT_REPORTS != 0 {
            continue;
        }
        let fields: Vec<&Field> = parsed
            .fields
            .iter()
            .filter(|f| f.kind == kind && f.report_id == id)
            .collect();
        let Some(first) = fields.first() else {
            continue;
        };
        let len = parsed.report_body_bits(id, kind).div_ceil(8) as usize;
        if kind == FieldKind::Input {
            if let Some((decoder, caps)) = touch_decoder(hid, &parsed, group, first) {
                match decoder {
                    Decoder::Touchpad(_) => touch = Some(mt_features::mode::TOUCHPAD),
                    Decoder::Touchscreen(_) => {
                        touch.get_or_insert(mt_features::mode::TOUCHSCREEN);
                    }
                    Decoder::Fields(_) | Decoder::Pen(_) => {}
                }
                reports.push(InputReport {
                    id,
                    len,
                    node: drafts.len(),
                    decoder,
                    first: Vec::new(),
                    pen: PenTool::default(),
                });
                let mut draft = Draft::new(application(first), id, flags, caps);
                draft.closed = true;
                drafts.push(draft);
                continue;
            }
        }
        let node = draft_for(&mut drafts, hid, &parsed, sharing, first, flags);
        let draft = &mut drafts[node];
        if kind == FieldKind::Output {
            for field in fields {
                draft.configure_leds(field);
            }
            continue;
        }
        let mut decoded: Vec<InputField> = Vec::new();
        for field in fields {
            if field.flags.contains(FieldFlags::CONSTANT) || field.report_size == 0 {
                continue;
            }
            let hids = usages(field);
            let values = field.report_count as usize;
            if hids.is_empty() || hids.len().max(values) > room {
                continue;
            }
            room -= hids.len().max(values);
            let multiplier = Multiplier::index_for(&multipliers, field);
            let usages: Vec<Usage> = hids
                .into_iter()
                .enumerate()
                .map(|(index, hid)| Usage {
                    hid,
                    target: draft.configure(special.as_deref(), field, hid, index),
                    multiplier,
                    left_over: 0,
                })
                .collect();
            let mut layout = Field {
                logical_max: field.as_linux.logical_range.1,
                ..field.clone()
            };
            if application(field) == GD_WIRELESS_RADIO
                && usages.iter().any(|usage| usage.hid == RADIO_BUTTON)
            {
                // "We need to simulate the btn release"
                layout.flags.insert(FieldFlags::RELATIVE);
            }
            if flags & quirks::BADPAD != 0
                && usages
                    .iter()
                    .any(|usage| matches!(usage.target, Target::Abs(axis) if is_position(axis)))
            {
                (layout.logical_min, layout.logical_max) = BADPAD_RANGE;
            }
            if let Some(special) = &special {
                special.mapped(draft, &mut layout, &usages);
            }
            if battery.is_none() && usages.iter().any(|usage| usage.target == Target::Charge) {
                let percent = usages.iter().any(|usage| usage.hid == BATTERY_CHARGE);
                battery = Battery::new(hid, field, percent, may_ask);
            }
            decoded.push(InputField {
                layout,
                usages,
                previous: vec![0; values],
                new: Vec::new(),
            });
        }
        reports.push(InputReport {
            id,
            len,
            node,
            first: in_order(&decoded),
            decoder: Decoder::Fields(decoded),
            pen: PenTool::default(),
        });
    }

    let mut nodes = Vec::new();
    let mut leds = Vec::new();
    // Where each draft went; one nothing was found for has no node.
    let mut places = Vec::new();
    let mut types = false;
    for report in &mut reports {
        report.pen.flags = drafts[report.node].flags;
    }
    for mut draft in drafts {
        if draft.caps.evbit & !(1 << (EventType::Syn as u16)) == 0 {
            places.push(None);
            continue;
        }
        let has_keys = draft.caps.evbit & (1 << (EventType::Key as u16)) != 0;
        if draft.repeats && has_keys {
            draft.caps.add_rep();
        }
        if has_keys && !draft.keymap.entries().is_empty() {
            draft.caps.add_msc(msc::MSC_SCAN);
        }
        draft.caps.set_keymap(draft.keymap);
        // `kbd_match`: any key before BTN_MISC.
        types |= (1..btn::BTN_0).any(|code| draft.caps.keybit.get(code));
        let output = Output {
            leds: Arc::new(Leds::new(hid.clone(), &parsed, draft.leds)),
        };
        leds.push(output.leds.clone());
        places.push(Some(nodes.len()));
        nodes.push(ROUTER.register_device_with(
            draft.caps,
            DeviceOutputs {
                event: Some(Arc::new(output)),
                ff: None,
            },
        ));
    }
    if nodes.is_empty() {
        return None;
    }
    reports.retain_mut(|report| match places[report.node] {
        Some(place) => {
            report.node = place;
            true
        }
        None if report.is_of_battery() => {
            // It has no events for a node.
            report.node = 0;
            true
        }
        None => false,
    });
    let numbered = parsed.is_numbered(FieldKind::Input);
    let settings = Settings {
        hid: hid.clone(),
        parsed,
        flags,
        touch,
        multipliers: multipliers.clone(),
    };
    settings.send();
    if types {
        // The console reads every device with such keys, all the time.
        hid.hw_open();
    }
    Some(Arc::new_cyclic(|this| HidGeneric {
        numbered,
        nodes,
        work: IrqSafeSpinLock::new(Work {
            reports: Some(reports),
            waiting: VecDeque::new(),
        }),
        multipliers,
        battery,
        settings,
        leds,
        special: IrqSafeSpinLock::new(special),
        this: this.clone(),
        watching: AtomicBool::new(false),
    }))
}

/// `hdev->quirks`: the transport's, or what is known of such a device.
fn quirk_flags(hid: &HidDevice) -> u32 {
    let info = hid.info();
    let id = Id {
        bus: info.bus,
        vendor: info.vendor as u16,
        product: info.product as u16,
    };
    match hid.transport().quirks() {
        0 => quirks::lookup(id, info.version as u16),
        flags => flags,
    }
}

/// "Verify if Battery Strength feature is available" (`report_features`).
fn feature_battery(
    hid: &Arc<HidDevice>,
    parsed: &ReportDescriptor,
    may_ask: bool,
) -> Option<Battery> {
    let field = parsed.fields.iter().find(|field| {
        field.kind == FieldKind::Feature && usages(field).contains(&DC_BATTERY_STRENGTH)
    })?;
    Battery::new(hid, field, false, may_ask)
}

/// `hid_report_process_ordering`, for the usages that have a priority.
fn in_order(fields: &[InputField]) -> Vec<(usize, usize)> {
    let mut first: Vec<(u8, usize, usize)> = Vec::new();
    for (at, field) in fields.iter().enumerate() {
        if !field.layout.flags.contains(FieldFlags::VARIABLE) {
            continue;
        }
        for (index, usage) in field.usages.iter().enumerate() {
            let priority = priority(usage.hid);
            if priority != 0 {
                first.push((priority, at, index));
            }
        }
    }
    first.sort_by_key(|&(priority, ..)| core::cmp::Reverse(priority));
    first
        .into_iter()
        .map(|(_, at, index)| (at, index))
        .collect()
}

/// Input reports, then output reports, each in the order they are declared.
fn report_ids(parsed: &ReportDescriptor) -> Vec<(FieldKind, u8)> {
    let mut ids = Vec::new();
    for kind in [FieldKind::Input, FieldKind::Output] {
        for field in parsed.fields.iter().filter(|f| f.kind == kind) {
            let report = (kind, field.report_id);
            if !ids.contains(&report) {
                ids.push(report);
            }
        }
    }
    ids
}

/// Which reports share a node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Sharing {
    /// Those of an application (`HID_QUIRK_INPUT_PER_APP`).
    Application,
    /// An input and an output report of one id (`HID_QUIRK_MULTI_INPUT`).
    Report,
    /// All of them.
    Device,
}

impl Draft {
    fn new(application: u32, report_id: u8, flags: u32, caps: DeviceCaps) -> Self {
        Self {
            application,
            report_id,
            closed: false,
            flags,
            caps,
            keymap: Keymap::new(),
            leds: Vec::new(),
            repeats: false,
            repeated_usages: false,
        }
    }
}

/// The node for the report that begins with `first`
/// (`hidinput_match_application`, `hidinput_match`), new if there is none.
#[inline(never)]
fn draft_for(
    drafts: &mut Vec<Draft>,
    hid: &HidDevice,
    parsed: &ReportDescriptor,
    sharing: Sharing,
    first: &Field,
    flags: u32,
) -> usize {
    let application = application(first);
    let joins_keyboard = matches!(application, GD_SYSTEM_CONTROL | CONSUMER_CONTROL);
    let found = drafts.iter().position(|draft| {
        !draft.closed
            && match sharing {
                Sharing::Device => true,
                Sharing::Report => draft.report_id == first.report_id,
                // "Keep SystemControl and ConsumerControl applications
                // together with the main keyboard, if present."
                Sharing::Application => {
                    application != 0
                        && (draft.application == application
                            || (joins_keyboard && draft.application == GD_KEYBOARD))
                }
            }
    });
    found.unwrap_or_else(|| {
        let info = hid.info();
        let caps = match sharing {
            Sharing::Device => identity(info, &info.name),
            _ => identity(info, &node_name(info, parsed, application)),
        };
        drafts.push(Draft::new(application, first.report_id, flags, caps));
        drafts.len() - 1
    })
}

fn identity(info: &HidInfo, name: &str) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        name,
        &info.phys,
        &info.uniq,
        InputId::new(
            info.bus,
            info.vendor as u16,
            info.product as u16,
            info.version as u16,
        ),
    );
    caps
}

/// Most elements of an item that [`elements`] looks at one by one.
const MAX_SPLIT: u32 = 64;

/// A variable field as one field for each element, with its one usage and
/// the ranges as Linux reads them, which is what the decoders of touch
/// devices and pens take. An element with the usage of the one before it is
/// left out: `mt_touch_input_mapping` takes it for the centre of the contact
/// (X and Y) or for padding. Any other field stays whole.
fn elements(field: &Field) -> Vec<Field> {
    let hids = usages(field);
    if !field.flags.contains(FieldFlags::VARIABLE)
        || field.flags.contains(FieldFlags::CONSTANT)
        || hids.is_empty()
        || field.report_count > MAX_SPLIT
    {
        return vec![field.clone()];
    }
    hids.iter()
        .zip(0..field.report_count)
        .filter(|&(hid, at)| at == 0 || hids[at as usize - 1] != *hid)
        .map(|(&hid, at)| {
            let (page, id) = ((hid >> 16) as u16, hid as u16);
            Field {
                usage_page: page,
                usages: vec![(page, id)],
                usage_min: None,
                usage_max: None,
                logical_max: field.as_linux.logical_range.1,
                physical_max: field.as_linux.physical_range.1,
                report_count: 1,
                bit_offset: field.bit_offset + at * field.report_size,
                ..field.clone()
            }
        })
        .collect()
}

/// `parsed` as far as one application's input report goes. The detectors
/// look through all fields, and another report's are not to be mistaken for
/// these. Features stay, since a touch pad's mode may be an application of
/// its own.
fn only(parsed: &ReportDescriptor, id: u8, wanted: u32) -> ReportDescriptor {
    let mut fields = Vec::new();
    for field in &parsed.fields {
        if field.kind != FieldKind::Input {
            fields.push(field.clone());
        } else if field.report_id == id && application(field) == wanted {
            fields.extend(elements(field));
        }
    }
    ReportDescriptor {
        fields,
        has_report_ids: parsed.has_report_ids,
        top_level_apps: vec![((wanted >> 16) as u16, wanted as u16)],
        collections: Vec::new(),
        has_sensor_collection: false,
    }
}

/// `input_abs_set_res` for `axes`, from the field they come from.
fn set_resolution(caps: &mut DeviceCaps, axes: &[u16], field: Option<&Field>) {
    let Some(field) = field else {
        return;
    };
    let units = resolution(field, abs::ABS_X);
    for (_, info) in caps
        .abs_info
        .iter_mut()
        .filter(|(axis, _)| axes.contains(axis))
    {
        info.res = units;
    }
}

const X_AXES: [u16; 2] = [abs::ABS_X, abs::ABS_MT_POSITION_X];
const Y_AXES: [u16; 2] = [abs::ABS_Y, abs::ABS_MT_POSITION_Y];

/// What hid-multitouch binds, and pens: the decoder of the input report that
/// begins with `first`, and its node's capabilities.
fn touch_decoder(
    hid: &Arc<HidDevice>,
    parsed: &ReportDescriptor,
    group: HidGroup,
    first: &Field,
) -> Option<(Decoder, DeviceCaps)> {
    let info = hid.info();
    let application = application(first);
    // The decoders of pens and touch pads take the first byte for the id, so
    // there has to be one.
    let numbered = first.report_id != 0;
    let decoder = match application {
        DG_PEN | DG_STYLUS if numbered => pen_decoder,
        DG_TOUCHPAD if numbered && group.is_multitouch() => touchpad_decoder,
        DG_TOUCHSCREEN if group.is_multitouch() => touchscreen_decoder,
        _ => return None,
    };
    let fallback = if group == HidGroup::MultitouchWin8 {
        MtClass::Win8
    } else {
        MtClass::Default
    };
    // `mt_input_configured`: "we do not set suffix = "Touchscreen""
    let name = if application == DG_TOUCHSCREEN {
        info.name.clone()
    } else {
        node_name(info, parsed, application)
    };
    decoder(&Touch {
        report: only(parsed, first.report_id, application),
        named: identity(info, &name),
        class: mt_class_for_device(info.vendor as u16, info.product as u16, fallback),
    })
}

/// A report that one of the three below may take.
struct Touch {
    report: ReportDescriptor,
    named: DeviceCaps,
    class: MtClass,
}

impl Touch {
    /// The quirks of its class, and the axis that goes with them.
    fn quirks(&self, confidence: bool, caps: &mut DeviceCaps) -> MtQuirks {
        let quirks = quirks_with_confidence(
            lookup_class(self.class).quirks,
            self.class.is_win8_ptp(),
            confidence,
        );
        if quirks.contains(MtQuirks::HOVERING) {
            add_mt_distance_axis(caps);
        }
        quirks
    }
}

// Each on its own, since the profiles are large.

#[inline(never)]
fn pen_decoder(touch: &Touch) -> Option<(Decoder, DeviceCaps)> {
    let state = Box::new((pen::detect(&touch.report)?, PenPumpState::default()));
    let fields = &state.0.fields;
    let mut caps = build_pen_caps(&state.0, &touch.named);
    set_resolution(&mut caps, &X_AXES, Some(&fields.x.field));
    set_resolution(&mut caps, &Y_AXES, Some(&fields.y.field));
    Some((Decoder::Pen(state), caps))
}

#[inline(never)]
fn touchpad_decoder(touch: &Touch) -> Option<(Decoder, DeviceCaps)> {
    let profile = ptp::detect(&touch.report)?;
    let mut caps = build_ptp_caps(&profile, &touch.named, ButtonType::Unknown);
    let contacts = &profile.contacts;
    let contact = contacts.first();
    set_resolution(&mut caps, &X_AXES, contact.and_then(|c| c.x.as_ref()));
    set_resolution(&mut caps, &Y_AXES, contact.and_then(|c| c.y.as_ref()));
    let quirks = touch.quirks(contacts.iter().any(|c| c.confidence.is_some()), &mut caps);
    let state = PtpPumpState::new(profile.contacts_max, quirks);
    Some((Decoder::Touchpad(Box::new((profile, state))), caps))
}

#[inline(never)]
fn touchscreen_decoder(touch: &Touch) -> Option<(Decoder, DeviceCaps)> {
    let profile = touchscreen::detect(&touch.report)?;
    let mut caps = build_touchscreen_caps(&profile, &touch.named);
    let contacts = &profile.contacts;
    let contact = contacts.first();
    set_resolution(&mut caps, &X_AXES, contact.and_then(|c| c.x.as_ref()));
    set_resolution(&mut caps, &Y_AXES, contact.and_then(|c| c.y.as_ref()));
    let quirks = touch.quirks(contacts.iter().any(|c| c.confidence.is_some()), &mut caps);
    let state = TouchPumpState::new(quirks);
    Some((Decoder::Touchscreen(Box::new((profile, state))), caps))
}

/// The feature reports of a device through whatever carries them.
struct Features(Arc<HidDevice>);

#[async_trait]
impl MtFeatureIo for Features {
    async fn get_feature(&self, report_id: u8, buf: &mut [u8]) -> Result<usize, MtFeatureError> {
        self.0
            .transport()
            .raw_request(report_id, buf, ReportType::Feature, false)
            .await
            .map_err(|_| MtFeatureError::Io)
    }

    async fn set_feature(&self, report_id: u8, body: &[u8]) -> Result<(), MtFeatureError> {
        let mut report = vec![report_id];
        report.extend_from_slice(body);
        self.0
            .transport()
            .raw_request(report_id, &mut report, ReportType::Feature, true)
            .await
            .map(|_| ())
            .map_err(|_| MtFeatureError::Io)
    }
}

/// `mt_feature_mapping` and `mt_set_modes`, once the device is up. A device
/// that refuses keeps the mode it has.
async fn set_touch_modes(hid: Arc<HidDevice>, parsed: ReportDescriptor, input_mode: u8) {
    let info = hid.info();
    let class = mt_class_for_device(info.vendor as u16, info.product as u16, MtClass::Default);
    let class = lookup_class(class);
    let args = MtModeArgs {
        input_mode,
        class_max: (class.max_contacts > 0).then_some(class.max_contacts),
        force_get_feature: class.quirks.contains(MtQuirks::FORCE_GET_FEATURE),
        latency: LatencyMode::Normal,
        report_mode: ReportMode::ALL,
    };
    let device = Features(hid);
    let _ = mt_features::feature_mapping(&parsed, &device).await;
    let _ = mt_features::set_modes(&parsed, &device, &args).await;
}

// ── LEDs ──────────────────────────────────────────────────────────────

/// A node's way back to the device.
struct Output {
    leds: Arc<Leds>,
}

impl OutputSink for Output {
    /// `hidinput_input_event`.
    fn output(&self, ev: EvdevEvent) {
        if ev.type_ != EventType::Led {
            return;
        }
        let bit = 1u16.checked_shl(u32::from(ev.code)).unwrap_or(0);
        if ev.value != 0 {
            self.leds.lit.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.leds.lit.fetch_and(!bit, Ordering::AcqRel);
        }
        self.leds.show();
    }

    /// `hidinput_open`.
    fn client_opened(&self) {
        self.leds.hid.hw_open();
    }

    fn client_closed(&self) {
        self.leds.hid.hw_close();
    }
}

struct LedReport {
    id: u8,
    /// Its length without the id.
    len: usize,
    leds: Vec<Led>,
}

struct Leds {
    hid: Arc<HidDevice>,
    reports: Vec<LedReport>,
    /// By `LED_*` code.
    lit: AtomicU16,
    /// A task will send `lit` as it then is.
    queued: AtomicBool,
    /// Held while sending, so that the newest state goes last.
    sending: Mutex<()>,
}

impl Leds {
    fn new(hid: Arc<HidDevice>, parsed: &ReportDescriptor, leds: Vec<Led>) -> Self {
        let mut reports: Vec<LedReport> = Vec::new();
        for led in leds {
            match reports.iter_mut().find(|r| r.id == led.report_id) {
                Some(report) => report.leds.push(led),
                None => reports.push(LedReport {
                    id: led.report_id,
                    len: parsed
                        .report_body_bits(led.report_id, FieldKind::Output)
                        .div_ceil(8) as usize,
                    leds: vec![led],
                }),
            }
        }
        Self {
            hid,
            reports,
            lit: AtomicU16::new(0),
            queued: AtomicBool::new(false),
            sending: Mutex::new(()),
        }
    }

    /// `schedule_work(&hid->led_work)`: sending may wait.
    fn show(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            narf_scheduler::spawn_in_domain(self.clone().send(), narf_lib::id::DomainId::DRIVER_3);
        }
    }

    /// `hidinput_led_worker`.
    async fn send(self: Arc<Self>) {
        let _turn = self.sending.lock().await;
        // One operation, so that a change that saw `queued` still set is in
        // the `lit` read after it.
        self.queued.swap(false, Ordering::AcqRel);
        let lit = self.lit.load(Ordering::Acquire);
        for report in &self.reports {
            // `hid_output_report`: the id goes first only if there is one.
            let start = usize::from(report.id != 0);
            let mut data = vec![0u8; start + report.len];
            if let Some(first) = data.first_mut() {
                *first = report.id;
            }
            for led in report.leds.iter().filter(|led| lit & (1 << led.code) != 0) {
                if let Some(byte) = data.get_mut(start + led.bit / 8) {
                    *byte |= 1 << (led.bit % 8);
                }
            }
            let transport = self.hid.transport();
            let _ = transport.request_output(report.id, &mut data).await;
        }
    }
}

// ── Reports ───────────────────────────────────────────────────────────

/// Where a hat switch points, x and y, from "centred" on and then clockwise
/// from up (`hid_hat_to_axis`).
const HAT: [(i32, i32); 9] = [
    (0, 0),
    (0, -1),
    (1, -1),
    (1, 0),
    (1, 1),
    (0, 1),
    (-1, 1),
    (-1, 0),
    (-1, -1),
];

/// Most steps of volume knobs taken from one report.
const MAX_VOLUME_STEPS: u32 = 127;

/// The in-kernel console types on every keyboard.
fn console(key: KeyCode, pressed: bool) {
    if key != KeyCode::Unknown {
        let _ = push_key(key, pressed);
    }
}

/// The events of one report, under one `SYN_REPORT`.
struct Frame<'a> {
    node: &'a DeviceNode,
    time: u64,
    open: bool,
    /// Steps a volume knob may still turn in this report.
    volume_steps: u32,
    pen: PenTool,
    multipliers: &'a [Multiplier],
    battery: Option<&'a Battery>,
    special: Option<Box<dyn Special>>,
}

impl<'a> Frame<'a> {
    fn new(device: &'a HidGeneric, report: &InputReport, time: u64) -> Self {
        Self {
            node: &device.nodes[report.node].1,
            time,
            open: false,
            volume_steps: MAX_VOLUME_STEPS,
            pen: report.pen,
            multipliers: &device.multipliers,
            battery: device.battery.as_ref(),
            special: None,
        }
    }

    /// `input_event`.
    fn emit(&mut self, type_: EventType, code: u16, value: i32) {
        let event = EvdevEvent {
            time: self.time,
            type_,
            code,
            value,
        };
        self.open |= self.node.dispatch_change(event);
    }

    /// `input_sync`.
    fn sync(&mut self) {
        if core::mem::take(&mut self.open) {
            self.node.dispatch(EvdevEvent::syn_report(self.time));
        }
    }

    /// `hidinput_hid_event`. `changed` is whether the report says something
    /// else about the usage than the last one did.
    fn usage(&mut self, layout: &Field, usage: &mut Usage, value: i32, changed: bool) {
        if let Some(mut special) = self.special.take() {
            let done = special.event(self, layout, usage, value);
            self.special = Some(special);
            if done {
                return;
            }
        }
        let (min, max) = (layout.logical_min, layout.logical_max);
        match usage.target {
            Target::Nothing | Target::Vendor => return,
            Target::Charge => {
                if let Some(battery) = self.battery {
                    battery.update(value);
                }
                return;
            }
            Target::Charging => {
                if let Some(battery) = self.battery {
                    battery.set_charging(value != 0);
                }
                return;
            }
            _ => {}
        }
        if usage.target == Target::Hat {
            let place = if (min..=max).contains(&value) {
                let step = (i64::from(value) - i64::from(min)) * 8;
                (step / (i64::from(max) - i64::from(min) + 1)) as usize + 1
            } else {
                0
            };
            let (x, y) = HAT[place];
            self.emit(EventType::Abs, abs::ABS_HAT0X, x);
            self.emit(EventType::Abs, abs::ABS_HAT0Y, y);
            return;
        }
        let mut value = value;
        let inverted = match usage.target {
            Target::Abs(abs::ABS_X) => self.pen.flags & quirks::X_INVERT != 0,
            Target::Abs(abs::ABS_Y) => self.pen.flags & quirks::Y_INVERT != 0,
            _ => false,
        };
        if inverted {
            value = max.saturating_sub(value);
        }
        if layout.flags.contains(FieldFlags::VARIABLE) && min < max {
            // "Ignore out-of-range values as per HID specification, section
            // 5.10 and 6.2.25, when NULL state bit is present."
            if layout.flags.contains(FieldFlags::NULL_STATE) && !(min..=max).contains(&value) {
                return;
            }
            value = value.clamp(min, max);
        }
        if priority(usage.hid) != 0 && !self.tool(layout, usage, value) {
            return;
        }
        // "Ignore reports for absolute data if the data didn't change": also
        // a usage that stays up then releases nothing of another one that is
        // the same key.
        let flags = layout.flags;
        if !changed
            && flags.contains(FieldFlags::VARIABLE)
            && !flags.contains(FieldFlags::RELATIVE)
            && !flags.contains(FieldFlags::BUFFERED)
        {
            return;
        }
        match usage.target {
            Target::Nothing | Target::Vendor | Target::Hat | Target::Charge | Target::Charging => {}
            Target::Key(code) => self.key(layout, usage.hid, code, value != 0),
            Target::Fixed(code) => self.press(layout, (usage.hid, code), code, value != 0),
            Target::Rel(code) => self.emit(EventType::Rel, code, value),
            Target::Wheel { detents, hi_res } => {
                // "Windows reports one wheel click as value 120."
                let per_detent = usage
                    .multiplier
                    .and_then(|index| self.multipliers.get(index))
                    .map_or(1, Multiplier::get);
                let (clicks, turned) = scroll::turn(&mut usage.left_over, value, per_detent);
                self.emit(EventType::Rel, detents, clicks);
                self.emit(EventType::Rel, hi_res, turned);
            }
            Target::Abs(code) => self.emit(EventType::Abs, code, value),
            Target::Volume => {
                let code = if value > 0 {
                    key::KEY_VOLUMEUP
                } else {
                    key::KEY_VOLUMEDOWN
                };
                let steps = value.unsigned_abs().min(self.volume_steps);
                self.volume_steps -= steps;
                for _ in 0..steps {
                    self.emit(EventType::Key, code, 1);
                    self.sync();
                    self.emit(EventType::Key, code, 0);
                    self.sync();
                }
            }
            Target::Dpad { axis, sign } => {
                if value != 0 {
                    self.emit(EventType::Abs, axis, sign);
                } else if self.node.abs_value(axis) == sign {
                    self.emit(EventType::Abs, axis, 0);
                }
            }
            Target::Serial => {
                if changed {
                    self.emit(EventType::Msc, msc::MSC_SERIAL, value);
                }
            }
        }
    }

    /// What a usage with a [`priority`] says of the pen's tool. Whether the
    /// usage's own event follows.
    fn tool(&mut self, layout: &Field, usage: &Usage, value: i32) -> bool {
        let on = value != 0;
        match usage.hid {
            DG_ERASER => {
                self.pen.active |= on;
                if on {
                    // "we must enforce BTN_TOOL_RUBBER to accommodate for
                    // devices not following the spec"
                    self.set_tool(btn::BTN_TOOL_RUBBER);
                } else if self.pen.tool != btn::BTN_TOOL_RUBBER {
                    return false;
                } else if self.pen.flags & quirks::NOINVERT != 0
                    && !self.node.is_key_down(btn::BTN_TOUCH)
                {
                    // "Eraser without Invert": it is the rubber only while it
                    // touches.
                    self.release_tool(btn::BTN_TOOL_RUBBER);
                    return false;
                }
                true
            }
            DG_INVERT => {
                self.pen.active |= on;
                if on {
                    self.set_tool(btn::BTN_TOOL_RUBBER);
                } else if !self.pen.active {
                    self.release_tool(btn::BTN_TOOL_RUBBER);
                }
                false
            }
            DG_IN_RANGE => {
                let Target::Key(own) = usage.target else {
                    return false;
                };
                self.pen.active |= on;
                if self.pen.active {
                    if self.pen.tool == 0 {
                        self.pen.tool = own;
                    }
                    self.set_tool(self.pen.tool);
                } else {
                    self.release_tool(own);
                }
                self.pen.active = false;
                false
            }
            DG_TIP_SWITCH => {
                self.pen.active |= on;
                // The eraser says itself when it touches.
                self.pen.tool != btn::BTN_TOOL_RUBBER
            }
            _ => {
                // DG_TIP_PRESSURE
                if self.pen.flags & quirks::NOTOUCH != 0 {
                    let (min, max) = (layout.logical_min, layout.logical_max);
                    let touching = i64::from(min) + ((i64::from(max) - i64::from(min)) >> 3);
                    if i64::from(value) > touching {
                        self.emit(EventType::Key, btn::BTN_TOUCH, 1);
                        self.pen.active = true;
                    }
                }
                true
            }
        }
    }

    /// `hid_report_set_tool`.
    fn set_tool(&mut self, tool: u16) {
        if self.pen.tool != tool {
            self.release_tool(self.pen.tool);
        }
        self.emit(EventType::Key, tool, 1);
        self.pen.tool = tool;
    }

    /// `hid_report_release_tool`.
    fn release_tool(&mut self, tool: u16) {
        if tool == 0 || !self.node.is_key_down(tool) {
            return;
        }
        self.emit(EventType::Key, btn::BTN_TOUCH, 0);
        self.emit(EventType::Key, tool, 0);
        self.sync();
        self.pen.tool = 0;
    }

    fn key(&mut self, layout: &Field, hid: u32, default: u16, pressed: bool) {
        let code = self.node.keycode_for(hid, default);
        // Else it is mapped to nothing, or never was a key.
        if code != key::KEY_RESERVED {
            self.press(layout, (hid, default), code, pressed);
        }
    }

    /// `input_report_key`, for a key that no scancode stands for.
    fn report_key(&mut self, code: u16, pressed: bool) {
        if self.node.is_key_down(code) != pressed {
            let typed = self.node.console_key(code);
            self.emit(EventType::Key, code, i32::from(pressed));
            console(typed, pressed);
        }
    }

    /// Key `code` of the usage `hid`, whose own key is `default` unless the
    /// keymap has another.
    fn press(&mut self, layout: &Field, (hid, default): (u32, u16), code: u16, pressed: bool) {
        if self.node.is_key_down(code) == pressed {
            return;
        }
        let typed = self.node.console_key(code);
        // "report the usage code as scancode if the key status has changed"
        self.emit(EventType::Msc, msc::MSC_SCAN, hid as i32);
        self.emit(EventType::Key, code, i32::from(pressed));
        console(typed, pressed);
        if pressed && layout.flags.contains(FieldFlags::RELATIVE) {
            // Such a key is never reported released.
            self.sync();
            self.emit(EventType::Key, code, 0);
            console(typed, false);
        } else if pressed {
            self.node.settle_press(hid, default, code);
        }
    }

    /// `hid_process_report`: the fields that have a value for each usage, and
    /// of them the usages that come `first` before the others, then those
    /// that list usages.
    fn fields(&mut self, fields: &mut [InputField], first: &[(usize, usize)], body: &[u8]) {
        for field in fields.iter_mut() {
            field.new = narf_hid::extract(&field.layout, body).unwrap_or_default();
        }
        for &(at, index) in first {
            if let Some(field) = fields.get_mut(at) {
                self.element(field, index);
            }
        }
        for field in fields.iter_mut() {
            if field.layout.flags.contains(FieldFlags::VARIABLE) {
                for index in 0..field.usages.len() {
                    if priority(field.usages[index].hid) == 0 {
                        self.element(field, index);
                    }
                }
            }
        }
        for field in fields.iter_mut() {
            if !field.new.is_empty() {
                self.array(field);
                field.previous = core::mem::take(&mut field.new);
            }
        }
    }

    /// One element of a variable field.
    fn element(&mut self, field: &mut InputField, index: usize) {
        let (Some(usage), Some(&value), Some(&previous)) = (
            field.usages.get_mut(index),
            field.new.get(index),
            field.previous.get(index),
        ) else {
            return;
        };
        self.usage(&field.layout, usage, value, value != previous);
    }

    /// `hid_input_array_field`, which leaves a variable field alone.
    fn array(&mut self, field: &mut InputField) {
        if !field.layout.flags.contains(FieldFlags::VARIABLE) {
            let (values, usages) = (&field.new, &mut field.usages);
            let (min, max) = (field.layout.logical_min, field.layout.logical_max);
            // `hid_array_value_is_valid`, and what the value stands for.
            let meaning = |value: i32| {
                let index = (min..=max)
                    .contains(&value)
                    .then(|| i64::from(value) - i64::from(min))?;
                usize::try_from(index).ok()
            };
            // "Ignore report if ErrorRollOver"
            let rolled_over = |value: &i32| {
                meaning(*value)
                    .and_then(|index| usages.get(index))
                    .is_some_and(|usage| usage.hid == ERROR_ROLL_OVER)
            };
            if values.iter().any(rolled_over) {
                // What was down stays down.
                field.new.clone_from(&field.previous);
                return;
            }
            for (old, new) in field.previous.iter().zip(values) {
                for (value, others, on) in [(old, values, 0), (new, &field.previous, 1)] {
                    let index = meaning(*value).filter(|_| !others.contains(value));
                    if let Some(usage) = index.and_then(|index| usages.get_mut(index)) {
                        self.usage(&field.layout, usage, on, true);
                    }
                }
            }
        }
    }
}

impl HidGeneric {
    /// Take the decoders, or leave `report` to whoever has them.
    fn take_reports(&self, report: Option<&[u8]>) -> Option<Vec<InputReport>> {
        let mut work = self.work.lock();
        let taken = work.reports.take();
        if let (None, Some(report)) = (&taken, report) {
            if work.waiting.len() < MAX_WAITING {
                work.waiting.push_back(report.to_vec());
            }
        }
        taken
    }

    /// Put them back, after the reports that came meanwhile.
    fn put_back(&self, mut reports: Vec<InputReport>) {
        let fingers = loop {
            let fingers = reports.iter().any(InputReport::holds_fingers);
            let mut work = self.work.lock();
            let Some(next) = work.waiting.pop_front() else {
                work.reports = Some(reports);
                break fingers;
            };
            drop(work);
            self.decode(&mut reports, &next);
        };
        if fingers && !self.watching.swap(true, Ordering::AcqRel) {
            narf_scheduler::spawn_in_domain(
                Self::release_lost_fingers(self.this.clone()),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
    }

    /// `mt_expired_timeout`: a device may stop reporting a finger without
    /// saying that it lifted.
    async fn release_lost_fingers(this: Weak<Self>) {
        loop {
            narf_time::sleep_ms(STICKY_FINGERS_TIMEOUT_MS / 2).await;
            let Some(device) = this.upgrade() else {
                return;
            };
            let Some(mut reports) = device.take_reports(None) else {
                continue;
            };
            let now = narf_time::monotonic_ns();
            for report in &mut reports {
                let node = device.nodes[report.node].1.as_ref();
                match &mut report.decoder {
                    Decoder::Touchscreen(touch) => {
                        touch.1.expire_sticky(now, Some(node));
                    }
                    Decoder::Touchpad(touch) => {
                        touch.1.expire_sticky(now, node);
                    }
                    Decoder::Fields(_) | Decoder::Pen(_) => {}
                }
            }
            let done = !reports.iter().any(InputReport::holds_fingers);
            if done {
                // Before they are back: a finger after that has its own.
                device.watching.store(false, Ordering::Release);
            }
            device.put_back(reports);
            if done {
                return;
            }
        }
    }

    /// `hid_report_raw_event`, from the report on. Reports the descriptor
    /// does not have are not for us.
    fn decode(&self, reports: &mut [InputReport], data: &[u8]) {
        let id = if self.numbered {
            match data.first() {
                Some(&id) => id,
                None => return,
            }
        } else {
            0
        };
        let Some(report) = reports.iter_mut().find(|report| report.id == id) else {
            return;
        };
        let start = usize::from(self.numbered);
        let mut data = data.to_vec();
        let mut special = self.special.lock().take();
        if let Some(driver) = &mut special {
            if !driver.raw_event(&mut data) {
                *self.special.lock() = special;
                return;
            }
        }
        // A report cut short reads as zeros from there on.
        if data.len() < start + report.len {
            data.resize(start + report.len, 0);
        }
        let node = self.nodes[report.node].1.as_ref();
        let mut frame = Frame::new(self, report, narf_time::monotonic_ns());
        frame.special = special;
        match &mut report.decoder {
            Decoder::Fields(fields) => {
                frame.fields(fields, &report.first, &data[start..]);
                frame.sync();
                report.pen = frame.pen;
            }
            Decoder::Touchscreen(touch) => {
                let (profile, state) = touch.as_mut();
                if let Ok(mut decoded) = touchscreen::decode_input(profile, &data) {
                    if profile.contact_count.is_none() {
                        // `mt_post_parse`: with no count to go by, every
                        // contact is looked at, also the lifted ones.
                        decoded.contact_count = decoded.contacts.len().min(255) as u8;
                    }
                    pump_touchscreen_frame_to_evdev(profile, state, &decoded, Some(node));
                }
            }
            Decoder::Touchpad(touch) => {
                let (profile, state) = touch.as_mut();
                if let Ok(decoded) = ptp::decode_input(profile, &data) {
                    pump_ptp_report_to_evdev(profile, state, node, &decoded);
                }
            }
            Decoder::Pen(touch) => {
                let (profile, state) = touch.as_mut();
                if let Ok(decoded) = pen::decode_input(profile, &data) {
                    pump_pen_report_to_evdev(state, &decoded, Some(node));
                }
            }
        }
        *self.special.lock() = frame.special.take();
    }
}

impl HidDriver for HidGeneric {
    fn report(&self, data: &[u8]) {
        if let Some(mut reports) = self.take_reports(Some(data)) {
            self.decode(&mut reports, data);
            self.put_back(reports);
        }
    }

    /// `hid_generic_reset_resume`, `mt_reset_resume`, and what
    /// `input_dev_resume` does for the LEDs.
    fn reset_resume(&self) {
        self.settings.send();
        for leds in self.leds.iter().filter(|leds| !leds.reports.is_empty()) {
            leds.show();
        }
    }
}
