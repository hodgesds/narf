// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! hid-generic: input devices from a HID report descriptor alone, whatever
//! carries the reports.
//!
//! USB HID and I2C-HID have drivers of their own; this one takes the devices
//! a transport hands it with [`HidDevice::bind`], which is what `/dev/uhid`
//! does. As in Linux (`HID_QUIRK_INPUT_PER_APP`) each application collection
//! becomes an evdev node, except that consumer and system controls join the
//! keyboard's.
//!
//! The usage tables and the event rules are Linux
//! `drivers/hid/hid-input.c` (`hidinput_configure_usage`,
//! `hidinput_hid_event`) and the walk over a report is
//! `drivers/hid/hid-core.c` (`hid_report_raw_event`, `hid_input_field`).
//! Touch screens, touch pads and pens are decoded by the code I2C-HID uses
//! ([`crate::i2c_hid_touch`]).
//!
//! LINUX-GAP: no battery strength, no wheel resolution multiplier (it stays
//! at 1, the device's default), no force feedback through the PID page, and
//! a touch pad's button type is not asked for.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use narf_hid::descriptor::{Field, FieldFlags, FieldKind, ReportDescriptor};
use narf_hid::{pen, ptp, touchscreen};
use narf_input::evdev::{
    key, led, msc, rel, DeviceCaps, DeviceId, DeviceNode, DeviceOutputs, EvdevEvent, EventType,
    InputId, Keymap, OutputSink, ROUTER,
};
use narf_input::hid_device::{self, HidDevice, HidDriver, HidInfo, HidIoError, ReportType};
use narf_input::{abs, btn, push_key, AxisInfo, KeyCode};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use crate::hid_mt_features::ButtonType;
use crate::hid_multitouch::{lookup_class, MtClass};
use crate::i2c_hid_touch::{
    build_pen_caps, build_ptp_caps, build_touchscreen_caps, pump_pen_report_to_evdev,
    pump_ptp_report_to_evdev, pump_touchscreen_frame_to_evdev, PenPumpState, PtpPumpState,
    TouchPumpState,
};

mod keys;
pub mod tests;

/// Offer this driver to devices whose transport asks for one.
pub fn register_initcalls() {
    hid_device::set_probe(probe);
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
const BUTTON: u16 = 0x09;
const TELEPHONY: u16 = 0x0b;
const CONSUMER: u16 = 0x0c;
const DIGITIZER: u16 = 0x0d;
const PHYSICAL_INTERFACE: u16 = 0x0f;

// Collections.
const GD_POINTER: u32 = full(GENERIC_DESKTOP, 0x01);
const GD_MOUSE: u32 = full(GENERIC_DESKTOP, 0x02);
const GD_JOYSTICK: u32 = full(GENERIC_DESKTOP, 0x04);
const GD_GAMEPAD: u32 = full(GENERIC_DESKTOP, 0x05);
const GD_KEYBOARD: u32 = full(GENERIC_DESKTOP, 0x06);
const GD_KEYPAD: u32 = full(GENERIC_DESKTOP, 0x07);
const GD_MULTIAXIS: u32 = full(GENERIC_DESKTOP, 0x08);
const GD_WIRELESS_RADIO: u32 = full(GENERIC_DESKTOP, 0x0c);
const GD_SYSTEM_CONTROL: u32 = full(GENERIC_DESKTOP, 0x80);
const CONSUMER_CONTROL: u32 = full(CONSUMER, 0x01);
const DG_DIGITIZER: u32 = full(DIGITIZER, 0x01);
const DG_PEN: u32 = full(DIGITIZER, 0x02);
const DG_TOUCHSCREEN: u32 = full(DIGITIZER, 0x04);
const DG_TOUCHPAD: u32 = full(DIGITIZER, 0x05);
const DG_WHITEBOARD: u32 = full(DIGITIZER, 0x06);
const DG_STYLUS: u32 = full(DIGITIZER, 0x20);

/// `HID_UP_KEYBOARD + 1`: too many keys are down to tell which.
const ERROR_ROLL_OVER: u32 = full(KEYBOARD, 0x01);

/// `HID_MAX_USAGES`: of one field.
const MAX_FIELD_USAGES: usize = 12288;
/// Of all fields together, to bound what a descriptor can ask for.
const MAX_USAGES: usize = 1 << 16;

/// Device Mode for a touch pad that reports its contacts.
const MODE_TOUCHPAD: u8 = 3;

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
    field
        .collection_path
        .first()
        .map_or(0, |&(page, id)| full(page, id))
}

/// `field->physical`: the collection around the field inside the
/// application's.
fn physical(field: &Field) -> u32 {
    match *field.collection_path {
        [_, .., (page, id)] => full(page, id),
        _ => 0,
    }
}

/// The field's logical range. The parser reads both ends as signed, but a
/// maximum is unsigned unless the minimum is negative.
fn logical_range(field: &Field) -> (i32, i32) {
    let (min, max) = (field.logical_min, field.logical_max);
    if min >= 0 && max < 0 && field.report_size < 32 {
        return (min, (max as u32 & ((1 << field.report_size) - 1)) as i32);
    }
    (min, max)
}

/// The usage each element of a variable field has, or each value of an array
/// one can mean. "Duplicate the last usage we parsed if we have excess
/// values."
fn usages(field: &Field) -> Vec<u32> {
    let mut list: Vec<u32> = field
        .usages
        .iter()
        .map(|&(page, id)| full(page, id))
        .collect();
    if let (Some((page, min)), Some((_, max))) = (field.usage_min, field.usage_max) {
        list.extend((min..=max).map(|id| full(page, id)).take(MAX_FIELD_USAGES));
    }
    let most = if field.flags.contains(FieldFlags::VARIABLE) {
        field.report_count as usize
    } else {
        MAX_FIELD_USAGES
    };
    list.truncate(most);
    if field.flags.contains(FieldFlags::VARIABLE) {
        if let Some(&last) = list.last() {
            list.resize(most, last);
        }
    }
    list
}

/// `hidinput_calc_abs_res`: units per millimetre of a position, per radian
/// of an angle.
fn resolution(field: &Field, axis: u16) -> i32 {
    let (min, max) = logical_range(field);
    let mut logical = i64::from(max) - i64::from(min);
    let mut physical = i64::from(field.physical_max) - i64::from(field.physical_min);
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
}

#[derive(Copy, Clone, Debug)]
struct Usage {
    /// The scancode: what `MSC_SCAN` says and `EVIOCSKEYCODE` names.
    hid: u32,
    target: Target,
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
    caps: DeviceCaps,
    keymap: Keymap,
    leds: Vec<Led>,
    keyboard: bool,
}

impl Draft {
    /// `hidinput_configure_usage`, for an input field.
    fn configure(&mut self, field: &Field, hid: u32) -> Target {
        let relative = field.flags.contains(FieldFlags::RELATIVE);
        let id = hid as u16;
        match (hid >> 16) as u16 {
            KEYBOARD => {
                self.keyboard = true;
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
            // Undefined, generic device controls (battery strength), force
            // feedback, and the vendor pages of Microsoft and HP.
            0x00 | 0x06 | PHYSICAL_INTERFACE | LEDS | 0xff00 | 0xff01 | 0xff7f => Target::Nothing,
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
        if matches!(id, 0xa0..=0xbf) || application(field) == GD_SYSTEM_CONTROL {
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
        match hid as u16 {
            0x00 | 0x3b => Target::Nothing,
            0x30 => self.abs(field, abs::ABS_PRESSURE),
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
            0x3c => self.key(hid, btn::BTN_TOOL_RUBBER),
            0x3d => self.abs(field, abs::ABS_TILT_X),
            0x3e => self.abs(field, abs::ABS_TILT_Y),
            // Touch, Tip Switch, Secondary Tip Switch, Eraser.
            0x33 | 0x42 | 0x43 | 0x45 => self.key(hid, btn::BTN_TOUCH),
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

    /// `map_key`, and like it the ones below: a code already in use is not
    /// given to a second usage.
    fn spare_key(&mut self, hid: u32, code: u16) -> Target {
        if self.caps.keybit.get(code) {
            return Target::Nothing;
        }
        self.key(hid, code)
    }

    fn spare_rel(&mut self, code: u16) -> Target {
        if self.caps.relbit.get(code) {
            return Target::Nothing;
        }
        self.caps.add_rel(code);
        Target::Rel(code)
    }

    fn wheel(&mut self, detents: u16, hi_res: u16) -> Target {
        match self.spare_rel(hi_res) {
            Target::Nothing => Target::Nothing,
            _ => {
                self.caps.add_rel(detents);
                Target::Wheel { detents, hi_res }
            }
        }
    }

    /// `map_abs_clear`, and the axis's range.
    fn abs(&mut self, field: &Field, code: u16) -> Target {
        let (min, max) = logical_range(field);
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
        if self.caps.absbit.get(code) {
            return Target::Nothing;
        }
        self.abs(field, code)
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
        if !field.flags.contains(FieldFlags::VARIABLE) {
            return;
        }
        for (index, hid) in usages(field).into_iter().enumerate() {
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
        GD_JOYSTICK | GD_GAMEPAD if index > 0xf => 0x2c0 + (index - 0x10),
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
        GD_MULTIAXIS => Some("System Multi Axis"),
        _ => None,
    };
    match suffix {
        Some(suffix) => format!("{} {suffix}", info.name),
        None => info.name.clone(),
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
    /// Its place in the report, with the range as [`logical_range`] has it.
    layout: Field,
    usages: Vec<Usage>,
    /// `field->value`.
    previous: Vec<i32>,
}

struct InputReport {
    id: u8,
    /// Its length without the id.
    len: usize,
    /// Which node it reports to.
    node: usize,
    decoder: Decoder,
}

/// A bound device.
struct HidGeneric {
    /// Whether input reports start with an id.
    numbered: bool,
    nodes: Vec<(DeviceId, Arc<DeviceNode>)>,
    reports: IrqSafeSpinLock<Vec<InputReport>>,
}

impl Drop for HidGeneric {
    /// `hidinput_disconnect`.
    fn drop(&mut self) {
        self.release_console_keys();
        for (id, _) in &self.nodes {
            ROUTER.unregister_device(*id);
        }
    }
}

impl HidGeneric {
    /// `input_dev_release_keys`, for the console: a keyboard that goes away
    /// while Shift is down does not leave it down. The nodes let go of their
    /// own keys.
    fn release_console_keys(&self) {
        for report in self.reports.lock().iter() {
            let Decoder::Fields(fields) = &report.decoder else {
                continue;
            };
            let frame = Frame {
                node: &self.nodes[report.node].1,
                time: 0,
                open: false,
            };
            for usage in fields.iter().flat_map(|field| &field.usages) {
                if let Target::Key(default) = usage.target {
                    if frame
                        .node
                        .is_key_down(frame.node.keycode_for(usage.hid, default))
                    {
                        frame.console(usage.hid, default, false);
                    }
                }
            }
        }
    }
}

/// `hid_generic_probe` and `hidinput_connect`.
fn probe(hid: &Arc<HidDevice>) -> Option<Arc<dyn HidDriver>> {
    let info = hid.info();
    let parsed = narf_hid::parse(&info.report_descriptor).ok()?;
    if !parsed.within_limits()
        || !parsed
            .top_level_apps
            .iter()
            .any(|&(page, id)| is_input_application(full(page, id)))
    {
        return None;
    }

    let mut drafts: Vec<Draft> = Vec::new();
    let mut reports = Vec::new();
    let mut room = MAX_USAGES;
    for (kind, id) in report_ids(&parsed) {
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
            if let Some((decoder, caps)) = touch_decoder(hid, &parsed, id) {
                reports.push(InputReport {
                    id,
                    len,
                    node: drafts.len(),
                    decoder,
                });
                drafts.push(Draft {
                    // Nothing joins it: its events are not from fields.
                    application: 0,
                    caps,
                    keymap: Keymap::new(),
                    leds: Vec::new(),
                    keyboard: false,
                });
                continue;
            }
        }
        let node = draft_for(&mut drafts, info, &parsed, application(first));
        let draft = &mut drafts[node];
        if kind == FieldKind::Output {
            for field in fields {
                draft.configure_leds(field);
            }
            continue;
        }
        let mut decoded = Vec::new();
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
            let usages: Vec<Usage> = hids
                .into_iter()
                .map(|hid| Usage {
                    hid,
                    target: draft.configure(field, hid),
                })
                .collect();
            let (logical_min, logical_max) = logical_range(field);
            decoded.push(InputField {
                layout: Field {
                    logical_min,
                    logical_max,
                    ..field.clone()
                },
                usages,
                previous: vec![0; values],
            });
        }
        reports.push(InputReport {
            id,
            len,
            node,
            decoder: Decoder::Fields(decoded),
        });
    }

    let mut nodes = Vec::new();
    // Where each draft went; one nothing was found for has no node.
    let mut places = Vec::new();
    let mut keyboard = false;
    for mut draft in drafts {
        if draft.caps.evbit & !(1 << (EventType::Syn as u16)) == 0 {
            places.push(None);
            continue;
        }
        if draft.keyboard {
            draft.caps.add_rep();
            keyboard = true;
        }
        if !draft.keymap.entries().is_empty() {
            draft.caps.add_msc(msc::MSC_SCAN);
            draft.caps.set_keymap(draft.keymap);
        }
        let output = Output {
            leds: Arc::new(Leds::new(hid.clone(), &parsed, draft.leds)),
        };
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
        None => false,
    });
    if keyboard {
        // The console reads every keyboard, all the time.
        hid.hw_open();
    }
    Some(Arc::new(HidGeneric {
        numbered: parsed.is_numbered(FieldKind::Input),
        nodes,
        reports: IrqSafeSpinLock::new(reports),
    }))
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

/// The node for reports of `application`
/// (`hidinput_match_application`), new if there is none.
fn draft_for(
    drafts: &mut Vec<Draft>,
    info: &HidInfo,
    parsed: &ReportDescriptor,
    application: u32,
) -> usize {
    let joins_keyboard = matches!(application, GD_SYSTEM_CONTROL | CONSUMER_CONTROL);
    let found = drafts.iter().position(|draft| {
        // "Keep SystemControl and ConsumerControl applications together with
        // the main keyboard, if present."
        application != 0
            && (draft.application == application
                || (joins_keyboard && draft.application == GD_KEYBOARD))
    });
    found.unwrap_or_else(|| {
        drafts.push(Draft {
            application,
            caps: identity(info, &node_name(info, parsed, application)),
            keymap: Keymap::new(),
            leds: Vec::new(),
            keyboard: false,
        });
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

/// What hid-multitouch binds, and pens: the decoder of report `id` and its
/// node's capabilities.
fn touch_decoder(
    hid: &Arc<HidDevice>,
    parsed: &ReportDescriptor,
    id: u8,
) -> Option<(Decoder, DeviceCaps)> {
    let info = hid.info();
    let named = |application| identity(info, &node_name(info, parsed, application));
    // These two take the first byte for the id, so there has to be one.
    if id != 0 {
        if let Some(profile) = pen::detect(parsed).filter(|p| p.input_report_id == id) {
            let caps = build_pen_caps(&profile, &named(DG_PEN));
            let decoder = Decoder::Pen(Box::new((profile, PenPumpState::default())));
            return Some((decoder, caps));
        }
    }
    let group = narf_hid::scan_group(parsed, info.vendor as u16, info.product as u16);
    if !group.is_multitouch() {
        return None;
    }
    if id != 0 {
        if let Some(profile) = ptp::detect(parsed).filter(|p| p.input_report_id == id) {
            let caps = build_ptp_caps(&profile, &named(DG_TOUCHPAD), ButtonType::Unknown);
            if let Some(mode) = ptp::build_mode_feature_report(&profile, MODE_TOUCHPAD) {
                set_feature(hid.clone(), mode);
            }
            let state = PtpPumpState::new(profile.contacts_max, lookup_class(MtClass::Win8).quirks);
            return Some((Decoder::Touchpad(Box::new((profile, state))), caps));
        }
    }
    let profile = touchscreen::detect(parsed).filter(|p| p.input_report_id == id)?;
    let caps = build_touchscreen_caps(&profile, &named(DG_TOUCHSCREEN));
    let state = TouchPumpState::default();
    Some((Decoder::Touchscreen(Box::new((profile, state))), caps))
}

/// Send a feature report, id first, once the device is up. A device that
/// refuses keeps the mode it has.
fn set_feature(hid: Arc<HidDevice>, mut report: Vec<u8>) {
    narf_scheduler::spawn(async move {
        let id = report[0];
        let _ = hid
            .transport()
            .raw_request(id, &mut report, ReportType::Feature, true)
            .await;
    });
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
        // `schedule_work(&hid->led_work)`: sending may wait.
        if !self.leds.queued.swap(true, Ordering::AcqRel) {
            narf_scheduler::spawn(self.leds.clone().send());
        }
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

    /// `hidinput_led_worker`.
    async fn send(self: Arc<Self>) {
        let _turn = self.sending.lock().await;
        self.queued.store(false, Ordering::Release);
        let lit = self.lit.load(Ordering::Acquire);
        for report in &self.reports {
            // `hid_output_report`: the id goes first only if there is one.
            let start = usize::from(report.id != 0);
            let mut data = vec![0u8; start + report.len];
            data[0] = report.id;
            for led in report.leds.iter().filter(|led| lit & (1 << led.code) != 0) {
                data[start + led.bit / 8] |= 1 << (led.bit % 8);
            }
            let transport = self.hid.transport();
            if let Err(HidIoError::Unsupported) = transport.output_report(&data).await {
                let _ = transport
                    .raw_request(report.id, &mut data, ReportType::Output, true)
                    .await;
            }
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

/// Most steps of a volume knob taken from one report.
const MAX_VOLUME_STEPS: u32 = 127;

/// The events of one report, under one `SYN_REPORT`.
struct Frame<'a> {
    node: &'a DeviceNode,
    time: u64,
    open: bool,
}

impl Frame<'_> {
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
    fn usage(&mut self, layout: &Field, usage: &Usage, value: i32, changed: bool) {
        let (min, max) = (layout.logical_min, layout.logical_max);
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
        if layout.flags.contains(FieldFlags::VARIABLE) && min < max {
            // "Ignore out-of-range values as per HID specification, section
            // 5.10 and 6.2.25, when NULL state bit is present."
            if layout.flags.contains(FieldFlags::NULL_STATE) && !(min..=max).contains(&value) {
                return;
            }
            value = value.clamp(min, max);
        }
        match usage.target {
            Target::Nothing | Target::Hat => {}
            Target::Key(code) => self.key(layout, usage.hid, code, value != 0, changed),
            Target::Rel(code) => self.emit(EventType::Rel, code, value),
            Target::Wheel { detents, hi_res } => {
                // "Windows reports one wheel click as value 120."
                self.emit(EventType::Rel, detents, value);
                self.emit(EventType::Rel, hi_res, value.saturating_mul(120));
            }
            Target::Abs(code) => self.emit(EventType::Abs, code, value),
            Target::Volume => {
                let code = if value > 0 {
                    key::KEY_VOLUMEUP
                } else {
                    key::KEY_VOLUMEDOWN
                };
                for _ in 0..value.unsigned_abs().min(MAX_VOLUME_STEPS) {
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

    fn key(&mut self, layout: &Field, hid: u32, default: u16, pressed: bool, changed: bool) {
        let code = self.node.keycode_for(hid, default);
        if code == key::KEY_RESERVED {
            // Mapped to nothing: the scancode alone, to find it by.
            if changed {
                self.emit(EventType::Msc, msc::MSC_SCAN, hid as i32);
            }
            return;
        }
        // A usage that stays up says nothing of a key another one, remapped
        // to the same code, holds down.
        if self.node.is_key_down(code) == pressed || !(pressed || changed) {
            return;
        }
        // "report the usage code as scancode if the key status has changed"
        self.emit(EventType::Msc, msc::MSC_SCAN, hid as i32);
        self.emit(EventType::Key, code, i32::from(pressed));
        self.console(hid, default, pressed);
        if pressed && layout.flags.contains(FieldFlags::RELATIVE) {
            // Such a key is never reported released.
            self.sync();
            self.emit(EventType::Key, code, 0);
            self.console(hid, default, false);
        }
    }

    /// The in-kernel console types on every keyboard.
    fn console(&self, hid: u32, default: u16, pressed: bool) {
        match self.node.console_key_for(hid, KeyCode::from_evdev(default)) {
            KeyCode::Unknown => {}
            key => {
                let _ = push_key(key, pressed);
            }
        }
    }

    /// `hid_input_field`.
    fn field(&mut self, field: &mut InputField, body: &[u8]) {
        let Ok(values) = narf_hid::extract(&field.layout, body) else {
            return;
        };
        if field.layout.flags.contains(FieldFlags::VARIABLE) {
            let known = field.usages.iter().zip(&values).zip(&field.previous);
            for ((usage, value), previous) in known {
                self.usage(&field.layout, usage, *value, value != previous);
            }
        } else {
            let (min, max) = (field.layout.logical_min, field.layout.logical_max);
            // `hid_array_value_is_valid`, and what the value stands for.
            let meaning = |value: i32| {
                let index = (min..=max)
                    .contains(&value)
                    .then(|| i64::from(value) - i64::from(min))?;
                field.usages.get(usize::try_from(index).ok()?)
            };
            // "Ignore report if ErrorRollOver"
            let rolled_over =
                |value: &i32| meaning(*value).is_some_and(|u| u.hid == ERROR_ROLL_OVER);
            if values.iter().any(rolled_over) {
                return;
            }
            for (before, after, on) in
                [(&field.previous, &values, 0), (&values, &field.previous, 1)]
            {
                for value in before.iter().filter(|value| !after.contains(value)) {
                    if let Some(usage) = meaning(*value) {
                        self.usage(&field.layout, usage, on, true);
                    }
                }
            }
        }
        field.previous = values;
    }
}

impl HidDriver for HidGeneric {
    /// `hid_report_raw_event`, from the report on. Reports the descriptor
    /// does not have are not for us.
    fn report(&self, data: &[u8]) {
        let id = if self.numbered {
            match data.first() {
                Some(&id) => id,
                None => return,
            }
        } else {
            0
        };
        let mut reports = self.reports.lock();
        let Some(report) = reports.iter_mut().find(|report| report.id == id) else {
            return;
        };
        let start = usize::from(self.numbered);
        // A report cut short reads as zeros from there on.
        let mut data = data.to_vec();
        if data.len() < start + report.len {
            data.resize(start + report.len, 0);
        }
        let node = self.nodes[report.node].1.as_ref();
        match &mut report.decoder {
            Decoder::Fields(fields) => {
                let mut frame = Frame {
                    node,
                    time: narf_time::monotonic_ns(),
                    open: false,
                };
                for field in fields {
                    frame.field(field, &data[start..]);
                }
                frame.sync();
            }
            Decoder::Touchscreen(touch) => {
                let (profile, state) = touch.as_mut();
                if let Ok(decoded) = touchscreen::decode_input(profile, &data) {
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
    }
}
