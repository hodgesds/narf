// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID-over-I2C touchscreen pump glue.
//!
//! What this module does
//! ---------------------
//! Translates the per-report state produced by
//! [`narf_hid::touchscreen::decode_input`] into
//! [`narf_input::TouchEvent`]s on the global ring, with the
//! per-contact lifecycle (`Down` / `Move` / `Up`) derived from
//! the previous frame's state. Coordinates are normalised into
//! the kernel's shared `0..=65535` touch space via
//! [`narf_input::TouchEvent::normalise_axis`] so consumers can
//! map any touchscreen to its panel without re-decoding the HID
//! Logical range per-touch.
//!
//! Slot allocation
//! ---------------
//! HID Digitizer touchscreens report a Contact Identifier per
//! finger (Digitizer page 0x51) but the value space is
//! device-defined — some firmwares reuse low ids, others
//! allocate fresh values per touch. We treat Contact Identifier
//! as the stable per-finger handle for the lifetime of one
//! touch (Down → Up) and map it to a slot id 0..N. The slot
//! table holds at most `contacts_max` live ids; once a contact
//! is Up its slot frees for the next Down.
//!
//! Single-touch fallback: when the descriptor exposes no
//! Contact Identifier field (rare; some single-finger panels
//! omit it), the decoder hands us a zero id for every contact;
//! we degrade gracefully by using the position in the
//! per-contact array as the slot id, accepting that a
//! single-touch device's Down / Move / Up boundary is then
//! driven purely by Tip Switch.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_hid::pen::{DecodedPen, PenProfile};
use narf_hid::ptp::{DecodedReport as DecodedPtpReport, PtpProfile};
use narf_hid::touchscreen::{DecodedTouchContact, DecodedTouchReport, TouchscreenProfile};
use narf_input::evdev::{
    key as evkey, led as evled, prop, rel as evrel, DeviceCaps, DeviceNode, EvdevEvent, EventType,
    MtContactUpdate, MtEvdevState,
};
use narf_input::{
    abs, btn, mt::MT_TOOL_MAX, push_global, AbsoluteEvent, AxisInfo, ButtonEvent, InputEvent,
    TouchEvent, TouchState,
};

use crate::hid_elan::{ElanDeviceParams, ELAN_MAX_FINGERS, ELAN_MAX_PRESSURE};
use crate::hid_multitouch::{
    compute_slot, contact_tool_type, has_direct_slot_quirk, is_contact_valid, CompletedFrame,
    FrameAccumulator, MtQuirks, STICKY_FINGERS_TIMEOUT_MS,
};
use crate::rmi4_core::Rmi4DeviceProbe;

// ── evdev capability constructors ─────────────────────────────────────────────
//
// Each constructor starts from the transport identity the bind layer
// discovered (name / phys / HID-descriptor ids) and adds the class
// capabilities + properties. The property bits are load-bearing:
// libinput classifies BUTTONPAD devices as touchpads and DIRECT
// devices as touchscreens/tablets; without them a PTP pad falls into
// the touchscreen heuristic and gestures/button handling break.

fn axis(min: i32, max: i32) -> AxisInfo {
    AxisInfo {
        min,
        max,
        fuzz: 0,
        flat: 0,
        res: 0,
    }
}

/// Contact geometry as Linux `mt_process_slot`
/// (`drivers/hid/hid-multitouch.c`) reports it: `ABS_MT_TOUCH_MAJOR`
/// is the larger of width/height and `ABS_MT_TOUCH_MINOR` the
/// smaller — not raw width/height (issue #2808). With only one
/// dimension present it rides as the major and no minor is
/// reported, as Linux does when only the width usage exists.
pub(crate) fn touch_major_minor(
    width: Option<i32>,
    height: Option<i32>,
) -> (Option<i32>, Option<i32>) {
    match (width, height) {
        (Some(w), Some(h)) => (Some(w.max(h)), Some(w.min(h))),
        (Some(w), None) => (Some(w), None),
        (None, Some(h)) => (Some(h), None),
        (None, None) => (None, None),
    }
}

/// Test hook for [`touch_major_minor`].
#[doc(hidden)]
pub fn __touch_major_minor_for_test(
    width: Option<i32>,
    height: Option<i32>,
) -> (Option<i32>, Option<i32>) {
    touch_major_minor(width, height)
}

// HID length globals describe physical extent in cm or inches. Publish the
// corresponding evdev units/mm, rounded to nearest integer, without guessing
// a sensor size when the descriptor omits or corrupts its physical metadata.
fn position_axis(field: &narf_hid::descriptor::Field) -> AxisInfo {
    let mut info = axis(field.logical_min, field.logical_max);
    let logical = i128::from(field.logical_max) - i128::from(field.logical_min);
    let physical = i128::from(field.physical_max) - i128::from(field.physical_min);
    if logical <= 0 || physical <= 0 || !(-8..=7).contains(&field.unit_exp) {
        return info;
    }
    let (mut numerator, mut denominator) = match field.unit {
        0x11 => (logical, physical * 10), // centimetres -> millimetres
        0x13 => (logical * 10, physical * 254), // inches -> millimetres
        _ => return info,
    };
    let scale = 10_i128.pow(field.unit_exp.unsigned_abs());
    if field.unit_exp < 0 {
        numerator *= scale;
    } else {
        denominator *= scale;
    }
    info.res = i32::try_from((numerator + denominator / 2) / denominator).unwrap_or(0);
    info
}

// Touchpads advertise the legacy finger-count keys alongside protocol-B
// slots. libinput requires BTN_TOOL_FINGER even for a fully MT device.
fn add_touchpad_tools(caps: &mut DeviceCaps, max_slots: usize) {
    for (at, code) in [
        btn::BTN_TOOL_FINGER,
        btn::BTN_TOOL_DOUBLETAP,
        btn::BTN_TOOL_TRIPLETAP,
        btn::BTN_TOOL_QUADTAP,
        btn::BTN_TOOL_QUINTTAP,
    ]
    .into_iter()
    .enumerate()
    {
        if at < max_slots.max(2) {
            caps.add_key(code);
        }
    }
}

fn add_mt_axes(caps: &mut DeviceCaps, max_slots: usize, x: AxisInfo, y: AxisInfo) {
    caps.add_abs_info(abs::ABS_X, x);
    caps.add_abs_info(abs::ABS_Y, y);
    caps.add_abs_info(
        abs::ABS_MT_SLOT,
        axis(0, max_slots.saturating_sub(1) as i32),
    );
    caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0, 0xFFFF));
    caps.add_abs_info(abs::ABS_MT_POSITION_X, x);
    caps.add_abs_info(abs::ABS_MT_POSITION_Y, y);
}

/// Declare the `ABS_MT_DISTANCE` axis (range 0..=1) on a node
/// whose class carries the `HOVERING` quirk, so the `distance`
/// the evdev pumps emit has a declared axis (Linux
/// `mt_touch_input_mapping`:
/// `input_set_abs_params(hi->input, ABS_MT_DISTANCE, 0, 1, 0, 0)`,
/// `drivers/hid/hid-multitouch.c:886` at v7.4-rc5). The bind
/// layer adds this after the base axes for hovering classes.
pub fn add_mt_distance_axis(caps: &mut DeviceCaps) {
    caps.add_abs_info(abs::ABS_MT_DISTANCE, axis(0, 1));
}

/// Caps for a Precision Touchpad collection: slot-protocol-B axes over
/// the profile's logical ranges, clickpad button, `INPUT_PROP_POINTER`,
/// plus `INPUT_PROP_BUTTONPAD` only for a clickpad/pressurepad
/// (Linux `mt_touch_input_configured`: pressurepad is BUTTONPAD +
/// PRESSUREPAD; an unknown Button Type keeps BUTTONPAD only
/// under the `buttons_count == 1` inference — a pad with
/// discrete left/right buttons is not a buttonpad, and
/// libinput must not classify it as one, #4139). Issue #2804.
pub fn build_ptp_caps(
    profile: &PtpProfile,
    identity: &DeviceCaps,
    button_type: crate::hid_mt_features::ButtonType,
) -> DeviceCaps {
    let mut caps = identity.clone();
    let first = profile.contacts.first();
    let x = first
        .and_then(|c| c.x.as_ref())
        .map(position_axis)
        .unwrap_or_else(|| axis(0, 0x7FFF));
    let y = first
        .and_then(|c| c.y.as_ref())
        .map(position_axis)
        .unwrap_or_else(|| axis(0, 0x7FFF));
    add_mt_axes(&mut caps, profile.contacts_max.max(1), x, y);
    add_touchpad_tools(&mut caps, profile.contacts_max);
    // Palm/finger tool type per slot (Linux
    // `input_mt_report_slot_state` under MT_QUIRK_CONFIDENCE).
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    if let Some(f) = profile.contacts.iter().find_map(|c| c.pressure.as_ref()) {
        let p = axis(f.logical_min, f.logical_max);
        caps.add_abs_info(abs::ABS_PRESSURE, p);
        caps.add_abs_info(abs::ABS_MT_PRESSURE, p);
    }
    // Contact size axes when the descriptor carries them
    // (Linux hid-multitouch declares the major axis from the
    // Width field and the minor from Height; the reported
    // values are max/min of the two, see `touch_major_minor`).
    if let Some(f) = profile.contacts.iter().find_map(|c| c.width.as_ref()) {
        caps.add_abs_info(abs::ABS_MT_TOUCH_MAJOR, axis(f.logical_min, f.logical_max));
    }
    if let Some(f) = profile.contacts.iter().find_map(|c| c.height.as_ref()) {
        caps.add_abs_info(abs::ABS_MT_TOUCH_MINOR, axis(f.logical_min, f.logical_max));
    }
    caps.add_key(evkey::BTN_TOUCH);
    if profile.button1.is_some() || profile.button2.is_some() {
        caps.add_key(evkey::BTN_LEFT);
    }
    if profile.button3.is_some() {
        caps.add_key(evkey::BTN_RIGHT);
    }
    caps.add_prop(prop::POINTER);
    let buttons = [
        profile.button1.is_some(),
        profile.button2.is_some(),
        profile.button3.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    let buttonpad = match button_type {
        crate::hid_mt_features::ButtonType::Clickpad
        | crate::hid_mt_features::ButtonType::Pressurepad => true,
        crate::hid_mt_features::ButtonType::Unknown => buttons == 1,
    };
    if buttonpad {
        caps.add_prop(prop::BUTTONPAD);
    }
    if button_type == crate::hid_mt_features::ButtonType::Pressurepad {
        caps.add_prop(prop::PRESSUREPAD);
    }
    caps
}

/// Caps for a Touch Screen collection: MT axes over the panel ranges,
/// `INPUT_PROP_DIRECT`.
pub fn build_touchscreen_caps(profile: &TouchscreenProfile, identity: &DeviceCaps) -> DeviceCaps {
    let mut caps = identity.clone();
    add_mt_axes(
        &mut caps,
        profile.contacts_max.max(1),
        axis(profile.x_range.0, profile.x_range.1),
        axis(profile.y_range.0, profile.y_range.1),
    );
    if let Some(f) = profile.contacts.iter().find_map(|c| c.pressure.as_ref()) {
        let p = axis(f.logical_min, f.logical_max);
        caps.add_abs_info(abs::ABS_PRESSURE, p);
        caps.add_abs_info(abs::ABS_MT_PRESSURE, p);
    }
    if let Some(f) = profile.contacts.iter().find_map(|c| c.width.as_ref()) {
        caps.add_abs_info(abs::ABS_MT_TOUCH_MAJOR, axis(f.logical_min, f.logical_max));
    }
    if let Some(f) = profile.contacts.iter().find_map(|c| c.height.as_ref()) {
        caps.add_abs_info(abs::ABS_MT_TOUCH_MINOR, axis(f.logical_min, f.logical_max));
    }
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    caps.add_key(evkey::BTN_TOUCH);
    caps.add_prop(prop::DIRECT);
    caps
}

/// Caps for a Pen / stylus collection: tool keys, tip + barrel
/// buttons, X/Y + pressure (+ tilt when the descriptor carries it),
/// `INPUT_PROP_DIRECT`.
pub fn build_pen_caps(profile: &PenProfile, identity: &DeviceCaps) -> DeviceCaps {
    let mut caps = identity.clone();
    let f = &profile.fields;
    caps.add_abs_info(
        abs::ABS_X,
        axis(f.x.field.logical_min, f.x.field.logical_max),
    );
    caps.add_abs_info(
        abs::ABS_Y,
        axis(f.y.field.logical_min, f.y.field.logical_max),
    );
    if let Some(p) = &f.tip_pressure {
        caps.add_abs_info(
            abs::ABS_PRESSURE,
            axis(p.field.logical_min, p.field.logical_max),
        );
    }
    if let Some(t) = &f.x_tilt {
        caps.add_abs_info(
            abs::ABS_TILT_X,
            axis(t.field.logical_min, t.field.logical_max),
        );
    }
    if let Some(t) = &f.y_tilt {
        caps.add_abs_info(
            abs::ABS_TILT_Y,
            axis(t.field.logical_min, t.field.logical_max),
        );
    }
    caps.add_key(evkey::BTN_TOOL_PEN);
    caps.add_key(evkey::BTN_TOOL_RUBBER);
    caps.add_key(evkey::BTN_TOUCH);
    if f.barrel_switch.is_some() {
        caps.add_key(evkey::BTN_STYLUS);
    }
    if f.secondary_barrel_switch.is_some() {
        caps.add_key(evkey::BTN_STYLUS2);
    }
    caps.add_prop(prop::DIRECT);
    caps
}

/// Caps for an Elan vendor-format touchpad: slot-protocol-B
/// axes over the probe-time `max_x` / `max_y`, clickpad button,
/// `INPUT_PROP_POINTER | INPUT_PROP_BUTTONPAD` (same libinput
/// classification as the PTP path — without them the pad falls
/// into the touchscreen heuristic).
///
/// Resolution (issue #2850): the X/Y axes publish the
/// probe-time `res_x_dots_per_mm` / `res_y_dots_per_mm`, as
/// Linux `elan_input_configured` does with
/// `input_abs_set_res(input, ABS_X, res_x)` / `ABS_Y`
/// (`hid-elan.c:194-195` at v7.4-rc5) — the same function serves
/// both buses, so the i2c node previously advertising res 0 left
/// libinput unable to tell the pad's true resolution. Mirrors
/// the USB path (`rmi_elan::elan_caps`). `add_mt_axes` shares
/// these `AxisInfo`s with `ABS_MT_POSITION_X/Y`, so the MT axes
/// carry the same resolution (Linux sets it only on `ABS_X` /
/// `ABS_Y`; the MT copy is a consistent superset).
///
/// `has_led` declares the `EV_LED` / `LED_MUTE` capability on
/// HAS_LED devices (issue #1684): the input core then owns the
/// mute state for this node and the pump drives the 0xBC feature
/// report from it. Non-LED devices declare no LED bit, so no
/// mute state can be addressed to them.
pub fn build_elan_caps(
    params: &ElanDeviceParams,
    identity: &DeviceCaps,
    has_led: bool,
) -> DeviceCaps {
    let mut caps = identity.clone();
    let mut x = axis(0, params.max_x as i32);
    x.res = params.res_x_dots_per_mm as i32;
    let mut y = axis(0, params.max_y as i32);
    y.res = params.res_y_dots_per_mm as i32;
    add_mt_axes(&mut caps, ELAN_MAX_FINGERS, x, y);
    add_touchpad_tools(&mut caps, ELAN_MAX_FINGERS);
    // The pump reports `MT_TOOL_FINGER` per active slot (Linux
    // `input_mt_report_slot_state`, issue #2849); the axis range
    // is the uapi `MT_TOOL_MAX`.
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    caps.add_abs_info(abs::ABS_PRESSURE, axis(0, ELAN_MAX_PRESSURE as i32));
    caps.add_abs_info(abs::ABS_MT_PRESSURE, axis(0, ELAN_MAX_PRESSURE as i32));
    caps.add_key(evkey::BTN_TOUCH);
    caps.add_key(evkey::BTN_LEFT);
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
    if has_led {
        caps.add_led(evled::LED_MUTE);
    }
    caps
}

/// Caps for a Synaptics RMI4 touchpad bound through a vendor
/// transport (HID or SMBus): slot-protocol-B axes, integrated
/// buttons from the probe-time F$30 key map, `INPUT_PROP_POINTER`
/// plus `INPUT_PROP_BUTTONPAD` only when exactly one button was
/// mapped (issue #2782; Linux `rmi_f30_map_gpios`,
/// `rmi_f30.c:266-267`, sets BUTTONPAD from platform data or
/// from the mapped-button count being 1 — NARF has no platform
/// data yet, so the count decides).
///
/// Axis ranges are the sensor maxima decoded at probe time
/// (F$12 Control 8 / F$11 Control 6/8 — field-width fallbacks
/// when the query reads failed), with one slot per reported
/// object/finger.
///
/// A rel-only F$11 sensor (issue #2788) advertises relative
/// motion instead of absolute axes (Linux
/// `rmi_2d_sensor_set_input_params`: `EV_REL` + `REL_X`/
/// `REL_Y` when `report_rel`, no MT axes when `!report_abs`)
/// plus the clickpad button; the pumps emit `REL_X`/`REL_Y`
/// and `BTN_LEFT` only for such a device.
///
/// A device whose F$30 is disabled (`HAS_PHYS_BUTTONS`, issue
/// #2781) gets no F$30 button and no `INPUT_PROP_BUTTONPAD`
/// from here: its physical buttons come from the HID layer, and
/// the bind path adds them with [`add_rmi_phys_button_caps`].
pub fn build_rmi_caps(probe: &Rmi4DeviceProbe, identity: &DeviceCaps) -> DeviceCaps {
    if probe.f11_report_rel() {
        let mut caps = identity.clone();
        caps.add_rel(evrel::REL_X);
        caps.add_rel(evrel::REL_Y);
        if !probe.f30_gpio_disabled {
            caps.add_key(evkey::BTN_LEFT);
            for code in [evkey::BTN_SIDE, evkey::BTN_EXTRA, evkey::BTN_FORWARD] {
                if probe.f30_buttons.has_key(code) {
                    caps.add_key(code);
                }
            }
        }
        caps.add_prop(prop::POINTER);
        if !probe.f30_gpio_disabled {
            caps.add_prop(prop::BUTTONPAD);
        }
        return caps;
    }
    let mut caps = identity.clone();
    let (max_x, max_y) = probe.sensor_axis_maxima();
    let slots = probe.sensor_slots();
    add_mt_axes(
        &mut caps,
        slots,
        axis(0, max_x as i32),
        axis(0, max_y as i32),
    );
    add_touchpad_tools(&mut caps, slots);
    // The pump reports `MT_TOOL_FINGER` per active slot (Linux
    // `input_mt_report_slot_state`, issue #2849); the axis range
    // is the uapi `MT_TOOL_MAX`.
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    caps.add_abs_info(abs::ABS_PRESSURE, axis(0, 255));
    caps.add_abs_info(abs::ABS_MT_PRESSURE, axis(0, 255));
    caps.add_key(evkey::BTN_TOUCH);
    // Only the buttons the F$30 validity filter mapped exist
    // on this silicon: a clickpad maps one (BTN_LEFT), a
    // two-button pad adds BTN_RIGHT, a three-button pad adds
    // BTN_MIDDLE. Advertising an unmapped button would let
    // libinput offer a click the hardware cannot produce.
    let n_buttons = probe.f30_button_count();
    if n_buttons >= 1 {
        caps.add_key(evkey::BTN_LEFT);
    }
    if n_buttons >= 2 {
        caps.add_key(evkey::BTN_RIGHT);
    }
    if n_buttons >= 3 {
        caps.add_key(evkey::BTN_MIDDLE);
    }
    // 4th-6th mapped lines: advertised exactly when the key
    // map carries them; the pump emits their edges in-frame.
    for code in [evkey::BTN_SIDE, evkey::BTN_EXTRA, evkey::BTN_FORWARD] {
        if probe.f30_buttons.has_key(code) {
            caps.add_key(code);
        }
    }
    caps.add_prop(prop::POINTER);
    if n_buttons == 1 {
        caps.add_prop(prop::BUTTONPAD);
    }
    caps
}

/// Advertise the HID-layer physical buttons of a
/// `HAS_PHYS_BUTTONS` RMI device (issue #2781): Linux's hid-input
/// maps each Button-page usage of the Mouse / Pointer collection
/// onto the RMI input device (`hid-rmi.c` `rmi_input_mapping`), so
/// the node carries exactly the buttons the descriptor declares —
/// and no `INPUT_PROP_BUTTONPAD`, which only F$30 sets.
pub fn add_rmi_phys_button_caps(caps: &mut DeviceCaps, buttons: &crate::hid_rmi::PhysButtonMap) {
    let (left, right, middle) = buttons.declared_buttons();
    if left {
        caps.add_key(evkey::BTN_LEFT);
    }
    if right {
        caps.add_key(evkey::BTN_RIGHT);
    }
    if middle {
        caps.add_key(evkey::BTN_MIDDLE);
    }
}

/// Maximum simultaneously tracked contacts. Modern touchscreens
/// ship 5- or 10-finger panels; capping at 10 here costs only
/// 20 bytes of slot state per device and avoids unbounded
/// allocation if a buggy firmware ever advertises a larger
/// Contact Count Max.
pub const MAX_TOUCH_SLOTS: usize = 10;

/// Per-slot state the pump owns between reports.
#[derive(Copy, Clone, Default, Debug)]
struct TouchSlot {
    /// `Some(contact_id)` while a finger is held in this slot;
    /// `None` when free.
    contact_id: Option<u8>,
    /// Kernel-issued `ABS_MT_TRACKING_ID` for the held contact
    /// (Linux `input_mt_new_trkid`): monotonic per device, never
    /// the wire contact id, so a re-touch with a recycled wire id
    /// is a new contact to userspace. Valid only while held.
    tracking_id: i32,
    /// Whether this slot was seen in the current report — used
    /// by the `NOT_SEEN_MEANS_UP` sweep to release contacts the
    /// frame did not carry.
    seen_this_frame: bool,
}

/// Mutable per-device state the pump carries between reports.
/// Owns the slot table.
#[derive(Debug)]
pub struct TouchPumpState {
    slots: [TouchSlot; MAX_TOUCH_SLOTS],
    /// Slot-protocol-B emitter for the evdev node (the global-ring
    /// path above keeps its own Down/Move/Up lifecycle).
    evdev: MtEvdevState,
    /// Class quirks of the bound device (Linux `mt_class` for the
    /// touchscreen shape — `Default` in practice). Drives
    /// validity, hover, slot computation, the
    /// `NOT_SEEN_MEANS_UP` sweep and the sticky-finger timer;
    /// without them the pump cannot tell a hover from a lift.
    quirks: MtQuirks,
    /// Monotonic nanoseconds of the last processed report; the
    /// sticky-finger expiry compares against this.
    last_frame_ns: u64,
    /// Next tracking id to issue; wraps at `TRKID_MAX` (0xFFFF),
    /// matching the declared axis range.
    next_trkid: u16,
}

impl Default for TouchPumpState {
    fn default() -> Self {
        Self::new(
            crate::hid_multitouch::lookup_class(crate::hid_multitouch::MtClass::Default).quirks,
        )
    }
}

impl TouchPumpState {
    pub fn new(quirks: MtQuirks) -> Self {
        Self {
            slots: [TouchSlot {
                contact_id: None,
                tracking_id: -1,
                seen_this_frame: false,
            }; MAX_TOUCH_SLOTS],
            evdev: MtEvdevState::new(MAX_TOUCH_SLOTS),
            quirks,
            last_frame_ns: 0,
            next_trkid: 0,
        }
    }

    /// Allocate a slot for `contact_id` if not already mapped,
    /// returning `Some(slot)` on success. Returns `None` only
    /// when every slot is in use — the caller (the per-report
    /// pump) treats that as "drop this contact, no room left",
    /// matching how Linux's hid-multitouch handles overflow.
    /// The slot comes from [`compute_slot`] when the class
    /// carries a direct-slot quirk, else from the keyed
    /// first-free allocation. `num_received` is the count of
    /// contacts already processed in this frame.
    fn issue_trkid(&mut self) -> i32 {
        let id = self.next_trkid;
        self.next_trkid = self.next_trkid.wrapping_add(1);
        id as i32
    }

    /// Issued tracking id held in `slot` (-1 when free).
    fn slot_tracking_id(&self, slot: usize) -> i32 {
        self.slots.get(slot).map_or(-1, |s| s.tracking_id)
    }

    fn map_contact(&mut self, contact_id: u8, num_received: usize) -> Option<u8> {
        if has_direct_slot_quirk(self.quirks) {
            let slot = compute_slot(self.quirks, contact_id, num_received, MAX_TOUCH_SLOTS)?;
            if self.slots[slot as usize].contact_id != Some(contact_id) {
                let trkid = self.issue_trkid();
                self.slots[slot as usize].tracking_id = trkid;
            }
            let s = &mut self.slots[slot as usize];
            s.contact_id = Some(contact_id);
            s.seen_this_frame = true;
            return Some(slot);
        }
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.contact_id == Some(contact_id) {
                s.seen_this_frame = true;
                return Some(i as u8);
            }
        }
        let free = self.slots.iter().position(|s| s.contact_id.is_none())?;
        let trkid = self.issue_trkid();
        let s = &mut self.slots[free];
        s.contact_id = Some(contact_id);
        s.tracking_id = trkid;
        s.seen_this_frame = true;
        Some(free as u8)
    }

    /// Look up the slot for `contact_id` without allocating.
    fn slot_of(&self, contact_id: u8) -> Option<u8> {
        self.slots
            .iter()
            .position(|s| s.contact_id == Some(contact_id))
            .map(|i| i as u8)
    }

    /// Whether the slot for `contact_id` was already touched by
    /// the frame currently being emitted — the `IGNORE_DUPLICATES`
    /// guard.
    fn slot_seen_this_frame(&self, contact_id: u8) -> bool {
        self.slots
            .iter()
            .any(|s| s.contact_id == Some(contact_id) && s.seen_this_frame)
    }

    /// Release the slot mapped to `contact_id`. No-op if it
    /// wasn't tracked.
    fn release(&mut self, contact_id: u8) {
        for s in self.slots.iter_mut() {
            if s.contact_id == Some(contact_id) {
                s.contact_id = None;
                s.seen_this_frame = false;
            }
        }
    }

    /// Begin a fresh frame: clear `seen_this_frame` on every slot
    /// so the `NOT_SEEN_MEANS_UP` sweep can release stale contacts.
    fn begin_frame(&mut self) {
        for s in self.slots.iter_mut() {
            s.seen_this_frame = false;
        }
    }

    /// Whether the sticky-finger timer is armed: the class
    /// carries `STICKY_FINGERS` and at least one slot is held.
    pub fn sticky_armed(&self) -> bool {
        self.quirks.contains(MtQuirks::STICKY_FINGERS)
            && self.slots.iter().any(|s| s.contact_id.is_some())
    }

    /// Release every held slot (Linux `mt_release_contacts`) when
    /// no report arrived within `STICKY_FINGERS_TIMEOUT_MS` of
    /// `now_ns`. No-op when not armed or not yet expired. The
    /// release rides the evdev frame on `node` (`None` releases
    /// slot ownership without evdev emission); the integrated
    /// buttons are left untouched. Returns the number of contacts
    /// released.
    pub fn expire_sticky(&mut self, now_ns: u64, node: Option<&DeviceNode>) -> usize {
        if !self.sticky_armed() {
            return 0;
        }
        if now_ns.saturating_sub(self.last_frame_ns) < STICKY_FINGERS_TIMEOUT_MS * 1_000_000 {
            return 0;
        }
        self.release_all(node)
    }

    /// Release every held slot unconditionally (Linux
    /// `mt_release_contacts` in `mt_reset_resume`, issue #2805):
    /// contacts the firmware dropped across suspend/reset must
    /// not stay allocated. The release rides the evdev frame on
    /// `node` (`None` releases slot ownership without evdev
    /// emission). Returns the number of contacts released.
    pub fn release_all(&mut self, node: Option<&DeviceNode>) -> usize {
        let mut updates: Vec<MtContactUpdate> = Vec::new();
        for (slot, s) in self.slots.iter().enumerate() {
            if s.contact_id.is_some() {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: s.tracking_id,
                    x: 0,
                    y: 0,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
            }
        }
        let n = updates.len();
        for s in self.slots.iter_mut() {
            s.contact_id = None;
            s.seen_this_frame = false;
        }
        if let Some(node) = node {
            let (left, right) = self.evdev.button_states();
            self.evdev
                .dispatch_frame(node, &updates, left, right, false);
        }
        n
    }
}

/// Walk every contact in `decoded` and push the corresponding
/// [`TouchEvent`]s onto the global ring. Coordinates are
/// normalised against the profile's `x_range` / `y_range` into
/// the `0..=65535` shared touchscreen space.
///
/// Returns the number of events pushed — diagnostic plumbing for
/// the boot panel + the smokes.
pub fn pump_report(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
) -> usize {
    pump_report_to_evdev(profile, state, decoded, None)
}

/// [`pump_report`] plus evdev publication: the same slot allocation
/// drives a slot-protocol-B frame on `node` (raw profile coordinates —
/// libinput maps them through the caps' `EVIOCGABS` ranges) when the
/// bind layer registered a touchscreen node.
pub fn pump_report_to_evdev(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
    node: Option<&DeviceNode>,
) -> usize {
    pump_touchscreen_core(profile, state, decoded, node, true)
}

/// Evdev-only touchscreen frame (issue #2799): the same slot
/// allocation + slot-protocol-B frame on `node` as
/// [`pump_report_to_evdev`], but nothing is mirrored to the global
/// ring. The i2c-HID bind loop uses this once the MT class driver
/// owns the global-ring `TouchEvent` stream
/// (`MtDevice::pump_screen`); calling the combined pump there too
/// would double-deliver every contact. Returns the number of
/// non-SYN evdev events `dispatch_frame` emitted (`0` when `node`
/// is `None`).
pub fn pump_touchscreen_frame_to_evdev(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
    node: Option<&DeviceNode>,
) -> usize {
    pump_touchscreen_core(profile, state, decoded, node, false)
}

/// Shared touchscreen contact walk: allocate slots, build the evdev
/// update list, dispatch the frame. When `emit_ring` is true each
/// contact is additionally mirrored to the global ring as a
/// `TouchEvent` (the [`pump_report`] contract); when false the ring
/// is untouched and the return value is the evdev event count
/// instead of the ring push count. The two callers must stay in
/// sync on slot allocation — both key first-free slots by contact
/// id — so the ring slots and the evdev `ABS_MT_SLOT` ids agree
/// for one device.
fn pump_touchscreen_core(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
    node: Option<&DeviceNode>,
    emit_ring: bool,
) -> usize {
    let mut pushed = 0usize;
    let mut updates: Vec<MtContactUpdate> = Vec::new();
    let n = (decoded.contact_count as usize).min(decoded.contacts.len());
    let (x_min, x_max) = profile.x_range;
    let (y_min, y_max) = profile.y_range;
    let hovering = state.quirks.contains(MtQuirks::HOVERING);
    state.begin_frame();
    state.last_frame_ns = narf_time::monotonic_ns();

    // Emit one TouchEvent per advertised contact in this scan.
    // Down/Move derive from whether we'd previously allocated a
    // slot for this contact_id; Up emits when the contact is
    // valid but inactive (tip dropped, not hovering) *and* was
    // tracked at the previous scan. Invalid contacts are skipped
    // (Linux `mt_process_slot` returns 0 early) — the slot stays
    // until the `NOT_SEEN_MEANS_UP` sweep below.
    let mut num_received = 0usize;
    for c in decoded.contacts.iter().take(n) {
        let valid = is_contact_valid(state.quirks, c.tip_switch, c.in_range, c.confidence);
        let cid = c.contact_id;
        if !valid {
            num_received += 1;
            continue;
        }
        // `active = tip || inrange` under `HOVERING`, else tip
        // alone (Linux `mt_process_slot`); `distance = !tip`.
        let active = c.tip_switch || (hovering && c.in_range);
        let distance = if hovering {
            Some(if c.tip_switch { 0 } else { 1 })
        } else {
            None
        };
        if active {
            let was_active = state.slot_of(cid).is_some();
            // `IGNORE_DUPLICATES`: a contact already emitted in
            // this frame is a firmware duplicate — emit once.
            if state.quirks.contains(MtQuirks::IGNORE_DUPLICATES)
                && was_active
                && state.slot_seen_this_frame(cid)
            {
                continue;
            }
            let slot = match state.map_contact(cid, num_received) {
                Some(s) => s,
                None => {
                    num_received += 1;
                    continue;
                }
            };
            let xy_state = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            if emit_ring {
                push_touch_event(
                    slot,
                    cid,
                    c,
                    xy_state,
                    distance.unwrap_or(0),
                    x_min,
                    x_max,
                    y_min,
                    y_max,
                );
                pushed += 1;
            }
            updates.push(MtContactUpdate {
                slot: slot as usize,
                active: true,
                tracking_id: state.slot_tracking_id(slot as usize),
                x: c.x,
                y: c.y,
                pressure: c.pressure,
                touch_major: touch_major_minor(c.width, c.height).0,
                touch_minor: touch_major_minor(c.width, c.height).1,
                distance,
                tool_type: Some(contact_tool_type(state.quirks, c.confidence)),
            });
        } else if let Some(slot) = state.slot_of(cid) {
            // Valid but inactive: tip dropped and not hovering →
            // release. Some firmwares emit a final "lift" frame
            // with the position from the last hold; we surface
            // that as an Up event so the consumer can finalise
            // gestures.
            if emit_ring {
                push_touch_event(slot, cid, c, TouchState::Up, 0, x_min, x_max, y_min, y_max);
                pushed += 1;
            }
            updates.push(MtContactUpdate {
                slot: slot as usize,
                active: false,
                tracking_id: state.slot_tracking_id(slot as usize),
                x: c.x,
                y: c.y,
                pressure: None,
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            });
            state.release(cid);
        }
        num_received += 1;
    }

    // `NOT_SEEN_MEANS_UP` (Linux `INPUT_MT_DROP_UNUSED`): a slot
    // the frame did not see is released at frame sync. Without
    // the quirk, a contact that vanished from the per-finger
    // array stays held until an explicit release, as before.
    if state.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
        let stale: Vec<(u8, u8)> = state
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let cid = s.contact_id?;
                if !s.seen_this_frame {
                    Some((i as u8, cid))
                } else {
                    None
                }
            })
            .collect();
        for (slot, cid) in stale {
            if emit_ring {
                push_release_touch_event(slot, cid);
                pushed += 1;
            }
            updates.push(MtContactUpdate {
                slot: slot as usize,
                active: false,
                tracking_id: state.slot_tracking_id(slot as usize),
                x: 0,
                y: 0,
                pressure: None,
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            });
            state.release(cid);
        }
    }

    let evdev_emitted = if let Some(node) = node {
        state
            .evdev
            .dispatch_frame(node, &updates, false, false, false)
    } else {
        0
    };

    if emit_ring {
        pushed
    } else {
        evdev_emitted
    }
}

#[allow(clippy::too_many_arguments)]
fn push_touch_event(
    slot: u8,
    contact_id: u8,
    c: &DecodedTouchContact,
    state: TouchState,
    distance: i32,
    x_min: i32,
    x_max: i32,
    y_min: i32,
    y_max: i32,
) {
    let nx = TouchEvent::normalise_axis(c.x, x_min, x_max) as i32;
    let ny = TouchEvent::normalise_axis(c.y, y_min, y_max) as i32;
    let pressure = c.pressure.unwrap_or(0);
    let tracking_id = Some(contact_id as i32);
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id,
        id: contact_id as u16,
        x: nx,
        y: ny,
        pressure,
        state,
        distance,
        touch_major: 0,
        touch_minor: 0,
        orientation: 0,
    }));
}

/// Push a slot-release event for a contact the frame did not
/// carry (`NOT_SEEN_MEANS_UP` sweep) — synthesises an Up event
/// without position update so consumers can clean up gesture
/// state.
fn push_release_touch_event(slot: u8, contact_id: u8) {
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id: None,
        id: contact_id as u16,
        x: 0,
        y: 0,
        pressure: 0,
        state: TouchState::Up,
        distance: 0,
        touch_major: 0,
        touch_minor: 0,
        orientation: 0,
    }));
}

// ── PTP (Precision Touchpad) evdev pump ───────────────────────────────────────

/// Per-device PTP evdev state: wire contact-id → MT slot allocation
/// plus the shared slot-protocol-B emitter. The bind layer keeps its
/// separate first-contact relative-pointer feed for the global ring;
/// this state exists purely for the evdev node. Reports sharing one
/// Scan Time accumulate in [`FrameAccumulator`] until the frame is
/// complete, so a contact split across packets reaches the node as
/// one frame with one `SYN_REPORT` (Linux `mt_touch_report`).
#[derive(Debug)]
pub struct PtpPumpState {
    /// slot → wire contact id occupying it.
    slots: Vec<Option<u8>>,
    /// slot → kernel-issued tracking id (Linux
    /// `input_mt_new_trkid`); -1 while the slot is free.
    trkids: Vec<i32>,
    /// Next tracking id to issue; wraps at 0xFFFF.
    next_trkid: u16,
    /// Whether the slot was seen in the current frame — the
    /// `NOT_SEEN_MEANS_UP` sweep releases slots the frame did
    /// not carry.
    seen: Vec<bool>,
    evdev: MtEvdevState,
    accum: FrameAccumulator<narf_hid::ptp::DecodedContact>,
    /// Class quirks of the bound device (Linux `mt_class` — the
    /// Goodix table row when the VID:PID matches, else generic
    /// Win8). Drives validity, hover, slot computation, the
    /// `NOT_SEEN_MEANS_UP` sweep and the sticky-finger timer.
    quirks: MtQuirks,
    /// Monotonic nanoseconds of the last completed frame; the
    /// sticky-finger expiry compares against this.
    last_frame_ns: u64,
}

impl PtpPumpState {
    pub fn new(max_slots: usize, quirks: MtQuirks) -> Self {
        let max_slots = max_slots.max(1);
        Self {
            slots: alloc::vec![None; max_slots],
            trkids: alloc::vec![-1; max_slots],
            next_trkid: 0,
            seen: alloc::vec![false; max_slots],
            evdev: MtEvdevState::new(max_slots),
            accum: FrameAccumulator::new(),
            quirks,
            last_frame_ns: 0,
        }
    }

    fn slot_of(&self, contact_id: u8) -> Option<usize> {
        self.slots.iter().position(|s| *s == Some(contact_id))
    }

    /// Whether the slot for `contact_id` was already touched by
    /// the frame currently being emitted — the `IGNORE_DUPLICATES`
    /// guard.
    fn slot_seen_this_frame(&self, contact_id: u8) -> bool {
        match self.slot_of(contact_id) {
            Some(s) => self.seen[s],
            None => false,
        }
    }

    /// Allocate a slot for `contact_id` if not already mapped,
    /// returning `Some(slot)` on success. The slot comes from
    /// [`compute_slot`] when the class carries a direct-slot
    /// quirk, else from the keyed first-free allocation.
    /// `num_received` is the count of contacts already processed
    /// in this frame.
    fn issue_trkid(&mut self) -> i32 {
        let id = self.next_trkid;
        self.next_trkid = self.next_trkid.wrapping_add(1);
        id as i32
    }

    fn map_contact(&mut self, contact_id: u8, num_received: usize) -> Option<usize> {
        if has_direct_slot_quirk(self.quirks) {
            let slot =
                compute_slot(self.quirks, contact_id, num_received, self.slots.len())? as usize;
            if self.slots[slot] != Some(contact_id) {
                self.trkids[slot] = self.issue_trkid();
            }
            self.slots[slot] = Some(contact_id);
            self.seen[slot] = true;
            return Some(slot);
        }
        if let Some(s) = self.slot_of(contact_id) {
            self.seen[s] = true;
            return Some(s);
        }
        let s = self.slots.iter().position(|s| s.is_none())?;
        self.trkids[s] = self.issue_trkid();
        self.slots[s] = Some(contact_id);
        self.seen[s] = true;
        Some(s)
    }

    /// Begin a fresh frame: clear `seen` on every slot so the
    /// `NOT_SEEN_MEANS_UP` sweep can release stale contacts.
    fn begin_frame(&mut self) {
        self.seen.fill(false);
    }

    /// Whether the sticky-finger timer is armed: the class
    /// carries `STICKY_FINGERS` and at least one slot is held.
    pub fn sticky_armed(&self) -> bool {
        self.quirks.contains(MtQuirks::STICKY_FINGERS) && self.slots.iter().any(|s| s.is_some())
    }

    /// Release every held slot (Linux `mt_release_contacts`) when
    /// no frame arrived within `STICKY_FINGERS_TIMEOUT_MS` of
    /// `now_ns`. No-op when not armed or not yet expired. The
    /// release rides one evdev frame on `node`; the integrated
    /// buttons are left untouched. Returns the number of contacts
    /// released.
    pub fn expire_sticky(&mut self, now_ns: u64, node: &DeviceNode) -> usize {
        if !self.sticky_armed() {
            return 0;
        }
        if now_ns.saturating_sub(self.last_frame_ns) < STICKY_FINGERS_TIMEOUT_MS * 1_000_000 {
            return 0;
        }
        self.release_all(node)
    }

    /// Release every held slot unconditionally (Linux
    /// `mt_release_contacts`, issues #2805/#2806): contacts the
    /// firmware dropped across suspend/reset, or that are still
    /// down when the device unregisters, must not stay
    /// allocated. Returns the number of contacts released.
    pub fn release_all(&mut self, node: &DeviceNode) -> usize {
        let mut updates: Vec<MtContactUpdate> = Vec::new();
        for (slot, cid) in self.slots.iter().enumerate() {
            if cid.is_some() {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: self.trkids[slot],
                    x: 0,
                    y: 0,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
            }
        }
        let n = updates.len();
        for s in self.slots.iter_mut() {
            *s = None;
        }
        self.seen.fill(false);
        let (left, right) = self.evdev.button_states();
        self.evdev
            .dispatch_frame(node, &updates, left, right, false);
        n
    }
}

/// Publish one decoded PTP report to the touchpad's evdev node.
/// Every valid active contact in the report becomes an MT
/// contact — including the second and later fingers the old
/// global-ring path dropped entirely. Validity, hover and slot
/// computation follow the bound class's quirks (Linux
/// `mt_process_slot` / `mt_compute_slot`): confidence gates
/// validity only for `VALID_IS_CONFIDENCE` classes, a hovering
/// contact stays active with `ABS_MT_DISTANCE = 1`, and slots
/// come from the contact id / number / id-minus-one when the
/// class says so. Reports sharing one Scan Time accumulate until
/// the frame is complete, so a contact split across packets is
/// dispatched as one frame with one `SYN_REPORT`; a 0-count
/// packet completes the frame, and a fresh 0-count frame releases
/// every slot this pump still holds — but only for
/// `NOT_SEEN_MEANS_UP` classes (a 0-count Win8 frame is usually
/// a button-only packet, and releasing the fingers there would
/// drop a held touch on every click). A contact the frame omits
/// is likewise released only under `NOT_SEEN_MEANS_UP`
/// (Linux `INPUT_MT_DROP_UNUSED`). Returns the number of
/// non-SYN evdev events emitted (0 while a frame is accumulating).
pub fn pump_ptp_report_to_evdev(
    profile: &PtpProfile,
    state: &mut PtpPumpState,
    node: &DeviceNode,
    decoded: &DecodedPtpReport,
) -> usize {
    let _ = profile; // slot count + ranges were captured at caps build
    let active_ids: Vec<u8> = if decoded.contact_count == 0 {
        state.slots.iter().flatten().copied().collect()
    } else {
        Vec::new()
    };
    // Scan Time 0 means the descriptor has no Scan Time field: no
    // frame key, count-only framing.
    let scan_key = if decoded.scan_time == 0 {
        None
    } else {
        Some(decoded.scan_time)
    };
    let frames = state.accum.feed(
        decoded.contact_count,
        scan_key,
        decoded.button1 || decoded.button2,
        decoded.button3,
        &decoded.contacts,
        &active_ids,
    );
    let mut pushed = 0usize;
    for frame in &frames {
        pushed += dispatch_ptp_frame(state, node, frame);
    }
    pushed
}

/// Dispatch one completed PTP frame to the evdev node: build the
/// slot-protocol-B updates for the frame's contacts and emit them
/// with the frame's first-packet button state as a single
/// `SYN_REPORT`-terminated frame.
fn dispatch_ptp_frame(
    state: &mut PtpPumpState,
    node: &DeviceNode,
    frame: &CompletedFrame<narf_hid::ptp::DecodedContact>,
) -> usize {
    let mut updates: Vec<MtContactUpdate> = Vec::new();
    let hovering = state.quirks.contains(MtQuirks::HOVERING);
    let nsmu = state.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP);
    state.begin_frame();
    state.last_frame_ns = narf_time::monotonic_ns();
    if frame.contacts.is_empty() {
        // Empty frame (0-count sentinel): with
        // `NOT_SEEN_MEANS_UP` every held slot is released at
        // frame sync (Linux `INPUT_MT_DROP_UNUSED`); without it
        // the slots stay — a 0-count Win8 frame is usually a
        // button-only packet. The frame's button state still
        // dispatches below.
        if nsmu {
            for (slot, cid) in state.slots.iter().enumerate() {
                if cid.is_some() {
                    updates.push(MtContactUpdate {
                        slot,
                        active: false,
                        tracking_id: state.trkids[slot],
                        x: 0,
                        y: 0,
                        pressure: None,
                        touch_major: None,
                        touch_minor: None,
                        distance: None,
                        tool_type: None,
                    });
                }
            }
            for s in state.slots.iter_mut() {
                *s = None;
            }
        }
    } else {
        let mut num_received = 0usize;
        for c in &frame.contacts {
            let valid = is_contact_valid(state.quirks, c.tip_switch, c.in_range, c.confidence);
            // Invalid contacts are skipped, not released (Linux
            // `mt_process_slot` returns 0 early) — the slot stays
            // until the `NOT_SEEN_MEANS_UP` sweep below.
            if !valid {
                num_received += 1;
                continue;
            }
            // `active = tip || inrange` under `HOVERING`, else tip
            // alone (Linux `mt_process_slot`); `distance = !tip`.
            let active = c.tip_switch || (hovering && c.in_range);
            let distance = if hovering {
                Some(if c.tip_switch { 0 } else { 1 })
            } else {
                None
            };
            if active {
                // `IGNORE_DUPLICATES`: a contact already emitted
                // in this frame is a firmware duplicate — emit once.
                if state.quirks.contains(MtQuirks::IGNORE_DUPLICATES)
                    && state.slot_seen_this_frame(c.contact_id)
                {
                    continue;
                }
                match state.map_contact(c.contact_id, num_received) {
                    Some(slot) => updates.push(MtContactUpdate {
                        slot,
                        active: true,
                        tracking_id: state.trkids[slot],
                        x: c.x,
                        y: c.y,
                        pressure: c.pressure,
                        touch_major: touch_major_minor(c.width, c.height).0,
                        touch_minor: touch_major_minor(c.width, c.height).1,
                        distance,
                        tool_type: Some(contact_tool_type(state.quirks, c.confidence)),
                    }),
                    None => {
                        num_received += 1;
                        continue;
                    }
                }
            } else if let Some(slot) = state.slot_of(c.contact_id) {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: state.trkids[slot],
                    x: c.x,
                    y: c.y,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
                state.slots[slot] = None;
            }
            num_received += 1;
        }
        // `NOT_SEEN_MEANS_UP`: release slots the frame did not
        // see (Linux `INPUT_MT_DROP_UNUSED` at frame sync). A
        // non-empty frame that omits a held contact releases it;
        // without the quirk the slot stays until an explicit
        // release.
        if nsmu {
            let stale: Vec<usize> = state
                .slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    (*s)?;
                    if !state.seen[i] {
                        Some(i)
                    } else {
                        None
                    }
                })
                .collect();
            for slot in stale {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: state.trkids[slot],
                    x: 0,
                    y: 0,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
                state.slots[slot] = None;
            }
        }
    }
    state
        .evdev
        .dispatch_frame(node, &updates, frame.button1, frame.button_right, false)
}

/// Per-device pen state carried between reports.
#[derive(Copy, Clone, Default, Debug)]
pub struct PenPumpState {
    /// Last known in-range state — lets us emit a single
    /// BTN_TOOL_PEN=0 transition when the pen leaves hover
    /// range rather than spamming it every report.
    in_range: bool,
    /// Last tip state — same dedup logic.
    tip: bool,
    /// Last eraser state.
    eraser: bool,
    // ── evdev dedup state (the global-ring path above is stateless
    // per event type; the evdev stream must be strictly edge-based) ──
    evdev_tool: Option<u16>,
    evdev_tip: bool,
    evdev_barrel: bool,
    evdev_secondary: bool,
    evdev_x: Option<i32>,
    evdev_y: Option<i32>,
    evdev_pressure: Option<i32>,
    evdev_tilt_x: Option<i32>,
    evdev_tilt_y: Option<i32>,
}

/// Translate one decoded pen report into the kernel event stream.
///
/// Emits:
/// - `ButtonEvent(BTN_TOOL_PEN, 1)` on in-range entry / `(0)` on exit.
/// - `ButtonEvent(BTN_TOOL_RUBBER, 1/0)` on eraser transitions.
/// - `ButtonEvent(BTN_STYLUS, 1/0)` on barrel-button transitions.
/// - `ButtonEvent(BTN_STYLUS2, 1/0)` on secondary-barrel transitions.
/// - `AbsoluteEvent(ABS_X)` + `AbsoluteEvent(ABS_Y)` when in range.
/// - `AbsoluteEvent(ABS_PRESSURE)` when the tip is down and the
///   profile advertised a pressure field.
///
/// Returns the number of events pushed. Reference:
/// `linux/drivers/hid/hid-input.c` pen/stylus EV_KEY + EV_ABS mapping.
pub fn pump_pen_report(state: &mut PenPumpState, pen: &DecodedPen) -> usize {
    pump_pen_report_to_evdev(state, pen, None)
}

/// [`pump_pen_report`] plus evdev publication with proper tablet
/// semantics: `BTN_TOOL_PEN`/`BTN_TOOL_RUBBER` announce the tool,
/// `BTN_TOUCH` carries the tip, `BTN_STYLUS`/`BTN_STYLUS2` the barrel
/// buttons, and X/Y/pressure/tilt ride as `EV_ABS` — one `SYN_REPORT`
/// per report that changed anything.
pub fn pump_pen_report_to_evdev(
    state: &mut PenPumpState,
    pen: &DecodedPen,
    node: Option<&DeviceNode>,
) -> usize {
    let mut pushed = 0usize;

    // BTN_TOOL_PEN / BTN_TOOL_RUBBER — emit only on transition.
    if pen.in_range != state.in_range || pen.eraser != state.eraser {
        if pen.in_range {
            // Tool type: eraser when Invert or Eraser bit set;
            // otherwise pen tip. Transition: announce new tool type.
            let tool = if pen.eraser || pen.invert {
                btn::BTN_TOOL_RUBBER
            } else {
                btn::BTN_TOOL_PEN
            };
            let _ = push_global(InputEvent::Button(ButtonEvent {
                code: tool,
                pressed: true,
            }));
            pushed += 1;
            // If the old tool was the other type, release it.
            if state.in_range {
                let old_tool = if state.eraser {
                    btn::BTN_TOOL_RUBBER
                } else {
                    btn::BTN_TOOL_PEN
                };
                if old_tool != tool {
                    let _ = push_global(InputEvent::Button(ButtonEvent {
                        code: old_tool,
                        pressed: false,
                    }));
                    pushed += 1;
                }
            }
        } else {
            // Pen left range — release whichever tool was active.
            let old_tool = if state.eraser {
                btn::BTN_TOOL_RUBBER
            } else {
                btn::BTN_TOOL_PEN
            };
            let _ = push_global(InputEvent::Button(ButtonEvent {
                code: old_tool,
                pressed: false,
            }));
            pushed += 1;
        }
        state.in_range = pen.in_range;
        state.eraser = pen.eraser || pen.invert;
    }

    // Emit X + Y whenever in range.
    if pen.in_range {
        let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_X,
            value: pen.x,
        }));
        let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_Y,
            value: pen.y,
        }));
        pushed += 2;
    }

    // BTN_TOUCH (expressed as BTN_STYLUS for digitiser tip per
    // Linux `hid-input.c` mapping): emit on tip transition.
    if pen.tip != state.tip {
        let _ = push_global(InputEvent::Button(ButtonEvent {
            code: btn::BTN_STYLUS,
            pressed: pen.tip,
        }));
        pushed += 1;
        state.tip = pen.tip;
    }

    // Barrel (side) button → BTN_STYLUS2.
    if pen.barrel_button {
        let _ = push_global(InputEvent::Button(ButtonEvent {
            code: btn::BTN_STYLUS2,
            pressed: true,
        }));
        pushed += 1;
    }

    // Pressure — only when tip is down.
    if pen.tip {
        if let Some(p) = pen.pressure {
            let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
                axis: abs::ABS_PRESSURE,
                value: p,
            }));
            pushed += 1;
        }
    }

    if let Some(node) = node {
        pushed += dispatch_pen_evdev_frame(state, pen, node);
    }

    pushed
}

/// Edge-based evdev emission for one pen report. Split out of
/// [`pump_pen_report_to_evdev`] so the global-ring translation above
/// stays byte-for-byte the path existing consumers see.
fn dispatch_pen_evdev_frame(
    state: &mut PenPumpState,
    pen: &DecodedPen,
    node: &DeviceNode,
) -> usize {
    let now = narf_time::monotonic_ns();
    let mut emitted = 0usize;
    let mut push = |type_: EventType, code: u16, value: i32| {
        node.dispatch(EvdevEvent {
            time: now,
            type_,
            code,
            value,
        });
        emitted += 1;
    };

    // Tool announcement: exactly one of PEN/RUBBER while in range.
    let tool = if pen.in_range {
        Some(if pen.eraser || pen.invert {
            evkey::BTN_TOOL_RUBBER
        } else {
            evkey::BTN_TOOL_PEN
        })
    } else {
        None
    };
    if tool != state.evdev_tool {
        if let Some(old) = state.evdev_tool {
            push(EventType::Key, old, 0);
        }
        if let Some(new) = tool {
            push(EventType::Key, new, 1);
        }
        state.evdev_tool = tool;
        // A tool change invalidates the cached axes: the next sample
        // must be reported in full for the new tool.
        state.evdev_x = None;
        state.evdev_y = None;
        state.evdev_pressure = None;
    }

    let tip = pen.in_range && pen.tip;
    if tip != state.evdev_tip {
        state.evdev_tip = tip;
        push(EventType::Key, evkey::BTN_TOUCH, if tip { 1 } else { 0 });
        if !tip {
            state.evdev_pressure = None;
        }
    }
    let barrel = pen.in_range && pen.barrel_button;
    if barrel != state.evdev_barrel {
        state.evdev_barrel = barrel;
        push(
            EventType::Key,
            evkey::BTN_STYLUS,
            if barrel { 1 } else { 0 },
        );
    }
    let secondary = pen.in_range && pen.secondary_barrel_button;
    if secondary != state.evdev_secondary {
        state.evdev_secondary = secondary;
        push(
            EventType::Key,
            evkey::BTN_STYLUS2,
            if secondary { 1 } else { 0 },
        );
    }

    if pen.in_range {
        if state.evdev_x != Some(pen.x) {
            state.evdev_x = Some(pen.x);
            push(EventType::Abs, abs::ABS_X, pen.x);
        }
        if state.evdev_y != Some(pen.y) {
            state.evdev_y = Some(pen.y);
            push(EventType::Abs, abs::ABS_Y, pen.y);
        }
        if tip {
            if let Some(p) = pen.pressure {
                if state.evdev_pressure != Some(p) {
                    state.evdev_pressure = Some(p);
                    push(EventType::Abs, abs::ABS_PRESSURE, p);
                }
            }
        }
        if let Some(t) = pen.x_tilt_deg {
            if state.evdev_tilt_x != Some(t) {
                state.evdev_tilt_x = Some(t);
                push(EventType::Abs, abs::ABS_TILT_X, t);
            }
        }
        if let Some(t) = pen.y_tilt_deg {
            if state.evdev_tilt_y != Some(t) {
                state.evdev_tilt_y = Some(t);
                push(EventType::Abs, abs::ABS_TILT_Y, t);
            }
        }
    }

    if emitted > 0 {
        node.dispatch(EvdevEvent::syn_report(now));
    }
    emitted
}

/// Log a one-line boot summary describing the touchscreen
/// profile we just bound, matching the format the task spec
/// asks for. Called once per device after the descriptor is
/// parsed and the profile is detected.
pub fn log_boot_summary(path: &str, profile: &TouchscreenProfile) {
    let (xmin, xmax) = profile.x_range;
    let (ymin, ymax) = profile.y_range;
    let _ = writeln!(
        narf_console::Writer,
        "  touch: {} digitizer, {} contacts max, x=[{}..={}] y=[{}..={}]",
        path,
        profile.contacts_max,
        xmin,
        xmax,
        ymin,
        ymax,
    );
}

#[doc(hidden)]
pub fn __pump_report_for_test(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
) -> usize {
    pump_report(profile, state, decoded)
}

#[doc(hidden)]
pub fn __new_state_for_test() -> TouchPumpState {
    TouchPumpState::new(
        crate::hid_multitouch::lookup_class(crate::hid_multitouch::MtClass::Default).quirks,
    )
}

/// Touchscreen pump state for a chosen class (issue #2803): the
/// quirks drive validity, hover, slot computation, the
/// `NOT_SEEN_MEANS_UP` sweep and the sticky-finger timer.
#[doc(hidden)]
pub fn __new_state_for_class_for_test(class: crate::hid_multitouch::MtClass) -> TouchPumpState {
    TouchPumpState::new(crate::hid_multitouch::lookup_class(class).quirks)
}

#[doc(hidden)]
pub fn __pump_report_to_evdev_for_test(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
    node: &DeviceNode,
) -> usize {
    pump_report_to_evdev(profile, state, decoded, Some(node))
}

/// Evdev-only touchscreen frame for tests (issue #2799): the
/// [`pump_touchscreen_frame_to_evdev`] path the wired bind loop
/// takes once the MT class driver owns the global-ring stream.
#[doc(hidden)]
pub fn __pump_touchscreen_frame_to_evdev_for_test(
    profile: &TouchscreenProfile,
    state: &mut TouchPumpState,
    decoded: &DecodedTouchReport,
    node: &DeviceNode,
) -> usize {
    pump_touchscreen_frame_to_evdev(profile, state, decoded, Some(node))
}

#[doc(hidden)]
pub fn __new_ptp_state_for_test(
    max_slots: usize,
    quirks: crate::hid_multitouch::MtQuirks,
) -> PtpPumpState {
    PtpPumpState::new(max_slots, quirks)
}

/// PTP pump state for a chosen class (issue #2803).
#[doc(hidden)]
pub fn __new_ptp_state_for_class_for_test(
    max_slots: usize,
    class: crate::hid_multitouch::MtClass,
) -> PtpPumpState {
    // Test devices carry a Confidence usage, so Win8 classes
    // gain MT_QUIRK_CONFIDENCE exactly as at bind.
    PtpPumpState::new(
        max_slots,
        crate::hid_multitouch::quirks_with_confidence(
            crate::hid_multitouch::lookup_class(class).quirks,
            class.is_win8_ptp(),
            true,
        ),
    )
}

#[doc(hidden)]
pub fn __pump_ptp_to_evdev_for_test(
    profile: &PtpProfile,
    state: &mut PtpPumpState,
    node: &DeviceNode,
    decoded: &DecodedPtpReport,
) -> usize {
    pump_ptp_report_to_evdev(profile, state, node, decoded)
}

#[doc(hidden)]
pub fn __pump_pen_to_evdev_for_test(
    state: &mut PenPumpState,
    pen: &DecodedPen,
    node: &DeviceNode,
) -> usize {
    pump_pen_report_to_evdev(state, pen, Some(node))
}

/// Build a synthetic [`DecodedTouchReport`] from `(contact_id,
/// tip, x, y)` tuples — keeps the smoke tests readable.
/// Sets `contact_count` to the input array length so a release
/// frame (tip=false) is still processed by the pump — matches
/// what real touchscreen firmware does, which reports every
/// changed contact (including the released one) in the per-scan
/// array and Contact Count covers them all.
#[doc(hidden)]
pub fn __build_decoded_for_test(contacts: &[(u8, bool, i32, i32)]) -> DecodedTouchReport {
    let mut decoded = Vec::with_capacity(contacts.len());
    for &(cid, tip, x, y) in contacts {
        decoded.push(DecodedTouchContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
            width: None,
            height: None,
        });
    }
    let n = decoded.len() as u8;
    DecodedTouchReport {
        contacts: decoded,
        contact_count: n,
    }
}

/// Build a synthetic [`DecodedTouchReport`] from
/// `(contact_id, tip, in_range, confidence, x, y)` tuples — the
/// flags-aware variant of [`__build_decoded_for_test`] for hover
/// / confidence-gating tests.
#[doc(hidden)]
pub fn __build_decoded_flags_for_test(
    contacts: &[(u8, bool, bool, bool, i32, i32)],
) -> DecodedTouchReport {
    let mut decoded = Vec::with_capacity(contacts.len());
    for &(cid, tip, in_range, confidence, x, y) in contacts {
        decoded.push(DecodedTouchContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range,
            confidence,
            width: None,
            height: None,
        });
    }
    let n = decoded.len() as u8;
    DecodedTouchReport {
        contacts: decoded,
        contact_count: n,
    }
}

// Force `String` import to stay alive when the `log_boot_summary`
// signature was the only user — switching to `&str` made it
// dead. Keeps the module self-contained for future callers that
// own a `String` device path.
#[allow(dead_code)]
fn _force_string_use(s: String) -> String {
    s
}

#[doc(hidden)]
pub fn __pump_pen_for_test(state: &mut PenPumpState, pen: &DecodedPen) -> usize {
    pump_pen_report(state, pen)
}

#[doc(hidden)]
pub fn __new_pen_state_for_test() -> PenPumpState {
    PenPumpState::default()
}

/// Build a synthetic [`DecodedPen`] for smoke tests.
/// `(in_range, tip, eraser, barrel, x, y, pressure)`
#[doc(hidden)]
pub fn __build_pen_for_test(
    in_range: bool,
    tip: bool,
    eraser: bool,
    barrel: bool,
    x: i32,
    y: i32,
    pressure: Option<i32>,
) -> DecodedPen {
    DecodedPen {
        in_range,
        tip,
        eraser,
        invert: false,
        barrel_button: barrel,
        secondary_barrel_button: false,
        x,
        y,
        pressure,
        x_tilt_deg: None,
        y_tilt_deg: None,
        twist: None,
    }
}
