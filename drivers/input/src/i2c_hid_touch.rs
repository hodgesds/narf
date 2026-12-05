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
    abs, btn, push_global, AbsoluteEvent, AxisInfo, ButtonEvent, InputEvent, TouchEvent, TouchState,
};

use crate::hid_elan::{ElanDeviceParams, ELAN_MAX_FINGERS, ELAN_MAX_PRESSURE};
use crate::hid_multitouch::{CompletedFrame, FrameAccumulator};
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

/// Caps for a Precision Touchpad collection: slot-protocol-B axes over
/// the profile's logical ranges, clickpad button, `INPUT_PROP_POINTER
/// | INPUT_PROP_BUTTONPAD`.
pub fn build_ptp_caps(profile: &PtpProfile, identity: &DeviceCaps) -> DeviceCaps {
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
    if let Some(f) = profile.contacts.iter().find_map(|c| c.pressure.as_ref()) {
        let p = axis(f.logical_min, f.logical_max);
        caps.add_abs_info(abs::ABS_PRESSURE, p);
        caps.add_abs_info(abs::ABS_MT_PRESSURE, p);
    }
    caps.add_key(evkey::BTN_TOUCH);
    if profile.button1.is_some() {
        caps.add_key(evkey::BTN_LEFT);
    }
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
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
    let x = axis(0, params.max_x as i32);
    let y = axis(0, params.max_y as i32);
    add_mt_axes(&mut caps, ELAN_MAX_FINGERS, x, y);
    add_touchpad_tools(&mut caps, ELAN_MAX_FINGERS);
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
pub fn build_rmi_caps(probe: &Rmi4DeviceProbe, identity: &DeviceCaps) -> DeviceCaps {
    if probe.f11_report_rel() {
        let mut caps = identity.clone();
        caps.add_rel(evrel::REL_X);
        caps.add_rel(evrel::REL_Y);
        caps.add_key(evkey::BTN_LEFT);
        caps.add_prop(prop::POINTER);
        caps.add_prop(prop::BUTTONPAD);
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
    caps.add_prop(prop::POINTER);
    if n_buttons == 1 {
        caps.add_prop(prop::BUTTONPAD);
    }
    caps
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
}

/// Mutable per-device state the pump carries between reports.
/// Owns the slot table.
#[derive(Debug)]
pub struct TouchPumpState {
    slots: [TouchSlot; MAX_TOUCH_SLOTS],
    /// Slot-protocol-B emitter for the evdev node (the global-ring
    /// path above keeps its own Down/Move/Up lifecycle).
    evdev: MtEvdevState,
}

impl Default for TouchPumpState {
    fn default() -> Self {
        Self::new()
    }
}

impl TouchPumpState {
    pub fn new() -> Self {
        Self {
            slots: [TouchSlot { contact_id: None }; MAX_TOUCH_SLOTS],
            evdev: MtEvdevState::new(MAX_TOUCH_SLOTS),
        }
    }

    /// Allocate a slot for `contact_id` if not already mapped,
    /// returning `Some(slot)` on success. Returns `None` only
    /// when every slot is in use — the caller (the per-report
    /// pump) treats that as "drop this contact, no room left",
    /// matching how Linux's hid-multitouch handles overflow.
    fn map_contact(&mut self, contact_id: u8) -> Option<u8> {
        for (i, s) in self.slots.iter().enumerate() {
            if s.contact_id == Some(contact_id) {
                return Some(i as u8);
            }
        }
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.contact_id.is_none() {
                s.contact_id = Some(contact_id);
                return Some(i as u8);
            }
        }
        None
    }

    /// Look up the slot for `contact_id` without allocating.
    fn slot_of(&self, contact_id: u8) -> Option<u8> {
        self.slots
            .iter()
            .position(|s| s.contact_id == Some(contact_id))
            .map(|i| i as u8)
    }

    /// Release the slot mapped to `contact_id`. No-op if it
    /// wasn't tracked.
    fn release(&mut self, contact_id: u8) {
        for s in self.slots.iter_mut() {
            if s.contact_id == Some(contact_id) {
                s.contact_id = None;
            }
        }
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

    // Emit one TouchEvent per advertised contact in this scan.
    // Down/Move derive from whether we'd previously allocated a
    // slot for this contact_id; Up emits when Tip Switch is 0
    // *and* the contact was tracked at the previous scan.
    for c in decoded.contacts.iter().take(n) {
        let cid = c.contact_id;
        if c.tip_switch {
            let was_active = state.slot_of(cid).is_some();
            let slot = match state.map_contact(cid) {
                Some(s) => s,
                None => continue,
            };
            let xy_state = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            if emit_ring {
                push_touch_event(slot, cid, c, xy_state, x_min, x_max, y_min, y_max);
                pushed += 1;
            }
            updates.push(MtContactUpdate {
                slot: slot as usize,
                active: true,
                tracking_id: cid as i32,
                x: c.x,
                y: c.y,
                pressure: c.pressure,
                touch_major: None,
            });
        } else if let Some(slot) = state.slot_of(cid) {
            // Tip Switch dropped → release. Some firmwares emit
            // a final "lift" frame with the position from the
            // last hold; we surface that as an Up event so the
            // consumer can finalise gestures.
            if emit_ring {
                push_touch_event(slot, cid, c, TouchState::Up, x_min, x_max, y_min, y_max);
                pushed += 1;
            }
            updates.push(MtContactUpdate {
                slot: slot as usize,
                active: false,
                tracking_id: cid as i32,
                x: c.x,
                y: c.y,
                pressure: None,
                touch_major: None,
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

    // Edge case: a contact disappeared from the per-finger
    // array entirely (Contact Count dropped, slot not present
    // in this scan). Spec-compliant firmware always echoes a
    // final "tip_switch=0" frame, so the bookkeeping above
    // handles release. We don't synthesize Up events for
    // missing slots — leave that for the next report.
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
    evdev: MtEvdevState,
    accum: FrameAccumulator<narf_hid::ptp::DecodedContact>,
}

impl PtpPumpState {
    pub fn new(max_slots: usize) -> Self {
        let max_slots = max_slots.max(1);
        Self {
            slots: alloc::vec![None; max_slots],
            evdev: MtEvdevState::new(max_slots),
            accum: FrameAccumulator::new(),
        }
    }

    fn slot_of(&self, contact_id: u8) -> Option<usize> {
        self.slots.iter().position(|s| *s == Some(contact_id))
    }

    fn map_contact(&mut self, contact_id: u8) -> Option<usize> {
        if let Some(s) = self.slot_of(contact_id) {
            return Some(s);
        }
        let s = self.slots.iter().position(|s| s.is_none())?;
        self.slots[s] = Some(contact_id);
        Some(s)
    }
}

/// Publish one decoded PTP report to the touchpad's evdev node. Every
/// confident tip-down contact in the report becomes an MT contact —
/// including the second and later fingers the old global-ring path
/// dropped entirely. Reports sharing one Scan Time accumulate until
/// the frame is complete, so a contact split across packets is
/// dispatched as one frame with one `SYN_REPORT`; a 0-count packet
/// completes the frame, and a fresh 0-count frame releases every
/// slot this pump still holds (this pump carries no class quirks to
/// gate the release on — the class driver, once #2799's wiring lands,
/// applies the `NOT_SEEN_MEANS_UP` gate). Returns the number of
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
        decoded.button1,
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
    if frame.contacts.is_empty() {
        // Empty frame (0-count sentinel): the evdev layer only
        // releases slots named by an update, so synthesise one
        // inactive update per slot this pump still holds, and free
        // the slot ownership here.
        for (slot, cid) in state.slots.iter().enumerate() {
            if let Some(cid) = cid {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: *cid as i32,
                    x: 0,
                    y: 0,
                    pressure: None,
                    touch_major: None,
                });
            }
        }
        for s in state.slots.iter_mut() {
            *s = None;
        }
    } else {
        for c in &frame.contacts {
            let active = c.tip_switch && c.in_range && c.confidence;
            if active {
                match state.map_contact(c.contact_id) {
                    Some(slot) => updates.push(MtContactUpdate {
                        slot,
                        active: true,
                        tracking_id: c.contact_id as i32,
                        x: c.x,
                        y: c.y,
                        pressure: c.pressure,
                        touch_major: None,
                    }),
                    None => continue,
                }
            } else if let Some(slot) = state.slot_of(c.contact_id) {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: c.contact_id as i32,
                    x: c.x,
                    y: c.y,
                    pressure: None,
                    touch_major: None,
                });
                state.slots[slot] = None;
            }
        }
    }
    state
        .evdev
        .dispatch_frame(node, &updates, frame.button1, false, false)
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
    TouchPumpState::new()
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
pub fn __new_ptp_state_for_test(max_slots: usize) -> PtpPumpState {
    PtpPumpState::new(max_slots)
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
