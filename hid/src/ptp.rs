// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Microsoft Precision Touchpad (PTP) profile decoder — clean-room.
//!
//! ## Sources (public only)
//!
//! - **HID Usage Tables 1.4 §16** — Digitizer page (0x0D). Defines
//!   the usages this profile keys on: Touch Pad (0x05), Finger
//!   (0x22), Tip Switch (0x42), Contact ID (0x51), Contact Count
//!   (0x54), Scan Time (0x56), Device Mode (0x52).
//!   <https://usb.org/document-library/hid-usage-tables-14>
//! - **"Windows Precision Touchpad Implementation Guide"** —
//!   Microsoft public technical documentation. Defines the
//!   Required HID Top-Level Collections, Device Mode feature
//!   semantics (0 = Mouse mode legacy, 3 = Multi-touch reporting
//!   mode), and the per-contact field set every PTP must expose.
//!   <https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/windows-precision-touchpad-required-hid-top-level-collections>
//!   <https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-windows-precision-touchpad-collection>
//! - **HID 1.11 §6.2.2** — descriptor parsing (already in
//!   [`crate::descriptor`]). Boot mouse / boot keyboard fixtures
//!   are not consulted here.
//!
//! Codec logic uses the public specifications above; Linux usage constants
//! were cross-checked without copying driver implementations.
//!
//! ## What this module is
//!
//! A *profile probe* + *report decoder* on top of
//! [`ReportDescriptor`]. Given a descriptor, [`detect`] returns
//! `Some(PtpProfile)` iff the descriptor declares a Touch Pad
//! Application Collection with the per-contact fields a Microsoft-
//! compliant PTP must include. The returned profile points at the
//! parsed [`Field`]s a transport layer needs to extract values
//! from runtime reports — no allocation per-report.
//!
//! [`decode_input`] applies the profile to one Input report and
//! produces a [`DecodedReport`] with the per-contact state plus
//! Contact Count, Scan Time, and the primary button.
//!
//! [`build_mode_feature_report`] builds the wire form of the
//! Device Mode Feature report — set `mode = 3` to put a touchpad
//! into multi-touch reporting mode.
//!
//! ## Contact disambiguation
//!
//! Two sibling Logical Collections of the same `(Digitizer, Finger)`
//! usage share an identical [`Field::collection_path`]; the only
//! thing that distinguishes finger N from finger N+1 in the parsed
//! output is *bit offset within the report*. The probe groups
//! per-contact fields by walking declaration order and treating each
//! `Tip Switch` field on `(0x0D, 0x42)` as a fresh contact boundary.
//! All other per-contact fields after a Tip Switch — up to the next
//! Tip Switch or the end of the report — bind to that contact.

extern crate alloc;
use alloc::vec::Vec;

use crate::descriptor::{Field, FieldFlags, FieldKind, ReportDescriptor};
use crate::report::{extract, ReportError};
use crate::usage::{button, digitizer, generic_desktop};

/// PTP Device Mode values (Microsoft PTP spec §"Device Modes").
pub mod mode {
    /// Mouse-emulation legacy mode (boot-style 3-byte report).
    pub const MOUSE: u8 = 0x00;
    /// "Single Input" — relative mode with one contact.
    pub const SINGLE: u8 = 0x01;
    /// "Multiple Input" — multi-touch absolute mode. Setting this
    /// is the whole point of Configuration TLC support.
    pub const MULTI_TOUCH: u8 = 0x03;
}

/// Subset of fields on a single PTP contact (one Finger Logical
/// Collection within the Touch Pad Application Collection). Not
/// every field is mandatory; transports treat `None` as
/// "absent → caller picks a default".
#[derive(Clone, Debug)]
pub struct ContactFields {
    pub tip_switch: Field,
    pub contact_id: Option<Field>,
    pub x: Option<Field>,
    pub y: Option<Field>,
    pub pressure: Option<Field>,
    pub in_range: Option<Field>,
    pub confidence: Option<Field>,
    /// Contact bounding-box Width (Digitizer 0x48), Linux
    /// `ABS_MT_TOUCH_MAJOR`. Optional in the PTP spec.
    pub width: Option<Field>,
    /// Contact bounding-box Height (Digitizer 0x49), Linux
    /// `ABS_MT_TOUCH_MINOR`.
    pub height: Option<Field>,
}

/// Result of [`detect`]. Carries the parsed [`Field`]s a runtime
/// decoder needs — once a transport layer has the descriptor
/// parsed, it never re-parses for each report.
#[derive(Clone, Debug)]
pub struct PtpProfile {
    /// Report ID of the Input report carrying multi-touch data.
    /// `0` means the descriptor has no Report ID (rare for PTP).
    pub input_report_id: u8,
    pub contacts: Vec<ContactFields>,
    pub contact_count: Option<Field>,
    pub scan_time: Option<Field>,
    /// Button 1 (primary touchpad button), Usage Page Button (0x09)
    /// usage 0x01.
    pub button1: Option<Field>,
    /// Button 2 (external left button on Win8 PTP devices),
    /// Usage Page Button (0x09) usage 0x02. Linux
    /// `mt_touch_input_mapping` maps it to `BTN_LEFT` (the
    /// `code--` adjustment for usages > 1), OR-ed with Button 1
    /// under `MT_QUIRK_WIN8_PTP_BUTTONS`.
    pub button2: Option<Field>,
    /// Button 3, usage 0x03 — Linux maps it to `BTN_RIGHT`.
    pub button3: Option<Field>,
    /// Configuration TLC report id (Feature) — present iff the
    /// descriptor exposes a Device Mode Feature item.
    pub config_report_id: Option<u8>,
    /// Device Mode (Digitizer page, usage 0x52). [`build_mode_feature_report`]
    /// uses this to compose the byte payload.
    pub device_mode_feature: Option<Field>,
    /// Full Feature report body size, including padding/other fields sharing
    /// the selected mode report ID; excludes the report-ID prefix.
    pub device_mode_report_bytes: usize,
    /// Maximum simultaneous contacts the device claims to support.
    /// Sourced from the per-contact list length. Microsoft requires
    /// PTPs to support at least 3; modern devices do 5.
    pub contacts_max: usize,
}

/// Probe a parsed descriptor. Returns `Some` iff the descriptor
/// declares a Touch Pad Application Collection (Digitizer page,
/// usage 0x05) with at least one Tip Switch field and the
/// Contact Count field that PTP requires.
pub fn detect(d: &ReportDescriptor) -> Option<PtpProfile> {
    let has_touchpad = d
        .top_level_apps
        .iter()
        .any(|&(p, u)| p == digitizer::PAGE && u == digitizer::TOUCH_PAD);
    if !has_touchpad {
        return None;
    }

    // Select a Tip Switch belonging to the Touch Pad application, including
    // one packed after another usage in a Variable Main item.
    let tip_switch_field = d.fields.iter().find_map(|f| {
        (f.kind == FieldKind::Input && in_touchpad(f))
            .then(|| usage_field(f, digitizer::PAGE, digitizer::TIP_SWITCH))
            .flatten()
    })?;
    let input_report_id = tip_switch_field.report_id;
    let mut contacts = Vec::new();
    let mut current: [Option<Field>; 9] = core::array::from_fn(|_| None);
    let mut contact_count = None;
    let mut scan_time = None;
    let mut button1 = None;
    let mut button2 = None;
    let mut button3 = None;
    let mut previous: &[(u16, u16)] = &[];
    for f in d
        .fields
        .iter()
        .filter(|f| f.kind == FieldKind::Input && f.report_id == input_report_id && in_touchpad(f))
    {
        // Constant padding may name a usage, and is no data all the same.
        if f.flags.contains(FieldFlags::CONSTANT) {
            previous = &[];
            continue;
        }
        // The second X and Y of a finger are the centre of its contact
        // (`ABS_MT_TOOL_X`), not the next finger's.
        if f.usages.len() == 1 && core::mem::replace(&mut previous, &f.usages) == f.usages {
            continue;
        }
        previous = &f.usages;
        let members = [
            (digitizer::PAGE, digitizer::TIP_SWITCH),
            (digitizer::PAGE, digitizer::CONTACT_ID),
            (generic_desktop::PAGE, generic_desktop::X),
            (generic_desktop::PAGE, generic_desktop::Y),
            (digitizer::PAGE, digitizer::TIP_PRESSURE),
            (digitizer::PAGE, digitizer::IN_RANGE),
            (digitizer::PAGE, digitizer::CONFIDENCE),
            (digitizer::PAGE, digitizer::WIDTH),
            (digitizer::PAGE, digitizer::HEIGHT),
        ]
        .map(|(page, usage)| usage_field(f, page, usage));
        // Sibling Finger collections share a usage path in the parser. A
        // repeated contact member starts the next slot, even when Confidence
        // precedes Tip Switch or both occupy the same packed Main item. Until
        // a contact has its id and position a repeat is ignored instead
        // (`mt_store_field`).
        let repeats = members
            .iter()
            .zip(&current)
            .any(|(new, old)| new.is_some() && old.is_some());
        if repeats && current[1..4].iter().all(Option::is_some) {
            contacts.extend(finish_contact(&mut current));
        }
        for (slot, member) in current.iter_mut().zip(members) {
            if slot.is_none() {
                *slot = member;
            }
        }
        if let Some(field) = usage_field(f, digitizer::PAGE, digitizer::CONTACT_COUNT) {
            contact_count = Some(field);
        }
        if let Some(field) = usage_field(f, digitizer::PAGE, digitizer::SCAN_TIME) {
            scan_time = Some(field);
        }
        if let Some(field) = usage_field(f, button::PAGE, button::PRIMARY) {
            button1 = Some(field);
        }
        if let Some(field) = usage_field(f, button::PAGE, button::SECONDARY) {
            button2 = Some(field);
        }
        if let Some(field) = usage_field(f, button::PAGE, button::TERTIARY) {
            button3 = Some(field);
        }
    }
    if let Some(contact) = finish_contact(&mut current) {
        contacts.push(contact);
    }
    if contacts.is_empty() {
        return None;
    }
    contact_count.as_ref()?;

    // Configuration TLC: locate Device Mode Feature (Digitizer page,
    // usage 0x52). Distinct report id from the input report — that's
    // how Configuration TLCs are spec'd.
    let device_mode_feature = d.fields.iter().find_map(|f| {
        (f.kind == FieldKind::Feature
            && f.collection_path
                .contains(&(digitizer::PAGE, digitizer::CONFIGURATION)))
        .then(|| usage_field(f, digitizer::PAGE, digitizer::DEVICE_MODE))
        .flatten()
    });
    let config_report_id = device_mode_feature.as_ref().map(|f| f.report_id);
    let device_mode_report_bytes = config_report_id
        .map(|id| (d.report_body_bits(id, FieldKind::Feature) as usize).div_ceil(8))
        .unwrap_or(0);

    let contacts_max = contacts.len();
    Some(PtpProfile {
        input_report_id,
        contacts,
        contact_count,
        scan_time,
        button1,
        button2,
        button3,
        config_report_id,
        device_mode_feature,
        device_mode_report_bytes,
        contacts_max,
    })
}

/// Decoded view of one PTP Input report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedReport {
    pub contacts: Vec<DecodedContact>,
    /// Number of valid entries in `contacts`. The wire report can
    /// carry more *slots* than are actually in use this scan; the
    /// caller iterates only `&contacts[..contact_count as usize]`.
    pub contact_count: u8,
    /// 100 µs ticks since some device-internal epoch (HID Usage
    /// Tables §16, Scan Time).
    pub scan_time: u32,
    /// State of the touchpad's primary mechanical button.
    pub button1: bool,
    /// Button 2 (external left); absent field decodes false.
    pub button2: bool,
    /// Button 3 (right); absent field decodes false.
    pub button3: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DecodedContact {
    pub tip_switch: bool,
    pub contact_id: u8,
    pub x: i32,
    pub y: i32,
    pub pressure: Option<i32>,
    pub in_range: bool,
    pub confidence: bool,
    /// Bounding-box width when the descriptor carries it.
    pub width: Option<i32>,
    /// Bounding-box height when the descriptor carries it.
    pub height: Option<i32>,
}

/// Decode one Input report. `report` is the wire bytes including
/// the leading 1-byte Report ID; this function strips the prefix
/// itself.
pub fn decode_input(p: &PtpProfile, report: &[u8]) -> Result<DecodedReport, ReportError> {
    if report.is_empty() {
        return Err(ReportError::Short);
    }
    if report[0] != p.input_report_id {
        return Err(ReportError::Short);
    }
    let body = &report[1..];

    let mut contacts: Vec<DecodedContact> = Vec::with_capacity(p.contacts.len());
    for c in &p.contacts {
        let tip = first_value(&c.tip_switch, body)? != 0;
        let cid = match &c.contact_id {
            Some(f) => first_value(f, body)? as u8,
            None => 0,
        };
        let x = match &c.x {
            Some(f) => first_value(f, body)?,
            None => 0,
        };
        let y = match &c.y {
            Some(f) => first_value(f, body)?,
            None => 0,
        };
        let pressure = match &c.pressure {
            Some(f) => Some(first_value(f, body)?),
            None => None,
        };
        let in_range = match &c.in_range {
            Some(f) => first_value(f, body)? != 0,
            // Per Microsoft PTP: when In Range is absent, treat
            // Tip Switch == 1 as in-range. This matches what the
            // Windows PTP HID parser does for descriptors that
            // omit In Range.
            None => tip,
        };
        let confidence = match &c.confidence {
            Some(f) => first_value(f, body)? != 0,
            // No Confidence bit → Microsoft requires devices to
            // only report contacts they're confident about, so
            // assume true.
            None => true,
        };
        let width = match &c.width {
            Some(f) => Some(first_value(f, body)?),
            None => None,
        };
        let height = match &c.height {
            Some(f) => Some(first_value(f, body)?),
            None => None,
        };
        contacts.push(DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure,
            in_range,
            confidence,
            width,
            height,
        });
    }

    let contact_count = match &p.contact_count {
        Some(f) => first_value(f, body)? as u8,
        None => 0,
    };
    let scan_time = match &p.scan_time {
        Some(f) => first_value(f, body)? as u32,
        None => 0,
    };
    let button1 = match &p.button1 {
        Some(f) => first_value(f, body)? != 0,
        None => false,
    };
    let button2 = match &p.button2 {
        Some(f) => first_value(f, body)? != 0,
        None => false,
    };
    let button3 = match &p.button3 {
        Some(f) => first_value(f, body)? != 0,
        None => false,
    };

    Ok(DecodedReport {
        contacts,
        contact_count,
        scan_time,
        button1,
        button2,
        button3,
    })
}

/// Build the wire bytes for a Set Feature(Device Mode) request.
/// Returns `None` if the descriptor didn't expose a Device Mode
/// feature item; transport layers should treat that as "this device
/// is mouse-only and can't be put into multi-touch mode".
///
/// The output buffer is sized for the full Feature report, with
/// the Mode byte placed at the right bit offset and other field
/// bits left at zero.
pub fn build_mode_feature_report(p: &PtpProfile, mode: u8) -> Option<Vec<u8>> {
    let f = p.device_mode_feature.as_ref()?;
    let report_id = f.report_id;
    if i32::from(mode) < f.logical_min || i32::from(mode) > f.logical_max {
        return None;
    }
    let mut buf = alloc::vec![0u8; 1 + p.device_mode_report_bytes];
    buf[0] = report_id;
    crate::report::pack(f, &mut buf[1..], &[i32::from(mode)]).ok()?;
    Some(buf)
}

fn in_touchpad(f: &Field) -> bool {
    f.collection_path.first() == Some(&(digitizer::PAGE, digitizer::TOUCH_PAD))
}

/// Resolve a Variable field's usage to one scalar at its actual bit offset.
/// Constant padding and arrays never become PTP data. No per-report work is
/// added: scalar views are built once when the device is bound.
fn usage_field(f: &Field, page: u16, usage: u16) -> Option<Field> {
    if f.flags.contains(FieldFlags::CONSTANT) || !f.flags.contains(FieldFlags::VARIABLE) {
        return None;
    }
    let index = if let Some(index) = f.usages.iter().position(|&u| u == (page, usage)) {
        u32::try_from(index).ok()?
    } else {
        let (min_page, min) = f.usage_min?;
        let (max_page, max) = f.usage_max?;
        if min_page != page || max_page != page || !(min..=max).contains(&usage) {
            return None;
        }
        u32::from(usage - min)
    };
    if index >= f.report_count {
        return None;
    }
    let mut scalar = f.clone();
    scalar.bit_offset = f
        .bit_offset
        .checked_add(index.checked_mul(f.report_size)?)?;
    scalar.report_count = 1;
    scalar.usage_page = page;
    scalar.usages = alloc::vec![(page, usage)];
    scalar.usage_min = None;
    scalar.usage_max = None;
    Some(scalar)
}

fn finish_contact(fields: &mut [Option<Field>; 9]) -> Option<ContactFields> {
    let [tip_switch, contact_id, x, y, pressure, in_range, confidence, width, height] =
        core::mem::replace(fields, core::array::from_fn(|_| None));
    Some(ContactFields {
        tip_switch: tip_switch?,
        contact_id,
        x,
        y,
        pressure,
        in_range,
        confidence,
        width,
        height,
    })
}

fn first_value(field: &Field, body: &[u8]) -> Result<i32, ReportError> {
    extract(field, body).map(|v| v.first().copied().unwrap_or(0))
}

/// Test-only: a spec-shaped synthetic PTP Report Descriptor blob
/// (2 fingers + Contact Count + Scan Time + Button 1 + a
/// Configuration TLC with Device Mode Feature). Used by sibling
/// crates' smoke tests to exercise the PTP detect / decode /
/// mode-set chain end-to-end without re-pasting the blob.
#[doc(hidden)]
pub fn __ptp_descriptor_blob() -> &'static [u8] {
    PTP_DESCRIPTOR_BLOB
}

/// The blob; kept in a `static` rather than a module-level `const`
/// so the `__ptp_descriptor_blob` helper can return a `&'static`
/// slice. Same bytes as the in-crate test fixture.
static PTP_DESCRIPTOR_BLOB: &[u8] = &[
    // ── Touch Pad Application Collection (Input report ID 1) ────
    0x05, 0x0D, // Usage Page (Digitizer)
    0x09, 0x05, // Usage (Touch Pad)
    0xA1, 0x01, //   Collection (Application)
    0x85, 0x01, //     Report ID (1)
    // Finger 0
    0x09, 0x22, //     Usage (Finger)
    0xA1, 0x02, //     Collection (Logical)
    0x09, 0x42, //       Usage (Tip Switch)
    0x15, 0x00, //       Logical Min (0)
    0x25, 0x01, //       Logical Max (1)
    0x75, 0x01, //       Report Size (1)
    0x95, 0x01, //       Report Count (1)
    0x81, 0x02, //       Input (Data,Var,Abs)
    0x09, 0x51, //       Usage (Contact ID)
    0x25, 0x07, //       Logical Max (7)
    0x75, 0x03, //       Report Size (3)
    0x81, 0x02, //       Input
    0x75, 0x04, //       Report Size (4) — padding
    0x95, 0x01, //       Report Count (1)
    0x81, 0x03, //       Input (Cnst,Var,Abs)
    0x05, 0x01, //       Usage Page (Generic Desktop)
    0x09, 0x30, //       Usage (X)
    0x26, 0xFF, 0x7F, //       Logical Max (0x7FFF)
    0x75, 0x10, //       Report Size (16)
    0x95, 0x01, //       Report Count (1)
    0x81, 0x02, //       Input
    0x09, 0x31, //       Usage (Y)
    0x81, 0x02, //       Input
    0xC0, //     End Collection
    // Finger 1 — same shape
    0x05, 0x0D, //     Usage Page (Digitizer)
    0x09, 0x22, //     Usage (Finger)
    0xA1, 0x02, //     Collection (Logical)
    0x09, 0x42, //       Usage (Tip Switch)
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x09, 0x51, 0x25, 0x07, 0x75, 0x03,
    0x81, 0x02, 0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x26, 0xFF, 0x7F, 0x75,
    0x10, 0x95, 0x01, 0x81, 0x02, 0x09, 0x31, 0x81, 0x02, 0xC0, //     End Collection
    // Contact Count + Scan Time + Button 1
    0x05, 0x0D, 0x09, 0x54, //     Usage (Contact Count)
    0x25, 0x02, //     Logical Max (2)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x01, 0x81, 0x02, 0x09, 0x56, //     Usage (Scan Time)
    0x27, 0xFF, 0xFF, 0x00, 0x00, // Logical Max (0xFFFF)
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0x05, 0x09, //     Usage Page (Button)
    0x09, 0x01, //     Usage (Button 1)
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x75, 0x07, //     padding
    0x81, 0x03, 0xC0, //   End Collection
    // Configuration TLC (Feature report ID 3) — Device Mode
    0x05, 0x0D, 0x09, 0x0E, // Usage (Configuration)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x03, //   Report ID (3)
    0x09, 0x22, //   Usage (Finger)
    0xA1, 0x02, //   Collection (Logical)
    0x09, 0x52, //     Usage (Device Mode)
    0x15, 0x00, 0x25, 0x0A, //     Logical Max (10)
    0x75, 0x08, 0x95, 0x01, 0xB1, 0x02, //     Feature
    0xC0, //   End Collection
    0xC0, // End Collection
];
