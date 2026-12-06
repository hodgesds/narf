// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Win8 Precision Touchpad (PTP) HID Feature reports — mode select +
//! max-contact discovery for the multi-touch class driver.
//!
//! ## Sources (public only)
//!
//! - **HID Usage Tables 1.4 §16** — Digitizer page (0x0D). Defines
//!   the Configuration TLC + Device Mode usage (0x60), Contact Count
//!   Maximum (0x55), Latency Mode (0x60 in some specs), Surface Switch
//!   (0x57), Button Switch (0x58).
//!   <https://usb.org/document-library/hid-usage-tables-14>
//! - **Microsoft Precision Touchpad implementation guide** — public
//!   technical documentation. Defines the Required HID Top-Level
//!   Collections, Device Mode feature semantics, and the
//!   Configuration TLC layout PTPs must expose:
//!     - `mode = 0x00` MOUSE (boot-style 3-byte report)
//!     - `mode = 0x01` SINGLE_INPUT
//!     - `mode = 0x03` MULTI_TOUCH / MULTIPLE_INPUT — "Mouse + Touch"
//!       Microsoft Precision-Touchpad reporting mode (sends both
//!       standard mouse + MT reports on the wire).
//!       <https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-windows-precision-touchpad-collection>
//!
//! Linux reference (post-2026-05-20 GPL link policy permits citation):
//! `linux/drivers/hid/hid-multitouch.c` (v7.4-rc5, `fe6ff8d5`):
//!     - L82-83 `MT_INPUTMODE_TOUCHSCREEN=0x02 / _TOUCHPAD=0x03`
//!     - L520-565 `mt_get_feature()` — GET_REPORT for one Feature
//!       report, with the report-ID match check.
//!     - L566-608 `mt_feature_mapping()` — Contact Count Maximum,
//!       Button Type, and the `0xff0000c5` Win8 blob fetches.
//!     - L1818-1887 `mt_need_to_apply_feature()` — per-usage
//!       write rules for Device Mode / ContactMax / Latency /
//!       Surface Switch / Button Switch.
//!     - L1888-1945 `mt_set_modes()` — walks every Feature report
//!       and SETs the dirty ones.
//!     - L2205 `mt_probe`, L2211-2225 `mt_suspend`,
//!       L2227-2246 `mt_reset_resume` / `mt_resume`,
//!       L2257-2271 `mt_on_hid_hw_open` / `mt_on_hid_hw_close` —
//!       the five `mt_set_modes` call sites (probe, suspend,
//!       resume, open, close).
//!
//! ## What this module is
//!
//! A small helper layer on top of `narf_hid::ptp` (and the new
//! `hid_multitouch` driver) that exposes:
//!
//! 1. The two stable mode constants (`MODE_TOUCHPAD`,
//!    `MODE_TOUCHSCREEN`) the Win8 PTP spec asks the host to write.
//! 2. [`encode_mode_feature`] — builds the bytes a transport layer
//!    sends in `SET_FEATURE(Device Mode)`.
//! 3. [`decode_max_contact_count`] — reads back the value written
//!    by the device into a `GET_FEATURE(Contact Count Maximum)`
//!    response, with a sane fallback (5) for descriptors that omit
//!    the Maximum field.
//! 4. [`feature_mapping`] — the `mt_feature_mapping` half: issues
//!    `GET_FEATURE` for Contact Count Maximum, Button Type, and
//!    the Win8 blob, and returns the wire values for the bind
//!    layer to feed into `MtDevice::attach`.
//! 5. [`set_modes`] — the `mt_set_modes` half: walks every
//!    Feature report carrying one of the five driven usages and
//!    read-modify-writes it (Device Mode + Latency / Surface /
//!    Button Switch unconditionally, ContactMax only when the
//!    class cap differs), for the probe / suspend / resume
//!    transitions. Open/close have no hook point in NARF yet —
//!    the function is written so the evdev open/close path can
//!    call it once that hook exists.
//!
//! Transports implement [`MtFeatureIo`] (two async methods, no
//! transport knowledge in this module): `I2cHidDriver` does so
//! here; the USB-HID touchpad bind provides its own adapter over
//! the xHCI control transfers. No transport (USB control / i2c /
//! Bluetooth) lives in this module beyond that trait — callers
//! feed bytes in and read bytes out. This module is unit-testable
//! in isolation over a fake [`MtFeatureIo`].

extern crate alloc;
use alloc::boxed::Box;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_hid::descriptor::{Field, FieldKind, ReportDescriptor};
use narf_hid::ptp::{self, PtpProfile};
use narf_hid::report::{extract, pack, ReportError};
use narf_hid::usage::digitizer;

/// Microsoft PTP Device Mode values for the `Device Mode` Feature
/// item (HID Usage `0x0D / 0x60`). Mirrors `MT_INPUTMODE_*` in
/// `linux/drivers/hid/hid-multitouch.c:82-83`.
pub mod mode {
    /// Mouse-emulation legacy mode (boot-style 3-byte report).
    pub const MOUSE: u8 = 0x00;
    /// Single-Input — relative mode with one contact.
    pub const SINGLE_INPUT: u8 = 0x01;
    /// Touchscreen reporting mode — Linux `MT_INPUTMODE_TOUCHSCREEN`.
    pub const TOUCHSCREEN: u8 = 0x02;
    /// Touchpad / Multi-Touch reporting mode — Linux
    /// `MT_INPUTMODE_TOUCHPAD`. Microsoft "Mouse + Touch" mode that
    /// emits both standard mouse reports and MT reports on the wire.
    pub const TOUCHPAD: u8 = 0x03;
}

/// Default max-contact value when neither the descriptor nor a
/// `GET_FEATURE(Contact Count Maximum)` response provides one. The
/// Microsoft PTP spec mandates ≥3, but 5 is the universal Stage-1
/// landing zone — virtually every modern touchpad / touchscreen
/// supports 5 simultaneous contacts. Linux uses
/// `MT_DEFAULT_MAXCONTACT = 10` (`linux/drivers/hid/hid-multitouch.c:241`);
/// we choose the smaller value because over-allocating slot state
/// has higher cost in a no_std kernel than re-walking the table
/// when a device legitimately exposes >5.
pub const DEFAULT_MAX_CONTACTS: u8 = 5;

/// Microsoft PTP hard cap on `Contact Count Maximum` we'll honour
/// from the wire. Linux uses `MT_MAX_MAXCONTACT = 250`
/// (`linux/drivers/hid/hid-multitouch.c:242`); we cap lower because
/// per-slot tracking allocates fixed-size state — there's no
/// real-world device with more than ~10, but the bound keeps a
/// buggy firmware from wedging slot allocation.
pub const HARD_MAX_CONTACTS: u8 = 32;

/// Build the wire bytes for `SET_FEATURE(Device Mode)`.
///
/// Returns `None` when the parsed descriptor exposed no Device Mode
/// Feature field — caller treats that as "device is not a Win8 PTP;
/// fall back to whatever mode the firmware boots in".
///
/// Output layout matches [`narf_hid::ptp::build_mode_feature_report`]
/// — leading 1-byte report-id, then the Feature report body with the
/// Mode byte placed at the right bit offset and all other fields
/// zeroed. The caller strips the leading byte when its transport
/// puts the report-id in a separate field (e.g. USB control
/// `wValue`'s low byte).
pub fn encode_mode_feature(p: &PtpProfile, mode: u8) -> Option<Vec<u8>> {
    ptp::build_mode_feature_report(p, mode)
}

/// Default value used when a descriptor offers no `Contact Count
/// Maximum` Feature item AND the device hasn't been polled with
/// `GET_FEATURE`. Stays a const fn so callers can use it in `const`
/// contexts (e.g. boot panel default text).
pub const fn default_max_contacts() -> u8 {
    DEFAULT_MAX_CONTACTS
}

/// Locate the `Contact Count Maximum` (Digitizer page 0x0D, usage
/// 0x55) Feature item in a parsed descriptor. Used by the bind
/// layer to decide whether to issue `GET_FEATURE` to learn the
/// runtime max, vs trusting the descriptor's logical-max alone.
///
/// Mirrors Linux `mt_feature_mapping()` on `HID_DG_CONTACTMAX`
/// (`linux/drivers/hid/hid-multitouch.c:544-555`).
pub fn find_contact_count_max_feature(d: &ReportDescriptor) -> Option<&Field> {
    d.fields.iter().find(|f| {
        f.kind == FieldKind::Feature
            && f.usage_page == digitizer::PAGE
            && f.usages
                .iter()
                .any(|&(_, u)| u == digitizer::CONTACT_COUNT_MAX)
    })
}

/// Decode the `Contact Count Maximum` value from a raw
/// `GET_FEATURE` response. `body` is the report body *with the
/// report-id byte already stripped* — caller is responsible for
/// matching the report-id to the descriptor.
///
/// On any extraction error, or when the value is zero, returns
/// `field.logical_max` (capped at [`HARD_MAX_CONTACTS`]) as a
/// fallback — matches Linux's behaviour in `mt_feature_mapping()`
/// (`linux/drivers/hid/hid-multitouch.c:547-550`).
pub fn decode_max_contact_count(field: &Field, body: &[u8]) -> u8 {
    let from_wire = extract(field, body)
        .ok()
        .and_then(|v| v.first().copied())
        .unwrap_or(0);
    let raw = if from_wire > 0 {
        from_wire as u32
    } else {
        field.logical_max.max(0) as u32
    };
    // Clamp into [1, HARD_MAX_CONTACTS]. `0` is nonsensical (a
    // touchpad that supports zero contacts isn't a touchpad).
    let clamped = raw.clamp(1, HARD_MAX_CONTACTS as u32);
    clamped as u8
}

/// Compose a `SET_FEATURE(Contact Count Maximum)` request body. Used
/// by transports that want to write back a clamped max-contact value
/// to the device (Linux does this for some quirky firmwares, see
/// `mt_need_to_apply_feature()` on `HID_DG_CONTACTMAX`,
/// `linux/drivers/hid/hid-multitouch.c:1686-1695`).
///
/// Returns `None` when the descriptor has no `Contact Count Maximum`
/// Feature field. On success, returns the full report body (no
/// report-id prefix) ready to feed to the transport's `set_feature`
/// call.
pub fn encode_max_contact_count(d: &ReportDescriptor, max_contacts: u8) -> Option<Vec<u8>> {
    let f = find_contact_count_max_feature(d)?;
    let report_id = f.report_id;
    let body_bits = d.report_body_bits(report_id, FieldKind::Feature);
    let body_bytes = (body_bits as usize).div_ceil(8);
    let mut body = alloc::vec![0u8; body_bytes];
    let value = (max_contacts as i32).min(HARD_MAX_CONTACTS as i32);
    if pack(f, &mut body, &[value]).is_err() {
        return None;
    }
    Some(body)
}

/// Convert a `(profile, descriptor)` pair into the discovered max
/// contact count. Order of precedence (matches Linux
/// `mt_feature_mapping()` precedence):
///
/// 1. `class.max_contacts` if the caller's quirk table overrode it
///    (handled in the driver layer — passed in here).
/// 2. The Feature field's *logical maximum* — for descriptors that
///    declare a `Contact Count Maximum` field but where we haven't
///    issued `GET_FEATURE` yet.
/// 3. The per-contact slot list length (`profile.contacts_max`).
/// 4. [`DEFAULT_MAX_CONTACTS`].
pub fn resolve_max_contacts(p: &PtpProfile, d: &ReportDescriptor, class_max: Option<u8>) -> u8 {
    if let Some(m) = class_max.filter(|&m| m > 0) {
        return m.min(HARD_MAX_CONTACTS);
    }
    if let Some(f) = find_contact_count_max_feature(d) {
        let lm = f.logical_max;
        if lm > 0 {
            return (lm as u32).clamp(1, HARD_MAX_CONTACTS as u32) as u8;
        }
    }
    if p.contacts_max > 0 {
        return (p.contacts_max as u32).clamp(1, HARD_MAX_CONTACTS as u32) as u8;
    }
    DEFAULT_MAX_CONTACTS
}

/// Errors surfaceable from feature decode helpers. Kept distinct
/// from `narf_hid::report::ReportError` so the bind layer can log
/// "missing descriptor field" separately from "report body
/// truncated on the wire".
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FeatureError {
    /// No Device Mode Feature field in the parsed descriptor.
    NoDeviceMode,
    /// No Contact Count Maximum Feature field in the parsed
    /// descriptor.
    NoContactMax,
    /// Underlying report codec error.
    Codec(ReportError),
}

impl From<ReportError> for FeatureError {
    fn from(e: ReportError) -> Self {
        FeatureError::Codec(e)
    }
}

// ── Feature get/set (`mt_feature_mapping` / `mt_set_modes`) ───────
// Issue #2801. Linux `drivers/hid/hid-multitouch.c` (v7.4-rc5).

/// Win8 compliance blob Feature usage (Linux `hid-multitouch.c`
/// `mt_feature_mapping`, `case 0xff0000c5`): vendor page 0xFF00,
/// usage 0xC5. Retrieved once at probe to enable some devices;
/// the value itself is never interpreted.
pub const WIN8_BLOB_PAGE: u16 = 0xFF00;
/// Win8 blob usage id — see [`WIN8_BLOB_PAGE`].
pub const WIN8_BLOB_USAGE: u16 = 0x00C5;

/// Button-type values (`MT_BUTTONTYPE_*`, Linux
/// `hid-multitouch.c:87-88`).
pub mod button_type {
    /// Clickpad — the whole pad surface is the button.
    pub const CLICKPAD: i32 = 0;
    /// Pressurepad — force/pressure-gated click.
    pub const PRESSUREPAD: i32 = 1;
}

/// What `HID_DG_BUTTONTYPE` says about the pad's physical
/// buttons. Recorded on [`MtDevice`](crate::hid_multitouch::MtDevice)
/// at probe; the clickpad/pressurepad button semantics themselves
/// are issue #2804's scope.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ButtonType {
    /// No Button Type field, GET failed, or an unrecognised value.
    #[default]
    Unknown,
    /// `MT_BUTTONTYPE_CLICKPAD`.
    Clickpad,
    /// `MT_BUTTONTYPE_PRESSUREPAD`.
    Pressurepad,
}

/// Latency mode (`enum latency_mode`, Linux
/// `hid-multitouch.c:90-93`): normal while in use, high across
/// suspend for power savings.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LatencyMode {
    /// `HID_LATENCY_NORMAL` (0).
    Normal = 0,
    /// `HID_LATENCY_HIGH` (1).
    High = 1,
}

/// Report mode (`enum report_mode`, Linux
/// `hid-multitouch.c:95-99`): which halves of the pad's reports
/// the host wants — buttons, contacts, both, or neither.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReportMode(pub u8);

impl ReportMode {
    /// `TOUCHPAD_REPORT_NONE` (0).
    pub const NONE: Self = Self(0);
    /// `TOUCHPAD_REPORT_BUTTONS` (BIT(0)).
    pub const BUTTONS: Self = Self(1);
    /// `TOUCHPAD_REPORT_CONTACTS` (BIT(1)).
    pub const CONTACTS: Self = Self(2);
    /// `TOUCHPAD_REPORT_ALL` (BUTTONS | CONTACTS).
    pub const ALL: Self = Self(3);

    /// Whether the BUTTONS half is requested.
    pub const fn has_buttons(self) -> bool {
        self.0 & 1 != 0
    }

    /// Whether the CONTACTS half is requested.
    pub const fn has_contacts(self) -> bool {
        self.0 & 2 != 0
    }
}

/// Wire values [`feature_mapping`] read off the device at probe.
/// Feeds `MtDevice::attach` (max contacts, button type) and the
/// boot log; `None` / `Unknown` / `false` mean "field absent or
/// GET failed — fall back to the descriptor".
#[derive(Copy, Clone, Debug, Default)]
pub struct MtFeatureValues {
    /// Contact Count Maximum from `GET_FEATURE`, with the
    /// descriptor logical-max fallback already applied by
    /// [`decode_max_contact_count`]. `None` when the descriptor
    /// exposes no Contact Count Maximum Feature field.
    pub wire_max_contacts: Option<u8>,
    /// Button Type from `GET_FEATURE` (`HID_DG_BUTTONTYPE`).
    pub button_type: ButtonType,
    /// Whether the Win8 blob Feature report was fetched once.
    pub win8_blob_fetched: bool,
}

/// Arguments to [`set_modes`]: the desired end state for one
/// transition. Mirrors the `(latency, report_mode)` pair Linux
/// passes to `mt_set_modes`, plus the device-wide input-mode
/// byte and class data the per-usage rules need.
#[derive(Copy, Clone, Debug)]
pub struct MtModeArgs {
    /// Device Mode byte to write: `mode::TOUCHSCREEN` (0x02) for
    /// touchscreens, `mode::TOUCHPAD` (0x03) for touchpads.
    /// Linux keeps one device-wide value (`td->inputmode_value`,
    /// default touchscreen, set to touchpad when a Touch Pad
    /// application is allocated — `mt_allocate_application`,
    /// `hid-multitouch.c:670-672`).
    pub input_mode: u8,
    /// Per-class Contact Count Maximum override
    /// (`mt_class::maxcontacts`); `None` = no class cap, so the
    /// wire value stands.
    pub class_max: Option<u8>,
    /// `MT_QUIRK_FORCE_GET_FEATURE`: Linux GETs the Device Mode
    /// report before writing it. NARF's read-modify-write GETs
    /// every report it touches anyway, so this flag is carried
    /// for parity and currently changes nothing.
    pub force_get_feature: bool,
    /// Latency to write into `HID_DG_LATENCYMODE`.
    pub latency: LatencyMode,
    /// Report mode to write into Surface / Button Switch.
    pub report_mode: ReportMode,
}

/// A failed feature transfer. Deliberately opaque — the bind
/// layer logs the context (probe / suspend / resume) and falls
/// back, exactly as Linux's `mt_get_feature` warns and continues.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MtFeatureError {
    /// The transport refused or failed the GET/SET.
    Io,
}

/// The two Feature-report transfers [`feature_mapping`] and
/// [`set_modes`] need. Implemented for `I2cHidDriver` below;
/// the USB-HID touchpad bind provides its own adapter over the
/// xHCI control transfers. `buf` for `get_feature` is filled
/// with the report as the device sent it (report ID first for
/// numbered reports); `body` for `set_feature` excludes the
/// report-ID byte.
#[async_trait]
pub trait MtFeatureIo: Send + Sync {
    /// `GET_REPORT` (Feature) for `report_id` into `buf`.
    /// Returns the bytes filled.
    async fn get_feature(&self, report_id: u8, buf: &mut [u8]) -> Result<usize, MtFeatureError>;
    /// `SET_REPORT` (Feature) for `report_id` with `body`.
    async fn set_feature(&self, report_id: u8, body: &[u8]) -> Result<(), MtFeatureError>;
}

#[async_trait]
impl MtFeatureIo for crate::i2c_hid::I2cHidDriver {
    async fn get_feature(&self, report_id: u8, buf: &mut [u8]) -> Result<usize, MtFeatureError> {
        let got = self
            .get_feature_report(report_id)
            .await
            .map_err(|_| MtFeatureError::Io)?;
        if got.is_empty() {
            return Err(MtFeatureError::Io);
        }
        let n = got.len().min(buf.len());
        buf[..n].copy_from_slice(&got[..n]);
        Ok(n)
    }

    async fn set_feature(&self, report_id: u8, body: &[u8]) -> Result<(), MtFeatureError> {
        self.set_feature_report(report_id, body)
            .await
            .map_err(|_| MtFeatureError::Io)
    }
}

/// First Feature field carrying (`page`, `usage`) — explicitly
/// listed usages first, then a Usage Minimum/Maximum range that
/// covers it — plus the usage's element index inside the field.
/// Mirrors the field lookup Linux's `mt_feature_mapping` /
/// `mt_need_to_apply_feature` do over `hid_field` + `hid_usage`.
/// Returns the first match only: for Device Mode that is the
/// Elan quirk (Linux `mt_need_to_apply_feature` skips the second
/// Device Mode field — `hid-multitouch.c:1834-1838`).
pub fn find_feature_field(d: &ReportDescriptor, page: u16, usage: u16) -> Option<(Field, usize)> {
    d.fields.iter().find_map(|f| {
        if f.kind != FieldKind::Feature {
            return None;
        }
        usage_index_in_field(f, page, usage).map(|i| (f.clone(), i))
    })
}

/// Every Feature field in `report_id` carrying (`page`, `usage`),
/// in descriptor order, with each usage's element index inside
/// the field. [`set_modes`] walks these per report — Linux
/// `mt_set_modes` iterates every field of every Feature report
/// (`hid-multitouch.c:3524-3589`), so a usage carried by two
/// reports (ContactMax in the rich fixture's reports 1 and 3)
/// gets its rule applied in both, not just the first: the old
/// first-match lookup plus the `report_id` guard silently skipped
/// the second report's field, leaving its ContactMax at the wire
/// value instead of the class cap.
pub fn find_feature_fields_in_report(
    d: &ReportDescriptor,
    page: u16,
    usage: u16,
    report_id: u8,
) -> Vec<(Field, usize)> {
    d.fields
        .iter()
        .filter(|f| f.kind == FieldKind::Feature && f.report_id == report_id)
        .filter_map(|f| usage_index_in_field(f, page, usage).map(|i| (f.clone(), i)))
        .collect()
}

/// Element index of (`page`, `usage`) inside `field`, or `None`
/// when the field does not carry that usage.
pub fn usage_index_in_field(field: &Field, page: u16, usage: u16) -> Option<usize> {
    if let Some(i) = field.usages.iter().position(|&u| u == (page, usage)) {
        return if (i as u32) < field.report_count {
            Some(i)
        } else {
            None
        };
    }
    let (min_page, min) = field.usage_min?;
    let (max_page, max) = field.usage_max?;
    if min_page != page || max_page != page || !(min..=max).contains(&usage) {
        return None;
    }
    let i = (usage - min) as usize;
    if (i as u32) < field.report_count {
        Some(i)
    } else {
        None
    }
}

/// A one-element view of `field` at element `index`, so
/// `extract`/`pack` read/write exactly that usage's bits.
/// `usage` is the (`page`, `id`) pair at that index.
fn scalar_field(field: &Field, index: usize, usage: (u16, u16)) -> Option<Field> {
    let mut scalar = field.clone();
    scalar.bit_offset = field
        .bit_offset
        .checked_add(u32::try_from(index).ok()?.checked_mul(field.report_size)?)?;
    scalar.report_count = 1;
    scalar.usage_page = usage.0;
    scalar.usages = alloc::vec![usage];
    scalar.usage_min = None;
    scalar.usage_max = None;
    Some(scalar)
}

/// Feature-report body length in bytes for `report_id`
/// (ID byte excluded).
fn report_body_len(d: &ReportDescriptor, report_id: u8) -> usize {
    (d.report_body_bits(report_id, FieldKind::Feature) as usize).div_ceil(8)
}

/// GET one Feature report and strip the report-ID byte. A
/// mismatched ID on a numbered report is an error, matching
/// Linux's `mt_get_feature` (which errors unless the device
/// carries `MT_QUIRK_IGNORE_FEATURE_ID_MISMATCH` — no NARF
/// class does). A short body is zero-padded: the caller still
/// gets a full-length body to decode/pack against.
async fn get_feature_body<I: MtFeatureIo + ?Sized>(
    io: &I,
    report_id: u8,
    body_len: usize,
) -> Result<Vec<u8>, MtFeatureError> {
    let mut buf = alloc::vec![0u8; 1 + body_len];
    let n = io.get_feature(report_id, &mut buf).await?;
    if n == 0 {
        return Err(MtFeatureError::Io);
    }
    if report_id != 0 && buf[0] != report_id {
        return Err(MtFeatureError::Io);
    }
    let have = n.saturating_sub(1).min(body_len);
    let mut body = alloc::vec![0u8; body_len];
    body[..have].copy_from_slice(&buf[1..1 + have]);
    Ok(body)
}

/// Issue `GET_FEATURE` for Contact Count Maximum, Button Type,
/// and the Win8 blob — Linux `mt_feature_mapping`
/// (`hid-multitouch.c:566-608`). Every fetch is best-effort: a
/// failed GET falls back to the descriptor (logical-max for
/// ContactMax via [`decode_max_contact_count`], `Unknown` for
/// Button Type, unfetched for the blob), exactly as Linux warns
/// in `mt_get_feature` and carries on with the parsed values.
pub async fn feature_mapping<I: MtFeatureIo + ?Sized>(
    d: &ReportDescriptor,
    io: &I,
) -> MtFeatureValues {
    let mut values = MtFeatureValues::default();
    if let Some((field, _)) = find_feature_field(d, digitizer::PAGE, digitizer::CONTACT_COUNT_MAX) {
        let body_len = report_body_len(d, field.report_id);
        // On GET failure the empty body makes `decode_*` fall
        // back to the field's logical maximum.
        let body = get_feature_body(io, field.report_id, body_len)
            .await
            .unwrap_or_default();
        values.wire_max_contacts = Some(decode_max_contact_count(&field, &body));
    }
    if let Some((field, index)) = find_feature_field(d, digitizer::PAGE, digitizer::BUTTON_TYPE) {
        let body_len = report_body_len(d, field.report_id);
        if let Ok(body) = get_feature_body(io, field.report_id, body_len).await {
            if let Some(scalar) =
                scalar_field(&field, index, (digitizer::PAGE, digitizer::BUTTON_TYPE))
            {
                if let Ok(v) = extract(&scalar, &body) {
                    values.button_type = match v.first().copied().unwrap_or(-1) {
                        button_type::CLICKPAD => ButtonType::Clickpad,
                        button_type::PRESSUREPAD => ButtonType::Pressurepad,
                        _ => ButtonType::Unknown,
                    };
                }
            }
        }
    }
    if let Some((field, index)) = find_feature_field(d, WIN8_BLOB_PAGE, WIN8_BLOB_USAGE) {
        // Linux fetches the blob only for usage_index 0
        // (`hid-multitouch.c:601-604`).
        if index == 0 {
            let body_len = report_body_len(d, field.report_id);
            values.win8_blob_fetched = get_feature_body(io, field.report_id, body_len)
                .await
                .is_ok();
        }
    }
    values
}

/// Resolve max contacts with the wire value in the precedence
/// chain. Order matches Linux `mt_feature_mapping`
/// (`hid-multitouch.c:572-582`): class override, then the
/// `GET_FEATURE` value (falling back to the descriptor logical
/// maximum inside [`decode_max_contact_count`]), then the
/// per-contact list length, then [`DEFAULT_MAX_CONTACTS`] —
/// via [`resolve_max_contacts`].
pub fn resolve_max_contacts_wire(
    p: &PtpProfile,
    d: &ReportDescriptor,
    class_max: Option<u8>,
    wire: Option<u8>,
) -> u8 {
    if let Some(m) = class_max.filter(|&m| m > 0) {
        return m.min(HARD_MAX_CONTACTS);
    }
    if let Some(w) = wire.filter(|&w| w > 0) {
        return w.min(HARD_MAX_CONTACTS);
    }
    resolve_max_contacts(p, d, None)
}

/// The five Feature usages [`set_modes`] drives, in Linux's
/// `mt_need_to_apply_feature` order.
const MODE_USAGES: [(u16, u16); 5] = [
    (digitizer::PAGE, digitizer::DEVICE_MODE),
    (digitizer::PAGE, digitizer::CONTACT_COUNT_MAX),
    (digitizer::PAGE, digitizer::LATENCY_MODE),
    (digitizer::PAGE, digitizer::SURFACE_SWITCH),
    (digitizer::PAGE, digitizer::BUTTON_SWITCH),
];

/// Walk every Feature report carrying one of the five driven
/// usages and read-modify-write it — Linux `mt_set_modes`
/// (`hid-multitouch.c:1888-1945`) with the per-usage rules of
/// `mt_need_to_apply_feature` (`:1818-1887`). Linux walks every
/// report × every field × every usage, so a usage carried by
/// two reports gets its rule in both; only Device Mode is
/// first-field-only (the Elan quirk below).
///
/// - Device Mode: write `args.input_mode` (first field only;
///   skipped when the value is outside the field's logical
///   range, as `narf_hid::ptp::build_mode_feature_report`
///   already guards).
/// - ContactMax: only when a class cap exists — write
///   `min(logical_max, class_max)`, and only when the current
///   value differs.
/// - Latency Mode / Surface Switch / Button Switch: always
///   written when the field exists (Linux returns "apply" for
///   these unconditionally).
///
/// Current field values come from a fresh `GET_FEATURE` per
/// report — the NARF equivalent of the hid core's cached field
/// values. A failed GET falls back to a zeroed body (the body
/// the old mode-only write always produced), so a device that
/// will not answer GET still gets its mode byte.
///
/// Returns the report IDs actually written, in ascending order.
/// A failed SET aborts with the error; reports already written
/// stand (Linux ignores `hid_hw_request` errors the same way —
/// best-effort per report).
pub async fn set_modes<I: MtFeatureIo + ?Sized>(
    d: &ReportDescriptor,
    io: &I,
    args: &MtModeArgs,
) -> Result<Vec<u8>, MtFeatureError> {
    // Every report carrying any of the five usages — a usage
    // carried by two reports must visit both (the old
    // first-match collection could miss a report whose only
    // driven usage also appears in an earlier report).
    let mut report_ids: Vec<u8> = Vec::new();
    for f in &d.fields {
        if f.kind != FieldKind::Feature {
            continue;
        }
        if MODE_USAGES
            .iter()
            .any(|&(page, usage)| usage_index_in_field(f, page, usage).is_some())
            && !report_ids.contains(&f.report_id)
        {
            report_ids.push(f.report_id);
        }
    }
    report_ids.sort_unstable();
    // `force_get_feature` is subsumed by the read-modify-write
    // GET below (see `MtModeArgs`); keep the field for parity
    // with the class quirk table.
    let _ = args.force_get_feature;

    // Elan quirk (Linux `mt_need_to_apply_feature`): some panels
    // wrongly declare a second Device Mode field and silently
    // ignore a SET to it — only the first Device Mode field in
    // the whole walk is written.
    let mut inputmode_found = false;
    let mut written = Vec::new();
    for report_id in report_ids {
        let body_len = report_body_len(d, report_id);
        let mut body = get_feature_body(io, report_id, body_len)
            .await
            .unwrap_or_else(|_| alloc::vec![0u8; body_len]);
        let mut dirty = false;
        for &(page, usage) in &MODE_USAGES {
            for (field, index) in find_feature_fields_in_report(d, page, usage, report_id) {
                let Some(scalar) = scalar_field(&field, index, (page, usage)) else {
                    continue;
                };
                match usage {
                    digitizer::DEVICE_MODE => {
                        if inputmode_found {
                            continue;
                        }
                        if i32::from(args.input_mode) < field.logical_min
                            || i32::from(args.input_mode) > field.logical_max
                        {
                            continue;
                        }
                        if pack(&scalar, &mut body, &[i32::from(args.input_mode)]).is_ok() {
                            dirty = true;
                            inputmode_found = true;
                        }
                    }
                    digitizer::CONTACT_COUNT_MAX => {
                        let Some(class_max) = args.class_max.filter(|&m| m > 0) else {
                            continue;
                        };
                        let want = field.logical_max.min(i32::from(class_max));
                        let current = extract(&scalar, &body)
                            .ok()
                            .and_then(|v| v.first().copied());
                        if current != Some(want) && pack(&scalar, &mut body, &[want]).is_ok() {
                            dirty = true;
                        }
                    }
                    digitizer::LATENCY_MODE => {
                        if pack(&scalar, &mut body, &[args.latency as i32]).is_ok() {
                            dirty = true;
                        }
                    }
                    digitizer::SURFACE_SWITCH => {
                        if pack(
                            &scalar,
                            &mut body,
                            &[i32::from(args.report_mode.has_contacts())],
                        )
                        .is_ok()
                        {
                            dirty = true;
                        }
                    }
                    digitizer::BUTTON_SWITCH => {
                        if pack(
                            &scalar,
                            &mut body,
                            &[i32::from(args.report_mode.has_buttons())],
                        )
                        .is_ok()
                        {
                            dirty = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if dirty {
            io.set_feature(report_id, &body).await?;
            written.push(report_id);
        }
    }
    Ok(written)
}
