// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID Multi-Touch class driver — clean-room.
//!
//! This is the transport-neutral multi-touch class driver. The
//! existing single-touch driver in `drivers/usb/src/hid/touchpad.rs`
//! handles the relative-emit fallback for legacy PTPs; this module
//! claims modern multi-touch devices (Win8 PTP + standard Digitizer
//! touchscreens) and emits Linux Slot-Protocol-B-shaped
//! [`narf_input::TouchEvent`]s suitable for downstream gesture
//! engines.
//!
//! Per the project standing-rules: hard cutover. The single-touch
//! path stays for booted devices that don't expose a PTP feature
//! map; this driver wins for everything that does.
//!
//! ## Sources (public)
//!
//! - **HID 1.11 §6.2.2 / §7.2** — report descriptor + class request
//!   encoding.
//!   <https://www.usb.org/document-library/device-class-definition-hid-111>
//! - **HID Usage Tables 1.4 §4 (Generic Desktop) / §16 (Digitizer)** —
//!   `Touchpad (0x0D/0x05)`, `Touchscreen (0x0D/0x04)`, `Finger
//!   (0x0D/0x22)`, `Tip Switch (0x0D/0x42)`, `Contact ID (0x0D/0x51)`,
//!   `Contact Count (0x0D/0x54)`, `Contact Count Maximum
//!   (0x0D/0x55)`, `Scan Time (0x0D/0x56)`, `Width (0x0D/0x48)`,
//!   `Height (0x0D/0x49)`, `Device Mode (0x0D/0x60)`.
//!   <https://usb.org/document-library/hid-usage-tables-14>
//! - **Microsoft Precision Touchpad implementation guide** — mode
//!   byte semantics + Configuration TLC layout.
//!   <https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-windows-precision-touchpad-collection>
//! - **Linux Documentation/input/multi-touch-protocol.rst** — defines
//!   the Slot-Protocol-B emission shape this driver targets
//!   (`ABS_MT_SLOT`, `ABS_MT_TRACKING_ID`, `ABS_MT_POSITION_X/Y`,
//!   `SYN_REPORT` per frame).
//!
//! Linux ref citations (per project rule allowing GPL refs after
//! 2026-05-20):
//! - `linux/drivers/hid/hid-multitouch.c` overall structure
//! - L55-79 `MT_QUIRK_*` per-device quirk bits
//! - L198-241 `MT_CLS_*` class identifiers
//! - L267-458 `mt_classes[]` quirk-bundle table
//! - L621-654 `mt_allocate_application` — assigns
//!   `INPUT_MT_DIRECT` for Touchscreen vs `INPUT_MT_POINTER` for
//!   Touchpad, sets `MT_INPUTMODE_TOUCHPAD` byte for PTP devices.
//! - L1713-1748 `mt_set_modes` — drives the Feature SET for Device
//!   Mode + Latency / Surface / Button Switch.
//! - L2111+ `mt_devices[]` device-id table.
//!
//! ## What this driver does
//!
//! 1. **Match**: claim devices whose parsed Report Descriptor has
//!    either a `GenericDesktop.Touchpad` (digitizer page, usage
//!    0x05) OR `Digitizers.TouchScreen` (usage 0x04) Application
//!    Collection AND a `Contact ID` (0x51) field AND a `Tip Switch`
//!    (0x42) field. The PTP probe in `narf_hid::ptp` covers the
//!    touchpad shape; touchscreens go through
//!    `narf_hid::touchscreen`.
//!
//! 2. **PTP Feature set**: for the touchpad shape, write Device
//!    Mode = `TOUCHPAD` (0x03) via Feature Report so the firmware
//!    sends multi-touch reports on the wire.
//!
//! 3. **Max-contact discovery**: read `Contact Count Maximum`
//!    (0x55) from the Feature report; clamp to the class quirk's
//!    `max_contacts` override; fall back to the descriptor's
//!    logical-max, then the per-contact slot list length, then 5.
//!
//! 4. **Per-frame slot tracking**: assign each `contact_id` a
//!    stable slot 0..N for the lifetime of one finger (Down →
//!    Up); free the slot when Tip Switch drops.
//!
//! 4b. **Multi-packet frame assembly**: reports sharing one Scan
//!    Time accumulate in [`FrameAccumulator`] until the frame's
//!    declared Contact Count is reached, then emit once (Linux
//!    `mt_touch_report` num_received / num_expected). A 0-count
//!    packet completes the frame; a fresh 0-count frame syncs
//!    empty and releases via `NOT_SEEN_MEANS_UP`. Buttons are
//!    handled from the first packet only.
//!
//! 5. **Emit Slot-Protocol-B**: per dirty slot, push one
//!    [`narf_input::TouchEvent`] with `state =
//!    Down | Move | Up`, the slot id, the tracking id (`None` =
//!    released), and the normalised `(x, y)`. The `narf-input`
//!    ring is the closest analogue of Linux's evdev — the
//!    consumer (libinput-style gesture engine) reconstructs the
//!    frame from the per-slot events.
//!
//! 6. **Buttons**: emit `ButtonEvent(BTN_LEFT)` /
//!    `ButtonEvent(BTN_RIGHT)` on press / release transitions.
//!
//! Transport (USB / i2c-HID) is out of scope here — those layers
//! feed bytes in via [`pump_decoded_ptp`] / [`pump_decoded_touch`],
//! and the bind layer they own calls [`MtDevice::attach`] once per
//! device: the i2c-HID bind (`drivers/input/src/i2c_hid_bind.rs`)
//! and the USB-HID touchpad bind (`drivers/usb/src/hid/touchpad.rs`)
//! both attach at probe (issue #2799) and route decoded reports
//! through [`MtDevice::pump_ptp`] / [`MtDevice::pump_screen`].
//!
//! The class driver emits only to the global input ring
//! (slot-protocol-B [`TouchEvent`]s, button edges, and the
//! touchscreen contact-0 absolute shadow). It has no evdev-node
//! output and no relative-motion output, so the transports keep
//! their own pumps for those sinks: the evdev ABS_MT frames
//! (`i2c_hid_touch::pump_ptp_report_to_evdev` and the touchscreen
//! evdev frame) and the PTP first-contact relative-pointer feed
//! that drives the cursor. (RMI absolute sensors carry no such
//! feed — Linux emits none for them, issue #2771 — so the RMI
//! pumps emit only absolute contacts plus the evdev button state.) The touchscreen pump's global-ring half is
//! the one parallel path this driver retires — its `TouchEvent`
//! stream now comes from [`MtDevice::pump_screen`].

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_hid::descriptor::ReportDescriptor;
use narf_hid::ptp::{self, DecodedReport as PtpDecoded, PtpProfile};
use narf_hid::touchscreen::{self, DecodedTouchReport, TouchscreenProfile};
use narf_hid::usage::digitizer;
use narf_input::{
    abs, push_global, AbsoluteEvent, InputEvent, PointerButtons, PointerEvent, TouchEvent,
    TouchState,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::hid_mt_features as mt_features;

/// Maximum simultaneously tracked contacts. Sized to
/// [`mt_features::HARD_MAX_CONTACTS`] (32) so every admitted
/// max-contact value has a slot: Linux sizes its `active_slots`
/// bitmap to `maxcontacts`, and a device admitted with
/// `max_contacts` 17–32 previously had no slots for contacts
/// 17–32 (`map_contact` dropped them). Real-world touchpads ship
/// 5; high-end stylus-aware panels do 10; the 32 cap is defense
/// vs buggy firmware advertising silly Contact Count Maximums.
pub const MAX_SLOTS: usize = 32;

// ── Class + quirk tables ──────────────────────────────────────────

crate::__mt_quirk_bitflags! {
    /// Per-device quirk bits. Bit values match
    /// `linux/drivers/hid/hid-multitouch.c:55-79` so cross-referencing
    /// a Linux device id table entry's MT_QUIRK_* set against this
    /// driver's behaviour is a 1:1 lookup.
    pub struct MtQuirks: u32 {
        const NOT_SEEN_MEANS_UP        = 1 << 0;
        const SLOT_IS_CONTACTID        = 1 << 1;
        const CYPRESS                  = 1 << 2;
        const SLOT_IS_CONTACTNUMBER    = 1 << 3;
        const ALWAYS_VALID             = 1 << 4;
        const VALID_IS_INRANGE         = 1 << 5;
        const VALID_IS_CONFIDENCE      = 1 << 6;
        const CONFIDENCE               = 1 << 7;
        const SLOT_IS_CONTACTID_MINUS_ONE = 1 << 8;
        const NO_AREA                  = 1 << 9;
        const IGNORE_DUPLICATES        = 1 << 10;
        const HOVERING                 = 1 << 11;
        const CONTACT_CNT_ACCURATE     = 1 << 12;
        const FORCE_GET_FEATURE        = 1 << 13;
        const FIX_CONST_CONTACT_ID     = 1 << 14;
        const TOUCH_SIZE_SCALING       = 1 << 15;
        const STICKY_FINGERS           = 1 << 16;
        const ASUS_CUSTOM_UP           = 1 << 17;
        const WIN8_PTP_BUTTONS         = 1 << 18;
        const SEPARATE_APP_REPORT      = 1 << 19;
        const FORCE_MULTI_INPUT        = 1 << 20;
        const DISABLE_WAKEUP           = 1 << 21;
        const ORIENTATION_INVERT       = 1 << 22;
        const APPLE_TOUCHBAR           = 1 << 23;
        const YOGABOOK9I               = 1 << 24;
        const KEEP_LATENCY_ON_CLOSE    = 1 << 25;
        const IGNORE_FEATURE_ID_MISMATCH = 1 << 26;
    }
}

/// Class identifier. Values match `MT_CLS_*` in
/// `linux/drivers/hid/hid-multitouch.c:198-239` for cross-reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum MtClass {
    Default = 0x0001,
    Serial = 0x0002,
    Confidence = 0x0003,
    ConfidenceContactId = 0x0004,
    ConfidenceMinusOne = 0x0005,
    DualInrangeContactId = 0x0006,
    DualInrangeContactNumber = 0x0007,
    InrangeContactNumber = 0x0009,
    Nsmu = 0x000a,
    Win8 = 0x0012,
    ExportAllInputs = 0x0013,
    Win8ForceMultiInput = 0x0015,
    Win8DisableWakeup = 0x0016,
    Win8NoStickyFingers = 0x0017,
    /// Win8 PTP, force multi-input, not-seen-means-up — Goodix
    /// GT7868Q (Linux `MT_CLS_WIN_8_FORCE_MULTI_INPUT_NSMU`).
    Win8ForceMultiInputNsmu = 0x0018,
    Win8KeepLatencyOnClose = 0x0019,
    ThreeM = 0x0101,
    Egalax = 0x0103,
    EgalaxSerial = 0x0104,
    Topseed = 0x0105,
    Panasonic = 0x0106,
    Flatfrog = 0x0107,
    GeneralTouchTwoFingers = 0x0108,
    GeneralTouchPwtTenFingers = 0x0109,
    Lg = 0x010a,
    Asus = 0x010b,
    Vtl = 0x0110,
    Google = 0x0111,
    RazerBladeStealth = 0x0112,
    SmartTech = 0x0113,
    Apple = 0x0114,
    Yogabook9I = 0x0115,
    EgalaxP80H84 = 0x0116,
    AsusRogZ13Folio = 0x0117,
    Sis = 0x0457,
}

/// Per-class quirk bundle. A full port of `mt_classes[]` from
/// `linux/drivers/hid/hid-multitouch.c:267-458` (v7.4-rc5
/// `fe6ff8d5`): every Linux class has an entry here with its exact
/// quirk set, `maxcontacts`, `sn_*` fuzz and `export_all_inputs`.
/// Adding a class Linux adds later is mechanical — copy the Linux
/// `MT_QUIRK_*` set into [`MtQuirks`] flags and the `sn_*` /
/// `maxcontacts` numbers into the fields below.
#[derive(Copy, Clone, Debug)]
pub struct MtClassEntry {
    pub class: MtClass,
    pub quirks: MtQuirks,
    /// Per-class hard cap on simultaneous contacts; `0` = use the
    /// descriptor's `Contact Count Maximum`. Mirrors
    /// `mt_class::maxcontacts` (`hid-multitouch.c:160`).
    pub max_contacts: u8,
    /// `true` for touchpads (Touch Pad collection); `false` for
    /// touchscreens. Mirrors `mt_class::is_indirect`
    /// (`hid-multitouch.c:161`).
    ///
    /// NARF-local note: Linux sets this only for Topseed; every
    /// NARF entry carries `true`, the convention the existing
    /// entries and their tests already pin. No runtime code reads
    /// the field — it is table metadata only — so the Linux-literal
    /// value is not load-bearing here.
    pub is_indirect: bool,
    /// Fuzz the class applies to move / width / height / pressure
    /// (`mt_class::sn_move` / `sn_width` / `sn_height` /
    /// `sn_pressure`, `hid-multitouch.c:158-159`). Linux feeds
    /// these into the MT axes' `input_set_abs_params` fuzz; NARF
    /// carries them in the bundle but no evdev-cap path consumes
    /// fuzz yet (reporting issue #2808), so they are table data
    /// for now, asserted by the class-table tests.
    pub sn_move: i32,
    pub sn_width: i32,
    pub sn_height: i32,
    pub sn_pressure: i32,
    /// Emit the device's mouse + keyboard inputs alongside MT
    /// (`mt_class::export_all_inputs`, `hid-multitouch.c:162`).
    /// NARF needs no separate flag for the behaviour — the
    /// i2c-HID pump already registers keyboard + PTP + touchscreen
    /// evdev nodes additively for one device — but the bundle
    /// carries the Linux value for completeness.
    pub export_all_inputs: bool,
}

/// Table of recognised classes. Indexed by [`MtClass`] enum order;
/// look up via [`lookup_class`].
const MT_CLASSES: &[MtClassEntry] = &[
    // MT_CLS_DEFAULT — Elan, Synaptics, most generic PTPs.
    // Linux: hid-multitouch.c:268-270.
    MtClassEntry {
        class: MtClass::Default,
        quirks: MtQuirks(MtQuirks::ALWAYS_VALID.bits() | MtQuirks::CONTACT_CNT_ACCURATE.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_NSMU — "not seen means up".
    // Linux: hid-multitouch.c:271-272.
    MtClassEntry {
        class: MtClass::Nsmu,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_SERIAL — single contact per report, time-multiplexed.
    // Linux: hid-multitouch.c:273-274.
    MtClassEntry {
        class: MtClass::Serial,
        quirks: MtQuirks(MtQuirks::ALWAYS_VALID.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_CONFIDENCE.
    // Linux: hid-multitouch.c:275-276.
    MtClassEntry {
        class: MtClass::Confidence,
        quirks: MtQuirks(MtQuirks::VALID_IS_CONFIDENCE.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_CONFIDENCE_CONTACT_ID.
    // Linux: hid-multitouch.c:277-279.
    MtClassEntry {
        class: MtClass::ConfidenceContactId,
        quirks: MtQuirks(MtQuirks::VALID_IS_CONFIDENCE.bits() | MtQuirks::SLOT_IS_CONTACTID.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_CONFIDENCE_MINUS_ONE.
    // Linux: hid-multitouch.c:280-282.
    MtClassEntry {
        class: MtClass::ConfidenceMinusOne,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_CONFIDENCE.bits() | MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_DUAL_INRANGE_CONTACTID.
    // Linux: hid-multitouch.c:283-286.
    MtClassEntry {
        class: MtClass::DualInrangeContactId,
        quirks: MtQuirks(MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTID.bits()),
        max_contacts: 2,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_DUAL_INRANGE_CONTACTNUMBER.
    // Linux: hid-multitouch.c:287-290.
    MtClassEntry {
        class: MtClass::DualInrangeContactNumber,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTNUMBER.bits(),
        ),
        max_contacts: 2,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_INRANGE_CONTACTNUMBER.
    // Linux: hid-multitouch.c:291-293.
    MtClassEntry {
        class: MtClass::InrangeContactNumber,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTNUMBER.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_WIN_8 — generic Microsoft Precision Touchpad.
    // Linux: hid-multitouch.c:294-301.
    MtClassEntry {
        class: MtClass::Win8,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_EXPORT_ALL_INPUTS — emit mouse + keyboard from the
    // same combo device alongside MT (we treat this identically
    // to Default for now; the secondary input path lives in the
    // existing single-touch driver).
    // Linux: hid-multitouch.c:302-305.
    MtClassEntry {
        class: MtClass::ExportAllInputs,
        quirks: MtQuirks(MtQuirks::ALWAYS_VALID.bits() | MtQuirks::CONTACT_CNT_ACCURATE.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_WIN_8_FORCE_MULTI_INPUT.
    // Linux: hid-multitouch.c:306-313.
    MtClassEntry {
        class: MtClass::Win8ForceMultiInput,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits()
                | MtQuirks::FORCE_MULTI_INPUT.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_WIN_8_DISABLE_WAKEUP.
    // Linux: hid-multitouch.c:314-321.
    MtClassEntry {
        class: MtClass::Win8DisableWakeup,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits()
                | MtQuirks::DISABLE_WAKEUP.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_WIN_8_NO_STICKY_FINGERS.
    // Linux: hid-multitouch.c:322-329.
    MtClassEntry {
        class: MtClass::Win8NoStickyFingers,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_WIN_8_FORCE_MULTI_INPUT_NSMU — Goodix GT7868Q
    // (27c6:01e8/01e9). Linux: hid-multitouch.c:330-341. Note the
    // bundle has NO ALWAYS_VALID, unlike Win8 (0x0012) and
    // Win8ForceMultiInput (0x0015): a contact the device stops
    // reporting is a release (NOT_SEEN_MEANS_UP), so validity
    // comes from presence, not from a per-contact valid bit.
    // Linux also sets `export_all_inputs = true` on this class;
    // NARF needs no separate flag for that — the i2c-HID pump
    // already registers keyboard + PTP + touchscreen evdev nodes
    // additively for one device, which is the same behaviour.
    MtClassEntry {
        class: MtClass::Win8ForceMultiInputNsmu,
        quirks: MtQuirks(
            MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits()
                | MtQuirks::FORCE_MULTI_INPUT.bits()
                | MtQuirks::NOT_SEEN_MEANS_UP.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_WIN_8_KEEP_LATENCY_ON_CLOSE.
    // Linux: hid-multitouch.c:342-349.
    MtClassEntry {
        class: MtClass::Win8KeepLatencyOnClose,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits()
                | MtQuirks::KEEP_LATENCY_ON_CLOSE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_3M.
    // Linux: hid-multitouch.c:353-359.
    MtClassEntry {
        class: MtClass::ThreeM,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_CONFIDENCE.bits()
                | MtQuirks::SLOT_IS_CONTACTID.bits()
                | MtQuirks::TOUCH_SIZE_SCALING.bits(),
        ),
        max_contacts: 60,
        is_indirect: true,
        sn_move: 2048,
        sn_width: 128,
        sn_height: 128,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_EGALAX.
    // Linux: hid-multitouch.c:360-365.
    MtClassEntry {
        class: MtClass::Egalax,
        quirks: MtQuirks(MtQuirks::SLOT_IS_CONTACTID.bits() | MtQuirks::VALID_IS_INRANGE.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 4096,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 32,
        export_all_inputs: false,
    },
    // MT_CLS_EGALAX_SERIAL.
    // Linux: hid-multitouch.c:366-371.
    MtClassEntry {
        class: MtClass::EgalaxSerial,
        quirks: MtQuirks(MtQuirks::SLOT_IS_CONTACTID.bits() | MtQuirks::ALWAYS_VALID.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 4096,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 32,
        export_all_inputs: false,
    },
    // MT_CLS_TOPSEED — the one Linux class with `is_indirect`
    // set in the Linux table itself.
    // Linux: hid-multitouch.c:372-376.
    MtClassEntry {
        class: MtClass::Topseed,
        quirks: MtQuirks(MtQuirks::ALWAYS_VALID.bits()),
        max_contacts: 2,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_PANASONIC.
    // Linux: hid-multitouch.c:377-379.
    MtClassEntry {
        class: MtClass::Panasonic,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits()),
        max_contacts: 4,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_GENERALTOUCH_TWOFINGERS.
    // Linux: hid-multitouch.c:380-385.
    MtClassEntry {
        class: MtClass::GeneralTouchTwoFingers,
        quirks: MtQuirks(
            MtQuirks::NOT_SEEN_MEANS_UP.bits()
                | MtQuirks::VALID_IS_INRANGE.bits()
                | MtQuirks::SLOT_IS_CONTACTID.bits(),
        ),
        max_contacts: 2,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_GENERALTOUCH_PWT_TENFINGERS.
    // Linux: hid-multitouch.c:386-389.
    MtClassEntry {
        class: MtClass::GeneralTouchPwtTenFingers,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits() | MtQuirks::SLOT_IS_CONTACTID.bits()),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_FLATFROG.
    // Linux: hid-multitouch.c:391-396.
    MtClassEntry {
        class: MtClass::Flatfrog,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits() | MtQuirks::NO_AREA.bits()),
        max_contacts: 40,
        is_indirect: true,
        sn_move: 2048,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_LG.
    // Linux: hid-multitouch.c:397-402.
    MtClassEntry {
        class: MtClass::Lg,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::FIX_CONST_CONTACT_ID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_ASUS.
    // Linux: hid-multitouch.c:403-406.
    MtClassEntry {
        class: MtClass::Asus,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::ASUS_CUSTOM_UP.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_ASUS_ROG_Z13_FOLIO.
    // Linux: hid-multitouch.c:407-415.
    MtClassEntry {
        class: MtClass::AsusRogZ13Folio,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits()
                | MtQuirks::CONFIDENCE.bits()
                | MtQuirks::IGNORE_FEATURE_ID_MISMATCH.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_VTL.
    // Linux: hid-multitouch.c:416-420.
    MtClassEntry {
        class: MtClass::Vtl,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::STICKY_FINGERS.bits()
                | MtQuirks::FORCE_GET_FEATURE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_GOOGLE.
    // Linux: hid-multitouch.c:421-426.
    MtClassEntry {
        class: MtClass::Google,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::SLOT_IS_CONTACTID.bits()
                | MtQuirks::HOVERING.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_RAZER_BLADE_STEALTH.
    // Linux: hid-multitouch.c:427-432.
    MtClassEntry {
        class: MtClass::RazerBladeStealth,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::WIN8_PTP_BUTTONS.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_SMART_TECH.
    // Linux: hid-multitouch.c:433-438.
    MtClassEntry {
        class: MtClass::SmartTech,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::SEPARATE_APP_REPORT.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_APPLE_TOUCHBAR — Apple Magic Trackpad 2 / Touch Bar.
    // Linux: hid-multitouch.c:439-444.
    MtClassEntry {
        class: MtClass::Apple,
        quirks: MtQuirks(
            MtQuirks::HOVERING.bits()
                | MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE.bits()
                | MtQuirks::APPLE_TOUCHBAR.bits(),
        ),
        max_contacts: 11,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_SIS.
    // Linux: hid-multitouch.c:445-449.
    MtClassEntry {
        class: MtClass::Sis,
        quirks: MtQuirks(
            MtQuirks::NOT_SEEN_MEANS_UP.bits()
                | MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
    // MT_CLS_YOGABOOK9I.
    // Linux: hid-multitouch.c:450-459.
    MtClassEntry {
        class: MtClass::Yogabook9I,
        quirks: MtQuirks(
            MtQuirks::NOT_SEEN_MEANS_UP.bits()
                | MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits()
                | MtQuirks::FORCE_MULTI_INPUT.bits()
                | MtQuirks::SEPARATE_APP_REPORT.bits()
                | MtQuirks::HOVERING.bits()
                | MtQuirks::YOGABOOK9I.bits(),
        ),
        max_contacts: 10,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: true,
    },
    // MT_CLS_EGALAX_P80H84.
    // Linux: hid-multitouch.c:460-464.
    MtClassEntry {
        class: MtClass::EgalaxP80H84,
        quirks: MtQuirks(
            MtQuirks::ALWAYS_VALID.bits()
                | MtQuirks::IGNORE_DUPLICATES.bits()
                | MtQuirks::CONTACT_CNT_ACCURATE.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
        sn_move: 0,
        sn_width: 0,
        sn_height: 0,
        sn_pressure: 0,
        export_all_inputs: false,
    },
];

/// Look up the class entry for a known [`MtClass`].
pub fn lookup_class(class: MtClass) -> &'static MtClassEntry {
    MT_CLASSES
        .iter()
        .find(|e| e.class == class)
        .unwrap_or(&MT_CLASSES[0])
}

/// Number of class entries the driver carries. Test helper +
/// boot-summary input.
pub fn class_table_len() -> usize {
    MT_CLASSES.len()
}

/// Serial-protocol quirk adjustment for one attach: a profile
/// with a single contact slot per report that resolved via the
/// generic fallback is a serial (time-multiplexed) device, so
/// Linux's `mt_post_parse_default_settings` adjustment applies.
/// A table-listed device keeps its row's bundle untouched (see
/// [`crate::hid_mt_devices::apply_serial_quirks`]).
fn serial_adjusted_quirks(
    entry: &MtClassEntry,
    table_hit: bool,
    contacts_per_report: usize,
) -> MtQuirks {
    if !table_hit && crate::hid_mt_devices::is_serial_shape(contacts_per_report) {
        crate::hid_mt_devices::apply_serial_quirks(entry.quirks)
    } else {
        entry.quirks
    }
}

// ── Slot table ────────────────────────────────────────────────────

/// Per-slot tracking record. Owned by [`MtDevice::state`].
#[derive(Copy, Clone, Default, Debug)]
struct SlotRecord {
    /// `Some(contact_id)` while a finger is held in this slot;
    /// `None` when free.
    contact_id: Option<u8>,
    /// Whether this slot was seen in the last frame — used by the
    /// `NOT_SEEN_MEANS_UP` quirk to synthesise release events for
    /// firmwares that don't emit a final `tip=0` frame.
    seen_this_frame: bool,
}

/// Mutable per-device state the pump owns between reports.
#[derive(Debug)]
pub struct MtPumpState {
    slots: [SlotRecord; MAX_SLOTS],
    /// Last seen left-button state — used for press/release diff.
    last_left: bool,
    /// Last seen right-button state — only set when the device's
    /// descriptor exposes Button 2.
    #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
    last_right: bool,
    /// Multi-packet frame accumulator for the PTP pump: buffers
    /// contacts across reports sharing one Scan Time until the
    /// frame is complete (Linux `mt_touch_report` num_received /
    /// num_expected). See [`FrameAccumulator`].
    accum_ptp: FrameAccumulator<narf_hid::ptp::DecodedContact>,
    /// Same accumulator for the touchscreen pump. Touchscreen
    /// reports carry no Scan Time, so frames are keyed by count
    /// only (`None` key).
    accum_screen: FrameAccumulator<narf_hid::touchscreen::DecodedTouchContact>,
    /// Scan Time (100 µs ticks) of the most recently completed PTP
    /// frame; `None` until the first frame completes, or when the
    /// descriptor carries no Scan Time field (decoded as 0).
    last_frame_scan_time: Option<u32>,
}

impl Default for MtPumpState {
    fn default() -> Self {
        Self::new()
    }
}

impl MtPumpState {
    pub const fn new() -> Self {
        Self {
            slots: [SlotRecord {
                contact_id: None,
                seen_this_frame: false,
            }; MAX_SLOTS],
            last_left: false,
            last_right: false,
            accum_ptp: FrameAccumulator::new(),
            accum_screen: FrameAccumulator::new(),
            last_frame_scan_time: None,
        }
    }

    /// Allocate or look up the slot for `contact_id`. Returns
    /// `None` when every slot is in use — caller drops the contact
    /// rather than thrash an existing slot, matching Linux's
    /// hid-multitouch on overflow.
    fn map_contact(&mut self, contact_id: u8) -> Option<u8> {
        // Reuse existing mapping first — same contact_id seen in
        // consecutive frames keeps its slot.
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.contact_id == Some(contact_id) {
                s.seen_this_frame = true;
                return Some(i as u8);
            }
        }
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.contact_id.is_none() {
                s.contact_id = Some(contact_id);
                s.seen_this_frame = true;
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

    /// Whether the slot for `contact_id` was already touched by the
    /// frame currently being emitted — the `IGNORE_DUPLICATES`
    /// guard: a second Down/Move for the same contact inside one
    /// frame is a firmware duplicate, not a new event.
    fn slot_seen_this_frame(&self, contact_id: u8) -> bool {
        self.slots
            .iter()
            .any(|s| s.contact_id == Some(contact_id) && s.seen_this_frame)
    }

    /// Release the slot mapped to `contact_id`.
    fn release(&mut self, contact_id: u8) {
        for s in self.slots.iter_mut() {
            if s.contact_id == Some(contact_id) {
                s.contact_id = None;
                s.seen_this_frame = false;
            }
        }
    }

    /// Begin a fresh frame: clear `seen_this_frame` on every slot
    /// so the `NOT_SEEN_MEANS_UP` quirk's end-of-frame sweep can
    /// release stale contacts.
    fn begin_frame(&mut self) {
        for s in self.slots.iter_mut() {
            s.seen_this_frame = false;
        }
    }

    /// Slot table snapshot — `(slot, contact_id)` pairs. Test
    /// helper; not used at runtime.
    #[doc(hidden)]
    pub fn active_contacts(&self) -> Vec<(u8, u8)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.contact_id.map(|c| (i as u8, c)))
            .collect()
    }
}

// ── Multi-packet frame accumulation ───────────────────────────────

/// Minimal per-contact surface the frame accumulator needs: the
/// wire contact id and the Tip Switch bit. Both the PTP
/// (`DecodedContact`) and touchscreen (`DecodedTouchContact`)
/// decoded shapes carry exactly these fields.
pub trait FrameContact: Clone {
    fn contact_id(&self) -> u8;
    fn tip_switch(&self) -> bool;
}

impl FrameContact for narf_hid::ptp::DecodedContact {
    fn contact_id(&self) -> u8 {
        self.contact_id
    }
    fn tip_switch(&self) -> bool {
        self.tip_switch
    }
}

impl FrameContact for narf_hid::touchscreen::DecodedTouchContact {
    fn contact_id(&self) -> u8 {
        self.contact_id
    }
    fn tip_switch(&self) -> bool {
        self.tip_switch
    }
}

/// One completed multi-touch frame, ready to emit exactly once.
/// Produced by [`FrameAccumulator::feed`].
#[derive(Debug, Default)]
pub struct CompletedFrame<C: FrameContact> {
    /// Contacts of the frame in wire order, across every packet
    /// that carried a piece of it.
    pub contacts: Vec<C>,
    /// Primary-button state from the frame's FIRST packet. Linux
    /// handles buttons only on the first packet
    /// (`mt_touch_report` `first_packet`); a continuation packet's
    /// button bits are ignored so a held button does not re-fire.
    pub button1: bool,
    /// Scan Time of the frame (100 µs ticks); `None` when the
    /// reports carry no Scan Time (touchscreens, or a PTP
    /// descriptor without the field, decoded as 0).
    pub scan_time: Option<u32>,
}

/// Linux-style multi-packet frame assembly
/// (`drivers/hid/hid-multitouch.c` `mt_touch_report`, `:1314` in
/// the audit baseline; `num_expected` / `num_received` /
/// `first_packet`, plus the 0-count-sentinel fix, upstream commit
/// `e8e60b6439ee`).
///
/// Rules, in order:
/// - The first packet of a frame declares the frame's contact
///   total: a non-zero Contact Count sets `num_expected`, and the
///   packet's first `contact_count` entries are the frame's first
///   contacts. (A non-zero count "always indicates a first
///   packet" — Linux's words.)
/// - Later packets with the same Scan Time are continuations: their
///   entries accumulate (`num_received`) until
///   `num_received >= num_expected`, and the frame is emitted once.
///   Continuation entries are taken in order, capped at the
///   contacts still missing, so trailing padding slots in a
///   continuation never displace real contacts.
/// - A packet whose Scan Time differs from the open frame's starts
///   a new frame; the partial frame is flushed first rather than
///   merged across scans. Scan Time `0` (or `None`) means "no Scan
///   Time field" — the packet carries no frame key, so framing
///   falls back to count only and a keyed packet after unkeyed
///   ones still starts a new frame.
/// - A 0-count packet completes the frame: as a continuation it
///   is the end-of-frame sentinel (live contacts it carries are
///   taken, capped at the contacts still missing); with no frame
///   open it is a fresh empty frame, which syncs immediately
///   (`0 >= 0`) and — via the emitter's `NOT_SEEN_MEANS_UP` sweep
///   — releases slots the frame did not see, matching upstream's
///   0-count fix. A fresh 0-count packet carries no contact data,
///   so the only entries kept from it are explicit tip=0 releases
///   of contacts the pump still holds — the entries the old
///   per-report loop dropped by truncating at `n = 0`.
///
/// Known limitation (documented, not silently papered over): a
/// release for a contact from a *previous* frame that arrives in a
/// non-zero-count continuation packet is taken only up to the
/// remaining-count cap; a device whose Contact Count lies low can
/// strand such a release until the next frame, where the
/// `NOT_SEEN_MEANS_UP` sweep (NSMU classes) still releases it.
/// Devices without a Scan Time field rely on count-accurate first
/// packets — the Microsoft PTP spec requires Scan Time, so its
/// absence is already a spec deviation.
#[derive(Debug, Default)]
pub struct FrameAccumulator<C: FrameContact> {
    open: bool,
    scan_time: Option<u32>,
    expected: usize,
    received: usize,
    contacts: Vec<C>,
    button1: bool,
}

impl<C: FrameContact> FrameAccumulator<C> {
    pub const fn new() -> Self {
        Self {
            open: false,
            scan_time: None,
            expected: 0,
            received: 0,
            contacts: Vec::new(),
            button1: false,
        }
    }

    /// Feed one decoded report packet. Returns the frames this
    /// packet completes: zero while a frame is still accumulating,
    /// one for a normal completion, or two when a Scan Time change
    /// flushes a partial frame and the new packet's frame also
    /// completes at once (single-packet or 0-count).
    ///
    /// `scan_time` is `None` when the reports carry no Scan Time;
    /// `active_ids` lists the contact ids the pump currently holds
    /// (consulted only for 0-count packets, to keep explicit
    /// tip=0 releases). `contacts` is the packet's full decoded
    /// contact list; the count rules above decide how many entries
    /// belong to this frame.
    pub fn feed(
        &mut self,
        contact_count: u8,
        scan_time: Option<u32>,
        button1: bool,
        contacts: &[C],
        active_ids: &[u8],
    ) -> Vec<CompletedFrame<C>> {
        let mut out = Vec::new();

        // A keyed packet that disagrees with the open frame's key
        // starts a new frame — flush the partial one first.
        // An unkeyed packet carries no evidence of a new frame, so
        // it continues a keyed frame.
        let mut continued = self.open;
        if self.open {
            match (self.scan_time, scan_time) {
                (Some(a), Some(b)) if a != b => {
                    out.push(self.take_frame());
                    continued = false;
                }
                (None, Some(_)) => {
                    out.push(self.take_frame());
                    continued = false;
                }
                _ => {}
            }
        }

        if !self.open {
            self.open = true;
            self.scan_time = scan_time;
            self.expected = contact_count as usize;
            self.received = 0;
            self.contacts.clear();
            self.button1 = button1;
        }

        if contact_count == 0 {
            if continued {
                // 0-count continuation sentinel: completes the
                // frame. The count carries no bound here, so take
                // live contacts plus in-frame releases, in order,
                // capped at the contacts still missing — trailing
                // padding slots are never taken.
                let remaining = self.expected.saturating_sub(self.received);
                let mut n = 0usize;
                for c in contacts {
                    if n >= remaining {
                        break;
                    }
                    if c.tip_switch()
                        || self
                            .contacts
                            .iter()
                            .any(|b| b.contact_id() == c.contact_id())
                    {
                        self.contacts.push(c.clone());
                        self.received += 1;
                        n += 1;
                    }
                }
            } else {
                // Fresh 0-count frame: the count carries no contact
                // data, so the only entries worth keeping are
                // explicit tip=0 releases of contacts the pump
                // still holds — the entries the old per-report loop
                // dropped by truncating at `n = 0`. A tip=1 entry
                // in a 0-count packet is a ghost under
                // `CONTACT_CNT_ACCURATE` and is skipped.
                for c in contacts {
                    if !c.tip_switch() && active_ids.contains(&c.contact_id()) {
                        self.contacts.push(c.clone());
                        self.received += 1;
                    }
                }
            }
            out.push(self.take_frame());
            return out;
        }

        if self.received == 0 && self.contacts.is_empty() {
            // First packet of the frame: Contact Count is
            // authoritative — take its first entries.
            let n = (contact_count as usize).min(contacts.len());
            self.contacts.extend(contacts.iter().take(n).cloned());
            self.received += n;
        } else {
            // Continuation packet: take entries in order, capped at
            // the contacts still missing to fill the frame.
            let remaining = self.expected.saturating_sub(self.received);
            let n = remaining.min(contacts.len());
            self.contacts.extend(contacts.iter().take(n).cloned());
            self.received += n;
        }

        if self.received >= self.expected {
            out.push(self.take_frame());
        }
        out
    }

    fn take_frame(&mut self) -> CompletedFrame<C> {
        self.open = false;
        let frame = CompletedFrame {
            contacts: core::mem::take(&mut self.contacts),
            button1: self.button1,
            scan_time: self.scan_time,
        };
        self.expected = 0;
        self.received = 0;
        self.button1 = false;
        frame
    }
}

// ── Touch shape (touchpad vs touchscreen) ─────────────────────────

/// Discriminates between the two top-level collection shapes this
/// driver handles. Stored on [`MtDevice`] so the pump can pick the
/// right per-frame emit semantics:
/// - `TouchPad`: emit slot-protocol-B + `BTN_LEFT/RIGHT` from the
///   device's physical buttons.
/// - `TouchScreen`: emit absolute `ABS_X/ABS_Y` for the first
///   contact AND slot-protocol-B for every contact (gesture engines
///   want both; window-system pointer rides on contact 0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MtShape {
    TouchPad,
    TouchScreen,
}

impl MtShape {
    /// Resolve the shape from a parsed `ReportDescriptor`. Returns
    /// `Some(TouchPad)` iff the descriptor declares a Touch Pad
    /// Application Collection (Digitizer page, usage 0x05); else
    /// `Some(TouchScreen)` when it declares a Touch Screen
    /// (Digitizer page, usage 0x04); else `None` — caller treats
    /// that as "no MT shape here, fall back to other class
    /// drivers".
    pub fn detect(d: &ReportDescriptor) -> Option<Self> {
        for &(p, u) in d.top_level_apps.iter() {
            if p == digitizer::PAGE && u == digitizer::TOUCH_PAD {
                return Some(MtShape::TouchPad);
            }
        }
        for &(p, u) in d.top_level_apps.iter() {
            if p == digitizer::PAGE && u == digitizer::TOUCH_SCREEN {
                return Some(MtShape::TouchScreen);
            }
        }
        None
    }
}

// ── Bound device record + global registry ─────────────────────────

/// Two-arm union of bound profile data. For touchpads we keep the
/// PTP profile (Configuration TLC + Mode Feature is here); for
/// touchscreens we keep the touchscreen profile.
#[derive(Clone, Debug)]
// `Pad(PtpProfile)` is 456 bytes vs `Screen` at 160 bytes; boxing would
// change the public variant layout and break callers.
#[allow(clippy::large_enum_variant)]
pub enum MtProfile {
    Pad(PtpProfile),
    Screen(TouchscreenProfile),
}

/// One bound multi-touch device. Held in the global [`DEVICES`]
/// registry; transport pumps (USB / i2c-HID) drain reports via
/// [`pump_decoded_ptp`] / [`pump_decoded_touch`].
#[derive(Debug)]
pub struct MtDevice {
    pub shape: MtShape,
    pub class: MtClass,
    pub quirks: MtQuirks,
    pub max_contacts: u8,
    pub profile: MtProfile,
    state: IrqSafeSpinLock<MtPumpState>,
}

impl MtDevice {
    /// Construct an [`MtDevice`] from a parsed descriptor. Returns
    /// `None` if no MT shape was detected — caller falls back to
    /// the legacy single-touch path. The shape is the first one
    /// [`MtShape::detect`] finds (TouchPad wins over TouchScreen);
    /// a device exposing both collections needs one attach per
    /// shape via [`MtDevice::attach_shape`]. The class comes from
    /// the VID/PID device table ([`crate::hid_mt_devices`]) with
    /// the shape fallback for unlisted devices — callers never
    /// pick a class themselves.
    pub fn attach(
        d: &ReportDescriptor,
        bus: crate::hid_mt_devices::HidBus,
        vendor: u16,
        product: u16,
    ) -> Option<Arc<Self>> {
        let shape = MtShape::detect(d)?;
        Self::attach_shape(d, bus, vendor, product, shape)
    }

    /// Construct an [`MtDevice`] for an explicitly requested shape.
    /// Returns `None` when the descriptor carries no profile for
    /// that shape (no PTP profile for `TouchPad`, no touchscreen
    /// profile for `TouchScreen`). Lets one device bind one
    /// `MtDevice` per digitizer collection it exposes instead of
    /// only the first shape [`MtShape::detect`] finds. Class
    /// resolution is the same table lookup as [`MtDevice::attach`].
    pub fn attach_shape(
        d: &ReportDescriptor,
        bus: crate::hid_mt_devices::HidBus,
        vendor: u16,
        product: u16,
        shape: MtShape,
    ) -> Option<Arc<Self>> {
        let (class, table_hit) =
            crate::hid_mt_devices::class_for_device(bus, vendor, product, shape);
        let entry = lookup_class(class);
        match shape {
            MtShape::TouchPad => {
                let p = ptp::detect(d)?;
                let quirks = serial_adjusted_quirks(entry, table_hit, p.contacts.len());
                let max_contacts = mt_features::resolve_max_contacts(
                    &p,
                    d,
                    if entry.max_contacts > 0 {
                        Some(entry.max_contacts)
                    } else {
                        None
                    },
                );
                Some(Arc::new(MtDevice {
                    shape,
                    class,
                    quirks,
                    max_contacts,
                    profile: MtProfile::Pad(p),
                    state: IrqSafeSpinLock::new(MtPumpState::new()),
                }))
            }
            MtShape::TouchScreen => {
                let p = touchscreen::detect(d)?;
                let quirks = serial_adjusted_quirks(entry, table_hit, p.contacts.len());
                let max_contacts = if entry.max_contacts > 0 {
                    entry.max_contacts.min(mt_features::HARD_MAX_CONTACTS)
                } else if p.contacts_max > 0 {
                    (p.contacts_max as u32).clamp(1, mt_features::HARD_MAX_CONTACTS as u32) as u8
                } else {
                    mt_features::DEFAULT_MAX_CONTACTS
                };
                Some(Arc::new(MtDevice {
                    shape,
                    class,
                    quirks,
                    max_contacts,
                    profile: MtProfile::Screen(p),
                    state: IrqSafeSpinLock::new(MtPumpState::new()),
                }))
            }
        }
    }

    /// PTP-shape pump: feed a decoded touchpad report into the
    /// driver. Reports sharing one Scan Time accumulate in the
    /// frame accumulator until the frame is complete; a completed
    /// frame emits its Slot-Protocol-B [`TouchEvent`]s + button
    /// transitions exactly once. Returns the number of events
    /// pushed (0 while a frame is still accumulating).
    pub fn pump_ptp(&self, decoded: &PtpDecoded) -> usize {
        let mut st = self.state.lock();
        // Contact ids the pump still holds — consulted only for
        // 0-count packets, to keep explicit tip=0 releases.
        let active_ids: Vec<u8> = if decoded.contact_count == 0 {
            st.active_contacts().iter().map(|&(_, c)| c).collect()
        } else {
            Vec::new()
        };
        // Scan Time 0 means the descriptor has no Scan Time field
        // (ptp.rs decodes a missing field as 0): no frame key.
        let scan_key = if decoded.scan_time == 0 {
            None
        } else {
            Some(decoded.scan_time)
        };
        let frames = st.accum_ptp.feed(
            decoded.contact_count,
            scan_key,
            decoded.button1,
            &decoded.contacts,
            &active_ids,
        );
        let mut emitted = 0usize;
        for f in &frames {
            st.last_frame_scan_time = f.scan_time;
            emitted += emit_ptp_frame(self, &mut st, f);
        }
        emitted
    }

    /// Touchscreen pump: feed a decoded touchscreen report.
    /// Same frame assembly as [`MtDevice::pump_ptp`] (count-keyed
    /// only — touchscreen reports carry no Scan Time). Emits
    /// absolute `ABS_X/ABS_Y` for contact 0 (matches Linux's
    /// `INPUT_MT_DIRECT` "shadow" mouse cursor) AND
    /// Slot-Protocol-B events for every contact.
    pub fn pump_screen(&self, decoded: &DecodedTouchReport) -> usize {
        let mut st = self.state.lock();
        let active_ids: Vec<u8> = if decoded.contact_count == 0 {
            st.active_contacts().iter().map(|&(_, c)| c).collect()
        } else {
            Vec::new()
        };
        let frames = st.accum_screen.feed(
            decoded.contact_count,
            None,
            false,
            &decoded.contacts,
            &active_ids,
        );
        let mut emitted = 0usize;
        for f in &frames {
            emitted += emit_screen_frame(self, &mut st, f);
        }
        emitted
    }

    /// Snapshot the pump state for tests / boot diagnostics.
    #[doc(hidden)]
    pub fn snapshot_active_contacts(&self) -> Vec<(u8, u8)> {
        self.state.lock().active_contacts()
    }

    /// Scan Time (100 µs ticks) of the most recently completed PTP
    /// frame; `None` until the first frame completes, or when the
    /// descriptor carries no Scan Time field. Retained so the
    /// frame grouping key is observable to tests and diagnostics —
    /// the per-frame timestamp itself has no event sink yet: there
    /// is no `MSC_TIMESTAMP` variant on the global input ring (see
    /// the follow-up noted in the PR body for #2802).
    pub fn last_frame_scan_time(&self) -> Option<u32> {
        self.state.lock().last_frame_scan_time
    }
}

/// Global registry of bound MT devices. The transport-specific
/// bind paths (USB / i2c-HID) push here after their probe succeeds;
/// the test harness reads [`attached_device_count`] to assert the
/// claim happened.
static DEVICES: IrqSafeSpinLock<Vec<Arc<MtDevice>>> = IrqSafeSpinLock::new(Vec::new());

/// Stats counters surfaced for the boot panel + tests. Bumped from
/// the per-report pumps; readers see relaxed-ordering snapshots.
pub static MT_REPORTS_DECODED: AtomicU32 = AtomicU32::new(0);
pub static MT_TOUCH_EVENTS_EMITTED: AtomicU32 = AtomicU32::new(0);
pub static MT_BUTTON_EVENTS_EMITTED: AtomicU32 = AtomicU32::new(0);

/// Register a freshly-attached device. Transport bind layers call
/// this after [`MtDevice::attach`] returns `Some`.
pub fn register_device(dev: Arc<MtDevice>) {
    DEVICES.lock().push(dev);
}

/// Number of registered MT devices.
pub fn attached_device_count() -> usize {
    DEVICES.lock().len()
}

/// Snapshot of registered devices for pump-all loops.
pub fn devices_snapshot() -> Vec<Arc<MtDevice>> {
    DEVICES.lock().clone()
}

#[doc(hidden)]
pub fn __reset_registry_for_test() {
    DEVICES.lock().clear();
    MT_REPORTS_DECODED.store(0, Ordering::Relaxed);
    MT_TOUCH_EVENTS_EMITTED.store(0, Ordering::Relaxed);
    MT_BUTTON_EVENTS_EMITTED.store(0, Ordering::Relaxed);
}

// ── Per-shape pump logic ──────────────────────────────────────────

/// Emit one completed PTP frame as Slot-Protocol-B `TouchEvent`s
/// + button events. Mirrors the structure of
///   `i2c_hid_touch::pump_report` so the two pumps share the same
///   per-frame contract. Called once per frame by [`MtDevice::pump_ptp`]
///   — never once per packet — so a contact split across packets is
///   reported as one frame with one sync, and a 0-count frame syncs
///   (empty) instead of vanishing: with `NOT_SEEN_MEANS_UP` the sweep
///   below releases every slot the empty frame did not see, and
///   explicit tip=0 entries the accumulator kept are released by the
///   per-contact loop.
fn emit_ptp_frame(
    dev: &MtDevice,
    state: &mut MtPumpState,
    frame: &CompletedFrame<narf_hid::ptp::DecodedContact>,
) -> usize {
    state.begin_frame();
    let mut emitted = 0usize;

    // Per-contact processing.
    let n = frame.contacts.len().min(dev.max_contacts as usize);
    for c in frame.contacts.iter().take(n) {
        let valid = is_contact_valid(dev.quirks, c.tip_switch, c.in_range, c.confidence);
        let cid = c.contact_id;

        if valid && c.tip_switch {
            let was_active = state.slot_of(cid).is_some();
            // `IGNORE_DUPLICATES`: a contact already emitted in
            // this frame is a firmware duplicate (Linux
            // `mt_process_slot` returns `-EAGAIN` for an
            // already-active-and-used slot) — emit once.
            if dev.quirks.contains(MtQuirks::IGNORE_DUPLICATES)
                && was_active
                && state.slot_seen_this_frame(cid)
            {
                continue;
            }
            let slot = match state.map_contact(cid) {
                Some(s) => s,
                None => continue,
            };
            let st = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            push_touch_for_ptp(slot, cid, c, st);
            emitted += 1;
        } else if let Some(slot) = state.slot_of(cid) {
            // Tip Switch dropped → release.
            push_touch_for_ptp(slot, cid, c, TouchState::Up);
            state.release(cid);
            emitted += 1;
        }
    }

    // `NOT_SEEN_MEANS_UP`: synthesise release for any slot that
    // didn't appear this frame. Some Asus / older Synaptics
    // firmware just stops emitting contacts when they're lifted,
    // expecting the host to time them out.
    if dev.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
        // Snapshot stale (id, slot) pairs before mutating.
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
            push_release_event(slot, cid);
            state.release(cid);
            emitted += 1;
        }
    }

    // Button transitions, from the frame's FIRST packet only
    // (Linux `first_packet`): a continuation packet's button bits
    // must not re-fire a held button. Win8 PTP-class devices emit
    // Button 1 on the descriptor's Button page; in NARF's event model
    // primary / secondary clicks ride `PointerEvent` with
    // `PointerButtons::{LEFT,RIGHT}` — that's where the rest of the
    // pointer pipeline (cursor pump, libinput-style gesture
    // engine) already listens. We emit a zero-delta PointerEvent
    // on transition so the consumer sees the button-state change
    // without a synthetic motion event. BTN_RIGHT comes from a
    // hypothetical Button 2 the PTP profile doesn't yet expose;
    // when it does, the same diff path adds it.
    if frame.button1 != state.last_left {
        let buttons = if frame.button1 {
            PointerButtons::LEFT
        } else {
            PointerButtons::EMPTY
        };
        let _ = push_global(InputEvent::Pointer(PointerEvent {
            dx: 0,
            dy: 0,
            buttons,
        }));
        state.last_left = frame.button1;
        MT_BUTTON_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
        emitted += 1;
    }

    // One completed frame = one logical report.
    MT_REPORTS_DECODED.fetch_add(1, Ordering::Relaxed);
    emitted
}

/// Emit one completed touchscreen frame: absolute `ABS_X/ABS_Y`
/// for the first in-range contact plus Slot-Protocol-B for every
/// contact. Count-keyed only (no Scan Time on this path); the
/// accumulator still assembles multi-packet frames and completes
/// 0-count sentinels. No `NOT_SEEN_MEANS_UP` sweep here — the
/// screen pump never had one, and adding it belongs to the
/// slot-quirk follow-up, not this frame-assembly fix.
fn emit_screen_frame(
    dev: &MtDevice,
    state: &mut MtPumpState,
    frame: &CompletedFrame<narf_hid::touchscreen::DecodedTouchContact>,
) -> usize {
    state.begin_frame();
    let mut emitted = 0usize;

    let profile = match &dev.profile {
        MtProfile::Screen(p) => p,
        // Defense in depth: callers should never invoke
        // `pump_screen` on a touchpad MtDevice, but if they do,
        // bail rather than corrupt the slot state.
        MtProfile::Pad(_) => return 0,
    };
    let (x_min, x_max) = profile.x_range;
    let (y_min, y_max) = profile.y_range;

    let n = frame.contacts.len().min(dev.max_contacts as usize);
    let mut primary_emitted = false;
    for c in frame.contacts.iter().take(n) {
        let valid = is_contact_valid(dev.quirks, c.tip_switch, c.in_range, c.confidence);
        let cid = c.contact_id;

        // Per-spec for INPUT_MT_DIRECT: emit absolute X/Y on the
        // *first* in-range contact so a window-system "shadow"
        // cursor can ride contact 0 without re-deriving from MT.
        // Linux `mt_allocate_application` (hid-multitouch.c:635-637)
        // sets INPUT_MT_DIRECT for touchscreens; that flag drives
        // the same per-contact-0 ABS_X/ABS_Y emission. NOTE the
        // task spec says "PTP variant uses slot B" — read as "the
        // touchpad path goes through slot-B only"; touchscreens
        // emit absolute too.
        if valid && c.tip_switch && !primary_emitted {
            let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
                axis: abs::ABS_X,
                value: c.x,
            }));
            let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
                axis: abs::ABS_Y,
                value: c.y,
            }));
            emitted += 2;
            primary_emitted = true;
        }

        if valid && c.tip_switch {
            let was_active = state.slot_of(cid).is_some();
            // `IGNORE_DUPLICATES`: same one-emission-per-frame rule
            // as the PTP path.
            if dev.quirks.contains(MtQuirks::IGNORE_DUPLICATES)
                && was_active
                && state.slot_seen_this_frame(cid)
            {
                continue;
            }
            let slot = match state.map_contact(cid) {
                Some(s) => s,
                None => continue,
            };
            let st = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            push_touch_for_screen(slot, cid, c, st, x_min, x_max, y_min, y_max);
            emitted += 1;
        } else if let Some(slot) = state.slot_of(cid) {
            push_touch_for_screen(slot, cid, c, TouchState::Up, x_min, x_max, y_min, y_max);
            state.release(cid);
            emitted += 1;
        }
    }

    // One completed frame = one logical report.
    MT_REPORTS_DECODED.fetch_add(1, Ordering::Relaxed);
    emitted
}

/// `MT_QUIRK_*` validity policy from
/// `linux/drivers/hid/hid-multitouch.c:55-79`. Default precedence
/// matches `mt_post_parse_default_settings` defaulting:
/// - `ALWAYS_VALID` → always true
/// - `VALID_IS_INRANGE` → use the in-range bit
/// - `VALID_IS_CONFIDENCE` → use the confidence bit
/// - none → assume valid when tip is asserted (matches the
///   Microsoft PTP spec default)
fn is_contact_valid(q: MtQuirks, tip: bool, in_range: bool, confidence: bool) -> bool {
    if q.contains(MtQuirks::ALWAYS_VALID) {
        return true;
    }
    if q.contains(MtQuirks::VALID_IS_INRANGE) {
        return in_range;
    }
    if q.contains(MtQuirks::VALID_IS_CONFIDENCE) {
        return confidence;
    }
    tip
}

fn push_touch_for_ptp(
    slot: u8,
    contact_id: u8,
    c: &narf_hid::ptp::DecodedContact,
    state: TouchState,
) {
    let pressure = c.pressure.unwrap_or(0);
    let tracking_id = match state {
        TouchState::Up => None,
        _ => Some(contact_id as i32),
    };
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id,
        id: contact_id as u16,
        x: c.x,
        y: c.y,
        pressure,
        state,
    }));
    MT_TOUCH_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn push_touch_for_screen(
    slot: u8,
    contact_id: u8,
    c: &narf_hid::touchscreen::DecodedTouchContact,
    state: TouchState,
    x_min: i32,
    x_max: i32,
    y_min: i32,
    y_max: i32,
) {
    let nx = TouchEvent::normalise_axis(c.x, x_min, x_max) as i32;
    let ny = TouchEvent::normalise_axis(c.y, y_min, y_max) as i32;
    let pressure = c.pressure.unwrap_or(0);
    let tracking_id = match state {
        TouchState::Up => None,
        _ => Some(contact_id as i32),
    };
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id,
        id: contact_id as u16,
        x: nx,
        y: ny,
        pressure,
        state,
    }));
    MT_TOUCH_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
}

/// Push a slot-release event for a contact that the device stopped
/// reporting (NOT_SEEN_MEANS_UP) — synthesises an Up event without
/// position update so consumers can clean up gesture state.
fn push_release_event(slot: u8, contact_id: u8) {
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id: None,
        id: contact_id as u16,
        x: 0,
        y: 0,
        pressure: 0,
        state: TouchState::Up,
    }));
    MT_TOUCH_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
}

// ── Initcall registration ─────────────────────────────────────────

/// Stage::Device initcall — currently a no-op marker that surfaces
/// "MT class driver staged" in the boot summary. Transport-specific
/// probes wire themselves into the device tree (USB / i2c-HID) and
/// call [`MtDevice::attach`] when they detect an MT-shaped report
/// descriptor.
pub fn register_initcalls() {
    use core::fmt::Write as _;
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "hid-multitouch", || {
        let _ = writeln!(
            narf_console::Writer,
            "  hid-multitouch: class table loaded ({} classes, {} device IDs, MAX_SLOTS={})",
            class_table_len(),
            crate::hid_mt_devices::device_table_len(),
            MAX_SLOTS,
        );
        InitResult::Ok
    });
}

// ── Local helpers + macros ────────────────────────────────────────

/// Re-exported tiny bitflags macro local to this module so the
/// `MtQuirks` declaration doesn't depend on `narf-input`'s
/// `bitflags_like!` exposing `const fn bits()` (which it does, but
/// the local macro lets us add bits without the upstream import).
#[macro_export]
#[doc(hidden)]
macro_rules! __mt_quirk_bitflags {
    (
        $(#[$outer:meta])*
        pub struct $name:ident: $repr:ty {
            $(const $flag:ident = $value:expr;)*
        }
    ) => {
        $(#[$outer])*
        #[derive(Copy, Clone, Default, PartialEq, Eq, Hash)]
        #[repr(transparent)]
        pub struct $name(pub $repr);

        impl $name {
            pub const EMPTY: Self = Self(0);
            $(pub const $flag: Self = Self($value);)*

            #[inline] pub const fn bits(self) -> $repr { self.0 }
            #[inline] pub const fn from_bits_truncate(b: $repr) -> Self { Self(b) }
            #[inline] pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }
            #[inline] pub fn insert(&mut self, other: Self) { self.0 |= other.0; }
            #[inline] pub fn remove(&mut self, other: Self) { self.0 &= !other.0; }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}({:#b})", stringify!($name), self.0)
            }
        }

        impl core::ops::BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
        }
        impl core::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, rhs: Self) { self.0 |= rhs.0; }
        }
        impl core::ops::BitAnd for $name {
            type Output = Self;
            fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
        }
    };
}

// ── Test helpers (synth-driven smokes) ───────────────────────────

/// Build a synthetic `PtpDecoded` from `(contact_id, tip, x, y)`
/// tuples — keeps the smoke tests compact. Scan Time is 0 and
/// Contact Count is the tuple count (single-packet frame).
#[doc(hidden)]
pub fn __build_ptp_decoded_for_test(
    contacts: &[(u8, bool, i32, i32)],
    button1: bool,
) -> PtpDecoded {
    __build_ptp_decoded_full_for_test(contacts, button1, 0, contacts.len() as u8)
}

/// Full synthetic-`PtpDecoded` builder: explicit Scan Time and
/// Contact Count, so frame-assembly tests can build multi-packet
/// frames (first packet declares a total the packet does not
/// carry), 0-count sentinels (count 0 with tip=0 entries), and
/// continuation packets (count 0 with live contacts).
#[doc(hidden)]
pub fn __build_ptp_decoded_full_for_test(
    contacts: &[(u8, bool, i32, i32)],
    button1: bool,
    scan_time: u32,
    contact_count: u8,
) -> PtpDecoded {
    use narf_hid::ptp::DecodedContact;
    let mut decoded = Vec::with_capacity(contacts.len());
    for &(cid, tip, x, y) in contacts {
        decoded.push(DecodedContact {
            tip_switch: tip,
            contact_id: cid,
            x,
            y,
            pressure: None,
            in_range: tip,
            confidence: true,
        });
    }
    PtpDecoded {
        contacts: decoded,
        contact_count,
        scan_time,
        button1,
    }
}

/// Build a synthetic `DecodedTouchReport` for the touchscreen smoke
/// pump tests.
#[doc(hidden)]
pub fn __build_screen_decoded_for_test(contacts: &[(u8, bool, i32, i32)]) -> DecodedTouchReport {
    __build_screen_decoded_full_for_test(contacts, contacts.len() as u8)
}

/// Full synthetic-`DecodedTouchReport` builder with an explicit
/// Contact Count, so frame-assembly tests can build multi-packet
/// screen frames and 0-count sentinels.
#[doc(hidden)]
pub fn __build_screen_decoded_full_for_test(
    contacts: &[(u8, bool, i32, i32)],
    contact_count: u8,
) -> DecodedTouchReport {
    use narf_hid::touchscreen::DecodedTouchContact;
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
    DecodedTouchReport {
        contacts: decoded,
        contact_count,
    }
}

/// Construct an `MtDevice` with synthesised PTP profile for tests
/// that need a pump but don't want to pay for descriptor parsing.
#[doc(hidden)]
pub fn __attach_synth_pad_for_test(class: MtClass, max_contacts: u8) -> Arc<MtDevice> {
    let entry = lookup_class(class);
    // Re-use the spec-shaped PTP descriptor blob from `narf-hid` to
    // get a real `PtpProfile`. The blob lives in a `static` so we
    // can call `parse` at runtime without an allocation up front.
    let blob = narf_hid::ptp::__ptp_descriptor_blob();
    let parsed = narf_hid::descriptor::parse(blob).expect("synth blob parses");
    let p = narf_hid::ptp::detect(&parsed).expect("synth blob is PTP");
    let max = if max_contacts > 0 {
        max_contacts
    } else {
        mt_features::DEFAULT_MAX_CONTACTS
    };
    Arc::new(MtDevice {
        shape: MtShape::TouchPad,
        class,
        quirks: entry.quirks,
        max_contacts: max,
        profile: MtProfile::Pad(p),
        state: IrqSafeSpinLock::new(MtPumpState::new()),
    })
}

/// Same as `__attach_synth_pad_for_test` but for the touchscreen
/// shape. Builds a synthetic descriptor inline since the
/// touchscreen module doesn't expose a public blob.
#[doc(hidden)]
pub fn __attach_synth_screen_for_test(class: MtClass, max_contacts: u8) -> Arc<MtDevice> {
    let entry = lookup_class(class);
    let blob = synth_touchscreen_descriptor_blob();
    let parsed = narf_hid::descriptor::parse(&blob).expect("synth blob parses");
    let p = narf_hid::touchscreen::detect(&parsed).expect("synth blob is touchscreen");
    let max = if max_contacts > 0 {
        max_contacts
    } else {
        mt_features::DEFAULT_MAX_CONTACTS
    };
    Arc::new(MtDevice {
        shape: MtShape::TouchScreen,
        class,
        quirks: entry.quirks,
        max_contacts: max,
        profile: MtProfile::Screen(p),
        state: IrqSafeSpinLock::new(MtPumpState::new()),
    })
}

/// Synthetic 1-contact Touchscreen Application Collection blob,
/// mirroring the Microsoft "Touchscreen Sample Report Descriptors"
/// shape so the touchscreen probe locks on. Single-contact is the
/// minimum shape — the smoke tests only need it to verify that
/// detect → pump pipeline works end-to-end.
fn synth_touchscreen_descriptor_blob() -> Vec<u8> {
    alloc::vec![
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x04, // Usage (Touch Screen)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x22, //   Usage (Finger)
        0xA1, 0x02, //   Collection (Logical)
        0x09, 0x42, //     Usage (Tip Switch)
        0x15, 0x00, //     Logical Min (0)
        0x25, 0x01, //     Logical Max (1)
        0x75, 0x01, //     Report Size (1)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x75, 0x07, //     Report Size (7) padding
        0x81, 0x03, //     Input (Cnst)
        0x09, 0x51, //     Usage (Contact ID)
        0x25, 0x7F, //     Logical Max (127)
        0x75, 0x08, //     Report Size (8)
        0x81, 0x02, //     Input
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x26, 0xFF, 0x7F, // Logical Max (0x7FFF)
        0x75, 0x10, //     Report Size (16)
        0x81, 0x02, //     Input
        0x09, 0x31, //     Usage (Y)
        0x81, 0x02, //     Input
        0xC0, //   End Collection
        0x05, 0x0D, //   Usage Page (Digitizer)
        0x09, 0x54, //   Usage (Contact Count)
        0x25, 0x02, //   Logical Max (2)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input
        0xC0, // End Collection
    ]
}
