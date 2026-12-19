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
//! - L649-680 `mt_allocate_application` — assigns
//!   `INPUT_MT_DIRECT` for Touchscreen vs `INPUT_MT_POINTER` for
//!   Touchpad, sets `MT_INPUTMODE_TOUCHPAD` byte for PTP devices.
//! - L1888-1945 `mt_set_modes` — drives the Feature SET for Device
//!   Mode + Latency / Surface / Button Switch.
//! - L2278+ `mt_devices[]` device-id table.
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
//! (`i2c_hid_touch::pump_ptp_report_to_evdev`, used by both the
//! i2c-HID and the USB PTP pumps since issue #2809, and the
//! touchscreen evdev frame) and the PTP first-contact
//! relative-pointer feed that drives the cursor. (RMI absolute sensors carry no such
//! feed — Linux emits none for them, issue #2771 — so the RMI
//! pumps emit only absolute contacts plus the evdev button state.) The touchscreen pump's global-ring half is
//! the one parallel path this driver retires — its `TouchEvent`
//! stream now comes from [`MtDevice::pump_screen`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use narf_hid::descriptor::ReportDescriptor;
use narf_hid::ptp::{self, DecodedReport as PtpDecoded, PtpProfile};
use narf_hid::touchscreen::{self, DecodedTouchReport, TouchscreenProfile};
use narf_hid::usage::digitizer;
use narf_input::{
    abs, btn, push_global, AbsoluteEvent, ButtonEvent, InputEvent, PointerButtons, PointerEvent,
    TouchEvent, TouchState,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{self as wheel, TimerList, TimerRef};

use crate::hid_mt_features as mt_features;

/// Maximum simultaneously tracked contacts. Matches
/// `i2c_hid_touch::MAX_TOUCH_SLOTS` so a per-device slot table
/// drops in without re-walking sizes. Real-world touchpads ship
/// 5; high-end stylus-aware panels do 10; we cap at
/// [`mt_features::HARD_MAX_CONTACTS`] (32) for defense vs buggy
/// firmware advertising silly Contact Count Maximums.
pub const MAX_SLOTS: usize = 16;

/// Sticky-finger release delay (Linux `mt_touch_report`:
/// `mod_timer(&td->release_timer, jiffies + msecs_to_jiffies(100))`,
/// `drivers/hid/hid-multitouch.c:1402` at v7.4-rc5). A device whose
/// class carries `STICKY_FINGERS` and still holds active slots gets
/// its release timer re-armed on every completed frame; when no
/// report arrives for this long, the timer releases every held
/// contact (`mt_expired_timeout` → `mt_release_contacts`, `:2100`
/// / `:2073`).
pub const STICKY_FINGERS_TIMEOUT_MS: u64 = 100;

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
        /// Axis inversion (Linux hid-core `HID_QUIRK_X_INVERT` /
        /// `Y_INVERT`, #2808); exactly one flipped also flips
        /// orientation (`mt_probe` ORIENTATION_INVERT rule).
        const X_INVERT                 = 1 << 27;
        const Y_INVERT                 = 1 << 28;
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
    Win8KeepLatencyOnClose = 0x0019,
    /// Win8 PTP, force multi-input, not-seen-means-up — Goodix
    /// GT7868Q (Linux `MT_CLS_WIN_8_FORCE_MULTI_INPUT_NSMU`).
    Win8ForceMultiInputNsmu = 0x0018,
    /// Cypress TrueTouch (Linux `MT_CLS_CYPRESS`).
    Cypress = 0x0102,
    Apple = 0x0114,
}

impl MtClass {
    /// Win8 PTP classes that dynamically gain
    /// `MT_QUIRK_CONFIDENCE` when the descriptor carries a
    /// Confidence usage (Linux `mt_touch_input_mapping`).
    /// The Goodix NSMU class is excluded: its palm path is
    /// inactive in Linux (issue #2807).
    pub fn is_win8_ptp(self) -> bool {
        matches!(
            self,
            MtClass::Win8
                | MtClass::Win8ForceMultiInput
                | MtClass::Win8DisableWakeup
                | MtClass::Win8NoStickyFingers
                | MtClass::Win8KeepLatencyOnClose
        )
    }
}

/// Per-class quirk bundle. Subset of `mt_classes[]` entries from
/// `linux/drivers/hid/hid-multitouch.c:267-458`, covering the four
/// classes the task spec calls out: Elan (Default), Synaptics
/// (Default), Apple Magic Trackpad 2 (Apple), Generic Win8 PTP
/// (Win8) — plus the Goodix GT7868Q class
/// (`Win8ForceMultiInputNsmu`, Linux `hid-multitouch.c:592-608`).
/// Adding more entries is mechanical — copy the Linux
/// `MT_QUIRK_*` set into [`MtQuirks`] flags.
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
    pub is_indirect: bool,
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
    },
    // MT_CLS_NSMU — "not seen means up".
    // Linux: hid-multitouch.c:271-272.
    MtClassEntry {
        class: MtClass::Nsmu,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits()),
        max_contacts: 0,
        is_indirect: true,
    },
    // MT_CLS_SERIAL — single contact per report, time-multiplexed.
    // Linux: hid-multitouch.c:273-274.
    MtClassEntry {
        class: MtClass::Serial,
        quirks: MtQuirks(MtQuirks::ALWAYS_VALID.bits()),
        max_contacts: 0,
        is_indirect: true,
    },
    // MT_CLS_CONFIDENCE.
    // Linux: hid-multitouch.c:275-276.
    MtClassEntry {
        class: MtClass::Confidence,
        quirks: MtQuirks(MtQuirks::VALID_IS_CONFIDENCE.bits()),
        max_contacts: 0,
        is_indirect: true,
    },
    // MT_CLS_CONFIDENCE_CONTACT_ID.
    // Linux: hid-multitouch.c:277-279.
    MtClassEntry {
        class: MtClass::ConfidenceContactId,
        quirks: MtQuirks(MtQuirks::VALID_IS_CONFIDENCE.bits() | MtQuirks::SLOT_IS_CONTACTID.bits()),
        max_contacts: 0,
        is_indirect: true,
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
    },
    // MT_CLS_WIN_8_FORCE_MULTI_INPUT_NSMU — Goodix GT7868Q
    // (27c6:01e8/01e9). Linux: hid-multitouch.c:592-608. Note the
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
    },
    // MT_CLS_DUAL_INRANGE_CONTACTID — two contacts, validity is
    // the in-range bit, slot is the contact id.
    // Linux: hid-multitouch.c:528-534 (maxcontacts = 2).
    MtClassEntry {
        class: MtClass::DualInrangeContactId,
        quirks: MtQuirks(MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTID.bits()),
        max_contacts: 2,
        is_indirect: true,
    },
    // MT_CLS_DUAL_INRANGE_CONTACTNUMBER — as above, slot is the
    // contact number. Linux: hid-multitouch.c:536-542.
    MtClassEntry {
        class: MtClass::DualInrangeContactNumber,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTNUMBER.bits(),
        ),
        max_contacts: 2,
        is_indirect: true,
    },
    // MT_CLS_INRANGE_CONTACTNUMBER.
    // Linux: hid-multitouch.c:544-548.
    MtClassEntry {
        class: MtClass::InrangeContactNumber,
        quirks: MtQuirks(
            MtQuirks::VALID_IS_INRANGE.bits() | MtQuirks::SLOT_IS_CONTACTNUMBER.bits(),
        ),
        max_contacts: 0,
        is_indirect: true,
    },
    // MT_CLS_WIN_8_FORCE_MULTI_INPUT — Win8 bundle plus
    // FORCE_MULTI_INPUT. Linux: hid-multitouch.c:574-590.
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
    },
    // MT_CLS_WIN_8_DISABLE_WAKEUP — Win8 bundle plus
    // DISABLE_WAKEUP: suspend forces report-none even when the
    // device may wake the system (consumed by i2c_hid_pm).
    // Linux: hid-multitouch.c:610-626.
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
    },
    // MT_CLS_WIN_8_NO_STICKY_FINGERS — Win8 bundle without
    // STICKY_FINGERS. Linux: hid-multitouch.c:628-640.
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
    },
    // MT_CLS_WIN_8_KEEP_LATENCY_ON_CLOSE — Win8 bundle plus
    // KEEP_LATENCY_ON_CLOSE. Linux: hid-multitouch.c:642-658.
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
    },
    // MT_CLS_CYPRESS — Cypress TrueTouch touchscreens. Slot logic
    // (`cypress_compute_slot`) already existed; no class row ever
    // assigned the CYPRESS quirk, so it was unreachable in
    // production (tracker #3723 remainder). Linux bundle:
    // NOT_SEEN_MEANS_UP | CYPRESS, maxcontacts = 10, direct
    // (touchscreen, not indirect).
    MtClassEntry {
        class: MtClass::Cypress,
        quirks: MtQuirks(MtQuirks::NOT_SEEN_MEANS_UP.bits() | MtQuirks::CYPRESS.bits()),
        max_contacts: 10,
        is_indirect: false,
    },
    // MT_CLS_APPLE_TOUCHBAR — Apple Magic Trackpad 2 / Touch Bar.
    // Linux: hid-multitouch.c:434-439.
    MtClassEntry {
        class: MtClass::Apple,
        quirks: MtQuirks(
            MtQuirks::HOVERING.bits()
                | MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE.bits()
                | MtQuirks::APPLE_TOUCHBAR.bits(),
        ),
        max_contacts: 11,
        is_indirect: true,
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

/// Serial-protocol quirk adjustment (Linux
/// `mt_post_parse_default_settings`, `hid-multitouch.c:1925`,
/// issue #2800): a device whose descriptor carries a single
/// contact usage list reports one contact per report,
/// time-multiplexed, so validity cannot come from presence,
/// in-range, confidence or an accurate contact count — Linux
/// forces `ALWAYS_VALID` and clears `NOT_SEEN_MEANS_UP`,
/// `VALID_IS_INRANGE`, `VALID_IS_CONFIDENCE` and
/// `CONTACT_CNT_ACCURATE`. Non-serial devices keep their
/// class bundle unchanged.
pub fn apply_serial_detection(quirks: MtQuirks, single_contact_per_report: bool) -> MtQuirks {
    if !single_contact_per_report {
        return quirks;
    }
    let mut out = quirks;
    out.insert(MtQuirks::ALWAYS_VALID);
    out.remove(MtQuirks::NOT_SEEN_MEANS_UP);
    out.remove(MtQuirks::VALID_IS_INRANGE);
    out.remove(MtQuirks::VALID_IS_CONFIDENCE);
    out.remove(MtQuirks::CONTACT_CNT_ACCURATE);
    out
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
    /// Live-contact count at the last frame sync — the
    /// `BTN_TOUCH` / `BTN_TOOL_*` edge diff (Linux
    /// `input_mt_sync_frame` derives both from slot activity).
    last_finger_count: u8,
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
    /// BTN_TOOL finger-count decision (#2808,
    /// `hid_mt_btn_tool`): saturates at QUINTTAP, palms
    /// excluded by the caller.
    btn_tool: crate::hid_mt_btn_tool::BtnToolState,
    /// Two-stage pending-palm release (#2807,
    /// `hid_mt_pending_palm`).
    pending_palm: crate::hid_mt_pending_palm::PendingPalmState,
    /// Slots classified palm in the frame being emitted.
    palm_slots: u32,
    /// Live slot mask at the previous frame commit
    /// (`hid_mt_frame_commit` diff input).
    prev_live_mask: u32,
    /// Frame commits rendered (diagnostic; SYN_REPORT is
    /// the last step of every commit).
    pub frame_commits: u64,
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
            last_finger_count: 0,
            accum_ptp: FrameAccumulator::new(),
            accum_screen: FrameAccumulator::new(),
            last_frame_scan_time: None,
            btn_tool: crate::hid_mt_btn_tool::BtnToolState::new(),
            pending_palm: crate::hid_mt_pending_palm::PendingPalmState::new(),
            palm_slots: 0,
            prev_live_mask: 0,
            frame_commits: 0,
        }
    }

    /// Live slot mask.
    fn live_mask(&self) -> u32 {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.contact_id.is_some())
            .fold(0u32, |m, (i, _)| m | (1u32 << i))
    }

    /// End-of-frame commit (#2807/#2808): advance the
    /// pending-palm state (releasing slots whose palm
    /// classification persisted), render the frame-commit
    /// ordering, and emit BTN_TOUCH/BTN_TOOL aggregates.
    /// Returns events emitted.
    fn commit_frame(&mut self, touchpad: bool) -> usize {
        let mut emitted = 0usize;
        let release = self
            .pending_palm
            .advance_frame(self.live_mask(), self.palm_slots);
        for slot in 0..MAX_SLOTS {
            if release & (1u32 << slot) != 0 {
                if let Some(cid) = self.slots[slot].contact_id {
                    push_release_event(slot as u8, cid);
                    self.release(cid);
                    emitted += 1;
                }
            }
        }
        let current = self.live_mask();
        let mut tracking_ids = [0i32; crate::hid_mt_frame_commit::MAX_FRAME_SLOTS];
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(cid) = s.contact_id {
                tracking_ids[i] = i32::from(cid);
            }
        }
        let fingers = current.count_ones();
        let diff = crate::hid_mt_frame_commit::FrameDiff {
            previous_live: self.prev_live_mask,
            current_live: current,
            tracking_ids,
            fingers,
        };
        if !crate::hid_mt_frame_commit::frame_is_noop(&diff) {
            let commit = crate::hid_mt_frame_commit::render_frame_commit(&diff);
            debug_assert!(matches!(
                commit.steps().last(),
                Some(crate::hid_mt_frame_commit::CommitStep::SynReport)
            ));
            self.frame_commits += 1;
        }
        self.prev_live_mask = current;
        emitted += emit_tool_keys(self, touchpad);
        self.palm_slots = 0;
        emitted
    }

    /// Allocate or look up the slot for `contact_id`. Returns
    /// `None` when every slot is in use — caller drops the contact
    /// rather than thrash an existing slot, matching Linux's
    /// hid-multitouch on overflow.
    ///
    /// The slot comes from [`compute_slot`] when the class
    /// carries a direct-slot quirk, else from the keyed
    /// first-free allocation (`input_mt_get_slot_by_key`).
    /// `num_received` is the count of contacts already processed
    /// in this frame. `max_contacts` bounds direct slots the way
    /// Linux bounds `slotnum` by `td->maxcontacts`. A direct slot
    /// already owned by a *different* contact is overwritten:
    /// Linux reports the new tracking id on that slot, which
    /// implicitly ends the previous touch there — the old contact
    /// is not given a separate release event.
    fn map_contact(
        &mut self,
        contact_id: u8,
        quirks: MtQuirks,
        num_received: usize,
        max_contacts: u8,
    ) -> Option<u8> {
        let bound = (MAX_SLOTS as u8).min(max_contacts.max(1)) as usize;
        if has_direct_slot_quirk(quirks) {
            let slot = compute_slot(quirks, contact_id, num_received, bound)?;
            let s = &mut self.slots[slot as usize];
            s.contact_id = Some(contact_id);
            s.seen_this_frame = true;
            return Some(slot);
        }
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
        self.palm_slots = 0;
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

    /// Whether any slot currently holds a contact.
    fn any_active(&self) -> bool {
        self.slots.iter().any(|s| s.contact_id.is_some())
    }
}

/// `MT_QUIRK_*` validity policy, exactly as Linux
/// `mt_process_slot` computes it
/// (`drivers/hid/hid-multitouch.c:1149-1158` at v7.4-rc5): the
/// checks run in order and each matching quirk overwrites the
/// previous verdict — `ALWAYS_VALID` short-circuits true,
/// otherwise `VALID_IS_INRANGE` takes the in-range bit,
/// `NOT_SEEN_MEANS_UP` takes the tip bit, and
/// `VALID_IS_CONFIDENCE` takes the confidence bit. A class with
/// none of those bits (e.g. Apple) is valid by default — the old
/// fallthrough to `tip` wrongly released hovering Apple contacts.
/// In particular confidence is NOT a validity gate for classes
/// without `VALID_IS_CONFIDENCE` (Goodix class 0x0018): a
/// confidence=0 frame on a live contact stays active.
pub(crate) fn is_contact_valid(q: MtQuirks, tip: bool, in_range: bool, confidence: bool) -> bool {
    if q.contains(MtQuirks::ALWAYS_VALID) {
        return true;
    }
    let mut valid = true;
    if q.contains(MtQuirks::VALID_IS_INRANGE) {
        valid = in_range;
    }
    if q.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
        valid = tip;
    }
    if q.contains(MtQuirks::VALID_IS_CONFIDENCE) {
        valid = confidence;
    }
    valid
}

/// Dynamically gain `MT_QUIRK_CONFIDENCE` (Linux
/// `mt_touch_input_mapping`, `hid-multitouch.c:814`, issue
/// #2807): Win8 classes gain the quirk when the descriptor
/// carries a Confidence usage; every other class keeps its
/// bundle unchanged.
pub fn quirks_with_confidence(
    quirks: MtQuirks,
    win8_class: bool,
    has_confidence_usage: bool,
) -> MtQuirks {
    if win8_class && has_confidence_usage {
        quirks | MtQuirks::CONFIDENCE
    } else {
        quirks
    }
}

/// Tool type for one contact (Linux `mt_process_slot`,
/// `hid-multitouch.c:1122`, issue #2807): under
/// `MT_QUIRK_CONFIDENCE` a non-confident contact is a palm
/// (`MT_TOOL_PALM`, reported via `ABS_MT_TOOL_TYPE` so
/// libinput can suppress it); otherwise it is a finger.
/// Classes without the quirk never report palm — for the
/// Goodix GT7868Q class (0x0018) Linux's palm path is
/// inactive, and this preserves that.
pub fn contact_tool_type(quirks: MtQuirks, confidence: bool) -> i32 {
    if quirks.contains(MtQuirks::CONFIDENCE) && !confidence {
        narf_input::mt::MT_TOOL_PALM
    } else {
        narf_input::mt::MT_TOOL_FINGER
    }
}

/// Quirk-driven slot computation, mirroring Linux
/// `mt_compute_slot` (`drivers/hid/hid-multitouch.c:1026-1045`
/// at v7.4-rc5). `num_received` is the count of contacts already
/// processed in this frame (the running index, not the wire
/// contact count). Returns `None` when the contact has no slot
/// under the class's rule — caller drops it, as Linux does when
/// `mt_compute_slot` returns out of range.
///
/// - `SLOT_IS_CONTACTID` → the contact id itself.
/// - `CYPRESS` → the contact id, except id 0 past the first
///   contact of the frame (`cypress_compute_slot`, `:259`).
/// - `SLOT_IS_CONTACTNUMBER` → `num_received`.
/// - `SLOT_IS_CONTACTID_MINUS_ONE` → the contact id minus one
///   (id 0 has no slot).
/// - none of the above → `None`, and the caller falls back to
///   its keyed first-free allocation (`input_mt_get_slot_by_key`).
///   Callers must distinguish that case from "a direct-slot rule
///   said no slot" by testing the quirk bits first (see
///   [`has_direct_slot_quirk`]).
///
/// The returned slot is always `< max_slots`.
pub(crate) fn compute_slot(
    quirks: MtQuirks,
    contact_id: u8,
    num_received: usize,
    max_slots: usize,
) -> Option<u8> {
    let slot: usize = if quirks.contains(MtQuirks::SLOT_IS_CONTACTID) {
        contact_id as usize
    } else if quirks.contains(MtQuirks::CYPRESS) {
        if contact_id == 0 && num_received > 0 {
            return None;
        }
        contact_id as usize
    } else if quirks.contains(MtQuirks::SLOT_IS_CONTACTNUMBER) {
        num_received
    } else if quirks.contains(MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE) {
        if contact_id == 0 {
            return None;
        }
        (contact_id - 1) as usize
    } else {
        return None;
    };
    if slot < max_slots {
        Some(slot as u8)
    } else {
        None
    }
}

/// Whether the class computes slots directly from the contact
/// (`SLOT_IS_CONTACTID`, `CYPRESS`, `SLOT_IS_CONTACTNUMBER`,
/// `SLOT_IS_CONTACTID_MINUS_ONE`) instead of the keyed
/// first-free allocation. A direct-slot class whose
/// [`compute_slot`] returns `None` drops the contact — it must
/// not fall back to first-free, or a Cypress id-0 contact would
/// land in slot 0 and corrupt the slot the previous contact
/// owns.
pub(crate) fn has_direct_slot_quirk(quirks: MtQuirks) -> bool {
    quirks.contains(MtQuirks::SLOT_IS_CONTACTID)
        || quirks.contains(MtQuirks::CYPRESS)
        || quirks.contains(MtQuirks::SLOT_IS_CONTACTNUMBER)
        || quirks.contains(MtQuirks::SLOT_IS_CONTACTID_MINUS_ONE)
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
    /// Right-button state (PTP Button 3) from the frame's FIRST
    /// packet, same first-packet rule as `button1`. `button1`
    /// itself is the OR of Button 1 and the external Button 2
    /// (Linux `MT_QUIRK_WIN8_PTP_BUTTONS` / `code--` mapping).
    pub button_right: bool,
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
    button_right: bool,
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
            button_right: false,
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
        button_right: bool,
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
            self.button_right = button_right;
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
            button_right: self.button_right,
            scan_time: self.scan_time,
        };
        self.expected = 0;
        self.received = 0;
        self.button1 = false;
        self.button_right = false;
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
    /// Button Type from `GET_FEATURE` at probe (issue #2801):
    /// clickpad vs pressurepad. The evdev caps publish it as
    /// `INPUT_PROP_BUTTONPAD` / `INPUT_PROP_PRESSUREPAD`
    /// (issue #2804); the pump does not branch on it.
    pub button_type: mt_features::ButtonType,
    pub profile: MtProfile,
    state: IrqSafeSpinLock<MtPumpState>,
    /// Sticky-finger release timer (Linux
    /// `struct mt_device::release_timer`). Armed by the pump
    /// after every frame while the class carries
    /// `STICKY_FINGERS` and slots are active; the callback
    /// releases every held contact.
    sticky_timer: Box<StickyTimer>,
}

/// The sticky-finger release timer, owned by [`MtDevice`]
/// (Linux `struct mt_device::release_timer`). The NVMe queue
/// timeout pattern: the `TimerList` is the first field
/// (`#[repr(C)]`) so the callback recovers this struct from the
/// `TimerRef`, and the back-pointer lets it reach the device.
/// The device deletes the timer synchronously in `Drop` before
/// it can be freed, so the callback never dereferences a dead
/// device (mirrors Linux `mt_remove` + `timer_shutdown_sync`,
/// upstream 2026-09).
#[repr(C)]
#[derive(Debug)]
struct StickyTimer {
    timer: TimerList,
    dev: AtomicPtr<MtDevice>,
}

/// The sticky-finger timer fired: release every held contact,
/// as Linux `mt_expired_timeout` → `mt_release_contacts`.
fn mt_sticky_timeout(t: TimerRef) {
    // SAFETY: only `StickyTimer` uses this callback; `timer` is
    // its first field (repr(C)), and the device it points at
    // deletes the timer synchronously in `Drop` before it is
    // freed.
    let st = unsafe { &*(t.as_ptr() as *const StickyTimer) };
    let dev = st.dev.load(Ordering::Acquire);
    if dev.is_null() {
        return;
    }
    // SAFETY: as above.
    unsafe { &*dev }.expire_sticky_fingers();
}

impl Drop for MtDevice {
    fn drop(&mut self) {
        // `timer_shutdown_sync`: refuse later arms and wait out
        // a running callback before the device memory goes away
        // (Linux `mt_remove`, upstream 2026-09).
        wheel::timer_shutdown_sync(&self.sticky_timer.timer);
    }
}

impl MtDevice {
    /// Build the device record with a fresh (unarmed) sticky
    /// timer, and install the timer's back-pointer once the
    /// `Arc` exists (the timer callback needs the device address;
    /// the device deletes the timer in `Drop` before it can be
    /// freed, so the pointer stays valid while the timer lives).
    fn new_bound(
        shape: MtShape,
        class: MtClass,
        quirks: MtQuirks,
        max_contacts: u8,
        button_type: mt_features::ButtonType,
        profile: MtProfile,
    ) -> Arc<Self> {
        // The slot table is the hard bound: a device admitted
        // with more contacts than MAX_SLOTS could never use the
        // excess slots (map_contact drops them), so clamp here
        // rather than advertise capacity the pump cannot serve
        // (issue #2800). Linux sizes its slot bitmap to
        // maxcontacts instead; raising MAX_SLOTS is the
        // follow-up if a >16-contact device is ever in scope.
        // Admission through the merged max-contacts policy
        // (issue #2800): class/device ceilings and the slot
        // capacity clamp are decided in one place, with the
        // source reported, instead of a silent clamp here.
        let max_contacts =
            crate::hid_mt_max_contacts::admit_max_contacts(Some(max_contacts as u16), None)
                .admitted
                .clamp(1, MAX_SLOTS as u16) as u8;
        let dev = Arc::new(MtDevice {
            shape,
            class,
            quirks,
            max_contacts,
            button_type,
            profile,
            state: IrqSafeSpinLock::new(MtPumpState::new()),
            sticky_timer: Box::new(StickyTimer {
                timer: TimerList::new(mt_sticky_timeout, 0),
                dev: AtomicPtr::new(core::ptr::null_mut()),
            }),
        });
        dev.sticky_timer
            .dev
            .store(Arc::as_ptr(&dev) as *mut MtDevice, Ordering::Release);
        dev
    }

    /// Construct an [`MtDevice`] from a parsed descriptor. Returns
    /// `None` if no MT shape was detected — caller falls back to
    /// the legacy single-touch path. The shape is the first one
    /// [`MtShape::detect`] finds (TouchPad wins over TouchScreen);
    /// a device exposing both collections needs one attach per
    /// shape via [`MtDevice::attach_shape`]. `features` carries
    /// the probe-time `GET_FEATURE` values (issue #2801); pass
    /// [`mt_features::MtFeatureValues::default()`] when the
    /// transport did not issue the feature fetch.
    pub fn attach(
        d: &ReportDescriptor,
        class: MtClass,
        features: &mt_features::MtFeatureValues,
    ) -> Option<Arc<Self>> {
        let shape = MtShape::detect(d)?;
        Self::attach_shape(d, class, shape, features)
    }

    /// Construct an [`MtDevice`] selecting the class from the
    /// VID/PID device-id table (issue #2800, Linux
    /// `mt_devices[]` driver_data), falling back to the
    /// caller's generic class for unknown ids. An Apple
    /// Touch Bar descriptor shape (issue #2800,
    /// `hid_mt_apple_touchbar`) selects the Apple class
    /// when the table has no row, so the transducer-index
    /// profile is not forced through the Win8 bundle.
    pub fn attach_for_device(
        d: &ReportDescriptor,
        vendor: u16,
        product: u16,
        fallback: MtClass,
        features: &mt_features::MtFeatureValues,
    ) -> Option<Arc<Self>> {
        let mut class = mt_class_for_device(vendor, product, fallback);
        if class == fallback {
            // Real descriptor usages, not assumed ones: the
            // Touch Bar shape is decided from the parsed
            // fields (Digitizer-page usages present).
            use crate::hid_mt_apple_touchbar as tb;
            let has = |usage: u16| {
                d.fields.iter().any(|f| {
                    f.usages
                        .iter()
                        .any(|&(page, id)| page == tb::USAGE_PAGE_DIGITIZER && id == usage)
                })
            };
            let usages = tb::DescriptorUsages {
                vendor,
                product,
                has_tip_switch: has(tb::USAGE_TIP_SWITCH),
                has_contact_id: has(tb::USAGE_CONTACT_ID),
                has_transducer_index: has(tb::USAGE_TRANSDUCER_INDEX),
                has_touch: has(tb::USAGE_TOUCH),
                has_x: d
                    .fields
                    .iter()
                    .any(|f| f.usages.iter().any(|&(_, id)| id == tb::USAGE_X)),
                has_y: d
                    .fields
                    .iter()
                    .any(|f| f.usages.iter().any(|&(_, id)| id == tb::USAGE_Y)),
                max_transducer_index: 0,
            };
            if matches!(
                tb::detect_mt_profile(&usages),
                tb::MtDetection::AppleTouchBar { .. }
            ) {
                class = MtClass::Apple;
            }
        }
        Self::attach(d, class, features)
    }

    /// Construct an [`MtDevice`] for an explicitly requested shape.
    /// Returns `None` when the descriptor carries no profile for
    /// that shape (no PTP profile for `TouchPad`, no touchscreen
    /// profile for `TouchScreen`). Lets one device bind one
    /// `MtDevice` per digitizer collection it exposes instead of
    /// only the first shape [`MtShape::detect`] finds.
    pub fn attach_shape(
        d: &ReportDescriptor,
        class: MtClass,
        shape: MtShape,
        features: &mt_features::MtFeatureValues,
    ) -> Option<Arc<Self>> {
        let entry = lookup_class(class);
        let class_max = if entry.max_contacts > 0 {
            Some(entry.max_contacts)
        } else {
            None
        };
        match shape {
            MtShape::TouchPad => {
                let p = ptp::detect(d)?;
                let max_contacts = mt_features::resolve_max_contacts_wire(
                    &p,
                    d,
                    class_max,
                    features.wire_max_contacts,
                );
                let quirks = quirks_with_confidence(
                    entry.quirks,
                    class.is_win8_ptp(),
                    p.contacts.iter().any(|c| c.confidence.is_some()),
                );
                Some(Self::new_bound(
                    shape,
                    class,
                    quirks,
                    max_contacts,
                    features.button_type,
                    MtProfile::Pad(p),
                ))
            }
            MtShape::TouchScreen => {
                let p = touchscreen::detect(d)?;
                // Same precedence as the touchpad path (class >
                // wire > descriptor list > default), without a
                // `PtpProfile` to feed `resolve_max_contacts`.
                let max_contacts = if let Some(m) = class_max.filter(|&m| m > 0) {
                    m.min(mt_features::HARD_MAX_CONTACTS)
                } else if let Some(w) = features.wire_max_contacts.filter(|&w| w > 0) {
                    w.min(mt_features::HARD_MAX_CONTACTS)
                } else if p.contacts_max > 0 {
                    (p.contacts_max as u32).clamp(1, mt_features::HARD_MAX_CONTACTS as u32) as u8
                } else {
                    mt_features::DEFAULT_MAX_CONTACTS
                };
                Some(Self::new_bound(
                    shape,
                    class,
                    entry.quirks,
                    max_contacts,
                    features.button_type,
                    MtProfile::Screen(p),
                ))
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
            decoded.button1 || decoded.button2,
            decoded.button3,
            &decoded.contacts,
            &active_ids,
        );
        let mut emitted = 0usize;
        for f in &frames {
            st.last_frame_scan_time = f.scan_time;
            emitted += emit_ptp_frame(self, &mut st, f);
        }
        self.arm_sticky_timer(&st);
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
            false,
            &decoded.contacts,
            &active_ids,
        );
        let mut emitted = 0usize;
        for f in &frames {
            emitted += emit_screen_frame(self, &mut st, f);
        }
        self.arm_sticky_timer(&st);
        emitted
    }

    /// Release every held contact (Linux `mt_release_contacts`,
    /// `drivers/hid/hid-multitouch.c:2073` at v7.4-rc5). Called by
    /// the sticky-finger timer when no report arrived within
    /// [`STICKY_FINGERS_TIMEOUT_MS`], and directly by tests (the
    /// wheel never fires in the host harness). Emits one `Up`
    /// per held slot on the global ring. Returns the number of
    /// contacts released.
    pub(crate) fn expire_sticky_fingers(&self) -> usize {
        self.release_contacts()
    }

    /// Release every held contact and reset button/tool state
    /// (Linux `mt_release_contacts` + the `left_button_state = 0`
    /// reset in `mt_sync_frame`, `hid-multitouch.c:2073`/`:2010`
    /// at v7.4-rc5). The reset/resume and unregister paths call
    /// this so contacts the firmware dropped across a reset do
    /// not stay allocated and a button held at suspend does not
    /// stick (issues #2804/#2805/#2806). Emits one `Up` per held
    /// slot, a buttons-released `PointerEvent` when a button was
    /// down, and the `BTN_TOUCH`/`BTN_TOOL_*` falling edges.
    /// Returns the number of contacts released.
    pub fn release_contacts(&self) -> usize {
        let mut st = self.state.lock();
        let held: Vec<(u8, u8)> = st
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.contact_id.map(|c| (i as u8, c)))
            .collect();
        let mut released = 0usize;
        for (slot, cid) in held {
            push_release_event(slot, cid);
            st.release(cid);
            released += 1;
        }
        if st.last_left || st.last_right {
            let _ = push_global(InputEvent::Pointer(PointerEvent {
                dx: 0,
                dy: 0,
                buttons: PointerButtons::EMPTY,
            }));
            st.last_left = false;
            st.last_right = false;
            MT_BUTTON_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
        }
        emit_tool_keys(&mut st, self.shape == MtShape::TouchPad);
        released
    }

    /// Re-arm (or disarm) the sticky-finger timer after a frame,
    /// mirroring Linux `mt_touch_report` (`:1399-1406`): while the
    /// class carries `STICKY_FINGERS` and slots are active, the
    /// timer fires [`STICKY_FINGERS_TIMEOUT_MS`] after this frame;
    /// with no active slots it is deleted. Classes without the
    /// quirk never arm it.
    fn arm_sticky_timer(&self, state: &MtPumpState) {
        if !self.quirks.contains(MtQuirks::STICKY_FINGERS) {
            return;
        }
        if state.any_active() {
            let expires = wheel::jiffies() + wheel::msecs_to_jiffies(STICKY_FINGERS_TIMEOUT_MS);
            // SAFETY: the timer lives in a `Box` inside this
            // device, which deletes it synchronously in `Drop`
            // before it is freed.
            unsafe {
                wheel::mod_timer(&self.sticky_timer.timer, expires);
            }
        } else {
            wheel::del_timer(&self.sticky_timer.timer);
        }
    }

    /// Whether the sticky-finger timer is currently armed. Test
    /// helper; not used at runtime.
    #[doc(hidden)]
    pub fn sticky_timer_pending(&self) -> bool {
        self.sticky_timer.timer.is_pending()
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
    let hovering = dev.quirks.contains(MtQuirks::HOVERING);

    // Per-contact processing.
    let n = frame.contacts.len().min(dev.max_contacts as usize);
    // Contacts already processed in this frame (Linux
    // `app->num_received`): drives `SLOT_IS_CONTACTNUMBER` slot
    // computation. Invalid and slot-less contacts count (Linux
    // returns 0 for them); duplicates do not (`-EAGAIN`).
    let mut num_received = 0usize;
    for c in frame.contacts.iter().take(n) {
        let valid = is_contact_valid(dev.quirks, c.tip_switch, c.in_range, c.confidence);
        let cid = c.contact_id;

        // Invalid contacts are skipped, not released (Linux
        // `mt_process_slot` returns 0 early): the slot stays
        // until an explicit release, or the `NOT_SEEN_MEANS_UP`
        // sweep below drops it for not being seen this frame.
        if !valid {
            num_received += 1;
            continue;
        }

        // Linux `mt_process_slot`: `active = tip || inrange`
        // (in-range only when the class carries `HOVERING`), and
        // `ABS_MT_DISTANCE = !tip`. A hovering contact keeps its
        // slot alive; it is never released for hovering.
        let active = c.tip_switch || (hovering && c.in_range);
        let distance = if c.tip_switch { 0 } else { 1 };
        if active {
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
            let slot = match state.map_contact(cid, dev.quirks, num_received, dev.max_contacts) {
                Some(s) => s,
                None => {
                    num_received += 1;
                    continue;
                }
            };
            if contact_tool_type(dev.quirks, c.confidence) == narf_input::mt::MT_TOOL_PALM {
                state.palm_slots |= 1u32 << slot;
            }
            let st = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            push_touch_for_ptp(dev, slot, cid, c, st, distance);
            emitted += 1;
        } else if let Some(slot) = state.slot_of(cid) {
            // Tip Switch dropped and not hovering → release.
            push_touch_for_ptp(dev, slot, cid, c, TouchState::Up, 0);
            state.release(cid);
            emitted += 1;
        }
        num_received += 1;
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
    // without a synthetic motion event. `frame.button1` is
    // Button 1 OR the external Button 2 (Linux
    // `MT_QUIRK_WIN8_PTP_BUTTONS`); Button 3 rides
    // `PointerButtons::RIGHT` (`BTN_RIGHT`).
    if frame.button1 != state.last_left || frame.button_right != state.last_right {
        let mut buttons = PointerButtons::EMPTY;
        if frame.button1 {
            buttons |= PointerButtons::LEFT;
        }
        if frame.button_right {
            buttons |= PointerButtons::RIGHT;
        }
        let _ = push_global(InputEvent::Pointer(PointerEvent {
            dx: 0,
            dy: 0,
            buttons,
        }));
        state.last_left = frame.button1;
        state.last_right = frame.button_right;
        MT_BUTTON_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
        emitted += 1;
    }

    emitted += state.commit_frame(true);
    let _ = push_global(InputEvent::TouchFrameEnd);
    emitted += 1;

    // One completed frame = one logical report.
    MT_REPORTS_DECODED.fetch_add(1, Ordering::Relaxed);
    emitted
}

/// Emit one completed touchscreen frame: absolute `ABS_X/ABS_Y`
/// for the first active contact plus Slot-Protocol-B for every
/// contact. Count-keyed only (no Scan Time on this path); the
/// accumulator still assembles multi-packet frames and completes
/// 0-count sentinels. The `NOT_SEEN_MEANS_UP` sweep, hover, and
/// quirk slot computation match the PTP path (issue #2803).
fn emit_screen_frame(
    dev: &MtDevice,
    state: &mut MtPumpState,
    frame: &CompletedFrame<narf_hid::touchscreen::DecodedTouchContact>,
) -> usize {
    state.begin_frame();
    let mut emitted = 0usize;
    let hovering = dev.quirks.contains(MtQuirks::HOVERING);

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
    let mut num_received = 0usize;
    for c in frame.contacts.iter().take(n) {
        let valid = is_contact_valid(dev.quirks, c.tip_switch, c.in_range, c.confidence);
        let cid = c.contact_id;

        // Invalid contacts are skipped, not released (Linux
        // `mt_process_slot` returns 0 early) — see the PTP path.
        if !valid {
            num_received += 1;
            continue;
        }

        // `active = tip || inrange` under `HOVERING`, else tip
        // alone (Linux `mt_process_slot`); `distance = !tip`.
        let active = c.tip_switch || (hovering && c.in_range);
        let distance = if c.tip_switch { 0 } else { 1 };

        // Per-spec for INPUT_MT_DIRECT: emit absolute X/Y on the
        // *first* active contact so a window-system "shadow"
        // cursor can ride contact 0 without re-deriving from MT.
        // Linux `mt_allocate_application` (hid-multitouch.c:635-637)
        // sets INPUT_MT_DIRECT for touchscreens; that flag drives
        // the same per-contact-0 ABS_X/ABS_Y emission. NOTE the
        // task spec says "PTP variant uses slot B" — read as "the
        // touchpad path goes through slot-B only"; touchscreens
        // emit absolute too. A hovering first contact drives the
        // shadow too (Linux pointer emulation counts every slot
        // with a tracking id, hovering included).
        if active && !primary_emitted {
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

        if active {
            let was_active = state.slot_of(cid).is_some();
            // `IGNORE_DUPLICATES`: same one-emission-per-frame rule
            // as the PTP path.
            if dev.quirks.contains(MtQuirks::IGNORE_DUPLICATES)
                && was_active
                && state.slot_seen_this_frame(cid)
            {
                continue;
            }
            let slot = match state.map_contact(cid, dev.quirks, num_received, dev.max_contacts) {
                Some(s) => s,
                None => {
                    num_received += 1;
                    continue;
                }
            };
            if contact_tool_type(dev.quirks, c.confidence) == narf_input::mt::MT_TOOL_PALM {
                state.palm_slots |= 1u32 << slot;
            }
            let st = if was_active {
                TouchState::Move
            } else {
                TouchState::Down
            };
            push_touch_for_screen(slot, cid, c, st, distance, x_min, x_max, y_min, y_max);
            emitted += 1;
        } else if let Some(slot) = state.slot_of(cid) {
            push_touch_for_screen(slot, cid, c, TouchState::Up, 0, x_min, x_max, y_min, y_max);
            state.release(cid);
            emitted += 1;
        }
        num_received += 1;
    }

    // `NOT_SEEN_MEANS_UP`: same end-of-frame sweep as the PTP
    // path — a contact the frame did not see is released.
    if dev.quirks.contains(MtQuirks::NOT_SEEN_MEANS_UP) {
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

    emitted += state.commit_frame(false);
    let _ = push_global(InputEvent::TouchFrameEnd);
    emitted += 1;

    // One completed frame = one logical report.
    MT_REPORTS_DECODED.fetch_add(1, Ordering::Relaxed);
    emitted
}

/// `BTN_TOUCH` + `BTN_TOOL_FINGER`..`BTN_TOOL_QUINTTAP` edges
/// from live-slot activity (Linux `input_mt_sync_frame`,
/// `drivers/input/input-mt.c`; issues #2804/#2808). The evdev
/// emitter already derives the same keys for its node
/// (`MtEvdevState::dispatch_frame`); this is the class pump's
/// global-ring half, which previously emitted neither. Tool
/// keys are touchpad-only (a touchscreen declares `BTN_TOUCH`
/// but no finger-count keys); more than five live contacts
/// reports no tool key, matching the evdev emitter. Returns
/// the number of events pushed.
fn emit_tool_keys(state: &mut MtPumpState, touchpad: bool) -> usize {
    // Finger count excludes palm-classified slots (#2807):
    // palms carry ABS_MT_TOOL_TYPE=MT_TOOL_PALM, not a
    // finger-count button. The decision saturates at
    // QUINTTAP for >5 fingers (Linux
    // `input_mt_report_finger_count`, `hid_mt_btn_tool`).
    let live = state.live_mask();
    let count = (live & !state.palm_slots).count_ones();
    let prev = u32::from(state.last_finger_count);
    state.last_finger_count = count.min(u32::from(u8::MAX)) as u8;
    let mut emitted = 0usize;
    if (count > 0) != (prev > 0) {
        let _ = push_global(InputEvent::Button(ButtonEvent {
            code: btn::BTN_TOUCH,
            pressed: count > 0,
        }));
        MT_BUTTON_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
        emitted += 1;
    }
    if touchpad {
        let commit = state.btn_tool.commit(count);
        for (button, pressed) in [(commit.release, false), (commit.press, true)] {
            if let Some(button) = button {
                let _ = push_global(InputEvent::Button(ButtonEvent {
                    code: button.evdev_code(),
                    pressed,
                }));
                MT_BUTTON_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
                emitted += 1;
            }
        }
    }
    emitted
}

/// `ABS_MT_ORIENTATION` from contact geometry (Linux
/// `mt_process_slot`, issue #2808): 1 when the contact is
/// wider than tall, 0 otherwise, flipped by the class
/// `ORIENTATION_INVERT` quirk. Missing geometry reports
/// 0 — never an invented orientation.
pub fn mt_orientation(width: Option<i32>, height: Option<i32>, invert: bool) -> i32 {
    let (Some(w), Some(h)) = (width, height) else {
        return 0;
    };
    let orientation = i32::from(w > h);
    if invert {
        1 - orientation
    } else {
        orientation
    }
}

fn push_touch_for_ptp(
    dev: &MtDevice,
    slot: u8,
    contact_id: u8,
    c: &narf_hid::ptp::DecodedContact,
    state: TouchState,
    distance: i32,
) {
    let pressure = c.pressure.unwrap_or(0);
    let tracking_id = match state {
        TouchState::Up => None,
        _ => Some(contact_id as i32),
    };
    let (x_range, y_range) = match &dev.profile {
        MtProfile::Pad(p) => (
            p.contacts
                .first()
                .and_then(|f| f.x.as_ref())
                .map(|f| (f.logical_min, f.logical_max)),
            p.contacts
                .first()
                .and_then(|f| f.y.as_ref())
                .map(|f| (f.logical_min, f.logical_max)),
        ),
        MtProfile::Screen(_) => (None, None),
    };
    let mut x = x_range.map_or(c.x, |(lo, hi)| {
        TouchEvent::normalise_axis(c.x, lo, hi) as i32
    });
    let mut y = y_range.map_or(c.y, |(lo, hi)| {
        TouchEvent::normalise_axis(c.y, lo, hi) as i32
    });
    if dev.quirks.contains(MtQuirks::X_INVERT) {
        x = 65535 - x;
    }
    if dev.quirks.contains(MtQuirks::Y_INVERT) {
        y = 65535 - y;
    }
    let (touch_major, touch_minor) = match (c.width, c.height) {
        (Some(w), Some(h)) => (w.max(h), w.min(h)),
        (Some(w), None) => (w, 0),
        (None, Some(h)) => (h, 0),
        (None, None) => (0, 0),
    };
    let orientation = mt_orientation(
        c.width,
        c.height,
        dev.quirks.contains(MtQuirks::ORIENTATION_INVERT)
            != (dev.quirks.contains(MtQuirks::X_INVERT) != dev.quirks.contains(MtQuirks::Y_INVERT)),
    );
    let _ = push_global(InputEvent::Touch(TouchEvent {
        slot,
        tracking_id,
        id: contact_id as u16,
        x,
        y,
        pressure,
        state,
        distance,
        touch_major,
        touch_minor,
        orientation,
    }));
    MT_TOUCH_EVENTS_EMITTED.fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn push_touch_for_screen(
    slot: u8,
    contact_id: u8,
    c: &narf_hid::touchscreen::DecodedTouchContact,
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
        distance,
        touch_major: 0,
        touch_minor: 0,
        orientation: 0,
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
        distance: 0,
        touch_major: 0,
        touch_minor: 0,
        orientation: 0,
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
            "  hid-multitouch: class table loaded ({} entries, MAX_SLOTS={})",
            class_table_len(),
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
            $($(#[$flag_attr:meta])* const $flag:ident = $value:expr;)*
        }
    ) => {
        $(#[$outer])*
        #[derive(Copy, Clone, Default, PartialEq, Eq, Hash)]
        #[repr(transparent)]
        pub struct $name(pub $repr);

        impl $name {
            pub const EMPTY: Self = Self(0);
            $($(#[$flag_attr])* pub const $flag: Self = Self($value);)*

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
            width: None,
            height: None,
        });
    }
    PtpDecoded {
        contacts: decoded,
        contact_count,
        scan_time,
        button1,
        button2: false,
        button3: false,
    }
}

/// Flags-aware synthetic-`PtpDecoded` builder: each tuple is
/// `(contact_id, tip_switch, in_range, confidence, x, y)`, so
/// hover (`tip=false, in_range=true`) and confidence-gating
/// tests can build frames the tuple builder cannot express.
/// Scan Time is 0 and Contact Count is the tuple count.
#[doc(hidden)]
pub fn __build_ptp_decoded_flags_for_test(
    contacts: &[(u8, bool, bool, bool, i32, i32)],
    button1: bool,
) -> PtpDecoded {
    use narf_hid::ptp::DecodedContact;
    let mut decoded = Vec::with_capacity(contacts.len());
    for &(cid, tip, in_range, confidence, x, y) in contacts {
        decoded.push(DecodedContact {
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
    PtpDecoded {
        contacts: decoded,
        contact_count: n,
        scan_time: 0,
        button1,
        button2: false,
        button3: false,
    }
}

/// Build a synthetic `DecodedTouchReport` for the touchscreen smoke
/// pump tests.
#[doc(hidden)]
pub fn __build_screen_decoded_for_test(contacts: &[(u8, bool, i32, i32)]) -> DecodedTouchReport {
    __build_screen_decoded_full_for_test(contacts, contacts.len() as u8)
}

/// Flags-aware synthetic-`DecodedTouchReport` builder: each tuple
/// is `(contact_id, tip_switch, in_range, confidence, x, y)`.
/// Contact Count is the tuple count.
#[doc(hidden)]
pub fn __build_screen_decoded_flags_for_test(
    contacts: &[(u8, bool, bool, bool, i32, i32)],
) -> DecodedTouchReport {
    use narf_hid::touchscreen::DecodedTouchContact;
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
            width: None,
            height: None,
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
    MtDevice::new_bound(
        MtShape::TouchPad,
        class,
        entry.quirks,
        max,
        mt_features::ButtonType::default(),
        MtProfile::Pad(p),
    )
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
    MtDevice::new_bound(
        MtShape::TouchScreen,
        class,
        entry.quirks,
        max,
        mt_features::ButtonType::default(),
        MtProfile::Screen(p),
    )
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

/// One VID/PID row of the device-id table (issue #2800):
/// Linux `mt_devices[]` maps a USB/I2C id to a class via
/// `driver_data`; NARF `attach` took the class as a bare
/// parameter with nothing in-tree able to pick it. Rows are
/// added only with a grounded Linux entry; unknown ids fall
/// back to the caller's generic class (Linux generic
/// `MT_CLS_DEFAULT` / `MT_CLS_WIN_8` probe fallback).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MtDeviceId {
    pub vendor: u16,
    pub product: u16,
    pub class: MtClass,
}

/// Grounded rows: Goodix GT7868Q (27c6:01e8/01e9) is the
/// Win8 force-multi-input NSMU class (see the class table).
pub const MT_DEVICE_IDS: &[MtDeviceId] = &[
    MtDeviceId {
        vendor: 0x27c6,
        product: 0x01e8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    MtDeviceId {
        vendor: 0x27c6,
        product: 0x01e9,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
];

/// Class for one device id, or `fallback` when no row
/// matches (never an invented vendor class).
pub fn mt_class_for_device(vendor: u16, product: u16, fallback: MtClass) -> MtClass {
    MT_DEVICE_IDS
        .iter()
        .find(|row| row.vendor == vendor && row.product == product)
        .map(|row| row.class)
        .unwrap_or(fallback)
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2800_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_hid_mt_device_id_table() -> TestResult {
        if mt_class_for_device(0x27c6, 0x01e8, MtClass::Default) != MtClass::Win8ForceMultiInputNsmu
            || mt_class_for_device(0x27c6, 0x01e9, MtClass::Win8)
                != MtClass::Win8ForceMultiInputNsmu
        {
            return TestResult::Fail("GT7868Q ids must select their class");
        }
        if mt_class_for_device(0x1234, 0x5678, MtClass::Win8) != MtClass::Win8
            || mt_class_for_device(0x27c6, 0x9999, MtClass::Default) != MtClass::Default
        {
            return TestResult::Fail("unknown ids must keep the generic fallback");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/hid-mt", smoke_hid_mt_device_id_table);
}

/// Frame-boundary decision (issue #2808): Linux
/// `mt_sync_frame` emits `input_mt_sync_frame` +
/// `MSC_TIMESTAMP` + `input_sync` exactly once per frame
/// that changed something. A frame with no dirty slot and
/// no pending-palm release emits no sync (consumers must
/// not see empty frames); a pending-palm-only frame still
/// syncs so the deferred liftoff lands in its own frame.
pub fn mt_frame_sync_due(dirty_slots: u32, pending_palm_slots: u32) -> bool {
    dirty_slots != 0 || pending_palm_slots != 0
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2808_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_hid_mt_frame_sync_due() -> TestResult {
        if mt_frame_sync_due(0, 0)
            || !mt_frame_sync_due(0b1, 0)
            || !mt_frame_sync_due(0, 0b10)
            || !mt_frame_sync_due(0b1, 0b10)
        {
            return TestResult::Fail("sync iff dirty or pending-palm slots exist");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/hid-mt", smoke_hid_mt_frame_sync_due);
}

/// Pending-palm slot mask transition (issue #2807): Linux
/// `mt_process_slot` splits a previously-valid contact that
/// goes non-confident and inactive into an active-palm event
/// plus a deferred liftoff in `pending_palm_slots`, released
/// after the frame sync (`mt_release_pending_palms`). This
/// is the mask half: such a slot joins the pending set, a
/// slot that is confident again leaves it, and slots at or
/// beyond the table width never enter it.
pub fn pending_palm_next(
    mask: u32,
    slot: u8,
    was_valid: bool,
    confident: bool,
    active: bool,
) -> u32 {
    if slot >= 32 {
        return mask;
    }
    let bit = 1u32 << slot;
    if was_valid && !confident && !active {
        mask | bit
    } else if confident {
        mask & !bit
    } else {
        mask
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2807_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_hid_mt_pending_palm_mask() -> TestResult {
        if pending_palm_next(0, 3, true, false, false) != 0b1000
            || pending_palm_next(0, 3, false, false, false) != 0
            || pending_palm_next(0, 3, true, false, true) != 0
        {
            return TestResult::Fail("only valid->non-confident+inactive defers");
        }
        if pending_palm_next(0b1000, 3, true, true, true) != 0
            || pending_palm_next(0b1000, 40, true, false, false) != 0b1000
        {
            return TestResult::Fail("confident clears; out-of-range slot is ignored");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/hid-mt", smoke_hid_mt_pending_palm_mask);
}
