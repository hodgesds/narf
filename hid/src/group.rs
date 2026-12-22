// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID device-group assignment from a parsed report descriptor.
//!
//! Linux assigns every HID device to a *group* before driver
//! matching (`drivers/hid/hid-core.c::hid_scan_report`, called
//! from `hid_add_device` via `hid_set_group`; device IDs match a
//! driver only when `id->group == HID_GROUP_ANY || id->group ==
//! hdev->group`, `hid-core.c:2237`). The group is derived purely
//! from the report descriptor's usages plus the descriptor
//! VID:PID — never from the ACPI `_HID` string or any bus
//! enumeration label. [`scan_group`] is a semantic port of that
//! scan (Linux `torvalds/linux` v7.4-rc5 @ fe6ff8d5,
//! `drivers/hid/hid-core.c:843-998`, `include/linux/hid.h` for the
//! constants); no Linux C code is copied.
//!
//! What the scan decides, in Linux's order:
//!
//! - Default [`HidGroup::Generic`].
//! - Any non-constant `Input` usage `HID_DG_CONTACTID`
//!   (Digitizer page, usage `0x51`) → [`HidGroup::Multitouch`].
//! - A Win8 multitouch Feature usage (`0xff0000c5` with report
//!   count 256 / size 8, or `0xff0000c6` with count 1 / size 8)
//!   on a Multitouch device → [`HidGroup::MultitouchWin8`].
//! - A Sensor-page (`0x20`) Physical or Application collection
//!   → [`HidGroup::SensorHub`].
//! - A Generic-Desktop Pointer usage at a collection open and a
//!   usage page `>= 0xFF00` at a collection open set the
//!   `GD_POINTER` / `VENDOR_SPECIFIC` scan flags; a Synaptics
//!   device still in the Generic group with both flags set →
//!   [`HidGroup::Rmi`] (hid-rmi owns it, not hid-generic).
//! - A Google-vendor (`0xFFD1`) usage `0x0001` at a collection
//!   open → [`HidGroup::Vivaldi`]; any Wacom VID →
//!   [`HidGroup::Wacom`].
//!
//! Deliberate omissions vs Linux:
//!
//! - The Microsoft Power Cover exception (`045e:07da` Multitouch
//!   → Generic, `hid-core.c:872-875`) is not ported: it depends
//!   on the interleaved order of collection opens vs ContactID
//!   inputs, which the parsed [`ReportDescriptor`] does not
//!   preserve (fields and collection opens are separate ordered
//!   lists), so its position-dependent behaviour cannot be
//!   reproduced faithfully. The device is a keyboard cover,
//!   outside the touchpad / touchscreen scope of this scan.
//! - The SensorHub branch reads the parser's
//!   `has_sensor_collection` flag, which Linux's
//!   `hid_scan_collection()` keys on the global Usage Page in
//!   force at the Collection open plus the collection kind —
//!   so a sensor collection opened with no pending Usage is
//!   still caught, unlike the per-Usage collection list.
//! - Scan order: Linux interleaves field and collection
//!   processing in descriptor order; this port scans fields
//!   first, then collection opens. The final group agrees with
//!   Linux whenever a device carries at most one of {ContactID
//!   input, Sensor-page collection} — true of every real
//!   touchpad, touchscreen, sensor hub, and RMI device — and
//!   only a descriptor mixing both could order-depend.
//!
//! Consumers: the i2c-HID pump computes the group once the
//! report descriptor is parsed and routes on it — RMI sessions
//! only for [`HidGroup::Rmi`], hid-multitouch attach only for
//! [`HidGroup::Multitouch`] / [`HidGroup::MultitouchWin8`]
//! (issue #2822). The pad-vs-screen split inside the
//! multitouch group comes from the descriptor's top-level
//! Application usage (Digitizer TouchPad `0x05` vs TouchScreen
//! `0x04`), never from the ACPI `_HID` — so a `GDIX*`
//! touchscreen takes the touchscreen path and a Goodix PTP
//! touchpad takes the PTP path by descriptor alone.

use crate::descriptor::{FieldFlags, FieldKind, ReportDescriptor};
use crate::usage::{digitizer, generic_desktop};

/// HID device groups (Linux `include/linux/hid.h:430-443`).
///
/// Only the groups `hid_scan_report` can assign are listed;
/// driver-assigned groups (Steam, Logitech DJ, …) are out of
/// scope for this scan.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HidGroup {
    /// `HID_GROUP_GENERIC` (0x0001) — the default; hid-generic
    /// owns the device.
    Generic,
    /// `HID_GROUP_MULTITOUCH` (0x0002) — a ContactID input
    /// usage was seen; hid-multitouch owns the device.
    Multitouch,
    /// `HID_GROUP_SENSOR_HUB` (0x0003) — a Sensor-page
    /// Physical/Application collection was seen.
    SensorHub,
    /// `HID_GROUP_MULTITOUCH_WIN_8` (0x0004) — Multitouch plus
    /// the Win8 Feature-usage signature; a Precision Touchpad.
    MultitouchWin8,
    /// `HID_GROUP_RMI` (0x0100) — Synaptics vendor-specific
    /// pointer device; hid-rmi owns it.
    Rmi,
    /// `HID_GROUP_WACOM` (0x0101) — any Wacom VID.
    Wacom,
    /// `HID_GROUP_VIVALDI` (0x0105) — Google-vendor usage
    /// `0x0001` at a collection open.
    Vivaldi,
}

impl HidGroup {
    /// `true` for the two groups hid-multitouch binds
    /// (`HID_GROUP_MULTITOUCH`, `HID_GROUP_MULTITOUCH_WIN_8`).
    pub fn is_multitouch(self) -> bool {
        matches!(self, HidGroup::Multitouch | HidGroup::MultitouchWin8)
    }
}

/// Win8 multitouch Feature usages (Linux
/// `hid-core.c:853-859`, `hid_scan_feature_usage`): the usage
/// value is the full 32-bit `(page << 16) | id`.
const WIN8_FEATURE_USAGE_C5: (u16, u16) = (0xFF00, 0x00C5);
const WIN8_FEATURE_USAGE_C6: (u16, u16) = (0xFF00, 0x00C6);

/// First vendor-specific usage page (Linux `HID_UP_MSVENDOR`,
/// `hid.h:165`): any collection usage page at or above this
/// sets the `VENDOR_SPECIFIC` scan flag.
const VENDOR_PAGE_FLOOR: u16 = 0xFF00;

/// Google vendor usage page (Linux `HID_UP_GOOGLEVENDOR`,
/// `hid.h:173`).
const GOOGLE_VENDOR_PAGE: u16 = 0xFFD1;
/// Vivaldi usage on the Google vendor page (Linux
/// `hid-core.c:887-892`: `HID_UP_GOOGLEVENDOR | 0x0001`).
const GOOGLE_VENDOR_VIVALDI_USAGE: u16 = 0x0001;

/// Wacom vendor ID (Linux `USB_VENDOR_ID_WACOM`,
/// `hid-ids.h:1598`).
const VENDOR_WACOM: u16 = 0x056A;
/// Synaptics vendor ID (Linux `USB_VENDOR_ID_SYNAPTICS`,
/// `hid-ids.h:1461`).
const VENDOR_SYNAPTICS: u16 = 0x06CB;

/// Assign a HID device group from a parsed report descriptor
/// plus the descriptor VID:PID — Linux
/// `hid_scan_report` (`drivers/hid/hid-core.c:934-998`,
/// v7.4-rc5), ported to the parsed [`ReportDescriptor`].
///
/// `vendor` / `product` are the HID descriptor's `wVendorID` /
/// `wProductID` (what Linux reads from the HID descriptor in
/// `i2c_hid_fetch_hid_descriptor`), not the ACPI `_HID`.
pub fn scan_group(d: &ReportDescriptor, vendor: u16, _product: u16) -> HidGroup {
    let mut group = HidGroup::Generic;
    let mut mt_win8 = false;
    let mut vendor_specific = false;
    let mut gd_pointer = false;

    // `hid_scan_input_usage` / `hid_scan_feature_usage`, over the
    // parsed fields. Linux scans only non-constant Input items
    // for ContactID, and only Feature items for the Win8 usages.
    for f in &d.fields {
        match f.kind {
            FieldKind::Input => {
                if f.flags.contains(FieldFlags::CONSTANT) {
                    continue;
                }
                if f.as_linux.usage_ranges.iter().any(|&(p, first, last)| {
                    p == digitizer::PAGE && (first..=last).contains(&digitizer::CONTACT_ID)
                }) {
                    group = HidGroup::Multitouch;
                }
            }
            FieldKind::Feature => {
                for &(p, u) in &f.usages {
                    if (p, u) == WIN8_FEATURE_USAGE_C5
                        && f.report_count == 256
                        && f.report_size == 8
                    {
                        mt_win8 = true;
                    }
                    if (p, u) == WIN8_FEATURE_USAGE_C6 && f.report_count == 1 && f.report_size == 8
                    {
                        mt_win8 = true;
                    }
                }
            }
            FieldKind::Output => {}
        }
    }

    // `hid_scan_collection`, over every Usage pending at each
    // collection open (`d.collections`, in declaration order).
    // The SensorHub signal is the parser's
    // `has_sensor_collection` flag, not this loop: Linux keys it
    // on the *global* Usage Page in force at the Collection open
    // plus the collection kind, which the per-Usage list cannot
    // express.
    if d.has_sensor_collection {
        group = HidGroup::SensorHub;
    }
    for &(p, u) in d.collections.iter() {
        if p == generic_desktop::PAGE && u == generic_desktop::POINTER {
            gd_pointer = true;
        }
        if p >= VENDOR_PAGE_FLOOR {
            vendor_specific = true;
        }
        if p == GOOGLE_VENDOR_PAGE && u == GOOGLE_VENDOR_VIVALDI_USAGE {
            group = HidGroup::Vivaldi;
        }
    }

    // Post-scan flags (Linux `hid_scan_report:974-998`).
    if mt_win8 && group == HidGroup::Multitouch {
        group = HidGroup::MultitouchWin8;
    }

    // Vendor-specific handling. Linux's Wacom branch is
    // unconditional; the Synaptics branch requires the device
    // to still be Generic with both scan flags set.
    match vendor {
        VENDOR_WACOM => group = HidGroup::Wacom,
        VENDOR_SYNAPTICS => {
            if group == HidGroup::Generic && vendor_specific && gd_pointer {
                group = HidGroup::Rmi;
            }
        }
        _ => {}
    }

    group
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::descriptor::parse;

    /// Touch Pad Application Collection with a ContactID input,
    /// no Win8 Feature signature.
    const PTP_BLOB: &[u8] = &[
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x51, //   Usage (Contact ID)
        0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
    ];

    /// Synaptics vendor-format shape: Generic-Desktop Pointer
    /// collection plus a vendor-page (0xFF00) collection, no
    /// ContactID input.
    const RMI_BLOB: &[u8] = &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x01, // Usage (Pointer)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x30, //   Usage (X)
        0x75, 0x10, 0x95, 0x01, // Size 16, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x02, //   Report ID (2)
        0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
    ];

    #[test]
    fn ptp_scans_multitouch_not_rmi() {
        let d = parse(PTP_BLOB).unwrap();
        assert_eq!(scan_group(&d, 0x06CB, 0x0000), HidGroup::Multitouch);
        assert!(scan_group(&d, 0x06CB, 0x0000).is_multitouch());
    }

    #[test]
    fn win8_feature_scans_multitouch_win8() {
        // PTP blob plus the Win8 Feature signature (vendor usage
        // 0xFF00:0xC5, Report Count 256 / Size 8).
        let mut blob = PTP_BLOB.to_vec();
        blob.extend_from_slice(&[
            0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
            0x0B, 0xC5, 0x00, 0x00, 0xFF, // Usage (0xFF0000C5)
            0x85, 0x02, //   Report ID (2)
            0x75, 0x08, //   Report Size (8)
            0x96, 0x00, 0x01, // Report Count (256)
            0xB1, 0x02, //   Feature (Data,Var,Abs)
        ]);
        let d = parse(&blob).unwrap();
        assert_eq!(scan_group(&d, 0x1234, 0x5678), HidGroup::MultitouchWin8);
        assert!(scan_group(&d, 0x1234, 0x5678).is_multitouch());
    }

    #[test]
    fn synaptics_vendor_pointer_scans_rmi() {
        let d = parse(RMI_BLOB).unwrap();
        assert_eq!(scan_group(&d, 0x06CB, 0x0000), HidGroup::Rmi);
        assert_eq!(scan_group(&d, 0x1234, 0x5678), HidGroup::Generic);
        assert!(!scan_group(&d, 0x06CB, 0x0000).is_multitouch());
    }

    #[test]
    fn sensor_collection_scans_sensor_hub() {
        let blob = [
            0x05, 0x20, // Usage Page (Sensors)
            0x09, 0x73, // Usage (Motion: Accelerometer 3D)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x0A, 0x53, 0x04, // Usage (Acceleration X)
            0x75, 0x10, 0x95, 0x01, // Size 16, Count 1
            0x81, 0x02, //   Input (Data,Var,Abs)
            0xC0, // End Collection
        ];
        let d = parse(&blob).unwrap();
        assert_eq!(scan_group(&d, 0x1234, 0x5678), HidGroup::SensorHub);
        assert!(!scan_group(&d, 0x1234, 0x5678).is_multitouch());
    }

    #[test]
    fn wacom_vid_scans_wacom_and_google_vendor_scans_vivaldi() {
        let d = parse(crate::keyboard::__boot_keyboard_descriptor_blob()).unwrap();
        assert_eq!(scan_group(&d, 0x056A, 0x0000), HidGroup::Wacom);
        assert_eq!(scan_group(&d, 0x1234, 0x5678), HidGroup::Generic);
        let blob = [
            0x06, 0xD1, 0xFF, // Usage Page (Vendor 0xFFD1)
            0x09, 0x01, // Usage (0x0001)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
            0x81, 0x02, //   Input (Data,Var,Abs)
            0xC0, // End Collection
        ];
        let d = parse(&blob).unwrap();
        assert_eq!(scan_group(&d, 0x1234, 0x5678), HidGroup::Vivaldi);
    }

    #[test]
    fn gdix_touchscreen_shape_routes_to_screen_not_ptp() {
        // The descriptor shape a HID-mode Goodix touchscreen
        // presents: Touch Screen Application Collection with
        // ContactID inputs, no Touch Pad collection. The group
        // is Multitouch, the touchscreen profile matches, and
        // the PTP profile does not — routing keys on the
        // descriptor alone, never the ACPI `_HID` string.
        let d = parse(crate::touchscreen::__touchscreen_descriptor_blob()).unwrap();
        assert_eq!(scan_group(&d, 0x27C6, 0x0000), HidGroup::Multitouch);
        assert!(crate::ptp::detect(&d).is_none());
        assert!(crate::touchscreen::detect(&d).is_some());
    }
}
