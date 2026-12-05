// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch VID/PID → class table + report-descriptor fixups.
//!
//! Clean-room port of the device-selection half of Linux
//! `drivers/hid/hid-multitouch.c` (`torvalds/linux` v7.4-rc5
//! `fe6ff8d5`):
//!
//! - [`MT_DEVICES`] is `mt_devices[]` (`hid-multitouch.c:2278-2750`)
//!   with every symbolic vendor/product ID resolved to its numeric
//!   value from `drivers/hid/hid-ids.h` at the same revision.
//!   Linux's two generic ANY/ANY rules (generic MT → Default,
//!   generic Win8 → Win8) are deliberately NOT rows here: Linux
//!   tells them apart by HID group, a concept NARF's bind layers
//!   do not compute, so the generic fallback is by digitizer
//!   shape instead — TouchPad → [`MtClass::Win8`], TouchScreen →
//!   [`MtClass::Default`] — which is what both bind layers already
//!   did before this table existed. A table hit always wins over
//!   the shape fallback, and the first matching row wins, as in
//!   Linux's `hid_match_device` table walk.
//! - [`class_for_device`] is the `mt_probe` class pick
//!   (`hid-multitouch.c:2116-2148`): the `driver_data` of the
//!   matched row, else the shape fallback. It also reports whether
//!   the class came from a table row, because Linux only applies
//!   the serial-device quirk adjustment
//!   (`mt_post_parse_default_settings`, `:1925-1938`) to devices
//!   that matched the generic rule (`serial_maybe`).
//! - [`fixup_yogabook9i_report_descriptor`] is the Yoga Book 9i
//!   half of `mt_report_fixup` (`:1733-1771` +
//!   `mt_yogabook9_fixup`, `:1610-1731`). The Goodix GT7868Q half
//!   already lives in [`crate::hid_goodix::fixup_report_descriptor`]
//!   and is wired in the i2c-HID bind; the bind layers call both
//!   fixups on the raw blob before parsing.
//! - [`fix_const_contact_id_fields`] is `mt_fix_const_fields`
//!   (`:2055-2071`) for `HID_DG_CONTACTID`: clear CONSTANT (and
//!   set VARIABLE) on Contact ID Input fields so the PTP probe —
//!   which rejects constant fields — can see them. Linux applies
//!   it at probe when the class carries
//!   `MT_QUIRK_FIX_CONST_CONTACT_ID` (`mt_probe`, `:2190-2191`);
//!   the bind layers do the same after parsing, before detection.
//!
//! The `group` recorded on each row is Linux's `HID_GROUP_*` from
//! the same entry, kept for cross-reference only: NARF never
//! matches on it (see the generic-rule note above).

extern crate alloc;

use alloc::vec::Vec;

use narf_hid::descriptor::{FieldFlags, FieldKind, ReportDescriptor};
use narf_hid::usage::digitizer;

use crate::hid_multitouch::{MtClass, MtQuirks, MtShape};

// ── Bus / group ───────────────────────────────────────────────────

/// HID transport bus, mirroring the `bus` half of a Linux
/// `hid_device_id` (`BUS_USB` / `BUS_BLUETOOTH` / `BUS_I2C` /
/// `HID_BUS_ANY`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HidBus {
    /// Matches any bus (`HID_BUS_ANY`).
    Any,
    /// USB (`BUS_USB`).
    Usb,
    /// Bluetooth (`BUS_BLUETOOTH`).
    Bluetooth,
    /// I2C-HID (`BUS_I2C`).
    I2c,
}

/// HID group, mirroring the `group` half of a Linux
/// `hid_device_id` (`HID_GROUP_*`, `linux/hid.h:430-433`).
/// Recorded for cross-reference; NARF never matches on it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HidGroup {
    /// Matches any group (`HID_GROUP_ANY`).
    Any,
    /// Generic HID (`HID_GROUP_GENERIC`).
    Generic,
    /// Multitouch (`HID_GROUP_MULTITOUCH`).
    Multitouch,
    /// Win8-certified multitouch (`HID_GROUP_MULTITOUCH_WIN_8`).
    MultitouchWin8,
}

/// Wildcard vendor / product (`HID_ANY_ID`, `0xffff`).
pub const HID_ANY_ID: u16 = 0xffff;

// ── Device table ──────────────────────────────────────────────────

/// One row of Linux `mt_devices[]`: the bus, VID:PID and HID
/// group Linux binds to one multitouch class.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MtDeviceId {
    pub bus: HidBus,
    pub vendor: u16,
    pub product: u16,
    pub group: HidGroup,
    pub class: MtClass,
}

/// Linux `mt_devices[]` (`drivers/hid/hid-multitouch.c:2278-2750`,
/// v7.4-rc5 `fe6ff8d5`), in Linux order, with symbolic IDs resolved
/// to numbers. The two generic ANY/ANY rules are excluded by design
/// (see the module docs): the shape fallback in
/// [`class_for_device`] covers them.
pub const MT_DEVICES: &[MtDeviceId] = &[
    // 3M panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0596,
        product: 0x0500,
        group: HidGroup::Multitouch,
        class: MtClass::ThreeM,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0596,
        product: 0x0502,
        group: HidGroup::Multitouch,
        class: MtClass::ThreeM,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0596,
        product: 0x0506,
        group: HidGroup::Multitouch,
        class: MtClass::ThreeM,
    },
    // Anton devices
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1130,
        product: 0x3101,
        group: HidGroup::Multitouch,
        class: MtClass::ExportAllInputs,
    },
    // Asus T101HA
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0b05,
        product: 0x183d,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8DisableWakeup,
    },
    // Asus T304UA
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0b05,
        product: 0x184a,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Asus,
    },
    // Atmel panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x03eb,
        product: 0x2118,
        group: HidGroup::Multitouch,
        class: MtClass::Serial,
    },
    // Baanto multitouch devices
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2453,
        product: 0x0100,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Cando panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2087,
        product: 0x0a01,
        group: HidGroup::Multitouch,
        class: MtClass::DualInrangeContactNumber,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2087,
        product: 0x0f01,
        group: HidGroup::Multitouch,
        class: MtClass::DualInrangeContactNumber,
    },
    // Chunghwa Telecom touch panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2247,
        product: 0x0001,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // CJTouch panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x24b8,
        product: 0x0020,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x24b8,
        product: 0x0040,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // CVTouch panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1ff7,
        product: 0x0013,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // eGalax devices (SAW)
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x0001,
        group: HidGroup::Multitouch,
        class: MtClass::ExportAllInputs,
    },
    // eGalax devices (resistive)
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x480d,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x480e,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    // eGalax devices (capacitive)
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x7207,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x720c,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x7224,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x722a,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x725e,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x7262,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x726b,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x72a1,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x72aa,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x72c4,
        group: HidGroup::Any,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x72d0,
        group: HidGroup::Any,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x72fa,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x7302,
        group: HidGroup::Multitouch,
        class: MtClass::Egalax,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x7349,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0x73f7,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0xa001,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0eef,
        product: 0xc000,
        group: HidGroup::Multitouch,
        class: MtClass::EgalaxSerial,
    },
    MtDeviceId {
        bus: HidBus::Any,
        vendor: 0x0eef,
        product: 0xc002,
        group: HidGroup::MultitouchWin8,
        class: MtClass::EgalaxP80H84,
    },
    // Elan devices
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x04f3,
        product: 0x313a,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x04f3,
        product: 0x3148,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x04f3,
        product: 0x32ae,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // Elitegroup panel
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x03fc,
        product: 0x05d8,
        group: HidGroup::Multitouch,
        class: MtClass::Serial,
    },
    // Flatfrog Panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x25b5,
        product: 0x0002,
        group: HidGroup::Multitouch,
        class: MtClass::Flatfrog,
    },
    // FocalTech Panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x10c4,
        product: 0x81b9,
        group: HidGroup::Multitouch,
        class: MtClass::Serial,
    },
    // GeneralTouch panel
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x0003,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchTwoFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x0100,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchPwtTenFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x0101,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchTwoFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x0102,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchPwtTenFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x0106,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchPwtTenFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0x010a,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchPwtTenFingers,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0dfc,
        product: 0xe100,
        group: HidGroup::Multitouch,
        class: MtClass::GeneralTouchPwtTenFingers,
    },
    // Gametel game controller
    MtDeviceId {
        bus: HidBus::Bluetooth,
        vendor: 0x25b6,
        product: 0x0002,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Goodix GT7868Q devices
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x27c6,
        product: 0x01e8,
        group: HidGroup::Any,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x27c6,
        product: 0x01e9,
        group: HidGroup::Any,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // GoodTouch panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1aad,
        product: 0x000f,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Hanvon panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x22ed,
        product: 0x1010,
        group: HidGroup::Multitouch,
        class: MtClass::DualInrangeContactId,
    },
    // HONOR GLO-GXXX panel
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x347d,
        product: 0x7853,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Vtl,
    },
    // HONOR MagicBook Art 14 touchpad
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x35cc,
        product: 0x0104,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Vtl,
    },
    // Ilitek dual touch panel
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x222a,
        product: 0x0001,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // LG Melfas panel
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1fd2,
        product: 0x6007,
        group: HidGroup::Any,
        class: MtClass::Lg,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x1fd2,
        product: 0x7010,
        group: HidGroup::Generic,
        class: MtClass::Lg,
    },
    // Lenovo X1 TAB Gen 1
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x60a3,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    // Lenovo X1 TAB Gen 2
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x60a4,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    // Lenovo X1 TAB Gen 3
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x60b5,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    // Lenovo X12 TAB Gen 1
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x60fe,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // Lenovo X12 TAB Gen 2
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x61ae,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // Lenovo Yoga Book 9i
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x17ef,
        product: 0x6161,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Yogabook9I,
    },
    // Logitech devices
    MtDeviceId {
        bus: HidBus::Bluetooth,
        vendor: 0x046d,
        product: 0xbb00,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x046d,
        product: 0xc548,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // MosArt panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0486,
        product: 0x0185,
        group: HidGroup::Multitouch,
        class: MtClass::ConfidenceMinusOne,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0486,
        product: 0x0186,
        group: HidGroup::Multitouch,
        class: MtClass::ConfidenceMinusOne,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x062a,
        product: 0x7100,
        group: HidGroup::Multitouch,
        class: MtClass::ConfidenceMinusOne,
    },
    // Novatek Panel
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0603,
        product: 0x0600,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Ntrig Panel
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x1b96,
        product: 0x1b05,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Nsmu,
    },
    // Panasonic panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x04da,
        product: 0x1044,
        group: HidGroup::Multitouch,
        class: MtClass::Panasonic,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x04da,
        product: 0x104d,
        group: HidGroup::Multitouch,
        class: MtClass::Panasonic,
    },
    // PixArt optical touch screen
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x093a,
        product: 0x8001,
        group: HidGroup::Multitouch,
        class: MtClass::InrangeContactNumber,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x093a,
        product: 0x8002,
        group: HidGroup::Multitouch,
        class: MtClass::InrangeContactNumber,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x093a,
        product: 0x8003,
        group: HidGroup::Multitouch,
        class: MtClass::InrangeContactNumber,
    },
    // PixCir-based panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2087,
        product: 0x0703,
        group: HidGroup::Multitouch,
        class: MtClass::DualInrangeContactId,
    },
    // Quanta-based panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0408,
        product: 0x3001,
        group: HidGroup::Multitouch,
        class: MtClass::ConfidenceContactId,
    },
    // Razer touchpads
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x06cb,
        product: 0x8323,
        group: HidGroup::MultitouchWin8,
        class: MtClass::RazerBladeStealth,
    },
    // Smart Tech panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0b8c,
        product: 0x0092,
        group: HidGroup::Multitouch,
        class: MtClass::SmartTech,
    },
    // Stantum panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0483,
        product: 0x3261,
        group: HidGroup::Multitouch,
        class: MtClass::Confidence,
    },
    // Synaptics devices
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x06cb,
        product: 0xcd7e,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x06cb,
        product: 0xcddc,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x06cb,
        product: 0xce08,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x06cb,
        product: 0xce09,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInput,
    },
    // TopSeed panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1784,
        product: 0x0016,
        group: HidGroup::Multitouch,
        class: MtClass::Topseed,
    },
    // Touch International panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1e5e,
        product: 0x0313,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Unitec panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x227d,
        product: 0x0709,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x227d,
        product: 0x0a19,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Uniwill touchpads
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x093a,
        product: 0x0255,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8KeepLatencyOnClose,
    },
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x093a,
        product: 0x0274,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8KeepLatencyOnClose,
    },
    // VTL panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0306,
        product: 0xff3f,
        group: HidGroup::Multitouch,
        class: MtClass::Vtl,
    },
    // Winbond Electronics Corp.
    MtDeviceId {
        bus: HidBus::Any,
        vendor: 0x0416,
        product: 0xc168,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8NoStickyFingers,
    },
    // Wistron panels
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0fb8,
        product: 0x1109,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // XAT
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x2505,
        product: 0x0220,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Xiroku
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1006,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1007,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x100e,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1021,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1023,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1022,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1024,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1026,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x1477,
        product: 0x1025,
        group: HidGroup::Multitouch,
        class: MtClass::Nsmu,
    },
    // Apple Touch Bar
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x05ac,
        product: 0x8302,
        group: HidGroup::Any,
        class: MtClass::Apple,
    },
    // Google MT devices
    MtDeviceId {
        bus: HidBus::Any,
        vendor: 0x18d1,
        product: 0x5028,
        group: HidGroup::Any,
        class: MtClass::Google,
    },
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x18d1,
        product: 0x5030,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Google,
    },
    // sis
    MtDeviceId {
        bus: HidBus::Any,
        vendor: 0x0457,
        product: 0xffff,
        group: HidGroup::Any,
        class: MtClass::Sis,
    },
    // Hantick
    MtDeviceId {
        bus: HidBus::I2c,
        vendor: 0x0911,
        product: 0x5288,
        group: HidGroup::MultitouchWin8,
        class: MtClass::Win8ForceMultiInputNsmu,
    },
    // Asus ROG Flow Z13 (2025) GZ302EA keyboard-cover touchpad
    MtDeviceId {
        bus: HidBus::Usb,
        vendor: 0x0b05,
        product: 0x1a30,
        group: HidGroup::MultitouchWin8,
        class: MtClass::AsusRogZ13Folio,
    },
];

/// Number of rows in [`MT_DEVICES`]. Test helper + boot-summary input.
pub fn device_table_len() -> usize {
    MT_DEVICES.len()
}

/// Look up the multitouch class Linux binds to a device. First
/// matching row wins; a row matches when its bus is [`HidBus::Any`]
/// or the given bus, and its vendor/product are [`HID_ANY_ID`] or
/// the given values. Returns `None` when no row matches — the
/// caller falls back to the shape default (see
/// [`class_for_device`]).
pub fn lookup_device(bus: HidBus, vendor: u16, product: u16) -> Option<MtClass> {
    MT_DEVICES
        .iter()
        .find(|row| {
            (row.bus == HidBus::Any || row.bus == bus)
                && (row.vendor == HID_ANY_ID || row.vendor == vendor)
                && (row.product == HID_ANY_ID || row.product == product)
        })
        .map(|row| row.class)
}

/// Resolve the multitouch class for a device, as Linux `mt_probe`
/// does. Returns the class plus `true` when it came from a table
/// row, `false` when it is the shape fallback (TouchPad → Win8,
/// TouchScreen → Default — the generic rules from `mt_devices[]`,
/// keyed by shape instead of HID group).
pub fn class_for_device(bus: HidBus, vendor: u16, product: u16, shape: MtShape) -> (MtClass, bool) {
    match lookup_device(bus, vendor, product) {
        Some(class) => (class, true),
        None => (
            match shape {
                MtShape::TouchPad => MtClass::Win8,
                MtShape::TouchScreen => MtClass::Default,
            },
            false,
        ),
    }
}

// ── Serial-protocol detection ─────────────────────────────────────

/// Whether a profile carrying `contacts_per_report` contact slots
/// is a serial (single-contact-per-report, time-multiplexed)
/// device. Linux `mt_post_parse_default_settings`
/// (`hid-multitouch.c:1925-1938`) treats a singular `mt_usages`
/// list — one contact slot per report — as serial; NARF's
/// per-report contact count is the same quantity.
pub fn is_serial_shape(contacts_per_report: usize) -> bool {
    contacts_per_report == 1
}

/// Apply Linux `mt_post_parse_default_settings` to a class's quirk
/// set: a serial device is always valid, and the
/// not-seen-means-up / in-range / confidence / contact-count
/// validity rules do not apply to it. Only called for devices that
/// resolved via the generic fallback (Linux `serial_maybe`, set
/// when the matched id was the generic ANY/ANY rule) — a
/// table-listed device keeps its row's bundle untouched.
pub fn apply_serial_quirks(quirks: MtQuirks) -> MtQuirks {
    let mut q = quirks;
    q.insert(MtQuirks::ALWAYS_VALID);
    q.remove(MtQuirks::NOT_SEEN_MEANS_UP);
    q.remove(MtQuirks::VALID_IS_INRANGE);
    q.remove(MtQuirks::VALID_IS_CONFIDENCE);
    q.remove(MtQuirks::CONTACT_CNT_ACCURATE);
    q
}

// ── Yoga Book 9i report-descriptor fixup ──────────────────────────

/// Lenovo HID vendor ID (Linux `USB_VENDOR_ID_LENOVO`).
pub const LENOVO_VENDOR_ID: u16 = 0x17ef;
/// Lenovo Yoga Book 9i product ID (Linux
/// `USB_DEVICE_ID_LENOVO_YOGABOOK9I`).
pub const LENOVO_YOGABOOK9I_PRODUCT_ID: u16 = 0x6161;

/// Outcome of [`fixup_yogabook9i_report_descriptor`], mirroring
/// Linux `mt_report_fixup`'s Yoga Book 9i branch (including the
/// detail that steps 2–4 still run when step 1 finds no Touch Pad
/// collection to drop).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum YogabookFixup {
    /// Not a Yoga Book 9i — descriptor untouched.
    NotApplicable,
    /// Fixup applied. `dropped_touchpad_collection` reports
    /// whether step 1 found and removed the Touch Pad application
    /// collection; the usage neutralisations (steps 2–4) always
    /// run for a Yoga Book 9i.
    Applied { dropped_touchpad_collection: bool },
}

/// Apply the Lenovo Yoga Book 9i report-descriptor fixup in place.
/// Call between reading the descriptor and parsing it — Linux
/// applies its fixup before `hid_parse_report`. The four steps
/// (Linux `mt_yogabook9_fixup`, `hid-multitouch.c:1610-1731`):
///
/// 1. Drop the Touch Pad application collection (Digitizer page,
///    Touch Pad usage, Collection Application) so hid-multitouch
///    does not misclassify the touchscreen nodes as indirect
///    buttonpads.
/// 2. Neutralise Win8 compliance-blob feature reports: Usage Page
///    `0xff00` → `0x0f00`, so no GET_REPORT is issued for the blob.
/// 3. Neutralise Contact Count Max feature reports: usage `0x55`
///    → `0x00`.
/// 4. Neutralise Surface Switch (`0x57`) and Button Switch
///    (`0x58`) feature usages, so `mt_set_modes` never issues the
///    repeated control requests that reset the firmware during its
///    CDC-ACM init window. Input Mode (`0x52`) is intentionally
///    left intact.
pub fn fixup_yogabook9i_report_descriptor(
    vendor: u16,
    product: u16,
    rdesc: &mut Vec<u8>,
) -> YogabookFixup {
    if vendor != LENOVO_VENDOR_ID || product != LENOVO_YOGABOOK9I_PRODUCT_ID {
        return YogabookFixup::NotApplicable;
    }
    let dropped = drop_touchpad_collection(rdesc);
    neutralize_win8_blob_page(rdesc);
    neutralize_contact_max_usage(rdesc);
    neutralize_surface_button_switch_usages(rdesc);
    YogabookFixup::Applied {
        dropped_touchpad_collection: dropped,
    }
}

/// Step 1 of the Yoga Book 9i fixup: find the Touch Pad
/// application-collection header, walk HID short items to its
/// matching End Collection, and close the gap. Returns `true`
/// when a collection was dropped; `false` when no header (or no
/// matching End Collection) was found — Linux logs the missing
/// End Collection and carries on with steps 2–4.
fn drop_touchpad_collection(rdesc: &mut Vec<u8>) -> bool {
    /// Usage Page (Digitizer), Usage (Touch Pad), Collection
    /// (Application).
    const TP_APP_HDR: &[u8] = &[0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01];
    let mut i = 0;
    while i + TP_APP_HDR.len() <= rdesc.len() {
        if rdesc[i..i + TP_APP_HDR.len()] == *TP_APP_HDR {
            let start = i;
            let mut p = start;
            let mut depth: i32 = 0;
            let mut coll_end: Option<usize> = None;
            while p < rdesc.len() {
                let b = rdesc[p];
                let item_len = if b == 0xfe {
                    // Long item: length byte + 3 header bytes.
                    if p + 2 >= rdesc.len() {
                        break;
                    }
                    rdesc[p + 1] as usize + 3
                } else {
                    let ds = (b & 3) as usize;
                    if ds == 3 {
                        5
                    } else {
                        ds + 1
                    }
                };
                if p + item_len > rdesc.len() {
                    break;
                }
                if (b & 0xfc) == 0xa0 {
                    depth += 1; // Collection
                } else if b == 0xc0 {
                    depth -= 1; // End Collection
                    if depth == 0 {
                        coll_end = Some(p);
                        break;
                    }
                }
                p += item_len;
            }
            if let Some(end) = coll_end {
                let drop = end - start + 1;
                rdesc.drain(start..start + drop);
                return true;
            }
            return false;
        }
        i += 1;
    }
    false
}

/// Step 2: Usage Page `0xff00` → `0x0f00` wherever the Win8
/// compliance-blob header (`0x06, 0x00, 0xff`) appears.
fn neutralize_win8_blob_page(rdesc: &mut [u8]) {
    let mut i = 0;
    while i + 3 <= rdesc.len() {
        if rdesc[i] == 0x06 && rdesc[i + 1] == 0x00 && rdesc[i + 2] == 0xff {
            rdesc[i + 2] = 0x0f;
        }
        i += 1;
    }
}

/// Step 3: Contact Count Max usage `0x55` → `0x00`.
fn neutralize_contact_max_usage(rdesc: &mut [u8]) {
    let mut i = 0;
    while i + 2 <= rdesc.len() {
        if rdesc[i] == 0x09 && rdesc[i + 1] == 0x55 {
            rdesc[i + 1] = 0x00;
        }
        i += 1;
    }
}

/// Step 4: Surface Switch (`0x57`) / Button Switch (`0x58`)
/// usages → `0x00`.
fn neutralize_surface_button_switch_usages(rdesc: &mut [u8]) {
    let mut i = 0;
    while i + 2 <= rdesc.len() {
        if rdesc[i] == 0x09 && (rdesc[i + 1] == 0x57 || rdesc[i + 1] == 0x58) {
            rdesc[i + 1] = 0x00;
        }
        i += 1;
    }
}

// ── Constant Contact ID fixup ─────────────────────────────────────

/// Clear the CONSTANT flag (and set VARIABLE) on Contact ID Input
/// fields — Linux `mt_fix_const_fields` (`hid-multitouch.c:2055`)
/// for `HID_DG_CONTACTID`, applied at probe when the class carries
/// `MT_QUIRK_FIX_CONST_CONTACT_ID` (`mt_probe`, `:2190-2191`).
/// Linux keys on the field's *first* usage only
/// (`mt_fix_const_field`, `:2045-2053`); NARF does the same.
/// Returns the number of fields cleared. Call after parsing and
/// before detection: the PTP probe rejects constant fields, so an
/// LG-style descriptor whose Contact ID is marked constant fails
/// detection without this step.
pub fn fix_const_contact_id_fields(d: &mut ReportDescriptor) -> usize {
    let mut cleared = 0;
    for f in d.fields.iter_mut() {
        if f.kind == FieldKind::Input
            && f.flags.contains(FieldFlags::CONSTANT)
            && f.usages.first() == Some(&(digitizer::PAGE, digitizer::CONTACT_ID))
        {
            f.flags.remove(FieldFlags::CONSTANT);
            f.flags.insert(FieldFlags::VARIABLE);
            cleared += 1;
        }
    }
    cleared
}
