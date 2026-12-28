// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Elan touchpad HID vendor driver.
//!
//! Elan ships touchpads on a slice of HP / Lenovo / Toshiba consumer
//! laptops that present themselves as USB or i2c-HID devices but use
//! a vendor-specific report layout instead of Win8 Precision
//! Touchpad. This driver translates the Elan reports (0x81 single
//! finger, 0x82 multitouch first finger, 0x83 multitouch second
//! finger, 0x5D i2c-HID multi-finger) into the kernel's
//! `TouchEvent` shape.
//!
//! Linux reference: `linux/drivers/hid/hid-elan.c`. Specifically:
//!
//! - L18-37: report-id + size constants, feature-report 0x0d
//!   parameter discovery report, mute-LED 0xBC.
//! - L79-150: `elan_get_device_param()` + `elan_get_device_params()`
//!   — SET+GET Feature 0x0d cycles that read max-X / max-Y /
//!   resolution from the device.
//! - L210-230: `elan_report_mt_slot()` — packed X/Y bit layout.
//! - L232-317: USB report intake (single finger + first/second
//!   multitouch fragments).
//! - L319-357: i2c-HID 32-byte intake.
//! - L384-409: `elan_start_multitouch()` — the magic
//!   `[0x0D, 0x00, 0x03, 0x21, 0x00]` Feature report that enables
//!   absolute multi-touch mode.
//! - L510-517: device id table (HP X2, HP X2 10 Cover, Toshiba
//!   Click L9W, SB974D).
//!
//! Linux refers to it as a "Pavilion X2 10" driver; in practice it
//! handles every Elan touchpad whose firmware speaks the same
//! vendor format. The Toshiba Click L9W and HP X2 cover keyboards
//! use the same report shapes.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_leds::{register_led, unregister_led, LedDevice, Trigger};
use narf_input::evdev::{led as evled, DeviceNode, EvdevEvent, EventType};
use narf_lib::sync::IrqSafeSpinLock;

use crate::rmi4_core::TransportError;

// ── Device ID table (Linux `elan_devices[]:510-518`) ───────────────

/// USB vendor ID for Elan Microelectronics (Linux
/// `USB_VENDOR_ID_ELAN`, `hid-ids.h:453`).
pub const USB_VENDOR_ID_ELAN: u16 = 0x04F3;

/// HP Pavilion X2 10 — the canonical Elan touchpad. Has a
/// mute-status LED on F12 that the driver drives via Feature
/// 0xBC.
pub const USB_DEVICE_ID_HP_X2: u16 = 0x074D;
/// HP Pavilion X2 10 Cover Keyboard — separate VID/PID, same
/// Elan silicon underneath.
pub const USB_DEVICE_ID_HP_X2_10_COVER: u16 = 0x0755;
/// Toshiba Satellite Click 10 L9W — i2c-HID Elan attached.
pub const USB_DEVICE_ID_TOSHIBA_CLICK_L9W: u16 = 0x0401;
/// SB974D — i2c-HID Elan attached (Linux `USB_DEVICE_ID_SB974D`,
/// `hid-ids.h:475`).
pub const USB_DEVICE_ID_SB974D: u16 = 0x0400;

/// Per-device quirks, mirroring Linux `ELAN_HAS_LED` (`hid-elan.c:38`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElanQuirks(pub u32);
impl ElanQuirks {
    /// Device exposes a mute-status LED that the driver drives
    /// through the 0xBC feature report (`elan_init_mute_led()`).
    pub const HAS_LED: Self = Self(1 << 0);

    pub const fn empty() -> Self {
        Self(0)
    }
    pub fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// One row of the Elan HID device id table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ElanDeviceMatch {
    pub vendor: u16,
    pub product: u16,
    pub bus: ElanBus,
    pub quirks: ElanQuirks,
}

/// Bus the entry targets — Linux distinguishes USB
/// (`HID_USB_DEVICE`) from i2c-HID (`HID_I2C_DEVICE`) explicitly,
/// because the report-id table differs (USB exposes 0x81/0x82/0x83,
/// i2c-HID exposes 0x5D).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ElanBus {
    Usb,
    I2cHid,
}

/// Elan HID device id table — Linux `elan_devices[]`
/// (`drivers/hid/hid-elan.c:510-517`, torvalds/linux v7.4-rc5) in
/// full: exactly these four rows. The bus field is part of the
/// match (Linux `HID_USB_DEVICE` vs `HID_I2C_DEVICE` rows are
/// matched by the HID core on (bus, vendor, product) together),
/// so a USB-row VID/PID seen on i2c-HID — or vice versa — never
/// binds here. The 0x301A / 0x32C1 rows a previous revision
/// carried are gone: Linux binds neither (0x301A is a Dell Pixart
/// mouse ID in `hid-ids.h`, not an Elan touchpad; the Elan Win8
/// panels Linux routes to hid-multitouch are 0x313a/0x3148/0x32ae),
/// and they existed only to pad the table to five entries for a
/// smoke test — not a Linux behaviour.
pub const ELAN_DEVICE_TABLE: &[ElanDeviceMatch] = &[
    ElanDeviceMatch {
        vendor: USB_VENDOR_ID_ELAN,
        product: USB_DEVICE_ID_HP_X2,
        bus: ElanBus::Usb,
        quirks: ElanQuirks(ElanQuirks::HAS_LED.0),
    },
    ElanDeviceMatch {
        vendor: USB_VENDOR_ID_ELAN,
        product: USB_DEVICE_ID_HP_X2_10_COVER,
        bus: ElanBus::Usb,
        quirks: ElanQuirks(ElanQuirks::HAS_LED.0),
    },
    ElanDeviceMatch {
        vendor: USB_VENDOR_ID_ELAN,
        product: USB_DEVICE_ID_TOSHIBA_CLICK_L9W,
        bus: ElanBus::I2cHid,
        quirks: ElanQuirks::empty(),
    },
    ElanDeviceMatch {
        vendor: USB_VENDOR_ID_ELAN,
        product: USB_DEVICE_ID_SB974D,
        bus: ElanBus::I2cHid,
        quirks: ElanQuirks::empty(),
    },
];

/// Look up a device in the table. Matches on (bus, vendor,
/// product) together, like the Linux HID core matching
/// `elan_devices[]` — a row for the wrong bus never matches, so a
/// USB-row VID/PID seen on i2c-HID (e.g. HP X2 0x04F3:0x074D)
/// cannot bind as Elan with `HAS_LED`. Returns the matching entry
/// or `None` when no row matches.
pub fn match_device(bus: ElanBus, vendor: u16, product: u16) -> Option<&'static ElanDeviceMatch> {
    ELAN_DEVICE_TABLE
        .iter()
        .find(|m| m.bus == bus && m.vendor == vendor && m.product == product)
}

/// Classify a HID device as an Elan vendor-format touchpad for
/// the bind layers. Table-only (issue #2813): a table hit
/// returns that row (with its bus + quirks). The old Elan-VID /
/// `ELAN` / `ETD` ACPI-prefix fallback is gone — Linux
/// `hid-elan.c` binds its explicit device table, and unlisted
/// Elan touchpads bind through `hid-multitouch` (the generic
/// PTP branch), not as vendor-format Elan. Returns `None` for
/// anything else, so a non-matching device is rejected by the
/// bind layer instead of being claimed as Elan.
///
/// The match is on (bus, vendor, product) together (issue #2847):
/// `bus` is the transport the device was seen on, so the i2c-HID
/// bind layer passes `ElanBus::I2cHid` and a USB-row VID/PID can
/// never bind there — and the USB classifier passes
/// `ElanBus::Usb` for the mirror case.
///
/// `acpi_hid` is accepted for shape parity with
/// [`crate::hid_rmi::classify_device`] /
/// [`crate::hid_goodix::classify_device`] and deliberately
/// ignored: an ACPI prefix does not identify an Elan device.
pub fn classify_device(
    _acpi_hid: &str,
    bus: ElanBus,
    vendor: u16,
    product: u16,
) -> Option<ElanDeviceMatch> {
    match_device(bus, vendor, product).copied()
}

// ── Report IDs ────────────────────────────────────────────────────

/// USB report id for the single-finger report (Linux
/// `ELAN_SINGLE_FINGER:19`).
pub const ELAN_SINGLE_FINGER: u8 = 0x81;
/// USB multi-touch first-finger half (Linux `ELAN_MT_FIRST_FINGER:20`).
pub const ELAN_MT_FIRST_FINGER: u8 = 0x82;
/// USB multi-touch second-finger half (Linux `ELAN_MT_SECOND_FINGER:21`).
pub const ELAN_MT_SECOND_FINGER: u8 = 0x83;
/// i2c-HID multi-finger packet (Linux `ELAN_MT_I2C:18`).
pub const ELAN_MT_I2C: u8 = 0x5D;

/// USB single/MT-first finger report size — 8 bytes (Linux
/// `ELAN_INPUT_REPORT_SIZE:22`).
pub const ELAN_INPUT_REPORT_SIZE: usize = 8;
/// i2c-HID full multi-finger report size — 32 bytes (Linux
/// `ELAN_I2C_REPORT_SIZE:23`).
pub const ELAN_I2C_REPORT_SIZE: usize = 32;
/// Per-finger data length used in i2c-HID multi-finger packets
/// (Linux `ELAN_FINGER_DATA_LEN:24`).
pub const ELAN_FINGER_DATA_LEN: usize = 5;
/// Hard cap on simultaneous contacts (Linux `ELAN_MAX_FINGERS:25`).
pub const ELAN_MAX_FINGERS: usize = 5;
/// Maximum pressure value (Linux `ELAN_MAX_PRESSURE:26`).
pub const ELAN_MAX_PRESSURE: u8 = 255;

// ── Feature reports ────────────────────────────────────────────────

/// Vendor feature report used to query device parameters
/// (Linux `ELAN_FEATURE_REPORT:29`).
pub const ELAN_FEATURE_REPORT: u8 = 0x0D;
/// Feature report body size for the param query (Linux
/// `ELAN_FEATURE_SIZE:30`).
pub const ELAN_FEATURE_SIZE: usize = 5;

/// Param-codes the host writes into byte 3 of the param query.
pub mod param {
    /// Read max-X — bytes [4:3] of the GET response hold the
    /// max-X value LE (Linux `ELAN_PARAM_MAX_X:31`).
    pub const MAX_X: u8 = 6;
    /// Read max-Y (Linux `ELAN_PARAM_MAX_Y:32`).
    pub const MAX_Y: u8 = 7;
    /// Read resolution — bytes [4:3] hold separate x/y res values
    /// (Linux `ELAN_PARAM_RES:33`).
    pub const RES: u8 = 8;
}

/// Mute-LED feature report (Linux `ELAN_MUTE_LED_REPORT:35`).
pub const ELAN_MUTE_LED_REPORT: u8 = 0xBC;
/// Mute-LED body size (Linux `ELAN_LED_REPORT_SIZE:36`).
pub const ELAN_LED_REPORT_SIZE: usize = 8;

/// Build the absolute-mode feature report body that switches the
/// device into multi-touch reporting (Linux `elan_start_multitouch()`
/// in `hid-elan.c:384-409` — sends 5 magic bytes via
/// `HID_REQ_SET_REPORT(HID_FEATURE_REPORT)`).
pub fn encode_absolute_mode_feature() -> [u8; 5] {
    [0x0D, 0x00, 0x03, 0x21, 0x00]
}

/// Build the parameter-query SET phase of `elan_get_device_param()`
/// (`hid-elan.c:79-107`). Caller then issues GET with the same
/// 5-byte buffer to read the response.
pub fn encode_param_query(param_code: u8) -> [u8; 5] {
    [ELAN_FEATURE_REPORT, 0x05, 0x03, param_code, 0x01]
}

/// Decode the GET response from a param query. The response is a
/// 5-byte feature report; the value is in bytes [4:3] little-endian
/// (Linux `hid-elan.c:132` — `drvdata->max_x = (dmabuf[4] << 8) |
/// dmabuf[3]`).
pub fn decode_param_response_le16(buf: &[u8]) -> Option<u16> {
    if buf.len() < 5 {
        return None;
    }
    Some(u16::from_le_bytes([buf[3], buf[4]]))
}

/// Convert a raw resolution byte from the device into dots/mm,
/// matching Linux `elan_convert_res()` (`hid-elan.c:109-116` at
/// v7.4-rc5): `(value * 10 + 790) * 10 / 254`. The firmware byte
/// is read through a `char` parameter, so a byte above 127 goes
/// negative before the arithmetic — `(char)0x80` is -128, which
/// yields -19 dots/mm (wrapping to `u32::MAX - 18` on the
/// `unsigned int` return) instead of the 81 the unsigned reading
/// would give. Real firmware res bytes are small (e.g. 0x20 /
/// 0x10), so the negative branch is latent, not observed — but
/// the conversion matches Linux bit-for-bit rather than silently
/// diverging for out-of-range bytes. The arithmetic is
/// `value-of-firmware-byte → dpi → dots/mm`, with C-style
/// truncating division.
pub fn convert_resolution(val: u8) -> u32 {
    let signed = val as i8 as i32;
    let dpi = signed * 10 + 790;
    ((dpi * 10) / 254) as u32
}

/// Build the mute-LED Feature report body. `on=true` lights the
/// LED. Linux `elan_mute_led_set_brigtness()` (`hid-elan.c:411-444`).
pub fn encode_mute_led(on: bool) -> [u8; ELAN_LED_REPORT_SIZE] {
    let mut buf = [0u8; ELAN_LED_REPORT_SIZE];
    buf[0] = ELAN_MUTE_LED_REPORT;
    buf[1] = 0x02;
    buf[2] = if on { 1 } else { 0 };
    buf
}

// ── Touch report decode ────────────────────────────────────────────

/// One decoded Elan finger contact. `max_y` is the device's
/// declared max Y (queried at probe time via `param::MAX_Y`); we
/// need it because the wire format reports Y inverted relative to
/// the kernel's coordinate system.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElanFinger {
    pub present: bool,
    pub x: u16,
    pub y: u16,
    /// Pressure value, 0..=ELAN_MAX_PRESSURE.
    pub pressure: u8,
    /// Contact width in traces — sx low nibble in bits[3..0].
    pub w_x: u8,
    /// Contact width in traces — sy low nibble in bits[7..4].
    pub w_y: u8,
}

impl ElanFinger {
    /// Decode one ELAN_FINGER_DATA_LEN-byte finger record from an
    /// Elan i2c-HID packet (Linux `elan_report_mt_slot()` in
    /// `hid-elan.c:210-230`):
    ///
    /// ```text
    ///   byte 0  X[12..9] (bits 7..4)  unused (bits 3..0)
    ///   byte 1  X[8..1]
    ///   byte 2  Y[12..9] (bits 2..0)  packed nibble (top bit 7)
    ///   ... actual layout matches USB single-finger after a 3-byte
    ///       prefix — see `decode_usb_single_finger` / `decode_i2c`.
    /// ```
    pub fn decode(data: &[u8], max_y: u16) -> Option<Self> {
        if data.len() < ELAN_FINGER_DATA_LEN {
            return None;
        }
        // Linux `elan_report_mt_slot()`:
        //   x = ((data[0] & 0xF0) << 4) | data[1];
        //   y = drvdata->max_y - (((data[0] & 0x07) << 8) | data[2]);
        //   p = data[4];
        let x = (((data[0] & 0xF0) as u16) << 4) | data[1] as u16;
        let raw_y = (((data[0] & 0x07) as u16) << 8) | data[2] as u16;
        let y = max_y.saturating_sub(raw_y);
        Some(Self {
            present: true,
            x,
            y,
            pressure: data[4],
            w_x: data[3] & 0x0F,
            w_y: (data[3] >> 4) & 0x0F,
        })
    }
}

/// One decoded Elan input frame. Carries up to ELAN_MAX_FINGERS
/// per-finger states plus the clickpad button state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElanReport {
    pub fingers: Vec<ElanFinger>,
    /// Clickpad mechanical button — true means pressed (Linux
    /// `data[2] & 0x01` on USB, `data[1] & 0x01` on i2c-HID).
    pub btn_left: bool,
}

impl ElanReport {
    /// Decode the USB single-finger report (Linux
    /// `elan_usb_report_input()` first branch, `hid-elan.c:272-280`).
    pub fn decode_usb_single_finger(data: &[u8], max_y: u16) -> Option<Self> {
        if data.len() != ELAN_INPUT_REPORT_SIZE || data[0] != ELAN_SINGLE_FINGER {
            return None;
        }
        let mut fingers = Vec::with_capacity(ELAN_MAX_FINGERS);
        // f1-f5 finger-present bits in data[2] at bits 3..7
        for i in 0..ELAN_MAX_FINGERS {
            if data[2] & (1 << (i + 3)) != 0 {
                if let Some(f) = ElanFinger::decode(&data[3..], max_y) {
                    fingers.push(f);
                } else {
                    fingers.push(ElanFinger::default());
                }
            } else {
                fingers.push(ElanFinger::default());
            }
        }
        Some(Self {
            fingers,
            btn_left: (data[2] & 0x01) != 0,
        })
    }

    /// Decode the i2c-HID 32-byte multi-finger report (Linux
    /// `elan_i2c_report_input()` in `hid-elan.c:319-357`).
    pub fn decode_i2c(data: &[u8], max_y: u16) -> Option<Self> {
        if data.len() != ELAN_I2C_REPORT_SIZE || data[0] != ELAN_MT_I2C {
            return None;
        }
        let mut fingers = Vec::with_capacity(ELAN_MAX_FINGERS);
        let mut off = 2usize;
        for i in 0..ELAN_MAX_FINGERS {
            if data[1] & (1 << (i + 3)) != 0 {
                if let Some(f) = ElanFinger::decode(&data[off..], max_y) {
                    fingers.push(f);
                } else {
                    fingers.push(ElanFinger::default());
                }
                off += ELAN_FINGER_DATA_LEN;
            } else {
                fingers.push(ElanFinger::default());
            }
        }
        Some(Self {
            fingers,
            btn_left: (data[1] & 0x01) != 0,
        })
    }
}

// ── USB-format report dispatch (shared by both pumps) ──────────────

/// Stateful dispatch for the 8-byte USB-format Elan reports
/// (0x81 single finger, 0x82 first-finger half, 0x83
/// second-finger half) — Linux `elan_usb_report_input()`
/// (`drivers/hid/hid-elan.c:232-317`, v7.4-rc5), as entered
/// through `elan_raw_event()`.
///
/// Linux dispatches these IDs on either bus (issue #2851), so
/// the i2c-HID pump feeds its 8-byte Elan reports here while the
/// USB pump keeps its own inline copy of the same logic. The
/// 0x82 stash is the shared state: Linux `memcpy`s the
/// first-finger half into `prev_report` and never clears it, so
/// a 0x83 completes from whatever 0x82 arrived last — including
/// a repeated 0x83 re-emitting the same pair — until the next
/// 0x82 overwrites it.
#[derive(Clone, Debug, Default)]
pub struct ElanUsbReportDispatch {
    /// Stashed 0x82 first-finger half, completed by the next
    /// 0x83. Kept (never consumed) on a completed pair, exactly
    /// as Linux keeps `prev_report`.
    prev_first: Option<[u8; ELAN_INPUT_REPORT_SIZE]>,
}

impl ElanUsbReportDispatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one report. Returns the decoded frame, or `None`
    /// when the report is stashed (0x82), incomplete (a lone
    /// 0x83 with no stashed 0x82), or not an 8-byte USB-format
    /// Elan report at all (wrong size, 0x5D, or another ID).
    /// The caller owns the size gate's fall-through: Linux
    /// `elan_raw_event()` returns 0 for a wrong-size report, so
    /// it continues to normal HID processing instead of being
    /// consumed here.
    pub fn feed(&mut self, data: &[u8], max_y: u16) -> Option<ElanReport> {
        if data.len() != ELAN_INPUT_REPORT_SIZE {
            return None;
        }
        match data[0] {
            ELAN_SINGLE_FINGER => ElanReport::decode_usb_single_finger(data, max_y),
            ELAN_MT_FIRST_FINGER => {
                let mut prev = [0u8; ELAN_INPUT_REPORT_SIZE];
                prev.copy_from_slice(&data[..ELAN_INPUT_REPORT_SIZE]);
                self.prev_first = Some(prev);
                None
            }
            ELAN_MT_SECOND_FINGER => {
                let prev = self.prev_first.as_ref()?;
                if prev[0] != ELAN_MT_FIRST_FINGER {
                    return None;
                }
                let mut fingers = Vec::with_capacity(ELAN_MAX_FINGERS);
                let mut seen_first = false;
                for i in 0..ELAN_MAX_FINGERS {
                    if prev[2] & (1 << (i + 3)) != 0 {
                        if !seen_first {
                            seen_first = true;
                            fingers
                                .push(ElanFinger::decode(&prev[3..8], max_y).unwrap_or_default());
                        } else {
                            fingers
                                .push(ElanFinger::decode(&data[1..6], max_y).unwrap_or_default());
                        }
                    } else {
                        fingers.push(ElanFinger::default());
                    }
                }
                Some(ElanReport {
                    fingers,
                    btn_left: (prev[2] & 0x01) != 0,
                })
            }
            _ => None,
        }
    }
}

// ── ElanHid transport surface ──────────────────────────────────────
//
// Modeled the same way as `HidIo` in [`crate::hid_rmi`] — the
// driver doesn't speak USB / i2c-HID directly. We expose just the
// Feature-report SET/GET path because the touchpad's input-side
// is a normal HID interrupt-IN consumed via the existing
// `i2c_hid_touch` / future USB-HID pump.

/// Transport surface the Elan driver needs to enable absolute
/// mode + query parameters + drive the LED.
pub trait ElanHidIo {
    /// Issue `SET_REPORT(HID_FEATURE_REPORT)` with the given body.
    fn set_feature(&mut self, report: &[u8]) -> Result<(), TransportError>;
    /// Issue `GET_REPORT(HID_FEATURE_REPORT)` of `len` bytes into
    /// `dst`. Returns the number of bytes received.
    fn get_feature(&mut self, report_id: u8, dst: &mut [u8]) -> Result<usize, TransportError>;
}

/// Probe-time queried device parameters (Linux
/// `struct elan_drvdata{max_x, max_y, res_x, res_y}`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElanDeviceParams {
    pub max_x: u16,
    pub max_y: u16,
    pub res_x_dots_per_mm: u32,
    pub res_y_dots_per_mm: u32,
}

/// Drive the SET+GET cycle for one parameter, returning the
/// decoded value. Linux `elan_get_device_param()` does this with
/// a single `dmabuf` re-used across SET and GET; we accept a
/// reusable buffer slice so callers can avoid per-call alloc.
pub fn read_one_param<T: ElanHidIo>(
    io: &mut T,
    param_code: u8,
    buf: &mut [u8; ELAN_FEATURE_SIZE],
) -> Result<u16, TransportError> {
    let set = encode_param_query(param_code);
    io.set_feature(&set)?;
    let n = io.get_feature(ELAN_FEATURE_REPORT, buf)?;
    if n < ELAN_FEATURE_SIZE {
        return Err(TransportError::Short);
    }
    decode_param_response_le16(buf).ok_or(TransportError::Short)
}

/// Read max-X, max-Y, and resolution in one call. Mirrors Linux
/// `elan_get_device_params()` (`hid-elan.c:118-150`).
pub fn read_device_params<T: ElanHidIo>(io: &mut T) -> Result<ElanDeviceParams, TransportError> {
    let mut buf = [0u8; ELAN_FEATURE_SIZE];
    let max_x = read_one_param(io, param::MAX_X, &mut buf)?;
    let max_y = read_one_param(io, param::MAX_Y, &mut buf)?;
    // Resolution returns two values packed in bytes 3/4 — the
    // host reads it once and uses both halves.
    let set = encode_param_query(param::RES);
    io.set_feature(&set)?;
    let n = io.get_feature(ELAN_FEATURE_REPORT, &mut buf)?;
    if n < ELAN_FEATURE_SIZE {
        return Err(TransportError::Short);
    }
    let res_x = convert_resolution(buf[3]);
    let res_y = convert_resolution(buf[4]);
    Ok(ElanDeviceParams {
        max_x,
        max_y,
        res_x_dots_per_mm: res_x,
        res_y_dots_per_mm: res_y,
    })
}

/// Switch the device into absolute multi-touch mode. Linux
/// `elan_start_multitouch()` (`hid-elan.c:384-409`).
pub fn enable_absolute_mode<T: ElanHidIo>(io: &mut T) -> Result<(), TransportError> {
    let body = encode_absolute_mode_feature();
    io.set_feature(&body)
}

/// Set the mute-status LED (Linux
/// `elan_mute_led_set_brigtness()`, `hid-elan.c:411-444`).
pub fn set_mute_led<T: ElanHidIo>(io: &mut T, on: bool) -> Result<(), TransportError> {
    let body = encode_mute_led(on);
    io.set_feature(&body)
}

// ── Mute-LED driving (issue #1684) ─────────────────────────────────
//
// Linux grounding (`hid-elan.c`, torvalds/linux master):
// - `elan_mute_led_set_brigtness()` (:411-444): `led_state = !!value`,
//   Feature report `[0xBC, 0x02, led_state, 0, 0, 0, 0, 0]`, success
//   requires the raw request to transfer all 8 bytes; the cached
//   `mute_led_state` is updated only on success.
// - `elan_init_mute_led()` (:446-459): LED class device named
//   `"elan:red:mute"`, `default_trigger = "audio-mute"`,
//   `max_brightness = LED_ON` (1), `LED_HW_PLUGGABLE`.
// - `elan_probe()` (:498): the LED is registered only when the
//   device-id row carries `ELAN_HAS_LED`.
//
// The LED is the *audio*-mute LED (Linux default trigger
// `audio-mute`): it lights when the audio mixer is muted, not on
// microphone mute specifically. The trigger engine drives it from
// the mixer Master Playback Switch via `Trigger::AudioMute`
// (`drivers/leds/src/triggers.rs`, fed by
// `drivers/sound/src/mixer.rs::set`); the mute state the driver
// follows is the input core's per-device EV_LED bitmap —
// `LED_MUTE` (0x07) on the Elan evdev node — owned by
// `narf_input::evdev::DeviceNode` and written by userspace EV_LED
// writes, by the `elan:red:mute` LED class device below, or by the
// trigger engine. Who turns that bitmap into a 0xBC Feature
// report depends on the transport: on USB the led-class
// `set_brightness` callback drives the hardware directly through
// a bind-time hook (Linux `elan_mute_led_set_brigtness` parity,
// issue #2798), so no pump ever polls the bitmap there; on
// i2c-HID the pump polls that bitmap after every Elan report (the
// tree's established pattern for pump-owned producers; see
// `sync_kbd_leds`) and issues the report only when the mute state
// moved since the last successful send. That i2c-HID pump sync is
// the audit's §9 G42 item, a separate issue.

/// LED class name for the Elan mute LED (Linux
/// `elan_init_mute_led()`, `hid-elan.c:451`).
pub const ELAN_MUTE_LED_NAME: &str = "elan:red:mute";

/// Maximum brightness of the mute LED (Linux `LED_ON`,
/// `hid-elan.c:454` — the LED is on/off only).
pub const ELAN_MUTE_LED_MAX_BRIGHTNESS: u32 = 1;

/// Outcome of one mute-LED drive attempt.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MuteLedDrive {
    /// Device has no mute LED (`HAS_LED` clear) — nothing was sent.
    NotPresent,
    /// Desired state already driven — no report sent.
    Unchanged,
    /// A 0xBC feature report was sent with this brightness.
    Driven(bool),
}

/// Mute-LED driver state for one Elan touchpad.
///
/// The state machine is transport-agnostic: the sync `ElanHidIo`
/// path (`set_muted` / `sync_from_led_bitmap`) and the async
/// i2c-HID pump (`pending_drive` + `mark_driven` around
/// `I2cHidDriver::set_feature_report`) share the same decision —
/// send a report only when the device has the LED and the desired
/// state differs from the last successfully driven state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElanMuteLed {
    has_led: bool,
    /// Last brightness successfully driven to hardware (Linux
    /// `mute_led_state`, `hid-elan.c:44,442` — updated only on
    /// success, so a failed send retries on the next sync).
    /// Starts `false`: the LED core's initial brightness is
    /// LED_OFF, so the first transition worth sending is mute-on,
    /// and a device that never mutes never sees a report.
    driven: bool,
}

impl ElanMuteLed {
    /// Create the mute-LED state for a bound device. `has_led`
    /// comes from the device-id row's `HAS_LED` quirk, detected at
    /// probe/bind time.
    pub fn new(has_led: bool) -> Self {
        Self {
            has_led,
            driven: false,
        }
    }

    /// Whether this device exposes a mute LED.
    pub fn has_led(&self) -> bool {
        self.has_led
    }

    /// Last brightness successfully driven to hardware.
    pub fn driven(&self) -> bool {
        self.driven
    }

    /// Pure drive decision: `Some(muted)` iff a feature report
    /// must be sent — the device has the LED and the desired state
    /// differs from the last driven state. `None` on non-LED
    /// devices and on repeats of the current state, so the LED is
    /// never touched on either.
    pub fn pending_drive(&self, muted: bool) -> Option<bool> {
        if !self.has_led || muted == self.driven {
            None
        } else {
            Some(muted)
        }
    }

    /// Record a successful drive (called by the async pump after
    /// `set_feature_report` succeeds; the sync path does it
    /// inline in `set_muted`).
    pub fn mark_driven(&mut self, muted: bool) {
        self.driven = muted;
    }

    /// Drive the LED to `muted` over the sync `ElanHidIo` path
    /// (USB-HID transport / fixtures). No-op on non-LED devices
    /// and on repeats; updates the driven state only on success.
    pub fn set_muted<T: ElanHidIo>(
        &mut self,
        io: &mut T,
        muted: bool,
    ) -> Result<MuteLedDrive, TransportError> {
        let Some(on) = self.pending_drive(muted) else {
            return Ok(if self.has_led {
                MuteLedDrive::Unchanged
            } else {
                MuteLedDrive::NotPresent
            });
        };
        set_mute_led(io, on)?;
        self.driven = on;
        Ok(MuteLedDrive::Driven(on))
    }

    /// Read mute state out of an input-core LED bitmap and drive
    /// the LED to match. The bitmap is the node's `led_state()`;
    /// see `mute_from_led_bitmap`.
    pub fn sync_from_led_bitmap<T: ElanHidIo>(
        &mut self,
        io: &mut T,
        led_bitmap: u16,
    ) -> Result<MuteLedDrive, TransportError> {
        self.set_muted(io, mute_from_led_bitmap(led_bitmap))
    }
}

/// Extract the mute state from an input-core LED bitmap: the
/// `LED_MUTE` bit (Linux `include/uapi/linux/input-event-codes.h`,
/// `LED_MUTE = 0x07`) is the audio-mute indicator the Elan LED
/// mirrors.
pub fn mute_from_led_bitmap(led_bitmap: u16) -> bool {
    led_bitmap & (1u16 << evled::LED_MUTE) != 0
}

/// LED class device for the Elan mute LED (`elan:red:mute`,
/// Linux `elan_init_mute_led()`).
///
/// `set_brightness` dispatches an `EV_LED` / `LED_MUTE` event to
/// the bound evdev node, so the input core stays the single source
/// of mute state: a sysfs brightness write and a userspace evdev
/// `EV_LED` write converge on the same bitmap. What drives the
/// hardware from that point depends on the transport, because the
/// class device itself owns no transport:
///
/// - USB (`drivers/usb/src/hid/rmi_elan.rs`): the bind path
///   installs a hardware-drive hook
///   ([`ElanMuteLedClass::with_hardware_drive`]) that issues the
///   0xBC Feature report through the binding's transport, so the
///   LED is driven only from this callback — Linux parity
///   (`elan_mute_led_set_brigtness`, `hid-elan.c:411-445`). An
///   `EV_LED` write to the input device then never reaches
///   hardware: nothing polls the bitmap on the USB path (issue
///   #2798).
/// - I2C-HID (`drivers/input/src/i2c_hid_bind.rs`): no hook is
///   installed, and the pump (the only task that can issue the
///   async feature report) polls the bitmap after every Elan
///   report and drives the hardware. That pump sync is the
///   audit's §9 G42 item, a separate issue — not this device's
///   concern.
///
/// The trigger is `Trigger::AudioMute` (Linux `default_trigger =
/// "audio-mute"`, `hid-elan.c:452`): the trigger engine drives
/// `set_brightness` from the mixer Master Playback Switch, so the
/// LED follows mixer mute automatically. A manual brightness write
/// still lands on the same bitmap, but the engine re-asserts the
/// mixer state on its next 100 ms tick — the trigger owns the LED,
/// matching Linux.
pub struct ElanMuteLedClass {
    node: Arc<DeviceNode>,
    trigger: IrqSafeSpinLock<Trigger>,
    /// Optional direct hardware drive, installed by the USB bind
    /// path (Linux `elan_mute_led_set_brigtness`): invoked from
    /// `set_brightness` with the desired mute state. `None` on
    /// the i2c-HID path, where the pump owns the drive instead.
    /// The hook must be safe to call from the synchronous
    /// `LedDevice::set_brightness` contexts (LED workqueue sync
    /// work and the sysfs write path — never inside executor
    /// poll), which is the same safety class the USB pump's
    /// `block_on_spin`-backed `set_feature` call already ran in.
    drive: Option<Arc<dyn Fn(bool) + Send + Sync>>,
}

impl ElanMuteLedClass {
    /// Create the class device bound to an already-registered
    /// Elan evdev node. The node must carry `LED_MUTE` in its
    /// ledbit (see `build_elan_caps` with `has_led`).
    pub fn new(node: Arc<DeviceNode>) -> Self {
        Self {
            node,
            trigger: IrqSafeSpinLock::new(Trigger::AudioMute),
            drive: None,
        }
    }

    /// Install the direct hardware drive invoked from
    /// `set_brightness` (USB bind path only; see the struct docs).
    /// The hook receives the desired mute state and drives the
    /// 0xBC Feature report itself, deduplicating against the last
    /// successfully driven state the way the old pump sync did.
    pub fn with_hardware_drive(mut self, drive: Arc<dyn Fn(bool) + Send + Sync>) -> Self {
        self.drive = Some(drive);
        self
    }
}

impl core::fmt::Debug for ElanMuteLedClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ElanMuteLedClass")
            .field("name", &ELAN_MUTE_LED_NAME)
            .finish_non_exhaustive()
    }
}

impl LedDevice for ElanMuteLedClass {
    fn name(&self) -> &str {
        ELAN_MUTE_LED_NAME
    }

    fn max_brightness(&self) -> u32 {
        ELAN_MUTE_LED_MAX_BRIGHTNESS
    }

    fn brightness(&self) -> u32 {
        u32::from(mute_from_led_bitmap(self.node.led_state()))
    }

    fn set_brightness(&self, level: u32) {
        let now = narf_time::monotonic_ns();
        let value = i32::from(level != 0);
        // Dispatch the EV_LED event the same way a userspace
        // write() would, followed by the SYN_REPORT frame marker
        // every evdev stream carries.
        let _ = self.node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Led,
            code: evled::LED_MUTE,
            value,
        });
        let _ = self.node.dispatch(EvdevEvent::syn_report(now));
        // Drive the hardware when a transport hook is installed
        // (USB path): this callback is the only hardware writer,
        // matching Linux `elan_mute_led_set_brigtness`. The hook
        // deduplicates against the last driven state and records
        // success itself, so a failed send retries on the next
        // brightness write. With no hook (i2c-HID path) the pump
        // owns the drive and this is a bitmap-only update.
        if let Some(drive) = &self.drive {
            drive(level != 0);
        }
    }

    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }

    fn set_trigger(&self, trigger: Trigger) {
        *self.trigger.lock() = trigger;
    }
}

/// A registered mute LED. It leaves the LED class when this is dropped, which
/// whoever owns the touchpad does when the device goes: Linux registers the LED
/// with `devm_led_classdev_register`, for the life of the HID device.
#[derive(Debug)]
#[must_use = "the LED is unregistered when this is dropped"]
pub struct MuteLed {
    led: Arc<ElanMuteLedClass>,
    /// As the class has it: a second touchpad's LED has another name.
    class: Arc<dyn LedDevice>,
}

impl MuteLed {
    fn register(led: ElanMuteLedClass) -> Self {
        let led = narf_lib::sync::shared_arc(led);
        let class = register_led(led.clone());
        Self { led, class }
    }
}

impl core::ops::Deref for MuteLed {
    type Target = ElanMuteLedClass;
    fn deref(&self) -> &ElanMuteLedClass {
        &self.led
    }
}

impl Drop for MuteLed {
    fn drop(&mut self) {
        unregister_led(self.class.name());
    }
}

/// Register the mute LED class device for a bound HAS_LED Elan
/// touchpad, publishing `/sys/class/leds/elan:red:mute/`.
/// Call once per bound device, after its evdev node is
/// registered, and keep the result for as long as the device is bound.
pub fn register_mute_led(node: Arc<DeviceNode>) -> MuteLed {
    MuteLed::register(ElanMuteLedClass::new(node))
}

/// Register the mute LED class device with a direct hardware
/// drive hook (USB bind path; issue #2798). The hook is invoked
/// from `set_brightness` with the desired mute state and issues
/// the 0xBC Feature report through the binding's transport —
/// Linux `elan_mute_led_set_brigtness` parity. Same registration
/// semantics as [`register_mute_led`].
pub fn register_mute_led_with_drive(
    node: Arc<DeviceNode>,
    drive: Arc<dyn Fn(bool) + Send + Sync>,
) -> MuteLed {
    MuteLed::register(ElanMuteLedClass::new(node).with_hardware_drive(drive))
}

// ── Clickpad classification ────────────────────────────────────────
//
// Every Elan touchpad in the table is a clickpad (the touch
// surface and mechanical button are the same physical part). The
// driver always reports BTN_LEFT only, never BTN_RIGHT — a
// two-finger click in the lower-right corner is left to higher-
// level gesture code on the windowing side.
//
// We expose a tiny helper for parity with `hid_rmi::is_clickpad`
// — keeps the consumer-side code shape identical for both
// vendors.

/// Elan touchpads are always clickpads. Provided as a function
/// (rather than a const true) so the call-site reads symmetrically
/// with `hid_rmi::is_clickpad`.
pub const fn is_clickpad(_: &ElanDeviceMatch) -> bool {
    true
}

// ── Initcall registration ──────────────────────────────────────────

pub fn register_initcalls() {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "  hid-elan: loaded ({} device IDs)",
        ELAN_DEVICE_TABLE.len(),
    );
}
