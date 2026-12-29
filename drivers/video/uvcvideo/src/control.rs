// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! UVC class-specific control requests.
//!
//! Encodes the bmRequestType, bRequest, wValue, wIndex, and wLength
//! fields for UVC class requests as defined in:
//!
//! - UVC 1.5 §A.8 "Video Class-Specific Request Codes"
//! - UVC 1.5 §A.9.4 "Camera Terminal Control Selectors"
//! - UVC 1.5 §A.9.5 "Processing Unit Control Selectors"
//! - UVC 1.5 §A.9.7 "VideoStreaming Interface Control Selectors"
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_video.c`
//! `__uvc_query_ctrl()` lines 32-43 — bmRequestType encoding:
//!   `USB_TYPE_CLASS | USB_RECIP_INTERFACE | (query & 0x80 ? USB_DIR_IN : USB_DIR_OUT)`
//! and `uvc_video.c` `uvc_probe_video()` lines 440-480 — probe/commit loop.

use alloc::vec::Vec;

// ── Request codes (UVC 1.5 §A.8) ────────────────────────────────────

/// SET_CUR — set current value of a control.
pub const SET_CUR: u8 = 0x01;
/// GET_CUR — get current value.
pub const GET_CUR: u8 = 0x81;
/// GET_MIN — get minimum value.
pub const GET_MIN: u8 = 0x82;
/// GET_MAX — get maximum value.
pub const GET_MAX: u8 = 0x83;
/// GET_RES — get resolution (step) for the control.
pub const GET_RES: u8 = 0x84;
/// GET_LEN — get payload length.
pub const GET_LEN: u8 = 0x85;
/// GET_INFO — get capability bits for the control.
pub const GET_INFO: u8 = 0x86;
/// GET_DEF — get default value.
pub const GET_DEF: u8 = 0x87;

// ── Processing Unit control selectors (UVC 1.5 §A.9.5) ──────────────

pub const PU_BACKLIGHT_COMPENSATION_CONTROL: u8 = 0x01;
pub const PU_BRIGHTNESS_CONTROL: u8 = 0x02;
pub const PU_CONTRAST_CONTROL: u8 = 0x03;
pub const PU_GAIN_CONTROL: u8 = 0x04;
pub const PU_POWER_LINE_FREQUENCY_CONTROL: u8 = 0x05;
pub const PU_HUE_CONTROL: u8 = 0x06;
pub const PU_SATURATION_CONTROL: u8 = 0x07;
pub const PU_SHARPNESS_CONTROL: u8 = 0x08;
pub const PU_GAMMA_CONTROL: u8 = 0x09;
pub const PU_WHITE_BALANCE_TEMPERATURE_CONTROL: u8 = 0x0A;
pub const PU_WHITE_BALANCE_TEMPERATURE_AUTO_CONTROL: u8 = 0x0B;
pub const PU_WHITE_BALANCE_COMPONENT_CONTROL: u8 = 0x0C;
pub const PU_WHITE_BALANCE_COMPONENT_AUTO_CONTROL: u8 = 0x0D;
pub const PU_DIGITAL_MULTIPLIER_CONTROL: u8 = 0x0E;
pub const PU_DIGITAL_MULTIPLIER_LIMIT_CONTROL: u8 = 0x0F;
pub const PU_HUE_AUTO_CONTROL: u8 = 0x10;
pub const PU_ANALOG_VIDEO_STANDARD_CONTROL: u8 = 0x11;
pub const PU_ANALOG_LOCK_STATUS_CONTROL: u8 = 0x12;

// ── Camera Terminal control selectors (UVC 1.5 §A.9.4) ──────────────

pub const CT_SCANNING_MODE_CONTROL: u8 = 0x01;
pub const CT_AE_MODE_CONTROL: u8 = 0x02;
pub const CT_AE_PRIORITY_CONTROL: u8 = 0x03;
pub const CT_EXPOSURE_TIME_ABSOLUTE_CONTROL: u8 = 0x04;
pub const CT_EXPOSURE_TIME_RELATIVE_CONTROL: u8 = 0x05;
pub const CT_FOCUS_ABSOLUTE_CONTROL: u8 = 0x06;
pub const CT_FOCUS_RELATIVE_CONTROL: u8 = 0x07;
pub const CT_FOCUS_AUTO_CONTROL: u8 = 0x08;
pub const CT_IRIS_ABSOLUTE_CONTROL: u8 = 0x09;
pub const CT_IRIS_RELATIVE_CONTROL: u8 = 0x0A;
pub const CT_ZOOM_ABSOLUTE_CONTROL: u8 = 0x0B;
pub const CT_ZOOM_RELATIVE_CONTROL: u8 = 0x0C;
pub const CT_PANTILT_ABSOLUTE_CONTROL: u8 = 0x0D;
pub const CT_PANTILT_RELATIVE_CONTROL: u8 = 0x0E;
pub const CT_ROLL_ABSOLUTE_CONTROL: u8 = 0x0F;
pub const CT_ROLL_RELATIVE_CONTROL: u8 = 0x10;
pub const CT_PRIVACY_CONTROL: u8 = 0x11;
pub const CT_REGION_OF_INTEREST_CONTROL: u8 = 0x14;

// ── VC interface control selectors (UVC 1.5 §A.9.1) ─────────────────

/// Why the camera refused the last request.
pub const VC_REQUEST_ERROR_CODE_CONTROL: u8 = 0x02;

// ── VS interface control selectors (UVC 1.5 §A.9.7) ─────────────────

pub const VS_PROBE_CONTROL: u8 = 0x01;
pub const VS_COMMIT_CONTROL: u8 = 0x02;

// ── bmRequestType values ─────────────────────────────────────────────
//
// Linux uvc_video.c line 36:
//   u8 type = USB_TYPE_CLASS | USB_RECIP_INTERFACE;
//   type |= (query & 0x80) ? USB_DIR_IN : USB_DIR_OUT;
//
// USB_TYPE_CLASS = 0x20, USB_RECIP_INTERFACE = 0x01
// USB_DIR_IN = 0x80, USB_DIR_OUT = 0x00.

/// bmRequestType for a class-to-device (OUT) request on an interface.
pub const BM_REQUEST_TYPE_CLASS_OUT: u8 = 0x21;
/// bmRequestType for a class-from-device (IN) request on an interface.
pub const BM_REQUEST_TYPE_CLASS_IN: u8 = 0xA1;

/// Returns the correct bmRequestType for a given UVC request code.
/// GET_* requests have bit 7 set and map to IN; SET_* maps to OUT.
pub fn bm_request_type(request_code: u8) -> u8 {
    if request_code & 0x80 != 0 {
        BM_REQUEST_TYPE_CLASS_IN
    } else {
        BM_REQUEST_TYPE_CLASS_OUT
    }
}

/// Encode the `wValue` field for a control request.
///
/// Per Linux `uvc_video.c` line 31:
///   `usb_control_msg(..., cs << 8, unit << 8 | intfnum, ...)`.
/// So wValue = (control_selector << 8) | 0x00.
pub fn w_value(control_selector: u8) -> u16 {
    (control_selector as u16) << 8
}

/// Encode the `wIndex` field for a control request.
///
/// Per Linux `uvc_video.c` line 31:
///   `wIndex = unit_id << 8 | intfnum`.
pub fn w_index(unit_id: u8, interface_num: u8) -> u16 {
    ((unit_id as u16) << 8) | (interface_num as u16)
}

// ── Control range descriptor ─────────────────────────────────────────

/// GET_MIN / GET_MAX / GET_RES / GET_CUR / GET_DEF response for a 2-byte
/// integer control (e.g. brightness, contrast, gain).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct ControlRange {
    pub min: i16,
    pub max: i16,
    pub res: i16,
    pub cur: i16,
    pub def: i16,
}

impl ControlRange {
    /// Decode a 2-byte LE signed integer from a GET_* response.
    pub fn parse_i16(buf: &[u8]) -> Option<i16> {
        if buf.len() < 2 {
            return None;
        }
        Some(i16::from_le_bytes([buf[0], buf[1]]))
    }
}

/// High-level control IDs exposed to the V4L2-equivalent surface.
///
/// Maps to the UVC processing-unit or camera-terminal selector plus
/// the unit ID of the entity that owns the control.
///
/// These are the standard controls of `uvc_ctrl_mappings` in Linux v7.4. Several of
/// them may be fields of one UVC control, like the pan and the tilt of a camera
/// ([`ControlId::field`]). The digital multiplier and its limit, the analog video
/// standard and its lock and the scanning mode have no V4L2 control.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlId {
    Brightness,
    Contrast,
    Saturation,
    Gain,
    WhiteBalanceTemperature,
    WhiteBalanceAuto,
    Hue,
    Sharpness,
    Gamma,
    Backlight,
    /// PU power-line frequency (V4L2 enum: 0 disabled, 1 50 Hz,
    /// 2 60 Hz, 3 auto).
    PowerLineFrequency,
    /// PU hue-auto (V4L2 boolean).
    HueAuto,
    Zoom,
    Focus,
    AutoFocus,
    ExposureTimeAbsolute,
    AeMode,
    /// CT auto-exposure priority (V4L2 boolean).
    AePriority,
    /// CT iris absolute.
    IrisAbsolute,
    /// CT privacy (V4L2 boolean).
    Privacy,
    BlueBalance,
    RedBalance,
    /// The automatic white balance of a camera that has it for the components.
    WhiteBalanceComponentAuto,
    IrisRelative,
    ZoomContinuous,
    PanAbsolute,
    TiltAbsolute,
    PanSpeed,
    TiltSpeed,
    /// The part of the picture that the camera adjusts itself by, a rectangle
    /// ([`region`]).
    RoiRect,
    /// What it adjusts by that part.
    RoiAuto,
}

/// Every control, those of the Processing Unit first, by their selectors.
const CONTROLS: [ControlId; 31] = [
    ControlId::Backlight,
    ControlId::Brightness,
    ControlId::Contrast,
    ControlId::Gain,
    ControlId::PowerLineFrequency,
    ControlId::Hue,
    ControlId::Saturation,
    ControlId::Sharpness,
    ControlId::Gamma,
    ControlId::WhiteBalanceTemperature,
    ControlId::WhiteBalanceAuto,
    ControlId::BlueBalance,
    ControlId::RedBalance,
    ControlId::WhiteBalanceComponentAuto,
    ControlId::HueAuto,
    ControlId::AeMode,
    ControlId::AePriority,
    ControlId::ExposureTimeAbsolute,
    ControlId::Focus,
    ControlId::AutoFocus,
    ControlId::IrisAbsolute,
    ControlId::IrisRelative,
    ControlId::Zoom,
    ControlId::ZoomContinuous,
    ControlId::PanAbsolute,
    ControlId::TiltAbsolute,
    ControlId::PanSpeed,
    ControlId::TiltSpeed,
    ControlId::Privacy,
    ControlId::RoiRect,
    ControlId::RoiAuto,
];

/// How a field of a UVC control holds a value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Codec {
    Unsigned(u8),
    Signed(u8),
    /// The lowest bits of a byte.
    Bits(u8),
    /// A byte that says which way, and `gap` bytes later how fast
    /// (`uvc_ctrl_get_rel_speed`, `uvc_ctrl_get_zoom`).
    Speed {
        gap: u8,
    },
}

/// Where a V4L2 control is in the data of a UVC control
/// (`struct uvc_control_mapping`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The bytes that the whole control has.
    pub size: u8,
    at: u8,
    codec: Codec,
}

impl Field {
    /// The value in `data`, the answer to `request` for the whole control.
    /// `None` if that is too short.
    pub fn get(self, request: u8, data: &[u8]) -> Option<i32> {
        let data = data.get(usize::from(self.at)..)?;
        match self.codec {
            Codec::Bits(bits) => Some(i32::from(*data.first()? & (0xff >> (8 - bits)))),
            Codec::Unsigned(len) => {
                let bytes = data.get(..usize::from(len))?;
                let value = bytes
                    .iter()
                    .rev()
                    .fold(0u32, |v, b| (v << 8) | u32::from(*b));
                Some(value as i32)
            }
            Codec::Signed(len) => {
                let bytes = data.get(..usize::from(len))?;
                let value = bytes
                    .iter()
                    .rev()
                    .fold(0u32, |v, b| (v << 8) | u32::from(*b));
                let unused = 32 - 8 * u32::from(len);
                Some(((value << unused) as i32) >> unused)
            }
            Codec::Speed { gap } => {
                let speed = i32::from(*data.get(usize::from(gap))?);
                // Only the current value has a direction.
                match (request, *data.first()? as i8) {
                    (GET_CUR, 0) => Some(0),
                    (GET_CUR, ..0) => Some(-speed),
                    _ => Some(speed),
                }
            }
        }
    }

    /// Put `value` into `data`, which is that of the whole control, and leave
    /// the other fields. False if it is too short.
    pub fn set(self, value: i32, data: &mut [u8]) -> bool {
        let Some(data) = data.get_mut(usize::from(self.at)..) else {
            return false;
        };
        match self.codec {
            Codec::Bits(bits) => {
                let mask = 0xff >> (8 - bits);
                let Some(byte) = data.first_mut() else {
                    return false;
                };
                *byte = (*byte & !mask) | (value as u8 & mask);
            }
            Codec::Unsigned(len) | Codec::Signed(len) => {
                let Some(bytes) = data.get_mut(..usize::from(len)) else {
                    return false;
                };
                let value = value.to_le_bytes();
                bytes.copy_from_slice(&value[..usize::from(len)]);
            }
            Codec::Speed { gap } => {
                let speed = value.unsigned_abs().min(0xff) as u8;
                let Some(place) = data.get_mut(usize::from(gap)) else {
                    return false;
                };
                *place = speed;
                data[0] = value.signum() as u8;
            }
        }
        true
    }

    /// Whether the control has nothing but this value, so that it can be set
    /// without a look at what it is.
    pub fn is_whole(self) -> bool {
        match self.codec {
            Codec::Unsigned(len) | Codec::Signed(len) => len == self.size,
            Codec::Bits(_) | Codec::Speed { .. } => false,
        }
    }
}

impl ControlId {
    /// Returns `(unit_selector_byte, is_camera_terminal)`.
    ///
    /// Processing-unit controls use the PU selector and are sent to
    /// `unit_id = pu_unit_id`. Camera-terminal controls use the CT
    /// selector and are sent to `unit_id = ct_unit_id`.
    pub fn selector_and_is_ct(self) -> (u8, bool) {
        match self {
            ControlId::Brightness => (PU_BRIGHTNESS_CONTROL, false),
            ControlId::Contrast => (PU_CONTRAST_CONTROL, false),
            ControlId::Saturation => (PU_SATURATION_CONTROL, false),
            ControlId::Gain => (PU_GAIN_CONTROL, false),
            ControlId::WhiteBalanceTemperature => (PU_WHITE_BALANCE_TEMPERATURE_CONTROL, false),
            ControlId::WhiteBalanceAuto => (PU_WHITE_BALANCE_TEMPERATURE_AUTO_CONTROL, false),
            ControlId::Hue => (PU_HUE_CONTROL, false),
            ControlId::Sharpness => (PU_SHARPNESS_CONTROL, false),
            ControlId::Gamma => (PU_GAMMA_CONTROL, false),
            ControlId::Backlight => (PU_BACKLIGHT_COMPENSATION_CONTROL, false),
            ControlId::PowerLineFrequency => (PU_POWER_LINE_FREQUENCY_CONTROL, false),
            ControlId::HueAuto => (PU_HUE_AUTO_CONTROL, false),
            ControlId::Zoom => (CT_ZOOM_ABSOLUTE_CONTROL, true),
            ControlId::Focus => (CT_FOCUS_ABSOLUTE_CONTROL, true),
            ControlId::AutoFocus => (CT_FOCUS_AUTO_CONTROL, true),
            ControlId::ExposureTimeAbsolute => (CT_EXPOSURE_TIME_ABSOLUTE_CONTROL, true),
            ControlId::AeMode => (CT_AE_MODE_CONTROL, true),
            ControlId::AePriority => (CT_AE_PRIORITY_CONTROL, true),
            ControlId::IrisAbsolute => (CT_IRIS_ABSOLUTE_CONTROL, true),
            ControlId::Privacy => (CT_PRIVACY_CONTROL, true),
            ControlId::BlueBalance | ControlId::RedBalance => {
                (PU_WHITE_BALANCE_COMPONENT_CONTROL, false)
            }
            ControlId::WhiteBalanceComponentAuto => {
                (PU_WHITE_BALANCE_COMPONENT_AUTO_CONTROL, false)
            }
            ControlId::IrisRelative => (CT_IRIS_RELATIVE_CONTROL, true),
            ControlId::ZoomContinuous => (CT_ZOOM_RELATIVE_CONTROL, true),
            ControlId::PanAbsolute | ControlId::TiltAbsolute => (CT_PANTILT_ABSOLUTE_CONTROL, true),
            ControlId::PanSpeed | ControlId::TiltSpeed => (CT_PANTILT_RELATIVE_CONTROL, true),
            ControlId::RoiRect | ControlId::RoiAuto => (CT_REGION_OF_INTEREST_CONTROL, true),
        }
    }

    /// The first [`ControlId`] for a `(selector, is_camera_terminal)` pair, or
    /// `None` when V4L2 has no control for it.
    pub fn from_selector(selector: u8, is_ct: bool) -> Option<ControlId> {
        let mut controls = CONTROLS.iter().copied();
        controls.find(|id| id.selector_and_is_ct() == (selector, is_ct))
    }

    /// The V4L2 control ID for this control
    /// (`include/uapi/linux/v4l2-controls.h`, TI Linux 6.6 mirror):
    /// user class base `0x00980900` — brightness +0, contrast +1,
    /// saturation +2, hue +3, auto-white-balance +12, gamma +16,
    /// gain +19, power-line frequency +24, hue-auto +25, white-balance
    /// temperature +26, sharpness +27, backlight compensation +28;
    /// camera class base `0x009a0900` — exposure-auto +1,
    /// exposure-absolute +2, exposure-auto-priority +3, focus-absolute
    /// +10, focus-auto +12, zoom-absolute +13, privacy +16,
    /// iris-absolute +17.
    pub fn v4l2_id(self) -> u32 {
        const USER: u32 = 0x0098_0900;
        const CAMERA: u32 = 0x009a_0900;
        match self {
            ControlId::Brightness => USER,
            ControlId::Contrast => USER + 1,
            ControlId::Saturation => USER + 2,
            ControlId::Hue => USER + 3,
            ControlId::WhiteBalanceAuto => USER + 12,
            ControlId::Gamma => USER + 16,
            ControlId::Gain => USER + 19,
            ControlId::PowerLineFrequency => USER + 24,
            ControlId::HueAuto => USER + 25,
            ControlId::WhiteBalanceTemperature => USER + 26,
            ControlId::Sharpness => USER + 27,
            ControlId::Backlight => USER + 28,
            ControlId::AeMode => CAMERA + 1,
            ControlId::ExposureTimeAbsolute => CAMERA + 2,
            ControlId::AePriority => CAMERA + 3,
            ControlId::Focus => CAMERA + 10,
            ControlId::AutoFocus => CAMERA + 12,
            ControlId::Zoom => CAMERA + 13,
            ControlId::Privacy => CAMERA + 16,
            ControlId::IrisAbsolute => CAMERA + 17,
            ControlId::WhiteBalanceComponentAuto => USER + 12,
            ControlId::RedBalance => USER + 14,
            ControlId::BlueBalance => USER + 15,
            ControlId::PanAbsolute => CAMERA + 8,
            ControlId::TiltAbsolute => CAMERA + 9,
            ControlId::ZoomContinuous => CAMERA + 15,
            ControlId::IrisRelative => CAMERA + 18,
            ControlId::PanSpeed => CAMERA + 32,
            ControlId::TiltSpeed => CAMERA + 33,
            // `V4L2_CID_USER_UVC_BASE`
            ControlId::RoiRect => USER + 0x11e0 + 1,
            ControlId::RoiAuto => USER + 0x11e0 + 2,
        }
    }

    /// The first control that V4L2 calls `id`. The automatic white balance may
    /// be [`ControlId::WhiteBalanceComponentAuto`] too.
    pub fn from_v4l2_id(id: u32) -> Option<ControlId> {
        CONTROLS.iter().copied().find(|c| c.v4l2_id() == id)
    }

    /// Display name used in `v4l2_queryctrl` (matches the V4L2
    /// control names in `v4l2-controls.h` / the V4L2 documentation).
    pub fn name(self) -> &'static str {
        match self {
            ControlId::Brightness => "Brightness",
            ControlId::Contrast => "Contrast",
            ControlId::Saturation => "Saturation",
            ControlId::Gain => "Gain",
            ControlId::WhiteBalanceTemperature => "White Balance Temperature",
            ControlId::WhiteBalanceAuto | ControlId::WhiteBalanceComponentAuto => {
                "White Balance, Automatic"
            }
            ControlId::RedBalance => "Red Balance",
            ControlId::BlueBalance => "Blue Balance",
            ControlId::PanAbsolute => "Pan, Absolute",
            ControlId::TiltAbsolute => "Tilt, Absolute",
            ControlId::ZoomContinuous => "Zoom, Continuous",
            ControlId::IrisRelative => "Iris, Relative",
            ControlId::PanSpeed => "Pan, Speed",
            ControlId::TiltSpeed => "Tilt, Speed",
            ControlId::RoiRect => "Region of Interest Rectangle",
            ControlId::RoiAuto => "Region of Interest Auto Ctrls",
            ControlId::Hue => "Hue",
            ControlId::Sharpness => "Sharpness",
            ControlId::Gamma => "Gamma",
            ControlId::Backlight => "Backlight Compensation",
            ControlId::PowerLineFrequency => "Power Line Frequency",
            ControlId::HueAuto => "Hue, Automatic",
            ControlId::Zoom => "Zoom, Absolute",
            ControlId::Focus => "Focus, Absolute",
            ControlId::AutoFocus => "Focus, Automatic",
            ControlId::ExposureTimeAbsolute => "Exposure, Absolute",
            ControlId::AeMode => "Exposure, Auto",
            ControlId::AePriority => "Exposure, Auto Priority",
            ControlId::IrisAbsolute => "Iris, Absolute",
            ControlId::Privacy => "Privacy",
        }
    }
}

/// Build the [`ControlId`] list a device actually supports from the
/// Processing Unit and Camera Terminal `bmControls` bitmaps.
///
/// The bitmap bit for a control is *not* its selector minus one: UVC 1.5
/// §3.7.2.5 Table 3-8 (PU) orders the bits brightness, contrast, hue,
/// saturation, sharpness, gamma, white-balance temperature, white-balance
/// component, backlight compensation, gain, power-line frequency, hue
/// auto, white-balance-temperature auto, … and §3.7.2.3 Table 3-6 (CT)
/// puts focus auto at D17 and privacy at D18. [`ControlId::bm_controls_bit`]
/// carries the bit of each control, the `.index` column of Linux
/// `uvc_ctrls[]` (`drivers/media/usb/uvc/uvc_ctrl.c`). D0 is the
/// least-significant bit of the first `bmControls` byte; the in-tree
/// descriptor parsers pack the bitmap bytes little-endian into a `u32`.
///
/// PU controls come first in selector order, then CT controls. Bitmap
/// bits with no [`ControlId`] mapping are skipped, never advertised.
pub fn supported_controls(pu_bitmap: u32, ct_bitmap: u32) -> Vec<ControlId> {
    let described = |id: &ControlId| {
        let (_, is_ct) = id.selector_and_is_ct();
        let bitmap = if is_ct { ct_bitmap } else { pu_bitmap };
        bitmap & (1u32 << id.bm_controls_bit()) != 0
    };
    CONTROLS.iter().copied().filter(described).collect()
}

// ── Control routing ──────────────────────────────────────────────────

/// Route a logical control to the `(unit_id, selector)` pair a UVC
/// class control transfer must address.
///
/// Processing-unit controls are sent to the Processing Unit
/// (`pu_unit_id`); camera-terminal controls to the Camera Terminal
/// (`ct_unit_id`). The selector byte comes from
/// [`ControlId::selector_and_is_ct`]; pair the result with
/// [`w_value`] / [`w_index`] to build the transfer.
///
/// Returns `None` when the addressed unit is absent (unit ID 0) —
/// the caller must not issue a transfer to unit 0.
///
/// This logic is the survivor of the excised `v4l2::Camera`
/// abstraction (#810): its `control_routing` was the only production
/// asset that layer held, and the V4L2 control path (#809) routes
/// through here.
pub fn route_control(id: ControlId, pu_unit_id: u8, ct_unit_id: u8) -> Option<(u8, u8)> {
    let (selector, is_ct) = id.selector_and_is_ct();
    let unit_id = if is_ct { ct_unit_id } else { pu_unit_id };
    if unit_id == 0 {
        return None;
    }
    Some((unit_id, selector))
}

// ── Control types and menus ──────────────────────────────────────────

/// How a control presents itself to V4L2 (`v4l2_ctrl_type`).
///
/// Linux reference: the `uvc_ctrl_mappings[]` table in
/// `drivers/media/usb/uvc/uvc_ctrl.c`, which gives every standard UVC
/// control a V4L2 type: the `*_AUTO` / priority / privacy selectors are
/// `V4L2_CTRL_TYPE_BOOLEAN`, power-line frequency and auto-exposure are
/// `V4L2_CTRL_TYPE_MENU`, everything else `V4L2_CTRL_TYPE_INTEGER`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlKind {
    Integer,
    Boolean,
    Menu,
    Bitmask,
    /// A `struct v4l2_rect` in the memory of the program.
    Rect,
}

/// `V4L2_CTRL_TYPE_INTEGER` (videodev2.h).
pub const V4L2_CTRL_TYPE_INTEGER: u32 = 1;
/// `V4L2_CTRL_TYPE_BOOLEAN`.
pub const V4L2_CTRL_TYPE_BOOLEAN: u32 = 2;
/// `V4L2_CTRL_TYPE_MENU`.
pub const V4L2_CTRL_TYPE_MENU: u32 = 3;
/// `V4L2_CTRL_TYPE_BITMASK`.
pub const V4L2_CTRL_TYPE_BITMASK: u32 = 8;
/// `V4L2_CTRL_TYPE_RECT`.
pub const V4L2_CTRL_TYPE_RECT: u32 = 0x0107;

impl ControlKind {
    /// The `v4l2_ctrl_type` value.
    pub fn v4l2_type(self) -> u32 {
        match self {
            ControlKind::Integer => V4L2_CTRL_TYPE_INTEGER,
            ControlKind::Boolean => V4L2_CTRL_TYPE_BOOLEAN,
            ControlKind::Menu => V4L2_CTRL_TYPE_MENU,
            ControlKind::Bitmask => V4L2_CTRL_TYPE_BITMASK,
            ControlKind::Rect => V4L2_CTRL_TYPE_RECT,
        }
    }
}

/// `V4L2_CID_POWER_LINE_FREQUENCY` menu items (v4l2-ctrls-defs.c).
pub const POWER_LINE_FREQUENCY_MENU: &[&str] = &["Disabled", "50 Hz", "60 Hz", "Auto"];
/// `V4L2_CID_EXPOSURE_AUTO` menu items (v4l2-ctrls-defs.c), in V4L2 value
/// order: `V4L2_EXPOSURE_AUTO`, `_MANUAL`, `_SHUTTER_PRIORITY`,
/// `_APERTURE_PRIORITY`.
pub const EXPOSURE_AUTO_MENU: &[&str] = &[
    "Auto Mode",
    "Manual Mode",
    "Shutter Priority Mode",
    "Aperture Priority Mode",
];

/// The UVC `bAutoExposureMode` bit for each [`EXPOSURE_AUTO_MENU`] item
/// (UVC 1.5 §4.2.2.1.2: D0 manual, D1 auto, D2 shutter priority, D3
/// aperture priority). Linux `exposure_auto_mapping` uses the same table.
const AE_MODE_BITS: [i32; 4] = [2, 1, 4, 8];

impl ControlId {
    /// The control's V4L2 type.
    pub fn kind(self) -> ControlKind {
        match self {
            ControlId::WhiteBalanceAuto
            | ControlId::WhiteBalanceComponentAuto
            | ControlId::HueAuto
            | ControlId::AutoFocus
            | ControlId::AePriority
            | ControlId::Privacy => ControlKind::Boolean,
            ControlId::PowerLineFrequency | ControlId::AeMode => ControlKind::Menu,
            ControlId::RoiAuto => ControlKind::Bitmask,
            ControlId::RoiRect => ControlKind::Rect,
            _ => ControlKind::Integer,
        }
    }

    /// Where the control's value is, in the data of the UVC control that it
    /// belongs to (`uvc_ctrl_mappings`).
    pub fn field(self) -> Field {
        let field = |size, at, codec| Field { size, at, codec };
        match self {
            ControlId::Brightness | ControlId::Hue => field(2, 0, Codec::Signed(2)),
            ControlId::BlueBalance => field(4, 0, Codec::Signed(2)),
            ControlId::RedBalance => field(4, 2, Codec::Signed(2)),
            ControlId::PanAbsolute => field(8, 0, Codec::Signed(4)),
            ControlId::TiltAbsolute => field(8, 4, Codec::Signed(4)),
            ControlId::PanSpeed => field(4, 0, Codec::Speed { gap: 1 }),
            ControlId::TiltSpeed => field(4, 2, Codec::Speed { gap: 1 }),
            // The byte between the two is for the digital zoom.
            ControlId::ZoomContinuous => field(3, 0, Codec::Speed { gap: 2 }),
            ControlId::IrisRelative => field(1, 0, Codec::Signed(1)),
            ControlId::ExposureTimeAbsolute => field(4, 0, Codec::Unsigned(4)),
            ControlId::PowerLineFrequency => field(1, 0, Codec::Bits(2)),
            ControlId::AeMode => field(1, 0, Codec::Bits(4)),
            // Four numbers of 16 bits, see [`region`].
            ControlId::RoiRect => field(10, 0, Codec::Unsigned(4)),
            ControlId::RoiAuto => field(10, 8, Codec::Unsigned(2)),
            _ => match self.kind() {
                ControlKind::Boolean => field(1, 0, Codec::Bits(1)),
                _ => field(2, 0, Codec::Unsigned(2)),
            },
        }
    }

    /// The size in bytes of the control's UVC control (`uvc_ctrls`).
    pub fn spec_len(self) -> u8 {
        self.field().size
    }

    /// Whether the camera tells what the control is (`UVC_CTRL_FLAG_GET_CUR`), if it does
    /// not answer to GET_INFO.
    /// What moves relative to where it is has no value.
    pub fn has_value(self) -> bool {
        !matches!(self, ControlId::IrisRelative | ControlId::ZoomContinuous)
    }

    /// Whether the camera changes the control by itself, if it does not answer to
    /// GET_INFO (`UVC_CTRL_FLAG_AUTO_UPDATE` in `uvc_ctrls`).
    pub fn changes_by_itself(self) -> bool {
        matches!(
            self,
            ControlId::Hue
                | ControlId::WhiteBalanceTemperature
                | ControlId::BlueBalance
                | ControlId::RedBalance
                | ControlId::ExposureTimeAbsolute
                | ControlId::Focus
                | ControlId::IrisAbsolute
                | ControlId::IrisRelative
                | ControlId::Zoom
                | ControlId::ZoomContinuous
                | ControlId::PanAbsolute
                | ControlId::TiltAbsolute
                | ControlId::PanSpeed
                | ControlId::TiltSpeed
                | ControlId::Privacy
                | ControlId::RoiRect
                | ControlId::RoiAuto
        )
    }

    /// Whether the value has a sign (`uvc_control_mapping::data_type`).
    pub fn is_signed(self) -> bool {
        !matches!(self.field().codec, Codec::Unsigned(_))
    }

    /// Whether a camera that forgets its controls has this one set again
    /// (`UVC_CTRL_FLAG_RESTORE`): it says what the camera is like, not what it is to do.
    pub fn is_restored(self) -> bool {
        let region = matches!(self, ControlId::RoiRect | ControlId::RoiAuto);
        self.has_value() && !self.is_speed() && !region
    }

    /// Whether the value is a speed, so that the least one is the greatest one
    /// the other way (`uvc_ctrl_is_relative_ptz`).
    pub fn is_speed(self) -> bool {
        matches!(self.field().codec, Codec::Speed { .. })
    }

    /// The `bmControls` bit that advertises this control in its unit's
    /// descriptor (UVC 1.5 Table 3-8 for the Processing Unit, Table 3-6
    /// for the Camera Terminal; Linux `uvc_ctrls[].index`).
    pub fn bm_controls_bit(self) -> u32 {
        match self {
            ControlId::Brightness => 0,
            ControlId::Contrast => 1,
            ControlId::Hue => 2,
            ControlId::Saturation => 3,
            ControlId::Sharpness => 4,
            ControlId::Gamma => 5,
            ControlId::WhiteBalanceTemperature => 6,
            ControlId::Backlight => 8,
            ControlId::Gain => 9,
            ControlId::PowerLineFrequency => 10,
            ControlId::HueAuto => 11,
            ControlId::WhiteBalanceAuto => 12,
            ControlId::AeMode => 1,
            ControlId::AePriority => 2,
            ControlId::ExposureTimeAbsolute => 3,
            ControlId::Focus => 5,
            ControlId::IrisAbsolute => 7,
            ControlId::Zoom => 9,
            ControlId::AutoFocus => 17,
            ControlId::Privacy => 18,
            ControlId::BlueBalance | ControlId::RedBalance => 7,
            ControlId::WhiteBalanceComponentAuto => 13,
            ControlId::IrisRelative => 8,
            ControlId::ZoomContinuous => 10,
            ControlId::PanAbsolute | ControlId::TiltAbsolute => 11,
            ControlId::PanSpeed | ControlId::TiltSpeed => 12,
            ControlId::RoiRect | ControlId::RoiAuto => 21,
        }
    }

    /// Menu item names, indexed by V4L2 value. Empty for non-menu controls.
    pub fn menu_names(self) -> &'static [&'static str] {
        match self {
            ControlId::PowerLineFrequency => POWER_LINE_FREQUENCY_MENU,
            ControlId::AeMode => EXPOSURE_AUTO_MENU,
            _ => &[],
        }
    }

    /// Translate a value read from the device (GET_CUR/GET_DEF) into the
    /// V4L2 value. Only auto-exposure differs: the device reports one
    /// `bAutoExposureMode` bit, V4L2 a menu index. `None` for a device
    /// value with no menu item (no bit, or several); Linux then passes the
    /// raw value through, which callers may do too.
    pub fn uvc_to_v4l2(self, raw: i32) -> Option<i32> {
        match self {
            ControlId::AeMode => AE_MODE_BITS
                .iter()
                .position(|&bit| bit == raw)
                .map(|i| i as i32),
            _ => Some(raw),
        }
    }

    /// Translate a V4L2 value into the value SET_CUR carries. Inverse of
    /// [`ControlId::uvc_to_v4l2`]; `None` for an auto-exposure index past
    /// the menu.
    pub fn v4l2_to_uvc(self, value: i32) -> Option<i32> {
        match self {
            ControlId::AeMode => usize::try_from(value)
                .ok()
                .and_then(|i| AE_MODE_BITS.get(i))
                .copied(),
            _ => Some(value),
        }
    }

    /// What V4L2 calls the value of this control in `data`, the UVC control that it is
    /// in. A mode with no menu item is as the camera says it. `None` if `data` is too
    /// short.
    pub fn value_in(self, data: &[u8]) -> Option<i32> {
        let raw = self.field().get(GET_CUR, data)?;
        Some(self.uvc_to_v4l2(raw).unwrap_or(raw))
    }

    /// Put the V4L2 value `value` into `data`, the UVC control that it is in.
    pub fn put_in(self, value: i32, data: &mut [u8]) {
        let raw = self.v4l2_to_uvc(value).unwrap_or(value);
        self.field().set(raw, data);
    }
}

/// `uvc_get_rect`: the left, top, width and height of the region of interest in `data`,
/// the UVC control, which has its first and last lines and columns. `None` if that is no
/// rectangle.
pub fn region(data: &[u8]) -> Option<[i32; 4]> {
    let at = |at: usize| {
        Some(i32::from(u16::from_le_bytes([
            *data.get(at)?,
            *data.get(at + 1)?,
        ])))
    };
    let [top, left, bottom, right] = [at(0)?, at(2)?, at(4)?, at(6)?];
    (left <= right && top <= bottom).then_some([left, top, right - left + 1, bottom - top + 1])
}

/// `uvc_set_rect`: put the left, top, width and height `rect` into `data`, the UVC
/// control of the region of interest.
pub fn set_region([left, top, width, height]: [i32; 4], data: &mut [u8]) {
    // Without a sign, as a sum with `v4l2_rect::height` is.
    let last = |first: i32, count: i32| {
        let last = first.wrapping_add(count).wrapping_sub(1) as u32;
        last.min(0xffff) as i32
    };
    let values = [top, left, last(top, height), last(left, width)];
    for (place, value) in data.chunks_exact_mut(2).zip(values) {
        place.copy_from_slice(&(value.min(0xffff) as u16).to_le_bytes());
    }
}

/// The V4L2 menu mask of the auto-exposure modes a camera supports, from
/// its GET_RES answer: for `CT_AE_MODE_CONTROL` UVC 1.5 §4.2.2.1.2 defines
/// GET_RES as the bitmap of supported `bAutoExposureMode` values (there is
/// no GET_MIN/GET_MAX). Bit *i* of the result is set when menu item *i* of
/// [`EXPOSURE_AUTO_MENU`] is usable — Linux `uvc_ctrl_init_ctrl()` builds
/// the same mask through `menu_mapping`.
pub fn ae_mode_menu_mask(res_bitmap: i32) -> u64 {
    let mut mask = 0u64;
    for (i, &bit) in AE_MODE_BITS.iter().enumerate() {
        if res_bitmap & bit != 0 {
            mask |= 1 << i;
        }
    }
    mask
}

/// The V4L2 menu mask of the power-line-frequency settings in `[min, max]`
/// (the device's GET_MIN/GET_MAX). UVC 1.1 defines 0..=2; UVC 1.5 adds 3
/// (auto). Values past the menu are dropped.
pub fn power_line_menu_mask(min: i32, max: i32) -> u64 {
    let items = POWER_LINE_FREQUENCY_MENU.len() as i32;
    let mut mask = 0u64;
    for v in min.max(0)..=max.min(items - 1) {
        mask |= 1 << v;
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_kinds_follow_linux_mappings() {
        assert_eq!(ControlId::Brightness.kind(), ControlKind::Integer);
        assert_eq!(ControlId::AutoFocus.kind(), ControlKind::Boolean);
        assert_eq!(ControlId::Privacy.kind(), ControlKind::Boolean);
        assert_eq!(ControlId::PowerLineFrequency.kind(), ControlKind::Menu);
        assert_eq!(ControlId::AeMode.kind(), ControlKind::Menu);
        assert_eq!(ControlKind::Menu.v4l2_type(), 3);
        assert_eq!(ControlId::ExposureTimeAbsolute.spec_len(), 4);
        assert_eq!(ControlId::Brightness.spec_len(), 2);
        assert_eq!(ControlId::AeMode.spec_len(), 1);
    }

    #[test]
    fn auto_exposure_maps_between_bits_and_menu_items() {
        // Auto (V4L2 0) is UVC bit D1, manual (V4L2 1) is D0.
        assert_eq!(ControlId::AeMode.uvc_to_v4l2(2), Some(0));
        assert_eq!(ControlId::AeMode.uvc_to_v4l2(1), Some(1));
        assert_eq!(ControlId::AeMode.uvc_to_v4l2(8), Some(3));
        assert_eq!(ControlId::AeMode.uvc_to_v4l2(3), None);
        assert_eq!(ControlId::AeMode.v4l2_to_uvc(0), Some(2));
        assert_eq!(ControlId::AeMode.v4l2_to_uvc(2), Some(4));
        assert_eq!(ControlId::AeMode.v4l2_to_uvc(4), None);
        assert_eq!(ControlId::Brightness.v4l2_to_uvc(-7), Some(-7));
        // A camera with manual + aperture priority (D0 | D3).
        assert_eq!(ae_mode_menu_mask(0x09), 0b1010);
    }

    #[test]
    fn power_line_mask_follows_the_device_range() {
        assert_eq!(power_line_menu_mask(0, 2), 0b0111);
        assert_eq!(power_line_menu_mask(0, 3), 0b1111);
        assert_eq!(power_line_menu_mask(1, 9), 0b1110);
        assert_eq!(ControlId::PowerLineFrequency.menu_names()[1], "50 Hz");
        assert!(ControlId::Gain.menu_names().is_empty());
    }

    #[test]
    fn bitmap_bits_follow_the_uvc_tables_not_the_selectors() {
        // PU D0 brightness, D1 contrast, D2 hue, D3 saturation; D9 gain,
        // D10 power line, D12 white-balance-temperature auto.
        assert_eq!(
            supported_controls(0b1_0110_0000_1111, 0),
            [
                ControlId::Brightness,
                ControlId::Contrast,
                ControlId::Gain,
                ControlId::PowerLineFrequency,
                ControlId::Hue,
                ControlId::Saturation,
                ControlId::WhiteBalanceAuto,
            ]
        );
        // CT D7 iris absolute, D9 zoom absolute, D11 pan and tilt, D17 focus
        // auto, D18 privacy.
        assert_eq!(
            supported_controls(0, (1 << 7) | (1 << 9) | (1 << 11) | (1 << 17) | (1 << 18)),
            [
                ControlId::AutoFocus,
                ControlId::IrisAbsolute,
                ControlId::Zoom,
                ControlId::PanAbsolute,
                ControlId::TiltAbsolute,
                ControlId::Privacy,
            ]
        );
    }
}
