// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Video Class — descriptor parsing (clean-room).
//!
//! References (public-only):
//! - "USB Device Class Definition for Video Devices, Revision 1.5"
//!   (March 16, 2012) — USB-IF. Public document.
//!   <https://www.usb.org/document-library/video-class-v15-document-set>
//! - "USB Device Class Definition for Video Devices: Frame-based
//!   Payload, Revision 1.5" — USB-IF. Public.
//!   <https://www.usb.org/document-library/video-class-v15-document-set>
//! - "USB Device Class Definition for Video Devices: Uncompressed
//!   Payload, Revision 1.5" — USB-IF. Public. §3.1.1 declares the
//!   Format-GUID layout for YUV2 / NV12.
//!   <https://www.usb.org/document-library/video-class-v15-document-set>
//!
//! No GPL Linux source consulted.
//!
//! ## Class triple (§3.1)
//!
//! Video interfaces share class code 0x0E (CC_VIDEO):
//!   - subclass 0x01 SC_VIDEOCONTROL    — control surface
//!   - subclass 0x02 SC_VIDEOSTREAMING  — isoch / bulk video data path
//!   - subclass 0x03 SC_VIDEO_INTERFACE_COLLECTION — composite IAD
//!
//! Protocol byte: 0x00 (UVC 1.0/1.1) or 0x01 (UVC 1.5).
//!
//! ## VC class-specific interface descriptor (§3.7)
//!
//! ```text
//!   bLength bDescriptorType=0x24 (CS_INTERFACE) bDescriptorSubtype ...
//! ```
//!
//! Subtype values (table 3-1):
//!   0x01 VC_HEADER          — bcdUVC + total length + N interfaces
//!   0x02 VC_INPUT_TERMINAL  — camera / external composite input
//!   0x03 VC_OUTPUT_TERMINAL
//!   0x04 VC_SELECTOR_UNIT
//!   0x05 VC_PROCESSING_UNIT — brightness/contrast/gain/etc.
//!   0x06 VC_EXTENSION_UNIT  — vendor-specific
//!
//! VS subtype values (table 3-7):
//!   0x01 VS_INPUT_HEADER         — declares N FORMAT descriptors
//!   0x04 VS_FORMAT_UNCOMPRESSED  — YUV2/NV12 (GUID-tagged)
//!   0x05 VS_FRAME_UNCOMPRESSED   — width/height/frame-interval list
//!   0x06 VS_FORMAT_MJPEG
//!   0x07 VS_FRAME_MJPEG
//!   0x10 VS_FORMAT_FRAME_BASED   — H.264 etc.
//!   0x11 VS_FRAME_FRAME_BASED
//!   0x12 VS_FORMAT_STREAM_BASED   — MPEG-2 TS etc. (Table A-6)

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

// ── Class triple ───────────────────────────────────────────────────

pub const USB_CLASS_VIDEO: u8 = 0x0E;
pub const USB_VIDEO_SUBCLASS_VIDEOCONTROL: u8 = 0x01;
pub const USB_VIDEO_SUBCLASS_VIDEOSTREAMING: u8 = 0x02;
pub const USB_VIDEO_SUBCLASS_INTERFACE_COLLECTION: u8 = 0x03;
pub const USB_VIDEO_PROTOCOL_UVC10: u8 = 0x00;
pub const USB_VIDEO_PROTOCOL_UVC15: u8 = 0x01;

pub const CS_INTERFACE: u8 = 0x24;

// VC subtypes (table 3-1).
pub const VC_HEADER: u8 = 0x01;
pub const VC_INPUT_TERMINAL: u8 = 0x02;
pub const VC_OUTPUT_TERMINAL: u8 = 0x03;
pub const VC_SELECTOR_UNIT: u8 = 0x04;
pub const VC_PROCESSING_UNIT: u8 = 0x05;
pub const VC_EXTENSION_UNIT: u8 = 0x06;

// VS subtypes (table 3-7).
pub const VS_INPUT_HEADER: u8 = 0x01;
pub const VS_FORMAT_UNCOMPRESSED: u8 = 0x04;
pub const VS_FRAME_UNCOMPRESSED: u8 = 0x05;
pub const VS_FORMAT_MJPEG: u8 = 0x06;
pub const VS_FRAME_MJPEG: u8 = 0x07;
pub const VS_FORMAT_FRAME_BASED: u8 = 0x10;
pub const VS_FRAME_FRAME_BASED: u8 = 0x11;
pub const VS_FORMAT_STREAM_BASED: u8 = 0x12;

// Terminal types (table A-1) — selected.
pub const TT_VENDOR_SPECIFIC: u16 = 0x0100;
pub const TT_STREAMING: u16 = 0x0101;
pub const ITT_VENDOR_SPECIFIC: u16 = 0x0200;
pub const ITT_CAMERA: u16 = 0x0201;
pub const ITT_MEDIA_TRANSPORT_INPUT: u16 = 0x0202;
pub const OTT_VENDOR_SPECIFIC: u16 = 0x0300;
pub const OTT_DISPLAY: u16 = 0x0301;
pub const OTT_MEDIA_TRANSPORT_OUTPUT: u16 = 0x0302;

// Format GUIDs (Uncompressed Payload spec §3.1.1).
//
// All UVC GUIDs are stored little-endian on the wire (§3.1.1 footnote).
// We surface them as the 16 raw bytes the descriptor carries.
pub const GUID_FORMAT_YUY2: [u8; 16] = [
    0x59, 0x55, 0x59, 0x32, // "YUY2"
    0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
pub const GUID_FORMAT_NV12: [u8; 16] = [
    0x4E, 0x56, 0x31, 0x32, // "NV12"
    0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UvcError {
    Short,
    Truncated,
    NotClassSpecific,
    BadSubtype(u8),
    /// Device's interface descriptors didn't include a Video Class
    /// VideoControl interface — not a UVC device.
    NotVideo,
    /// SET_CONFIGURATION control transfer failed during bind.
    SetConfigFailed,
    /// No isochronous IN alternate setting can carry the negotiated
    /// UVC `dwMaxPayloadTransferSize`.
    NoStreamingEndpoint,
    /// The camera describes no format that V4L2 has a name for.
    NoFormat,
    /// xHCI rejected the selected VideoStreaming endpoint context.
    ConfigureEndpointFailed,
    /// SET_INTERFACE failed while switching from the zero-bandwidth
    /// alternate setting to the selected streaming alternate.
    SetInterfaceFailed,
    /// The device already has a different streaming alternate active.
    AlreadyStreaming,
    /// SET_CUR/GET_CUR(PROBE) failed, returned a truncated payload,
    /// or returned a malformed 1.1+ version triple.
    ProbeFailed,
    /// SET_CUR(COMMIT) failed for the device-accepted stream parameters.
    CommitFailed,
    /// The xHCI data path failed while capturing an isochronous packet.
    CaptureFailed,
    /// There is no memory for what a service interval of the stream carries.
    NoMemory,
}

fn check_cs(buf: &[u8], expect: u8) -> Result<(), UvcError> {
    if buf.len() < 3 {
        return Err(UvcError::Short);
    }
    if (buf[0] as usize) > buf.len() {
        return Err(UvcError::Truncated);
    }
    if buf[1] != CS_INTERFACE {
        return Err(UvcError::NotClassSpecific);
    }
    if buf[2] != expect {
        return Err(UvcError::BadSubtype(buf[2]));
    }
    Ok(())
}

// ── VC descriptors ─────────────────────────────────────────────────

/// VC HEADER (§3.7.2, table 3-3). Length = 12 + bInCollection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VcHeader {
    pub bcd_uvc: u16,
    pub total_length: u16,
    /// Device-clock frequency in Hz.
    pub clock_frequency: u32,
    /// Streaming interface numbers controlled by this VC.
    pub in_collection: Vec<u8>,
}

impl VcHeader {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VC_HEADER)?;
        if buf.len() < 12 {
            return Err(UvcError::Short);
        }
        let bcd_uvc = u16::from_le_bytes([buf[3], buf[4]]);
        let total_length = u16::from_le_bytes([buf[5], buf[6]]);
        let clock_frequency = u32::from_le_bytes([buf[7], buf[8], buf[9], buf[10]]);
        let n = buf[11] as usize;
        if buf.len() < 12 + n {
            return Err(UvcError::Truncated);
        }
        Ok(Self {
            bcd_uvc,
            total_length,
            clock_frequency,
            in_collection: buf[12..12 + n].to_vec(),
        })
    }
}

/// Camera / Input Terminal (§3.7.2.3, table 3-5). Camera adds 7
/// extra bytes (objective focal length range + controls bitmap)
/// after the generic INPUT_TERMINAL fields, gated on `terminal_type
/// == ITT_CAMERA`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputTerminal {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    pub terminal_idx: u8,
    /// Camera-specific (None when terminal_type ≠ ITT_CAMERA):
    pub camera: Option<CameraSpecific>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CameraSpecific {
    pub objective_focal_length_min: u16,
    pub objective_focal_length_max: u16,
    pub ocular_focal_length: u16,
    /// `bControlSize` bytes of `bmControls`, MSB first per spec; we
    /// surface the raw u32 of the first 4 bytes.
    pub controls: u32,
}

impl InputTerminal {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VC_INPUT_TERMINAL)?;
        if buf.len() < 8 {
            return Err(UvcError::Short);
        }
        let terminal_id = buf[3];
        let terminal_type = u16::from_le_bytes([buf[4], buf[5]]);
        let assoc_terminal = buf[6];
        let terminal_idx = buf[7];

        let camera = if terminal_type == ITT_CAMERA {
            if buf.len() < 15 {
                return Err(UvcError::Short);
            }
            let objective_focal_length_min = u16::from_le_bytes([buf[8], buf[9]]);
            let objective_focal_length_max = u16::from_le_bytes([buf[10], buf[11]]);
            let ocular_focal_length = u16::from_le_bytes([buf[12], buf[13]]);
            let control_size = buf[14] as usize;
            if buf.len() < 15 + control_size {
                return Err(UvcError::Truncated);
            }
            let mut ctl = [0u8; 4];
            for (i, b) in buf[15..15 + control_size.min(4)].iter().enumerate() {
                ctl[i] = *b;
            }
            Some(CameraSpecific {
                objective_focal_length_min,
                objective_focal_length_max,
                ocular_focal_length,
                controls: u32::from_le_bytes(ctl),
            })
        } else {
            None
        };

        Ok(Self {
            terminal_id,
            terminal_type,
            assoc_terminal,
            terminal_idx,
            camera,
        })
    }
}

/// Output Terminal (§3.7.2.2, table 3-4, fixed 9 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OutputTerminal {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    pub source_id: u8,
    pub terminal_idx: u8,
}

impl OutputTerminal {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VC_OUTPUT_TERMINAL)?;
        if buf.len() < 9 {
            return Err(UvcError::Short);
        }
        Ok(Self {
            terminal_id: buf[3],
            terminal_type: u16::from_le_bytes([buf[4], buf[5]]),
            assoc_terminal: buf[6],
            source_id: buf[7],
            terminal_idx: buf[8],
        })
    }
}

/// Processing Unit (§3.7.2.5, table 3-8). Length = 10 + bControlSize
/// (+1 for iProcessing on UVC 1.0; +1 for bmVideoStandards on 1.1+).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessingUnit {
    pub unit_id: u8,
    pub source_id: u8,
    pub max_multiplier: u16,
    /// Raw control bitmap (1..3 bytes per spec; we surface as u32).
    pub controls: u32,
    pub processing_idx: u8,
}

impl ProcessingUnit {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VC_PROCESSING_UNIT)?;
        if buf.len() < 10 {
            return Err(UvcError::Short);
        }
        let unit_id = buf[3];
        let source_id = buf[4];
        let max_multiplier = u16::from_le_bytes([buf[5], buf[6]]);
        let control_size = buf[7] as usize;
        if buf.len() < 8 + control_size + 1 {
            return Err(UvcError::Truncated);
        }
        let mut ctl = [0u8; 4];
        for (i, b) in buf[8..8 + control_size.min(4)].iter().enumerate() {
            ctl[i] = *b;
        }
        let processing_idx = buf[8 + control_size];
        Ok(Self {
            unit_id,
            source_id,
            max_multiplier,
            controls: u32::from_le_bytes(ctl),
            processing_idx,
        })
    }
}

// ── VS descriptors ─────────────────────────────────────────────────

/// VS INPUT_HEADER (§3.9.2.1, table 3-13). Length = 13 + N×bControlSize
/// where N is the number of FORMAT descriptors that follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputHeader {
    pub num_formats: u8,
    pub total_length: u16,
    /// Bulk/Iso endpoint address that carries the video stream.
    pub endpoint_address: u8,
    pub still_capture_method: u8,
    pub trigger_support: bool,
    pub trigger_usage: u8,
    /// Raw control bitmaps, one per FORMAT.
    pub format_controls: Vec<u8>,
}

impl InputHeader {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VS_INPUT_HEADER)?;
        if buf.len() < 13 {
            return Err(UvcError::Short);
        }
        let num_formats = buf[3];
        let total_length = u16::from_le_bytes([buf[4], buf[5]]);
        let endpoint_address = buf[6];
        // bmInfo at buf[7] — bit 0 = "supports dynamic format change"
        let _info = buf[7];
        // bTerminalLink at buf[8] — id of the OT this VS feeds.
        let _terminal_link = buf[8];
        let still_capture_method = buf[9];
        let trigger_support = buf[10] != 0;
        let trigger_usage = buf[11];
        let control_size = buf[12] as usize;
        let need = 13 + (num_formats as usize) * control_size;
        if buf.len() < need {
            return Err(UvcError::Truncated);
        }
        let format_controls = buf[13..need].to_vec();
        Ok(Self {
            num_formats,
            total_length,
            endpoint_address,
            still_capture_method,
            trigger_support,
            trigger_usage,
            format_controls,
        })
    }
}

/// VS_FORMAT_UNCOMPRESSED (§3.1.1 of Uncompressed Payload spec, 27 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatUncompressed {
    pub format_index: u8,
    pub num_frame_descriptors: u8,
    /// 16-byte Format GUID (compare against `GUID_FORMAT_YUY2` etc.).
    pub guid: [u8; 16],
    /// Bits per pixel (16 for YUY2, 12 for NV12).
    pub bits_per_pixel: u8,
    pub default_frame_index: u8,
    /// Aspect ratio numerator / denominator (zero = "non-interlaced
    /// or N/A").
    pub aspect_ratio_x: u8,
    pub aspect_ratio_y: u8,
    pub interlace_flags: u8,
    pub copy_protect: bool,
}

impl FormatUncompressed {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VS_FORMAT_UNCOMPRESSED)?;
        if buf.len() < 27 {
            return Err(UvcError::Short);
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&buf[5..21]);
        Ok(Self {
            format_index: buf[3],
            num_frame_descriptors: buf[4],
            guid,
            bits_per_pixel: buf[21],
            default_frame_index: buf[22],
            aspect_ratio_x: buf[23],
            aspect_ratio_y: buf[24],
            interlace_flags: buf[25],
            copy_protect: buf[26] != 0,
        })
    }
}

/// VS_FRAME_UNCOMPRESSED (§3.1.2 Uncompressed Payload). Variable
/// length: fixed 26 bytes + 4 × bFrameIntervalType (LE 32-bit Hz⁻¹
/// in 100 ns units), or 4 × 3 = 12 bytes when type=0 (continuous).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameUncompressed {
    pub frame_index: u8,
    pub capabilities: u8,
    pub width: u16,
    pub height: u16,
    pub min_bitrate: u32,
    pub max_bitrate: u32,
    pub max_video_frame_buffer_size: u32,
    pub default_frame_interval: u32,
    /// Discrete frame intervals, in 100 ns units. Empty when
    /// `continuous_min/max/step` is set.
    pub frame_intervals: Vec<u32>,
    pub continuous_min: Option<u32>,
    pub continuous_max: Option<u32>,
    pub continuous_step: Option<u32>,
}

impl FrameUncompressed {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VS_FRAME_UNCOMPRESSED)?;
        if buf.len() < 26 {
            return Err(UvcError::Short);
        }
        let frame_index = buf[3];
        let capabilities = buf[4];
        let width = u16::from_le_bytes([buf[5], buf[6]]);
        let height = u16::from_le_bytes([buf[7], buf[8]]);
        let min_bitrate = u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let max_bitrate = u32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]);
        let max_video_frame_buffer_size = u32::from_le_bytes([buf[17], buf[18], buf[19], buf[20]]);
        let default_frame_interval = u32::from_le_bytes([buf[21], buf[22], buf[23], buf[24]]);
        let interval_type = buf[25];
        let body = &buf[26..];
        if interval_type == 0 {
            if body.len() < 12 {
                return Err(UvcError::Truncated);
            }
            let cmin = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            let cmax = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let cstep = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
            Ok(Self {
                frame_index,
                capabilities,
                width,
                height,
                min_bitrate,
                max_bitrate,
                max_video_frame_buffer_size,
                default_frame_interval,
                frame_intervals: Vec::new(),
                continuous_min: Some(cmin),
                continuous_max: Some(cmax),
                continuous_step: Some(cstep),
            })
        } else {
            let need = (interval_type as usize) * 4;
            if body.len() < need {
                return Err(UvcError::Truncated);
            }
            let mut intervals = Vec::with_capacity(interval_type as usize);
            for chunk in body[..need].chunks_exact(4) {
                intervals.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            Ok(Self {
                frame_index,
                capabilities,
                width,
                height,
                min_bitrate,
                max_bitrate,
                max_video_frame_buffer_size,
                default_frame_interval,
                frame_intervals: intervals,
                continuous_min: None,
                continuous_max: None,
                continuous_step: None,
            })
        }
    }

    /// Convenience: convert a 100 ns interval to frames per second.
    /// e.g. interval = 333_333 (33.33 ms) → 30 fps.
    pub fn fps_from_interval(interval_100ns: u32) -> u32 {
        if interval_100ns == 0 {
            return 0;
        }
        10_000_000 / interval_100ns
    }
}

/// VS_FORMAT_MJPEG (§3.1.1 of UVC 1.5 base, 11 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatMjpeg {
    pub format_index: u8,
    pub num_frame_descriptors: u8,
    pub flags: u8,
    pub default_frame_index: u8,
    pub aspect_ratio_x: u8,
    pub aspect_ratio_y: u8,
    pub interlace_flags: u8,
    pub copy_protect: bool,
}

impl FormatMjpeg {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VS_FORMAT_MJPEG)?;
        if buf.len() < 11 {
            return Err(UvcError::Short);
        }
        Ok(Self {
            format_index: buf[3],
            num_frame_descriptors: buf[4],
            flags: buf[5],
            default_frame_index: buf[6],
            aspect_ratio_x: buf[7],
            aspect_ratio_y: buf[8],
            interlace_flags: buf[9],
            copy_protect: buf[10] != 0,
        })
    }
}

/// VS_FRAME_MJPEG (§3.1.2 of UVC 1.5 MJPEG Payload companion spec).
///
/// Identical structure to VS_FRAME_UNCOMPRESSED but tagged with
/// subtype 0x07. Fixed 26 bytes + 4 × bFrameIntervalType (discrete)
/// or 12 bytes (continuous, type = 0).
///
/// Linux equivalent: `uvc_parse_format()` in drivers/media/usb/uvc/uvc_driver.c
/// handles both UNCOMPRESSED and MJPEG frame descriptors with the same
/// 26-byte fixed-header parse (uvc_frame_desc layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameMjpeg {
    pub frame_index: u8,
    pub capabilities: u8,
    pub width: u16,
    pub height: u16,
    pub min_bitrate: u32,
    pub max_bitrate: u32,
    pub max_video_frame_buffer_size: u32,
    pub default_frame_interval: u32,
    /// Discrete frame intervals in 100 ns units. Empty when
    /// `continuous_min/max/step` is set (interval_type = 0).
    pub frame_intervals: Vec<u32>,
    pub continuous_min: Option<u32>,
    pub continuous_max: Option<u32>,
    pub continuous_step: Option<u32>,
}

impl FrameMjpeg {
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        check_cs(buf, VS_FRAME_MJPEG)?;
        if buf.len() < 26 {
            return Err(UvcError::Short);
        }
        let frame_index = buf[3];
        let capabilities = buf[4];
        let width = u16::from_le_bytes([buf[5], buf[6]]);
        let height = u16::from_le_bytes([buf[7], buf[8]]);
        let min_bitrate = u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let max_bitrate = u32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]);
        let max_video_frame_buffer_size = u32::from_le_bytes([buf[17], buf[18], buf[19], buf[20]]);
        let default_frame_interval = u32::from_le_bytes([buf[21], buf[22], buf[23], buf[24]]);
        let interval_type = buf[25];
        let body = &buf[26..];
        if interval_type == 0 {
            if body.len() < 12 {
                return Err(UvcError::Truncated);
            }
            let cmin = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            let cmax = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let cstep = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
            Ok(Self {
                frame_index,
                capabilities,
                width,
                height,
                min_bitrate,
                max_bitrate,
                max_video_frame_buffer_size,
                default_frame_interval,
                frame_intervals: Vec::new(),
                continuous_min: Some(cmin),
                continuous_max: Some(cmax),
                continuous_step: Some(cstep),
            })
        } else {
            let need = (interval_type as usize) * 4;
            if body.len() < need {
                return Err(UvcError::Truncated);
            }
            let mut intervals = Vec::with_capacity(interval_type as usize);
            for chunk in body[..need].chunks_exact(4) {
                intervals.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            Ok(Self {
                frame_index,
                capabilities,
                width,
                height,
                min_bitrate,
                max_bitrate,
                max_video_frame_buffer_size,
                default_frame_interval,
                frame_intervals: intervals,
                continuous_min: None,
                continuous_max: None,
                continuous_step: None,
            })
        }
    }

    /// Convenience: convert a 100 ns interval to frames per second.
    pub fn fps_from_interval(interval_100ns: u32) -> u32 {
        if interval_100ns == 0 {
            return 0;
        }
        10_000_000 / interval_100ns
    }
}

// ── Class enumeration + bind ───────────────────────────────────────
//
// Minimal "is this a UVC device, and if so claim it" path. The
// full streaming surface (iso video frame ring + MJPEG /
// uncompressed payload decode) is a follow-up.

extern crate alloc;

use alloc::boxed::Box;

use core::future::Future;

use narf_drivers_video::uvc::decode::{Decoder, DecoderConfig, Frame};
use narf_drivers_video::uvc::negotiate::{tell_choice, Bandwidth, Link, StreamingAlt};
use narf_drivers_video::v4l2_ioctl::{ControlState, ExtensionUnit, ExtensionUnits, UnitHookFuture};
use narf_lib::sync::SharedRegistryLock;

use crate::uvc_ctrl::ControlUnit;
use crate::uvc_probe::StreamingInterface;

/// Transport exposed by a VideoStreaming alternate setting.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UvcStreamingTransport {
    Isochronous,
    Bulk,
}

/// One IN endpoint advertised by a VideoStreaming interface alternate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UvcStreamingEndpoint {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub endpoint_address: u8,
    pub dci: u8,
    pub transport: UvcStreamingTransport,
    /// Raw USB Endpoint Descriptor `wMaxPacketSize`, including the
    /// USB 2.0 high-bandwidth transaction bits in 12:11.
    pub raw_max_packet: u16,
    /// Bytes carried by one USB transaction (`wMaxPacketSize[10:0]`).
    pub max_packet_size: u16,
    /// Transactions available in one service interval. USB 2.0
    /// high-bandwidth isoch endpoints advertise 1–3 here.
    pub transactions_per_interval: u8,
    /// Total bytes available in one service interval.
    pub max_payload_size: u32,
    /// Raw USB Endpoint Descriptor `bInterval`.
    pub interval: u8,
    /// Its companion descriptor at SuperSpeed.
    pub companion: Option<crate::xhci::SsCompanion>,
}

/// One node of a bound UVC device: a streaming interface with its alternates, and
/// the control interface that it belongs to. A device has as many as it has streams.
#[derive(Clone, Debug)]
pub struct UvcDevice {
    /// Retired entries keep their index so other cameras' in-flight work stays
    /// tied to the original binding. No operation may use a retired entry.
    pub detached: bool,
    pub slot_id: u8,
    /// `bInterfaceNumber` of the VideoControl interface.
    pub vc_iface: u8,
    /// `bInterfaceNumber` of the VideoStreaming interface.
    pub vs_iface: u8,
    /// Every bulk/isochronous IN endpoint found on a VideoStreaming
    /// alternate setting of the device. Bind retains these until PROBE/COMMIT tells
    /// the driver how much payload bandwidth to request.
    pub streaming_endpoints: Vec<UvcStreamingEndpoint>,
    /// Parsed VideoStreaming format table retained from bind, by which the
    /// camera's PROBE answers are corrected.
    pub formats: Vec<narf_drivers_video::uvc::StreamFormat>,
    /// Endpoint whose xHCI context has been configured and whose
    /// alternate setting has been selected, if streaming is active.
    pub active_stream: Option<UvcStreamingEndpoint>,
    /// Device-accepted Probe/Commit control from the last successful
    /// negotiation (set by
    /// [`negotiate_and_activate_video_stream_with`], cleared by
    /// [`deactivate_video_stream_with`]). The capture pump derives
    /// its reassembler configuration from it — the negotiated
    /// `dwMaxVideoFrameSize` bound and `bmFramingInfo` — so the
    /// pump never reassembles against stale stream parameters.
    pub negotiated: Option<VsProbeCommit>,
    /// `/dev/video<N>` minor registered for this camera.
    pub video_node: usize,
    /// Generation of the current stream: bumped by every successful
    /// activation (and only by activation). A capture pump captures
    /// the generation it was spawned for and exits as soon as the
    /// device's generation no longer matches — a STREAMOFF →
    /// STREAMON toggle therefore retires the old pump by construction,
    /// however long it stays parked in a transfer.
    pub stream_generation: u64,
    /// Generation of the capture pump currently marked as running, or
    /// 0 when none is. The mark is generation-scoped: a stale pump's
    /// exit clears it only when it still names that pump's own
    /// generation, never a successor's.
    pub capture_pump_generation: u64,
    /// Stop request for the *current* generation, set by STREAMOFF
    /// teardown. The current generation's pump observes it at its next
    /// wake (loop top, and again before delivering a completed frame)
    /// and exits, consuming it. A new activation supersedes it: it
    /// targeted the stream being replaced, so activation clears it.
    pub capture_stop_requested: bool,
    /// `bcdUVC` from the VC HEADER descriptor (0x0100 when the header
    /// could not be parsed). Drives the PROBE/COMMIT wire length
    /// ([`VsProbeCommit::len_for`]).
    pub uvc_version: u16,
    /// Device clock frequency in Hz from the VC HEADER descriptor
    /// (0 when unknown).
    pub clock_frequency: u32,
    /// What is known of this camera (`narf_drivers_video::uvc::quirks`).
    pub quirks: u32,
    /// It is on a bus of 480 Mbit/s or more.
    pub high_speed: bool,
    /// Index of the xHCI controller the camera is on
    /// ([`UvcTransport::controller_id`]); `slot_id` is only unique within it.
    pub controller: u8,
    /// Hub context for hub idle-suspend accounting: `Some((parent hub
    /// slot id, downstream port))` when the camera sits behind a hub,
    /// `None` on a root port. Recorded at bind (MSC/NCM/CDC-ACM
    /// precedent); the capture pump feeds it to
    /// [`crate::attach::mark_port_activity`] on every completed
    /// transfer, and the class suspend hook + TX-demand resume filter
    /// on it (#807).
    pub hub_port: Option<(u8, u8)>,
    /// Device-accepted VS PROBE/COMMIT values from the last successful
    /// negotiation — the parameters a suspend/resume cycle
    /// re-negotiates from. Written by negotiation success only, so a
    /// stream activated without negotiation has none.
    pub last_stream: Option<VsProbeCommit>,
    /// Stream that was active when the system-PM prepare hook quiesced
    /// the device: the resume replay's work-list. Set by prepare (from
    /// `last_stream`, only for a device whose stream was live) and
    /// taken by the resume replay; `None` means "nothing to restore".
    pub suspended_stream: Option<VsProbeCommit>,
    /// How often the device was reset and went on.
    pub resets: u32,
}

/// System-wide registry of bound UVC devices (records carry their
/// controller).
pub static UVC_DEVICES: SharedRegistryLock<Vec<UvcDevice>> = SharedRegistryLock::new(Vec::new());

impl UvcDevice {
    /// What the frames of the currently negotiated stream look like, and the
    /// bounds that the reassembler holds them to
    /// (#1334): the negotiated `dwMaxVideoFrameSize`, held to what a
    /// frame can have ([`negotiated_frame_limit`]), bounds
    /// accumulation and completes stream-based segments on buffer
    /// fullness (UVC 1.5 §2.4.3.7); `stream_based` is true exactly
    /// when the negotiated format index names a
    /// `VS_FORMAT_STREAM_BASED` entry in the retained format table,
    /// in which case FID/EOF are honoured only per the negotiated
    /// `bmFramingInfo`. With no negotiation on record the legacy
    /// config is returned (FID/EOF machine, no picture size) — the pump
    /// then behaves exactly as before this lane.
    pub(crate) fn decoder_config(&self) -> DecoderConfig {
        self.negotiated
            .map_or_else(DecoderConfig::default, |negotiated| {
                DecoderConfig::for_stream(&self.formats, &negotiated, self.quirks)
            })
    }
}

/// The slice of the xHCI surface the UVC streaming composition needs.
///
/// Production code runs against the live [`crate::xhci::Xhci`]; the
/// end-to-end fixture (`smoke_uvc_streamon_composition_e2e` in
/// `crate::tests`) runs the *same* bind / negotiate / activate /
/// deactivate / pump code against a modelled device implementing this
/// trait, so the composition is validated without silicon. The seam is
/// deliberately narrow — a few operations, no controller state — so a
/// modelled transport stays a faithful device conversation (control
/// transfers, endpoint configuration, isochronous packets, bulk
/// transfers), not a
/// re-implementation of the composition itself.
///
/// Transports are shared across pump tasks (the live controller
/// behind an `Arc`, the modelled device behind an `Arc` in the
/// fixture), so the trait requires `Sync`: the pipelined receive
/// keeps several transfers in flight at once, each borrowing the
/// transport, and the owned-buffer adapter below must be `Send`.
///
/// A request that has a limit of its own ([`UvcTransport::control_in_within`]) is a
/// [`ControlRequest`].
pub trait UvcTransport: Sync {
    /// Index of the controller this transport drives
    /// ([`crate::xhci::Xhci::id`]); fixtures are controller 0.
    fn controller_id(&self) -> u8 {
        0
    }
    /// The number of the current USB frame, if the controller tells it.
    fn frame_number(&self) -> Option<u16> {
        None
    }
    /// Whether the device is on a bus of 480 Mbit/s or more.
    fn high_speed(&self, _slot_id: u8) -> bool {
        true
    }
    /// What the settings of the device in slot `slot_id` carry beside what its
    /// descriptors say. `bcd_usb` is of its device descriptor.
    fn link(&self, _slot_id: u8, _bcd_usb: u16) -> Link {
        Link::default()
    }
    /// Host-to-device control transfer with an OUT data stage.
    fn control_out<'a>(
        &'a self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &'a [u8],
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a;
    /// Device-to-host control transfer; returns the byte count read.
    fn control_in<'a>(
        &'a self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a;
    /// `usb_control_msg` to the device: `request` with the data stage `data`, which takes
    /// no longer than `timeout_ms`, 0 without a limit. A transport that knows none sends it
    /// as [`UvcTransport::control_out`].
    fn control_out_within<'a>(
        &'a self,
        slot_id: u8,
        request: ControlRequest,
        data: &'a [u8],
        _timeout_ms: u32,
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a {
        let r = request;
        self.control_out(
            slot_id,
            r.bm_request_type,
            r.b_request,
            r.w_value,
            r.w_index,
            data,
        )
    }
    /// `usb_control_msg` from the device, as [`UvcTransport::control_out_within`].
    fn control_in_within<'a>(
        &'a self,
        slot_id: u8,
        request: ControlRequest,
        out: &'a mut [u8],
        _timeout_ms: u32,
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a {
        let r = request;
        self.control_in(
            slot_id,
            r.bm_request_type,
            r.b_request,
            r.w_value,
            r.w_index,
            out,
        )
    }
    /// Configure the given endpoints on the slot.
    fn configure_endpoints<'a>(
        &'a self,
        slot_id: u8,
        endpoints: &'a [crate::xhci::EndpointConfig],
    ) -> impl Future<Output = Result<(), crate::xhci::XhciError>> + Send + 'a;
    /// End what is in flight on endpoint `dci` and give the endpoint back, so
    /// that it can be configured again. One that is not configured is gone.
    fn release_endpoint<'a>(
        &'a self,
        slot_id: u8,
        dci: u8,
    ) -> impl Future<Output = Result<(), crate::xhci::XhciError>> + Send + 'a;
    /// Receive one isochronous IN packet into `out`; returns the byte
    /// count (0 = no packet this service interval).
    fn isoch_in<'a>(
        &'a self,
        slot_id: u8,
        dci: u8,
        out: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a;
    /// Maximum number of concurrent `isoch_in` transfers this
    /// transport can serve on one endpoint — the pipeline depth the
    /// capture pump may keep in flight (#808).
    ///
    /// A transport returning N > 1 promises that N concurrent
    /// `isoch_in` calls on the same endpoint run against
    /// independent buffers and complete in submission order, so the
    /// pump can refill slots as they complete without reordering
    /// packets. The default is 1 (single-shot): a transport with
    /// shared per-endpoint state keeps it. The real xHCI
    /// transport returns [`crate::xhci::ISOCH_PIPELINE_DEPTH`]
    /// (4): each in-flight isoch TD stages in its own per-transfer
    /// DMA page, and Transfer Events pointer-match the originating
    /// Isoch TRB (#885 for the identity, #2060 for the buffers).
    fn isoch_pipeline_depth(&self) -> usize {
        1
    }
    /// Owned-buffer form of [`UvcTransport::isoch_in`]: takes a
    /// packet buffer by value and returns it alongside the byte
    /// count, so the pipelined pump can own one buffer per
    /// in-flight transfer instead of borrowing a shared ring.
    /// Borrowing the ring fails borrowck: several simultaneous
    /// `&mut` borrows into one ring cannot be held across loop
    /// iterations (the container's destructor extends each borrow
    /// to the container's scope), while owned buffers move in and
    /// out of the ring freely and the futures borrow only the
    /// shared `&self`.
    ///
    /// The default adapts the single-shot call, so a transport
    /// whose `isoch_in` calls are already independent (the modelled
    /// device: each call parks on its own staged packet) pipelines
    /// with no extra code. A transport with shared per-endpoint
    /// state must keep [`UvcTransport::isoch_pipeline_depth`] at 1
    /// so the pump never calls this concurrently on one endpoint.
    fn isoch_in_owned<'a>(
        &'a self,
        slot_id: u8,
        dci: u8,
        mut out: Vec<u8>,
    ) -> impl Future<Output = (Vec<u8>, Result<usize, crate::xhci::XhciError>)> + Send + 'a {
        async move {
            let received = self.isoch_in(slot_id, dci, &mut out).await;
            (out, received)
        }
    }
    /// Receive one bulk IN transfer into `out`; returns the byte
    /// count (0 = empty transfer; a short transfer ends at the
    /// device's packet boundary). Bulk transfers carry the same UVC
    /// payload header framing as isochronous packets (UVC §2.4.3.3),
    /// so the capture pump feeds them into the same
    /// [`Decoder`].
    fn bulk_in<'a>(
        &'a self,
        slot_id: u8,
        dci: u8,
        out: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, crate::xhci::XhciError>> + Send + 'a;
}

/// [`Link`] of a device at `speed` with `bcd_usb` in its device descriptor.
pub(crate) fn link_of(speed: crate::xhci::PortSpeed, bcd_usb: u16) -> Link {
    use crate::xhci::PortSpeed;
    Link {
        plus: speed == PortSpeed::SuperPlus,
        double: speed == PortSpeed::High && bcd_usb == 0x0220,
    }
}

/// What a control request says of itself, but for the length of its data stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControlRequest {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
}

/// What becomes of a request for which the default pipe had no turn, `NotReady`, as long as
/// `limit` lets it wait. `None` says to ask again.
async fn next_turn(
    result: Result<usize, crate::xhci::XhciError>,
    limit: crate::xhci::ControlLimit,
    patience: &narf_time::Deadline,
) -> Option<Result<usize, crate::xhci::XhciError>> {
    if !matches!(result, Err(crate::xhci::XhciError::NotReady)) {
        return Some(result);
    }
    if limit.is_over() {
        return Some(Err(crate::xhci::XhciError::CmdTimeout));
    }
    if patience.expired() {
        return Some(result);
    }
    narf_time::sleep_ms(1).await;
    None
}

impl UvcTransport for crate::xhci::Xhci {
    fn controller_id(&self) -> u8 {
        self.id()
    }

    fn frame_number(&self) -> Option<u16> {
        Some(crate::xhci::Xhci::frame_number(self))
    }

    fn high_speed(&self, slot_id: u8) -> bool {
        use crate::xhci::PortSpeed;
        let device = self.device_info(slot_id);
        !device.is_some_and(|(_, speed, _)| matches!(speed, PortSpeed::Low | PortSpeed::Full))
    }

    fn link(&self, slot_id: u8, bcd_usb: u16) -> Link {
        let device = self.device_info(slot_id);
        device.map_or_else(Link::default, |(_, speed, _)| link_of(speed, bcd_usb))
    }

    async fn control_out(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<usize, crate::xhci::XhciError> {
        let patience = narf_time::Deadline::after_ms(PIPE_PATIENCE_MS);
        loop {
            // Fully-qualified inherent method (same name) — not this
            // trait method.
            let result = crate::xhci::Xhci::control_out(
                self,
                slot_id,
                bm_request_type,
                b_request,
                w_value,
                w_index,
                data,
            )
            .await;
            if !matches!(result, Err(crate::xhci::XhciError::NotReady)) || patience.expired() {
                return result;
            }
            narf_scheduler::yield_now().await;
        }
    }

    async fn control_in(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
    ) -> Result<usize, crate::xhci::XhciError> {
        let patience = narf_time::Deadline::after_ms(PIPE_PATIENCE_MS);
        loop {
            let result = crate::xhci::Xhci::control_in(
                self,
                slot_id,
                bm_request_type,
                b_request,
                w_value,
                w_index,
                out,
            )
            .await;
            if !matches!(result, Err(crate::xhci::XhciError::NotReady)) || patience.expired() {
                return result;
            }
            narf_scheduler::yield_now().await;
        }
    }

    async fn control_out_within(
        &self,
        slot_id: u8,
        request: ControlRequest,
        data: &[u8],
        timeout_ms: u32,
    ) -> Result<usize, crate::xhci::XhciError> {
        let limit = crate::xhci::ControlLimit::after_ms(timeout_ms);
        let patience = pipe_patience(limit);
        loop {
            // The controller's own method of this name.
            let sent = crate::xhci::Xhci::control_out_within(
                self,
                slot_id,
                request.bm_request_type,
                request.b_request,
                request.w_value,
                request.w_index,
                data,
                limit,
            );
            if let Some(result) = next_turn(sent.await, limit, &patience).await {
                return result;
            }
        }
    }

    async fn control_in_within(
        &self,
        slot_id: u8,
        request: ControlRequest,
        out: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, crate::xhci::XhciError> {
        let limit = crate::xhci::ControlLimit::after_ms(timeout_ms);
        let patience = pipe_patience(limit);
        loop {
            let read = crate::xhci::Xhci::control_in_within(
                self,
                slot_id,
                request.bm_request_type,
                request.b_request,
                request.w_value,
                request.w_index,
                out,
                limit,
            );
            if let Some(result) = next_turn(read.await, limit, &patience).await {
                return result;
            }
        }
    }

    async fn configure_endpoints(
        &self,
        slot_id: u8,
        endpoints: &[crate::xhci::EndpointConfig],
    ) -> Result<(), crate::xhci::XhciError> {
        let patience = narf_time::Deadline::after_ms(PIPE_PATIENCE_MS);
        loop {
            let result = crate::xhci::Xhci::configure_endpoints(self, slot_id, endpoints).await;
            if !matches!(result, Err(crate::xhci::XhciError::NotReady)) || patience.expired() {
                return result;
            }
            narf_scheduler::yield_now().await;
        }
    }

    async fn release_endpoint(&self, slot_id: u8, dci: u8) -> Result<(), crate::xhci::XhciError> {
        let generation = self.device_generation(slot_id);
        let generation = generation.ok_or(crate::xhci::XhciError::CmdFailed(0xFD))?;
        crate::xhci::Xhci::release_endpoint(self, slot_id, generation, dci).await
    }

    async fn isoch_in(
        &self,
        slot_id: u8,
        dci: u8,
        out: &mut [u8],
    ) -> Result<usize, crate::xhci::XhciError> {
        crate::xhci::Xhci::isoch_in(self, slot_id, dci, out).await
    }

    fn isoch_pipeline_depth(&self) -> usize {
        // Pipelined (#2060): each in-flight isoch TD stages in
        // its own per-transfer DMA page and completes against
        // its own pointer-matched Transfer Event, so concurrent
        // `isoch_in` calls on one endpoint run against
        // independent buffers. Matches the pump's `ISOC_DEPTH`
        // (4); the pump clamps to the smaller of the two.
        crate::xhci::ISOCH_PIPELINE_DEPTH
    }

    /// A camera may have nothing to send for a long time. The transfer waits as
    /// a URB does, until [`UvcTransport::release_endpoint`] ends it.
    async fn bulk_in(
        &self,
        slot_id: u8,
        dci: u8,
        out: &mut [u8],
    ) -> Result<usize, crate::xhci::XhciError> {
        let generation = self.device_generation(slot_id);
        let generation = generation.ok_or(crate::xhci::XhciError::CmdFailed(0xFD))?;
        let token = self.begin_bulk_in(slot_id, dci, generation, out.len())?;
        loop {
            if let Some(received) = self.poll_bulk_in(&token, out)? {
                return Ok(received);
            }
            narf_scheduler::yield_now().await;
        }
    }
}

/// How long a request waits for its turn on the default pipe: the nodes of a
/// camera share it, and the controller takes one request at a time.
const PIPE_PATIENCE_MS: u64 = 5_000;

/// The same for a request with a limit of its own: as long as that lets it take, and
/// without one for longer than any device is there.
fn pipe_patience(limit: crate::xhci::ControlLimit) -> narf_time::Deadline {
    let without_end = narf_time::Deadline::after_ms(u64::from(u32::MAX));
    limit.deadline().unwrap_or(without_end)
}

/// Find the first VideoControl interface in `cfg`.
pub fn find_video_control_interface(cfg: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        if cfg[i + 1] == 0x04 && len >= 9 {
            let cls = cfg[i + 5];
            let sub = cfg[i + 6];
            if cls == USB_CLASS_VIDEO && sub == USB_VIDEO_SUBCLASS_VIDEOCONTROL {
                return Some(cfg[i + 2]);
            }
        }
        i += len;
    }
    None
}

/// Find the first VideoStreaming interface in `cfg`. Alternate setting
/// zero is sufficient: every alternate for one stream shares the same
/// `bInterfaceNumber`.
pub fn find_video_streaming_interface(cfg: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        if cfg[i + 1] == 0x04
            && len >= 9
            && cfg[i + 5] == USB_CLASS_VIDEO
            && cfg[i + 6] == USB_VIDEO_SUBCLASS_VIDEOSTREAMING
        {
            return Some(cfg[i + 2]);
        }
        i += len;
    }
    None
}

// ── VC control-unit discovery + GET/SET_CUR query (#809) ─────────────
//
// The VideoControl class-specific blob carries the entities that own
// the camera's controls: the Camera Terminal (bmControls per UVC 1.5
// §3.7.2.3 Table 3-6) and the Processing Unit (bmControls per §3.7.2.5
// Table 3-8). Bind walks the blob, builds the V4L2 control list from
// the bitmaps (`supported_controls`, with the spec's own bit for each
// control, not selector - 1), and reads
// each advertised control's range from the hardware
// (GET_MIN/GET_MAX/GET_RES/GET_DEF/GET_CUR) so the V4L2 surface
// reports device values, never an invented table. A control whose
// range the camera does not tell is listed as disabled.

/// The units with controls of the standard in the class-specific descriptors
/// `vc_cs_blob` of a VideoControl interface, in their order there. The blob is that of
/// one chain (`uvc::topology`), which has one Processing Unit at most, and a Camera
/// Terminal for each camera that its selector unit chooses from.
pub(crate) fn control_units(vc_cs_blob: &[u8]) -> Vec<ControlUnit> {
    let mut units: Vec<ControlUnit> = Vec::new();
    let mut i = 0usize;
    while i + 3 <= vc_cs_blob.len() {
        let len = vc_cs_blob[i] as usize;
        if len < 3 || i + len > vc_cs_blob.len() {
            break;
        }
        let descriptor = &vc_cs_blob[i..i + len];
        let unit = match (descriptor[1], descriptor[2]) {
            (CS_INTERFACE, VC_INPUT_TERMINAL) => InputTerminal::parse(descriptor)
                .ok()
                .and_then(|terminal| Some((terminal.terminal_id, true, terminal.camera?.controls))),
            (CS_INTERFACE, VC_PROCESSING_UNIT) => ProcessingUnit::parse(descriptor)
                .ok()
                .map(|unit| (unit.unit_id, false, unit.controls)),
            _ => None,
        };
        if let Some((id, terminal, controls)) = unit {
            units.push(ControlUnit {
                id,
                terminal,
                controls,
            });
        }
        i += len;
    }
    units
}

/// The EP0 of a live (or fixture) transport, as the code for the controls of
/// a VideoControl ([`crate::uvc_ctrl`]) or VideoStreaming interface
/// ([`crate::uvc_probe`]) addresses it.
struct UvcPipe<'t, T: UvcTransport> {
    transport: &'t T,
    slot_id: u8,
    interface: u8,
}

impl<T: UvcTransport> UvcPipe<'_, T> {
    /// The class request `request` for `selector` of `unit`, or of the interface if that
    /// is 0.
    fn request(&self, request: u8, selector: u8, unit: u8) -> ControlRequest {
        use narf_drivers_video::uvc::control::{bm_request_type, w_index, w_value};
        ControlRequest {
            bm_request_type: bm_request_type(request),
            b_request: request,
            w_value: w_value(selector),
            w_index: w_index(unit, self.interface),
        }
    }
}

impl<T: UvcTransport> crate::uvc_ctrl::UvcControlPipe for UvcPipe<'_, T> {
    fn get<'a>(
        &'a self,
        request: u8,
        selector: u8,
        unit: u8,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, i64>> + Send + 'a {
        let limit = crate::uvc_params::request_timeout(u16::from(unit));
        let request = self.request(request, selector, unit);
        async move {
            let read = self
                .transport
                .control_in_within(self.slot_id, request, buf, limit);
            read.await.map_err(transfer_errno)
        }
    }

    fn set<'a>(
        &'a self,
        selector: u8,
        unit: u8,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), i64>> + Send + 'a {
        let limit = crate::uvc_params::request_timeout(u16::from(unit));
        let request = narf_drivers_video::uvc::control::SET_CUR;
        let request = self.request(request, selector, unit);
        async move {
            let sent = self
                .transport
                .control_out_within(self.slot_id, request, data, limit);
            sent.await.map(|_| ()).map_err(transfer_errno)
        }
    }

    async fn refusal(&self) -> Result<u8, i64> {
        use narf_drivers_video::uvc::control::{GET_CUR, VC_REQUEST_ERROR_CODE_CONTROL};
        let mut code = [0u8];
        let request = self.request(GET_CUR, VC_REQUEST_ERROR_CODE_CONTROL, 0);
        let limit = crate::uvc_params::CONTROL_TIMEOUT_MS;
        let got = self
            .transport
            .control_in_within(self.slot_id, request, &mut code, limit);
        match got.await.map_err(transfer_errno)? {
            1 => {
                narf_drivers_video::uvc_dbg!(Control, "Control error {}", code[0]);
                Ok(code[0])
            }
            _ => Err(ERRNO_EPIPE),
        }
    }
}

/// The status that Linux has for a URB that failed like this, as an errno.
fn transfer_errno(error: crate::xhci::XhciError) -> i64 {
    use crate::xhci::XhciError;
    match error {
        XhciError::CmdFailed(6) => ERRNO_EPIPE,
        // A transaction error is EPROTO, and babble EOVERFLOW.
        XhciError::CmdFailed(4) => 71,
        XhciError::CmdFailed(3) => 75,
        XhciError::CmdFailed(0xFD) => ERRNO_ENODEV,
        XhciError::CmdFailed(0xFE) | XhciError::NotReady => ERRNO_EBUSY,
        XhciError::CmdTimeout => ERRNO_ETIMEDOUT,
        _ => ERRNO_EIO,
    }
}

/// The V4L2 controls of the units in `vc_cs_blob`, the descriptors of one chain, with
/// what the camera with the ids `ids` says of each
/// ([`crate::uvc_ctrl::query_controls`]).
pub async fn query_uvc_controls<T: UvcTransport>(
    transport: &T,
    slot_id: u8,
    vc_iface: u8,
    uvc_version: u16,
    ids: (u16, u16),
    vc_cs_blob: &[u8],
) -> Vec<ControlState> {
    let pipe = UvcPipe {
        transport,
        slot_id,
        interface: vc_iface,
    };
    let units = control_units(vc_cs_blob);
    let controls = crate::uvc_ctrl::query_controls(&pipe, uvc_version, ids, &units).await;
    let device = crate::usbdev::find(transport.controller_id(), slot_id);
    let path = device.as_ref().map_or("", |device| device.devpath.as_str());
    crate::uvc_ctrl::tell_controls(path, &units, &controls);
    controls
}

/// What is known of the camera, by its device descriptor, whether it is a
/// RealSense D4xx, its ids and its `bcdUSB`. Nothing if it does not tell that.
async fn known_camera<T: UvcTransport>(
    transport: &T,
    slot_id: u8,
) -> (
    narf_drivers_video::uvc::quirks::Known,
    bool,
    (u16, u16),
    u16,
) {
    const GET_DESCRIPTOR: u8 = 6;
    let mut device = [0u8; 18];
    let answer = transport.control_in(slot_id, 0x80, GET_DESCRIPTOR, 0x0100, 0, &mut device);
    if answer.await != Ok(18) {
        return Default::default();
    }
    let word = |at: usize| u16::from_le_bytes([device[at], device[at + 1]]);
    use narf_drivers_video::uvc::quirks::{has_d4xx_metadata, lookup};
    (
        lookup(word(8), word(10), word(12)),
        has_d4xx_metadata(word(8), word(10)),
        (word(8), word(10)),
        word(2),
    )
}

/// `uvc_resume` with `reset`, for a camera that forgot its settings: every
/// VideoStreaming interface gets SET_INTERFACE(0), since "some devices crash or
/// otherwise misbehave if they don't receive a SET_INTERFACE request before any
/// other video control request", and the controls that somebody changed get
/// their values back (`uvc_ctrl_restore_values`). A stream starts again in
/// [`resume_replay_with`], and [`crate::uvc_status::listen`] hears the camera again.
pub(crate) async fn reset_resume_with<T: UvcTransport>(transport: &T, slot_id: u8) {
    let streams: Vec<(u8, u8, usize)> = {
        let here = (transport.controller_id(), slot_id);
        let devices = UVC_DEVICES.lock();
        let bound = devices.iter().filter(|d| !d.detached);
        bound
            .filter(|d| (d.controller, d.slot_id) == here)
            .map(|d| (d.vc_iface, d.vs_iface, d.video_node))
            .collect()
    };
    for &(_, vs_iface, _) in &streams {
        let _ = select_alternate_setting(transport, slot_id, vs_iface, 0).await;
    }
    // One node of a camera is enough, whatever chain it has.
    let mut told: Vec<u8> = Vec::new();
    for (vc_iface, _, video_node) in streams {
        if !told.contains(&vc_iface) {
            told.push(vc_iface);
            narf_drivers_video::devfs_bridge::restore_controls(video_node).await;
        }
        let mut devices = UVC_DEVICES.lock();
        if let Some(stream) = devices.iter_mut().find(|d| d.video_node == video_node) {
            stream.resets = stream.resets.wrapping_add(1);
        }
    }
}

/// [`bind_cameras_with_transport`], for who wants the first node alone.
pub async fn try_bind_video_with_transport<T: UvcTransport>(
    transport: &T,
    slot_id: u8,
    cfg: &[u8],
    hub_port: Option<(u8, u8)>,
) -> Result<usize, UvcError> {
    let bound = bind_cameras_with_transport(transport, slot_id, cfg, hub_port).await?;
    let first = bound.iter().flatten().next().copied();
    first.ok_or(UvcError::NoStreamingEndpoint)
}

/// Transport-generic core of [`try_bind_video_already_addressed`]:
/// SET_CONFIGURATION, then bind each camera of the configuration, which is a
/// VideoControl interface with what it streams (`uvc_probe` of Linux, which runs
/// for each of them). Answers the registry indices of the nodes that each camera
/// got; one that cannot be used does not keep the others from working.
/// `hub_port` is the attach cascade's hub context (parent hub slot +
/// downstream port, `None` on a root port); it is recorded for the
/// hub idle-suspend accounting in #807.
pub async fn bind_cameras_with_transport<T: UvcTransport>(
    transport: &T,
    slot_id: u8,
    cfg: &[u8],
    hub_port: Option<(u8, u8)>,
) -> Result<Vec<Vec<usize>>, UvcError> {
    let mut cameras = narf_drivers_video::uvc::topology::cameras(cfg);
    if cameras.is_empty() {
        return Err(UvcError::NotVideo);
    }
    let cfg_value = if cfg.len() >= 9 { cfg[5] } else { 1 };
    let request = ControlRequest {
        bm_request_type: 0x00,
        b_request: crate::hid::STD_REQ_SET_CONFIGURATION,
        w_value: u16::from(cfg_value),
        w_index: 0,
    };
    let limit = crate::control::SET_TIMEOUT_MS;
    let configured = transport.control_out_within(slot_id, request, &[], limit);
    if configured.await.is_err() {
        return Err(UvcError::SetConfigFailed);
    }
    let (known, d4xx, ids, bcd_usb) = known_camera(transport, slot_id).await;
    let removed = narf_drivers_video::uvc::quirks::prune_controls(ids, &mut cameras);
    let device = BoundDevice {
        transport,
        slot_id,
        cfg,
        hub_port,
        known: crate::uvc_params::with_forced_quirks(known),
        d4xx,
        ids,
        endpoints: find_video_streaming_endpoints(cfg, transport.link(slot_id, bcd_usb)),
    };
    let mut bound = Vec::new();
    let mut failed = None;
    for camera in &cameras {
        crate::uvc_names::introduce(
            (transport.controller_id(), slot_id),
            cfg,
            ids,
            camera.control,
            device.known.quirks,
            transport.high_speed(slot_id),
        );
        crate::uvc_names::tell_removed(&removed, camera.control);
        match Box::pin(device.bind(camera)).await {
            Ok(nodes) => {
                narf_drivers_video::uvc_dbg!(Probe, "UVC device initialized");
                bound.push(nodes);
            }
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    match failed {
        Some(error) if bound.is_empty() => Err(error),
        _ => Ok(bound),
    }
}

/// A device whose cameras are being bound.
struct BoundDevice<'a, T> {
    transport: &'a T,
    slot_id: u8,
    cfg: &'a [u8],
    hub_port: Option<(u8, u8)>,
    known: narf_drivers_video::uvc::quirks::Known,
    /// It is a RealSense D4xx.
    d4xx: bool,
    /// `idVendor` and `idProduct`.
    ids: (u16, u16),
    endpoints: Vec<UvcStreamingEndpoint>,
}

/// A chain of a camera, with the controls that its nodes have.
type ChainControls<'a> = (&'a [u8], Vec<ControlState>);

/// A stream that the camera has told its defaults of.
struct ReadyStream<'a> {
    interface: u8,
    /// The place of its chain among those of the camera.
    chain: usize,
    descriptors: &'a [u8],
    vs: StreamingInterface,
    control: VsProbeCommit,
}

impl<T: UvcTransport> BoundDevice<'_, T> {
    fn pipe(&self, interface: u8) -> UvcPipe<'_, T> {
        UvcPipe {
            transport: self.transport,
            slot_id: self.slot_id,
            interface,
        }
    }

    /// `uvc_probe`: a node for each stream of `camera` that has a format which V4L2
    /// has a name for. A stream that the camera does not answer for leaves the
    /// camera without any.
    async fn bind(
        &self,
        camera: &narf_drivers_video::uvc::topology::Camera,
    ) -> Result<Vec<usize>, UvcError> {
        let vc_iface = camera.control;
        // The VC HEADER is the first class-specific VC descriptor; its bcdUVC
        // selects the PROBE/COMMIT wire length. Unparseable → 1.0 behaviour.
        let header = VcHeader::parse(&camera.descriptors).ok();
        let (uvc_version, clock_frequency) =
            header.map_or((0x0100, 0), |h| (h.bcd_uvc, h.clock_frequency));
        let uvc_version = match self.known.version {
            0 => uvc_version,
            version => version,
        };
        if camera.streams.is_empty() {
            return Err(UvcError::NoStreamingEndpoint);
        }
        let mut described = camera.usable_streams().unwrap_or_default();
        for (_, formats) in &mut described {
            narf_drivers_video::uvc::quirks::correct_formats(self.known, formats);
        }
        if described.is_empty() {
            return Err(UvcError::NoFormat);
        }
        // The controls of each chain, as its descriptors have them (#809): the
        // nodes never advertise the synthetic default table, and a chain
        // whose descriptors advertise no controls gets an empty list.
        let mut chains: Vec<ChainControls<'_>> = Vec::new();
        for (stream, _) in &described {
            let known = chains
                .iter()
                .any(|(chain, _)| chain[..] == stream.chain[..]);
            if !known {
                let (transport, slot) = (self.transport, self.slot_id);
                let (ids, chain) = (self.ids, &stream.chain);
                let controls =
                    query_uvc_controls(transport, slot, vc_iface, uvc_version, ids, chain).await;
                chains.push((&stream.chain, controls));
            }
        }
        let units = crate::uvc_xu::units(&camera.descriptors);
        let msxu = crate::uvc_xu::has_msxu_metadata(&self.pipe(vc_iface), &units).await;
        let high_speed = self.transport.high_speed(self.slot_id);
        let mut ready = Vec::new();
        for (stream, formats) in described {
            let vs = StreamingInterface {
                bandwidth: Bandwidth {
                    most: max_isochronous_payload(&self.endpoints, stream.interface),
                    high_speed,
                    quirks: self.known.quirks,
                },
                formats,
                uvc_version,
            };
            // Some cameras misbehave unless this is the first request to the
            // interface (`uvc_video_init`).
            let (transport, slot) = (self.transport, self.slot_id);
            let _ = select_alternate_setting(transport, slot, stream.interface, 0).await;
            // A camera that does not say what it streams is of no use.
            let control = vs.defaults(&self.pipe(stream.interface)).await;
            let mut places = chains.iter();
            let chain = places.position(|(chain, _)| chain[..] == stream.chain[..]);
            ready.push(ReadyStream {
                interface: stream.interface,
                chain: chain.unwrap_or(0),
                descriptors: &stream.chain,
                vs,
                control: control.ok_or(UvcError::ProbeFailed)?,
            });
        }
        let mut firsts = alloc::vec![None; chains.len()];
        let nodes = ready.into_iter().map(|stream| {
            let (_, controls) = &chains[stream.chain];
            self.publish(camera, clock_frequency, stream, controls, &mut firsts, msxu)
        });
        let nodes = nodes.collect();
        for node in firsts.into_iter().flatten() {
            narf_drivers_video::v4l2_ioctl::map_standard(node, self.ids).await;
        }
        Ok(nodes)
    }

    /// `uvc_register_video`: give `stream` of `camera` its nodes and its registry entry.
    /// `firsts` has the first node of each chain, which has the controls for the others.
    fn publish(
        &self,
        camera: &narf_drivers_video::uvc::topology::Camera,
        clock_frequency: u32,
        stream: ReadyStream<'_>,
        controls: &[ControlState],
        firsts: &mut [Option<usize>],
        msxu: bool,
    ) -> usize {
        let ReadyStream {
            interface,
            chain,
            descriptors,
            vs,
            control,
        } = stream;
        let vc_iface = camera.control;
        let mut camera = crate::uvc_names::describe(
            (self.transport.controller_id(), self.slot_id),
            self.cfg,
            camera,
            (interface, descriptors),
            self.known.quirks,
        );
        camera.camera_of = firsts.iter().flatten().next().copied();
        let first = &mut firsts[chain];
        camera.chain_of = *first;
        let formats = narf_drivers_video::v4l2_ioctl::uvc_to_v4l2_formats(&vs.formats);
        let video_node =
            narf_drivers_video::devfs_bridge::register_camera(camera, formats, Some(control));
        if first.is_none() {
            *first = Some(video_node);
            narf_drivers_video::devfs_bridge::set_controls(video_node, controls.to_vec());
        }
        let units = crate::uvc_xu::units(descriptors);
        let units = alloc::sync::Arc::new(CameraUnits { video_node, units });
        narf_drivers_video::devfs_bridge::set_extension_units(video_node, units);
        crate::uvc_xu::add_metadata_formats(video_node, self.d4xx, msxu);
        let mut g = UVC_DEVICES.lock();
        let idx = g.len();
        g.push(UvcDevice {
            detached: false,
            slot_id: self.slot_id,
            vc_iface,
            vs_iface: interface,
            streaming_endpoints: self.endpoints.clone(),
            formats: vs.formats,
            active_stream: None,
            negotiated: None,
            video_node,
            stream_generation: 0,
            capture_pump_generation: 0,
            capture_stop_requested: false,
            uvc_version: vs.uvc_version,
            clock_frequency,
            quirks: self.known.quirks,
            high_speed: vs.bandwidth.high_speed,
            controller: self.transport.controller_id(),
            hub_port: self.hub_port,
            last_stream: None,
            suspended_stream: None,
            resets: 0,
        });
        idx
    }
}

/// Bind to an already-addressed UVC device. SET_CONFIGURATION,
/// then record the slot/interface pair. Also installs the V4L2
/// streaming hooks on the registered node, so `VIDIOC_STREAMON` /
/// `VIDIOC_STREAMOFF` drive this device's negotiation and teardown.
pub async fn try_bind_video_already_addressed(
    xhci_dev: &crate::xhci::Xhci,
    slot_id: u8,
    cfg: &[u8],
    hub_port: Option<(u8, u8)>,
) -> Result<usize, UvcError> {
    let cameras = bind_cameras_with_transport(xhci_dev, slot_id, cfg, hub_port).await?;
    let first = cameras.iter().flatten().next().copied();
    for nodes in cameras {
        let bound = {
            let devices = UVC_DEVICES.lock();
            let bound = nodes.iter().filter_map(|idx| devices.get(*idx));
            let bound = bound.filter(|device| !device.detached);
            let bound = bound.map(|d| (d.video_node, d.vc_iface, d.quirks, d.high_speed));
            bound.collect::<Vec<_>>()
        };
        for (video_node, ..) in &bound {
            narf_drivers_video::devfs_bridge::set_stream_ops(*video_node, video_stream_ops());
        }
        let status = bound
            .first()
            .and_then(|&(_, vc_iface, quirks, high_speed)| {
                crate::uvc_status::endpoint(cfg, vc_iface, quirks, high_speed)
            });
        if let Some(endpoint) = status {
            // Before anybody streams, which configures endpoints too.
            let _ = xhci_dev.configure_endpoints(slot_id, &[endpoint]).await;
            let place = (xhci_dev.id(), slot_id);
            let button = bound.first();
            let button = button.and_then(|b| crate::uvc_button::Button::of(place, cfg, b.1));
            let camera = ListenedCamera(nodes);
            narf_scheduler::spawn(crate::uvc_status::listen(camera, endpoint, button));
        }
    }
    first.ok_or(UvcError::NoStreamingEndpoint)
}

/// Canonical public entry-point for UVC device bind (alias for
/// [`try_bind_video_already_addressed`]). Spec-name per UVC §4.2:
/// "already addressed" = slot is assigned, SET_CONFIGURATION not yet
/// issued. Returns the device index into [`UVC_DEVICES`].
///
/// Bind records all streaming alternates without opening one; call
/// [`activate_video_stream`] after UVC PROBE/COMMIT returns the accepted
/// maximum payload size.
pub async fn try_bind_uvc_already_addressed(
    xhci_dev: &crate::xhci::Xhci,
    slot_id: u8,
    cfg: &[u8],
) -> Result<usize, UvcError> {
    try_bind_video_already_addressed(xhci_dev, slot_id, cfg, None).await
}

/// Retain every bulk/isochronous IN endpoint together with the
/// VideoStreaming interface alternate that owns it, and with what it carries on `link`.
pub fn find_video_streaming_endpoints(cfg: &[u8], link: Link) -> Vec<UvcStreamingEndpoint> {
    let mut endpoints = Vec::new();
    let mut i = 0;
    let mut vs_iface = None;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc_type = cfg[i + 1];
        if desc_type == 0x04 && len >= 9 {
            let cls = cfg[i + 5];
            let sub = cfg[i + 6];
            vs_iface = (cls == USB_CLASS_VIDEO && sub == USB_VIDEO_SUBCLASS_VIDEOSTREAMING)
                .then_some((cfg[i + 2], cfg[i + 3]));
        } else if desc_type == 0x05 && len >= 7 {
            let Some((interface_number, alternate_setting)) = vs_iface else {
                i += len;
                continue;
            };
            let ep_addr = cfg[i + 2];
            let attrs = cfg[i + 3];
            let transfer_type = attrs & 0x03;
            let transport = match transfer_type {
                1 => UvcStreamingTransport::Isochronous,
                2 => UvcStreamingTransport::Bulk,
                _ => {
                    i += len;
                    continue;
                }
            };
            let ep_num = ep_addr & 0x0f;
            if ep_addr & 0x80 != 0 && ep_num != 0 {
                let raw_max_packet = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]);
                let companion = crate::xhci::companion_after(cfg, i);
                // An eUSB2 endpoint with double bandwidth has its packets there.
                let double = companion.filter(|_| link.double);
                let packet = double.and_then(|companion| companion.double_packet);
                let max_packet_size = packet.unwrap_or(raw_max_packet) & 0x07ff;
                let transactions_per_interval = if transport == UvcStreamingTransport::Isochronous {
                    (((raw_max_packet >> 11) & 0x03) + 1) as u8
                } else {
                    1
                };
                // 0b11 in wMaxPacketSize[12:11] is reserved by USB 2.0.
                if max_packet_size != 0 && transactions_per_interval <= 3 {
                    endpoints.push(UvcStreamingEndpoint {
                        interface_number,
                        alternate_setting,
                        endpoint_address: ep_addr,
                        dci: (ep_num * 2) + 1,
                        transport,
                        raw_max_packet,
                        max_packet_size,
                        transactions_per_interval,
                        max_payload_size: if transport == UvcStreamingTransport::Isochronous {
                            narf_drivers_video::uvc::negotiate::interval_payload(&cfg[i..], link)
                        } else {
                            u32::from(max_packet_size)
                        },
                        interval: cfg[i + 6],
                        companion,
                    });
                }
            }
        }
        i += len;
    }
    endpoints
}

/// Scan the config blob for the first VideoStreaming isoch-IN DCI.
/// Compatibility helper for descriptor-only callers; activation must
/// use [`activate_video_stream`] so the owning alternate is selected.
pub fn find_video_streaming_iso_in_ep(cfg: &[u8]) -> u8 {
    find_video_streaming_endpoints(cfg, Link::default())
        .into_iter()
        .find(|endpoint| endpoint.transport == UvcStreamingTransport::Isochronous)
        .map_or(0, |endpoint| endpoint.dci)
}

/// The most that an isochronous alternate setting of the interface carries in
/// an interval, `None` if it has no such setting.
pub(crate) fn max_isochronous_payload(
    endpoints: &[UvcStreamingEndpoint],
    interface_number: u8,
) -> Option<u32> {
    endpoints
        .iter()
        .filter(|endpoint| endpoint.interface_number == interface_number)
        .filter(|endpoint| endpoint.transport == UvcStreamingTransport::Isochronous)
        .map(|endpoint| endpoint.max_payload_size)
        .max()
}

/// Standard SET_INTERFACE.
async fn select_alternate_setting<T: UvcTransport>(
    transport: &T,
    slot_id: u8,
    interface: u8,
    setting: u8,
) -> Result<(), UvcError> {
    let request = ControlRequest {
        bm_request_type: crate::control::RT_DIR_OUT
            | crate::control::RT_TYPE_STANDARD
            | crate::control::RT_RECIP_INTERFACE,
        b_request: crate::control::REQ_SET_INTERFACE,
        w_value: u16::from(setting),
        w_index: u16::from(interface),
    };
    let limit = crate::control::SET_TIMEOUT_MS;
    let selected = transport.control_out_within(slot_id, request, &[], limit);
    let selected = selected.await.map(|_| ());
    selected.map_err(|_| UvcError::SetInterfaceFailed)
}

/// Choose the least-bandwidth isoch alternate that can carry the
/// device-accepted `dwMaxPayloadTransferSize` from UVC PROBE.
pub fn select_video_streaming_iso_endpoint(
    endpoints: &[UvcStreamingEndpoint],
    required_payload: u32,
) -> Option<UvcStreamingEndpoint> {
    select_video_streaming_iso_endpoint_for_interface(endpoints, None, required_payload)
}

fn select_video_streaming_iso_endpoint_for_interface(
    endpoints: &[UvcStreamingEndpoint],
    interface_number: Option<u8>,
    required_payload: u32,
) -> Option<UvcStreamingEndpoint> {
    endpoints
        .iter()
        .copied()
        .filter(|endpoint| endpoint.transport == UvcStreamingTransport::Isochronous)
        .filter(|endpoint| {
            interface_number.is_none_or(|number| endpoint.interface_number == number)
        })
        .filter(|endpoint| endpoint.max_payload_size >= required_payload)
        .min_by_key(|endpoint| {
            (
                endpoint.max_payload_size,
                endpoint.alternate_setting,
                endpoint.endpoint_address,
            )
        })
}

/// Choose the least-bandwidth bulk alternate, with no payload gate.
///
/// Bulk transfers reserve no interval bandwidth: the transfer length
/// is host-chosen (the pump's buffer), and the device returns up to
/// that many bytes, so the PROBE-accepted `dwMaxPayloadTransferSize`
/// — an isochronous bandwidth figure — is not a per-transfer cap
/// for bulk. Gating bulk alternates on it would reject every bulk
/// endpoint whose `wMaxPacketSize` is smaller than the PROBE figure
/// even though the transfer would succeed. Activation therefore
/// tries the isochronous selector first and falls back here.
pub fn select_video_streaming_bulk_endpoint(
    endpoints: &[UvcStreamingEndpoint],
) -> Option<UvcStreamingEndpoint> {
    select_video_streaming_bulk_endpoint_for_interface(endpoints, None)
}

fn select_video_streaming_bulk_endpoint_for_interface(
    endpoints: &[UvcStreamingEndpoint],
    interface_number: Option<u8>,
) -> Option<UvcStreamingEndpoint> {
    endpoints
        .iter()
        .copied()
        .filter(|endpoint| endpoint.transport == UvcStreamingTransport::Bulk)
        .filter(|endpoint| {
            interface_number.is_none_or(|number| endpoint.interface_number == number)
        })
        .min_by_key(|endpoint| {
            (
                endpoint.max_payload_size,
                endpoint.alternate_setting,
                endpoint.endpoint_address,
            )
        })
}

/// Isochronous-first streaming endpoint selection for activation:
/// the least-bandwidth isochronous alternate satisfying PROBE, or —
/// when no isochronous endpoint qualifies (bulk-only cameras) — the
/// least-bandwidth bulk alternate. `None` only when the interface
/// has no usable streaming endpoint of either kind.
fn select_video_streaming_endpoint_for_activation(
    endpoints: &[UvcStreamingEndpoint],
    interface_number: u8,
    required_payload: u32,
) -> Option<UvcStreamingEndpoint> {
    select_video_streaming_iso_endpoint_for_interface(
        endpoints,
        Some(interface_number),
        required_payload,
    )
    .or_else(|| {
        select_video_streaming_bulk_endpoint_for_interface(endpoints, Some(interface_number))
    })
}

/// Configure and select the VideoStreaming alternate chosen for the
/// payload size accepted by UVC PROBE/COMMIT — the least-bandwidth
/// isochronous alternate satisfying it, or, when no isochronous
/// endpoint qualifies, the least-bandwidth bulk alternate (bulk
/// transfers reserve no interval bandwidth, so no payload gate
/// applies there).
pub async fn activate_video_stream(
    xhci_dev: &crate::xhci::Xhci,
    idx: usize,
    required_payload: u32,
) -> Result<UvcStreamingEndpoint, UvcError> {
    activate_video_stream_with(xhci_dev, idx, required_payload).await
}

/// Transport-generic core of [`activate_video_stream`].
pub async fn activate_video_stream_with<T: UvcTransport>(
    transport: &T,
    idx: usize,
    required_payload: u32,
) -> Result<UvcStreamingEndpoint, UvcError> {
    let (slot_id, selected, quirks) = {
        let devices = UVC_DEVICES.lock();
        let device = devices
            .get(idx)
            .filter(|device| !device.detached)
            .ok_or(UvcError::NotVideo)?;
        let vs_iface = device.vs_iface;
        if let Some(active) = device.active_stream {
            let selected = select_video_streaming_endpoint_for_activation(
                &device.streaming_endpoints,
                vs_iface,
                required_payload,
            )
            .ok_or(UvcError::NoStreamingEndpoint)?;
            if active == selected {
                return Ok(active);
            }
            return Err(UvcError::AlreadyStreaming);
        }
        let selected = select_video_streaming_endpoint_for_activation(
            &device.streaming_endpoints,
            vs_iface,
            required_payload,
        );
        (device.slot_id, selected, device.quirks)
    };
    // `uvc_video_start_transfer`: there is a choice if there is more than one setting.
    if selected.is_none_or(|endpoint| endpoint.alternate_setting != 0) {
        let chosen = selected.map(|endpoint| StreamingAlt {
            alt: endpoint.alternate_setting,
            endpoint: endpoint.endpoint_address,
            isoch: endpoint.transport == UvcStreamingTransport::Isochronous,
            payload: endpoint.max_payload_size,
        });
        tell_choice(&LogHost, required_payload, chosen.as_ref());
    }
    let endpoint = selected.ok_or(UvcError::NoStreamingEndpoint)?;
    let endpoint_config = crate::xhci::EndpointConfig {
        ep_addr: endpoint.endpoint_address,
        max_packet: endpoint.raw_max_packet,
        kind: match endpoint.transport {
            UvcStreamingTransport::Isochronous => crate::xhci::EndpointKind::IsochIn,
            UvcStreamingTransport::Bulk => crate::xhci::EndpointKind::BulkIn,
        },
        interval: endpoint.interval,
        companion: endpoint.companion,
    };
    // A stream before may have left it behind.
    let _ = transport.release_endpoint(slot_id, endpoint.dci).await;
    transport
        .configure_endpoints(slot_id, &[endpoint_config])
        .await
        .map_err(|error| match error {
            crate::xhci::XhciError::NoMemory => {
                no_buffers(endpoint.max_payload_size as usize);
                UvcError::NoMemory
            }
            _ => UvcError::ConfigureEndpointFailed,
        })?;
    let (interface, setting) = (endpoint.interface_number, endpoint.alternate_setting);
    // An interface with one setting is in it already (`uvc_video_start_transfer`).
    if setting != 0 {
        if quirks & narf_drivers_video::uvc::quirks::WAKE_AUTOSUSPEND != 0 {
            // The camera does not come back from a suspend otherwise.
            let _ = select_alternate_setting(transport, slot_id, interface, setting).await;
            let _ = select_alternate_setting(transport, slot_id, interface, 0).await;
        }
        let selected = select_alternate_setting(transport, slot_id, interface, setting).await;
        if let Err(error) = selected {
            let _ = transport.release_endpoint(slot_id, endpoint.dci).await;
            return Err(error);
        }
    }

    let mut devices = UVC_DEVICES.lock();
    let device = devices
        .get_mut(idx)
        .filter(|device| !device.detached)
        .ok_or(UvcError::NotVideo)?;
    device.active_stream = Some(endpoint);
    // A successful activation starts a new stream generation: pumps
    // of older generations are now stale (they exit at their next
    // wake without delivering), and a stop request still standing
    // from the superseded stream's teardown is void — it must not
    // kill the pump this activation is about to spawn.
    device.stream_generation = device.stream_generation.wrapping_add(1);
    device.capture_stop_requested = false;
    Ok(endpoint)
}

/// Reverse [`activate_video_stream`]: stop the capture pump and
/// release the streaming alternate setting (STREAMOFF teardown).
pub async fn deactivate_video_stream(
    xhci_dev: &crate::xhci::Xhci,
    idx: usize,
) -> Result<(), UvcError> {
    let stopped = deactivate_video_stream_with(xhci_dev, idx).await;
    pump_ended(idx).await;
    stopped
}

/// Transport-generic core of [`deactivate_video_stream`].
///
/// Requests the current generation's capture pump to stop first, then ends the
/// transfers in flight and gives the endpoint back
/// ([`UvcTransport::release_endpoint`]), so that the next stream can have it,
/// and last has the camera stop: the order of `uvc_video_stop_streaming`, with
/// `usb_set_interface`, which lets the host controller go first. A pump that
/// waits for a transfer gets an error for it and exits; the generation protocol
/// in [`pump_video_frames_with`] keeps a late one from delivering into any
/// successor stream. The software `active_stream` record is cleared before the
/// control transfer: if that fails the stream is unusable either way, and a
/// stale record would wedge every later STREAMON with `AlreadyStreaming`.
pub async fn deactivate_video_stream_with<T: UvcTransport>(
    transport: &T,
    idx: usize,
) -> Result<(), UvcError> {
    let (slot_id, active) = {
        let mut devices = UVC_DEVICES.lock();
        let device = devices
            .get_mut(idx)
            .filter(|device| !device.detached)
            .ok_or(UvcError::NotVideo)?;
        device.capture_stop_requested = true;
        // The negotiated control goes with the stream: a later pump
        // must never reassemble against superseded parameters.
        device.negotiated = None;
        (device.slot_id, device.active_stream.take())
    };
    let Some(endpoint) = active else {
        return Ok(());
    };
    // If that fails, the next stream tries again.
    let _ = transport.release_endpoint(slot_id, endpoint.dci).await;
    if endpoint.alternate_setting != 0 {
        return select_alternate_setting(transport, slot_id, endpoint.interface_number, 0).await;
    }
    // Nothing says how a camera with one setting learns that its stream has
    // ended. Windows clears the halt of the endpoint, and Linux with it.
    let request = ControlRequest {
        bm_request_type: crate::control::RT_DIR_OUT
            | crate::control::RT_TYPE_STANDARD
            | crate::control::RT_RECIP_ENDPOINT,
        b_request: crate::control::REQ_CLEAR_FEATURE,
        w_value: crate::control::FEATURE_ENDPOINT_HALT,
        w_index: u16::from(endpoint.endpoint_address),
    };
    let limit = crate::control::SET_TIMEOUT_MS;
    let cleared = transport.control_out_within(slot_id, request, &[], limit);
    let _ = cleared.await;
    Ok(())
}

/// Wait until no pump receives for the camera any more. Its transfers have ended
/// ([`deactivate_video_stream_with`]), so that takes no time to speak of.
async fn pump_ended(idx: usize) {
    let patience = narf_time::Deadline::after_ms(1_000);
    let receives = || {
        let devices = UVC_DEVICES.lock();
        let device = devices.get(idx).filter(|device| !device.detached);
        device.is_some_and(|device| device.capture_pump_generation != 0)
    };
    while receives() && !patience.expired() {
        narf_time::sleep_ms(1).await;
    }
}

/// Result of a complete UVC streaming negotiation and alternate activation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UvcNegotiatedStream {
    pub control: VsProbeCommit,
    pub endpoint: UvcStreamingEndpoint,
}

/// Slot, interface number and controls of the streaming interface of the
/// device at registry index `idx`.
fn streaming_interface(idx: usize) -> Result<(u8, u8, StreamingInterface), UvcError> {
    let devices = UVC_DEVICES.lock();
    let device = devices.get(idx).filter(|device| !device.detached);
    let device = device.ok_or(UvcError::NotVideo)?;
    let vs = StreamingInterface {
        formats: device.formats.clone(),
        uvc_version: device.uvc_version,
        bandwidth: Bandwidth {
            most: max_isochronous_payload(&device.streaming_endpoints, device.vs_iface),
            high_speed: device.high_speed,
            quirks: device.quirks,
        },
    };
    Ok((device.slot_id, device.vs_iface, vs))
}

/// Store the device-accepted Probe/Commit control on the device
/// record (see [`UvcDevice::negotiated`]) after a successful
/// negotiation + activation, so the capture pump can derive its
/// decoder configuration from the negotiated stream parameters.
fn retain_negotiated_stream(idx: usize, accepted: VsProbeCommit) {
    if let Some(device) = UVC_DEVICES
        .lock()
        .get_mut(idx)
        .filter(|device| !device.detached)
    {
        device.negotiated = Some(accepted);
    }
}

/// Ask the camera for `desired` and commit it to its answer, then configure
/// and select the least-bandwidth isochronous alternate that satisfies the
/// device-accepted maximum payload size (bulk fallback when none
/// qualifies), and start the capture pump.
pub async fn negotiate_and_activate_video_stream(
    xhci_dev: &crate::xhci::Xhci,
    idx: usize,
    desired: VsProbeCommit,
) -> Result<UvcNegotiatedStream, UvcError> {
    // A port the hub idle-suspend pass gated while the camera was
    // idle must come back before the negotiation transfers (#807).
    ensure_uvc_port_awake(xhci_dev, idx).await;
    let negotiated = negotiate_and_activate_video_stream_with(xhci_dev, idx, desired).await?;
    start_video_capture_pump(idx);
    Ok(negotiated)
}

/// Transport-generic core of [`negotiate_and_activate_video_stream`] —
/// everything except the capture-pump spawn, so fixtures can drive the
/// pump themselves.
pub async fn negotiate_and_activate_video_stream_with<T: UvcTransport>(
    transport: &T,
    idx: usize,
    desired: VsProbeCommit,
) -> Result<UvcNegotiatedStream, UvcError> {
    let (slot_id, interface, vs) = streaming_interface(idx)?;
    let pipe = UvcPipe {
        transport,
        slot_id,
        interface,
    };
    let accepted = vs.exchange(&pipe, &desired).await;
    let accepted = accepted.map_err(|_| UvcError::ProbeFailed)?;
    // GET_CUR framing validation (#2503, UVC 1.5 §4.3.1.1 Table
    // 4-47): a stream-based device answering D1 (EOF) without D0
    // (FID), or any reserved framing bit, is a device error — fail
    // negotiation instead of committing a combination the
    // reassembler would silently honour. Scoped to stream-based
    // formats: for known frame-based formats the table says this
    // control "is ignored".
    let stream_based = vs.formats.iter().any(|f| {
        f.format_index == accepted.format_index
            && f.pixel_fmt == narf_drivers_video::uvc::PixelFmt::StreamBased
    });
    if stream_based && !accepted.accepted_framing_valid() {
        return Err(UvcError::ProbeFailed);
    }
    commit_and_activate_video_stream_with(transport, idx, accepted).await
}

/// `uvc_video_start_streaming`: commit the camera to `accepted`, which is an
/// answer of its to a PROBE, then configure and select the alternate setting
/// that carries it. If that fails after COMMIT succeeded, the VideoStreaming
/// interface is returned to its zero-bandwidth alternate setting (best effort)
/// before the error propagates: the device must not be left committed to a
/// stream nobody opened.
pub async fn commit_and_activate_video_stream_with<T: UvcTransport>(
    transport: &T,
    idx: usize,
    accepted: VsProbeCommit,
) -> Result<UvcNegotiatedStream, UvcError> {
    let (slot_id, interface, vs) = streaming_interface(idx)?;
    let pipe = UvcPipe {
        transport,
        slot_id,
        interface,
    };
    let committed = vs.commit(&pipe, &accepted).await;
    committed.map_err(|_| UvcError::CommitFailed)?;
    let node = {
        let devices = UVC_DEVICES.lock();
        devices.get(idx).map(|device| device.video_node)
    };
    if let Some(node) = node {
        narf_drivers_video::stream_stats::start(node);
    }

    let endpoint = match activate_video_stream_with(
        transport,
        idx,
        accepted.max_payload_transfer_size,
    )
    .await
    {
        Ok(endpoint) => endpoint,
        Err(e) => {
            // Unwind the commit.
            let _ = select_alternate_setting(transport, slot_id, interface, 0).await;
            return Err(e);
        }
    };
    // Retain the device-accepted control before returning: the
    // capture pump derives its decoder configuration from it.
    // `VsProbeCommit` is `Copy`, so `accepted` is still available
    // for the return value below.
    retain_negotiated_stream(idx, accepted);
    // Record the device-accepted parameters: a later suspend/resume
    // cycle re-negotiates from exactly these values (#807). Only a
    // successful negotiation writes the record.
    {
        let mut devices = UVC_DEVICES.lock();
        if let Some(device) = devices.get_mut(idx).filter(|device| !device.detached) {
            device.last_stream = Some(accepted);
        }
    }
    Ok(UvcNegotiatedStream {
        control: accepted,
        endpoint,
    })
}

/// Claim the capture-pump slot for the device's current stream
/// generation. Returns the generation a new pump must run (and later
/// release) under, or `None` when a pump for *this* generation is
/// already marked or no stream has ever been activated.
///
/// The claim is generation-scoped, not a boolean: a pump of an older
/// generation still marked never blocks the claim. The
/// stale pump retires itself at its next wake (see
/// [`pump_video_frames_with`]); until then two pumps may briefly
/// coexist, which the generation checks in the pump make harmless.
pub fn claim_capture_pump(idx: usize) -> Option<u64> {
    let mut devices = UVC_DEVICES.lock();
    let device = devices.get_mut(idx).filter(|device| !device.detached)?;
    let generation = device.stream_generation;
    if generation == 0 || device.capture_pump_generation == generation {
        return None;
    }
    device.capture_pump_generation = generation;
    Some(generation)
}

/// Release a capture-pump claim taken under `generation`. The mark
/// is cleared only when it still names `generation`: a stale pump's
/// exit must never clear the mark of the successor pump that
/// superseded it.
pub fn release_capture_pump(idx: usize, generation: u64) {
    if let Some(device) = UVC_DEVICES
        .lock()
        .get_mut(idx)
        .filter(|device| !device.detached)
    {
        if device.capture_pump_generation == generation {
            device.capture_pump_generation = 0;
        }
    }
}

/// Spawn the packet-to-frame pump for the activated camera's current
/// stream generation. Completed frames are delivered to the camera's
/// registered `/dev/video<N>` queue.
fn start_video_capture_pump(idx: usize) {
    let Some(generation) = claim_capture_pump(idx) else {
        return;
    };
    narf_scheduler::spawn(async move {
        let result = pump_video_frames(idx, generation).await;
        if result.is_err() {
            let _ = core::fmt::write(
                &mut narf_console::Writer,
                format_args!("  usb-uvc: capture pump stopped for device {idx}\n"),
            );
            fail_capture_queue(idx, generation);
        }
        release_capture_pump(idx, generation);
    });
}

/// A capture pump that died on transfer errors leaves the node streaming
/// with no frames coming: fail its queue so a reader blocked in `DQBUF`
/// gets `EIO` instead of waiting forever (vb2's `vb2_queue_error`). A pump
/// that a newer STREAMON superseded, or a camera already detached (its
/// node is disconnected by `detach_uvc`), leaves the node alone.
fn fail_capture_queue(idx: usize, generation: u64) {
    let node = {
        let devices = UVC_DEVICES.lock();
        devices
            .get(idx)
            .filter(|device| !device.detached && device.stream_generation == generation)
            .map(|device| device.video_node)
    };
    // The video registry lock must never nest inside the UVC registry lock.
    if let Some(device) = node.and_then(narf_drivers_video::devfs_bridge::get_device) {
        let mut device = device.lock();
        if device.streaming {
            device.set_queue_error();
        }
    }
}

/// Continuously receive UVC payloads, reassemble frames, and enqueue them on
/// the corresponding V4L2-style devfs node. The task sleeps in xHCI's event
/// future between packets; it does not poll the controller in a spin loop.
async fn pump_video_frames(idx: usize, generation: u64) -> Result<(), UvcError> {
    let controller = controller_of(idx).ok_or(UvcError::CaptureFailed)?;
    pump_video_frames_with(idx, &*controller, generation).await
}

/// Lifecycle check for a capture pump running under `generation`:
/// true when the pump must exit without delivering anything further.
///
/// Two retirement causes, one check: the pump's generation has been
/// superseded by a newer activation (STREAMOFF → STREAMON while this
/// pump was parked in a transfer), or STREAMOFF requested a stop for
/// the pump's own, still-current generation. A stop request is
/// consumed only by the pump it targets — a stale pump leaves it
/// standing for the current generation's pump — and a stale pump
/// touches no lifecycle state at all.
fn take_pump_exit_request(idx: usize, generation: u64) -> bool {
    let mut devices = UVC_DEVICES.lock();
    let Some(device) = devices.get_mut(idx).filter(|device| !device.detached) else {
        return true;
    };
    if device.stream_generation != generation {
        return true;
    }
    if device.capture_stop_requested {
        device.capture_stop_requested = false;
        return true;
    }
    false
}

/// Largest bulk transfer that a transport takes: one page of an xHCI endpoint.
const MAX_TRANSFER: usize = 4096;

/// After so many failed transfers in a row a bulk stream has ended, and an
/// isochronous one is asked less often.
const MAX_ERRORS: u8 = 8;

/// The host that a capture pump's packets arrive at.
struct PumpHost<'t, T> {
    transport: &'t T,
    /// The node that the headers and the frames go to.
    video_node: usize,
}

impl<T: UvcTransport> narf_drivers_video::uvc::Host for PumpHost<'_, T> {
    fn now(&self) -> u64 {
        if narf_drivers_video::uvc::decode::REAL_TIME.load(Ordering::Relaxed) {
            let wall = narf_time::now_wall();
            return (wall.secs as u64)
                .wrapping_mul(1_000_000_000)
                .wrapping_add(u64::from(wall.nanos));
        }
        narf_time::monotonic_ns()
    }

    fn frame_number(&self) -> Option<u16> {
        self.transport.frame_number()
    }

    fn header(&self, header: &[u8]) {
        let frame = self.frame_number().unwrap_or(0);
        narf_drivers_video::v4l2_ioctl::deliver_header(self.video_node, header, frame, self.now());
    }

    fn traces(&self, flag: narf_drivers_video::trace::Flag) -> bool {
        crate::uvc_params::traces(flag)
    }

    fn say(&self, named: bool, line: core::fmt::Arguments<'_>) {
        if let Some(device) = narf_drivers_video::devfs_bridge::get_device(self.video_node) {
            narf_drivers_video::trace::say_of(&device, named, line);
        }
    }
}

/// Who tells the log of what is not about a packet.
struct LogHost;

impl narf_drivers_video::uvc::Host for LogHost {
    fn now(&self) -> u64 {
        narf_time::monotonic_ns()
    }

    fn frame_number(&self) -> Option<u16> {
        None
    }

    fn traces(&self, flag: narf_drivers_video::trace::Flag) -> bool {
        narf_drivers_video::trace::is_on(flag)
    }

    fn say(&self, _named: bool, line: core::fmt::Arguments<'_>) {
        narf_drivers_video::trace::say(line);
    }
}

/// Hands the frames of one pump to the readers of its node, as soon as each is
/// there: the header that comes after it belongs to the next.
struct Delivery {
    idx: usize,
    generation: u64,
    video_node: usize,
    /// The pump has to end, with this.
    over: Option<Result<(), UvcError>>,
}

impl Delivery {
    /// The stream has come to what `decoder` has counted, unless it has ended meanwhile.
    fn count(&self, decoder: &Decoder) {
        let goes_on = {
            let devices = UVC_DEVICES.lock();
            let device = devices.get(self.idx).filter(|device| !device.detached);
            device.is_some_and(|device| {
                device.stream_generation == self.generation && !device.capture_stop_requested
            })
        };
        if goes_on {
            narf_drivers_video::stream_stats::count(self.video_node, decoder.totals());
        }
    }

    /// The transfer that completed `frame` may have straddled STREAMOFF (or a
    /// whole stream toggle): it is dropped then rather than delivered into the
    /// successor stream's reset queues.
    fn frame(&mut self, frame: &Frame) {
        if self.over.is_some() {
            return;
        }
        if take_pump_exit_request(self.idx, self.generation) {
            self.over = Some(Ok(()));
            return;
        }
        match narf_drivers_video::devfs_bridge::get_device(self.video_node) {
            Some(device) => {
                let mut device = device.lock();
                device.deliver(&frame.data, frame.sequence, frame.timestamp, frame.damaged);
            }
            None => self.over = Some(Err(UvcError::CaptureFailed)),
        }
    }
}

/// What `uvc_alloc_urb_buffers` has the log say without memory for packets of `len` bytes.
fn no_buffers(len: usize) {
    narf_drivers_video::uvc_dbg!(
        Video,
        "Failed to allocate URB buffers ({len} bytes per packet)"
    );
}

/// The same once there are `count` buffers for transfers of `len` bytes.
fn has_buffers(count: usize, endpoint: &UvcStreamingEndpoint, len: usize) {
    let packet = match endpoint.transport {
        UvcStreamingTransport::Isochronous => len,
        UvcStreamingTransport::Bulk => usize::from(endpoint.max_packet_size),
    };
    let packet = packet.max(1);
    narf_drivers_video::uvc_dbg!(
        Video,
        "Allocated {count} URB buffers of {}x{packet} bytes each",
        len.div_ceil(packet)
    );
}

/// What the log is told of a packet that the controller lost (`uvc_video_decode_isoc`).
fn tell_lost(host: &impl narf_drivers_video::uvc::Host, error: crate::xhci::XhciError) {
    if host.traces(narf_drivers_video::trace::Flag::Frame) {
        let status = -transfer_errno(error);
        host.say(false, format_args!("USB isochronous frame lost ({status})"));
    }
}

/// A buffer for a transfer of `len` bytes, which may be a lot.
fn receive_buffer(len: usize) -> Result<Vec<u8>, UvcError> {
    let mut buffer = Vec::new();
    if buffer.try_reserve_exact(len).is_err() {
        no_buffers(len);
        return Err(UvcError::NoMemory);
    }
    buffer.resize(len, 0);
    Ok(buffer)
}

/// Let some service intervals pass while every packet is lost.
async fn rest_after_errors() {
    narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
}

/// Transport-generic core of the capture pump, running under the
/// stream `generation` it was spawned for.
///
/// #808 seam: the receive call site in this loop — one transfer outstanding
/// at a time, dispatching on the active endpoint's transport
/// (`isoch_in` for isochronous streams, `bulk_in` for bulk
/// streams). Isochronous streams whose transport advertises
/// `isoch_pipeline_depth() > 1` leave this loop for the pipelined
/// receive ([`pump_video_frames_pipelined`], which adopts the
/// video crate's depth-4 `IsocScheduler`); bulk streams and
/// depth-1 transports stay on the single-shot receive below.
/// Negotiation, activation, the stop protocol, and frame delivery
/// are unchanged by the split; nothing here bakes in a single-shot
/// assumption beyond that one call.
///
/// Lifecycle: the loop exits cleanly with `Ok(())` when
/// [`take_pump_exit_request`] fires — checked at every loop top, and
/// again after a frame completes, before it is delivered. The second
/// check is load-bearing: the pump parks inside the receive call with no
/// timeout, so STREAMOFF (and a whole STREAMOFF → STREAMON toggle)
/// can run while a transfer is in flight; a frame that completes from
/// such a transfer belongs to a stream whose buffers were already
/// reset, and delivering it would plant a stale frame in the fresh
/// stream's queue.
pub async fn pump_video_frames_with<T: UvcTransport>(
    idx: usize,
    transport: &T,
    generation: u64,
) -> Result<(), UvcError> {
    let (slot_id, endpoint, video_node, config, controller, hub_port) = {
        let devices = UVC_DEVICES.lock();
        let device = devices
            .get(idx)
            .filter(|device| !device.detached)
            .ok_or(UvcError::NotVideo)?;
        (
            device.slot_id,
            device.active_stream.ok_or(UvcError::NoStreamingEndpoint)?,
            device.video_node,
            // What the frames of the negotiated stream look like. Without a
            // negotiation on record they have no size, and end by FID and EOF.
            device.decoder_config(),
            device.controller,
            device.hub_port,
        )
    };
    let config = match narf_drivers_video::devfs_bridge::get_device(video_node) {
        Some(device) => config.within(device.lock().longest_buffer()),
        None => return Err(UvcError::CaptureFailed),
    };
    let packet_size = match endpoint.transport {
        // A payload, which is all that a service interval carries.
        UvcStreamingTransport::Isochronous => usize::try_from(endpoint.max_payload_size)
            .unwrap_or(crate::xhci::burst::MAX_INTERVAL)
            .clamp(1, crate::xhci::burst::MAX_INTERVAL),
        UvcStreamingTransport::Bulk => {
            let packet = u32::from(endpoint.max_packet_size);
            bulk_transfer_len(config.max_payload, packet, MAX_TRANSFER)
        }
    };
    // #808: isochronous streams run pipelined when the transport can
    // serve concurrent transfers; bulk streams and depth-1 transports
    // stay on the single-shot loop below.
    if endpoint.transport == UvcStreamingTransport::Isochronous
        && transport.isoch_pipeline_depth() > 1
    {
        return pump_video_frames_pipelined(
            idx,
            transport,
            generation,
            slot_id,
            endpoint,
            video_node,
            config,
            controller,
            hub_port,
            packet_size,
        )
        .await;
    }
    let mut packet = receive_buffer(packet_size)?;
    has_buffers(1, &endpoint, packet_size);
    let mut decoder = Decoder::new(config);
    let host = PumpHost {
        transport,
        video_node,
    };
    let mut delivery = Delivery {
        idx,
        generation,
        video_node,
        over: None,
    };
    let mut consecutive_errors = 0u8;

    loop {
        if take_pump_exit_request(idx, generation) {
            return Ok(());
        }
        // Bulk transfers carry the same UVC payload header framing
        // as isochronous packets, so both feed the same decoder
        // below; only the receive call differs.
        let transfer = match endpoint.transport {
            UvcStreamingTransport::Isochronous => {
                transport.isoch_in(slot_id, endpoint.dci, &mut packet).await
            }
            UvcStreamingTransport::Bulk => {
                transport.bulk_in(slot_id, endpoint.dci, &mut packet).await
            }
        };
        match transfer {
            Ok(received) if received != 0 => {
                consecutive_errors = 0;
                // Hub idle-suspend accounting (#807): every completed
                // transfer resets the port's idle timer, so a
                // streaming camera never idles into a port suspend.
                // No-op for root-port cameras (`hub_port` is `None`)
                // and when the hub is gone.
                if let Some((hub_slot, port)) = hub_port {
                    crate::attach::mark_port_activity(controller, hub_slot, port);
                }
                let data = packet.get(..received).unwrap_or(&packet);
                let mut done = |frame: Frame| delivery.frame(&frame);
                match endpoint.transport {
                    UvcStreamingTransport::Isochronous => {
                        decoder.packet(data, &host, &mut done);
                    }
                    UvcStreamingTransport::Bulk => {
                        decoder.transfer(data, packet_size, &host, &mut done);
                    }
                }
                delivery.count(&decoder);
                if let Some(result) = delivery.over {
                    return result;
                }
            }
            // Nothing to send, or the end of a payload that filled the
            // transfers before.
            Ok(_) => {
                if endpoint.transport == UvcStreamingTransport::Bulk {
                    let mut done = |frame: Frame| delivery.frame(&frame);
                    decoder.transfer(&[], packet_size, &host, &mut done);
                    if let Some(result) = delivery.over {
                        return result;
                    }
                }
                narf_scheduler::yield_now().await;
            }
            Err(error) => {
                if endpoint.transport == UvcStreamingTransport::Isochronous {
                    tell_lost(&host, error);
                }
                decoder.lost();
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors < MAX_ERRORS {
                    narf_scheduler::yield_now().await;
                } else if endpoint.transport == UvcStreamingTransport::Bulk {
                    return Err(UvcError::CaptureFailed);
                } else {
                    rest_after_errors().await;
                }
            }
        }
    }
}

/// Pipelined isochronous receive for the capture pump (#808).
///
/// The single-shot loop awaits one `isoch_in` at a time, so a slow
/// service interval stalls the whole stream. This loop keeps up to
/// `IsocScheduler::depth` transfers in flight against a transport
/// that advertises `isoch_pipeline_depth() > 1`, polling them
/// round-robin with a no-op waker (the btrfs `noop_waker` idiom:
/// the futures here are IRQ/self-waking, and the loop re-polls
/// after every `yield_now`, so no wake is ever lost) and feeding
/// completed packets to the decoder strictly in submission
/// order. Only the ring head is ever consumed, so a late packet
/// can never overtake an earlier one and frames complete in order.
///
/// Polling starts at the head each round, so the head slot always
/// gets first claim on the next completion — the modelled
/// transport serves concurrent calls from one FIFO queue, and
/// head-first polling is what makes its completions land in ring
/// order the way a controller's Transfer Events do. A non-head
/// completion is buffered until its turn, never fed early.
///
/// The scheduler is the depth counter: a slot launches only while
/// `should_submit()`, each launch calls `on_submit()`, each
/// completion calls `on_complete()`. Depth is capped at
/// `ISOC_DEPTH` (4, the video crate's scheduler depth) and at the
/// transport's advertised depth. Each slot owns its packet buffer
/// (`Vec` moved into the owned-buffer receive and returned with
/// the result), so no slot ever aliases another's buffer.
///
/// Lifecycle mirrors the single-shot loop: exit is checked after
/// each poll round — after a transfer completes, before its packet
/// is fed, and when no transfer completed, before yielding — so a
/// stale pump consumes its in-flight completion (never leaving it
/// queued for the successor stream) and still exits promptly with
/// no traffic. A lost packet damages its frame and never ends the
/// stream (`uvc_video_decode_isoc`).
#[allow(clippy::too_many_arguments)] // pump context: identity + negotiated config + hub accounting.
async fn pump_video_frames_pipelined<T: UvcTransport>(
    idx: usize,
    transport: &T,
    generation: u64,
    slot_id: u8,
    endpoint: UvcStreamingEndpoint,
    video_node: usize,
    config: DecoderConfig,
    controller: u8,
    hub_port: Option<(u8, u8)>,
    packet_size: usize,
) -> Result<(), UvcError> {
    use core::task::{Context, Poll};
    use narf_drivers_video::uvc::{IsocScheduler, ISOC_DEPTH};

    let depth = transport.isoch_pipeline_depth().clamp(1, ISOC_DEPTH);
    let mut scheduler = IsocScheduler::new();
    scheduler.depth = depth;

    // One owned packet buffer per ring slot, handed to the
    // owned-buffer receive on launch and returned with the result.
    let mut bufs: [Option<Vec<u8>>; ISOC_DEPTH] = [None, None, None, None];
    for slot in bufs.iter_mut().take(depth) {
        *slot = Some(receive_buffer(packet_size)?);
    }
    has_buffers(depth, &endpoint, packet_size);
    /// One isochronous completion: the buffer back with its transfer result.
    type IsochResult = (Vec<u8>, Result<usize, crate::xhci::XhciError>);
    type IsochFut<'a> =
        core::pin::Pin<alloc::boxed::Box<dyn Future<Output = IsochResult> + Send + 'a>>;
    let mut in_flight: [Option<IsochFut<'_>>; ISOC_DEPTH] = [None, None, None, None];
    let mut completed: [Option<IsochResult>; ISOC_DEPTH] = [None, None, None, None];
    let mut head = 0usize;
    let mut decoder = Decoder::new(config);
    let host = PumpHost {
        transport,
        video_node,
    };
    let mut delivery = Delivery {
        idx,
        generation,
        video_node,
        over: None,
    };
    let mut consecutive_errors = 0u8;

    loop {
        // Refill: launch into every free slot while the scheduler
        // has room. A free slot always holds its buffer: the buffer
        // returns to the slot with its completed result.
        for (i, slot) in in_flight.iter_mut().enumerate().take(depth) {
            if slot.is_none() && completed[i].is_none() && scheduler.should_submit() {
                if let Some(buf) = bufs[i].take() {
                    *slot = Some(Box::pin(transport.isoch_in_owned(
                        slot_id,
                        endpoint.dci,
                        buf,
                    )));
                    scheduler.on_submit();
                }
            }
        }
        // Poll every in-flight transfer once, head first. The poll
        // context lives only in this block: `core::task::Context`
        // is unconditionally `!Send` on this toolchain (it carries
        // a `LocalWaker` and a `&mut dyn Any` extension), so holding
        // it across the `yield_now().await` below would make the
        // whole pump future `!Send` and unspawnable via
        // `narf_scheduler::spawn`. The waker is a stateless no-op
        // and the loop re-polls after every yield, so rebuilding it
        // each round loses no wake.
        {
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            for k in 0..depth {
                let i = (head + k) % depth;
                if let Some(fut) = in_flight[i].as_mut() {
                    if let Poll::Ready((buf, result)) = fut.as_mut().poll(&mut cx) {
                        completed[i] = Some((buf, result));
                        in_flight[i] = None;
                        scheduler.on_complete();
                    }
                }
            }
        }
        // Consume the ring head — and only the head — so packets
        // feed the decoder in submission order.
        let Some((buf, result)) = completed[head].take() else {
            // No completion yet: the exit check lives here, after
            // the poll, rather than at the loop top. A stale pump
            // must consume its in-flight completions before
            // exiting — the single-shot loop consumes the transfer
            // it was parked in, and exiting here first would leave
            // a completed packet queued for the successor stream
            // (an errored wake packet would poison its first
            // frame). With no completion the check still exits
            // promptly, without waiting for traffic.
            if take_pump_exit_request(idx, generation) {
                return Ok(());
            }
            narf_scheduler::yield_now().await;
            continue;
        };
        // The transfer that completed this packet may have straddled
        // STREAMOFF: re-check before feeding, and drop the packet
        // rather than deliver a stale frame into the successor
        // stream. This check subsumes the single-shot loop's
        // pre-delivery check — delivery follows the feed with no
        // await between, so nothing can interleave a stop there.
        // Consuming the packet before exiting is what keeps it out
        // of the successor stream's queue.
        if take_pump_exit_request(idx, generation) {
            return Ok(());
        }
        match result {
            Ok(received) if received != 0 => {
                consecutive_errors = 0;
                // Hub idle-suspend accounting (#807), as in the
                // single-shot loop: every completed transfer resets
                // the port's idle timer, so a streaming camera never
                // idles into a port suspend.
                if let Some((hub_slot, port)) = hub_port {
                    crate::attach::mark_port_activity(controller, hub_slot, port);
                }
                // Clamp, don't trust: a transport reporting more
                // bytes than its buffer held must not panic the pump.
                let n = received.min(buf.len());
                let mut done = |frame: Frame| delivery.frame(&frame);
                decoder.packet(&buf[..n], &host, &mut done);
                delivery.count(&decoder);
                if let Some(result) = delivery.over {
                    return result;
                }
            }
            Ok(_) => {}
            Err(error) => {
                tell_lost(&host, error);
                decoder.lost();
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors >= MAX_ERRORS {
                    rest_after_errors().await;
                }
            }
        }
        bufs[head] = Some(buf);
        head = (head + 1) % depth;
    }
}

/// A waker that does nothing, for the single in-place polls in
/// [`pump_video_frames_pipelined`] (same idiom as btrfs'
/// `noop_waker`: the polled futures are IRQ/self-waking and the
/// loop re-polls after every `yield_now`, so the wake itself is
/// never load-bearing).
fn noop_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    fn raw() -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn clone(_: *const ()) -> RawWaker {
        raw()
    }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable never dereferences the (null) data pointer.
    unsafe { Waker::from_raw(raw()) }
}

/// Pull one video transfer from the bound UVC device: one iso-IN
/// packet on an isochronous stream, one bulk-IN transfer on a bulk
/// stream. Caller feeds it into a [`Decoder`] to
/// stitch payloads back into whole frames. Returns the byte count.
pub fn capture_one_packet(idx: usize, out: &mut [u8]) -> Result<usize, UvcError> {
    let (slot_id, endpoint) = {
        let g = UVC_DEVICES.lock();
        let dev = g
            .get(idx)
            .filter(|device| !device.detached)
            .ok_or(UvcError::NotVideo)?;
        let endpoint = dev.active_stream.ok_or(UvcError::NoStreamingEndpoint)?;
        (dev.slot_id, endpoint)
    };
    // Sync entry-point on the UVC capture path; bridge to the async
    // receive.
    let c = match controller_of(idx) {
        Some(c) => c,
        None => return Err(UvcError::SetConfigFailed),
    };
    let outcome = narf_scheduler::block_on_any(async {
        match endpoint.transport {
            UvcStreamingTransport::Isochronous => c.isoch_in(slot_id, endpoint.dci, out).await,
            UvcStreamingTransport::Bulk => c.bulk_in(slot_id, endpoint.dci, out).await,
        }
    });
    match outcome {
        Ok(n) => Ok(n),
        Err(_) => Err(UvcError::SetConfigFailed),
    }
}

pub fn attached_uvc_count() -> usize {
    UVC_DEVICES
        .lock()
        .iter()
        .filter(|device| !device.detached)
        .count()
}

#[doc(hidden)]
pub fn __reset_uvc_for_test() {
    UVC_DEVICES.lock().clear();
    // A previous smoke that quiesced for suspend without resuming
    // must not wedge the next smoke's STREAMON.
    UVC_PM_SUSPENDED.store(false, Ordering::SeqCst);
}

/// Retire one controller/slot's cameras and withdraw their video nodes.
/// Registry indices are never compacted or reused: another camera's capture
/// pump or an in-flight control future must keep addressing its own binding.
/// Repeated detach is a no-op, and retired indices reject new operations.
pub fn detach_uvc(controller: u8, slot_id: u8) {
    detach_matching_uvc(|device| device.controller == controller && device.slot_id == slot_id);
}

/// Retire every camera belonging to a recovering controller, but those in the
/// slots `keep`.
pub fn detach_all_uvc(controller: u8, keep: &[u8]) {
    detach_matching_uvc(|device| {
        device.controller == controller && !keep.contains(&device.slot_id)
    });
}

/// Whether a camera is bound to `slot_id`.
pub(crate) fn is_bound(controller: u8, slot_id: u8) -> bool {
    let devices = UVC_DEVICES.lock();
    devices
        .iter()
        .any(|d| !d.detached && (d.controller, d.slot_id) == (controller, slot_id))
}

fn detach_matching_uvc(matches: impl Fn(&UvcDevice) -> bool) {
    let video_nodes: Vec<usize> = {
        let mut devices = UVC_DEVICES.lock();
        let mut nodes = Vec::new();
        for device in devices
            .iter_mut()
            .filter(|device| !device.detached && matches(device))
        {
            device.detached = true;
            device.capture_stop_requested = true;
            device.active_stream = None;
            device.negotiated = None;
            device.last_stream = None;
            device.suspended_stream = None;
            device.formats = Vec::new();
            device.streaming_endpoints = Vec::new();
            nodes.push(device.video_node);
        }
        nodes
    };
    // The video registry lock must never nest inside the UVC registry lock.
    for node in video_nodes {
        let _ = narf_drivers_video::devfs_bridge::unregister_video(node);
    }
}

// ── V4L2 streaming hooks (VIDIOC_STREAMON / STREAMOFF composition) ────
//
// Installed on the bound device's /dev/video<N> node at bind time (see
// `try_bind_video_already_addressed`). The V4L2 layer awaits `start`
// before marking the device streaming, so a negotiation failure fails
// the ioctl instead of silently black-streaming; it awaits `stop`
// before resetting local buffer state on STREAMOFF.

/// Linux errno values (asm-generic) returned through the stream hooks.
const ERRNO_EIO: i64 = 5;
const ERRNO_ENOMEM: i64 = 12;
const ERRNO_EBUSY: i64 = 16;
const ERRNO_ENODEV: i64 = 19;
const ERRNO_EPIPE: i64 = 32;
const ERRNO_ETIMEDOUT: i64 = 110;

fn uvc_errno(error: UvcError) -> i64 {
    match error {
        UvcError::NotVideo => ERRNO_ENODEV,
        UvcError::AlreadyStreaming => ERRNO_EBUSY,
        UvcError::NoMemory => ERRNO_ENOMEM,
        _ => ERRNO_EIO,
    }
}

/// A camera of the built-in driver, for those who listen to it: its registry
/// indices, one for each node.
struct ListenedCamera(Vec<usize>);

impl ListenedCamera {
    /// Its live controller, and its slot there.
    fn place(&self) -> Option<(alloc::sync::Arc<crate::xhci::Xhci>, u8)> {
        let idx = *self.0.first()?;
        let slot = {
            let devices = UVC_DEVICES.lock();
            let device = devices.get(idx).filter(|device| !device.detached)?;
            device.slot_id
        };
        Some((controller_of(idx)?, slot))
    }
}

impl crate::uvc_status::Camera for ListenedCamera {
    type Transfer = crate::xhci::BulkToken;

    fn nodes(&self) -> Option<Vec<usize>> {
        self.place()?;
        let devices = UVC_DEVICES.lock();
        let nodes = self.0.iter().filter_map(|idx| devices.get(*idx));
        Some(nodes.map(|device| device.video_node).collect())
    }

    fn resets(&self) -> u32 {
        let devices = UVC_DEVICES.lock();
        let first = self.0.first().and_then(|idx| devices.get(*idx));
        first.map_or(0, |device| device.resets)
    }

    async fn begin(
        &self,
        endpoint: crate::xhci::EndpointConfig,
        len: usize,
    ) -> Option<Self::Transfer> {
        let (controller, slot) = self.place()?;
        let generation = controller.device_generation(slot)?;
        let dci = endpoint.dci();
        // As a rule it is there since the camera was bound.
        if controller.endpoint_kind(slot, generation, dci).is_none() {
            let endpoints = [endpoint];
            let there = UvcTransport::configure_endpoints(&*controller, slot, &endpoints);
            let _ = there.await;
        }
        for _ in 0..crate::uvc_status::OPEN_TRIES {
            if let Ok(transfer) = controller.begin_interrupt_in(slot, dci, generation, len) {
                return Some(transfer);
            }
            narf_time::sleep_ms(1).await;
        }
        None
    }

    fn hear(&self, transfer: &Self::Transfer, status: &mut [u8]) -> Result<Option<usize>, ()> {
        let (controller, _) = self.place().ok_or(())?;
        controller.poll_bulk_in(transfer, status).map_err(|_| ())
    }

    async fn stop(&self, transfer: Self::Transfer) {
        if let Some((controller, _)) = self.place() {
            let _ = controller.retire_bulk(&transfer).await;
        }
    }

    async fn close(&self, _dci: u8) {
        // It goes with the slot.
    }
}

/// The live controller of the UVC device at registry index `idx`.
fn controller_of(idx: usize) -> Option<alloc::sync::Arc<crate::xhci::Xhci>> {
    let controller = UVC_DEVICES
        .lock()
        .get(idx)
        .filter(|device| !device.detached)?
        .controller;
    crate::xhci::controller_by_id(controller)
}

/// Registry index of the bound device owning `/dev/video<node>`.
pub fn uvc_index_for_video_node(node: usize) -> Option<usize> {
    UVC_DEVICES
        .lock()
        .iter()
        .position(|device| !device.detached && device.video_node == node)
}

/// PROBE half of the format ioctls over an arbitrary transport: what the
/// camera would stream when it is asked for `wish`. `EIO` for a format that no
/// V4L2 name stands for, or that the camera does not have.
pub async fn stream_probe_with<T: UvcTransport>(
    transport: &T,
    node: usize,
    wish: VsProbeCommit,
) -> Result<VsProbeCommit, i64> {
    // As in `stream_start_with`.
    if pm_quiesced() {
        return Err(ERRNO_EBUSY);
    }
    let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
    let (slot_id, interface, vs) = streaming_interface(idx).map_err(uvc_errno)?;
    let mut formats = vs.formats.iter();
    let format = formats.find(|f| f.format_index == wish.format_index);
    let fourcc = format.and_then(|f| f.pixel_fmt.v4l2_fourcc());
    if fourcc.is_none() {
        return Err(ERRNO_EIO);
    }
    let pipe = UvcPipe {
        transport,
        slot_id,
        interface,
    };
    vs.probe(&pipe, wish).await
}

/// Start half of the STREAMON composition over an arbitrary transport: COMMIT
/// of `control` + activation. The production hook additionally spawns the
/// capture pump on success; fixtures drive [`pump_video_frames_with`]
/// themselves instead.
pub async fn stream_start_with<T: UvcTransport>(
    transport: &T,
    node: usize,
    control: VsProbeCommit,
) -> Result<(), i64> {
    // Quiesced for system suspend (#807): the PM prepare hook latched
    // this before the controller fan-out, and the resume replay clears
    // it when the camera is streaming again. A STREAMON racing the
    // transition fails busy instead of negotiating against a device
    // whose power is about to be cut; the caller retries after resume.
    if pm_quiesced() {
        return Err(ERRNO_EBUSY);
    }
    let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
    commit_and_activate_video_stream_with(transport, idx, control)
        .await
        .map_err(uvc_errno)?;
    Ok(())
}

/// Teardown half of the STREAMON composition over an arbitrary
/// transport (STREAMOFF): stop the pump + release the alternate
/// setting via [`deactivate_video_stream_with`].
pub async fn stream_stop_with<T: UvcTransport>(transport: &T, node: usize) -> Result<(), i64> {
    let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
    deactivate_video_stream_with(transport, idx)
        .await
        .map_err(uvc_errno)
}

fn video_stream_probe(
    node: usize,
    wish: VsProbeCommit,
) -> narf_drivers_video::v4l2_ioctl::ProbeHookFuture {
    Box::pin(async move {
        let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
        let controller = controller_of(idx).ok_or(ERRNO_ENODEV)?;
        ensure_uvc_port_awake(&controller, idx).await;
        stream_probe_with(&*controller, node, wish).await
    })
}

fn video_stream_start(
    node: usize,
    control: VsProbeCommit,
) -> narf_drivers_video::v4l2_ioctl::StreamHookFuture {
    Box::pin(async move {
        let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
        let controller = controller_of(idx).ok_or(ERRNO_ENODEV)?;
        // A port the hub idle-suspend pass gated while the camera was
        // idle must come back before the negotiation transfers (#807).
        ensure_uvc_port_awake(&controller, idx).await;
        stream_start_with(&*controller, node, control).await?;
        if let Some(idx) = uvc_index_for_video_node(node) {
            start_video_capture_pump(idx);
        }
        Ok(())
    })
}

fn video_stream_stop(node: usize) -> narf_drivers_video::v4l2_ioctl::StreamHookFuture {
    Box::pin(async move {
        match uvc_index_for_video_node(node).and_then(controller_of) {
            Some(controller) => {
                let stopped = stream_stop_with(&*controller, node).await;
                if let Some(idx) = uvc_index_for_video_node(node) {
                    pump_ended(idx).await;
                }
                stopped
            }
            None => {
                // Controller is gone, so the device is too: only the
                // software teardown remains.
                if let Some(idx) = uvc_index_for_video_node(node) {
                    let mut devices = UVC_DEVICES.lock();
                    if let Some(device) = devices.get_mut(idx).filter(|device| !device.detached) {
                        device.capture_stop_requested = true;
                        device.active_stream = None;
                        device.negotiated = None;
                    }
                }
                Ok(())
            }
        }
    })
}

/// The [`narf_drivers_video::v4l2_ioctl::StreamOps`] installed on every
/// UVC-bound `/dev/video<N>` node.
pub fn video_stream_ops() -> narf_drivers_video::v4l2_ioctl::StreamOps {
    narf_drivers_video::v4l2_ioctl::StreamOps {
        probe: video_stream_probe,
        start: video_stream_start,
        stop: video_stream_stop,
    }
}

// ── Requests to the units of a camera (VIDIOC_G/S_CTRL, #809) ─────────
//
// The V4L2 layer waits for the camera before it reports a value, so a failed
// transfer fails the ioctl instead of echoing a value the hardware never took.

/// Transport-generic request to a unit of the camera of
/// `/dev/video<node>` ([`crate::uvc_xu::query`]).
pub async fn unit_query_with<T: UvcTransport>(
    transport: &T,
    node: usize,
    request: u8,
    unit: u8,
    selector: u8,
    data: Vec<u8>,
) -> Result<Vec<u8>, i64> {
    let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
    let (slot_id, interface) = {
        let devices = UVC_DEVICES.lock();
        let device = devices.get(idx).filter(|device| !device.detached);
        let device = device.ok_or(ERRNO_ENODEV)?;
        (device.slot_id, device.vc_iface)
    };
    let pipe = UvcPipe {
        transport,
        slot_id,
        interface,
    };
    crate::uvc_xu::query(&pipe, request, unit, selector, data).await
}

/// The units of the camera of `/dev/video<video_node>`.
#[derive(Debug)]
struct CameraUnits {
    video_node: usize,
    units: Vec<ExtensionUnit>,
}

impl ExtensionUnits for CameraUnits {
    fn units(&self) -> Vec<ExtensionUnit> {
        self.units.clone()
    }

    fn query(&self, request: u8, unit: u8, selector: u8, data: Vec<u8>) -> UnitHookFuture {
        let node = self.video_node;
        Box::pin(async move {
            let idx = uvc_index_for_video_node(node).ok_or(ERRNO_ENODEV)?;
            let controller = controller_of(idx).ok_or(ERRNO_ENODEV)?;
            unit_query_with(&*controller, node, request, unit, selector, data).await
        })
    }
}

// ── Suspend / resume (#807) ──────────────────────────────────────────
//
// Two registrations, mirroring the USB classes that already suspend:
//
// - The async system-PM hook (`narf_power::system_pm`, #763 pattern):
//   prepare runs while the scheduler and device interrupts still
//   service futures, so it can do the real quiesce — stop the pump +
//   select alternate setting 0, the STREAMOFF teardown — and record
//   the stream for the resume replay. Resume runs only after the
//   synchronous device fan-out restored xHCI, and re-negotiates +
//   re-activates each quiesced camera from its recorded parameters.
// - The synchronous device-PM hook (`narf_power::device_pm`, #820
//   pattern): a flag-only backstop for the interrupt-gated fan-out.
//   It latches the quiesce flag and stop-requests every streaming
//   pump — it can do no I/O, so alternate-setting selection stays
//   the async prepare's job.
//
// Hub idle-suspend participation rides on the same hub context:
// the pump feeds [`crate::attach::mark_port_activity`] on every
// completed transfer (a streaming camera never idles), the class
// suspend hook vetoes gating a live stream, and STREAMON resumes a
// gated port before negotiating.

/// Pump quiesce latch: set by the PM prepare hook (and by the
/// synchronous device-PM backstop), cleared when the resume replay
/// settles. While set, STREAMON refuses busy and no pump delivers.
static UVC_PM_SUSPENDED: AtomicBool = AtomicBool::new(false);

/// True while the class is quiesced for system suspend.
pub fn pm_quiesced() -> bool {
    UVC_PM_SUSPENDED.load(Ordering::SeqCst)
}

fn pm_prepare() {
    UVC_PM_SUSPENDED.store(true, Ordering::SeqCst);
}

fn pm_finish_resume() {
    UVC_PM_SUSPENDED.store(false, Ordering::SeqCst);
}

/// TX-demand resume for UVC (#807): if the camera's hub port is
/// gated, resume it before the transfer that would otherwise NAK on
/// it (Linux `usb_autopm_get_interface` shape; the btusb
/// `ensure_port_awake` precedent). No-op for root-port cameras
/// (`hub_port` is `None`) and when the port is already awake.
async fn ensure_uvc_port_awake(xhci_dev: &crate::xhci::Xhci, idx: usize) {
    let Some((hub_slot, port)) = UVC_DEVICES
        .lock()
        .get(idx)
        .filter(|device| !device.detached)
        .and_then(|d| d.hub_port)
    else {
        return;
    };
    if !crate::attach::hub_port_is_suspended(xhci_dev.id(), hub_slot, port) {
        return;
    }
    crate::attach::resume_port(xhci_dev, hub_slot, port).await;
    if !crate::attach::hub_port_is_suspended(xhci_dev.id(), hub_slot, port) {
        crate::attach::mark_port_activity(xhci_dev.id(), hub_slot, port);
    }
}

/// Register the UVC class suspend hook (#807). Called from the USB
/// crate's Stage::Subsys initcalls; registration tolerates
/// duplicates (see [`crate::class_registry::register_suspend_hook`]).
pub fn register() {
    let _ = crate::class_registry::register_suspend_hook("uvcvideo", |controller, slot, port| {
        alloc::boxed::Box::pin(suspend_uvc_port(controller, slot, port))
    });
}

/// Class suspend hook for one hub port (see
/// [`crate::class_registry::dispatch_suspend`]). Runs inside the
/// supervisor's idle-suspend pass, before the pass gates the port.
///
/// A streaming camera vetoes gating (`ParkFailed`): the pump's
/// activity marks keep a streaming camera from ever going
/// idle-expired, so a veto only fires for a stalled stream — and
/// gating mid-stream would break the pump's in-flight transfer with
/// no resume path (it exits after 8 consecutive errors, leaving the
/// V4L2 node streaming into a dead pump). An idle bound camera parks
/// (`Parked`: nothing to do; the next STREAMON resumes the port
/// first). Idempotent and panic-free.
pub(crate) async fn suspend_uvc_port(
    controller: u8,
    hub_slot: u8,
    port: u8,
) -> crate::class_registry::SuspendOutcome {
    use crate::class_registry::SuspendOutcome;
    let devices = UVC_DEVICES.lock();
    let own = devices.iter().filter(|d| {
        !d.detached && d.controller == controller && d.hub_port == Some((hub_slot, port))
    });
    let streams: Vec<bool> = own.map(|d| d.active_stream.is_some()).collect();
    match streams[..] {
        [] => SuspendOutcome::NotMine,
        // One of the camera's nodes is enough.
        _ if streams.contains(&true) => SuspendOutcome::ParkFailed,
        _ => SuspendOutcome::Parked,
    }
}

/// Quiesce every streaming UVC camera on `controller` for system
/// suspend (#807): latch the class quiesce flag, then for each live
/// stream record the device-accepted parameters for the resume
/// replay and run the STREAMOFF teardown (stop pump + select
/// alternate setting 0) over `transport`.
///
/// Best-effort per device: a failed alt-0 selection still leaves the
/// software state quiesced (pump stopping, `active_stream` cleared),
/// and STREAMON can restart the camera afterwards — so a single sick
/// camera never aborts the whole system suspend (a failing prepare
/// makes the coordinator unwind every earlier hook). A streaming
/// device whose negotiation record is missing (`last_stream` is
/// `None` — activated without negotiation) is still quiesced, but
/// has nothing for resume to replay.
pub async fn prepare_suspend_with<T: UvcTransport>(transport: &T, controller: u8) {
    pm_prepare();
    let streaming: Vec<(usize, Option<VsProbeCommit>)> = {
        let devices = UVC_DEVICES.lock();
        devices
            .iter()
            .enumerate()
            .filter(|(_, d)| !d.detached && d.controller == controller && d.active_stream.is_some())
            .map(|(idx, d)| (idx, d.last_stream))
            .collect()
    };
    for (idx, last) in streaming {
        {
            let mut devices = UVC_DEVICES.lock();
            if let Some(device) = devices.get_mut(idx).filter(|device| !device.detached) {
                device.suspended_stream = last;
            }
        }
        let _ = deactivate_video_stream_with(transport, idx).await;
    }
}

/// Re-negotiate + re-activate every camera
/// [`prepare_suspend_with`] quiesced on `controller` (#807):
/// PROBE/COMMIT with the device-accepted parameters the prepare
/// recorded, then activation (alternate setting + endpoint
/// configuration). Returns the registry indices re-activated — the
/// caller spawns each one's capture pump — and `DriverError` when
/// any replay failed (best-effort: one sick camera never blocks the
/// rest). A device whose stream restarted already (a STREAMON raced
/// the resume through the window between the synchronous resume
/// clearing the latch and this replay reaching the device) is
/// skipped, not re-negotiated. Clears the class quiesce latch when
/// the replay settles, even on failure, so STREAMON is usable again.
pub async fn resume_replay_with<T: UvcTransport>(
    transport: &T,
    controller: u8,
) -> (
    Vec<usize>,
    Result<(), narf_power::device_pm::DeviceSuspendError>,
) {
    let pending: Vec<(usize, VsProbeCommit)> = {
        let mut devices = UVC_DEVICES.lock();
        let mut out = Vec::new();
        for (idx, device) in devices.iter_mut().enumerate() {
            if device.detached || device.controller != controller {
                continue;
            }
            if let Some(desired) = device.suspended_stream.take() {
                out.push((idx, desired));
            }
        }
        out
    };
    let mut reactivated = Vec::new();
    let mut failed = false;
    for (idx, desired) in pending {
        if UVC_DEVICES
            .lock()
            .get(idx)
            .filter(|device| !device.detached)
            .is_some_and(|d| d.active_stream.is_some())
        {
            continue;
        }
        match negotiate_and_activate_video_stream_with(transport, idx, desired).await {
            Ok(_) => reactivated.push(idx),
            Err(_) => failed = true,
        }
    }
    pm_finish_resume();
    let result = if failed {
        Err(narf_power::device_pm::DeviceSuspendError::DriverError)
    } else {
        Ok(())
    };
    (reactivated, result)
}

/// Flag-only system-suspend backstop for UVC (#807).
///
/// Runs on the boot CPU with interrupts gated (the synchronous
/// device-PM fan-out), so it must not schedule, sleep, or do I/O:
/// it latches the quiesce flag and stop-requests every streaming
/// pump so no frame is delivered across suspend. Alternate-setting-0
/// selection stays the async prepare hook's job — this hook never
/// selects alt 0, because it cannot issue a control transfer.
///
/// A suspend that bypassed the async prepare (no caller in-tree
/// does; the coordinator always prepares first) leaves the stream
/// record standing with a dead pump: STREAMON then fails busy until
/// STREAMOFF tears the record down. That degraded path is accepted
/// rather than wedging the machine: the backstop's job is only to
/// stop delivery, never to own the hardware state.
pub(crate) struct UvcPm;

impl narf_power::device_pm::DevicePmOps for UvcPm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        pm_prepare();
        let mut devices = UVC_DEVICES.lock();
        for device in devices.iter_mut() {
            if device.active_stream.is_some() {
                device.capture_stop_requested = true;
            }
        }
        Ok(())
    }

    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        pm_finish_resume();
        Ok(())
    }
}

struct UvcSystemPm;

impl narf_power::system_pm::AsyncSystemPm for UvcSystemPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            for xhci in crate::xhci::controllers() {
                prepare_suspend_with(xhci.as_ref(), xhci.id()).await;
            }
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            // Every controller replays its own bindings; a binding whose
            // controller is gone cannot be replayed.
            let mut result = Ok(());
            let controllers = crate::xhci::controllers();
            for xhci in &controllers {
                // The port may have idled into a gate while the machine
                // slept; wake each pending camera's port before its
                // replay transfers.
                let pending: Vec<usize> = {
                    let devices = UVC_DEVICES.lock();
                    devices
                        .iter()
                        .enumerate()
                        .filter(|(_, d)| {
                            !d.detached && d.controller == xhci.id() && d.suspended_stream.is_some()
                        })
                        .map(|(idx, _)| idx)
                        .collect()
                };
                for idx in pending {
                    ensure_uvc_port_awake(xhci.as_ref(), idx).await;
                }
                let (reactivated, replay) = resume_replay_with(xhci.as_ref(), xhci.id()).await;
                if replay.is_err() {
                    result = Err(narf_power::device_pm::DeviceSuspendError::DriverError);
                }
                for idx in reactivated {
                    start_video_capture_pump(idx);
                }
            }
            let orphaned = UVC_DEVICES.lock().iter().any(|d| {
                d.suspended_stream.is_some() && !controllers.iter().any(|c| c.id() == d.controller)
            });
            if orphaned {
                result = Err(narf_power::device_pm::DeviceSuspendError::DriverError);
            }
            pm_finish_resume();
            result
        })
    }
}

/// Register the UVC power-management hooks (#807): the async
/// system-PM hook (prepare quiesces, resume re-negotiates) and the
/// synchronous device-PM backstop. Called once from the USB crate's
/// Stage::Subsys initcalls; both registrations are idempotent on
/// the hook name.
pub fn register_pm() {
    narf_power::system_pm::register_async_system_pm(
        "uvcvideo",
        narf_lib::tcb_arena::TcbArc::new(UvcSystemPm),
    );
    narf_power::device_pm::register_device_pm_ops(
        "uvcvideo",
        narf_lib::tcb_arena::TcbArc::new(UvcPm),
    );
}

// ── UVC payload header (§2.4.3.3) ──────────────────────────────────
//
// Every iso packet (and every bulk transfer in bulk-streaming mode)
// starts with a UVC payload header. The first byte is the header
// length; the second is a bit-field of frame flags. Then optionally
// 4 bytes of Presentation Time Stamp (PTS) and 6 bytes of Source
// Clock Reference (SCR) if their flag bits are set.

/// BFH (Bit Field Header) flag bits at offset 1.
pub mod bfh {
    /// `FID` — Frame ID. Toggles between adjacent frames so the host
    /// detects frame boundaries even when EOF/SOF events are missed.
    pub const FID: u8 = 1 << 0;
    /// `EOF` — End Of Frame on this payload.
    pub const EOF: u8 = 1 << 1;
    /// `PTS` — bytes 2..6 carry a 32-bit Presentation Time Stamp.
    pub const PTS: u8 = 1 << 2;
    /// `SCR` — 6-byte Source Clock Reference present.
    pub const SCR: u8 = 1 << 3;
    /// `PAYLOAD_SPECIFIC` — payload-specific bit (UVC 1.5 §2.4.3.3
    /// Table 2-5, D4). Its meaning is assigned by the individual
    /// payload specification, not by the core spec; for
    /// temporally-encoded (frame-based) formats the header carries
    /// the EOS slice marker here. It is NOT reserved: a device may
    /// legitimately set it, and the reassembler must not treat it
    /// as an error or a framing signal.
    pub const PAYLOAD_SPECIFIC: u8 = 1 << 4;
    /// `STI` — Still Image marker.
    pub const STI: u8 = 1 << 5;
    /// `ERR` — payload contains an error (driver should drop the
    /// current frame).
    pub const ERR: u8 = 1 << 6;
    /// `EOH` — End Of Header (must be set on every payload).
    pub const EOH: u8 = 1 << 7;
}

/// Decoded UVC payload header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UvcPayloadHeader {
    /// Total header length in bytes (typically 2 or 12).
    pub length: u8,
    /// Raw BFH byte — caller masks against [`bfh`] constants.
    pub bfh: u8,
    /// Presentation Time Stamp if BFH.PTS set; None otherwise.
    pub pts: Option<u32>,
    /// Source Clock Reference if BFH.SCR set. Two values: bus-clock
    /// at sampling (32 bits) + SOF token at sampling (16 bits).
    pub scr: Option<(u32, u16)>,
}

impl UvcPayloadHeader {
    /// Decode the header from a payload's prefix. Returns Err if
    /// the buffer is too short or the header length is invalid.
    pub fn parse(buf: &[u8]) -> Result<Self, UvcError> {
        if buf.len() < 2 {
            return Err(UvcError::Short);
        }
        let length = buf[0];
        if length < 2 || length as usize > buf.len() {
            return Err(UvcError::Truncated);
        }
        let bfh = buf[1];
        let mut off = 2usize;
        let pts = if bfh & bfh::PTS != 0 {
            if length as usize - off < 4 {
                return Err(UvcError::Truncated);
            }
            let v = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            off += 4;
            Some(v)
        } else {
            None
        };
        let scr = if bfh & bfh::SCR != 0 {
            if length as usize - off < 6 {
                return Err(UvcError::Truncated);
            }
            let bus = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            let sof = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
            Some((bus, sof))
        } else {
            None
        };
        Ok(Self {
            length,
            bfh,
            pts,
            scr,
        })
    }
    /// True iff the End-Of-Frame marker is set.
    pub fn is_eof(&self) -> bool {
        self.bfh & bfh::EOF != 0
    }
    /// True iff the payload reports an error and the driver should
    /// drop the in-flight frame.
    pub fn is_error(&self) -> bool {
        self.bfh & bfh::ERR != 0
    }
    /// D4 payload-specific bit (UVC 1.5 §2.4.3.3 Table 2-5).
    /// Surfaced, not acted on: frame completion is driven by
    /// FID/EOF, and the bit's meaning belongs to the payload spec.
    pub fn is_payload_specific(&self) -> bool {
        self.bfh & bfh::PAYLOAD_SPECIFIC != 0
    }
    /// STI bit read as the temporally-encoded meaning: for
    /// frame-based (H.264/VP8) streams D5 marks an intra-coded frame
    /// (UVC 1.5 §2.4.3.3 Table 2-5, D5).
    pub fn is_intra_coded(&self) -> bool {
        self.bfh & bfh::STI != 0
    }
    /// FID bit — toggles between frames.
    pub fn fid(&self) -> bool {
        self.bfh & bfh::FID != 0
    }
}

// ── VS Probe/Commit Control (§4.3.1.1) ─────────────────────────────
//
// Before opening the iso stream, the host issues SET_CUR(PROBE)
// with its desired (FormatIndex, FrameIndex, FrameInterval), reads
// back GET_CUR(PROBE) to learn what the device accepted, then
// SET_CUR(COMMIT) to lock in. UVC 1.0/1.1 use a 26-byte payload;
// UVC 1.5 extends to 34 bytes.

/// UVC class-specific request codes (§A.8).
pub const VS_REQ_SET_CUR: u8 = 0x01;
pub const VS_REQ_GET_CUR: u8 = 0x81;
pub const VS_REQ_GET_MIN: u8 = 0x82;
pub const VS_REQ_GET_MAX: u8 = 0x83;
pub const VS_REQ_GET_DEF: u8 = 0x87;

/// wValue for the Probe control. High byte = control selector;
/// low byte = 0.
pub const VS_PROBE_CONTROL: u16 = 0x0100;
pub const VS_COMMIT_CONTROL: u16 = 0x0200;

// The PROBE/COMMIT payload codec lives in the shared UVC codec crate,
// so the loadable uvcvideo.ko negotiates with byte-identical encoding.
pub use narf_drivers_video::uvc::commit::{
    ProbeCommitError, VsProbeCommit, FRAMING_EOF, FRAMING_FID, FRAMING_RESERVED_MASK,
};

use narf_drivers_video::uvc::negotiate::bulk_transfer_len;
pub use narf_drivers_video::uvc::negotiate::negotiated_frame_limit;
pub use narf_drivers_video::uvc::payload::MAX_FRAME_BYTES;

pub use narf_drivers_video::uvc::payload::ReassemblyConfig;

pub static UVC_MATCH: [crate::class_registry::UsbClassMatch; 1] =
    [crate::class_registry::UsbClassMatch::class_only(
        USB_CLASS_VIDEO,
    )];

pub fn probe(
    _device: alloc::sync::Arc<crate::device::USBDevice>,
    _hub_port: Option<(u8, u8)>,
) -> Result<(), crate::class_registry::UsbProbeError> {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "  usb: USB Video Class (UVC) device bound!"
    );
    Ok(())
}

pub fn register_initcalls() {
    // Mirror MSC's hook registration: the probe always declines (UVC
    // binding stays in the attach cascade), and the unbind hook adapts
    // infallible `detach_uvc` to the fallible `UsbUnbindFn` contract
    // with an unconditional `Ok(())` (#893: a hook reports failure
    // with `Err(())`, never by panicking).
    let _ = crate::class_registry::register_class_driver_with_unbind(
        "uvcvideo",
        &UVC_MATCH,
        probe,
        |controller, slot| {
            detach_uvc(controller, slot);
            Ok(())
        },
    );
}
