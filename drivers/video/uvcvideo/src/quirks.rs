// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What is known of single cameras: `uvc_ids` of
//! `drivers/media/usb/uvc/uvc_driver.c` in Linux v7.4, with the values of
//! `UVC_QUIRK_*`.

use crate::streaming::{FrameLen, PixelFmt, RawFormat, StreamFormat};

/// The status endpoint's interval counts frames.
pub const STATUS_INTERVAL: u32 = 0x1;
/// The camera does not answer GET_MIN and GET_MAX of PROBE.
pub const PROBE_MINMAX: u32 = 0x2;
/// `dwMaxPayloadTransferSize` and `dwMaxVideoFrameSize` have to be sent back.
pub const PROBE_EXTRAFIELDS: u32 = 0x4;
/// Packets have headers of Apple's iSight.
pub const BUILTIN_ISIGHT: u32 = 0x8;
/// The FID bit does not toggle.
pub const STREAM_NO_FID: u32 = 0x10;
/// The selector unit is not to be asked for anything.
pub const IGNORE_SELECTOR_UNIT: u32 = 0x20;
/// The bandwidth that the camera asks for is wrong.
pub const FIX_BANDWIDTH: u32 = 0x80;
/// The camera does not answer GET_DEF of PROBE.
pub const PROBE_DEF: u32 = 0x100;
/// Only the default frame interval works.
pub const RESTRICT_FRAME_RATE: u32 = 0x200;
/// The camera forgets its controls when a stream starts.
pub const RESTORE_CTRLS_ON_INIT: u32 = 0x400;
/// What calls itself YUYV is grey, twice as wide.
pub const FORCE_Y8: u32 = 0x800;
/// The bits of a pixel are not those of the format.
pub const FORCE_BPP: u32 = 0x1000;
/// The alternate setting has to be toggled when a stream starts.
pub const WAKE_AUTOSUSPEND: u32 = 0x2000;
/// No reset at resume.
pub const NO_RESET_RESUME: u32 = 0x4000;
/// No suspend while idle.
pub const DISABLE_AUTOSUSPEND: u32 = 0x8000;
/// The camera's count of USB frames is not steady.
pub const INVALID_DEVICE_SOF: u32 = 0x10000;
/// The end of an MJPEG frame may not be marked.
pub const MJPEG_NO_EOF: u32 = 0x20000;
/// The answers to PROBE have `bFormatIndex` one byte too early (the Elgato Cam
/// Link 4K, `uvc_fixup_video_ctrl`). Linux has no bit for that.
pub const SHIFTED_FORMAT: u32 = 1 << 31;

/// What [`crate::decode::Decoder`] looks at.
pub const DECODING: u32 = STREAM_NO_FID | INVALID_DEVICE_SOF | MJPEG_NO_EOF;

/// What is known of a camera (`struct uvc_device_info`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    pub quirks: u32,
    /// `bcdUVC` in place of what the camera says, 0 if that is right.
    pub version: u16,
}

struct Row {
    vendor: u16,
    product: u16,
    /// The last `bcdDevice` that this holds for.
    last: u16,
    known: Known,
}

const fn row(vendor: u16, product: u16, last: u16, quirks: u32, version: u16) -> Row {
    Row {
        vendor,
        product,
        last,
        known: Known { quirks, version },
    }
}

/// What is known of the camera with this device descriptor.
pub fn lookup(vendor: u16, product: u16, revision: u16) -> Known {
    let row = ROWS
        .iter()
        .find(|row| (row.vendor, row.product) == (vendor, product) && revision <= row.last);
    row.map_or(Known::default(), |row| row.known)
}

/// Whether the camera is one of Intel's RealSense D4xx, whose payload headers have
/// more than the standard part (`V4L2_META_FMT_D4XX`).
pub fn has_d4xx_metadata(vendor: u16, product: u16) -> bool {
    const PRODUCTS: [u16; 11] = [
        0x0ad2, 0x0ad3, 0x0ad4, 0x0b03, 0x0b07, 0x0b3a, 0x0b56, 0x0b5b, 0x0b5c, 0x1155, 0x1156,
    ];
    vendor == 0x8086 && PRODUCTS.contains(&product)
}

/// Correct the formats that a camera is known to describe wrongly
/// (`uvc_parse_format`, `uvc_parse_frame`).
pub fn correct_formats(known: Known, formats: &mut [StreamFormat]) {
    for format in formats.iter_mut() {
        if known.quirks & FORCE_BPP != 0 {
            if let FrameLen::Bits(_) = format.frame_len {
                format.frame_len = FrameLen::AsFormat;
            }
        }
        let grey = RawFormat::named(u32::from_le_bytes(*b"GREY"));
        if let (true, PixelFmt::Yuyv, Some(grey)) =
            (known.quirks & FORCE_Y8 != 0, format.pixel_fmt, grey)
        {
            format.pixel_fmt = PixelFmt::Raw(grey);
            format.frame_len = FrameLen::Bits(8);
            for frame in &mut format.frames {
                frame.width = frame.width.wrapping_mul(2);
            }
        }
    }
    if known.quirks & RESTRICT_FRAME_RATE == 0 {
        return;
    }
    for frame in formats.iter_mut().flat_map(|format| &mut format.frames) {
        frame.frame_intervals.clear();
        frame.frame_intervals.push(frame.default_frame_interval);
        frame.continuous_min = None;
        frame.continuous_max = None;
        frame.continuous_step = None;
    }
}

static ROWS: [Row; 65] = [
    row(0x03f0, 0xe207, 0xffff, STREAM_NO_FID, 0),
    row(0x0408, 0x4033, 0xffff, 0, 0x010a),
    row(0x0408, 0x4035, 0xffff, 0, 0x010a),
    row(0x0416, 0xa91a, 0xffff, PROBE_MINMAX, 0),
    row(0x0458, 0x706e, 0xffff, PROBE_MINMAX, 0),
    row(0x045e, 0x00f8, 0xffff, PROBE_MINMAX, 0),
    row(0x045e, 0x0721, 0xffff, PROBE_DEF, 0),
    row(0x045e, 0x0723, 0xffff, PROBE_MINMAX, 0),
    row(0x046d, 0x0821, 0xffff, WAKE_AUTOSUSPEND, 0),
    row(0x046d, 0x0823, 0xffff, WAKE_AUTOSUSPEND, 0),
    row(
        0x046d,
        0x082d,
        0xffff,
        RESTORE_CTRLS_ON_INIT | INVALID_DEVICE_SOF,
        0,
    ),
    row(0x046d, 0x085b, 0xffff, INVALID_DEVICE_SOF, 0),
    row(0x046d, 0x085c, 0xffff, INVALID_DEVICE_SOF, 0),
    row(0x046d, 0x087c, 0xffff, NO_RESET_RESUME, 0),
    row(0x046d, 0x089b, 0xffff, NO_RESET_RESUME, 0),
    row(0x046d, 0x08d3, 0xffff, NO_RESET_RESUME, 0),
    row(0x04f2, 0xb071, 0xffff, RESTRICT_FRAME_RATE, 0),
    row(0x058f, 0x3820, 0xffff, PROBE_MINMAX, 0),
    row(0x05a9, 0x2640, 0xffff, PROBE_DEF, 0),
    row(0x05a9, 0x2641, 0xffff, PROBE_DEF, 0),
    row(0x05a9, 0x2643, 0xffff, PROBE_DEF, 0),
    row(0x05a9, 0x264a, 0xffff, PROBE_DEF, 0),
    row(0x05a9, 0x7670, 0xffff, PROBE_DEF, 0),
    row(0x05ac, 0x8501, 0xffff, PROBE_MINMAX | BUILTIN_ISIGHT, 0),
    row(0x05ac, 0x8514, 0xffff, PROBE_DEF, 0),
    row(0x05ac, 0x8600, 0xffff, PROBE_DEF, 0),
    row(0x05c8, 0x0403, 0xffff, FIX_BANDWIDTH, 0),
    row(0x05e3, 0x0505, 0xffff, STREAM_NO_FID, 0),
    row(0x06f8, 0x300c, 0xffff, FIX_BANDWIDTH, 0),
    row(0x07ca, 0x1515, 0xffff, 0, 0x0110),
    row(0x07ca, 0x1570, 0xffff, DISABLE_AUTOSUSPEND, 0),
    row(0x0ac8, 0x332d, 0xffff, FIX_BANDWIDTH, 0),
    row(0x0ac8, 0x3410, 0xffff, FIX_BANDWIDTH, 0),
    row(0x0ac8, 0x3420, 0xffff, FIX_BANDWIDTH, 0),
    row(0x0bd3, 0x0555, 0xffff, PROBE_MINMAX, 0),
    row(0x0c45, 0x6366, 0xffff, MJPEG_NO_EOF, 0),
    row(0x0e8d, 0x0004, 0xffff, PROBE_MINMAX | PROBE_DEF, 0),
    row(0x0fd9, 0x0066, 0xffff, SHIFTED_FORMAT, 0),
    row(0x13d3, 0x5103, 0xffff, STREAM_NO_FID, 0),
    row(0x152d, 0x0310, 0xffff, PROBE_MINMAX, 0),
    row(0x16d0, 0x0ed1, 0xffff, MJPEG_NO_EOF, 0),
    row(0x174f, 0x5212, 0xffff, STREAM_NO_FID, 0),
    row(0x174f, 0x5931, 0xffff, STREAM_NO_FID, 0),
    row(0x174f, 0x8a12, 0xffff, STREAM_NO_FID, 0),
    row(0x174f, 0x8a31, 0xffff, STREAM_NO_FID, 0),
    row(0x174f, 0x8a33, 0xffff, STREAM_NO_FID, 0),
    row(0x174f, 0x8a34, 0xffff, STREAM_NO_FID, 0),
    row(0x17dc, 0x0202, 0xffff, STREAM_NO_FID, 0),
    row(0x17ef, 0x480b, 0xffff, STREAM_NO_FID, 0),
    row(0x1871, 0x0306, 0xffff, PROBE_MINMAX | PROBE_EXTRAFIELDS, 0),
    row(0x18cd, 0xcafe, 0xffff, PROBE_EXTRAFIELDS, 0),
    row(0x18ec, 0x3188, 0xffff, PROBE_MINMAX, 0),
    row(0x18ec, 0x3288, 0xffff, PROBE_MINMAX, 0),
    row(0x18ec, 0x3290, 0xffff, PROBE_DEF, 0),
    row(0x19ab, 0x1000, 0x0126, STATUS_INTERVAL, 0),
    row(0x1b3b, 0x2951, 0xffff, PROBE_MINMAX, 0),
    row(0x1b3f, 0x2002, 0xffff, PROBE_MINMAX, 0),
    row(0x1bcf, 0x0b40, 0xffff, 0, 0x010a),
    row(
        0x1c4f,
        0x3000,
        0xffff,
        PROBE_MINMAX | IGNORE_SELECTOR_UNIT,
        0,
    ),
    row(0x1de1, 0xf105, 0xffff, DISABLE_AUTOSUSPEND, 0),
    row(0x1fc9, 0x009b, 0xffff, PROBE_MINMAX, 0),
    row(0x2833, 0x0201, 0xffff, FORCE_Y8, 0),
    row(0x29fe, 0x4d53, 0xffff, FORCE_BPP, 0),
    row(0x2e1a, 0x4c01, 0xffff, DISABLE_AUTOSUSPEND, 0),
    row(0x30c9, 0x0122, 0xffff, DISABLE_AUTOSUSPEND, 0),
];
