// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! VS interface format/frame enumeration.
//!
//! Walks a flattened VS class-specific descriptor blob and extracts
//! all FORMAT + FRAME descriptors into a structured list of
//! [`StreamFormat`] entries.
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_driver.c`
//! `uvc_parse_streaming()` (around line 900) — iterates the VS class-
//! specific descriptors with the same bLength-based walking strategy,
//! building `uvc_streaming::formats[]`.

use super::descriptor::{
    DescError, FormatFrameBased, FormatMjpeg, FormatStreamBased, FormatUncompressed,
    FrameFrameBased, FrameMjpeg, FrameUncompressed, CS_INTERFACE, VS_COLORFORMAT,
    VS_FORMAT_FRAME_BASED, VS_FORMAT_MJPEG, VS_FORMAT_STREAM_BASED, VS_FORMAT_UNCOMPRESSED,
    VS_FRAME_FRAME_BASED, VS_FRAME_MJPEG, VS_FRAME_UNCOMPRESSED,
};
use alloc::vec::Vec;

/// Pixel format classification.
///
/// Mirrors V4L2's `V4L2_PIX_FMT_*` taxonomy for the subset the UVC
/// driver handles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PixelFmt {
    /// Motion-JPEG compressed. MJPEG passthrough — deliver JPEG bytes.
    Mjpeg,
    /// Packed YUYV 4:2:2. Raw delivery.
    Yuyv,
    /// Semi-planar NV12 4:2:0. Raw delivery.
    Nv12,
    /// Uncompressed, in one of the other layouts that V4L2 has a name for.
    /// Raw delivery.
    Raw(&'static RawFormat),
    /// Frame-based compressed H.264. Passthrough.
    FrameBased,
    /// Frame-based compressed H.265. Passthrough.
    Hevc,
    /// Stream-based transport (e.g. MPEG-2 TS, `VS_FORMAT_STREAM_BASED`).
    /// Segment boundaries are in-band, so frame size comes from
    /// Probe/Commit `dwMaxVideoFrameSize`, not frame descriptors —
    /// a stream-based format has no frame modes. Linux does not
    /// support stream-based formats yet (`uvc_driver.c`
    /// `uvc_parse_format()`: `UVC_VS_FORMAT_MPEG2TS` /
    /// `UVC_VS_FORMAT_STREAM_BASED` → "Not supported yet"), so a
    /// stream-based format has no V4L2 fourcc (#2524).
    StreamBased,
    /// Unrecognised GUID.
    Unknown,
}

/// An uncompressed format of `uvc_fmts` other than YUYV and NV12.
#[derive(Debug, PartialEq, Eq)]
pub struct RawFormat {
    pub fourcc: u32,
    /// Bits of a pixel, those of all planes together.
    pub bits: u8,
    /// What `VIDIOC_ENUM_FMT` calls it (`v4l_fill_fmtdesc`).
    pub description: &'static str,
}

impl RawFormat {
    const fn new(fourcc: &[u8; 4], bits: u8, description: &'static str) -> Self {
        RawFormat {
            fourcc: u32::from_le_bytes(*fourcc),
            bits,
            description,
        }
    }

    /// The format that V4L2 calls `fourcc`.
    pub fn named(fourcc: u32) -> Option<&'static Self> {
        let mut formats = RAW_FORMATS.iter().map(|(_, format)| format);
        formats.find(|format| format.fourcc == fourcc)
    }

    /// `uvc_v4l2_get_bytesperline`: in a 4:2:0 format, which has 12 bits for
    /// each pixel, a line is one of the luma plane.
    pub fn bytes_per_line(&self, width: u32) -> u32 {
        match self.bits {
            12 => width,
            bits => width * u32::from(bits) / 8,
        }
    }

    /// The bytes that a frame of `pixels` pixels has.
    pub fn frame_bytes(&self, pixels: u64) -> u64 {
        pixels.saturating_mul(u64::from(self.bits)) / 8
    }
}

/// What the GUIDs of a format start with, and the format.
static RAW_FORMATS: [(&[&[u8; 4]], RawFormat); 14] = [
    (&[b"UYVY"], RawFormat::new(b"UYVY", 16, "UYVY 4:2:2")),
    (&[b"YV12"], RawFormat::new(b"YV12", 12, "Planar YVU 4:2:0")),
    (&[b"I420"], RawFormat::new(b"YU12", 12, "Planar YUV 4:2:0")),
    (&[b"M420"], RawFormat::new(b"M420", 12, "YUV 4:2:0 (M420)")),
    (
        // The last one is `D3DFMT_L8`, which infrared cameras use.
        &[b"Y800", b"Y8  ", b"2\0\0\0"],
        RawFormat::new(b"GREY", 8, "8-bit Greyscale"),
    ),
    (&[b"Y10 "], RawFormat::new(b"Y10 ", 16, "10-bit Greyscale")),
    (&[b"Y12 "], RawFormat::new(b"Y12 ", 16, "12-bit Greyscale")),
    (&[b"Y16 "], RawFormat::new(b"Y16 ", 16, "16-bit Greyscale")),
    (
        &[b"BY8 ", b"BA81"],
        RawFormat::new(b"BA81", 8, "8-bit Bayer BGBG/GRGR"),
    ),
    (
        &[b"GBRG"],
        RawFormat::new(b"GBRG", 8, "8-bit Bayer GBGB/RGRG"),
    ),
    (
        &[b"GRBG"],
        RawFormat::new(b"GRBG", 8, "8-bit Bayer GRGR/BGBG"),
    ),
    (
        &[b"RGGB"],
        RawFormat::new(b"RGGB", 8, "8-bit Bayer RGRG/GBGB"),
    ),
    (&[b"RGBP"], RawFormat::new(b"RGBP", 16, "16-bit RGB 5-6-5")),
    (&[b"Z16 "], RawFormat::new(b"Z16 ", 16, "16-bit Depth")),
];

impl PixelFmt {
    /// `uvc_format_by_guid`: the format of an uncompressed or frame-based
    /// format descriptor.
    pub fn from_guid(guid: &[u8; 16]) -> Self {
        /// The rest of a GUID that starts with a name.
        const NAMED: [u8; 12] = [0, 0, 0x10, 0, 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71];
        /// The same in `KSDATAFORMAT_SUBTYPE_L8_IR`.
        const INFRARED: [u8; 12] = [2, 0, 0x10, 0, 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71];
        let [a, b, c, d, rest @ ..] = *guid;
        let name = [a, b, c, d];
        if rest != NAMED && (rest != INFRARED || name != *b"2\0\0\0") {
            return PixelFmt::Unknown;
        }
        match &name {
            b"YUY2" => PixelFmt::Yuyv,
            b"NV12" => PixelFmt::Nv12,
            b"MJPG" => PixelFmt::Mjpeg,
            b"H264" => PixelFmt::FrameBased,
            b"H265" | b"HEVC" => PixelFmt::Hevc,
            _ => RAW_FORMATS
                .iter()
                .find(|(names, _)| names.iter().any(|known| **known == name))
                .map_or(PixelFmt::Unknown, |(_, format)| PixelFmt::Raw(format)),
        }
    }

    /// Whether the length of a frame varies with what is on it
    /// (`UVC_FMT_FLAG_COMPRESSED`). H.264 and H.265 count as such whatever
    /// the descriptor's `bVariableSize` says.
    pub const fn is_compressed(self) -> bool {
        matches!(
            self,
            PixelFmt::Mjpeg | PixelFmt::FrameBased | PixelFmt::Hevc | PixelFmt::StreamBased
        )
    }

    /// The V4L2 fourcc this format is advertised and committed under, or
    /// `None` for formats V4L2 cannot name (stream-based, unknown GUIDs).
    /// The built-in node's format table (`v4l2_ioctl::uvc_to_v4l2_formats`)
    /// and the loadable `uvcvideo.ko`'s format lookup both use this one
    /// mapping, so a format the node advertises is the format the module
    /// commits.
    pub const fn v4l2_fourcc(self) -> Option<u32> {
        match self {
            PixelFmt::Yuyv => Some(u32::from_le_bytes(*b"YUYV")),
            PixelFmt::Nv12 => Some(u32::from_le_bytes(*b"NV12")),
            PixelFmt::Mjpeg => Some(u32::from_le_bytes(*b"MJPG")),
            PixelFmt::Raw(format) => Some(format.fourcc),
            PixelFmt::FrameBased => Some(u32::from_le_bytes(*b"H264")),
            PixelFmt::Hevc => Some(u32::from_le_bytes(*b"HEVC")),
            PixelFmt::StreamBased | PixelFmt::Unknown => None,
        }
    }
}

/// A single supported resolution + interval combination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameMode {
    /// 1-based frame index within the parent FORMAT descriptor.
    pub frame_index: u8,
    pub width: u16,
    pub height: u16,
    /// `dwMaxVideoFrameBufferSize`, the most bytes the camera says a frame
    /// has; 0 in a frame-based format, whose descriptor does not tell.
    pub max_frame_bytes: u32,
    /// Discrete frame intervals in 100 ns units.
    pub frame_intervals: Vec<u32>,
    /// Continuous interval range (min/max/step in 100 ns units).
    pub continuous_min: Option<u32>,
    pub continuous_max: Option<u32>,
    pub continuous_step: Option<u32>,
    pub default_frame_interval: u32,
}

impl FrameMode {
    /// As `uvc_parse_frame` leaves a frame: no interval is 0, and the default
    /// one is not outside the others.
    fn tidied(mut self) -> Self {
        let intervals = self.frame_intervals.iter_mut();
        let intervals = intervals.chain(&mut self.continuous_min);
        let intervals = intervals.chain(&mut self.continuous_max);
        for interval in intervals.chain(&mut self.continuous_step) {
            *interval = (*interval).max(1);
        }
        let (first, last) = match self.frame_intervals.as_slice() {
            [] => (self.continuous_min, self.continuous_max),
            [first, .., last] => (Some(*first), Some(*last)),
            [only] => (Some(*only), Some(*only)),
        };
        if let (Some(first), Some(last)) = (first, last) {
            if first <= last {
                self.default_frame_interval = self.default_frame_interval.clamp(first, last);
            }
        }
        self
    }

    /// True iff the given interval (100 ns) is supported by this frame mode.
    pub fn supports_interval(&self, interval_100ns: u32) -> bool {
        if !self.frame_intervals.is_empty() {
            return self.frame_intervals.contains(&interval_100ns);
        }
        // Continuous range.
        if let (Some(mn), Some(mx), Some(st)) = (
            self.continuous_min,
            self.continuous_max,
            self.continuous_step,
        ) {
            if interval_100ns < mn || interval_100ns > mx {
                return false;
            }
            if st == 0 {
                return true;
            }
            return (interval_100ns - mn) % st == 0;
        }
        false
    }

    /// The supported frame interval (100 ns units) nearest `want`.
    ///
    /// Linux `uvc_try_frame_interval()` (`uvc_v4l2.c`): a discrete list
    /// answers its closest entry (the later one on a tie, as Linux's walk
    /// does); a continuous range clamps `want` into
    /// `[min, max]` and rounds it to the nearest step. A frame with neither
    /// answers its default interval.
    pub fn nearest_interval(&self, want: u32) -> u32 {
        if !self.frame_intervals.is_empty() {
            return self
                .frame_intervals
                .iter()
                .rev()
                .copied()
                .min_by_key(|&iv| iv.abs_diff(want))
                .unwrap_or(self.default_frame_interval);
        }
        if let (Some(min), Some(max)) = (self.continuous_min, self.continuous_max) {
            if min <= max {
                let clamped = want.clamp(min, max);
                let step = self.continuous_step.unwrap_or(0);
                if step == 0 {
                    return clamped;
                }
                let steps = (u64::from(clamped - min) + u64::from(step) / 2) / u64::from(step);
                let snapped = u64::from(min) + steps * u64::from(step);
                return snapped.min(u64::from(max)) as u32;
            }
        }
        self.default_frame_interval
    }

    /// Best-effort "nearest supported interval" for the requested fps.
    ///
    /// Returns the first interval whose fps is ≥ requested fps, or
    /// the lowest fps available if all are slower than requested.
    pub fn nearest_interval_for_fps(&self, fps: u32) -> u32 {
        let want_interval = if fps == 0 { u32::MAX } else { 10_000_000 / fps };

        if !self.frame_intervals.is_empty() {
            // intervals are smallest-to-largest = fastest-to-slowest fps
            let best = self
                .frame_intervals
                .iter()
                .copied()
                .min_by_key(|&iv| iv.abs_diff(want_interval))
                .unwrap_or(self.default_frame_interval);
            return best;
        }
        if let Some(mn) = self.continuous_min {
            if want_interval >= mn {
                return want_interval;
            }
            return mn;
        }
        self.default_frame_interval
    }
}

/// One complete format group: pixel format + all its frame modes.
#[derive(Clone, Debug)]
pub struct StreamFormat {
    /// 1-based format index within the VS interface.
    pub format_index: u8,
    pub pixel_fmt: PixelFmt,
    /// `guidFormat` from the FORMAT descriptor, retained for
    /// stream-based formats (`VS_FORMAT_STREAM_BASED`, #2524) so the
    /// stream-encoding format stays identifiable: no spec- or
    /// Linux-defined stream GUID exists to discriminate on (Linux's
    /// `uvc_fmts[]` has no MPEG entry and `uvc_parse_format()`
    /// rejects stream-based formats as "Not supported yet"), so the
    /// GUID is retained, not matched. `None` for formats whose GUID
    /// is already discriminated into `pixel_fmt` at parse time.
    pub guid_format: Option<[u8; 16]>,
    pub default_frame_index: u8,
    /// `bColorPrimaries`, `bTransferCharacteristics` and
    /// `bMatrixCoefficients` of the format's colour matching descriptor, if
    /// it has one.
    pub color: Option<[u8; 3]>,
    pub frames: Vec<FrameMode>,
}

impl StreamFormat {
    /// Find the frame mode best matching `(width, height, fps)`.
    ///
    /// Matches exact dimensions first; then picks the best interval.
    pub fn find_frame(&self, width: u16, height: u16, fps: u32) -> Option<(u8, u32)> {
        let modes: Vec<&FrameMode> = self
            .frames
            .iter()
            .filter(|f| f.width == width && f.height == height)
            .collect();

        if modes.is_empty() {
            return None;
        }

        // Pick the one whose nearest interval is closest to requested fps.
        let best = modes
            .iter()
            .min_by_key(|f| {
                let iv = f.nearest_interval_for_fps(fps);
                let want_iv = if fps == 0 { u32::MAX } else { 10_000_000 / fps };
                iv.abs_diff(want_iv)
            })
            .unwrap();

        let interval = best.nearest_interval_for_fps(fps);
        Some((best.frame_index, interval))
    }

    /// The frame mode for `(width, height)` and the supported interval
    /// nearest `interval` (100 ns units), as `(frame_index, interval)`.
    /// `None` when no frame has those dimensions.
    pub fn find_frame_for_interval(
        &self,
        width: u16,
        height: u16,
        interval: u32,
    ) -> Option<(u8, u32)> {
        self.frames
            .iter()
            .filter(|f| f.width == width && f.height == height)
            .map(|f| (f.frame_index, f.nearest_interval(interval)))
            .min_by_key(|&(_, iv)| iv.abs_diff(interval))
    }
}

/// Errors from descriptor-blob walking.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StreamingError {
    Desc(DescError),
    /// No FORMAT descriptors found in the blob.
    NoFormats,
}

impl From<DescError> for StreamingError {
    fn from(e: DescError) -> Self {
        StreamingError::Desc(e)
    }
}

/// Walk a raw VS class-specific descriptor blob and extract all format
/// groups.
///
/// `blob` is the contiguous bytes of the VS interface's class-specific
/// descriptors (everything between the VS_INPUT_HEADER and the first
/// standard endpoint descriptor).
///
/// This mirrors the descriptor-walk in Linux `uvc_parse_streaming()`
/// around line 930 of `uvc_driver.c`:
/// ```text
///   for each descriptor (by bLength):
///     if bDescriptorType != CS_INTERFACE → skip
///     dispatch on bDescriptorSubtype
/// ```
pub fn parse_streaming_descriptors(blob: &[u8]) -> Result<Vec<StreamFormat>, StreamingError> {
    let mut formats: Vec<StreamFormat> = Vec::new();
    let mut i = 0usize;

    while i + 2 <= blob.len() {
        let blen = blob[i] as usize;
        if blen < 3 || i + blen > blob.len() {
            break;
        }
        let slice = &blob[i..i + blen];
        i += blen;

        if slice[1] != CS_INTERFACE {
            continue;
        }

        let subtype = slice[2];
        match subtype {
            VS_FORMAT_MJPEG => {
                if let Ok(f) = FormatMjpeg::parse(slice) {
                    formats.push(StreamFormat {
                        format_index: f.format_index,
                        pixel_fmt: PixelFmt::Mjpeg,
                        guid_format: None,
                        default_frame_index: f.default_frame_index,
                        color: None,
                        frames: Vec::new(),
                    });
                }
            }
            VS_FRAME_MJPEG => {
                if let Ok(fr) = FrameMjpeg::parse(slice) {
                    let mode = FrameMode {
                        frame_index: fr.frame_index,
                        width: fr.width,
                        height: fr.height,
                        max_frame_bytes: fr.max_video_frame_buffer_size,
                        frame_intervals: fr.frame_intervals,
                        continuous_min: fr.continuous_min,
                        continuous_max: fr.continuous_max,
                        continuous_step: fr.continuous_step,
                        default_frame_interval: fr.default_frame_interval,
                    };
                    if let Some(fmt) = formats.last_mut() {
                        fmt.frames.push(mode.tidied());
                    }
                }
            }
            VS_FORMAT_UNCOMPRESSED => {
                if let Ok(f) = FormatUncompressed::parse(slice) {
                    formats.push(StreamFormat {
                        format_index: f.format_index,
                        pixel_fmt: PixelFmt::from_guid(&f.guid),
                        guid_format: None,
                        default_frame_index: f.default_frame_index,
                        color: None,
                        frames: Vec::new(),
                    });
                }
            }
            VS_FRAME_UNCOMPRESSED => {
                if let Ok(fr) = FrameUncompressed::parse(slice) {
                    let mode = FrameMode {
                        frame_index: fr.frame_index,
                        width: fr.width,
                        height: fr.height,
                        max_frame_bytes: fr.max_video_frame_buffer_size,
                        frame_intervals: fr.frame_intervals,
                        continuous_min: fr.continuous_min,
                        continuous_max: fr.continuous_max,
                        continuous_step: fr.continuous_step,
                        default_frame_interval: fr.default_frame_interval,
                    };
                    if let Some(fmt) = formats.last_mut() {
                        fmt.frames.push(mode.tidied());
                    }
                }
            }
            VS_FORMAT_FRAME_BASED => {
                if let Ok(f) = FormatFrameBased::parse(slice) {
                    formats.push(StreamFormat {
                        format_index: f.format_index,
                        pixel_fmt: PixelFmt::from_guid(&f.guid_format),
                        guid_format: None,
                        default_frame_index: f.default_frame_index,
                        color: None,
                        frames: Vec::new(),
                    });
                }
            }
            VS_FRAME_FRAME_BASED => {
                if let Ok(fr) = FrameFrameBased::parse(slice) {
                    let mode = FrameMode {
                        frame_index: fr.frame_index,
                        width: fr.width,
                        height: fr.height,
                        max_frame_bytes: 0,
                        frame_intervals: fr.frame_intervals,
                        continuous_min: fr.continuous_min,
                        continuous_max: fr.continuous_max,
                        continuous_step: fr.continuous_step,
                        default_frame_interval: fr.default_frame_interval,
                    };
                    if let Some(fmt) = formats.last_mut() {
                        fmt.frames.push(mode.tidied());
                    }
                }
            }
            VS_FORMAT_STREAM_BASED => {
                if let Ok(f) = FormatStreamBased::parse(slice) {
                    // Stream-based formats have no frame descriptors:
                    // the frame/segment size is negotiated in
                    // Probe/Commit, so `frames` stays empty and
                    // `default_frame_index` is 0 (never a valid,
                    // 1-based frame index). `packet_length` is recorded
                    // on the parsed descriptor; the reassembler needs
                    // only the negotiated max segment size, not it.
                    // `guid_format` is retained on the `StreamFormat`
                    // (#2524): it identifies the stream-encoding
                    // format, but is not matched — Linux defines no
                    // stream GUID to match it against.
                    formats.push(StreamFormat {
                        format_index: f.format_index,
                        pixel_fmt: PixelFmt::StreamBased,
                        guid_format: Some(f.guid_format),
                        default_frame_index: 0,
                        color: None,
                        frames: Vec::new(),
                    });
                }
            }
            VS_COLORFORMAT if slice.len() >= 6 => {
                if let Some(fmt) = formats.last_mut() {
                    fmt.color = Some([slice[3], slice[4], slice[5]]);
                }
            }
            _ => { /* VS_INPUT_HEADER, VS_OUTPUT_HEADER, still images — skip */ }
        }
    }

    if formats.is_empty() {
        return Err(StreamingError::NoFormats);
    }
    Ok(formats)
}

/// Summarised format descriptor exposed to `Camera::list_formats()`.
#[derive(Clone, Debug)]
pub struct FormatDescriptor {
    pub format_index: u8,
    pub pixel_fmt: PixelFmt,
    pub width: u16,
    pub height: u16,
    pub fps_list: Vec<u32>,
}

/// Flatten `formats` into a list of `FormatDescriptor` entries (one
/// per frame mode per format).
pub fn flatten_formats(formats: &[StreamFormat]) -> Vec<FormatDescriptor> {
    let mut out = Vec::new();
    for sf in formats {
        for fm in &sf.frames {
            let fps_list: Vec<u32> = if !fm.frame_intervals.is_empty() {
                fm.frame_intervals
                    .iter()
                    .map(|&iv| if iv == 0 { 0 } else { 10_000_000 / iv })
                    .collect()
            } else {
                // Continuous range — emit min/max.
                let mut v = Vec::new();
                if let (Some(mn), Some(mx)) = (fm.continuous_min, fm.continuous_max) {
                    if mn > 0 {
                        v.push(10_000_000 / mn);
                    }
                    if mx > 0 && mx != mn {
                        v.push(10_000_000 / mx);
                    }
                }
                v
            };
            out.push(FormatDescriptor {
                format_index: sf.format_index,
                pixel_fmt: sf.pixel_fmt,
                width: fm.width,
                height: fm.height,
                fps_list,
            });
        }
    }
    out
}
