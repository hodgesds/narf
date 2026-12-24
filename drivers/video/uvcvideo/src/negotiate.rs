// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Streaming negotiation helpers for the loadable `uvcvideo.ko`.
//!
//! Pure functions over the configuration descriptor and the parsed format
//! table, so they are host-tested and shared by both builds:
//!
//! * [`select_format`] maps the `VIDIOC_S_FMT`-committed V4L2 format back to
//!   UVC `bFormatIndex`/`bFrameIndex` (Linux `uvc_v4l2_try_format()`), and
//!   the `VIDIOC_S_PARM` frame interval to one the frame supports (Linux
//!   `uvc_try_frame_interval()`).
//! * [`fixup`] corrects the camera's PROBE answer (Linux
//!   `uvc_fixup_video_ctrl()`).
//! * [`streaming_alts`] / [`select_alt`] pick the least-bandwidth
//!   isochronous alternate setting that carries the committed
//!   `dwMaxPayloadTransferSize` (Linux `uvc_video_init()` /
//!   `uvc_init_video()`'s "best psize" walk), or the bulk alternate when the
//!   camera streams over bulk.

use alloc::vec::Vec;

use crate::commit::VsProbeCommit;
use crate::streaming::StreamFormat;

/// A committed format resolved to UVC indices.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub format_index: u8,
    pub frame_index: u8,
    /// The frame interval to request (100 ns units): the supported one
    /// nearest what the application asked for, or the frame's default.
    pub frame_interval: u32,
}

/// Resolve `(fourcc, width, height)` against the camera's formats, and
/// `interval` (100 ns units, 0 for the frame's default) to the supported
/// interval nearest it. `None` when no advertised format matches exactly.
pub fn select_format(
    formats: &[StreamFormat],
    fourcc: u32,
    width: u32,
    height: u32,
    interval: u32,
) -> Option<Selection> {
    formats
        .iter()
        .filter(|f| f.pixel_fmt.v4l2_fourcc() == Some(fourcc))
        .find_map(|f| {
            f.frames
                .iter()
                .find(|m| u32::from(m.width) == width && u32::from(m.height) == height)
                .map(|m| Selection {
                    format_index: f.format_index,
                    frame_index: m.frame_index,
                    frame_interval: if interval == 0 {
                        m.default_frame_interval
                    } else {
                        m.nearest_interval(interval)
                    },
                })
        })
}

/// Correct what cameras get wrong in their PROBE answer, as Linux
/// `uvc_fixup_video_ctrl()` does before it commits the answer.
///
/// `dwMaxVideoFrameSize` of an uncompressed format is computed from the frame's
/// dimensions ("several UVC chipsets screw up dwMaxVideoFrameBufferSize
/// completely", `uvc_parse_frame()`), and a compressed format's 0 from a device
/// older than UVC 1.1 is replaced by the frame descriptor's value.
/// `dwMaxPayloadTransferSize` loses a sign extension from 16 to 32 bits, and is
/// no more than the largest isochronous alternate setting carries.
///
/// Not done here: Linux's per-camera quirks (Elgato Cam Link 4K,
/// `UVC_QUIRK_FIX_BANDWIDTH`), and frame-based formats with `bVariableSize` 0,
/// which it treats as uncompressed.
pub fn fixup(
    accepted: &mut VsProbeCommit,
    formats: &[StreamFormat],
    alts: &[StreamingAlt],
    bcd_uvc: u16,
) {
    let Some(format) = formats
        .iter()
        .find(|f| f.format_index == accepted.format_index)
    else {
        return;
    };
    let Some(frame) = format
        .frames
        .iter()
        .find(|m| m.frame_index == accepted.frame_index)
    else {
        return;
    };
    if let Some(bits) = format.pixel_fmt.bits_per_pixel() {
        let size = u64::from(frame.width) * u64::from(frame.height) * u64::from(bits) / 8;
        accepted.max_video_frame_size = u32::try_from(size).unwrap_or(u32::MAX);
    } else if accepted.max_video_frame_size == 0 && bcd_uvc < 0x0110 {
        accepted.max_video_frame_size = frame.max_frame_buffer_size;
    }
    if accepted.max_payload_transfer_size & 0xffff_0000 == 0xffff_0000 {
        accepted.max_payload_transfer_size &= 0xffff;
    }
    let isoch = alts.iter().filter(|a| a.isoch).map(|a| a.payload);
    if let Some(limit) = isoch.max() {
        accepted.max_payload_transfer_size = accepted.max_payload_transfer_size.min(limit);
    }
}

/// One streaming alternate setting of the VideoStreaming interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamingAlt {
    pub alt: u8,
    pub endpoint: u8,
    /// Isochronous (`true`) or bulk (`false`).
    pub isoch: bool,
    /// Bytes the endpoint can carry per service interval: `wMaxPacketSize`
    /// bits 10:0 times (1 + the high-bandwidth multiplier in bits 12:11).
    pub payload: u32,
}

/// Every alternate setting of interface `vs_iface` that carries an IN
/// isochronous or bulk endpoint, in descriptor order.
pub fn streaming_alts(config: &[u8], vs_iface: u8) -> Vec<StreamingAlt> {
    let mut out = Vec::new();
    let mut current: Option<u8> = None;
    let mut offset = 0usize;
    while offset + 2 <= config.len() {
        let len = config[offset] as usize;
        if len < 2 || offset + len > config.len() {
            break;
        }
        let d = &config[offset..offset + len];
        match d[1] {
            0x04 if len >= 9 => current = (d[2] == vs_iface).then_some(d[3]),
            0x05 if len >= 7 => {
                if let Some(alt) = current {
                    let address = d[2];
                    let kind = d[3] & 0x03;
                    if address & 0x80 != 0 && (kind == 1 || kind == 2) {
                        let raw = u16::from_le_bytes([d[4], d[5]]);
                        let size = u32::from(raw & 0x07ff);
                        let mult = 1 + u32::from((raw >> 11) & 0x3);
                        out.push(StreamingAlt {
                            alt,
                            endpoint: address,
                            isoch: kind == 1,
                            payload: if kind == 1 { size * mult } else { size },
                        });
                    }
                }
            }
            _ => {}
        }
        offset += len;
    }
    out
}

/// The alternate setting to stream `required` payload bytes per interval:
/// the least-bandwidth isochronous setting that carries it, else a bulk
/// setting (bulk carries any payload size in packets). `None` when neither
/// exists.
pub fn select_alt(alts: &[StreamingAlt], required: u32) -> Option<StreamingAlt> {
    alts.iter()
        .filter(|a| a.isoch && a.payload >= required && a.payload > 0)
        .min_by_key(|a| a.payload)
        .or_else(|| alts.iter().find(|a| !a.isoch))
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming::parse_streaming_descriptors;

    fn camera() -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&[9, 2, 0, 0, 2, 1, 0, 0x80, 50]);
        c.extend_from_slice(&[9, 4, 0, 0, 0, 0x0E, 0x01, 0x00, 0]);
        c.extend_from_slice(&[9, 4, 1, 0, 0, 0x0E, 0x02, 0x00, 0]);
        // Alt 1: 512 B; alt 2: 3 x 1024 B (mult 2); alt 3: 1024 B.
        c.extend_from_slice(&[9, 4, 1, 1, 1, 0x0E, 0x02, 0x00, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x02, 1]);
        c.extend_from_slice(&[9, 4, 1, 2, 1, 0x0E, 0x02, 0x00, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x14, 1]);
        c.extend_from_slice(&[9, 4, 1, 3, 1, 0x0E, 0x02, 0x00, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x04, 1]);
        // Another interface's endpoint is not a streaming alternate.
        c.extend_from_slice(&[9, 4, 2, 1, 1, 0x01, 0x02, 0x00, 0]);
        c.extend_from_slice(&[7, 5, 0x82, 0x05, 0x40, 0x00, 1]);
        c
    }

    #[test]
    fn alternates_carry_the_high_bandwidth_multiplier() {
        let alts = streaming_alts(&camera(), 1);
        let payloads: Vec<(u8, u32)> = alts.iter().map(|a| (a.alt, a.payload)).collect();
        assert_eq!(payloads, [(1, 512), (2, 3072), (3, 1024)]);
        assert!(alts.iter().all(|a| a.isoch && a.endpoint == 0x81));
    }

    #[test]
    fn least_bandwidth_alternate_that_fits() {
        let alts = streaming_alts(&camera(), 1);
        assert_eq!(select_alt(&alts, 400).map(|a| a.alt), Some(1));
        assert_eq!(select_alt(&alts, 900).map(|a| a.alt), Some(3));
        assert_eq!(select_alt(&alts, 2000).map(|a| a.alt), Some(2));
        assert_eq!(select_alt(&alts, 4000), None);
    }

    #[test]
    fn bulk_camera_falls_back_to_its_bulk_alternate() {
        let alts = [StreamingAlt {
            alt: 0,
            endpoint: 0x83,
            isoch: false,
            payload: 512,
        }];
        assert_eq!(select_alt(&alts, 1_000_000).map(|a| a.endpoint), Some(0x83));
    }

    /// VS class-specific blob: one YUY2 format (640x480 and 320x240) and
    /// one MJPEG format (1280x720).
    fn formats() -> Vec<StreamFormat> {
        const YUY2: [u8; 16] = [
            0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
            0x9B, 0x71,
        ];
        let frame = |subtype: u8, index: u8, w: u16, h: u16| {
            let mut f = alloc::vec![30u8, 0x24, subtype, index, 0];
            f.extend_from_slice(&w.to_le_bytes());
            f.extend_from_slice(&h.to_le_bytes());
            f.extend_from_slice(&[0; 8]);
            f.extend_from_slice(&(u32::from(w) * u32::from(h) * 2).to_le_bytes());
            f.extend_from_slice(&333_333u32.to_le_bytes());
            f.push(1);
            f.extend_from_slice(&333_333u32.to_le_bytes());
            f
        };
        let mut blob = Vec::new();
        blob.extend_from_slice(&[15, 0x24, 0x01, 2, 0, 0, 0x81, 0, 1, 0, 0, 0, 1, 0, 0]);
        blob.extend_from_slice(&[27, 0x24, 0x04, 1, 2]);
        blob.extend_from_slice(&YUY2);
        blob.extend_from_slice(&[16, 1, 0, 0, 0, 0]);
        blob.extend_from_slice(&frame(0x05, 1, 640, 480));
        blob.extend_from_slice(&frame(0x05, 2, 320, 240));
        blob.extend_from_slice(&[11, 0x24, 0x06, 2, 1, 0, 1, 0, 0, 0, 0]);
        blob.extend_from_slice(&frame(0x07, 1, 1280, 720));
        parse_streaming_descriptors(&blob).expect("fixture parses")
    }

    #[test]
    fn committed_format_maps_back_to_uvc_indices() {
        let f = formats();
        let yuyv = u32::from_le_bytes(*b"YUYV");
        let mjpg = u32::from_le_bytes(*b"MJPG");
        assert_eq!(
            select_format(&f, yuyv, 320, 240, 0),
            Some(Selection {
                format_index: 1,
                frame_index: 2,
                frame_interval: 333_333,
            })
        );
        assert_eq!(
            select_format(&f, mjpg, 1280, 720, 0).map(|s| (s.format_index, s.frame_index)),
            Some((2, 1))
        );
        // A size only the other format offers, or an unknown fourcc.
        assert_eq!(select_format(&f, yuyv, 1280, 720, 0), None);
        assert_eq!(
            select_format(&f, u32::from_le_bytes(*b"NV12"), 640, 480, 0),
            None
        );
    }

    #[test]
    fn probe_answers_are_corrected_as_linux_does() {
        let f = formats();
        let answer = |format_index, frame_index, size| VsProbeCommit {
            format_index,
            frame_index,
            max_video_frame_size: size,
            max_payload_transfer_size: 0xffff_f000,
            ..Default::default()
        };
        // Uncompressed: the dimensions decide, whatever the camera says.
        let mut yuyv = answer(1, 1, u32::MAX);
        fixup(&mut yuyv, &f, &[], 0x0150);
        assert_eq!(yuyv.max_video_frame_size, 640 * 480 * 2);
        assert_eq!(yuyv.max_payload_transfer_size, 0xf000);
        // Compressed: only a 0 from an old device is replaced.
        let mut old = answer(2, 1, 0);
        fixup(&mut old, &f, &streaming_alts(&camera(), 1), 0x0100);
        assert_eq!(old.max_video_frame_size, 1280 * 720 * 2);
        // The largest isochronous alternate carries 3072 bytes.
        assert_eq!(old.max_payload_transfer_size, 3072);
        let mut new = answer(2, 1, 0);
        fixup(&mut new, &f, &[], 0x0110);
        assert_eq!(new.max_video_frame_size, 0);
        let mut given = answer(2, 1, 500_000);
        fixup(&mut given, &f, &[], 0x0100);
        assert_eq!(given.max_video_frame_size, 500_000);
        // An answer that names no advertised frame is left alone.
        let mut unknown = answer(9, 1, 7);
        fixup(&mut unknown, &f, &[], 0x0100);
        assert_eq!(unknown.max_video_frame_size, 7);
    }

    #[test]
    fn requested_interval_snaps_to_what_the_frame_supports() {
        let f = formats();
        let yuyv = u32::from_le_bytes(*b"YUYV");
        // The fixture frames list only 30 fps, so any request lands there.
        assert_eq!(
            select_format(&f, yuyv, 640, 480, 666_666).map(|s| s.frame_interval),
            Some(333_333)
        );
        let mode = |list: Vec<u32>, cont: Option<(u32, u32, u32)>| crate::streaming::FrameMode {
            frame_index: 1,
            width: 640,
            height: 480,
            max_frame_buffer_size: 640 * 480 * 2,
            frame_intervals: list,
            continuous_min: cont.map(|c| c.0),
            continuous_max: cont.map(|c| c.1),
            continuous_step: cont.map(|c| c.2),
            default_frame_interval: 333_333,
        };
        // Discrete 30/15/5 fps: 12 fps is nearest 15.
        let discrete = mode(alloc::vec![333_333, 666_666, 2_000_000], None);
        assert_eq!(discrete.nearest_interval(833_333), 666_666);
        assert_eq!(discrete.nearest_interval(1), 333_333);
        // Continuous 60..5 fps in 1/60 s steps: a request snaps to the
        // nearest step inside the range.
        let cont = mode(Vec::new(), Some((166_666, 2_000_000, 166_666)));
        assert_eq!(cont.nearest_interval(333_333), 333_332);
        assert_eq!(cont.nearest_interval(10), 166_666);
        assert_eq!(cont.nearest_interval(9_000_000), 1_999_992);
    }
}
