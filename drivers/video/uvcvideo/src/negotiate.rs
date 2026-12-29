// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Streaming negotiation helpers for the loadable `uvcvideo.ko`.
//!
//! Pure functions over the configuration descriptor and the parsed format
//! table, so they are host-tested and shared by both builds:
//!
//! * [`streaming_alts`] / [`select_alt`] pick the least-bandwidth
//!   isochronous alternate setting that carries the committed
//!   `dwMaxPayloadTransferSize` (Linux `uvc_video_init()` /
//!   `uvc_init_video()`'s "best psize" walk), or the bulk alternate when the
//!   camera streams over bulk.
//! * [`negotiated_frame_limit`] is how long a frame of the committed stream
//!   may get, and [`fixup_control`] corrects a camera's answer with it.

use alloc::vec::Vec;

use crate::clock::Host;
use crate::commit::VsProbeCommit;
use crate::messages::tell;
use crate::payload::MAX_FRAME_BYTES;
use crate::quirks;
use crate::streaming::{FrameMode, StreamFormat};

/// The most a frame of the stream `accepted` may hold (Linux's
/// `uvc_fixup_video_ctrl`), never more than [`MAX_FRAME_BYTES`].
///
/// An uncompressed frame is as long as its picture, whatever the camera says.
/// For a compressed format `dwMaxVideoFrameSize` is taken, which is the
/// camera's word, or what the frame's descriptor says where that is 0. Where
/// neither says anything a frame has two bytes for each pixel, as its V4L2
/// buffer, and up to a page more. A frame size nothing is known of leaves
/// [`MAX_FRAME_BYTES`].
pub fn negotiated_frame_limit(formats: &[StreamFormat], accepted: &VsProbeCommit) -> u32 {
    let format = formats
        .iter()
        .find(|f| f.format_index == accepted.format_index);
    let compressed = format.is_some_and(StreamFormat::is_compressed);
    let frame = format.and_then(|f| {
        f.frames
            .iter()
            .find(|m| m.frame_index == accepted.frame_index)
    });
    let told = match (accepted.max_video_frame_size, frame) {
        (0, Some(m)) if compressed => m.max_frame_bytes,
        (size, _) => size,
    };
    let limit = match (format.and_then(StreamFormat::bits), frame) {
        (Some(bits), Some(m)) => pixels(m) * u64::from(bits) / 8,
        (_, Some(m)) if told == 0 => pixels(m) * 2 + 4096,
        (_, None) if told == 0 => u64::from(MAX_FRAME_BYTES),
        _ => u64::from(told),
    };
    limit.min(u64::from(MAX_FRAME_BYTES)) as u32
}

/// `uvc_fixup_video_ctrl`: put right what cameras answer wrongly in
/// `control`, the length of a frame ([`negotiated_frame_limit`]) and a
/// bandwidth of 16 bits that was extended by its sign.
pub fn fixup_control(formats: &[StreamFormat], control: &mut VsProbeCommit) {
    let known = formats
        .iter()
        .filter(|f| f.format_index == control.format_index)
        .any(|f| {
            f.frames
                .iter()
                .any(|m| m.frame_index == control.frame_index)
        });
    if !known {
        control.max_video_frame_size = control.max_video_frame_size.min(MAX_FRAME_BYTES);
        return;
    }
    control.max_video_frame_size = negotiated_frame_limit(formats, control);
    if control.max_payload_transfer_size >> 16 == 0xffff {
        control.max_payload_transfer_size &= 0xffff;
    }
}

/// What the bandwidth of a stream depends on beside its format.
#[derive(Copy, Clone, Debug, Default)]
pub struct Bandwidth {
    /// The most that an alternate setting carries in an interval
    /// (`uvc_streaming::maxpsize`). `None` where there is only one setting, for
    /// a bulk endpoint, which has no such limit.
    pub most: Option<u32>,
    /// The device is on a bus of 480 Mbit/s or more, with 8000 intervals a
    /// second. A slower one has 1000.
    pub high_speed: bool,
    pub quirks: u32,
}

/// `uvc_fixup_video_ctrl`: hold the bandwidth that `control` asks for to what
/// there is, and estimate it for a camera that is known to ask for a wrong one.
pub fn fit_bandwidth(formats: &[StreamFormat], limits: Bandwidth, control: &mut VsProbeCommit) {
    let Some(most) = limits.most else {
        return;
    };
    let mut formats = formats.iter();
    let format = formats.find(|f| f.format_index == control.format_index);
    let frame = format.and_then(|f| {
        let mut frames = f.frames.iter();
        frames.find(|m| m.frame_index == control.frame_index)
    });
    let (Some(format), Some(frame)) = (format, frame) else {
        return;
    };
    if limits.quirks & quirks::FIX_BANDWIDTH != 0 && !format.is_compressed() {
        let first = frame.frame_intervals.first().copied();
        let first = first.or(frame.continuous_min).unwrap_or(1).max(1);
        let interval = match control.frame_interval {
            told @ 100_001.. => told,
            _ => first,
        };
        let bytes = u64::from(negotiated_frame_limit(
            core::slice::from_ref(format),
            control,
        ));
        let intervals = if limits.high_speed { 8000 } else { 1000 };
        // A header takes 12 bytes. Less than 1024 is too little for many
        // cameras.
        let needed = bytes * u64::from(10_000_000 / interval + 1) / intervals + 12;
        control.max_payload_transfer_size = u32::try_from(needed.max(1024)).unwrap_or(u32::MAX);
    }
    control.max_payload_transfer_size = control.max_payload_transfer_size.min(most);
}

fn pixels(frame: &FrameMode) -> u64 {
    u64::from(frame.width) * u64::from(frame.height)
}

/// `UVC_MAX_PACKETS`: how many packets one transfer takes.
const MAX_PACKETS: usize = 32;

/// How much to ask a bulk endpoint with packets of `packet` bytes for at a time
/// (`uvc_alloc_urb_buffers`): a payload of `max_payload` bytes, or as many
/// packets of it as fit in `most` bytes.
pub fn bulk_transfer_len(max_payload: u32, packet: u32, most: usize) -> usize {
    let packet = packet.max(1) as usize;
    let packets = (max_payload as usize).div_ceil(packet);
    let fit = (most / packet).min(MAX_PACKETS);
    packets.min(fit).max(1) * packet
}

/// One streaming alternate setting of the VideoStreaming interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamingAlt {
    pub alt: u8,
    pub endpoint: u8,
    /// Isochronous (`true`) or bulk (`false`).
    pub isoch: bool,
    /// Bytes the endpoint can carry per service interval ([`interval_payload`]), or
    /// the packet of a bulk endpoint.
    pub payload: u32,
}

/// What the payload of a setting depends on beside its descriptors
/// (`usb_endpoint_max_periodic_payload`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    /// The device is at SuperSpeedPlus.
    pub plus: bool,
    /// It is at high speed and its `bcdUSB` is 2.20, which an eUSB2 device with double
    /// bandwidth has (`usb_endpoint_is_hs_isoc_double`).
    pub double: bool,
}

impl Link {
    const PLUS: u32 = 1 << 9;
    const DOUBLE: u32 = 1 << 10;
    /// The bits of [`Link::bits`], none of which is one of [`quirks::DECODING`].
    pub const BITS: u32 = Self::PLUS | Self::DOUBLE;

    /// How the kernel tells a loadable driver of it, with the start of a stream.
    pub fn bits(self) -> u32 {
        let plus = if self.plus { Self::PLUS } else { 0 };
        let double = if self.double { Self::DOUBLE } else { 0 };
        plus | double
    }

    /// What [`Link::bits`] says.
    pub fn from_bits(bits: u32) -> Self {
        Link {
            plus: bits & Self::PLUS != 0,
            double: bits & Self::DOUBLE != 0,
        }
    }
}

/// What the isochronous endpoint whose descriptor is at the start of `rest` carries in
/// a service interval of `link` (`usb_endpoint_max_periodic_payload`): what the companion
/// descriptor behind it says at SuperSpeed, where a burst has several packets, what the
/// one behind that says at SuperSpeedPlus, what the companion of an eUSB2 endpoint with
/// double bandwidth says, and else `wMaxPacketSize` times the transactions of a
/// microframe.
pub fn interval_payload(rest: &[u8], link: Link) -> u32 {
    let [len, _, address, _, low, high, ..] = *rest else {
        return 0;
    };
    let raw = u16::from_le_bytes([low, high]);
    let packet = u32::from(raw & 0x07ff);
    let behind = rest.get(usize::from(len)..).unwrap_or(&[]);
    if raw == 0 && address & 0x80 != 0 && link.double {
        return double_bandwidth(behind);
    }
    let [6..=255, 0x30, burst, attributes, low, high, ..] = *behind else {
        return packet * (1 + u32::from((raw >> 11) & 0x3));
    };
    if link.plus && attributes & 0x80 != 0 {
        let next = behind.get(usize::from(behind[0])..).unwrap_or(&[]);
        if let [8..=255, 0x31, _, _, b0, b1, b2, b3, ..] = *next {
            return u32::from_le_bytes([b0, b1, b2, b3]);
        }
    }
    // `usb_parse_ss_endpoint_companion` holds it to the bursts.
    let bursts = u32::from(attributes & 0x03).min(2) + 1;
    let most = packet * (u32::from(burst.min(15)) + 1) * bursts;
    u32::from(u16::from_le_bytes([low, high])).min(most)
}

/// What the eUSB2 companion says that is in `behind` before the next endpoint or
/// interface (`usb_parse_eusb2_isoc_endpoint_companion`), 0 without one.
fn double_bandwidth(mut behind: &[u8]) -> u32 {
    while let [len, kind, ..] = *behind {
        if matches!(kind, 0x04 | 0x05) {
            break;
        }
        if let [8..=255, 0x12, _, _, b0, b1, b2, b3, ..] = *behind {
            return u32::from_le_bytes([b0, b1, b2, b3]);
        }
        behind = behind.get(usize::from(len.max(2))..).unwrap_or(&[]);
    }
    0
}

/// What `uvc_video_start_transfer` has the log say of the setting `chosen` for a stream
/// that the camera wants `required` bytes in an interval for.
pub fn tell_choice(host: &impl Host, required: u32, chosen: Option<&StreamingAlt>) {
    if chosen.is_some_and(|alt| !alt.isoch) {
        return;
    }
    if required == 0 {
        tell!(
            host,
            Video,
            "Device requested null bandwidth, defaulting to lowest"
        );
    } else {
        tell!(host, Video, "Device requested {required} B/frame bandwidth");
    }
    match chosen {
        Some(alt) => tell!(
            host,
            Video,
            "Selecting alternate setting {} ({} B/frame bandwidth)",
            alt.alt,
            alt.payload
        ),
        None => tell!(
            host,
            Video,
            "No fast enough alt setting for requested bandwidth"
        ),
    }
}

/// Every alternate setting of interface `vs_iface` that carries an IN
/// isochronous or bulk endpoint, in descriptor order, with what it carries on `link`.
pub fn streaming_alts(config: &[u8], vs_iface: u8, link: Link) -> Vec<StreamingAlt> {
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
                        out.push(StreamingAlt {
                            alt,
                            endpoint: address,
                            isoch: kind == 1,
                            payload: if kind == 1 {
                                interval_payload(&config[offset..], link)
                            } else {
                                u32::from(raw & 0x07ff)
                            },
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

/// Whether interface `vs_iface` has a single setting. Such a stream begins and ends
/// without SET_INTERFACE (`uvc_video_start_transfer`, `uvc_video_stop_streaming`).
pub fn one_setting(config: &[u8], vs_iface: u8) -> bool {
    let mut settings = 0usize;
    let mut rest = config;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        if len < 2 || len > rest.len() {
            break;
        }
        settings += usize::from(kind == 0x04 && len >= 9 && rest[2] == vs_iface);
        rest = &rest[len..];
    }
    settings == 1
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
    fn the_link_goes_to_a_module_and_back() {
        assert_eq!(Link::BITS & quirks::DECODING, 0);
        for (plus, double) in [(false, false), (true, false), (false, true)] {
            let link = Link { plus, double };
            assert_eq!(Link::from_bits(quirks::DECODING | link.bits()), link);
        }
    }

    #[test]
    fn alternates_carry_the_high_bandwidth_multiplier() {
        let alts = streaming_alts(&camera(), 1, Link::default());
        let payloads: Vec<(u8, u32)> = alts.iter().map(|a| (a.alt, a.payload)).collect();
        assert_eq!(payloads, [(1, 512), (2, 3072), (3, 1024)]);
        assert!(alts.iter().all(|a| a.isoch && a.endpoint == 0x81));
    }

    #[test]
    fn least_bandwidth_alternate_that_fits() {
        let alts = streaming_alts(&camera(), 1, Link::default());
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
    fn answers_are_corrected() {
        let f = formats();
        let mut control = VsProbeCommit {
            format_index: 1,
            frame_index: 2,
            max_video_frame_size: 1000,
            max_payload_transfer_size: 0xffff_f000,
            ..Default::default()
        };
        fixup_control(&f, &mut control);
        assert_eq!(control.max_video_frame_size, 320 * 240 * 2);
        assert_eq!(control.max_payload_transfer_size, 0xf000);
        // The size of a compressed frame is the camera's to say.
        control.format_index = 2;
        control.frame_index = 1;
        fixup_control(&f, &mut control);
        assert_eq!(control.max_video_frame_size, 320 * 240 * 2);
        // A frame that the camera does not describe.
        control.frame_index = 9;
        control.max_video_frame_size = u32::MAX;
        fixup_control(&f, &mut control);
        assert_eq!(control.max_video_frame_size, MAX_FRAME_BYTES);
    }
}
