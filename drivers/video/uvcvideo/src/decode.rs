// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! From the transfers of a camera to the frames that its node delivers.
//!
//! Both camera drivers use this. Every frame that the camera begins has a
//! number, whether it can be delivered or not, so a gap between two numbers
//! says that frames were lost. A frame that is damaged (the camera says so, a
//! packet of it was lost, it does not fit its buffer, or an uncompressed one is
//! not as long as its picture) is delivered, and says that it is.
//!
//! Linux reference (v7.4): `drivers/media/usb/uvc/uvc_video.c`,
//! `uvc_video_decode_start`, `uvc_video_decode_data`, `uvc_video_decode_end`,
//! `uvc_video_decode_isoc`, `uvc_video_decode_bulk` and
//! `uvc_video_validate_buffer`; `uvc_queue.c`, `uvc_queue_buffer_complete`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::clock::{Clock, Host};
use crate::commit::VsProbeCommit;
use crate::messages::{tell, Packets, Totals};
use crate::negotiate::negotiated_frame_limit;
use crate::payload::{
    append_within, ReassemblyConfig, BFH_EOF, BFH_ERR, BFH_FID, BFH_PTS, BFH_SCR, FRAMING_EOF,
    FRAMING_FID,
};
use crate::quirks;
use crate::streaming::{PixelFmt, StreamFormat};

/// The parameter `hwtimestamps`: a frame has the time that the camera's clock
/// says, not that of the first packet.
pub static HW_TIMESTAMPS: AtomicBool = AtomicBool::new(false);
/// The parameter `clock`: the host stamps frames by `CLOCK_REALTIME`, not by
/// `CLOCK_MONOTONIC`.
pub static REAL_TIME: AtomicBool = AtomicBool::new(false);
/// The parameter `nodrop`: a damaged frame is delivered, not left out.
pub static NO_DROP: AtomicBool = AtomicBool::new(true);

/// What the parameter `clock` makes of `name` (`uvc_clock_param_set`): whether
/// that is `CLOCK_REALTIME`. `None` if there is no such clock here.
pub fn parse_clock(name: &str) -> Option<bool> {
    let bare = match name.get(..6) {
        Some(prefix) if prefix.eq_ignore_ascii_case("clock_") => name.get(6..)?,
        _ => name,
    };
    if bare.eq_ignore_ascii_case("monotonic") {
        Some(false)
    } else {
        bare.eq_ignore_ascii_case("realtime").then_some(true)
    }
}

/// A frame as the camera sent it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub data: Vec<u8>,
    /// How many frames the camera began before this one. 0 for those of an iSight.
    pub sequence: u32,
    /// When it was captured, by the clock of the parameter `clock` in
    /// nanoseconds.
    pub timestamp: u64,
    /// `V4L2_BUF_FLAG_ERROR`.
    pub damaged: bool,
}

/// What a stream's frames look like.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DecoderConfig {
    /// How long a frame gets, and what ends a segment of a stream-based format.
    pub bounds: ReassemblyConfig,
    /// How long every frame is, if the format is not a compressed one.
    pub frame_bytes: Option<u32>,
    /// `dwMaxPayloadTransferSize`. A payload may take several bulk transfers,
    /// and it is over when it has this many bytes.
    pub max_payload: u32,
    /// Those of [`quirks::DECODING`] that the camera has.
    pub quirks: u32,
}

impl DecoderConfig {
    /// For the stream that the camera is committed to.
    pub fn for_stream(formats: &[StreamFormat], control: &VsProbeCommit, quirks: u32) -> Self {
        let mut formats_of = formats
            .iter()
            .filter(|f| f.format_index == control.format_index);
        let format = formats_of.next();
        let pixels = format.map(|f| f.pixel_fmt);
        let bounds = ReassemblyConfig {
            max_frame_size: negotiated_frame_limit(formats, control),
            stream_based: pixels == Some(PixelFmt::StreamBased),
            framing_info: control.framing_info,
        };
        let raw = format.is_some_and(|f| !f.is_compressed());
        DecoderConfig {
            bounds,
            frame_bytes: raw.then_some(bounds.max_frame_size),
            max_payload: control.max_payload_transfer_size,
            quirks: match pixels {
                Some(PixelFmt::Mjpeg) => quirks & quirks::DECODING,
                _ => quirks & quirks::DECODING & !quirks::MJPEG_NO_EOF,
            },
        }
    }

    /// Frames go into buffers of `len` bytes at most, 0 if that is not known.
    pub fn within(mut self, len: u32) -> Self {
        if len != 0 && !self.bounds.stream_based {
            self.bounds.max_frame_size = len;
        }
        self
    }
}

/// The payload that the next bulk transfer goes on with.
#[derive(Debug, Default)]
struct BulkPayload {
    /// `bmHeaderInfo`, once the payload has begun.
    flags: Option<u8>,
    /// Its header is broken, or it belongs to no frame.
    skip: bool,
    len: u32,
    /// Something came after its header.
    filled: bool,
}

/// Puts the frames of one stream together (`struct uvc_streaming`).
#[derive(Debug)]
pub struct Decoder {
    config: DecoderConfig,
    /// The FID of the last payload. There is none before the first.
    last_fid: Option<bool>,
    sequence: u32,
    /// The frame that is under way, or what is known of the next.
    frame: Frame,
    /// It has begun (`UVC_BUF_STATE_ACTIVE`).
    active: bool,
    /// It has all that it can hold (`UVC_BUF_STATE_READY`).
    full: bool,
    pts: Option<u32>,
    clock: Clock,
    /// The source clock of the last header that had one.
    last_scr: Option<[u8; 6]>,
    bulk: BulkPayload,
    /// What the packets since the last frame began were like, and all before them.
    packets: Packets,
    totals: Totals,
}

impl Decoder {
    pub fn new(config: DecoderConfig) -> Self {
        Decoder {
            config,
            last_fid: None,
            // The first frame is number 0.
            sequence: u32::MAX,
            frame: Frame::default(),
            active: false,
            full: false,
            pts: None,
            clock: Clock::new(),
            last_scr: None,
            bulk: BulkPayload::default(),
            packets: Packets::default(),
            totals: Totals::new(),
        }
    }

    /// What the stream has come to so far (`uvc_streaming::stats`).
    pub fn totals(&self) -> &Totals {
        &self.totals
    }

    /// A packet of an isochronous endpoint, which is a payload. `done` is given
    /// each frame that ends with it: the one before it and its own. The header is
    /// the host's ([`Host::header`]) between the two.
    pub fn packet(&mut self, packet: &[u8], host: &impl Host, done: &mut impl FnMut(Frame)) {
        if self.is_isight() {
            self.isight(packet, host, done);
            return;
        }
        if let Some((flags, data)) = self.begin(packet, host, done) {
            self.append(data, host);
            self.end(flags, data.is_empty(), host, done);
        }
    }

    fn is_isight(&self) -> bool {
        self.config.quirks & quirks::BUILTIN_ISIGHT != 0
    }

    /// `isight_decode`: the cameras that Apple built into its computers have one
    /// header for a picture, in a packet of its own, and nothing but data in the
    /// others. A picture ends with the next header or when its buffer is full. It
    /// has neither a number nor a time: both are 0, as in any buffer that is
    /// queued. Such a header tells the metadata node nothing.
    fn isight(&mut self, packet: &[u8], host: &impl Host, done: &mut impl FnMut(Frame)) {
        const MARK: [u8; 12] = [
            0x11, 0x22, 0x33, 0x44, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xfa, 0xce,
        ];
        let marked = |at: usize| packet.get(at..at + MARK.len()) == Some(&MARK[..]);
        // There may be one byte more before the header.
        if marked(2) || marked(3) {
            tell!(host, Frame, "iSight header found");
            if !self.frame.data.is_empty() {
                self.finish(host, done);
            }
            self.active = true;
            return;
        }
        if !self.active {
            tell!(host, Frame, "Dropping packet (out of sync)");
            return;
        }
        let limit = self.config.bounds.frame_limit();
        let room = limit.saturating_sub(self.frame.data.len());
        let taken = packet.get(..room).unwrap_or(packet);
        self.frame.damaged |= !append_within(&mut self.frame.data, taken, limit);
        if packet.len() >= room {
            tell!(host, Frame, "Frame complete (overflow)");
            self.finish(host, done);
        }
    }

    /// The controller lost a packet, so the frame lacks something.
    pub fn lost(&mut self) {
        // Of an iSight nobody knows what was in it.
        self.frame.damaged |= !self.is_isight();
    }

    /// The answer to a bulk transfer of `asked` bytes. A shorter one ends the
    /// payload.
    pub fn transfer(
        &mut self,
        data: &[u8],
        asked: usize,
        host: &impl Host,
        done: &mut impl FnMut(Frame),
    ) {
        if data.is_empty() && self.bulk.flags.is_none() {
            return;
        }
        self.bulk.len = self.bulk.len.saturating_add(data.len() as u32);
        let mut rest = data;
        if self.bulk.flags.is_none() && !self.bulk.skip {
            match self.begin(data, host, done) {
                Some((flags, data)) => {
                    self.bulk.flags = Some(flags);
                    rest = data;
                }
                None => self.bulk.skip = true,
            }
        }
        if self.bulk.flags.is_some() {
            self.bulk.filled |= !rest.is_empty();
            self.append(rest, host);
        }
        if data.len() < asked || self.bulk.len >= self.config.max_payload {
            let payload = core::mem::take(&mut self.bulk);
            if let Some(flags) = payload.flags {
                self.end(flags, !payload.filled, host, done);
            }
        }
    }

    /// `uvc_video_decode_start`: read the header of `payload`, and answer its
    /// flags and what follows it. `None` if that belongs to no frame.
    fn begin<'p>(
        &mut self,
        payload: &'p [u8],
        host: &impl Host,
        done: &mut impl FnMut(Frame),
    ) -> Option<(u8, &'p [u8])> {
        let (header, flags, data) = match *payload {
            [header, flags, ..] if header >= 2 && usize::from(header) <= payload.len() => {
                (header, flags, &payload[usize::from(header)..])
            }
            _ => {
                self.packets.invalid();
                return None;
            }
        };
        let bounds = self.config.bounds;
        let fid = flags & BFH_FID != 0;
        let mut begins = if !bounds.stream_based || bounds.framing_info & FRAMING_FID != 0 {
            self.last_fid != Some(fid)
        } else {
            false
        };
        // The next frame begins, and what the camera sent of the last one is
        // all there is: it may not mark an end, or that packet was lost.
        if begins && !self.frame.data.is_empty() {
            tell!(host, Frame, "Frame complete (FID bit toggled)");
            self.finish(host, done);
        }
        // This camera marks no end, but a picture begins with an SOI.
        let quirks = self.config.quirks;
        if quirks & quirks::MJPEG_NO_EOF != 0
            && !self.frame.data.is_empty()
            && data.starts_with(&[0xff, 0xd8])
        {
            self.frame.damaged = true;
            self.finish(host, done);
            begins = true;
        }
        // Only the segments of a stream follow each other without a mark.
        begins |= bounds.stream_based && !self.active;
        if begins {
            self.sequence = self.sequence.wrapping_add(1);
            // Before the first frame there is nothing to tell.
            if self.sequence != 0 {
                let packets = core::mem::take(&mut self.packets);
                self.totals.add(&packets);
                tell!(host, Stats, "frame {} stats: {packets}", self.sequence);
            }
            self.frame.sequence = self.sequence;
            self.frame.timestamp = host.now();
        }
        let empty = self.frame.data.is_empty();
        let steady = quirks & quirks::INVALID_DEVICE_SOF == 0;
        let pts = self.clock.learn(payload, empty, steady, host);
        self.pts = pts.or(self.pts);
        self.packets.add(payload, &mut self.totals);
        if flags & BFH_ERR != 0 {
            tell!(host, Frame, "Marking buffer as bad (error bit set)");
            self.frame.damaged = true;
        }
        self.last_fid = Some(fid);
        if !self.active {
            // The rest of a frame that is over already.
            if !begins {
                tell!(host, Frame, "Dropping payload (out of sync)");
                if flags & BFH_EOF != 0 {
                    self.expect_next();
                }
                return None;
            }
            self.active = true;
        }
        if let Some(header) = payload.get(..usize::from(header)) {
            if self.is_news(header) {
                host.header(header);
            }
        }
        Some((flags, data))
    }

    /// What `uvc_video_decode_meta` looks at first: a header with nothing but
    /// the standard part tells something only if its source clock is another
    /// one than that of the last.
    fn is_news(&mut self, header: &[u8]) -> bool {
        let pts = if header[1] & BFH_PTS != 0 { 4 } else { 0 };
        let scr = if header[1] & BFH_SCR != 0 { 6 } else { 0 };
        let standard = 2 + pts + scr;
        if header.len() < standard {
            return false;
        }
        let clock: Option<[u8; 6]> = header[2 + pts..standard].try_into().ok();
        let same = clock.is_none() || clock == self.last_scr;
        self.last_scr = clock.or(self.last_scr);
        header.len() > standard || !same
    }

    /// `uvc_video_decode_data`.
    fn append(&mut self, data: &[u8], host: &impl Host) {
        let bounds = self.config.bounds;
        let limit = bounds.frame_limit();
        let room = limit.saturating_sub(self.frame.data.len());
        let taken = data.get(..room).unwrap_or(data);
        // Without memory for them these bytes are lost.
        self.frame.damaged |= !append_within(&mut self.frame.data, taken, limit);
        if data.len() > room {
            tell!(host, Frame, "Frame complete (overflow)");
            self.frame.damaged |= !bounds.stream_based;
            self.full = true;
        }
        self.full |= bounds.stream_based && self.frame.data.len() >= limit;
    }

    /// `uvc_video_decode_end`. The payload may be `empty` but for its header.
    fn end(&mut self, flags: u8, empty: bool, host: &impl Host, done: &mut impl FnMut(Frame)) {
        let bounds = self.config.bounds;
        let marks = !bounds.stream_based || bounds.framing_info & FRAMING_EOF != 0;
        let marked = marks && flags & BFH_EOF != 0;
        let marked = marked && !self.frame.data.is_empty();
        if marked {
            tell!(host, Frame, "Frame complete (EOF found)");
            if empty {
                tell!(host, Frame, "EOF in empty payload");
            }
            self.expect_next();
        }
        if self.full || marked {
            self.finish(host, done);
        }
    }

    /// For a camera whose FID does not toggle, the frame after an EOF is the
    /// next one all the same.
    fn expect_next(&mut self) {
        if self.config.quirks & quirks::STREAM_NO_FID != 0 {
            self.last_fid = self.last_fid.map(|fid| !fid);
        }
    }

    /// `uvc_video_next_buffers`: hand the frame over and wait for the next.
    fn finish(&mut self, host: &impl Host, done: &mut impl FnMut(Frame)) {
        let mut frame = core::mem::take(&mut self.frame);
        let pts = self.pts.take();
        self.active = false;
        self.full = false;
        let len = frame.data.len();
        let wanted = self.config.frame_bytes.filter(|_| !self.is_isight());
        frame.damaged |= wanted.is_some_and(|wanted| wanted as usize != len);
        if frame.damaged {
            if !NO_DROP.load(Ordering::Relaxed) {
                return;
            }
        } else if HW_TIMESTAMPS.load(Ordering::Relaxed) {
            let stamped = frame.timestamp;
            let time = pts.and_then(|pts| self.clock.time_of(pts, stamped, host));
            frame.timestamp = time.unwrap_or(stamped);
        }
        done(frame);
    }
}
