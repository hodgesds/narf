// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When a frame was captured, by the camera's own clock.
//!
//! A camera stamps its frames (PTS) with a clock of its own, and tells in the
//! payload headers (SCR) what that clock said at which USB frame. The host
//! knows when that USB frame was, so the two clocks can be compared. The host's
//! time of a frame's first packet is used instead unless `hwtimestamps` is set.
//!
//! Linux reference (v7.4): `drivers/media/usb/uvc/uvc_video.c`,
//! `uvc_video_clock_decode`, `uvc_video_clock_add_sample`,
//! `uvc_video_clock_host_sof` and `uvc_video_clock_update`.

use alloc::vec::Vec;
use core::fmt;

use crate::messages::Flag;
use crate::payload::{BFH_PTS, BFH_SCR};

/// What a decoder asks of the host that a packet arrives at.
pub trait Host {
    /// What the clock that stamps frames says, in nanoseconds
    /// (`uvc_video_get_time`).
    fn now(&self) -> u64;
    /// The number of the current USB frame, as far as the controller counts
    /// (`usb_get_current_frame_number`). `None` if it does not tell.
    fn frame_number(&self) -> Option<u16>;
    /// The payload with the header `header` belongs to the frame that is under
    /// way (`uvc_video_decode_meta`).
    fn header(&self, _header: &[u8]) {}
    /// Whether the log is told of the steps that `flag` is for (`uvc_dbg_param`).
    fn traces(&self, _flag: Flag) -> bool {
        false
    }
    /// One line for the log, behind the name of the camera if it is `named`.
    fn say(&self, _named: bool, _line: fmt::Arguments<'_>) {}
}

/// A number with 16 bits behind the point, as `%llu.%06llu` has it.
struct Fixed(u64);

impl fmt::Display for Fixed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let behind = (self.0 & 0xffff) * 1_000_000 / 65536;
        write!(f, "{}.{behind:06}", self.0 >> 16)
    }
}

/// How many samples a clock keeps (`uvc_clock::size`).
const SAMPLES: usize = 32;
/// `UVC_MIN_HW_TIMESTAMP_DIFF`: how many USB frames, of a millisecond each,
/// the samples have to be apart until there are [`SAMPLES`] of them.
const MIN_FRAMES: u16 = 100;
/// USB frame numbers have 11 bits.
const FRAME_MASK: u16 = 2047;
/// A USB frame number with 16 bits behind the point.
const TURN: u32 = 2048 << 16;
const SECOND: u32 = 1_000_000_000;

/// `struct uvc_clock_sample`.
#[derive(Copy, Clone, Debug)]
struct Sample {
    /// The camera's clock, and the USB frame that it was read in.
    clock: u32,
    device_frame: u16,
    /// The same moment as the host sees it.
    host_frame: u16,
    host_time: u64,
}

impl Sample {
    /// `uvc_video_clock_host_sof`: controllers count fewer than 11 bits of a
    /// frame number, and the camera's is near it.
    fn full_host_frame(&self) -> u16 {
        let delta = (self.host_frame.wrapping_sub(self.device_frame) & 255) as u8 as i8;
        self.device_frame.wrapping_add_signed(i16::from(delta)) & FRAME_MASK
    }
}

/// The camera's clock beside the host's (`struct uvc_clock`).
#[derive(Debug)]
pub struct Clock {
    samples: Vec<Sample>,
    /// Where the next sample goes, and how many of the last ones count.
    head: usize,
    count: usize,
    /// Where the frame number began again at 0.
    overflow: Option<usize>,
    last_frame: u16,
    last_raw: u16,
    /// What the camera's count of USB frames is behind the host's.
    offset: Option<u16>,
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    /// `uvc_video_clock_reset`.
    pub const fn new() -> Self {
        Clock {
            samples: Vec::new(),
            head: 0,
            count: 0,
            overflow: None,
            last_frame: u16::MAX,
            last_raw: u16::MAX,
            offset: None,
        }
    }

    /// `uvc_video_clock_decode`: learn from the header of `packet`, and answer
    /// the frame's PTS if it has one. `empty` says that nothing of the frame
    /// came before this packet, and `steady` that the camera counts the USB
    /// frames as it should.
    pub fn learn(
        &mut self,
        packet: &[u8],
        empty: bool,
        steady: bool,
        host: &impl Host,
    ) -> Option<u32> {
        let flags = *packet.get(1)?;
        let word = |at: usize| {
            let bytes = packet.get(at..at + 4)?;
            Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        };
        let (pts_len, scr_len) = (
            if flags & BFH_PTS != 0 { 4 } else { 0 },
            if flags & BFH_SCR != 0 { 6 } else { 0 },
        );
        let header = 2 + pts_len + scr_len;
        if packet.len() < header {
            return None;
        }
        let pts = if pts_len != 0 { word(2) } else { None };
        if scr_len == 0 {
            return pts;
        }
        let raw = u16::from_le_bytes([packet[header - 2], packet[header - 1]]) & FRAME_MASK;
        if self.last_raw == raw {
            return pts;
        }
        self.last_raw = raw;
        let clock = word(header - 6)?;
        // Some cameras send an SCR of zeros until there is data.
        if empty && packet.len() == header && clock == 0 && raw == 0 {
            return pts;
        }
        let Some(host_frame) = host.frame_number() else {
            return pts;
        };
        let raw = if steady { raw } else { host_frame };
        // A camera may count the frames itself, from where it likes. A small
        // difference is the time that the packet took.
        let offset = *self
            .offset
            .get_or_insert_with(|| match host_frame.wrapping_sub(raw) & 255 {
                delta @ 10.. => delta,
                _ => 0,
            });
        let device_frame = raw.wrapping_add(offset) & FRAME_MASK;
        let apart = device_frame.wrapping_sub(self.last_frame) & FRAME_MASK;
        if apart <= MIN_FRAMES / SAMPLES as u16 {
            return pts;
        }
        self.add(Sample {
            clock,
            device_frame,
            host_frame,
            host_time: host.now(),
        });
        self.last_frame = device_frame;
        pts
    }

    /// `uvc_video_clock_add_sample`.
    fn add(&mut self, sample: Sample) {
        if self.overflow == Some(self.head) {
            self.overflow = None;
        }
        if self.count > 0 && self.last_frame > sample.device_frame {
            // The samples hold one turn of the frame number at most.
            if let Some(overflow) = self.overflow {
                self.count = (self.head + SAMPLES - overflow) % SAMPLES;
            }
            self.overflow = Some(self.head);
        }
        if let Some(place) = self.samples.get_mut(self.head) {
            *place = sample;
        } else if self.samples.try_reserve(1).is_ok() {
            self.samples.push(sample);
        } else {
            // No memory: go on with what there is.
            return;
        }
        self.head = (self.head + 1) % SAMPLES;
        self.count = (self.count + 1).min(SAMPLES);
    }

    /// `uvc_video_clock_update`: when, by the host's clock, the camera's one
    /// said `pts`. `None` as long as too little is known of it. What a camera
    /// says is taken as it is, so the arithmetic wraps. `stamped` is the time that the
    /// frame has until then, which only the log is told.
    pub fn time_of(&self, pts: u32, stamped: u64, host: &impl Host) -> Option<u64> {
        if self.count < 2 {
            return None;
        }
        let first = self
            .samples
            .get((self.head + SAMPLES - self.count) % SAMPLES)?;
        let last = self.samples.get((self.head + SAMPLES - 1) % SAMPLES)?;

        // From the camera's clock to a USB frame.
        let base = pts.wrapping_sub(1 << 31);
        let x1 = first.clock.wrapping_sub(base);
        let x2 = last.clock.wrapping_sub(base);
        if x1 == x2 {
            return None;
        }
        let fixed = |frame: u16| (u32::from(frame) + 2048) << 16;
        let y1 = fixed(first.device_frame);
        let mut y2 = fixed(last.device_frame);
        if y2 < y1 {
            y2 += TURN;
        }
        if self.count != SAMPLES && y2 - y1 < u32::from(MIN_FRAMES) << 16 {
            return None;
        }
        let y = (u64::from(y2 - y1) << 31)
            .wrapping_add(u64::from(y1).wrapping_mul(u64::from(x2)))
            .wrapping_sub(u64::from(y2).wrapping_mul(u64::from(x1)));
        let y = y / u64::from(x2.wrapping_sub(x1));
        let mut frame = y as u32;
        if host.traces(Flag::Clock) {
            host.say(
                true,
                format_args!(
                    "PTS {pts} y {} SOF {} (x1 {x1} x2 {x2} y1 {y1} y2 {y2} SOF offset {})",
                    Fixed(y),
                    Fixed(u64::from(frame)),
                    self.offset.unwrap_or(u16::MAX)
                ),
            );
        }

        // From the USB frame to the host's clock.
        let x1 = fixed(first.full_host_frame());
        let mut x2 = fixed(last.full_host_frame());
        if x2 < x1 {
            x2 += TURN;
        }
        if x1 == x2 {
            return None;
        }
        let y1 = u64::from(SECOND);
        let y2 = last
            .host_time
            .wrapping_sub(first.host_time)
            .wrapping_add(y1);
        // The two may have turned at slightly different times.
        let mean = (x1 + x2) / 2;
        if mean - TURN / 2 > frame {
            frame = frame.wrapping_add(TURN);
        } else if frame > mean + TURN / 2 {
            frame = frame.wrapping_sub(TURN);
        }
        let y = y2
            .wrapping_sub(y1)
            .wrapping_mul(u64::from(frame))
            .wrapping_add(y1.wrapping_mul(u64::from(x2)))
            .wrapping_sub(y2.wrapping_mul(u64::from(x1)));
        let y = y / u64::from(x2 - x1);
        let time = first.host_time.wrapping_add(y).wrapping_sub(y1);
        if host.traces(Flag::Clock) {
            host.say(
                true,
                format_args!(
                    "SOF {} y {y} ts {time} buf ts {stamped} (x1 {x1}/{}/{} x2 {x2}/{}/{} \
                     y1 {y1} y2 {y2})",
                    Fixed(u64::from(frame)),
                    first.host_frame,
                    first.device_frame,
                    last.host_frame,
                    last.device_frame
                ),
            );
        }
        Some(time)
    }
}
