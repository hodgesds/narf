// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the parameter `trace` has a camera driver tell the log: the bits of the
//! parameter, and what the packets of a frame were like. Both drivers use this. Each
//! has a way of its own to the log, which its [`Host`](crate::clock::Host) knows. What
//! the frames of a stream come to ([`Totals`]) is for the file `stats` in debugfs.
//!
//! Linux reference (v7.4): `drivers/media/usb/uvc/uvcvideo.h`, `uvc_dbg`;
//! `uvc_video.c`, `uvc_video_stats_decode`, `uvc_video_stats_update` and
//! `uvc_video_stats_dump`.

use core::fmt;

use crate::payload::{BFH_ERR, BFH_PTS, BFH_SCR};

/// A bit of the parameter (`UVC_DBG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Flag {
    Probe = 1 << 0,
    Descr = 1 << 1,
    Control = 1 << 2,
    Format = 1 << 3,
    Calls = 1 << 5,
    Frame = 1 << 7,
    Status = 1 << 9,
    Video = 1 << 10,
    Stats = 1 << 11,
    Clock = 1 << 12,
}

/// `uvc_dbg` for what both drivers do: `$host` tells the log, if the parameter has the
/// flag.
macro_rules! tell {
    ($host:expr, $flag:ident, $($arg:tt)*) => {
        if $host.traces($crate::messages::Flag::$flag) {
            $host.say(false, ::core::format_args!($($arg)*));
        }
    };
}
pub(crate) use tell;

/// The packets of one frame (`struct uvc_stats_frame`), which the log has in one line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packets {
    /// The bytes behind the headers.
    size: u32,
    /// The place of the first packet that has some.
    first_data: u32,
    count: u32,
    empty: u32,
    invalid: u32,
    errors: u32,
    pts_count: u32,
    /// How often the PTS changed within the frame, and the packet where it last did.
    pts_changes: u32,
    last_pts_change: u32,
    /// The first packet with data has a PTS, or one before it.
    initial_pts: bool,
    early_pts: bool,
    pts: u32,
    scr_count: u32,
    scr_changes: u32,
    scr_frame: u16,
    scr_clock: u32,
}

/// One more. A camera may never begin another frame.
fn count(of: &mut u32) {
    *of = of.saturating_add(1);
}

impl Packets {
    /// A payload whose header cannot be read.
    pub(crate) fn invalid(&mut self) {
        count(&mut self.invalid);
    }

    /// `uvc_video_stats_decode`: the payload `data` belongs to the frame, which is one of
    /// the stream with the `totals`.
    pub(crate) fn add(&mut self, data: &[u8], totals: &mut Totals) {
        let &[told, flags, ..] = data else {
            return;
        };
        let (has_pts, has_scr) = (flags & BFH_PTS != 0, flags & BFH_SCR != 0);
        let scr_at = if has_pts { 6 } else { 2 };
        let header = if has_scr { scr_at + 6 } else { scr_at };
        if data.len() < header || usize::from(told) < header {
            self.invalid();
            return;
        }
        let word = |at: usize| {
            let bytes = data.get(at..at + 4).and_then(|b| b.try_into().ok());
            bytes.map_or(0, u32::from_le_bytes)
        };
        let filled = data.len() > header;
        if has_pts {
            if self.pts_count != 0 && self.pts != word(2) {
                count(&mut self.pts_changes);
                self.last_pts_change = self.count;
            }
            count(&mut self.pts_count);
            self.pts = word(2);
        }
        if self.size == 0 {
            if filled {
                self.initial_pts = has_pts;
                self.first_data = self.count;
            } else if has_pts {
                self.early_pts = true;
            }
        }
        if has_scr {
            if self.scr_count != 0 && self.scr_clock != word(scr_at) {
                count(&mut self.scr_changes);
            }
            self.scr_clock = word(scr_at);
            self.scr_frame = u16::from_le_bytes([data[scr_at + 4], data[scr_at + 5]]);
            totals.usb_frame(self.scr_count == 0, self.scr_frame);
            count(&mut self.scr_count);
        }
        let bytes = u32::try_from(data.len() - header).unwrap_or(u32::MAX);
        self.size = self.size.saturating_add(bytes);
        count(&mut self.count);
        totals.begun = 1;
        if !filled {
            count(&mut self.empty);
        }
        if flags & BFH_ERR != 0 {
            count(&mut self.errors);
        }
    }
}

/// The line of `uvc_video_stats_update`, but for the number of the frame.
impl fmt::Display for Packets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let not = |there: bool| if there { "" } else { "!" };
        write!(
            f,
            "{}/{}/{} packets, {}/{}/{} pts ({}early {}initial), {}/{} scr, \
             last pts/stc/sof {}/{}/{}",
            self.first_data,
            self.count - self.empty,
            self.count,
            self.pts_changes,
            self.last_pts_change,
            self.pts_count,
            not(self.early_pts),
            not(self.initial_pts),
            self.scr_changes,
            self.scr_count,
            self.pts,
            self.scr_clock,
            self.scr_frame
        )
    }
}

/// How many numbers [`Totals::words`] has.
pub const TOTALS: usize = 15;

/// The frames of a stream since it started (`struct uvc_stats_stream`), but for the
/// times, which the kernel takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    frames: u32,
    packets: u32,
    empty: u32,
    errors: u32,
    invalid: u32,
    /// The frames whose PTS comes before their data, with their first data, and that had
    /// one PTS from there on.
    pts_early: u32,
    pts_initial: u32,
    pts_constant: u32,
    /// The frames with an SCR for each packet that has data, and with another clock in
    /// each of them.
    scr_count_ok: u32,
    scr_diffs_ok: u32,
    /// How many USB frames went by, as the camera counts them: the last one, the least and
    /// the greatest.
    sof_count: u32,
    sof: u32,
    min_sof: u32,
    max_sof: u32,
    /// 1 once there was a packet.
    begun: u32,
}

impl Totals {
    /// `uvc_video_stats_start`. A stream that never started has zeroes alone.
    pub fn new() -> Self {
        Totals {
            min_sof: 2048,
            ..Default::default()
        }
    }

    /// A camera reads the USB frame `sof`, for the `first` time in the video frame that is
    /// under way.
    fn usb_frame(&mut self, first: bool, sof: u16) {
        let sof = u32::from(sof);
        if self.frames > 0 || !first {
            let more = sof.wrapping_sub(self.sof) % 2048;
            self.sof_count = self.sof_count.wrapping_add(more);
        }
        self.sof = sof;
        self.min_sof = self.min_sof.min(sof);
        self.max_sof = self.max_sof.max(sof);
    }

    /// `uvc_video_stats_update`: a frame has ended, with these packets.
    pub(crate) fn add(&mut self, frame: &Packets) {
        let more = |of: &mut u32, by: u32| *of = of.wrapping_add(by);
        more(&mut self.frames, 1);
        more(&mut self.packets, frame.count);
        more(&mut self.empty, frame.empty);
        more(&mut self.errors, frame.errors);
        more(&mut self.invalid, frame.invalid);
        more(&mut self.pts_early, u32::from(frame.early_pts));
        more(&mut self.pts_initial, u32::from(frame.initial_pts));
        let constant = frame.last_pts_change <= frame.first_data;
        more(&mut self.pts_constant, u32::from(constant));
        let each = frame.scr_count >= frame.count - frame.empty;
        more(&mut self.scr_count_ok, u32::from(each));
        let differ = frame.scr_changes.wrapping_add(1) == frame.scr_count;
        more(&mut self.scr_diffs_ok, u32::from(differ));
    }

    /// Whether there was a packet since the stream started.
    pub fn has_begun(&self) -> bool {
        self.begun != 0
    }

    /// `scr_sof_count`
    pub fn usb_frames(&self) -> u32 {
        self.sof_count
    }

    /// The numbers one after the other, for the way from the loadable driver to the kernel.
    pub fn words(&self) -> [u32; TOTALS] {
        [
            self.frames,
            self.packets,
            self.empty,
            self.errors,
            self.invalid,
            self.pts_early,
            self.pts_initial,
            self.pts_constant,
            self.scr_count_ok,
            self.scr_diffs_ok,
            self.sof_count,
            self.sof,
            self.min_sof,
            self.max_sof,
            self.begun,
        ]
    }

    /// What has these [`Self::words`].
    pub fn from_words(words: [u32; TOTALS]) -> Self {
        let [frames, packets, empty, errors, invalid, rest @ ..] = words;
        let [pts_early, pts_initial, pts_constant, scr_count_ok, scr_diffs_ok, rest @ ..] = rest;
        let [sof_count, sof, min_sof, max_sof, begun] = rest;
        Totals {
            frames,
            packets,
            empty,
            errors,
            invalid,
            pts_early,
            pts_initial,
            pts_constant,
            scr_count_ok,
            scr_diffs_ok,
            sof_count,
            sof,
            min_sof,
            max_sof,
            begun,
        }
    }
}

/// The text of `uvc_video_stats_dump` up to the frequency, which depends on the times.
impl fmt::Display for Totals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "frames:  {}\npackets: {}\nempty:   {}\nerrors:  {}\ninvalid: {}\n\
             pts: {} early, {} initial, {} ok\nscr: {} count ok, {} diff ok\n\
             sof: {} <= sof <= {}, ",
            self.frames,
            self.packets,
            self.empty,
            self.errors,
            self.invalid,
            self.pts_early,
            self.pts_initial,
            self.pts_constant,
            self.scr_count_ok,
            self.scr_diffs_ok,
            self.min_sof,
            self.max_sof
        )
    }
}
