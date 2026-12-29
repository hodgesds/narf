// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the parameter `trace` has a camera driver tell the log: the bits of the
//! parameter, and what the packets of a frame were like. Both drivers use this. Each
//! has a way of its own to the log, which its [`Host`](crate::clock::Host) knows.
//!
//! Linux reference (v7.4): `drivers/media/usb/uvc/uvcvideo.h`, `uvc_dbg`;
//! `uvc_video.c`, `uvc_video_stats_decode` and `uvc_video_stats_update`.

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

    /// `uvc_video_stats_decode`: the payload `data` belongs to the frame.
    pub(crate) fn add(&mut self, data: &[u8]) {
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
            count(&mut self.scr_count);
            self.scr_clock = word(scr_at);
            self.scr_frame = u16::from_le_bytes([data[scr_at + 4], data[scr_at + 5]]);
        }
        let bytes = u32::try_from(data.len() - header).unwrap_or(u32::MAX);
        self.size = self.size.saturating_add(bytes);
        count(&mut self.count);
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
