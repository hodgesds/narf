// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the log is told of the descriptors of a camera while they are read, with the
//! bits `DESCR` and `PROBE` of the parameter `trace`.
//!
//! Linux reference (v7.4): the `uvc_dbg` and `uvc_dbg_cont` of
//! `drivers/media/usb/uvc/uvc_driver.c`; `uvc_parse_streaming`, `uvc_parse_format` and
//! `uvc_parse_frame` for [`Story::formats`].

use alloc::string::String;
use core::fmt::{self, Write as _};

use crate::descriptor::{
    CS_INTERFACE, VS_COLORFORMAT, VS_FORMAT_DV, VS_FORMAT_FRAME_BASED, VS_FORMAT_MJPEG,
    VS_FORMAT_STREAM_BASED, VS_FORMAT_UNCOMPRESSED, VS_FRAME_FRAME_BASED, VS_FRAME_MJPEG,
    VS_FRAME_UNCOMPRESSED, VS_INPUT_HEADER, VS_OUTPUT_HEADER,
};
use crate::messages::Flag;
use crate::quirks::FORCE_Y8;
use crate::streaming::{clamp, PixelFmt};

/// `UVC_VS_STILL_IMAGE_FRAME` and `UVC_VS_FORMAT_MPEG2TS`.
const STILL_IMAGE_FRAME: u8 = 0x03;
const FORMAT_MPEG2TS: u8 = 0x0a;

/// Who hears of it: a line without its line feed, and the bit that it is for.
pub type Listener<'a> = &'a mut dyn FnMut(Flag, fmt::Arguments<'_>);

/// What is known of a camera beside its descriptors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Known {
    /// `usb_device::devnum`
    pub device: u8,
    pub quirks: u32,
    /// The address of its status endpoint, if it has one that is listened to.
    pub status: Option<u8>,
}

/// What is being told, or nothing if nobody listens.
#[derive(Default)]
pub(crate) struct Story<'a> {
    listener: Option<Listener<'a>>,
    /// A line for `PROBE` that is not at its end yet.
    line: String,
    camera: Known,
}

/// The bytes of a descriptor from `at` on, 0 for those that it does not have.
fn word(bytes: &[u8], at: usize) -> u32 {
    let bytes = bytes.get(at..at + 4).and_then(|b| b.try_into().ok());
    bytes.map_or(0, u32::from_le_bytes)
}

/// A fourcc as `%p4cc` writes it.
struct Fourcc(u32);

impl fmt::Display for Fourcc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.0 & 0x7fff_ffff;
        for byte in name.to_le_bytes() {
            let there = byte.is_ascii_graphic() || byte == b' ';
            f.write_char(if there { char::from(byte) } else { '.' })?;
        }
        let order = if self.0 >> 31 == 0 { "little" } else { "big" };
        write!(f, " {order}-endian (0x{name:08x})")
    }
}

impl<'a> Story<'a> {
    pub(crate) fn of(camera: Known, listener: Listener<'a>) -> Self {
        Story {
            listener: Some(listener),
            line: String::new(),
            camera,
        }
    }

    pub(crate) fn device(&self) -> u8 {
        self.camera.device
    }

    /// The units of the camera are read, and the endpoint comes next (`uvc_parse_control`).
    pub(crate) fn status(&mut self) {
        if let Some(address) = self.camera.status {
            self.descr(format_args!("Found a Status endpoint (addr {address:02x})"));
        }
    }

    /// A line of its own, which ends the one that goes on.
    fn say(&mut self, flag: Flag, line: fmt::Arguments<'_>) {
        self.end_line();
        if let Some(listener) = &mut self.listener {
            listener(flag, line);
        }
    }

    pub(crate) fn descr(&mut self, line: fmt::Arguments<'_>) {
        self.say(Flag::Descr, line);
    }

    pub(crate) fn probe(&mut self, line: fmt::Arguments<'_>) {
        self.say(Flag::Probe, line);
    }

    /// `uvc_dbg_cont`: the line for `PROBE` goes on.
    pub(crate) fn go_on(&mut self, part: fmt::Arguments<'_>) {
        if self.listener.is_some() {
            let _ = self.line.write_fmt(part);
        }
    }

    pub(crate) fn end_line(&mut self) {
        let line = core::mem::take(&mut self.line);
        if let Some(listener) = self.listener.as_mut().filter(|_| !line.is_empty()) {
            listener(Flag::Probe, format_args!("{line}"));
        }
    }

    /// Something is wrong with a descriptor of the VideoStreaming interface `number`.
    fn wrong(&mut self, number: u8, what: fmt::Arguments<'_>) {
        let device = self.device();
        self.descr(format_args!(
            "device {device} videostreaming interface {number} {what}"
        ));
    }

    /// `uvc_parse_streaming`: the formats of the VideoStreaming interface `number` with
    /// the class-specific descriptors `rest`, behind which are `left` bytes more.
    pub(crate) fn formats(&mut self, number: u8, mut rest: &[u8], left: usize) {
        if self.listener.is_none() {
            return;
        }
        if rest.len() <= 2 {
            self.descr(format_args!(
                "no class-specific streaming interface descriptors found"
            ));
            return;
        }
        let size = match rest[2] {
            VS_OUTPUT_HEADER => 9,
            VS_INPUT_HEADER => 13,
            _ => {
                self.wrong(number, format_args!("HEADER descriptor not found"));
                return;
            }
        };
        let byte = |at: usize| usize::from(rest.get(at).copied().unwrap_or(0));
        if rest.len() < size + byte(3) * byte(size - 1) {
            self.wrong(number, format_args!("HEADER descriptor is invalid"));
            return;
        }
        rest = behind(rest);
        let (mut formats, mut all) = (0, rest);
        while let [_, CS_INTERFACE, kind, ..] = *all {
            match kind {
                VS_FORMAT_UNCOMPRESSED | VS_FORMAT_MJPEG | VS_FORMAT_FRAME_BASED | VS_FORMAT_DV => {
                    formats += 1;
                }
                FORMAT_MPEG2TS | VS_FORMAT_STREAM_BASED => {
                    self.wrong(number, format_args!("FORMAT {kind} is not supported"));
                }
                _ => {}
            }
            all = behind(all);
        }
        if formats == 0 {
            self.wrong(number, format_args!("has no supported formats defined"));
            return;
        }
        while let [_, CS_INTERFACE, kind, ..] = *rest {
            let described = matches!(
                kind,
                VS_FORMAT_UNCOMPRESSED | VS_FORMAT_MJPEG | VS_FORMAT_FRAME_BASED | VS_FORMAT_DV
            );
            rest = match described {
                true => match self.format(number, kind, rest) {
                    Some(rest) => rest,
                    None => return,
                },
                false => behind(rest),
            };
        }
        let left = rest.len() + left;
        if left != 0 {
            self.wrong(
                number,
                format_args!("has {left} bytes of trailing descriptor garbage"),
            );
        }
    }

    /// `uvc_parse_format`: the format at the start of `rest` and its frames. What comes
    /// behind them, or `None` if a descriptor is too short.
    fn format<'d>(&mut self, number: u8, kind: u8, mut rest: &'d [u8]) -> Option<&'d [u8]> {
        let (least, frames) = match kind {
            VS_FORMAT_UNCOMPRESSED => (27, Some(VS_FRAME_UNCOMPRESSED)),
            VS_FORMAT_FRAME_BASED => (28, Some(VS_FRAME_FRAME_BASED)),
            VS_FORMAT_MJPEG => (11, Some(VS_FRAME_MJPEG)),
            _ => (9, None),
        };
        if rest.len() < 4 {
            return None;
        }
        if rest.len() < least {
            self.wrong(number, format_args!("FORMAT error"));
            return None;
        }
        let format = match kind {
            VS_FORMAT_MJPEG => PixelFmt::Mjpeg,
            VS_FORMAT_DV => PixelFmt::Dv,
            _ => {
                let guid = rest.get(5..21).and_then(|guid| guid.try_into().ok())?;
                PixelFmt::from_guid(guid)
            }
        };
        if kind == VS_FORMAT_DV && rest[8] & 0x7f > 2 {
            let (device, dv) = (self.device(), rest[8]);
            self.descr(format_args!(
                "device {device} videostreaming interface {number}: unknown DV format {dv}"
            ));
            return None;
        }
        // One that V4L2 has no name for is left out.
        let Some(mut fourcc) = format.v4l2_fourcc() else {
            return Some(behind(rest));
        };
        let halved = self.camera.quirks & FORCE_Y8 != 0 && format == PixelFmt::Yuyv;
        if halved {
            fourcc = u32::from_le_bytes(*b"GREY");
        }
        self.descr(format_args!("Found format {}", Fourcc(fourcc)));
        rest = behind(rest);
        while let [_, CS_INTERFACE, kind, ..] = *rest {
            if Some(kind) != frames {
                break;
            }
            if !self.frame(kind, if halved { 2 } else { 1 }, rest) {
                self.wrong(number, format_args!("FRAME error"));
                return None;
            }
            rest = behind(rest);
        }
        if matches!(*rest, [_, CS_INTERFACE, STILL_IMAGE_FRAME, ..]) {
            rest = behind(rest);
        }
        if matches!(*rest, [_, CS_INTERFACE, VS_COLORFORMAT, ..]) {
            if rest.len() < 6 {
                self.wrong(number, format_args!("COLORFORMAT error"));
                return None;
            }
            rest = behind(rest);
        }
        Some(rest)
    }

    /// `uvc_parse_frame`. Whether the descriptor has all of it.
    fn frame(&mut self, kind: u8, factor: u16, frame: &[u8]) -> bool {
        // Where the default interval is, and how many others there are.
        let default = if kind == VS_FRAME_FRAME_BASED { 17 } else { 21 };
        let told = frame.get(default + 4).copied().unwrap_or(0);
        let count = if told == 0 { 3 } else { usize::from(told) };
        if frame.len() < 26 + 4 * count {
            return false;
        }
        let last = if told == 0 { 1 } else { count - 1 };
        let interval = |at: usize| word(frame, 26 + 4 * at).max(1);
        let default = clamp(word(frame, default), interval(0), interval(last));
        let size = |at: usize| u16::from_le_bytes([frame[at], frame[at + 1]]);
        self.descr(format_args!(
            "- {}x{} ({}.{} fps)",
            size(5).wrapping_mul(factor),
            size(7),
            10_000_000 / default,
            (100_000_000 / default) % 10
        ));
        true
    }
}

/// What comes behind the first descriptor of `rest`.
fn behind(rest: &[u8]) -> &[u8] {
    let len = rest.first().map_or(1, |len| usize::from(*len).max(1));
    rest.get(len..).unwrap_or(&[])
}
