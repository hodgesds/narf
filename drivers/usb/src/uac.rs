// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Audio Class 1.0 / 2.0 — descriptor parsing, topology walk,
//! bind conversation, and sound-card publication (clean-room).
//!
//! References (public-only):
//! - "Universal Serial Bus Device Class Definition for Audio Devices"
//!   Release 1.0, March 18, 1998. Public document, usb.org.
//!   <https://www.usb.org/document-library/audio-class-document-10>
//! - "Universal Serial Bus Device Class Definition for Audio Devices"
//!   Release 2.0, May 31, 2006. Public document, usb.org.
//!   <https://www.usb.org/document-library/audio-class-document-20>
//! - "Universal Serial Bus Device Class Definition for Audio Data
//!   Formats" Release 1.0 / 2.0. Public, usb.org.
//! - "Universal Serial Bus Specification" 2.0, §9 (standard
//!   descriptors). Public, usb.org.
//!
//! No GPL Linux source consulted.
//!
//! ## Class triple (§A.1)
//!
//! All audio interfaces share class code 0x01 (AUDIO). The
//! subclass distinguishes:
//!   - 0x01 AUDIOCONTROL (AC) — control surface (mute, volume, etc.)
//!   - 0x02 AUDIOSTREAMING (AS) — isochronous PCM/MIDI data path
//!   - 0x03 MIDISTREAMING (MS) — MIDI data path
//!
//! Protocol byte is 0x00 for UAC1 and 0x20 for UAC2; both are
//! decoded here (the v2 AC/AS descriptor layouts and the v2 clock
//! entity model live below the v1 decoders). UAC3 devices carry
//! protocol 0x30 (Linux `include/uapi/linux/usb/audio.h`
//! `UAC_VERSION_3`) with changed class-specific descriptor layouts
//! and BADD profiles; there is no UAC3 decoder here yet, so a 0x30
//! (or any other unknown) protocol is refused explicitly instead
//! of being misparsed with the UAC1 layouts.
//!
//! ## Class-specific AC interface descriptor layout (§4.3.2)
//!
//! AC interfaces carry a tree of class-specific descriptors that
//! describe the device's audio topology:
//!
//! ```text
//!   bLength bDescriptorType=0x24 (CS_INTERFACE) bDescriptorSubtype ...
//! ```
//!
//! Subtype values (§A.5):
//!   - 0x01 HEADER          — bcdADC + total topology length + N collection
//!   - 0x02 INPUT_TERMINAL  — 12 bytes, defines a source
//!   - 0x03 OUTPUT_TERMINAL — 9 bytes, defines a sink
//!   - 0x04 MIXER_UNIT
//!   - 0x05 SELECTOR_UNIT
//!   - 0x06 FEATURE_UNIT    — per-channel volume/mute/etc. controls
//!
//! AS interfaces carry:
//!   - 0x01 AS_GENERAL      — terminal link + format tag (FORMAT_TYPE_I etc.)
//!   - 0x02 FORMAT_TYPE     — Type-I PCM: channels + subframe + bit-resolution
//!     + sampling-frequency table

use alloc::vec::Vec;

// ── Class triple ───────────────────────────────────────────────────

pub const USB_CLASS_AUDIO: u8 = 0x01;
pub const USB_AUDIO_SUBCLASS_AUDIOCONTROL: u8 = 0x01;
pub const USB_AUDIO_SUBCLASS_AUDIOSTREAMING: u8 = 0x02;
pub const USB_AUDIO_SUBCLASS_MIDISTREAMING: u8 = 0x03;
pub const USB_AUDIO_PROTOCOL_UAC1: u8 = 0x00;
pub const USB_AUDIO_PROTOCOL_UAC2: u8 = 0x20;
/// UAC3 protocol byte (Linux `include/uapi/linux/usb/audio.h`
/// `UAC_VERSION_3`). Recognised only to refuse it honestly: no
/// UAC3/BADD descriptor decoder exists here yet.
pub const USB_AUDIO_PROTOCOL_UAC3: u8 = 0x30;

// Isochronous endpoint `bmAttributes` fields (USB 2.0 §9.6.6,
// endpoint descriptor): bits 3..2 synchronization type
// (00 none, 01 asynchronous, 10 adaptive, 11 synchronous),
// bits 5..4 usage type (00 data, 01 feedback, 10 implicit
// feedback data, 11 reserved).
pub const EP_SYNC_TYPE_SHIFT: u8 = 2;
pub const EP_USAGE_TYPE_SHIFT: u8 = 4;
pub const EP_USAGE_DATA: u8 = 0x00;
pub const EP_USAGE_FEEDBACK: u8 = 0x01;
pub const EP_USAGE_IMPLICIT_FEEDBACK_DATA: u8 = 0x02;

// ── Descriptor types ───────────────────────────────────────────────

/// Class-specific interface descriptor type (§A.4).
pub const CS_INTERFACE: u8 = 0x24;
/// Class-specific endpoint descriptor type (§A.4).
pub const CS_ENDPOINT: u8 = 0x25;

// AC subtypes (§A.5).
pub const AC_SUBTYPE_HEADER: u8 = 0x01;
pub const AC_SUBTYPE_INPUT_TERMINAL: u8 = 0x02;
pub const AC_SUBTYPE_OUTPUT_TERMINAL: u8 = 0x03;
pub const AC_SUBTYPE_MIXER_UNIT: u8 = 0x04;
pub const AC_SUBTYPE_SELECTOR_UNIT: u8 = 0x05;
pub const AC_SUBTYPE_FEATURE_UNIT: u8 = 0x06;

// AS subtypes (§A.6).
pub const AS_SUBTYPE_GENERAL: u8 = 0x01;
pub const AS_SUBTYPE_FORMAT_TYPE: u8 = 0x02;

// Format tags (Audio Data Formats §A.1.1).
pub const FORMAT_TAG_PCM: u16 = 0x0001;
pub const FORMAT_TAG_PCM8: u16 = 0x0002;
pub const FORMAT_TAG_IEEE_FLOAT: u16 = 0x0003;
pub const FORMAT_TAG_ALAW: u16 = 0x0004;
pub const FORMAT_TAG_MULAW: u16 = 0x0005;

// Format type codes (Audio Data Formats §A.2).
pub const FORMAT_TYPE_I: u8 = 0x01;
pub const FORMAT_TYPE_II: u8 = 0x02;
pub const FORMAT_TYPE_III: u8 = 0x03;

// Terminal types (§A.7) — selected.
pub const TERMINAL_USB_STREAMING: u16 = 0x0101;
pub const TERMINAL_MICROPHONE: u16 = 0x0201;
pub const TERMINAL_HEADPHONES: u16 = 0x0302;
pub const TERMINAL_SPEAKER: u16 = 0x0301;
pub const TERMINAL_HEADSET: u16 = 0x0402;

// Feature-Unit control bits (§4.3.2.5, table 4-7) — per logical channel.
pub const FEATURE_MUTE: u16 = 1 << 0;
pub const FEATURE_VOLUME: u16 = 1 << 1;
pub const FEATURE_BASS: u16 = 1 << 2;
pub const FEATURE_MID: u16 = 1 << 3;
pub const FEATURE_TREBLE: u16 = 1 << 4;
pub const FEATURE_GRAPHIC_EQ: u16 = 1 << 5;
pub const FEATURE_AUTOMATIC_GAIN: u16 = 1 << 6;
pub const FEATURE_DELAY: u16 = 1 << 7;

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UacError {
    /// Descriptor smaller than its mandatory header.
    Short,
    /// `bLength` claimed past the buffer end.
    Truncated,
    /// `bDescriptorType` is not `CS_INTERFACE`.
    NotClassSpecific,
    /// Unknown / unsupported subtype.
    BadSubtype(u8),
    /// Device's interface descriptors didn't include an Audio Class
    /// AudioControl interface — not a UAC device.
    NotAudio,
    /// AudioControl interface protocol byte this driver does not
    /// decode (UAC3 `0x30`, or any unknown value). Refused rather
    /// than parsed with another revision's descriptor layouts.
    UnsupportedProtocol(u8),
    /// SET_CONFIGURATION control transfer failed during bind.
    SetConfigFailed,
}

// ── Descriptor types ───────────────────────────────────────────────

/// AC HEADER descriptor (§4.3.2, table 4-2). Length = 8 + N where
/// `N = bInCollection` (number of streaming interfaces in the topology).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcHeader {
    /// bcd Audio Class spec, e.g. 0x0100 for UAC1.
    pub bcd_adc: u16,
    /// Total length of the AC interface descriptor block (header +
    /// all class-specific units that follow it).
    pub total_length: u16,
    /// Streaming interface numbers that this AC controls.
    pub in_collection: Vec<u8>,
}

impl AcHeader {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 8 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_HEADER)?;
        let bcd_adc = u16::from_le_bytes([buf[3], buf[4]]);
        let total_length = u16::from_le_bytes([buf[5], buf[6]]);
        let n = buf[7] as usize;
        if buf.len() < 8 + n {
            return Err(UacError::Truncated);
        }
        let in_collection = buf[8..8 + n].to_vec();
        Ok(Self {
            bcd_adc,
            total_length,
            in_collection,
        })
    }
}

/// AC INPUT_TERMINAL descriptor (§4.3.2.1, table 4-3, fixed 12 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InputTerminal {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    pub nr_channels: u8,
    pub channel_config: u16,
    pub channel_names_idx: u8,
    pub terminal_idx: u8,
}

impl InputTerminal {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 12 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_INPUT_TERMINAL)?;
        Ok(Self {
            terminal_id: buf[3],
            terminal_type: u16::from_le_bytes([buf[4], buf[5]]),
            assoc_terminal: buf[6],
            nr_channels: buf[7],
            channel_config: u16::from_le_bytes([buf[8], buf[9]]),
            channel_names_idx: buf[10],
            terminal_idx: buf[11],
        })
    }
}

/// AC OUTPUT_TERMINAL descriptor (§4.3.2.2, table 4-4, fixed 9 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OutputTerminal {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    pub source_id: u8,
    pub terminal_idx: u8,
}

impl OutputTerminal {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 9 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_OUTPUT_TERMINAL)?;
        Ok(Self {
            terminal_id: buf[3],
            terminal_type: u16::from_le_bytes([buf[4], buf[5]]),
            assoc_terminal: buf[6],
            source_id: buf[7],
            terminal_idx: buf[8],
        })
    }
}

/// AC FEATURE_UNIT descriptor (§4.3.2.5, table 4-7).
/// Length = 7 + (ch+1) * controlSize, where ch is `bNrChannels` of
/// the source (channel 0 is the master). This decoder surfaces the
/// raw control bitmaps; the caller knows the channel count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureUnit {
    pub unit_id: u8,
    pub source_id: u8,
    /// Number of bytes per control bitmap (commonly 1 or 2).
    pub control_size: u8,
    /// Per-logical-channel control bitmaps (logical 0 = master).
    /// Each entry's least-significant byte is `control_size` wide;
    /// callers OR `FEATURE_MUTE` / `FEATURE_VOLUME` etc.
    pub controls: Vec<u16>,
    pub feature_idx: u8,
}

impl FeatureUnit {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 7 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_FEATURE_UNIT)?;
        let unit_id = buf[3];
        let source_id = buf[4];
        let control_size = buf[5];
        if control_size == 0 || control_size > 2 {
            // UAC1 leaves it open; we cap at 2 bytes to keep the
            // decoder bounded.
            return Err(UacError::BadSubtype(buf[2]));
        }
        let body = &buf[6..buf.len() - 1]; // exclude iFeature trailing byte
        if body.len() % (control_size as usize) != 0 {
            return Err(UacError::Truncated);
        }
        let mut controls = Vec::new();
        for chunk in body.chunks_exact(control_size as usize) {
            let v = if control_size == 1 {
                chunk[0] as u16
            } else {
                u16::from_le_bytes([chunk[0], chunk[1]])
            };
            controls.push(v);
        }
        let feature_idx = buf[buf.len() - 1];
        Ok(Self {
            unit_id,
            source_id,
            control_size,
            controls,
            feature_idx,
        })
    }
}

/// AS_GENERAL descriptor (§4.5.2, fixed 7 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AsGeneral {
    pub terminal_link: u8,
    pub delay: u8,
    pub format_tag: u16,
}

impl AsGeneral {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 7 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AS_SUBTYPE_GENERAL)?;
        Ok(Self {
            terminal_link: buf[3],
            delay: buf[4],
            format_tag: u16::from_le_bytes([buf[5], buf[6]]),
        })
    }
}

/// AS Type-I FORMAT_TYPE descriptor (Audio Data Formats §2.2.5,
/// table 2-1). Length 8 + 3 * `nr_freqs`, with discrete frequencies
/// listed as 3-byte LE 24-bit Hz values; if `nr_freqs == 0` the
/// payload is two 3-byte values: lower + upper Hz of a continuous
/// range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatTypeI {
    pub nr_channels: u8,
    pub subframe_size: u8,
    pub bit_resolution: u8,
    /// Discrete sample rates in Hz. Empty if the device declared a
    /// continuous range; in that case `range_lower_hz` and
    /// `range_upper_hz` are set instead.
    pub sample_rates: Vec<u32>,
    pub range_lower_hz: Option<u32>,
    pub range_upper_hz: Option<u32>,
}

impl FormatTypeI {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 8 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AS_SUBTYPE_FORMAT_TYPE)?;
        if buf[3] != FORMAT_TYPE_I {
            return Err(UacError::BadSubtype(buf[3]));
        }
        let nr_channels = buf[4];
        let subframe_size = buf[5];
        let bit_resolution = buf[6];
        let nr_freqs = buf[7];

        let body = &buf[8..];
        if nr_freqs == 0 {
            if body.len() < 6 {
                return Err(UacError::Truncated);
            }
            let lo = decode_24le(&body[0..3]);
            let hi = decode_24le(&body[3..6]);
            Ok(Self {
                nr_channels,
                subframe_size,
                bit_resolution,
                sample_rates: Vec::new(),
                range_lower_hz: Some(lo),
                range_upper_hz: Some(hi),
            })
        } else {
            let need = (nr_freqs as usize) * 3;
            if body.len() < need {
                return Err(UacError::Truncated);
            }
            let mut sample_rates = Vec::with_capacity(nr_freqs as usize);
            for chunk in body[..need].chunks_exact(3) {
                sample_rates.push(decode_24le(chunk));
            }
            Ok(Self {
                nr_channels,
                subframe_size,
                bit_resolution,
                sample_rates,
                range_lower_hz: None,
                range_upper_hz: None,
            })
        }
    }
}

fn decode_24le(b: &[u8]) -> u32 {
    (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)
}

fn check_class_specific(buf: &[u8], expect_subtype: u8) -> Result<(), UacError> {
    if buf.len() < 3 {
        return Err(UacError::Short);
    }
    let length = buf[0] as usize;
    if length > buf.len() {
        return Err(UacError::Truncated);
    }
    if buf[1] != CS_INTERFACE {
        return Err(UacError::NotClassSpecific);
    }
    if buf[2] != expect_subtype {
        return Err(UacError::BadSubtype(buf[2]));
    }
    Ok(())
}

// ── UAC2 class-specific descriptors (Release 2.0) ──────────────────
//
// The v2 AC block reuses the v1 subtype numbering for HEADER /
// INPUT_TERMINAL / OUTPUT_TERMINAL / MIXER_UNIT / SELECTOR_UNIT /
// FEATURE_UNIT with wider layouts, and adds the clock entity
// family that replaces the v1 endpoint sampling-frequency control:
//   - 0x0A CLOCK_SOURCE    — the programmable (or fixed) clock
//   - 0x0B CLOCK_SELECTOR  — picks one of N source pins
//   - 0x0C CLOCK_MULTIPLIER — derives a rate from another clock
// Mixer/selector units are decoded in both revisions (their
// layouts differ only in the cluster width and the trailing
// controls byte); the topology walk traverses them to find the
// Feature Unit on a stream's path, and the bind plan switches a
// clock selector to the resolved source's pin before programming
// the rate.

/// AC subtype: CLOCK_SOURCE (UAC2 §4.7.2.10).
pub const AC_SUBTYPE_CLOCK_SOURCE: u8 = 0x0A;
/// AC subtype: CLOCK_SELECTOR (UAC2 §4.7.2.11).
pub const AC_SUBTYPE_CLOCK_SELECTOR: u8 = 0x0B;
/// AC subtype: CLOCK_MULTIPLIER (UAC2 §4.7.2.12).
pub const AC_SUBTYPE_CLOCK_MULTIPLIER: u8 = 0x0C;

/// Sampling-frequency control selector for clock entities (UAC2
/// §5.2.2): SET_CUR / GET_CUR / GET_RANGE address it on the AC
/// interface with `wIndex = (clock_id << 8) | interface`.
pub const CLOCK_CS_SAMPLING_FREQUENCY: u8 = 0x01;
/// Clock Selector control selector (UAC2 §5.2.5.2.1, Table A-18
/// `CX_CLOCK_SELECTOR_CONTROL`): SET_CUR / GET_CUR address it
/// on the AC interface with `wValue = (0x01 << 8) | 0` (channel
/// number is always the master, 0), `wIndex = (selector_id << 8)
/// | interface`, and a 1-byte Layout 1 (§5.2.3.1) payload holding
/// the selected pin number, 1-based, in 1..=`bNrInPins`.
pub const CLOCK_CS_SELECTOR_CONTROL: u8 = 0x01;
/// UAC2 class request: RANGE (returns subranges for a control).
pub const REQ_RANGE: u8 = 0x02;
/// UAC2 class request: CUR.
pub const REQ_CUR: u8 = 0x01;

/// UAC2 AC HEADER descriptor (§4.7.2). Unlike v1 there is no
/// interface collection list — every AS interface in the
/// configuration belongs to the single AC interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AcHeader2 {
    /// bcd Audio Class spec — 0x0200 for UAC2.
    pub bcd_adc: u16,
    /// Device category (function code, e.g. 0x05 = headset).
    pub category: u8,
    /// Total length of the AC descriptor block.
    pub total_length: u16,
    /// Latency / sync control bitmap.
    pub controls: u8,
}

impl AcHeader2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 9 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_HEADER)?;
        Ok(Self {
            bcd_adc: u16::from_le_bytes([buf[3], buf[4]]),
            category: buf[5],
            total_length: u16::from_le_bytes([buf[6], buf[7]]),
            controls: buf[8],
        })
    }
}

/// UAC2 INPUT_TERMINAL descriptor (§4.7.2.4, Table 4-9, 17 bytes):
/// `bTerminalID` at 3, `wTerminalType` at 4..6, `bAssocTerminal`
/// at 6, `bCSourceID` at 7, `bNrChannels` at 8, `bmChannelConfig`
/// at 9..13, `iChannelNames` at 13, `bmControls` at 14..16,
/// `iTerminal` at 16. `bCSourceID` names the clock entity
/// (source, selector, or multiplier) driving this terminal — it
/// is the spec mechanism for terminal→clock association, and
/// `clock_for_terminal` resolves through it first.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InputTerminal2 {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    /// `bCSourceID` — ID of the clock entity driving this terminal.
    pub clock_source_id: u8,
    pub nr_channels: u8,
    pub channel_config: u32,
    /// `bmControls` — copy-protect / connector / overload bits.
    pub controls: u16,
}

impl InputTerminal2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 17 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_INPUT_TERMINAL)?;
        Ok(Self {
            terminal_id: buf[3],
            terminal_type: u16::from_le_bytes([buf[4], buf[5]]),
            assoc_terminal: buf[6],
            clock_source_id: buf[7],
            nr_channels: buf[8],
            channel_config: u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]),
            controls: u16::from_le_bytes([buf[14], buf[15]]),
        })
    }
}

/// UAC2 OUTPUT_TERMINAL descriptor (§4.7.2.5).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OutputTerminal2 {
    pub terminal_id: u8,
    pub terminal_type: u16,
    pub assoc_terminal: u8,
    pub source_id: u8,
    pub controls: u16,
}

impl OutputTerminal2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 10 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_OUTPUT_TERMINAL)?;
        Ok(Self {
            terminal_id: buf[3],
            terminal_type: u16::from_le_bytes([buf[4], buf[5]]),
            assoc_terminal: buf[6],
            source_id: buf[7],
            controls: u16::from_le_bytes([buf[8], buf[9]]),
        })
    }
}

/// UAC2 FEATURE_UNIT descriptor (§4.7.2.8). Control bitmaps are
/// 4 bytes per logical channel (channel 0 = master) with two bits
/// per control (§4.7.2.8: bits 1..0 mute, bits 3..2 volume, …):
/// 0b00 absent, 0b01 read-only, 0b11 programmable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureUnit2 {
    pub unit_id: u8,
    pub source_id: u8,
    /// Per-logical-channel control bitmaps (u32 each).
    pub controls: Vec<u32>,
}

impl FeatureUnit2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 6 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_FEATURE_UNIT)?;
        let body = &buf[5..buf.len() - 1]; // exclude trailing iFeature
        if body.len() % 4 != 0 {
            return Err(UacError::Truncated);
        }
        let mut controls = Vec::new();
        for chunk in body.chunks_exact(4) {
            controls.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(Self {
            unit_id: buf[3],
            source_id: buf[4],
            controls,
        })
    }

    /// The master channel's (logical channel 0) mute and volume in
    /// the v1 shape the shared bind/card code consumes, one bit per
    /// control. Only what the host can program counts
    /// (`uac_v2v3_control_is_writeable`).
    pub fn master_controls(&self) -> u16 {
        let bits = self.controls.first().copied().unwrap_or(0);
        [(FU_CS_MUTE, FEATURE_MUTE), (FU_CS_VOLUME, FEATURE_VOLUME)]
            .into_iter()
            .filter(|&(control, _)| (bits >> (2 * (control - 1))) & 0b11 == 0b11)
            .fold(0, |controls, (_, bit)| controls | bit)
    }
}

/// UAC2 CLOCK_SOURCE descriptor (§4.7.2.10, fixed 8 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClockSource {
    pub clock_id: u8,
    /// `bmAttributes`: clock type (0 internal fixed, 1 internal
    /// variable, 2 internal programmable, 3 external).
    pub attributes: u8,
    /// `bmControls` — see `CLOCK_CTRL_*` (2 bits per control).
    pub controls: u8,
    pub assoc_terminal: u8,
}

impl ClockSource {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 8 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_CLOCK_SOURCE)?;
        Ok(Self {
            clock_id: buf[3],
            attributes: buf[4],
            controls: buf[5],
            assoc_terminal: buf[6],
        })
    }

    /// True when the host may program the sampling frequency
    /// (bmControls field for control 1 (frequency) == 0b10 read/
    /// write in its low two bits, per table 4-36 encoding where
    /// each control occupies 2 bits: bits [1:0] = frequency).
    pub fn freq_programmable(&self) -> bool {
        self.controls & 0x03 == 0x03 || self.controls & 0x02 != 0
    }
}

/// UAC2 CLOCK_SELECTOR descriptor (§4.7.2.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockSelector {
    pub clock_id: u8,
    /// Source clock IDs, one per input pin.
    pub pins: Vec<u8>,
    pub controls: u8,
}

impl ClockSelector {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 5 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_CLOCK_SELECTOR)?;
        let n = buf[4] as usize;
        if buf.len() < 5 + n + 2 {
            return Err(UacError::Truncated);
        }
        Ok(Self {
            clock_id: buf[3],
            pins: buf[5..5 + n].to_vec(),
            controls: buf[5 + n],
        })
    }
}

/// UAC2 CLOCK_MULTIPLIER descriptor (§4.7.2.12). Only the graph
/// edge (which clock it derives from) is consumed here; the
/// numerator/denominator controls are programmed by the device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClockMultiplier {
    pub clock_id: u8,
    pub source_clock_id: u8,
}

impl ClockMultiplier {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 5 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_CLOCK_MULTIPLIER)?;
        Ok(Self {
            clock_id: buf[3],
            source_clock_id: buf[4],
        })
    }
}

/// MIXER_UNIT descriptor — both revisions.
///
/// UAC1 (§4.3.2.3, Table 4-5): `bLength = 10+p+N`; `bNrChannels`
/// (output channels m) at `5+p`, `wChannelConfig` (2 bytes) at
/// `6+p`, `iChannelNames` at `8+p`, and the programmable-gain
/// bitmap at `9+p` (`N` bytes), `iMixer` last.
///
/// UAC2 (§4.7.2.6, Table 4-11): `bLength = 13+p+N`;
/// `bNrChannels` at `5+p`, `bmChannelConfig` (4 bytes) at `6+p`,
/// `iChannelNames` at `10+p`, the gain bitmap (`bmMixerControls`,
/// `N` bytes) at `11+p`, a 1-byte `bmControls` (cluster /
/// underflow / overflow bit pairs) at `11+p+N`, `iMixer` last.
///
/// In both revisions the bitmap is the same (n·m)-bit array,
/// `n` = total logical input channels summed over all input
/// clusters, `m` = output channels, `(n·m) ≤ 256` (v2; v1 caps
/// n and m at 254 each). It is stored row after row, row = input
/// channel u (1..=n), column = output channel v (1..=m); the MSb
/// of the first byte is [u=1, v=1]. Bit [u, v] set means a
/// programmable Mixer Control connects input channel u to output
/// channel v; its Mixer Control Number is `MCN = (u-1)*m + (v-1)`
/// (§5.2.5.5.1 addresses a gain by MCN in the low byte of
/// `wValue`). `N = ceil(n*m/8)`; a short bitmap (truncated
/// descriptor) decodes the bits present, the rest read as
/// non-programmable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixerUnit {
    pub unit_id: u8,
    /// Source entity IDs, one per input pin (pin order).
    pub sources: Vec<u8>,
    /// Number of logical output channels (m).
    pub nr_out_channels: u8,
    /// Raw programmable-gain bitmap bytes (MSb-first, row-major).
    pub mixer_controls: Vec<u8>,
    /// UAC2 `bmControls` byte (cluster / underflow / overflow
    /// bit pairs); 0 for UAC1, which has no such byte.
    pub controls: u8,
}

impl MixerUnit {
    pub fn parse(buf: &[u8], version: UacVersion) -> Result<Self, UacError> {
        if buf.len() < 5 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_MIXER_UNIT)?;
        let p = buf[4] as usize;
        if buf.len() < 5 + p + 1 {
            return Err(UacError::Truncated);
        }
        let nr_out_channels = buf[5 + p];
        // Bitmap offset and total length differ by revision (see
        // the struct docs); the bitmap must hold at least one
        // byte (n*m >= 1 for any legal unit) plus the trailing
        // string index (and, for v2, the bmControls byte).
        let (bitmap_off, min_len) = match version {
            UacVersion::V1 => (9 + p, 11 + p),
            UacVersion::V2 => (11 + p, 14 + p),
        };
        if buf.len() < min_len {
            return Err(UacError::Truncated);
        }
        let bitmap_end = match version {
            UacVersion::V1 => buf.len() - 1, // trailing iMixer
            UacVersion::V2 => buf.len() - 2, // bmControls + iMixer
        };
        let controls = match version {
            UacVersion::V1 => 0,
            UacVersion::V2 => buf[bitmap_end],
        };
        Ok(Self {
            unit_id: buf[3],
            sources: buf[5..5 + p].to_vec(),
            nr_out_channels,
            mixer_controls: buf[bitmap_off..bitmap_end].to_vec(),
            controls,
        })
    }

    /// Programmable-gain bit for input channel `u` (1-based) to
    /// output channel `v` (1-based), given `m` output channels:
    /// bit `(u-1)*m + (v-1)` of the MSb-first bitmap. `None`
    /// when the coordinates are out of range or the bitmap is
    /// too short to hold the bit (reads as non-programmable).
    pub fn gain(&self, u: u8, v: u8) -> Option<bool> {
        if u == 0 || v == 0 {
            return None;
        }
        let m = self.nr_out_channels as usize;
        if m == 0 || (v as usize) > m {
            return None;
        }
        let bit = ((u as usize) - 1) * m + ((v as usize) - 1);
        let byte = self.mixer_controls.get(bit / 8)?;
        Some(byte & (0x80 >> (bit % 8)) != 0)
    }
}

/// SELECTOR_UNIT descriptor — both revisions.
///
/// UAC1 (§4.3.2.4, Table 4-6): `bLength = 6+p`; `bNrInPins` at
/// 4, `baSourceID` at 5, `iSelector` at `5+p`. No controls byte.
///
/// UAC2 (§4.7.2.7, Table 4-12): `bLength = 7+p`; same leading
/// fields, plus a 1-byte `bmControls` at `5+p` (D1..0: Selector
/// Control) and `iSelector` at `6+p`.
///
/// All clusters entering a selector must carry the same channel
/// count (§4.7.2.7), so the unit itself carries no channel count
/// — the walk resolves it through the sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectorUnit {
    pub unit_id: u8,
    /// Source entity IDs, one per input pin (pin order).
    pub sources: Vec<u8>,
    /// UAC2 `bmControls` byte (D1..0: Selector Control); 0 for
    /// UAC1, which has no such byte.
    pub controls: u8,
}

impl SelectorUnit {
    pub fn parse(buf: &[u8], version: UacVersion) -> Result<Self, UacError> {
        if buf.len() < 5 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AC_SUBTYPE_SELECTOR_UNIT)?;
        let p = buf[4] as usize;
        let min_len = match version {
            UacVersion::V1 => 6 + p,
            UacVersion::V2 => 7 + p,
        };
        if buf.len() < min_len {
            return Err(UacError::Truncated);
        }
        let controls = match version {
            UacVersion::V1 => 0,
            UacVersion::V2 => buf[5 + p],
        };
        Ok(Self {
            unit_id: buf[3],
            sources: buf[5..5 + p].to_vec(),
            controls,
        })
    }
}

/// UAC2 AS_GENERAL descriptor (§4.8.2.1, fixed 16 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AsGeneral2 {
    pub terminal_link: u8,
    pub controls: u8,
    pub format_type: u8,
    /// `bmFormats` bitmask (bit 0 = PCM, 1 = PCM8, 2 = IEEE_FLOAT,
    /// 3 = ALAW, 4 = MULAW).
    pub formats: u32,
    pub nr_channels: u8,
    pub channel_config: u32,
}

impl AsGeneral2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 16 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AS_SUBTYPE_GENERAL)?;
        Ok(Self {
            terminal_link: buf[3],
            controls: buf[4],
            format_type: buf[5],
            formats: u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]),
            nr_channels: buf[10],
            channel_config: u32::from_le_bytes([buf[11], buf[12], buf[13], buf[14]]),
        })
    }
}

/// UAC2 Type-I FORMAT_TYPE descriptor (§3.6.1 of the Formats
/// document, fixed 6 bytes): subslot size + bit resolution; the
/// sampling frequency lives on the clock entity, not here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FormatTypeI2 {
    pub subslot_size: u8,
    pub bit_resolution: u8,
}

impl FormatTypeI2 {
    pub fn parse(buf: &[u8]) -> Result<Self, UacError> {
        if buf.len() < 6 {
            return Err(UacError::Short);
        }
        check_class_specific(buf, AS_SUBTYPE_FORMAT_TYPE)?;
        if buf[3] != FORMAT_TYPE_I {
            return Err(UacError::BadSubtype(buf[3]));
        }
        Ok(Self {
            subslot_size: buf[4],
            bit_resolution: buf[5],
        })
    }
}

/// One sampling-frequency subrange from a UAC2 RANGE response:
/// the clock accepts `min + k * res` up to `max`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClockSubrange {
    pub min_hz: u32,
    pub max_hz: u32,
    pub res_hz: u32,
}

/// Parse a UAC2 RANGE response for the sampling-frequency
/// control: `wNumSubRanges` (u16) followed by that many
/// `{dMIN, dMAX, dRES}` u32 triplets.
pub fn parse_clock_ranges(buf: &[u8]) -> Vec<ClockSubrange> {
    let mut out = Vec::new();
    if buf.len() < 2 {
        return out;
    }
    let n = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let mut off = 2;
    for _ in 0..n {
        if off + 12 > buf.len() {
            break;
        }
        let rd = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        out.push(ClockSubrange {
            min_hz: rd(off),
            max_hz: rd(off + 4),
            res_hz: rd(off + 8),
        });
        off += 12;
    }
    out
}

/// Does any subrange admit `hz` exactly (inside [min, max] and
/// on the resolution grid; a zero resolution admits the whole
/// interval)?
pub fn clock_rate_admitted(ranges: &[ClockSubrange], hz: u32) -> bool {
    ranges.iter().any(|r| {
        hz >= r.min_hz && hz <= r.max_hz && (r.res_hz == 0 || (hz - r.min_hz) % r.res_hz == 0)
    })
}

/// Validate a runtime rate request against the learned
/// subranges: an admitted rate passes unchanged; a rate inside
/// a subrange's [min, max] but off its resolution grid snaps to
/// the nearest grid point of that subrange; anything no
/// subrange covers returns `None` (the caller must refuse the
/// request rather than issue an out-of-range SET_CUR a clamping
/// device would silently misreport as success).
pub fn snap_clock_rate(ranges: &[ClockSubrange], hz: u32) -> Option<u32> {
    if clock_rate_admitted(ranges, hz) {
        return Some(hz);
    }
    for r in ranges {
        if hz < r.min_hz || hz > r.max_hz || r.res_hz == 0 {
            continue;
        }
        let res = r.res_hz as u64;
        let lo = r.min_hz as u64 + ((hz - r.min_hz) as u64 / res) * res;
        let hi = lo + res;
        let cand = if hi <= r.max_hz as u64 && (hz as u64 - lo) > (hi - hz as u64) {
            hi
        } else {
            lo
        };
        return Some(cand as u32);
    }
    None
}

/// Choose the rate to program from the advertised subranges:
/// prefer exactly 48 kHz when a subrange admits it (respecting
/// the resolution grid), else 44.1 kHz, else the lowest admitted
/// rate. `None` when the clock admits nothing.
pub fn choose_clock_rate(ranges: &[ClockSubrange]) -> Option<u32> {
    if clock_rate_admitted(ranges, 48_000) {
        return Some(48_000);
    }
    if clock_rate_admitted(ranges, 44_100) {
        return Some(44_100);
    }
    ranges.iter().map(|r| r.min_hz).min()
}

// ── Unified topology ───────────────────────────────────────────────
//
// One version-tagged model the bind plan and the sound card are
// both built from. The walker composes the per-descriptor parsers
// above over a whole configuration blob.

/// Which Audio Class revision a device speaks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UacVersion {
    V1,
    V2,
}

/// A terminal in the AC topology (either revision, unified).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UacTerminal {
    pub id: u8,
    pub terminal_type: u16,
    /// For output terminals: the unit/terminal feeding this one.
    /// Zero for input terminals.
    pub source_id: u8,
    /// UAC2 input terminals: the clock entity (source, selector,
    /// or multiplier) named by the descriptor's `bCSourceID`
    /// (Table 4-9); 0 for V1 terminals and output terminals.
    /// Deliberately separate from `source_id`: the topology walk
    /// follows `source_id` as an entity-graph edge, and a clock
    /// entity ID is not a topology node.
    pub clock_source_id: u8,
    pub is_input: bool,
    pub nr_channels: u8,
}

/// A Feature Unit in the AC topology (either revision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacFeatureUnit {
    pub id: u8,
    pub source_id: u8,
    /// Master-channel control bitmap (FEATURE_MUTE / FEATURE_VOLUME
    /// bits), widened from either revision's layout.
    pub master_controls: u16,
    /// Number of logical channels with control bitmaps (including
    /// the master channel at index 0).
    pub channels: u8,
}

/// A Mixer Unit in the AC topology (either revision). The gain
/// matrix is decoded from the descriptor bitmap once the input
/// channel count is resolved from the source clusters (see
/// `UacTopology::resolve_mixer_gains`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacMixerUnit {
    pub id: u8,
    /// Source entity IDs, one per input pin (pin order).
    pub sources: Vec<u8>,
    /// Number of logical output channels (m).
    pub nr_out_channels: u8,
    /// Total logical input channels (n), summed over the source
    /// clusters; 0 when no source cluster could be resolved.
    pub nr_in_channels: u8,
    /// Raw programmable-gain bitmap bytes (MSb-first, row-major),
    /// as decoded from the descriptor.
    pub mixer_controls: Vec<u8>,
    /// Per-(input channel, output channel) programmable-gain
    /// matrix, row-major: `gains[(u-1)*m + (v-1)]` for 1-based
    /// input channel u and output channel v; empty when
    /// `nr_in_channels` is 0. See [`MixerUnit::gain`] for the
    /// bit order; `gains` is that bitmap expanded.
    pub gains: Vec<bool>,
}

impl UacMixerUnit {
    /// Mixer Control Number for input channel `u` (1-based) to
    /// output channel `v` (1-based): `MCN = (u-1)*m + (v-1)`
    /// (UAC2 §4.7.2.6; UAC1 §4.3.2.3). `None` out of range.
    pub fn mcn(&self, u: u8, v: u8) -> Option<u8> {
        if u == 0 || v == 0 {
            return None;
        }
        let m = self.nr_out_channels as usize;
        if m == 0 || (v as usize) > m || (u as usize) > self.nr_in_channels as usize {
            return None;
        }
        Some((((u as usize) - 1) * m + ((v as usize) - 1)) as u8)
    }

    /// Programmable-gain bit for input channel `u` (1-based) to
    /// output channel `v` (1-based). `None` out of range.
    pub fn gain(&self, u: u8, v: u8) -> Option<bool> {
        let mcn = self.mcn(u, v)? as usize;
        self.gains.get(mcn).copied()
    }
}

/// A Selector Unit in the AC topology (either revision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacSelectorUnit {
    pub id: u8,
    /// Source entity IDs, one per input pin (pin order).
    pub sources: Vec<u8>,
}

/// A clock entity (UAC2 only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacClock {
    pub id: u8,
    pub kind: UacClockKind,
    /// For a source: whether SET_CUR frequency is accepted.
    pub freq_programmable: bool,
    /// Terminal this clock is associated with (source only).
    pub assoc_terminal: u8,
    /// For selectors: candidate source clock IDs.
    pub pins: Vec<u8>,
    /// For multipliers: the clock it derives from.
    pub derives_from: u8,
    /// For selectors: the descriptor's `bmControls` byte (D1..0
    /// = Clock Selector Control bit pair, §4.7.2.11); 0 for
    /// sources and multipliers, which carry no selector control.
    pub controls: u8,
}

impl UacClock {
    /// Clock Selector Control bit pair (bmControls D1..0) for a
    /// selector: 0b00 absent, 0b01 read-only, 0b11 host
    /// programmable (0b10 is forbidden by the spec). 0 for
    /// non-selector kinds.
    pub fn selector_control_bits(&self) -> u8 {
        if self.kind == UacClockKind::Selector {
            self.controls & 0x03
        } else {
            0
        }
    }

    /// True when the selector exposes a Clock Selector Control
    /// at all (read-only or programmable).
    pub fn selector_control_present(&self) -> bool {
        self.selector_control_bits() != 0
    }

    /// True when the host may switch the selector's pin
    /// (bit pair 0b11).
    pub fn selector_control_programmable(&self) -> bool {
        self.selector_control_bits() == 0x03
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UacClockKind {
    Source,
    Selector,
    Multiplier,
}

/// The PCM shape of one alternate setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacAltFormat {
    pub channels: u8,
    pub subframe_size: u8,
    pub bit_resolution: u8,
    /// UAC1: discrete rates from FORMAT_TYPE (empty = continuous,
    /// see `range`). UAC2: always empty — rates live on the clock.
    pub rates: Vec<u32>,
    /// UAC1 continuous range (lower, upper).
    pub range: Option<(u32, u32)>,
}

/// One alternate setting of a streaming interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacAlt {
    pub alt_setting: u8,
    pub format: Option<UacAltFormat>,
    /// Iso endpoint address (0 = this alt has no endpoint, the
    /// zero-bandwidth alt 0 shape).
    pub ep_addr: u8,
    pub ep_max_packet: u16,
    pub ep_interval: u8,
    /// Sampling-frequency control present on the endpoint (UAC1
    /// CS_ENDPOINT bmAttributes bit 0). False without a whole
    /// CS_ENDPOINT descriptor (`parse_uac_endpoint_attributes`);
    /// the rate is then not programmed.
    pub ep_freq_control: bool,
    /// Isochronous synchronization type of the data endpoint
    /// (`bmAttributes` bits 3..2, USB 2.0 §9.6.6); 0 when the alt
    /// has no data endpoint.
    pub ep_sync_type: u8,
    /// Data endpoint usage is implicit-feedback data
    /// (`bmAttributes` bits 5..4 == 0b10): this endpoint also
    /// carries the rate feedback for a paired stream. Recorded
    /// for the stream-pairing work; the pump does not yet close
    /// the feedback loop.
    pub ep_implicit_feedback: bool,
    /// Explicit feedback endpoint address in this alt
    /// (`bmAttributes` bits 5..4 == 0b01), 0 when none. Kept
    /// separate from `ep_addr`: a feedback endpoint is not a
    /// data endpoint and must never replace it (or be mistaken
    /// for a capture endpoint). Not yet driven by the pump.
    pub feedback_ep_addr: u8,
    /// Explicit feedback endpoint `bInterval`, 0 when none.
    pub feedback_ep_interval: u8,
}

impl UacAlt {
    /// Endpoint Control Sequence ID on the xHCI — `(ep * 2) + dir`.
    pub fn dci(&self) -> u8 {
        let ep = self.ep_addr & 0x0F;
        let is_in = self.ep_addr & 0x80 != 0;
        (ep * 2) + (if is_in { 1 } else { 0 })
    }
    pub fn is_capture_ep(&self) -> bool {
        self.ep_addr & 0x80 != 0
    }
}

/// One AudioStreaming interface with all of its alt settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacStream {
    pub iface: u8,
    /// Terminal (in the AC topology) this stream connects to.
    pub terminal_link: u8,
    pub alts: Vec<UacAlt>,
}

impl UacStream {
    /// Direction from the first endpoint-bearing alt: an IN
    /// endpoint means the device sends audio (capture).
    pub fn is_capture(&self) -> Option<bool> {
        self.alts
            .iter()
            .find(|a| a.ep_addr != 0)
            .map(|a| a.is_capture_ep())
    }
}

/// A whole device's parsed audio topology.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacTopology {
    pub version: UacVersion,
    pub ac_iface: u8,
    pub terminals: Vec<UacTerminal>,
    pub feature_units: Vec<UacFeatureUnit>,
    pub mixers: Vec<UacMixerUnit>,
    pub selectors: Vec<UacSelectorUnit>,
    pub clocks: Vec<UacClock>,
    pub streams: Vec<UacStream>,
}

impl UacTopology {
    /// Walk a configuration descriptor blob and build the
    /// topology. Finds the AC interface first (its protocol byte
    /// selects the v1/v2 layouts), then decodes the AC block and
    /// every AS interface's alt settings.
    pub fn parse(cfg: &[u8]) -> Result<Self, UacError> {
        // First pass: locate the AC interface + its protocol.
        let mut version = None;
        let mut ac_iface = None;
        let mut i = 0;
        while i + 2 <= cfg.len() {
            let len = cfg[i] as usize;
            if len < 2 || i + len > cfg.len() {
                break;
            }
            if cfg[i + 1] == 0x04 && len >= 9 {
                let (num, _alt, cls, sub, proto) =
                    (cfg[i + 2], cfg[i + 3], cfg[i + 5], cfg[i + 6], cfg[i + 7]);
                if cls == USB_CLASS_AUDIO && sub == USB_AUDIO_SUBCLASS_AUDIOCONTROL {
                    ac_iface = Some(num);
                    // Only the revisions decoded here bind. UAC3
                    // (0x30) changed the class-specific layouts
                    // and any other value is unknown; parsing
                    // either as UAC1 would fabricate a topology.
                    version = Some(match proto {
                        USB_AUDIO_PROTOCOL_UAC1 => UacVersion::V1,
                        USB_AUDIO_PROTOCOL_UAC2 => UacVersion::V2,
                        other => return Err(UacError::UnsupportedProtocol(other)),
                    });
                    break;
                }
            }
            i += len;
        }
        let ac_iface = ac_iface.ok_or(UacError::NotAudio)?;
        let version = version.ok_or(UacError::NotAudio)?;

        let mut topo = UacTopology {
            version,
            ac_iface,
            terminals: Vec::new(),
            feature_units: Vec::new(),
            mixers: Vec::new(),
            selectors: Vec::new(),
            clocks: Vec::new(),
            streams: Vec::new(),
        };

        // Second pass: decode everything, tracking the current
        // interface / alt setting.
        #[derive(PartialEq)]
        enum Ctx {
            None,
            Ac,
            As,
            Other,
        }
        let mut ctx = Ctx::None;
        let mut cur_stream: Option<usize> = None; // index into topo.streams
        let mut i = 0;
        while i + 2 <= cfg.len() {
            let len = cfg[i] as usize;
            if len < 2 || i + len > cfg.len() {
                break;
            }
            let desc = &cfg[i..i + len];
            let dtype = desc[1];
            match dtype {
                0x04 if len >= 9 => {
                    // INTERFACE
                    let (num, alt, cls, sub) = (desc[2], desc[3], desc[5], desc[6]);
                    if cls == USB_CLASS_AUDIO && sub == USB_AUDIO_SUBCLASS_AUDIOCONTROL {
                        ctx = Ctx::Ac;
                        cur_stream = None;
                    } else if cls == USB_CLASS_AUDIO && sub == USB_AUDIO_SUBCLASS_AUDIOSTREAMING {
                        ctx = Ctx::As;
                        // One UacStream per interface number; alt
                        // settings append to it.
                        let idx = match topo.streams.iter().position(|s| s.iface == num) {
                            Some(p) => p,
                            None => {
                                topo.streams.push(UacStream {
                                    iface: num,
                                    terminal_link: 0,
                                    alts: Vec::new(),
                                });
                                topo.streams.len() - 1
                            }
                        };
                        topo.streams[idx].alts.push(UacAlt {
                            alt_setting: alt,
                            format: None,
                            ep_addr: 0,
                            ep_max_packet: 0,
                            ep_interval: 0,
                            ep_freq_control: false,
                            ep_sync_type: 0,
                            ep_implicit_feedback: false,
                            feedback_ep_addr: 0,
                            feedback_ep_interval: 0,
                        });
                        cur_stream = Some(idx);
                    } else {
                        ctx = Ctx::Other;
                        cur_stream = None;
                    }
                }
                0x24 if ctx == Ctx::Ac => {
                    topo.parse_ac_descriptor(desc);
                }
                0x24 if ctx == Ctx::As => {
                    if let Some(si) = cur_stream {
                        topo.parse_as_descriptor(si, desc);
                    }
                }
                0x05 if ctx == Ctx::As && len >= 7 => {
                    // ENDPOINT under the current alt.
                    if let Some(si) = cur_stream {
                        let attrs = desc[3];
                        if attrs & 0x03 == 0x01 {
                            // Isochronous. Usage type (bits 5..4)
                            // decides what this endpoint is: an
                            // explicit feedback endpoint (0b01)
                            // carries rate feedback only and must
                            // not clobber the alt's data endpoint
                            // (descriptor order is not guaranteed);
                            // reserved usage (0b11) is ignored.
                            let usage = (attrs >> EP_USAGE_TYPE_SHIFT) & 0x03;
                            let alt = topo.streams[si].alts.last_mut().unwrap();
                            match usage {
                                EP_USAGE_FEEDBACK => {
                                    alt.feedback_ep_addr = desc[2];
                                    alt.feedback_ep_interval = desc[6];
                                }
                                EP_USAGE_DATA | EP_USAGE_IMPLICIT_FEEDBACK_DATA => {
                                    alt.ep_addr = desc[2];
                                    alt.ep_max_packet = u16::from_le_bytes([desc[4], desc[5]]);
                                    alt.ep_interval = desc[6];
                                    alt.ep_sync_type = (attrs >> EP_SYNC_TYPE_SHIFT) & 0x03;
                                    alt.ep_implicit_feedback =
                                        usage == EP_USAGE_IMPLICIT_FEEDBACK_DATA;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                0x25 if ctx == Ctx::As && len >= 7 && version == UacVersion::V1 => {
                    // CS_ENDPOINT (EP_GENERAL): bmAttributes bit 0
                    // = sampling-frequency control.
                    if let Some(si) = cur_stream {
                        if desc[2] == 0x01 {
                            let alt = topo.streams[si].alts.last_mut().unwrap();
                            alt.ep_freq_control = desc[3] & 0x01 != 0;
                        }
                    }
                }
                _ => {}
            }
            i += len;
        }
        // Mixer gain matrices need the whole topology: resolve
        // each mixer's input-channel count from its sources'
        // clusters and expand the bitmap (see
        // `resolve_mixer_gains`).
        topo.resolve_mixer_gains();
        Ok(topo)
    }

    /// The devices whose descriptors are wrong about the
    /// sampling-frequency control of their endpoints
    /// (`snd_usb_audioformat_attributes_quirk`).
    pub fn apply_rate_control_quirk(&mut self, vendor: u16, product: u16) {
        let freq_control = match (vendor, product) {
            // AudioTrak Optoplay: says it has the control, and has not.
            (0x0A92, 0x0053) => false,
            // Creative SB Audigy 2 NX and M-Audio Audiophile USB: the
            // other way round.
            (0x041E, 0x3020) | (0x0763, 0x2003) => true,
            _ => return,
        };
        for alt in self.streams.iter_mut().flat_map(|s| &mut s.alts) {
            alt.ep_freq_control = freq_control && alt.ep_addr != 0;
        }
    }

    /// Whether the endpoint of `choice` has a sampling-frequency
    /// control ([`UacAlt::ep_freq_control`]).
    fn has_freq_control(&self, choice: &StreamChoice) -> bool {
        self.streams
            .iter()
            .filter(|s| s.iface == choice.iface)
            .flat_map(|s| &s.alts)
            .any(|a| a.alt_setting == choice.alt_setting && a.ep_freq_control)
    }

    /// Resolve every mixer's input-channel count (n) from its
    /// sources and expand its gain bitmap into the per-(input,
    /// output) matrix. `n` is the sum of the source clusters'
    /// channel counts (UAC2 §4.7.2.6; UAC1 §4.3.2.3); a source
    /// whose cluster cannot be resolved contributes 0, and a
    /// mixer left with n = 0 keeps an empty matrix (its source
    /// edges still serve the path walk).
    fn resolve_mixer_gains(&mut self) {
        for i in 0..self.mixers.len() {
            let (sources, m) = {
                let mx = &self.mixers[i];
                (mx.sources.clone(), mx.nr_out_channels)
            };
            let mut n = 0u8;
            for src in &sources {
                n = n.saturating_add(self.output_channels(*src));
            }
            let total = (n as usize) * (m as usize);
            // The spec caps (n·m) at 256 (v2; v1 caps n and m at
            // 254 each, so the same bound holds); bits past the
            // cap cannot be addressed by an MCN and are dropped.
            let total = total.min(256);
            let mut gains = Vec::with_capacity(total);
            for bit in 0..total {
                let byte = self.mixers[i]
                    .mixer_controls
                    .get(bit / 8)
                    .copied()
                    .unwrap_or(0);
                gains.push(byte & (0x80 >> (bit % 8)) != 0);
            }
            self.mixers[i].nr_in_channels = n;
            self.mixers[i].gains = gains;
        }
    }

    /// Logical output-channel count of the entity `id`: a
    /// terminal's cluster size, a Feature Unit's logical channels
    /// (master excluded), a mixer's output channels, or — for a
    /// selector unit, whose inputs all share one cluster — the
    /// first resolvable input's count. 0 when the entity is
    /// unknown or carries no cluster. Cycle-safe: an entity is
    /// expanded at most once per call. The device sets how many
    /// selectors follow one another, so they wait in a list and not
    /// on the stack.
    fn output_channels(&self, id: u8) -> u8 {
        let mut seen: Vec<u8> = Vec::new();
        let mut waiting: Vec<u8> = alloc::vec![id];
        while let Some(id) = waiting.pop() {
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            let channels = if let Some(t) = self.terminals.iter().find(|t| t.id == id) {
                t.nr_channels
            } else if let Some(f) = self.feature_units.iter().find(|f| f.id == id) {
                // `channels` counts the master entry plus one per
                // logical channel.
                f.channels.saturating_sub(1)
            } else if let Some(m) = self.mixers.iter().find(|m| m.id == id) {
                m.nr_out_channels
            } else {
                if let Some(s) = self.selectors.iter().find(|s| s.id == id) {
                    // The first pin comes off the end first.
                    waiting.extend(s.sources.iter().rev());
                }
                0
            };
            if channels != 0 {
                return channels;
            }
        }
        0
    }

    fn parse_ac_descriptor(&mut self, desc: &[u8]) {
        if desc.len() < 3 {
            return;
        }
        match (self.version, desc[2]) {
            (UacVersion::V1, AC_SUBTYPE_INPUT_TERMINAL) => {
                if let Ok(t) = InputTerminal::parse(desc) {
                    self.terminals.push(UacTerminal {
                        id: t.terminal_id,
                        terminal_type: t.terminal_type,
                        source_id: 0,
                        clock_source_id: 0,
                        is_input: true,
                        nr_channels: t.nr_channels,
                    });
                }
            }
            (UacVersion::V1, AC_SUBTYPE_OUTPUT_TERMINAL) => {
                if let Ok(t) = OutputTerminal::parse(desc) {
                    self.terminals.push(UacTerminal {
                        id: t.terminal_id,
                        terminal_type: t.terminal_type,
                        source_id: t.source_id,
                        clock_source_id: 0,
                        is_input: false,
                        nr_channels: 0,
                    });
                }
            }
            (UacVersion::V1, AC_SUBTYPE_MIXER_UNIT) => {
                if let Ok(m) = MixerUnit::parse(desc, UacVersion::V1) {
                    self.mixers.push(UacMixerUnit {
                        id: m.unit_id,
                        sources: m.sources,
                        nr_out_channels: m.nr_out_channels,
                        nr_in_channels: 0,
                        mixer_controls: m.mixer_controls,
                        gains: Vec::new(),
                    });
                }
            }
            (UacVersion::V1, AC_SUBTYPE_SELECTOR_UNIT) => {
                if let Ok(s) = SelectorUnit::parse(desc, UacVersion::V1) {
                    self.selectors.push(UacSelectorUnit {
                        id: s.unit_id,
                        sources: s.sources,
                    });
                }
            }
            (UacVersion::V1, AC_SUBTYPE_FEATURE_UNIT) => {
                if let Ok(f) = FeatureUnit::parse(desc) {
                    self.feature_units.push(UacFeatureUnit {
                        id: f.unit_id,
                        source_id: f.source_id,
                        master_controls: f.controls.first().copied().unwrap_or(0),
                        channels: f.controls.len() as u8,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_INPUT_TERMINAL) => {
                if let Ok(t) = InputTerminal2::parse(desc) {
                    self.terminals.push(UacTerminal {
                        id: t.terminal_id,
                        terminal_type: t.terminal_type,
                        source_id: 0,
                        clock_source_id: t.clock_source_id,
                        is_input: true,
                        nr_channels: t.nr_channels,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_OUTPUT_TERMINAL) => {
                if let Ok(t) = OutputTerminal2::parse(desc) {
                    self.terminals.push(UacTerminal {
                        id: t.terminal_id,
                        terminal_type: t.terminal_type,
                        source_id: t.source_id,
                        clock_source_id: 0,
                        is_input: false,
                        nr_channels: 0,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_MIXER_UNIT) => {
                if let Ok(m) = MixerUnit::parse(desc, UacVersion::V2) {
                    self.mixers.push(UacMixerUnit {
                        id: m.unit_id,
                        sources: m.sources,
                        nr_out_channels: m.nr_out_channels,
                        nr_in_channels: 0,
                        mixer_controls: m.mixer_controls,
                        gains: Vec::new(),
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_SELECTOR_UNIT) => {
                if let Ok(s) = SelectorUnit::parse(desc, UacVersion::V2) {
                    self.selectors.push(UacSelectorUnit {
                        id: s.unit_id,
                        sources: s.sources,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_FEATURE_UNIT) => {
                if let Ok(f) = FeatureUnit2::parse(desc) {
                    self.feature_units.push(UacFeatureUnit {
                        id: f.unit_id,
                        source_id: f.source_id,
                        master_controls: f.master_controls(),
                        channels: f.controls.len() as u8,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_CLOCK_SOURCE) => {
                if let Ok(c) = ClockSource::parse(desc) {
                    self.clocks.push(UacClock {
                        id: c.clock_id,
                        kind: UacClockKind::Source,
                        freq_programmable: c.freq_programmable(),
                        assoc_terminal: c.assoc_terminal,
                        pins: Vec::new(),
                        derives_from: 0,
                        controls: 0,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_CLOCK_SELECTOR) => {
                if let Ok(c) = ClockSelector::parse(desc) {
                    self.clocks.push(UacClock {
                        id: c.clock_id,
                        kind: UacClockKind::Selector,
                        freq_programmable: false,
                        assoc_terminal: 0,
                        pins: c.pins,
                        derives_from: 0,
                        controls: c.controls,
                    });
                }
            }
            (UacVersion::V2, AC_SUBTYPE_CLOCK_MULTIPLIER) => {
                if let Ok(c) = ClockMultiplier::parse(desc) {
                    self.clocks.push(UacClock {
                        id: c.clock_id,
                        kind: UacClockKind::Multiplier,
                        freq_programmable: false,
                        assoc_terminal: 0,
                        pins: Vec::new(),
                        derives_from: c.source_clock_id,
                        controls: 0,
                    });
                }
            }
            _ => {}
        }
    }

    fn parse_as_descriptor(&mut self, stream_idx: usize, desc: &[u8]) {
        if desc.len() < 3 {
            return;
        }
        match desc[2] {
            AS_SUBTYPE_GENERAL => match self.version {
                UacVersion::V1 => {
                    if let Ok(g) = AsGeneral::parse(desc) {
                        let s = &mut self.streams[stream_idx];
                        s.terminal_link = g.terminal_link;
                        // PCM alts get a placeholder format the
                        // FORMAT_TYPE descriptor that follows fills
                        // in; non-PCM alts stay format-less (and
                        // therefore unusable to the sound layer).
                        if g.format_tag == FORMAT_TAG_PCM {
                            if let Some(a) = s.alts.last_mut() {
                                if a.format.is_none() {
                                    a.format = Some(UacAltFormat {
                                        channels: 0,
                                        subframe_size: 0,
                                        bit_resolution: 0,
                                        rates: Vec::new(),
                                        range: None,
                                    });
                                }
                            }
                        }
                    }
                }
                UacVersion::V2 => {
                    if let Ok(g) = AsGeneral2::parse(desc) {
                        let s = &mut self.streams[stream_idx];
                        s.terminal_link = g.terminal_link;
                        if g.formats & 0x01 != 0 {
                            // PCM present.
                            if let Some(a) = s.alts.last_mut() {
                                a.format = Some(UacAltFormat {
                                    channels: g.nr_channels,
                                    subframe_size: 2,
                                    bit_resolution: 16,
                                    rates: Vec::new(),
                                    range: None,
                                });
                            }
                        }
                    }
                }
            },
            AS_SUBTYPE_FORMAT_TYPE => match self.version {
                UacVersion::V1 => {
                    if let Ok(f) = FormatTypeI::parse(desc) {
                        let s = &mut self.streams[stream_idx];
                        if let Some(a) = s.alts.last_mut() {
                            if let Some(fmt) = a.format.as_mut() {
                                fmt.channels = f.nr_channels;
                                fmt.subframe_size = f.subframe_size;
                                fmt.bit_resolution = f.bit_resolution;
                                fmt.rates = f.sample_rates.clone();
                                if let (Some(lo), Some(hi)) = (f.range_lower_hz, f.range_upper_hz) {
                                    fmt.range = Some((lo, hi));
                                }
                            }
                        }
                    }
                }
                UacVersion::V2 => {
                    if let Ok(f) = FormatTypeI2::parse(desc) {
                        let s = &mut self.streams[stream_idx];
                        if let Some(a) = s.alts.last_mut() {
                            if let Some(fmt) = a.format.as_mut() {
                                fmt.subframe_size = f.subslot_size;
                                fmt.bit_resolution = f.bit_resolution;
                            }
                        }
                    }
                }
            },
            _ => {}
        }
    }

    /// The Feature Unit on the path feeding `terminal_id`.
    ///
    /// Breadth-first over the entity graph from the terminal:
    /// downstream edges follow source links (an FU whose source
    /// is the node; a mixer/selector unit listing the node as an
    /// input pin), and upstream edges walk back through a
    /// mixer/selector unit's own sources and through an Output
    /// Terminal's `source_id` (the capture direction: the FU
    /// feeding the mixer that feeds the streaming terminal).
    /// Downstream neighbours are queued before upstream ones, so
    /// the FU on the stream's own branch wins over an FU on a
    /// sibling input branch of a shared mixer. Headset topologies
    /// are the degenerate case (direct IT → FU → OT chain); an
    /// FU behind a mixer/selector unit is found the same way.
    /// Returns `None` when no Feature Unit is reachable (the
    /// stream still binds and streams, with no mixer controls).
    pub fn feature_unit_for(&self, terminal_id: u8) -> Option<&UacFeatureUnit> {
        let mut visited: Vec<u8> = Vec::new();
        let mut queue: Vec<u8> = Vec::new();
        queue.push(terminal_id);
        // An Output Terminal's source is the entity feeding it;
        // seed the walk there too (capture direction).
        if let Some(t) = self.terminals.iter().find(|t| t.id == terminal_id) {
            if t.source_id != 0 {
                queue.push(t.source_id);
            }
        }
        let mut head = 0;
        while head < queue.len() {
            let node = queue[head];
            head += 1;
            if visited.contains(&node) {
                continue;
            }
            visited.push(node);
            if let Some(f) = self.feature_units.iter().find(|f| f.id == node) {
                return Some(f);
            }
            // Downstream first: units taking this node as a source.
            for f in self.feature_units.iter().filter(|f| f.source_id == node) {
                if !visited.contains(&f.id) && !queue.contains(&f.id) {
                    queue.push(f.id);
                }
            }
            for m in self.mixers.iter().filter(|m| m.sources.contains(&node)) {
                if !visited.contains(&m.id) && !queue.contains(&m.id) {
                    queue.push(m.id);
                }
            }
            for s in self.selectors.iter().filter(|s| s.sources.contains(&node)) {
                if !visited.contains(&s.id) && !queue.contains(&s.id) {
                    queue.push(s.id);
                }
            }
            // Upstream through mixer/selector units only: their
            // sources feed them, so an FU upstream of a mixer on
            // this path is reachable here (capture direction).
            // Terminals are never expanded upstream: an Input
            // Terminal has no source, and an Output Terminal's
            // source was seeded above.
            if let Some(m) = self.mixers.iter().find(|m| m.id == node) {
                for src in &m.sources {
                    if !visited.contains(src) && !queue.contains(src) {
                        queue.push(*src);
                    }
                }
            }
            if let Some(s) = self.selectors.iter().find(|s| s.id == node) {
                for src in &s.sources {
                    if !visited.contains(src) && !queue.contains(src) {
                        queue.push(*src);
                    }
                }
            }
        }
        None
    }

    /// The clock selector on the path to clock source
    /// `source_id`, if any: the first selector (in descriptor
    /// order) whose input pins list the source, with the 1-based
    /// pin number that selects it. `None` when no selector lists
    /// the source — the stream is clocked straight from the
    /// source. A selector listing the resolved source is the
    /// in-model signal that the stream is clocked through it
    /// (the terminal's `bCSourceID` names the selector in that
    /// case, and `clock_for_terminal` resolves through it);
    /// switching its pin to the resolved source is a no-op when
    /// the stream was already clocked from it.
    pub fn selector_for_source(&self, source_id: u8) -> Option<(&UacClock, u8)> {
        for c in self
            .clocks
            .iter()
            .filter(|c| c.kind == UacClockKind::Selector)
        {
            for (i, pin) in c.pins.iter().enumerate() {
                if *pin == source_id {
                    return Some((c, (i + 1) as u8));
                }
            }
        }
        None
    }

    /// Resolve the clock entity named by `entity_id` to the
    /// clock source driving it, for the terminal `terminal_id`
    /// (UAC2): a source resolves directly; a selector resolves
    /// to the pin whose source is associated with the terminal
    /// (the sources' `assoc_terminal` fields name their
    /// terminals); a multiplier follows `derives_from` down to
    /// its source. `None` when the entity is unknown, a selector
    /// names no source associated with the terminal, or a
    /// multiplier chain dead-ends or cycles — the caller then
    /// falls back to the `assoc_terminal` scan. Cycle-safe: an
    /// entity is expanded at most once per call.
    fn resolve_clock_entity(&self, entity_id: u8, terminal_id: u8) -> Option<&UacClock> {
        let mut seen = Vec::new();
        let mut id = entity_id;
        loop {
            if seen.contains(&id) {
                return None;
            }
            seen.push(id);
            let c = self.clocks.iter().find(|c| c.id == id)?;
            match c.kind {
                UacClockKind::Source => return Some(c),
                UacClockKind::Selector => {
                    for pin in &c.pins {
                        if let Some(src) = self.clocks.iter().find(|s| {
                            s.id == *pin
                                && s.kind == UacClockKind::Source
                                && s.assoc_terminal == terminal_id
                        }) {
                            return Some(src);
                        }
                    }
                    return None;
                }
                UacClockKind::Multiplier => {
                    if c.derives_from == 0 {
                        return None;
                    }
                    id = c.derives_from;
                }
            }
        }
    }

    /// Resolve the clock entity that drives the stream linked to
    /// `terminal_id` (UAC2): first the terminal's `bCSourceID`
    /// (Table 4-9 — the spec mechanism for terminal→clock
    /// association), then a source associated with the terminal,
    /// else the selector/multiplier chain pointing at one, else
    /// the device's only clock source.
    pub fn clock_for_terminal(&self, terminal_id: u8) -> Option<&UacClock> {
        if let Some(t) = self.terminals.iter().find(|t| t.id == terminal_id) {
            if t.clock_source_id != 0 {
                if let Some(c) = self.resolve_clock_entity(t.clock_source_id, terminal_id) {
                    return Some(c);
                }
            }
        }
        if let Some(c) = self
            .clocks
            .iter()
            .find(|c| c.kind == UacClockKind::Source && c.assoc_terminal == terminal_id)
        {
            return Some(c);
        }
        if self.clocks.len() == 1 {
            return self.clocks.first();
        }
        // A selector whose (single) pin set includes a source
        // associated with the terminal.
        for c in self
            .clocks
            .iter()
            .filter(|c| c.kind == UacClockKind::Selector)
        {
            for pin in &c.pins {
                if let Some(src) = self.clocks.iter().find(|s| {
                    s.id == *pin
                        && s.kind == UacClockKind::Source
                        && s.assoc_terminal == terminal_id
                }) {
                    return Some(src);
                }
            }
        }
        None
    }
}

// ── Class enumeration + bind ───────────────────────────────────────
//
// "Is this a UAC device, and if so claim it": topology walk →
// bind conversation → sound-card publication → registry entry.

extern crate alloc;

use narf_lib::sync::SharedRegistryLock;

/// One bound UAC device — slot id + AudioControl interface number.
#[derive(Clone, Debug)]
pub struct UacDevice {
    pub slot_id: u8,
    /// `bInterfaceNumber` of the AudioControl interface.
    pub ac_iface: u8,
    /// DCI of the iso-OUT endpoint (playback). 0 = no playback EP
    /// found in the descriptor.
    pub iso_out_dci: u8,
    /// DCI of the iso-IN endpoint (capture / microphone). 0 = none.
    pub iso_in_dci: u8,
    /// Sound-card state when the bind published a card (`None`
    /// for AudioControl-only devices with no usable stream).
    pub card: Option<alloc::sync::Arc<crate::uac_card::UacCardState>>,
    /// Why no card was published although the device has usable
    /// streams: `Some` when `register_card` failed and the bind
    /// degraded to registry-only, `None` when a card was
    /// published — and also `None` for AudioControl-only
    /// devices, which publish no card by design.
    pub card_error: Option<narf_drivers_sound::SoundError>,
    /// Index of the xHCI controller the device is on
    /// ([`crate::xhci::Xhci::id`]); `slot_id` is only unique within it.
    pub controller: u8,
}

/// System-wide registry of bound UAC devices (records carry their
/// controller).
pub static UAC_DEVICES: SharedRegistryLock<Vec<UacDevice>> = SharedRegistryLock::new(Vec::new());

/// The negotiated shape of one direction, chosen at bind time.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamChoice {
    pub iface: u8,
    pub alt_setting: u8,
    pub ep_addr: u8,
    pub dci: u8,
    pub channels: u8,
    pub subframe_size: u8,
    pub bit_resolution: u8,
    /// Sampling rate to program at bind (Hz). For UAC2 this is
    /// the preferred rate; the RANGE response may adjust it (see
    /// `BindOutcome::clock_rate_hz`).
    pub rate_hz: u32,
    /// Terminal the stream links to (FU lookup + clock lookup).
    pub terminal_link: u8,
    pub capture: bool,
}

/// Rates (Hz) one alt can serve through the sound layer: UAC1
/// from its FORMAT_TYPE discrete list / continuous range,
/// intersected with the sound layer's rate set; UAC2 the full
/// standard set (the clock RANGE response narrows it at bind).
/// Empty when the alt's shape is not sound-representable.
pub fn alt_sound_rates(alt: &UacAlt, version: UacVersion) -> Vec<u32> {
    let Some(fmt) = &alt.format else {
        return Vec::new();
    };
    if !matches!(fmt.channels, 1 | 2 | 4 | 6 | 8) {
        return Vec::new();
    }
    if !matches!(
        (fmt.subframe_size, fmt.bit_resolution),
        (2, 1..=16) | (3, 20) | (3, 24) | (4, 1..=32)
    ) {
        return Vec::new();
    }
    const STD: [u32; 6] = [44_100, 48_000, 88_200, 96_000, 176_400, 192_000];
    match version {
        UacVersion::V1 => {
            if !fmt.rates.is_empty() {
                return STD.into_iter().filter(|r| fmt.rates.contains(r)).collect();
            }
            match fmt.range {
                Some((lo, hi)) => STD.into_iter().filter(|r| *r >= lo && *r <= hi).collect(),
                None => Vec::new(),
            }
        }
        UacVersion::V2 => STD.to_vec(),
    }
}

/// Pick the default (alt, rate) for one stream: prefer 48 kHz,
/// then 44.1 kHz, then the highest representable rate; among alts
/// serving the chosen rate pick the smallest max-packet that
/// still fits one millisecond of audio (bandwidth economy).
pub fn choose_stream_default(stream: &UacStream, version: UacVersion) -> Option<StreamChoice> {
    let capture = stream.is_capture()?;
    let mut best: Option<(u32, &UacAlt)> = None;
    for alt in &stream.alts {
        if alt.ep_addr == 0 {
            continue;
        }
        let Some(fmt) = &alt.format else {
            continue;
        };
        for rate in alt_sound_rates(alt, version) {
            let frame_bytes = fmt.channels as u32 * fmt.subframe_size as u32;
            let need = (rate * frame_bytes).div_ceil(1000);
            if (alt.ep_max_packet as u32) < need {
                continue;
            }
            let better = match best {
                None => true,
                Some((br, ba)) => {
                    rate_pref(rate) < rate_pref(br)
                        || (rate == br && alt.ep_max_packet < ba.ep_max_packet)
                }
            };
            if better {
                best = Some((rate, alt));
            }
        }
    }
    let (rate, alt) = best?;
    let fmt = alt.format.as_ref()?;
    Some(StreamChoice {
        iface: stream.iface,
        alt_setting: alt.alt_setting,
        ep_addr: alt.ep_addr,
        dci: alt.dci(),
        channels: fmt.channels,
        subframe_size: fmt.subframe_size,
        bit_resolution: fmt.bit_resolution,
        rate_hz: rate,
        terminal_link: stream.terminal_link,
        capture,
    })
}

fn rate_pref(hz: u32) -> u32 {
    match hz {
        48_000 => 0,
        44_100 => 1,
        r => 100 + (192_000 - r.min(192_000)),
    }
}

// ── Bind conversation (plan + executor) ────────────────────────────
//
// The bind is a pure, ordered plan of control transfers built
// from the topology; the executor is a trivial loop over it.
// Fatal steps abort the bind: the configuration, the alternate
// setting and the clock selector, without which nothing could play.
// Informational GETs are non-fatal and fall back to spec defaults. So
// are the rate, the volume and the mute, as in Linux: a device that
// refuses one has a card all the same.

/// One control transfer in a bind plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlStep {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub data: StepData,
    /// A failed fatal step aborts the bind.
    pub fatal: bool,
    /// What an IN response, or a refusal, means for the outcome
    /// record.
    pub slot: ResponseSlot,
    /// For a UAC2 clock SET_CUR: resolve the OUT payload against
    /// this direction's stored RANGE response at execution time.
    pub resolve_rate_from_range: Option<bool>,
    /// For a UAC2 clock-selector SET_CUR: at execution time,
    /// issue the transfer only when the direction's recorded
    /// current pin differs from the payload's desired pin (see
    /// `selector_pin_switch_needed`); a missing GET_CUR response
    /// means "unknown — issue it". `Some(capture)` names the
    /// direction whose recorded pin is compared.
    pub set_selector_pin_if_differs: Option<bool>,
    /// For a Feature Unit volume SET_CUR: at execution time, issue
    /// the transfer only when the direction has a volume control
    /// ([`BindOutcome::has_volume`]), and send
    /// [`BindOutcome::bind_volume`].
    pub only_with_volume: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepData {
    /// No data stage, or an OUT stage with these bytes.
    Out(Vec<u8>),
    /// IN stage of up to this many bytes.
    In(usize),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResponseSlot {
    None,
    /// Sampling-frequency RANGE response of the stream's clock.
    ClockRange {
        capture: bool,
    },
    /// Current sampling frequency of a fixed (non-programmable)
    /// clock.
    ClockCur {
        capture: bool,
    },
    /// The rate SET_CUR, on the endpoint (UAC1) or the clock. It has
    /// no response; a refusal is recorded (`record_refusal`).
    RateSet {
        capture: bool,
    },
    /// Current pin of the stream's clock selector (1-byte
    /// Layout 1 payload, 1-based pin number).
    ClockSelectorCur {
        capture: bool,
    },
    FuVolumeMin {
        capture: bool,
    },
    FuVolumeMax {
        capture: bool,
    },
    FuVolumeRes {
        capture: bool,
    },
    /// RANGE response of a UAC2 Feature Unit's volume: all three in
    /// one.
    FuVolumeRange {
        capture: bool,
    },
}

/// The volume range of a Feature Unit that does not say: −128 dB ..
/// 0 dB, 1 dB steps.
pub(crate) const DEFAULT_VOLUME_RANGE: (i32, i32, i32) = (i16::MIN as i32, 0, 256);

/// Facts gathered while executing a bind plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindOutcome {
    /// Per direction [playback, capture]: (min, max, res) in
    /// dB×256 as read from the Feature Unit.
    pub volume_range: [Option<(i32, i32, i32)>; 2],
    /// Rate actually programmed (or read back) on a UAC2 clock,
    /// per direction [playback, capture]. 0 when the device refused
    /// the rate, on a UAC1 endpoint too: the first `prepare` then
    /// sends it again and reports the error.
    pub clock_rate_hz: [Option<u32>; 2],
    /// Clock subranges seen (UAC2), per direction.
    pub clock_ranges: [Vec<ClockSubrange>; 2],
    /// Current clock-selector pin (1-based) read back at bind,
    /// per direction [playback, capture]. `None` when the
    /// selector GET_CUR was not issued (single-pin selector, or
    /// no selector control) or failed.
    pub selector_pin_cur: [Option<u8>; 2],
    /// Steps completed (attempted non-fatal failures included; a
    /// selector SET_CUR skipped because the pin already matches, and
    /// a volume SET_CUR without a volume control, count as completed).
    pub steps_executed: usize,
}

impl BindOutcome {
    pub fn dir_idx(capture: bool) -> usize {
        if capture {
            1
        } else {
            0
        }
    }

    /// Whether the volume range read from the direction's Feature
    /// Unit is one a control can have: `__build_feature_ctl` leaves
    /// out a control whose maximum is not above its minimum. A range
    /// that could not be read is not held against it.
    pub fn has_volume(&self, capture: bool) -> bool {
        self.volume_range[Self::dir_idx(capture)].is_none_or(|(min, max, _)| min < max)
    }

    /// The volume the bind leaves the direction at: 0 dB, or what the
    /// range read from its Feature Unit has nearest to that.
    pub fn bind_volume(&self, capture: bool) -> i32 {
        let (min, max, _) =
            self.volume_range[Self::dir_idx(capture)].unwrap_or(DEFAULT_VOLUME_RANGE);
        let loudest = max.min(0);
        loudest.max(min)
    }
}

/// Whether a clock-selector SET_CUR to `desired_pin` (1-based)
/// must be issued for `capture`'s direction: yes when no current
/// pin was recorded (the GET_CUR was not issued or failed — fail
/// closed by switching explicitly, since an unknown pin may be
/// the wrong source), or when the recorded pin differs; no when
/// the recorded pin already equals the desired pin.
pub fn selector_pin_switch_needed(outcome: &BindOutcome, capture: bool, desired_pin: u8) -> bool {
    let i = BindOutcome::dir_idx(capture);
    outcome.selector_pin_cur[i].is_none_or(|cur| cur != desired_pin)
}

/// Build the full ordered bind conversation for a device:
/// SET_CONFIGURATION, then per direction (in `choices` order)
/// SET_INTERFACE → clock-selector pin switch (UAC2, when the
/// stream is clocked through a multi-pin selector: GET_CUR
/// current pin, then SET_CUR only if it differs) → sampling
/// frequency → FeatureUnit range + set.
pub fn build_bind_plan(
    topo: &UacTopology,
    cfg_value: u8,
    choices: &[StreamChoice],
) -> Vec<ControlStep> {
    let plain =
        |request_type: u8, request: u8, value: u16, index: u16, data: StepData, fatal: bool| {
            ControlStep {
                request_type,
                request,
                value,
                index,
                data,
                fatal,
                slot: ResponseSlot::None,
                resolve_rate_from_range: None,
                set_selector_pin_if_differs: None,
                only_with_volume: None,
            }
        };
    let mut steps = alloc::vec![plain(
        0x00,
        crate::hid::STD_REQ_SET_CONFIGURATION,
        cfg_value as u16,
        0,
        StepData::Out(Vec::new()),
        true,
    )];
    for choice in choices {
        steps.push(plain(
            0x01,
            crate::control::REQ_SET_INTERFACE,
            choice.alt_setting as u16,
            choice.iface as u16,
            StepData::Out(Vec::new()),
            true,
        ));
        // Sampling frequency.
        match topo.version {
            // `set_sample_rate_v1`: an endpoint without the control
            // has one rate, and may stall the request.
            UacVersion::V1 if !topo.has_freq_control(choice) => {}
            UacVersion::V1 => {
                let mut set_cur = plain(
                    0x22,
                    REQ_SET_CUR,
                    (SAMPLING_FREQUENCY_CONTROL as u16) << 8,
                    choice.ep_addr as u16,
                    StepData::Out(encode_sampling_freq(choice.rate_hz).to_vec()),
                    false,
                );
                set_cur.slot = ResponseSlot::RateSet {
                    capture: choice.capture,
                };
                steps.push(set_cur);
            }
            UacVersion::V2 => {
                if let Some(clock) = topo.clock_for_terminal(choice.terminal_link) {
                    // Clock-selector pin switch, before rate
                    // programming: when the resolved source is
                    // reached through a selector, the stream is
                    // still clocked by whatever pin the selector
                    // currently selects until we switch it.
                    // Skipped for single-pin selectors (nothing
                    // to switch, and some such selectors carry
                    // no control at all) and for selectors whose
                    // control is absent; a read-only control
                    // gets the GET_CUR only (we can observe the
                    // pin, not switch it).
                    if clock.kind == UacClockKind::Source {
                        if let Some((sel, pin)) = topo.selector_for_source(clock.id) {
                            if sel.pins.len() >= 2 && sel.selector_control_present() {
                                let sidx = ((sel.id as u16) << 8) | topo.ac_iface as u16;
                                let sval = (CLOCK_CS_SELECTOR_CONTROL as u16) << 8;
                                let mut get_cur =
                                    plain(0xA1, REQ_CUR, sval, sidx, StepData::In(1), false);
                                get_cur.slot = ResponseSlot::ClockSelectorCur {
                                    capture: choice.capture,
                                };
                                steps.push(get_cur);
                                if sel.selector_control_programmable() {
                                    let mut set_cur = plain(
                                        0x21,
                                        REQ_CUR,
                                        sval,
                                        sidx,
                                        StepData::Out(alloc::vec![pin]),
                                        true,
                                    );
                                    set_cur.set_selector_pin_if_differs = Some(choice.capture);
                                    steps.push(set_cur);
                                }
                            }
                        }
                    }
                    let idx = ((clock.id as u16) << 8) | topo.ac_iface as u16;
                    let val = (CLOCK_CS_SAMPLING_FREQUENCY as u16) << 8;
                    if clock.freq_programmable {
                        let mut get_range =
                            plain(0xA1, REQ_RANGE, val, idx, StepData::In(2 + 12 * 8), false);
                        get_range.slot = ResponseSlot::ClockRange {
                            capture: choice.capture,
                        };
                        steps.push(get_range);
                        let mut set_cur = plain(
                            0x21,
                            REQ_CUR,
                            val,
                            idx,
                            StepData::Out(choice.rate_hz.to_le_bytes().to_vec()),
                            false,
                        );
                        set_cur.slot = ResponseSlot::RateSet {
                            capture: choice.capture,
                        };
                        set_cur.resolve_rate_from_range = Some(choice.capture);
                        steps.push(set_cur);
                    } else {
                        // Fixed clock: read the rate the card must
                        // advertise. GET_CUR on a UAC2 clock uses
                        // bRequest CUR (0x01) with an IN stage.
                        let mut get_cur = plain(0xA1, REQ_CUR, val, idx, StepData::In(4), false);
                        get_cur.slot = ResponseSlot::ClockCur {
                            capture: choice.capture,
                        };
                        steps.push(get_cur);
                    }
                }
            }
        }
        // Feature Unit on this direction's path: learn the volume
        // range, then program 0 dB (or what the range has nearest)
        // and unmute. A device that refuses keeps what it has:
        // mixer errors do not undo a card.
        if let Some(fu) = topo.feature_unit_for(choice.terminal_link) {
            let idx = fu_windex(fu.id, topo.ac_iface);
            let mc = fu.master_controls;
            if mc & FEATURE_VOLUME != 0 {
                let capture = choice.capture;
                // UAC2 has one request for the three (`get_ctl_range_v2`).
                let uac1 = [
                    (REQ_GET_MIN, 2, ResponseSlot::FuVolumeMin { capture }),
                    (REQ_GET_MAX, 2, ResponseSlot::FuVolumeMax { capture }),
                    (REQ_GET_RES, 2, ResponseSlot::FuVolumeRes { capture }),
                ];
                let uac2 = [(REQ_RANGE, 8, ResponseSlot::FuVolumeRange { capture })];
                let reads: &[(u8, usize, ResponseSlot)] = match topo.version {
                    UacVersion::V1 => &uac1,
                    UacVersion::V2 => &uac2,
                };
                for &(req, len, slot) in reads {
                    let mut s = plain(
                        0xA1,
                        req,
                        fu_wvalue(FU_CS_VOLUME, CHANNEL_MASTER),
                        idx,
                        StepData::In(len),
                        false,
                    );
                    s.slot = slot;
                    steps.push(s);
                }
                let mut set_cur = plain(
                    0x21,
                    REQ_SET_CUR,
                    fu_wvalue(FU_CS_VOLUME, CHANNEL_MASTER),
                    idx,
                    StepData::Out(encode_volume(0).to_vec()),
                    false,
                );
                set_cur.only_with_volume = Some(choice.capture);
                steps.push(set_cur);
            }
            if mc & FEATURE_MUTE != 0 {
                steps.push(plain(
                    0x21,
                    REQ_SET_CUR,
                    fu_wvalue(FU_CS_MUTE, CHANNEL_MASTER),
                    idx,
                    StepData::Out(encode_mute(false).to_vec()),
                    false,
                ));
            }
        }
    }
    steps
}

/// Execute a bind plan against the xHCI. RANGE-aware rate
/// resolution happens when a flagged clock SET_CUR step runs:
/// its coded payload is the preferred rate, re-resolved via
/// `choose_clock_rate` against the stored RANGE response.
pub async fn execute_bind_plan(
    ctrl: &crate::xhci::Xhci,
    slot_id: u8,
    steps: &[ControlStep],
) -> Result<BindOutcome, UacError> {
    let mut outcome = BindOutcome::default();
    for step in steps {
        // A clock-selector SET_CUR flagged
        // `set_selector_pin_if_differs` is a no-op when the
        // recorded current pin already equals the desired pin:
        // skip the transfer (no bus traffic) and count the step
        // as completed — its postcondition already holds.
        if let (StepData::Out(bytes), Some(capture)) =
            (&step.data, step.set_selector_pin_if_differs)
        {
            let desired = bytes.first().copied().unwrap_or(0);
            if !selector_pin_switch_needed(&outcome, capture, desired) {
                outcome.steps_executed += 1;
                continue;
            }
        }
        if step
            .only_with_volume
            .is_some_and(|c| !outcome.has_volume(c))
        {
            outcome.steps_executed += 1;
            continue;
        }
        let res: Result<Vec<u8>, UacError> = match &step.data {
            StepData::Out(bytes) => {
                let mut payload = bytes.clone();
                if let Some(capture) = step.only_with_volume {
                    payload = encode_volume(outcome.bind_volume(capture) as i16).to_vec();
                }
                if let Some(capture) = step.resolve_rate_from_range {
                    let i = BindOutcome::dir_idx(capture);
                    if !outcome.clock_ranges[i].is_empty() {
                        if let Some(hz) = choose_clock_rate(&outcome.clock_ranges[i]) {
                            payload = hz.to_le_bytes().to_vec();
                            outcome.clock_rate_hz[i] = Some(hz);
                        }
                    }
                }
                ctrl.control_out(
                    slot_id,
                    step.request_type,
                    step.request,
                    step.value,
                    step.index,
                    &payload,
                )
                .await
                .map(|_| Vec::new())
                .map_err(|_| UacError::SetConfigFailed)
            }
            StepData::In(len) => {
                let mut buf = alloc::vec![0u8; *len];
                match ctrl
                    .control_in(
                        slot_id,
                        step.request_type,
                        step.request,
                        step.value,
                        step.index,
                        &mut buf,
                    )
                    .await
                {
                    Ok(n) => {
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Err(_) => Err(UacError::SetConfigFailed),
                }
            }
        };
        match res {
            Ok(data) => {
                outcome.steps_executed += 1;
                record_response(&mut outcome, step.slot, &data);
            }
            Err(e) => {
                if step.fatal {
                    return Err(e);
                }
                outcome.steps_executed += 1; // attempted; defaults apply
                record_refusal(&mut outcome, step.slot);
            }
        }
    }
    Ok(outcome)
}

pub(crate) fn record_response(outcome: &mut BindOutcome, slot: ResponseSlot, data: &[u8]) {
    let rd_i16 = |d: &[u8]| -> Option<i32> {
        if d.len() >= 2 {
            Some(i16::from_le_bytes([d[0], d[1]]) as i32)
        } else {
            None
        }
    };
    match slot {
        ResponseSlot::None | ResponseSlot::RateSet { .. } => {}
        ResponseSlot::ClockRange { capture } => {
            let i = BindOutcome::dir_idx(capture);
            outcome.clock_ranges[i] = parse_clock_ranges(data);
        }
        ResponseSlot::ClockCur { capture } => {
            let i = BindOutcome::dir_idx(capture);
            if data.len() >= 4 {
                outcome.clock_rate_hz[i] =
                    Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
            }
        }
        ResponseSlot::ClockSelectorCur { capture } => {
            let i = BindOutcome::dir_idx(capture);
            if let Some(&pin) = data.first() {
                outcome.selector_pin_cur[i] = Some(pin);
            }
        }
        ResponseSlot::FuVolumeMin { capture } => {
            let i = BindOutcome::dir_idx(capture);
            if let Some(v) = rd_i16(data) {
                // A maximum that cannot be read is above the minimum,
                // whatever that is.
                let above = (v + 1).clamp(0, i16::MAX as i32);
                let cur = outcome.volume_range[i].unwrap_or((v, above, DEFAULT_VOLUME_RANGE.2));
                outcome.volume_range[i] = Some((v, cur.1, cur.2));
            }
        }
        ResponseSlot::FuVolumeMax { capture } => {
            let i = BindOutcome::dir_idx(capture);
            let cur = outcome.volume_range[i].unwrap_or(DEFAULT_VOLUME_RANGE);
            if let Some(v) = rd_i16(data) {
                outcome.volume_range[i] = Some((cur.0, v, cur.2));
            }
        }
        ResponseSlot::FuVolumeRes { capture } => {
            let i = BindOutcome::dir_idx(capture);
            let cur = outcome.volume_range[i].unwrap_or(DEFAULT_VOLUME_RANGE);
            if let Some(v) = rd_i16(data) {
                outcome.volume_range[i] = Some((cur.0, cur.1, v.max(1)));
            }
        }
        ResponseSlot::FuVolumeRange { capture } => {
            let i = BindOutcome::dir_idx(capture);
            // wNumSubRanges, then the first subrange's three.
            let word = |at: usize| data.get(at..).and_then(rd_i16);
            if let (Some(min), Some(max), Some(res)) = (word(2), word(4), word(6)) {
                outcome.volume_range[i] = Some((min, max, res.max(1)));
            }
        }
    }
}

/// Record that the device refused a step the bind goes on without.
pub(crate) fn record_refusal(outcome: &mut BindOutcome, slot: ResponseSlot) {
    if let ResponseSlot::RateSet { capture } = slot {
        outcome.clock_rate_hz[BindOutcome::dir_idx(capture)] = Some(0);
    }
}

/// Walk a configuration descriptor blob looking for the first
/// interface whose `bInterfaceClass:SubClass` matches Audio /
/// AudioControl (UAC's required "control" interface). Returns
/// `bInterfaceNumber` on a match.
pub fn find_audio_control_interface(cfg: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        // bDescriptorType 0x04 = INTERFACE; length 9.
        if cfg[i + 1] == 0x04 && len >= 9 {
            let cls = cfg[i + 5];
            let sub = cfg[i + 6];
            if cls == USB_CLASS_AUDIO && sub == USB_AUDIO_SUBCLASS_AUDIOCONTROL {
                return Some(cfg[i + 2]);
            }
        }
        i += len;
    }
    None
}

/// Bind to an already-addressed UAC device: walk the topology,
/// run the full bind conversation (SET_CONFIGURATION → per-stream
/// SET_INTERFACE alt selection → sampling-frequency SET_CUR →
/// FeatureUnit range read + SET_CUR program), register the sound
/// card, then record the slot in UAC_DEVICES. Returns the new
/// registry index on success.
///
/// AudioControl-only devices (USB volume knobs and friends, no
/// usable stream) still bind registry-only after
/// SET_CONFIGURATION, exactly as before. `ids` are the device's
/// idVendor and idProduct.
pub async fn try_bind_audio_already_addressed(
    xhci_dev: &crate::xhci::Xhci,
    slot_id: u8,
    ids: (u16, u16),
    cfg: &[u8],
) -> Result<usize, UacError> {
    let (topo, choices, plan) = plan_for(ids, cfg)?;
    let ac_iface = topo.ac_iface;
    let outcome = execute_bind_plan(xhci_dev, slot_id, &plan).await?;

    // Find iso endpoints in any AudioStreaming alt setting. May be
    // absent (UAC AudioControl-only devices like USB volume knobs);
    // in that case the iso DCIs stay 0.
    let (iso_out_dci, iso_in_dci) = find_audio_streaming_iso_eps(cfg);

    let mut card_error = None;
    let card = if choices.is_empty() {
        None
    } else {
        let state = crate::uac_card::UacCardState::from_bind(slot_id, &topo, &choices, &outcome);
        state
            .controller
            .store(xhci_dev.id(), core::sync::atomic::Ordering::Release);
        match crate::uac_card::register_card(&state) {
            Ok(_) => Some(state),
            Err(e) => {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "uac: card registration failed slot={} err={:?}",
                    slot_id,
                    e
                );
                // Degrade to registry-only, but surface the
                // failure on the registry entry — typed, like
                // the plan's other outcomes — not just the log.
                card_error = Some(e);
                None
            }
        }
    };

    let mut g = UAC_DEVICES.lock();
    let idx = g.len();
    g.push(UacDevice {
        slot_id,
        ac_iface,
        iso_out_dci,
        iso_in_dci,
        card,
        card_error,
        controller: xhci_dev.id(),
    });
    Ok(idx)
}

/// The topology of the device `ids` with the configuration `cfg`, the streams to
/// use of it, and the conversation of its bind.
fn plan_for(
    ids: (u16, u16),
    cfg: &[u8],
) -> Result<(UacTopology, Vec<StreamChoice>, Vec<ControlStep>), UacError> {
    let mut topo = UacTopology::parse(cfg)?;
    topo.apply_rate_control_quirk(ids.0, ids.1);
    let cfg_value = if cfg.len() >= 9 { cfg[5] } else { 1 };

    let mut choices: Vec<StreamChoice> = Vec::new();
    for stream in &topo.streams {
        if let Some(c) = choose_stream_default(stream, topo.version) {
            choices.push(c);
        }
    }
    // Playback streams first, matching the plan's documented order.
    choices.sort_by_key(|c| c.capture);

    let plan = build_bind_plan(&topo, cfg_value, &choices);
    Ok((topo, choices, plan))
}

/// The steps of a bind that a device needs again after a reset: its clock
/// selectors are at their defaults. The next `prepare` of a stream selects the
/// interface and the rate, and [`resume_uac_devices`] sets the mixer.
pub(crate) fn reset_steps(mut plan: Vec<ControlStep>) -> Vec<ControlStep> {
    plan.retain(|step| {
        step.set_selector_pin_if_differs.is_some()
            || matches!(step.slot, ResponseSlot::ClockSelectorCur { .. })
    });
    plan
}

/// `usb_audio_resume` as `reset_resume`: the device in `slot_id` was reset.
/// Its open streams were stopped before the sleep.
pub(crate) async fn reset_resume(
    xhci_dev: &crate::xhci::Xhci,
    slot_id: u8,
    ids: (u16, u16),
    cfg: &[u8],
) -> Result<(), UacError> {
    let (_, _, plan) = plan_for(ids, cfg)?;
    execute_bind_plan(xhci_dev, slot_id, &reset_steps(plan)).await?;
    for card in cards_of(xhci_dev.id(), slot_id) {
        card.was_reset();
    }
    Ok(())
}

/// Unbind every UAC device on `slot_id` of `controller`: unregister its sound
/// card (outstanding leases keep the hardware alive until they
/// stop, per the sound layer's contract) and drop the registry
/// entries. Returns how many entries were removed.
///
/// This is the class-registry unbind hook for "snd-usb-audio"
/// (registered in `register_initcalls`): the supervisor's
/// `detach_slot` reaches it via `class_registry::dispatch_unbind`
/// on the per-slot detach path, so an unplugged device's card
/// leaves the registry instead of leaking (#1318).
pub fn unbind_audio(controller: u8, slot_id: u8) -> usize {
    let removed: Vec<UacDevice> = {
        let mut reg = UAC_DEVICES.lock();
        let mut taken = Vec::new();
        let mut i = 0;
        while i < reg.len() {
            if reg[i].controller == controller && reg[i].slot_id == slot_id {
                taken.push(reg.remove(i));
            } else {
                i += 1;
            }
        }
        taken
    };
    for dev in &removed {
        if let Some(state) = &dev.card {
            state.detach();
        }
    }
    removed.len()
}

/// Whether `(controller, slot_id)` has a bound UAC function.
pub fn is_bound(controller: u8, slot_id: u8) -> bool {
    UAC_DEVICES
        .lock()
        .iter()
        .any(|d| d.controller == controller && d.slot_id == slot_id)
}

/// The cards of the device in `slot_id`.
fn cards_of(controller: u8, slot_id: u8) -> Vec<alloc::sync::Arc<crate::uac_card::UacCardState>> {
    let devices = UAC_DEVICES.lock();
    let here = devices
        .iter()
        .filter(|d| (d.controller, d.slot_id) == (controller, slot_id));
    here.filter_map(|d| d.card.clone()).collect()
}

/// Whether somebody uses the device in `slot_id`, so that it must stay awake
/// (`chip->active`).
pub(crate) fn is_used(controller: u8, slot_id: u8) -> bool {
    cards_of(controller, slot_id)
        .iter()
        .any(|card| card.is_used())
}

/// `usb_audio_suspend` in an autosuspend. No stream is open then.
pub(crate) fn autosuspended(controller: u8, slot_id: u8) {
    for card in cards_of(controller, slot_id) {
        card.need_setup();
    }
}

/// `usb_audio_resume` after an autosuspend.
pub(crate) async fn autoresumed(controller: u8, slot_id: u8) {
    for card in cards_of(controller, slot_id) {
        card.resume().await;
    }
}

/// Class-registry unbind hook for "snd-usb-audio": adapts infallible
/// `unbind_audio` to the [`UsbUnbindFn`] contract with an
/// unconditional `Ok(())` (#893: a hook reports failure with
/// `Err(())`, never by panicking). Idempotent: a second dispatch
/// for the same slot simply removes zero entries.
pub fn detach_uac_slot(controller: u8, slot_id: u8) -> Result<(), ()> {
    let _ = unbind_audio(controller, slot_id);
    Ok(())
}

/// Unbind every bound UAC device (all slots). See `unbind_audio`.
pub fn unbind_all_uac() -> usize {
    let removed: Vec<UacDevice> = {
        let mut reg = UAC_DEVICES.lock();
        reg.drain(..).collect()
    };
    for dev in &removed {
        if let Some(state) = &dev.card {
            state.detach();
        }
    }
    removed.len()
}

/// Test-only: push a pre-built registry entry without running a
/// bind conversation (fixture companion to
/// `__reset_uac_for_test`).
#[doc(hidden)]
pub fn __push_uac_for_test(dev: UacDevice) {
    UAC_DEVICES.lock().push(dev);
}

/// Scan the config blob for the first AudioStreaming interface's
/// iso endpoints. Returns (iso_out_dci, iso_in_dci) — either may
/// be 0 if not present. Note this picks the *first* AS interface
/// alt setting it sees — real bind would walk all alt settings
/// + pick one matching the desired sample rate / channel count.
pub fn find_audio_streaming_iso_eps(cfg: &[u8]) -> (u8, u8) {
    let mut i = 0;
    let mut in_as_iface = false;
    let mut iso_out: u8 = 0;
    let mut iso_in: u8 = 0;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc_type = cfg[i + 1];
        if desc_type == 0x04 && len >= 9 {
            // INTERFACE: check AS class triple.
            let cls = cfg[i + 5];
            let sub = cfg[i + 6];
            in_as_iface = cls == USB_CLASS_AUDIO && sub == USB_AUDIO_SUBCLASS_AUDIOSTREAMING;
        } else if desc_type == 0x05 && in_as_iface && len >= 7 {
            // ENDPOINT under an AS interface — check iso (xfer type 1).
            let ep_addr = cfg[i + 2];
            let attrs = cfg[i + 3];
            // Isochronous data endpoints only: an explicit
            // feedback endpoint (usage 0b01, bits 5..4) is not a
            // capture endpoint, and reserved usage (0b11) is not
            // a data endpoint either.
            let usage = (attrs >> EP_USAGE_TYPE_SHIFT) & 0x03;
            if attrs & 0x03 == 1
                && (usage == EP_USAGE_DATA || usage == EP_USAGE_IMPLICIT_FEEDBACK_DATA)
            {
                let ep_num = ep_addr & 0x0F;
                let is_in = ep_addr & 0x80 != 0;
                let dci = (ep_num * 2) + (if is_in { 1 } else { 0 });
                if is_in && iso_in == 0 {
                    iso_in = dci;
                } else if !is_in && iso_out == 0 {
                    iso_out = dci;
                }
            }
        }
        i += len;
    }
    (iso_out, iso_in)
}

/// Submit one PCM packet to the bound UAC device's iso-OUT endpoint
/// (playback). Caller's `data` must be audio-frame-aligned per the
/// device's PcmFormat. Returns the number of bytes actually written
/// (may be short on an oversubscribed iso frame).
pub fn playback_one_packet(idx: usize, data: &[u8]) -> Result<usize, UacError> {
    let (slot_id, dci) = {
        let g = UAC_DEVICES.lock();
        let dev = g.get(idx).ok_or(UacError::NotAudio)?;
        if dev.iso_out_dci == 0 {
            return Err(UacError::NotAudio);
        }
        (dev.slot_id, dev.iso_out_dci)
    };
    // Sync entry-point on the UAC playback path; bridge to async
    // isoch_out.
    let c = match controller_of(idx) {
        Some(c) => c,
        None => return Err(UacError::SetConfigFailed),
    };
    let outcome = narf_scheduler::block_on_any(async { c.isoch_out(slot_id, dci, data).await });
    match outcome {
        Ok(n) => Ok(n),
        Err(_) => Err(UacError::SetConfigFailed),
    }
}

/// Pull one PCM capture packet from the bound UAC device's iso-IN
/// endpoint (microphone). Returns the byte count actually read.
pub fn capture_one_packet(idx: usize, out: &mut [u8]) -> Result<usize, UacError> {
    let (slot_id, dci) = {
        let g = UAC_DEVICES.lock();
        let dev = g.get(idx).ok_or(UacError::NotAudio)?;
        if dev.iso_in_dci == 0 {
            return Err(UacError::NotAudio);
        }
        (dev.slot_id, dev.iso_in_dci)
    };
    // Sync entry-point on the UAC capture path; bridge to async
    // isoch_in.
    let c = match controller_of(idx) {
        Some(c) => c,
        None => return Err(UacError::SetConfigFailed),
    };
    let outcome = narf_scheduler::block_on_any(async { c.isoch_in(slot_id, dci, out).await });
    match outcome {
        Ok(n) => Ok(n),
        Err(_) => Err(UacError::SetConfigFailed),
    }
}

/// The live controller of the UAC device at registry index `idx`.
fn controller_of(idx: usize) -> Option<alloc::sync::Arc<crate::xhci::Xhci>> {
    let controller = UAC_DEVICES.lock().get(idx)?.controller;
    crate::xhci::controller_by_id(controller)
}

/// Number of bound UAC devices.
pub fn attached_uac_count() -> usize {
    UAC_DEVICES.lock().len()
}

#[doc(hidden)]
pub fn __reset_uac_for_test() {
    UAC_DEVICES.lock().clear();
}

// ── Sample-rate class request (§5.2.2.1.2) ─────────────────────────
//
// UAC1 endpoints expose a SAMPLING_FREQUENCY_CONTROL the host
// programs via class-specific SET_CUR on the endpoint:
//
//   bmRequestType = 0x22 (host→device, class, endpoint)
//   bRequest = SET_CUR (0x01) or GET_CUR (0x81)
//   wValue = (SAMPLING_FREQUENCY_CONTROL << 8) | 0
//   wIndex = endpoint address
//   wLength = 3
//   data = sample rate in Hz, little-endian, 24-bit
//
// 48 kHz = 0x00BB80, 44.1 kHz = 0x00AC44, 96 kHz = 0x017700.

/// `SET_CUR` class request code.
pub const REQ_SET_CUR: u8 = 0x01;
/// `GET_CUR` class request code.
pub const REQ_GET_CUR: u8 = 0x81;
/// `GET_MIN` class request code (Feature Unit range query).
pub const REQ_GET_MIN: u8 = 0x82;
/// `GET_MAX` class request code.
pub const REQ_GET_MAX: u8 = 0x83;
/// `GET_RES` class request code.
pub const REQ_GET_RES: u8 = 0x84;
/// Control selector for sampling-frequency endpoint control.
pub const SAMPLING_FREQUENCY_CONTROL: u8 = 0x01;

/// Encode a sampling frequency for SET_CUR data payload. UAC1
/// uses a 24-bit little-endian integer (3 bytes).
pub fn encode_sampling_freq(hz: u32) -> [u8; 3] {
    [
        (hz & 0xFF) as u8,
        ((hz >> 8) & 0xFF) as u8,
        ((hz >> 16) & 0xFF) as u8,
    ]
}

/// Decode a 24-bit LE sampling frequency from a GET_CUR response.
pub fn decode_sampling_freq(buf: &[u8]) -> Option<u32> {
    if buf.len() < 3 {
        return None;
    }
    Some((buf[0] as u32) | ((buf[1] as u32) << 8) | ((buf[2] as u32) << 16))
}

// ── Feature Unit control requests (§5.2.2.4) ───────────────────────
//
// The host programs Feature Unit controls (volume, mute, bass, …)
// via class-specific requests on the AC interface:
//
//   bmRequestType = 0x21 (host→device, class, interface)
//   bRequest = SET_CUR (0x01) / GET_CUR (0x81) / GET_MIN (0x82) / GET_MAX (0x83)
//   wValue = (ControlSelector << 8) | LogicalChannelNumber
//   wIndex = (FeatureUnitID << 8) | InterfaceNumber
//   wLength = 1 (mute) or 2 (volume / bass / treble)
//
// Volume is a signed 16-bit fixed-point value in 1/256 dB units
// (UAC1 §5.2.2.4.3). Mute is a single byte: 0 = unmuted, 1 = muted.

/// Feature Unit control selector codes (§A.10.2).
pub const FU_CS_MUTE: u8 = 0x01;
pub const FU_CS_VOLUME: u8 = 0x02;
pub const FU_CS_BASS: u8 = 0x03;
pub const FU_CS_MID: u8 = 0x04;
pub const FU_CS_TREBLE: u8 = 0x05;

/// Logical channel number 0 = master; 1..=N = per-channel.
pub const CHANNEL_MASTER: u8 = 0x00;

/// Encode the `wValue` field for a Feature Unit control request:
/// `(control_selector << 8) | channel`.
pub const fn fu_wvalue(cs: u8, channel: u8) -> u16 {
    ((cs as u16) << 8) | (channel as u16)
}

/// Encode the `wIndex` field: `(feature_unit_id << 8) | iface_number`.
pub const fn fu_windex(unit_id: u8, iface: u8) -> u16 {
    ((unit_id as u16) << 8) | (iface as u16)
}

/// Encode a volume SET_CUR data payload (2-byte signed LE).
///
/// `db_256` is the desired volume in 1/256 dB units (UAC1 §5.2.2.4.3).
/// For example −6 dB = −1536 (i.e. −6 × 256). The silent minimum
/// reported by GET_MIN is typically 0x8000 (= −128 dB) and 0x0000 is
/// 0 dB (unity gain); headsets often top out at 0x0000.
pub fn encode_volume(db_256: i16) -> [u8; 2] {
    (db_256 as u16).to_le_bytes()
}

/// Decode a volume GET_CUR / GET_MIN / GET_MAX response (2-byte LE).
pub fn decode_volume(buf: &[u8]) -> Option<i16> {
    if buf.len() < 2 {
        return None;
    }
    Some(i16::from_le_bytes([buf[0], buf[1]]))
}

/// Encode a mute SET_CUR payload. `mute = true` silences the channel.
pub fn encode_mute(mute: bool) -> [u8; 1] {
    [mute as u8]
}

/// Decode a mute GET_CUR response. Returns `None` if buf is empty.
pub fn decode_mute(buf: &[u8]) -> Option<bool> {
    buf.first().map(|&b| b != 0)
}

// ── PCM frame ring ─────────────────────────────────────────────────
//
// Holds enqueued PCM samples for playback or just-captured samples
// for record. The xHCI iso ring submits/consumes one "iso packet" of
// N samples per service interval; this buffer queues whole packets'
// worth of samples behind the ring.

/// Format of one PCM sample as carried over the iso endpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PcmFormat {
    /// Number of channels per frame (1 = mono, 2 = stereo, 6 = 5.1).
    pub channels: u8,
    /// Bytes per sample per channel (2 = 16-bit, 3 = 24-bit packed,
    /// 4 = 32-bit). UAC1 calls this `bSubframeSize`.
    pub bytes_per_sample: u8,
    /// Bit depth (16, 24, 32). UAC1 calls this `bBitResolution` and
    /// it can be less than `bytes_per_sample * 8` — e.g. 24-bit
    /// data packed into 4-byte subframes.
    pub bit_depth: u8,
}

impl PcmFormat {
    /// Bytes per PCM "audio frame" (= one sample on every channel).
    pub fn audio_frame_bytes(&self) -> usize {
        self.channels as usize * self.bytes_per_sample as usize
    }

    /// Iso-packet size in bytes for `audio_frames_per_packet` frames.
    pub fn iso_packet_bytes(&self, audio_frames_per_packet: usize) -> usize {
        self.audio_frame_bytes() * audio_frames_per_packet
    }
}

/// Errors from the PCM ring layer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PcmError {
    /// Caller asked to enqueue an audio-frame-boundary-misaligned
    /// byte count (would split a frame across iso packets).
    Misaligned,
    /// Ring is full — caller should wait + retry.
    Full,
    /// Ring is empty.
    Empty,
}

/// Lock-free-ish PCM byte ring. Producer writes audio-frame-
/// aligned chunks via `push`; consumer reads same-aligned chunks
/// via `pop`. Wrapping is by byte index, not audio-frame count.
#[derive(Debug)]
pub struct PcmRing {
    pub format: PcmFormat,
    /// Backing storage (Vec to side-step boot-time MEM init order).
    storage: Vec<u8>,
    head: usize, // next byte to read
    tail: usize, // next byte to write
    /// Filled byte count — `head + filled == tail (mod len)`.
    filled: usize,
}

impl PcmRing {
    /// Allocate a ring with `capacity_bytes` of storage. Capacity
    /// is rounded UP to a multiple of `format.audio_frame_bytes()`
    /// so push/pop are always frame-aligned.
    pub fn new(format: PcmFormat, capacity_bytes: usize) -> Self {
        let frame = format.audio_frame_bytes().max(1);
        let rounded = capacity_bytes.div_ceil(frame) * frame;
        Self {
            format,
            storage: alloc::vec![0u8; rounded],
            head: 0,
            tail: 0,
            filled: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.storage.len()
    }

    pub fn filled(&self) -> usize {
        self.filled
    }

    pub fn free(&self) -> usize {
        self.storage.len() - self.filled
    }

    /// Push audio-frame-aligned bytes. Returns Misaligned on a
    /// fractional-frame `data.len()`, Full when there isn't room.
    pub fn push(&mut self, data: &[u8]) -> Result<(), PcmError> {
        let frame = self.format.audio_frame_bytes();
        if frame == 0 || data.len() % frame != 0 {
            return Err(PcmError::Misaligned);
        }
        if data.len() > self.free() {
            return Err(PcmError::Full);
        }
        let cap = self.storage.len();
        for &b in data {
            self.storage[self.tail] = b;
            self.tail = (self.tail + 1) % cap;
        }
        self.filled += data.len();
        Ok(())
    }

    /// Pop up to `out.len()` bytes (must be a multiple of audio-frame
    /// bytes). Returns the number actually moved.
    pub fn pop(&mut self, out: &mut [u8]) -> Result<usize, PcmError> {
        let frame = self.format.audio_frame_bytes();
        if frame == 0 || out.len() % frame != 0 {
            return Err(PcmError::Misaligned);
        }
        if self.filled == 0 {
            return Err(PcmError::Empty);
        }
        let n = out.len().min(self.filled);
        let cap = self.storage.len();
        for slot in out.iter_mut().take(n) {
            *slot = self.storage[self.head];
            self.head = (self.head + 1) % cap;
        }
        self.filled -= n;
        Ok(n)
    }
}

/// Class-registry match: AudioControl interfaces of the revisions
/// decoded here only (protocol 0x00 UAC1 / 0x20 UAC2), mirroring
/// the shape of Linux `sound/usb/card.c` `usb_audio_ids[]`
/// `USB_INTERFACE_INFO(USB_CLASS_AUDIO, 1, protocol)` entries
/// minus UAC3 (0x30), which this driver refuses until a UAC3/BADD
/// decoder exists. The previous class-only match claimed every
/// audio-class interface — MIDIStreaming-only devices, UAC3, and
/// unknown protocols included — while `probe` bound nothing.
pub static UAC_MATCH: [crate::class_registry::UsbClassMatch; 2] = [
    crate::class_registry::UsbClassMatch {
        vendor_id: 0,
        product_id: 0,
        class: Some(USB_CLASS_AUDIO),
        subclass: Some(USB_AUDIO_SUBCLASS_AUDIOCONTROL),
        protocol: Some(USB_AUDIO_PROTOCOL_UAC1),
    },
    crate::class_registry::UsbClassMatch {
        vendor_id: 0,
        product_id: 0,
        class: Some(USB_CLASS_AUDIO),
        subclass: Some(USB_AUDIO_SUBCLASS_AUDIOCONTROL),
        protocol: Some(USB_AUDIO_PROTOCOL_UAC2),
    },
];

pub fn probe(
    _device: alloc::sync::Arc<crate::device::USBDevice>,
    _hub_port: Option<(u8, u8)>,
) -> Result<(), crate::class_registry::UsbProbeError> {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "  usb: USB Audio Class (UAC) device bound!"
    );
    Ok(())
}

pub fn register_initcalls() {
    // Register with the unbind hook (#1318): the supervisor's
    // `detach_slot` reaches `detach_uac_slot` via `dispatch_unbind`
    // on unplug, so the slot's card leaves the registry instead of
    // leaking. Previously this used plain `register_class_driver`
    // with no hook, and `unbind_audio` had no production caller.
    let _ = crate::class_registry::register_class_driver_with_unbind(
        "snd-usb-audio",
        &UAC_MATCH,
        probe,
        detach_uac_slot,
    );
    // System power management (#779): one registry entry; the
    // handlers read live state at call time, so registration at
    // init time covers every device bound later.
    narf_power::system_pm::register_async_system_pm(
        "snd-usb-audio",
        narf_lib::sync::shared_arc(UacSystemPm),
    );
}

/// `usb_audio_suspend` and `usb_audio_resume` for every bound card, before the
/// bus goes down and once it is back. An open stream does not prevent the
/// sleep.
struct UacSystemPm;

fn bound_cards() -> Vec<alloc::sync::Arc<crate::uac_card::UacCardState>> {
    let devices = UAC_DEVICES.lock();
    devices.iter().filter_map(|dev| dev.card.clone()).collect()
}

pub(crate) async fn suspend_uac_devices() {
    for card in bound_cards() {
        card.suspend().await;
    }
}

pub(crate) async fn resume_uac_devices() {
    for card in bound_cards() {
        card.resume().await;
    }
}

impl narf_power::system_pm::AsyncSystemPm for UacSystemPm {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_drivers_sound::domain::SOUND
    }

    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            suspend_uac_devices().await;
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            resume_uac_devices().await;
            Ok(())
        })
    }
}
