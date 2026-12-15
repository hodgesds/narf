// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VideoStreaming PROBE/COMMIT control payload (UVC 1.5 §4.3.1.1).
//!
//! Shared by the built-in UVC binder (`narf-drivers-usb::uvc`, which
//! re-exports these items) and the loadable `uvcvideo.ko`, so both put
//! byte-identical negotiation payloads on the wire. Linux reference:
//! `struct uvc_streaming_control` (`include/uapi/linux/usb/video.h`) and
//! `uvc_get_video_ctrl()` / `uvc_set_video_ctrl()` (`uvc_video.c`).

use alloc::vec::Vec;

pub use super::payload::{FRAMING_EOF, FRAMING_FID};

/// A PROBE/COMMIT payload could not be decoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeCommitError {
    /// Shorter than the 26-byte UVC 1.0 block.
    Short,
}

/// VS Probe/Commit Control payload: 26 bytes for UVC 1.0, 34 bytes for
/// UVC 1.1+.
///
/// Wire layout (little-endian) per UVC 1.5 §4.3.1.1 table 4-47 and
/// Linux `struct uvc_streaming_control`
/// (`include/uapi/linux/usb/video.h`): bytes 0..26 are the 1.0 block;
/// bytes 26..34 are the extension block. The extension block arrived
/// with UVC 1.1, not 1.5 — the original Linux driver sizes the transfer
/// `uvc_version >= 0x0110 ? 34 : 26` (`uvc_video.c`, 2008), and UVC 1.5
/// devices are covered by the same rule. (An earlier in-tree codec
/// comment claimed a 0x0150 gate; that claim was single-sourced and
/// unverifiable, and the 0x0110 gate covers the 1.5 case identically.)
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VsProbeCommit {
    /// Bit-field — bit 0 = hint dwFrameInterval, etc. Caller usually
    /// sets this to 1 to advertise "frame_interval is the one we want".
    pub hint: u16,
    /// `bFormatIndex` — 1-based index into the format descriptors.
    pub format_index: u8,
    /// `bFrameIndex` — 1-based index into the frame descriptors of
    /// the chosen format.
    pub frame_index: u8,
    /// Desired interval in 100 ns units. 333_333 = 30 fps.
    pub frame_interval: u32,
    pub key_frame_rate: u16,
    pub p_frame_rate: u16,
    pub comp_quality: u16,
    pub comp_window_size: u16,
    pub delay: u16,
    pub max_video_frame_size: u32,
    pub max_payload_transfer_size: u32,
    // ── UVC 1.1+ extension fields (bytes 26..34) ────────────────────
    /// Device clock frequency in Hz, from the VC HEADER descriptor.
    /// The host offers the device's own clock on PROBE; the device's
    /// GET_CUR value is what gets committed.
    pub clock_frequency: u32,
    /// Framing-information bitmap. The host declares no framing
    /// requirement (0); the device's GET_CUR value is committed.
    pub framing_info: u8,
    /// Preferred payload-format version. This driver declares 1.0
    /// (0x10) for preferred, min, and max — a #1225 design choice
    /// that is NOT re-litigated here, so the declared values are
    /// unchanged by this lane. Note the spec-correct encoding for
    /// future work: UVC 1.5 §4.3.1.1 Table 4-47 defines these fields
    /// as the PAYLOAD-FORMAT-spec minor version (1–255), not a BCD
    /// UVC version, and requires the host to initialise them to zero
    /// on the first Probe SET, after which the device returns its
    /// preferred version plus its supported [min, max] range and the
    /// host may only pick a preferred value inside that range (the
    /// host must not alter min/max). What this lane enforces is the
    /// GET_CUR side of that rule: see
    /// [`accepted_versions_valid`](Self::accepted_versions_valid).
    pub preferred_version: u8,
    pub min_version: u8,
    pub max_version: u8,
}

impl VsProbeCommit {
    pub const LEN_V10: usize = 26;
    pub const LEN_V15: usize = 34;

    /// Wire length for a device advertising `bcd_uvc`: 34 bytes for
    /// UVC 1.1+, 26 bytes otherwise.
    pub fn len_for(bcd_uvc: u16) -> usize {
        if bcd_uvc >= 0x0110 {
            Self::LEN_V15
        } else {
            Self::LEN_V10
        }
    }

    /// Serialise the 26-byte (UVC 1.0) form for SET_CUR(PROBE/COMMIT).
    pub fn encode_v10(&self) -> [u8; Self::LEN_V10] {
        let mut b = [0u8; Self::LEN_V10];
        b[0..2].copy_from_slice(&self.hint.to_le_bytes());
        b[2] = self.format_index;
        b[3] = self.frame_index;
        b[4..8].copy_from_slice(&self.frame_interval.to_le_bytes());
        b[8..10].copy_from_slice(&self.key_frame_rate.to_le_bytes());
        b[10..12].copy_from_slice(&self.p_frame_rate.to_le_bytes());
        b[12..14].copy_from_slice(&self.comp_quality.to_le_bytes());
        b[14..16].copy_from_slice(&self.comp_window_size.to_le_bytes());
        b[16..18].copy_from_slice(&self.delay.to_le_bytes());
        b[18..22].copy_from_slice(&self.max_video_frame_size.to_le_bytes());
        b[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        b
    }

    /// Serialise the 34-byte (UVC 1.1+) form: the 26-byte block plus
    /// the extension fields.
    pub fn encode_v15(&self) -> [u8; Self::LEN_V15] {
        let mut b = [0u8; Self::LEN_V15];
        b[..26].copy_from_slice(&self.encode_v10());
        b[26..30].copy_from_slice(&self.clock_frequency.to_le_bytes());
        b[30] = self.framing_info;
        b[31] = self.preferred_version;
        b[32] = self.min_version;
        b[33] = self.max_version;
        b
    }

    /// Serialise at the length a device advertising `bcd_uvc` expects.
    /// There is deliberately no bare `encode()`: a length-blind encode
    /// silently truncates the 1.1+ fields (the defect this lane fixes).
    pub fn encode_for(&self, bcd_uvc: u16) -> Vec<u8> {
        if bcd_uvc >= 0x0110 {
            self.encode_v15().to_vec()
        } else {
            self.encode_v10().to_vec()
        }
    }

    /// Parse a GET_CUR/MIN/MAX/DEF response of either length. A 26-byte
    /// response zeroes the extension fields — a 1.0 device's reply must
    /// never carry stale 1.1+ values into COMMIT.
    pub fn decode(buf: &[u8]) -> Result<Self, ProbeCommitError> {
        if buf.len() < Self::LEN_V10 {
            return Err(ProbeCommitError::Short);
        }
        let mut s = Self {
            hint: u16::from_le_bytes([buf[0], buf[1]]),
            format_index: buf[2],
            frame_index: buf[3],
            frame_interval: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            key_frame_rate: u16::from_le_bytes([buf[8], buf[9]]),
            p_frame_rate: u16::from_le_bytes([buf[10], buf[11]]),
            comp_quality: u16::from_le_bytes([buf[12], buf[13]]),
            comp_window_size: u16::from_le_bytes([buf[14], buf[15]]),
            delay: u16::from_le_bytes([buf[16], buf[17]]),
            max_video_frame_size: u32::from_le_bytes(buf[18..22].try_into().unwrap()),
            max_payload_transfer_size: u32::from_le_bytes(buf[22..26].try_into().unwrap()),
            ..Self::default()
        };
        if buf.len() >= Self::LEN_V15 {
            s.clock_frequency = u32::from_le_bytes(buf[26..30].try_into().unwrap());
            s.framing_info = buf[30];
            s.preferred_version = buf[31];
            s.min_version = buf[32];
            s.max_version = buf[33];
        }
        Ok(s)
    }

    /// Validate a device's GET_CUR(PROBE) version triple (UVC 1.5
    /// §4.3.1.1 Table 4-47): the device must reset min/max to the
    /// 1–255 range it supports, and its preferred version must lie
    /// inside its own declared [min, max] range. A triple violating
    /// that — preferred outside [min, max], min zero, or min > max —
    /// is malformed: committing it would lock in a payload version
    /// the device never offered, so negotiation must fail instead
    /// of committing verbatim.
    ///
    /// Applies only to 34-byte (1.1+) responses, which are the only
    /// ones carrying version fields; callers must not apply it to a
    /// 26-byte decode (whose version fields are zero by
    /// construction, not by device answer).
    pub fn accepted_versions_valid(&self) -> bool {
        self.min_version >= 1
            && self.min_version <= self.preferred_version
            && self.preferred_version <= self.max_version
    }

    /// Validate a device's GET_CUR(PROBE) `bmFramingInfo` (UVC 1.5
    /// §4.3.1.1 Table 4-47, #2503): D1 (EOF may be present) without
    /// D0 (FID required) is a device error — "It is an error to
    /// specify this bit without also specifying D0" — and D7..2 are
    /// reserved (0), so any reserved bit set is likewise malformed.
    /// A combination violating that must fail negotiation rather
    /// than be committed and silently honoured by the reassembler.
    ///
    /// Applies only when the negotiated format is stream-based: for
    /// known frame-based formats the table says this control "is
    /// ignored", so a stray bit there is not the driver's business.
    /// Callers must apply it only to 34-byte (1.1+) responses,
    /// which are the only ones carrying a framing byte, and only
    /// for a stream-based `format_index`.
    pub fn accepted_framing_valid(&self) -> bool {
        let eof_without_fid =
            self.framing_info & FRAMING_EOF != 0 && self.framing_info & FRAMING_FID == 0;
        let reserved_set = self.framing_info & FRAMING_RESERVED_MASK != 0;
        !eof_without_fid && !reserved_set
    }
}

/// `bmFramingInfo` D7..2: reserved (0) per UVC 1.5 §4.3.1.1 Table
/// 4-47. Any of these bits set in a device answer is malformed
/// (see [`VsProbeCommit::accepted_framing_valid`]).
pub const FRAMING_RESERVED_MASK: u8 = 0xFC;
