// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

//! WebSocket framing — clean-room.
//!
//! References (public-only):
//! - RFC 6455 — The WebSocket Protocol (I. Fette & A. Melnikov, Dec
//!   2011). §5.2 (Base Framing Protocol — variable-length frame
//!   header with 7-bit / 16-bit / 64-bit payload-length encodings).
//!   §5.3 (Client-to-Server Masking — 4-byte masking key XORed with
//!   payload). §5.5 (Control Frames — Close / Ping / Pong with
//!   payloads ≤ 125 bytes). §7.4 (Status Codes).
//!   <https://datatracker.ietf.org/doc/html/rfc6455>
//!
//! No GPL Linux source consulted.

//! Validation (#4123): both directions reject fragmented control
//! frames, reserved opcodes, RSV bits (no extension is negotiated
//! anywhere in-tree), non-minimal length encodings, 1-byte Close
//! payloads and reserved Close status codes. Masking direction and
//! a payload cap are opt-in per call ([`Role`],
//! [`Frame::decode_capped`]); there is still no streaming encoder.
//!
//! ## Frame layout (RFC 6455 §5.2)
//!
//! ```text
//!   byte 0:
//!     bit 7   FIN
//!     bits 6..4 RSV1 RSV2 RSV3 (extension-reserved, 0 unless negotiated)
//!     bits 3..0 Opcode
//!   byte 1:
//!     bit 7   MASK (always 1 from client → server, 0 server → client)
//!     bits 6..0 Payload Length:
//!       0..125     literal length
//!       126        next 2 bytes are big-endian u16 length
//!       127        next 8 bytes are big-endian u64 length (top bit MUST be 0)
//!   bytes …       extended length (if Length == 126 / 127)
//!   bytes …       4-byte masking key (only if MASK = 1)
//!   bytes …       payload (length bytes, XORed with the masking key when MASK = 1)
//! ```

extern crate alloc;

use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WsError {
    Short,
    /// Length 127 with top bit set per RFC 6455 §5.2 — reserved.
    BadLength,
    /// Control frame > 125 bytes (RFC 6455 §5.5).
    ControlFrameTooLong,
    /// Control frame with FIN clear (RFC 6455 §5.5: control frames
    /// MUST NOT be fragmented).
    FragmentedControl,
    /// Opcode 0x3..=0x7 or 0xB..=0xF (RFC 6455 §5.2, reserved).
    ReservedOpcode,
    /// RSV1/RSV2/RSV3 set with no extension negotiated (§5.2).
    ReservedBits,
    /// Length sent in a longer form than it needs (§5.2: the
    /// minimal number of bytes MUST be used).
    NonMinimalLength,
    /// Close payload of exactly 1 byte (§5.5.1: empty, or a 2-byte
    /// status code plus an optional reason).
    BadClosePayload,
    /// Close status code that must not appear on the wire (§7.4:
    /// below 1000, 1004/1005/1006/1015, 1016..=2999, 5000+).
    ReservedStatusCode,
    /// Masking direction wrong for the endpoint's role (§5.1:
    /// client frames are masked, server frames are not).
    BadMasking,
    /// Payload over the caller's cap ([`Frame::decode_capped`]).
    TooBig,
}

/// Which end of the connection this codec instance is, for the
/// masking-direction rule (RFC 6455 §5.1). Plain
/// [`Frame::decode`]/[`Frame::encode`] are role-agnostic and leave
/// masking to the caller; [`Frame::decode_as`]/[`Frame::encode_as`]
/// enforce it here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Is `opcode` one RFC 6455 §5.2 defines?
fn opcode_known(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    )
}

/// Is `status` a Close code that may appear on the wire (§7.4)?
fn status_on_wire(status: u16) -> bool {
    matches!(status, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// The validation both directions share, on the header fields and
/// the (unmasked) payload. `payload` is only inspected for Close.
fn validate(fin: bool, rsv: bool, opcode: u8, payload: &[u8]) -> Result<(), WsError> {
    if !opcode_known(opcode) {
        return Err(WsError::ReservedOpcode);
    }
    if rsv {
        return Err(WsError::ReservedBits);
    }
    if (opcode & 0x08) != 0 {
        if !fin {
            return Err(WsError::FragmentedControl);
        }
        if payload.len() > 125 {
            return Err(WsError::ControlFrameTooLong);
        }
    }
    if opcode == OP_CLOSE {
        if payload.len() == 1 {
            return Err(WsError::BadClosePayload);
        }
        if payload.len() >= 2 && !status_on_wire(u16::from_be_bytes([payload[0], payload[1]])) {
            return Err(WsError::ReservedStatusCode);
        }
    }
    Ok(())
}

// ── Opcodes (RFC 6455 §5.2) ────────────────────────────────────────

pub const OP_CONTINUATION: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

/// Top-bit mask of opcode byte 0 (FIN flag).
pub const FIN_BIT: u8 = 0x80;
/// Top-bit mask of byte 1 (MASK flag).
pub const MASK_BIT: u8 = 0x80;

// ── Close-frame status codes (RFC 6455 §7.4) ──────────────────────

pub const STATUS_NORMAL_CLOSURE: u16 = 1000;
pub const STATUS_GOING_AWAY: u16 = 1001;
pub const STATUS_PROTOCOL_ERROR: u16 = 1002;
pub const STATUS_UNSUPPORTED_DATA: u16 = 1003;
pub const STATUS_NO_STATUS_RECEIVED: u16 = 1005;
pub const STATUS_ABNORMAL_CLOSURE: u16 = 1006;
pub const STATUS_INVALID_FRAME_PAYLOAD_DATA: u16 = 1007;
pub const STATUS_POLICY_VIOLATION: u16 = 1008;
pub const STATUS_MESSAGE_TOO_BIG: u16 = 1009;
pub const STATUS_MISSING_EXTENSION: u16 = 1010;
pub const STATUS_INTERNAL_ERROR: u16 = 1011;
pub const STATUS_TLS_HANDSHAKE: u16 = 1015;

// ── Frame ──────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub rsv1: bool,
    pub rsv2: bool,
    pub rsv3: bool,
    pub opcode: u8,
    /// 4-byte masking key (always set on client → server frames; the
    /// server side MUST send unmasked frames).
    pub mask: Option<[u8; 4]>,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Returns true for the four control opcodes (Close, Ping, Pong).
    pub fn is_control(&self) -> bool {
        (self.opcode & 0x08) != 0
    }

    /// Encode this frame to wire bytes (with masking applied if `mask`
    /// is Some).
    pub fn encode(&self) -> Result<Vec<u8>, WsError> {
        validate(
            self.fin,
            self.rsv1 || self.rsv2 || self.rsv3,
            self.opcode,
            &self.payload,
        )?;
        let mut out = Vec::with_capacity(2 + self.payload.len() + 12);
        let mut byte0 = self.opcode & 0x0F;
        if self.fin {
            byte0 |= FIN_BIT;
        }
        if self.rsv1 {
            byte0 |= 0x40;
        }
        if self.rsv2 {
            byte0 |= 0x20;
        }
        if self.rsv3 {
            byte0 |= 0x10;
        }
        out.push(byte0);

        let len = self.payload.len();
        let masked = self.mask.is_some();
        let mask_bit = if masked { MASK_BIT } else { 0 };
        if len <= 125 {
            out.push(mask_bit | (len as u8));
        } else if len <= 0xFFFF {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if let Some(key) = self.mask {
            out.extend_from_slice(&key);
            for (i, b) in self.payload.iter().enumerate() {
                out.push(b ^ key[i & 3]);
            }
        } else {
            out.extend_from_slice(&self.payload);
        }
        Ok(out)
    }

    /// [`Self::encode`] with the §5.1 masking direction enforced
    /// for `role`: a client frame must carry a mask, a server
    /// frame must not.
    pub fn encode_as(&self, role: Role) -> Result<Vec<u8>, WsError> {
        if self.mask.is_some() != (role == Role::Client) {
            return Err(WsError::BadMasking);
        }
        self.encode()
    }

    /// Decode one frame from the start of `buf`. Returns the frame
    /// (with masking unwound) and the byte count consumed.
    /// Role-agnostic: masking direction is the caller's to check
    /// (or use [`Self::decode_as`]).
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WsError> {
        Self::decode_inner(buf, None, usize::MAX)
    }

    /// [`Self::decode`] with §5.1 enforced: a server rejects an
    /// unmasked client frame, a client rejects a masked server
    /// frame.
    pub fn decode_as(buf: &[u8], role: Role) -> Result<(Self, usize), WsError> {
        Self::decode_inner(buf, Some(role), usize::MAX)
    }

    /// [`Self::decode_as`] plus a payload cap, checked from the
    /// header before the payload is copied, so a peer cannot make
    /// the caller buffer an unbounded frame to survive a partial
    /// `send`/`EAGAIN` cycle. Streaming encode stays a remainder.
    pub fn decode_capped(
        buf: &[u8],
        role: Role,
        max_payload: usize,
    ) -> Result<(Self, usize), WsError> {
        Self::decode_inner(buf, Some(role), max_payload)
    }

    fn decode_inner(
        buf: &[u8],
        role: Option<Role>,
        max_payload: usize,
    ) -> Result<(Self, usize), WsError> {
        if buf.len() < 2 {
            return Err(WsError::Short);
        }
        let byte0 = buf[0];
        let byte1 = buf[1];
        let fin = (byte0 & FIN_BIT) != 0;
        let rsv1 = (byte0 & 0x40) != 0;
        let rsv2 = (byte0 & 0x20) != 0;
        let rsv3 = (byte0 & 0x10) != 0;
        let opcode = byte0 & 0x0F;
        let masked = (byte1 & MASK_BIT) != 0;
        if let Some(role) = role {
            // §5.1: frames from a client are masked, from a server
            // are not; the peer is the other role.
            if masked != (role == Role::Server) {
                return Err(WsError::BadMasking);
            }
        }
        let len_field = byte1 & 0x7F;
        let mut p = 2;
        let length: usize = match len_field {
            0..=125 => len_field as usize,
            126 => {
                if buf.len() < p + 2 {
                    return Err(WsError::Short);
                }
                let n = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
                if n <= 125 {
                    return Err(WsError::NonMinimalLength);
                }
                p += 2;
                n
            }
            127 => {
                if buf.len() < p + 8 {
                    return Err(WsError::Short);
                }
                let n = u64::from_be_bytes([
                    buf[p],
                    buf[p + 1],
                    buf[p + 2],
                    buf[p + 3],
                    buf[p + 4],
                    buf[p + 5],
                    buf[p + 6],
                    buf[p + 7],
                ]);
                if n & (1 << 63) != 0 {
                    return Err(WsError::BadLength);
                }
                if n <= 0xFFFF {
                    return Err(WsError::NonMinimalLength);
                }
                p += 8;
                n as usize
            }
            _ => unreachable!(),
        };
        if length > max_payload {
            return Err(WsError::TooBig);
        }
        let mask = if masked {
            if buf.len() < p + 4 {
                return Err(WsError::Short);
            }
            let m = [buf[p], buf[p + 1], buf[p + 2], buf[p + 3]];
            p += 4;
            Some(m)
        } else {
            None
        };
        // A declared length near 2^63 makes `p + length` overflow: in a
        // debug build that panics on a peer-controlled header, in release
        // it wraps and the slice below panics instead. Either way a large
        // frame header must be a plain `Short`, like any other payload
        // that has not arrived yet.
        let Some(end) = p.checked_add(length) else {
            return Err(WsError::Short);
        };
        if buf.len() < end {
            return Err(WsError::Short);
        }
        let mut payload = buf[p..end].to_vec();
        if let Some(key) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= key[i & 3];
            }
        }
        validate(fin, rsv1 || rsv2 || rsv3, opcode, &payload)?;
        Ok((
            Self {
                fin,
                rsv1,
                rsv2,
                rsv3,
                opcode,
                mask,
                payload,
            },
            end,
        ))
    }
}

// ── Convenience builders ───────────────────────────────────────────

/// Build an unmasked text frame (server-side direction).
pub fn text_frame(text: &str, fin: bool) -> Frame {
    Frame {
        fin,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode: OP_TEXT,
        mask: None,
        payload: text.as_bytes().to_vec(),
    }
}

/// Build an unmasked binary frame.
pub fn binary_frame(data: Vec<u8>, fin: bool) -> Frame {
    Frame {
        fin,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode: OP_BINARY,
        mask: None,
        payload: data,
    }
}

/// Build a Close frame. The 2-byte status code comes first; an
/// optional UTF-8 reason follows. RFC 6455 §5.5.1.
pub fn close_frame(status: u16, reason: &str) -> Frame {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&status.to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());
    Frame {
        fin: true,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode: OP_CLOSE,
        mask: None,
        payload,
    }
}

/// Build a Ping frame.
pub fn ping_frame(payload: Vec<u8>) -> Frame {
    Frame {
        fin: true,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode: OP_PING,
        mask: None,
        payload,
    }
}

/// Build a Pong frame.
pub fn pong_frame(payload: Vec<u8>) -> Frame {
    Frame {
        fin: true,
        rsv1: false,
        rsv2: false,
        rsv3: false,
        opcode: OP_PONG,
        mask: None,
        payload,
    }
}
