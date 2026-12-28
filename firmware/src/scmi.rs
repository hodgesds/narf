// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SCMI (System Control and Management Interface) — message
//! framing and base-protocol codec (issue #1051, slice 1).
//!
//! On firmware-managed boards (Arm SystemReady and most current
//! SoCs) clocks, power domains, voltage, and sensors sit behind
//! SCMI: the OS asks the platform firmware instead of owning the
//! controller. Until now SCMI existed in-tree only as the
//! `CapKind::Scmi` taxonomy reservation. This module is the wire
//! layer the clock/regulator provider backends sit on:
//! message-header framing, the shared-memory transport (SMT)
//! channel layout, status codes, and a discovery/clock/voltage
//! client over a transport trait. The mailbox doorbell transport
//! execution, DT discovery, and the clock/voltage providers
//! registered into the `clk`/`regulator` frameworks live in
//! `drivers/platform/src/scmi.rs`.
//!
//! ## References (public)
//!
//! - Arm DEN0056, *System Control and Management Interface*:
//!   message header layout (§4.2.1: message ID bits 7:0, message
//!   type bits 9:8, protocol ID bits 17:10, token bits 27:18),
//!   status codes (§4.1), base protocol (§4.2: PROTOCOL_VERSION
//!   0x0, PROTOCOL_ATTRIBUTES 0x1, PROTOCOL_MESSAGE_ATTRIBUTES
//!   0x2, BASE_DISCOVER_VENDOR 0x3, BASE_DISCOVER_SUB_VENDOR 0x4,
//!   BASE_DISCOVER_IMPLEMENTATION_VERSION 0x5,
//!   BASE_DISCOVER_LIST_PROTOCOLS 0x6), protocol IDs (base 0x10,
//!   power domain 0x11, system power 0x12, performance 0x13,
//!   clock 0x14, sensor 0x15, reset domain 0x16, voltage domain
//!   0x17, powercap 0x18, pin control 0x19), and the SMT channel
//!   header (channel status, flags, length, message header,
//!   payload).

/// Protocol IDs (DEN0056 Table: protocol identifiers).
pub mod protocol {
    pub const BASE: u8 = 0x10;
    pub const POWER_DOMAIN: u8 = 0x11;
    pub const SYSTEM_POWER: u8 = 0x12;
    pub const PERFORMANCE: u8 = 0x13;
    pub const CLOCK: u8 = 0x14;
    pub const SENSOR: u8 = 0x15;
    pub const RESET_DOMAIN: u8 = 0x16;
    pub const VOLTAGE_DOMAIN: u8 = 0x17;
    pub const POWERCAP: u8 = 0x18;
    pub const PIN_CONTROL: u8 = 0x19;
}

/// Base-protocol message IDs (DEN0056 §4.2).
pub mod base_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const PROTOCOL_MESSAGE_ATTRIBUTES: u8 = 0x2;
    pub const DISCOVER_VENDOR: u8 = 0x3;
    pub const DISCOVER_SUB_VENDOR: u8 = 0x4;
    pub const DISCOVER_IMPLEMENTATION_VERSION: u8 = 0x5;
    pub const DISCOVER_LIST_PROTOCOLS: u8 = 0x6;
    pub const DISCOVER_AGENT: u8 = 0x7;
    pub const NOTIFY_ERRORS: u8 = 0x8;
}

/// Message type field (header bits 9:8).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Command = 0,
    DelayedResponse = 1,
    Notification = 2,
}

impl MessageType {
    pub fn from_bits(bits: u32) -> Option<Self> {
        Some(match bits & 0x3 {
            0 => Self::Command,
            1 => Self::DelayedResponse,
            2 => Self::Notification,
            _ => return None,
        })
    }
}

/// SCMI message header: the first word of every message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    pub message_id: u8,
    pub message_type: MessageType,
    pub protocol_id: u8,
    /// Caller-chosen token (10 bits), echoed in the response so
    /// concurrent commands can be told apart.
    pub token: u16,
}

impl MessageHeader {
    pub fn pack(self) -> u32 {
        u32::from(self.message_id)
            | (u32::from(self.message_type as u8) << 8)
            | (u32::from(self.protocol_id) << 10)
            | (u32::from(self.token & 0x3ff) << 18)
    }

    pub fn unpack(word: u32) -> Option<Self> {
        Some(Self {
            message_id: word as u8,
            message_type: MessageType::from_bits(word >> 8)?,
            protocol_id: (word >> 10) as u8,
            token: ((word >> 18) & 0x3ff) as u16,
        })
    }
}

/// Status word: first payload word of every response.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Success,
    NotSupported,
    InvalidParameters,
    Denied,
    NotFound,
    OutOfRange,
    Busy,
    CommsError,
    GenericError,
    HardwareError,
    ProtocolError,
    InUse,
    /// A code outside the DEN0056 table: firmware speaking a newer
    /// spec, or a corrupt channel. Carried, never guessed at.
    Unknown(i32),
}

impl Status {
    pub fn from_word(word: u32) -> Self {
        match word as i32 {
            0 => Self::Success,
            -1 => Self::NotSupported,
            -2 => Self::InvalidParameters,
            -3 => Self::Denied,
            -4 => Self::NotFound,
            -5 => Self::OutOfRange,
            -6 => Self::Busy,
            -7 => Self::CommsError,
            -8 => Self::GenericError,
            -9 => Self::HardwareError,
            -10 => Self::ProtocolError,
            -11 => Self::InUse,
            other => Self::Unknown(other),
        }
    }

    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScmiError {
    /// Transport failed or timed out (mailbox remainder owns why).
    Transport,
    /// Reply shorter than the message requires, or header/token
    /// does not match the command sent.
    MalformedReply,
    /// Firmware answered with a non-success status.
    Status(Status),
}

/// One command/response exchange. The mailbox/SMT transport
/// implements this; the fixture peer in tests scripts it.
pub trait ScmiTransport {
    /// Send `msg` (header word + payload, little-endian words) and
    /// write the reply into `reply`, returning its length.
    fn exchange(&mut self, msg: &[u8], reply: &mut [u8]) -> Result<usize, ScmiError>;
}

// ── Shared-memory transport channel layout ───────────────────────

/// SMT channel header size; the message header follows at +24.
pub const SMT_HEADER_LEN: usize = 24;
/// Channel-status bit: channel is free for a new message.
pub const SMT_CHANNEL_FREE: u32 = 1 << 0;
/// Channel-status bit: an error occurred on the channel.
pub const SMT_CHANNEL_ERROR: u32 = 1 << 1;
/// Flags bit: completion interrupt enabled.
pub const SMT_FLAG_INTERRUPT: u32 = 1 << 0;

/// Frame `msg` into an SMT channel buffer: channel status cleared
/// (busy), flags, length covering message header + payload, then
/// the message itself. Returns the total channel bytes used.
pub fn smt_frame(msg: &[u8], interrupt: bool, channel: &mut [u8]) -> Option<usize> {
    let total = SMT_HEADER_LEN.checked_add(msg.len())?;
    let buf = channel.get_mut(..total)?;
    buf.fill(0);
    // +4 channel status: 0 = busy (the doorbell is rung by the
    // transport after framing, not here).
    let flags = if interrupt { SMT_FLAG_INTERRUPT } else { 0 };
    buf[16..20].copy_from_slice(&flags.to_le_bytes());
    buf[20..24].copy_from_slice(&(msg.len() as u32).to_le_bytes());
    buf[24..].copy_from_slice(msg);
    Some(total)
}

/// Extract the reply message from an SMT channel buffer after
/// completion: checks the error bit and that the length field
/// covers at least a message header inside the buffer.
pub fn smt_unframe(channel: &[u8]) -> Result<&[u8], ScmiError> {
    if channel.len() < SMT_HEADER_LEN + 4 {
        return Err(ScmiError::MalformedReply);
    }
    let status = u32::from_le_bytes([channel[4], channel[5], channel[6], channel[7]]);
    if status & SMT_CHANNEL_ERROR != 0 {
        return Err(ScmiError::Transport);
    }
    let len = u32::from_le_bytes([channel[20], channel[21], channel[22], channel[23]]) as usize;
    if len < 4 || SMT_HEADER_LEN + len > channel.len() {
        return Err(ScmiError::MalformedReply);
    }
    Ok(&channel[SMT_HEADER_LEN..SMT_HEADER_LEN + len])
}

// ── Base-protocol discovery client ───────────────────────────────

/// What base discovery learns about the platform firmware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseInfo {
    /// SCMI version: major in the high halfword of the reply word,
    /// minor in the low halfword.
    pub version_major: u16,
    pub version_minor: u16,
    /// Number of protocols the firmware implements (attributes
    /// bits 7:0).
    pub num_protocols: u8,
    /// Number of agents (attributes bits 15:8).
    pub num_agents: u8,
    /// This agent's ID (attributes bits 23:16).
    pub agent_id: u8,
    /// Vendor identification string, NUL-trimmed (16-byte field).
    pub vendor: [u8; 16],
    pub vendor_len: usize,
}

impl BaseInfo {
    pub fn vendor_str(&self) -> &[u8] {
        &self.vendor[..self.vendor_len]
    }
}

/// Discovery client over a transport. Tokens increase per command
/// (wrapping in the 10-bit field) and every reply's header and
/// token are checked against the command sent — a reply to some
/// other agent's command is a malformed reply, not data.
#[derive(Debug)]
pub struct ScmiClient<T: ScmiTransport> {
    transport: T,
    next_token: u16,
}

impl<T: ScmiTransport> ScmiClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            next_token: 1,
        }
    }

    /// One command/response exchange: frame the header and
    /// payload words, run the transport, and validate the
    /// reply's protocol/message/token echo and status word.
    /// Returns the reply length; the payload after the header
    /// and status words is `reply[8..len]`.
    pub fn transact(
        &mut self,
        protocol_id: u8,
        message_id: u8,
        payload: &[u32],
        reply: &mut [u8],
    ) -> Result<usize, ScmiError> {
        let token = self.next_token;
        self.next_token = (self.next_token + 1) & 0x3ff;
        if self.next_token == 0 {
            self.next_token = 1;
        }
        let header = MessageHeader {
            message_id,
            message_type: MessageType::Command,
            protocol_id,
            token,
        };
        let mut msg = [0u8; 64];
        let msg_len = 4 + payload.len() * 4;
        if msg_len > msg.len() {
            return Err(ScmiError::MalformedReply);
        }
        msg[0..4].copy_from_slice(&header.pack().to_le_bytes());
        for (i, word) in payload.iter().enumerate() {
            msg[4 + i * 4..8 + i * 4].copy_from_slice(&word.to_le_bytes());
        }
        let len = self.transport.exchange(&msg[..msg_len], reply)?;
        let reply = reply.get(..len).ok_or(ScmiError::MalformedReply)?;
        if reply.len() < 8 {
            return Err(ScmiError::MalformedReply);
        }
        let got =
            MessageHeader::unpack(u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]))
                .ok_or(ScmiError::MalformedReply)?;
        if got.protocol_id != protocol_id || got.message_id != message_id || got.token != token {
            return Err(ScmiError::MalformedReply);
        }
        let status =
            Status::from_word(u32::from_le_bytes([reply[4], reply[5], reply[6], reply[7]]));
        if !status.is_success() {
            return Err(ScmiError::Status(status));
        }
        Ok(len)
    }

    /// PROTOCOL_VERSION + PROTOCOL_ATTRIBUTES + DISCOVER_VENDOR.
    pub fn discover_base(&mut self) -> Result<BaseInfo, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(protocol::BASE, base_msg::PROTOCOL_VERSION, &[], &mut reply)?;
        if len < 12 {
            return Err(ScmiError::MalformedReply);
        }
        let version = u32::from_le_bytes([reply[8], reply[9], reply[10], reply[11]]);

        let len = self.transact(
            protocol::BASE,
            base_msg::PROTOCOL_ATTRIBUTES,
            &[],
            &mut reply,
        )?;
        if len < 12 {
            return Err(ScmiError::MalformedReply);
        }
        let attrs = u32::from_le_bytes([reply[8], reply[9], reply[10], reply[11]]);

        let len = self.transact(protocol::BASE, base_msg::DISCOVER_VENDOR, &[], &mut reply)?;
        if len < 8 + 16 {
            return Err(ScmiError::MalformedReply);
        }
        let mut vendor = [0u8; 16];
        vendor.copy_from_slice(&reply[8..24]);
        let vendor_len = vendor.iter().position(|&b| b == 0).unwrap_or(16);
        Ok(BaseInfo {
            version_major: (version >> 16) as u16,
            version_minor: version as u16,
            num_protocols: attrs as u8,
            num_agents: (attrs >> 8) as u8,
            agent_id: (attrs >> 16) as u8,
            vendor,
            vendor_len,
        })
    }

    /// BASE_DISCOVER_IMPLEMENTATION_VERSION: the vendor's own version of
    /// its firmware.
    pub fn implementation_version(&mut self) -> Result<u32, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::BASE,
            base_msg::DISCOVER_IMPLEMENTATION_VERSION,
            &[],
            &mut reply,
        )?;
        reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)
    }

    /// BASE_DISCOVER_LIST_PROTOCOLS, paged by `skip` until the
    /// firmware returns no more: the reply carries a count word
    /// then that many protocol IDs packed as bytes (four per
    /// word, zero-padded). Writes up to `out.len()` IDs and
    /// returns how many were written. A reply whose payload is
    /// longer than the count requires is accepted (some
    /// firmware pads to a fixed size); a shorter one is
    /// malformed. This list is what gates provider
    /// registration: a protocol the firmware does not list
    /// must never be registered.
    pub fn discover_protocols(&mut self, out: &mut [u8]) -> Result<usize, ScmiError> {
        let mut written = 0usize;
        let mut skip = 0u32;
        loop {
            let mut reply = [0u8; 128];
            let len = self.transact(
                protocol::BASE,
                base_msg::DISCOVER_LIST_PROTOCOLS,
                &[skip],
                &mut reply,
            )?;
            if len < 12 {
                return Err(ScmiError::MalformedReply);
            }
            let count = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)? as usize;
            if count == 0 {
                return Ok(written);
            }
            let packed = count.div_ceil(4) * 4;
            if len < 12 + packed {
                return Err(ScmiError::MalformedReply);
            }
            for i in 0..count {
                if written < out.len() {
                    out[written] = reply[12 + i];
                    written += 1;
                }
            }
            skip += count as u32;
            if written >= out.len() {
                return Ok(written);
            }
        }
    }
}

/// The `index`-th little-endian word of a reply (word 0 is the
/// message header, word 1 the status), bounds-checked against
/// the reply length the transport reported.
pub(crate) fn reply_word(reply: &[u8], len: usize, index: usize) -> Option<u32> {
    let start = index.checked_mul(4)?;
    let bytes = reply.get(start..start + 4)?;
    if start + 4 > len {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips_and_rejects_reserved_type() {
        let h = MessageHeader {
            message_id: base_msg::PROTOCOL_VERSION,
            message_type: MessageType::Command,
            protocol_id: protocol::BASE,
            token: 0x2ab,
        };
        assert_eq!(MessageHeader::unpack(h.pack()), Some(h));
        // Message type 3 is reserved.
        assert_eq!(MessageHeader::unpack(3 << 8), None);
        assert_eq!(Status::from_word(0), Status::Success);
        assert_eq!(Status::from_word((-4i32) as u32), Status::NotFound);
        assert_eq!(Status::from_word(77), Status::Unknown(77));
    }

    #[test]
    fn smt_frame_unframe_round_trip() {
        let msg = [0x10, 0x40, 0x00, 0x00, 1, 2, 3, 4];
        let mut channel = [0xffu8; 64];
        let used = smt_frame(&msg, true, &mut channel).expect("frame");
        assert_eq!(used, SMT_HEADER_LEN + msg.len());
        assert_eq!(
            u32::from_le_bytes([channel[16], channel[17], channel[18], channel[19]]),
            SMT_FLAG_INTERRUPT
        );
        channel[4] = SMT_CHANNEL_FREE as u8;
        assert_eq!(smt_unframe(&channel), Ok(&msg[..]));
        channel[4] = SMT_CHANNEL_ERROR as u8;
        assert_eq!(smt_unframe(&channel), Err(ScmiError::Transport));
    }

    /// Scripted SCP-side peer: answers base discovery with fixed
    /// firmware facts, echoing header/token like real firmware.
    struct FakeScp;
    impl ScmiTransport for FakeScp {
        fn exchange(&mut self, msg: &[u8], reply: &mut [u8]) -> Result<usize, ScmiError> {
            let header =
                MessageHeader::unpack(u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]))
                    .ok_or(ScmiError::MalformedReply)?;
            reply[0..4].copy_from_slice(&msg[0..4]);
            reply[4..8].copy_from_slice(&0u32.to_le_bytes());
            match header.message_id {
                base_msg::PROTOCOL_VERSION => {
                    // SCMI 3.1.
                    reply[8..12].copy_from_slice(&0x0003_0001u32.to_le_bytes());
                    Ok(12)
                }
                base_msg::PROTOCOL_ATTRIBUTES => {
                    // 6 protocols, 2 agents, agent id 1.
                    reply[8..12].copy_from_slice(&0x0001_0206u32.to_le_bytes());
                    Ok(12)
                }
                base_msg::DISCOVER_VENDOR => {
                    reply[8..24].copy_from_slice(b"Example SCP\0\0\0\0\0");
                    Ok(24)
                }
                _ => Err(ScmiError::Status(Status::NotSupported)),
            }
        }
    }

    #[test]
    fn base_discovery_against_scripted_peer() {
        let mut client = ScmiClient::new(FakeScp);
        let info = client.discover_base().expect("discover");
        assert_eq!((info.version_major, info.version_minor), (3, 1));
        assert_eq!(info.num_protocols, 6);
        assert_eq!(info.num_agents, 2);
        assert_eq!(info.agent_id, 1);
        assert_eq!(info.vendor_str(), b"Example SCP");
    }
}

// ── Clock protocol (DEN0056 §4.5, protocol 0x14) ─────────────────

/// Clock-protocol message IDs.
pub mod clock_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const PROTOCOL_MESSAGE_ATTRIBUTES: u8 = 0x2;
    pub const CLOCK_ATTRIBUTES: u8 = 0x3;
    pub const CLOCK_DESCRIBE_RATES: u8 = 0x4;
    pub const CLOCK_RATE_SET: u8 = 0x5;
    pub const CLOCK_RATE_GET: u8 = 0x6;
    pub const CLOCK_CONFIG_SET: u8 = 0x7;
    pub const CLOCK_NAME_GET: u8 = 0x8;
}

/// CLOCK_RATE_SET flags: bit 0 = asynchronous completion.
pub const CLOCK_RATE_SET_ASYNC: u32 = 1 << 0;
/// CLOCK_CONFIG_SET attributes: bit 0 = enable, bit 2 = extended
/// config present (DEN0056 clock config attributes).
pub const CLOCK_CONFIG_ENABLE: u32 = 1 << 0;

/// Encode a CLOCK_RATE_SET payload: flags, clock id, rate as two
/// little-endian words (low, high) per DEN0056 §4.5.2.5.
pub fn encode_clock_rate_set(flags: u32, clock_id: u32, rate_hz: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&flags.to_le_bytes());
    buf[4..8].copy_from_slice(&clock_id.to_le_bytes());
    buf[8..12].copy_from_slice(&(rate_hz as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&((rate_hz >> 32) as u32).to_le_bytes());
    buf
}

/// Decode a CLOCK_RATE_GET response payload after the status word:
/// rate low word, rate high word.
pub fn decode_clock_rate(payload: &[u8]) -> Option<u64> {
    if payload.len() < 8 {
        return None;
    }
    let lo = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let hi = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    Some(u64::from(lo) | (u64::from(hi) << 32))
}

/// Encode a CLOCK_CONFIG_SET payload: clock id, attributes.
pub fn encode_clock_config_set(clock_id: u32, enable: bool) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&clock_id.to_le_bytes());
    let attrs = if enable { CLOCK_CONFIG_ENABLE } else { 0 };
    buf[4..8].copy_from_slice(&attrs.to_le_bytes());
    buf
}

/// Decoded CLOCK_ATTRIBUTES response (after the status word):
/// attributes word plus the 16-byte NUL-padded clock name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClockAttributes {
    pub attributes: u32,
    pub name: [u8; 16],
}

impl ClockAttributes {
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < 20 {
            return None;
        }
        let mut name = [0u8; 16];
        name.copy_from_slice(&payload[4..20]);
        Some(Self {
            attributes: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
            name,
        })
    }

    pub fn name_str(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        &self.name[..end]
    }

    /// Attributes bit 0: the clock is currently enabled.
    pub fn enabled(&self) -> bool {
        self.attributes & CLOCK_CONFIG_ENABLE != 0
    }
}

/// One CLOCK_DESCRIBE_RATES page: how many rates this page
/// returned, how many remain after it, and whether the rates
/// are a segmented `{min, max, step}` triplet instead of a
/// discrete list (flags bits 11:0 returned, bit 12 segmented,
/// bits 31:16 remaining — the same flag layout as voltage
/// DESCRIBE_LEVELS).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DescribeRates {
    pub returned: usize,
    pub remaining: usize,
    pub segmented: bool,
}

impl<T: ScmiTransport> ScmiClient<T> {
    /// Clock PROTOCOL_ATTRIBUTES: number of clocks (bits 15:0).
    pub fn clock_count(&mut self) -> Result<u32, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::CLOCK,
            clock_msg::PROTOCOL_ATTRIBUTES,
            &[],
            &mut reply,
        )?;
        let attrs = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        Ok(attrs & 0xffff)
    }

    /// CLOCK_ATTRIBUTES for one clock.
    pub fn clock_attributes(&mut self, clock_id: u32) -> Result<ClockAttributes, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::CLOCK,
            clock_msg::CLOCK_ATTRIBUTES,
            &[clock_id],
            &mut reply,
        )?;
        if len < 8 + 20 {
            return Err(ScmiError::MalformedReply);
        }
        ClockAttributes::decode(&reply[8..len]).ok_or(ScmiError::MalformedReply)
    }

    /// CLOCK_RATE_GET: current rate in Hz.
    pub fn clock_rate(&mut self, clock_id: u32) -> Result<u64, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::CLOCK,
            clock_msg::CLOCK_RATE_GET,
            &[clock_id],
            &mut reply,
        )?;
        if len < 8 + 8 {
            return Err(ScmiError::MalformedReply);
        }
        decode_clock_rate(&reply[8..len]).ok_or(ScmiError::MalformedReply)
    }

    /// CLOCK_RATE_SET (synchronous), then CLOCK_RATE_GET so the
    /// caller learns the rate actually achieved — firmware may
    /// round to a neighbouring achievable rate.
    pub fn clock_set_rate(&mut self, clock_id: u32, rate_hz: u64) -> Result<u64, ScmiError> {
        let mut reply = [0u8; 64];
        self.transact(
            protocol::CLOCK,
            clock_msg::CLOCK_RATE_SET,
            &[0, clock_id, rate_hz as u32, (rate_hz >> 32) as u32],
            &mut reply,
        )?;
        self.clock_rate(clock_id)
    }

    /// CLOCK_CONFIG_SET: enable or disable the gate.
    pub fn clock_set_enabled(&mut self, clock_id: u32, enable: bool) -> Result<(), ScmiError> {
        let mut reply = [0u8; 64];
        let attrs = if enable { CLOCK_CONFIG_ENABLE } else { 0 };
        self.transact(
            protocol::CLOCK,
            clock_msg::CLOCK_CONFIG_SET,
            &[clock_id, attrs],
            &mut reply,
        )?;
        Ok(())
    }

    /// One CLOCK_DESCRIBE_RATES page starting at `rate_index`:
    /// rates are 64-bit values after the flags word. Writes up
    /// to `out.len()` rates; a page returning more than fits
    /// is malformed for this caller, never truncated silently.
    pub fn clock_describe_rates(
        &mut self,
        clock_id: u32,
        rate_index: u32,
        out: &mut [u64],
    ) -> Result<DescribeRates, ScmiError> {
        let mut reply = [0u8; 512];
        let len = self.transact(
            protocol::CLOCK,
            clock_msg::CLOCK_DESCRIBE_RATES,
            &[clock_id, rate_index],
            &mut reply,
        )?;
        let flags = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        let returned = (flags & 0xfff) as usize;
        let remaining = (flags >> 16) as usize;
        let segmented = flags & (1 << 12) != 0;
        if returned > out.len() || len < 12 + returned * 8 {
            return Err(ScmiError::MalformedReply);
        }
        for (i, slot) in out.iter_mut().take(returned).enumerate() {
            let lo = reply_word(&reply, len, 3 + i * 2).ok_or(ScmiError::MalformedReply)?;
            let hi = reply_word(&reply, len, 4 + i * 2).ok_or(ScmiError::MalformedReply)?;
            *slot = u64::from(lo) | (u64::from(hi) << 32);
        }
        Ok(DescribeRates {
            returned,
            remaining,
            segmented,
        })
    }
}

#[cfg(test)]
mod clock_protocol_tests {
    use super::*;

    #[test]
    fn clock_payloads_round_trip() {
        let set = encode_clock_rate_set(0, 3, 1_500_000_000);
        assert_eq!(&set[4..8], &3u32.to_le_bytes());
        assert_eq!(decode_clock_rate(&set[8..16]), Some(1_500_000_000));
        assert_eq!(decode_clock_rate(&[0u8; 4]), None);

        let cfg = encode_clock_config_set(3, true);
        assert_eq!(&cfg[4..8], &CLOCK_CONFIG_ENABLE.to_le_bytes());
        assert_eq!(&encode_clock_config_set(3, false)[4..8], &[0u8; 4]);

        let mut payload = [0u8; 20];
        payload[4..8].copy_from_slice(b"uart");
        let attrs = ClockAttributes::decode(&payload).expect("attrs");
        assert_eq!(attrs.name_str(), b"uart");
        assert_eq!(ClockAttributes::decode(&payload[..10]), None);
    }
}

// ── Power-domain protocol codecs (DEN0056 §4.4) ─────────────────

/// Power-domain message IDs.
pub mod power_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const PROTOCOL_MESSAGE_ATTRIBUTES: u8 = 0x2;
    pub const POWER_DOMAIN_ATTRIBUTES: u8 = 0x3;
    pub const POWER_STATE_SET: u8 = 0x4;
    pub const POWER_STATE_GET: u8 = 0x5;
    pub const POWER_STATE_NOTIFY: u8 = 0x6;
    pub const POWER_STATE_CHANGE_REQUESTED_NOTIFY: u8 = 0x7;
    pub const NAME_GET: u8 = 0x8;
}

/// POWER_STATE_SET flags: bit 0 = asynchronous completion.
pub const POWER_STATE_SET_ASYNC: u32 = 1 << 0;
/// Power state value for ON (all other bits are platform states;
/// bit 30 is the generic OFF request in DEN0056).
pub const POWER_STATE_ON: u32 = 0;
pub const POWER_STATE_OFF: u32 = 1 << 30;

/// Encode a POWER_STATE_SET payload: flags, domain id, state.
pub fn encode_power_state_set(flags: u32, domain_id: u32, state: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&flags.to_le_bytes());
    buf[4..8].copy_from_slice(&domain_id.to_le_bytes());
    buf[8..12].copy_from_slice(&state.to_le_bytes());
    buf
}

/// Decode a POWER_STATE_GET reply payload (status word already
/// stripped by the transport layer): the current state word.
pub fn decode_power_state(payload: &[u8]) -> Option<u32> {
    if payload.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3],
    ]))
}

#[cfg(test)]
mod scmi_power_domain_tests {
    use super::*;

    #[test]
    fn power_state_set_layout_and_decode() {
        let buf = encode_power_state_set(POWER_STATE_SET_ASYNC, 3, POWER_STATE_OFF);
        assert_eq!(&buf[0..4], &1u32.to_le_bytes());
        assert_eq!(&buf[4..8], &3u32.to_le_bytes());
        assert_eq!(decode_power_state(&buf[8..12]), Some(POWER_STATE_OFF));
        assert_eq!(decode_power_state(&buf[..3]), None);
        assert_eq!(protocol::POWER_DOMAIN, 0x11);
    }
}
