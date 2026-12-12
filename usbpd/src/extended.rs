// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extended messages and the chunking transport (USB-PD 3.1
//! §6.2.1.2, §6.5).
//!
//! An Extended message carries a 16-bit Extended Header directly
//! after the message header. Its Data Size field is the size of the
//! whole data block (up to [`MAX_EXTENDED_DATA`] bytes), not of the
//! chunk on the wire. Unless both partners advertised unchunked
//! support, the block travels in chunks of at most
//! [`MAX_CHUNK_DATA`] bytes: the sender transmits chunk 0, the
//! receiver answers with a Request Chunk message naming the next
//! chunk number, and so on until the block is whole. Linux's tcpm
//! takes the same stance this module does — chunked only, an
//! unchunked Extended message is answered Not_Supported — so the
//! reassembler rejects unchunked input instead of guessing at the
//! unchunked Number-of-Data-Objects convention.
//!
//! On top of the transport sits the EPR capabilities codec:
//! EPR_Source_Capabilities / EPR_Sink_Capabilities (§6.5.15) carry
//! the full PDO list, SPR positions 1..=7 followed by EPR positions
//! 8..=11, as little-endian 32-bit PDOs. Eleven PDOs are 44 bytes,
//! so even a minimal EPR advertisement needs two chunks — which is
//! why this transport is the prerequisite for EPR contract
//! advertisement after entry.

use alloc::vec::Vec;

use crate::message::SourcePdo;

/// Largest Extended message data block, in bytes (MaxExtendedMsgLen).
pub const MAX_EXTENDED_DATA: usize = 260;
/// Largest data payload of one chunk, in bytes
/// (MaxExtendedMsgChunkLen). A chunk frame is the 2-byte message
/// header, the 2-byte Extended Header, then this many data bytes.
pub const MAX_CHUNK_DATA: usize = 26;
/// Most PDOs an EPR capabilities message carries: SPR 1..=7 plus
/// EPR 8..=11 (§6.4.2.1 object positions).
pub const MAX_EPR_PDOS: usize = 11;

/// Extended message types (§6.5, table 6-48). Values not listed
/// here are reserved and decode to `None`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtMsgType {
    SourceCapabilitiesExtended = 0x01,
    Status = 0x02,
    GetBatteryCap = 0x03,
    GetBatteryStatus = 0x04,
    BatteryCapabilities = 0x05,
    GetManufacturerInfo = 0x06,
    ManufacturerInfo = 0x07,
    SecurityRequest = 0x08,
    SecurityResponse = 0x09,
    FirmwareUpdateRequest = 0x0A,
    FirmwareUpdateResponse = 0x0B,
    PpsStatus = 0x0C,
    CountryInfo = 0x0D,
    CountryCodes = 0x0E,
    SinkCapabilitiesExtended = 0x0F,
    ExtendedControl = 0x10,
    EprSourceCapabilities = 0x11,
    EprSinkCapabilities = 0x12,
    VendorDefined = 0x1E,
}

impl ExtMsgType {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => ExtMsgType::SourceCapabilitiesExtended,
            0x02 => ExtMsgType::Status,
            0x03 => ExtMsgType::GetBatteryCap,
            0x04 => ExtMsgType::GetBatteryStatus,
            0x05 => ExtMsgType::BatteryCapabilities,
            0x06 => ExtMsgType::GetManufacturerInfo,
            0x07 => ExtMsgType::ManufacturerInfo,
            0x08 => ExtMsgType::SecurityRequest,
            0x09 => ExtMsgType::SecurityResponse,
            0x0A => ExtMsgType::FirmwareUpdateRequest,
            0x0B => ExtMsgType::FirmwareUpdateResponse,
            0x0C => ExtMsgType::PpsStatus,
            0x0D => ExtMsgType::CountryInfo,
            0x0E => ExtMsgType::CountryCodes,
            0x0F => ExtMsgType::SinkCapabilitiesExtended,
            0x10 => ExtMsgType::ExtendedControl,
            0x11 => ExtMsgType::EprSourceCapabilities,
            0x12 => ExtMsgType::EprSinkCapabilities,
            0x1E => ExtMsgType::VendorDefined,
            _ => return None,
        })
    }
}

/// Why an Extended message or chunk was refused. Every variant is a
/// protocol error by the peer (or an oversize local block); the
/// caller answers Not_Supported / Soft_Reset per its AMS state, the
/// transport itself only fails closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtError {
    /// Data block empty or larger than [`MAX_EXTENDED_DATA`].
    DataSize,
    /// Chunked bit clear: unchunked Extended messages are not
    /// supported (Linux tcpm answers these Not_Supported).
    UnchunkedUnsupported,
    /// A data chunk arrived with the Request Chunk bit set, or a
    /// chunk request named a chunk outside the block being sent.
    RequestChunk,
    /// Chunk number is not the one the reassembler expects next
    /// (skip, duplicate, or a non-zero first chunk).
    ChunkSequence,
    /// A later chunk disagrees with the first chunk's message type
    /// or total Data Size.
    ChunkMismatch,
    /// The frame carries fewer data bytes than the chunk needs.
    ShortChunk,
    /// EPR capabilities list empty, over [`MAX_EPR_PDOS`], or not a
    /// whole number of 32-bit PDOs.
    PdoCount,
}

/// The 16-bit Extended Header (§6.2.1.2, table 6-3): Data Size
/// bits 0..=8, bit 9 reserved, Request Chunk bit 10, Chunk Number
/// bits 11..=14, Chunked bit 15. This is the same layout as
/// Linux's `PD_EXT_HDR` in `include/linux/usb/pd.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtendedHeader {
    /// Total data-block size in bytes, across all chunks.
    pub data_size: u16,
    /// Set on a Request Chunk message from the receiver.
    pub request_chunk: bool,
    /// Which chunk this frame carries (or requests).
    pub chunk_number: u8,
    /// Set when the block is sent chunked.
    pub chunked: bool,
}

impl ExtendedHeader {
    /// Header for chunk `chunk_number` of a `data_size`-byte block.
    pub fn chunk(data_size: u16, chunk_number: u8) -> Self {
        Self {
            data_size,
            request_chunk: false,
            chunk_number: chunk_number & 0xF,
            chunked: true,
        }
    }

    /// Header for the receiver's Request Chunk message asking for
    /// chunk `chunk_number`. It carries no data block, so Data
    /// Size is zero.
    pub fn request(chunk_number: u8) -> Self {
        Self {
            data_size: 0,
            request_chunk: true,
            chunk_number: chunk_number & 0xF,
            chunked: true,
        }
    }

    pub fn encode(&self) -> u16 {
        (self.data_size & 0x1FF)
            | ((self.request_chunk as u16) << 10)
            | (((self.chunk_number & 0xF) as u16) << 11)
            | ((self.chunked as u16) << 15)
    }

    pub fn decode(raw: u16) -> Self {
        Self {
            data_size: raw & 0x1FF,
            request_chunk: (raw >> 10) & 0x1 != 0,
            chunk_number: ((raw >> 11) & 0xF) as u8,
            chunked: (raw >> 15) & 0x1 != 0,
        }
    }
}

/// Number of Data Objects a chunk frame occupies: the Extended
/// Header plus `chunk_data_len` data bytes, rounded up to whole
/// 32-bit objects (Linux's `count_chunked_data_objs`). A full
/// 26-byte chunk is 7 objects; the last object is zero-padded.
pub fn chunk_data_objects(chunk_data_len: usize) -> u8 {
    ((2 + chunk_data_len).div_ceil(4)) as u8
}

/// How many chunks a `data_len`-byte block travels in.
pub fn chunk_count(data_len: usize) -> usize {
    data_len.div_ceil(MAX_CHUNK_DATA)
}

/// One chunk ready to transmit: its Extended Header and the data
/// bytes that follow it in the frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub header: ExtendedHeader,
    pub data: Vec<u8>,
}

/// Sender side of the chunking transport: holds the whole block
/// and serves chunks by number, first chunk 0 unprompted, the rest
/// as the receiver requests them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkSender {
    msg_type: ExtMsgType,
    data: Vec<u8>,
}

impl ChunkSender {
    pub fn new(msg_type: ExtMsgType, data: Vec<u8>) -> Result<Self, ExtError> {
        if data.is_empty() || data.len() > MAX_EXTENDED_DATA {
            return Err(ExtError::DataSize);
        }
        Ok(Self { msg_type, data })
    }

    pub fn msg_type(&self) -> ExtMsgType {
        self.msg_type
    }

    pub fn chunk_count(&self) -> usize {
        chunk_count(self.data.len())
    }

    /// The chunk to transmit for `chunk_number`, or `RequestChunk`
    /// when the receiver asked past the end of the block.
    pub fn chunk(&self, chunk_number: u8) -> Result<Chunk, ExtError> {
        let start = chunk_number as usize * MAX_CHUNK_DATA;
        if start >= self.data.len() {
            return Err(ExtError::RequestChunk);
        }
        let end = (start + MAX_CHUNK_DATA).min(self.data.len());
        Ok(Chunk {
            header: ExtendedHeader::chunk(self.data.len() as u16, chunk_number),
            data: self.data[start..end].to_vec(),
        })
    }
}

/// What feeding one chunk to the reassembler produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// The block is whole.
    Complete { msg_type: ExtMsgType, data: Vec<u8> },
    /// More chunks are needed; the caller sends a Request Chunk
    /// message for `chunk_number` (see [`ExtendedHeader::request`]).
    NeedChunk {
        msg_type: ExtMsgType,
        chunk_number: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RxState {
    Idle,
    Receiving {
        msg_type: ExtMsgType,
        total: usize,
        buf: Vec<u8>,
    },
}

/// Receiver side of the chunking transport. Chunks must arrive in
/// order, all naming the same message type and total Data Size;
/// any violation resets the reassembler to idle and reports the
/// error, so a desynchronised peer cannot splice two blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkReassembler {
    state: RxState,
}

impl Default for ChunkReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkReassembler {
    pub fn new() -> Self {
        Self {
            state: RxState::Idle,
        }
    }

    /// Drop any partially received block (detach, Soft_Reset, a new
    /// AMS interrupting the transfer).
    pub fn reset(&mut self) {
        self.state = RxState::Idle;
    }

    pub fn is_receiving(&self) -> bool {
        matches!(self.state, RxState::Receiving { .. })
    }

    /// Feed one received chunk. `payload` is the frame's data bytes
    /// after the Extended Header; trailing zero padding to the
    /// Data Object boundary is accepted and trimmed.
    pub fn feed(
        &mut self,
        msg_type: ExtMsgType,
        header: ExtendedHeader,
        payload: &[u8],
    ) -> Result<ChunkOutcome, ExtError> {
        match self.feed_inner(msg_type, header, payload) {
            Ok(outcome) => Ok(outcome),
            Err(e) => {
                self.reset();
                Err(e)
            }
        }
    }

    fn feed_inner(
        &mut self,
        msg_type: ExtMsgType,
        header: ExtendedHeader,
        payload: &[u8],
    ) -> Result<ChunkOutcome, ExtError> {
        if header.request_chunk {
            return Err(ExtError::RequestChunk);
        }
        if !header.chunked {
            return Err(ExtError::UnchunkedUnsupported);
        }
        let total = header.data_size as usize;
        if total == 0 || total > MAX_EXTENDED_DATA {
            return Err(ExtError::DataSize);
        }
        let (expected_msg, expected_total, mut buf) =
            match core::mem::replace(&mut self.state, RxState::Idle) {
                RxState::Idle => {
                    if header.chunk_number != 0 {
                        return Err(ExtError::ChunkSequence);
                    }
                    (msg_type, total, Vec::new())
                }
                RxState::Receiving {
                    msg_type: m,
                    total: t,
                    buf,
                } => (m, t, buf),
            };
        if msg_type != expected_msg || total != expected_total {
            return Err(ExtError::ChunkMismatch);
        }
        // The chunk number is fully determined by how much of the
        // block is already buffered; anything else is a skip or a
        // duplicate.
        if header.chunk_number as usize != buf.len() / MAX_CHUNK_DATA {
            return Err(ExtError::ChunkSequence);
        }
        let want = MAX_CHUNK_DATA.min(total - buf.len());
        if payload.len() < want {
            return Err(ExtError::ShortChunk);
        }
        buf.extend_from_slice(&payload[..want]);
        if buf.len() == total {
            Ok(ChunkOutcome::Complete {
                msg_type,
                data: buf,
            })
        } else {
            let next = (buf.len() / MAX_CHUNK_DATA) as u8;
            self.state = RxState::Receiving {
                msg_type,
                total,
                buf,
            };
            Ok(ChunkOutcome::NeedChunk {
                msg_type,
                chunk_number: next,
            })
        }
    }
}

/// Encode an EPR capabilities data block: 1..=[`MAX_EPR_PDOS`] PDOs
/// in object-position order (SPR 1..=7, EPR 8..=11), each a
/// little-endian 32-bit PDO. The caller picks
/// [`ExtMsgType::EprSourceCapabilities`] or
/// [`ExtMsgType::EprSinkCapabilities`] for the frame.
pub fn encode_epr_capabilities(pdos: &[SourcePdo]) -> Result<Vec<u8>, ExtError> {
    if pdos.is_empty() || pdos.len() > MAX_EPR_PDOS {
        return Err(ExtError::PdoCount);
    }
    let mut out = Vec::with_capacity(4 * pdos.len());
    for pdo in pdos {
        out.extend_from_slice(&pdo.encode().to_le_bytes());
    }
    Ok(out)
}

/// Decode an EPR capabilities data block back into PDOs, in
/// object-position order.
pub fn decode_epr_capabilities(data: &[u8]) -> Result<Vec<SourcePdo>, ExtError> {
    if data.is_empty() || data.len() % 4 != 0 || data.len() / 4 > MAX_EPR_PDOS {
        return Err(ExtError::PdoCount);
    }
    Ok(data
        .chunks_exact(4)
        .map(|b| SourcePdo::decode(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        .collect())
}
