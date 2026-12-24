// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SPI fingerprint frame codec (issue #924).
//!
//! Fingerprint support is USB-only; SPI readers would be
//! invisible. The transport descriptor and transfer plan
//! landed earlier; this is the wire framing a SPI reader
//! driver speaks: a command header with bounded payload, so a
//! malformed length can never overrun the transfer buffer.

/// Frame header: command byte, flags, payload length (LE).
pub const SPI_FRAME_HEADER_LEN: usize = 4;
/// Payload ceiling per transaction.
pub const SPI_MAX_PAYLOAD: usize = 4096;
pub const FLAG_READ: u8 = 0x01;
pub const FLAG_LAST: u8 = 0x02;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpiFrameHeader {
    pub command: u8,
    pub flags: u8,
    pub payload_len: u16,
}

impl SpiFrameHeader {
    pub fn new(command: u8, flags: u8, payload_len: usize) -> Option<Self> {
        if payload_len > SPI_MAX_PAYLOAD || flags & !(FLAG_READ | FLAG_LAST) != 0 {
            return None;
        }
        Some(Self {
            command,
            flags,
            payload_len: payload_len as u16,
        })
    }

    pub fn encode(&self) -> [u8; SPI_FRAME_HEADER_LEN] {
        let len = self.payload_len.to_le_bytes();
        [self.command, self.flags, len[0], len[1]]
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < SPI_FRAME_HEADER_LEN {
            return None;
        }
        Self::new(
            buf[0],
            buf[1],
            u16::from_le_bytes([buf[2], buf[3]]) as usize,
        )
    }

    pub fn is_read(&self) -> bool {
        self.flags & FLAG_READ != 0
    }
}

/// Chunk a payload into SPI transactions of at most
/// `chunk` bytes: returns (offset, len, is_last) for chunk
/// `index`, or `None` past the end. Zero chunk is refused.
pub fn chunk_plan(total: usize, chunk: usize, index: usize) -> Option<(usize, usize, bool)> {
    if chunk == 0 || chunk > SPI_MAX_PAYLOAD {
        return None;
    }
    let offset = index.checked_mul(chunk)?;
    if offset >= total && total != 0 {
        return None;
    }
    let len = (total - offset).min(chunk);
    Some((offset, len, offset + len >= total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_bounds() {
        let h = SpiFrameHeader::new(0xA0, FLAG_READ | FLAG_LAST, 512).expect("header");
        assert!(h.is_read());
        assert_eq!(SpiFrameHeader::decode(&h.encode()), Some(h));
        assert_eq!(SpiFrameHeader::new(1, 0, SPI_MAX_PAYLOAD + 1), None);
        assert_eq!(SpiFrameHeader::new(1, 0x80, 1), None);
        assert_eq!(SpiFrameHeader::decode(&[1, 2]), None);
    }

    #[test]
    fn chunking_covers_payload_exactly() {
        assert_eq!(chunk_plan(1000, 256, 0), Some((0, 256, false)));
        assert_eq!(chunk_plan(1000, 256, 3), Some((768, 232, true)));
        assert_eq!(chunk_plan(1000, 256, 4), None);
        assert_eq!(chunk_plan(1000, 0, 0), None);
        assert_eq!(chunk_plan(0, 256, 0), Some((0, 0, true)));
    }
}
