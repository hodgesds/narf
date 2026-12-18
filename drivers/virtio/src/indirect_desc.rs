// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio indirect descriptor tables (#4102 remainder).
//!
//! The shared bring-up core negotiates `EVENT_IDX` and
//! `ACCESS_PLATFORM`; `VIRTIO_F_INDIRECT_DESC` is defined but no
//! queue ever emits an indirect table, so a many-segment request
//! burns one ring descriptor per segment. This module is the
//! table builder: encode a segment list as an indirect descriptor
//! table (virtio spec §2.6.5), validate the chain rules (no
//! nested indirect, write-only tail for device-writable buffers,
//! total-length accounting), and produce the head descriptor that
//! points at the table. Emitting it from the queue submit path
//! and migrating the remaining classes to `bring_up` remain the
//! #4102 remainder.

use alloc::vec::Vec;

/// `VIRTQ_DESC_F_NEXT`: another descriptor follows in the chain.
pub const DESC_F_NEXT: u16 = 1;
/// `VIRTQ_DESC_F_WRITE`: device-writable buffer.
pub const DESC_F_WRITE: u16 = 2;
/// `VIRTQ_DESC_F_INDIRECT`: buffer holds a descriptor table.
pub const DESC_F_INDIRECT: u16 = 4;
/// Bytes per descriptor on the wire.
pub const DESC_LEN: usize = 16;

/// One buffer segment for an indirect table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Guest physical address.
    pub addr: u64,
    /// Length in bytes.
    pub len: u32,
    /// Device-writable (the device writes into it).
    pub write: bool,
}

/// Why a table was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndirectError {
    /// No segments.
    Empty,
    /// A zero-length segment (devices reject these).
    EmptySegment,
    /// A device-readable segment after a device-writable one:
    /// Linux orders out buffers before in buffers in a chain.
    ReadAfterWrite,
    /// Total length overflows 32 bits.
    TooLong,
}

/// A built indirect table, ready to DMA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndirectTable {
    bytes: Vec<u8>,
    total_len: u32,
    segments: usize,
}

impl IndirectTable {
    /// The table bytes (`segments * 16`).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Total buffer length across all segments.
    pub const fn total_len(&self) -> u32 {
        self.total_len
    }

    /// Segment count.
    pub const fn segments(&self) -> usize {
        self.segments
    }

    /// The head descriptor to place in the ring: address of the
    /// table, its byte length, `INDIRECT` flag (plus `NEXT` when
    /// the caller chains more descriptors after it).
    pub fn head_descriptor(&self, table_addr: u64, chain_next: bool) -> [u8; DESC_LEN] {
        let flags = DESC_F_INDIRECT | if chain_next { DESC_F_NEXT } else { 0 };
        encode_desc(
            table_addr,
            u32::try_from(self.bytes.len()).unwrap_or(0),
            flags,
            0,
        )
    }
}

/// Encode one descriptor: addr, len, flags, next (all LE).
pub fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; DESC_LEN] {
    let mut out = [0u8; DESC_LEN];
    out[0..8].copy_from_slice(&addr.to_le_bytes());
    out[8..12].copy_from_slice(&len.to_le_bytes());
    out[12..14].copy_from_slice(&flags.to_le_bytes());
    out[14..16].copy_from_slice(&next.to_le_bytes());
    out
}

/// Build an indirect table from `segments`, in order.
pub fn build_table(segments: &[Segment]) -> Result<IndirectTable, IndirectError> {
    if segments.is_empty() {
        return Err(IndirectError::Empty);
    }
    let mut bytes = Vec::with_capacity(segments.len() * DESC_LEN);
    let mut total: u64 = 0;
    let mut seen_write = false;
    for (i, seg) in segments.iter().enumerate() {
        if seg.len == 0 {
            return Err(IndirectError::EmptySegment);
        }
        if seg.write {
            seen_write = true;
        } else if seen_write {
            return Err(IndirectError::ReadAfterWrite);
        }
        total += u64::from(seg.len);
        if total > u64::from(u32::MAX) {
            return Err(IndirectError::TooLong);
        }
        let last = i + 1 == segments.len();
        let flags =
            (if seg.write { DESC_F_WRITE } else { 0 }) | (if last { 0 } else { DESC_F_NEXT });
        let next = if last {
            0
        } else {
            u16::try_from(i + 1).map_err(|_| IndirectError::TooLong)?
        };
        bytes.extend_from_slice(&encode_desc(seg.addr, seg.len, flags, next));
    }
    Ok(IndirectTable {
        bytes,
        total_len: u32::try_from(total).map_err(|_| IndirectError::TooLong)?,
        segments: segments.len(),
    })
}

/// Is an indirect table worth it for `segments` segments? Linux
/// uses one when the chain would otherwise consume more than a
/// couple of ring descriptors and the feature was negotiated.
pub fn worth_indirect(segments: usize, feature_negotiated: bool) -> bool {
    feature_negotiated && segments > 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(addr: u64, len: u32, write: bool) -> Segment {
        Segment { addr, len, write }
    }

    #[test]
    fn table_encoding() {
        let t = build_table(&[seg(0x1000, 512, false), seg(0x2000, 512, true)]).expect("valid");
        assert_eq!(t.bytes().len(), 32);
        assert_eq!(t.total_len(), 1024);
        // First descriptor: NEXT set, next=1. Second: WRITE, no NEXT.
        assert_eq!(&t.bytes()[12..14], &DESC_F_NEXT.to_le_bytes());
        assert_eq!(&t.bytes()[14..16], &1u16.to_le_bytes());
        assert_eq!(&t.bytes()[28..30], &DESC_F_WRITE.to_le_bytes());
        let head = t.head_descriptor(0x9000, false);
        assert_eq!(&head[12..14], &DESC_F_INDIRECT.to_le_bytes());
        assert_eq!(&head[8..12], &32u32.to_le_bytes());
    }

    #[test]
    fn chain_rules_refused() {
        assert_eq!(build_table(&[]), Err(IndirectError::Empty));
        assert_eq!(
            build_table(&[seg(0x1000, 0, false)]),
            Err(IndirectError::EmptySegment)
        );
        assert_eq!(
            build_table(&[seg(0x1000, 8, true), seg(0x2000, 8, false)]),
            Err(IndirectError::ReadAfterWrite)
        );
    }

    #[test]
    fn worth_it_decision() {
        assert!(worth_indirect(8, true));
        assert!(!worth_indirect(2, true));
        assert!(!worth_indirect(8, false));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_indirect_desc() -> TestResult {
        let segs = [
            Segment {
                addr: 0x1000,
                len: 64,
                write: false,
            },
            Segment {
                addr: 0x2000,
                len: 64,
                write: true,
            },
        ];
        match build_table(&segs) {
            Ok(t) if t.total_len() == 128 && t.bytes().len() == 32 => TestResult::Pass,
            _ => TestResult::Fail("indirect table build wrong"),
        }
    }
    kernel_test_in!("drivers/virtio", smoke_indirect_desc);
}
