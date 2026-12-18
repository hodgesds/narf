// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mt76 multi-buffer RX reassembly (Refs #2937).
//!
//! Divergence 3 of the mt76 RX audit: `receive_ring` requires
//! DONE|LAST on every descriptor and raises MalformedEvent on
//! a non-LAST segment, so any frame the hardware splits across
//! DMA buffers — large A-MPDU subframes, jumbo payloads — is
//! dropped as malformed. Linux mt76 consumes segments until
//! LAST, reassembling one frame from the chain, and only
//! treats a chain that never terminates (or overruns the
//! maximum frame size) as an error.
//!
//! This module is the segment-chain decision, pure: descriptor
//! segment facts in, frame assembly outcome out, with the
//! bounds that keep a broken chain from consuming the ring.
//! The receive-ring wiring slice walks descriptors under this
//! policy instead of requiring DONE|LAST per descriptor.

/// One DMA descriptor segment as read from the ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxSegment {
    /// Hardware marked the descriptor done.
    pub done: bool,
    /// Last segment of the frame.
    pub last: bool,
    /// Payload bytes in this segment.
    pub len: u32,
    /// Descriptor error flag (DMA error, not frame error).
    pub dma_error: bool,
}

/// Maximum reassembled frame length.
pub const MAX_REASSEMBLED_FRAME: u32 = 16_384;
/// Maximum segments per frame before the chain is declared
/// broken (a chain longer than this is firmware/DMA fiction).
pub const MAX_SEGMENTS_PER_FRAME: usize = 32;

/// Assembly outcome for a segment chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyOutcome {
    /// Complete frame reassembled.
    Frame {
        /// Total frame length.
        total_len: u32,
        /// Segments consumed.
        segments: usize,
    },
    /// Chain incomplete: LAST not yet seen and the ring has
    /// no more done descriptors. Consume nothing; wait for
    /// the next poll. (The old code called this malformed.)
    Incomplete,
    /// Chain is broken: drop the segments consumed so far and
    /// resync at the next LAST or ring boundary.
    Broken {
        /// Why the chain broke.
        reason: BrokenReason,
        /// Segments to discard.
        discard: usize,
    },
}

/// Why a chain broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokenReason {
    /// DMA error on a segment.
    DmaError,
    /// Reassembled length exceeds the maximum frame size.
    FrameTooLarge,
    /// More segments than a frame may span.
    TooManySegments,
    /// Zero-length segment mid-chain (not the terminator).
    EmptySegment,
}

/// Assemble one frame from the head of `segments` (the done
/// descriptors currently in the ring, in order).
///
/// Rules:
/// - a chain ending in LAST within bounds is a frame;
/// - running out of done segments before LAST is Incomplete,
///   never an error — hardware simply has not finished;
/// - DMA error, oversize, overlong chain, or empty mid-chain
///   segment breaks the chain and discards through the
///   offending segment so the ring resyncs.
pub fn assemble_frame(segments: &[RxSegment]) -> AssemblyOutcome {
    let mut total: u32 = 0;
    for (index, segment) in segments.iter().enumerate() {
        if !segment.done {
            return AssemblyOutcome::Incomplete;
        }
        if segment.dma_error {
            return AssemblyOutcome::Broken {
                reason: BrokenReason::DmaError,
                discard: index + 1,
            };
        }
        if segment.len == 0 && !segment.last {
            return AssemblyOutcome::Broken {
                reason: BrokenReason::EmptySegment,
                discard: index + 1,
            };
        }
        total = total.saturating_add(segment.len);
        if total > MAX_REASSEMBLED_FRAME {
            return AssemblyOutcome::Broken {
                reason: BrokenReason::FrameTooLarge,
                discard: index + 1,
            };
        }
        if index + 1 > MAX_SEGMENTS_PER_FRAME {
            return AssemblyOutcome::Broken {
                reason: BrokenReason::TooManySegments,
                discard: index + 1,
            };
        }
        if segment.last {
            return AssemblyOutcome::Frame {
                total_len: total,
                segments: index + 1,
            };
        }
    }
    AssemblyOutcome::Incomplete
}

/// Whether a descriptor shape is the old single-buffer case
/// (DONE|LAST): the fast path the ring already handles.
pub const fn is_single_segment(segment: &RxSegment) -> bool {
    segment.done && segment.last && !segment.dma_error
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(len: u32, last: bool) -> RxSegment {
        RxSegment {
            done: true,
            last,
            len,
            dma_error: false,
        }
    }

    #[test]
    fn single_segment_frame() {
        assert_eq!(
            assemble_frame(&[segment(1500, true)]),
            AssemblyOutcome::Frame {
                total_len: 1500,
                segments: 1
            }
        );
        assert!(is_single_segment(&segment(1500, true)));
    }

    #[test]
    fn multi_segment_frame_reassembles() {
        // The divergence: non-LAST segments are not malformed.
        let chain = [
            segment(2048, false),
            segment(2048, false),
            segment(500, true),
        ];
        assert_eq!(
            assemble_frame(&chain),
            AssemblyOutcome::Frame {
                total_len: 4596,
                segments: 3
            }
        );
    }

    #[test]
    fn unterminated_chain_is_incomplete_not_malformed() {
        assert_eq!(
            assemble_frame(&[segment(2048, false)]),
            AssemblyOutcome::Incomplete
        );
        let mut not_done = segment(2048, true);
        not_done.done = false;
        assert_eq!(
            assemble_frame(&[segment(2048, false), not_done]),
            AssemblyOutcome::Incomplete
        );
        assert_eq!(assemble_frame(&[]), AssemblyOutcome::Incomplete);
    }

    #[test]
    fn broken_chains_discard_through_offender() {
        let mut errored = segment(100, false);
        errored.dma_error = true;
        assert_eq!(
            assemble_frame(&[segment(2048, false), errored, segment(10, true)]),
            AssemblyOutcome::Broken {
                reason: BrokenReason::DmaError,
                discard: 2
            }
        );
        assert_eq!(
            assemble_frame(&[segment(0, false), segment(10, true)]),
            AssemblyOutcome::Broken {
                reason: BrokenReason::EmptySegment,
                discard: 1
            }
        );
        assert_eq!(
            assemble_frame(&[segment(MAX_REASSEMBLED_FRAME, false), segment(1, true)]),
            AssemblyOutcome::Broken {
                reason: BrokenReason::FrameTooLarge,
                discard: 2
            }
        );
    }

    #[test]
    fn too_many_segments_breaks() {
        let chain: alloc::vec::Vec<RxSegment> = (0..MAX_SEGMENTS_PER_FRAME + 2)
            .map(|_| segment(10, false))
            .collect();
        assert!(matches!(
            assemble_frame(&chain),
            AssemblyOutcome::Broken {
                reason: BrokenReason::TooManySegments,
                ..
            }
        ));
    }
}
