// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UAS stream allocation (issue #833).
//!
//! UAS queueing rides USB streams: each outstanding command
//! occupies a stream on the bulk pipes. Stream 0 is reserved
//! (no stream), so allocation starts at 1 and the usable queue
//! depth is the smaller of tag space and stream count. This is
//! that allocation decision, fixture-tested before wiring.

/// Stream allocation state for one UAS interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamAllocator {
    /// Streams the endpoints offer (from the SuperSpeed
    /// endpoint companion descriptor, MaxStreams field:
    /// the device supports 2^MaxStreams streams).
    pub max_streams_field: u32,
    /// In-use bitmap for stream IDs 1..=31 (bit n = stream n).
    pub in_use: u32,
}

impl StreamAllocator {
    pub fn new(max_streams_field: u32) -> Option<Self> {
        // MaxStreams is 5 bits; values above 16 exceed every
        // host controller's stream table in practice and the
        // bitmap here.
        if max_streams_field > 5 {
            return None;
        }
        Some(Self {
            max_streams_field,
            in_use: 0,
        })
    }

    /// Total streams the device offers, including reserved 0.
    pub fn stream_count(&self) -> u32 {
        1u32 << self.max_streams_field
    }

    /// Usable command queue depth: streams minus the reserved
    /// stream 0, capped by the tag space the caller manages.
    pub fn queue_depth(&self, tag_space: u32) -> u32 {
        (self.stream_count().saturating_sub(1)).min(tag_space)
    }

    /// Allocate the lowest free stream ID (>= 1).
    pub fn alloc(&mut self) -> Option<u32> {
        for id in 1..self.stream_count().min(32) {
            if self.in_use & (1u32 << id) == 0 {
                self.in_use |= 1u32 << id;
                return Some(id);
            }
        }
        None
    }

    /// Release a stream. Releasing stream 0 or an out-of-range
    /// ID is a caller bug and refused.
    pub fn free(&mut self, id: u32) -> bool {
        if id == 0 || id >= self.stream_count().min(32) {
            return false;
        }
        let was = self.in_use & (1u32 << id) != 0;
        self.in_use &= !(1u32 << id);
        was
    }

    pub fn outstanding(&self) -> u32 {
        self.in_use.count_ones()
    }
}

/// Whether UAS is worth selecting over BOT for this device:
/// streams must actually exist (MaxStreams >= 1 gives at
/// least one usable stream) and the interface must offer the
/// UAS alt-setting. BOT fallback keeps working otherwise.
pub fn select_uas(max_streams_field: u32, has_uas_alt_setting: bool) -> bool {
    has_uas_alt_setting && max_streams_field >= 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_never_hands_out_zero() {
        let mut a = StreamAllocator::new(2).expect("4 streams");
        assert_eq!(a.stream_count(), 4);
        assert_eq!(a.queue_depth(64), 3);
        assert_eq!(a.queue_depth(2), 2);
        assert_eq!(a.alloc(), Some(1));
        assert_eq!(a.alloc(), Some(2));
        assert_eq!(a.alloc(), Some(3));
        assert_eq!(a.alloc(), None);
        assert_eq!(a.outstanding(), 3);
        assert!(a.free(2));
        assert_eq!(a.alloc(), Some(2));
        assert!(!a.free(0));
        assert!(!a.free(9));
    }

    #[test]
    fn selection_decision() {
        assert!(select_uas(4, true));
        assert!(!select_uas(0, true), "no streams: BOT is as good");
        assert!(!select_uas(4, false));
        assert_eq!(StreamAllocator::new(6), None);
    }
}
