// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Streaming DMA mapping validation (#4015 whole-issue).
//!
//! The streaming path returned physical segment addresses unless
//! `map_into` was called, with nothing refusing unmapped
//! segments under per-domain translation. This module is the
//! validation core: direction rules, segment boundary/size
//! limits, adjacent-segment merging, and the map/unmap pairing
//! state that makes using an unmapped segment a checked error
//! instead of silent physical DMA.

use alloc::vec::Vec;

/// DMA direction (Linux `enum dma_data_direction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    /// Device writes to memory.
    FromDevice,
    /// Device reads from memory.
    ToDevice,
    /// Both.
    Bidirectional,
    /// No transfer (mapping for ownership only).
    None,
}

/// One scatter-gather segment (physical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Physical address.
    pub phys: u64,
    /// Length bytes.
    pub len: u32,
}

/// Device DMA limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaLimits {
    /// Address mask the device can reach (e.g. 32-bit).
    pub mask: u64,
    /// Largest single segment.
    pub max_segment_len: u32,
    /// Boundary segments must not cross (0 = none, else power
    /// of two, e.g. 4 GiB).
    pub boundary: u64,
}

/// Why a mapping was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// No segments.
    Empty,
    /// Zero-length segment.
    EmptySegment,
    /// Segment beyond the device mask.
    BeyondMask,
    /// Segment crosses the boundary.
    CrossesBoundary,
    /// Segment longer than the device maximum.
    TooLong,
    /// Direction `None` cannot map for transfer.
    NoDirection,
}

/// Validate a segment list against device limits.
pub fn validate_segments(
    segments: &[Segment],
    limits: &DmaLimits,
    direction: DmaDirection,
) -> Result<(), MapError> {
    if direction == DmaDirection::None {
        return Err(MapError::NoDirection);
    }
    if segments.is_empty() {
        return Err(MapError::Empty);
    }
    for seg in segments {
        if seg.len == 0 {
            return Err(MapError::EmptySegment);
        }
        if seg.len > limits.max_segment_len {
            return Err(MapError::TooLong);
        }
        let end = seg.phys.saturating_add(u64::from(seg.len) - 1);
        if end & !limits.mask != 0 {
            return Err(MapError::BeyondMask);
        }
        if limits.boundary > 0 && seg.phys / limits.boundary != end / limits.boundary {
            return Err(MapError::CrossesBoundary);
        }
    }
    Ok(())
}

/// Merge physically adjacent segments (Linux SG merging), so
/// the IOMMU maps fewer, larger extents.
pub fn merge_adjacent(segments: &[Segment]) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    for seg in segments {
        match out.last_mut() {
            Some(last) if last.phys + u64::from(last.len) == seg.phys => {
                last.len = last.len.saturating_add(seg.len);
            }
            _ => out.push(*seg),
        }
    }
    out
}

/// Map/unmap pairing state for one mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MappingState {
    /// Not mapped: segment addresses must not be handed to a
    /// device.
    #[default]
    Unmapped,
    /// Mapped into a domain; IOVA segments are valid.
    Mapped,
    /// Unmapped after use.
    Released,
}

impl MappingState {
    /// May device-visible addresses be taken from this mapping?
    pub const fn device_visible(self) -> bool {
        matches!(self, MappingState::Mapped)
    }

    /// Transition on map.
    pub fn on_map(&mut self) -> bool {
        if *self == MappingState::Unmapped {
            *self = MappingState::Mapped;
            true
        } else {
            false
        }
    }

    /// Transition on unmap.
    pub fn on_unmap(&mut self) -> bool {
        if *self == MappingState::Mapped {
            *self = MappingState::Released;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn limits() -> DmaLimits {
        DmaLimits {
            mask: 0xffff_ffff,
            max_segment_len: 0x10_0000,
            boundary: 0x1_0000_0000,
        }
    }

    #[test]
    fn segment_validation() {
        let ok = [Segment {
            phys: 0x1000,
            len: 4096,
        }];
        assert_eq!(
            validate_segments(&ok, &limits(), DmaDirection::ToDevice),
            Ok(())
        );
        let beyond = [Segment {
            phys: 0x1_0000_0000,
            len: 4096,
        }];
        assert_eq!(
            validate_segments(&beyond, &limits(), DmaDirection::ToDevice),
            Err(MapError::BeyondMask)
        );
        assert_eq!(
            validate_segments(&ok, &limits(), DmaDirection::None),
            Err(MapError::NoDirection)
        );
        assert_eq!(
            validate_segments(&[], &limits(), DmaDirection::ToDevice),
            Err(MapError::Empty)
        );
    }

    #[test]
    fn merging_and_pairing() {
        let segs = vec![
            Segment {
                phys: 0x1000,
                len: 0x1000,
            },
            Segment {
                phys: 0x2000,
                len: 0x1000,
            },
            Segment {
                phys: 0x5000,
                len: 0x1000,
            },
        ];
        let merged = merge_adjacent(&segs);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].len, 0x2000);
        let mut state = MappingState::default();
        assert!(!state.device_visible());
        assert!(state.on_map());
        assert!(state.device_visible());
        assert!(state.on_unmap());
        assert!(!state.on_unmap());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dma_streaming() -> TestResult {
        let mut state = MappingState::default();
        if state.device_visible() || !state.on_map() || !state.device_visible() {
            return TestResult::Fail("dma mapping state wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/dma", smoke_dma_streaming);
}
