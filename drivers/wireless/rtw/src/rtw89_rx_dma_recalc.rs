// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtw89 RX DMA index recalculation (Refs #2947).
//!
//! Audit divergence D3: rtw89's RX `available()` treats a DMA
//! index mismatch as terminal — a torn or out-of-range
//! hardware index ends RX for the queue. Linux `dma_recalc`
//! never fails: it recomputes the available count from the
//! hardware index modulo the ring size, and a torn read simply
//! yields no work this poll; the next poll re-reads a settled
//! index. Terminalizing on a transient torn read is how a
//! queue dies silently under load.
//!
//! This module is the recalculation, pure: given the ring
//! geometry, the software consumer index, and the raw hardware
//! producer index, it decides how many descriptors are
//! available this poll — including the torn-read and
//! ring-full cases — and whether the index must be re-read.
//! The RX poll wiring slice consumes the count; it can never
//! terminalize the queue from here.

/// Ring geometry for one RX DMA queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxRingGeometry {
    /// Number of descriptors in the ring (power of two on
    /// rtw89 hardware).
    pub ring_size: u32,
    /// Descriptors held back so full and empty stay
    /// distinguishable (Linux keeps one slot spare).
    pub spare: u32,
}

impl RxRingGeometry {
    /// Usable capacity: ring size minus the spare slot(s).
    pub const fn capacity(&self) -> u32 {
        self.ring_size.saturating_sub(self.spare)
    }

    /// Whether the geometry is usable at all.
    pub const fn is_valid(&self) -> bool {
        self.ring_size >= 2 && self.spare < self.ring_size
    }
}

/// Result of one recalculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecalcOutcome {
    /// Descriptors available to consume this poll.
    pub available: u32,
    /// The hardware index looked torn/out-of-range; the poll
    /// should yield no work and re-read next poll rather than
    /// trusting a partial value.
    pub torn_read: bool,
    /// The ring is full (available == capacity): the consumer
    /// is behind and the poll budget should be spent draining,
    /// not sleeping.
    pub ring_full: bool,
}

/// Recalculate available descriptors.
///
/// `sw_index` is the software consumer position in
/// `[0, ring_size)`, `hw_index_raw` is the unmasked hardware
/// producer value as read. Linux masks the hardware index to
/// the ring, computes `(hw - sw) mod ring_size`, and treats
/// an index that cannot be reconciled (raw value beyond the
/// register's valid field) as no-work-this-poll.
///
/// A raw index with bits set above the ring-size field is the
/// torn-read signature: the register was sampled mid-update.
/// Masking it anyway could fabricate a huge available count
/// and walk the consumer into descriptors hardware has not
/// filled.
pub fn dma_recalc(geometry: RxRingGeometry, sw_index: u32, hw_index_raw: u32) -> RecalcOutcome {
    if !geometry.is_valid() {
        return RecalcOutcome {
            available: 0,
            torn_read: true,
            ring_full: false,
        };
    }
    let ring = geometry.ring_size;
    // Valid hardware field: indices are modulo ring_size, so
    // any bit at or above the ring size (for power-of-two
    // rings) or any value >= ring_size in the low field with
    // high bits set indicates a torn sample. A plain value
    // >= ring_size with no high bits is masked, as Linux does
    // for counters that wrap at a multiple of the ring size.
    let high_bits = hw_index_raw & !(ring.next_power_of_two() - 1);
    if high_bits != 0 && hw_index_raw >= ring * 2 {
        return RecalcOutcome {
            available: 0,
            torn_read: true,
            ring_full: false,
        };
    }
    let hw = hw_index_raw % ring;
    let sw = sw_index % ring;
    let available = (hw + ring - sw) % ring;
    let capacity = geometry.capacity();
    // Available can never exceed capacity in a correct ring;
    // a larger value means the indices disagree beyond the
    // spare slot (consumer lapped or torn), so yield no work
    // this poll and let the next read settle it.
    if available > capacity {
        return RecalcOutcome {
            available: 0,
            torn_read: true,
            ring_full: false,
        };
    }
    RecalcOutcome {
        available,
        torn_read: false,
        ring_full: available == capacity && capacity > 0,
    }
}

/// Advance the software index after consuming `consumed`
/// descriptors, wrapping at the ring size.
pub const fn advance_sw_index(geometry: RxRingGeometry, sw_index: u32, consumed: u32) -> u32 {
    if geometry.ring_size == 0 {
        return 0;
    }
    (sw_index + consumed) % geometry.ring_size
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry() -> RxRingGeometry {
        RxRingGeometry {
            ring_size: 256,
            spare: 1,
        }
    }

    #[test]
    fn empty_and_simple_available() {
        assert_eq!(dma_recalc(geometry(), 10, 10).available, 0);
        assert_eq!(dma_recalc(geometry(), 10, 42).available, 32);
        assert!(!dma_recalc(geometry(), 10, 42).torn_read);
    }

    #[test]
    fn wraparound_available() {
        // Consumer near the end, producer wrapped past zero.
        assert_eq!(dma_recalc(geometry(), 250, 10).available, 16);
        assert_eq!(advance_sw_index(geometry(), 250, 16), 10);
    }

    #[test]
    fn ring_full_at_capacity() {
        let outcome = dma_recalc(geometry(), 0, 255);
        assert_eq!(outcome.available, 255);
        assert!(outcome.ring_full);
    }

    #[test]
    fn beyond_capacity_is_torn_not_terminal() {
        // Producer apparently lapped the consumer past the
        // spare slot: no work this poll, but not an error the
        // caller may terminalize on.
        let outcome = dma_recalc(geometry(), 10, 266);
        // hw wraps to sw: empty, not torn.
        assert_eq!(outcome.available, 0);
        let outcome = dma_recalc(geometry(), 0, u32::MAX);
        assert!(outcome.torn_read);
        assert_eq!(outcome.available, 0);
    }

    #[test]
    fn invalid_geometry_yields_no_work() {
        let bad = RxRingGeometry {
            ring_size: 1,
            spare: 1,
        };
        assert!(!bad.is_valid());
        assert!(dma_recalc(bad, 0, 0).torn_read);
        assert_eq!(advance_sw_index(bad, 5, 5), 0);
    }

    #[test]
    fn capacity_accounts_spare() {
        assert_eq!(geometry().capacity(), 255);
    }
}
