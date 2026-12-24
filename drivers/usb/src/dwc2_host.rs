// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DWC2 host channels (issue #1061).
//!
//! DWC2 exists in-tree; host mode allocates its hardware
//! channels between periodic (interrupt/isochronous) and
//! non-periodic (control/bulk) transfers, and split
//! transactions consume a channel pair. That allocation
//! decision is here.

/// Channel allocation state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChannelAllocator {
    /// Total host channels the core provides.
    pub total: u32,
    /// Channels reserved for periodic transfers.
    pub periodic_reserved: u32,
    /// Bitmap of allocated channels.
    pub allocated: u32,
    /// Bitmap of channels allocated to periodic transfers.
    pub periodic_allocated: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    Periodic,
    NonPeriodic,
    /// Split transaction: needs a channel for the split
    /// phases, counted as periodic for reservation purposes.
    Split,
}

impl ChannelAllocator {
    pub fn new(total: u32) -> Option<Self> {
        if total == 0 || total > 16 {
            return None;
        }
        // Reserve a quarter of channels (at least one) for
        // periodic so bulk cannot starve interrupt endpoints.
        let periodic_reserved = (total / 4).max(1);
        Some(Self {
            total,
            periodic_reserved,
            allocated: 0,
            periodic_allocated: 0,
        })
    }

    pub fn alloc(&mut self, kind: ChannelKind) -> Option<u32> {
        let periodic = kind != ChannelKind::NonPeriodic;
        let periodic_used = self.periodic_allocated.count_ones();
        let non_periodic_used = self.allocated.count_ones() - periodic_used;
        if periodic && periodic_used >= self.total {
            return None;
        }
        if !periodic && non_periodic_used >= self.total - self.periodic_reserved {
            return None;
        }
        for ch in 0..self.total {
            if self.allocated & (1u32 << ch) == 0 {
                self.allocated |= 1u32 << ch;
                if periodic {
                    self.periodic_allocated |= 1u32 << ch;
                }
                return Some(ch);
            }
        }
        None
    }

    pub fn free(&mut self, channel: u32) -> bool {
        if channel >= self.total || self.allocated & (1u32 << channel) == 0 {
            return false;
        }
        self.allocated &= !(1u32 << channel);
        self.periodic_allocated &= !(1u32 << channel);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periodic_reservation_holds() {
        let mut a = ChannelAllocator::new(8).expect("8 channels");
        assert_eq!(a.periodic_reserved, 2);
        // Non-periodic may take at most 6.
        for _ in 0..6 {
            assert!(a.alloc(ChannelKind::NonPeriodic).is_some());
        }
        assert_eq!(a.alloc(ChannelKind::NonPeriodic), None);
        // Periodic still finds its reserved channels.
        assert!(a.alloc(ChannelKind::Periodic).is_some());
        assert!(a.alloc(ChannelKind::Split).is_some());
        assert_eq!(a.alloc(ChannelKind::Periodic), None);
    }

    #[test]
    fn free_and_bounds() {
        assert_eq!(ChannelAllocator::new(0), None);
        assert_eq!(ChannelAllocator::new(17), None);
        let mut a = ChannelAllocator::new(4).expect("4");
        let ch = a.alloc(ChannelKind::Periodic).expect("alloc");
        assert!(a.free(ch));
        assert!(!a.free(ch));
        assert!(!a.free(9));
    }
}
