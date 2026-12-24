// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFS doorbell slot allocation (issue #938).
//!
//! UFS submission rings a doorbell bit per transfer-request
//! slot; completion clears bits in the same register. This
//! allocator owns the slot bitmap so two commands can never
//! share a slot and a completion can never clear a slot that
//! was not outstanding.

/// Maximum UTRL slots the doorbell register addresses.
pub const MAX_UTRL_SLOTS: u32 = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DoorbellAllocator {
    /// Slots the controller offers (from CAP.NUTRS + 1).
    pub slot_count: u32,
    /// Outstanding slot bitmap.
    pub outstanding: u32,
}

impl DoorbellAllocator {
    pub fn new(slot_count: u32) -> Option<Self> {
        if slot_count == 0 || slot_count > MAX_UTRL_SLOTS {
            return None;
        }
        Some(Self {
            slot_count,
            outstanding: 0,
        })
    }

    /// Allocate a slot and return it with the doorbell value
    /// to write (the slot's bit).
    pub fn alloc(&mut self) -> Option<(u32, u32)> {
        for slot in 0..self.slot_count {
            if self.outstanding & (1u32 << slot) == 0 {
                self.outstanding |= 1u32 << slot;
                return Some((slot, 1u32 << slot));
            }
        }
        None
    }

    /// Clear completed slots from a doorbell readback: bits
    /// the controller cleared. Returns the slots completed;
    /// bits that were never outstanding are ignored, not
    /// trusted.
    pub fn complete(&mut self, doorbell_readback: u32) -> u32 {
        let completed = self.outstanding & !doorbell_readback;
        self.outstanding &= doorbell_readback;
        completed
    }

    pub fn free_slots(&self) -> u32 {
        self.slot_count - self.outstanding.count_ones()
    }

    /// Queue depth this controller shape supports.
    pub fn queue_depth(&self) -> u32 {
        self.slot_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_and_completion() {
        let mut a = DoorbellAllocator::new(4).expect("4 slots");
        assert_eq!(a.alloc(), Some((0, 0b0001)));
        assert_eq!(a.alloc(), Some((1, 0b0010)));
        assert_eq!(a.alloc(), Some((2, 0b0100)));
        assert_eq!(a.alloc(), Some((3, 0b1000)));
        assert_eq!(a.alloc(), None);
        // Controller cleared slots 0 and 2.
        assert_eq!(a.complete(0b1010), 0b0101);
        assert_eq!(a.free_slots(), 2);
        assert_eq!(a.alloc(), Some((0, 0b0001)));
        // A readback claiming everything done completes the rest.
        assert_eq!(a.complete(0), 0b1011);
        assert_eq!(a.complete(0), 0);
    }

    #[test]
    fn bounds() {
        assert_eq!(DoorbellAllocator::new(0), None);
        assert_eq!(DoorbellAllocator::new(33), None);
        assert!(DoorbellAllocator::new(32).is_some());
    }
}
