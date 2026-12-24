// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! OHCI schedule construction (issue #749).
//!
//! The ED/TD codecs landed earlier; this module builds the
//! lists the controller walks (OHCI spec rev 1.0a section 4):
//! the control and bulk ED chains, the periodic interrupt tree
//! rooted in the HCCA interrupt table, and the done-queue
//! retirement walk. It also carries the list-enable handshake:
//! an ED may only be unlinked after the corresponding list is
//! disabled and a frame boundary has passed, which is the
//! rule that keeps the controller from following a freed ED.
//! Pure plans over physical addresses; the live probe owns
//! DMA allocation and MMIO.

/// HCCA layout (OHCI 4.4): 32 interrupt-table entries, then
/// frame number, done head, and reserved space, 256 bytes
/// total, 256-byte aligned.
pub const HCCA_INTERRUPT_ENTRIES: usize = 32;
pub const HCCA_SIZE: usize = 256;
pub const HCCA_ALIGNMENT: u32 = 256;

/// ED/TD structures are 16-byte aligned; the low four bits of
/// every list pointer are flags, not address.
pub const STRUCTURE_ALIGNMENT: u32 = 16;

/// ED head-pointer flags (OHCI 4.2.2): halted and toggle-carry
/// live in the low bits of the head TD pointer.
pub const ED_HEAD_HALTED: u32 = 1 << 0;
pub const ED_HEAD_TOGGLE_CARRY: u32 = 1 << 1;

/// Why a schedule plan was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OhciScheduleError {
    Misaligned,
    DuplicateEd,
    /// Interrupt interval is not a power of two within the
    /// 32-entry table.
    BadInterval,
    OffsetOutOfRange,
    /// The done queue contained a TD address twice: the
    /// controller (or a torn write) looped the queue, and
    /// retirement must stop instead of double-completing.
    DoneQueueLoop,
    /// Done-queue walk exceeded the caller's bound.
    DoneQueueTooLong,
}

/// Validate a structure address for list linkage.
pub fn check_aligned(phys: u32) -> Result<u32, OhciScheduleError> {
    if phys & (STRUCTURE_ALIGNMENT - 1) != 0 {
        return Err(OhciScheduleError::Misaligned);
    }
    Ok(phys)
}

/// Build the next-ED link words for a control/bulk chain:
/// entry `i` links to `i+1`, the last is null (0), which is
/// how OHCI terminates a list (no terminate bit as in EHCI).
pub fn chain_links(eds: &[u32], out: &mut [u32]) -> Result<usize, OhciScheduleError> {
    if out.len() < eds.len() {
        return Err(OhciScheduleError::OffsetOutOfRange);
    }
    for (i, &ed) in eds.iter().enumerate() {
        check_aligned(ed)?;
        if eds[..i].contains(&ed) {
            return Err(OhciScheduleError::DuplicateEd);
        }
    }
    for (i, slot) in out.iter_mut().take(eds.len()).enumerate() {
        *slot = if i + 1 < eds.len() { eds[i + 1] } else { 0 };
    }
    Ok(eds.len())
}

/// The head pointer word for an ED: TD address plus the
/// halted/toggle-carry flags the controller maintains. When
/// the queue is empty the head pointer must equal the tail
/// pointer (OHCI 4.2.2), which `empty_queue_head` encodes.
pub fn ed_head_pointer(td_phys: u32, halted: bool, toggle_carry: bool) -> Option<u32> {
    if td_phys & (STRUCTURE_ALIGNMENT - 1) != 0 {
        return None;
    }
    let mut word = td_phys;
    if halted {
        word |= ED_HEAD_HALTED;
    }
    if toggle_carry {
        word |= ED_HEAD_TOGGLE_CARRY;
    }
    Some(word)
}

/// Decode an ED head pointer into (td address, halted,
/// toggle-carry).
pub fn decode_ed_head(word: u32) -> (u32, bool, bool) {
    (
        word & !(STRUCTURE_ALIGNMENT - 1),
        word & ED_HEAD_HALTED != 0,
        word & ED_HEAD_TOGGLE_CARRY != 0,
    )
}

/// An ED queue is empty exactly when head (flags masked) and
/// tail name the same TD.
pub fn queue_is_empty(head_word: u32, tail_phys: u32) -> bool {
    decode_ed_head(head_word).0 == tail_phys
}

/// Periodic interrupt placement in the 32-entry HCCA table:
/// an endpoint polled every `interval` frames occupies every
/// `interval`-th table entry starting at `offset`, and the
/// EDs in each entry form a chain the controller merges by
/// frame number modulo 32.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InterruptSlot {
    pub interval: usize,
    pub offset: usize,
}

pub fn validate_interrupt_slot(slot: InterruptSlot) -> Result<(), OhciScheduleError> {
    if slot.interval == 0
        || !slot.interval.is_power_of_two()
        || slot.interval > HCCA_INTERRUPT_ENTRIES
    {
        return Err(OhciScheduleError::BadInterval);
    }
    if slot.offset >= slot.interval {
        return Err(OhciScheduleError::OffsetOutOfRange);
    }
    Ok(())
}

/// The HCCA table indices a slot occupies.
pub fn interrupt_indices(
    slot: InterruptSlot,
    out: &mut [usize],
) -> Result<usize, OhciScheduleError> {
    validate_interrupt_slot(slot)?;
    let count = HCCA_INTERRUPT_ENTRIES / slot.interval;
    if out.len() < count {
        return Err(OhciScheduleError::OffsetOutOfRange);
    }
    for (i, entry) in out.iter_mut().take(count).enumerate() {
        *entry = slot.offset + i * slot.interval;
    }
    Ok(count)
}

/// Which HCCA entry the controller reads for a frame number.
pub const fn hcca_entry_for_frame(frame_number: u16) -> usize {
    (frame_number as usize) & (HCCA_INTERRUPT_ENTRIES - 1)
}

/// The list-disable handshake for unlinking an ED (OHCI
/// 5.2.7): clear the list-enable bit, wait for the next
/// start-of-frame, only then splice and free. Bulk and
/// control lists have separate enable bits and filled bits;
/// this state machine is per list.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ListUnlink {
    /// List enabled; ED still linked.
    Linked,
    /// Enable bit cleared; waiting for a frame boundary so
    /// the controller's cached next-ED pointer expires.
    DisabledWaitingFrame,
    /// Frame boundary observed; the ED may be spliced out
    /// and its memory reclaimed.
    SafeToUnlink,
}

impl ListUnlink {
    pub fn disable_list(self) -> Option<Self> {
        match self {
            Self::Linked => Some(Self::DisabledWaitingFrame),
            _ => None,
        }
    }

    pub fn on_frame_boundary(self) -> Option<Self> {
        match self {
            Self::DisabledWaitingFrame => Some(Self::SafeToUnlink),
            _ => None,
        }
    }

    pub fn may_unlink(self) -> bool {
        matches!(self, Self::SafeToUnlink)
    }
}

/// Walk a done queue given as (td address, next td address)
/// pairs in memory order, producing completion order. OHCI
/// pushes completed TDs onto the done head, so the queue is
/// in reverse completion order and retirement must reverse
/// it (OHCI 4.3.3); this returns the reversed addresses.
/// Loops and over-long queues are refused, never followed.
pub fn done_queue_completion_order(
    queue: &[(u32, u32)],
    out: &mut [u32],
) -> Result<usize, OhciScheduleError> {
    if queue.len() > out.len() {
        return Err(OhciScheduleError::DoneQueueTooLong);
    }
    for (i, &(td, next)) in queue.iter().enumerate() {
        check_aligned(td)?;
        if next != 0 {
            check_aligned(next)?;
        }
        if queue[..i].iter().any(|&(seen, _)| seen == td) {
            return Err(OhciScheduleError::DoneQueueLoop);
        }
        // The chain must be contiguous: each next pointer
        // names the following entry, or terminates the queue.
        let expected_next = queue.get(i + 1).map_or(0, |&(following, _)| following);
        if next != expected_next {
            return Err(OhciScheduleError::DoneQueueLoop);
        }
    }
    for (i, slot) in out.iter_mut().take(queue.len()).enumerate() {
        *slot = queue[queue.len() - 1 - i].0;
    }
    Ok(queue.len())
}

/// Frame-interval register planning (OHCI 7.1.5): the frame
/// interval is 11999 bit-times for a 1 ms frame; the largest
/// packet counter field is derived as
/// `((FI - 210) * 6) / 7`. Refuse intervals the field cannot
/// represent instead of truncating them.
pub fn frame_interval_register(frame_interval: u32) -> Option<u32> {
    if frame_interval == 0 || frame_interval > 0x3fff {
        return None;
    }
    let largest_packet = ((frame_interval.saturating_sub(210)) * 6) / 7;
    if largest_packet > 0x7fff {
        return None;
    }
    Some(frame_interval | (largest_packet << 16))
}

/// The standard 1 ms frame interval value.
pub const FRAME_INTERVAL_1MS: u32 = 11999;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_terminate_with_null() {
        let eds = [0x1000, 0x1010, 0x1020];
        let mut out = [0u32; 3];
        assert_eq!(chain_links(&eds, &mut out), Ok(3));
        assert_eq!(out, [0x1010, 0x1020, 0]);
        assert_eq!(
            chain_links(&[0x1000, 0x1000], &mut out),
            Err(OhciScheduleError::DuplicateEd)
        );
        assert_eq!(
            chain_links(&[0x1004], &mut out),
            Err(OhciScheduleError::Misaligned)
        );
    }

    #[test]
    fn ed_head_flags_round_trip() {
        let word = ed_head_pointer(0x2000, true, true).unwrap();
        assert_eq!(decode_ed_head(word), (0x2000, true, true));
        assert!(queue_is_empty(word, 0x2000));
        assert!(!queue_is_empty(word, 0x2010));
        assert_eq!(ed_head_pointer(0x2004, false, false), None);
    }

    #[test]
    fn interrupt_tree_placement() {
        let slot = InterruptSlot {
            interval: 4,
            offset: 1,
        };
        let mut idx = [0usize; 8];
        assert_eq!(interrupt_indices(slot, &mut idx), Ok(8));
        assert_eq!(idx, [1, 5, 9, 13, 17, 21, 25, 29]);
        assert_eq!(hcca_entry_for_frame(0xffff), 31);
        assert_eq!(
            validate_interrupt_slot(InterruptSlot {
                interval: 64,
                offset: 0
            }),
            Err(OhciScheduleError::BadInterval)
        );
    }

    #[test]
    fn unlink_handshake_and_done_queue() {
        let state = ListUnlink::Linked.disable_list().unwrap();
        assert!(!state.may_unlink());
        assert!(state.on_frame_boundary().unwrap().may_unlink());
        assert_eq!(ListUnlink::Linked.on_frame_boundary(), None);

        // Controller pushed TDs head-first: memory order is
        // reverse completion order.
        let queue = [(0x3000, 0x3010), (0x3010, 0x3020), (0x3020, 0)];
        let mut out = [0u32; 3];
        assert_eq!(done_queue_completion_order(&queue, &mut out), Ok(3));
        assert_eq!(out, [0x3020, 0x3010, 0x3000]);

        let looped = [(0x3000, 0x3000)];
        assert_eq!(
            done_queue_completion_order(&looped, &mut out),
            Err(OhciScheduleError::DoneQueueLoop)
        );
    }

    #[test]
    fn frame_interval_planning() {
        let reg = frame_interval_register(FRAME_INTERVAL_1MS).unwrap();
        assert_eq!(reg & 0x3fff, FRAME_INTERVAL_1MS);
        assert_eq!((reg >> 16) & 0x7fff, ((11999 - 210) * 6) / 7);
        assert_eq!(frame_interval_register(0), None);
        assert_eq!(frame_interval_register(0x4000), None);
    }
}
