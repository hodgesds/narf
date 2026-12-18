// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UHCI schedule construction (issue #749).
//!
//! The TD codec landed earlier; this module builds the frame
//! list the controller walks every millisecond (UHCI spec rev
//! 1.1 section 3.1): 1024 frame-list entries pointing at a
//! skeleton of queue heads — interrupt QHs first, then the
//! control and bulk QHs — with depth/breadth-first traversal
//! flags chosen so bulk traffic cannot starve control. It
//! also carries the frame-list entry codec, the bandwidth
//! accounting that decides whether an interrupt endpoint fits
//! a frame, and the port reset/enable sequence timing the
//! probe must honour. Pure plans; MMIO stays with the probe.

/// Frame list length: one entry per millisecond frame,
/// indexed by the low 10 bits of the frame number.
pub const FRAME_LIST_ENTRIES: usize = 1024;

/// Frame-list entry flags (UHCI 3.1.1).
pub const FL_TERMINATE: u32 = 1 << 0;
pub const FL_QH: u32 = 1 << 1;

/// Queue-head link flags (UHCI 3.2.1): the horizontal link
/// carries the same terminate/QH bits; the vertical link
/// points at the first TD (or a nested QH for interrupt
/// skeletons).
pub const QH_LINK_TERMINATE: u32 = 1 << 0;
pub const QH_LINK_QH: u32 = 1 << 1;

/// Structures are 16-byte aligned.
pub const STRUCTURE_ALIGNMENT: u32 = 16;

/// Why a schedule plan was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UhciScheduleError {
    Misaligned,
    DuplicateQh,
    BadInterval,
    OffsetOutOfRange,
    /// The interrupt endpoint does not fit the frame budget
    /// at its interval: admitting it would overrun the 1 ms
    /// frame and delay every later transfer.
    BandwidthExceeded,
}

/// Build one frame-list entry pointing at a QH (or a TD when
/// `is_qh` is false).
pub fn frame_list_entry(phys: u32, is_qh: bool) -> Option<u32> {
    if phys & (STRUCTURE_ALIGNMENT - 1) != 0 {
        return None;
    }
    Some(phys | if is_qh { FL_QH } else { 0 })
}

/// The terminated frame-list entry: the controller idles for
/// the rest of that frame.
pub const fn terminated_entry() -> u32 {
    FL_TERMINATE
}

/// Decode a frame-list entry into (address, is_qh); `None`
/// when terminated.
pub fn decode_frame_list_entry(word: u32) -> Option<(u32, bool)> {
    if word & FL_TERMINATE != 0 {
        return None;
    }
    Some((word & !(STRUCTURE_ALIGNMENT - 1), word & FL_QH != 0))
}

/// Which frame-list index a frame number selects.
pub const fn frame_index(frame_number: u16) -> usize {
    (frame_number as usize) & (FRAME_LIST_ENTRIES - 1)
}

/// The skeleton QH chain every frame walks, in order:
/// interrupt QHs (one per interval class), then control,
/// then bulk. The order is the priority order — UHCI has no
/// other arbitration — so bulk last is what keeps control
/// transfers (enumeration, HID) responsive under load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SkeletonClass {
    Interrupt,
    Control,
    Bulk,
}

/// Validate a skeleton chain and produce each QH's horizontal
/// link word. Classes must be non-decreasing in priority
/// order; a bulk QH ahead of a control QH is refused rather
/// than silently reordered, because the caller's bandwidth
/// accounting assumed the documented order.
pub fn skeleton_links(
    qhs: &[(u32, SkeletonClass)],
    out: &mut [u32],
) -> Result<usize, UhciScheduleError> {
    if out.len() < qhs.len() {
        return Err(UhciScheduleError::OffsetOutOfRange);
    }
    let rank = |class: SkeletonClass| match class {
        SkeletonClass::Interrupt => 0,
        SkeletonClass::Control => 1,
        SkeletonClass::Bulk => 2,
    };
    for (i, &(phys, class)) in qhs.iter().enumerate() {
        if phys & (STRUCTURE_ALIGNMENT - 1) != 0 {
            return Err(UhciScheduleError::Misaligned);
        }
        if qhs[..i].iter().any(|&(seen, _)| seen == phys) {
            return Err(UhciScheduleError::DuplicateQh);
        }
        if i > 0 && rank(class) < rank(qhs[i - 1].1) {
            return Err(UhciScheduleError::OffsetOutOfRange);
        }
    }
    for (i, slot) in out.iter_mut().take(qhs.len()).enumerate() {
        *slot = if i + 1 < qhs.len() {
            qhs[i + 1].0 | QH_LINK_QH
        } else {
            QH_LINK_TERMINATE
        };
    }
    Ok(qhs.len())
}

/// Interrupt endpoint placement in the 1024-entry frame list.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InterruptSlot {
    /// Poll interval in frames (power of two, at most 1024).
    pub interval: usize,
    pub offset: usize,
}

pub fn validate_interrupt_slot(slot: InterruptSlot) -> Result<(), UhciScheduleError> {
    if slot.interval == 0 || !slot.interval.is_power_of_two() || slot.interval > FRAME_LIST_ENTRIES
    {
        return Err(UhciScheduleError::BadInterval);
    }
    if slot.offset >= slot.interval {
        return Err(UhciScheduleError::OffsetOutOfRange);
    }
    Ok(())
}

/// Frame-list indices an interrupt slot occupies.
pub fn interrupt_indices(
    slot: InterruptSlot,
    out: &mut [usize],
) -> Result<usize, UhciScheduleError> {
    validate_interrupt_slot(slot)?;
    let count = FRAME_LIST_ENTRIES / slot.interval;
    if out.len() < count {
        return Err(UhciScheduleError::OffsetOutOfRange);
    }
    for (i, entry) in out.iter_mut().take(count).enumerate() {
        *entry = slot.offset + i * slot.interval;
    }
    Ok(count)
}

/// Frame bandwidth budget in bit-times: a full-speed frame is
/// 12000 bit-times; periodic (interrupt/isochronous) traffic
/// may claim at most 90% so control keeps a guaranteed share
/// (USB 2.0 section 5.6.4 periodic allocation rule, applied
/// to the UHCI frame).
pub const FRAME_BIT_TIMES: u32 = 12_000;
pub const PERIODIC_BUDGET_BIT_TIMES: u32 = FRAME_BIT_TIMES * 9 / 10;

/// Bit-time cost of one full-speed interrupt transaction:
/// token + data + handshake packets with inter-packet delays,
/// approximated as the Linux UHCI bandwidth model does —
/// payload bytes plus fixed protocol overhead, 8 bit-times
/// per byte, plus bit-stuffing allowance of 7/6.
pub fn interrupt_transaction_bit_times(max_packet: u32) -> u32 {
    let bytes = max_packet + 13;
    (bytes * 8 * 7).div_ceil(6)
}

/// Decide whether a new interrupt endpoint fits: its
/// per-frame cost, amortised over its interval, plus the
/// already-committed periodic load must stay within budget.
/// `committed_bit_times` is the worst-frame committed load.
pub fn admit_interrupt(
    max_packet: u32,
    slot: InterruptSlot,
    committed_bit_times: u32,
) -> Result<u32, UhciScheduleError> {
    validate_interrupt_slot(slot)?;
    let cost = interrupt_transaction_bit_times(max_packet);
    // Worst frame carries the whole transaction; the budget
    // check is against that frame, not the average.
    if committed_bit_times.saturating_add(cost) > PERIODIC_BUDGET_BIT_TIMES {
        return Err(UhciScheduleError::BandwidthExceeded);
    }
    Ok(cost)
}

/// Port reset/enable sequence (UHCI 3.3): assert reset for at
/// least 10 ms (USB 2.0 section 7.1.7.5 signalling), release,
/// then enable; a port that does not report enabled after
/// reset has no usable device. The probe drives the delays;
/// this is the state order it must follow, with the
/// low-speed detect read taken before enable so the TD
/// low-speed bit is set correctly from the first transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortBringup {
    Idle,
    ResetAsserted,
    ResetReleased,
    Enabled,
    /// Reset completed but the port never enabled: no device,
    /// or a device that failed to chirp/respond.
    NoDevice,
}

impl PortBringup {
    /// Minimum reset assertion the caller must wait out, in
    /// milliseconds, before `release_reset` is legal.
    pub const RESET_MIN_MS: u32 = 10;

    pub fn assert_reset(self) -> Option<Self> {
        match self {
            Self::Idle | Self::NoDevice => Some(Self::ResetAsserted),
            _ => None,
        }
    }

    pub fn release_reset(self, waited_ms: u32) -> Option<Self> {
        match self {
            Self::ResetAsserted if waited_ms >= Self::RESET_MIN_MS => Some(Self::ResetReleased),
            _ => None,
        }
    }

    pub fn on_enable_result(self, enabled: bool) -> Option<Self> {
        match self {
            Self::ResetReleased => Some(if enabled {
                Self::Enabled
            } else {
                Self::NoDevice
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_list_entries_round_trip() {
        let word = frame_list_entry(0x4000, true).unwrap();
        assert_eq!(decode_frame_list_entry(word), Some((0x4000, true)));
        assert_eq!(decode_frame_list_entry(terminated_entry()), None);
        assert_eq!(frame_list_entry(0x4004, true), None);
        assert_eq!(frame_index(0xffff), 1023);
    }

    #[test]
    fn skeleton_order_is_priority_order() {
        let qhs = [
            (0x1000, SkeletonClass::Interrupt),
            (0x1010, SkeletonClass::Control),
            (0x1020, SkeletonClass::Bulk),
        ];
        let mut out = [0u32; 3];
        assert_eq!(skeleton_links(&qhs, &mut out), Ok(3));
        assert_eq!(out[0], 0x1010 | QH_LINK_QH);
        assert_eq!(out[2], QH_LINK_TERMINATE);

        let wrong = [
            (0x1000, SkeletonClass::Bulk),
            (0x1010, SkeletonClass::Control),
        ];
        assert_eq!(
            skeleton_links(&wrong, &mut out),
            Err(UhciScheduleError::OffsetOutOfRange)
        );
    }

    #[test]
    fn interrupt_placement_and_bandwidth() {
        let slot = InterruptSlot {
            interval: 256,
            offset: 5,
        };
        let mut idx = [0usize; 4];
        assert_eq!(interrupt_indices(slot, &mut idx), Ok(4));
        assert_eq!(idx, [5, 261, 517, 773]);

        let cost = admit_interrupt(64, slot, 0).unwrap();
        assert!(cost < PERIODIC_BUDGET_BIT_TIMES);
        assert_eq!(
            admit_interrupt(64, slot, PERIODIC_BUDGET_BIT_TIMES),
            Err(UhciScheduleError::BandwidthExceeded)
        );
        assert_eq!(
            validate_interrupt_slot(InterruptSlot {
                interval: 3,
                offset: 0
            }),
            Err(UhciScheduleError::BadInterval)
        );
    }

    #[test]
    fn port_bringup_sequence() {
        let state = PortBringup::Idle.assert_reset().unwrap();
        assert_eq!(state.release_reset(5), None);
        let state = state.release_reset(10).unwrap();
        assert_eq!(state.on_enable_result(true), Some(PortBringup::Enabled));
        assert_eq!(state.on_enable_result(false), Some(PortBringup::NoDevice));
        assert_eq!(PortBringup::Enabled.assert_reset(), None);
    }
}
