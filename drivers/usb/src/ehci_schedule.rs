// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EHCI schedule construction (issue #749).
//!
//! The QH/qTD codecs landed earlier; this module is the layer
//! that builds the two schedules the controller walks: the
//! asynchronous ring (bulk/control, EHCI spec rev 1.0 section
//! 4.8) and the periodic frame list (interrupt/isochronous,
//! section 4.7), plus the companion-port routing decision that
//! hands low/full-speed ports to OHCI/UHCI companions (section
//! 4.2) and the async-advance handshake used when unlinking a
//! queue head. Everything here is a pure plan over physical
//! addresses: the live probe allocates DMA memory, writes these
//! words, and programs ASYNCLISTADDR/PERIODICLISTBASE; no MMIO
//! happens in this module, so the whole construction is
//! fixture-testable before silicon exists.

/// Horizontal link pointer type tags (EHCI 3.5.1): bits 2:1 of
/// every schedule link word name the structure it points at.
pub const LINK_TYPE_ITD: u32 = 0b00;
pub const LINK_TYPE_QH: u32 = 0b01;
pub const LINK_TYPE_SITD: u32 = 0b10;
pub const LINK_TYPE_FSTN: u32 = 0b11;

/// Terminate bit (bit 0): the schedule ends at this link.
pub const LINK_TERMINATE: u32 = 1 << 0;

/// Frame-list sizes the controller supports (USBCMD frame list
/// size field): 1024, 512 or 256 entries.
pub const FRAME_LIST_SIZES: [usize; 3] = [1024, 512, 256];

/// Build one horizontal link word. Schedule structures are
/// 32-byte aligned, so the low five bits are free for the type
/// tag and terminate bit; a misaligned address is refused
/// instead of silently corrupting the tag bits.
pub fn link_word(phys: u32, link_type: u32) -> Option<u32> {
    if phys & 0x1f != 0 || link_type > LINK_TYPE_FSTN {
        return None;
    }
    Some(phys | (link_type << 1))
}

/// A terminated link: no structure follows.
pub const fn terminated_link() -> u32 {
    LINK_TERMINATE
}

/// Decode a link word back into (address, type); `None` when
/// terminated.
pub fn decode_link(word: u32) -> Option<(u32, u32)> {
    if word & LINK_TERMINATE != 0 {
        return None;
    }
    Some((word & !0x1f, (word >> 1) & 0x3))
}

/// USBCMD frame-list-size encoding for a chosen list length.
pub fn frame_list_size_field(entries: usize) -> Option<u32> {
    match entries {
        1024 => Some(0),
        512 => Some(1),
        256 => Some(2),
        _ => None,
    }
}

/// One queue head's place in the async ring.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AsyncRingEntry {
    /// Physical address of the QH (32-byte aligned).
    pub qh_phys: u32,
    /// The head-of-reclamation QH: exactly one ring member
    /// carries the H bit so the controller can detect a full
    /// pass over the ring (EHCI 4.8.2).
    pub head_of_reclamation: bool,
}

/// Why an async ring plan was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    /// No queue heads: the async schedule needs at least the
    /// dummy head the controller idles on.
    EmptyRing,
    /// A QH address is not 32-byte aligned.
    Misaligned,
    /// Zero or several heads of reclamation.
    ReclamationCount,
    /// The same QH appears twice; the ring would loop inside
    /// itself and starve every later endpoint.
    DuplicateQh,
    /// Frame-list length is not a controller-supported size.
    BadFrameListSize,
    /// Interrupt interval is not a power-of-two frame count.
    BadInterval,
    /// Periodic offset outside the frame list.
    OffsetOutOfRange,
}

/// Validate an async ring and produce the horizontal link word
/// each QH must carry (entry `i` links to entry `i+1`, the last
/// wraps to the first). The dummy head is entry 0 by
/// convention and must be the head of reclamation, matching
/// Linux `ehci` async ring construction.
pub fn async_ring_links(
    entries: &[AsyncRingEntry],
    out: &mut [u32],
) -> Result<usize, ScheduleError> {
    if entries.is_empty() {
        return Err(ScheduleError::EmptyRing);
    }
    if out.len() < entries.len() {
        return Err(ScheduleError::OffsetOutOfRange);
    }
    let mut reclamation = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        if entry.qh_phys & 0x1f != 0 {
            return Err(ScheduleError::Misaligned);
        }
        if entry.head_of_reclamation {
            reclamation += 1;
        }
        if entries[..i].iter().any(|e| e.qh_phys == entry.qh_phys) {
            return Err(ScheduleError::DuplicateQh);
        }
    }
    if reclamation != 1 || !entries[0].head_of_reclamation {
        return Err(ScheduleError::ReclamationCount);
    }
    for (i, slot) in out.iter_mut().take(entries.len()).enumerate() {
        let next = entries[(i + 1) % entries.len()].qh_phys;
        *slot = link_word(next, LINK_TYPE_QH).ok_or(ScheduleError::Misaligned)?;
    }
    Ok(entries.len())
}

/// Insert a QH into the ring after `after_index`: the new QH
/// inherits the successor link and the predecessor is repointed.
/// Returns (new_qh_link, predecessor_link) so the caller can
/// write the new QH's link first, then swing the predecessor —
/// the order that keeps the ring walkable at every instant.
pub fn async_insert_links(
    entries: &[AsyncRingEntry],
    after_index: usize,
    new_qh_phys: u32,
) -> Result<(u32, u32), ScheduleError> {
    if entries.is_empty() {
        return Err(ScheduleError::EmptyRing);
    }
    if after_index >= entries.len() {
        return Err(ScheduleError::OffsetOutOfRange);
    }
    if new_qh_phys & 0x1f != 0 {
        return Err(ScheduleError::Misaligned);
    }
    if entries.iter().any(|e| e.qh_phys == new_qh_phys) {
        return Err(ScheduleError::DuplicateQh);
    }
    let successor = entries[(after_index + 1) % entries.len()].qh_phys;
    let new_link = link_word(successor, LINK_TYPE_QH).ok_or(ScheduleError::Misaligned)?;
    let pred_link = link_word(new_qh_phys, LINK_TYPE_QH).ok_or(ScheduleError::Misaligned)?;
    Ok((new_link, pred_link))
}

/// The async-advance handshake state for unlinking a QH
/// (EHCI 4.8.2): after splicing the QH out of the ring the
/// driver sets USBCMD Interrupt-on-Async-Advance and must not
/// free or reuse the QH until the controller raises the
/// async-advance interrupt, proving it no longer caches it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AsyncAdvance {
    /// Ring spliced; doorbell not yet rung.
    Spliced,
    /// Doorbell rung; waiting for the interrupt.
    Waiting,
    /// Interrupt observed; the QH memory may be reclaimed.
    Reclaimable,
    /// The controller never answered within the caller's
    /// budget: reclaim is still forbidden, the schedule must
    /// be treated as wedged and reset.
    TimedOut,
}

impl AsyncAdvance {
    pub fn ring_doorbell(self) -> Option<Self> {
        match self {
            Self::Spliced => Some(Self::Waiting),
            _ => None,
        }
    }

    pub fn on_interrupt(self) -> Option<Self> {
        match self {
            Self::Waiting => Some(Self::Reclaimable),
            _ => None,
        }
    }

    pub fn on_timeout(self) -> Option<Self> {
        match self {
            Self::Waiting => Some(Self::TimedOut),
            _ => None,
        }
    }

    pub fn may_reclaim(self) -> bool {
        matches!(self, Self::Reclaimable)
    }
}

/// Periodic schedule placement for one interrupt endpoint:
/// it is polled every `interval_frames` frames starting at
/// `offset`. Intervals are powers of two (USB interrupt
/// bInterval semantics at high speed are 2^(n-1) microframes;
/// the frame-list layer works in whole frames).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PeriodicSlot {
    pub interval_frames: usize,
    pub offset: usize,
}

/// Validate a periodic slot against a frame-list length.
pub fn validate_periodic_slot(
    slot: PeriodicSlot,
    frame_list_len: usize,
) -> Result<(), ScheduleError> {
    if frame_list_size_field(frame_list_len).is_none() {
        return Err(ScheduleError::BadFrameListSize);
    }
    if slot.interval_frames == 0
        || !slot.interval_frames.is_power_of_two()
        || slot.interval_frames > frame_list_len
    {
        return Err(ScheduleError::BadInterval);
    }
    if slot.offset >= slot.interval_frames {
        return Err(ScheduleError::OffsetOutOfRange);
    }
    Ok(())
}

/// How many frame-list entries a slot occupies.
pub fn periodic_entry_count(slot: PeriodicSlot, frame_list_len: usize) -> Option<usize> {
    validate_periodic_slot(slot, frame_list_len).ok()?;
    Some(frame_list_len / slot.interval_frames)
}

/// The frame-list indices a slot occupies, written into `out`;
/// returns the count. The caller links the endpoint's QH into
/// exactly these entries.
pub fn periodic_indices(
    slot: PeriodicSlot,
    frame_list_len: usize,
    out: &mut [usize],
) -> Result<usize, ScheduleError> {
    validate_periodic_slot(slot, frame_list_len)?;
    let count = frame_list_len / slot.interval_frames;
    if out.len() < count {
        return Err(ScheduleError::OffsetOutOfRange);
    }
    for (i, slot_out) in out.iter_mut().take(count).enumerate() {
        *slot_out = slot.offset + i * slot.interval_frames;
    }
    Ok(count)
}

/// Choose the least-loaded offset for a new periodic endpoint:
/// among the `interval` legal offsets, the one whose entries
/// currently carry the fewest already-placed endpoints.
/// `load` is the per-frame-entry endpoint count. Ties break to
/// the lowest offset so placement is deterministic.
pub fn least_loaded_offset(
    interval_frames: usize,
    frame_list_len: usize,
    load: &[u32],
) -> Result<usize, ScheduleError> {
    validate_periodic_slot(
        PeriodicSlot {
            interval_frames,
            offset: 0,
        },
        frame_list_len,
    )?;
    if load.len() < frame_list_len {
        return Err(ScheduleError::OffsetOutOfRange);
    }
    let mut best_offset = 0usize;
    let mut best_load = u64::MAX;
    for offset in 0..interval_frames {
        let mut total = 0u64;
        let mut idx = offset;
        while idx < frame_list_len {
            total += u64::from(load[idx]);
            idx += interval_frames;
        }
        if total < best_load {
            best_load = total;
            best_offset = offset;
        }
    }
    Ok(best_offset)
}

/// Port ownership after a connect event (EHCI 4.2): high-speed
/// devices stay with EHCI; low/full-speed devices are handed
/// to the companion controller by setting the port-owner bit,
/// unless there is no companion, in which case EHCI keeps the
/// port and the device is unusable at that speed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortOwner {
    Ehci,
    Companion,
    /// No companion exists and the device is not high speed:
    /// the port must be reported as unsupported, never driven
    /// by EHCI at the wrong speed.
    Unsupported,
}

/// Device speed as the port-status line-status bits report it
/// before reset completes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortSpeed {
    Low,
    Full,
    High,
    /// Nothing connected, or line status not yet stable.
    Unknown,
}

pub fn route_port(speed: PortSpeed, has_companion: bool, companion_claimed: bool) -> PortOwner {
    match speed {
        PortSpeed::High => PortOwner::Ehci,
        PortSpeed::Low | PortSpeed::Full => {
            if has_companion && !companion_claimed {
                PortOwner::Companion
            } else if has_companion {
                // The companion already owns this port; EHCI
                // must not steal it back mid-session.
                PortOwner::Companion
            } else {
                PortOwner::Unsupported
            }
        }
        PortSpeed::Unknown => PortOwner::Ehci,
    }
}

/// CONFIGFLAG routing (EHCI 3.3.2): writing 1 routes all ports
/// to EHCI; companion controllers only see ports EHCI releases
/// individually. The decision is refused while any port is
/// companion-owned, because flipping CONFIGFLAG under a live
/// companion session disconnects its devices.
pub fn configflag_change_allowed(current: u32, wanted: u32, companion_owned_ports: u32) -> bool {
    if current == wanted {
        return true;
    }
    companion_owned_ports == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring() -> [AsyncRingEntry; 3] {
        [
            AsyncRingEntry {
                qh_phys: 0x1000,
                head_of_reclamation: true,
            },
            AsyncRingEntry {
                qh_phys: 0x1020,
                head_of_reclamation: false,
            },
            AsyncRingEntry {
                qh_phys: 0x1040,
                head_of_reclamation: false,
            },
        ]
    }

    #[test]
    fn link_words_round_trip() {
        let word = link_word(0x2000, LINK_TYPE_QH).unwrap();
        assert_eq!(decode_link(word), Some((0x2000, LINK_TYPE_QH)));
        assert_eq!(link_word(0x2004, LINK_TYPE_QH), None);
        assert_eq!(decode_link(terminated_link()), None);
        assert_eq!(frame_list_size_field(1024), Some(0));
        assert_eq!(frame_list_size_field(100), None);
    }

    #[test]
    fn async_ring_wraps_and_validates() {
        let entries = ring();
        let mut out = [0u32; 3];
        assert_eq!(async_ring_links(&entries, &mut out), Ok(3));
        assert_eq!(decode_link(out[0]), Some((0x1020, LINK_TYPE_QH)));
        assert_eq!(decode_link(out[2]), Some((0x1000, LINK_TYPE_QH)));

        let mut bad = ring();
        bad[1].head_of_reclamation = true;
        assert_eq!(
            async_ring_links(&bad, &mut out),
            Err(ScheduleError::ReclamationCount)
        );
        bad = ring();
        bad[2].qh_phys = 0x1020;
        assert_eq!(
            async_ring_links(&bad, &mut out),
            Err(ScheduleError::DuplicateQh)
        );
        assert_eq!(
            async_ring_links(&[], &mut out),
            Err(ScheduleError::EmptyRing)
        );
    }

    #[test]
    fn async_insert_and_advance_handshake() {
        let entries = ring();
        let (new_link, pred_link) = async_insert_links(&entries, 0, 0x1060).unwrap();
        assert_eq!(decode_link(new_link), Some((0x1020, LINK_TYPE_QH)));
        assert_eq!(decode_link(pred_link), Some((0x1060, LINK_TYPE_QH)));
        assert_eq!(
            async_insert_links(&entries, 0, 0x1020),
            Err(ScheduleError::DuplicateQh)
        );

        let state = AsyncAdvance::Spliced.ring_doorbell().unwrap();
        assert!(!state.may_reclaim());
        assert!(state.on_interrupt().unwrap().may_reclaim());
        assert!(!state.on_timeout().unwrap().may_reclaim());
        assert_eq!(AsyncAdvance::Spliced.on_interrupt(), None);
    }

    #[test]
    fn periodic_placement() {
        let slot = PeriodicSlot {
            interval_frames: 8,
            offset: 3,
        };
        assert_eq!(periodic_entry_count(slot, 1024), Some(128));
        let mut idx = [0usize; 32];
        assert_eq!(periodic_indices(slot, 256, &mut idx), Ok(32));
        assert_eq!(&idx[..4], &[3, 11, 19, 27]);
        assert_eq!(
            validate_periodic_slot(
                PeriodicSlot {
                    interval_frames: 6,
                    offset: 0
                },
                1024
            ),
            Err(ScheduleError::BadInterval)
        );
        assert_eq!(
            validate_periodic_slot(
                PeriodicSlot {
                    interval_frames: 8,
                    offset: 8
                },
                1024
            ),
            Err(ScheduleError::OffsetOutOfRange)
        );

        let mut load = [0u32; 256];
        for i in (0..256).step_by(8) {
            load[i] = 5;
            load[i + 1] = 1;
        }
        // Offset 2..7 are empty; lowest wins.
        assert_eq!(least_loaded_offset(8, 256, &load), Ok(2));
    }

    #[test]
    fn companion_routing() {
        assert_eq!(route_port(PortSpeed::High, true, false), PortOwner::Ehci);
        assert_eq!(
            route_port(PortSpeed::Full, true, false),
            PortOwner::Companion
        );
        assert_eq!(
            route_port(PortSpeed::Low, false, false),
            PortOwner::Unsupported
        );
        assert!(!configflag_change_allowed(1, 0, 0b101));
        assert!(configflag_change_allowed(1, 0, 0));
        assert!(configflag_change_allowed(1, 1, 0b101));
    }
}
