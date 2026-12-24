// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch max-contacts admission (Refs #2800).
//!
//! Linux defaults to `MT_DEFAULT_MAXCONTACT = 10` and caps at
//! `MT_MAX_MAXCONTACT = 250`, allocating the active-slot bitmap
//! to the admitted count. NARF defaults to 5, admits up to 32,
//! but the slot array is `MAX_SLOTS = 16` — a device admitted
//! with 17–32 contacts can never use slots above 16, so
//! `map_contact` returns `None` and contacts are silently
//! dropped mid-gesture. The admission decision and the slot
//! capacity disagree, and the user feels it as fingers
//! vanishing.
//!
//! This module makes admission and capacity one decision: the
//! admitted count is the class request (or the Linux default
//! when the class does not specify), clamped to both the Linux
//! ceiling and the driver's slot capacity, with the clamp
//! reported rather than silent. It also owns the contact-ID
//! to slot mapping policy for IDs beyond the admitted count:
//! refuse new contacts, never evict a live one.

/// Linux `MT_DEFAULT_MAXCONTACT`.
pub const MT_DEFAULT_MAXCONTACT: u16 = 10;
/// Linux `MT_MAX_MAXCONTACT`.
pub const MT_MAX_MAXCONTACT: u16 = 250;
/// Driver slot-array capacity (`MAX_SLOTS` in hid_multitouch).
pub const MT_SLOT_CAPACITY: u16 = 16;

/// How the admitted count was derived, for probe logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionSource {
    /// Class specified a count within all ceilings.
    ClassRequest,
    /// Class did not specify; Linux default applied.
    Default,
    /// Request exceeded the Linux ceiling and was clamped.
    ClampedToLinuxMax,
    /// Request exceeded slot capacity and was clamped — the
    /// case that used to drop contacts silently.
    ClampedToSlotCapacity,
}

/// The admission decision for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxContactsAdmission {
    /// Contacts the device may report simultaneously.
    pub admitted: u16,
    /// Slot array size to allocate (always `admitted`, so the
    /// bitmap and the admission can never disagree again).
    pub slot_capacity: u16,
    /// How `admitted` was derived.
    pub source: AdmissionSource,
}

/// Admit a max-contacts count.
///
/// `class_request` is the MT class's `maxcontacts` (0 or
/// `None` = unspecified, as in Linux where a zero class field
/// falls back to the default). `device_reported` is the
/// Contact Count Maximum from the descriptor, when present:
/// the device is the ceiling for its own hardware, so the
/// admission never exceeds it either.
pub fn admit_max_contacts(
    class_request: Option<u16>,
    device_reported: Option<u16>,
) -> MaxContactsAdmission {
    let (mut admitted, mut source) = match class_request {
        Some(0) | None => (MT_DEFAULT_MAXCONTACT, AdmissionSource::Default),
        Some(n) => (n, AdmissionSource::ClassRequest),
    };
    if let Some(reported) = device_reported {
        if reported > 0 && reported < admitted {
            admitted = reported;
            source = AdmissionSource::ClassRequest;
        }
    }
    if admitted > MT_MAX_MAXCONTACT {
        admitted = MT_MAX_MAXCONTACT;
        source = AdmissionSource::ClampedToLinuxMax;
    }
    if admitted > MT_SLOT_CAPACITY {
        admitted = MT_SLOT_CAPACITY;
        source = AdmissionSource::ClampedToSlotCapacity;
    }
    if admitted == 0 {
        admitted = 1;
    }
    MaxContactsAdmission {
        admitted,
        slot_capacity: admitted,
        source,
    }
}

/// Slot mapper honouring an admission: contact IDs map to the
/// first free slot; when every admitted slot is live, new
/// contacts are refused (counted) rather than evicting a live
/// contact mid-gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotMapper {
    admitted: u16,
    /// Live contact ID per slot; `None` = free.
    slots: [Option<u16>; MT_SLOT_CAPACITY as usize],
    /// Contacts refused because all slots were live.
    pub refused: u32,
}

impl SlotMapper {
    /// New mapper for an admission decision.
    pub const fn new(admission: MaxContactsAdmission) -> Self {
        Self {
            admitted: admission.admitted,
            slots: [None; MT_SLOT_CAPACITY as usize],
            refused: 0,
        }
    }

    /// Slot for `contact_id`, allocating on first sight.
    /// `None` when all admitted slots are live.
    pub fn slot_for(&mut self, contact_id: u16) -> Option<usize> {
        for (index, slot) in self.slots.iter().enumerate() {
            if *slot == Some(contact_id) {
                return Some(index);
            }
        }
        for index in 0..self.admitted as usize {
            if self.slots[index].is_none() {
                self.slots[index] = Some(contact_id);
                return Some(index);
            }
        }
        self.refused = self.refused.saturating_add(1);
        None
    }

    /// Release the slot holding `contact_id` (contact up).
    /// Returns the freed slot, if it was live.
    pub fn release(&mut self, contact_id: u16) -> Option<usize> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if *slot == Some(contact_id) {
                *slot = None;
                return Some(index);
            }
        }
        None
    }

    /// Release every slot (suspend, transport error): returns
    /// how many contacts were live, so the caller can commit
    /// that many releases.
    pub fn release_all(&mut self) -> u32 {
        let mut live = 0u32;
        for slot in self.slots.iter_mut() {
            if slot.take().is_some() {
                live += 1;
            }
        }
        live
    }

    /// Currently live contacts.
    pub fn live(&self) -> u32 {
        self.slots.iter().filter(|s| s.is_some()).count() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_linux_ten() {
        let admission = admit_max_contacts(None, None);
        assert_eq!(admission.admitted, 10);
        assert_eq!(admission.slot_capacity, 10);
        assert_eq!(admission.source, AdmissionSource::Default);
        assert_eq!(admit_max_contacts(Some(0), None).admitted, 10);
    }

    #[test]
    fn class_request_within_ceilings_stands() {
        let admission = admit_max_contacts(Some(5), None);
        assert_eq!(admission.admitted, 5);
        assert_eq!(admission.source, AdmissionSource::ClassRequest);
    }

    #[test]
    fn oversized_request_clamps_to_slot_capacity_not_silence() {
        // The reported defect: admitted 32, slots 16.
        let admission = admit_max_contacts(Some(32), None);
        assert_eq!(admission.admitted, MT_SLOT_CAPACITY);
        assert_eq!(admission.slot_capacity, MT_SLOT_CAPACITY);
        assert_eq!(admission.source, AdmissionSource::ClampedToSlotCapacity);
        let admission = admit_max_contacts(Some(999), None);
        assert_eq!(admission.admitted, MT_SLOT_CAPACITY);
    }

    #[test]
    fn device_reported_is_a_ceiling() {
        assert_eq!(admit_max_contacts(Some(10), Some(4)).admitted, 4);
        assert_eq!(admit_max_contacts(Some(5), Some(10)).admitted, 5);
        // A reported zero is a broken descriptor, not a ceiling.
        assert_eq!(admit_max_contacts(Some(5), Some(0)).admitted, 5);
    }

    #[test]
    fn mapper_allocates_stably_and_refuses_overflow() {
        let mut mapper = SlotMapper::new(admit_max_contacts(Some(2), None));
        assert_eq!(mapper.slot_for(7), Some(0));
        assert_eq!(mapper.slot_for(9), Some(1));
        assert_eq!(mapper.slot_for(7), Some(0));
        assert_eq!(mapper.slot_for(11), None);
        assert_eq!(mapper.refused, 1);
        assert_eq!(mapper.live(), 2);
        assert_eq!(mapper.release(7), Some(0));
        assert_eq!(mapper.slot_for(11), Some(0));
        assert_eq!(mapper.release(123), None);
    }

    #[test]
    fn release_all_counts_live_contacts() {
        let mut mapper = SlotMapper::new(admit_max_contacts(None, None));
        mapper.slot_for(1);
        mapper.slot_for(2);
        mapper.slot_for(3);
        assert_eq!(mapper.release_all(), 3);
        assert_eq!(mapper.live(), 0);
        assert_eq!(mapper.release_all(), 0);
    }
}
