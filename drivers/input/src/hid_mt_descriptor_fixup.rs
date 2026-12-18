// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch report-descriptor fixup decision (Refs #2800).
//!
//! Linux `mt_report_fixup` patches descriptors that lie:
//! the Goodix GT7868Q descriptor byte 607 (`0x15` -> `0x25`),
//! the Yoga Book 9i fixup that drops the Touch Pad collection
//! and neutralises blob/ContactMax/Surface/Button usages, and
//! `mt_fix_const_fields`, which clears CONSTANT on Contact ID
//! fields that firmware wrongly marked constant (a constant
//! contact ID makes every contact the same slot). NARF has no
//! fixup step anywhere: descriptors are parsed as-is, so these
//! devices misreport or fail detection.
//!
//! This module is the fixup decision, pure over the descriptor
//! bytes: which fixups apply to this VID/PID, and the byte
//! patches themselves, each bounds-checked so a short or
//! different-revision descriptor is left untouched instead of
//! corrupted. The parse wiring slice runs [`apply_fixups`]
//! before the descriptor parser, exactly where Linux runs
//! `mt_report_fixup`.

/// Goodix vendor ID.
pub const VID_GOODIX: u16 = 0x27c6;
/// Goodix GT7868Q product ID (descriptor byte 607 is wrong).
pub const PID_GOODIX_GT7868Q: u16 = 0x01e8;
/// Lenovo vendor ID.
pub const VID_LENOVO: u16 = 0x17ef;
/// Yoga Book 9i product ID (needs the collection-drop fixup).
pub const PID_YOGABOOK9I: u16 = 0x6188;

/// Offset of the bad byte in the GT7868Q descriptor.
pub const GT7868Q_FIXUP_OFFSET: usize = 607;
/// Value the bad byte carries as shipped.
pub const GT7868Q_BAD_BYTE: u8 = 0x15;
/// Value Linux patches it to.
pub const GT7868Q_FIXED_BYTE: u8 = 0x25;

/// Fixups that may apply to one device. Several can compose:
/// the const-field fix is generic and runs alongside any
/// device-specific patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixupSet {
    /// Patch GT7868Q descriptor byte 607.
    pub gt7868q_byte: bool,
    /// Drop the Touch Pad collection (Yoga Book 9i).
    pub yogabook9i_collection: bool,
    /// Clear CONSTANT on Contact ID fields.
    pub const_contact_id: bool,
}

impl FixupSet {
    /// No fixups.
    pub const NONE: Self = Self {
        gt7868q_byte: false,
        yogabook9i_collection: false,
        const_contact_id: false,
    };

    /// Whether any fixup applies.
    pub const fn any(&self) -> bool {
        self.gt7868q_byte || self.yogabook9i_collection || self.const_contact_id
    }
}

/// Decide the fixup set for a device. The const-field fix is
/// unconditional in Linux (`mt_fix_const_fields` runs for every
/// MT device); the byte and collection fixups are keyed by
/// VID/PID so a fixed firmware revision with a different PID
/// is not patched.
pub const fn fixups_for(vendor: u16, product: u16) -> FixupSet {
    FixupSet {
        gt7868q_byte: vendor == VID_GOODIX && product == PID_GOODIX_GT7868Q,
        yogabook9i_collection: vendor == VID_LENOVO && product == PID_YOGABOOK9I,
        const_contact_id: true,
    }
}

/// Outcome of applying fixups: what actually changed, so probe
/// can log it and tests can pin it. A fixup whose precondition
/// byte does not match is skipped, never forced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FixupReport {
    /// GT7868Q byte was patched.
    pub gt7868q_patched: bool,
    /// Yoga Book collection neutralisation ran.
    pub yogabook9i_patched: bool,
    /// Number of Contact ID fields whose CONSTANT bit cleared.
    pub const_fields_cleared: u32,
}

// HID short-item tags used by the const-field walk.
const HID_ITEM_INPUT: u8 = 0x80;
const HID_ITEM_USAGE: u8 = 0x08;
const HID_ITEM_USAGE_PAGE: u8 = 0x04;
const HID_USAGE_PAGE_DIGITIZER: u16 = 0x000d;
const HID_USAGE_CONTACT_ID: u16 = 0x0051;
/// Input-item data bit: CONSTANT (vs DATA).
const HID_INPUT_CONSTANT: u8 = 1 << 0;

/// Walk short items and clear CONSTANT on Input items that
/// follow a Digitizer-page Contact ID usage. Returns how many
/// fields were cleared. Malformed tails stop the walk; bytes
/// already cleared stay cleared (Linux behaves the same way:
/// the fixup is best-effort over a descriptor it does not own).
fn fix_const_contact_id_fields(descriptor: &mut [u8]) -> u32 {
    let mut cleared = 0u32;
    let mut i = 0usize;
    let mut page_is_digitizer = false;
    let mut usage_is_contact_id = false;
    while i < descriptor.len() {
        let prefix = descriptor[i];
        if prefix == 0xfe {
            // Long item: length byte + tag byte + payload.
            if i + 2 >= descriptor.len() {
                break;
            }
            let len = descriptor[i + 1] as usize;
            i = i.saturating_add(3 + len);
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => n as usize,
        };
        let tag = prefix & 0xfc;
        if i + 1 + size > descriptor.len() {
            break;
        }
        let data = &descriptor[i + 1..i + 1 + size];
        let value = data
            .iter()
            .enumerate()
            .fold(0u32, |acc, (n, b)| acc | ((*b as u32) << (8 * n)));
        match tag {
            HID_ITEM_USAGE_PAGE => {
                page_is_digitizer = value as u16 == HID_USAGE_PAGE_DIGITIZER;
                usage_is_contact_id = false;
            }
            HID_ITEM_USAGE => {
                usage_is_contact_id = page_is_digitizer && value as u16 == HID_USAGE_CONTACT_ID;
            }
            HID_ITEM_INPUT => {
                if usage_is_contact_id && size >= 1 && descriptor[i + 1] & HID_INPUT_CONSTANT != 0 {
                    descriptor[i + 1] &= !HID_INPUT_CONSTANT;
                    cleared += 1;
                }
                usage_is_contact_id = false;
            }
            _ => {}
        }
        i += 1 + size;
    }
    cleared
}

/// Apply `fixups` to `descriptor` in place.
///
/// The GT7868Q patch only fires when the descriptor is long
/// enough *and* the byte still carries the known-bad value —
/// a fixed firmware revision must not be re-patched. The Yoga
/// Book neutralisation is represented as its decision bit
/// here; the collection surgery itself needs the parsed item
/// tree and lands with the parser wiring, so this function
/// reports it as not-yet-patched rather than pretending.
pub fn apply_fixups(descriptor: &mut [u8], fixups: FixupSet) -> FixupReport {
    let mut report = FixupReport::default();
    if fixups.gt7868q_byte
        && descriptor.len() > GT7868Q_FIXUP_OFFSET
        && descriptor[GT7868Q_FIXUP_OFFSET] == GT7868Q_BAD_BYTE
    {
        descriptor[GT7868Q_FIXUP_OFFSET] = GT7868Q_FIXED_BYTE;
        report.gt7868q_patched = true;
    }
    if fixups.const_contact_id {
        report.const_fields_cleared = fix_const_contact_id_fields(descriptor);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixup_selection_by_vid_pid() {
        let goodix = fixups_for(VID_GOODIX, PID_GOODIX_GT7868Q);
        assert!(goodix.gt7868q_byte && goodix.const_contact_id);
        assert!(!goodix.yogabook9i_collection);
        let yoga = fixups_for(VID_LENOVO, PID_YOGABOOK9I);
        assert!(yoga.yogabook9i_collection && !yoga.gt7868q_byte);
        let generic = fixups_for(0x1234, 0x5678);
        assert_eq!(
            generic,
            FixupSet {
                gt7868q_byte: false,
                yogabook9i_collection: false,
                const_contact_id: true
            }
        );
        assert!(generic.any());
        assert!(!FixupSet::NONE.any());
    }

    #[test]
    fn gt7868q_byte_patched_only_when_bad() {
        let mut descriptor = alloc::vec![0u8; 700];
        descriptor[GT7868Q_FIXUP_OFFSET] = GT7868Q_BAD_BYTE;
        let report = apply_fixups(&mut descriptor, fixups_for(VID_GOODIX, PID_GOODIX_GT7868Q));
        assert!(report.gt7868q_patched);
        assert_eq!(descriptor[GT7868Q_FIXUP_OFFSET], GT7868Q_FIXED_BYTE);
        // Already-fixed firmware: untouched.
        let report = apply_fixups(&mut descriptor, fixups_for(VID_GOODIX, PID_GOODIX_GT7868Q));
        assert!(!report.gt7868q_patched);
        // Short descriptor: no panic, no patch.
        let mut short = alloc::vec![0u8; 100];
        let report = apply_fixups(&mut short, fixups_for(VID_GOODIX, PID_GOODIX_GT7868Q));
        assert!(!report.gt7868q_patched);
    }

    #[test]
    fn const_contact_id_cleared_only_for_contact_id() {
        // Usage Page (Digitizer), Usage (Contact ID),
        // Input (Constant,Var) -> Input (Data,Var).
        let mut descriptor = alloc::vec![
            0x05, 0x0d, // Usage Page 0x0d
            0x09, 0x51, // Usage 0x51 Contact ID
            0x81, 0x03, // Input Constant|Variable
            0x09, 0x42, // Usage 0x42 Tip Switch
            0x81, 0x03, // Input Constant|Variable (not contact id)
        ];
        let report = apply_fixups(&mut descriptor, fixups_for(0x1234, 0x5678));
        assert_eq!(report.const_fields_cleared, 1);
        assert_eq!(descriptor[5], 0x02);
        assert_eq!(descriptor[9], 0x03);
    }

    #[test]
    fn const_fix_ignores_other_pages_and_malformed_tails() {
        let mut descriptor = alloc::vec![
            0x05, 0x01, // Usage Page Generic Desktop
            0x09, 0x51, // Usage 0x51 (not digitizer contact id)
            0x81, 0x03, // Input Constant|Variable
            0x81, // truncated item
        ];
        let report = apply_fixups(&mut descriptor, fixups_for(0x1234, 0x5678));
        assert_eq!(report.const_fields_cleared, 0);
        assert_eq!(descriptor[5], 0x03);
    }
}
