// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch Apple Touch Bar profile (Refs #2800).
//!
//! The Touch Bar descriptor uses Transducer Index as the
//! contact ID and Touch as tip state, with no Tip Switch and
//! no Contact ID usage, so PTP detection requiring both
//! TIP_SWITCH and CONTACT_ID fails outright and the device is never
//! claimed. Linux `mt_touch_input_mapping` special-cases the
//! Touch Bar profile: transducer index maps to the slot, touch
//! maps to tip, and the device is forced INPUT_MT_DIRECT.
//! NARF has the Apple class entry but neither the detection
//! nor the mapping.
//!
//! This module is the profile decision, pure: descriptor
//! usage facts in, detection verdict and contact mapping out.
//! The PTP detection wiring slice consults it when the
//! standard detection fails.

/// HID usage page: Digitizer.
pub const USAGE_PAGE_DIGITIZER: u16 = 0x000d;
/// Usage: Tip Switch.
pub const USAGE_TIP_SWITCH: u16 = 0x0042;
/// Usage: Contact ID.
pub const USAGE_CONTACT_ID: u16 = 0x0051;
/// Usage: Transducer Index.
pub const USAGE_TRANSDUCER_INDEX: u16 = 0x0038;
/// Usage: Touch (Touch Bar tip equivalent).
pub const USAGE_TOUCH: u16 = 0x0033;
/// Usage: X.
pub const USAGE_X: u16 = 0x0030;
/// Usage: Y.
pub const USAGE_Y: u16 = 0x0031;

/// Apple vendor ID.
pub const VID_APPLE: u16 = 0x05ac;

/// Descriptor usage facts relevant to MT detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorUsages {
    /// Vendor ID.
    pub vendor: u16,
    /// Product ID.
    pub product: u16,
    /// Tip Switch usage present.
    pub has_tip_switch: bool,
    /// Contact ID usage present.
    pub has_contact_id: bool,
    /// Transducer Index usage present.
    pub has_transducer_index: bool,
    /// Touch usage present.
    pub has_touch: bool,
    /// X usage present.
    pub has_x: bool,
    /// Y usage present.
    pub has_y: bool,
    /// Maximum transducer index reported.
    pub max_transducer_index: u8,
}

/// Detection verdict for one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtDetection {
    /// Standard PTP multitouch device.
    StandardPtp,
    /// Apple Touch Bar profile: transducer-index mapping,
    /// forced DIRECT.
    AppleTouchBar {
        /// Slot count from the transducer index range.
        slots: u8,
    },
    /// Not a multitouch device this driver claims.
    NotMultitouch,
}

/// Detect the MT profile from descriptor usages.
///
/// Standard PTP wins when both shapes are present (a real
/// trackpad must not be claimed as a Touch Bar). The Touch
/// Bar shape requires Apple VID, Transducer Index + Touch,
/// X present, and the *absence* of the standard pair — the
/// absence is what makes the fallback safe.
pub fn detect_mt_profile(usages: &DescriptorUsages) -> MtDetection {
    if usages.has_tip_switch && usages.has_contact_id && usages.has_x && usages.has_y {
        return MtDetection::StandardPtp;
    }
    if usages.vendor == VID_APPLE
        && usages.has_transducer_index
        && usages.has_touch
        && usages.has_x
        && !usages.has_tip_switch
        && !usages.has_contact_id
    {
        let slots = usages.max_transducer_index.saturating_add(1).min(16);
        return MtDetection::AppleTouchBar { slots };
    }
    MtDetection::NotMultitouch
}

/// One Touch Bar contact as decoded from a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchBarContact {
    /// Transducer index from the report.
    pub transducer_index: u8,
    /// Touch (tip) state.
    pub touch: bool,
    /// X coordinate.
    pub x: i32,
}

/// Mapped contact for the MT slot machinery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedContact {
    /// Slot (== transducer index, clamped to the profile).
    pub slot: usize,
    /// Tip state.
    pub tip: bool,
    /// X coordinate; Y is fixed at 0 for the 1-D Touch Bar.
    pub x: i32,
    /// Y coordinate (always 0).
    pub y: i32,
}

/// Map one Touch Bar contact. Indices beyond the profile's
/// slot count are refused (`None`) rather than clamped onto
/// another contact's slot.
pub fn map_touchbar_contact(contact: &TouchBarContact, slots: u8) -> Option<MappedContact> {
    if contact.transducer_index >= slots {
        return None;
    }
    Some(MappedContact {
        slot: contact.transducer_index as usize,
        tip: contact.touch,
        x: contact.x,
        y: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touchbar() -> DescriptorUsages {
        DescriptorUsages {
            vendor: VID_APPLE,
            product: 0x8600,
            has_tip_switch: false,
            has_contact_id: false,
            has_transducer_index: true,
            has_touch: true,
            has_x: true,
            has_y: false,
            max_transducer_index: 9,
        }
    }

    #[test]
    fn touchbar_shape_detected() {
        assert_eq!(
            detect_mt_profile(&touchbar()),
            MtDetection::AppleTouchBar { slots: 10 }
        );
    }

    #[test]
    fn standard_ptp_wins_over_touchbar_shape() {
        let mut usages = touchbar();
        usages.has_tip_switch = true;
        usages.has_contact_id = true;
        usages.has_y = true;
        assert_eq!(detect_mt_profile(&usages), MtDetection::StandardPtp);
    }

    #[test]
    fn non_apple_transducer_shape_not_claimed() {
        let mut usages = touchbar();
        usages.vendor = 0x1234;
        assert_eq!(detect_mt_profile(&usages), MtDetection::NotMultitouch);
    }

    #[test]
    fn incomplete_shapes_not_claimed() {
        let mut usages = touchbar();
        usages.has_touch = false;
        assert_eq!(detect_mt_profile(&usages), MtDetection::NotMultitouch);
        let mut usages = touchbar();
        usages.has_x = false;
        assert_eq!(detect_mt_profile(&usages), MtDetection::NotMultitouch);
    }

    #[test]
    fn contact_mapping_and_bounds() {
        let contact = TouchBarContact {
            transducer_index: 3,
            touch: true,
            x: 512,
        };
        assert_eq!(
            map_touchbar_contact(&contact, 10),
            Some(MappedContact {
                slot: 3,
                tip: true,
                x: 512,
                y: 0
            })
        );
        let out = TouchBarContact {
            transducer_index: 10,
            ..contact
        };
        assert_eq!(map_touchbar_contact(&out, 10), None);
    }
}
