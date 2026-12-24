// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! OHCI endpoint descriptor codec (issue #749).
//!
//! OHCI lists are chains of endpoint descriptors; the ED
//! control word (OHCI spec rev 1.0a, section 4.2.1) tells the
//! controller where transfers go. Checked codec plus the
//! validation the list builder applies before linking an ED.

/// OHCI ED control word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OhciEndpointDescriptor {
    /// USB function address (bits 6:0).
    pub function_address: u32,
    /// Endpoint number (bits 10:7).
    pub endpoint_number: u32,
    /// Direction (0=from TD, 1=OUT, 2=IN) (bits 12:11).
    pub direction: u32,
    /// Maximum packet size (bits 26:16).
    pub max_packet_size: u32,
    /// Low-speed device (bit 13, `ED_LOW_SPEED`).
    pub ed_low_speed: bool,
    /// Skip: controller passes over this ED (bit 14, `ED_SKIP`).
    pub ed_skip: bool,
    /// Isochronous format (bit 15, `ED_ISOCHRONOUS`).
    pub ed_isochronous: bool,
}

/// Low-speed device.
pub const ED_LOW_SPEED: u32 = 1 << 13;

/// Skip: controller passes over this ED.
pub const ED_SKIP: u32 = 1 << 14;

/// Isochronous format.
pub const ED_ISOCHRONOUS: u32 = 1 << 15;

impl OhciEndpointDescriptor {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.function_address >= (1u32 << 7) {
            return None;
        }
        if self.endpoint_number >= (1u32 << 4) {
            return None;
        }
        if self.direction >= (1u32 << 2) {
            return None;
        }
        if self.max_packet_size >= (1u32 << 11) {
            return None;
        }
        Some(
            self.function_address
                | (self.endpoint_number << 7)
                | (self.direction << 11)
                | (self.max_packet_size << 16)
                | if self.ed_low_speed { ED_LOW_SPEED } else { 0 }
                | if self.ed_skip { ED_SKIP } else { 0 }
                | if self.ed_isochronous {
                    ED_ISOCHRONOUS
                } else {
                    0
                },
        )
    }

    /// Decode a hardware word. Reserved bits are ignored on
    /// read (forward compatibility); fields are extracted at
    /// their documented positions.
    pub fn decode(word: u32) -> Self {
        Self {
            function_address: (word & 0x7f),
            endpoint_number: ((word >> 7) & 0xf),
            direction: ((word >> 11) & 0x3),
            max_packet_size: ((word >> 16) & 0x7ff),
            ed_low_speed: word & ED_LOW_SPEED != 0,
            ed_skip: word & ED_SKIP != 0,
            ed_isochronous: word & ED_ISOCHRONOUS != 0,
        }
    }

    pub const DIR_FROM_TD: u32 = 0;
    pub const DIR_OUT: u32 = 1;
    pub const DIR_IN: u32 = 2;

    /// Validation: direction 3 is reserved; low-speed packet
    /// size caps at 8; a skipped ED may carry anything (it is
    /// how lists are edited live), so size checks skip it.
    pub fn validate(&self) -> Result<(), EdError> {
        if self.direction > Self::DIR_IN {
            return Err(EdError::ReservedDirection);
        }
        if self.ed_skip {
            return Ok(());
        }
        if self.max_packet_size == 0 {
            return Err(EdError::ZeroPacketSize);
        }
        if self.ed_low_speed && self.max_packet_size > 8 {
            return Err(EdError::LowSpeedPacketTooLarge);
        }
        if !self.ed_low_speed && self.max_packet_size > 1023 {
            return Err(EdError::PacketTooLarge);
        }
        Ok(())
    }

    /// Whether the controller will process TDs on this ED.
    pub fn is_live(&self) -> bool {
        !self.ed_skip && self.validate().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OhciEndpointDescriptor {
        OhciEndpointDescriptor {
            function_address: 3,
            endpoint_number: 2,
            direction: 2,
            max_packet_size: 64,
            ed_low_speed: true,
            ed_skip: true,
            ed_isochronous: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(OhciEndpointDescriptor::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.function_address = 1 << 7;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = OhciEndpointDescriptor::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn validation_rules() {
        let mut clean = sample();
        clean.ed_low_speed = false;
        clean.ed_skip = false;
        clean.ed_isochronous = false;
        assert!(clean.is_live());
        let mut ed = clean;
        ed.direction = 3;
        assert_eq!(ed.validate(), Err(EdError::ReservedDirection));
        ed = clean;
        ed.ed_low_speed = true;
        assert_eq!(ed.validate(), Err(EdError::LowSpeedPacketTooLarge));
        ed.ed_skip = true;
        assert_eq!(ed.validate(), Ok(()));
        assert!(!ed.is_live());
    }
}

/// Why an ED control word is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EdError {
    ReservedDirection,
    ZeroPacketSize,
    LowSpeedPacketTooLarge,
    PacketTooLarge,
}
