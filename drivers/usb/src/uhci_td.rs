// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UHCI TD control/status codec (issue #749).
//!
//! UHCI is the simplest of the legacy controllers and the one
//! companion routing lands on for low/full-speed ports. The TD
//! control/status word (UHCI spec rev 1.1, section 3.2.2) is
//! where completion is read from; actual length is stored
//! minus one, which this codec hides.

/// UHCI TD control/status word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UhciTdStatus {
    /// Actual length minus one (0x7FF = none) (bits 10:0).
    pub actual_length_field: u32,
    /// Error counter (0 = infinite retries) (bits 28:27).
    pub error_counter: u32,
    /// Bitstuff error (bit 17, `TD_BITSTUFF_ERROR`).
    pub td_bitstuff_error: bool,
    /// CRC/timeout error (bit 18, `TD_CRC_TIMEOUT`).
    pub td_crc_timeout: bool,
    /// NAK received (bit 19, `TD_NAK`).
    pub td_nak: bool,
    /// Babble detected (bit 20, `TD_BABBLE`).
    pub td_babble: bool,
    /// Data buffer error (bit 21, `TD_BUFFER_ERROR`).
    pub td_buffer_error: bool,
    /// Stalled (bit 22, `TD_STALLED`).
    pub td_stalled: bool,
    /// Active: controller owns the TD (bit 23, `TD_ACTIVE`).
    pub td_active: bool,
    /// Interrupt on complete (bit 24, `TD_IOC`).
    pub td_ioc: bool,
    /// Isochronous TD (bit 25, `TD_ISOCHRONOUS`).
    pub td_isochronous: bool,
    /// Low-speed device (bit 26, `TD_LOW_SPEED`).
    pub td_low_speed: bool,
    /// Short packet detect (bit 29, `TD_SHORT_PACKET_DETECT`).
    pub td_short_packet_detect: bool,
}

/// Bitstuff error.
pub const TD_BITSTUFF_ERROR: u32 = 1 << 17;

/// CRC/timeout error.
pub const TD_CRC_TIMEOUT: u32 = 1 << 18;

/// NAK received.
pub const TD_NAK: u32 = 1 << 19;

/// Babble detected.
pub const TD_BABBLE: u32 = 1 << 20;

/// Data buffer error.
pub const TD_BUFFER_ERROR: u32 = 1 << 21;

/// Stalled.
pub const TD_STALLED: u32 = 1 << 22;

/// Active: controller owns the TD.
pub const TD_ACTIVE: u32 = 1 << 23;

/// Interrupt on complete.
pub const TD_IOC: u32 = 1 << 24;

/// Isochronous TD.
pub const TD_ISOCHRONOUS: u32 = 1 << 25;

/// Low-speed device.
pub const TD_LOW_SPEED: u32 = 1 << 26;

/// Short packet detect.
pub const TD_SHORT_PACKET_DETECT: u32 = 1 << 29;

impl UhciTdStatus {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.actual_length_field >= (1u32 << 11) {
            return None;
        }
        if self.error_counter >= (1u32 << 2) {
            return None;
        }
        Some(
            self.actual_length_field
                | (self.error_counter << 27)
                | if self.td_bitstuff_error {
                    TD_BITSTUFF_ERROR
                } else {
                    0
                }
                | if self.td_crc_timeout {
                    TD_CRC_TIMEOUT
                } else {
                    0
                }
                | if self.td_nak { TD_NAK } else { 0 }
                | if self.td_babble { TD_BABBLE } else { 0 }
                | if self.td_buffer_error {
                    TD_BUFFER_ERROR
                } else {
                    0
                }
                | if self.td_stalled { TD_STALLED } else { 0 }
                | if self.td_active { TD_ACTIVE } else { 0 }
                | if self.td_ioc { TD_IOC } else { 0 }
                | if self.td_isochronous {
                    TD_ISOCHRONOUS
                } else {
                    0
                }
                | if self.td_low_speed { TD_LOW_SPEED } else { 0 }
                | if self.td_short_packet_detect {
                    TD_SHORT_PACKET_DETECT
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
            actual_length_field: (word & 0x7ff),
            error_counter: ((word >> 27) & 0x3),
            td_bitstuff_error: word & TD_BITSTUFF_ERROR != 0,
            td_crc_timeout: word & TD_CRC_TIMEOUT != 0,
            td_nak: word & TD_NAK != 0,
            td_babble: word & TD_BABBLE != 0,
            td_buffer_error: word & TD_BUFFER_ERROR != 0,
            td_stalled: word & TD_STALLED != 0,
            td_active: word & TD_ACTIVE != 0,
            td_ioc: word & TD_IOC != 0,
            td_isochronous: word & TD_ISOCHRONOUS != 0,
            td_low_speed: word & TD_LOW_SPEED != 0,
            td_short_packet_detect: word & TD_SHORT_PACKET_DETECT != 0,
        }
    }

    /// Bytes actually transferred, decoding the minus-one
    /// field. `None` when the controller wrote the 0x7FF
    /// no-transfer marker.
    pub fn actual_length(&self) -> Option<u32> {
        if self.actual_length_field == 0x7FF {
            None
        } else {
            Some(self.actual_length_field + 1)
        }
    }

    /// Any hard error bit (NAK alone is not an error: the TD
    /// stays active and retries).
    pub fn has_error(&self) -> bool {
        self.td_bitstuff_error
            || self.td_crc_timeout
            || self.td_babble
            || self.td_buffer_error
            || self.td_stalled
    }

    /// Retirement decision once the frame has passed.
    pub fn retirement(&self, requested: u32) -> UhciRetirement {
        if self.td_active {
            UhciRetirement::StillActive
        } else if self.has_error() {
            UhciRetirement::Failed
        } else if self.actual_length().map_or(0, |n| n) < requested {
            UhciRetirement::ShortPacket
        } else {
            UhciRetirement::Complete
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> UhciTdStatus {
        UhciTdStatus {
            actual_length_field: 63,
            error_counter: 3,
            td_bitstuff_error: true,
            td_crc_timeout: true,
            td_nak: true,
            td_babble: true,
            td_buffer_error: true,
            td_stalled: true,
            td_active: true,
            td_ioc: true,
            td_isochronous: true,
            td_low_speed: true,
            td_short_packet_detect: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(UhciTdStatus::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.actual_length_field = 1 << 11;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = UhciTdStatus::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn length_and_retirement() {
        let mut td = sample();
        td.td_bitstuff_error = false;
        td.td_crc_timeout = false;
        td.td_babble = false;
        td.td_buffer_error = false;
        td.td_stalled = false;
        td.td_active = false;
        assert_eq!(td.actual_length(), Some(64));
        assert_eq!(td.retirement(64), UhciRetirement::Complete);
        assert_eq!(td.retirement(128), UhciRetirement::ShortPacket);
        td.actual_length_field = 0x7FF;
        assert_eq!(td.actual_length(), None);
        td.td_stalled = true;
        assert_eq!(td.retirement(64), UhciRetirement::Failed);
        td.td_active = true;
        assert_eq!(td.retirement(64), UhciRetirement::StillActive);
    }
}

/// Retirement decision for a UHCI TD.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UhciRetirement {
    StillActive,
    Complete,
    ShortPacket,
    Failed,
}
