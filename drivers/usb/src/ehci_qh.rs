// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EHCI queue head characteristics codec (issue #749).
//!
//! The async schedule is a ring of queue heads; the first word
//! of each QH carries the endpoint characteristics (EHCI spec
//! rev 1.0, section 3.6.2). This codec checks the combinations
//! the controller would misbehave on: a control endpoint flag
//! on a high-speed device, or a packet size the speed forbids.

/// EHCI QH endpoint characteristics word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EhciQhCharacteristics {
    /// USB device address (bits 6:0).
    pub device_address: u32,
    /// Endpoint number (bits 11:8).
    pub endpoint_number: u32,
    /// Endpoint speed (0=full, 1=low, 2=high) (bits 13:12).
    pub endpoint_speed: u32,
    /// Maximum packet length (bits 26:16).
    pub max_packet_length: u32,
    /// NAK count reload (bits 31:28).
    pub nak_reload: u32,
    /// Inactive on next transaction (bit 7, `QH_INACTIVE_NEXT`).
    pub qh_inactive_next: bool,
    /// Data toggle from qTD (bit 14, `QH_TOGGLE_CONTROL`).
    pub qh_toggle_control: bool,
    /// Head of reclamation list (bit 15, `QH_HEAD_OF_RECLAMATION`).
    pub qh_head_of_reclamation: bool,
    /// Control endpoint (full/low speed) (bit 27, `QH_CONTROL_ENDPOINT`).
    pub qh_control_endpoint: bool,
}

/// Inactive on next transaction.
pub const QH_INACTIVE_NEXT: u32 = 1 << 7;

/// Data toggle from qTD.
pub const QH_TOGGLE_CONTROL: u32 = 1 << 14;

/// Head of reclamation list.
pub const QH_HEAD_OF_RECLAMATION: u32 = 1 << 15;

/// Control endpoint (full/low speed).
pub const QH_CONTROL_ENDPOINT: u32 = 1 << 27;

impl EhciQhCharacteristics {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.device_address >= (1u32 << 7) {
            return None;
        }
        if self.endpoint_number >= (1u32 << 4) {
            return None;
        }
        if self.endpoint_speed >= (1u32 << 2) {
            return None;
        }
        if self.max_packet_length >= (1u32 << 11) {
            return None;
        }
        if self.nak_reload >= (1u32 << 4) {
            return None;
        }
        Some(
            self.device_address
                | (self.endpoint_number << 8)
                | (self.endpoint_speed << 12)
                | (self.max_packet_length << 16)
                | (self.nak_reload << 28)
                | if self.qh_inactive_next {
                    QH_INACTIVE_NEXT
                } else {
                    0
                }
                | if self.qh_toggle_control {
                    QH_TOGGLE_CONTROL
                } else {
                    0
                }
                | if self.qh_head_of_reclamation {
                    QH_HEAD_OF_RECLAMATION
                } else {
                    0
                }
                | if self.qh_control_endpoint {
                    QH_CONTROL_ENDPOINT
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
            device_address: (word & 0x7f),
            endpoint_number: ((word >> 8) & 0xf),
            endpoint_speed: ((word >> 12) & 0x3),
            max_packet_length: ((word >> 16) & 0x7ff),
            nak_reload: ((word >> 28) & 0xf),
            qh_inactive_next: word & QH_INACTIVE_NEXT != 0,
            qh_toggle_control: word & QH_TOGGLE_CONTROL != 0,
            qh_head_of_reclamation: word & QH_HEAD_OF_RECLAMATION != 0,
            qh_control_endpoint: word & QH_CONTROL_ENDPOINT != 0,
        }
    }

    pub const SPEED_FULL: u32 = 0;
    pub const SPEED_LOW: u32 = 1;
    pub const SPEED_HIGH: u32 = 2;

    /// Semantic validation beyond field widths: speed must be
    /// a defined value, the control-endpoint flag is only for
    /// full/low-speed control endpoints behind a hub, and the
    /// packet length must fit the speed's bulk ceiling.
    pub fn validate(&self) -> Result<(), QhError> {
        if self.endpoint_speed > Self::SPEED_HIGH {
            return Err(QhError::ReservedSpeed);
        }
        if self.qh_control_endpoint && self.endpoint_speed == Self::SPEED_HIGH {
            return Err(QhError::ControlFlagOnHighSpeed);
        }
        let ceiling = match self.endpoint_speed {
            Self::SPEED_HIGH => 512,
            Self::SPEED_FULL => 64,
            _ => 8,
        };
        if self.max_packet_length == 0 || self.max_packet_length > ceiling {
            return Err(QhError::PacketLengthForSpeed);
        }
        if self.device_address == 0 && self.endpoint_number != 0 {
            return Err(QhError::AddressZeroNonControl);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EhciQhCharacteristics {
        EhciQhCharacteristics {
            device_address: 5,
            endpoint_number: 1,
            endpoint_speed: 2,
            max_packet_length: 512,
            nak_reload: 4,
            qh_inactive_next: true,
            qh_toggle_control: true,
            qh_head_of_reclamation: true,
            qh_control_endpoint: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(EhciQhCharacteristics::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.device_address = 1 << 7;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = EhciQhCharacteristics::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn semantic_validation() {
        let mut clean = sample();
        clean.qh_control_endpoint = false;
        assert_eq!(clean.validate(), Ok(()));
        let mut q = clean;
        q.qh_control_endpoint = true;
        assert_eq!(q.validate(), Err(QhError::ControlFlagOnHighSpeed));
        q = clean;
        q.endpoint_speed = EhciQhCharacteristics::SPEED_LOW;
        assert_eq!(q.validate(), Err(QhError::PacketLengthForSpeed));
        q = clean;
        q.endpoint_speed = 3;
        assert_eq!(q.validate(), Err(QhError::ReservedSpeed));
    }
}

/// Why a QH characteristics word is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QhError {
    ReservedSpeed,
    ControlFlagOnHighSpeed,
    PacketLengthForSpeed,
    AddressZeroNonControl,
}
