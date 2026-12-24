// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! OHCI general TD codec (issue #749).
//!
//! Completed OHCI transfers come back on the done queue with
//! the condition code in the TD control word (OHCI spec rev
//! 1.0a, section 4.3.1). This codec plus the condition-code
//! classification is what retirement consumes.

/// OHCI general TD control word (bits 17:0 reserved).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OhciTransferDescriptor {
    /// Direction/PID (0=SETUP, 1=OUT, 2=IN) (bits 20:19).
    pub direction_pid: u32,
    /// Delay interrupt (0-6 frames, 7=none) (bits 23:21).
    pub delay_interrupt: u32,
    /// Data toggle (0/1 from ED, 2=DATA0, 3=DATA1) (bits 25:24).
    pub data_toggle: u32,
    /// Error count (bits 27:26).
    pub error_count: u32,
    /// Condition code (bits 31:28).
    pub condition_code: u32,
    /// Buffer rounding: short packet is OK (bit 18, `TD_BUFFER_ROUNDING`).
    pub td_buffer_rounding: bool,
}

/// Buffer rounding: short packet is OK.
pub const TD_BUFFER_ROUNDING: u32 = 1 << 18;

impl OhciTransferDescriptor {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.direction_pid >= (1u32 << 2) {
            return None;
        }
        if self.delay_interrupt >= (1u32 << 3) {
            return None;
        }
        if self.data_toggle >= (1u32 << 2) {
            return None;
        }
        if self.error_count >= (1u32 << 2) {
            return None;
        }
        if self.condition_code >= (1u32 << 4) {
            return None;
        }
        Some(
            (self.direction_pid << 19)
                | (self.delay_interrupt << 21)
                | (self.data_toggle << 24)
                | (self.error_count << 26)
                | (self.condition_code << 28)
                | if self.td_buffer_rounding {
                    TD_BUFFER_ROUNDING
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
            direction_pid: ((word >> 19) & 0x3),
            delay_interrupt: ((word >> 21) & 0x7),
            data_toggle: ((word >> 24) & 0x3),
            error_count: ((word >> 26) & 0x3),
            condition_code: ((word >> 28) & 0xf),
            td_buffer_rounding: word & TD_BUFFER_ROUNDING != 0,
        }
    }

    /// Condition codes (OHCI table 4-7), the ones retirement
    /// distinguishes. 0xF means not accessed yet.
    pub const CC_NO_ERROR: u32 = 0x0;
    pub const CC_CRC: u32 = 0x1;
    pub const CC_BIT_STUFFING: u32 = 0x2;
    pub const CC_DATA_TOGGLE_MISMATCH: u32 = 0x3;
    pub const CC_STALL: u32 = 0x4;
    pub const CC_DEVICE_NOT_RESPONDING: u32 = 0x5;
    pub const CC_PID_CHECK_FAILURE: u32 = 0x6;
    pub const CC_UNEXPECTED_PID: u32 = 0x7;
    pub const CC_DATA_OVERRUN: u32 = 0x8;
    pub const CC_DATA_UNDERRUN: u32 = 0x9;
    pub const CC_BUFFER_OVERRUN: u32 = 0xC;
    pub const CC_BUFFER_UNDERRUN: u32 = 0xD;
    pub const CC_NOT_ACCESSED: u32 = 0xF;

    /// Done-queue classification of the condition code.
    pub fn outcome(&self) -> TdOutcome {
        match self.condition_code {
            Self::CC_NOT_ACCESSED => TdOutcome::NotAccessed,
            Self::CC_NO_ERROR => TdOutcome::Complete,
            Self::CC_STALL => TdOutcome::Stalled,
            Self::CC_DATA_UNDERRUN | Self::CC_BUFFER_UNDERRUN => TdOutcome::ShortPacket,
            _ => TdOutcome::Failed,
        }
    }

    /// Whether the endpoint should be halted after this TD:
    /// stall and persistent errors halt; a short packet does
    /// not.
    pub fn halts_endpoint(&self) -> bool {
        matches!(self.outcome(), TdOutcome::Stalled | TdOutcome::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OhciTransferDescriptor {
        OhciTransferDescriptor {
            direction_pid: 2,
            delay_interrupt: 0,
            data_toggle: 2,
            error_count: 0,
            condition_code: 0,
            td_buffer_rounding: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(OhciTransferDescriptor::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.direction_pid = 1 << 2;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = OhciTransferDescriptor::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn condition_code_outcomes() {
        let mut td = sample();
        td.condition_code = OhciTransferDescriptor::CC_NOT_ACCESSED;
        assert_eq!(td.outcome(), TdOutcome::NotAccessed);
        td.condition_code = OhciTransferDescriptor::CC_STALL;
        assert_eq!(td.outcome(), TdOutcome::Stalled);
        assert!(td.halts_endpoint());
        td.condition_code = OhciTransferDescriptor::CC_DATA_UNDERRUN;
        assert_eq!(td.outcome(), TdOutcome::ShortPacket);
        assert!(!td.halts_endpoint());
        td.condition_code = OhciTransferDescriptor::CC_CRC;
        assert_eq!(td.outcome(), TdOutcome::Failed);
    }
}

/// Done-queue outcome of an OHCI TD.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TdOutcome {
    NotAccessed,
    Complete,
    ShortPacket,
    Stalled,
    Failed,
}
