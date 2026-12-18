// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EHCI qTD token codec (issue #749).
//!
//! The EHCI probe declines honestly today; the descriptor
//! layouts are the layer the live schedule walker will program.
//! This module is the qTD token word (EHCI spec rev 1.0,
//! section 3.5.3) as a checked codec, plus the completion
//! classification the retirement path needs.

/// EHCI qTD token word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EhciQtdToken {
    /// Packet ID (0=OUT, 1=IN, 2=SETUP) (bits 9:8).
    pub pid: u32,
    /// Error counter, decremented per error (bits 11:10).
    pub error_counter: u32,
    /// Current buffer page pointer index (bits 14:12).
    pub current_page: u32,
    /// Bytes remaining to transfer (bits 30:16).
    pub total_bytes: u32,
    /// Ping state (split transactions) (bit 0, `QTD_PING_STATE`).
    pub qtd_ping_state: bool,
    /// Split transaction state (bit 1, `QTD_SPLIT_STATE`).
    pub qtd_split_state: bool,
    /// Missed micro-frame (bit 2, `QTD_MISSED_MICROFRAME`).
    pub qtd_missed_microframe: bool,
    /// Transaction error (XactErr) (bit 3, `QTD_TRANSACTION_ERROR`).
    pub qtd_transaction_error: bool,
    /// Babble detected (bit 4, `QTD_BABBLE`).
    pub qtd_babble: bool,
    /// Data buffer error (bit 5, `QTD_BUFFER_ERROR`).
    pub qtd_buffer_error: bool,
    /// Halted (bit 6, `QTD_HALTED`).
    pub qtd_halted: bool,
    /// Active: controller owns the qTD (bit 7, `QTD_ACTIVE`).
    pub qtd_active: bool,
    /// Interrupt on complete (bit 15, `QTD_IOC`).
    pub qtd_ioc: bool,
    /// Data toggle (bit 31, `QTD_DATA_TOGGLE`).
    pub qtd_data_toggle: bool,
}

/// Ping state (split transactions).
pub const QTD_PING_STATE: u32 = 1 << 0;

/// Split transaction state.
pub const QTD_SPLIT_STATE: u32 = 1 << 1;

/// Missed micro-frame.
pub const QTD_MISSED_MICROFRAME: u32 = 1 << 2;

/// Transaction error (XactErr).
pub const QTD_TRANSACTION_ERROR: u32 = 1 << 3;

/// Babble detected.
pub const QTD_BABBLE: u32 = 1 << 4;

/// Data buffer error.
pub const QTD_BUFFER_ERROR: u32 = 1 << 5;

/// Halted.
pub const QTD_HALTED: u32 = 1 << 6;

/// Active: controller owns the qTD.
pub const QTD_ACTIVE: u32 = 1 << 7;

/// Interrupt on complete.
pub const QTD_IOC: u32 = 1 << 15;

/// Data toggle.
pub const QTD_DATA_TOGGLE: u32 = 1 << 31;

impl EhciQtdToken {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.pid >= (1u32 << 2) {
            return None;
        }
        if self.error_counter >= (1u32 << 2) {
            return None;
        }
        if self.current_page >= (1u32 << 3) {
            return None;
        }
        if self.total_bytes >= (1u32 << 15) {
            return None;
        }
        Some(
            (self.pid << 8)
                | (self.error_counter << 10)
                | (self.current_page << 12)
                | (self.total_bytes << 16)
                | if self.qtd_ping_state {
                    QTD_PING_STATE
                } else {
                    0
                }
                | if self.qtd_split_state {
                    QTD_SPLIT_STATE
                } else {
                    0
                }
                | if self.qtd_missed_microframe {
                    QTD_MISSED_MICROFRAME
                } else {
                    0
                }
                | if self.qtd_transaction_error {
                    QTD_TRANSACTION_ERROR
                } else {
                    0
                }
                | if self.qtd_babble { QTD_BABBLE } else { 0 }
                | if self.qtd_buffer_error {
                    QTD_BUFFER_ERROR
                } else {
                    0
                }
                | if self.qtd_halted { QTD_HALTED } else { 0 }
                | if self.qtd_active { QTD_ACTIVE } else { 0 }
                | if self.qtd_ioc { QTD_IOC } else { 0 }
                | if self.qtd_data_toggle {
                    QTD_DATA_TOGGLE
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
            pid: ((word >> 8) & 0x3),
            error_counter: ((word >> 10) & 0x3),
            current_page: ((word >> 12) & 0x7),
            total_bytes: ((word >> 16) & 0x7fff),
            qtd_ping_state: word & QTD_PING_STATE != 0,
            qtd_split_state: word & QTD_SPLIT_STATE != 0,
            qtd_missed_microframe: word & QTD_MISSED_MICROFRAME != 0,
            qtd_transaction_error: word & QTD_TRANSACTION_ERROR != 0,
            qtd_babble: word & QTD_BABBLE != 0,
            qtd_buffer_error: word & QTD_BUFFER_ERROR != 0,
            qtd_halted: word & QTD_HALTED != 0,
            qtd_active: word & QTD_ACTIVE != 0,
            qtd_ioc: word & QTD_IOC != 0,
            qtd_data_toggle: word & QTD_DATA_TOGGLE != 0,
        }
    }

    /// PID values.
    pub const PID_OUT: u32 = 0;
    pub const PID_IN: u32 = 1;
    pub const PID_SETUP: u32 = 2;

    /// Any error status bit set.
    pub fn has_error(&self) -> bool {
        self.qtd_transaction_error
            || self.qtd_babble
            || self.qtd_buffer_error
            || self.qtd_missed_microframe
    }

    /// Retirement decision for a qTD the controller has
    /// released: still active means keep waiting; halted with
    /// an error is a failed transfer; inactive with bytes
    /// remaining is a short packet, not an error.
    pub fn retirement(&self) -> QtdRetirement {
        if self.qtd_active {
            QtdRetirement::StillActive
        } else if self.has_error() || self.qtd_halted {
            QtdRetirement::Failed
        } else if self.total_bytes > 0 {
            QtdRetirement::ShortPacket
        } else {
            QtdRetirement::Complete
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EhciQtdToken {
        EhciQtdToken {
            pid: 1,
            error_counter: 3,
            current_page: 0,
            total_bytes: 512,
            qtd_ping_state: true,
            qtd_split_state: true,
            qtd_missed_microframe: true,
            qtd_transaction_error: true,
            qtd_babble: true,
            qtd_buffer_error: true,
            qtd_halted: true,
            qtd_active: true,
            qtd_ioc: true,
            qtd_data_toggle: true,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(EhciQtdToken::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.pid = 1 << 2;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = EhciQtdToken::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn retirement_classification() {
        let mut t = sample();
        t.qtd_transaction_error = false;
        t.qtd_babble = false;
        t.qtd_buffer_error = false;
        t.qtd_missed_microframe = false;
        t.qtd_halted = false;
        t.qtd_active = true;
        assert_eq!(t.retirement(), QtdRetirement::StillActive);
        t.qtd_active = false;
        t.total_bytes = 0;
        assert_eq!(t.retirement(), QtdRetirement::Complete);
        t.total_bytes = 64;
        assert_eq!(t.retirement(), QtdRetirement::ShortPacket);
        t.qtd_babble = true;
        assert_eq!(t.retirement(), QtdRetirement::Failed);
    }
}

/// What the retirement path does with a released qTD.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QtdRetirement {
    StillActive,
    Complete,
    ShortPacket,
    Failed,
}
