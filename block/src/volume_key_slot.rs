// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Volume-key slot selection (issue #1005).
//!
//! The hardcoded TPM sealing placeholder is retired and the
//! slot header codec exists. What open() needs next is the
//! decision: given the slots on disk and the factors present,
//! which slot to unwrap with, in what order, and when to
//! refuse instead of guessing.

/// Factor that wraps a slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotFactor {
    Token,
    Tpm,
    Passphrase,
}

/// One slot as read from the header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub index: u8,
    pub factor: SlotFactor,
    /// Slot is populated (sealed blob present).
    pub populated: bool,
}

/// Factors available at open time.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PresentFactors {
    pub token: bool,
    pub tpm: bool,
    pub passphrase: bool,
}

impl PresentFactors {
    pub fn has(&self, factor: SlotFactor) -> bool {
        match factor {
            SlotFactor::Token => self.token,
            SlotFactor::Tpm => self.tpm,
            SlotFactor::Passphrase => self.passphrase,
        }
    }
}

/// Preference order: hardware factors before passphrase, so a
/// present token is never bypassed by a typed secret.
pub const FACTOR_PREFERENCE: &[SlotFactor] =
    &[SlotFactor::Token, SlotFactor::Tpm, SlotFactor::Passphrase];

/// Ordered slot indices to try, written into `out`. Only
/// populated slots whose factor is present are candidates.
/// Returns the count; zero means refuse to open.
pub fn slot_try_order(slots: &[KeySlot], present: PresentFactors, out: &mut [u8]) -> usize {
    let mut n = 0;
    for factor in FACTOR_PREFERENCE {
        for slot in slots {
            if slot.populated && slot.factor == *factor && present.has(*factor) && n < out.len() {
                out[n] = slot.index;
                n += 1;
            }
        }
    }
    n
}

/// Whether format() may proceed: at least one factor must be
/// present to wrap the new volume key, and a passphrase-only
/// format is allowed but flagged so the caller can warn.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FormatDecision {
    Proceed { passphrase_only: bool },
    RefuseNoFactor,
}

pub fn format_decision(present: PresentFactors) -> FormatDecision {
    if !present.token && !present.tpm && !present.passphrase {
        FormatDecision::RefuseNoFactor
    } else {
        FormatDecision::Proceed {
            passphrase_only: present.passphrase && !present.token && !present.tpm,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots() -> [KeySlot; 4] {
        [
            KeySlot {
                index: 0,
                factor: SlotFactor::Passphrase,
                populated: true,
            },
            KeySlot {
                index: 1,
                factor: SlotFactor::Tpm,
                populated: true,
            },
            KeySlot {
                index: 2,
                factor: SlotFactor::Token,
                populated: true,
            },
            KeySlot {
                index: 3,
                factor: SlotFactor::Token,
                populated: false,
            },
        ]
    }

    #[test]
    fn hardware_factors_first() {
        let present = PresentFactors {
            token: true,
            tpm: true,
            passphrase: true,
        };
        let mut out = [0u8; 8];
        let n = slot_try_order(&slots(), present, &mut out);
        assert_eq!(&out[..n], &[2, 1, 0]);
    }

    #[test]
    fn absent_factors_refuse() {
        let mut out = [0u8; 8];
        let n = slot_try_order(&slots(), PresentFactors::default(), &mut out);
        assert_eq!(n, 0);
        assert_eq!(
            format_decision(PresentFactors::default()),
            FormatDecision::RefuseNoFactor
        );
        assert_eq!(
            format_decision(PresentFactors {
                passphrase: true,
                ..Default::default()
            }),
            FormatDecision::Proceed {
                passphrase_only: true
            }
        );
    }
}
