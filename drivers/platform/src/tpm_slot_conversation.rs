// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture TPM slot conversation (issue #1007).
//!
//! The TPM anchor path needs a fixture that converses like a
//! TPM: seal under a PCR policy, unseal only when the policy
//! matches, and lock out on repeated auth failures. Anything
//! more permissive would let acceptance pass against a fixture
//! real silicon would fail.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TpmSlotState {
    Empty,
    Sealed,
    LockedOut,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixtureTpmSlot {
    pub state: TpmSlotState,
    /// PCR digest sealed under.
    pub sealed_pcr_digest: [u8; 32],
    pub auth_failures: u32,
}

pub const MAX_AUTH_FAILURES: u32 = 5;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnsealReply {
    /// Secret released.
    Released,
    Empty,
    PcrMismatch,
    AuthFailed,
    LockedOut,
}

impl Default for FixtureTpmSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl FixtureTpmSlot {
    pub fn new() -> Self {
        Self {
            state: TpmSlotState::Empty,
            sealed_pcr_digest: [0; 32],
            auth_failures: 0,
        }
    }

    pub fn seal(&mut self, pcr_digest: [u8; 32]) -> bool {
        if self.state == TpmSlotState::LockedOut {
            return false;
        }
        self.sealed_pcr_digest = pcr_digest;
        self.state = TpmSlotState::Sealed;
        self.auth_failures = 0;
        true
    }

    /// Unseal attempt: PCR policy first (a mismatch is not an
    /// auth failure and does not count toward lockout, matching
    /// TPM dictionary-attack behaviour), then auth.
    pub fn unseal(&mut self, current_pcr_digest: [u8; 32], auth_ok: bool) -> UnsealReply {
        match self.state {
            TpmSlotState::Empty => UnsealReply::Empty,
            TpmSlotState::LockedOut => UnsealReply::LockedOut,
            TpmSlotState::Sealed => {
                if current_pcr_digest != self.sealed_pcr_digest {
                    return UnsealReply::PcrMismatch;
                }
                if !auth_ok {
                    self.auth_failures = self.auth_failures.saturating_add(1);
                    if self.auth_failures >= MAX_AUTH_FAILURES {
                        self.state = TpmSlotState::LockedOut;
                        return UnsealReply::LockedOut;
                    }
                    return UnsealReply::AuthFailed;
                }
                self.auth_failures = 0;
                UnsealReply::Released
            }
        }
    }

    /// Clear the slot (TPM clear / reprovisioning).
    pub fn clear(&mut self) {
        self.state = TpmSlotState::Empty;
        self.sealed_pcr_digest = [0; 32];
        self.auth_failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_unseal_conversation() {
        let mut slot = FixtureTpmSlot::new();
        assert_eq!(slot.unseal([1; 32], true), UnsealReply::Empty);
        assert!(slot.seal([1; 32]));
        assert_eq!(slot.unseal([2; 32], true), UnsealReply::PcrMismatch);
        assert_eq!(slot.auth_failures, 0, "PCR mismatch is not auth failure");
        assert_eq!(slot.unseal([1; 32], false), UnsealReply::AuthFailed);
        assert_eq!(slot.unseal([1; 32], true), UnsealReply::Released);
        assert_eq!(slot.auth_failures, 0);
    }

    #[test]
    fn lockout_and_clear() {
        let mut slot = FixtureTpmSlot::new();
        slot.seal([3; 32]);
        for _ in 0..MAX_AUTH_FAILURES - 1 {
            assert_eq!(slot.unseal([3; 32], false), UnsealReply::AuthFailed);
        }
        assert_eq!(slot.unseal([3; 32], false), UnsealReply::LockedOut);
        assert_eq!(slot.unseal([3; 32], true), UnsealReply::LockedOut);
        assert!(!slot.seal([3; 32]));
        slot.clear();
        assert!(slot.seal([4; 32]));
        assert_eq!(slot.unseal([4; 32], true), UnsealReply::Released);
    }
}
