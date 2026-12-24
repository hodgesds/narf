// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Factor/PCR policy (issue #1005).
//!
//! A TPM slot sealed to a PCR policy must not unseal when
//! the measured boot state differs; a token slot must not
//! unseal without the token. This evaluation is the gate
//! before any unseal attempt, kept pure so it is testable
//! without hardware.

/// Policy a slot was sealed under.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlotPolicy {
    /// PCR digest the TPM slot is sealed to; `None` for
    /// non-TPM slots.
    pub pcr_digest: Option<[u8; 32]>,
    /// Token must be present and touched.
    pub require_token_touch: bool,
    /// Passphrase attempts allowed before lockout.
    pub max_passphrase_attempts: u32,
}

/// Live state at open time.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OpenState {
    pub current_pcr_digest: Option<[u8; 32]>,
    pub token_present: bool,
    pub token_touched: bool,
    pub passphrase_attempts: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    /// Measured boot state differs from the sealed policy.
    PcrMismatch,
    /// PCR policy exists but no current digest was measured:
    /// fail closed, never assume a match.
    PcrUnmeasured,
    TokenAbsent,
    TokenTouchRequired,
    PassphraseLockedOut,
}

pub fn evaluate(policy: SlotPolicy, state: OpenState) -> PolicyDecision {
    if let Some(sealed) = policy.pcr_digest {
        match state.current_pcr_digest {
            None => return PolicyDecision::PcrUnmeasured,
            Some(current) if current != sealed => return PolicyDecision::PcrMismatch,
            _ => {}
        }
    }
    if policy.require_token_touch {
        if !state.token_present {
            return PolicyDecision::TokenAbsent;
        }
        if !state.token_touched {
            return PolicyDecision::TokenTouchRequired;
        }
    }
    if policy.max_passphrase_attempts > 0
        && state.passphrase_attempts >= policy.max_passphrase_attempts
    {
        return PolicyDecision::PassphraseLockedOut;
    }
    PolicyDecision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> SlotPolicy {
        SlotPolicy {
            pcr_digest: Some([7u8; 32]),
            require_token_touch: true,
            max_passphrase_attempts: 5,
        }
    }

    fn state() -> OpenState {
        OpenState {
            current_pcr_digest: Some([7u8; 32]),
            token_present: true,
            token_touched: true,
            passphrase_attempts: 0,
        }
    }

    #[test]
    fn allow_only_when_everything_matches() {
        assert_eq!(evaluate(policy(), state()), PolicyDecision::Allow);
        let mut s = state();
        s.current_pcr_digest = Some([8u8; 32]);
        assert_eq!(evaluate(policy(), s), PolicyDecision::PcrMismatch);
        s = state();
        s.current_pcr_digest = None;
        assert_eq!(evaluate(policy(), s), PolicyDecision::PcrUnmeasured);
        s = state();
        s.token_touched = false;
        assert_eq!(evaluate(policy(), s), PolicyDecision::TokenTouchRequired);
        s = state();
        s.token_present = false;
        s.token_touched = false;
        assert_eq!(evaluate(policy(), s), PolicyDecision::TokenAbsent);
        s = state();
        s.passphrase_attempts = 5;
        assert_eq!(evaluate(policy(), s), PolicyDecision::PassphraseLockedOut);
    }
}
