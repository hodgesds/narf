// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture CTAP2 token conversation (issue #1007).
//!
//! Suspend acceptance needs a fixture token that speaks the
//! enrollment and assertion conversation — including refusing
//! what real hardware refuses. A fixture that accepts anything
//! proves nothing; this state machine enforces command order
//! and user-verification gating.

/// CTAP2 commands the fixture speaks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CtapCommand {
    MakeCredential,
    GetAssertion,
    GetInfo,
    ClientPin,
    Reset,
}

/// Fixture token state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TokenState {
    /// No credential enrolled.
    Empty,
    /// PIN set, no credential yet.
    PinSet,
    /// Credential enrolled, ready for assertions.
    Enrolled,
    /// Locked after too many PIN failures; reset required.
    Locked,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixtureToken {
    pub state: TokenState,
    pub pin_failures: u32,
}

pub const MAX_PIN_FAILURES: u32 = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TokenReply {
    Ok,
    /// Command not valid in this state (CTAP2_ERR_INVALID_COMMAND
    /// shape).
    InvalidForState,
    /// User verification required first.
    UvRequired,
    LockedOut,
}

impl Default for FixtureToken {
    fn default() -> Self {
        Self::new()
    }
}

impl FixtureToken {
    pub fn new() -> Self {
        Self {
            state: TokenState::Empty,
            pin_failures: 0,
        }
    }

    /// Drive one command. `uv` says the caller performed user
    /// verification (PIN or touch) for this command.
    pub fn command(&mut self, cmd: CtapCommand, uv: bool) -> TokenReply {
        use CtapCommand::*;
        use TokenState::*;
        if self.state == Locked && cmd != Reset {
            return TokenReply::LockedOut;
        }
        match (self.state, cmd) {
            (_, GetInfo) => TokenReply::Ok,
            (_, Reset) => {
                self.state = Empty;
                self.pin_failures = 0;
                TokenReply::Ok
            }
            (Empty, ClientPin) => {
                self.state = PinSet;
                TokenReply::Ok
            }
            (PinSet, ClientPin) | (Enrolled, ClientPin) => TokenReply::Ok,
            (PinSet, MakeCredential) => {
                if uv {
                    self.state = Enrolled;
                    TokenReply::Ok
                } else {
                    TokenReply::UvRequired
                }
            }
            (Enrolled, MakeCredential) => TokenReply::Ok,
            (Enrolled, GetAssertion) => {
                if uv {
                    TokenReply::Ok
                } else {
                    TokenReply::UvRequired
                }
            }
            _ => TokenReply::InvalidForState,
        }
    }

    /// Record a failed PIN attempt; locks at the ceiling.
    pub fn pin_failure(&mut self) {
        self.pin_failures = self.pin_failures.saturating_add(1);
        if self.pin_failures >= MAX_PIN_FAILURES {
            self.state = TokenState::Locked;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_then_assertion() {
        let mut t = FixtureToken::new();
        assert_eq!(
            t.command(CtapCommand::GetAssertion, true),
            TokenReply::InvalidForState
        );
        assert_eq!(t.command(CtapCommand::ClientPin, false), TokenReply::Ok);
        assert_eq!(
            t.command(CtapCommand::MakeCredential, false),
            TokenReply::UvRequired
        );
        assert_eq!(t.command(CtapCommand::MakeCredential, true), TokenReply::Ok);
        assert_eq!(
            t.command(CtapCommand::GetAssertion, false),
            TokenReply::UvRequired
        );
        assert_eq!(t.command(CtapCommand::GetAssertion, true), TokenReply::Ok);
        assert_eq!(t.command(CtapCommand::GetInfo, false), TokenReply::Ok);
    }

    #[test]
    fn lockout_and_reset() {
        let mut t = FixtureToken::new();
        for _ in 0..MAX_PIN_FAILURES {
            t.pin_failure();
        }
        assert_eq!(
            t.command(CtapCommand::GetInfo, false),
            TokenReply::LockedOut
        );
        assert_eq!(t.command(CtapCommand::Reset, false), TokenReply::Ok);
        assert_eq!(t.state, TokenState::Empty);
    }
}
