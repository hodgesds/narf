// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB-RMI pump error recovery decision (Refs #2795).
//!
//! The pump swallows errors: `Err(_) => break`, no log, no
//! endpoint re-arm, binding stays registered — a persistent
//! poll error silently ends the touchpad while everything
//! above it believes the device is alive. Linux gets URB/stall
//! recovery from usbhid/HID core; NARF has no in-file
//! equivalent of any recovery step.
//!
//! This module is the recovery policy the pump should run:
//! classify the error, re-arm the interrupt-IN endpoint with
//! bounded exponential backoff for transient faults, clear a
//! stall explicitly, escalate to device reset after repeated
//! failures, and only unregister after the reset budget is
//! exhausted — releasing held contacts on the way out so
//! nothing sticks. Pure and clock-driven, so the escalation
//! ladder is testable without a USB stack.

/// Class of pump error, as classified by the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PumpError {
    /// Transfer timed out; endpoint may still be healthy.
    Timeout,
    /// Endpoint stalled; needs a clear-halt before re-arm.
    Stall,
    /// Short / malformed packet; device-side confusion.
    Malformed,
    /// Device disconnected; recovery is pointless.
    Disconnected,
    /// Controller recovery epoch changed under the binding.
    ControllerReset,
}

/// What the pump must do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Re-arm interrupt-IN after `delay_ms` backoff.
    Rearm {
        /// Backoff before re-arming.
        delay_ms: u64,
    },
    /// Clear the endpoint halt, then re-arm after `delay_ms`.
    ClearHaltAndRearm {
        /// Backoff before re-arming.
        delay_ms: u64,
    },
    /// Reset the device and re-establish ATTN mode; bindings
    /// and evdev registration survive.
    ResetDevice,
    /// Give up: unregister, releasing held contacts first.
    Unregister {
        /// Whether held contacts must be released (always true
        /// when contacts were down; the caller commits the
        /// release frame before unregistering).
        release_contacts: bool,
    },
}

/// Recovery budget: re-arms before reset, resets before
/// unregister.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryBudget {
    /// Consecutive re-arms allowed before escalating to reset.
    pub max_rearms: u32,
    /// Device resets allowed before unregistering.
    pub max_resets: u32,
    /// First backoff; doubles per consecutive failure.
    pub base_backoff_ms: u64,
    /// Backoff ceiling.
    pub max_backoff_ms: u64,
}

impl RecoveryBudget {
    /// Default budget: 5 re-arms, 2 resets, 10ms→320ms backoff.
    pub const DEFAULT: Self = Self {
        max_rearms: 5,
        max_resets: 2,
        base_backoff_ms: 10,
        max_backoff_ms: 320,
    };
}

/// Stateful recovery policy for one binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpRecovery {
    budget: RecoveryBudget,
    consecutive_failures: u32,
    resets_used: u32,
    contacts_held: bool,
    /// Total errors seen (diagnostic; the log line the pump
    /// never emitted can carry this).
    pub total_errors: u32,
}

impl PumpRecovery {
    /// New policy with `budget`, no failures recorded.
    pub const fn new(budget: RecoveryBudget) -> Self {
        Self {
            budget,
            consecutive_failures: 0,
            resets_used: 0,
            contacts_held: false,
            total_errors: 0,
        }
    }

    /// Note whether contacts are currently down, so an
    /// unregister knows it must release them.
    pub fn set_contacts_held(&mut self, held: bool) {
        self.contacts_held = held;
    }

    /// A report arrived cleanly: the failure ladder resets.
    /// Resets-used also clears — a device that recovered and
    /// ran cleanly has earned a fresh budget.
    pub fn on_success(&mut self) {
        self.consecutive_failures = 0;
        self.resets_used = 0;
    }

    fn backoff_ms(&self) -> u64 {
        let shift = self.consecutive_failures.saturating_sub(1).min(16);
        self.budget
            .base_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.budget.max_backoff_ms)
    }

    /// Decide recovery for one pump error.
    ///
    /// Disconnect and controller-reset unregister immediately
    /// (the binding's device is gone; re-arming would spin).
    /// Stall clears halt first. Everything else climbs the
    /// ladder: re-arm with backoff, then reset, then
    /// unregister.
    pub fn on_error(&mut self, error: PumpError) -> RecoveryAction {
        self.total_errors = self.total_errors.saturating_add(1);
        match error {
            PumpError::Disconnected | PumpError::ControllerReset => {
                return RecoveryAction::Unregister {
                    release_contacts: self.contacts_held,
                };
            }
            _ => {}
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures > self.budget.max_rearms {
            if self.resets_used < self.budget.max_resets {
                self.resets_used += 1;
                self.consecutive_failures = 0;
                return RecoveryAction::ResetDevice;
            }
            return RecoveryAction::Unregister {
                release_contacts: self.contacts_held,
            };
        }
        let delay_ms = self.backoff_ms();
        match error {
            PumpError::Stall => RecoveryAction::ClearHaltAndRearm { delay_ms },
            _ => RecoveryAction::Rearm { delay_ms },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery() -> PumpRecovery {
        PumpRecovery::new(RecoveryBudget::DEFAULT)
    }

    #[test]
    fn transient_errors_rearm_with_doubling_backoff() {
        let mut r = recovery();
        assert_eq!(
            r.on_error(PumpError::Timeout),
            RecoveryAction::Rearm { delay_ms: 10 }
        );
        assert_eq!(
            r.on_error(PumpError::Timeout),
            RecoveryAction::Rearm { delay_ms: 20 }
        );
        assert_eq!(
            r.on_error(PumpError::Malformed),
            RecoveryAction::Rearm { delay_ms: 40 }
        );
    }

    #[test]
    fn stall_clears_halt_first() {
        let mut r = recovery();
        assert_eq!(
            r.on_error(PumpError::Stall),
            RecoveryAction::ClearHaltAndRearm { delay_ms: 10 }
        );
    }

    #[test]
    fn ladder_escalates_rearm_reset_unregister() {
        let mut r = recovery();
        r.set_contacts_held(true);
        // 5 re-arms, then reset; repeat; second reset; then out.
        for _ in 0..5 {
            assert!(matches!(
                r.on_error(PumpError::Timeout),
                RecoveryAction::Rearm { .. }
            ));
        }
        assert_eq!(r.on_error(PumpError::Timeout), RecoveryAction::ResetDevice);
        for _ in 0..5 {
            r.on_error(PumpError::Timeout);
        }
        assert_eq!(r.on_error(PumpError::Timeout), RecoveryAction::ResetDevice);
        for _ in 0..5 {
            r.on_error(PumpError::Timeout);
        }
        assert_eq!(
            r.on_error(PumpError::Timeout),
            RecoveryAction::Unregister {
                release_contacts: true
            }
        );
    }

    #[test]
    fn success_resets_the_ladder() {
        let mut r = recovery();
        for _ in 0..5 {
            r.on_error(PumpError::Timeout);
        }
        r.on_success();
        assert_eq!(
            r.on_error(PumpError::Timeout),
            RecoveryAction::Rearm { delay_ms: 10 }
        );
    }

    #[test]
    fn disconnect_and_controller_reset_unregister_at_once() {
        let mut r = recovery();
        assert_eq!(
            r.on_error(PumpError::Disconnected),
            RecoveryAction::Unregister {
                release_contacts: false
            }
        );
        r.set_contacts_held(true);
        assert_eq!(
            r.on_error(PumpError::ControllerReset),
            RecoveryAction::Unregister {
                release_contacts: true
            }
        );
        assert_eq!(r.total_errors, 2);
    }

    #[test]
    fn backoff_is_capped() {
        let budget = RecoveryBudget {
            max_rearms: 100,
            max_resets: 0,
            base_backoff_ms: 10,
            max_backoff_ms: 320,
        };
        let mut r = PumpRecovery::new(budget);
        let mut last = 0;
        for _ in 0..20 {
            if let RecoveryAction::Rearm { delay_ms } = r.on_error(PumpError::Timeout) {
                last = delay_ms;
            }
        }
        assert_eq!(last, 320);
    }
}
