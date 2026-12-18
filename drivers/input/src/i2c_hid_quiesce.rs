// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C-HID suspend quiesce ordering (Refs #2817).
//!
//! The I2C-HID pump fights suspend: the IRQ is not quiesced,
//! the pump is not paused, and in-flight transfers are not
//! drained, so a report can land halfway through the suspend
//! sequence — consumed against a device that is already asleep,
//! or waking the system spuriously. Linux i2c-hid disables the
//! IRQ, waits for the reset/work to settle, and only then
//! issues SET_POWER(SLEEP).
//!
//! This module renders the quiesce sequence as a checked step
//! list with the drain condition explicit: suspend may proceed
//! only when the in-flight count reaches zero or the drain
//! timeout expires, and a timeout is a decision (proceed with
//! the transfer abandoned and counted), not a hang. The PM
//! wiring slice executes the steps; the ordering and the
//! timeout policy live here.

/// One quiesce step, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuiesceStep {
    /// Mask the attention IRQ at the controller so no new
    /// report work is scheduled.
    MaskIrq,
    /// Pause the pump: no new transfers are started.
    PausePump,
    /// Wait for in-flight transfers to drain, bounded by the
    /// timeout. Proceeding on timeout abandons the transfer.
    DrainInFlight {
        /// Maximum wait in milliseconds.
        timeout_ms: u32,
    },
    /// Cancel any pending reset/recovery work so it cannot
    /// re-power the device mid-suspend.
    CancelRecoveryWork,
    /// Release live contacts so nothing sticks across suspend.
    ReleaseContacts,
    /// Issue HID SET_POWER(SLEEP) — last, once nothing can
    /// race it.
    SetPowerSleep,
    /// Arm wake if the flavour and platform call for it.
    ArmWake,
}

/// Inputs to quiesce planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiesceInputs {
    /// System suspend (true) vs runtime suspend (false).
    pub system_suspend: bool,
    /// Wake requested by platform and capable on the device.
    pub wake_armed: bool,
    /// Transfers currently in flight.
    pub in_flight: u32,
    /// Contacts currently down.
    pub live_contacts: u32,
    /// Whether recovery/reset work is pending.
    pub recovery_pending: bool,
}

/// Drain timeout: long enough for an I2C transfer at the
/// slowest supported bus speed, short enough that suspend
/// latency stays bounded.
pub const DRAIN_TIMEOUT_MS: u32 = 100;

/// A rendered quiesce sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuiescePlan {
    steps: [Option<QuiesceStep>; 7],
    len: usize,
}

impl QuiescePlan {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = QuiesceStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the plan is empty (never for a rendered plan).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Position of `step`, for ordering asserts.
    pub fn position(&self, step: QuiesceStep) -> Option<usize> {
        self.steps().position(|s| s == step)
    }
}

/// Render the quiesce sequence.
///
/// Invariants: IRQ mask precedes pump pause precedes drain;
/// drain precedes SET_POWER; contact release precedes
/// SET_POWER; wake arming is last. Steps that are no-ops for
/// the given inputs (nothing in flight, no contacts, no
/// recovery pending) are omitted rather than executed as
/// empty waits.
pub fn plan_quiesce(inputs: QuiesceInputs) -> QuiescePlan {
    let mut steps = [None; 7];
    let mut len = 0usize;
    let mut push = |step: QuiesceStep| {
        steps[len] = Some(step);
        len += 1;
    };
    push(QuiesceStep::MaskIrq);
    push(QuiesceStep::PausePump);
    if inputs.in_flight > 0 {
        push(QuiesceStep::DrainInFlight {
            timeout_ms: DRAIN_TIMEOUT_MS,
        });
    }
    if inputs.recovery_pending {
        push(QuiesceStep::CancelRecoveryWork);
    }
    if inputs.live_contacts > 0 {
        push(QuiesceStep::ReleaseContacts);
    }
    push(QuiesceStep::SetPowerSleep);
    if inputs.system_suspend && inputs.wake_armed {
        push(QuiesceStep::ArmWake);
    }
    QuiescePlan { steps, len }
}

/// Drain outcome decision: whether suspend may proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainDecision {
    /// In-flight reached zero: proceed cleanly.
    Drained,
    /// Still waiting; re-check after the next completion.
    Wait,
    /// Timeout expired with transfers outstanding: proceed,
    /// abandoning them (counted for diagnostics).
    ProceedAbandoning {
        /// Transfers abandoned.
        abandoned: u32,
    },
}

/// Decide the drain at `elapsed_ms` with `in_flight` remaining.
pub const fn drain_decision(in_flight: u32, elapsed_ms: u32) -> DrainDecision {
    if in_flight == 0 {
        DrainDecision::Drained
    } else if elapsed_ms >= DRAIN_TIMEOUT_MS {
        DrainDecision::ProceedAbandoning {
            abandoned: in_flight,
        }
    } else {
        DrainDecision::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> QuiesceInputs {
        QuiesceInputs {
            system_suspend: true,
            wake_armed: true,
            in_flight: 1,
            live_contacts: 2,
            recovery_pending: true,
        }
    }

    #[test]
    fn full_sequence_ordering() {
        let plan = plan_quiesce(inputs());
        let steps: alloc::vec::Vec<_> = plan.steps().collect();
        assert_eq!(
            steps,
            alloc::vec![
                QuiesceStep::MaskIrq,
                QuiesceStep::PausePump,
                QuiesceStep::DrainInFlight {
                    timeout_ms: DRAIN_TIMEOUT_MS
                },
                QuiesceStep::CancelRecoveryWork,
                QuiesceStep::ReleaseContacts,
                QuiesceStep::SetPowerSleep,
                QuiesceStep::ArmWake,
            ]
        );
        assert!(!plan.is_empty());
    }

    #[test]
    fn noop_steps_omitted() {
        let mut inp = inputs();
        inp.in_flight = 0;
        inp.live_contacts = 0;
        inp.recovery_pending = false;
        let plan = plan_quiesce(inp);
        assert_eq!(plan.len(), 4);
        assert_eq!(
            plan.position(QuiesceStep::DrainInFlight {
                timeout_ms: DRAIN_TIMEOUT_MS
            }),
            None
        );
    }

    #[test]
    fn runtime_suspend_never_arms_wake() {
        let mut inp = inputs();
        inp.system_suspend = false;
        let plan = plan_quiesce(inp);
        assert_eq!(plan.position(QuiesceStep::ArmWake), None);
        assert_eq!(plan.steps().last(), Some(QuiesceStep::SetPowerSleep));
    }

    #[test]
    fn set_power_is_after_drain_and_release() {
        let plan = plan_quiesce(inputs());
        let power = plan.position(QuiesceStep::SetPowerSleep).unwrap();
        let drain = plan
            .position(QuiesceStep::DrainInFlight {
                timeout_ms: DRAIN_TIMEOUT_MS,
            })
            .unwrap();
        let release = plan.position(QuiesceStep::ReleaseContacts).unwrap();
        assert!(drain < power && release < power);
    }

    #[test]
    fn drain_decision_ladder() {
        assert_eq!(drain_decision(0, 0), DrainDecision::Drained);
        assert_eq!(drain_decision(1, 50), DrainDecision::Wait);
        assert_eq!(
            drain_decision(2, DRAIN_TIMEOUT_MS),
            DrainDecision::ProceedAbandoning { abandoned: 2 }
        );
        assert_eq!(drain_decision(0, 10_000), DrainDecision::Drained);
    }
}
