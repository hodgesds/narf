// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TWT agreement negotiation state machine (#4066 remainder).
//!
//! Broadcast-TWT admission landed in the HE negotiation; the
//! agreement engine behind it does not exist. This module is
//! that engine's core: individual TWT setup negotiation
//! (request/suggest/demand/accept/reject with flow-ID
//! allocation), wake-interval math (mantissa × 2^exponent
//! microseconds), and the sleep/wake schedule decision for an
//! established agreement. Action-frame transport and per-driver
//! wake scheduling remain the remainder; no family advertises
//! TWT bits before those exist.

use alloc::vec::Vec;

/// Setup command in a TWT setup exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupCommand {
    /// Station requests an agreement.
    Request,
    /// Station suggests parameters, AP may counter.
    Suggest,
    /// Station demands parameters.
    Demand,
    /// AP accepts.
    Accept,
    /// AP rejects.
    Reject,
}

/// Agreement state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgreementState {
    /// Setup sent, awaiting AP response.
    Pending,
    /// Agreement established.
    Established,
    /// Agreement torn down or rejected.
    Terminated,
}

/// One TWT agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreement {
    /// Flow identifier (0..=7 for individual TWT).
    pub flow_id: u8,
    /// Wake interval mantissa.
    pub mantissa: u16,
    /// Wake interval exponent.
    pub exponent: u8,
    /// Minimum wake duration, in 256 µs units.
    pub min_wake_256us: u8,
    /// Next target wake time (µs, TSF domain).
    pub next_wake_us: u64,
    /// State.
    pub state: AgreementState,
}

impl Agreement {
    /// Wake interval in microseconds: mantissa × 2^exponent.
    pub const fn wake_interval_us(&self) -> u64 {
        (self.mantissa as u64) << self.exponent
    }

    /// Minimum wake duration in microseconds.
    pub const fn min_wake_us(&self) -> u64 {
        self.min_wake_256us as u64 * 256
    }

    /// Is `now_us` inside a service period? Advances the
    /// schedule past elapsed periods first, so a station that
    /// slept through several intervals resynchronises instead
    /// of waking for every missed one.
    pub fn in_service_period(&mut self, now_us: u64) -> bool {
        if self.state != AgreementState::Established {
            return false;
        }
        let interval = self.wake_interval_us();
        if interval == 0 {
            return false;
        }
        while now_us >= self.next_wake_us + interval {
            self.next_wake_us += interval;
        }
        now_us >= self.next_wake_us && now_us < self.next_wake_us + self.min_wake_us()
    }
}

/// The set of agreements for one station/AP pair, with flow-ID
/// allocation.
#[derive(Clone, Debug, Default)]
pub struct Agreements {
    list: Vec<Agreement>,
}

impl Agreements {
    /// No agreements.
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a setup: allocate the lowest free flow ID (0..=7).
    /// `None` when all flows are in use or parameters are
    /// degenerate (zero interval).
    pub fn request(
        &mut self,
        mantissa: u16,
        exponent: u8,
        min_wake_256us: u8,
        first_wake_us: u64,
    ) -> Option<u8> {
        if mantissa == 0 || exponent > 31 {
            return None;
        }
        let flow_id = (0..=7u8).find(|id| {
            !self
                .list
                .iter()
                .any(|a| a.flow_id == *id && a.state != AgreementState::Terminated)
        })?;
        self.list.push(Agreement {
            flow_id,
            mantissa,
            exponent,
            min_wake_256us,
            next_wake_us: first_wake_us,
            state: AgreementState::Pending,
        });
        Some(flow_id)
    }

    /// Apply the AP's setup response to a pending agreement.
    /// Accept establishes it (possibly with countered timing);
    /// reject terminates it and frees the flow ID.
    pub fn respond(
        &mut self,
        flow_id: u8,
        command: SetupCommand,
        countered_wake_us: Option<u64>,
    ) -> bool {
        let Some(a) = self
            .list
            .iter_mut()
            .find(|a| a.flow_id == flow_id && a.state == AgreementState::Pending)
        else {
            return false;
        };
        match command {
            SetupCommand::Accept => {
                a.state = AgreementState::Established;
                if let Some(wake) = countered_wake_us {
                    a.next_wake_us = wake;
                }
                true
            }
            SetupCommand::Reject => {
                a.state = AgreementState::Terminated;
                true
            }
            _ => false,
        }
    }

    /// Tear down an agreement (teardown action frame).
    pub fn teardown(&mut self, flow_id: u8) -> bool {
        match self.list.iter_mut().find(|a| a.flow_id == flow_id) {
            Some(a) if a.state != AgreementState::Terminated => {
                a.state = AgreementState::Terminated;
                true
            }
            _ => false,
        }
    }

    /// Established agreements.
    pub fn established(&self) -> impl Iterator<Item = &Agreement> {
        self.list
            .iter()
            .filter(|a| a.state == AgreementState::Established)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_interval_math() {
        let a = Agreement {
            flow_id: 0,
            mantissa: 100,
            exponent: 10,
            min_wake_256us: 4,
            next_wake_us: 0,
            state: AgreementState::Established,
        };
        assert_eq!(a.wake_interval_us(), 102_400);
        assert_eq!(a.min_wake_us(), 1024);
    }

    #[test]
    fn setup_accept_teardown_flow_ids() {
        let mut ag = Agreements::new();
        let f0 = ag.request(100, 10, 4, 1_000_000).expect("flow");
        let f1 = ag.request(50, 10, 2, 1_000_000).expect("flow");
        assert_eq!((f0, f1), (0, 1));
        assert!(ag.respond(f0, SetupCommand::Accept, None));
        assert!(ag.respond(f1, SetupCommand::Reject, None));
        assert_eq!(ag.established().count(), 1);
        // Rejected flow ID is reusable.
        assert_eq!(ag.request(50, 10, 2, 2_000_000), Some(1));
        assert!(ag.teardown(f0));
        assert!(!ag.teardown(f0));
        assert!(ag.request(0, 10, 2, 0).is_none(), "zero mantissa");
    }

    #[test]
    fn service_period_schedule() {
        let mut a = Agreement {
            flow_id: 0,
            mantissa: 1000,
            exponent: 0,
            min_wake_256us: 1,
            next_wake_us: 10_000,
            state: AgreementState::Established,
        };
        assert!(!a.in_service_period(9_999));
        assert!(a.in_service_period(10_100));
        assert!(!a.in_service_period(10_300));
        // Slept through many intervals: resynchronises.
        assert!(a.in_service_period(10_000 + 50 * 1000 + 10));
        assert_eq!(a.next_wake_us, 60_000);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_twt() -> TestResult {
        let mut ag = Agreements::new();
        let Some(flow) = ag.request(100, 10, 4, 0) else {
            return TestResult::Fail("TWT request refused");
        };
        if !ag.respond(flow, SetupCommand::Accept, None) || ag.established().count() != 1 {
            return TestResult::Fail("TWT accept wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/twt", smoke_twt);
}
