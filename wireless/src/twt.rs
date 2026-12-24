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

/// TWT element ID (802.11-2020 Table 9-92).
pub const EID_TWT: u8 = 216;

/// Setup-command wire values (TWT Setup Command subfield).
impl SetupCommand {
    /// Wire value: Request 0, Suggest 1, Demand 2, Accept 4,
    /// Reject 7 (3/5/6 are Grouping/Alternate/Dictate, which
    /// this engine answers by re-requesting, never by accepting
    /// silently).
    pub const fn wire(self) -> u8 {
        match self {
            SetupCommand::Request => 0,
            SetupCommand::Suggest => 1,
            SetupCommand::Demand => 2,
            SetupCommand::Accept => 4,
            SetupCommand::Reject => 7,
        }
    }

    /// Decode a wire setup command; Grouping/Alternate/Dictate
    /// and reserved values refuse.
    pub const fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(SetupCommand::Request),
            1 => Some(SetupCommand::Suggest),
            2 => Some(SetupCommand::Demand),
            4 => Some(SetupCommand::Accept),
            7 => Some(SetupCommand::Reject),
            _ => None,
        }
    }
}

/// One decoded individual-TWT parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupParams {
    /// Requester (station) vs responder (AP).
    pub requester: bool,
    /// Setup command.
    pub command: SetupCommand,
    /// Flow identifier 0..=7.
    pub flow_id: u8,
    /// Wake interval exponent (request-type bits 10..14).
    pub exponent: u8,
    /// Target wake time, TSF microseconds.
    pub target_wake_us: u64,
    /// Nominal minimum wake duration, 256 us units.
    pub min_wake_256us: u8,
    /// Wake interval mantissa.
    pub mantissa: u16,
}

/// Encode an individual TWT element (ID, length, control,
/// request type, target wake, min duration, mantissa) for a
/// TWT Setup action frame / association. Control is 0:
/// individual negotiation, no broadcast parameter sets. This
/// is the transport the agreement engine lacked (#4066); the
/// driver still owns action-frame TX and wake scheduling, and
/// no family advertises TWT bits until it wires both.
pub fn encode_setup_element(params: &SetupParams) -> Option<Vec<u8>> {
    if params.flow_id > 7 || params.exponent > 31 || params.mantissa == 0 {
        return None;
    }
    let request_type: u16 = u16::from(params.requester)
        | u16::from(params.command.wire()) << 1
        | u16::from(params.flow_id) << 7
        | u16::from(params.exponent) << 10;
    let mut out = Vec::with_capacity(16);
    out.push(EID_TWT);
    out.push(14); // control + parameter set
    out.push(0); // control: individual TWT
    out.extend_from_slice(&request_type.to_le_bytes());
    out.extend_from_slice(&params.target_wake_us.to_le_bytes());
    out.push(params.min_wake_256us);
    out.extend_from_slice(&params.mantissa.to_le_bytes());
    Some(out)
}

/// Decode an individual TWT element (starting at the element
/// ID). Broadcast parameter sets (control negotiation type
/// with the broadcast bit) refuse here: broadcast TWT is
/// admitted by the HE negotiation fact and scheduled from AP
/// announcements, not negotiated through this path.
pub fn decode_setup_element(element: &[u8]) -> Option<SetupParams> {
    let [EID_TWT, len, control, rest @ ..] = element else {
        return None;
    };
    if *control & 0x04 != 0 || usize::from(*len) != 1 + rest.len() || rest.len() < 13 {
        return None;
    }
    let request_type = u16::from_le_bytes([rest[0], rest[1]]);
    Some(SetupParams {
        requester: request_type & 1 != 0,
        command: SetupCommand::from_wire(((request_type >> 1) & 0x7) as u8)?,
        flow_id: ((request_type >> 7) & 0x7) as u8,
        exponent: ((request_type >> 10) & 0x1f) as u8,
        target_wake_us: u64::from_le_bytes(rest[2..10].try_into().ok()?),
        min_wake_256us: rest[10],
        mantissa: u16::from_le_bytes([rest[11], rest[12]]),
    })
}

impl Agreements {
    /// TWT element to transmit for a pending agreement.
    pub fn setup_element(&self, flow_id: u8, command: SetupCommand) -> Option<Vec<u8>> {
        let a = self.list.iter().find(|a| a.flow_id == flow_id)?;
        encode_setup_element(&SetupParams {
            requester: true,
            command,
            flow_id: a.flow_id,
            exponent: a.exponent,
            target_wake_us: a.next_wake_us,
            min_wake_256us: a.min_wake_256us,
            mantissa: a.mantissa,
        })
    }

    /// Apply an AP TWT Setup response element: Accept
    /// establishes (adopting the AP's target wake), Reject
    /// terminates. Anything else refuses without state change.
    pub fn on_setup_response(&mut self, element: &[u8]) -> bool {
        let Some(params) = decode_setup_element(element) else {
            return false;
        };
        if params.requester {
            return false;
        }
        self.respond(params.flow_id, params.command, Some(params.target_wake_us))
    }

    /// Next wake deadline across established agreements, for
    /// the driver's wake scheduler: `(flow_id, wake_us)`.
    pub fn next_wake(&self) -> Option<(u8, u64)> {
        self.established()
            .map(|a| (a.flow_id, a.next_wake_us))
            .min_by_key(|(_, wake)| *wake)
    }
}

#[cfg(test)]
mod twt_transport_tests {
    use super::*;

    #[test]
    fn setup_element_round_trip_and_response() {
        let mut ag = Agreements::new();
        let flow = ag.request(100, 10, 4, 1_000_000).unwrap();
        let element = ag.setup_element(flow, SetupCommand::Request).unwrap();
        let decoded = decode_setup_element(&element).unwrap();
        assert!(decoded.requester);
        assert_eq!(decoded.command, SetupCommand::Request);
        assert_eq!(decoded.flow_id, flow);
        assert_eq!(decoded.mantissa, 100);
        assert_eq!(decoded.exponent, 10);
        // AP accepts with a countered target wake.
        let accept = encode_setup_element(&SetupParams {
            requester: false,
            command: SetupCommand::Accept,
            target_wake_us: 2_000_000,
            ..decoded
        })
        .unwrap();
        assert!(ag.on_setup_response(&accept));
        assert_eq!(ag.next_wake(), Some((flow, 2_000_000)));
        // A requester frame is not a response; garbage refuses.
        assert!(!ag.on_setup_response(&element));
        assert_eq!(decode_setup_element(&[EID_TWT, 1, 0]), None);
        assert!(encode_setup_element(&SetupParams {
            flow_id: 8,
            ..decoded
        })
        .is_none());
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
