// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DWC3 UDC endpoint states (issue #1061).
//!
//! The gadget half is the DWC3 remainder: a serial gadget is
//! how a headless board gets a console. Endpoint lifecycle
//! rules — no transfer on a disabled endpoint, stall cleared
//! only by the host, disable drains first — are this state
//! machine.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EndpointState {
    Disabled,
    Enabled,
    Transferring,
    Stalled,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EndpointEvent {
    Enable,
    Disable,
    StartTransfer,
    TransferComplete,
    Stall,
    ClearStall,
    Reset,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransitionError {
    /// Event not valid in this state.
    InvalidForState,
    /// Disable requested mid-transfer: drain first.
    TransferInFlight,
}

pub fn transition(
    state: EndpointState,
    event: EndpointEvent,
) -> Result<EndpointState, TransitionError> {
    use EndpointEvent::*;
    use EndpointState::*;
    match (state, event) {
        (_, Reset) => Ok(Disabled),
        (Disabled, Enable) => Ok(Enabled),
        (Enabled, Disable) | (Stalled, Disable) => Ok(Disabled),
        (Transferring, Disable) => Err(TransitionError::TransferInFlight),
        (Enabled, StartTransfer) => Ok(Transferring),
        (Transferring, TransferComplete) => Ok(Enabled),
        (Enabled, Stall) | (Transferring, Stall) => Ok(Stalled),
        (Stalled, ClearStall) => Ok(Enabled),
        _ => Err(TransitionError::InvalidForState),
    }
}

/// Whether the endpoint can accept a transfer request now.
pub fn accepts_transfer(state: EndpointState) -> bool {
    state == EndpointState::Enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let mut s = EndpointState::Disabled;
        assert!(!accepts_transfer(s));
        s = transition(s, EndpointEvent::Enable).expect("enable");
        assert!(accepts_transfer(s));
        s = transition(s, EndpointEvent::StartTransfer).expect("start");
        assert_eq!(
            transition(s, EndpointEvent::Disable),
            Err(TransitionError::TransferInFlight)
        );
        s = transition(s, EndpointEvent::TransferComplete).expect("complete");
        s = transition(s, EndpointEvent::Stall).expect("stall");
        assert_eq!(
            transition(s, EndpointEvent::StartTransfer),
            Err(TransitionError::InvalidForState)
        );
        s = transition(s, EndpointEvent::ClearStall).expect("clear");
        s = transition(s, EndpointEvent::Disable).expect("disable");
        assert_eq!(s, EndpointState::Disabled);
        assert_eq!(
            transition(EndpointState::Transferring, EndpointEvent::Reset),
            Ok(EndpointState::Disabled)
        );
    }
}
