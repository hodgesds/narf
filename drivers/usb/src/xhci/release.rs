// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Taking an endpoint off a slot while transfers may be in flight on it.
//!
//! Linux reference: `usb_disable_endpoint` in `drivers/usb/core/message.c`,
//! which ends the transfers and lets the host controller drop the endpoint.

use super::{bulk_owner, dci_ep_index, Xhci, XhciError};

/// EP State of an endpoint (xHCI 1.2 Table 6-8).
const RUNNING: u8 = 1;
const HALTED: u8 = 2;

/// What to do next with an endpoint that has to go.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Step {
    /// The transfer in flight has stopped it: start it anew, which ends that.
    Reset,
    /// End the transfer in flight.
    Stop,
    /// The controller has yet to see the transfer.
    Wait,
    /// Nothing is in flight.
    Drop,
}

fn next_step(in_flight: bool, state: Option<u8>) -> Step {
    match (in_flight, state) {
        (false, _) => Step::Drop,
        (true, Some(HALTED)) => Step::Reset,
        (true, Some(RUNNING)) => Step::Stop,
        (true, _) => Step::Wait,
    }
}

impl Xhci {
    /// A receipt for a transfer in flight on endpoint `dci`, and `None` within
    /// if there is none. `Err` once the slot has another device, and
    /// `Ok(None)` without the endpoint.
    fn in_flight(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<Option<Option<bulk_owner::Token>>, XhciError> {
        let index = dci_ep_index(dci)?;
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .filter(|device| device.generation == generation)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let endpoint = device.eps.get(index).and_then(Option::as_ref);
        Ok(endpoint.map(|ep| ep.bulk.token().or_else(|| ep.isoch.token())))
    }

    /// End what is in flight on endpoint `dci` and have the controller let go
    /// of the endpoint, which can be configured anew then. Whoever waits for a
    /// transfer there gets an error. Waits for others' use of the slot. An
    /// endpoint that is not there is gone already.
    pub async fn release_endpoint(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<(), XhciError> {
        let patience = narf_time::Deadline::after_ms(2_000);
        loop {
            let Some(token) = self.in_flight(slot_id, generation, dci)? else {
                return Ok(());
            };
            let state = self.endpoint_state(slot_id, generation, dci);
            let result = match (next_step(token.is_some(), state), &token) {
                (Step::Reset, _) => self.reset_endpoint(slot_id, generation, dci).await,
                (Step::Stop, Some(token)) => self.stop_bulk(token).await,
                (Step::Drop, _) => {
                    self.drop_endpoints_generation(slot_id, generation, &[dci])
                        .await
                }
                (Step::Stop | Step::Wait, _) => Err(XhciError::NotReady),
            };
            // A transfer may have ended by itself meanwhile, or another have
            // begun.
            match result {
                Err(error) if patience.expired() => return Err(error),
                Err(_) => narf_time::sleep_ms(1).await,
                Ok(()) => {}
            }
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::bulk_owner::{Direction, Endpoint, Error, IsochPool, Posted, State};
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A transfer whose receipt is elsewhere can be ended with a second one,
    /// which is as good as the first and ends with it.
    fn smoke_xhci_transfer_in_flight_has_a_receipt() -> TestResult {
        let id = Endpoint {
            generation: 3,
            slot: 1,
            dci: 3,
            stream: 0,
        };
        let mut bulk = State::new();
        if bulk.token().is_some() {
            return TestResult::Fail("nothing is in flight yet");
        }
        let Ok(first) = bulk.begin(id, Direction::In, 512, || 0x1000) else {
            return TestResult::Fail("a transfer should begin");
        };
        let Some(second) = bulk.token() else {
            return TestResult::Fail("the transfer in flight should have a receipt");
        };
        let Ok(stop) = bulk.begin_stop(3, &second) else {
            return TestResult::Fail("its receipt should end it");
        };
        if bulk.finish_stop(stop).is_err() || bulk.active() {
            return TestResult::Fail("the transfer should have ended");
        }
        if bulk.validate(3, &first) != Err(Error::Stale) || bulk.token().is_some() {
            return TestResult::Fail("the first receipt should have ended too");
        }
        // All that an isochronous endpoint has in flight ends at once.
        let mut pool = IsochPool::new();
        for (slot, trb) in [(1, 0x2000), (2, 0x2010)] {
            let begun = pool.begin_on(slot, id, Direction::In, 512, || Posted::one(trb));
            if begun.is_err() {
                return TestResult::Fail("a packet should begin");
            }
        }
        let stopped = pool.token().and_then(|t| pool.begin_stop(3, &t).ok());
        let ended = stopped.map(|stop| pool.finish_stop(stop));
        if ended != Some(Ok(())) || pool.active() || pool.token().is_some() {
            return TestResult::Fail("all packets in flight should end together");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_transfer_in_flight_has_a_receipt
    );

    /// An endpoint is dropped only once nothing is in flight on it.
    fn smoke_xhci_endpoint_goes_after_its_transfers() -> TestResult {
        let steps = [
            (false, Some(RUNNING), Step::Drop),
            (false, Some(HALTED), Step::Drop),
            (true, Some(RUNNING), Step::Stop),
            (true, Some(HALTED), Step::Reset),
            // Stopped, and not looked at the doorbell yet.
            (true, Some(3), Step::Wait),
            (true, None, Step::Wait),
        ];
        for (in_flight, state, step) in steps {
            if next_step(in_flight, state) != step {
                return TestResult::Fail("the endpoint should wait for its transfers");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_endpoint_goes_after_its_transfers
    );
}
