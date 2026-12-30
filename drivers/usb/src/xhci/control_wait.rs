// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Control transfers that take as long as their caller lets them, for which the caller
//! sleeps (`usb_control_msg` and `usb_start_wait_urb` in `drivers/usb/core/message.c` of
//! Linux v7.4). The interrupt of the controller wakes it.

use super::*;
use core::task::{Poll, Waker};
use narf_time::Deadline;

/// How long a sleeper may miss that its device is gone, whose events come no more.
const LOOK_MS: u64 = 100;
/// How long it sleeps at a controller without an interrupt.
const LOOK_WITHOUT_INTERRUPT_MS: u64 = 1;

/// How long a control transfer may take.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlLimit {
    /// Each of its stages has 250 ms (`event_wait::Wait::ControlStage`), in which the
    /// caller looks again and again.
    Stages,
    /// All of it may last until then, or without end. The caller sleeps.
    Until(Option<Deadline>),
}

impl ControlLimit {
    /// The `timeout` of `usb_control_msg`, from now on: 0 is no limit.
    pub fn after_ms(timeout_ms: u32) -> Self {
        let deadline = (timeout_ms != 0).then(|| Deadline::after_ms(u64::from(timeout_ms)));
        ControlLimit::Until(deadline)
    }

    /// When the time is over, if there is a limit for the whole transfer.
    pub(crate) fn deadline(self) -> Option<Deadline> {
        match self {
            ControlLimit::Stages => None,
            ControlLimit::Until(deadline) => deadline,
        }
    }

    /// Whether the time is over.
    pub(crate) fn is_over(self) -> bool {
        self.deadline().is_some_and(|deadline| deadline.expired())
    }
}

/// Who sleeps until an event of endpoint `dci` of `slot`, until it is dropped.
struct Sleeper<'a> {
    xhci: &'a Xhci,
    slot: u8,
    dci: u8,
}

impl Sleeper<'_> {
    /// Look for the event that `predicate` wants. If it is not there yet, `waker` is woken
    /// by the next one of the endpoint.
    fn look(
        &self,
        waker: &Waker,
        predicate: &mut dyn FnMut(&event_wait::Event) -> bool,
        deadline: Option<Deadline>,
    ) -> Poll<Result<event_wait::Event, XhciError>> {
        let xhci = self.xhci;
        // First, so that an event that comes after the look is not missed.
        xhci.set_endpoint_waker(self.slot, self.dci, waker);
        let mut taken = 0;
        let found = event_wait::poll_batch(
            || xhci.take_matching_event(predicate),
            || {
                let event = xhci.demux_one_event();
                taken += usize::from(event.is_some());
                event.is_some()
            },
            || deadline.is_some_and(|deadline| deadline.expired()),
        );
        match found {
            Ok(Some(event)) => Poll::Ready(Ok(event)),
            Ok(None) => {
                if taken >= event_wait::DRAIN_BUDGET {
                    // There may be more events, which no interrupt tells of.
                    waker.wake_by_ref();
                }
                Poll::Pending
            }
            Err(event_wait::PollError::TimedOut) => {
                xhci.timeouts.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Err(XhciError::CmdTimeout))
            }
            Err(event_wait::PollError::Source(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl Drop for Sleeper<'_> {
    fn drop(&mut self) {
        self.xhci.clear_endpoint_waker(self.slot, self.dci);
    }
}

impl Xhci {
    /// Wait for the event of a stage of the control transfer of the device in slot
    /// `slot_id`, as long as `limit` lets it take.
    pub(super) async fn await_control_stage(
        &self,
        slot_id: u8,
        generation: u64,
        limit: ControlLimit,
        predicate: impl FnMut(&event_wait::Event) -> bool,
    ) -> Result<event_wait::Event, XhciError> {
        match limit {
            ControlLimit::Stages => {
                self.await_event(event_wait::Wait::ControlStage, predicate)
                    .await
            }
            ControlLimit::Until(deadline) => {
                let there = || self.device_generation(slot_id) == Some(generation);
                let endpoint = (slot_id, DCI_CONTROL_EP as u8);
                self.sleep_until_event(endpoint, deadline, there, predicate)
                    .await
            }
        }
    }

    /// Sleep until the event of `endpoint`, a slot and an endpoint there, that `predicate`
    /// wants. It ends without one at `deadline`, and once the device is not `there` any
    /// more.
    pub(super) async fn sleep_until_event(
        &self,
        (slot, dci): (u8, u8),
        deadline: Option<Deadline>,
        there: impl Fn() -> bool,
        mut predicate: impl FnMut(&event_wait::Event) -> bool,
    ) -> Result<event_wait::Event, XhciError> {
        let sleeper = Sleeper {
            xhci: self,
            slot,
            dci,
        };
        loop {
            let event =
                core::future::poll_fn(|cx| sleeper.look(cx.waker(), &mut predicate, deadline));
            let look = if self.has_event_interrupt() {
                LOOK_MS
            } else {
                LOOK_WITHOUT_INTERRUPT_MS
            };
            let look = Deadline::after_ms(look);
            let next = deadline.map_or(look, |deadline| deadline.min(look));
            if let Ok(event) = narf_time::timeout(next, event).await {
                return event;
            }
            if !there() {
                return Err(XhciError::CmdFailed(0xFD));
            }
        }
    }

    /// `usb_control_msg` from the device: [`Self::control_in`] that takes no longer than
    /// `limit` lets it.
    #[allow(clippy::too_many_arguments)] // SETUP fields plus the limit.
    pub async fn control_in_within(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let generation = self.device_generation(slot_id);
        self.control_in_limited(
            slot_id,
            generation.ok_or(XhciError::CmdFailed(0xFD))?,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            out,
            limit,
        )
        .await
    }

    /// `usb_control_msg` to the device: [`Self::control_out`] that takes no longer than
    /// `limit` lets it.
    #[allow(clippy::too_many_arguments)] // SETUP fields plus the limit.
    pub async fn control_out_within(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let generation = self.device_generation(slot_id);
        self.control_out_limited(
            slot_id,
            generation.ok_or(XhciError::CmdFailed(0xFD))?,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data,
            limit,
        )
        .await
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::sync::atomic::AtomicUsize;
    use core::task::Context;
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct Count(AtomicUsize);
    impl alloc::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Who waits for a transfer with a limit of its own sleeps: an event of the endpoint
    /// wakes it, and the limit or the end of the device ends the wait.
    fn smoke_xhci_a_wait_with_a_limit_sleeps() -> TestResult {
        // Of an endpoint whose events are queued without an owner.
        const DCI: u8 = 3;
        let controller = first_controller();
        let idle = controller.filter(|c| c.device_generation(c.max_slots()).is_none());
        let Some(c) = idle else {
            return TestResult::Skip("no controller with an idle slot");
        };
        let slot = c.max_slots();
        let event = |pointer: u32| {
            let kind = TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT;
            [
                pointer,
                0,
                1 << 24,
                kind | u32::from(DCI) << 16 | u32::from(slot) << 24,
            ]
        };
        let woken = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(woken.clone());
        let mut cx = Context::from_waker(&waker);
        let wanted =
            |event: &event_wait::Event| event[0] == 0x7100 && event[3] >> 24 == u32::from(slot);
        let (early, wakes, late) = {
            let wait = c.sleep_until_event((slot, DCI), None, || true, wanted);
            let mut wait = core::pin::pin!(wait);
            let early = wait.as_mut().poll(&mut cx).is_ready();
            woken.0.store(0, Ordering::Release);
            c.__test_route_event(event(0x7000));
            let other = wait.as_mut().poll(&mut cx).is_ready();
            c.__test_route_event(event(0x7100));
            let wakes = woken.0.load(Ordering::Acquire);
            let late = wait.as_mut().poll(&mut cx);
            (early || other, wakes, late)
        };
        let registered = c.__test_endpoint_wakers(slot);
        c.purge_slot_events(slot);
        if early || late != Poll::Ready(Ok(event(0x7100))) {
            return TestResult::Fail("the wait should end with its own event");
        }
        if wakes < 2 || registered != 0 {
            return TestResult::Fail("each event of the endpoint should wake who sleeps there");
        }
        let started = narf_time::monotonic_ns();
        let limit = Some(Deadline::after_ms(20));
        let silent = c.sleep_until_event((slot, DCI), limit, || true, wanted);
        let silent = narf_scheduler::block_on(silent);
        let took = narf_time::monotonic_ns() - started;
        if silent != Err(XhciError::CmdTimeout) || took < 19_000_000 {
            return TestResult::Fail("without an event the wait should last until its limit");
        }
        let gone = c.sleep_until_event((slot, DCI), None, || false, wanted);
        if narf_scheduler::block_on(gone) != Err(XhciError::CmdFailed(0xFD)) {
            return TestResult::Fail("a wait without a limit should end with the device");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci", smoke_xhci_a_wait_with_a_limit_sleeps);

    /// `usb_start_wait_urb`: 0 is no limit.
    fn smoke_xhci_control_limits() -> TestResult {
        if ControlLimit::after_ms(0) != ControlLimit::Until(None) {
            return TestResult::Fail("a time of 0 should have no end");
        }
        let over = ControlLimit::Until(Some(Deadline::after_ns(0)));
        let later = ControlLimit::after_ms(u32::MAX);
        if !over.is_over() || later.is_over() || ControlLimit::Stages.is_over() {
            return TestResult::Fail("a limit is over when its time has come");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci", smoke_xhci_control_limits);
}
