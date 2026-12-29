// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! xHCI adapter for the real Stop Endpoint / Set TR Dequeue coordinator.
//! Serves the bulk TDs (`Xhci::stop_bulk`, streamed or not — #833), the
//! interrupt TDs with a bulk receipt (`Xhci::begin_interrupt_in`),
//! and the isochronous TDs (`Xhci::stop_isoch`, #885 timeout
//! retirement): the coordinator is endpoint-type agnostic, and the
//! claim/context/commit steps dispatch on the endpoint kind (and,
//! for bulk, on the token's stream) to the matching owner state.
//! Stopping one stream halts the whole endpoint (Stop Endpoint has
//! no stream field); the sibling streams' TDs stay queued and
//! commit re-rings their doorbells so they resume.
use super::{
    bulk_owner,
    bulk_stop::{self, Bus, Context, Plan},
    device_dma_barrier, EndpointKind, Xhci, XhciError, CTRL_TR_TRBS,
};
impl From<bulk_stop::Error> for XhciError {
    fn from(_: bulk_stop::Error) -> Self {
        Self::CmdFailed(0xfb)
    }
}
impl Bus for Xhci {
    type Error = XhciError;
    fn claim(&self, token: &bulk_owner::Token) -> Result<Plan, XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(token.slot()))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xfd))?;
        if device.generation == 0 || device.generation != token.generation() {
            return Err(XhciError::CmdFailed(0xfd));
        }
        if device.control.active() || device.endpoint_configuration {
            return Err(XhciError::NotReady);
        }
        let ep = device
            .eps
            .get_mut(usize::from(token.endpoint() - 2))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xfa))?;
        if !matches!(
            ep.kind,
            EndpointKind::BulkIn
                | EndpointKind::BulkOut
                | EndpointKind::InterruptIn
                | EndpointKind::InterruptOut
                | EndpointKind::IsochIn
                | EndpointKind::IsochOut
        ) {
            return Err(XhciError::CmdFailed(0xf8));
        }
        let identity = if ep.kind.is_isochronous() {
            ep.isoch
                .begin_stop(device.generation, token)
                .map_err(super::bulk_error)?
        } else if token.stream() != 0 {
            ep.streams
                .as_mut()
                .ok_or(XhciError::CmdFailed(0xfa))?
                .owners
                .begin_stop(device.generation, token)
                .map_err(super::bulk_error)?
        } else {
            ep.bulk
                .begin_stop(device.generation, token)
                .map_err(super::bulk_error)?
        };
        // The plan's ring/cursor are the stopped TD's own ring: a
        // stream ring for a streamed TD, the endpoint ring else.
        let (ring, trbs, enq, pcs) = if identity.stream != 0 {
            let streams = ep.streams.as_ref().ok_or(XhciError::CmdFailed(0xfa))?;
            let idx = identity.stream as usize;
            (
                streams.rings[idx].dma_addr().raw(),
                CTRL_TR_TRBS,
                streams.enq[idx],
                streams.pcs[idx],
            )
        } else {
            (ep.tr.dma_addr().raw(), ep.ring_trbs, ep.enq, ep.pcs)
        };
        device.endpoint_configuration = true;
        device.changing = super::changing::Changing::these([identity.dci]);
        Plan::new(identity, ring, trbs, enq, pcs).map_err(Into::into)
    }
    async fn command(&self, words: [u32; 4]) -> Result<(), XhciError> {
        let deadline = narf_time::Deadline::after_ms(250);
        let command = loop {
            match self.submit_command_record(words[0], words[1], words[2], words[3]) {
                Ok(pointer) => break pointer,
                Err(XhciError::NotReady) if !deadline.expired() => {
                    narf_scheduler::yield_now().await
                }
                Err(error) => return Err(error),
            }
        };
        let slot = (words[3] >> 24) as u8;
        let event = self
            .await_command_event(command, |event| {
                bulk_owner::command_matches(event, slot, command)
            })
            .await?;
        let code = (event[2] >> 24) as u8;
        if code != 1 {
            return Err(XhciError::CmdFailed(code));
        }
        Ok(())
    }
    fn context(&self, plan: &Plan) -> Result<Context, XhciError> {
        let devices = self.devices.lock();
        let d = devices
            .get(usize::from(plan.identity.slot))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xfd))?;
        if d.generation != plan.identity.generation || !d.endpoint_configuration {
            return Err(XhciError::CmdFailed(0xfd));
        }
        let ep = d
            .eps
            .get(usize::from(plan.identity.dci - 2))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xfa))?;
        if ep.kind.is_isochronous() {
            ep.isoch
                .validate_stop(plan.identity)
                .map_err(super::bulk_error)?;
        } else if plan.identity.stream != 0 {
            ep.streams
                .as_ref()
                .ok_or(XhciError::CmdFailed(0xfa))?
                .owners
                .validate_stop(plan.identity)
                .map_err(super::bulk_error)?;
        } else {
            ep.bulk
                .validate_stop(plan.identity)
                .map_err(super::bulk_error)?;
        }
        let offset = usize::from(plan.identity.dci) * self.context_stride() as usize;
        d._device_ctx.sync(offset, 16);
        device_dma_barrier();
        // SAFETY: DCI2..31 and context stride32/64 fit the retained4KiB
        // output context. xHC updated it before the exact command CCE.
        let (state, dequeue) = unsafe {
            (
                core::ptr::read_volatile(d._device_ctx.cpu_ptr_at::<u32>(offset as u64)),
                core::ptr::read_volatile(d._device_ctx.cpu_ptr_at::<u64>(offset as u64 + 8)),
            )
        };
        // A streamed endpoint's output-context dequeue references
        // the stream array; the stopped stream's own dequeue (with
        // SCT/DCS low bits) lives in its Stream Context, which the
        // xHC updates on Stop / Set TR Dequeue Pointer.
        let dequeue = if plan.identity.stream != 0 {
            let streams = ep.streams.as_ref().ok_or(XhciError::CmdFailed(0xfa))?;
            let off = u64::from(plan.identity.stream) * super::streams::STREAM_CTX_BYTES as u64;
            streams.psa.sync(off as usize, 16);
            device_dma_barrier();
            // SAFETY: the stream ID was validated against the
            // array at begin; its 16-byte context lies in the
            // retained array page.
            unsafe { core::ptr::read_volatile(streams.psa.cpu_ptr_at::<u64>(off)) }
        } else {
            dequeue
        };
        Ok(Context {
            state: (state & 7) as u8,
            dequeue,
        })
    }
    fn purge_events(&self, plan: &Plan) -> Result<(), XhciError> {
        self.context(plan)?; // Check live generation and retained stop claim.
                             // The demux publication lock establishes all pre-Stop events routed
                             // before its CCE; State quarantines this endpoint until commit.
        self.transfer_events.lock().retain(|event| {
            !(event[3] & (0x3f << 10) == 32 << 10
                && event[3] >> 24 == u32::from(plan.identity.slot)
                && event[3] & (0x1f << 16) == u32::from(plan.identity.dci) << 16)
        });
        Ok(())
    }
    fn commit(&self, plan: Plan) -> Result<(), XhciError> {
        let resume = {
            let mut devices = self.devices.lock();
            let d = devices
                .get_mut(usize::from(plan.identity.slot))
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xfd))?;
            if d.generation != plan.identity.generation || !d.endpoint_configuration {
                return Err(XhciError::CmdFailed(0xfd));
            }
            let ep = d
                .eps
                .get_mut(usize::from(plan.identity.dci - 2))
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xfa))?;
            let mut resume = alloc::vec::Vec::new();
            if ep.kind.is_isochronous() {
                ep.isoch
                    .validate_stop(plan.identity)
                    .map_err(super::bulk_error)?;
                ep.enq = plan.enqueue;
                ep.pcs = plan.cycle;
                ep.isoch
                    .finish_stop(plan.identity)
                    .map_err(super::bulk_error)?;
            } else if plan.identity.stream != 0 {
                let streams = ep.streams.as_mut().ok_or(XhciError::CmdFailed(0xfa))?;
                streams
                    .owners
                    .validate_stop(plan.identity)
                    .map_err(super::bulk_error)?;
                let idx = plan.identity.stream as usize;
                streams.enq[idx] = plan.enqueue;
                streams.pcs[idx] = plan.cycle;
                streams
                    .owners
                    .finish_stop(plan.identity)
                    .map_err(super::bulk_error)?;
                // Stop Endpoint halted every stream; the siblings'
                // TDs are still queued on their rings and resume
                // when their doorbells ring again.
                resume = streams.owners.active_streams();
            } else {
                ep.bulk
                    .validate_stop(plan.identity)
                    .map_err(super::bulk_error)?;
                ep.enq = plan.enqueue;
                ep.pcs = plan.cycle;
                ep.bulk
                    .finish_stop(plan.identity)
                    .map_err(super::bulk_error)?;
            }
            d.endpoint_configuration = false;
            resume
        };
        for stream in resume {
            self.ring_slot_doorbell_stream(
                plan.identity.slot,
                u32::from(plan.identity.dci),
                stream,
            );
        }
        Ok(())
    }
    fn not_sent(&self, error: &XhciError) -> bool {
        // Of `submit_command_record`; waiting for the answer gives neither.
        matches!(error, XhciError::NotReady | XhciError::CmdRingFull)
    }
    fn release(&self, plan: &Plan) {
        let mut devices = self.devices.lock();
        let Some(d) = devices
            .get_mut(usize::from(plan.identity.slot))
            .and_then(Option::as_mut)
            .filter(|d| d.generation == plan.identity.generation)
        else {
            return;
        };
        let Some(ep) = d
            .eps
            .get_mut(usize::from(plan.identity.dci - 2))
            .and_then(Option::as_mut)
        else {
            return;
        };
        if ep.kind.is_isochronous() {
            // Nothing recovers a halted one.
            return;
        }
        let released = match ep.streams.as_mut().filter(|_| plan.identity.stream != 0) {
            Some(streams) => streams.owners.cancel_stop(plan.identity),
            None => ep.bulk.cancel_stop(plan.identity),
        };
        if released.is_ok() {
            d.endpoint_configuration = false;
        }
    }
}
