// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GC12 graphics+compute gangs. Linux amdgpu_cs_job_idx groups by entity,
//! the last IB chooses the leader, and amdgpu_job_run never replays a gang.
use super::*;
use crate::amdgpu_cs::{Ib, Submission, Submitter as Engine};
use crate::{amdgpu_ctx::Health, amdgpu_gfx12_queue as queues, amdgpu_vmid};
use narf_filesystem::FsError;
use narf_lib::tcb_arena::TcbArc;

pub(super) struct Pair {
    pub ibs: [Vec<Ib>; 2],
    pub leader: usize,
}
/// Classify without hardware writes, including before dependency waits and
/// BO promotion. A same-ring request retains its existing submit path.
pub(super) fn plan(engine: &dyn Engine, submission: &Submission) -> Result<Option<Pair>, FsError> {
    let first = submission.ibs.first().ok_or(FsError::InvalidData)?;
    let first_ring = engine
        .ring_for(first.ip_type, first.ip_instance, first.ring)
        .ok_or(FsError::Unsupported)?;
    let mut rings = Vec::new();
    rings
        .try_reserve(submission.ibs.len())
        .map_err(|_| FsError::OutOfMemory)?;
    for ib in &submission.ibs {
        let ring = engine
            .ring_for(ib.ip_type, ib.ip_instance, ib.ring)
            .ok_or(FsError::Unsupported)?;
        if matches!(ring, MEDIA_RING | JPEG_RING) && submission.user_fence.is_some() {
            return Err(FsError::InvalidData);
        }
        rings.push(ring);
    }
    if rings.iter().all(|&ring| ring == first_ring) {
        if submission.ibs.len() > queues::MAX_JOB_IBS {
            return Err(FsError::Unsupported);
        }
        return Ok(None);
    }
    if rings.iter().any(|&ring| ring > 1) {
        return Err(FsError::Unsupported);
    }
    let mut ibs = [Vec::new(), Vec::new()];
    for (ib, ring) in submission.ibs.iter().zip(&rings) {
        let bucket = &mut ibs[*ring as usize];
        if bucket.len() == queues::MAX_JOB_IBS {
            return Err(FsError::Unsupported);
        }
        bucket.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
        bucket.push(*ib);
    }
    Ok(Some(Pair {
        ibs,
        leader: *rings.last().ok_or(FsError::InvalidData)? as usize,
    }))
}
/// One gang waiting for the gang drainer: both constituent tickets were
/// reserved at queue time and the leader already returned to the ioctl,
/// exactly as a single-ring job's ticket is. The drainer waits the
/// dependencies and emits; the ioctl never waits for ring space.
pub(super) struct QueuedGang {
    pub order: crate::amdgpu_cs::LaneOrder,
    pub vm: crate::amdgpu_vm::VmState,
    pub submission: Submission,
    pub health: narf_lib::tcb_arena::TcbArc<Health>,
    pub deps: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
    pub update: Option<TcbArc<crate::amdgpu_vm::Update>>,
    pub pair: Pair,
    pub tickets: [u64; 2],
}
impl crate::amdgpu_cs::SchedJob for QueuedGang {
    fn health(&self) -> &narf_lib::tcb_arena::TcbArc<Health> {
        &self.health
    }
    fn deps(&self) -> &[TcbArc<dyn narf_filesystem::DrmFence>] {
        &self.deps
    }
    fn update(&self) -> Option<&crate::amdgpu_vm::Update> {
        self.update.as_deref()
    }
    fn order(&self) -> Option<&crate::amdgpu_cs::LaneOrder> {
        Some(&self.order)
    }
}
impl core::fmt::Debug for QueuedGang {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueuedGang")
            .field("tickets", &self.tickets)
            .field("leader", &self.pair.leader)
            .finish()
    }
}

/// One gang worker dispatches ready entities acquiring both engines.
pub(super) type GangQueue = crate::amdgpu_cs::SubmitQueue<QueuedGang>;

/// Look up the exact follower whose physical completion the leader covers.
#[derive(Default)]
pub(super) struct Ledger(hashbrown::HashMap<u64, u64, rustc_hash::FxBuildHasher>);
impl Ledger {
    pub(super) fn new() -> Self {
        Self::default()
    }
    pub(super) fn busy(&self) -> bool {
        !self.0.is_empty()
    }
    fn reserve(&mut self) -> Result<(), FsError> {
        self.0.try_reserve(1).map_err(|_| FsError::OutOfMemory)
    }
    fn push(&mut self, tickets: [u64; 2], leader: usize) {
        self.0.insert(tickets[leader], tickets[1 - leader]);
    }
    pub(super) fn done(&self, ticket: u64, retired: impl Fn(u64) -> bool) -> bool {
        retired(ticket)
            && self
                .0
                .get(&ticket)
                .is_none_or(|&follower| retired(follower))
    }
    /// Whether a gang led by `ticket` or an earlier one of its ring is left.
    pub(super) fn holds_up_to(&self, ticket: u64) -> bool {
        self.0.keys().any(|&leader| {
            leader >> 32 == ticket >> 32 && (ticket as u32).wrapping_sub(leader as u32) as i32 >= 0
        })
    }
    pub(super) fn error(
        &self,
        ticket: u64,
        error: impl Fn(u64) -> Option<FsError>,
    ) -> Option<FsError> {
        let &follower = self.0.get(&ticket)?;
        error(ticket).or_else(|| error(follower))
    }
    pub(super) fn preserve_errors(
        &self,
        watches: &mut [crate::amdgpu_ring_watch::RingWatch; RINGS],
    ) {
        for (&leader, &follower) in &self.0 {
            let error = [leader, follower]
                .iter()
                .find_map(|&t| watches[(t >> 32) as usize].error(t as u32));
            if let Some(error) = error {
                watches[(leader >> 32) as usize].fail_ticket(leader as u32, error);
            }
        }
    }
    fn stop(&self, watches: &mut [crate::amdgpu_ring_watch::RingWatch; RINGS]) {
        self.preserve_errors(watches);
        for watch in watches.iter_mut() {
            watch.stop();
        }
        for &leader in self.0.keys() {
            watches[(leader >> 32) as usize].fail_ticket(leader as u32, FsError::Canceled);
        }
    }
    pub(super) fn retire(&mut self, retired: impl Fn(u64) -> bool) {
        self.0
            .retain(|&leader, follower| !(retired(leader) && retired(*follower)));
    }
}
impl Submitter {
    pub(super) fn complete(&self, completed: [u32; RINGS], ticket: u64) -> bool {
        let gangs = self.gangs.lock();
        let watches = self.watch.lock();
        gangs.done(ticket, |t| ticket_retired(&watches, completed, t))
    }
    /// `Submitter::gone`: complete, or never emitted with neither a job nor
    /// a gang before it left on its ring.
    pub(super) fn complete_or_past(&self, completed: [u32; RINGS], ticket: u64) -> bool {
        let gangs = self.gangs.lock();
        let watches = self.watch.lock();
        gangs.done(ticket, |t| ticket_retired(&watches, completed, t))
            || (ticket_past(&watches, ticket) && !gangs.holds_up_to(ticket))
    }
    /// Stop every ledger and persist errors for already-finished leaders.
    /// A failed constituent is never replayed independently of its peer.
    pub(super) fn stop_all(&self) {
        {
            let gangs = self.gangs.lock();
            let mut watches = self.watch.lock();
            gangs.stop(&mut watches);
        }
    }
    /// A queued gang failed before emission: record the error on both
    /// constituent tickets and abandon their reservations, so waiters
    /// see the failure and the next publication does not consume them.
    pub(super) fn fail_gang(&self, tickets: [u64; 2], error: FsError) {
        let mut watches = self.watch.lock();
        for (ring, ticket) in tickets.iter().enumerate() {
            watches[ring].fail_ticket(*ticket as u32, error);
            watches[ring].unreserve(*ticket as u32);
        }
    }
    /// Serve the gang queue until it empties: wait each gang's
    /// dependencies (bounded, as the single-ring drainers do), emit it,
    /// and record any pre-emission failure on both tickets.
    pub(super) async fn drain_gangs(this: narf_lib::tcb_arena::TcbArc<Self>) {
        loop {
            let Some((guard, ready)) = this.gang_queue.next(this.card).await else {
                return;
            };
            let job = guard.job();
            let tickets = job.tickets;
            let failed = if job.health.lost_vram() {
                job.health.mark_canceled();
                Some(FsError::Canceled)
            } else if let Some(error) = job.health.error() {
                Some(error)
            } else if let Err(error) = ready {
                Some(error)
            } else {
                // Pair is not Copy (its IB buckets are Vecs); rebuild the
                // buckets for the emit from the queued job's own copy by
                // cloning the small per-ring IB lists.
                let pair = Pair {
                    ibs: [job.pair.ibs[0].clone(), job.pair.ibs[1].clone()],
                    leader: job.pair.leader,
                };
                this.submit_gang(&job.vm, &job.submission, &job.health, pair, tickets)
                    .await
                    .err()
            };
            if let Some(error) = failed {
                this.fail_gang(tickets, error);
            }
            guard.disarm();
        }
    }
    pub(super) fn abort_gangs(&self, reason: &'static str) {
        self.stop_all();
        self.request_device_recovery(reason);
    }
    /// Emit one queued gang whose constituent `tickets` were reserved at
    /// queue time. Runs in the gang drainer, never the ioctl: Busy
    /// (VMID unavailable, full ring) parks on the fence change sequence
    /// instead of serializing the submitting CPU behind the GPU. An
    /// error is pre-publication only; the caller records it on both
    /// tickets. A publication failure keeps the accepted receipt, as
    /// before.
    pub(super) async fn submit_gang(
        &self,
        vm: &crate::amdgpu_vm::VmState,
        submission: &Submission,
        health: &narf_lib::tcb_arena::TcbArc<Health>,
        pair: Pair,
        tickets: [u64; 2],
    ) -> Result<(), FsError> {
        if vm.geometry() != crate::amdgpu_vm::Geometry::GMC12 {
            return Err(FsError::InvalidData);
        }
        let pd_addr = vm.root_pde().ok_or(FsError::InvalidData)?;
        let pasid = vm.pasid().ok_or(FsError::NoSpace)?;
        let entity = (vm.owner(), submission.ctx_id);
        let requests = core::array::from_fn::<_, 2, _>(|ring| amdgpu_vmid::GrabRequest {
            owner: vm.owner(),
            pd_addr,
            tlb_seq: vm.tlb_seq(),
            pasid,
            ring: ring as u32,
        });
        if pair.leader > 1 {
            return Err(FsError::InvalidData);
        }
        let make_job = |ring: usize| {
            let ibs = &pair.ibs[ring];
            if ibs.is_empty() || ibs.len() > queues::MAX_JOB_IBS {
                return Err(FsError::InvalidData);
            }
            let mut addresses = [(0, 0); queues::MAX_JOB_IBS];
            for (slot, ib) in addresses.iter_mut().zip(ibs) {
                *slot = (crate::amdgpu_vm::sign_extend(ib.va_start), ib.length_dw);
            }
            queues::Job::new(0, pasid, pd_addr, &addresses[..ibs.len()]).ok_or(FsError::InvalidData)
        };
        let mut jobs = [make_job(0)?, make_job(1)?];
        let order = if pair.leader == 0 { [1, 0] } else { [0, 1] };
        let deadline =
            narf_time::monotonic_ns().saturating_add(crate::amdgpu_ring_watch::JOB_TIMEOUT_NS);
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            // Sample progress WITHOUT the owner: a stale sample is
            // conservative for VMID reuse, and a fence sample on these
            // rings must never block another ring's emit.
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            let done = |t| self.complete(completed, t);
            let (_gc, mut owner) = super::gc_owner().await?;
            let boot = owner.as_mut().ok_or(FsError::NoDevice)?;
            if *READ_GENERATION.lock() != self.generation
                || crate::amdgpu_navi48_interrupts::blocked()
            {
                return Err(FsError::NoDevice);
            }
            if health.lost_vram() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = health.error() {
                return Err(error);
            }
            {
                let watches = self.watch.lock();
                for watch in &watches[..2] {
                    if let Some(error) = watch.refusing() {
                        return Err(error);
                    }
                }
            }
            // A partial publication must be able to stop every ledger
            // and persist completed leaders without allocating afterward.
            let error_slots = self.gangs.lock().0.len() + 1;
            {
                let mut watches = self.watch.lock();
                for watch in watches.iter_mut() {
                    watch.reserve_errors(error_slots)?;
                }
            }
            // Private tentative VMID state; a refusal never changes live
            // grants or LUT/flush ordering. Concurrent GC12 flushes of the
            // same root/PASID follow normal VmidManager rules on each ring.
            let mut vmids = self.vmids.lock().clone();
            let mut admitted = true;
            for ring in order {
                let Some(grant) = vmids.grab(requests[ring], &done) else {
                    admitted = false;
                    break;
                };
                jobs[ring].vmid = grant.vmid;
                jobs[ring].flush = grant.needs_flush;
                jobs[ring].map_pasid = grant.map_pasid;
                jobs[ring].ctx_switch = *self.contexts[ring].lock() != entity;
                jobs[ring].mem_sync =
                    pair.ibs[ring][0].flags & crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC != 0;
                vmids.commit(requests[ring], grant, tickets[ring]);
            }
            let buffer = submission.fence_buffer.as_ref();
            let writes = match crate::amdgpu_gart::writes(self.card, buffer, tickets[pair.leader]) {
                // Running jobs use every entry: wait, as for a VMID.
                Err(FsError::OutOfMemory) => {
                    admitted = false;
                    Default::default()
                }
                writes => writes?,
            };
            // amdgpu_cs_pass1: the user fence is the leader's.
            jobs[pair.leader].user_fence = writes.user_fence;
            jobs[pair.leader].gart_flush = writes.flush;
            let prepared = if admitted {
                // SAFETY: OWNER excludes every queue publisher/reset; both
                // jobs use this retained client's root and PASID grants.
                unsafe { boot.prepare_client_gang(jobs) }
            } else {
                Err(queues::Error::Busy)
            };
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(queues::Error::Busy) => {
                    drop(owner);
                    if narf_time::monotonic_ns() >= deadline {
                        return Err(FsError::Busy);
                    }
                    // Park until a completion notify (the interrupt
                    // worker) or the old 100 us retry cap, whichever is
                    // first; the reserved tickets are kept across retries
                    // so ticket order is reservation order.
                    let cap = deadline.min(narf_time::monotonic_ns().saturating_add(100_000));
                    crate::amdgpu_fence_navi22::wait_change(observed, cap).await;
                    continue;
                }
                Err(queues::Error::Invalid) => {
                    return Err(FsError::InvalidData);
                }
                Err(_) => {
                    return Err(FsError::NoDevice);
                }
            };
            self.gangs.lock().reserve()?;
            let physical = prepared.sequences();
            // Register every receipt and the aggregate before the FIRST
            // possible WPTR write. No await separates receipts from publication.
            {
                let mut watches = self.watch.lock();
                for ring in order {
                    let seq = watches[ring].submitted(
                        tickets[ring] as u32,
                        physical[ring],
                        jobs[ring],
                        health.clone(),
                        narf_time::monotonic_ns(),
                    );
                    debug_assert_eq!(u64::from(ring as u32) << 32 | u64::from(seq), tickets[ring]);
                }
            }
            self.gangs.lock().push(tickets, pair.leader);
            if writes.flush.is_some() {
                crate::amdgpu_gart::settle_after(self.card, tickets[pair.leader]);
            }
            // The leader receipt covers both physical jobs through the gang ledger.
            *self.vmids.lock() = vmids;
            for context in self.contexts[..2].iter() {
                *context.lock() = entity;
            }
            // SAFETY: both consumers were admitted, all bytes/metadata are
            // prepared, and every constituent owns durable lifetime receipts.
            if unsafe { boot.publish_client_gang(prepared, PIPES[pair.leader]) }.is_err() {
                self.abort_gangs("uncertain GC12 gang publication");
                // Asynchronous device error, with the accepted aggregate
                // receipt. Generic CS must still attach BO/syncobj fences.
            }
            return Ok(());
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_gang_tests.rs"]
mod tests;
