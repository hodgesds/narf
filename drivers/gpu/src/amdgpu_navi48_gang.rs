// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GC12 graphics+compute gangs. Linux amdgpu_cs_job_idx groups by entity,
//! the last IB chooses the leader, and amdgpu_job_run never replays a gang.
use super::*;
use crate::amdgpu_cs::{Ib, Submission, Submitter as Engine};
use crate::{amdgpu_ctx::Health, amdgpu_gfx12_queue as queues, amdgpu_vmid};
use narf_filesystem::FsError;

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
    pub vm: crate::amdgpu_vm::VmState,
    pub submission: Submission,
    pub health: Arc<Health>,
    pub deps: Vec<Arc<dyn narf_filesystem::DrmFence>>,
    pub pair: Pair,
    pub tickets: [u64; 2],
}
impl core::fmt::Debug for QueuedGang {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueuedGang")
            .field("tickets", &self.tickets)
            .field("leader", &self.pair.leader)
            .finish()
    }
}

/// The gang FIFO (Linux's scheduler queue for a gang entity): one
/// drainer serves it in order, so gangs emit in reservation order on
/// both rings. Mirrors `amdgpu_cs::SubmitQueue`'s drainer protocol.
#[derive(Debug)]
pub(super) struct GangQueue {
    jobs: narf_lib::sync::IrqSafeSpinLock<alloc::collections::VecDeque<QueuedGang>>,
    draining: core::sync::atomic::AtomicBool,
}
impl GangQueue {
    pub(super) const fn new() -> Self {
        Self {
            jobs: narf_lib::sync::IrqSafeSpinLock::new(alloc::collections::VecDeque::new()),
            draining: core::sync::atomic::AtomicBool::new(false),
        }
    }
    /// Push `job`; true when no drainer is serving and the caller must
    /// spawn one.
    pub(super) fn push(&self, job: QueuedGang) -> bool {
        let mut jobs = self.jobs.lock();
        jobs.push_back(job);
        !self
            .draining
            .swap(true, core::sync::atomic::Ordering::AcqRel)
    }
    pub(super) fn pop(&self) -> Option<QueuedGang> {
        self.jobs.lock().pop_front()
    }
    fn push_front(&self, job: QueuedGang) {
        self.jobs.lock().push_front(job);
    }
    /// Stand the drainer down; true only when provably empty.
    pub(super) fn stand_down(&self) -> bool {
        let jobs = self.jobs.lock();
        if jobs.is_empty() {
            self.draining
                .store(false, core::sync::atomic::Ordering::Release);
            true
        } else {
            false
        }
    }
}

/// A popped gang the drainer owns: dropping the drainer future before
/// emission puts the gang back at the head instead of losing it (and
/// stranding its reserved tickets). Disarm once emitted or failed.
pub(super) struct RequeueGangOnDrop<'a> {
    queue: &'a GangQueue,
    job: Option<QueuedGang>,
}
impl<'a> RequeueGangOnDrop<'a> {
    pub(super) fn new(queue: &'a GangQueue, job: QueuedGang) -> Self {
        Self {
            queue,
            job: Some(job),
        }
    }
    pub(super) fn job(&self) -> &QueuedGang {
        self.job
            .as_ref()
            .expect("a live guard always holds its gang")
    }
    pub(super) fn disarm(mut self) {
        self.job.take();
    }
}
impl Drop for RequeueGangOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            self.queue.push_front(job);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gang {
    tickets: [u64; 2],
    leader: u64,
}
#[derive(Default)]
pub(super) struct Ledger(Vec<Gang>);
impl Ledger {
    pub(super) fn new() -> Self {
        Self(Vec::new())
    }
    pub(super) fn busy(&self) -> bool {
        !self.0.is_empty()
    }
    fn reserve(&mut self) -> Result<(), FsError> {
        self.0.try_reserve(1).map_err(|_| FsError::OutOfMemory)
    }
    fn push(&mut self, tickets: [u64; 2], leader: usize) {
        self.0.push(Gang {
            tickets,
            leader: tickets[leader],
        });
    }
    /// A later fence of the same public leader context must not subsume an
    /// unfinished follower: syncobj/dma_resv may elide earlier context fences.
    fn predecessors(&self, ticket: u64) -> impl Iterator<Item = &Gang> {
        self.0.iter().filter(move |gang| {
            gang.leader >> 32 == ticket >> 32
                && (ticket as u32).wrapping_sub(gang.leader as u32) as i32 >= 0
        })
    }
    pub(super) fn done(&self, ticket: u64, retired: impl Fn(u64) -> bool) -> bool {
        retired(ticket)
            && self
                .predecessors(ticket)
                .all(|gang| gang.tickets.iter().copied().all(&retired))
    }
    pub(super) fn error(
        &self,
        ticket: u64,
        error: impl Fn(u64) -> Option<FsError>,
    ) -> Option<FsError> {
        self.predecessors(ticket)
            .flat_map(|gang| gang.tickets)
            .find_map(error)
    }
    pub(super) fn preserve_errors(
        &self,
        watches: &mut [crate::amdgpu_ring_watch::RingWatch; RINGS],
    ) {
        for gang in &self.0 {
            let error = gang
                .tickets
                .iter()
                .find_map(|&t| watches[(t >> 32) as usize].error(t as u32));
            if let Some(error) = error {
                watches[(gang.leader >> 32) as usize].fail_ticket(gang.leader as u32, error);
            }
        }
    }
    fn stop(&self, watches: &mut [crate::amdgpu_ring_watch::RingWatch; RINGS]) {
        self.preserve_errors(watches);
        for watch in watches.iter_mut() {
            watch.stop();
        }
        for gang in &self.0 {
            watches[(gang.leader >> 32) as usize]
                .fail_ticket(gang.leader as u32, FsError::Canceled);
        }
    }
    pub(super) fn retire(&mut self, retired: impl Fn(u64) -> bool) {
        self.0
            .retain(|gang| !gang.tickets.iter().copied().all(&retired));
    }
}
impl Submitter {
    pub(super) fn complete(&self, completed: [u32; RINGS], ticket: u64) -> bool {
        let gangs = self.gangs.lock();
        let watches = self.watch.lock();
        gangs.done(ticket, |t| ticket_retired(&watches, completed, t))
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
    pub(super) async fn drain_gangs(self: Arc<Self>) {
        loop {
            let Some(popped) = self.gang_queue.pop() else {
                if self.gang_queue.stand_down() {
                    return;
                }
                continue;
            };
            let guard = RequeueGangOnDrop::new(&self.gang_queue, popped);
            let job = guard.job();
            let tickets = job.tickets;
            let failed = if job.health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                job.health.mark_canceled();
                Some(FsError::Canceled)
            } else if let Some(error) = job.health.error() {
                Some(error)
            } else if let Err(error) =
                crate::amdgpu_cs::wait_deps(self.card, &job.deps, crate::amdgpu_cs::dep_deadline())
                    .await
            {
                Some(error)
            } else {
                // Pair is not Copy (its IB buckets are Vecs); rebuild the
                // buckets for the emit from the queued job's own copy by
                // cloning the small per-ring IB lists.
                let pair = Pair {
                    ibs: [job.pair.ibs[0].clone(), job.pair.ibs[1].clone()],
                    leader: job.pair.leader,
                };
                self.submit_gang(&job.vm, &job.submission, &job.health, pair, tickets)
                    .await
                    .err()
            };
            if let Some(error) = failed {
                self.fail_gang(tickets, error);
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
        health: &Arc<Health>,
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
            if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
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
            // The ring writes the user fence after the leader's job fence
            // when the slot is 8-byte aligned (a 64-bit RELEASE_MEM needs
            // it); otherwise the CPU fallback writes on retire. The
            // leader's ticket is already reserved above, so the packet
            // carries exactly the ticket the ioctl returns.
            if admitted {
                if let Some(address) = submission.user_fence_addr.filter(|&a| a % 8 == 0) {
                    jobs[pair.leader].user_fence = Some((address, tickets[pair.leader]));
                }
            }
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
            for ticket in tickets {
                vm.note_job(ticket);
            }
            if jobs[pair.leader].user_fence.is_some() {
                self.written.note(tickets[pair.leader]);
            }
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
