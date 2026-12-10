// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! API completion and physical retirement are separate on the native RDNA2
//! queues. Only observed writebacks can retire memory; reset/loss errors
//! wake clients while every unconfirmed resource remains quarantined.
//!
//! A job queued behind its dependencies has a scheduler ticket but no
//! hardware fence yet: it can neither complete nor hang a ring until the
//! drainer publishes it, and a job that fails before emission never
//! retires (its ticket may pass the ring's completion watermark, but it
//! never ran).
use super::{ring_index, RING_IDS};
use crate::amdgpu_ctx::Health;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use narf_filesystem::FsError;

/// Signal times kept: the latest jobs' (ticket, ns). Older jobs' fences
/// fall back to the time a reader first saw them signalled.
const SIGNAL_TIMES: usize = 256; // linux: n/a (NARF bound on recorded fence timestamps)

#[derive(Debug)]
pub(super) struct Jobs {
    epoch: u64,
    completed: [u32; RING_IDS],
    /// The highest scheduler ticket observed complete per ring id. Rings
    /// complete in scheduler order, so a ticket at or below the watermark
    /// is done even after it left `pending`.
    done_ticket: [u32; RING_IDS],
    pub terminal: Option<FsError>,
    /// (scheduler ticket, hardware fence once emitted — `None` while the
    /// job is queued — context health, VMID the job ran in; 0 when not
    /// recorded).
    pending: Vec<(u64, Option<u64>, Arc<Health>, u8)>,
    /// Jobs a recovery failed while the submitter carried on, with their
    /// hardware fence (`None` for a job that failed before emission, which
    /// never ran) and their error, kept after they retire. Bounded: the
    /// oldest entries go first.
    failed: Vec<(u64, Option<u64>, FsError)>,
    /// Sequences a VCN engine reset force-completed, per ring id: after
    /// the first, up to the second (`cancel`). They end with `-ECANCELED`.
    cancelled: Vec<(usize, u32, u32)>,
    /// Jobs whose timeout was suspended (`time_out`): `-ETIME` once done.
    timed_out: Vec<u64>,
    /// When each recently completed job was first seen complete
    /// (`dma_fence_signal_timestamp` from `amdgpu_fence_process`), oldest
    /// first, at most `SIGNAL_TIMES`.
    signalled_at: VecDeque<(u64, u64)>,
}
/// How many recovered jobs keep their error after they retire.
const FAILED_KEPT: usize = 64; // linux: n/a (NARF bound)

/// The ticket's ring id (the low four bits of its ring index).
fn ring_id(ticket: u64) -> usize {
    ((ticket >> 32) as u32 & 15) as usize
}
/// Whether `ticket` of `epoch` is one of the sequences an engine reset
/// force-completed on a ring: (ring id, after, up to).
fn forced(epoch: u64, (ring, after, upto): (usize, u32, u32), ticket: u64) -> bool {
    use crate::amdgpu_fence_navi22::signaled;
    let seq = ticket as u32;
    (ticket >> 32) as u32 & !15 == ring_index(epoch, 0)
        && ring_id(ticket) == ring
        && signaled(upto, seq)
        && !signaled(after, seq)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn ticket(epoch: u64, ring: usize, seq: u32) -> u64 {
        u64::from(ring_index(epoch, ring)) << 32 | u64::from(seq)
    }
    fn rdna2_failed_jobs_signal_without_retiring_memory() -> TestResult {
        let mut jobs = Jobs::new(13);
        let done = ticket(13, 0, 5);
        let pending = ticket(13, 1, 9);
        jobs.queued(done, &Arc::new(Health::default()));
        jobs.published(done, done, 0);
        let health = Arc::new(Health::default());
        jobs.queued(pending, &health);
        jobs.published(pending, pending, 0);
        let mut completed = [0; RING_IDS];
        completed[0] = 5;
        jobs.observe(completed);
        jobs.finish(FsError::Canceled);
        assert!(jobs.retired(done));
        assert_eq!(jobs.error(done), None);
        assert!(!jobs.retired(pending));
        assert_eq!(jobs.error(pending), Some(FsError::Canceled));
        assert_eq!(health.error(), Some(FsError::Canceled));
        completed[1] = 9;
        jobs.observe(completed);
        assert!(!jobs.retired(pending));
        jobs.finish(FsError::NoDevice);
        assert_eq!(jobs.error(pending), Some(FsError::NoDevice));
        assert_eq!(jobs.error(done), None);
        assert!(!jobs.retired(ticket(12, 0, 5)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_failed_jobs_signal_without_retiring_memory
    );
    fn rdna2_hang_preserves_guilt_and_late_publication_errors() -> TestResult {
        let mut jobs = Jobs::new(3);
        for (ring, seq) in [(1, 3), (1, 4), (0, 8)] {
            let t = ticket(3, ring, seq);
            jobs.queued(t, &Arc::new(Health::default()));
            jobs.published(t, t, 0);
        }
        jobs.hang(1);
        assert_eq!(jobs.error(ticket(3, 1, 3)), Some(FsError::TimedOut));
        assert_eq!(jobs.error(ticket(3, 1, 4)), Some(FsError::Canceled));
        assert_eq!(jobs.error(ticket(3, 0, 8)), Some(FsError::Canceled));
        jobs.finish(FsError::Canceled);
        assert_eq!(jobs.error(ticket(3, 1, 3)), Some(FsError::TimedOut));
        let late = Arc::new(Health::default());
        let late_ticket = ticket(3, 0, 9);
        jobs.queued(late_ticket, &late);
        jobs.published(late_ticket, late_ticket, 0);
        assert_eq!(late.error(), Some(FsError::Canceled));
        assert!(!jobs.retired(ticket(3, 0, 9)));
        let mut wrap = Jobs::new(3);
        let mut completed = [0; RING_IDS];
        completed[0] = u32::MAX - 1;
        wrap.observe(completed);
        let max = ticket(3, 0, u32::MAX);
        wrap.queued(max, &Arc::new(Health::default()));
        wrap.published(max, max, 0);
        let zero = ticket(3, 0, 0);
        wrap.queued(zero, &Arc::new(Health::default()));
        wrap.published(zero, zero, 0);
        completed[0] = 0;
        wrap.observe(completed);
        wrap.finish(FsError::Canceled);
        assert!(wrap.retired(ticket(3, 0, u32::MAX)) && wrap.retired(ticket(3, 0, 0)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_hang_preserves_guilt_and_late_publication_errors
    );
    /// A recovered hang (soft recovery, queue reset) fails the timed-out job
    /// alone, whose error outlives its retirement; the ledger stays open.
    fn rdna2_recovered_hang_fails_only_the_timed_out_job() -> TestResult {
        let mut jobs = Jobs::new(5);
        let (guilty, behind, other) = (
            Arc::new(Health::default()),
            Arc::new(Health::default()),
            Arc::new(Health::default()),
        );
        for (t, h, vmid) in [
            (ticket(5, 0, 7), &guilty, 3),
            (ticket(5, 0, 8), &behind, 4),
            (ticket(5, 1, 2), &other, 5),
        ] {
            jobs.queued(t, h);
            jobs.published(t, t, vmid);
        }
        if jobs.oldest(0) != Some((ticket(5, 0, 7), 3)) || jobs.oldest(2).is_some() {
            return TestResult::Fail("oldest job on a ring");
        }
        jobs.recovered(ticket(5, 0, 7));
        let mut completed = [0; RING_IDS];
        (completed[0], completed[1]) = (8, 2);
        jobs.observe(completed);
        if jobs.terminal.is_some()
            || jobs.error(ticket(5, 0, 7)) != Some(FsError::TimedOut)
            || guilty.error() != Some(FsError::TimedOut)
            || !jobs.retired(ticket(5, 0, 7))
            || jobs.error(ticket(5, 0, 8)).is_some()
            || behind.error().is_some()
            || jobs.error(ticket(5, 1, 2)).is_some()
            || other.error().is_some()
        {
            return TestResult::Fail("recovery failed more than the timed-out job");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_recovered_hang_fails_only_the_timed_out_job
    );
    /// A queue reset fails the timed-out job (`TimedOut`, context guilty) and
    /// cancels the jobs behind it on that ring without poisoning their
    /// contexts; other rings and the ledger carry on.
    fn rdna2_queue_reset_cancels_the_ring_behind_the_guilty_job() -> TestResult {
        let mut jobs = Jobs::new(6);
        let (guilty, behind, other) = (
            Arc::new(Health::default()),
            Arc::new(Health::default()),
            Arc::new(Health::default()),
        );
        for (t, h, vmid) in [
            (ticket(6, 1, 4), &guilty, 2),
            (ticket(6, 1, 5), &behind, 3),
            (ticket(6, 0, 9), &other, 4),
        ] {
            jobs.queued(t, h);
            jobs.published(t, t, vmid);
        }
        jobs.reset(1, ticket(6, 1, 4));
        let mut completed = [0; RING_IDS];
        (completed[0], completed[1]) = (9, 5);
        jobs.observe(completed);
        if jobs.terminal.is_some()
            || jobs.error(ticket(6, 1, 4)) != Some(FsError::TimedOut)
            || guilty.error() != Some(FsError::TimedOut)
            || jobs.error(ticket(6, 1, 5)) != Some(FsError::Canceled)
            || behind.error().is_some()
            || jobs.error(ticket(6, 0, 9)).is_some()
            || other.error().is_some()
            || !jobs.retired(ticket(6, 1, 5))
        {
            return TestResult::Fail("queue reset failed the wrong jobs");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_queue_reset_cancels_the_ring_behind_the_guilty_job
    );
    /// `amdgpu_vcn_reset_engine` force-completes every unsignalled fence of
    /// the reset instance's rings with `-ECANCELED`
    /// (`amdgpu_fence_driver_force_completion`), the timed-out job's
    /// included; nothing is re-emitted and no context is made guilty. The
    /// error stays with each cancelled job after its fence was forced (the
    /// memory retires), other rings are untouched, and the ring serves new
    /// jobs.
    fn rdna2_vcn_engine_reset_cancels_its_outstanding_jobs() -> TestResult {
        let mut jobs = Jobs::new(6);
        let tickets = [
            ticket(6, 0, 7), // GFX
            ticket(6, 4, 3), // VCN decode, the timed-out job
            ticket(6, 4, 4), // VCN decode, queued behind it
            ticket(6, 5, 9), // VCN encode 0
            ticket(6, 7, 2), // JPEG
        ];
        let health: Vec<Arc<Health>> = tickets.iter().map(|_| Arc::default()).collect();
        for (t, h) in tickets.iter().zip(&health) {
            jobs.queued(*t, h);
            jobs.published(*t, *t, 0);
        }
        jobs.cancel(4, 2, 4);
        jobs.cancel(5, 8, 9);
        let canceled = Some(FsError::Canceled);
        let errors: Vec<_> = tickets.iter().map(|t| jobs.error(*t)).collect();
        if errors != [None, canceled, canceled, canceled, None]
            || health[1..4].iter().any(|h| h.error() != canceled)
            || health[0].error().is_some()
            || health[4].error().is_some()
            || jobs.terminal.is_some()
        {
            return TestResult::Fail("an engine reset did not cancel exactly its outstanding jobs");
        }
        // The forced fences land: the memory retires, the errors remain.
        let mut completed = [0; RING_IDS];
        completed[4] = 4;
        completed[5] = 9;
        jobs.observe(completed);
        if !jobs.retired(tickets[1]) || jobs.error(tickets[1]) != canceled {
            return TestResult::Fail("a force-completed job lost its error");
        }
        // The reset ring takes and completes new work.
        let new = ticket(6, 4, 5);
        jobs.queued(new, &Arc::default());
        jobs.published(new, new, 0);
        completed[4] = 5;
        jobs.observe(completed);
        if jobs.error(ticket(6, 4, 5)).is_some() || !jobs.retired(ticket(6, 4, 5)) {
            return TestResult::Fail("the reset ring does not serve new jobs");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-tdr/media",
        rdna2_vcn_engine_reset_cancels_its_outstanding_jobs
    );
    /// With no reset to follow, `amdgpu_job_timedout` sets `-ETIME` on the
    /// job's fence and suspends the timeout: the job stays outstanding
    /// (its waiter keeps waiting) and reports `-ETIME` only if its fence
    /// ever lands; its context's next submission fails
    /// (`drm_sched_entity_error`). Nothing else changes.
    fn rdna2_suspended_media_timeout_keeps_the_job_waiting() -> TestResult {
        let mut jobs = Jobs::new(6);
        let (late, other) = (ticket(6, 4, 3), ticket(6, 4, 4));
        let health = Arc::new(Health::default());
        jobs.queued(late, &health);
        jobs.published(late, late, 0);
        jobs.queued(other, &Arc::default());
        jobs.published(other, other, 0);
        jobs.time_out(4);
        if jobs.error(late).is_some()
            || jobs.error(other).is_some()
            || jobs.terminal.is_some()
            || health.error() != Some(FsError::TimedOut)
        {
            return TestResult::Fail("a suspended timeout ended or failed outstanding work");
        }
        let mut completed = [0; RING_IDS];
        completed[4] = 4;
        jobs.observe(completed);
        if jobs.error(late) != Some(FsError::TimedOut) || jobs.error(other).is_some() {
            return TestResult::Fail("a late fence did not report -ETIME on the timed-out job");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-tdr/media",
        rdna2_suspended_media_timeout_keeps_the_job_waiting
    );
    /// A single ring's interrupt completes only that ring's jobs: the
    /// other rings' cached sequences and pending jobs are untouched, and a
    /// stale sample never steps a ring back.
    fn rdna2_observe_ring_completes_only_that_ring() -> TestResult {
        let mut jobs = Jobs::new(7);
        let (gfx, sdma, other) = (ticket(7, 0, 5), ticket(7, 2, 3), ticket(7, 1, 9));
        for t in [gfx, sdma, other] {
            jobs.queued(t, &Arc::default());
            jobs.published(t, t, 0);
        }
        jobs.observe_ring(0, 5);
        if !jobs.retired(gfx) || jobs.retired(sdma) || jobs.retired(other) {
            return TestResult::Fail("a GFX IRQ retired another ring's job");
        }
        if jobs.completed() != [5, 0, 0, 0, 0, 0, 0, 0, 0, 0] {
            return TestResult::Fail("a GFX IRQ moved another ring's cached sequence");
        }
        // Stale: an older SDMA sample leaves the ring at 0, then a fresh
        // one completes it without touching GFX.
        jobs.observe_ring(2, 0);
        if jobs.retired(sdma) {
            return TestResult::Fail("a stale sample completed a job");
        }
        jobs.observe_ring(2, 3);
        if !jobs.retired(sdma) || !jobs.retired(gfx) || jobs.retired(other) {
            return TestResult::Fail("an SDMA IRQ did not complete exactly its ring");
        }
        if jobs.signal_time(gfx).is_none() || jobs.signal_time(sdma).is_none() {
            return TestResult::Fail("a per-ring observation did not stamp signal times");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_observe_ring_completes_only_that_ring
    );
    /// `amdgpu_fence_process` signals a job's fence when the engine's fence
    /// processing first sees its sequence written, and
    /// `dma_fence_signal_timestamp` records that instant: the job's
    /// `dma_fence.timestamp`, the same however late a client asks for it.
    /// A pending job has none; a ticket of another recovery epoch has none.
    fn rdna2_jobs_record_their_signal_time() -> TestResult {
        let mut jobs = Jobs::new(21);
        let (first, media) = (ticket(21, 0, 5), ticket(21, 4, 2));
        jobs.queued(first, &Arc::default());
        jobs.published(first, first, 0);
        jobs.queued(media, &Arc::default());
        jobs.published(media, media, 0);
        if jobs.signal_time(first).is_some() || jobs.signal_time(media).is_some() {
            return TestResult::Fail("a pending job has a signal time");
        }
        let mut completed = [0; RING_IDS];
        completed[0] = 5;
        let before = narf_time::wall::monotonic_ns();
        jobs.observe(completed);
        let after = narf_time::wall::monotonic_ns();
        let Some(at) = jobs.signal_time(first) else {
            return TestResult::Fail("a completed job has no signal time");
        };
        if at < before || at > after || jobs.signal_time(media).is_some() {
            return TestResult::Fail("the signal time is not the observation that completed it");
        }
        // Later samples neither move it nor stamp what they did not complete.
        jobs.observe(completed);
        completed[4] = 2;
        jobs.observe(completed);
        if jobs.signal_time(first) != Some(at)
            || jobs.signal_time(media).is_none_or(|media| media < at)
            || jobs.signal_time(ticket(20, 0, 5)).is_some()
        {
            return TestResult::Fail("signal times moved or crossed epochs");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-time",
        rdna2_jobs_record_their_signal_time
    );
    /// A queued job has no hardware fence: it neither retires nor blames
    /// a timeout, however far the ring's completions advance; publishing
    /// it makes it a normal job, and a job that fails before emission
    /// reports its error without retiring.
    fn rdna2_queued_jobs_wait_for_publication() -> TestResult {
        let mut jobs = Jobs::new(9);
        let (queued, running) = (ticket(9, 0, 3), ticket(9, 0, 4));
        jobs.queued(queued, &Arc::new(Health::default()));
        jobs.queued(running, &Arc::default());
        jobs.published(running, running, 0);
        // The ring's completed sequence must actually pass the tickets:
        // under wrap-safe comparison `u32::MAX` sits just before 0, not
        // past every fence, so it would signal none of them. The largest
        // published hardware fence here is sequence 7.
        let mut completed = [0; RING_IDS];
        completed[0] = 7;
        jobs.observe(completed);
        if !jobs.retired(running) || jobs.retired(queued) || jobs.oldest(0).is_some() {
            return TestResult::Fail("a queued job retired or was blamed for a timeout");
        }
        jobs.published(queued, ticket(9, 0, 7), 0);
        jobs.observe(completed);
        if !jobs.retired(queued) || jobs.error(queued).is_some() {
            return TestResult::Fail("a published job did not complete");
        }
        let failed = ticket(9, 0, 5);
        jobs.queued(failed, &Arc::default());
        jobs.fail_queued(failed, FsError::TimedOut);
        if jobs.error(failed) != Some(FsError::TimedOut) || jobs.retired(failed) {
            return TestResult::Fail("a failed queued job kept no error or retired");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_queued_jobs_wait_for_publication
    );
}
impl Jobs {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            completed: [0; RING_IDS],
            done_ticket: [0; RING_IDS],
            terminal: None,
            pending: Vec::new(),
            failed: Vec::new(),
            cancelled: Vec::new(),
            timed_out: Vec::new(),
            signalled_at: VecDeque::new(),
        }
    }
    /// Whether the job's hardware fence passed (or an older scheduler
    /// ticket's completion already subsumed it: rings complete in
    /// scheduler order, so the watermark answers for jobs that already
    /// left `pending`). A queued job has no hardware fence and never
    /// retires; a job that failed before emission never retires either,
    /// however far the watermark advanced past its ticket; a ticket of
    /// another epoch never retires here.
    pub fn retired(&self, ticket: u64) -> bool {
        let ring = (ticket >> 32) as u32;
        if ring & !15 != ring_index(self.epoch, 0) {
            return false;
        }
        if self
            .failed
            .iter()
            .find(|(t, _, _)| *t == ticket)
            .is_some_and(|(_, hw, _)| hw.is_none())
        {
            return false;
        }
        if self
            .pending
            .iter()
            .find(|(t, _, _, _)| *t == ticket)
            .is_some_and(|(_, hw, _, _)| hw.is_none())
        {
            return false;
        }
        let id = (ring & 15) as usize;
        if (ticket as u32).wrapping_sub(self.done_ticket[id]) as i32 <= 0 {
            return true;
        }
        self.hw(ticket).is_some_and(|hw| {
            self.completed
                .get(id)
                .is_some_and(|&done| crate::amdgpu_fence_navi22::signaled(done, hw as u32))
        })
    }
    /// The hardware fence of a queued-or-running job, if it was emitted.
    pub fn hw(&self, ticket: u64) -> Option<u64> {
        self.pending
            .iter()
            .find(|(t, _, _, _)| *t == ticket)
            .and_then(|(_, hw, _, _)| *hw)
    }
    /// Each ring's last observed completed sequence: the per-ring fence
    /// cache. Readers use it without touching the device; only a sample
    /// that proves more (or a fresh `observe`) moves a ring forward.
    pub fn completed(&self) -> [u32; RING_IDS] {
        self.completed
    }
    /// `observe` for one ring only, as `amdgpu_fence_process` runs it from
    /// that ring's interrupt: adopt `seq` when it is at or past the cached
    /// value (a stale sample never steps a ring back), retire that ring's
    /// newly completed jobs and stamp their signal times. Other rings'
    /// cached sequences — and their pending jobs — are untouched, so one
    /// ring's IRQ never re-samples or retires another's work.
    /// Queued jobs have no hardware fence yet and never complete here.
    pub fn observe_ring(&mut self, ring: usize, seq: u32) {
        if self.terminal.is_some() {
            return;
        }
        let Some(done) = self.completed.get_mut(ring) else {
            return;
        };
        if !crate::amdgpu_fence_navi22::signaled(seq, *done) {
            return;
        }
        *done = seq;
        let completed = self.completed;
        let epoch = self.epoch;
        let now = narf_time::wall::monotonic_ns().max(1);
        let done: Vec<(u64, u64)> = self
            .pending
            .iter()
            .filter_map(|(ticket, hw, _, _)| match hw {
                Some(hw) if ring_id(*ticket) == ring && super::job_done(epoch, completed, *hw) => {
                    Some((*ticket, *hw))
                }
                _ => None,
            })
            .collect();
        for (ticket, hw) in &done {
            let id = ring_id(*ticket);
            self.done_ticket[id] = *ticket as u32;
            // A job whose fence was force-completed by an engine reset
            // keeps its error after its hardware ticket is forgotten.
            if self.cancelled.iter().any(|&r| forced(epoch, r, *hw)) {
                self.fail(*ticket, FsError::Canceled);
            }
            if self.signalled_at.len() == SIGNAL_TIMES {
                self.signalled_at.pop_front();
            }
            self.signalled_at.push_back((*ticket, now));
        }
        self.pending
            .retain(|(ticket, _, _, _)| !done.iter().any(|(t, _)| t == ticket));
    }
    pub fn observe(&mut self, completed: [u32; RING_IDS]) {
        if self.terminal.is_some() {
            return;
        }
        self.completed = completed;
        let epoch = self.epoch;
        // amdgpu_fence_process: every job this sample completes signals now.
        // Queued jobs have no hardware fence yet and never complete here.
        let now = narf_time::wall::monotonic_ns().max(1);
        let done: Vec<(u64, u64)> = self
            .pending
            .iter()
            .filter_map(|(ticket, hw, _, _)| match hw {
                Some(hw) if super::job_done(epoch, completed, *hw) => Some((*ticket, *hw)),
                _ => None,
            })
            .collect();
        for (ticket, hw) in &done {
            let id = ring_id(*ticket);
            self.done_ticket[id] = *ticket as u32;
            // A job whose fence was force-completed by an engine reset
            // keeps its error after its hardware ticket is forgotten.
            if self.cancelled.iter().any(|&r| forced(epoch, r, *hw)) {
                self.fail(*ticket, FsError::Canceled);
            }
            if self.signalled_at.len() == SIGNAL_TIMES {
                self.signalled_at.pop_front();
            }
            self.signalled_at.push_back((*ticket, now));
        }
        self.pending
            .retain(|(ticket, _, _, _)| !done.iter().any(|(t, _)| t == ticket));
    }
    /// A job queued behind its dependencies, before its hardware fence
    /// exists: its scheduler ticket is already handed out, so waiters and
    /// the hang detector must find it, but nothing may treat it as running.
    /// A job registered after the ledger went terminal never runs: its
    /// context is canceled at once, as `emitted` did before the
    /// queued/published split. Submissions check `terminal` first, so this
    /// only fires for a late registration.
    pub fn queued(&mut self, ticket: u64, health: &Arc<Health>) {
        if self.terminal.is_some() {
            health.mark_canceled();
        }
        self.pending.push((ticket, None, health.clone(), 0));
    }
    /// The queued job was emitted with hardware fence `hw` on VMID `vmid`.
    pub fn published(&mut self, ticket: u64, hw: u64, vmid: u8) {
        if let Some(entry) = self.pending.iter_mut().find(|(t, _, _, _)| *t == ticket) {
            entry.1 = Some(hw);
            entry.3 = vmid;
        }
    }
    /// A queued job failed before emission (its dependencies never
    /// signalled, or its context died): record the error and drop the
    /// ledger entry, so no later sample treats it as a running job. The
    /// entry keeps no hardware fence, so it never retires — but note the
    /// bound: once `FAILED_KEPT` later failures evict it, the watermark
    /// may retire it, and a user-fence hold still deferred for it would
    /// then be written. That needs a failed job with a user fence followed
    /// by that many later failures; the client already knows it failed
    /// from `WAIT_CS`.
    pub fn fail_queued(&mut self, ticket: u64, error: FsError) {
        self.pending.retain(|(t, _, _, _)| *t != ticket);
        self.fail(ticket, error);
    }
    /// The oldest unfinished RUNNING job on `ring` (the one a timeout
    /// blames) and its VMID. Queued jobs have no hardware fence and cannot
    /// hang a ring.
    pub fn oldest(&self, ring: usize) -> Option<(u64, u8)> {
        self.pending
            .iter()
            .find(|(ticket, hw, _, _)| hw.is_some() && ring_id(*ticket) == ring)
            .map(|(ticket, _, _, vmid)| (*ticket, *vmid))
    }
    /// A recovery freed the ring that `ticket`'s job stalled: that job fails
    /// with its context guilty (`TimedOut`), and nothing else does. The ring
    /// and every other job carry on.
    pub fn recovered(&mut self, ticket: u64) {
        if let Some((_, _, health, _)) = self.pending.iter().find(|(t, _, _, _)| *t == ticket) {
            health.mark_guilty();
        }
        self.fail(ticket, FsError::TimedOut);
    }
    /// A queue reset dropped every job on `ring`: `ticket`'s (the timed-out
    /// one) is [`Self::recovered`]'s, and the others fail `Canceled` with
    /// their contexts left usable. Linux re-emits those other contexts' work
    /// (`amdgpu_ring_reset_helper_end`); this does not. Record it before the
    /// ring's fences are forced, so no sample retires them as done.
    pub fn reset(&mut self, ring: usize, ticket: u64) {
        self.recovered(ticket);
        let behind: Vec<u64> = self
            .pending
            .iter()
            .map(|(t, _, _, _)| *t)
            .filter(|t| *t != ticket && ring_id(*t) == ring)
            .collect();
        for t in behind {
            self.fail(t, FsError::Canceled);
        }
    }
    fn fail(&mut self, ticket: u64, error: FsError) {
        if self.failed.len() == FAILED_KEPT {
            self.failed.remove(0);
        }
        // The hardware fence the job ran with, if any: a job that failed
        // before emission has none, and must never retire.
        self.failed.push((ticket, self.hw(ticket), error));
    }
    pub fn finish(&mut self, error: FsError) {
        if self.terminal.is_none() || error == FsError::NoDevice {
            self.terminal = Some(error);
        }
        for (_, _, health, _) in &self.pending {
            health.mark_canceled();
        }
    }
    pub fn hang(&mut self, ring: usize) {
        if self.terminal.is_none() {
            self.mark_guilty(ring);
            self.finish(FsError::Canceled);
        }
    }
    /// The oldest pending job of ring `ring` timed out (`-ETIME`).
    fn mark_guilty(&mut self, ring: usize) {
        if let Some((_, _, health, _)) = self
            .pending
            .iter()
            .find(|(t, hw, _, _)| hw.is_some() && ring_id(*t) == ring)
        {
            health.mark_guilty();
        }
    }
    /// A VCN engine reset force-completed ring `ring`'s sequences after
    /// `after` up to `upto` (`amdgpu_fence_driver_force_completion`): those
    /// jobs end with `-ECANCELED`, the timed-out one included, and keep that
    /// error once their forced fences retire them. Their contexts' next
    /// submissions fail (`drm_sched_entity_error`); no context is guilty.
    pub fn cancel(&mut self, ring: usize, after: u32, upto: u32) {
        let epoch = self.epoch;
        for (_ticket, hw, health, _) in &self.pending {
            if let Some(hw) = hw {
                if forced(epoch, (ring, after, upto), *hw) {
                    health.mark_canceled();
                }
            }
        }
        self.cancelled.push((ring, after, upto));
    }
    /// Ring `ring`'s oldest job timed out and nothing resets the ring
    /// (`amdgpu_job_timedout` without recovery: `-ETIME` on the job's fence,
    /// `drm_sched_suspend_timeout`). The job stays outstanding and reports
    /// `-ETIME` once its fence lands; its context's next submission fails.
    pub fn time_out(&mut self, ring: usize) {
        let found = self
            .pending
            .iter()
            .find(|(t, hw, _, _)| hw.is_some() && ring_id(*t) == ring)
            .map(|(ticket, _, health, _)| (*ticket, health.clone()));
        if let Some((ticket, health)) = found {
            health.mark_guilty();
            self.timed_out.push(ticket);
        }
    }
    /// When job `ticket` was seen complete (`Submitter::signal_time`).
    pub fn signal_time(&self, ticket: u64) -> Option<u64> {
        self.signalled_at
            .iter()
            .rev()
            .find(|(done, _)| *done == ticket)
            .map(|&(_, at)| at)
    }
    pub fn error(&self, ticket: u64) -> Option<FsError> {
        if let Some(&(_, _, error)) = self.failed.iter().find(|(t, _, _)| *t == ticket) {
            return Some(error);
        }
        let epoch = self.epoch;
        // A force-completed job's error survives its retirement: `observe`
        // backstops it into `failed` when it pops, and a job still pending
        // answers from its hardware fence here.
        if let Some(hw) = self.hw(ticket) {
            if self.cancelled.iter().any(|&r| forced(epoch, r, hw)) {
                return Some(FsError::Canceled);
            }
        }
        if self.retired(ticket) {
            return self
                .timed_out
                .contains(&ticket)
                .then_some(FsError::TimedOut);
        }
        self.terminal.map(|error| {
            if error == FsError::Canceled {
                self.pending
                    .iter()
                    .find(|(t, _, _, _)| *t == ticket)
                    .and_then(|(_, _, h, _)| h.error())
                    .unwrap_or(error)
            } else {
                error
            }
        })
    }
}
