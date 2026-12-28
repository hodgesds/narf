// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! API completion and physical retirement are separate on the native RDNA2
//! and GFX11 queues. Only observed writebacks can retire memory; reset/loss errors
//! wake clients while every unconfirmed resource remains quarantined.
//!
//! A job queued behind its dependencies has a scheduler ticket but no
//! hardware fence yet: it can neither complete nor hang a ring until the
//! drainer publishes it, and a job that fails before emission never
//! retires (its ticket may pass the ring's completion watermark, but it
//! never ran).
//! Shared from NARF drivers/gpu/src/amdgpu_navi22_jobs.rs at 339a14c76.
//! Source: <https://github.com/hodgesds/narf>.

use crate::amdgpu_ctx::Health;
use crate::amdgpu_fence_navi22::signaled;
use alloc::{collections::VecDeque, vec::Vec};
use narf_filesystem::FsError;
use rustc_hash::FxBuildHasher;

// Keys are driver-issued tickets.
type TicketMap<V> = hashbrown::HashMap<u64, V, FxBuildHasher>;

/// Signal times kept: the latest jobs' (ticket, ns). Older jobs' fences
/// fall back to the time a reader first saw them signalled.
const SIGNAL_TIMES: usize = 256; // linux: n/a (NARF bound on recorded fence timestamps)

/// How many recovered jobs keep their detailed error after retirement.
const FAILED_KEPT: usize = 64;

#[derive(Debug)]
struct Pending {
    health: narf_lib::tcb_arena::TcbArc<Health>,
    hw: Option<u64>,
    vmid: u8,
    error: Option<FsError>,
}

#[derive(Debug, Default)]
struct RingJobs {
    issued: u32,
    live: usize,
    wrapped: bool,
    completed: Option<u32>,
    done_ticket: Option<u32>,
    /// Only the ring's drainer appends, in actual hardware emission order.
    emitted: VecDeque<(u64, u32)>,
    /// Forced hardware fence ranges still relevant to a racing publication.
    cancelled: Vec<(u32, u32)>,
}

/// Keep the latest distinct tickets in insertion order with indexed lookup.
/// The first observation (timestamp or error) wins until eviction.
#[derive(Debug)]
struct History<T> {
    order: VecDeque<u64>,
    values: TicketMap<T>,
    limit: usize,
}

impl<T> History<T> {
    fn new(limit: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(limit),
            values: TicketMap::with_capacity_and_hasher(limit, FxBuildHasher),
            limit,
        }
    }

    fn record(&mut self, ticket: u64, value: T) {
        if self.values.contains_key(&ticket) {
            return;
        }
        if self.order.len() == self.limit {
            let oldest = self.order.pop_front().expect("nonempty history");
            self.values.remove(&oldest);
        }
        self.order.push_back(ticket);
        self.values.insert(ticket, value);
    }
}

#[derive(Debug)]
pub(crate) struct Jobs<const RING_IDS: usize> {
    epoch: u64,
    /// A reset stopped every engine that ran a job of an older epoch, so
    /// what those jobs held can be freed.
    older_stopped: bool,
    retirements: u64,
    last_sweep: Option<(u64, u64)>,
    rings: [RingJobs; RING_IDS],
    pub terminal: Option<FsError>,
    pending: TicketMap<Pending>,
    failed: History<FsError>,
    /// A job which failed before emission never retires, whatever later
    /// tickets do: it is [`gone`](Jobs::gone) once nothing before it on its
    /// ring is left. Keep its error for this epoch.
    never_emitted: TicketMap<FsError>,
    timed_out: hashbrown::HashSet<u64, FxBuildHasher>,
    signalled_at: History<u64>,
}

/// The ticket's ring id (the low four bits of its ring index).
/// The ticket ring index of ring `id` in recovery epoch `epoch`.
pub const fn ring_index(epoch: u64, id: usize) -> u32 {
    ((epoch as u32 & 0x07ff_ffff) << 4) | id as u32
}
pub(crate) fn ring_id(ticket: u64) -> usize {
    ((ticket >> 32) as u32 & 15) as usize
}
#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::amdgpu_navi22_cs::RING_IDS;
    type Jobs = super::Jobs<RING_IDS>;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn ticket(epoch: u64, ring: usize, seq: u32) -> u64 {
        u64::from(ring_index(epoch, ring)) << 32 | u64::from(seq)
    }
    fn rdna2_failed_jobs_signal_without_retiring_memory() -> TestResult {
        let mut jobs = Jobs::new(13);
        let done = ticket(13, 0, 5);
        let pending = ticket(13, 1, 9);
        jobs.queued(done, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
        jobs.published(done, done, 0);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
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
            jobs.queued(t, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
            jobs.published(t, t, 0);
        }
        jobs.hang(1);
        assert_eq!(jobs.error(ticket(3, 1, 3)), Some(FsError::TimedOut));
        assert_eq!(jobs.error(ticket(3, 1, 4)), Some(FsError::Canceled));
        assert_eq!(jobs.error(ticket(3, 0, 8)), Some(FsError::Canceled));
        jobs.finish(FsError::Canceled);
        assert_eq!(jobs.error(ticket(3, 1, 3)), Some(FsError::TimedOut));
        let late = narf_lib::tcb_arena::TcbArc::new(Health::default());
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
        wrap.queued(max, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
        wrap.published(max, max, 0);
        let zero = ticket(3, 0, 0);
        wrap.queued(zero, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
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
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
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
    /// `amdgpu_ring_set_fence_errors_and_reemit`: a queue reset fails the
    /// timed-out job and cancels what else its context has on that ring. The
    /// jobs of other contexts stay pending for their repeated fences.
    fn rdna3_queue_reset_keeps_the_jobs_of_other_contexts() -> TestResult {
        let mut jobs = Jobs::new(6);
        let (guilty, innocent) = (
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
        );
        let on = |ring, seq| ticket(6, ring, seq);
        for (t, h) in [
            (on(1, 4), &guilty),
            (on(1, 5), &innocent),
            (on(1, 6), &guilty),
            (on(0, 6), &guilty),
        ] {
            jobs.queued(t, h);
            jobs.published(t, t, 1);
        }
        jobs.ring_reset(1, on(1, 4), |hw| hw != 5);
        assert_eq!(jobs.terminal, None);
        assert_eq!(jobs.error(on(1, 4)), Some(FsError::TimedOut));
        assert_eq!(jobs.error(on(1, 6)), Some(FsError::Canceled));
        assert_eq!(guilty.error(), Some(FsError::TimedOut));
        for t in [on(1, 5), on(0, 6)] {
            assert_eq!(jobs.error(t), None);
            assert!(!jobs.retired(t));
        }
        assert_eq!(innocent.error(), None);
        jobs.observe_ring(1, 5);
        assert_eq!(jobs.ticket_result(on(1, 5)), Some(Ok(true)));
        assert_eq!(jobs.ticket_result(on(1, 4)), Some(Err(FsError::TimedOut)));
        assert_eq!(jobs.oldest(1), Some((on(1, 6), 1)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-client",
        rdna3_queue_reset_keeps_the_jobs_of_other_contexts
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
        let health: Vec<narf_lib::tcb_arena::TcbArc<Health>> = tickets
            .iter()
            .map(|_| narf_lib::tcb_arena::TcbArc::new(Health::default()))
            .collect();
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
        jobs.queued(new, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        jobs.queued(late, &health);
        jobs.published(late, late, 0);
        jobs.queued(other, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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
            jobs.queued(t, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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
        jobs.queued(first, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
        jobs.published(first, first, 0);
        jobs.queued(media, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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
        jobs.queued(queued, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
        jobs.queued(
            running,
            &narf_lib::tcb_arena::TcbArc::new(Health::default()),
        );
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
        jobs.queued(failed, &narf_lib::tcb_arena::TcbArc::new(Health::default()));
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

    fn rdna2_stale_writeback_and_late_publish_across_wrap() -> TestResult {
        let mut jobs = Jobs::new(11);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let earlier = jobs.reserve(0, &health).unwrap();
        let later = jobs.reserve(0, &health).unwrap();
        let other = jobs.reserve(2, &health).unwrap();
        jobs.observe_ring(0, u32::MAX - 1);
        jobs.published(later, ticket(11, 0, u32::MAX), 3);
        jobs.published(other, ticket(11, 2, 8), 4);
        jobs.observe_ring(0, 1);
        let mut stale = [0; RING_IDS];
        stale[0] = u32::MAX;
        stale[2] = 8;
        jobs.observe(stale);
        assert_eq!(jobs.completed()[0], 1);
        assert!(jobs.retired(later) && jobs.retired(other));
        assert!(!jobs.retired(earlier));
        jobs.published(earlier, ticket(11, 0, 1), 5);
        assert!(jobs.retired(earlier) && jobs.retired(later));
        assert!(jobs.oldest(0).is_none());
        assert!(jobs.signal_time(earlier).is_some());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_stale_writeback_and_late_publish_across_wrap
    );

    fn rdna2_fifo_drains_only_the_signalled_prefix() -> TestResult {
        let mut jobs = Jobs::new(11);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut tickets = Vec::new();
        for _ in 0..300 {
            tickets.push(jobs.reserve(0, &health).unwrap());
        }
        let other = jobs.reserve(1, &health).unwrap();
        jobs.published(other, ticket(11, 1, 1), 3);
        // Scheduler order can differ from hardware publication order.
        for (i, &t) in tickets.iter().rev().take(200).enumerate() {
            jobs.prepare_emit(0).unwrap();
            jobs.published(t, ticket(11, 0, i as u32 + 1), 2);
        }
        jobs.observe_ring(0, 128);
        assert_eq!(jobs.oldest(0), Some((tickets[171], 2)));
        for (i, &t) in tickets.iter().enumerate() {
            assert_eq!(jobs.retired(t), i >= 172);
        }
        assert_eq!(jobs.oldest(1), Some((other, 3)));
        assert!(!jobs.retired(other));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_fifo_drains_only_the_signalled_prefix
    );

    fn rdna2_failed_ticket_survives_history_pressure_and_wrap() -> TestResult {
        let mut jobs = Jobs::new(12);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let failed = jobs.reserve(0, &health).unwrap();
        jobs.fail_queued(failed, FsError::TimedOut);
        for _ in 0..=FAILED_KEPT {
            let t = jobs.reserve(0, &health).unwrap();
            jobs.fail_queued(t, FsError::Canceled);
        }
        let other = jobs.reserve(1, &health).unwrap();
        jobs.published(other, ticket(12, 1, 1), 0);
        jobs.observe_ring(1, 1);
        let live = jobs.reserve(0, &health).unwrap();
        for seq in 1..=SIGNAL_TIMES as u32 + 1 {
            let t = jobs.reserve(0, &health).unwrap();
            jobs.published(t, ticket(12, 0, seq), 0);
            jobs.observe_ring(0, seq);
            assert!(jobs.retired(t));
        }
        assert_eq!(jobs.signal_time(other), None);
        assert!(jobs.retired(other));
        assert_eq!(jobs.error(failed), Some(FsError::TimedOut));
        assert!(!jobs.retired(failed) && !jobs.retired(live));
        jobs.rings[0].issued = u32::MAX;
        assert_eq!(jobs.reserve(0, &health), Err(FsError::Busy));
        jobs.rings[0].issued = live as u32 - 1;
        assert_eq!(jobs.reserve(0, &health), Err(FsError::Busy));
        jobs.rings[2].issued = u32::MAX;
        assert_eq!(jobs.reserve(2, &health), Ok(ticket(12, 2, 1)));
        assert!(!jobs.retired(ticket(10, 1, 1)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_failed_ticket_survives_history_pressure_and_wrap
    );

    /// A job that never ran is gone once nothing before it on its ring is
    /// left; so is every job of an earlier epoch, and none of a later one.
    fn rdna2_a_job_that_never_ran_is_gone_after_those_before_it() -> TestResult {
        let mut jobs = Jobs::new(9);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let before = jobs.reserve(0, &health).unwrap();
        let failed = jobs.reserve(0, &health).unwrap();
        let after = jobs.reserve(0, &health).unwrap();
        let other_ring = jobs.reserve(1, &health).unwrap();
        jobs.published(before, ticket(9, 0, 1), 0);
        let sweep = jobs.sweep_needed(0).unwrap();
        jobs.swept(sweep);
        jobs.fail_queued(failed, FsError::TimedOut);
        assert!(jobs.sweep_needed(0).is_some());
        assert!(!jobs.gone(before) && !jobs.gone(failed) && !jobs.gone(after));
        jobs.observe_ring(0, 1);
        assert!(jobs.gone(before) && jobs.gone(failed) && !jobs.gone(after));
        assert!(!jobs.gone(other_ring) && !jobs.retired(failed));
        assert!(jobs.gone(ticket(8, 0, 7)) && !jobs.gone(ticket(10, 0, 1)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_a_job_that_never_ran_is_gone_after_those_before_it
    );

    fn rdna2_deferred_sweep_observes_new_holds_and_late_publication() -> TestResult {
        let mut jobs = Jobs::new(17);
        let first = jobs.sweep_needed(0).unwrap();
        jobs.swept(first);
        jobs.observe_ring(0, 7);
        assert!(jobs.sweep_needed(0).is_none());
        let late_hold = jobs.sweep_needed(1).unwrap();
        let t = jobs
            .reserve(0, &narf_lib::tcb_arena::TcbArc::new(Health::default()))
            .unwrap();
        jobs.published(t, ticket(17, 0, 7), 0);
        jobs.swept(late_hold);
        let completed = jobs.sweep_needed(1).unwrap();
        jobs.swept(completed);
        assert!(jobs.sweep_needed(1).is_none());
        assert!(jobs.sweep_needed(2).is_some());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/fence-errors",
        rdna2_deferred_sweep_observes_new_holds_and_late_publication
    );

    fn rdna2_reset_racing_publication_and_recovery() -> TestResult {
        let mut jobs = Jobs::new(15);
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let t = jobs.reserve(4, &health).unwrap();
        jobs.observe_ring(4, u32::MAX - 1);
        jobs.cancel(4, u32::MAX - 1, 1);
        jobs.observe_ring(4, 1);
        jobs.published(t, ticket(15, 4, 1), 0);
        assert!(jobs.retired(t));
        assert_eq!(jobs.error(t), Some(FsError::Canceled));
        assert_eq!(health.error(), Some(FsError::Canceled));
        assert!(jobs.rings[4].cancelled.is_empty());
        let t = jobs
            .reserve(4, &narf_lib::tcb_arena::TcbArc::new(Health::default()))
            .unwrap();
        jobs.published(t, ticket(15, 4, 2), 0);
        jobs.observe_ring(4, 2);
        assert_eq!(jobs.error(t), None);
        jobs.recovered(t);
        assert_eq!(jobs.error(t), Some(FsError::TimedOut));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-tdr/media",
        rdna2_reset_racing_publication_and_recovery
    );
}
impl<const RING_IDS: usize> Jobs<RING_IDS> {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            older_stopped: false,
            retirements: 0,
            last_sweep: None,
            rings: core::array::from_fn(|_| RingJobs::default()),
            terminal: None,
            pending: TicketMap::default(),
            failed: History::new(FAILED_KEPT),
            never_emitted: TicketMap::default(),
            timed_out: Default::default(),
            signalled_at: History::new(SIGNAL_TIMES),
        }
    }

    /// The ledger of the queues built after a reset that stopped every
    /// engine of the older epochs.
    pub fn after_reset(epoch: u64) -> Self {
        Self {
            older_stopped: true,
            ..Self::new(epoch)
        }
    }

    /// Reserve the next nonzero sequence and publish its identity together.
    /// After wrap, backpressure a collision rather than replacing a live or
    /// quarantined ticket. Advance the cursor so retries can use later slots.
    pub fn reserve(
        &mut self,
        id: usize,
        health: &narf_lib::tcb_arena::TcbArc<Health>,
    ) -> Result<u64, FsError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        let ring = self.rings.get_mut(id).ok_or(FsError::InvalidData)?;
        ring.wrapped |= ring.issued == u32::MAX;
        let seq = ring.issued.wrapping_add(1).max(1);
        ring.issued = seq;
        let ticket = u64::from(ring_index(self.epoch, id)) << 32 | u64::from(seq);
        if ring.wrapped
            && (self.pending.contains_key(&ticket)
                || self.never_emitted.contains_key(&ticket)
                || self.timed_out.contains(&ticket)
                || self.failed.values.contains_key(&ticket)
                || self.signalled_at.values.contains_key(&ticket))
        {
            return Err(FsError::Busy);
        }
        self.pending
            .try_reserve(1)
            .map_err(|_| FsError::OutOfMemory)?;
        self.queued(ticket, health);
        Ok(ticket)
    }

    fn queued(&mut self, ticket: u64, health: &narf_lib::tcb_arena::TcbArc<Health>) {
        if self.terminal.is_some() {
            health.mark_canceled();
        }
        self.rings[ring_id(ticket)].live += 1;
        self.pending.insert(
            ticket,
            Pending {
                health: health.clone(),
                hw: None,
                vmid: 0,
                error: None,
            },
        );
    }

    /// The drainer reserves bookkeeping space before touching hardware.
    pub fn prepare_emit(&mut self, id: usize) -> Result<(), FsError> {
        self.rings[id]
            .emitted
            .try_reserve(1)
            .map_err(|_| FsError::OutOfMemory)
    }

    pub fn retired(&self, ticket: u64) -> bool {
        let (base, own) = ((ticket >> 32) as u32 & !15, ring_index(self.epoch, 0));
        if base != own {
            return self.older_stopped && base < own;
        }
        if self.pending.contains_key(&ticket) || self.never_emitted.contains_key(&ticket) {
            return false;
        }
        self.rings
            .get(ring_id(ticket))
            .and_then(|r| r.done_ticket)
            .is_some_and(|done| signaled(done, ticket as u32))
    }

    /// `Submitter::gone`.
    pub fn gone(&self, ticket: u64) -> bool {
        const EPOCHS: u32 = 0x07ff_ffff; // linux: n/a (epoch bits of `ring_index`)
        let age = (ring_index(self.epoch, 0) >> 4).wrapping_sub((ticket >> 36) as u32) & EPOCHS;
        if age != 0 {
            // A later epoch's ticket is not this ledger's to judge.
            return age <= EPOCHS / 2;
        }
        if self.never_emitted.contains_key(&ticket) {
            return !self.pending.keys().any(|&other| {
                ring_id(other) == ring_id(ticket) && signaled(ticket as u32, other as u32)
            });
        }
        self.retired(ticket)
    }

    /// A client-visible ticket can fail before emission. Physical retirement
    /// alone does not supersede a persistent fault.
    pub(crate) fn ticket_result(&self, ticket: u64) -> Option<Result<bool, FsError>> {
        if let Some(error) = self.error(ticket) {
            Some(Err(error))
        } else {
            self.retired(ticket).then_some(Ok(true))
        }
    }

    pub fn hw(&self, ticket: u64) -> Option<u64> {
        self.pending.get(&ticket)?.hw
    }

    pub fn completed(&self) -> [u32; RING_IDS] {
        core::array::from_fn(|id| self.rings[id].completed.unwrap_or(0))
    }

    /// A drainer may publish after an interrupt already observed its fence.
    /// Reconcile here, so rereading an unchanged completion needs no ledger scan.
    pub fn published(&mut self, ticket: u64, hw: u64, vmid: u8) {
        let Some(job) = self.pending.get_mut(&ticket) else {
            return;
        };
        let id = ring_id(ticket);
        let ring = &mut self.rings[id];
        debug_assert!(job.hw.is_none());
        job.hw = Some(hw);
        job.vmid = vmid;
        let seq = hw as u32;
        // A single drainer publishes in hardware order. Once a later fence
        // is published, an old reset range cannot apply to any future job.
        if ring
            .cancelled
            .iter()
            .any(|&(after, upto)| seq != after && signaled(seq, after) && signaled(upto, seq))
        {
            job.error.get_or_insert(FsError::Canceled);
            job.health.mark_canceled();
        }
        ring.cancelled.retain(|&(_, upto)| !signaled(seq, upto));
        ring.emitted.push_back((ticket, seq));
        if self.terminal.is_none() && ring.completed.is_some_and(|done| signaled(done, seq)) {
            self.retire_completed(id);
        }
    }

    /// Hardware writeback may wrap or be sampled concurrently. Only advance
    /// within the ring epoch and use the same half-range ordering as the HW fence.
    pub fn observe_ring(&mut self, id: usize, seq: u32) {
        if self.terminal.is_some() {
            return;
        }
        let Some(ring) = self.rings.get_mut(id) else {
            return;
        };
        if ring
            .completed
            .is_some_and(|old| old == seq || !signaled(seq, old))
        {
            return;
        }
        ring.completed = Some(seq);
        self.retire_completed(id);
    }

    pub fn observe(&mut self, completed: [u32; RING_IDS]) {
        for (id, seq) in completed.into_iter().enumerate() {
            self.observe_ring(id, seq);
        }
    }

    fn retire_completed(&mut self, id: usize) {
        let ring = &mut self.rings[id];
        let Some(done) = ring.completed else { return };
        let mut now = None;
        while let Some(&(ticket, hw)) = ring.emitted.front() {
            if !signaled(done, hw) {
                break;
            }
            ring.emitted.pop_front();
            ring.live -= 1;
            self.retirements = self.retirements.wrapping_add(1);
            let job = self
                .pending
                .remove(&ticket)
                .expect("published ticket must be live");
            let seq = ticket as u32;
            if ring.done_ticket.is_none_or(|old| signaled(seq, old)) {
                ring.done_ticket = Some(seq);
            }
            if let Some(error) = job.error {
                self.failed.record(ticket, error);
            }
            let at = *now.get_or_insert_with(|| narf_time::wall::monotonic_ns().max(1));
            self.signalled_at.record(ticket, at);
        }
    }

    /// A deferred hold becomes releasable when a ticket retires or fails
    /// before emission, or when a new hold is registered for a ticket that
    /// already did.
    pub fn sweep_needed(&self, registrations: u64) -> Option<(u64, u64)> {
        let snapshot = (self.retirements, registrations);
        (self.last_sweep != Some(snapshot)).then_some(snapshot)
    }

    pub fn swept(&mut self, snapshot: (u64, u64)) {
        self.last_sweep = Some(snapshot);
    }

    pub fn fail_queued(&mut self, ticket: u64, error: FsError) {
        // If even failure bookkeeping cannot allocate, the live entry with
        // no hardware fence remains the conservative retirement barrier.
        let Some(job) = self.pending.get_mut(&ticket) else {
            return;
        };
        debug_assert!(job.hw.is_none());
        let error = *job.error.get_or_insert(error);
        if self.never_emitted.try_reserve(1).is_err() {
            return;
        }
        self.never_emitted.insert(ticket, error);
        self.rings[ring_id(ticket)].live -= 1;
        self.pending.remove(&ticket);
        // What waited for this job may be free to go.
        self.retirements = self.retirements.wrapping_add(1);
    }

    /// The software queue rejected the job before its ticket escaped.
    pub fn discard_reservation(&mut self, ticket: u64) {
        let job = self.pending.remove(&ticket).expect("reserved ticket");
        debug_assert!(job.hw.is_none());
        self.rings[ring_id(ticket)].live -= 1;
    }

    pub fn has_pending(&self, id: usize) -> bool {
        self.rings.get(id).is_some_and(|ring| ring.live != 0)
    }
    pub fn submission_error(&self, health: &Health) -> Option<FsError> {
        match (health.error(), self.terminal) {
            // Device loss cancels pending contexts, but that bookkeeping
            // must not hide the device's terminal error on their next job.
            (Some(FsError::Canceled), Some(FsError::NoDevice)) => Some(FsError::NoDevice),
            (context, terminal) => context.or(terminal),
        }
    }
    pub fn oldest(&self, id: usize) -> Option<(u64, u8)> {
        let &(ticket, _) = self.rings.get(id)?.emitted.front()?;
        Some((ticket, self.pending.get(&ticket)?.vmid))
    }

    pub fn recovered(&mut self, ticket: u64) {
        if let Some(job) = self.pending.get_mut(&ticket) {
            job.health.mark_guilty();
            job.error.get_or_insert(FsError::TimedOut);
        } else {
            // An IRQ can retire the guilty job while soft recovery is
            // waiting for its fence. Its waiters still need the timeout.
            self.failed.record(ticket, FsError::TimedOut);
        }
    }

    pub fn reset(&mut self, ring: usize, ticket: u64) {
        self.recovered(ticket);
        for (&other, job) in &mut self.pending {
            if other != ticket && ring_id(other) == ring {
                job.error.get_or_insert(FsError::Canceled);
            }
        }
    }

    /// The queue of ring `id` was reset because of job `guilty`. That one timed
    /// out. The others whose hardware fence is `lost` are canceled with their
    /// contexts, and the rest go on.
    pub fn ring_reset(&mut self, id: usize, guilty: u64, lost: impl Fn(u32) -> bool) {
        for &(ticket, hw) in &self.rings[id].emitted {
            let job = self
                .pending
                .get_mut(&ticket)
                .expect("published ticket must be live");
            if ticket == guilty {
                job.health.mark_guilty();
                job.error.get_or_insert(FsError::TimedOut);
            } else if lost(hw) {
                job.health.mark_canceled();
                job.error.get_or_insert(FsError::Canceled);
            }
        }
    }

    pub fn finish(&mut self, error: FsError) {
        if self.terminal.is_none() || error == FsError::NoDevice {
            self.terminal = Some(error);
        }
        for job in self.pending.values() {
            job.health.mark_canceled();
        }
    }

    pub fn hang(&mut self, id: usize) {
        if self.terminal.is_none() {
            if let Some((ticket, _)) = self.oldest(id) {
                self.pending[&ticket].health.mark_guilty();
            }
            self.finish(FsError::Canceled);
        }
    }

    pub fn cancel(&mut self, id: usize, after: u32, upto: u32) {
        if after == upto {
            return;
        }
        let ring = &mut self.rings[id];
        for &(ticket, hw) in &ring.emitted {
            if hw != after && signaled(hw, after) && signaled(upto, hw) {
                let job = self
                    .pending
                    .get_mut(&ticket)
                    .expect("published ticket must be live");
                job.health.mark_canceled();
                job.error.get_or_insert(FsError::Canceled);
            }
        }
        if ring
            .emitted
            .back()
            .is_none_or(|&(_, seq)| !signaled(seq, upto))
            && ring.cancelled.last() != Some(&(after, upto))
        {
            ring.cancelled.push((after, upto));
        }
    }

    pub fn time_out(&mut self, id: usize) {
        if let Some((ticket, _)) = self.oldest(id) {
            self.pending[&ticket].health.mark_guilty();
            self.timed_out.insert(ticket);
        }
    }

    pub fn signal_time(&self, ticket: u64) -> Option<u64> {
        self.signalled_at.values.get(&ticket).copied()
    }

    pub fn error(&self, ticket: u64) -> Option<FsError> {
        if let Some(job) = self.pending.get(&ticket) {
            return job.error.or_else(|| {
                self.terminal.map(|e| {
                    if e == FsError::Canceled {
                        job.health.error().unwrap_or(e)
                    } else {
                        e
                    }
                })
            });
        }
        if let Some(&error) = self.failed.values.get(&ticket) {
            return Some(error);
        }
        if let Some(&error) = self.never_emitted.get(&ticket) {
            return Some(error);
        }
        if self.retired(ticket) {
            return self
                .timed_out
                .contains(&ticket)
                .then_some(FsError::TimedOut);
        }
        self.terminal
    }
}

pub(crate) fn record_progress<const N: usize>(
    ledger: &narf_lib::sync::SharedRegistryLock<Jobs<N>>,
    card: u32,
    observe: impl FnOnce(&mut Jobs<N>),
) -> Option<[u32; N]> {
    let (completed, sweep) = {
        let mut jobs = ledger.lock();
        // Unregister can withdraw a reader while a sample is in flight.
        if jobs.terminal.is_some() {
            return None;
        }
        observe(&mut jobs);
        (
            jobs.completed(),
            jobs.sweep_needed(crate::amdgpu_cs::deferred_registrations()),
        )
    };
    if let Some(snapshot) = sweep {
        crate::amdgpu_cs::retire(card, &|t| ledger.lock().gone(t));
        // Mark only the work actually checked, after releasing its holds.
        // Concurrent publications and registrations require another sweep.
        ledger.lock().swept(snapshot);
    }
    Some(completed)
}
