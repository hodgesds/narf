// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-order client tickets, hardware fence translation and timeout recovery.
//!
//! Tickets survive ring resets. A reset test fence must never complete an
//! innocent job: retirement freezes before reset, then each retained job is
//! assigned its replay's hardware sequence. Buffers and VMIDs remain pinned
//! until the translated fence passes. The guilty context is never replayed.

use crate::{amdgpu_ctx::Health, amdgpu_gfx12_queue::Job};
#[cfg(feature = "kernel-test")]
use alloc::{collections::VecDeque, vec::Vec};
use narf_filesystem::FsError;
use rustc_hash::FxBuildHasher;

type ByTicket<T> = hashbrown::HashMap<u32, T, FxBuildHasher>;

pub const JOB_TIMEOUT_NS: u64 = 2_000_000_000;
fn reached(completed: u32, seq: u32) -> bool {
    completed.wrapping_sub(seq) as i32 >= 0
}

#[derive(Debug)]
struct Pending {
    physical: Option<u32>,
    skipped: bool,
    job: Job,
    health: narf_lib::tcb_arena::TcbArc<Health>,
}

#[derive(Clone, Copy, Debug)]
struct Failure {
    error: FsError,
    never_emitted: bool,
}

/// Serialized with queue submission by the platform owner. Synchronous fence
/// readers may call `progress`; a hung ring stays frozen through reset/replay.
#[derive(Debug, Default)]
pub struct RingWatch {
    /// Published ticket IDs in hardware emission order, including across replay.
    pending: VecDeque<u32>,
    /// A reservation has no descriptor until emission. The index owns the
    /// descriptor in place while gang publication and reset change its fence.
    live: ByTicket<Option<Pending>>,
    issued: u32,
    completed: u32,
    front_since: u64,
    hung: bool,
    /// Errors must survive subsequent recoveries and old dma-fence readers.
    failed: ByTicket<Failure>,
}
impl RingWatch {
    pub const fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            live: ByTicket::with_hasher(FxBuildHasher),
            issued: 0,
            completed: 0,
            front_since: 0,
            hung: false,
            failed: ByTicket::with_hasher(FxBuildHasher),
        }
    }
    pub fn refusing(&self) -> Option<FsError> {
        self.hung.then_some(FsError::Canceled)
    }
    pub(crate) fn reserve_errors(&mut self, extra: usize) -> Result<(), FsError> {
        self.failed
            .try_reserve(
                self.live
                    .len()
                    .checked_add(extra)
                    .ok_or(FsError::OutOfMemory)?,
            )
            .map_err(|_| FsError::OutOfMemory)
    }
    /// Reserve a ticket for a job not yet emitted. The ticket is handed
    /// out at queue time so waiters can name the job; its hardware fence
    /// is attached by [`submitted`](Self::submitted) when the drainer
    /// emits it. Two reservations never share a ticket, so jobs queued
    /// before either emits cannot collide.
    pub(crate) fn reserve(&mut self) -> Result<u32, FsError> {
        // Preallocate the eventual publication and error slots for every
        // outstanding reservation before hardware may see the descriptor.
        let reserved = self.live.len() - self.pending.len();
        self.pending
            .try_reserve(reserved + 1)
            .map_err(|_| FsError::OutOfMemory)?;
        self.reserve_errors(1)?;
        self.live.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
        self.issued = self.issued.wrapping_add(1).max(1);
        if self.failed.contains_key(&self.issued) || self.live.contains_key(&self.issued) {
            return Err(FsError::Busy);
        }
        self.live.insert(self.issued, None);
        Ok(self.issued)
    }
    /// Publish a submitted descriptor and return its stable client ticket.
    /// The last completed client sequence on this ring, as the last
    /// `progress` translated it: the per-ring fence cache. Readers use it
    /// without touching the device; only a sample that proves more moves
    /// it forward.
    pub fn completed(&self) -> u32 {
        self.completed
    }
    /// Abandon a reservation whose job failed before emission, so the next
    /// publication does not consume its ticket.
    pub(crate) fn unreserve(&mut self, ticket: u32) {
        if self.live.get(&ticket).is_some_and(Option::is_none) {
            self.live.remove(&ticket);
            if let Some(failure) = self.failed.get_mut(&ticket) {
                failure.never_emitted = true;
            }
        }
    }
    /// Publish a reserved ticket's submitted descriptor and return it.
    /// The ticket must come from [`reserve`](Self::reserve); publishing
    /// consumes the reservation.
    pub fn submitted(
        &mut self,
        ticket: u32,
        physical: u32,
        job: Job,
        health: narf_lib::tcb_arena::TcbArc<Health>,
        now: u64,
    ) -> u32 {
        let slot = self.live.get_mut(&ticket).expect("unreserved submission");
        assert!(slot.is_none(), "duplicate submission");
        *slot = Some(Pending {
            physical: Some(physical),
            skipped: false,
            job,
            health,
        });
        // Recovery must replay hardware emission order, including when
        // a ready entity passed an older reservation.
        if self.pending.is_empty() {
            self.front_since = now;
        }
        self.pending.push_back(ticket);
        ticket
    }
    pub(crate) fn scheduled(&self, ticket: u32) -> bool {
        !matches!(self.live.get(&ticket), Some(None))
    }
    pub fn busy(&self) -> bool {
        !self.pending.is_empty()
    }
    /// Freeze even an idle ring before a coordinated reset. A dropped
    /// recovery keeps every ring closed and every pending allocation pinned.
    pub(crate) fn freeze(&mut self) {
        self.hung = true;
    }
    pub(crate) fn reset_vmid(&self) -> u8 {
        self.pending
            .front()
            .and_then(|t| self.live[t].as_ref())
            .map_or(0, |p| p.job.vmid)
    }
    /// Late vectors/latches can identify more contexts while reset is in
    /// progress. Apply the complete scope before choosing any replay jobs.
    pub(crate) fn faulted(
        &mut self,
        scope: crate::amdgpu_navi48_faults::RecoveryScope,
        ring: usize,
        hub: crate::amdgpu_navi48_faults::Hub,
    ) {
        assert!(self.hung);
        for p in self.live.values().flatten() {
            if scope.guilty(p.job.pasid) {
                p.health.mark_guilty();
            } else if scope.queues & (1 << ring) != 0 || scope.unattributed(hub, p.job.vmid) {
                // A queue fault without a trustworthy client VMID cannot
                // prove which pending context was guilty.
                p.health.mark_canceled();
            }
        }
    }
    /// Translate only proven hardware completions, never a reset test fence.
    pub fn progress(&mut self, physical: u32, now: u64) -> u32 {
        if !self.hung {
            let mut advanced = false;
            while let Some(&ticket) = self.pending.front() {
                let p = self.live[&ticket].as_ref().expect("published job");
                if !p.skipped && !p.physical.is_some_and(|seq| reached(physical, seq)) {
                    break;
                }
                self.pending.pop_front();
                self.live.remove(&ticket);
                if reached(ticket, self.completed) {
                    self.completed = ticket;
                }
                advanced = true;
            }
            if advanced {
                self.front_since = now;
            }
        }
        self.completed
    }
    /// The caller already translated physical progress. Freeze retirement
    /// before the first reset write and identify the front job's VMID.
    pub fn check(&mut self, now: u64) -> Option<(u32, u8)> {
        let ticket = *self.pending.front()?;
        let p = self.live[&ticket].as_ref()?;
        if self.hung || now.saturating_sub(self.front_since) <= JOB_TIMEOUT_NS {
            return None;
        }
        p.health.mark_guilty();
        let vmid = p.job.vmid;
        self.fail_ticket(ticket, FsError::TimedOut);
        self.hung = true;
        Some((ticket, vmid))
    }
    /// A successful reset test proved old slots no longer execute. Keep
    /// retirement frozen while replay descriptors are published. Other jobs
    /// in any guilty/canceled context are abandoned; healthy jobs keep tickets.
    pub fn replay(&mut self) -> Vec<(u32, Job)> {
        assert!(self.hung);
        let mut replay = Vec::new();
        for &ticket in &self.pending {
            let p = self
                .live
                .get_mut(&ticket)
                .and_then(Option::as_mut)
                .expect("published job");
            p.physical = None;
            p.skipped = p.health.error().is_some();
            if p.skipped {
                self.failed.entry(ticket).or_insert(Failure {
                    error: FsError::Canceled,
                    never_emitted: false,
                });
            } else {
                let mut job = p.job;
                job.flush = true;
                job.map_pasid = true;
                job.ctx_switch = true;
                replay.push((ticket, job));
            }
        }
        replay
    }
    pub fn replayed(&mut self, ticket: u32, physical: u32) {
        assert!(self.hung);
        let p = self
            .live
            .get_mut(&ticket)
            .and_then(Option::as_mut)
            .expect("replayed job");
        assert!(!p.skipped && p.physical.is_none());
        p.physical = Some(physical);
    }
    /// Every innocent job has its new fence. Cancellation/failure before
    /// this point leaves all memory retained and new submissions refused.
    pub fn recovered(&mut self, now: u64) {
        assert!(self
            .live
            .values()
            .flatten()
            .all(|p| p.skipped || p.physical.is_some()));
        self.front_since = now;
        self.hung = false;
    }
    /// Terminal to old waiters, without granting permission to retire memory.
    pub(crate) fn stop(&mut self) {
        self.hung = true;
        for &ticket in &self.pending {
            self.live[&ticket]
                .as_ref()
                .expect("published job")
                .health
                .mark_canceled();
            self.failed.entry(ticket).or_insert(Failure {
                error: FsError::Canceled,
                never_emitted: false,
            });
        }
    }
    /// Persist an aggregate error even if its leader physically completed
    /// before another constituent failed. Capacity is reserved before submit.
    pub(crate) fn fail_ticket(&mut self, ticket: u32, error: FsError) {
        self.failed.entry(ticket).or_insert(Failure {
            error,
            never_emitted: false,
        });
    }
    /// Only after full reset proved old jobs cannot execute. Preserve ticket
    /// numbering and errors across the new hardware's fence sequence zero.
    pub(crate) fn successor(&self) -> Self {
        let mut failed = self.failed.clone();
        for (&ticket, job) in &self.live {
            if job.is_none() {
                failed
                    .entry(ticket)
                    .or_insert(Failure {
                        error: FsError::Canceled,
                        never_emitted: true,
                    })
                    .never_emitted = true;
            }
        }
        Self {
            issued: self.issued,
            completed: self.issued,
            failed,
            ..Self::new()
        }
    }
    pub fn error(&self, ticket: u32) -> Option<FsError> {
        self.failed.get(&ticket).map(|f| f.error)
    }

    pub(crate) fn retired(&self, completed: u32, ticket: u32) -> bool {
        reached(completed, ticket)
            && !self.live.contains_key(&ticket)
            && !self.failed.get(&ticket).is_some_and(|f| f.never_emitted)
    }

    /// Whether `ticket` never ran and no ticket up to it is left.
    pub(crate) fn past(&self, ticket: u32) -> bool {
        self.failed.get(&ticket).is_some_and(|f| f.never_emitted)
            && !self.live.keys().any(|&other| reached(ticket, other))
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn job(vmid: u8) -> Job {
        Job::new(vmid, u16::from(vmid), 0x1000, &[(0x2000, 4)]).unwrap()
    }
    fn ring_watch_replay_preserves_tickets_and_memory() -> TestResult {
        let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let b = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut w = RingWatch::new();
        w.issued = u32::MAX - 1;
        w.completed = u32::MAX - 1;
        let reserved = w.reserve().unwrap();
        let guilty = w.submitted(reserved, u32::MAX, job(1), a.clone(), 0);
        let reserved = w.reserve().unwrap();
        let innocent = w.submitted(reserved, 0, job(2), b.clone(), 0);
        let reserved = w.reserve().unwrap();
        let same_context = w.submitted(reserved, 1, job(1), a.clone(), 0);
        if w.progress(u32::MAX - 1, 0) != u32::MAX - 1
            || w.check(JOB_TIMEOUT_NS).is_some()
            || w.check(JOB_TIMEOUT_NS + 1) != Some((guilty, 1))
            || w.error(guilty) != Some(FsError::TimedOut)
            || b.error().is_some()
        {
            return TestResult::Fail("timeout blamed an innocent context");
        }
        // Reset test fence 2 passed every old slot. It must release nothing.
        if w.progress(2, JOB_TIMEOUT_NS + 2) != u32::MAX - 1 {
            return TestResult::Fail("test fence retired replay memory");
        }
        let replay = w.replay();
        if replay.len() != 1
            || replay[0].0 != innocent
            || !replay[0].1.flush
            || !replay[0].1.map_pasid
            || !replay[0].1.ctx_switch
            || w.error(same_context) != Some(FsError::Canceled)
        {
            return TestResult::Fail("replay did not exclude guilty context or restore VM state");
        }
        w.replayed(innocent, 3);
        if w.progress(3, JOB_TIMEOUT_NS + 3) != u32::MAX - 1 || w.refusing().is_none() {
            return TestResult::Fail("incomplete recovery released jobs");
        }
        w.recovered(JOB_TIMEOUT_NS + 4);
        if w.progress(2, JOB_TIMEOUT_NS + 5) != guilty
            || w.error(innocent).is_some()
            || w.progress(3, JOB_TIMEOUT_NS + 6) != same_context
            || w.busy()
        {
            return TestResult::Fail("logical completion did not follow replay fence");
        }
        let c = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let reserved = w.reserve().unwrap();
        let next = w.submitted(reserved, 4, job(3), c, 10 * JOB_TIMEOUT_NS);
        if w.check(11 * JOB_TIMEOUT_NS + 1) != Some((next, 3))
            || w.error(guilty) != Some(FsError::TimedOut)
            || b.error().is_some()
        {
            return TestResult::Fail("second hang lost old errors or blamed innocent context");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_replay_preserves_tickets_and_memory
    );
    fn ring_watch_full_reset_preserves_ticket_namespace() -> TestResult {
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut old = RingWatch::new();
        let reserved = old.reserve().unwrap();
        let ticket = old.submitted(reserved, 97, job(1), health.clone(), 0);
        old.stop();
        if old.progress(100, 1) != 0
            || old.error(ticket) != Some(FsError::Canceled)
            || health.error() != Some(FsError::Canceled)
        {
            return TestResult::Fail("reset cancellation retired memory or lost errors");
        }
        let mut new = old.successor();
        let reserved = new.reserve().unwrap();
        let next = new.submitted(
            reserved,
            1,
            job(2),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        if next != ticket + 1
            || new.progress(0, 1) != ticket
            || new.error(ticket) != Some(FsError::Canceled)
            || new.progress(1, 2) != next
        {
            return TestResult::Fail("new hardware fences collided with old tickets");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_full_reset_preserves_ticket_namespace
    );
    fn ring_watch_front_timeout_rearms_on_completion() -> TestResult {
        let mut w = RingWatch::new();
        let reserved = w.reserve().unwrap();
        w.submitted(
            reserved,
            10,
            job(1),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        let reserved = w.reserve().unwrap();
        let second = w.submitted(
            reserved,
            11,
            job(2),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            1,
        );
        if w.progress(10, JOB_TIMEOUT_NS + 1) != 1
            || w.check(2 * JOB_TIMEOUT_NS).is_some()
            || w.check(2 * JOB_TIMEOUT_NS + 2) != Some((second, 2))
        {
            return TestResult::Fail("front job did not receive its own timeout");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_front_timeout_rearms_on_completion
    );
    fn ring_watch_ticket_wrap_skips_zero_without_completing_early() -> TestResult {
        let mut w = RingWatch::new();
        w.issued = u32::MAX - 1;
        w.completed = u32::MAX - 1;
        let reserved = w.reserve().unwrap();
        let last = w.submitted(
            reserved,
            u32::MAX,
            job(1),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        let reserved = w.reserve().unwrap();
        let next = w.submitted(
            reserved,
            0,
            job(2),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        assert_eq!(last, u32::MAX);
        assert_eq!(next, 1);
        assert_eq!(w.progress(u32::MAX - 1, 1), u32::MAX - 1);
        assert_eq!(w.progress(u32::MAX, 2), last);
        assert!(w.busy());
        assert_eq!(w.progress(0, 3), next);
        assert!(!w.busy());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_ticket_wrap_skips_zero_without_completing_early
    );
    fn ring_watch_late_pasid_fault_does_not_blame_reused_or_other_hub_vmid() -> TestResult {
        use crate::amdgpu_navi48_faults::{Hub, RecoveryScope};
        for case in 0..4 {
            let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
            let b = narf_lib::tcb_arena::TcbArc::new(Health::default());
            let c = narf_lib::tcb_arena::TcbArc::new(Health::default());
            let mut rings = [const { RingWatch::new() }; 4];
            for (ring, (vmid, pasid, health)) in [
                (5, 11, a.clone()),
                (5, 22, b.clone()), // reused GFX VMID, new address space
                (2, 11, a.clone()), // same PASID on a different VMID
                (5, 33, c.clone()), // independent MMHUB VMID 5
            ]
            .into_iter()
            .enumerate()
            {
                let job = Job::new(vmid, pasid, 0x1000, &[(0x2000, 4)]).unwrap();
                let reserved = rings[ring].reserve().unwrap();
                rings[ring].submitted(reserved, 10, job, health, 0);
                rings[ring].freeze();
            }
            let mut scope = RecoveryScope {
                vmids: 1 << 5,
                ..Default::default()
            };
            scope.pasids[0] = 11;
            match case {
                1 => scope.unattributed_vmids[0] = 1 << 5,
                2 => scope.unattributed_vmids[1] = 1 << 5,
                3 => scope.queues = 1 << 1,
                _ => {}
            }
            for (ring, w) in rings.iter_mut().enumerate() {
                w.faulted(scope, ring, if ring == 3 { Hub::Mm } else { Hub::Gfx });
            }
            assert_eq!(a.error(), Some(FsError::TimedOut));
            assert_eq!(
                b.error(),
                matches!(case, 1 | 3).then_some(FsError::Canceled)
            );
            assert_eq!(c.error(), (case == 2).then_some(FsError::Canceled));
            assert!(rings[0].replay().is_empty());
            assert!(rings[2].replay().is_empty());
            assert_eq!(rings[1].replay().len(), usize::from(!matches!(case, 1 | 3)));
            assert_eq!(rings[3].replay().len(), usize::from(case != 2));
            for w in &mut rings {
                assert_eq!(w.progress(100, 1), 0); // no premature retirement
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_late_pasid_fault_does_not_blame_reused_or_other_hub_vmid
    );
    fn ring_watch_coordinated_fault_recovery_pins_every_ring_until_replay() -> TestResult {
        let guilty = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let healthy = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut rings = [const { RingWatch::new() }; 3];
        for w in &mut rings {
            let reserved = w.reserve().unwrap();
            w.submitted(reserved, 10, job(1), guilty.clone(), 0);
            let reserved = w.reserve().unwrap();
            w.submitted(reserved, 11, job(2), healthy.clone(), 0);
            w.freeze();
        }
        let refs = narf_lib::tcb_arena::TcbArc::strong_count(&healthy);
        for w in &mut rings {
            assert_eq!(w.progress(99, 1), 0); // reset fence passed all old work
            assert!(w.refusing().is_some());
        }
        let scope = crate::amdgpu_navi48_faults::RecoveryScope {
            vmids: 1 << 1,
            pasids: core::array::from_fn(|i| if i == 0 { 1 } else { 0 }),
            ..Default::default()
        };
        for (ring, w) in rings.iter_mut().enumerate() {
            w.faulted(scope, ring, crate::amdgpu_navi48_faults::Hub::Gfx);
        }
        assert_eq!(guilty.error(), Some(FsError::TimedOut));
        assert_eq!(healthy.error(), None);
        for (ring, w) in rings.iter_mut().enumerate() {
            let jobs = w.replay();
            assert_eq!(jobs.len(), 1);
            let (ticket, job) = jobs[0];
            assert_eq!(ticket, 2);
            assert!(job.flush && job.map_pasid && job.ctx_switch);
            w.replayed(ticket, 100 + ring as u32);
        }
        // Cancellation or a later ring's error before the collective commit
        // must retain every allocation, including already-replayed jobs.
        for w in &mut rings {
            assert_eq!(w.progress(200, 2), 0);
        }
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&healthy), refs);
        for w in &mut rings {
            w.recovered(3);
        }
        for (ring, w) in rings.iter_mut().enumerate() {
            assert_eq!(w.progress(99, 4), 1);
            assert_eq!(w.error(1), Some(FsError::Canceled));
            assert_eq!(w.progress(100 + ring as u32, 5), 2);
            assert!(w.error(2).is_none());
        }
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&healthy), 1);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_coordinated_fault_recovery_pins_every_ring_until_replay
    );
    fn ring_watch_media_restart_cancels_sessions_and_commits_all_ledgers() -> TestResult {
        let media_context = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let healthy = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut rings = [const { RingWatch::new() }; 4];
        let reserved = rings[0].reserve().unwrap();
        rings[0].submitted(reserved, 10, job(1), media_context.clone(), 0);
        for w in &mut rings[..3] {
            let reserved = w.reserve().unwrap();
            w.submitted(reserved, 11, job(2), healthy.clone(), 0);
        }
        let reserved = rings[3].reserve().unwrap();
        rings[3].submitted(reserved, 10, job(1), media_context.clone(), 0);
        for w in &mut rings {
            w.freeze();
        }
        let retained = narf_lib::tcb_arena::TcbArc::strong_count(&healthy);
        rings[3].stop(); // restarting VCN clears codec context
        assert_eq!(media_context.error(), Some(FsError::Canceled));
        for (ring, w) in rings.iter_mut().enumerate() {
            let jobs = w.replay();
            assert_eq!(jobs.len(), usize::from(ring != 3));
            for (ticket, _) in jobs {
                w.replayed(ticket, u32::MAX);
            }
            // Frozen readers may skip hardware with a placeholder zero,
            // which would otherwise pass sequence MAX at wrap.
            assert_eq!(w.progress(0, 1), 0);
        }
        assert_eq!(
            narf_lib::tcb_arena::TcbArc::strong_count(&healthy),
            retained
        );
        // Platform drains all readers under READ_GENERATION before this
        // collective commit. Afterward it accepts only fresh hardware samples.
        for w in &mut rings {
            w.recovered(2);
        }
        assert_eq!(rings[3].progress(0, 3), 1);
        assert!(rings[3].error(1).is_some());
        for w in &mut rings[..3] {
            let before = w.progress(u32::MAX - 1, 3);
            assert!(w.busy());
            assert!(w.progress(u32::MAX, 4) != before);
            assert!(!w.busy());
        }
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&healthy), 1);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_media_restart_cancels_sessions_and_commits_all_ledgers
    );
    /// A reserved ticket waits for publication: it is not pending, so it
    /// neither completes nor times out; two reservations never share a
    /// ticket; abandoning one does not let the next publication consume
    /// it.
    fn ring_watch_reserved_ticket_waits_for_publication() -> TestResult {
        let mut w = RingWatch::new();
        let first = w.reserve().unwrap();
        let second = w.reserve().unwrap();
        if first == second {
            return TestResult::Fail("reservations collided");
        }
        if w.busy() || w.progress(0, 1) != 0 || w.check(JOB_TIMEOUT_NS + 1).is_some() {
            return TestResult::Fail("a reserved ticket completed or timed out");
        }
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        w.submitted(first, 5, job(1), health, 0);
        if w.progress(5, 2) != first || w.busy() {
            return TestResult::Fail("a published reservation did not complete");
        }
        w.unreserve(second);
        let third = w.reserve().unwrap();
        if third == second {
            return TestResult::Fail("an abandoned ticket was reused");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_reserved_ticket_waits_for_publication
    );

    fn ring_watch_retirement_follows_emission_order() -> TestResult {
        // A gang constituent and a single-ring job reserve in one order
        // and emit in the other: the later ticket's hardware fence
        // passing must not complete the earlier ticket before it runs.
        let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let mut w = RingWatch::new();
        let earlier = w.reserve().unwrap();
        let later = w.reserve().unwrap();
        // Later ticket emits first (physical 10), earlier second (11).
        w.submitted(later, 10, job(1), health.clone(), 0);
        w.submitted(earlier, 11, job(1), health, 0);
        let done = w.progress(10, 1);
        if !w.retired(done, later) || w.retired(done, earlier) {
            return TestResult::Fail("later emission completed the earlier ticket early");
        }
        if w.progress(11, 2) != later || w.busy() {
            return TestResult::Fail("both tickets must complete once both fences pass");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_retirement_follows_emission_order
    );
    fn ring_watch_holes_survive_later_completions_and_reset() -> TestResult {
        let mut w = RingWatch::new();
        let earlier = w.reserve().unwrap();
        let failed = w.reserve().unwrap();
        w.fail_ticket(failed, FsError::TimedOut);
        w.unreserve(failed);
        let later = w.reserve().unwrap();
        w.submitted(
            later,
            11,
            job(1),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        let done = w.progress(11, 1);
        assert!(w.retired(done, later));
        assert!(!w.retired(done, earlier) && !w.retired(done, failed));
        let abandoned = w.reserve().unwrap();
        w.submitted(
            earlier,
            12,
            job(1),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            2,
        );
        let done = w.progress(11, 3);
        assert!(!w.retired(done, earlier));
        let done = w.progress(12, 4);
        assert_eq!(done, later);
        assert!(w.retired(done, earlier));
        w.issued = u32::MAX;
        assert_eq!(w.reserve(), Ok(1));
        assert_eq!(w.reserve(), Err(FsError::Busy));
        let next = w.successor();
        assert!(!next.retired(next.completed(), failed));
        assert!(!next.retired(next.completed(), abandoned));
        assert_eq!(next.error(abandoned), Some(FsError::Canceled));
        assert_eq!(next.error(failed), Some(FsError::TimedOut));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_holes_survive_later_completions_and_reset
    );
    /// A ticket that never ran is past once no ticket up to it is left on the
    /// ring, and after a full reset; a job that ran or can still run never is.
    fn ring_watch_a_ticket_that_never_ran_is_past_after_those_before_it() -> TestResult {
        let mut w = RingWatch::new();
        let before = w.reserve().unwrap();
        let failed = w.reserve().unwrap();
        let after = w.reserve().unwrap();
        w.submitted(
            before,
            5,
            job(1),
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
            0,
        );
        w.fail_ticket(failed, FsError::TimedOut);
        assert!(!w.past(failed));
        w.unreserve(failed);
        assert!(!w.past(before) && !w.past(failed) && !w.past(after));
        let done = w.progress(5, 1);
        assert!(w.past(failed) && !w.retired(done, failed));
        assert!(w.retired(done, before) && !w.past(before) && !w.past(after));
        let next = w.successor();
        assert!(next.past(failed) && next.past(after) && !next.past(before));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        ring_watch_a_ticket_that_never_ran_is_past_after_those_before_it
    );
}
