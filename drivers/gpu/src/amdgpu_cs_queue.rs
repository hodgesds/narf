// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runnable entity selection for native AMD rings. Linux DRM keeps FIFO within
//! each entity and selects among ready heads (drm/scheduler/sched_entity.c,
//! sched_main.c). Hardware emission and recovery stay with the backend.
use super::*;
use alloc::collections::VecDeque;
use alloc::sync::Weak;
use core::task::Waker;
use hashbrown::HashMap;
use rustc_hash::FxBuildHasher;

/// A Navi48 gang shares hardware lanes with two single-ring workers. Keep a
/// dispatch milestone on each affected lane of this context. Dropping the job
/// after emission or failure releases its milestone. Cancellation requeues it.
#[derive(Debug)]
pub(crate) struct LaneOrder {
    prior: [Weak<()>; 2],
    token: Arc<()>,
}

type LaneTail = Option<(bool, Weak<()>)>;
#[derive(Debug)]
pub(crate) struct LaneTails(IrqSafeSpinLock<[LaneTail; 2]>);

impl Default for LaneTails {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new([None, None]))
    }
}

impl LaneTails {
    pub fn enqueue<R>(
        &self,
        mask: u8,
        gang: bool,
        push: impl FnOnce(LaneOrder) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        let mut tails = self.0.lock();
        let order = LaneOrder {
            token: Arc::new(()),
            prior: core::array::from_fn(|i| {
                tails[i]
                    .as_ref()
                    .filter(|(previous, _)| mask & (1 << i) != 0 && *previous != gang)
                    .map(|(_, before)| before.clone())
                    .unwrap_or_default()
            }),
        };
        let tail = Arc::downgrade(&order.token);
        let result = push(order)?;
        for (i, entry) in tails.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                *entry = Some((gang, tail.clone()));
            }
        }
        Ok(result)
    }
}

pub(crate) trait SchedJob {
    fn health(&self) -> &Arc<crate::amdgpu_ctx::Health>;
    fn deps(&self) -> &[Arc<dyn narf_filesystem::DrmFence>];
    fn order(&self) -> Option<&LaneOrder>;
}

struct Entry<T> {
    job: T,
    deadline: Option<u64>,
}

struct State<T> {
    entities: HashMap<usize, VecDeque<Entry<T>>, FxBuildHasher>,
    heads: VecDeque<usize>,
    spare: VecDeque<Entry<T>>,
    version: u64,
    draining: bool,
    parked: Option<Waker>,
}

pub(crate) struct SubmitQueue<T = QueuedJob>(IrqSafeSpinLock<State<T>>);
impl<T> core::fmt::Debug for SubmitQueue<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubmitQueue")
            .field("entities", &self.0.lock().entities.len())
            .finish()
    }
}

impl<T: SchedJob> SubmitQueue<T> {
    pub const fn new() -> Self {
        Self(IrqSafeSpinLock::new(State {
            entities: HashMap::with_hasher(FxBuildHasher),
            heads: VecDeque::new(),
            spare: VecDeque::new(),
            version: 0,
            draining: false,
            parked: None,
        }))
    }

    pub fn try_push(&self, job: T) -> Result<bool, FsError> {
        let key = Arc::as_ptr(job.health()) as usize;
        let (spawn, wake) = {
            let mut state = self.0.lock();
            let wake = if let Some(jobs) = state.entities.get_mut(&key) {
                // The worker can return one claimed head without allocating.
                jobs.try_reserve(2).map_err(|_| FsError::OutOfMemory)?;
                jobs.push_back(Entry {
                    job,
                    deadline: None,
                });
                None
            } else {
                let mut jobs = core::mem::take(&mut state.spare);
                jobs.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
                state
                    .entities
                    .try_reserve(1)
                    .map_err(|_| FsError::OutOfMemory)?;
                // One entity can be off the rotation while its head is checked.
                state
                    .heads
                    .try_reserve(2)
                    .map_err(|_| FsError::OutOfMemory)?;
                jobs.push_back(Entry {
                    job,
                    deadline: None,
                });
                state.entities.insert(key, jobs);
                state.heads.push_back(key);
                state.version = state.version.wrapping_add(1);
                state.parked.take()
            };
            (!core::mem::replace(&mut state.draining, true), wake)
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(spawn)
    }

    fn claim(&self) -> Option<Claim<'_, T>> {
        let mut state = self.0.lock();
        let key = state.heads.pop_front()?;
        let entry = state
            .entities
            .get_mut(&key)
            .expect("queued entity")
            .pop_front()
            .expect("entity head");
        Some(Claim {
            queue: self,
            key,
            entry: Some(entry),
        })
    }

    /// Check one head per entity per pass. Fence callbacks may retire buffers
    /// and enter other queues, so the worker calls them outside the queue lock.
    pub async fn next(&self, card: u32) -> Option<(Claim<'_, T>, Result<(), FsError>)> {
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            let (count, version) = {
                let mut state = self.0.lock();
                if state.heads.is_empty() {
                    state.draining = false;
                    state.parked = None;
                    return None;
                }
                (state.heads.len(), state.version)
            };
            for _ in 0..count {
                let mut head = self.claim().expect("single ring worker");
                let entry = head.entry.as_mut().expect("claimed job");
                let job = &entry.job;
                if job.health().reset_epoch() != crate::amdgpu_ctx::recoveries()
                    || job.health().error().is_some()
                {
                    return Some((head, Ok(())));
                }
                if job
                    .order()
                    .is_some_and(|order| order.prior.iter().any(|p| p.strong_count() != 0))
                {
                    continue;
                }
                if job.deps().iter().all(|f| f.is_signalled()) {
                    return Some((head, Ok(())));
                }
                if let Err(e) = crate::amdgpu_gem::ensure_placement_live(card) {
                    return Some((head, Err(e)));
                }
                if narf_time::monotonic_ns()
                    >= *entry.deadline.get_or_insert_with(super::dep_deadline)
                {
                    return Some((head, Err(FsError::TimedOut)));
                }
            }
            let until = narf_time::monotonic_ns().saturating_add(100_000);
            let mut irq = core::pin::pin!(crate::amdgpu_fence_navi22::wait_change(observed, until));
            core::future::poll_fn(|cx| {
                {
                    let mut state = self.0.lock();
                    if state.version != version {
                        return core::task::Poll::Ready(());
                    }
                    if !state
                        .parked
                        .as_ref()
                        .is_some_and(|w| w.will_wake(cx.waker()))
                    {
                        state.parked = Some(cx.waker().clone());
                    }
                }
                irq.as_mut().poll(cx)
            })
            .await;
        }
    }
}

pub(crate) struct Claim<'a, T> {
    queue: &'a SubmitQueue<T>,
    key: usize,
    entry: Option<Entry<T>>,
}
impl<T> Claim<'_, T> {
    pub fn job(&self) -> &T {
        &self.entry.as_ref().expect("live claim").job
    }
    pub fn disarm(mut self) {
        self.entry.take();
    }
}
impl<T> Drop for Claim<'_, T> {
    fn drop(&mut self) {
        let mut state = self.queue.0.lock();
        let jobs = state.entities.get_mut(&self.key).expect("claimed entity");
        if let Some(entry) = self.entry.take() {
            jobs.push_front(entry);
        }
        if jobs.is_empty() {
            let empty = state.entities.remove(&self.key).expect("claimed entity");
            if empty.capacity() > state.spare.capacity() {
                state.spare = empty;
            }
        } else {
            state.heads.push_back(self.key);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::amdgpu_ctx::Health;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, Poll};
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct Gate(AtomicBool);
    impl narf_filesystem::DrmFence for Gate {
        fn is_signalled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }
    struct Job {
        seq: usize,
        health: Arc<Health>,
        deps: Vec<Arc<dyn narf_filesystem::DrmFence>>,
        order: Option<LaneOrder>,
    }
    impl SchedJob for Job {
        fn health(&self) -> &Arc<Health> {
            &self.health
        }
        fn deps(&self) -> &[Arc<dyn narf_filesystem::DrmFence>] {
            &self.deps
        }
        fn order(&self) -> Option<&LaneOrder> {
            self.order.as_ref()
        }
    }
    fn job(seq: usize, ctx: &Arc<Health>, gate: Option<&Arc<Gate>>) -> Job {
        Job {
            seq,
            health: ctx.clone(),
            deps: gate
                .into_iter()
                .map(|g| g.clone() as Arc<dyn narf_filesystem::DrmFence>)
                .collect(),
            order: None,
        }
    }
    fn poll(q: &SubmitQueue<Job>) -> Poll<Option<Claim<'_, Job>>> {
        let mut f = core::pin::pin!(q.next(0xfeed_a411));
        f.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .map(|out| {
                out.map(|(head, ready)| {
                    ready.unwrap();
                    head
                })
            })
    }
    fn emit(q: &SubmitQueue<Job>) -> usize {
        let Poll::Ready(Some(head)) = poll(q) else {
            panic!("missing runnable job")
        };
        let seq = head.job().seq;
        head.disarm();
        seq
    }

    fn amd_ready_entity_passes_blocked_head_and_preserves_fifo() -> TestResult {
        let q = SubmitQueue::new();
        let a = Arc::new(Health::default());
        let b = Arc::new(Health::default());
        let c = Arc::new(Health::default());
        let gate = Arc::new(Gate(AtomicBool::new(false)));
        assert!(q.try_push(job(1, &a, Some(&gate))).unwrap());
        assert!(!q.try_push(job(2, &a, None)).unwrap());
        assert!(poll(&q).is_pending());
        assert!(!q.try_push(job(3, &b, None)).unwrap());
        assert!(!q.try_push(job(4, &c, Some(&gate))).unwrap());
        assert_eq!(emit(&q), 3);
        assert!(poll(&q).is_pending());
        gate.0.store(true, Ordering::Release);
        let sequence = [emit(&q), emit(&q), emit(&q)];
        assert!(sequence == [1, 4, 2] || sequence == [4, 1, 2]);
        assert!(matches!(poll(&q), Poll::Ready(None)));
        // An enqueue after worker stand-down elects a fresh worker.
        assert!(q.try_push(job(5, &a, None)).unwrap());
        assert_eq!(emit(&q), 5);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_ready_entity_passes_blocked_head_and_preserves_fifo
    );

    fn amd_claim_can_return_after_concurrent_queue_growth() -> TestResult {
        let q = SubmitQueue::new();
        let a = Arc::new(Health::default());
        q.try_push(job(0, &a, None)).unwrap();
        let Poll::Ready(Some(head)) = poll(&q) else {
            panic!("first head")
        };
        for n in 1..128 {
            q.try_push(job(n, &a, None)).unwrap();
            q.try_push(job(n, &Arc::new(Health::default()), None))
                .unwrap();
        }
        let key = Arc::as_ptr(&a) as usize;
        let capacity = {
            let state = q.0.lock();
            (state.heads.capacity(), state.entities[&key].capacity())
        };
        drop(head);
        let state = q.0.lock();
        assert_eq!(
            (state.heads.capacity(), state.entities[&key].capacity()),
            capacity
        );
        assert!(state.entities[&key].iter().map(|e| e.job.seq).eq(0..128));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_claim_can_return_after_concurrent_queue_growth
    );

    fn navi48_gang_orders_both_entity_lanes_without_blocking_other_contexts() -> TestResult {
        let single = SubmitQueue::new();
        let gangs = SubmitQueue::new();
        let a = Arc::new(Health::default());
        let b = Arc::new(Health::default());
        let gate = Arc::new(Gate(AtomicBool::new(false)));
        let push = |q: &SubmitQueue<Job>, mask, gang, mut j: Job| {
            let health = j.health.clone();
            health
                .lanes()
                .enqueue(mask, gang, |order| {
                    j.order = Some(order);
                    q.try_push(j)
                })
                .unwrap()
        };
        push(&single, 1, false, job(1, &a, Some(&gate)));
        push(&gangs, 3, true, job(2, &a, None));
        push(&single, 2, false, job(3, &a, None));
        push(&gangs, 3, true, job(4, &b, None));
        assert_eq!(emit(&gangs), 4);
        assert!(poll(&gangs).is_pending());
        gate.0.store(true, Ordering::Release);
        assert_eq!(emit(&single), 1);
        assert!(poll(&single).is_pending());
        assert_eq!(emit(&gangs), 2);
        assert_eq!(emit(&single), 3);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        navi48_gang_orders_both_entity_lanes_without_blocking_other_contexts
    );
}
