// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runnable entity selection for native AMD rings. Linux DRM keeps FIFO within
//! each entity and selects among ready heads (drm/scheduler/sched_entity.c,
//! sched_main.c). Hardware emission and recovery stay with the backend.
use super::*;
use core::task::Waker;
use narf_lib::tcb_arena::TcbArc;

/// A Navi48 gang shares hardware lanes with two single-ring workers. Keep a
/// dispatch milestone on each affected lane of this context. Dropping the job
/// after emission or failure releases its milestone. Cancellation requeues it.
#[derive(Debug)]
pub(crate) struct LaneOrder {
    prior: [narf_lib::tcb_arena::TcbWeak<()>; 2],
    token: narf_lib::tcb_arena::TcbArc<()>,
}

type LaneTail = Option<(bool, narf_lib::tcb_arena::TcbWeak<()>)>;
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
            token: narf_lib::tcb_arena::TcbArc::new(()),
            prior: core::array::from_fn(|i| {
                tails[i]
                    .as_ref()
                    .filter(|(previous, _)| mask & (1 << i) != 0 && *previous != gang)
                    .map(|(_, before)| before.clone())
                    .unwrap_or_default()
            }),
        };
        let tail = narf_lib::tcb_arena::TcbArc::downgrade(&order.token);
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
    fn health(&self) -> &narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>;
    fn deps(&self) -> &[TcbArc<dyn narf_filesystem::DrmFence>];
    /// The edit of the job's address space that goes before it, as Linux has
    /// each job wait for `vm->last_update`. It takes as long as the jobs that
    /// the edit waits for.
    fn update(&self) -> Option<&crate::amdgpu_vm::Update>;
    fn order(&self) -> Option<&LaneOrder>;
}

struct Entry<T> {
    job: T,
    deadline: Option<u64>,
}

struct State<T> {
    entities: crate::tcb_map::TcbMap<usize, narf_lib::tcb_arena::TcbDeque<Entry<T>>>,
    heads: narf_lib::tcb_arena::TcbDeque<usize>,
    spare: narf_lib::tcb_arena::TcbDeque<Entry<T>>,
    version: u64,
    worker_started: bool,
    closed: Option<FsError>,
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
            entities: crate::tcb_map::TcbMap::new(),
            heads: narf_lib::tcb_arena::TcbDeque::new(),
            spare: narf_lib::tcb_arena::TcbDeque::new(),
            version: 0,
            worker_started: false,
            closed: None,
            parked: None,
        }))
    }

    /// Resolve the native owner only for the first activation. Its registry
    /// lock is independent of the queue lock. Competing first enqueues can
    /// acquire the same owner, but exactly one publishes the worker.
    pub fn enqueue<O>(
        &self,
        job: T,
        resolve_owner: impl FnOnce() -> Option<O>,
    ) -> Result<Option<O>, FsError> {
        let key = &**job.health() as *const _ as usize;
        let mut state = self.0.lock();
        let owner = if state.worker_started {
            None
        } else {
            if let Some(error) = state.closed {
                return Err(error);
            }
            drop(state);
            let owner = resolve_owner().ok_or(FsError::NoDevice)?;
            state = self.0.lock();
            Some(owner)
        };
        let (spawn, wake) = {
            if let Some(error) = state.closed {
                return Err(error);
            }
            let wake = if let Some(jobs) = state.entities.get_mut(&key) {
                jobs.push_back(Entry {
                    job,
                    deadline: None,
                });
                None
            } else {
                let mut jobs = core::mem::take(&mut state.spare);
                jobs.push_back(Entry {
                    job,
                    deadline: None,
                });
                state.entities.insert(key, jobs);
                state.heads.push_back(key);
                state.version = state.version.wrapping_add(1);
                state.parked.take()
            };
            (!core::mem::replace(&mut state.worker_started, true), wake)
        };
        drop(state);
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(if spawn { owner } else { None })
    }

    /// Whether no job is queued, or taken out and not yet emitted.
    pub fn is_empty(&self) -> bool {
        self.0.lock().entities.is_empty()
    }

    pub fn close(&self, error: FsError) {
        let wake = {
            let mut state = self.0.lock();
            state.closed.get_or_insert(error);
            state.version = state.version.wrapping_add(1);
            state.parked.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }

    #[cfg(feature = "kernel-test")]
    fn try_push(&self, job: T) -> Result<bool, FsError> {
        Ok(self.enqueue(job, || Some(()))?.is_some())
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
            let (count, version, closed) = {
                let mut state = self.0.lock();
                if state.heads.is_empty() {
                    state.parked = None;
                    return None;
                }
                (state.heads.len(), state.version, state.closed)
            };
            for _ in 0..count {
                let mut head = self.claim().expect("single ring worker");
                if let Some(error) = closed {
                    return Some((head, Err(error)));
                }
                let entry = head.entry.as_mut().expect("claimed job");
                let job = &entry.job;
                if job.health().lost_vram() || job.health().error().is_some() {
                    return Some((head, Ok(())));
                }
                if job
                    .order()
                    .is_some_and(|order| order.prior.iter().any(|p| p.strong_count() != 0))
                {
                    continue;
                }
                let made = match job.update().map(|update| update.made()) {
                    Some(Some(Err(e))) => return Some((head, Err(e))),
                    Some(None) => false,
                    None | Some(Some(Ok(()))) => true,
                };
                let mut waits = !made;
                let mut foreign = false;
                for fence in job.deps().iter().filter(|f| !f.is_signalled()) {
                    waits = true;
                    foreign |= fence.driver_name() != "amdgpu";
                }
                if !waits {
                    return Some((head, Ok(())));
                }
                if let Err(e) = crate::amdgpu_gem::ensure_placement_live(card) {
                    return Some((head, Err(e)));
                }
                if !foreign {
                    entry.deadline = None;
                    continue;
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

impl<T> Drop for SubmitQueue<T> {
    fn drop(&mut self) {
        let wake = self.0.lock().parked.take();
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

/// Park the ring worker between bursts. A parked task holds only a weak
/// owner reference, so exported job fences and device removal retain their
/// original lifetimes. The queue checks for work and arms its wake under
/// the same lock as enqueue, including when a job raced the last drain.
pub(crate) async fn serve_queue<O, T, F: Future<Output = ()>>(
    first: narf_lib::tcb_arena::TcbArc<O>,
    queue: impl Fn(&O) -> &SubmitQueue<T>,
    drain: impl Fn(narf_lib::tcb_arena::TcbArc<O>) -> F,
) {
    let owner = narf_lib::tcb_arena::TcbArc::downgrade(&first);
    drain(first).await;
    while let Some(engine) = core::future::poll_fn(|cx| {
        use core::task::Poll;
        let Some(engine) = owner.upgrade() else {
            return Poll::Ready(None);
        };
        {
            let mut state = queue(&engine).0.lock();
            if state.heads.is_empty() {
                if state.closed.is_some() {
                    return Poll::Ready(None);
                }
                if !state
                    .parked
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    state.parked = Some(cx.waker().clone());
                }
                return Poll::Pending;
            }
        }
        Poll::Ready(Some(engine))
    })
    .await
    {
        drain(engine).await;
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
            if state.spare.is_empty() {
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
        health: narf_lib::tcb_arena::TcbArc<Health>,
        deps: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
        update: Option<TcbArc<crate::amdgpu_vm::Update>>,
        order: Option<LaneOrder>,
    }
    impl SchedJob for Job {
        fn health(&self) -> &narf_lib::tcb_arena::TcbArc<Health> {
            &self.health
        }
        fn deps(&self) -> &[TcbArc<dyn narf_filesystem::DrmFence>] {
            &self.deps
        }
        fn update(&self) -> Option<&crate::amdgpu_vm::Update> {
            self.update.as_deref()
        }
        fn order(&self) -> Option<&LaneOrder> {
            self.order.as_ref()
        }
    }
    fn job(
        seq: usize,
        ctx: &narf_lib::tcb_arena::TcbArc<Health>,
        gate: Option<&TcbArc<Gate>>,
    ) -> Job {
        Job {
            seq,
            health: ctx.clone(),
            deps: gate
                .into_iter()
                .map(|g| g.clone() as TcbArc<dyn narf_filesystem::DrmFence>)
                .collect(),
            update: None,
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
        let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let b = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let c = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let gate = TcbArc::new(Gate(AtomicBool::new(false)));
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
        // An enqueue after the queue empties belongs to the same worker.
        assert!(!q.try_push(job(5, &a, None)).unwrap());
        assert_eq!(emit(&q), 5);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_ready_entity_passes_blocked_head_and_preserves_fifo
    );

    /// `amdgpu_cs_vm_handling`: a job waits for the edit of its address space that
    /// goes before it, for as long as that takes, and fails if the edit's card is
    /// lost. The jobs of others pass it. The fence of another driver has a time
    /// limit.
    fn amd_job_waits_for_the_edit_before_it() -> TestResult {
        use crate::amdgpu_vm::Update;
        let q = SubmitQueue::new();
        let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let b = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let limited = |ctx: &narf_lib::tcb_arena::TcbArc<Health>| {
            let state = q.0.lock();
            let jobs = state.entities.get(&(&**ctx as *const _ as usize));
            jobs.and_then(|jobs| jobs.front())
                .is_some_and(|entry| entry.deadline.is_some())
        };
        let (made, lost) = (Update::new(), Update::new());
        for (seq, update) in [(1, &made), (2, &lost)] {
            q.try_push(Job {
                update: Some(update.clone()),
                ..job(seq, &a, None)
            })
            .unwrap();
        }
        q.try_push(job(3, &b, None)).unwrap();
        assert_eq!(emit(&q), 3);
        let gate = TcbArc::new(Gate(AtomicBool::new(false)));
        q.try_push(job(4, &b, Some(&gate))).unwrap();
        assert!(poll(&q).is_pending());
        assert!(!limited(&a) && limited(&b));
        gate.0.store(true, Ordering::Release);
        made.end_for_test(false);
        let sequence = [emit(&q), emit(&q)];
        assert!(sequence == [1, 4] || sequence == [4, 1]);
        assert!(poll(&q).is_pending());
        lost.end_for_test(true);
        let mut next = core::pin::pin!(q.next(0xfeed_a411));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some((head, Err(FsError::NoDevice)))) = next.as_mut().poll(&mut cx) else {
            return TestResult::Fail("a job behind an edit that failed ran");
        };
        assert_eq!(head.job().seq, 2);
        head.disarm();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_job_waits_for_the_edit_before_it
    );

    struct TestEngine {
        queue: SubmitQueue<Job>,
        emitted: core::sync::atomic::AtomicUsize,
    }
    impl TestEngine {
        async fn drain(this: narf_lib::tcb_arena::TcbArc<Self>) {
            while let Some((job, ready)) = this.queue.next(0xfeed_a411).await {
                ready.unwrap();
                this.emitted.fetch_add(1, Ordering::Relaxed);
                job.disarm();
            }
        }
    }

    struct WakeCount(core::sync::atomic::AtomicUsize);
    impl alloc::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn amd_idle_worker_wakes_once_per_burst_and_releases_owner() -> TestResult {
        let engine = narf_lib::tcb_arena::TcbArc::new(TestEngine {
            queue: SubmitQueue::new(),
            emitted: core::sync::atomic::AtomicUsize::new(0),
        });
        let ctx = narf_lib::tcb_arena::TcbArc::new(Health::default());
        assert!(matches!(
            engine.queue.enqueue(job(0, &ctx, None), || None::<
                narf_lib::tcb_arena::TcbArc<TestEngine>,
            >),
            Err(FsError::NoDevice)
        ));
        let first = engine
            .queue
            .enqueue(job(1, &ctx, None), || Some(engine.clone()))
            .unwrap()
            .unwrap();
        let mut task = core::pin::pin!(serve_queue(first, |e| &e.queue, TestEngine::drain));
        let wakes = Arc::new(WakeCount(core::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(engine.emitted.load(Ordering::Relaxed), 1);
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&engine), 1);
        for seq in 2..5 {
            assert!(engine
                .queue
                .enqueue::<()>(job(seq, &ctx, None), || panic!("second worker"))
                .unwrap()
                .is_none());
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(engine.emitted.load(Ordering::Relaxed), 4);
        drop(engine);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
        assert!(task.as_mut().poll(&mut cx).is_ready());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_idle_worker_wakes_once_per_burst_and_releases_owner
    );

    fn amd_closed_queue_wakes_blocked_job_and_rejects_new_reservations() -> TestResult {
        let q = SubmitQueue::new();
        let ctx = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let gate = TcbArc::new(Gate(AtomicBool::new(false)));
        q.try_push(job(1, &ctx, Some(&gate))).unwrap();
        let wakes = Arc::new(WakeCount(core::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut next = core::pin::pin!(q.next(0xfeed_a411));
        assert!(next.as_mut().poll(&mut cx).is_pending());
        q.close(FsError::Canceled);
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
        let Poll::Ready(Some((head, Err(FsError::Canceled)))) = next.as_mut().poll(&mut cx) else {
            return TestResult::Fail("withdrawal stranded a blocked job");
        };
        head.disarm();
        assert!(matches!(
            q.try_push(job(2, &ctx, None)),
            Err(FsError::Canceled)
        ));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_closed_queue_wakes_blocked_job_and_rejects_new_reservations
    );

    fn amd_claim_can_return_after_concurrent_queue_growth() -> TestResult {
        let q = SubmitQueue::new();
        let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
        q.try_push(job(0, &a, None)).unwrap();
        let Poll::Ready(Some(head)) = poll(&q) else {
            panic!("first head")
        };
        for n in 1..128 {
            q.try_push(job(n, &a, None)).unwrap();
            q.try_push(job(
                n,
                &narf_lib::tcb_arena::TcbArc::new(Health::default()),
                None,
            ))
            .unwrap();
        }
        let key = &*a as *const _ as usize;
        drop(head);
        let state = q.0.lock();
        assert!(state
            .entities
            .get(&key)
            .expect("entity")
            .iter()
            .map(|e| e.job.seq)
            .eq(0..128));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_cs",
        amd_claim_can_return_after_concurrent_queue_growth
    );

    fn navi48_gang_orders_both_entity_lanes_without_blocking_other_contexts() -> TestResult {
        let single = SubmitQueue::new();
        let gangs = SubmitQueue::new();
        let a = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let b = narf_lib::tcb_arena::TcbArc::new(Health::default());
        let gate = TcbArc::new(Gate(AtomicBool::new(false)));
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
