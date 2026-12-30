// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Terminal job completion. Cancelling a wait never cancels GPU ownership.

use alloc::collections::BTreeMap;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use narf_lib::sync::SharedRegistryLock;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JobError {
    /// Lost to a full GT reset.
    Reset,
    /// Overran its deadline or was reset by GuC: taken off its engine alone,
    /// with its context banned (Linux -ETIME / -EIO).
    Hang,
}

#[derive(Debug)]
struct State {
    submitted: bool,
    result: Option<Result<(), JobError>>,
    waiters: BTreeMap<u64, Waker>,
    next_waiter: u64,
}

#[derive(Debug)]
pub struct CompletionFence {
    state: SharedRegistryLock<State>,
    /// What [`CompletionFence::as_drm_fence`] gave out last.
    view: SharedRegistryLock<Option<narf_lib::tcb_arena::TcbWeak<CompletionFenceRef>>>,
}

impl Default for CompletionFence {
    fn default() -> Self {
        Self::new()
    }
}

impl CompletionFence {
    pub fn new() -> Self {
        Self {
            state: SharedRegistryLock::new(State {
                submitted: false,
                result: None,
                waiters: BTreeMap::new(),
                next_waiter: 0,
            }),
            view: SharedRegistryLock::new(None),
        }
    }

    pub fn result(&self) -> Option<Result<(), JobError>> {
        self.state.lock().result
    }

    /// The request owner has received GuC's scheduling-enable acknowledgement.
    /// Ordinary waiters and GEM reservations still require terminal completion.
    pub(crate) fn mark_submitted(&self) {
        self.state.lock().submitted = true;
    }

    /// Only the hardware request owner may establish a terminal result.
    pub(crate) fn signal(&self, result: Result<(), JobError>) {
        let waiters = {
            let mut state = self.state.lock();
            if state.result.is_some() {
                return;
            }
            state.result = Some(result);
            core::mem::take(&mut state.waiters)
        };
        for (_, waker) in waiters {
            waker.wake();
        }
    }

    pub fn wait(&self) -> FenceWait<'_> {
        FenceWait {
            fence: self,
            waiter: None,
        }
    }
}

impl narf_filesystem::DrmFence for CompletionFence {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.result().is_some()
    }

    fn status(&self) -> i32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        match self.result() {
            None => 0,
            Some(Ok(())) => 1,
            Some(Err(JobError::Hang)) => -62, // ETIME: isolated user hang.
            Some(Err(JobError::Reset)) => -5, // EIO: lost GT incarnation.
        }
    }

    fn is_submit_ready(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let state = self.state.lock();
        state.submitted || state.result.is_some()
    }

    fn wait(&self, timeout_ms: u64) -> bool {
        // The synchronous fence ABI is used by kernel callers and sync_file
        // fallbacks. Never nest block_on inside an executor poll: the GT owner
        // is another task. Intel ioctls use the async reservation wait instead.
        let deadline =
            narf_time::monotonic_ns().saturating_add(timeout_ms.saturating_mul(1_000_000));
        loop {
            // poll_timeout_us: expiry is sampled before the condition, so a
            // fence signalled by the deadline is never reported unsignalled.
            let expired = narf_time::monotonic_ns() >= deadline;
            if self.result().is_some() {
                return true;
            }
            if expired {
                return false;
            }
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }

    // Separate GuC LRCs may finish out of order. They must never share an
    // ordered dma_fence context, or dma_resv would discard a live dependency.
    fn driver_name(&self) -> &str {
        "intel-gpu"
    }

    fn timeline_name(&self) -> &str {
        "rcs0"
    }
}

/// `TcbArc<dyn DrmFence>` view of an arena-held completion fence:
/// the fence object itself lives in the TCB arena, so the
/// trait-object holder wraps the arena reference.
#[derive(Debug)]
struct CompletionFenceRef(narf_lib::tcb_arena::TcbArc<CompletionFence>);

impl narf_filesystem::DrmFence for CompletionFenceRef {
    fn is_signalled(&self) -> bool {
        narf_filesystem::DrmFence::is_signalled(&*self.0)
    }
    fn status(&self) -> i32 {
        narf_filesystem::DrmFence::status(&*self.0)
    }
    fn is_submit_ready(&self) -> bool {
        narf_filesystem::DrmFence::is_submit_ready(&*self.0)
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        narf_filesystem::DrmFence::wait(&*self.0, timeout_ms)
    }
    fn driver_name(&self) -> &str {
        narf_filesystem::DrmFence::driver_name(&*self.0)
    }
    fn timeline_name(&self) -> &str {
        narf_filesystem::DrmFence::timeline_name(&*self.0)
    }
}

impl CompletionFence {
    /// The fence for reservations, syncobjs and sync files. It is the same
    /// `TcbArc` for as long as someone holds one: a job is one `dma_fence`, and
    /// users tell fences apart by their address.
    pub fn as_drm_fence(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
    ) -> narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence> {
        let mut view = this.view.lock();
        if let Some(live) = view.as_ref().and_then(|weak| weak.upgrade()) {
            return live;
        }
        let new = narf_lib::tcb_arena::TcbArc::new(CompletionFenceRef(this.clone()));
        *view = Some(narf_lib::tcb_arena::TcbArc::downgrade(&new));
        new
    }
}

#[derive(Debug)]
pub struct FenceWait<'a> {
    fence: &'a CompletionFence,
    waiter: Option<u64>,
}

impl Future for FenceWait<'_> {
    type Output = Result<(), JobError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.fence.state.lock();
        if let Some(result) = state.result {
            return Poll::Ready(result);
        }
        let key = *this.waiter.get_or_insert_with(|| {
            let key = state.next_waiter;
            state.next_waiter = key.checked_add(1).expect("Intel fence waiter id exhausted");
            key
        });
        if !state
            .waiters
            .get(&key)
            .is_some_and(|w| w.will_wake(cx.waker()))
        {
            state.waiters.insert(key, cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for FenceWait<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.waiter {
            self.fence.state.lock().waiters.remove(&key);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn smoke_wait_ownership() -> TestResult {
        let fence = CompletionFence::new();
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut cancelled = fence.wait();
        let mut retained = fence.wait();
        if Pin::new(&mut cancelled).poll(&mut cx).is_ready()
            || Pin::new(&mut retained).poll(&mut cx).is_ready()
        {
            return TestResult::Fail("uncompleted job signalled");
        }
        drop(cancelled);
        if fence.result().is_some() || fence.state.lock().waiters.len() != 1 {
            return TestResult::Fail("wait cancellation changed job ownership");
        }
        fence.signal(Err(JobError::Reset));
        fence.signal(Ok(()));
        if counter.0.load(Ordering::Relaxed) != 1
            || Pin::new(&mut retained).poll(&mut cx) != Poll::Ready(Err(JobError::Reset))
        {
            return TestResult::Fail("terminal error or wake lost");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_fence", smoke_wait_ownership);

    fn smoke_submission_does_not_complete_or_wake_terminal_waiters() -> TestResult {
        use narf_filesystem::DrmFence;
        let fence = CompletionFence::new();
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut wait = fence.wait();
        assert!(!fence.is_submit_ready());
        assert_eq!(fence.status(), 0);
        assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());
        fence.mark_submitted();
        fence.mark_submitted();
        assert!(fence.is_submit_ready());
        assert!(!fence.is_signalled());
        assert!(!narf_filesystem::DrmFence::wait(&fence, 0));
        assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());
        assert_eq!(counter.0.load(Ordering::Relaxed), 0);
        fence.signal(Ok(()));
        assert_eq!(fence.status(), 1);
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(Pin::new(&mut wait).poll(&mut cx), Poll::Ready(Ok(())));
        let reset = CompletionFence::new();
        reset.signal(Err(JobError::Reset));
        assert!(reset.is_submit_ready());
        assert!(reset.is_signalled());
        assert_eq!(reset.status(), -5);
        let hang = CompletionFence::new();
        hang.signal(Err(JobError::Hang));
        assert!(hang.is_signalled());
        assert_eq!(hang.status(), -62);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_fence",
        smoke_submission_does_not_complete_or_wake_terminal_waiters
    );

    /// A job is one `dma_fence` to its users, and its view goes with the last.
    fn smoke_a_job_is_one_drm_fence() -> TestResult {
        let fence = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        let first = CompletionFence::as_drm_fence(&fence);
        assert!(narf_lib::tcb_arena::TcbArc::ptr_eq(
            &first,
            &CompletionFence::as_drm_fence(&fence)
        ));
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&fence), 2);
        drop(first);
        assert_eq!(narf_lib::tcb_arena::TcbArc::strong_count(&fence), 1);
        fence.signal(Ok(()));
        assert!(CompletionFence::as_drm_fence(&fence).is_signalled());
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_fence", smoke_a_job_is_one_drm_fence);
}
