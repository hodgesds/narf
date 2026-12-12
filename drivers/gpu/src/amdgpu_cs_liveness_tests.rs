// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
struct Faults {
    ring: u32,
    ready: AtomicBool,
    error: AtomicU8,
}
impl Submitter for Faults {
    fn submit<'a>(
        &'a self,
        _: &'a VmState,
        _: &'a Submission,
        _: &'a Arc<crate::amdgpu_ctx::Health>,
        _: &'a [Arc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn signalled(&self, _: u64) -> bool {
        self.ready.load(Ordering::Acquire)
    }
    fn retired(&self, _: u64) -> bool {
        false
    }
    fn error(&self, _: u64) -> Option<FsError> {
        match self.error.load(Ordering::Acquire) {
            1 => Some(FsError::Canceled),
            2 => Some(FsError::TimedOut),
            3 => Some(FsError::NoDevice),
            _ => None,
        }
    }
    fn ring_for(&self, ip: u32, instance: u32, ring: u32) -> Option<u32> {
        (ip == uapi::AMDGPU_HW_IP_GFX && instance == 0 && ring == 0).then_some(self.ring)
    }
    fn wait(
        &self,
        ticket: u64,
        _: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
        Box::pin(async move { Ok(self.signalled(ticket)) })
    }
}
fn cs_wait_errors_survive_engine_replacement_and_unregistration() -> TestResult {
    const CARD: u32 = 0xfeed_0406;
    let vm = VmState::new();
    let gem = crate::amdgpu_gem::GemState::new();
    let ctx = crate::amdgpu_ctx::CtxState::new();
    let id = ctx.alloc(0).unwrap();
    let syncobjs = IrqSafeSpinLock::new(crate::drm::syncobj::SyncObjTable::new());
    let lists = crate::amdgpu_bo_list::BoListTable::new();
    let open = CsOpen {
        vm: &vm,
        gem: &gem,
        ctx: &ctx,
        syncobjs: &syncobjs,
        bo_lists: &lists,
        files: None,
    };
    let old = Arc::new(Faults {
        ring: 0x10,
        ready: AtomicBool::new(true),
        error: AtomicU8::new(0),
    });
    let engine = old.clone() as Arc<dyn Submitter>;
    let ticket = 0x10u64 << 32 | 7;
    ctx.jobs.record(
        id,
        (uapi::AMDGPU_HW_IP_GFX, 0, 0),
        JobFence::new(&engine, CARD, ticket, vm.owner()),
    );
    let replacement: Arc<dyn Submitter> = Arc::new(Faults {
        ring: 0x20,
        ready: AtomicBool::new(true),
        error: AtomicU8::new(0),
    });
    let run = |f| narf_scheduler::block_on_spin(f);
    for current in [Some(&replacement), None] {
        for (code, expected) in [
            (1, FsError::Canceled),
            (2, FsError::TimedOut),
            (3, FsError::NoDevice),
        ] {
            old.error.store(code, Ordering::Release);
            for handle in [ticket, u64::MAX] {
                let mut req = [0u8; 32];
                req[..8].copy_from_slice(&handle.to_le_bytes());
                req[16..20].copy_from_slice(&uapi::AMDGPU_HW_IP_GFX.to_le_bytes());
                req[28..32].copy_from_slice(&id.to_le_bytes());
                assert_eq!(
                    run(wait_cs(CARD, current, req.as_mut_ptr() as usize, &open)),
                    Err(expected)
                );
            }
            let mut fence = [0u8; 24];
            fence[..4].copy_from_slice(&id.to_le_bytes());
            fence[4..8].copy_from_slice(&uapi::AMDGPU_HW_IP_GFX.to_le_bytes());
            fence[16..24].copy_from_slice(&ticket.to_le_bytes());
            for all in [0u32, 1] {
                let mut req = [0u8; 24];
                req[..8].copy_from_slice(&(fence.as_ptr() as u64).to_le_bytes());
                req[8..12].copy_from_slice(&1u32.to_le_bytes());
                req[12..16].copy_from_slice(&all.to_le_bytes());
                assert_eq!(
                    narf_scheduler::block_on_spin(wait_fences(
                        CARD,
                        current,
                        req.as_mut_ptr() as usize,
                        &open
                    )),
                    Err(expected)
                );
            }
        }
    }
    assert!(!engine.retired(ticket));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-errors",
    cs_wait_errors_survive_engine_replacement_and_unregistration
);

fn cs_fence_history_keeps_pending_and_scopes_last_fence_to_context() -> TestResult {
    let history = History::new();
    let raw = Arc::new(Faults {
        ring: 1,
        ready: AtomicBool::new(false),
        error: AtomicU8::new(0),
    });
    let engine = raw.clone() as Arc<dyn Submitter>;
    let ip = (uapi::AMDGPU_HW_IP_GFX, 0, 0);
    let t = |s: u32| 1u64 << 32 | u64::from(s);
    for seq in 1..=100 {
        history.record(1, ip, JobFence::new(&engine, 1, t(seq), 1));
    }
    let get = |context, ticket| {
        history
            .resolve(1, context, ip, ticket)
            .map(|r| r.map(|j| j.map(|j| j.seq)))
    };
    assert_eq!(get(1, t(1)), Some(Ok(Some(t(1)))));
    assert_eq!(get(1, t(101)), Some(Err(FsError::InvalidData)));
    assert_eq!(get(2, t(1)), None);
    raw.ready.store(true, Ordering::Release);
    for seq in 101..=200 {
        history.record(1, ip, JobFence::new(&engine, 1, t(seq), 1));
    }
    assert_eq!(get(1, t(1)), Some(Ok(None)));
    history.record(2, ip, JobFence::new(&engine, 1, t(201), 2));
    assert_eq!(get(1, u64::MAX), Some(Ok(Some(t(200)))));
    assert_eq!(get(2, u64::MAX), Some(Ok(Some(t(201)))));
    history.forget(1);
    assert_eq!(get(1, t(200)), None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-errors",
    cs_fence_history_keeps_pending_and_scopes_last_fence_to_context
);

fn cs_kernel_dependency_wait_refuses_terminal_card() -> TestResult {
    struct Never;
    impl narf_filesystem::DrmFence for Never {
        fn is_signalled(&self) -> bool {
            false
        }
        fn wait(&self, _: u64) -> bool {
            false
        }
        fn driver_name(&self) -> &str {
            "test"
        }
    }
    const CARD: u32 = 0xfeed_0405;
    let guard = narf_scheduler::block_on_spin(crate::amdgpu_gem::lock_placement(CARD));
    crate::amdgpu_gem::mark_placement_lost(CARD);
    // Device loss refuses an unsignalled foreign dependency immediately;
    // it need not wait for a timeout or the quarantined admission mutex.
    let result = narf_scheduler::block_on_spin(wait_kernel(
        CARD,
        alloc::vec![Arc::new(Never) as Arc<dyn narf_filesystem::DrmFence>],
        narf_time::monotonic_ns(),
    ));
    assert_eq!(result, Err(FsError::NoDevice));
    drop(guard);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-transfer",
    cs_kernel_dependency_wait_refuses_terminal_card
);

fn cs_admission_rechecks_kernel_fences_after_releasing_placement() -> TestResult {
    use core::task::{Context, Poll, Waker};

    struct Fence(AtomicBool);
    impl narf_filesystem::DrmFence for Fence {
        fn is_signalled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }

    const CARD: u32 = 0xfeed_0417;
    let vm = VmState::new();
    let first = Arc::new(Fence(AtomicBool::new(false)));
    let second = Arc::new(Fence(AtomicBool::new(false)));
    vm.depend_on(alloc::vec![first.clone()]);
    let mut admission =
        core::pin::pin!(admit_submission(CARD, &vm, &[], narf_time::monotonic_ns()));
    let mut cx = Context::from_waker(Waker::noop());
    if admission.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("admission passed pending kernel work");
    }
    let Some(placement) = crate::amdgpu_gem::try_placement(CARD) else {
        return TestResult::Fail("submission held placement while awaiting kernel work");
    };
    vm.depend_on(alloc::vec![second.clone()]);
    first.0.store(true, Ordering::Release);
    drop(placement);
    crate::amdgpu_fence_navi22::notify_all();
    if admission.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("admission missed kernel work published during its wait");
    }
    second.0.store(true, Ordering::Release);
    crate::amdgpu_fence_navi22::notify_all();
    let Poll::Ready(Ok(_held)) = admission.as_mut().poll(&mut cx) else {
        return TestResult::Fail("admission did not resume after both fences completed");
    };
    if crate::amdgpu_gem::try_placement(CARD).is_some() {
        return TestResult::Fail("admitted job lost placement exclusion before publication");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_admission_rechecks_kernel_fences_after_releasing_placement
);

/// A job fence exported to a sync_file reports the engine's signal time as
/// its `dma_fence.timestamp` (`DrmFence::timestamp_ns`), which
/// `SYNC_IOC_FILE_INFO` hands to clients, not the instant a client happened
/// to ask.
fn cs_job_fence_reports_its_engines_signal_time() -> TestResult {
    struct Stamped;
    impl Submitter for Stamped {
        fn submit<'a>(
            &'a self,
            _: &'a VmState,
            _: &'a Submission,
            _: &'a Arc<crate::amdgpu_ctx::Health>,
            _: &'a [Arc<dyn narf_filesystem::DrmFence>],
        ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn signalled(&self, ticket: u64) -> bool {
            ticket == 7
        }
        fn signal_time(&self, ticket: u64) -> Option<u64> {
            (ticket == 7).then_some(1_234_567)
        }
        fn ring_for(&self, _: u32, _: u32, _: u32) -> Option<u32> {
            None
        }
        fn wait(
            &self,
            ticket: u64,
            _: u64,
        ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
            Box::pin(async move { Ok(ticket == 7) })
        }
    }
    let engine: Arc<dyn Submitter> = Arc::new(Stamped);
    let done = JobFence::new(&engine, 0xfee7, 7, 1);
    let pending = JobFence::new(&engine, 0xfee7, 8, 1);
    if narf_filesystem::DrmFence::timestamp_ns(&*done) != Some(1_234_567)
        || narf_filesystem::DrmFence::timestamp_ns(&*pending).is_some()
    {
        return TestResult::Fail("a job fence does not report its engine's signal time");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-time",
    cs_job_fence_reports_its_engines_signal_time
);

/// `WrittenUserFences` remembers only the last 64 ring-written tickets:
/// the CPU fallback stays off for a just-submitted job, and an old ticket
/// falls out of the window instead of growing the ledger forever.
fn cs_written_user_fences_keep_only_the_last_64() -> TestResult {
    let written = WrittenUserFences::new();
    for ticket in 0..70u64 {
        written.note(ticket);
    }
    // Seventy notes with room for 64 leave the window [6, 69]: ticket 5 is
    // the last one evicted, ticket 6 the oldest one retained.
    if written.written(5) {
        return TestResult::Fail("an evicted ticket still reads as ring-written");
    }
    if !written.written(6) || !written.written(6 + 64 - 1) || !written.written(69) {
        return TestResult::Fail("a recent ticket does not read as ring-written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_written_user_fences_keep_only_the_last_64
);

/// A submitter whose async `wait` records every call, for the fence-wait
/// test: signalled state, call count, and the answer it returns.
struct WaitRecorder {
    signalled: AtomicBool,
    calls: AtomicU64,
    result: AtomicU8,
}
impl WaitRecorder {
    fn new() -> Self {
        Self {
            signalled: AtomicBool::new(false),
            calls: AtomicU64::new(0),
            result: AtomicU8::new(0),
        }
    }
    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }
}
impl Submitter for WaitRecorder {
    fn submit<'a>(
        &'a self,
        _: &'a VmState,
        _: &'a Submission,
        _: &'a Arc<crate::amdgpu_ctx::Health>,
        _: &'a [Arc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn signalled(&self, _: u64) -> bool {
        self.signalled.load(Ordering::Acquire)
    }
    fn retired(&self, _: u64) -> bool {
        false
    }
    fn error(&self, _: u64) -> Option<FsError> {
        None
    }
    fn ring_for(&self, _: u32, _: u32, _: u32) -> Option<u32> {
        Some(0)
    }
    fn wait(
        &self,
        _: u64,
        _: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let result = self.result.load(Ordering::Acquire);
        Box::pin(async move {
            match result {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(FsError::NoDevice),
            }
        })
    }
}

/// `DmaFence::wait` parks on the engine's async wait — no 50 µs
/// busy-spin: an unsignalled fence calls `engine.wait` exactly once and
/// returns its answer, a lost device reads as signalled, and an already
/// signalled fence answers from the fast path without waiting at all.
fn cs_job_fence_wait_parks_on_the_engines_wait() -> TestResult {
    const CARD: u32 = 0xfeed_0407;
    let recorder = Arc::new(WaitRecorder::new());
    let engine: Arc<dyn Submitter> = recorder.clone();
    let fence = JobFence::new(&engine, CARD, 7, 1);
    let wait = |fence: &Arc<JobFence>| crate::drm::syncobj::DmaFence::wait(&**fence, 1_000_000);
    if wait(&fence) || recorder.calls() != 1 {
        return TestResult::Fail("an uncompleted fence did not park on the engine's wait once");
    }
    // A lost device reads as signalled, so a waiter can never wedge on a
    // fence that will never land.
    recorder.result.store(2, Ordering::Release);
    if !wait(&fence) {
        return TestResult::Fail("an errored fence did not read as signalled");
    }
    // Already signalled: the fast path answers without waiting.
    recorder.signalled.store(true, Ordering::Release);
    let before = recorder.calls();
    if !wait(&fence) || recorder.calls() != before {
        return TestResult::Fail("a signalled fence waited instead of answering at once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_job_fence_wait_parks_on_the_engines_wait
);
