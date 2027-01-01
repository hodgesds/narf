// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;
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
        _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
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
    let syncobjs =
        narf_lib::sync::SharedRegistryLock::new(crate::drm::syncobj::SyncObjTable::new());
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
        alloc::vec![TcbArc::new(Never) as TcbArc<dyn narf_filesystem::DrmFence>],
        narf_time::monotonic_ns(),
        false,
    ));
    assert_eq!(result, Err(FsError::NoDevice));
    drop(guard);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-transfer",
    cs_kernel_dependency_wait_refuses_terminal_card
);

/// A killed task does not wait for the end of a GPU reset: neither for the
/// placement gate, which the reset holds, nor for the engine that replaces the
/// ended one. It leaves the gate as it was.
fn cs_kill_ends_the_wait_for_a_reset() -> TestResult {
    use core::task::{Context, Poll, Waker};
    use narf_filesystem::killable::{replace_kill_hooks, KillHooks};

    static KILLED: AtomicBool = AtomicBool::new(false);
    static HOOKS: KillHooks = KillHooks {
        current: || 0x5165,
        pending: |_| KILLED.load(Ordering::Acquire),
        interrupted: |_| KILLED.load(Ordering::Acquire),
        freezing: || false,
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };
    struct Resetting;
    impl Submitter for Resetting {
        fn submit<'a>(
            &'a self,
            _: &'a VmState,
            _: &'a Submission,
            _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
            _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
        ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
            Box::pin(async { Err(FsError::Canceled) })
        }
        fn signalled(&self, _: u64) -> bool {
            true
        }
        fn ring_for(&self, _: u32, _: u32, _: u32) -> Option<u32> {
            None
        }
        fn resetting(&self) -> bool {
            true
        }
        fn wait(
            &self,
            _: u64,
            _: u64,
        ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
            Box::pin(async { Ok(true) })
        }
    }
    const CARD: u32 = 0xfeed_0420;
    let interrupted = || Poll::Ready(Some(FsError::Interrupted));
    let mut cx = Context::from_waker(Waker::noop());
    let previous = replace_kill_hooks(Some(&HOOKS));
    KILLED.store(false, Ordering::Release);

    let gate = crate::amdgpu_gem::try_placement(CARD).unwrap();
    let mut wait = Box::pin(lock_serving(CARD));
    let queued = wait.as_mut().poll(&mut cx).is_pending();
    KILLED.store(true, Ordering::Release);
    let behind_gate = wait.as_mut().poll(&mut cx).map(Result::err);
    drop((wait, gate));

    KILLED.store(false, Ordering::Release);
    register_submitter(CARD, Arc::new(Resetting));
    let mut wait = Box::pin(lock_serving(CARD));
    let napping = wait.as_mut().poll(&mut cx).is_pending();
    KILLED.store(true, Ordering::Release);
    let behind_engine = wait.as_mut().poll(&mut cx).map(Result::err);
    drop(wait);

    KILLED.store(false, Ordering::Release);
    replace_kill_hooks(previous);
    unregister_submitter(CARD);
    assert!(queued && napping);
    assert_eq!(behind_gate, interrupted());
    assert_eq!(behind_engine, interrupted());
    assert!(crate::amdgpu_gem::try_placement(CARD).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_kill_ends_the_wait_for_a_reset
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
    let first = TcbArc::new(Fence(AtomicBool::new(false)));
    let second = TcbArc::new(Fence(AtomicBool::new(false)));
    vm.depend_on(alloc::vec![first.clone()]);
    let mut admission = core::pin::pin!(admit_submission(
        CARD,
        &vm,
        core::iter::empty(),
        narf_time::monotonic_ns()
    ));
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

/// A clear given up after its buffer was mapped ends the wait of the space's
/// jobs with ENODEV, and every later one until the buffer is unmapped. A new
/// GEM_VA MAP of the buffer is ENODEV too. Buffers whose clear landed are not
/// affected.
fn cs_refuses_a_space_that_maps_an_abandoned_clear() -> TestResult {
    use crate::amdgpu_gem::{GemState, VramHeap};
    use core::task::{Context, Waker};

    /// 0 while pending, 1 once done, 2 once given up.
    #[derive(Debug)]
    struct Fence(AtomicU8);
    impl narf_filesystem::DrmFence for Fence {
        fn is_signalled(&self) -> bool {
            self.0.load(Ordering::Acquire) != 0
        }
        fn status(&self) -> i32 {
            match self.0.load(Ordering::Acquire) {
                2 => -19,
                state => i32::from(state),
            }
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }
    #[derive(Debug)]
    struct Clearer(SharedRegistryLock<Vec<TcbArc<Fence>>>);
    impl crate::amdgpu_gem::VramClear for Clearer {
        fn clear(
            &self,
            _: u64,
            _: u64,
            _: Arc<dyn Send + Sync>,
        ) -> Result<TcbArc<dyn narf_filesystem::DrmFence>, FsError> {
            let fence = TcbArc::new(Fence(AtomicU8::new(0)));
            self.0.lock().push(fence.clone());
            Ok(fence)
        }
    }
    const CARD: u32 = 0xfeed_0419;
    struct Registered;
    impl Drop for Registered {
        fn drop(&mut self) {
            crate::amdgpu_gem::unregister_vram_heap(CARD);
            crate::amdgpu_gem::register_vram_clearer(CARD, None);
        }
    }
    let mut memory = alloc::vec![0u8; 65536];
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0xbc00_0000),
        virt: memory.as_mut_ptr() as u64,
        len: memory.len() as u64,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: every placement and pool lease drops before this private RAM.
    let pool = unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0xc_0000_0000) }.unwrap();
    let clearer = Arc::new(Clearer(SharedRegistryLock::new(Vec::new())));
    let _registered = Registered;
    crate::amdgpu_gem::register_vram_heap(
        CARD,
        VramHeap {
            pool,
            fb_base: 0xc_0000_0000,
            fb_offset: 0xc_0000_0000,
            unmapped: None,
        },
    );
    crate::amdgpu_gem::register_vram_clearer(CARD, Some(clearer.clone()));
    let gem = GemState::for_card(CARD);
    let vm = VmState::new();
    let create = || {
        let mut args = [4096u64, 0, u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM), 0];
        let cmd = 0xc000_0000 | (0x64 << 8) | (0x40 + uapi::DRM_AMDGPU_GEM_CREATE);
        crate::amdgpu_gem::dispatch(cmd, args.as_mut_ptr() as usize, &gem).unwrap();
        args[0] as u32
    };
    let gem_va = |op: u32, handle: u32, va: u64| {
        let mut req = [0u8; 40];
        req[..4].copy_from_slice(&handle.to_le_bytes());
        req[8..12].copy_from_slice(&op.to_le_bytes());
        req[12..16].copy_from_slice(&uapi::AMDGPU_VM_PAGE_READABLE.to_le_bytes());
        req[16..24].copy_from_slice(&va.to_le_bytes());
        req[32..40].copy_from_slice(&4096u64.to_le_bytes());
        amdgpu_vm::dispatch(
            drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA,
            req.as_ptr() as usize,
            &vm,
            &gem,
            None,
        )
    };
    let refused = || {
        narf_scheduler::block_on_spin(admit_submission(
            CARD,
            &vm,
            core::iter::empty(),
            narf_time::monotonic_ns(),
        ))
        .err()
    };
    const VA: u64 = 0x2_0000_0000;
    let (given_up, cleared) = (create(), create());
    let fences = clearer.0.lock().clone();
    assert_eq!(fences.len(), 2);
    fences[1].0.store(1, Ordering::Release);
    assert!(gem_va(uapi::AMDGPU_VA_OP_MAP, given_up, VA).is_ok());
    assert!(gem_va(uapi::AMDGPU_VA_OP_MAP, cleared, VA + 0x1_0000).is_ok());
    {
        let mut admission = core::pin::pin!(admit_submission(
            CARD,
            &vm,
            core::iter::empty(),
            narf_time::monotonic_ns()
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(admission.as_mut().poll(&mut cx).is_pending());
        fences[0].0.store(2, Ordering::Release);
        assert_eq!(
            narf_scheduler::block_on_spin(admission).err(),
            Some(FsError::NoDevice)
        );
    }
    assert_eq!(refused(), Some(FsError::NoDevice));
    assert_eq!(
        gem_va(uapi::AMDGPU_VA_OP_MAP, given_up, VA + 0x2_0000),
        Err(FsError::NoDevice)
    );
    assert_eq!(vm.mapping_count(), 2);
    assert!(gem_va(uapi::AMDGPU_VA_OP_UNMAP, given_up, VA).is_ok());
    assert_eq!(refused(), None);
    assert!(gem_va(uapi::AMDGPU_VA_OP_MAP, cleared, VA + 0x2_0000).is_ok());
    assert_eq!(refused(), None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_refuses_a_space_that_maps_an_abandoned_clear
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
            _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
            _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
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
        _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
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
    let wait = |fence: &TcbArc<JobFence>| crate::drm::syncobj::DmaFence::wait(&**fence, 1_000_000);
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

/// `amdgpu_sync_test_fence`: a move, a clear and another device's work have no
/// owner, and a job always comes after them. It skips its own space's fences,
/// and for an explicit buffer those of every space.
fn cs_syncs_to_what_has_no_owner_even_for_explicit_buffers() -> TestResult {
    for (owner, explicit, waits) in [
        (None, false, true),
        (None, true, true),
        (Some(7), false, false),
        (Some(7), true, false),
        (Some(8), false, true),
        (Some(8), true, false),
    ] {
        if syncs_to(owner, 7, explicit) != waits {
            return TestResult::Fail("implicit sync takes the wrong fences");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/fence-wait",
    cs_syncs_to_what_has_no_owner_even_for_explicit_buffers
);
