// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A GEM_VA edit returns at once, and the translations stay until every prior
//! job of the address space retires, as with Linux's amdgpu_vm_clear_freed and
//! the fences that its page-table update waits for.
use super::*;
use alloc::boxed::Box;
use core::future::{poll_fn, Future};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

const VA: u64 = 0xffff_8001_0236_5000;
const CMD: u32 = 0xc028_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA);
const JOBS: [u64; 2] = [1, (1 << 32) | 1];

#[derive(Default)]
struct Engine {
    completed: AtomicU32,
    failed: AtomicBool,
    expired: AtomicBool,
    /// The failed jobs never reached the hardware.
    never_ran: AtomicBool,
    /// The engine lost its device.
    lost: AtomicBool,
    /// Jobs it was given. It refuses them all.
    submitted: AtomicU32,
    /// Those of them that have to wait for an edit of their address space.
    behind: AtomicU32,
}
impl crate::amdgpu_cs::Submitter for Engine {
    fn submit<'a>(
        &'a self,
        vm: &'a VmState,
        _: &'a crate::amdgpu_cs::Submission,
        _: &'a TcbArc<crate::amdgpu_ctx::Health>,
        _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        self.submitted.fetch_add(1, Ordering::AcqRel);
        if vm.last_update().is_some() {
            self.behind.fetch_add(1, Ordering::AcqRel);
        }
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn signalled(&self, ticket: u64) -> bool {
        self.retired(ticket) || self.failed.load(Ordering::Acquire)
    }
    fn retired(&self, ticket: u64) -> bool {
        self.completed.load(Ordering::Acquire) & (1 << (ticket >> 32)) != 0
    }
    fn gone(&self, ticket: u64) -> bool {
        self.retired(ticket) || self.never_ran.load(Ordering::Acquire)
    }
    fn error(&self, _: u64) -> Option<FsError> {
        if self.lost.load(Ordering::Acquire) {
            return Some(FsError::NoDevice);
        }
        self.failed
            .load(Ordering::Acquire)
            .then_some(FsError::TimedOut)
    }
    fn ring_for(&self, _: u32, _: u32, ring: u32) -> Option<u32> {
        (ring < 2).then_some(ring)
    }
    fn wait(
        &self,
        ticket: u64,
        _: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
        Box::pin(poll_fn(move |cx| {
            if self.retired(ticket) {
                Poll::Ready(Ok(true))
            } else if let Some(error) = self.error(ticket) {
                Poll::Ready(Err(error))
            } else if self.expired.load(Ordering::Acquire) {
                Poll::Ready(Ok(false))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }))
    }
}

struct Registered(u32);
impl Drop for Registered {
    fn drop(&mut self) {
        crate::amdgpu_cs::unregister_submitter(self.0);
        // No hardware exists in this fixture; all its synthetic jobs end here.
        crate::amdgpu_cs::retire(self.0, &|_| true);
    }
}

/// Make the edits of `card` whose jobs are gone. Says whether any is left.
fn settle(card: u32) -> bool {
    loop {
        // The task of an address space may have the gate for a moment.
        if let Some(gate) = crate::amdgpu_gem::try_placement(card) {
            return make_edits(&gate);
        }
        core::hint::spin_loop();
    }
}

/// Whether the page at `VA` translates to nothing.
fn cleared(vm: &VmState) -> bool {
    vm.leaf_entry(strip_hole(VA))
        .is_none_or(|pte| pte & PTE_VALID == 0)
}

fn request(operation: u32, handle: u32, flags: u32, va: u64) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..4].copy_from_slice(&handle.to_le_bytes());
    bytes[8..12].copy_from_slice(&operation.to_le_bytes());
    bytes[12..16].copy_from_slice(&flags.to_le_bytes());
    bytes[16..24].copy_from_slice(&va.to_le_bytes());
    bytes[32..40].copy_from_slice(&4096u64.to_le_bytes());
    bytes
}

fn mapped(card: u32) -> (VmState, crate::amdgpu_gem::GemState, u32) {
    let vm = VmState::for_card(card);
    let gem = crate::amdgpu_gem::GemState::new();
    let handle = map_page(&vm, &gem);
    (vm, gem, handle)
}
/// A page of system memory, mapped at `VA`, and jobs that may use it.
fn map_page(vm: &VmState, gem: &crate::amdgpu_gem::GemState) -> u32 {
    let mut create = [0u8; 32];
    create[..8].copy_from_slice(&4096u64.to_le_bytes());
    create[16..24].copy_from_slice(&u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        0xc020_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE),
        create.as_mut_ptr() as usize,
        gem,
    )
    .unwrap();
    let handle = u32::from_le_bytes(create[..4].try_into().unwrap());
    let req = request(uapi::AMDGPU_VA_OP_MAP, handle, 0x0e, VA);
    dispatch(CMD, req.as_ptr() as usize, vm, gem, None).unwrap();
    for ticket in JOBS {
        vm.note_job(ticket);
    }
    handle
}

/// `amdgpu_gem_va_ioctl` does not wait for the jobs of the address space. The
/// records change at once, the tables once all of the jobs are gone.
fn va_edits_return_at_once_and_keep_translations_for_all_jobs() -> TestResult {
    const CARD: u32 = 0xfeed_0460;
    let _registered = Registered(CARD);
    for (operation, flags) in [
        (uapi::AMDGPU_VA_OP_UNMAP, 0),
        (uapi::AMDGPU_VA_OP_CLEAR, 0),
        (uapi::AMDGPU_VA_OP_REPLACE, uapi::AMDGPU_VM_PAGE_READABLE),
        (uapi::AMDGPU_VA_OP_REPLACE, uapi::AMDGPU_VM_PAGE_PRT),
    ] {
        let engine = Arc::new(Engine::default());
        crate::amdgpu_cs::register_submitter(CARD, engine.clone());
        let (vm, gem, handle) = mapped(CARD);
        let req = request(operation, handle, flags, VA);
        let before = vm.leaf_entry(strip_hole(VA));
        assert!(before.is_some_and(|pte| pte & PTE_VALID != 0));
        let sequence = vm.tlb_seq();
        let mut edit = Box::pin(dispatch_async(CMD, req.as_ptr() as usize, &vm, &gem, None));
        assert_eq!(poll_through(edit.as_mut(), 1), Poll::Ready(Some(Ok(0))));
        drop(edit);
        let record = vm.lookup(strip_hole(VA)).map(|mapping| mapping.vm_flags);
        let replaced = operation == uapi::AMDGPU_VA_OP_REPLACE;
        assert_eq!(record, replaced.then_some(flags));
        for completed in [0, 1] {
            engine.completed.store(completed, Ordering::Release);
            assert!(settle(CARD));
            assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
            assert_eq!(vm.tlb_seq(), sequence);
        }
        engine.completed.store(3, Ordering::Release);
        assert!(!settle(CARD) && vm.tlb_seq() > sequence);
        if !replaced {
            assert!(cleared(&vm));
            continue;
        }
        let pte = vm.leaf_entry(strip_hole(VA)).unwrap();
        if flags & uapi::AMDGPU_VM_PAGE_PRT != 0 {
            assert_eq!(pte & (PTE_PRT | PTE_VALID), PTE_PRT);
        } else {
            assert_eq!(pte & (PTE_VALID | PTE_WRITEABLE), PTE_VALID);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_return_at_once_and_keep_translations_for_all_jobs
);

/// Neither a job that outlasts the engine's wait nor one that failed ends the
/// translations: that needs every job from before the edit to stop. One that
/// came after it does not count.
fn va_edits_outlast_long_and_failed_jobs() -> TestResult {
    const CARD: u32 = 0xfeed_0461;
    let _registered = Registered(CARD);
    for failed in [false, true] {
        let engine = Arc::new(Engine::default());
        crate::amdgpu_cs::register_submitter(CARD, engine.clone());
        let (vm, gem, handle) = mapped(CARD);
        let req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
        let before = vm.leaf_entry(strip_hole(VA));
        engine.expired.store(!failed, Ordering::Release);
        engine.failed.store(failed, Ordering::Release);
        assert_eq!(dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None), Ok(0));
        assert!(vm.lookup(strip_hole(VA)).is_none());
        vm.note_job((2 << 32) | 1);
        for completed in [0, 1] {
            engine.completed.store(completed, Ordering::Release);
            assert!(settle(CARD));
            assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
        }
        engine.completed.store(3, Ordering::Release);
        assert!(!settle(CARD) && cleared(&vm));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_outlast_long_and_failed_jobs
);

/// Poll `future` as fence changes would, until it ends or `polls` are over.
fn poll_through<F: Future + ?Sized>(future: Pin<&mut F>, polls: u32) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut future = future;
    for _ in 0..polls {
        crate::amdgpu_fence_navi22::notify_all();
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Poll::Ready(output);
        }
    }
    Poll::Pending
}

/// A reset of the GPU ends the jobs an edit waits for, and the edit is made with
/// the next engine. Without a reset the lost card's tables stay as they are, and
/// whoever waits for the edit gets ENODEV.
fn va_edits_wait_for_a_reset_but_not_for_a_lost_card() -> TestResult {
    const CARD: u32 = 0xfeed_046a;
    let _registered = Registered(CARD);
    for withdrawn in [false, true] {
        for reset in [false, true] {
            let engine = Arc::new(Engine::default());
            crate::amdgpu_cs::register_submitter(CARD, engine.clone());
            let (vm, gem, handle) = mapped(CARD);
            let req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
            let before = vm.leaf_entry(strip_hole(VA));
            assert_eq!(dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None), Ok(0));
            let update = vm.last_update().unwrap();
            let reset = reset.then(crate::amdgpu_ctx::InReset::begin);
            if withdrawn {
                crate::amdgpu_cs::unregister_submitter(CARD);
            } else {
                engine.lost.store(true, Ordering::Release);
            }
            let mut serve = Box::pin(update::serve(TcbArc::downgrade(&vm.0)));
            let Some(reset) = reset else {
                assert_eq!(poll_through(serve.as_mut(), 100_000), Poll::Ready(()));
                assert_eq!(update.made(), Some(Err(FsError::NoDevice)));
                assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
                assert!(vm.last_update().is_some());
                continue;
            };
            assert!(poll_through(serve.as_mut(), 1000).is_pending());
            assert!(update.made().is_none());
            assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
            let next = Arc::new(Engine::default());
            next.completed.store(3, Ordering::Release);
            crate::amdgpu_cs::register_submitter(CARD, next);
            drop(reset);
            assert_eq!(poll_through(serve.as_mut(), 100_000), Poll::Ready(()));
            assert_eq!(update.made(), Some(Ok(())));
            assert!(cleared(&vm));
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_wait_for_a_reset_but_not_for_a_lost_card
);

/// A task with a signal to take, or that has to freeze, makes its edit as any
/// other does, because nothing is waited for. Nor does either end the wait of
/// what is left to do.
fn va_edits_are_not_ended_by_a_signal_or_a_freeze() -> TestResult {
    use narf_filesystem::killable::{replace_kill_hooks, KillHooks};
    static SIGNAL: AtomicBool = AtomicBool::new(false);
    static FREEZE: AtomicBool = AtomicBool::new(false);
    static HOOKS: KillHooks = KillHooks {
        current: || 0x046b,
        pending: |_| false,
        interrupted: |_| SIGNAL.load(Ordering::Acquire),
        freezing: || FREEZE.load(Ordering::Acquire),
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };
    const CARD: u32 = 0xfeed_046b;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    crate::amdgpu_cs::register_submitter(CARD, engine.clone());
    let previous = replace_kill_hooks(Some(&HOOKS));
    let mut ends = [(Poll::Pending, false, Poll::Pending, false); 4];
    for (i, end) in ends.iter_mut().enumerate() {
        engine.completed.store(0, Ordering::Release);
        engine.failed.store(i & 1 != 0, Ordering::Release);
        let (vm, gem, handle) = mapped(CARD);
        let req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
        let cause = if i & 2 != 0 { &FREEZE } else { &SIGNAL };
        cause.store(true, Ordering::Release);
        let mut edit = Box::pin(dispatch_async(CMD, req.as_ptr() as usize, &vm, &gem, None));
        end.0 = poll_through(edit.as_mut(), 1);
        let mut serve = Box::pin(update::serve(TcbArc::downgrade(&vm.0)));
        end.1 = poll_through(serve.as_mut(), 1000).is_pending() && !cleared(&vm);
        engine.completed.store(3, Ordering::Release);
        end.2 = poll_through(serve.as_mut(), 100_000);
        end.3 = cleared(&vm);
        cause.store(false, Ordering::Release);
    }
    replace_kill_hooks(previous);
    let made = (Poll::Ready(Some(Ok(0))), true, Poll::Ready(()), true);
    assert_eq!(ends, [made; 4]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_are_not_ended_by_a_signal_or_a_freeze
);

/// A request that Linux refuses is refused at once, not after the jobs.
fn va_edits_refuse_bad_requests_before_waiting() -> TestResult {
    const CARD: u32 = 0xfeed_046d;
    let _registered = Registered(CARD);
    crate::amdgpu_cs::register_submitter(CARD, Arc::new(Engine::default()));
    let (vm, gem, handle) = mapped(CARD);
    let read = uapi::AMDGPU_VM_PAGE_READABLE;
    let mut cx = Context::from_waker(Waker::noop());
    for (operation, handle, flags, va, error) in [
        (uapi::AMDGPU_VA_OP_UNMAP, handle, 0, 0, FsError::InvalidData),
        (
            uapi::AMDGPU_VA_OP_UNMAP,
            handle,
            0,
            VA + 4096,
            FsError::NotFound,
        ),
        (
            uapi::AMDGPU_VA_OP_CLEAR,
            handle,
            0,
            VA + 1,
            FsError::InvalidData,
        ),
        (
            uapi::AMDGPU_VA_OP_REPLACE,
            handle + 1,
            read,
            VA,
            FsError::NotFound,
        ),
        (u32::MAX, handle, 0, VA, FsError::InvalidData),
    ] {
        let req = request(operation, handle, flags, va);
        let mut future = Box::pin(dispatch_async(CMD, req.as_ptr() as usize, &vm, &gem, None));
        assert_eq!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Some(Err(error))),
            "operation {operation} at {va:#x}"
        );
    }
    assert!(vm.lookup(strip_hole(VA)).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_refuse_bad_requests_before_waiting
);

/// `vm->last_update`: a job that is submitted while an edit of its address space
/// is queued goes to its ring's queue at once, to wait for the edit there. One
/// of another space waits for nothing.
fn va_edits_go_before_new_jobs_of_their_space() -> TestResult {
    const CARD: u32 = 0xfeed_046e;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    crate::amdgpu_cs::register_submitter(CARD, engine.clone());
    let (vm, gem, handle) = mapped(CARD);
    let (other, other_gem, _) = mapped(CARD);
    // One IB at the start of the mapped page, on the first graphics ring.
    let mut ib = [0u8; 32];
    ib[8..16].copy_from_slice(&VA.to_le_bytes());
    ib[16..20].copy_from_slice(&64u32.to_le_bytes());
    let mut chunk = [0u8; 16];
    chunk[..4].copy_from_slice(&uapi::AMDGPU_CHUNK_ID_IB.to_le_bytes());
    chunk[4..8].copy_from_slice(&8u32.to_le_bytes());
    chunk[8..].copy_from_slice(&(ib.as_ptr() as u64).to_le_bytes());
    let chunks = [chunk.as_ptr() as u64];
    let ctx = crate::amdgpu_ctx::CtxState::new();
    let mut cs = [0u8; 24];
    cs[..4].copy_from_slice(&ctx.alloc(0).unwrap().to_le_bytes());
    cs[8..12].copy_from_slice(&1u32.to_le_bytes());
    cs[16..].copy_from_slice(&(chunks.as_ptr() as u64).to_le_bytes());
    let syncobjs =
        narf_lib::sync::SharedRegistryLock::new(crate::drm::syncobj::SyncObjTable::new());
    let lists = crate::amdgpu_bo_list::BoListTable::new();
    let open = |vm, gem| crate::amdgpu_cs::CsOpen {
        vm,
        gem,
        ctx: &ctx,
        syncobjs: &syncobjs,
        bo_lists: &lists,
        files: None,
    };
    let (own, foreign) = (open(&vm, &gem), open(&other, &other_gem));
    let submit = |open| {
        let cmd = 0xc018_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CS);
        Box::pin(crate::amdgpu_cs::dispatch_async(
            CARD,
            cmd,
            cs.as_ptr() as usize,
            open,
        ))
    };
    // The engine answers a job it is given with this error.
    let given = Poll::Ready(Err(FsError::Unsupported));

    let count = || {
        let count = |jobs: &AtomicU32| jobs.load(Ordering::Acquire);
        (count(&engine.submitted), count(&engine.behind))
    };

    let before = vm.leaf_entry(strip_hole(VA));
    // As before, but not writable.
    let req = request(uapi::AMDGPU_VA_OP_REPLACE, handle, 0x0a, VA);
    assert_eq!(dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None), Ok(0));
    assert_eq!(poll_through(submit(&own).as_mut(), 1), given);
    assert_eq!(count(), (1, 1));
    assert_eq!(poll_through(submit(&foreign).as_mut(), 1), given);
    assert_eq!(count(), (2, 1));
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);

    // The submission makes the edit itself once it can.
    engine.completed.store(3, Ordering::Release);
    assert_eq!(poll_through(submit(&own).as_mut(), 100), given);
    assert_eq!(count(), (3, 1));
    assert!(vm.last_update().is_none() && vm.leaf_entry(strip_hole(VA)) != before);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_go_before_new_jobs_of_their_space
);

/// An edit behind a queued one is queued too, though it takes nothing from any
/// job, and both are made in order. What it clears of the entries that the
/// earlier one still has to add is cut out of them, and the output syncobj gets
/// the fence of the last one.
fn va_edits_are_made_in_order() -> TestResult {
    use crate::drm::syncobj::SyncObjTable;
    const CARD: u32 = 0xfeed_046f;
    /// 2 MiB beside the mapped page, for one PRT range.
    const LARGE: u64 = 0xffff_8001_0260_0000;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    crate::amdgpu_cs::register_submitter(CARD, engine.clone());
    let (vm, gem, handle) = mapped(CARD);
    let mut table = SyncObjTable::new();
    let out = table.create(0).unwrap();
    let table = narf_lib::sync::SharedRegistryLock::new(table);
    let edit = |operation: u32, handle: u32, flags: u32, va: u64, size: u64, out: u32| {
        let mut req = [0; 64];
        req[..40].copy_from_slice(&request(operation, handle, flags, va));
        req[32..40].copy_from_slice(&size.to_le_bytes());
        req[48..52].copy_from_slice(&out.to_le_bytes());
        dispatch(INPUT_CMD, req.as_ptr() as usize, &vm, &gem, Some(&table))
    };
    let (map, clear) = (uapi::AMDGPU_VA_OP_MAP, uapi::AMDGPU_VA_OP_CLEAR);
    let (read, prt) = (uapi::AMDGPU_VM_PAGE_READABLE, uapi::AMDGPU_VM_PAGE_PRT);
    let page = GPU_PAGE_SIZE;
    let is_prt = |va: u64| {
        vm.leaf_entry(strip_hole(va))
            .is_some_and(|pte| pte & PTE_PRT != 0)
    };
    let before = vm.leaf_entry(strip_hole(VA));

    assert_eq!(edit(clear, 0, 0, VA, page, 0), Ok(0));
    assert_eq!(edit(map, 0, prt, LARGE, 0x20_0000, 0), Ok(0));
    assert_eq!(edit(clear, 0, 0, LARGE + page, page, 0), Ok(0));
    assert_eq!(edit(map, handle, read, VA, page, out), Ok(0));
    let fence = table.lock().get(out).unwrap().fence().unwrap();
    assert!(vm.lookup(strip_hole(LARGE + page)).is_none());
    assert_eq!(vm.mapping_count(), 3);
    for completed in [0, 1] {
        engine.completed.store(completed, Ordering::Release);
        assert!(settle(CARD) && !fence.is_signalled());
        assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
        assert!(!is_prt(LARGE));
    }
    engine.completed.store(3, Ordering::Release);
    assert!(!settle(CARD) && fence.is_signalled());
    let pte = vm.leaf_entry(strip_hole(VA)).unwrap();
    assert_eq!(pte & (PTE_VALID | PTE_WRITEABLE), PTE_VALID);
    let pages = [LARGE, LARGE + page, LARGE + 2 * page, LARGE + 0x1f_f000];
    assert_eq!(pages.map(is_prt), [true, false, true, true]);
    assert_eq!(edit(clear, 0, 0, LARGE, 0x20_0000, 0), Ok(0));
    assert!(vm.last_update().is_none() && !pages.into_iter().any(is_prt));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_are_made_in_order
);

fn va_edits_need_an_engine_and_retired_jobs() -> TestResult {
    const CARD: u32 = 0xfeed_046c;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    crate::amdgpu_cs::register_submitter(CARD, engine.clone());
    let (vm, gem, handle) = mapped(CARD);
    let req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
    let before = vm.leaf_entry(strip_hole(VA));
    crate::amdgpu_cs::unregister_submitter(CARD);
    assert_eq!(
        dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None),
        Err(FsError::NoDevice)
    );
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    // An error that has really retired (e.g. a completed queue reset) does
    // permit cleanup; signalling an error alone did not.
    engine.failed.store(true, Ordering::Release);
    engine.completed.store(3, Ordering::Release);
    crate::amdgpu_cs::register_submitter(CARD, engine);
    assert_eq!(dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None), Ok(0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_need_an_engine_and_retired_jobs
);

/// Jobs that failed before they reached the hardware do not keep a space's
/// translations: an edit goes through at once, on both paths.
fn va_edits_pass_jobs_that_never_ran() -> TestResult {
    const CARD: u32 = 0xfeed_0469;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    engine.failed.store(true, Ordering::Release);
    engine.never_ran.store(true, Ordering::Release);
    crate::amdgpu_cs::register_submitter(CARD, engine);
    for parked in [false, true] {
        let (vm, gem, handle) = mapped(CARD);
        let req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
        let address = req.as_ptr() as usize;
        if parked {
            let mut future = Box::pin(dispatch_async(CMD, address, &vm, &gem, None));
            assert_eq!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Some(Ok(0)))
            );
        } else {
            assert_eq!(dispatch(CMD, address, &vm, &gem, None), Ok(0));
        }
        assert!(vm.lookup(strip_hole(VA)).is_none());
        assert!(vm.last_update().is_none() && cleared(&vm));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_edits_pass_jobs_that_never_ran
);

fn disjoint_map_keeps_running_jobs_and_snapshots_before_admission() -> TestResult {
    const CARD: u32 = 0xfeed_0462;
    let _registered = Registered(CARD);
    crate::amdgpu_cs::register_submitter(CARD, Arc::new(Engine::default()));
    let (vm, gem, handle) = mapped(CARD);
    let before = vm.leaf_entry(strip_hole(VA));
    let other_va = VA + 0x20_0000;
    let mut req = request(
        uapi::AMDGPU_VA_OP_MAP,
        handle,
        uapi::AMDGPU_VM_PAGE_READABLE,
        other_va,
    );
    let gate = crate::amdgpu_gem::try_placement(CARD).unwrap();
    let mut future = Box::pin(dispatch_async(CMD, req.as_ptr() as usize, &vm, &gem, None));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut cx).is_pending());
    req = request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA);
    core::hint::black_box(&req);
    drop(gate);
    assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    assert!(vm.lookup(strip_hole(other_va)).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    disjoint_map_keeps_running_jobs_and_snapshots_before_admission
);

fn input_request(handle: u32, va: u64, inputs: &[u32]) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..40].copy_from_slice(&request(
        uapi::AMDGPU_VA_OP_MAP,
        handle,
        uapi::AMDGPU_VM_PAGE_READABLE,
        va,
    ));
    bytes[52..56].copy_from_slice(&(inputs.len() as u32).to_le_bytes());
    bytes[56..64].copy_from_slice(&(inputs.as_ptr() as u64).to_le_bytes());
    bytes
}
const INPUT_CMD: u32 = 0xc040_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA);

fn va_input_wait_allows_producer_admission_and_retains_snapshots() -> TestResult {
    use crate::drm::syncobj::{BinaryFence, DmaFence, SyncObjTable};
    const CARD: u32 = 0xfeed_0463;
    let _registered = Registered(CARD);
    crate::amdgpu_cs::register_submitter(CARD, Arc::new(Engine::default()));
    let (vm, gem, handle) = mapped(CARD);
    let before = vm.leaf_entry(strip_hole(VA));
    let other_va = VA + 0x20_0000;
    let fence = BinaryFence::new();
    let mut table = SyncObjTable::new();
    let id = table.create_with_fence(fence.clone()).unwrap();
    let table = narf_lib::sync::SharedRegistryLock::new(table);
    let mut inputs = [id];
    let mut req = input_request(handle, other_va, &inputs);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        dispatch(INPUT_CMD, req.as_ptr() as usize, &vm, &gem, Some(&table)),
        Err(FsError::Busy)
    );
    let mut future = Box::pin(dispatch_async(
        INPUT_CMD,
        req.as_ptr() as usize,
        &vm,
        &gem,
        Some(&table),
    ));
    assert!(future.as_mut().poll(&mut cx).is_pending());
    // A producer must acquire the same card gate while this fence is pending.
    let producer = crate::amdgpu_gem::try_placement(CARD).unwrap();
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    assert!(vm.lookup(strip_hole(other_va)).is_none());
    // A replacement payload must not replace the admitted dependency.
    table
        .lock()
        .get(id)
        .unwrap()
        .core()
        .replace_fence(Some(BinaryFence::new()));
    inputs[0] = u32::MAX;
    req[..40].copy_from_slice(&request(uapi::AMDGPU_VA_OP_CLEAR, handle, 0, VA));
    core::hint::black_box((&inputs, &req));
    fence.signal();
    crate::amdgpu_fence_navi22::notify_all();
    assert!(future.as_mut().poll(&mut cx).is_pending());
    drop(producer);
    assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    assert!(vm.lookup(strip_hole(other_va)).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_input_wait_allows_producer_admission_and_retains_snapshots
);

fn va_input_wait_cancellation_and_card_loss_preserve_translations() -> TestResult {
    use crate::drm::syncobj::{BinaryFence, SyncObjTable};
    const CARD: u32 = 0xfeed_0464;
    let _registered = Registered(CARD);
    let (vm, gem, handle) = mapped(CARD);
    let before = vm.leaf_entry(strip_hole(VA));
    let mut table = SyncObjTable::new();
    let id = table.create_with_fence(BinaryFence::new()).unwrap();
    let table = narf_lib::sync::SharedRegistryLock::new(table);
    let inputs = [id];
    let req = input_request(handle, VA + 0x20_0000, &inputs);
    let mut cx = Context::from_waker(Waker::noop());
    for lost in [false, true] {
        let mut future = Box::pin(dispatch_async(
            INPUT_CMD,
            req.as_ptr() as usize,
            &vm,
            &gem,
            Some(&table),
        ));
        assert!(future.as_mut().poll(&mut cx).is_pending());
        assert!(crate::amdgpu_gem::try_placement(CARD).is_some());
        if lost {
            crate::amdgpu_gem::mark_placement_lost(CARD);
            crate::amdgpu_fence_navi22::notify_all();
            assert_eq!(
                future.as_mut().poll(&mut cx),
                Poll::Ready(Some(Err(FsError::NoDevice)))
            );
        }
        drop(future);
        assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
        assert_eq!(vm.mapping_count(), 1);
        assert!(crate::amdgpu_gem::try_placement(CARD).is_some());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_input_wait_cancellation_and_card_loss_preserve_translations
);

fn va_input_fence_validation_rejects_missing_dependencies() -> TestResult {
    use crate::drm::syncobj::SyncObjTable;
    let mut table = SyncObjTable::new();
    let empty = table.create(0).unwrap();
    let table = narf_lib::sync::SharedRegistryLock::new(table);
    for (handle, expected) in [
        (0, FsError::InvalidData),
        (empty, FsError::InvalidData),
        (u32::MAX, FsError::NotFound),
    ] {
        let inputs = [handle];
        let req = input_request(1, VA, &inputs);
        assert_eq!(
            snapshot_input_fences(&req, Some(&table)).unwrap_err(),
            expected
        );
    }
    let mut req = [0; 64];
    req[52..56].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        snapshot_input_fences(&req, Some(&table)).unwrap_err(),
        FsError::BadAddress
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_input_fence_validation_rejects_missing_dependencies
);

/// CLEAR and REPLACE remove the records of a range in steps, however many it
/// has: each step takes a bounded number, the steps end, both ends are cut
/// exactly and a mapping outside the range keeps its record.
fn va_records_of_a_range_are_removed_in_steps() -> TestResult {
    const PAGE: u64 = GPU_PAGE_SIZE;
    const BASE: u64 = 0x1_0000_0000;
    const COUNT: usize = 2 * RECORDS_PER_HOLD + 10;
    let vm = VmState::new();
    let record = |va: u64, pages: u64| Mapping {
        va,
        size: pages * PAGE,
        gem_handle: 0,
        offset: 0,
        vm_flags: uapi::AMDGPU_VM_PAGE_PRT,
    };
    // Two-page records next to each other, and one further on.
    let end = BASE + 2 * COUNT as u64 * PAGE;
    for index in 0..COUNT as u64 {
        vm.insert(record(BASE + 2 * index * PAGE, 2), None, false)
            .unwrap();
    }
    vm.insert(record(end + PAGE, 1), None, false).unwrap();
    // All but the first page of the first record and the last of the last.
    let (va, size) = (BASE + PAGE, end - BASE - 2 * PAGE);
    let mut batch = narf_lib::tcb_arena::TcbVec::new();
    batch.reserve(RECORDS_PER_HOLD);
    VmInner::clear_range(vm.mappings.lock().as_mut().unwrap(), va, size, &mut batch);
    drop(batch);
    if vm.mapping_count() != COUNT + 1 - RECORDS_PER_HOLD + 1 {
        return TestResult::Fail("one step removes a bounded number of records");
    }
    vm.clear(va, size).unwrap();
    if vm.mapping_count() != 3
        || vm.lookup(BASE) != Some(record(BASE, 1))
        || vm.lookup(va).is_some()
        || vm.lookup(end - PAGE).map(|m| (m.va, m.size, m.offset)) != Some((end - PAGE, PAGE, PAGE))
        || vm.lookup(end + PAGE) != Some(record(end + PAGE, 1))
    {
        return TestResult::Fail("the range was not removed exactly");
    }
    let whole = record(BASE, 2 * COUNT as u64);
    vm.insert(whole, None, true).unwrap();
    if vm.mapping_count() != 2 || vm.lookup(end - PAGE) != Some(whole) {
        return TestResult::Fail("REPLACE takes the place of what the range held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_records_of_a_range_are_removed_in_steps
);

/// `amdgpu_vm_verify_parameters` for the range operations: whole GPU pages
/// only, at least one, for a buffer mapping and for a PRT range. A refused
/// request leaves the records and the entries as they were, so records and
/// entries keep naming the same pages.
fn va_range_operations_take_whole_pages_only() -> TestResult {
    const PAGE: u64 = GPU_PAGE_SIZE;
    const BASE: u64 = 0x1_0000_0000;
    let vm = VmState::new();
    let gem = crate::amdgpu_gem::GemState::new();
    let mut create = [0u8; 32];
    create[..8].copy_from_slice(&(2 * PAGE).to_le_bytes());
    create[16..24].copy_from_slice(&u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        0xc020_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE),
        create.as_mut_ptr() as usize,
        &gem,
    )
    .unwrap();
    let handle = u32::from_le_bytes(create[..4].try_into().unwrap());
    let va_op = |operation: u32, handle: u32, flags: u32, va: u64, offset: u64, size: u64| {
        let mut req = request(operation, handle, flags, va);
        req[24..32].copy_from_slice(&offset.to_le_bytes());
        req[32..40].copy_from_slice(&size.to_le_bytes());
        dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None)
    };
    let valid = |va: u64| vm.leaf_entry(va).is_some_and(|pte| pte & PTE_VALID != 0);

    va_op(uapi::AMDGPU_VA_OP_MAP, handle, 0x0e, BASE, 0, 2 * PAGE).unwrap();
    let entries = [vm.leaf_entry(BASE), vm.leaf_entry(BASE + PAGE)];
    let record = vm.lookup(BASE);
    let sequence = vm.tlb_seq();
    for (operation, flags) in [
        (uapi::AMDGPU_VA_OP_CLEAR, 0),
        (uapi::AMDGPU_VA_OP_REPLACE, 0x0e),
        (uapi::AMDGPU_VA_OP_REPLACE, uapi::AMDGPU_VM_PAGE_PRT),
    ] {
        for (va, size) in [
            (BASE + PAGE / 2, 2 * PAGE - PAGE / 2),
            (BASE + PAGE / 2, PAGE),
            (BASE, PAGE / 2),
            (BASE, PAGE + PAGE / 2),
            (BASE, PAGE - 1),
            (BASE, 0),
        ] {
            if va_op(operation, handle, flags, va, 0, size) != Err(FsError::InvalidData) {
                return TestResult::Fail("a range that is not whole pages must be EINVAL");
            }
            if vm.mapping_count() != 1
                || vm.lookup(BASE) != record
                || [vm.leaf_entry(BASE), vm.leaf_entry(BASE + PAGE)] != entries
                || vm.tlb_seq() != sequence
            {
                return TestResult::Fail("a refused range changed the address space");
            }
        }
    }

    // Whole pages keep working: one page goes, the other keeps its record,
    // its entry and its offset; then both are gone, entries included.
    va_op(uapi::AMDGPU_VA_OP_CLEAR, 0, 0, BASE, 0, PAGE).unwrap();
    match vm.lookup(BASE + PAGE) {
        Some(m) if (m.va, m.size, m.offset) == (BASE + PAGE, PAGE, PAGE) => {}
        _ => return TestResult::Fail("CLEAR of one page must keep the other"),
    }
    if valid(BASE) || !valid(BASE + PAGE) {
        return TestResult::Fail("CLEAR of one page must clear that page's entry alone");
    }
    va_op(uapi::AMDGPU_VA_OP_CLEAR, 0, 0, BASE, 0, 2 * PAGE).unwrap();
    if vm.mapping_count() != 0 || valid(BASE) || valid(BASE + PAGE) {
        return TestResult::Fail("CLEAR of the whole range must leave no entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_range_operations_take_whole_pages_only
);

/// A GTT buffer of `pages` pages, by its handle.
fn buffer(gem: &crate::amdgpu_gem::GemState, pages: u64) -> u32 {
    let mut create = [0u8; 32];
    create[..8].copy_from_slice(&(pages * GPU_PAGE_SIZE).to_le_bytes());
    create[16..24].copy_from_slice(&u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        0xc020_6400 | (drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE),
        create.as_mut_ptr() as usize,
        gem,
    )
    .unwrap();
    u32::from_le_bytes(create[..4].try_into().unwrap())
}

/// `amdgpu_gem_va_ioctl`'s order: the address, the flags, the operation and
/// the buffer's handle are checked before an input fence is waited for, and
/// the output syncobj before the address space changes.
fn va_requests_are_checked_before_they_wait_or_change_anything() -> TestResult {
    use crate::drm::syncobj::{BinaryFence, SyncObjTable};
    let vm = VmState::new();
    let gem = crate::amdgpu_gem::GemState::new();
    let handle = buffer(&gem, 1);
    let mut table = SyncObjTable::new();
    let pending = table.create_with_fence(BinaryFence::new()).unwrap();
    let out = table.create(0).unwrap();
    let table = narf_lib::sync::SharedRegistryLock::new(table);
    let inputs = [pending];
    let mut cx = Context::from_waker(Waker::noop());
    let unknown = u32::MAX;
    for (operation, name, flags, va, expected) in [
        (uapi::AMDGPU_VA_OP_MAP, unknown, 0, 0, FsError::InvalidData),
        (
            uapi::AMDGPU_VA_OP_MAP,
            unknown,
            1 << 20,
            VA,
            FsError::InvalidData,
        ),
        (99, unknown, 0, VA, FsError::InvalidData),
        (uapi::AMDGPU_VA_OP_MAP, unknown, 0, VA, FsError::NotFound),
        (
            uapi::AMDGPU_VA_OP_REPLACE,
            unknown,
            0,
            VA,
            FsError::NotFound,
        ),
        (uapi::AMDGPU_VA_OP_UNMAP, unknown, 0, VA, FsError::NotFound),
    ] {
        let mut req = input_request(name, va, &inputs);
        req[..40].copy_from_slice(&request(operation, name, flags, va));
        let mut future = Box::pin(dispatch_async(
            INPUT_CMD,
            req.as_ptr() as usize,
            &vm,
            &gem,
            Some(&table),
        ));
        if future.as_mut().poll(&mut cx) != Poll::Ready(Some(Err(expected))) {
            return TestResult::Fail("a request that cannot succeed waited, or got another errno");
        }
    }

    let map = |syncobj: u32, flags: u32, va: u64| {
        let mut req = input_request(handle, va, &[]);
        req[12..16].copy_from_slice(&flags.to_le_bytes());
        req[48..52].copy_from_slice(&syncobj.to_le_bytes());
        dispatch(INPUT_CMD, req.as_ptr() as usize, &vm, &gem, Some(&table))
    };
    let read = uapi::AMDGPU_VM_PAGE_READABLE;
    if map(unknown, read, VA) != Err(FsError::NotFound) || vm.mapping_count() != 0 {
        return TestResult::Fail("a missing output syncobj is ENOENT and maps nothing");
    }
    let fence = || table.lock().get(out).unwrap().fence();
    let delayed = read | uapi::AMDGPU_VM_DELAY_UPDATE;
    if map(out, delayed, VA) != Err(FsError::InvalidData)
        || vm.mapping_count() != 0
        || fence().is_some()
    {
        return TestResult::Fail("a delayed update has no fence to give: EINVAL");
    }
    if map(0, delayed, VA) != Ok(0) || vm.mapping_count() != 1 {
        return TestResult::Fail("a delayed update without a syncobj maps");
    }
    if map(out, read, VA + 0x1_0000) != Ok(0) || !fence().is_some_and(|f| f.is_signalled()) {
        return TestResult::Fail("a finished update signals the syncobj");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_requests_are_checked_before_they_wait_or_change_anything
);

/// `amdgpu_vm_bo_unmap`: UNMAP names a mapping by its buffer and its first
/// page. The size does not count; another buffer's handle and a mapping of
/// the other kind (PRT) are ENOENT.
fn va_unmap_names_a_mapping_by_its_buffer_and_first_page() -> TestResult {
    const PAGE: u64 = GPU_PAGE_SIZE;
    const BASE: u64 = 0x1_0000_0000;
    let vm = VmState::new();
    let gem = crate::amdgpu_gem::GemState::new();
    let (mapped, other) = (buffer(&gem, 2), buffer(&gem, 2));
    let (read, prt) = (uapi::AMDGPU_VM_PAGE_READABLE, uapi::AMDGPU_VM_PAGE_PRT);
    let va_op = |operation: u32, handle: u32, flags: u32, va: u64, size: u64| {
        let mut req = request(operation, handle, flags, va);
        req[32..40].copy_from_slice(&size.to_le_bytes());
        dispatch(CMD, req.as_ptr() as usize, &vm, &gem, None)
    };
    let (map, unmap) = (uapi::AMDGPU_VA_OP_MAP, uapi::AMDGPU_VA_OP_UNMAP);
    va_op(map, mapped, read, BASE, 2 * PAGE).unwrap();
    va_op(map, 0, prt, BASE + 2 * PAGE, 2 * PAGE).unwrap();
    for (handle, flags, va) in [
        (other, read, BASE),
        (mapped, prt, BASE),
        (mapped, read, BASE + PAGE),
        (mapped, read, BASE + 2 * PAGE),
    ] {
        if va_op(unmap, handle, flags, va, 2 * PAGE) != Err(FsError::NotFound)
            || vm.mapping_count() != 2
        {
            return TestResult::Fail("UNMAP of what is not mapped there is ENOENT");
        }
    }
    let sequence = vm.tlb_seq();
    if va_op(unmap, mapped, read, BASE + 8, PAGE) != Ok(0)
        || vm.lookup(BASE).is_some()
        || [BASE, BASE + PAGE]
            .iter()
            .any(|&va| vm.leaf_entry(va).is_some_and(|pte| pte & PTE_VALID != 0))
        || vm.tlb_seq() == sequence
    {
        return TestResult::Fail("UNMAP takes the whole mapping, whatever the size");
    }
    if va_op(unmap, 0, prt, BASE + 2 * PAGE, 0) != Ok(0)
        || vm.mapping_count() != 0
        || vm.table_count() != 0
    {
        return TestResult::Fail("UNMAP of a PRT range");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    va_unmap_names_a_mapping_by_its_buffer_and_first_page
);

/// `amdgpu_gem_object_close`: with the last handle that a file has for a buffer
/// go the buffer's mappings in that file's address space, and their entries once
/// the jobs that may use them are gone. A handle beside it keeps them. Another file's address
/// space does not change.
fn vm_last_closed_handle_ends_the_mappings_of_its_buffer() -> TestResult {
    use crate::amdgpu_gem::GemState;
    const CARD: u32 = 0xfeed_0472;
    let _registered = Registered(CARD);
    let engine = Arc::new(Engine::default());
    crate::amdgpu_cs::register_submitter(CARD, engine.clone());
    let (vm, gem) = (VmState::for_card(CARD), GemState::for_card(CARD));
    let first = map_page(&vm, &gem);
    let object = gem.object_unvalidated(first).unwrap();
    let second = gem.handle_create(&object).unwrap();
    let (peer_vm, peer_gem) = (VmState::for_card(CARD), GemState::for_card(CARD));
    let peer = peer_gem.import(&object).unwrap();
    let req = request(uapi::AMDGPU_VA_OP_MAP, peer, 0x0e, VA);
    dispatch(CMD, req.as_ptr() as usize, &peer_vm, &peer_gem, None).unwrap();

    let before = vm.leaf_entry(strip_hole(VA));
    let mut close = Box::pin(close_handle(first, &vm, &gem));
    assert_eq!(poll_through(close.as_mut(), 1), Poll::Ready(true));
    drop(close);
    assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    assert!(vm.maps(&object) && vm.last_update().is_none());

    let sequence = vm.tlb_seq();
    let mut close = Box::pin(close_handle(second, &vm, &gem));
    assert_eq!(poll_through(close.as_mut(), 1), Poll::Ready(true));
    drop(close);
    assert!(!vm.maps(&object) && vm.mapping_count() == 0);
    for completed in [0, 1] {
        engine.completed.store(completed, Ordering::Release);
        assert!(settle(CARD) && vm.unmaps(&object));
        assert_eq!(vm.leaf_entry(strip_hole(VA)), before);
    }
    engine.completed.store(3, Ordering::Release);
    assert!(!settle(CARD) && !vm.unmaps(&object));
    assert!(vm.table_count() == 0 && vm.tlb_seq() > sequence);
    assert!(peer_vm.maps(&object) && peer_vm.leaf_entry(strip_hole(VA)).is_some());

    let mut close = Box::pin(close_handle(second, &vm, &gem));
    assert_eq!(poll_through(close.as_mut(), 1), Poll::Ready(false));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vm-retirement",
    vm_last_closed_handle_ends_the_mappings_of_its_buffer
);
