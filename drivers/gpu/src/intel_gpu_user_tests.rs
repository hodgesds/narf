// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// Native userspace ioctl -> actual GT/CT/PPGTT ownership tests. The mailbox
// only transports calls to the !Send device model; all fences come from GuCGt.
use super::*;
use narf_lib::tcb_arena::TcbArc;
use crate::{
    intel_gpu_engine::Engine,
    intel_gpu_exec::PpgttProbeResult,
    intel_gpu_fence::{CompletionFence, JobError},
    intel_gpu_render::{tests::User, DeviceInfo, RenderFile},
    intel_gpu_uapi::{self as abi, put32, put64, u32_at, u64_at},
    intel_gpu_user::{UserBackend, UserBatch, UserContext, UserStatus},
};
use alloc::boxed::Box;
use core::{
    future::Future,
    task::{Context, Waker},
};
use narf_filesystem::{FsError, FsFuture};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

mod vm_dump {
    include!("intel_gpu_vm_dump_hw_tests.rs");
}
mod guc_capture {
    include!("intel_gpu_guc_capture_hw_tests.rs");
}

fn prime(gt: &mut GuCGt<Window, Arena>, w: &Window, ack: u64) {
    hardware_discovery(gt, w, ack);
    hardware_scheduling(gt, w);
    let origin = if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        10_000_000
    } else {
        0
    };
    let fence = gt.begin_context_defaults(origin + 26).unwrap();
    let mut registered = BTreeMap::new();
    for now in origin + 27..origin + 95 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        service_contexts(w, &mut registered, true);
        if fence.result().is_some() {
            break;
        }
    }
    assert_eq!(fence.result(), Some(Ok(())));
    assert!(registered.is_empty());
    assert!(gt.user_epoch().is_some());
}

fn complete(
    gt: &mut GuCGt<Window, Arena>,
    w: &Window,
    fence: &CompletionFence,
    start: u64,
    expected: u32,
    saved: u32,
) {
    let mut registered = BTreeMap::new();
    let mut saw = false;
    for now in start..start + 50 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        service_contexts(w, &mut registered, true);
        for base in registered.values() {
            let image = w.0.borrow().memory[base].clone();
            if !saw {
                assert_eq!(image.borrow()[0x2000 / 4], expected);
                image.borrow_mut()[0x2000 / 4] = saved;
                saw = true;
            }
        }
        // The fence signals at the breadcrumb (Linux
        // __i915_request_is_complete, i915_request.h:607); deregistration
        // and the retire invalidation follow before `registered` empties.
        if fence.result().is_some() && gt.contexts_retired() {
            break;
        }
    }
    assert!(saw);
    assert_eq!(fence.result(), Some(Ok(())));
    assert!(registered.is_empty());
}

fn smoke_userspace_context_save_restore_and_isolation() -> TestResult {
    for (platform, ack, ip) in [
        (GtPlatform::Alchemist, 0x130044, 0),
        (GtPlatform::Battlemage, 0xdfc, (20 << 22) | (1 << 14)),
        (GtPlatform::Battlemage, 0xdfc, (20 << 22) | (2 << 14)),
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
            (12 << 22) | (70 << 14),
        ),
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
            (12 << 22) | (71 << 14),
        ),
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
            (12 << 22) | (74 << 14),
        ),
    ] {
        let (w, arena, mut gt) = hardware_model(platform, ack);
        if ip != 0 {
            w.0.borrow_mut().regs.insert(0xd8c, ip);
        }
        let context = UserContext::new();
        let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
        assert!(gt
            .submit_user_batch(0, context.clone(), UserBatch(batch))
            .is_err());
        assert!(!context.busy());
        prime(&mut gt, &w, ack);
        let baseline = arena.live_allocations();
        for (iteration, target, expected, saved) in [
            (0, context.clone(), 0xc01dcafe, 0x11112222),
            (1, context.clone(), 0x11112222, 0x33334444),
            (2, UserContext::new(), 0xc01dcafe, 0x55556666),
            (3, context.clone(), 0x33334444, 0x77778888),
        ] {
            let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
            let now = 100 + iteration * 100;
            let (_, fence) = gt
                .submit_user_batch(now, target.clone(), UserBatch(batch))
                .unwrap();
            assert!(target.busy());
            let (conflict, _) = PpgttProbeResult::prepare(platform).unwrap();
            assert!(matches!(
                gt.submit_user_batch(now, target.clone(), UserBatch(conflict)),
                Err(GtError::Scheduling(
                    crate::intel_gpu_guc_sched::SchedulingError::Residency(FsError::WouldBlock)
                ))
            ));
            complete(&mut gt, &w, &fence, now + 1, expected, saved);
            assert_eq!(result.verify(), Ok(()));
            assert!(!target.busy());
            assert_eq!(arena.live_allocations(), baseline);
        }
        hardware_stop(&mut gt, &w, ack);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_context_save_restore_and_isolation
);

fn smoke_userspace_cache_rollback_and_reset_ownership() -> TestResult {
    for cpu_failure in [false, true] {
        let platform = GtPlatform::Battlemage;
        let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
        prime(&mut gt, &w, 0xdfc);
        let context = UserContext::new();
        let weak_context = narf_lib::tcb_arena::TcbArc::downgrade(&context);
        let baseline = arena.live_allocations();
        let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
        w.0.borrow_mut().fail_sync = true;
        assert!(gt
            .submit_user_batch(100, context.clone(), UserBatch(batch))
            .is_err());
        assert!(!context.busy());
        assert_eq!(arena.live_allocations(), baseline);
        w.0.borrow_mut().fail_sync = false;
        let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
        let weak_objects = result.weak_objects();
        let (_, fence) = gt
            .submit_user_batch(100, context.clone(), UserBatch(batch))
            .unwrap();
        drop(context);
        drop(result);
        let mut registered = BTreeMap::new();
        for now in 101..151 {
            if let Poll::Ready(Err(_)) = gt.poll(now) {
                break;
            }
            service_contexts(&w, &mut registered, cpu_failure);
            if cpu_failure {
                w.0.borrow_mut().fail_cpu_sync = true;
            }
            if !cpu_failure && !registered.is_empty() {
                break;
            }
        }
        assert!(fence.result().is_none());
        assert!(weak_context.upgrade().unwrap().busy());
        assert!(weak_objects.iter().all(|o| o.upgrade().is_some()));
        if cpu_failure {
            assert_eq!(gt.state(), GtState::Lost);
        }
        // Keep one observing Arc; ownership remains in the GT until reset.
        let context = weak_context.upgrade().unwrap();
        w.0.borrow_mut().fail_cpu_sync = false;
        hardware_stop(&mut gt, &w, 0xdfc);
        assert_eq!(fence.result(), Some(Err(JobError::Reset)));
        assert_eq!(context.reset_stats(), (0, 1));
        assert!(context.check_epoch(gt.user_epoch().unwrap_or(0)).is_err());
        assert!(!context.busy());
        assert!(weak_objects.iter().all(|o| o.upgrade().is_none()));
        drop(context);
        assert!(weak_context.upgrade().is_none());
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_cache_rollback_and_reset_ownership
);

#[derive(Debug)]
struct Reply {
    result: IrqSafeSpinLock<Option<Result<narf_lib::tcb_arena::TcbArc<CompletionFence>, FsError>>>,
    waker: IrqSafeSpinLock<Option<Waker>>,
}
#[derive(Debug)]
struct Pending {
    context: narf_lib::tcb_arena::TcbArc<UserContext>,
    batch: UserBatch,
    reply: Arc<Reply>,
}
#[derive(Debug)]
struct Mailbox {
    status: IrqSafeSpinLock<Option<UserStatus>>,
    pending: IrqSafeSpinLock<Vec<Pending>>,
}
impl UserBackend for Mailbox {
    fn status(&self) -> Option<UserStatus> {
        *self.status.lock()
    }
    fn submit<'a>(
        &'a self,
        context: narf_lib::tcb_arena::TcbArc<UserContext>,
        batch: UserBatch,
    ) -> FsFuture<'a, narf_lib::tcb_arena::TcbArc<CompletionFence>> {
        Box::pin(async move {
            let reply = Arc::new(Reply {
                result: IrqSafeSpinLock::new(None),
                waker: IrqSafeSpinLock::new(None),
            });
            self.pending.lock().push(Pending {
                context,
                batch,
                reply: reply.clone(),
            });
            core::future::poll_fn(|cx| {
                *reply.waker.lock() = Some(cx.waker().clone());
                match reply.result.lock().take() {
                    Some(result) => Poll::Ready(result),
                    None => Poll::Pending,
                }
            })
            .await
        })
    }
}
impl Mailbox {
    /// Poll the fixture ioctl after its dependency is released. Bound retries
    /// of the 100 µs fence timer independently of time spent building a batch
    /// or waiting for the host to schedule the guest.
    fn poll_until_queued<F: Future>(&self, mut call: core::pin::Pin<&mut F>) {
        if !self.pending.lock().is_empty() {
            return;
        }
        for _ in 0..100 {
            assert!(call
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
            if !self.pending.lock().is_empty() {
                return;
            }
            narf_scheduler::block_on_spin(narf_time::SleepUntil::new(
                narf_time::Deadline::after_us(100).as_instant(),
            ));
        }
        panic!("GPU submission did not reach the fixture mailbox");
    }
    fn accept<M: MmioWindow, A: BootAllocator>(
        &self,
        gt: &mut GuCGt<M, A>,
        now: u64,
    ) -> (
        narf_lib::tcb_arena::TcbArc<UserContext>,
        narf_lib::tcb_arena::TcbArc<CompletionFence>,
    ) {
        let pending = self
            .pending
            .lock()
            .pop()
            .expect("userspace queued a request");
        let (_, fence) = gt
            .submit_user_batch(now, pending.context.clone(), pending.batch)
            .unwrap();
        *pending.reply.result.lock() = Some(Ok(fence.clone()));
        let waker = pending.reply.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
        (pending.context, fence)
    }
}

fn invoke(file: &RenderFile, info: &DeviceInfo, user: &User, cmd: u32) {
    assert_eq!(file.dispatch(info, cmd, 64, user), Some(Ok(0)));
}

fn buffers(file: &RenderFile, info: &DeviceInfo, user: &User) -> [u32; 2] {
    make_buffers(user, |cmd| invoke(file, info, user, cmd))
}

fn make_buffers(user: &User, mut call: impl FnMut(u32)) -> [u32; 2] {
    let handles = core::array::from_fn(|_| {
        let mut request = [0; 16];
        put64(&mut request, 0, 4096);
        user.store(64, &request);
        call(abi::GEM_CREATE);
        u32_at(&user.load(64, 16), 8)
    });
    let mut code = Vec::new();
    for word in [0x10000002u32, 0x80, 0x2345, 0x4e415246, 0x05000000, 0] {
        code.extend_from_slice(&word.to_le_bytes());
    }
    user.store(512, &code);
    let mut upload = [0; 32];
    put32(&mut upload, 0, handles[0]);
    put64(&mut upload, 16, code.len() as u64);
    put64(&mut upload, 24, 512);
    user.store(64, &upload);
    call(abi::GEM_PWRITE);
    handles
}
fn exec(user: &User, handles: [u32; 2], context: u32) {
    let mut objects = [0; 112];
    for (i, (handle, va, write)) in [
        (handles[0], 0x1234_0000_0000, false),
        (handles[1], 0x2345_0000_0000, true),
    ]
    .into_iter()
    .enumerate()
    {
        let entry = &mut objects[i * 56..(i + 1) * 56];
        put32(entry, 0, handle);
        put64(entry, 24, va);
        put64(
            entry,
            32,
            abi::OBJECT_PINNED
                | abi::OBJECT_SUPPORTS_48B
                | if write { abi::OBJECT_WRITE } else { 0 },
        );
    }
    user.store(256, &objects);
    let mut request = [0; 64];
    put64(&mut request, 0, 256);
    put32(&mut request, 8, 2);
    put32(&mut request, 16, 24);
    put64(
        &mut request,
        40,
        abi::EXEC_RENDER | abi::EXEC_NO_RELOC | abi::EXEC_BATCH_FIRST,
    );
    put64(&mut request, 48, u64::from(context));
    user.store(64, &request);
}

fn smoke_userspace_execbuffer_ioctl_order_close_and_completion() -> TestResult {
    let platform = GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake);
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let backend = TcbArc::new(Mailbox {
        status: IrqSafeSpinLock::new(Some(UserStatus {
            epoch: gt.user_epoch().unwrap(),
            platform,
            submission_version: gt.submission_version(),
            engines: gt.engines().unwrap(),
        })),
        pending: IrqSafeSpinLock::new(Vec::new()),
    });
    let card = Arc::new(crate::drm_devfs_bridge::IntelGpuCard::new(
        alloc::string::String::new(),
        0x8086,
        0x7d55,
        0,
        0,
    ));
    card.install_user_backend(backend.clone()).unwrap();
    let card_index = crate::drm_registry::register_drm_card(card);
    let info = DeviceInfo::for_card(card_index).unwrap();
    assert!(info.submission_ready());
    let file = RenderFile::new();
    let user = User::new();
    // ctx_setparam on the finalized default context: RECOVERABLE is stored;
    // clearing PERSISTENCE needs I915_SCHEDULER_CAP_PREEMPTION (-ENODEV).
    for (param, value, expected) in [(8, 1, Ok(0)), (11, 0, Err(FsError::NoDevice))] {
        let mut request = [0; 24];
        put64(&mut request, 8, param);
        put64(&mut request, 16, value);
        user.store(64, &request);
        assert_eq!(
            file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
            Some(expected)
        );
    }
    // Live engine/version discovery uses Linux's exact sizes and field order.
    for (id, size) in [
        (abi::QUERY_ENGINES, 184),
        (abi::QUERY_GUC_SUBMISSION_VERSION, 16),
    ] {
        let mut query = [0; 16];
        put32(&mut query, 0, 1);
        put64(&mut query, 8, 1024);
        let mut item = [0; 24];
        put64(&mut item, 0, id);
        user.store(64, &query);
        user.store(1024, &item);
        invoke(&file, &info, &user, abi::QUERY);
        assert_eq!(u32_at(&user.load(1024, 24), 8), size);
        put32(&mut item, 8, size);
        put64(&mut item, 16, 2048);
        user.store(1024, &item);
        invoke(&file, &info, &user, abi::QUERY);
        let data = user.load(2048, size as usize);
        if id == abi::QUERY_ENGINES {
            // drm_i915_engine_info: RENDER/0, COPY/0, COMPUTE/0 (MTL has CCS0),
            // each with HAS_LOGICAL_INSTANCE.
            assert_eq!(u32_at(&data, 0), 3);
            assert!(data[4..16].iter().all(|v| *v == 0));
            for (i, class) in [0u8, 1, 4].into_iter().enumerate() {
                let entry = &data[16 + i * 56..16 + (i + 1) * 56];
                assert_eq!(&entry[..4], &[class, 0, 0, 0]);
                assert_eq!(u64_at(entry, 8), 1);
                assert!(entry[4..8].iter().chain(&entry[16..]).all(|v| *v == 0));
            }
            // Nonzero input num_engines/rsvd is EINVAL and leaves data untouched.
            user.store(2048, &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
            invoke(&file, &info, &user, abi::QUERY);
            assert_eq!(u32_at(&user.load(1024, 24), 8) as i32, -22);
            assert_eq!(u32_at(&user.load(2048, 16), 8), 1);
        } else {
            assert_eq!(&data, &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
    }
    let mut version = [0; 64];
    put64(&mut version, 16, 16);
    put64(&mut version, 24, 2048);
    user.store(64, &version);
    invoke(&file, &info, &user, crate::drm_uapi::DRM_IOCTL_VERSION);
    assert_eq!(u64_at(&user.load(64, 64), 16), 4);
    assert_eq!(user.load(2048, 4), b"i915");
    let handles = buffers(&file, &info, &user);
    exec(&user, handles, 0);
    let mut cx = Context::from_waker(Waker::noop());
    // Secure dispatch is rejected before the backend sees any work:
    // i915_gem_do_execbuffer's -ENODEV for GRAPHICS_VER >= 11.
    let mut hostile = user.load(64, 64);
    let flags = u64_at(&hostile, 40);
    put64(&mut hostile, 40, flags | (1 << 9));
    user.store(64, &hostile);
    {
        let mut call = core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2, 64, &user));
        assert_eq!(
            call.as_mut().poll(&mut cx),
            Poll::Ready(Some(Err(FsError::NoDevice)))
        );
        assert!(backend.pending.lock().is_empty());
    }
    exec(&user, handles, 0);
    let (context, fence) = {
        let mut call =
            core::pin::pin!(file.dispatch_card_user(card_index, abi::GEM_EXECBUFFER2, 64, &user));
        assert!(call.as_mut().poll(&mut cx).is_pending());
        let submitted = backend.accept(&mut gt, 100);
        assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
        submitted
    };
    assert!(
        fence.result().is_none(),
        "ioctl acceptance is not GPU completion"
    );
    // ctx_setparam refuses VM on the finalized default context, busy or not.
    let mut rebind = [0; 24];
    put64(&mut rebind, 8, 9);
    user.store(64, &rebind);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
        Some(Err(FsError::InvalidData))
    );
    exec(&user, handles, 0);
    // A second submission on the same context waits before backend publication;
    // cancellation of that waiter cannot cancel the first hardware job.
    {
        let mut waiting =
            core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2_WR, 64, &user));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert!(backend.pending.lock().is_empty());
    }
    complete(&mut gt, &w, &fence, 101, 0xc01dcafe, 0xabcdef01);
    let mut readback = [0; 32];
    put32(&mut readback, 0, handles[1]);
    put64(&mut readback, 8, 0x80);
    put64(&mut readback, 16, 4);
    put64(&mut readback, 24, 512);
    user.store(64, &readback);
    invoke(&file, &info, &user, abi::GEM_PREAD);
    assert_eq!(u32_at(&user.load(512, 4), 0), 0x4e415246);
    exec(&user, handles, 0);
    let fence = {
        let mut call =
            core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2_WR, 64, &user));
        assert!(call.as_mut().poll(&mut cx).is_pending());
        let (_, fence) = backend.accept(&mut gt, 200);
        assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
        fence
    };
    for handle in handles {
        let mut close = [0; 8];
        put32(&mut close, 0, handle);
        user.store(64, &close);
        invoke(&file, &info, &user, abi::GEM_CLOSE);
    }
    drop(file);
    assert!(context.busy());
    complete(&mut gt, &w, &fence, 201, 0xabcdef01, 0x12345678);
    assert!(!context.busy());
    *backend.status.lock() = None;
    assert!(!info.submission_ready());
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_execbuffer_ioctl_order_close_and_completion
);

fn set_ring(user: &User, ring: u64) {
    let mut request = user.load(64, 64);
    let flags = u64_at(&request, 40) & !0x3f;
    put64(&mut request, 40, flags | ring);
    user.store(64, &request);
}

fn engines_param(user: &User, context: u32, entries: &[(u16, u16)], at: u64) -> [u8; 24] {
    let mut map = alloc::vec![0; 8];
    for (class, instance) in entries {
        map.extend_from_slice(&class.to_le_bytes());
        map.extend_from_slice(&instance.to_le_bytes());
    }
    user.store(at, &map);
    let mut param = [0; 24];
    put32(&mut param, 0, context);
    put32(&mut param, 4, map.len() as u32);
    put64(&mut param, 8, abi::CONTEXT_PARAM_ENGINES);
    put64(&mut param, 16, at);
    param
}

fn smoke_userspace_i915_copy_engine_legacy_ring_and_engine_map() -> TestResult {
    let platform = GtPlatform::Alchemist;
    let (w, arena, mut gt) = hardware_model(platform, 0x130044);
    prime(&mut gt, &w, 0x130044);
    let backend = TcbArc::new(Mailbox {
        status: IrqSafeSpinLock::new(Some(UserStatus {
            epoch: gt.user_epoch().unwrap(),
            platform,
            submission_version: gt.submission_version(),
            engines: gt.engines().unwrap(),
        })),
        pending: IrqSafeSpinLock::new(Vec::new()),
    });
    let card = Arc::new(crate::drm_devfs_bridge::IntelGpuCard::new(
        alloc::string::String::new(),
        0x8086,
        0x56a0,
        0,
        0,
    ));
    card.install_user_backend(backend.clone()).unwrap();
    let info = DeviceInfo::for_card(crate::drm_registry::register_drm_card(card)).unwrap();
    let file = RenderFile::new();
    let user = User::new();
    // I915_PARAM_HAS_BLT.
    let mut getparam = [0; 16];
    put32(&mut getparam, 0, 11);
    put64(&mut getparam, 8, 4096);
    user.store(64, &getparam);
    invoke(&file, &info, &user, abi::GETPARAM);
    assert_eq!(u32_at(&user.load(4096, 4), 0), 1);
    let handles = buffers(&file, &info, &user);
    let submit = |ring: u64, context: u32, gt: &mut GuCGt<Window, Arena>, now| {
        exec(&user, handles, context);
        set_ring(&user, ring);
        let mut cx = Context::from_waker(Waker::noop());
        let mut call =
            core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2_WR, 64, &user));
        assert!(call.as_mut().poll(&mut cx).is_pending());
        let submitted = backend.accept(gt, now);
        assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
        submitted
    };
    let refuse = |ring: u64, context: u32| {
        exec(&user, handles, context);
        set_ring(&user, ring);
        let mut call = core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2, 64, &user));
        let result = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(backend.pending.lock().is_empty());
        result
    };
    let run = |gt: &mut GuCGt<Window, Arena>, fence: &CompletionFence, start| {
        let mut registered = BTreeMap::new();
        for now in start..start + 60 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, true);
            // A fresh map per run: the job must also deregister in this one.
            if fence.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(fence.result(), Some(Ok(())));
    };
    // eb_select_legacy_ring: BLT is BCS0; BSD/VEBOX/unknown rings are EINVAL.
    let (context, fence) = submit(abi::EXEC_BLT, 0, &mut gt, 100);
    assert_eq!(context.engine(), Engine::Bcs0);
    run(&mut gt, &fence, 101);
    let mut readback = [0; 32];
    put32(&mut readback, 0, handles[1]);
    put64(&mut readback, 8, 0x80);
    put64(&mut readback, 16, 4);
    put64(&mut readback, 24, 512);
    user.store(64, &readback);
    invoke(&file, &info, &user, abi::GEM_PREAD);
    assert_eq!(u32_at(&user.load(512, 4), 0), 0x4e415246);
    let (render, fence) = submit(abi::EXEC_RENDER, 0, &mut gt, 200);
    assert_eq!(render.engine(), Engine::Rcs0);
    assert!(!narf_lib::tcb_arena::TcbArc::ptr_eq(&render, &context));
    run(&mut gt, &fence, 201);
    for ring in [2, 4, 5, 0x3f] {
        assert_eq!(
            refuse(ring, 0),
            Poll::Ready(Some(Err(FsError::InvalidData)))
        );
    }
    // The default context is finalized at open: its map is immutable.
    let param = engines_param(&user, 0, &[(1, 0)], 8192);
    user.store(64, &param);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
        Some(Err(FsError::InvalidData))
    );
    // CREATE_EXT SETPARAM map: COPY, hole, RENDER.
    let param = engines_param(&user, 0, &[(1, 0), (0xffff, 0xffff), (0, 0)], 8192);
    let mut ext = [0; 56];
    ext[32..].copy_from_slice(&param);
    user.store(6144, &ext);
    let mut create = [0; 16];
    put32(&mut create, 4, 1);
    put64(&mut create, 8, 6144);
    user.store(64, &create);
    invoke(&file, &info, &user, abi::GEM_CONTEXT_CREATE_EXT);
    let mapped = u32_at(&user.load(64, 16), 0);
    let (slot0, fence) = submit(0, mapped, &mut gt, 300);
    assert_eq!(slot0.engine(), Engine::Bcs0);
    run(&mut gt, &fence, 301);
    let (slot2, fence) = submit(2, mapped, &mut gt, 400);
    assert_eq!(slot2.engine(), Engine::Rcs0);
    run(&mut gt, &fence, 401);
    for ring in [1, 3, abi::EXEC_BLT + 8] {
        assert_eq!(
            refuse(ring, mapped),
            Poll::Ready(Some(Err(FsError::InvalidData)))
        );
    }
    // A duplicate ENGINES extension in one chain is EINVAL before its copy.
    let mut first = ext;
    put64(&mut first, 0, 6400);
    let mut second = ext;
    put64(&mut second, 48, 0x7fff_ffff_0000); // unreadable map
    user.store(6144, &first);
    user.store(6400, &second);
    user.store(64, &create);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_CREATE_EXT, 64, &user),
        Some(Err(FsError::InvalidData))
    );
    // Proto-context setparam: errno classes follow set_proto_ctx_engines.
    user.store(64, &[0; 8]);
    invoke(&file, &info, &user, abi::GEM_CONTEXT_CREATE);
    let proto = u32_at(&user.load(64, 8), 0);
    for (entries, size, expected) in [
        (&[(2u16, 0u16)][..], None, FsError::NotFound), // no VCS0
        (&[(1, 1)][..], None, FsError::NotFound),
        (&[(0, 0)][..], Some(10), FsError::InvalidData),
        (&[(0, 0)][..], Some(4), FsError::InvalidData),
        (&[(0, 0)][..], Some(8 + 65 * 4), FsError::InvalidData),
    ] {
        let mut param = engines_param(&user, proto, entries, 8192);
        if let Some(size) = size {
            put32(&mut param, 4, size);
        }
        user.store(64, &param);
        assert_eq!(
            file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
            Some(Err(expected))
        );
    }
    // An unknown entry is ENOENT before a later entry's copy can fault.
    let mut param = engines_param(&user, proto, &[(2, 0)], 32756); // no VCS0
    put32(&mut param, 4, 16);
    user.store(64, &param);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
        Some(Err(FsError::NotFound))
    );
    // Balancing may fill only a hole; bonding/parallel are still refused.
    for (name, expected) in [
        (0u32, FsError::AlreadyExists),
        (1, FsError::NotImplemented),
        (2, FsError::NotImplemented),
        (3, FsError::InvalidData),
    ] {
        let mut extension = [0; 32];
        put32(&mut extension, 8, name);
        user.store(7168, &extension);
        let param = engines_param(&user, proto, &[(1, 0)], 8192);
        user.store(8192, &7168u64.to_le_bytes());
        user.store(64, &param);
        assert_eq!(
            file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
            Some(Err(expected))
        );
    }
    let param = engines_param(&user, proto, &[(1, 0)], 8192);
    user.store(64, &param);
    invoke(&file, &info, &user, abi::GEM_CONTEXT_SETPARAM);
    user.store(64, &param);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
        Some(Err(FsError::InvalidData)),
        "engines set twice"
    );
    let mut get = param;
    put32(&mut get, 4, 0);
    user.store(64, &get);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_GETPARAM, 64, &user),
        Some(Err(FsError::InvalidData))
    );
    let mut missing = param;
    put32(&mut missing, 0, 999);
    user.store(64, &missing);
    assert_eq!(
        file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
        Some(Err(FsError::NotFound))
    );
    *backend.status.lock() = None;
    hardware_stop(&mut gt, &w, 0x130044);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_i915_copy_engine_legacy_ring_and_engine_map
);

fn smoke_userspace_context_epoch_loss_refuses_replay() -> TestResult {
    let platform = GtPlatform::Battlemage;
    let context = UserContext::new();
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let epoch = gt.user_epoch().unwrap();
    let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    complete(&mut gt, &w, &fence, 101, 0xc01dcafe, 0x11112222);
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    assert_ne!(gt.user_epoch(), Some(epoch));
    let baseline = arena.live_allocations();
    let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
    assert!(gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .is_err());
    assert_eq!(arena.live_allocations(), baseline);
    assert_eq!(context.reset_stats(), (0, 0));
    assert!(context.check_epoch(gt.user_epoch().unwrap()).is_err());
    let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, fence) = gt
        .submit_user_batch(100, UserContext::new(), UserBatch(batch))
        .unwrap();
    complete(&mut gt, &w, &fence, 101, 0xc01dcafe, 0x33334444);
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_context_epoch_loss_refuses_replay
);

// Runtime autosuspend: a clean idle stop is not a context loss. The next
// GT incarnation adopts the parked epoch, so saved user images continue.
fn smoke_userspace_runtime_resume_continues_context_epoch() -> TestResult {
    let platform = GtPlatform::Battlemage;
    let context = UserContext::new();
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    assert!(gt.idle());
    let epoch = gt.user_epoch().unwrap();
    let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    assert!(!gt.idle(), "an in-flight job is not idle");
    assert!(
        gt.adopt_user_epoch(epoch).is_err(),
        "a scheduler that ran user work cannot change its epoch"
    );
    complete(&mut gt, &w, &fence, 101, 0xc01dcafe, 0x5555_6666);
    assert!(gt.idle());
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);

    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    assert_ne!(gt.user_epoch(), Some(epoch));
    assert!(gt.adopt_user_epoch(0).is_err());
    gt.adopt_user_epoch(epoch).unwrap();
    assert_eq!(gt.user_epoch(), Some(epoch));
    assert!(context.check_epoch(epoch).is_ok(), "context was banned");
    // The saved image from the previous incarnation is restored.
    let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    complete(&mut gt, &w, &fence, 101, 0x5555_6666, 0x7777_8888);
    assert_eq!(context.reset_stats(), (0, 0));
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_runtime_resume_continues_context_epoch
);

fn smoke_userspace_primary_render_nodes_and_context_namespaces() -> TestResult {
    use narf_filesystem::DirOps;
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let backend = TcbArc::new(Mailbox {
        status: IrqSafeSpinLock::new(Some(UserStatus {
            epoch: gt.user_epoch().unwrap(),
            platform,
            submission_version: gt.submission_version(),
            engines: gt.engines().unwrap(),
        })),
        pending: IrqSafeSpinLock::new(Vec::new()),
    });
    let card = Arc::new(crate::drm_devfs_bridge::IntelGpuCard::new(
        alloc::string::String::new(),
        0x8086,
        0xe20b,
        0,
        0,
    ));
    card.install_user_backend(backend.clone()).unwrap();
    let index = crate::drm_registry::register_drm_card(card);
    let mut contexts = Vec::new();
    for (iteration, name) in [
        alloc::format!("card{index}"),
        alloc::format!("renderD{}", index + 128),
    ]
    .into_iter()
    .enumerate()
    {
        let file = crate::drm_devfs_bridge::DriDir
            .lookup(&name)
            .and_then(crate::drm_devfs_bridge::open_node)
            .expect("DRM device node");
        let user = User::new();
        let mut cx = Context::from_waker(Waker::noop());
        let handles = make_buffers(&user, |cmd| {
            let mut call = core::pin::pin!(file.ioctl_user(cmd, 64, &user));
            assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
        });
        user.store(64, &[0; 8]);
        {
            let mut call = core::pin::pin!(file.ioctl_user(abi::GEM_CONTEXT_CREATE, 64, &user));
            assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
        }
        let id = u32_at(&user.load(64, 8), 0);
        assert_eq!(id, 1, "context handles are per-open");
        exec(&user, handles, id);
        let now = 100 + iteration as u64 * 100;
        let (context, fence) = {
            let mut call = core::pin::pin!(file.ioctl_user(abi::GEM_EXECBUFFER2, 64, &user));
            assert!(call.as_mut().poll(&mut cx).is_pending());
            let submitted = backend.accept(&mut gt, now);
            assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
            submitted
        };
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&context);
        contexts.push(context);
        let mut destroy = [0; 8];
        put32(&mut destroy, 0, id);
        user.store(64, &destroy);
        {
            let mut call = core::pin::pin!(file.ioctl_user(abi::GEM_CONTEXT_DESTROY, 64, &user));
            assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
        }
        drop(file);
        assert!(weak.upgrade().unwrap().busy());
        complete(
            &mut gt,
            &w,
            &fence,
            now + 1,
            0xc01dcafe,
            0x11110000 + iteration as u32,
        );
    }
    assert!(!narf_lib::tcb_arena::TcbArc::ptr_eq(
        &contexts[0],
        &contexts[1]
    ));
    *backend.status.lock() = None;
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_primary_render_nodes_and_context_namespaces
);

/// Runtime budget and wall-clock sampling interval (xe_guc_submit.c, 5 s).
const HANG_TIMEOUT: u64 = 5_000_000_000;

fn ready(gt: &mut GuCGt<Window, Arena>, now: u64) {
    assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
}

/// A user job that overruns its deadline is disabled alone: GuC preempts it
/// or, with CONTEXT_RESET_NOTIFICATION, resets the engine under it. Its fence
/// fails with Hang and only its context is banned and counted guilty; an
/// innocent job completes and later work runs at the same epoch.
fn smoke_userspace_hung_job_is_retired_alone() -> TestResult {
    use narf_filesystem::DrmFence;
    for (platform, ack) in [
        (GtPlatform::Battlemage, 0xdfc),
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
        ),
    ] {
        // CONTEXT_RESET_NOTIFICATION, and NOTIFY_MEMORY_CAT_ERROR with and
        // without the opt-in type dword, which xe handles as the same reset.
        let notices: [(u32, &[u32]); 4] = [
            (0, &[]),
            (0x1008, &[0]),
            (0x6000, &[0]),
            (0x6000, &[0, 0xdeadbeef]),
        ];
        for notice in notices {
            let reset = notice.0 != 0;
            let (w, arena, mut gt) = hardware_model(platform, ack);
            prime(&mut gt, &w, ack);
            let epoch = gt.user_epoch();
            let baseline = arena.live_allocations();
            let guilty = UserContext::new();
            let (batch, hung_result) = PpgttProbeResult::prepare(platform).unwrap();
            let (id, hung) = gt
                .submit_user_batch(100, guilty.clone(), UserBatch(batch))
                .unwrap();
            let mut registered = BTreeMap::new();
            // GuC enables it, but the batch never completes.
            for now in 101..130 {
                ready(&mut gt, now);
                service_contexts(&w, &mut registered, false);
            }
            assert!(hung.is_submit_ready() && hung.result().is_none());
            // An innocent context's job runs and retires meanwhile.
            let innocent = UserContext::new();
            let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
            let (_, done) = gt
                .submit_user_batch(200, innocent.clone(), UserBatch(batch))
                .unwrap();
            // `hung` stays registered: wait for the innocent job's own
            // retirement, not the breadcrumb that signals `done`.
            for now in 201..260 {
                ready(&mut gt, now);
                service_contexts(&w, &mut registered, true);
                if done.result().is_some() && !innocent.busy() {
                    break;
                }
            }
            assert_eq!(done.result(), Some(Ok(())));
            assert_eq!(result.verify(), Ok(()));
            // Enable ACK starts the watchdog; queued time is not GPU time.
            ready(&mut gt, HANG_TIMEOUT + 100);
            assert!(!service_contexts(&w, &mut registered, false).contains(&0x1001));
            let base = registered[&u32::from(id)];
            model_runtime(&w, Engine::Rcs0, base, 0, 15_000_000, true);
            ready(&mut gt, HANG_TIMEOUT + 130);
            // The snapshot precedes servicing the disable request, which can
            // induce firmware engine reset. It owns no LRC/command addresses.
            let diagnostic = gt
                .take_error_report()
                .expect("timeout capture before disable");
            assert!(
                gt.take_error_report().is_none(),
                "capture was not consumed once"
            );
            let index = (0..crate::intel_gpu_error::MAX_CARDS as u32)
                .rev()
                .find(|index| crate::intel_gpu_error::snapshot(*index).is_none())
                .expect("free diagnostic slot");
            let stored = crate::intel_gpu_error::record(index, diagnostic);
            let crate::intel_gpu_error::RecordResult::Stored(generation) = stored else {
                panic!("diagnostic publication refused");
            };
            let report = crate::intel_gpu_error::snapshot(index).unwrap();
            let text = report.text();
            assert!(text.contains("reason=Timeout\n"));
            assert!(text.contains(&alloc::format!("epoch={}\n", epoch.unwrap())));
            assert!(text.contains(&alloc::format!("id={id} ")));
            assert!(text.contains("phase=Running timed_out=1 reset=0 runtime_ticks=15000000"));
            assert!(text.contains("register_access=Complete\n"));
            assert!(!text.contains("lrca") && !text.contains("bbaddr"));
            assert!(crate::intel_gpu_error::clear(index, generation));
            if reset {
                let mut payload = notice.1.to_vec();
                payload[0] = u32::from(id);
                event(&ct_memory(&w), notice.0, &payload);
            }
            assert!(service_contexts(&w, &mut registered, false).contains(&0x1001));
            for now in HANG_TIMEOUT + 131..HANG_TIMEOUT + 200 {
                ready(&mut gt, now);
                service_contexts(&w, &mut registered, false);
                if hung.result().is_some() && registered.is_empty() {
                    break;
                }
            }
            assert_eq!(hung.result(), Some(Err(JobError::Hang)));
            assert!(hung_result.verify().is_err());
            assert!(registered.is_empty());
            assert!(guilty.banned() && !guilty.busy());
            assert_eq!(guilty.reset_stats(), (1, 0));
            assert!(!innocent.banned());
            assert_eq!(innocent.reset_stats(), (0, 0));
            assert_eq!(gt.state(), GtState::SchedulingReady);
            assert_eq!(gt.user_epoch(), epoch);
            // The banned context refuses work; a fresh one runs.
            let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
            assert!(gt
                .submit_user_batch(HANG_TIMEOUT + 300, guilty.clone(), UserBatch(batch))
                .is_err());
            let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
            let (_, later) = gt
                .submit_user_batch(HANG_TIMEOUT + 300, UserContext::new(), UserBatch(batch))
                .unwrap();
            for now in HANG_TIMEOUT + 301..HANG_TIMEOUT + 360 {
                ready(&mut gt, now);
                service_contexts(&w, &mut registered, true);
                if later.result().is_some() && gt.contexts_retired() {
                    break;
                }
            }
            assert_eq!(later.result(), Some(Ok(())));
            assert_eq!(result.verify(), Ok(()));
            drop((hung_result, result));
            assert_eq!(arena.live_allocations(), baseline);
            hardware_stop(&mut gt, &w, ack);
            drop(gt);
            assert_eq!(arena.live_allocations(), 0);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_hung_job_is_retired_alone
);

/// Complete an enabled, unexecuted user job as the fixture's executor would:
/// breadcrumb from the ring's GGTT post-sync immediate, head at the tail.
fn complete_by_hand(w: &Window, base: u32) {
    let image = w.0.borrow().memory[&base].clone();
    let ring_base = image.borrow()[1024 + 9];
    let ring = w.0.borrow().memory[&ring_base].clone();
    let tail = image.borrow()[1024 + 7];
    let stamp = ring.borrow()[..tail as usize / 4]
        .windows(6)
        .find(|v| v[..4] == [0x7a000004, 0x01104080, base + 0x800, 0])
        .expect("GGTT post-sync immediate")[4];
    image.borrow_mut()[0x800 / 4] = stamp;
    image.borrow_mut()[1024 + 5] = tail;
}

/// Hardware-style private timestamp/start stores and context switch state.
/// The reference clock is 3 MHz for this fixture's RPM_CONFIG0 = 0.
/// The CTX_TIMESTAMP value slot follows the second LRI group, which
/// #1821 moved on non-Gen12 render (issue #1871): 0x25 on non-Gen12
/// Rcs0, 0x23 elsewhere — the same predicate production resolves
/// through Engine::timestamp_value_slot (job_timeout::setup_inner).
/// The slot is the *job's engine's* slot: a user batch on a CCS engine
/// (a for_engine(Ccs3) context) takes 0x23 on Battlemage, not Rcs0's
/// 0x25 — the caller passes the context's engine.
fn model_runtime(w: &Window, engine: Engine, base: u32, start: u32, current: u32, active: bool) {
    let image = w.0.borrow().memory[&base].clone();
    let ring_base = image.borrow()[1024 + 9];
    let ring = w.0.borrow().memory[&ring_base].clone();
    let stamp = ring.borrow()[7];
    let slot =
        w.0.borrow()
            .profile
            .map_or(0x23, |platform| engine.timestamp_value_slot(platform));
    assert_eq!(
        &ring.borrow()[..7],
        &[
            0x12480002,
            0x3a8,
            base + 0x810,
            0,
            0x10400002,
            base + 0x808,
            0,
        ]
    );
    assert_eq!(image.borrow()[1024 + 0x13], base + 0x901);
    assert_eq!(
        &image.borrow()[0x900 / 4..0x910 / 4],
        &[0x10400002, base + 0x1000 + slot as u32 * 4, 0, 1]
    );
    let engine_base = image.borrow()[1024 + 2] - 0x244;
    {
        let mut words = image.borrow_mut();
        words[0x808 / 4] = stamp;
        words[0x810 / 4] = start;
        words[1024 + slot as usize] = if active { 1 } else { current };
    }
    let mut device = w.0.borrow_mut();
    device.regs.insert(u64::from(engine_base + 0x3a8), current);
    device.regs.insert(
        u64::from(engine_base + 0x240),
        if active { base } else { 0 },
    );
}

/// A job whose breadcrumb lands just inside its deadline retires normally
/// even though its cleanup runs past that deadline.
fn smoke_userspace_job_finishing_at_its_deadline_retires() -> TestResult {
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let context = UserContext::new();
    let (batch, _result) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    let mut registered = BTreeMap::new();
    for now in 101..130 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
    }
    let base = *registered.values().next().expect("enabled job");
    complete_by_hand(&w, base);
    // Seen before the deadline (enable ACK after 100, plus 5 s).
    ready(&mut gt, HANG_TIMEOUT + 100);
    // The fence signalled at that breadcrumb; the retirement past the
    // deadline is what this test checks, so wait for it too.
    for now in HANG_TIMEOUT + 200..HANG_TIMEOUT + 260 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
        if fence.result().is_some() && gt.contexts_retired() {
            break;
        }
    }
    assert_eq!(fence.result(), Some(Ok(())));
    assert!(!context.banned());
    assert_eq!(context.reset_stats(), (0, 0));
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    drop(_result);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_job_finishing_at_its_deadline_retires
);

/// UPDATE_CONTEXT_POLICIES (0x100b) requests pending in the host CT, before
/// the model consumes them: full policies as (id, priority, quantum) and
/// priority-only updates as (id, priority).
#[allow(clippy::type_complexity)]
fn context_policies(w: &Window) -> (Vec<(u32, u32, u32)>, Vec<(u32, u32)>) {
    let memory = ct_memory(w);
    let words = memory.borrow();
    let (mut head, tail) = (words[0], words[1]);
    let (mut full, mut updates) = (Vec::new(), Vec::new());
    while head != tail {
        let count = words[1024 + head as usize] & 255;
        let request: Vec<u32> = (1..=count)
            .map(|n| words[1024 + ((head + n) & 1023) as usize])
            .collect();
        if request[0] as u16 == 0x100b {
            // GUC_CONTEXT_POLICIES_KLV_ID_SCHEDULING_PRIORITY, length 1.
            assert_eq!(request[2], 0x20030001);
            match request.len() {
                10 => full.push((request[1], request[3], request[5])),
                4 => updates.push((request[1], request[3])),
                n => panic!("{n}-word UPDATE_CONTEXT_POLICIES"),
            }
        }
        head = (head + count + 1) & 1023;
    }
    (full, updates)
}

/// Poll `range` (stopping once `fence` completes and its context retires;
/// the fence signals at the breadcrumb), collecting every
/// UPDATE_CONTEXT_POLICIES the scheduler queued. Every caller passing a
/// fence has that job alone in flight.
#[allow(clippy::type_complexity)]
fn drive_policies(
    gt: &mut GuCGt<Window, Arena>,
    w: &Window,
    registered: &mut BTreeMap<u32, u32>,
    range: core::ops::Range<u64>,
    execute: bool,
    fence: Option<&CompletionFence>,
) -> (Vec<(u32, u32, u32)>, Vec<(u32, u32)>) {
    let (mut full, mut updates) = (Vec::new(), Vec::new());
    for now in range {
        ready(gt, now);
        let (f, u) = context_policies(w);
        full.extend(f);
        updates.extend(u);
        service_contexts(w, registered, execute);
        if fence.is_some_and(|fence| fence.result().is_some()) && gt.contexts_retired() {
            break;
        }
    }
    (full, updates)
}

/// MIT Linux b90c984d intel_guc_submission.c::guc_context_set_prio through
/// the real scheduler: a priority raised before the Policy request is stored
/// and registered; one raised while GuC holds the registration reaches it
/// once, as __guc_context_set_prio's priority-only UPDATE_CONTEXT_POLICIES; a
/// lower request never demotes a job (guc_bump_inflight_request_prio); a job
/// being disabled gets no update; a staged request is raised at its claim by
/// the requests queued behind it; configure_schedule never refuses a claimed
/// context and applies from the next registration.
fn smoke_userspace_priority_update_follows_guc_context_set_prio() -> TestResult {
    use narf_filesystem::DrmFence;
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let baseline = arena.live_allocations();
    let context = UserContext::new();
    let mut registered = BTreeMap::new();

    // A raise before the Policy request: stored, and registered with it.
    context.set_i915_priority(0);
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let (id, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    context.set_i915_priority(-3);
    drop(crate::intel_gpu_user::UserContext::queue_request(&context));
    context.set_i915_priority(9);
    drop(crate::intel_gpu_user::UserContext::queue_request(&context));
    let (full, updates) =
        drive_policies(&mut gt, &w, &mut registered, 101..200, true, Some(&fence));
    assert_eq!(full, [(u32::from(id), 1, 1000)]);
    assert!(updates.is_empty());
    assert_eq!(fence.result(), Some(Ok(())));
    assert_eq!(result.verify(), Ok(()));
    drop(result);

    // A job registered at NORMAL3, enabled but not yet executed.
    context.set_i915_priority(-3);
    let (batch, unexecuted) = PpgttProbeResult::prepare(platform).unwrap();
    let (id, fence) = gt
        .submit_user_batch(300, context.clone(), UserBatch(batch))
        .unwrap();
    let id = u32::from(id);
    let (full, updates) = drive_policies(&mut gt, &w, &mut registered, 301..330, false, None);
    assert_eq!(full, [(id, 3, 1000)]);
    assert!(updates.is_empty());
    assert!(fence.is_submit_ready() && fence.result().is_none());
    let base = registered[&id];
    // ctx_setparam alone sends GuC nothing.
    context.set_i915_priority(0);
    let (full, updates) = drive_policies(&mut gt, &w, &mut registered, 330..335, false, None);
    assert!(full.is_empty() && updates.is_empty());
    // The next request raises the registered job, once.
    let raise = crate::intel_gpu_user::UserContext::queue_request(&context);
    let (full, updates) = drive_policies(&mut gt, &w, &mut registered, 335..340, false, None);
    assert!(full.is_empty());
    assert_eq!(updates, [(id, 2)]);
    assert_eq!(w.0.borrow().priority_updates, [(id, 2)]);
    // A lower request never demotes it.
    context.set_i915_priority(-1);
    let lower = crate::intel_gpu_user::UserContext::queue_request(&context);
    let (full, updates) = drive_policies(&mut gt, &w, &mut registered, 340..345, false, None);
    assert!(full.is_empty() && updates.is_empty());
    // configure_schedule stores for the next registration, busy or not.
    assert!(context.busy());
    assert_eq!(context.configure_schedule(3, 2000), Ok(()));
    // Once the breadcrumb lands the job is disabled: a raise then is not
    // sent, and retirement follows.
    complete_by_hand(&w, base);
    ready(&mut gt, 345);
    context.set_i915_priority(1023);
    let late = crate::intel_gpu_user::UserContext::queue_request(&context);
    let (full, updates) =
        drive_policies(&mut gt, &w, &mut registered, 346..400, false, Some(&fence));
    assert!(full.is_empty() && updates.is_empty());
    assert_eq!(fence.result(), Some(Ok(())));
    assert!(!context.busy());
    assert_eq!(w.0.borrow().priority_updates, [(id, 2)]);
    drop((raise, lower, late));

    // The next job takes the stored HIGH1 and configure_schedule's quantum.
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let (id, fence) = gt
        .submit_user_batch(500, context.clone(), UserBatch(batch))
        .unwrap();
    let (full, updates) =
        drive_policies(&mut gt, &w, &mut registered, 501..600, true, Some(&fence));
    assert_eq!(full, [(u32::from(id), 1, 2000)]);
    assert!(updates.is_empty());
    assert_eq!(fence.result(), Some(Ok(())));
    assert_eq!(result.verify(), Ok(()));
    drop(result);

    // A staged request at NORMAL3 is raised at its claim by a HIGH1 request
    // queued behind it; once both are gone the stored band applies again.
    context.set_i915_priority(-1);
    let mut first = crate::intel_gpu_user::UserContext::queue_request(&context);
    context.set_i915_priority(5);
    let behind = crate::intel_gpu_user::UserContext::queue_request(&context);
    context.set_i915_priority(-1);
    first.stage();
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let (id, fence) = gt
        .submit_user_batch(700, context.clone(), UserBatch(batch))
        .unwrap();
    drop((first, behind));
    let (full, updates) =
        drive_policies(&mut gt, &w, &mut registered, 701..800, true, Some(&fence));
    assert_eq!(full, [(u32::from(id), 1, 2000)]);
    assert!(updates.is_empty());
    assert_eq!(fence.result(), Some(Ok(())));
    assert_eq!(result.verify(), Ok(()));
    drop(result);
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let (id, fence) = gt
        .submit_user_batch(900, context.clone(), UserBatch(batch))
        .unwrap();
    let (full, updates) =
        drive_policies(&mut gt, &w, &mut registered, 901..1000, true, Some(&fence));
    assert_eq!(full, [(u32::from(id), 3, 2000)]);
    assert!(updates.is_empty());
    assert_eq!(fence.result(), Some(Ok(())));
    assert_eq!(result.verify(), Ok(()));
    drop((result, unexecuted));
    assert!(registered.is_empty());
    assert_eq!(w.0.borrow().priority_updates.len(), 1);
    assert_eq!(arena.live_allocations(), baseline);
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_priority_update_follows_guc_context_set_prio
);

/// What recovery cannot isolate still resets the GT: a disable GuC never
/// answers, a kernel job overrunning its deadline, and GuC resetting an
/// engine under a kernel job.
fn smoke_userspace_unrecoverable_hangs_reset_the_gt() -> TestResult {
    let platform = GtPlatform::Battlemage;
    for case in 0..3 {
        let (w, _arena, mut gt) = hardware_model(platform, 0xdfc);
        prime(&mut gt, &w, 0xdfc);
        let mut registered = BTreeMap::new();
        let context = UserContext::new();
        let (id, fence) = if case == 0 {
            let (batch, _) = PpgttProbeResult::prepare(platform).unwrap();
            gt.submit_user_batch(100, context.clone(), UserBatch(batch))
                .unwrap()
        } else {
            gt.submit_kernel_probe(100).unwrap()
        };
        for now in 101..130 {
            ready(&mut gt, now);
            service_contexts(&w, &mut registered, false);
        }
        let lost = match case {
            0 => {
                // First expiry sends the disable, which is never answered.
                model_runtime(
                    &w,
                    Engine::Rcs0,
                    registered[&u32::from(id)],
                    0,
                    15_000_000,
                    true,
                );
                ready(&mut gt, HANG_TIMEOUT + 130);
                gt.poll(2 * HANG_TIMEOUT + 130)
            }
            1 => gt.poll(HANG_TIMEOUT + 130),
            _ => {
                event(&ct_memory(&w), 0x1008, &[u32::from(id)]);
                gt.poll(131)
            }
        };
        assert!(matches!(
            lost,
            Poll::Ready(Err(GtError::Scheduling(
                crate::intel_gpu_guc_sched::SchedulingError::Timeout
            )))
        ));
        assert_eq!(gt.state(), GtState::Lost);
        assert!(fence.result().is_none());
        hardware_stop(&mut gt, &w, 0xdfc);
        assert_eq!(fence.result(), Some(Err(JobError::Reset)));
        if case == 0 {
            // A full reset is not attributed: the job is counted innocent.
            assert_eq!(context.reset_stats(), (0, 1));
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_unrecoverable_hangs_reset_the_gt
);

fn smoke_userspace_runtime_excludes_queueing_and_preemption() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let context = UserContext::new();
    let (batch, result) = PpgttProbeResult::prepare(GtPlatform::Battlemage).unwrap();
    let (id, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    let mut registered = BTreeMap::new();
    for now in 101..130 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
    }
    let base = registered[&u32::from(id)];
    // Ten seconds queued with no ring start cannot make this queue guilty.
    for interval in 1..=2 {
        ready(&mut gt, interval * HANG_TIMEOUT + 130);
        assert!(!service_contexts(&w, &mut registered, false).contains(&0x1001));
        assert!(!context.banned());
    }
    // A saved counter belongs to a preempted job; another context's live
    // MMIO value must not be added to this job's budget.
    model_runtime(&w, Engine::Rcs0, base, 0, 3_000_000, false);
    w.0.borrow_mut().regs.insert(0x23a8, 900_000_000);
    ready(&mut gt, 3 * HANG_TIMEOUT + 130);
    model_runtime(&w, Engine::Rcs0, base, 0, 6_000_000, true);
    ready(&mut gt, 4 * HANG_TIMEOUT + 130);
    model_runtime(&w, Engine::Rcs0, base, 0, 6_000_000, false);
    ready(&mut gt, 5 * HANG_TIMEOUT + 130);
    model_runtime(&w, Engine::Rcs0, base, 0, 9_000_000, true);
    ready(&mut gt, 6 * HANG_TIMEOUT + 130);
    assert!(fence.result().is_none());
    assert!(!context.banned());
    complete_by_hand(&w, base);
    for now in 7 * HANG_TIMEOUT + 130..7 * HANG_TIMEOUT + 170 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
        if fence.result().is_some() && gt.contexts_retired() {
            break;
        }
    }
    assert_eq!(fence.result(), Some(Ok(())));
    assert_eq!(context.reset_stats(), (0, 0));
    hardware_stop(&mut gt, &w, 0xdfc);
    drop((gt, result));
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_runtime_excludes_queueing_and_preemption
);

fn smoke_userspace_runtime_stuck_active_counter_is_a_hang() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let context = UserContext::new();
    let (batch, result) = PpgttProbeResult::prepare(GtPlatform::Battlemage).unwrap();
    let (id, fence) = gt
        .submit_user_batch(100, context.clone(), UserBatch(batch))
        .unwrap();
    let mut registered = BTreeMap::new();
    for now in 101..130 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
    }
    model_runtime(
        &w,
        Engine::Rcs0,
        registered[&u32::from(id)],
        0,
        3_000_000,
        true,
    );
    ready(&mut gt, HANG_TIMEOUT + 130);
    assert!(!service_contexts(&w, &mut registered, false).contains(&0x1001));
    ready(&mut gt, 2 * HANG_TIMEOUT + 130);
    assert!(service_contexts(&w, &mut registered, false).contains(&0x1001));
    for now in 2 * HANG_TIMEOUT + 131..2 * HANG_TIMEOUT + 170 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
        if fence.result().is_some() && registered.is_empty() {
            break;
        }
    }
    assert_eq!(fence.result(), Some(Err(JobError::Hang)));
    assert!(context.banned());
    assert_eq!(context.reset_stats(), (1, 0));
    hardware_stop(&mut gt, &w, 0xdfc);
    drop((gt, result));
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_runtime_stuck_active_counter_is_a_hang
);

fn smoke_userspace_runtime_unknown_or_unreadable_requires_full_reset() -> TestResult {
    for case in 0..4 {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        prime(&mut gt, &w, 0xdfc);
        let context = UserContext::new();
        let (batch, result) = PpgttProbeResult::prepare(GtPlatform::Battlemage).unwrap();
        let (id, fence) = gt
            .submit_user_batch(100, context.clone(), UserBatch(batch))
            .unwrap();
        let mut registered = BTreeMap::new();
        for now in 101..130 {
            ready(&mut gt, now);
            service_contexts(&w, &mut registered, false);
        }
        let live = arena.live_allocations();
        let failed = if case == 0 {
            // An engine which never executes any admitted ring is stuck;
            // a full reset bounds that stall without blaming its queues.
            ready(&mut gt, HANG_TIMEOUT + 130);
            ready(&mut gt, 2 * HANG_TIMEOUT + 130);
            gt.poll(3 * HANG_TIMEOUT + 130)
        } else {
            model_runtime(
                &w,
                Engine::Rcs0,
                registered[&u32::from(id)],
                0,
                3_000_000,
                true,
            );
            match case {
                1 => w.0.borrow_mut().fail_cpu_sync = true,
                2 => {
                    w.0.borrow_mut().regs.insert(0x23a8, u32::MAX);
                }
                _ => {
                    w.0.borrow_mut().regs.insert(0xd00, u32::MAX);
                }
            }
            gt.poll(HANG_TIMEOUT + 130)
        };
        assert!(matches!(failed, Poll::Ready(Err(GtError::Scheduling(_)))));
        assert_eq!(gt.state(), GtState::Lost);
        assert!(fence.result().is_none());
        assert_eq!(arena.live_allocations(), live);
        assert!(!context.banned());
        hardware_stop(&mut gt, &w, 0xdfc);
        assert_eq!(fence.result(), Some(Err(JobError::Reset)));
        assert_eq!(context.reset_stats(), (0, 1));
        drop((gt, result));
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_runtime_unknown_or_unreadable_requires_full_reset
);

fn smoke_userspace_runtime_engine_watchdog_counts_short_completions() -> TestResult {
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let waiting = UserContext::new();
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let (_, pending) = gt
        .submit_user_batch(100, waiting.clone(), UserBatch(batch))
        .unwrap();
    let mut registered = BTreeMap::new();
    for now in 101..130 {
        ready(&mut gt, now);
        service_contexts(&w, &mut registered, false);
    }
    // One ring stays queued while a sequence of short jobs completes. No
    // job reaches its own five-second runtime sampling point, so completion
    // breadcrumbs must keep the engine watchdog alive by themselves.
    for iteration in 0..6 {
        let start = 200 + iteration * 3_000_000_000;
        let (batch, short_result) = PpgttProbeResult::prepare(platform).unwrap();
        let short = UserContext::new();
        let (id, done) = gt
            .submit_user_batch(start, short.clone(), UserBatch(batch))
            .unwrap();
        for now in start + 1..start + 30 {
            ready(&mut gt, now);
            service_contexts(&w, &mut registered, false);
        }
        complete_by_hand(&w, registered[&u32::from(id)]);
        // `pending` stays queued: wait for this short job's own retirement,
        // not just the breadcrumb that signals `done`.
        for now in start + 31..start + 70 {
            ready(&mut gt, now);
            service_contexts(&w, &mut registered, false);
            if done.result().is_some() && !short.busy() {
                break;
            }
        }
        assert_eq!(done.result(), Some(Ok(())));
        assert!(pending.result().is_none());
        assert!(!waiting.banned());
        drop(short_result);
    }
    hardware_stop(&mut gt, &w, 0xdfc);
    assert_eq!(pending.result(), Some(Err(JobError::Reset)));
    assert_eq!(waiting.reset_stats(), (0, 1));
    drop((gt, result));
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_user",
    smoke_userspace_runtime_engine_watchdog_counts_short_completions
);

fn smoke_userspace_i915_copy1_query_map_and_execution() -> TestResult {
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    prime(&mut gt, &w, 0xdfc);
    let backend = TcbArc::new(Mailbox {
        status: IrqSafeSpinLock::new(Some(UserStatus {
            epoch: gt.user_epoch().unwrap(),
            platform,
            submission_version: gt.submission_version(),
            engines: gt.engines().unwrap(),
        })),
        pending: IrqSafeSpinLock::new(Vec::new()),
    });
    let info = DeviceInfo {
        device_id: 0xe20b,
        platform,
        memory_bytes: 0x80000000,
        hwconfig: None,
        topology: None,
        vram: None,
        backend: Some(backend.clone()),
    };
    let file = RenderFile::new();
    let user = User::new();
    let mut query = [0; 16];
    put32(&mut query, 0, 1);
    put64(&mut query, 8, 1024);
    let mut item = [0; 24];
    put64(&mut item, 0, abi::QUERY_ENGINES);
    user.store(64, &query);
    user.store(1024, &item);
    invoke(&file, &info, &user, abi::QUERY);
    let size = u32_at(&user.load(1024, 24), 8);
    assert_eq!(size, 16 + 3 * 56);
    put32(&mut item, 8, size);
    put64(&mut item, 16, 2048);
    user.store(1024, &item);
    invoke(&file, &info, &user, abi::QUERY);
    let data = user.load(2048, size as usize);
    assert_eq!(u32_at(&data, 0), 3);
    assert!(data[4..16].iter().all(|byte| *byte == 0));
    // Third i915 engine is COPY1; hardware instance8 is never its UABI name.
    let copy1 = &data[16 + 2 * 56..16 + 3 * 56];
    assert_eq!(&copy1[..4], &[1, 0, 1, 0]);
    assert_eq!(u64_at(copy1, 8), 1);
    assert_eq!(&copy1[24..26], &[1, 0]);
    user.store(64, &[0; 8]);
    invoke(&file, &info, &user, abi::GEM_CONTEXT_CREATE);
    let context = u32_at(&user.load(64, 8), 0);
    for instance in [2, 8] {
        let param = engines_param(&user, context, &[(1, instance)], 8192);
        user.store(64, &param);
        assert_eq!(
            file.dispatch(&info, abi::GEM_CONTEXT_SETPARAM, 64, &user),
            Some(Err(FsError::NotFound))
        );
    }
    let param = engines_param(&user, context, &[(1, 1)], 8192);
    user.store(64, &param);
    invoke(&file, &info, &user, abi::GEM_CONTEXT_SETPARAM);
    let handles = buffers(&file, &info, &user);
    let result = file.gem.object(handles[1]).unwrap();
    exec(&user, handles, context);
    set_ring(&user, 0);
    let mut call = core::pin::pin!(file.dispatch_user(&info, abi::GEM_EXECBUFFER2_WR, 64, &user));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(call.as_mut().poll(&mut cx).is_pending());
    let (selected, fence) = backend.accept(&mut gt, 200);
    assert_eq!(selected.engine(), Engine::Bcs8);
    assert_eq!(call.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(0))));
    let mut registered = BTreeMap::new();
    for now in 201..260 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        service_contexts(&w, &mut registered, true);
        // The fence signals at its breadcrumb; retire the job too, so the
        // stop below finds an idle GT rather than a retirement in flight.
        if fence.result().is_some() && gt.contexts_retired() {
            break;
        }
    }
    assert_eq!(fence.result(), Some(Ok(())));
    let mut value = [0; 4];
    result.read(0x80, &mut value).unwrap();
    assert_eq!(u32::from_le_bytes(value), 0x4e415246);
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_bcs8",
    smoke_userspace_i915_copy1_query_map_and_execution
);

mod explicit {
    include!("intel_gpu_explicit_tests.rs");
}
mod xe {
    include!("intel_gpu_xe_tests.rs");
}
