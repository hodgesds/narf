// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ordered SDMA5.2 kernel VRAM work. A reset never completes a clear:
//! the whole front request is replayed before any later recycled-range clear.
use crate::amdgpu_navi22_submit::{KernelOp, MAX_PACKET_BYTES};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_filesystem::{DrmFence, FsError};
use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug)]
struct Completion(AtomicBool);
impl DrmFence for Completion {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.load(Ordering::Acquire)
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let deadline =
            narf_time::monotonic_ns().saturating_add(timeout_ms.saturating_mul(1_000_000));
        // Iteration ceiling (#963): synchronous wait sleeping
        // 100 us per iteration; only fires if the clock does
        // not advance as modelled.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ms, 100);
        let mut iterations = 0u64;
        while !self.is_signalled() {
            iterations += 1;
            if iterations >= ceiling || narf_time::monotonic_ns() >= deadline {
                return false;
            }
            narf_scheduler::block_on_spin(narf_time::SleepUntil::new(
                narf_time::Deadline::after_us(100).as_instant(),
            ));
        }
        true
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
}
struct Request {
    op: KernelOp,
    done: TcbArc<Completion>,
    held: Option<Arc<dyn Send + Sync>>,
    upload: Option<(
        narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
        u64,
    )>,
}
impl core::fmt::Debug for Request {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("op", &self.op)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Default)]
struct State {
    queued: narf_lib::tcb_map::TcbQueue<Request>,
    draining: bool,
    /// Enqueues and recovery publication wake a failed drain without losing
    /// a kick that raced its final error check.
    pulse: u64,
}
impl State {
    fn kick(&mut self) -> bool {
        self.pulse = self.pulse.wrapping_add(1);
        !self.queued.is_empty() && !core::mem::replace(&mut self.draining, true)
    }
    fn failed(&mut self, pulse: u64) -> bool {
        if self.pulse != pulse {
            return true;
        }
        self.draining = false;
        false
    }
    /// Take the request that ran off the queue, for [`Request::complete`]
    /// once the queue lock is released.
    fn finished(&mut self) -> Request {
        self.queued.pop_front().expect("one drain owns the front")
    }
}
impl Request {
    /// Retire the request's leases, then publish its completion. Not under
    /// the queue lock: a last lease frees its backing under the allocators'
    /// locks, enqueuers on other CPUs take the queue lock, and memory that is
    /// wiped as it goes back queues another request here.
    fn complete(self) {
        drop(self.held);
        drop(self.upload);
        self.done.0.store(true, Ordering::Release);
    }
}
#[derive(Debug)]
pub(crate) struct Engine {
    state: SharedRegistryLock<State>,
    active: AtomicBool,
}
struct Binding {
    card: u32,
    stage: crate::amdgpu_gart::Stage,
    access: narf_lib::mutex::SharedMutex<()>,
    last: SharedRegistryLock<Option<TcbArc<dyn DrmFence>>>,
}
static BINDING: SharedRegistryLock<Option<Arc<Binding>>> = SharedRegistryLock::new(None);

pub(crate) fn publish(
    card: u32,
    boot: &crate::amdgpu_navi22_boot::ColdBoot,
) -> Result<(), FsError> {
    // The caller holds the platform's owner: nobody else binds a card.
    let bound = BINDING.lock().as_ref().map(|bound| bound.card);
    if let Some(bound) = bound {
        if bound != card {
            return Err(FsError::NoDevice);
        }
    } else {
        let stage = crate::amdgpu_gart::Stage::new(card, || boot.reserve_transfer_stage().ok())
            .ok_or(FsError::NoSpace)?;
        *BINDING.lock() = Some(Arc::new(Binding {
            card,
            stage,
            access: narf_lib::mutex::SharedMutex::new(()),
            last: SharedRegistryLock::new(None),
        }));
    }
    engine().active.store(true, Ordering::Release);
    Ok(())
}
pub(crate) fn suspend() {
    if let Some(engine) = ENGINE.lock().as_ref() {
        engine.active.store(false, Ordering::Release);
    }
}
static ENGINE: SharedRegistryLock<Option<Arc<Engine>>> = SharedRegistryLock::new(None);

pub(crate) fn engine() -> Arc<Engine> {
    ENGINE
        .lock()
        .get_or_insert_with(|| {
            Arc::new(Engine {
                state: SharedRegistryLock::new(State::default()),
                active: AtomicBool::new(false),
            })
        })
        .clone()
}

fn valid(op: KernelOp) -> bool {
    let (src, dst, bytes) = match op {
        KernelOp::Fill { dst, bytes, .. } => (None, dst, bytes),
        KernelOp::Copy { src, dst, bytes } => (Some(src), dst, bytes),
    };
    let bounds = |at: u64| at.checked_add(bytes).is_some_and(|end| end <= 1 << 48);
    bytes != 0
        && bounds(dst)
        && src.is_none_or(bounds)
        && (src.is_some() || (dst % 4 == 0 && bytes % 4 == 0))
        && src.is_none_or(|from| from.abs_diff(dst) >= bytes)
}
fn chunk(op: KernelOp, offset: u64) -> Option<KernelOp> {
    match op {
        KernelOp::Fill { dst, bytes, value } => (offset < bytes).then(|| KernelOp::Fill {
            dst: dst + offset,
            bytes: (bytes - offset).min(MAX_PACKET_BYTES),
            value,
        }),
        KernelOp::Copy { src, dst, bytes } => (offset < bytes).then(|| KernelOp::Copy {
            src: src + offset,
            dst: dst + offset,
            bytes: (bytes - offset).min(MAX_PACKET_BYTES),
        }),
    }
}
impl Engine {
    pub(crate) fn kick(self: &Arc<Self>) {
        let start = {
            let mut state = self.state.lock();
            state.kick()
        };
        if start {
            crate::domain::spawn(self.clone().drain());
        }
    }
    fn enqueue(
        self: &Arc<Self>,
        op: KernelOp,
        held: Option<Arc<dyn Send + Sync>>,
        upload: Option<(
            narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
            u64,
        )>,
    ) -> Result<TcbArc<dyn DrmFence>, FsError> {
        if !self.active.load(Ordering::Acquire) {
            return Err(FsError::NoDevice);
        }
        if !valid(op) {
            return Err(FsError::InvalidData);
        }
        let done = TcbArc::new(Completion(AtomicBool::new(false)));
        {
            let mut state = self.state.lock();
            state
                .queued
                .try_reserve_one()
                .map_err(|()| FsError::NoSpace)?;
            state.queued.push_back(Request {
                op,
                done: done.clone(),
                held,
                upload,
            });
        }
        self.kick();
        Ok(done)
    }
    async fn drain(self: Arc<Self>) {
        loop {
            let front = {
                let mut state = self.state.lock();
                match state.queued.front() {
                    Some(request) => Some((request.op, state.pulse, request.upload.clone())),
                    None => {
                        state.draining = false;
                        None
                    }
                }
            };
            let Some((op, pulse, upload)) = front else {
                return;
            };
            let mut offset = 0;
            let mut success = true;
            while let Some(op) = chunk(op, offset) {
                if run(op, upload.as_ref()).await.is_err() {
                    success = false;
                    break;
                }
                offset += MAX_PACKET_BYTES;
            }
            drop(upload);
            if success {
                // This task is the only drain: the front is still `op`'s.
                let finished = self.state.lock().finished();
                finished.complete();
            } else if !self.state.lock().failed(pulse) {
                return;
            }
            // Otherwise a recovery/enqueue raced the failure; retry the
            // complete front request on the newly published owner.
        }
    }
}

#[derive(Debug)]
struct Clearer(Arc<Engine>);
impl crate::amdgpu_gem::VramClear for Clearer {
    fn clear(
        &self,
        address: u64,
        bytes: u64,
        held: Arc<dyn Send + Sync>,
    ) -> Result<TcbArc<dyn DrmFence>, FsError> {
        self.0.enqueue(
            KernelOp::Fill {
                dst: address,
                bytes,
                value: 0,
            },
            Some(held),
            None,
        )
    }
}
pub(crate) fn clearer() -> Arc<dyn crate::amdgpu_gem::VramClear> {
    Arc::new(Clearer(engine()))
}

/// Copy a VRAM BO through the kernel's stage into private
/// System backing: hidden VRAM past the BAR, or visible VRAM the caller
/// chose to move through the engine instead of the CPU. Caller holds card
/// placement admission throughout.
async fn readback(
    card: u32,
    object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    source: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
    destination: &mut crate::amdgpu_gem::GemPlacement,
) -> Result<(), FsError> {
    let address = source.vram_address().ok_or(FsError::InvalidData)?;
    let binding = BINDING
        .lock()
        .as_ref()
        .filter(|bound| bound.card == card)
        .cloned()
        .ok_or(FsError::Unsupported)?;
    let _stage = binding.access.lock().await;
    await_last(&binding).await?;
    let mut offset = 0;
    while offset < source.byte_len {
        let bytes = (source.byte_len - offset).min(binding.stage.size());
        let epoch = crate::amdgpu_fence_navi22::generation();
        // The queued request owns the source independently of this future.
        // Abandoning a wait cannot return memory still reached by SDMA.
        let done = engine().enqueue(
            KernelOp::Copy {
                src: address + offset,
                dst: binding.stage.address(),
                bytes,
            },
            Some(Arc::new((object.clone(), source.clone())) as Arc<dyn Send + Sync>),
            None,
        )?;
        object
            .dma_buf()
            .resv
            .add_fence(done.clone(), narf_filesystem::dma_buf::DmaResvUsage::Kernel);
        *binding.last.lock() = Some(done.clone());
        await_done(&done).await?;
        {
            let _power = crate::amdgpu_navi22_gfxoff::Reference::acquire()
                .await
                .map_err(|_| FsError::NoDevice)?;
            let (_gc, owner) = crate::amdgpu_navi22_platform::gc_owner().await?;
            if !engine().active.load(Ordering::Acquire)
                || epoch != crate::amdgpu_fence_navi22::generation()
            {
                return Err(FsError::NoDevice);
            }
            let boot = owner.as_ref().ok_or(FsError::NoDevice)?;
            let reader = boot.client_fence_reader().ok_or(FsError::NoDevice)?;
            reader.completed(2).map_err(|_| FsError::NoDevice)?;
            boot.access_vram(|| {
                // SAFETY: stage admission excludes reuse; OWNER excludes reset,
                // the current-generation SDMA fence completed and HDP was
                // invalidated. Both ranges are bounded and privately retained.
                unsafe { destination.read_staging(offset, binding.stage.cpu(), bytes as usize) }
            })?;
        }
        offset += bytes;
        narf_scheduler::yield_now().await;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    Ok(())
}

async fn await_done(done: &TcbArc<dyn DrmFence>) -> Result<(), FsError> {
    let deadline = narf_time::monotonic_ns().saturating_add(5_000_000_000);
    loop {
        // Sequence before the sample: a completion between them still wakes.
        let observed = crate::amdgpu_fence_navi22::change_sequence();
        if done.is_signalled() {
            return Ok(());
        }
        let now = narf_time::monotonic_ns();
        if now >= deadline {
            return Err(FsError::TimedOut);
        }
        // Completion is published by the queue worker; also re-sample
        // within 100 µs as before, in case it is not interrupt-driven.
        crate::amdgpu_fence_navi22::wait_change(observed, deadline.min(now + 100_000)).await;
    }
}
async fn await_last(binding: &Binding) -> Result<(), FsError> {
    let last = binding.last.lock().clone();
    if let Some(last) = last {
        await_done(&last).await?;
    }
    Ok(())
}

async fn upload(
    card: u32,
    object: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    source: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
    destination: &narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
) -> Result<(), FsError> {
    let address = destination.vram_address().ok_or(FsError::InvalidData)?;
    let binding = BINDING
        .lock()
        .as_ref()
        .filter(|bound| bound.card == card)
        .cloned()
        .ok_or(FsError::Unsupported)?;
    let _stage = binding.access.lock().await;
    // A cancelled predecessor may still have DMA in flight on the shared
    // stage. Never overwrite its bytes on the strength of a dropped waiter.
    await_last(&binding).await?;
    let mut offset = 0;
    while offset < source.byte_len {
        let bytes = (source.byte_len - offset).min(binding.stage.size());
        let held =
            Arc::new((object.clone(), source.clone(), destination.clone())) as Arc<dyn Send + Sync>;
        let done = engine().enqueue(
            KernelOp::Copy {
                src: binding.stage.address(),
                dst: address + offset,
                bytes,
            },
            Some(held),
            Some((source.clone(), offset)),
        )?;
        object
            .dma_buf()
            .resv
            .add_fence(done.clone(), narf_filesystem::dma_buf::DmaResvUsage::Kernel);
        *binding.last.lock() = Some(done.clone());
        await_done(&done).await?;
        offset += bytes;
        narf_scheduler::yield_now().await;
    }
    Ok(())
}

#[derive(Debug)]
struct Reader(u32);
impl crate::amdgpu_gem::VramTransfer for Reader {
    fn read<'a>(
        &'a self,
        object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
        source: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
        destination: &'a mut crate::amdgpu_gem::GemPlacement,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move { readback(self.0, &object, &source, destination).await })
    }
    fn write<'a>(
        &'a self,
        object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
        source: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
        destination: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move { upload(self.0, &object, &source, &destination).await })
    }
}
/// The kernel SDMA copies for a 2D VRAM→VRAM blit of `rows` rows of
/// `row_bytes` from `src` (line pitch `src_pitch`) to `dst` (`dst_pitch`):
/// one linear copy when both pitches equal the row (or each other, with
/// whole lines copied), else one copy per row. Empty when nothing fits.
pub(crate) fn blit_ops(
    src: u64,
    src_pitch: u64,
    dst: u64,
    dst_pitch: u64,
    row_bytes: u64,
    rows: u64,
) -> alloc::vec::Vec<KernelOp> {
    if row_bytes == 0 || rows == 0 || row_bytes > src_pitch || row_bytes > dst_pitch {
        return alloc::vec::Vec::new();
    }
    if src_pitch == dst_pitch {
        // Whole lines: the padding between rows is copied too, which the
        // destination's own pitch already reserves.
        let bytes = src_pitch * (rows - 1) + row_bytes;
        return alloc::vec![KernelOp::Copy { src, dst, bytes }];
    }
    (0..rows)
        .map(|y| KernelOp::Copy {
            src: src + y * src_pitch,
            dst: dst + y * dst_pitch,
            bytes: row_bytes,
        })
        .collect()
}

/// Run `ops` (VRAM→VRAM copies between owned/pinned framebuffer-aperture
/// ranges) on the kernel SDMA queue in order and wait for all of them.
/// `held` keeps the source alive until the last copy retires, even if this
/// future is dropped. Never takes a lock the caller may hold except the
/// platform owner inside the queue's worker, so the caller must not hold it.
pub(crate) async fn blit(ops: &[KernelOp], held: Arc<dyn Send + Sync>) -> Result<(), FsError> {
    let mut fences = alloc::vec::Vec::new();
    fences
        .try_reserve(ops.len())
        .map_err(|_| FsError::NoSpace)?;
    let engine = engine();
    for op in ops {
        fences.push(engine.enqueue(*op, Some(held.clone()), None)?);
    }
    for done in &fences {
        await_done(done).await?;
    }
    Ok(())
}

pub(crate) fn reader(card: u32) -> Arc<dyn crate::amdgpu_gem::VramTransfer> {
    Arc::new(Reader(card))
}

async fn run(
    op: KernelOp,
    upload: Option<&(
        narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemPlacement>,
        u64,
    )>,
) -> Result<(), FsError> {
    if !engine().active.load(Ordering::Acquire) {
        return Err(FsError::NoDevice);
    }
    let _power = crate::amdgpu_navi22_gfxoff::Reference::acquire()
        .await
        .map_err(|_| FsError::NoDevice)?;
    let (reader, epoch, seq, card) = loop {
        let observed = crate::amdgpu_fence_navi22::change_sequence();
        let result = {
            let (_gc, mut owner) = crate::amdgpu_navi22_platform::gc_owner().await?;
            if !engine().active.load(Ordering::Acquire) {
                return Err(FsError::NoDevice);
            }
            let boot = owner.as_mut().ok_or(FsError::NoDevice)?;
            let reader = boot.client_fence_reader().ok_or(FsError::NoDevice)?;
            let epoch = crate::amdgpu_fence_navi22::generation();
            let binding = BINDING.lock().as_ref().cloned().ok_or(FsError::NoDevice)?;
            if let Some((source, offset)) = upload {
                let KernelOp::Copy { src, bytes, .. } = op else {
                    return Err(FsError::InvalidData);
                };
                if src != binding.stage.address() || bytes > binding.stage.size() {
                    return Err(FsError::InvalidData);
                }
                boot.access_vram(|| {
                    // SAFETY: source is retained and its move fence excludes user
                    // jobs. FIFO stage ownership excludes readers until completion;
                    // OWNER excludes reset while this CPU preparation runs.
                    unsafe { source.write_staging(*offset, binding.stage.cpu(), bytes as usize) }
                })?;
            }
            let flush = crate::amdgpu_gart::kernel_flush(binding.card);
            // SAFETY: callers queue only their owned allocator ranges. The
            // front remains retained/ordered until its real fence completes.
            match unsafe { boot.submit_vram(&[op], flush) } {
                Ok(seq) => Some(Ok((reader, epoch, seq, binding.card))),
                Err(crate::amdgpu_navi22_boot::Error::Queues(
                    crate::amdgpu_cp_navi22::Error::Busy,
                )) => None,
                Err(_) => Some(Err(FsError::NoDevice)),
            }
        };
        if let Some(result) = result {
            break result?;
        }
        crate::amdgpu_fence_navi22::wait_change(
            observed,
            narf_time::monotonic_ns().saturating_add(100_000_000),
        )
        .await;
    };
    loop {
        let observed = crate::amdgpu_fence_navi22::change_sequence();
        if !engine().active.load(Ordering::Acquire)
            || epoch != crate::amdgpu_fence_navi22::generation()
        {
            return Err(FsError::NoDevice);
        }
        let done = reader.completed(2).map_err(|_| FsError::NoDevice)?;
        if !engine().active.load(Ordering::Acquire)
            || epoch != crate::amdgpu_fence_navi22::generation()
        {
            return Err(FsError::NoDevice);
        }
        if crate::amdgpu_fence_navi22::signaled(done, seq) {
            crate::amdgpu_gart::settle(card);
            return Ok(());
        }
        // Retain power and request ownership while a submitted job can still
        // run. Reset/loss wakes this waiter; a timeout is never completion.
        crate::amdgpu_fence_navi22::wait_change(
            observed,
            narf_time::monotonic_ns().saturating_add(100_000_000),
        )
        .await;
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The presenter's SDMA fallback: equal pitches copy whole lines in one
    /// op; differing pitches copy each row to its own line; rows wider than
    /// either pitch plan nothing.
    fn rdna2_vram_blit_plans_rows() -> TestResult {
        let one = blit_ops(0x1000_0000, 16384, 0x2000_0000, 16384, 15360, 3);
        if one
            != alloc::vec![KernelOp::Copy {
                src: 0x1000_0000,
                dst: 0x2000_0000,
                bytes: 16384 * 2 + 15360
            }]
        {
            return TestResult::Fail("equal-pitch blit is not one whole-line copy");
        }
        let rows = blit_ops(0x1000_0000, 16384, 0x2000_0000, 15360, 15360, 3);
        let want: alloc::vec::Vec<_> = (0..3u64)
            .map(|y| KernelOp::Copy {
                src: 0x1000_0000 + y * 16384,
                dst: 0x2000_0000 + y * 15360,
                bytes: 15360,
            })
            .collect();
        if rows != want {
            return TestResult::Fail("pitch-changing blit is not one copy per row");
        }
        if !blit_ops(0x1000_0000, 1024, 0x2000_0000, 4096, 2048, 2).is_empty()
            || !blit_ops(0x1000_0000, 4096, 0x2000_0000, 4096, 0, 2).is_empty()
            || !blit_ops(0x1000_0000, 4096, 0x2000_0000, 4096, 1024, 0).is_empty()
        {
            return TestResult::Fail("degenerate blit planned copies");
        }
        if !rows.iter().all(|op| valid(*op)) || !one.iter().all(|op| valid(*op)) {
            return TestResult::Fail("planned blit op rejected by the queue");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/amdgpu/navi22", rdna2_vram_blit_plans_rows);

    fn rdna2_cancelled_copy_retains_backing_until_completion() -> TestResult {
        struct Held(Arc<AtomicBool>, TcbArc<Completion>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.store(!self.1.is_signalled(), Ordering::Release);
            }
        }
        let done = TcbArc::new(Completion(AtomicBool::new(false)));
        let retired = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Held(retired.clone(), done.clone()));
        let mut state = State::default();
        state.queued.push_back(Request {
            op: KernelOp::Copy {
                src: 0x1000,
                dst: 0x2000,
                bytes: 4096,
            },
            done: done.clone(),
            held: Some(held.clone()),
            upload: None,
        });
        drop(held);
        state.kick();
        state.failed(state.pulse);
        if retired.load(Ordering::Acquire) || done.is_signalled() {
            return TestResult::Fail("failed or abandoned copy released live backing");
        }
        state.kick();
        state.finished().complete();
        if !retired.load(Ordering::Acquire) || !done.is_signalled() {
            return TestResult::Fail("completion published before backing lease retirement");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/rdna2",
        rdna2_cancelled_copy_retains_backing_until_completion
    );

    fn rdna2_vram_queue_orders_recycled_ranges_across_recovery() -> TestResult {
        let first = TcbArc::new(Completion(AtomicBool::new(false)));
        let recycled = TcbArc::new(Completion(AtomicBool::new(false)));
        let op = KernelOp::Fill {
            dst: 0x9_0000_0000,
            bytes: MAX_PACKET_BYTES + 4096,
            value: 0,
        };
        let mut state = State::default();
        state.queued.push_back(Request {
            op,
            done: first.clone(),
            held: None,
            upload: None,
        });
        state.queued.push_back(Request {
            op,
            done: recycled.clone(),
            held: None,
            upload: None,
        });
        if !state.kick() {
            return TestResult::Fail("first clear did not start a drain");
        }
        let pulse = state.pulse;
        // Recovery publishes while the old drain is detecting its stale
        // generation. Its kick must survive the subsequent failure path.
        if state.kick()
            || !state.failed(pulse)
            || !state.draining
            || first.is_signalled()
            || recycled.is_signalled()
            || state.queued.len() != 2
        {
            return TestResult::Fail("recovery lost a kick or prematurely completed a clear");
        }
        if state.failed(state.pulse) || state.draining || !state.kick() {
            return TestResult::Fail("failed drain could not be restarted");
        }
        if chunk(op, MAX_PACKET_BYTES)
            != Some(KernelOp::Fill {
                dst: 0x9_4000_0000,
                bytes: 4096,
                value: 0,
            })
            || chunk(op, MAX_PACKET_BYTES + 4096).is_some()
        {
            return TestResult::Fail("large clear lost its final chunk");
        }
        state.finished().complete();
        if !first.is_signalled()
            || recycled.is_signalled()
            || state.queued.front().unwrap().op != op
        {
            return TestResult::Fail("recycled-range clear overtook its predecessor");
        }
        state.finished().complete();
        if !recycled.is_signalled() || !state.queued.is_empty() {
            return TestResult::Fail("last ordered clear did not retire");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/rdna2",
        rdna2_vram_queue_orders_recycled_ranges_across_recovery
    );
}
