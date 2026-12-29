// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VRAM residency and SDMA moves: NO_CPU_ACCESS buffers land in the hidden
//! pool, visible VRAM moves go through the transfer engine without waiting
//! for idle, and VRAM is cleared before a job or a CPU mapping reads it.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_arena::TcbArc;

/// A fence the test signals by hand: an in-flight job, a clear, or a move
/// fence.
struct FakeFence {
    signalled: AtomicBool,
    /// The work was given up instead of done.
    failed: AtomicBool,
    /// Give the work up when the fence is next sampled.
    fail_next: AtomicBool,
    /// What the request behind the fence keeps until it is done.
    held: SharedRegistryLock<Option<Arc<dyn Send + Sync>>>,
}
impl core::fmt::Debug for FakeFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeFence")
            .field("signalled", &self.signalled)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}
impl FakeFence {
    fn new() -> TcbArc<Self> {
        TcbArc::new(Self {
            signalled: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            fail_next: AtomicBool::new(false),
            held: SharedRegistryLock::new(None),
        })
    }
    fn signalled() -> TcbArc<Self> {
        let fence = Self::new();
        fence.signal();
        fence
    }
    fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
        let held = self.held.lock().take();
        drop(held);
    }
    fn fail(&self) {
        self.failed.store(true, Ordering::Release);
        self.signal();
    }
}
impl narf_filesystem::DrmFence for FakeFence {
    fn is_signalled(&self) -> bool {
        if self.fail_next.swap(false, Ordering::AcqRel) {
            self.fail();
        }
        self.signalled.load(Ordering::Acquire)
    }
    fn status(&self) -> i32 {
        if self.failed.load(Ordering::Acquire) {
            return -19;
        }
        i32::from(self.is_signalled())
    }
    fn wait(&self, _timeout_ms: u64) -> bool {
        self.is_signalled()
    }
}

/// A clearer that counts calls and, for visible VRAM, zeroes the range
/// through the pool's CPU mapping. `virt` 0 means no CPU mapping (hidden
/// VRAM): count only, as the CPU cannot reach the range.
#[derive(Debug)]
struct FakeClear {
    calls: AtomicUsize,
    virt: u64,
    fb_base: u64,
    /// The fence of the next clear, when the test wants to signal it itself.
    pending: SharedRegistryLock<Option<TcbArc<FakeFence>>>,
}
impl VramClear for FakeClear {
    fn clear(
        &self,
        address: u64,
        bytes: u64,
        held: Arc<dyn Send + Sync>,
    ) -> Result<TcbArc<dyn narf_filesystem::DrmFence>, FsError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if self.virt != 0 {
            // SAFETY: the fixture owns the visible pool's memory for its
            // lifetime; the address is inside it by construction.
            unsafe {
                core::ptr::write_bytes(
                    (self.virt + address.saturating_sub(self.fb_base)) as *mut u8,
                    0,
                    bytes as usize,
                );
            }
        }
        let pending = self.pending.lock().take();
        Ok(match pending {
            Some(fence) => {
                *fence.held.lock() = Some(held);
                fence
            }
            None => FakeFence::signalled(),
        })
    }
}

/// A transfer engine that counts reads/writes, writes the 0x5a pattern on
/// readback, and attaches an unsignalled KERNEL fence to every move — the
/// move fence the async path commits under.
#[derive(Debug)]
struct Engine {
    reads: AtomicUsize,
    writes: AtomicUsize,
    fence: SharedRegistryLock<Option<TcbArc<FakeFence>>>,
    /// The next moves leave no fence behind.
    settled: AtomicBool,
    /// The last move ran under a KERNEL fence of its buffer.
    fenced: AtomicBool,
}
impl Engine {
    fn begin(&self, object: &GemObject) {
        let resv = &object.dma_buf().resv;
        let kernel = narf_filesystem::dma_buf::DmaResvUsage::Kernel;
        self.fenced
            .store(!resv.fences(kernel).is_empty(), Ordering::Release);
        let fence = if self.settled.load(Ordering::Acquire) {
            FakeFence::signalled()
        } else {
            FakeFence::new()
        };
        *self.fence.lock() = Some(fence.clone());
        resv.add_fence(fence, kernel);
    }
}
impl Default for Engine {
    fn default() -> Self {
        Self {
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            fence: SharedRegistryLock::new(None),
            settled: AtomicBool::new(false),
            fenced: AtomicBool::new(false),
        }
    }
}
impl VramTransfer for Engine {
    fn read<'a>(
        &'a self,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
        source: narf_lib::tcb_arena::TcbArc<GemPlacement>,
        destination: &'a mut GemPlacement,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move {
            if source.vram_address().is_none() || !destination.system {
                return Err(FsError::InvalidData);
            }
            self.reads.fetch_add(1, Ordering::AcqRel);
            self.begin(&object);
            let bytes = alloc::vec![0x5au8; source.byte_len as usize];
            // SAFETY: the destination is the mover's private, newly
            // allocated system backing of this size.
            unsafe { destination.read_staging(0, bytes.as_ptr(), bytes.len()) }
        })
    }
    fn write<'a>(
        &'a self,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
        source: narf_lib::tcb_arena::TcbArc<GemPlacement>,
        destination: narf_lib::tcb_arena::TcbArc<GemPlacement>,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move {
            if !source.system || destination.vram_address().is_none() {
                return Err(FsError::InvalidData);
            }
            self.writes.fetch_add(1, Ordering::AcqRel);
            self.begin(&object);
            Ok(())
        })
    }
}

struct Registered {
    card: u32,
}
impl Drop for Registered {
    fn drop(&mut self) {
        unregister_vram_heap(self.card);
        register_vram_transfer(self.card, None);
        register_vram_clearer(self.card, None);
    }
}

/// A card with a 1 MiB visible pool (CPU-mapped, pre-filled by the caller),
/// a 1 MiB hidden pool past the BAR, a fake engine and fake clearers.
/// Fields drop in declaration order: the registration goes first, the
/// memory last, so nothing outlives the mapping it points into.
struct Fixture {
    _registered: Registered,
    state: GemState,
    pool: crate::amdgpu_vram::Pool,
    hidden: crate::amdgpu_vram::UnmappedPool,
    engine: Arc<Engine>,
    visible_clear: Arc<FakeClear>,
    hidden_clear: Arc<FakeClear>,
    memory: Vec<u8>,
}

const FB_BASE: u64 = 0x8_0000_0000;
const HIDDEN_ORIGIN: u64 = 0x9_0000_0000;

fn setup(card: u32) -> Fixture {
    let mut memory = alloc::vec![0u8; 1 << 20];
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0xb800_0000),
        virt: memory.as_mut_ptr() as u64,
        len: memory.len() as u64,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: this fixture exclusively owns memory until the registered heap
    // and every object have been dropped; no hardware accesses these mappings.
    let pool = unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, FB_BASE) }.unwrap();
    let held: &[core::ops::Range<u64>] = &[];
    // SAFETY: HIDDEN_ORIGIN is 4 KiB-aligned and lies past the 1 MiB
    // visible pool at FB_BASE, so no CPU mapping reaches this range and it
    // does not overlap the visible pool; `held` is empty, so every byte of
    // the 1 MiB is exclusively this fixture's hidden pool.
    let hidden =
        unsafe { crate::amdgpu_vram::UnmappedPool::from_owned(HIDDEN_ORIGIN, 1 << 20, held) }
            .unwrap();
    let engine = Arc::new(Engine::default());
    let visible_clear = Arc::new(FakeClear {
        calls: AtomicUsize::new(0),
        virt: memory.as_mut_ptr() as u64,
        fb_base: FB_BASE,
        pending: SharedRegistryLock::new(None),
    });
    let hidden_clear = Arc::new(FakeClear {
        calls: AtomicUsize::new(0),
        virt: 0,
        fb_base: HIDDEN_ORIGIN,
        pending: SharedRegistryLock::new(None),
    });
    let _registered = Registered { card };
    register_vram_heap(
        card,
        VramHeap {
            pool: pool.clone(),
            fb_base: FB_BASE,
            fb_offset: FB_BASE,
            unmapped: Some(UnmappedHeap {
                pool: hidden.clone(),
                clear: hidden_clear.clone(),
                transfer: Some(engine.clone()),
            }),
        },
    );
    register_vram_transfer(card, Some(engine.clone()));
    register_vram_clearer(card, Some(visible_clear.clone()));
    Fixture {
        _registered,
        state: GemState::for_card(card),
        pool,
        hidden,
        engine,
        visible_clear,
        hidden_clear,
        memory,
    }
}

impl Fixture {
    fn make(
        &self,
        domains: u64,
        flags: u64,
    ) -> Result<(u32, narf_lib::tcb_arena::TcbArc<GemObject>), FsError> {
        let mut b = [0u64; 4];
        b[0] = 4096;
        b[2] = domains;
        b[3] = flags;
        create(&self.state, b.as_mut_ptr() as usize)
            .map(|_| (b[0] as u32, self.state.get(b[0] as u32).unwrap()))
    }
    fn relocate(
        &self,
        object: &narf_lib::tcb_arena::TcbArc<GemObject>,
        to_vram: bool,
    ) -> Result<(), FsError> {
        let card = object.card().unwrap();
        narf_scheduler::block_on_spin(async {
            let gate = lock_placement(card).await;
            crate::amdgpu_vm::relocate(&gate, object, to_vram).await
        })
    }
}

/// A NO_CPU_ACCESS buffer goes to the heap's VRAM past the BAR, never to
/// scarce visible VRAM, and the engine clears it whether or not the create
/// asked for VRAM_CLEARED.
fn no_cpu_access_buffers_land_in_the_hidden_pool() -> TestResult {
    const CARD: u32 = 0x4b01;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let no_cpu = u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS);
    let cleared = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED);
    let hidden_before = fx.hidden.available();
    let visible_before = fx.pool.available();
    let Ok((_, plain)) = fx.make(vram, no_cpu) else {
        return TestResult::Fail("NO_CPU_ACCESS buffer");
    };
    if plain.system()
        || plain.phys() != 0
        || plain.gpu() < HIDDEN_ORIGIN
        || fx.hidden.available() != hidden_before - 4096
        || fx.pool.available() != visible_before
    {
        return TestResult::Fail("NO_CPU_ACCESS buffer not in the hidden pool");
    }
    if fx.hidden_clear.calls.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("hidden buffer not cleared once");
    }
    let Ok((_, wiped)) = fx.make(vram, no_cpu | cleared) else {
        return TestResult::Fail("VRAM_CLEARED NO_CPU_ACCESS buffer");
    };
    if wiped.system()
        || wiped.gpu() < HIDDEN_ORIGIN
        || fx.hidden_clear.calls.load(Ordering::Acquire) != 2
    {
        return TestResult::Fail("VRAM_CLEARED hidden buffer not cleared once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    no_cpu_access_buffers_land_in_the_hidden_pool
);

/// `amdgpu_bo_gpu_offset` of a user fence in VRAM is its own frame-buffer
/// address, whether or not the CPU reaches it. It takes no page-table entry
/// and no flush, and the buffer cannot move while the job may write it.
fn user_fence_in_vram_is_written_at_its_own_address() -> TestResult {
    const CARD: u32 = 0x4b0f;
    let fx = setup(CARD);
    let domains = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM | uapi::AMDGPU_GEM_DOMAIN_GTT);
    let no_cpu = u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS);
    for (flags, base) in [(0, FB_BASE), (no_cpu, HIDDEN_ORIGIN)] {
        let Ok((_, object)) = fx.make(domains, flags) else {
            return TestResult::Fail("VRAM buffer");
        };
        let buffer = crate::amdgpu_gart::FenceBuffer::new(
            crate::amdgpu_gem::GemObject::mapping(&object),
            0x20,
        );
        let Ok(writes) = crate::amdgpu_gart::writes(CARD, Some(&buffer), 3) else {
            return TestResult::Fail("a VRAM buffer needs no window");
        };
        let address = object.placement().vram_address();
        if address.is_none_or(|at| !(base..base + (1 << 20)).contains(&at))
            || writes.user_fence != address.map(|at| (at + 0x20, 3))
            || writes.flush.is_some()
        {
            return TestResult::Fail("the user fence is not at the buffer's VRAM address");
        }
        if fx.relocate(&object, false) != Err(FsError::Busy) {
            return TestResult::Fail("the buffer moved under its user fence");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    user_fence_in_vram_is_written_at_its_own_address
);

/// Visible VRAM is always cleared, through the card's SDMA fill
/// (amdgpu_gem_create_ioctl sets VRAM_CLEARED for every buffer): a buffer
/// reads zero whatever its range held, and GEM_OP reports the flag. The CPU
/// zeroes it on a card without a fill engine.
fn visible_vram_is_always_cleared() -> TestResult {
    const CARD: u32 = 0x4b02;
    let mut fx = setup(CARD);
    fx.memory.fill(0xab);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let cleared = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED);
    let Ok((_, plain)) = fx.make(vram, 0) else {
        return TestResult::Fail("plain VRAM buffer");
    };
    if plain.system()
        || fx.visible_clear.calls.load(Ordering::Acquire) != 1
        || (0..4096).step_by(8).any(|at| plain.load_u64(at) != Some(0))
        || plain.flags & cleared == 0
    {
        return TestResult::Fail("plain VRAM buffer was handed out uncleared");
    }
    let Ok((_, wiped)) = fx.make(vram, cleared) else {
        return TestResult::Fail("VRAM_CLEARED buffer");
    };
    if wiped.system()
        || fx.visible_clear.calls.load(Ordering::Acquire) != 2
        || wiped.load_u64(0) != Some(0)
    {
        return TestResult::Fail("VRAM_CLEARED buffer was not filled once");
    }
    register_vram_clearer(CARD, None);
    let Ok((_, by_cpu)) = fx.make(vram, 0) else {
        return TestResult::Fail("VRAM buffer without a fill engine");
    };
    if by_cpu.system()
        || fx.visible_clear.calls.load(Ordering::Acquire) != 2
        || (0..4096)
            .step_by(8)
            .any(|at| by_cpu.load_u64(at) != Some(0))
    {
        return TestResult::Fail("VRAM buffer was not zeroed by the CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    visible_vram_is_always_cleared
);

/// A CPU mapping waits for the buffer's clear (ttm_bo_vm_fault_idle): there
/// is no backing while the clear's KERNEL fence is pending, `prepare` waits
/// until it signals, and a buffer with none, or with only a job's fence, maps
/// at once. The dma-buf of the buffer waits the same.
fn cpu_mappings_wait_for_the_clear() -> TestResult {
    use core::task::{Context, Waker};
    const CARD: u32 = 0x4b06;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let clear = FakeFence::new();
    *fx.visible_clear.pending.lock() = Some(clear.clone());
    let Ok((handle, object)) = fx.make(vram, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    let offset = mmap_offset(handle);
    let Ok(dmabuf) = crate::drm_devfs_bridge::amdgpu_dma_buf_file(object.clone()) else {
        return TestResult::Fail("dma-buf");
    };
    if fx.state.mmap_backing(offset, 4096).err() != Some(FsError::Busy)
        || dmabuf.mmap_backing(0, 4096).err() != Some(FsError::Busy)
    {
        return TestResult::Fail("a buffer was mapped before its clear landed");
    }
    // A range past the buffer is the caller's error, pending clear or not.
    if fx.state.mmap_backing(offset, 8192).err() != Some(FsError::InvalidData) {
        return TestResult::Fail("a mapping past the buffer is not refused as one");
    }
    let (Some(mut wait), Some(mut exported)) = (
        fx.state.prepare_mmap(offset),
        dmabuf.prepare_shared_mmap(0, 4096),
    ) else {
        return TestResult::Fail("no wait for a pending clear");
    };
    let mut cx = Context::from_waker(Waker::noop());
    if wait.as_mut().poll(&mut cx).is_ready() || exported.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the wait ended before the clear landed");
    }
    clear.signal();
    if narf_scheduler::block_on_spin(wait) != Ok(())
        || narf_scheduler::block_on_spin(exported) != Ok(())
    {
        return TestResult::Fail("the wait failed after the clear landed");
    }
    // A job's own fence is the client's to wait for.
    let job = FakeFence::new();
    object
        .dma_buf()
        .resv
        .add_fence(job.clone(), narf_filesystem::dma_buf::DmaResvUsage::Write);
    if fx.state.prepare_mmap(offset).is_some()
        || dmabuf.prepare_shared_mmap(0, 4096).is_some()
        || fx.state.mmap_backing(offset, 4096).is_err()
        || dmabuf.mmap_backing(0, 4096).is_err()
    {
        return TestResult::Fail("a cleared buffer did not map at once");
    }
    job.signal();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    cpu_mappings_wait_for_the_clear
);

/// A buffer closed while its clear is still queued leaves its range with the
/// clear: the pool hands it to nobody else before the clear's fence signals,
/// and has it back then. So for a visible, a hidden and a dumb buffer.
fn a_closed_buffers_range_waits_for_its_clear() -> TestResult {
    const CARD: u32 = 0x4b07;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let no_cpu = u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS);
    let visible = || fx.pool.available();
    let hidden = || fx.hidden.available();
    let plain = |flags: u64| fx.make(vram, flags).map(|(handle, _)| handle);
    let dumb = || {
        fx.state
            .create_dumb(64, 16, 32)
            .map(|(handle, _, _)| handle)
    };
    let check = |clearer: &FakeClear,
                 available: &dyn Fn() -> u64,
                 create: &dyn Fn() -> Result<u32, FsError>|
     -> Result<(), &'static str> {
        let address = |handle: u32| {
            fx.state
                .get(handle)
                .and_then(|object| object.placement().vram_address())
        };
        let before = available();
        let clear = FakeFence::new();
        *clearer.pending.lock() = Some(clear.clone());
        let first = create().map_err(|_| "create")?;
        let range = address(first).ok_or("buffer not in VRAM")?;
        let taken = before - available();
        if taken == 0 || !fx.state.remove(first) {
            return Err("close");
        }
        if available() != before - taken {
            return Err("a range was free again before its clear landed");
        }
        // The next buffer, whose own clear lands at once, goes elsewhere.
        let second = create().map_err(|_| "second create")?;
        if address(second).is_none_or(|at| at == range) || !fx.state.remove(second) {
            return Err("a range was handed out before its clear landed");
        }
        if available() != before - taken {
            return Err("a cleared buffer's range did not return");
        }
        clear.signal();
        if available() != before {
            return Err("a range did not return after its clear landed");
        }
        Ok(())
    };
    for checked in [
        check(&fx.visible_clear, &visible, &|| plain(0)),
        check(&fx.hidden_clear, &hidden, &|| plain(no_cpu)),
        check(&fx.visible_clear, &visible, &dumb),
    ] {
        if let Err(why) = checked {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_closed_buffers_range_waits_for_its_clear
);

/// A buffer whose clear was given up is ENODEV to map, however long after,
/// and so is VRAM of a lost card. System memory still maps then.
fn an_abandoned_clear_or_a_lost_card_maps_no_vram() -> TestResult {
    const CARD: u32 = 0x4b08;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let clear = FakeFence::new();
    *fx.visible_clear.pending.lock() = Some(clear.clone());
    let (Ok((handle, object)), Ok((cleared, _)), Ok((system, _))) =
        (fx.make(vram, 0), fx.make(vram, 0), fx.make(gtt, 0))
    else {
        return TestResult::Fail("buffers");
    };
    let map = |handle: u32| fx.state.mmap_backing(mmap_offset(handle), 4096).err();
    let Some(wait) = fx.state.prepare_mmap(mmap_offset(handle)) else {
        return TestResult::Fail("no wait for a pending clear");
    };
    clear.fail();
    if narf_scheduler::block_on_spin(wait) != Ok(()) || map(handle) != Some(FsError::NoDevice) {
        return TestResult::Fail("a buffer whose clear was given up was mapped");
    }
    // A later fence takes the clear's off the reservation; the buffer is no
    // cleaner for it.
    object.dma_buf().resv.add_fence(
        FakeFence::signalled(),
        narf_filesystem::dma_buf::DmaResvUsage::Kernel,
    );
    if map(handle) != Some(FsError::NoDevice) || map(cleared).is_some() || map(system).is_some() {
        return TestResult::Fail("the wrong buffers map after an abandoned clear");
    }
    // One given up while the mapping looks at it is seen as well.
    let late = FakeFence::new();
    *fx.visible_clear.pending.lock() = Some(late.clone());
    let Ok((given_up, _)) = fx.make(vram, 0) else {
        return TestResult::Fail("buffer with a late clear");
    };
    late.fail_next.store(true, Ordering::Release);
    if map(given_up) != Some(FsError::NoDevice) {
        return TestResult::Fail("a clear given up during the mapping was missed");
    }
    mark_placement_lost(CARD);
    if map(cleared) != Some(FsError::NoDevice) || map(system).is_some() {
        return TestResult::Fail("a lost card's mappings");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    an_abandoned_clear_or_a_lost_card_maps_no_vram
);

/// A visible VRAM buffer demotes to GTT and promotes back through the
/// transfer engine, with a move fence attached to the reservation — never
/// by CPU copy through the BAR.
fn visible_vram_moves_go_through_the_engine() -> TestResult {
    const CARD: u32 = 0x4b03;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let Ok((_, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    if fx.relocate(&object, false).is_err()
        || !object.system()
        || fx.engine.reads.load(Ordering::Acquire) != 1
        || object.load_u64(0) != Some(0x5a5a_5a5a_5a5a_5a5a)
        || object
            .dma_buf()
            .resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep)
            .is_empty()
    {
        return TestResult::Fail("visible demotion did not go through the engine");
    }
    let Some(fence) = fx.engine.fence.lock().clone() else {
        return TestResult::Fail("demotion left no move fence");
    };
    fence.signal();
    object.prune_retired();
    if fx.relocate(&object, true).is_err()
        || object.system()
        || fx.engine.writes.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("visible promotion did not go through the engine");
    }
    let Some(fence) = fx.engine.fence.lock().clone() else {
        return TestResult::Fail("promotion left no move fence");
    };
    fence.signal();
    object.prune_retired();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    visible_vram_moves_go_through_the_engine
);

/// Poll a move of `object` once. True if it is still waiting; the buffer then
/// stays where it is.
fn move_waits(object: &narf_lib::tcb_arena::TcbArc<GemObject>, to_vram: bool) -> bool {
    use core::future::Future;
    let was = object.system();
    let card = object.card().unwrap();
    let mut moving = core::pin::pin!(async {
        let gate = lock_placement(card).await;
        crate::amdgpu_vm::relocate(&gate, object, to_vram).await
    });
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    moving.as_mut().poll(&mut cx).is_pending() && object.system() == was
}

/// `amdgpu_ttm_prepare_job`: a move copies what the jobs before it wrote. It
/// waits for each fence of the buffer's reservation, BOOKKEEP ones included,
/// runs under a KERNEL fence there, and keeps the replaced backing until the
/// engine's own fence signals.
fn a_move_comes_after_the_fences_of_its_buffer() -> TestResult {
    use narf_filesystem::dma_buf::DmaResvUsage;
    const CARD: u32 = 0x4b04;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let Ok((_, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    let resv = &object.dma_buf().resv;
    let before = fx.pool.available();
    for usage in [DmaResvUsage::Write, DmaResvUsage::Bookkeep] {
        let job = FakeFence::new();
        resv.add_fence(job.clone(), usage);
        if !move_waits(&object, false) || fx.engine.reads.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("a copy ran before the buffer's jobs");
        }
        if !resv.fences(DmaResvUsage::Kernel).is_empty() {
            return TestResult::Fail("a move that was given up left its fence");
        }
        job.signal();
    }
    if fx.relocate(&object, false).is_err()
        || !object.system()
        || !fx.engine.fenced.load(Ordering::Acquire)
    {
        return TestResult::Fail("the move did not run under its fence");
    }
    if fx.pool.available() != before {
        return TestResult::Fail("the source went before the engine was done");
    }
    let Some(fence) = fx.engine.fence.lock().clone() else {
        return TestResult::Fail("the engine left no fence");
    };
    fence.signal();
    object.prune_retired();
    if fx.pool.available() != before + 4096 || !resv.fences(DmaResvUsage::Kernel).is_empty() {
        return TestResult::Fail("the source or the move's fence outlived the move");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_move_comes_after_the_fences_of_its_buffer
);

/// Lookup promotion of a NO_CPU_ACCESS buffer in GTT refuses the CPU
/// copy instead of misplacing it into scarce visible VRAM: the sync
/// relocate returns Unsupported and the buffer stays in GTT, for the
/// async CS path to route to the hidden pool.
fn lookup_promotion_does_not_misplace_no_cpu_access() -> TestResult {
    const CARD: u32 = 0x4b05;
    let fx = setup(CARD);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let no_cpu = u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS);
    let Ok((handle, object)) = fx.make(gtt, no_cpu) else {
        return TestResult::Fail("NO_CPU_ACCESS GTT buffer");
    };
    // Prefer VRAM from now on, as GEM_SET_PLACEMENT records it.
    let mut req = [0u8; 24];
    req[0..4].copy_from_slice(&handle.to_le_bytes());
    req[4..8].copy_from_slice(&uapi::AMDGPU_GEM_OP_SET_PLACEMENT.to_le_bytes());
    req[8..16].copy_from_slice(&vram.to_le_bytes());
    if op(&fx.state, req.as_mut_ptr() as usize).is_err() {
        return TestResult::Fail("SET_PLACEMENT to VRAM");
    }
    if object.relocate(true) != Err(FsError::Unsupported) {
        return TestResult::Fail("sync relocate did not refuse the NO_CPU_ACCESS copy");
    }
    let looked_up = fx.state.object(handle).unwrap();
    if !looked_up.system() || !narf_lib::tcb_arena::TcbArc::ptr_eq(&looked_up, &object) {
        return TestResult::Fail("lookup promotion misplaced the NO_CPU_ACCESS buffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    lookup_promotion_does_not_misplace_no_cpu_access
);

/// A card engine whose jobs are on the hardware until the test says
/// otherwise. `failed` reports an error for them while they still are.
#[derive(Default)]
struct Jobs {
    done: AtomicBool,
    failed: AtomicBool,
}
impl crate::amdgpu_cs::Submitter for Jobs {
    fn submit<'a>(
        &'a self,
        _: &'a crate::amdgpu_vm::VmState,
        _: &'a crate::amdgpu_cs::Submission,
        _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        _: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<u64, FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async { Err(FsError::Unsupported) })
    }
    fn signalled(&self, ticket: u64) -> bool {
        self.retired(ticket) || self.failed.load(Ordering::Acquire)
    }
    fn retired(&self, _: u64) -> bool {
        self.done.load(Ordering::Acquire)
    }
    fn error(&self, _: u64) -> Option<FsError> {
        self.failed
            .load(Ordering::Acquire)
            .then_some(FsError::TimedOut)
    }
    fn ring_for(&self, _: u32, _: u32, _: u32) -> Option<u32> {
        None
    }
    fn wait(
        &self,
        ticket: u64,
        _: u64,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<bool, FsError>> + Send + '_>,
    > {
        alloc::boxed::Box::pin(core::future::poll_fn(move |cx| {
            if self.signalled(ticket) {
                core::task::Poll::Ready(Ok(true))
            } else {
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            }
        }))
    }
}
/// Withdraws a card's [`Jobs`]; no hardware exists, so every job ends here.
struct JobsRegistered(u32);
impl Drop for JobsRegistered {
    fn drop(&mut self) {
        crate::amdgpu_cs::unregister_submitter(self.0);
        crate::amdgpu_cs::retire(self.0, &|_| true);
    }
}

/// Map all of `handle`'s one page read/write at a fixed address of `vm`.
fn map_page(state: &GemState, vm: &crate::amdgpu_vm::VmState, handle: u32) -> Result<u64, FsError> {
    edit_page(state, vm, handle, uapi::AMDGPU_VA_OP_MAP)
}
/// [`map_page`], or the `operation` that takes the mapping away.
fn edit_page(
    state: &GemState,
    vm: &crate::amdgpu_vm::VmState,
    handle: u32,
    operation: u32,
) -> Result<u64, FsError> {
    let mut va = [0u8; 40];
    va[..4].copy_from_slice(&handle.to_le_bytes());
    va[8..12].copy_from_slice(&operation.to_le_bytes());
    va[12..16].copy_from_slice(
        &(uapi::AMDGPU_VM_PAGE_READABLE | uapi::AMDGPU_VM_PAGE_WRITEABLE).to_le_bytes(),
    );
    va[16..24].copy_from_slice(&0x2_0000_0000u64.to_le_bytes());
    va[32..40].copy_from_slice(&4096u64.to_le_bytes());
    crate::amdgpu_vm::dispatch(
        drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_VA,
        va.as_ptr() as usize,
        vm,
        state,
        None,
    )
}

/// A move waits for the jobs of every address space that maps the buffer, also
/// for one that did not list it. The old backing stays allocated until they
/// have left the hardware, also after one that reported an error before its
/// ring stopped. With no such job left, a move frees the old backing with its
/// own fence.
fn a_moved_buffers_source_waits_for_the_jobs_of_its_spaces() -> TestResult {
    const CARD: u32 = 0x4b09;
    let fx = setup(CARD);
    let jobs = Arc::new(Jobs::default());
    crate::amdgpu_cs::register_submitter(CARD, jobs.clone());
    let _jobs_registered = JobsRegistered(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let vm = crate::amdgpu_vm::VmState::for_card(CARD);
    let Ok((handle, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    if map_page(&fx.state, &vm, handle).is_err() {
        return TestResult::Fail("mapping the buffer");
    }
    // A job of the space. The buffer's reservation does not name it.
    vm.note_job(1);
    let held = fx.pool.available();
    let end_move = || {
        let fence = fx.engine.fence.lock().clone();
        if let Some(fence) = fence {
            fence.signal();
        }
        object.prune_retired();
    };
    if !move_waits(&object, false) || fx.engine.reads.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a copy ran before a job that can write the buffer");
    }
    jobs.failed.store(true, Ordering::Release);
    if fx.relocate(&object, false).is_err() || !object.system() {
        return TestResult::Fail("a buffer of a failed job did not move");
    }
    end_move();
    crate::amdgpu_cs::retire(CARD, &|ticket| {
        crate::amdgpu_cs::Submitter::retired(&*jobs, ticket)
    });
    if fx.pool.available() != held {
        return TestResult::Fail("the old backing went with an error, not with the job");
    }
    jobs.failed.store(false, Ordering::Release);
    jobs.done.store(true, Ordering::Release);
    crate::amdgpu_cs::retire(CARD, &|ticket| {
        crate::amdgpu_cs::Submitter::retired(&*jobs, ticket)
    });
    if fx.pool.available() != held + 4096 {
        return TestResult::Fail("the old backing outlived the last job");
    }
    if fx.relocate(&object, true).is_err() || object.system() {
        return TestResult::Fail("the buffer did not move back");
    }
    end_move();
    if fx.relocate(&object, false).is_err() || !object.system() {
        return TestResult::Fail("a buffer of an idle space did not move");
    }
    end_move();
    if fx.pool.available() != held + 4096 {
        return TestResult::Fail("an idle space's move kept the old backing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_moved_buffers_source_waits_for_the_jobs_of_its_spaces
);

/// A buffer that must land in a full heap waits for the jobs that can still
/// reach what was evicted for it, and then takes that range.
fn an_allocation_waits_for_the_jobs_of_what_it_evicts() -> TestResult {
    use core::task::{Context, Waker};
    const CARD: u32 = 0x4b0a;
    let fx = setup(CARD);
    let jobs = Arc::new(Jobs::default());
    crate::amdgpu_cs::register_submitter(CARD, jobs.clone());
    let _jobs_registered = JobsRegistered(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let vm = crate::amdgpu_vm::VmState::for_card(CARD);
    let Ok((handle, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    if map_page(&fx.state, &vm, handle).is_err() {
        return TestResult::Fail("mapping the buffer");
    }
    vm.note_job(1);
    // The whole visible heap, in VRAM or not at all.
    let mut request = [
        fx.pool.size(),
        4096,
        vram,
        u64::from(uapi::AMDGPU_GEM_CREATE_DISCARDABLE),
    ];
    let created = {
        let mut create = core::pin::pin!(dispatch_async(
            drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE,
            request.as_mut_ptr() as usize,
            &fx.state,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        if create.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("an allocation did not wait for the evicted range's job");
        }
        if object.system() {
            return TestResult::Fail("the mapped buffer was evicted under its job");
        }
        fx.engine.settled.store(true, Ordering::Release);
        jobs.done.store(true, Ordering::Release);
        narf_scheduler::block_on_spin(create)
    };
    if !object.system() {
        return TestResult::Fail("the mapped buffer was not evicted");
    }
    if created != Some(Ok(0)) {
        return TestResult::Fail("the evicted range was not handed on after its job");
    }
    let placed = fx.state.get(request[0] as u32);
    if placed.is_none_or(|new| new.system() || new.byte_len != fx.pool.size()) {
        return TestResult::Fail("the new buffer is not in VRAM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    an_allocation_waits_for_the_jobs_of_what_it_evicts
);

/// A move into full VRAM is refused before it waits for the buffer's jobs. With
/// room there it waits for them, no longer than its caller says.
fn a_move_into_full_vram_does_not_wait() -> TestResult {
    const CARD: u32 = 0x4b0d;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let Ok((_, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    fx.engine.settled.store(true, Ordering::Release);
    if fx.relocate(&object, false).is_err() || !object.system() {
        return TestResult::Fail("moving the buffer out of VRAM");
    }
    let job = FakeFence::new();
    object
        .dma_buf()
        .resv
        .add_fence(job.clone(), narf_filesystem::dma_buf::DmaResvUsage::Write);
    let Ok(all) = fx.pool.reserve(fx.pool.available()) else {
        return TestResult::Fail("filling the heap");
    };
    if fx.relocate(&object, true) != Err(FsError::NoSpace) {
        return TestResult::Fail("a move into full VRAM waited for a job");
    }
    drop(all);
    if !move_waits(&object, true) {
        return TestResult::Fail("a move did not wait for the buffer's job");
    }
    let over = narf_time::monotonic_ns();
    let late = narf_scheduler::block_on_spin(async {
        let gate = lock_placement(CARD).await;
        crate::amdgpu_vm::relocate_until(&gate, &object, true, over).await
    });
    if late != Err(FsError::Busy) || !object.system() {
        return TestResult::Fail("a move waited beyond its caller's time");
    }
    job.signal();
    if fx.relocate(&object, true).is_err() || object.system() {
        return TestResult::Fail("an idle buffer did not move into VRAM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_move_into_full_vram_does_not_wait
);

/// The CPU copy that is left when no engine takes a move waits until a failed
/// job has left its ring (`amdgpu_job_timedout` signals a hung job's fence only
/// after it reset the ring). An unmapping of the buffer that waits for the job is
/// made first.
fn a_cpu_move_waits_until_a_failed_job_has_left_its_ring() -> TestResult {
    #[derive(Debug)]
    struct Withdrawn;
    impl VramTransfer for Withdrawn {
        fn read<'a>(
            &'a self,
            _: narf_lib::tcb_arena::TcbArc<GemObject>,
            _: narf_lib::tcb_arena::TcbArc<GemPlacement>,
            _: &'a mut GemPlacement,
        ) -> core::pin::Pin<
            alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
        > {
            alloc::boxed::Box::pin(async { Err(FsError::Unsupported) })
        }
    }
    const CARD: u32 = 0x4b0b;
    let fx = setup(CARD);
    let jobs = Arc::new(Jobs::default());
    crate::amdgpu_cs::register_submitter(CARD, jobs.clone());
    let _jobs_registered = JobsRegistered(CARD);
    // The engine of a heap past the BAR would be asked before this one.
    register_vram_heap(
        CARD,
        VramHeap {
            pool: fx.pool.clone(),
            fb_base: FB_BASE,
            fb_offset: FB_BASE,
            unmapped: None,
        },
    );
    register_vram_transfer(CARD, Some(Arc::new(Withdrawn)));
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let vm = crate::amdgpu_vm::VmState::for_card(CARD);
    let Ok((handle, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    if map_page(&fx.state, &vm, handle).is_err() {
        return TestResult::Fail("mapping the buffer");
    }
    vm.note_job(1);
    for unmapped in [false, true] {
        if unmapped && edit_page(&fx.state, &vm, handle, uapi::AMDGPU_VA_OP_UNMAP) != Ok(0) {
            return TestResult::Fail("an unmapping waited for a running job");
        }
        for failed in [false, true] {
            jobs.failed.store(failed, Ordering::Release);
            if !move_waits(&object, false) || vm.last_update().is_some() != unmapped {
                return TestResult::Fail("a CPU copy ran while a job could reach the buffer");
            }
        }
    }
    jobs.done.store(true, Ordering::Release);
    if fx.relocate(&object, false).is_err() || !object.system() {
        return TestResult::Fail("an idle buffer did not move by CPU copy");
    }
    if vm.last_update().is_some() {
        return TestResult::Fail("the move left the unmapping before it queued");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_cpu_move_waits_until_a_failed_job_has_left_its_ring
);

/// `VRAM_WIPE_ON_RELEASE`: the engine zeroes a buffer's VRAM when the buffer
/// is closed or leaves it. The range goes back to its pool with the zeros, and
/// an allocation that needs it waits for them. Other buffers are not wiped.
fn a_wiped_buffer_keeps_its_range_until_the_zeros_land() -> TestResult {
    use core::task::{Context, Waker};
    const CARD: u32 = 0x4b0c;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let flag = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE);
    let clears = || fx.visible_clear.calls.load(Ordering::Acquire);
    let (Ok(plain), Ok((handle, wiped)), Ok((_, moved))) = (
        fx.make(vram, 0),
        fx.make(vram, flag),
        fx.make(vram | gtt, flag),
    ) else {
        return TestResult::Fail("VRAM buffers");
    };
    let created = clears();
    let held = fx.pool.available();
    fx.state.remove(plain.0);
    drop(plain);
    if clears() != created || fx.pool.available() != held + 4096 {
        return TestResult::Fail("a buffer without the flag was wiped");
    }
    fx.engine.settled.store(true, Ordering::Release);
    if fx.relocate(&moved, false).is_err() || clears() != created + 1 {
        return TestResult::Fail("the VRAM that a buffer left was not wiped");
    }
    let zeros = FakeFence::new();
    *fx.visible_clear.pending.lock() = Some(zeros.clone());
    fx.state.remove(handle);
    drop(wiped);
    if clears() != created + 2 || fx.pool.available() != held + 2 * 4096 {
        return TestResult::Fail("the range did not wait for its zeros");
    }
    // The whole visible heap, in VRAM or not at all.
    let mut request = [
        fx.pool.size(),
        4096,
        vram,
        u64::from(uapi::AMDGPU_GEM_CREATE_DISCARDABLE),
    ];
    let made = {
        let mut create = core::pin::pin!(dispatch_async(
            drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE,
            request.as_mut_ptr() as usize,
            &fx.state,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        if create.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("an allocation did not wait for the zeros");
        }
        zeros.signal();
        narf_scheduler::block_on_spin(create)
    };
    if made != Some(Ok(0)) {
        return TestResult::Fail("the wiped range was not handed on");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_wiped_buffer_keeps_its_range_until_the_zeros_land
);

/// `ttm_bo_move_memcpy`: the VRAM that a buffer leaves by the CPU's copy goes
/// back to its pool at once, `VRAM_WIPE_ON_RELEASE` or not.
fn a_move_by_the_cpu_gives_its_range_back_at_once() -> TestResult {
    const CARD: u32 = 0x4b0e;
    let fx = setup(CARD);
    let domains = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM | uapi::AMDGPU_GEM_DOMAIN_GTT);
    let flag = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE);
    let Ok((_, object)) = fx.make(domains, flag) else {
        return TestResult::Fail("VRAM buffer");
    };
    let clears = fx.visible_clear.calls.load(Ordering::Acquire);
    let held = fx.pool.available();
    // An engine that would keep the range.
    *fx.visible_clear.pending.lock() = Some(FakeFence::new());
    if object.relocate(false).is_err() || !object.system() {
        return TestResult::Fail("the CPU did not move the buffer");
    }
    if fx.visible_clear.calls.load(Ordering::Acquire) != clears
        || fx.pool.available() != held + 4096
    {
        return TestResult::Fail("the range did not come back with the move");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_move_by_the_cpu_gives_its_range_back_at_once
);

/// `ttm_resource_manager_evict_all` for a suspend, which stops the engine next:
/// it ends once the engine wiped what the buffers left.
fn an_eviction_for_suspend_waits_for_the_zeros() -> TestResult {
    use core::task::{Context, Waker};
    const CARD: u32 = 0x4b10;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let flag = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE);
    let Ok((_, object)) = fx.make(vram, flag) else {
        return TestResult::Fail("VRAM buffer");
    };
    fx.engine.settled.store(true, Ordering::Release);
    let zeros = FakeFence::new();
    *fx.visible_clear.pending.lock() = Some(zeros.clone());
    let (touched, evicted) = {
        let mut eviction = core::pin::pin!(async {
            let gate = lock_placement(CARD).await;
            evict_all(&gate).await
        });
        let mut cx = Context::from_waker(Waker::noop());
        if eviction.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("the engine could stop before its wipe");
        }
        if !object.system() {
            return TestResult::Fail("the buffer was not evicted");
        }
        zeros.signal();
        narf_scheduler::block_on_spin(eviction)
    };
    restore_domains(touched);
    if evicted.is_err() || fx.pool.available() != fx.pool.size() {
        return TestResult::Fail("the eviction did not end with the wipe");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    an_eviction_for_suspend_waits_for_the_zeros
);
