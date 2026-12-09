// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VRAM residency and SDMA moves: NO_CPU_ACCESS buffers land in the hidden
//! pool, visible VRAM moves go through the transfer engine without waiting
//! for idle, and VRAM is cleared only when VRAM_CLEARED is set.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use narf_kernel_test::{kernel_test_in, TestResult};

/// A fence the test signals by hand: an in-flight job, or a move fence.
#[derive(Debug)]
struct FakeFence {
    signalled: AtomicBool,
}
impl FakeFence {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            signalled: AtomicBool::new(false),
        })
    }
    fn signalled() -> Arc<Self> {
        Arc::new(Self {
            signalled: AtomicBool::new(true),
        })
    }
    fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
    }
}
impl narf_filesystem::DrmFence for FakeFence {
    fn is_signalled(&self) -> bool {
        self.signalled.load(Ordering::Acquire)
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
}
impl VramClear for FakeClear {
    fn clear(
        &self,
        address: u64,
        bytes: u64,
    ) -> Result<Arc<dyn narf_filesystem::DrmFence>, FsError> {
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
        Ok(FakeFence::signalled())
    }
}

/// A transfer engine that counts reads/writes, writes the 0x5a pattern on
/// readback, and attaches an unsignalled KERNEL fence to every move — the
/// move fence the async path commits under.
#[derive(Debug)]
struct Engine {
    reads: AtomicUsize,
    writes: AtomicUsize,
    fence: IrqSafeSpinLock<Option<Arc<FakeFence>>>,
}
impl Default for Engine {
    fn default() -> Self {
        Self {
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            fence: IrqSafeSpinLock::new(None),
        }
    }
}
impl VramTransfer for Engine {
    fn read<'a>(
        &'a self,
        object: Arc<GemObject>,
        source: Arc<GemPlacement>,
        destination: &'a mut GemPlacement,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move {
            if source.vram_address().is_none() || !destination.system {
                return Err(FsError::InvalidData);
            }
            self.reads.fetch_add(1, Ordering::AcqRel);
            let fence = FakeFence::new();
            *self.fence.lock() = Some(fence.clone());
            object
                .dma_buf()
                .resv
                .add_fence(fence, narf_filesystem::dma_buf::DmaResvUsage::Kernel);
            let bytes = alloc::vec![0x5au8; source.byte_len as usize];
            // SAFETY: the destination is the mover's private, newly
            // allocated system backing of this size.
            unsafe { destination.read_staging(0, bytes.as_ptr(), bytes.len()) }
        })
    }
    fn write<'a>(
        &'a self,
        object: Arc<GemObject>,
        source: Arc<GemPlacement>,
        destination: Arc<GemPlacement>,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async move {
            if !source.system || destination.vram_address().is_none() {
                return Err(FsError::InvalidData);
            }
            self.writes.fetch_add(1, Ordering::AcqRel);
            let fence = FakeFence::new();
            *self.fence.lock() = Some(fence.clone());
            object
                .dma_buf()
                .resv
                .add_fence(fence, narf_filesystem::dma_buf::DmaResvUsage::Kernel);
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
    });
    let hidden_clear = Arc::new(FakeClear {
        calls: AtomicUsize::new(0),
        virt: 0,
        fb_base: HIDDEN_ORIGIN,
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
    fn make(&self, domains: u64, flags: u64) -> Result<(u32, Arc<GemObject>), FsError> {
        let mut b = [0u64; 4];
        b[0] = 4096;
        b[2] = domains;
        b[3] = flags;
        create(&self.state, b.as_mut_ptr() as usize)
            .map(|_| (b[0] as u32, self.state.get(b[0] as u32).unwrap()))
    }
    fn relocate(&self, object: &Arc<GemObject>, to_vram: bool) -> Result<(), FsError> {
        let card = object.card().unwrap();
        narf_scheduler::block_on_spin(async {
            let gate = lock_placement(card).await;
            crate::amdgpu_vm::relocate(&gate, object, to_vram).await
        })
    }
}

/// A NO_CPU_ACCESS buffer goes to the heap's VRAM past the BAR, never to
/// scarce visible VRAM — and its clear, like a visible buffer's, runs only
/// when VRAM_CLEARED is set.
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
        || fx.hidden_clear.calls.load(Ordering::Acquire) != 0
    {
        return TestResult::Fail("NO_CPU_ACCESS buffer not in the hidden pool");
    }
    let Ok((_, wiped)) = fx.make(vram, no_cpu | cleared) else {
        return TestResult::Fail("VRAM_CLEARED NO_CPU_ACCESS buffer");
    };
    if wiped.system()
        || wiped.gpu() < HIDDEN_ORIGIN
        || fx.hidden_clear.calls.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("VRAM_CLEARED hidden buffer not cleared once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    no_cpu_access_buffers_land_in_the_hidden_pool
);

/// Visible VRAM is cleared only when VRAM_CLEARED is set, through the
/// card's SDMA fill — never a CPU zero on every placement. The uncleared
/// buffer keeps the pool's previous bytes; the cleared one reads zero.
fn visible_vram_is_cleared_only_when_asked() -> TestResult {
    const CARD: u32 = 0x4b02;
    let mut fx = setup(CARD);
    fx.memory.fill(0xab);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let cleared = u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED);
    let Ok((_, plain)) = fx.make(vram, 0) else {
        return TestResult::Fail("plain VRAM buffer");
    };
    if plain.system()
        || fx.visible_clear.calls.load(Ordering::Acquire) != 0
        || plain.load_u64(0) != Some(0xabab_abab_abab_abab)
    {
        return TestResult::Fail("plain VRAM buffer was zeroed without VRAM_CLEARED");
    }
    let Ok((_, wiped)) = fx.make(vram, cleared) else {
        return TestResult::Fail("VRAM_CLEARED buffer");
    };
    if wiped.system()
        || fx.visible_clear.calls.load(Ordering::Acquire) != 1
        || wiped.load_u64(0) != Some(0)
    {
        return TestResult::Fail("VRAM_CLEARED buffer was not filled once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    visible_vram_is_cleared_only_when_asked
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

/// Promotion of a buffer with an unsignalled job fence outstanding
/// completes without waiting for idle, and the replaced source backing
/// stays allocated until the fences signal — then a lookup frees it.
fn in_flight_promotion_completes_without_an_idle_wait() -> TestResult {
    const CARD: u32 = 0x4b04;
    let fx = setup(CARD);
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let Ok((_, object)) = fx.make(vram | gtt, 0) else {
        return TestResult::Fail("VRAM buffer");
    };
    // A job still reading the buffer: an unsignalled Write fence.
    let job = FakeFence::new();
    object
        .dma_buf()
        .resv
        .add_fence(job.clone(), narf_filesystem::dma_buf::DmaResvUsage::Write);
    let before = fx.pool.available();
    if fx.relocate(&object, false).is_err() || !object.system() {
        return TestResult::Fail("in-flight demotion did not complete");
    }
    // The old VRAM backing is retained while the job and the move fence
    // are outstanding.
    if fx.pool.available() != before {
        return TestResult::Fail("in-flight demotion freed its source early");
    }
    job.signal();
    let Some(fence) = fx.engine.fence.lock().clone() else {
        return TestResult::Fail("demotion left no move fence");
    };
    fence.signal();
    object.prune_retired();
    if fx.pool.available() != before + 4096 {
        return TestResult::Fail("retired source was not freed once its fences signalled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    in_flight_promotion_completes_without_an_idle_wait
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
    if !looked_up.system() || !Arc::ptr_eq(&looked_up, &object) {
        return TestResult::Fail("lookup promotion misplaced the NO_CPU_ACCESS buffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    lookup_promotion_does_not_misplace_no_cpu_access
);
