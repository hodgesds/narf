// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native ownership/register models, not silicon or display IRQ acceptance.

use super::*;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use core::cell::RefCell;
use narf_kernel_test::{kernel_test_in, TestResult};

struct Registers {
    regs: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    frames: VecDeque<u32>,
    invalidate: bool,
    invalidations: usize,
    drop_ptes: bool,
    drop_surface: bool,
    unavailable: bool,
}

#[derive(Clone)]
struct Model(Rc<RefCell<Registers>>);
impl Model {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(Registers {
            // Literal PRM/Linux pipe-A offsets and 64x32 XRGB geometry.
            regs: [
                (0x70180, 0x84000000),
                (0x70188, 4),
                (0x70190, 0x001f003f),
                (0x701a4, 0),
                (0x7019c, 0x01000000),
                (0x701ac, 0x01000000),
                (0x70040, 40),
                (0x44408, 0),
            ]
            .into_iter()
            .collect(),
            writes: Vec::new(),
            frames: VecDeque::new(),
            invalidate: true,
            invalidations: 0,
            drop_ptes: false,
            drop_surface: false,
            unavailable: false,
        })))
    }
    fn set(&self, off: u64, value: u32) {
        self.0.borrow_mut().regs.insert(off, value);
    }
    fn land(&self, offset: u32, frame: u32) {
        self.set(0x701ac, offset);
        self.set(0x70040, frame);
        let mut state = self.0.borrow_mut();
        *state.regs.entry(0x44408).or_default() |= 8;
    }
}
impl MmioWindow for Model {
    fn read32(&self, off: u64) -> u32 {
        let mut state = self.0.borrow_mut();
        if state.unavailable {
            return u32::MAX;
        }
        if off == 0x70040 || off == 0x71040 {
            if let Some(frame) = state.frames.pop_front() {
                return frame;
            }
        }
        state.regs.get(&off).copied().unwrap_or(0)
    }
    fn write32(&self, off: u64, value: u32) {
        let mut state = self.0.borrow_mut();
        state.writes.push((off, value));
        if state.unavailable
            || (state.drop_ptes && off >= 0x800000)
            || (state.drop_surface && (off == 0x7019c || off == 0x7119c))
        {
            return;
        }
        if off == 0x44408 || off == 0x44418 {
            *state.regs.entry(off).or_default() &= !value;
        } else {
            state.regs.insert(off, value);
        }
    }
}
// SAFETY: no hardware accesses; invalidation is modeled independently of
// writes, including the failure path. The Rc retains the register owner.
unsafe impl ScanoutIo for Model {
    fn invalidate_ggtt(&self) -> bool {
        let mut state = self.0.borrow_mut();
        state.invalidations += 1;
        state.invalidate && !state.unavailable
    }
}

fn geometry() -> Geometry {
    Geometry {
        width: 64,
        height: 32,
        pitch: 256,
    }
}

fn scanout_linear_viewport_decomposition_and_extent_bounds() -> TestResult {
    let visible = Geometry {
        width: 64,
        height: 32,
        pitch: 512,
    };
    assert_eq!(
        Viewport { x: 3, y: 17 }.layout(visible),
        Ok((8192, 0x10003, 25088))
    );
    assert_eq!(Viewport { x: 64, y: 0 }.layout(visible), Ok((0, 64, 16384)));
    for view in [
        Viewport { x: 65, y: 0 },
        Viewport { x: u32::MAX, y: 0 },
        Viewport { x: 0, y: 0x10000 },
    ] {
        assert_eq!(view.layout(visible), Err(ScanoutError::Bounds));
    }
    assert_eq!(
        Viewport { x: 0, y: 65535 }.layout(Geometry {
            width: 64,
            height: 32,
            pitch: 4096
        }),
        Err(ScanoutError::Bounds)
    );
    // A remainder crossing a logical row is decomposed exactly as Linux's
    // linear helper; X-tile-specific x+width restrictions do not apply.
    let narrow = Geometry {
        width: 64,
        height: 32,
        pitch: 320,
    };
    let (base, xy, extent) = Viewport { x: 2, y: 13 }.layout(narrow).unwrap();
    assert_eq!(
        u64::from(base) + u64::from(xy >> 16) * 320 + u64::from(xy & 0xffff) * 4,
        4168
    );
    assert_eq!(extent, 14400);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_linear_viewport_decomposition_and_extent_bounds
);
fn object(size: u64) -> narf_lib::tcb_arena::TcbArc<GemObject> {
    let gem = crate::intel_gpu_gem::GemState::new();
    let handle = gem.create(size, |_, _| Ok(())).expect("GEM allocation");
    let object = gem.object(handle).expect("object");
    gem.close(handle).expect("close handle before scanout");
    object
}
fn presenter(model: &Model) -> Presenter<Model> {
    // SAFETY: the model exclusively owns its fake function/plane and starts
    // with invalid new GGTT slots; no DMA or actual power owner exists.
    unsafe {
        Presenter::new(
            model.clone(),
            0x1000000,
            Pipe::A,
            PteFormat::Gen12,
            0,
            0x1000000,
        )
    }
    .expect("presenter")
}
fn shutdown(owner: &mut Presenter<Model>) {
    // SAFETY: the modeled fetch engine has been stopped by the fixture.
    unsafe { owner.shutdown_stopped() }.expect("stopped release");
}

fn scanout_reservations_exclude_other_pipes_and_gt() -> TestResult {
    use crate::intel_gpu_gtt::{check_console_scanout_range, GttError};
    if (GEM_SCANOUT_GTT_START, GEM_SCANOUT_GTT_END) != (0x0a000000, 0x10000000)
        || u64::from(crate::intel_gpu_rcs::GGTT_ARENA_BASE) < GEM_SCANOUT_GTT_END
    {
        return TestResult::Fail("scanout and submission arenas overlap");
    }
    for offset in [0x01000000, 0x03000000, 0x05000000, 0x07000000] {
        if check_console_scanout_range(0x1000000, offset, 0x02000000) != Ok(())
            || check_console_scanout_range(0x1000000, offset, 0x02000001)
                != Err(GttError::OutOfBounds)
        {
            return TestResult::Fail("legacy scanout escaped its 32 MiB pipe window");
        }
    }
    for offset in [0, 0x01001000, 0x09000000, 0x0a000000, 0x10000000] {
        if check_console_scanout_range(0x1000000, offset, 4096) != Err(GttError::OutOfBounds) {
            return TestResult::Fail("unreserved legacy scanout window admitted");
        }
    }
    let never_dereference = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 0x1000000,
        kind: narf_bus::bar::BarKind::Mmio64 {
            prefetchable: false,
        },
    };
    if crate::intel_gpu_gtt::map_contiguous_scanout(&never_dereference, 0x200000, 0x02000001)
        != Err(GttError::OutOfBounds)
        || crate::intel_gpu_gtt::alloc_contiguous_scanout_at(&never_dereference, 0x0a000000, 4096)
            .is_ok()
    {
        return TestResult::Fail("production mapper touched an overlapping reservation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_reservations_exclude_other_pipes_and_gt
);

fn scanout_rejects_wb_and_bad_geometry_before_writes() -> TestResult {
    if (Geometry {
        width: 64,
        height: 1,
        pitch: 252 * 1024,
    })
    .extent()
        != Ok(258048)
    {
        return TestResult::Fail("last encodable 4 KiB-aligned direct stride refused");
    }
    let model = Model::new();
    let mut owner = presenter(&model);
    let object = object(8192);
    object.mark_scanout();
    if owner.prepare(object.clone(), geometry()) != Err(ScanoutError::Unsupported)
        || !model.0.borrow().writes.is_empty()
    {
        return TestResult::Fail("WB framebuffer reached PTE writes");
    }
    for geometry in [
        Geometry {
            width: 0,
            ..geometry()
        },
        Geometry {
            width: 8193,
            ..geometry()
        },
        Geometry {
            height: 8193,
            ..geometry()
        },
        Geometry {
            pitch: 255,
            ..geometry()
        },
        Geometry {
            pitch: 192,
            ..geometry()
        },
        Geometry {
            pitch: 256 * 1024,
            ..geometry()
        },
        Geometry {
            pitch: 256 * 1024 + 64,
            ..geometry()
        },
        Geometry {
            pitch: 128 * 1024 + 64,
            ..geometry()
        },
        Geometry {
            height: 8192,
            pitch: 32768,
            ..geometry()
        },
    ] {
        if owner.prepare_object(object.clone(), geometry) != Err(ScanoutError::Unsupported) {
            return TestResult::Fail("unsupported framebuffer geometry admitted");
        }
    }
    if !model.0.borrow().writes.is_empty() || !owner.surfaces.is_empty() {
        return TestResult::Fail("invalid geometry allocated a window");
    }
    shutdown(&mut owner);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_rejects_wb_and_bad_geometry_before_writes
);

fn scanout_maps_retained_pages_and_reuses_only_after_invalidation() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let object = object(16384);
    let pages: Vec<u64> = object.pages().collect();
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
    // WB test pages exercise the same mapping/lifetime core on both arches;
    // the public admission above still refuses them for real display fetch.
    let id = owner.prepare_object(object, geometry()).expect("map");
    if weak.upgrade().is_none()
        || model.read32(0x850000) != pages[0] as u32 | 1
        || model.read32(0x850004) != (pages[0] >> 32) as u32
        || model.read32(0x850008) != pages[1] as u32 | 1
        || model.read32(0x850010) != 0
        || model.0.borrow().invalidations != 1
    {
        return TestResult::Fail("owned extent/PTE publication differs from literal GGTT layout");
    }
    model.0.borrow_mut().invalidate = false;
    if owner.release(id) != Err(ScanoutError::Unavailable)
        || weak.upgrade().is_none()
        || !owner.free.iter().all(|&(offset, _)| offset != 0x0a000000)
    {
        return TestResult::Fail("failed invalidation freed RAM or reused the window");
    }
    model.0.borrow_mut().invalidate = true;
    shutdown(&mut owner);
    if weak.upgrade().is_some() || model.read32(0x850000) != 0 || model.read32(0x850008) != 0 {
        return TestResult::Fail("verified stopped teardown did not release the mapping");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_maps_retained_pages_and_reuses_only_after_invalidation
);

fn scanout_latch_requires_fresh_status_live_address_and_frame() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let first = owner
        .prepare_object(object(8192), geometry())
        .expect("first");
    let next_object = object(8192);
    let next_weak = narf_lib::tcb_arena::TcbArc::downgrade(&next_object);
    let next = owner.prepare_object(next_object, geometry()).expect("next");
    // Old flip-done plus an unrelated cursor status: arming clears only bit3.
    model.set(0x44408, 8 | (1 << 11));
    owner.arm(first, 21, 100).expect("arm first");
    if model.read32(0x44408) != 1 << 11
        || owner.poll(101) != Ok(None)
        || owner.release(first) != Err(ScanoutError::Busy)
        || owner.arm(next, 22, 102) != Err(ScanoutError::Busy)
    {
        return TestResult::Fail("pending surface replaced/released or stale status completed it");
    }
    model.set(0x701ac, 0x0a000000);
    model.set(0x70040, 41);
    if owner.poll(103) != Ok(None) {
        return TestResult::Fail("live surface and frame completed without flip-done");
    }
    model.set(0x44408, 8 | (1 << 11));
    model.set(0x70040, 40);
    if owner.poll(104) != Ok(None) {
        return TestResult::Fail("unchanged frame completed flip");
    }
    model.set(0x701ac, 0x01000000);
    model.set(0x70040, 41);
    if owner.poll(105) != Ok(None) {
        return TestResult::Fail("old live surface completed flip");
    }
    model.land(0x0a000000, 41);
    let completion = owner.poll(106).expect("poll").expect("latch");
    if completion.ticket != 21
        || completion.stamp.sequence != 41
        || completion.stamp.ns != 106
        || completion.retired.is_some()
        || model.read32(0x44408) != 1 << 11
    {
        return TestResult::Fail("completion does not carry this latch evidence");
    }
    owner.arm(next, 22, 110).expect("arm next");
    if owner.release(first) != Err(ScanoutError::Busy) || next_weak.upgrade().is_none() {
        return TestResult::Fail("previous front was freed before replacement latched");
    }
    model.land(0x0a002000, 42);
    let completion = owner.poll(111).expect("poll next").expect("next latch");
    if completion.retired != Some(first) || completion.ticket != 22 {
        return TestResult::Fail("replacement did not retire previous front");
    }
    owner.release(first).expect("retired release");
    if owner.release(next) != Err(ScanoutError::Busy) {
        return TestResult::Fail("current surface released");
    }
    shutdown(&mut owner);
    if next_weak.upgrade().is_some() {
        return TestResult::Fail("stopped current buffer still retained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_latch_requires_fresh_status_live_address_and_frame
);

fn scanout_timeout_and_failed_stop_retain_pending_and_previous() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let first_object = object(8192);
    let first_weak = narf_lib::tcb_arena::TcbArc::downgrade(&first_object);
    let first = owner
        .prepare_object(first_object, geometry())
        .expect("first");
    owner.arm(first, 1, 0).expect("first arm");
    model.land(0x0a000000, 41);
    owner.poll(1).expect("first poll").expect("first latch");
    let next_object = object(8192);
    let next_weak = narf_lib::tcb_arena::TcbArc::downgrade(&next_object);
    let next = owner.prepare_object(next_object, geometry()).expect("next");
    owner.arm(next, 2, 2).expect("next arm");
    if owner.poll(1_000_000_002) != Err(ScanoutError::Timeout)
        || first_weak.upgrade().is_none()
        || next_weak.upgrade().is_none()
        || owner.release(first) != Err(ScanoutError::Unavailable)
    {
        return TestResult::Fail("timeout completed or reclaimed an uncertain fetch");
    }
    model.0.borrow_mut().invalidate = false;
    // SAFETY: the modeled engine has stopped; invalidation deliberately fails.
    if unsafe { owner.shutdown_stopped() } != Err(ScanoutError::Unavailable)
        || first_weak.upgrade().is_none()
        || next_weak.upgrade().is_none()
    {
        return TestResult::Fail("failed stopped teardown released a buffer");
    }
    model.0.borrow_mut().invalidate = true;
    shutdown(&mut owner);
    if first_weak.upgrade().is_some() || next_weak.upgrade().is_some() {
        return TestResult::Fail("verified stopped retry failed to reclaim buffers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_timeout_and_failed_stop_retain_pending_and_previous
);

fn scanout_failed_mapping_and_arm_keep_their_owners() -> TestResult {
    for mapping_failure in [true, false] {
        let model = Model::new();
        let mut owner = presenter(&model);
        let object = object(8192);
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
        model.0.borrow_mut().drop_ptes = mapping_failure;
        let result = owner.prepare_object(object, geometry());
        if mapping_failure {
            if result != Err(ScanoutError::Unavailable) || weak.upgrade().is_none() {
                return TestResult::Fail("failed PTE publication dropped object");
            }
        } else {
            let id = result.expect("prepared");
            model.0.borrow_mut().drop_surface = true;
            if owner.arm(id, 9, 0) != Err(ScanoutError::Unavailable)
                || weak.upgrade().is_none()
                || owner.pending.is_none()
            {
                return TestResult::Fail("failed SURF readback discarded uncertain pending owner");
            }
        }
        model.0.borrow_mut().drop_ptes = false;
        shutdown(&mut owner);
        if weak.upgrade().is_some() {
            return TestResult::Fail("stopped failure cleanup retained object");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_failed_mapping_and_arm_keep_their_owners
);

fn scanout_raced_counter_wrap_and_same_surface_need_new_evidence() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let id = owner.prepare_object(object(8192), geometry()).expect("map");
    model.set(0x70040, 0xfffffffe);
    owner.arm(id, 11, 0).expect("arm");
    model.land(0x0a000000, 0);
    model.0.borrow_mut().frames.extend([0, 1]);
    if owner.poll(1) != Ok(None) {
        return TestResult::Fail("counter changed during sampling yet completed");
    }
    if owner
        .poll(2)
        .expect("wrapped poll")
        .expect("wrapped latch")
        .stamp
        .sequence
        != 0
    {
        return TestResult::Fail("hardware frame-counter wrap lost");
    }
    model.set(0x44408, 8);
    owner.arm(id, 12, 3).expect("same address arm");
    if owner.poll(4) != Ok(None) {
        return TestResult::Fail("same live address reused an earlier flip-done");
    }
    model.land(0x0a000000, 1);
    let completed = owner.poll(5).expect("same poll").expect("same latch");
    if completed.ticket != 12 || completed.retired.is_some() {
        return TestResult::Fail("same surface lost its owner or ticket");
    }
    shutdown(&mut owner);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_raced_counter_wrap_and_same_surface_need_new_evidence
);

fn scanout_gpu_writer_and_foreign_geometry_refuse_before_surface_arm() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let object = object(8192);
    let id = owner
        .prepare_object(object.clone(), geometry())
        .expect("map");
    let completion =
        narf_lib::tcb_arena::TcbArc::new(crate::intel_gpu_fence::CompletionFence::new());
    crate::intel_gpu_gem::reserve_gpu(&[(object, true)], &completion).expect("writer");
    let writes = model.0.borrow().writes.len();
    if owner.arm(id, 4, 0) != Err(ScanoutError::Busy) || model.0.borrow().writes.len() != writes {
        return TestResult::Fail("busy GPU writer reached scanout arm");
    }
    completion.signal(Ok(()));
    for (reg, bad, good) in [
        (0x70188, 5, 4),
        (0x70190, 0x001f0040, 0x001f003f),
        (0x701a4, 1, 0),
        (0x70180, 0x84000400, 0x84000000),
        (0x70180, 0x84100000, 0x84000000),
        (0x70180, 0x84008000, 0x84000000),
        (0x70180, 0x84000010, 0x84000000),
        (0x70180, 0x84000100, 0x84000000),
        (0x70180, 0x84000200, 0x84000000),
        (0x70180, 0x84000001, 0x84000000),
        (0x701c0, 4096, 0),
        (0x701c4, 1, 0),
        (0x701c8, 1 << 31, 0),
        (0x701cc, 3 << 4, 0),
    ] {
        model.set(reg, bad);
        if owner.arm(id, 4, 0) != Err(ScanoutError::Unsupported)
            || model.0.borrow().writes.len() != writes
        {
            return TestResult::Fail("surface-only flip changed plane geometry/format");
        }
        model.set(reg, good);
    }
    shutdown(&mut owner);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_gpu_writer_and_foreign_geometry_refuse_before_surface_arm
);

fn scanout_fault_and_device_loss_never_complete() -> TestResult {
    for unavailable in [false, true] {
        let model = Model::new();
        let mut owner = presenter(&model);
        let object = object(8192);
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
        let id = owner.prepare_object(object, geometry()).expect("map");
        owner.arm(id, 6, 0).expect("arm");
        model.land(0x0a000000, 41);
        model.set(0x44408, 8 | 128);
        model.0.borrow_mut().unavailable = unavailable;
        if owner.poll(1) != Err(ScanoutError::Unavailable)
            || weak.upgrade().is_none()
            || owner.current.is_some()
            || owner.pending.is_none()
        {
            return TestResult::Fail("fault/device loss manufactured completion or freed pages");
        }
        model.0.borrow_mut().unavailable = false;
        shutdown(&mut owner);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_fault_and_device_loss_never_complete
);

fn scanout_retired_windows_coalesce_after_verified_clear() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let small = Geometry {
        height: 16,
        ..geometry()
    };
    let first = owner.prepare_object(object(4096), small).expect("first");
    let second = owner.prepare_object(object(4096), small).expect("second");
    owner.release(first).expect("release first");
    owner.release(second).expect("release second");
    let full = owner
        .prepare_object(object(8192), geometry())
        .expect("coalesced");
    if owner.surfaces[&full].offset != 0x0a000000
        || owner.free != alloc::vec![(0x0a002000, 24574)]
        || model.0.borrow().invalidations != 5
    {
        return TestResult::Fail("cleared windows were not safely coalesced/reused");
    }
    shutdown(&mut owner);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_retired_windows_coalesce_after_verified_clear
);

fn scanout_public_prepare_requires_wc_scanout_and_waits_for_writer() -> TestResult {
    use crate::intel_gpu_gem::{GemState, Placement};
    let gem = GemState::new();
    let result = gem.create_placed(8192, None, Placement::SystemWc, |_, _| Ok(()));
    #[cfg(target_arch = "aarch64")]
    {
        if result != Err(narf_filesystem::FsError::NotImplemented) {
            return TestResult::Fail("aarch64 admitted WC pages without linear-map retyping");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    {
        let Ok(handle) = result else {
            return TestResult::Fail("x86 WC system allocation refused");
        };
        let object = gem.object(handle).expect("WC object");
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
        let model = Model::new();
        let mut owner = presenter(&model);
        if owner.prepare(object.clone(), geometry()) != Err(ScanoutError::Unsupported)
            || !model.0.borrow().writes.is_empty()
        {
            return TestResult::Fail("non-SCANOUT WC object was published");
        }
        object.mark_scanout();
        let fence =
            narf_lib::tcb_arena::TcbArc::new(crate::intel_gpu_fence::CompletionFence::new());
        crate::intel_gpu_gem::reserve_gpu(&[(object.clone(), true)], &fence).expect("writer");
        if owner.prepare(object.clone(), geometry()) != Err(ScanoutError::Busy)
            || !model.0.borrow().writes.is_empty()
        {
            return TestResult::Fail("busy public prepare published GGTT pages");
        }
        fence.signal(Ok(()));
        let id = owner
            .prepare(object.clone(), geometry())
            .expect("public WC prepare");
        gem.close(handle).expect("close while pinned");
        drop(object);
        owner.arm(id, 17, 0).expect("public WC arm");
        model.land(0x0a000000, 41);
        if owner.poll(1).expect("WC poll").expect("WC latch").ticket != 17
            || weak.upgrade().is_none()
        {
            return TestResult::Fail("public WC presentation lost latch or pinned storage");
        }
        shutdown(&mut owner);
        if weak.upgrade().is_some() {
            return TestResult::Fail("WC aliases retained after verified stopped release");
        }
        TestResult::Pass
    }
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_public_prepare_requires_wc_scanout_and_waits_for_writer
);

fn scanout_xelpg_pipe_b_pat_and_ats_vectors() -> TestResult {
    for fault in [0, 1 << 18, 1 << 24, 1 << 25] {
        let model = Model::new();
        for (off, value) in [
            (0x71180, 0x84000000),
            (0x71188, 4),
            (0x71190, 0x001f003f),
            (0x711a4, 0),
            (0x7119c, 0x03000000),
            (0x711ac, 0x03000000),
            (0x71040, 100),
            (0x44418, 0),
        ] {
            model.set(off, value);
        }
        // SAFETY: pipe B is exclusively owned in this model, with invalid
        // new windows; PAT2 is the fixture's programmed Xe-LPG policy.
        let mut owner = unsafe {
            Presenter::new(
                model.clone(),
                0x1000000,
                Pipe::B,
                PteFormat::XeLpg,
                2,
                0x03000000,
            )
        }
        .expect("pipe B");
        let object = object(8192);
        let phys = object.pages().next().expect("page");
        let id = owner
            .prepare_object(object, geometry())
            .expect("Xe-LPG map");
        if model.read32(0x850004) != (phys >> 32) as u32 | 0x00200000 {
            return TestResult::Fail("Xe-LPG GGTT PAT2 is not bit53");
        }
        model.set(0x44408, 8); // another pipe's event belongs to its owner
        owner.arm(id, 71, 0).expect("pipe B arm");
        model.set(0x711ac, 0x0a000000);
        model.set(0x71040, 101);
        model.set(0x44418, 8 | fault);
        let result = owner.poll(1);
        if fault == 0 {
            if result.expect("B poll").expect("B latch").stamp.sequence != 101 {
                return TestResult::Fail("pipe B sampled another pipe's counter");
            }
        } else if result != Err(ScanoutError::Unavailable) || owner.pending.is_none() {
            return TestResult::Fail("Xe-LPG ATS/DMC fault completed presentation");
        }
        if model.read32(0x44408) != 8 || !model.0.borrow().writes.contains(&(0x7119c, 0x0a000000)) {
            return TestResult::Fail("pipe B ack/arm touched pipe A ownership");
        }
        shutdown(&mut owner);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_xelpg_pipe_b_pat_and_ats_vectors
);

fn scanout_console_restore_requires_fresh_latch_before_reclaim() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let front = object(8192);
    let front_weak = narf_lib::tcb_arena::TcbArc::downgrade(&front);
    let id = owner
        .prepare_object(front, geometry())
        .expect("front mapping");
    owner.arm(id, 1, 0).expect("front arm");
    model.land(0x0a000000, 41);
    owner.poll(1).expect("front poll").expect("front latch");
    assert!(!owner.console_active());

    owner.arm_console(2, 2).expect("console arm");
    assert!(owner.pending());
    assert!(!owner.console_active());
    assert_eq!(model.read32(0x7019c), 0x01000000);
    assert_eq!(model.read32(0x701ac), 0x0a000000);
    assert_eq!(owner.release(id), Err(ScanoutError::Busy));
    assert_eq!(owner.shutdown_restored_console(), Err(ScanoutError::Busy));
    assert!(front_weak.upgrade().is_some());

    // SURFLIVE and a changed counter alone do not retire the GEM front.
    model.set(0x701ac, 0x01000000);
    model.set(0x70040, 42);
    assert_eq!(owner.poll(3), Ok(None));
    assert_eq!(owner.shutdown_restored_console(), Err(ScanoutError::Busy));
    assert!(front_weak.upgrade().is_some());
    // A fresh flip-done with an unchanged frame still cannot complete it.
    model.land(0x01000000, 41);
    assert_eq!(owner.poll(4), Ok(None));
    assert_eq!(owner.release(id), Err(ScanoutError::Busy));

    model.land(0x01000000, 42);
    let completion = owner.poll(5).expect("console poll").expect("console latch");
    assert_eq!(completion.ticket, 2);
    assert_eq!(completion.retired, Some(id));
    assert_eq!(completion.surface, SurfaceId(0));
    assert_eq!(completion.stamp.sequence, 42);
    assert!(owner.console_active() && !owner.pending());
    // Completion proves no further fetch, but allocation release remains an
    // explicit step after the cleared PTEs are posted and invalidated.
    assert!(front_weak.upgrade().is_some());
    owner
        .shutdown_restored_console()
        .expect("restored shutdown");
    assert!(front_weak.upgrade().is_none());
    assert_eq!(model.read32(0x850000), 0);
    assert_eq!(model.read32(0x850008), 0);
    assert_eq!(model.read32(0x70180) & PLANE_CTL_ENABLE, PLANE_CTL_ENABLE);
    assert_eq!(model.read32(0x701ac), 0x01000000);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_console_restore_requires_fresh_latch_before_reclaim
);

fn scanout_console_restore_cannot_replace_pending_or_be_abandoned() -> TestResult {
    let model = Model::new();
    let mut owner = presenter(&model);
    let front = object(8192);
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&front);
    let first = owner.prepare_object(front, geometry()).expect("first");
    let second = owner
        .prepare_object(object(8192), geometry())
        .expect("second");
    owner.arm(first, 1, 0).expect("first arm");
    let writes = model.0.borrow().writes.len();
    assert_eq!(owner.arm_console(2, 1), Err(ScanoutError::Busy));
    assert_eq!(model.0.borrow().writes.len(), writes);
    assert_eq!(owner.shutdown_restored_console(), Err(ScanoutError::Busy));
    model.land(0x0a000000, 41);
    owner.poll(2).expect("first poll").expect("first latch");
    owner.arm_console(3, 3).expect("console arm");
    assert_eq!(owner.poll(4), Ok(None));
    // The caller can cancel its waiter, but the presenter retains the
    // armed console transition and previous GEM front for the next waiter.
    assert!(owner.pending());
    assert_eq!(owner.arm(second, 4, 5), Err(ScanoutError::Busy));
    assert_eq!(owner.arm_console(5, 5), Err(ScanoutError::Busy));
    assert_eq!(owner.release(first), Err(ScanoutError::Busy));
    assert!(weak.upgrade().is_some());
    model.land(0x01000000, 42);
    let completion = owner.poll(6).expect("resumed poll").expect("console latch");
    assert_eq!(completion.ticket, 3);
    assert_eq!(completion.retired, Some(first));
    owner.release(first).expect("retired release");
    assert!(weak.upgrade().is_none());
    owner
        .shutdown_restored_console()
        .expect("remaining prepared release");
    assert!(owner.surfaces.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_console_restore_cannot_replace_pending_or_be_abandoned
);

fn scanout_failed_console_write_and_invalidation_retain_front() -> TestResult {
    for failed_write in [true, false] {
        let model = Model::new();
        let mut owner = presenter(&model);
        let front = object(8192);
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&front);
        let id = owner.prepare_object(front, geometry()).expect("front");
        owner.arm(id, 1, 0).expect("arm");
        model.land(0x0a000000, 41);
        owner.poll(1).expect("poll").expect("latch");
        if failed_write {
            model.0.borrow_mut().drop_surface = true;
            assert_eq!(owner.arm_console(2, 2), Err(ScanoutError::Unavailable));
            assert!(owner.pending());
            assert_eq!(owner.current, Some(id));
            assert_eq!(
                owner.shutdown_restored_console(),
                Err(ScanoutError::Unavailable)
            );
        } else {
            owner.arm_console(2, 2).expect("console arm");
            model.land(0x01000000, 42);
            owner.poll(3).expect("console poll").expect("console latch");
            model.0.borrow_mut().invalidate = false;
            assert_eq!(
                owner.shutdown_restored_console(),
                Err(ScanoutError::Unavailable)
            );
        }
        assert!(weak.upgrade().is_some());
        assert!(!owner.console_active());
        assert_eq!(owner.release(id), Err(ScanoutError::Unavailable));
        // An independent fetch-stop proof can still reclaim a failed owner;
        // neither an attempted console write nor timeout supplies that proof.
        model.0.borrow_mut().drop_surface = false;
        model.0.borrow_mut().invalidate = true;
        shutdown(&mut owner);
        assert!(weak.upgrade().is_none());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_failed_console_write_and_invalidation_retain_front
);

/// PXP protected planes (`skl_universal_plane.c`: `check_protection`,
/// `skl_plane_surf_offset`, `icl_plane_csc_load_black`,
/// `glk_plane_color_ctl`): a protected surface whose key is current scans
/// out with `PLANE_SURF_DECRYPT`; after the PXP termination the next
/// commit scans it out without decryption through an all-zero plane CSC
/// (`PLANE_COLOR_PLANE_CSC_ENABLE`); an unprotected surface takes the CSC
/// off again. Without a published PXP a protected object is black. ADDFB
/// takes a protected object only on a card with PXP planes, in any layout
/// the card takes (Linux places no layout or format bound on one).
fn scanout_pxp_protected_plane_decrypts_then_goes_black() -> TestResult {
    use crate::intel_gpu_gt::media::pxp::{self, PlaneProtection, Pxp};
    const SURF: u64 = 0x7019c;
    const COLOR_CTL: u64 = 0x701cc;
    let csc_written = |model: &Model| {
        model
            .0
            .borrow()
            .writes
            .iter()
            .filter(|(off, _)| PLANE_CSC_BLACK.iter().any(|r| 0x70180 + r == *off))
            .map(|&(_, v)| v)
            .collect::<Vec<_>>()
    };
    let last = |model: &Model, reg: u64| {
        model
            .0
            .borrow()
            .writes
            .iter()
            .rev()
            .find(|(off, _)| *off == reg)
            .map(|&(_, v)| v)
    };
    let pxp = Pxp::new();
    pxp.activate_for_test();
    pxp::set_display_pxp(Some(&pxp));
    let key = pxp.key_assign();
    if pxp::plane_protection(key)
        != (PlaneProtection {
            decrypt: true,
            force_black: false,
        })
        || pxp::plane_protection(0) != PlaneProtection::default()
    {
        pxp::set_display_pxp(None);
        return TestResult::Fail("check_protection for a current key");
    }
    let model = Model::new();
    let mut owner = presenter(&model);
    let protected = object(8192);
    protected.set_pxp_key(key);
    let id = owner
        .prepare_object(protected.clone(), geometry())
        .expect("protected map");
    owner.arm(id, 1, 0).expect("protected arm");
    let surf = last(&model, SURF).unwrap_or(0);
    let address = surf & !0xfff;
    if surf != address | PLANE_SURF_DECRYPT
        || last(&model, COLOR_CTL).is_some()
        || !csc_written(&model).is_empty()
    {
        pxp::set_display_pxp(None);
        return TestResult::Fail("decrypted surface not armed with PLANE_SURF_DECRYPT alone");
    }
    model.land(address, 41);
    if owner.poll(1).map(|c| c.map(|c| c.ticket)) != Ok(Some(1)) {
        pxp::set_display_pxp(None);
        return TestResult::Fail("decrypted surface did not latch");
    }
    // The PXP session is terminated: the key iteration moves on, and the
    // next commit of the same framebuffer is black.
    pxp.terminate_for_test();
    if pxp.key_check(key).is_ok() {
        pxp::set_display_pxp(None);
        return TestResult::Fail("termination left the key current");
    }
    owner.arm(id, 2, 10).expect("stale protected arm");
    let csc = csc_written(&model);
    if last(&model, SURF) != Some(address)
        || csc.len() != 12
        || csc.iter().any(|&v| v != 0)
        || last(&model, COLOR_CTL).map(|v| v & PLANE_COLOR_CSC_ENABLE)
            != Some(PLANE_COLOR_CSC_ENABLE)
        || !owner.forced_black()
    {
        pxp::set_display_pxp(None);
        return TestResult::Fail("stale key not scanned out black through the plane CSC");
    }
    model.land(address, 42);
    if owner.poll(11).map(|c| c.map(|c| c.ticket)) != Ok(Some(2)) {
        pxp::set_display_pxp(None);
        return TestResult::Fail("black surface did not latch");
    }
    // An unprotected surface: the plane CSC goes off, no decryption.
    let plain = owner
        .prepare_object(object(8192), geometry())
        .expect("plain map");
    owner.arm(plain, 3, 20).expect("plain arm");
    let plain_surf = last(&model, SURF).unwrap_or(0);
    if plain_surf & PLANE_SURF_DECRYPT != 0
        || last(&model, COLOR_CTL).map(|v| v & PLANE_COLOR_CSC_ENABLE) != Some(0)
        || owner.forced_black()
    {
        pxp::set_display_pxp(None);
        return TestResult::Fail("unprotected surface left the CSC black");
    }
    model.land(plain_surf, 43);
    owner.poll(21).expect("plain poll").expect("plain latch");
    // No PXP for the display: xe_pxp_obj_key_check fails, black.
    pxp::set_display_pxp(None);
    if pxp::plane_protection(pxp.key_assign())
        != (PlaneProtection {
            decrypt: false,
            force_black: true,
        })
    {
        return TestResult::Fail("protected object decrypted without a PXP");
    }
    shutdown(&mut owner);
    // ADDFB: refused without PXP planes in every layout and format; with
    // them, linear and X/Tile4 XR24 and linear XR30 are all taken.
    let mut card = crate::drm::card::Card::new("intel-gpu", "PXP planes", (1, 0, 0));
    card.intel_x_tiled = true;
    card.intel_tile4 = true;
    card.intel_xr30 = true;
    let cmd = |modifier: u64, format: u32| crate::drm::fb_cmd::FbCmd {
        width: 64,
        height: 32,
        pixel_format: format,
        handles: [1, 0, 0, 0],
        pitches: [if modifier == 0 { 256 } else { 512 }, 0, 0, 0],
        flags: 2,
        modifier: [modifier, 0, 0, 0],
        ..Default::default()
    };
    const XR24: u32 = 0x3432_5258;
    const XR30: u32 = 0x3033_5258;
    let fb_object = object(16384);
    fb_object.set_pxp_key(7);
    let wc = {
        let gem = crate::intel_gpu_gem::GemState::new();
        match gem.create_placed(
            16384,
            None,
            crate::intel_gpu_gem::Placement::SystemWc,
            |_, _| Ok(()),
        ) {
            Ok(handle) => gem.object(handle).ok(),
            // No WC page attributes on this architecture.
            Err(narf_filesystem::FsError::NotImplemented) => None,
            Err(_) => return TestResult::Fail("WC object for XR30"),
        }
    };
    if let Some(wc) = &wc {
        wc.set_pxp_key(7);
    }
    for (modifier, format) in [(0, XR24), (X_TILED_MODIFIER, XR24), (TILE4_MODIFIER, XR24)] {
        if card
            .addfb2_intel(&cmd(modifier, format), fb_object.clone(), 7, true)
            .is_ok()
        {
            return TestResult::Fail("protected framebuffer without PXP planes");
        }
    }
    if wc.as_ref().is_some_and(|wc| {
        card.addfb2_intel(&cmd(0, XR30), wc.clone(), 7, true)
            .is_ok()
    }) {
        return TestResult::Fail("protected XR30 framebuffer without PXP planes");
    }
    card.intel_pxp_planes = true;
    for (modifier, format) in [(X_TILED_MODIFIER, XR24), (TILE4_MODIFIER, XR24), (0, XR24)] {
        if card
            .addfb2_intel(&cmd(modifier, format), fb_object.clone(), 7, true)
            .is_err()
        {
            return TestResult::Fail("protected framebuffer admission");
        }
    }
    if wc.as_ref().is_some_and(|wc| {
        card.addfb2_intel(&cmd(0, XR30), wc.clone(), 7, true)
            .is_err()
    }) {
        return TestResult::Fail("protected XR30 framebuffer admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_pxp_protected_plane_decrypts_then_goes_black
);

/// The DSB arm of a protected surface (the KMS owner's path for tiled and
/// XR30 frames) runs `check_protection` too: a current key stages
/// `PLANE_SURF | PLANE_SURF_DECRYPT` after PLANE_OFFSET; a stale key stages
/// `icl_plane_csc_load_black`'s twelve zero writes (`PLANE_CSC_COEFF(0..5)`,
/// `PLANE_CSC_PREOFF(0..2)`, `PLANE_CSC_POSTOFF(0..2)` at 0x70210..0x7023c)
/// and PLANE_COLOR_CTL with `PLANE_COLOR_PLANE_CSC_ENABLE` (bit 21) ahead of
/// a SURF without the decrypt bit (bit 2). A staged arm cancelled unarmed
/// leaves the plane's black state as it was; an unprotected surface after a
/// black one stages the CSC enable off first. The color owner admits the
/// plane CSC enable exactly while the plane is black.
fn scanout_pxp_protected_dsb_arm_decrypts_or_loads_the_black_csc() -> TestResult {
    use crate::intel_gpu_gt::media::pxp::{self, Pxp};
    const OFFSET: u64 = 0x701a4;
    const SURF: u64 = 0x7019c;
    const COLOR_CTL: u64 = 0x701cc;
    let pxp = Pxp::new();
    pxp.activate_for_test();
    pxp::set_display_pxp(Some(&pxp));
    let model = Model::new();
    model.set(COLOR_CTL, 1 << 13);
    let mut owner = presenter(&model);
    let protected = object(8192);
    protected.set_pxp_key(pxp.key_assign());
    let id = owner
        .prepare_object(protected.clone(), geometry())
        .expect("protected map");
    let staged = owner.stage_dsb(id, 1, 0);
    let Ok(regs) = staged else {
        pxp::set_display_pxp(None);
        return TestResult::Fail("DSB arm refused a decryptable surface");
    };
    let address = regs.last().map_or(0, |&(_, v)| v) & !0xfff;
    if regs.len() != 2
        || regs[0].0 != OFFSET
        || regs[1] != (SURF, address | PLANE_SURF_DECRYPT)
        || owner.forced_black()
    {
        pxp::set_display_pxp(None);
        return TestResult::Fail("current key not staged as PLANE_SURF_DECRYPT alone");
    }
    // Hardware runs the DSB, then the flip lands.
    for &(reg, value) in &regs {
        model.set(reg, value);
    }
    model.land(address, 41);
    if owner.poll(1).map(|c| c.map(|c| c.ticket)) != Ok(Some(1)) {
        pxp::set_display_pxp(None);
        return TestResult::Fail("decrypted DSB surface did not latch");
    }

    // The session terminates: the next DSB arm of the same surface is black.
    pxp.terminate_for_test();
    let Ok(regs) = owner.stage_dsb(id, 2, 10) else {
        pxp::set_display_pxp(None);
        return TestResult::Fail("DSB arm refused a stale protected surface");
    };
    let mut expected = alloc::vec![(OFFSET, 0)];
    expected.extend((0x70210..0x70240).step_by(4).map(|reg| (reg, 0)));
    expected.push((COLOR_CTL, 1 << 13 | 1 << 21));
    expected.push((SURF, address));
    if regs != expected || !owner.forced_black() {
        pxp::set_display_pxp(None);
        return TestResult::Fail("stale key not staged through the black plane CSC");
    }
    // Cancelled before the DSB ran: the plane was not black and is not.
    // SAFETY: the fixture never exposed this staged stream to hardware.
    if unsafe { owner.cancel_staged_dsb() }.is_err() || owner.forced_black() || owner.pending() {
        pxp::set_display_pxp(None);
        return TestResult::Fail("cancelled black arm kept the black state");
    }
    let regs = owner.stage_dsb(id, 3, 20).expect("stale arm again");
    for &(reg, value) in &regs {
        model.set(reg, value);
    }
    model.land(address, 42);
    if owner.poll(21).map(|c| c.map(|c| c.ticket)) != Ok(Some(3)) || !owner.forced_black() {
        pxp::set_display_pxp(None);
        return TestResult::Fail("black DSB surface did not latch");
    }
    pxp::set_display_pxp(None);

    // An unprotected surface: the CSC enable goes off first, no decryption.
    let plain = owner
        .prepare_object(object(8192), geometry())
        .expect("plain map");
    let regs = owner.stage_dsb(plain, 4, 30).expect("plain arm");
    let plain_surf = regs.last().map_or(0, |&(_, v)| v);
    if regs.first() != Some(&(COLOR_CTL, 1 << 13))
        || plain_surf & PLANE_SURF_DECRYPT != 0
        || owner.forced_black()
    {
        return TestResult::Fail("unprotected DSB arm left the plane black");
    }
    for &(reg, value) in &regs {
        model.set(reg, value);
    }
    model.land(plain_surf, 43);
    owner.poll(31).expect("plain poll").expect("plain latch");
    shutdown(&mut owner);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout",
    scanout_pxp_protected_dsb_arm_decrypts_or_loads_the_black_csc
);

// ADDFB and scanout of a foreign dma-buf import on an integrated display:
// xe_display_bo_framebuffer_lookup admits an sg BO, framebuffer_init sets
// no FORCE_WC on it (so a bound import may become a framebuffer), and
// __xe_pin_fb_vma validates it, mapping its attachment, before the GGTT
// names its pages. NARF pins the export for the plane (dma_buf_pin) until
// the import drops. A discrete display pins to VRAM0, which an sg BO
// cannot: refused.
fn scanout_foreign_import_framebuffer_maps_pinned_exporter_pages() -> TestResult {
    use crate::drm::card::Card;
    use crate::drm::fb_cmd::FbCmd;
    let gem = GemState::new();
    let exporter = gem
        .object(gem.create(16384, |_, _| Ok(())).expect("exporter"))
        .expect("exporter object");
    let (importer, handle, imported) =
        crate::intel_gpu_prime::fixture::foreign_import(&exporter, 778);
    let cmd = FbCmd {
        width: 64,
        height: 32,
        pixel_format: 0x3432_5258,
        handles: [handle, 0, 0, 0],
        pitches: [256, 0, 0, 0],
        ..Default::default()
    };
    let mut discrete = Card::new("intel-gpu", "Intel test", (1, 0, 0));
    discrete.intel_vram_scanout = true;
    if discrete
        .addfb2_intel(&cmd, imported.clone(), 7, true)
        .is_ok()
    {
        return TestResult::Fail("a discrete display took a foreign import");
    }
    let mut card = Card::new("intel-gpu", "Intel test", (1, 0, 0));
    imported.vm_bind(false);
    let fb = card.addfb2_intel(&cmd, imported.clone(), 7, true);
    imported.vm_unbind(false);
    if fb.is_err() || !imported.scanout() {
        return TestResult::Fail("ADDFB refused a bound foreign import");
    }
    let model = Model::new();
    let mut owner = presenter(&model);
    if owner.prepare(imported.clone(), geometry()) != Err(ScanoutError::Unsupported)
        || !model.0.borrow().writes.is_empty()
    {
        return TestResult::Fail("an unmapped import reached the GGTT");
    }
    if narf_scheduler::block_on_spin(crate::intel_gpu_prime::pin_for_scanout(&imported)).is_err()
        || !exporter.externally_pinned()
        || !imported.import_mapped()
    {
        return TestResult::Fail("scanout pin did not map and pin the export");
    }
    let pages: Vec<u64> = exporter.pages().collect();
    if owner.prepare(imported.clone(), geometry()).is_err()
        || model.read32(0x850000) != pages[0] as u32 | 1
        || model.read32(0x850004) != (pages[0] >> 32) as u32
        || model.read32(0x850008) != pages[1] as u32 | 1
        || model.read32(0x850010) != 0
    {
        return TestResult::Fail("GGTT does not name the exporter's pages");
    }
    // The plane's surface and the framebuffer keep the import, and with it
    // the pin, after the handle closes.
    importer.close(handle).expect("close import handle");
    drop(imported);
    drop(card);
    if !exporter.externally_pinned() {
        return TestResult::Fail("export unpinned under a live surface");
    }
    shutdown(&mut owner);
    if exporter.externally_pinned() {
        return TestResult::Fail("released surface left the export pinned");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_prime",
    scanout_foreign_import_framebuffer_maps_pinned_exporter_pages
);
