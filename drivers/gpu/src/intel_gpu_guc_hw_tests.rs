// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use crate::intel_gpu_exec::vram_clear::fixture_page_shifts;

mod huc_native {
    include!("intel_gpu_huc_hw_tests.rs");
}

// Native Rust hardware conversations over the real GuCGt/CT/scheduler owners.
// Reference vectors: MIT Linux xe_guc_submit.c, xe_lrc.c, xe_guc_ads.c,
// xe_mocs.c at b90c984d615e8ce2af96f5b1411a962d83fed2ad.

mod userspace {
    include!("intel_gpu_user_tests.rs");
    mod recovery_native {
        include!("intel_gpu_gt_recovery_hw_tests.rs");
    }
}

// Observation-only MCR bank around the unchanged GuC/GT model. All other
// hardware transitions still pass through the real boot/scheduler helpers.
#[derive(Default)]
struct EuStallRegisters {
    values: BTreeMap<(usize, u64), u32>,
    lost: bool,
    lose_media_on_read: Option<u64>,
}
#[derive(Clone)]
struct EuStallWindow {
    inner: Window,
    samplers: Rc<RefCell<EuStallRegisters>>,
}
impl MmioWindow for EuStallWindow {
    fn read32(&self, offset: u64) -> u32 {
        if matches!(offset, 0xe520 | 0xe524 | 0xe528 | 0xe52c | 0xe53c) {
            let selector = self.inner.read32(0xfd4);
            let dss = ((selector >> 8) & 15) as usize * 4 + (selector & 15) as usize;
            let bank = self.samplers.borrow();
            let value = if bank.lost {
                u32::MAX
            } else {
                *bank.values.get(&(dss, offset)).unwrap_or(&0)
            };
            if bank.lose_media_on_read == Some(offset) {
                self.inner.0.borrow_mut().regs.insert(0x380dfc, 0);
            }
            return value;
        }
        self.inner.read32(offset)
    }
    fn write32(&self, offset: u64, value: u32) {
        if matches!(offset, 0xe520 | 0xe524 | 0xe528 | 0xe52c | 0xe53c) {
            let selector = self.inner.read32(0xfd4);
            assert_eq!(selector & 0x80000000, 0);
            let dss = ((selector >> 8) & 15) as usize * 4 + (selector & 15) as usize;
            let mut bank = self.samplers.borrow_mut();
            let old = *bank.values.get(&(dss, offset)).unwrap_or(&0);
            let next = if matches!(offset, 0xe528 | 0xe52c | 0xe53c) {
                let mask = value >> 16;
                (old & !mask) | (value & mask)
            } else {
                value
            };
            bank.values.insert((dss, offset), next);
        }
        self.inner.write32(offset, value);
    }
}
fn eu_stall_gt() -> (EuStallWindow, Arena, GuCGt<EuStallWindow, Arena>, u32) {
    let (inner, arena) = model();
    inner.0.borrow_mut().regs.extend([
        (0xdfc, 0),
        (0xa188, 2),
        (0xa278, 2),
        (0xd84, 0),
        (0xfd0, 1),
        (0x913c, 5),
        (0x9144, 6),
        (0x9134, 5),
        (0x9114, 0x10),
        (0x9118, 1),
        (0x138000, (18 << 16) | 180),
        (0x13800c, 90),
        (0x145998, (6 << 16) | 60),
        (0x145ef0, 30 << 8),
        (0xd8c, (20 << 22) | (1 << 14)),
    ]);
    let io = EuStallWindow {
        inner,
        samplers: Rc::new(RefCell::new(EuStallRegisters::default())),
    };
    let boot = GuCBoot::stage_image(
        io.clone(),
        arena.clone(),
        GtPlatform::Battlemage,
        CssImage::parse(&image(), 70).unwrap(),
        BootConfig {
            device_id: 0xe20b,
            revision: 3,
            huc_upload_bytes: 0,
            uncached_mocs: Some(3),
        },
    )
    .unwrap();
    let mut gt = GuCGt::from_staged_hardware(boot).unwrap();
    assert!(gt.eu_stall_info().is_none() && gt.user_epoch().is_none());
    let initial = arena.live_allocations();
    assert_eq!(
        gt.prepare_eu_stall(60),
        Err(narf_filesystem::FsError::Unsupported)
    );
    assert_eq!(arena.live_allocations(), initial);
    hardware_discovery(&mut gt, &io.inner, 0xdfc);
    let before: BTreeSet<_> = io.inner.0.borrow().memory.keys().copied().collect();
    gt.prepare_eu_stall(60).unwrap();
    let base = *io
        .inner
        .0
        .borrow()
        .memory
        .keys()
        .find(|base| !before.contains(*base))
        .unwrap();
    assert_eq!(
        io.inner.0.borrow().memory[&base].borrow().len() * 4,
        3 * 512 * 1024
    );
    let info = gt.eu_stall_info().unwrap();
    assert_eq!((info.card, info.dss, info.per_group), (60, 7, 4));
    assert!(gt.user_epoch().is_none());
    hardware_scheduling(&mut gt, &io.inner);
    assert!(
        gt.user_epoch().is_none(),
        "CT startup is not a verified execution epoch"
    );
    let completion = gt.begin_context_defaults(26).unwrap();
    let mut registered = BTreeMap::new();
    let mut invalidations = 0;
    for now in 27..300 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        assert!(io.inner.0.borrow().memory.contains_key(&base));
        if completion.result().is_some() {
            break;
        }
        assert!(gt.user_epoch().is_none());
        invalidations += service_contexts(&io.inner, &mut registered, true)
            .iter()
            .filter(|action| **action == 0x7000)
            .count();
    }
    assert_eq!(completion.result(), Some(Ok(())));
    assert!(invalidations >= 2 && registered.is_empty());
    assert!(gt.user_epoch().is_some() && gt.idle());
    assert!(!io
        .inner
        .0
        .borrow()
        .writes
        .iter()
        .any(|(reg, _)| *reg == 0xe520));
    (io, arena, gt, base)
}

fn eu_stall_finish_stop(
    gt: &mut GuCGt<EuStallWindow, Arena>,
    io: &EuStallWindow,
    base: u32,
    now: u64,
) {
    // GuC reset and idle alone cannot retire an exposed sampler BO.
    assert!(io.inner.0.borrow().memory.contains_key(&base));
    reset_done(&io.inner);
    assert!(gt.poll(now).is_pending());
    assert_eq!(gt.state(), GtState::ResettingEngines);
    assert!(io.inner.0.borrow().memory.contains_key(&base));
    assert_eq!(io.inner.0.borrow().regs[&0x941c], 1);
    assert!(gt.poll(now + 1).is_pending());
    assert!(io.inner.0.borrow().memory.contains_key(&base));
    reset_done(&io.inner); // independent GRDOM_FULL self-clear + DMA idle
    assert!(gt.poll(now + 2).is_pending());
    assert!(!io.inner.0.borrow().memory.contains_key(&base));
    assert!(gt.eu_stall_info().is_none());
    io.inner.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(now + 3).is_pending());
    io.inner.0.borrow_mut().regs.insert(0xdfc, 0);
    assert_eq!(gt.poll(now + 4), Poll::Ready(Ok(GtState::Stopped)));
}

fn smoke_hardware_eu_stall_preallocation_epoch_and_full_reset_retirement() -> TestResult {
    use crate::intel_gpu_eu_stall::{Config, Operation, Session};
    let (io, arena, mut gt, base) = eu_stall_gt();
    let session = Session::new(gt.eu_stall_info().unwrap(), Config { rate: 4, wait: 1 }).unwrap();
    gt.control_eu_stall(session.clone(), Operation::Attach, || true)
        .unwrap();
    gt.control_eu_stall(session.clone(), Operation::Enable, || true)
        .unwrap();
    assert!(!gt.idle());
    for dss in 0..3 {
        assert_eq!(io.samplers.borrow().values[&(dss, 0xe520)], base | 0x12);
    }
    let memory = io.inner.0.borrow().memory[&base].clone();
    memory.borrow_mut()[..16].copy_from_slice(&[0x4e415246; 16]);
    io.samplers.borrow_mut().values.insert((0, 0xe528), 4); //one64-byte record
    gt.poll_eu_stall(500, || true);
    let mut bytes = [0; 64];
    assert_eq!(session.read_for_test(&mut bytes), Ok(64));
    assert!(bytes
        .chunks_exact(4)
        .all(|word| word == 0x4e415246u32.to_le_bytes()));
    let retained = arena.live_allocations();
    gt.begin_stop(600).unwrap();
    assert!(gt.user_epoch().is_none());
    assert_eq!(
        session.read_for_test(&mut bytes),
        Err(narf_filesystem::FsError::NoDevice)
    );
    assert_eq!(arena.live_allocations(), retained);
    assert!(gt.poll(601).is_pending());
    assert!(io.inner.0.borrow().memory.contains_key(&base));
    eu_stall_finish_stop(&mut gt, &io, base, 602);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_eu_stall_preallocation_epoch_and_full_reset_retirement
);

fn smoke_hardware_eu_stall_busy_mcr_and_authority_loss_escalate_with_dma_retained() -> TestResult {
    use crate::intel_gpu_eu_stall::{Config, Operation, Session};
    for failure in 0..3 {
        let (io, arena, mut gt, base) = eu_stall_gt();
        let session =
            Session::new(gt.eu_stall_info().unwrap(), Config { rate: 4, wait: 1 }).unwrap();
        gt.control_eu_stall(session.clone(), Operation::Attach, || true)
            .unwrap();
        gt.control_eu_stall(session.clone(), Operation::Enable, || true)
            .unwrap();
        if failure == 0 {
            io.inner.0.borrow_mut().regs.insert(0xfd0, 0);
        } else if failure == 1 {
            io.samplers.borrow_mut().lost = true;
        } else {
            let reads = io.inner.0.borrow().mmio_reads.get();
            gt.poll_eu_stall(550, || false);
            assert_eq!(
                io.inner.0.borrow().mmio_reads.get(),
                reads,
                "denied authority performed wake MMIO"
            );
            assert_eq!(
                gt.control_eu_stall(session.clone(), Operation::Enable, || false),
                Err(narf_filesystem::FsError::NoDevice)
            );
            assert_eq!(io.inner.0.borrow().mmio_reads.get(), reads);
            assert!(!gt.idle());
        }
        let retained = arena.live_allocations();
        gt.begin_stop(600).unwrap();
        assert_eq!(
            session.read_for_test(&mut [0; 64]),
            Err(narf_filesystem::FsError::NoDevice)
        );
        assert!(gt.poll(601).is_pending());
        if failure == 0 {
            // A busy steering semaphore gets its bounded retry window; it
            // cannot postpone the independent whole-GT reset indefinitely.
            assert_eq!(io.inner.0.borrow().regs[&0xc000], 0x8000f000);
            assert_eq!(arena.live_allocations(), retained);
            assert!(gt.poll(50_000_601).is_pending());
        }
        assert!(io.inner.0.borrow().memory.contains_key(&base));
        let reset_at = if failure == 0 { 50_000_602 } else { 602 };
        eu_stall_finish_stop(&mut gt, &io, base, reset_at);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_eu_stall_busy_mcr_and_authority_loss_escalate_with_dma_retained
);

fn smoke_hardware_irq_notification_requires_actual_retirement() -> TestResult {
    for (platform, ack) in [
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
        ),
        (GtPlatform::Alchemist, 0x130044),
        (GtPlatform::Battlemage, 0xdfc),
    ] {
        let (w, arena, mut gt) = hardware_model(platform, ack);
        hardware_discovery(&mut gt, &w, ack);
        hardware_scheduling(&mut gt, &w);
        let irq = crate::intel_gpu_gt_irq::Controller::new(w.clone(), false).unwrap();
        irq.activate().unwrap();
        assert_eq!(irq.service(0), Ok(false));
        let baseline = arena.live_allocations();
        let (_, fence) = gt.submit_kernel_probe(100).unwrap();
        // A valid GuC notification without a CT reply/breadcrumb must not
        // complete this real scheduler fence or reclaim its DMA backing.
        let live = arena.live_allocations();
        let notify = |now| {
            {
                let mut d = w.0.borrow_mut();
                d.regs.insert(0x190008, 0x80000001);
                d.regs.insert(0x190010, 0x80000001);
                d.regs.insert(0x190018, 0x02000001);
            }
            assert_eq!(
                irq.hard_irq(),
                narf_interrupts::dispatch::IrqStatus::Handled
            );
            assert_eq!(irq.service(now), Ok(true));
            assert_eq!(irq.service(now + 1), Ok(true));
            assert_eq!(irq.service(now + 2), Ok(false));
        };
        notify(101);
        assert!(fence.result().is_none());
        assert_eq!(arena.live_allocations(), live);
        let mut registered = BTreeMap::new();
        for now in 110..160 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, true);
            notify(now * 10);
            // The fence signals at the breadcrumb; the DMA backing is
            // reclaimed only once the context has retired.
            if fence.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(fence.result(), Some(Ok(())));
        assert_eq!(arena.live_allocations(), baseline);
        assert!(irq.quiesce());
        assert_eq!(w.read32(0x190008) & 0x80000000, 0);
        hardware_stop(&mut gt, &w, ack);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gt_irq",
    smoke_hardware_irq_notification_requires_actual_retirement
);

fn smoke_hardware_id_recycling_beyond_16bit_request_limit() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    hardware_discovery(&mut gt, &w, 0xdfc);
    hardware_scheduling(&mut gt, &w);
    let baseline = arena.live_allocations();
    let mut registered = BTreeMap::new();
    for request in 0..65540u64 {
        let start = 100 + request * 50;
        let (id, fence) = gt.submit_kernel_probe(start).unwrap();
        assert_eq!(u64::from(id), request % 64 + 1);
        for now in start + 1..start + 40 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, true);
            // An identity is recycled only after its context retires,
            // which follows the breadcrumb fence.
            if fence.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(fence.result(), Some(Ok(())));
        assert!(registered.is_empty());
        assert_eq!(arena.live_allocations(), baseline);
    }
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_id_recycling_beyond_16bit_request_limit
);

fn smoke_hardware_recycled_id_rejects_stale_cookie_and_breadcrumb() -> TestResult {
    for stale_cookie in [true, false] {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        hardware_scheduling(&mut gt, &w);
        let mut registered = BTreeMap::new();
        for request in 0..64u64 {
            let start = 100 + request * 50;
            let (_, fence) = gt.submit_kernel_probe(start).unwrap();
            for now in start + 1..start + 40 {
                assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
                service_contexts(&w, &mut registered, true);
                if fence.result().is_some() && gt.contexts_retired() {
                    break;
                }
            }
            assert_eq!(fence.result(), Some(Ok(())));
        }
        let (id, fence) = gt.submit_kernel_probe(4000).unwrap();
        assert_eq!(id, 1);
        if stale_cookie {
            assert_eq!(gt.poll(4001), Poll::Ready(Ok(GtState::SchedulingReady)));
            event(&ct_memory(&w), 0x7001, &[1]);
        } else {
            for now in 4001..4010 {
                assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
                service_contexts(&w, &mut registered, false);
                if let Some(base) = registered.get(&1) {
                    w.0.borrow().memory[base].borrow_mut()[0x800 / 4] = 1;
                    break;
                }
            }
        }
        let baseline = arena.live_allocations();
        let mut lost = false;
        for now in 4010..4020 {
            if matches!(gt.poll(now), Poll::Ready(Err(_))) {
                lost = true;
                break;
            }
            service_contexts(&w, &mut registered, false);
        }
        assert!(lost);
        assert!(fence.result().is_none());
        assert_eq!(arena.live_allocations(), baseline);
        hardware_stop(&mut gt, &w, 0xdfc);
        assert_eq!(
            fence.result(),
            Some(Err(crate::intel_gpu_fence::JobError::Reset))
        );
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_recycled_id_rejects_stale_cookie_and_breadcrumb
);

fn hardware_model(platform: GtPlatform, ack: u64) -> (Window, Arena, GuCGt<Window, Arena>) {
    hardware_model_with_interface(platform, ack, 1)
}

/// Read the production ADS wire by class/physical-instance header. The
/// register page and KLV page are disjoint, and firmware scratch is explicit.
fn ads_registers(w: &Window, engine: crate::intel_gpu_engine::Engine) -> BTreeMap<u32, (u32, u32)> {
    let d = w.0.borrow();
    let ads = d.memory[&0x20001000].borrow();
    let header = (engine.guc_class() * 256 + engine.physical_instance() * 8) as usize / 4;
    let offset = (ads[header] - 0x20001000) as usize;
    let count = ads[header + 1] as usize;
    assert!(offset >= 0x2000 && count != 0 && offset + count * 16 <= 0x3000);
    let mut registers = BTreeMap::new();
    let mut last = None;
    for entry in ads[offset / 4..offset / 4 + count * 4].chunks_exact(4) {
        assert_eq!(entry[3], 0);
        assert!(last.is_none_or(|last| last < entry[0]));
        assert!(registers.insert(entry[0], (entry[1], entry[2])).is_none());
        last = Some(entry[0]);
    }
    registers
}

fn hardware_model_with_interface(
    platform: GtPlatform,
    ack: u64,
    version: u8,
) -> (Window, Arena, GuCGt<Window, Arena>) {
    hardware_model_with_identity(platform, ack, version, None)
}
fn hardware_model_with_identity(
    platform: GtPlatform,
    ack: u64,
    version: u8,
    device_id: Option<u16>,
) -> (Window, Arena, GuCGt<Window, Arena>) {
    let (window, arena) = model();
    {
        let mut d = window.0.borrow_mut();
        d.regs.insert(ack, 0);
        d.regs.insert(0xa188, 2);
        d.regs.insert(0xa278, 2);
        d.regs.insert(0xd84, 0);
        d.regs.insert(0xfd0, 1);
        d.regs.insert(0x913c, 5);
        d.regs.insert(0x9144, 6);
        d.regs.insert(0x9134, 5);
        d.regs.insert(0x9114, 0x10);
        d.regs.insert(0x9118, 1);
        if platform.is_headless_integrated() {
            d.regs.extend([
                (0x38a188, 0),
                (0x380dfc, 0),
                (
                    0x380d8c,
                    if platform == GtPlatform::NovaLakeS {
                        35 << 22
                    } else if platform == GtPlatform::WildcatLake {
                        (30 << 22) | (2 << 14)
                    } else if platform.is_ptl() {
                        30 << 22
                    } else {
                        20 << 22
                    },
                ),
                (0x38941c, 0),
                (0x38c000, 1),
                (0x38c314, 0),
                (0x9114, 0xf0010),
            ]);
        }
        if platform.is_gen12() {
            d.regs.insert(0x9140, 0x000f00ff); // no physical media engines
        }
        // xe_guc_pc.c fused RPn/RPe/RP0: 300/1500/3000 MHz.
        d.regs.insert(0x138000, (18 << 16) | 180);
        d.regs.insert(0x13800c, 90);
        d.regs.insert(0x145998, (6 << 16) | 60);
        d.regs.insert(0x145ef0, 30 << 8);
        d.regs.insert(
            0xd8c,
            if platform.is_gen12() {
                u32::MAX // pre-GMD hardware must never read this absent register
            } else if matches!(platform, GtPlatform::NovaLakeS | GtPlatform::WildcatLake) {
                (30 << 22) | (3 << 14)
            } else if platform.is_ptl() {
                30 << 22
            } else if platform.is_lnl() {
                (20 << 22) | (4 << 14)
            } else if platform == GtPlatform::Battlemage {
                (20 << 22) | (1 << 14)
            } else {
                (12 << 22) | (70 << 14)
            },
        );
    }
    let mut boot = stage(window.clone(), arena.clone(), platform);
    if let Some(device_id) = device_id {
        boot.config.device_id = device_id;
    }
    boot.submission_version = (version, 0, 0);
    if platform.is_xe2() {
        boot.config.uncached_mocs = Some(3);
    }
    let gt = GuCGt::from_staged_hardware(boot).unwrap();
    (window, arena, gt)
}

// Independent source-generation discriminator for shared Xe2/Xe3 ring literals.
fn model_has_xe2_ring(gmd: u32) -> bool {
    gmd >> 22 == 20 || (gmd >> 22 == 30 && matches!((gmd >> 14) & 255, 0 | 1 | 3..=5))
}

fn lnl_progress(w: &Window) {
    if w.0.borrow().regs.get(&0x941c).is_some_and(|v| *v != 0) {
        reset_done(w);
    }
    let mut d = w.0.borrow_mut();
    let gt = d.regs[&0xa188] & 1;
    let render = d.regs[&0xa278] & 1;
    let media = d.regs[&0x38a188] & 1;
    d.regs
        .extend([(0xdfc, gt), (0xd84, render), (0x380dfc, media)]);
    if d.regs.get(&0x38941c).is_some_and(|v| *v != 0) {
        d.regs.extend([(0x38941c, 0), (0x38c000, 1), (0x38c314, 0)]);
    }
    if d.regs.get(&0xc314).is_some_and(|v| v & 1 != 0) {
        d.regs.extend([(0xc314, 0x10), (0xc000, 0x8000f000)]);
    }
}

fn hardware_discovery<M: MmioWindow + Clone>(gt: &mut GuCGt<M, Arena>, w: &Window, ack: u64) {
    if w.0
        .borrow()
        .profile
        .is_some_and(GtPlatform::is_headless_integrated)
    {
        gt.begin(0).unwrap();
        for now in 1..=8 {
            for _ in 0..4 {
                lnl_progress(w);
                let result = gt.poll(now);
                assert!(!matches!(result, Poll::Ready(Err(_))), "{result:?}");
                if gt.state() == GtState::Ready {
                    break;
                }
            }
            if gt.state() == GtState::Ready {
                break;
            }
        }
        assert_eq!(gt.state(), GtState::Ready);
        gt.begin_hwconfig(9).unwrap();
        let xe3 = w.0.borrow().profile.is_some_and(GtPlatform::is_xe3_lpg);
        w.0.borrow_mut()
            .regs
            .insert(0x190240, if xe3 { 0xf0000018 } else { 0xf000000c });
        assert!(gt.poll(10).is_pending());
        hwconfig_device_write(
            w,
            if xe3 {
                &[1, 1, 12, 70, 1, 96]
            } else {
                &[7, 1, 8]
            },
        );
        w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
        assert_eq!(gt.poll(11), Poll::Ready(Ok(GtState::Ready)));
        return;
    }
    if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        gt.begin(0).unwrap();
        gen12_until(gt, w, 10_000, GtState::Ready);
        if gt.has_hwconfig() {
            gt.begin_hwconfig(1_000_000).unwrap();
            w.0.borrow_mut().regs.insert(0x190240, 0xf000000c);
            assert!(gt.poll(1_010_000).is_pending());
            hwconfig_device_write(w, &[7, 1, 8]);
            w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
            assert_eq!(gt.poll(1_020_000), Poll::Ready(Ok(GtState::Ready)));
        }
        return;
    }
    gt.begin(0).unwrap();
    assert!(gt.poll(1).is_pending());
    w.0.borrow_mut().regs.insert(ack, 1);
    assert!(gt.poll(2).is_pending());
    assert_eq!(gt.state(), GtState::PreparingHardware);
    assert_eq!(w.0.borrow().regs.get(&0xa278), Some(&3));
    w.0.borrow_mut().regs.insert(0xd84, 1);
    assert!(gt.poll(3).is_pending());
    reset_done(w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(4).is_pending());
    assert_eq!(w.0.borrow().regs.get(&0x941c), Some(&1));
    reset_done(w);
    assert!(gt.poll(5).is_pending());
    reset_done(w);
    assert!(gt.poll(6).is_pending());
    w.0.borrow_mut().regs.insert(0xc314, 0x10);
    assert!(gt.poll(7).is_pending());
    w.0.borrow_mut().regs.insert(0xc000, 0x8000f000);
    assert_eq!(gt.poll(8), Poll::Ready(Ok(GtState::Ready)));
    if gt.has_hwconfig() {
        gt.begin_hwconfig(9).unwrap();
        w.0.borrow_mut().regs.insert(0x190240, 0xf000000c);
        assert!(gt.poll(10).is_pending());
        hwconfig_device_write(w, &[7, 1, 8]);
        w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
        assert_eq!(gt.poll(11), Poll::Ready(Ok(GtState::Ready)));
    }
}

fn gen12_progress(w: &Window) {
    if w.0
        .borrow()
        .regs
        .get(&0x941c)
        .is_some_and(|reset| *reset != 0)
    {
        reset_done(w);
    }
    let mut d = w.0.borrow_mut();
    let gt = d.regs[&0xa188] & 1;
    let render = d.regs[&0xa278] & 1;
    d.regs.insert(0x130044, gt);
    d.regs.insert(0xd84, render);
    for (request, ack, count) in [(0xa540, 0xd50, 8), (0xa560, 0xd70, 4)] {
        for instance in 0..count {
            let held = d.regs.get(&(request + instance * 4)).copied().unwrap_or(0) & 1;
            d.regs.insert(ack + instance * 4, held);
        }
    }
    if d.regs.get(&0xc314).is_some_and(|dma| dma & 1 != 0) {
        if d.regs[&0xc314] & 0x200 != 0 {
            huc_native::complete_dma(&mut d);
        } else {
            d.regs.insert(0xc314, 0x10);
            d.regs.insert(0xc000, 0x8000f000);
        }
    }
}
fn gen12_until<M: MmioWindow + Clone>(
    gt: &mut GuCGt<M, Arena>,
    w: &Window,
    start: u64,
    expected: GtState,
) -> u64 {
    for now in (start..start + 1_000_000).step_by(10_000) {
        gen12_progress(w);
        let result = gt.poll(now);
        assert!(
            !matches!(result, Poll::Ready(Err(_))),
            "Gen12 state={:?} now={now} result={result:?}",
            gt.state()
        );
        if gt.state() == expected {
            return now;
        }
    }
    panic!("Gen12 did not reach {expected:?}; state={:?}", gt.state());
}

fn smoke_hardware_topology_publication_and_card_queries() -> TestResult {
    use crate::drm_devfs_bridge::IntelGpuCard;
    use crate::intel_gpu_render::{tests::check_card_topology, DeviceInfo};
    for (platform, device, ack) in [
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0x7d55,
            0xdfc,
        ),
        (GtPlatform::Alchemist, 0x56a0, 0x130044),
        (GtPlatform::Battlemage, 0xe20b, 0xdfc),
    ] {
        let card = Arc::new(IntelGpuCard::new(
            alloc::string::String::new(),
            0x8086,
            device,
            0,
            0,
        ));
        let other = Arc::new(IntelGpuCard::new(
            alloc::string::String::new(),
            0x8086,
            device,
            0,
            0,
        ));
        let index = crate::drm_registry::register_drm_card(card.clone());
        let other_index = crate::drm_registry::register_drm_card(other.clone());
        let before = DeviceInfo::for_card(index).unwrap();
        check_card_topology(index, None, None).unwrap();
        let (w, arena, mut gt) = hardware_model(platform, ack);
        assert!(card.publish_gt_topology(&mut gt).is_err());
        hardware_discovery(&mut gt, &w, ack);
        card.publish_gt_topology(&mut gt).unwrap();
        card.publish_gt_topology(&mut gt).unwrap(); // identical resume observation
        assert!(before.topology.is_none());
        assert!(DeviceInfo::for_card(other_index)
            .unwrap()
            .topology
            .is_none());
        let snapshot = DeviceInfo::for_card(index).unwrap().topology.unwrap();
        assert_eq!((snapshot.geometry_dss(), snapshot.compute_dss()), (5, 6));

        let (w2, arena2, mut gt2) = hardware_model(platform, ack);
        w2.0.borrow_mut()
            .regs
            .extend([(0x913c, 2), (0x9144, 0), (0x9134, 3)]);
        hardware_discovery(&mut gt2, &w2, ack);
        assert_eq!(
            card.publish_gt_topology(&mut gt2),
            Err(GtError::Topology(
                crate::intel_gpu_topology::TopologyError::Unstable
            ))
        );
        other.publish_gt_topology(&mut gt2).unwrap();
        let wrong = IntelGpuCard::new(alloc::string::String::new(), 0x8086, 0xffff, 0, 0);
        assert!(wrong.publish_gt_topology(&mut gt).is_err());
        hardware_stop(&mut gt, &w, ack);
        hardware_stop(&mut gt2, &w2, ack);
        drop(gt);
        drop(gt2);
        assert_eq!(
            (arena.live_allocations(), arena2.live_allocations()),
            (0, 0)
        );
        assert_eq!((snapshot.geometry_dss(), snapshot.compute_dss()), (5, 6));

        let mut expected = if platform == GtPlatform::Battlemage {
            let mut bytes = alloc::vec![0;53];
            bytes[..16].copy_from_slice(&[0, 0, 1, 0, 32, 0, 8, 0, 1, 0, 4, 0, 5, 0, 1, 0]);
            bytes[16..24].copy_from_slice(&[1, 7, 0, 0, 0, 5, 5, 5]);
            bytes
        } else {
            let mut bytes = alloc::vec![0;85];
            bytes[..16].copy_from_slice(&[0, 0, 1, 0, 32, 0, 16, 0, 1, 0, 4, 0, 5, 0, 2, 0]);
            bytes[16..27].copy_from_slice(&[1, 7, 0, 0, 0, 0x33, 0, 0x33, 0, 0x33, 0]);
            bytes
        };
        let mut geometry = expected.clone();
        geometry[17] = 5;
        if platform == GtPlatform::Battlemage {
            geometry[22] = 0;
        } else {
            geometry[23..25].fill(0);
        }
        check_card_topology(index, Some(&expected), Some(&geometry)).unwrap();
        expected[17] = 2;
        expected[21..].fill(0);
        if platform == GtPlatform::Battlemage {
            expected[22] = 3;
        } else {
            expected[23] = 0xf;
        }
        check_card_topology(other_index, Some(&expected), Some(&expected)).unwrap();
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_topology_publication_and_card_queries
);

fn smoke_hardware_fuse_admission_before_dma_and_scheduling() -> TestResult {
    use crate::intel_gpu_topology::TopologyError;
    for fuses in [[0, 0, 1], [1, 0, 0], [1, 1, u32::MAX]] {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
        w.0.borrow_mut()
            .regs
            .extend([(0x913c, fuses[0]), (0x9144, fuses[1]), (0x9134, fuses[2])]);
        gt.begin(0).unwrap();
        w.0.borrow_mut().regs.insert(0x130044, 1);
        assert!(gt.poll(1).is_pending());
        w.0.borrow_mut().regs.insert(0xd84, 1);
        assert!(gt.poll(2).is_pending());
        reset_done(&w);
        assert!(gt.poll(3).is_pending());
        reset_done(&w);
        assert!(matches!(gt.poll(4), Poll::Ready(Err(GtError::Topology(_)))));
        assert_eq!(gt.state(), GtState::Lost);
        assert!(gt.topology().is_none());
        assert!(!w
            .0
            .borrow()
            .writes
            .iter()
            .any(|&(r, v)| (r == 0xc314 && v == 0x00110011) || r == 0x2080));
        hardware_stop(&mut gt, &w, 0x130044);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    w.0.borrow_mut().regs.insert(0x913c, 0); // valid compute-only GT
    hardware_discovery(&mut gt, &w, 0x130044);
    assert!(!gt.topology().unwrap().has_render());
    let count = arena.live_allocations();
    assert_eq!(
        gt.begin_scheduling(12),
        Err(GtError::Topology(TopologyError::NoRender))
    );
    assert_eq!(arena.live_allocations(), count);
    assert!(!w.0.borrow().writes.iter().any(|(r, _)| *r == 0x2080));
    let card = crate::drm_devfs_bridge::IntelGpuCard::new(
        alloc::string::String::new(),
        0x8086,
        0x56a0,
        0,
        0,
    );
    w.0.borrow_mut().regs.insert(0x130044, 0);
    assert_eq!(card.publish_gt_topology(&mut gt), Err(GtError::WakeLost));
    assert_eq!(gt.state(), GtState::Lost);
    gt.begin_stop(20).unwrap();
    w.0.borrow_mut().regs.insert(0x130044, 1);
    assert!(gt.poll(21).is_pending());
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(22).is_pending());
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(23).is_pending());
    w.0.borrow_mut().regs.insert(0x130044, 0);
    assert_eq!(gt.poll(24), Poll::Ready(Ok(GtState::Stopped)));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_fuse_admission_before_dma_and_scheduling
);

fn hardware_scheduling_reload<M: MmioWindow + Clone>(gt: &mut GuCGt<M, Arena>, w: &Window) {
    hardware_scheduling_reload_mode(gt, w, 1);
}
fn hardware_scheduling_reload_mode<M: MmioWindow + Clone>(
    gt: &mut GuCGt<M, Arena>,
    w: &Window,
    mode: u8,
) {
    if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        gt.begin_scheduling_with_ccs_mode(2_000_000, mode).unwrap();
        gen12_until(gt, w, 2_000_000, GtState::Ready);
        return;
    }
    // Firmware's old incarnation left bytes in this exact retained log BO.
    // Scheduling reload must clear them only after proving GuC reset.
    let logs = {
        let d = w.0.borrow();
        d.memory[&(d.regs[&0xc184] & !0xfff)].clone()
    };
    logs.borrow_mut().fill(0xa5a55a5a);
    let before = {
        let d = w.0.borrow();
        let ads = d.memory[&0x20001000].borrow();
        (
            d.regs[&0xc188],
            ads[0x11a4 / 4..0x11b0 / 4].to_vec(),
            ads[0x3000 / 4..0x4000 / 4].to_vec(),
        )
    };
    gt.begin_scheduling_with_ccs_mode(12, mode).unwrap();
    assert_eq!(gt.state(), GtState::PreparingScheduling);
    assert!(gt.poll(12).is_pending());
    assert_eq!(gt.state(), GtState::StartingScheduling);
    assert!(gt.poll(13).is_pending());
    reset_done(w);
    assert!(gt.poll(14).is_pending()); // stop, ADS rewrite, reset for reload
    reset_done(w);
    assert!(gt.poll(15).is_pending());
    w.0.borrow_mut().regs.insert(0xc314, 0x10);
    assert!(gt.poll(16).is_pending());
    w.0.borrow_mut().regs.insert(0xc000, 0x8000f000);
    assert_eq!(gt.poll(17), Poll::Ready(Ok(GtState::Ready)));
    assert!(
        logs.borrow().iter().all(|word| *word == 0),
        "reload retained stale firmware log bytes"
    );
    {
        let d = w.0.borrow();
        let ads = d.memory[&0x20001000].borrow();
        assert_eq!(d.regs[&0xc188], before.0);
        assert_eq!(&ads[0x11a4 / 4..0x11b0 / 4], before.1.as_slice());
        assert_eq!(&ads[0x3000 / 4..0x4000 / 4], before.2.as_slice());
        assert_eq!(ads[0], 0x20003000);
        // Source engine saves may precede HWS_PGA (e.g. BMG PSMI_CTL).
        // Check the complete sorted wire list rather than its former first
        // entry, so KLV overlap still cannot corrupt the register-save image.
        assert!(ads_registers(w, crate::intel_gpu_engine::Engine::Rcs0).contains_key(&0x2080));
    }
}

fn hardware_scheduling<M: MmioWindow + Clone>(gt: &mut GuCGt<M, Arena>, w: &Window) {
    hardware_scheduling_reload(gt, w);
    hardware_enable_ct(gt, w);
}

fn hardware_enable_ct<M: MmioWindow + Clone>(gt: &mut GuCGt<M, Arena>, w: &Window) {
    let (start, step) = if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        (3_000_000, 10_000)
    } else {
        (18, 1)
    };
    gt.begin_ct(start).unwrap();
    for tick in 1..=6 {
        w.0.borrow_mut().regs.insert(0x190240, 0xf0000001);
        assert_eq!(gt.poll(start + tick * step), Poll::Pending);
    }
    w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
    assert_eq!(
        gt.poll(start + 7 * step),
        Poll::Ready(Ok(GtState::SchedulingReady))
    );
}

fn smoke_hardware_nonpriv_profiles_before_ring_and_reload() -> TestResult {
    let mtl = GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake);
    for (platform, ack, main, release) in [
        (GtPlatform::Alchemist, 0x130044, 12, 55),
        (mtl, 0xdfc, 12, 70),
        (mtl, 0xdfc, 12, 71),
        (mtl, 0xdfc, 12, 74),
        (GtPlatform::Battlemage, 0xdfc, 20, 1),
        (GtPlatform::Battlemage, 0xdfc, 20, 2),
    ] {
        let (w, arena, mut gt) = hardware_model(platform, ack);
        w.0.borrow_mut()
            .regs
            .insert(0xd8c, (main << 22) | (release << 14) | 4);
        hardware_discovery(&mut gt, &w, ack);
        {
            let mut device = w.0.borrow_mut();
            for slot in 0..12 {
                device.regs.insert(0x24d0 + slot * 4, 0x2030);
            }
            device.writes.clear();
        }
        hardware_scheduling(&mut gt, &w);
        {
            let d = w.0.borrow();
            let policy: Vec<_> = d
                .writes
                .iter()
                .copied()
                .filter(|(reg, _)| (0x24d0..=0x24fc).contains(reg))
                .collect();
            assert_eq!(policy.len(), 15);
            for (slot, entry) in policy[..12].iter().enumerate() {
                assert_eq!(*entry, (0x24d0 + slot as u64 * 4, 0x2094));
            }
            assert_eq!(
                &policy[12..],
                &[(0x24d0, 0x1000dafc), (0x24d4, 0x1000db01), (0x24d8, 0xdb1c)]
            );
            let last = d.writes.iter().rposition(|p| p.0 == 0x24d8).unwrap();
            let enable = d.writes.iter().position(|p| p.0 == 0x2080).unwrap();
            assert!(last < enable, "RCS published before access policy");
            for (slot, expected) in [
                0x1000dafc, 0x1000db01, 0xdb1c, 0x2094, 0x2094, 0x2094, 0x2094, 0x2094, 0x2094,
                0x2094, 0x2094, 0x2094,
            ]
            .into_iter()
            .enumerate()
            {
                assert_eq!(d.regs[&(0x24d0 + slot as u64 * 4)], expected);
            }
        }
        hardware_stop(&mut gt, &w, ack);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_nonpriv_profiles_before_ring_and_reload
);

fn smoke_hardware_nonpriv_failure_blocks_reload_and_ct() -> TestResult {
    use crate::intel_gpu_gt_registers::RegisterError;
    for failure in 0..3 {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        if failure <= 1 {
            gt.begin_scheduling(12).unwrap();
            if failure == 0 {
                w.0.borrow_mut().regs.insert(0x24fc, u32::MAX);
                assert_eq!(
                    gt.poll(12),
                    Poll::Ready(Err(GtError::Registers(RegisterError::Unavailable)))
                );
                assert!(!w.0.borrow().writes.iter().any(|p| p.0 == 0x2080));
            } else {
                assert!(gt.poll(12).is_pending());
                w.0.borrow_mut().regs.insert(0x24fc, 0x2030);
                assert!(gt.poll(13).is_pending());
                reset_done(&w);
                assert!(gt.poll(14).is_pending());
                reset_done(&w);
                assert!(gt.poll(15).is_pending());
                w.0.borrow_mut().regs.insert(0xc314, 0x10);
                assert!(gt.poll(16).is_pending());
                w.0.borrow_mut().regs.insert(0xc000, 0x8000f000);
                assert_eq!(
                    gt.poll(17),
                    Poll::Ready(Err(GtError::Registers(RegisterError::Verify(0x24fc))))
                );
                assert_eq!(gt.begin_ct(18), Err(GtError::State));
            }
        } else {
            hardware_scheduling_reload(&mut gt, &w);
            gt.begin_ct(18).unwrap();
            for now in 19..25 {
                w.0.borrow_mut().regs.insert(0x190240, 0xf0000001);
                assert!(gt.poll(now).is_pending());
            }
            w.0.borrow_mut().regs.insert(0x24d0, 0xdafc); // RO became RW
            w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
            assert_eq!(
                gt.poll(25),
                Poll::Ready(Err(GtError::Registers(RegisterError::Verify(0x24d0))))
            );
        }
        assert_eq!(gt.state(), GtState::Lost);
        assert!(arena.live_allocations() > 0);
        let count = arena.live_allocations();
        assert!(gt.submit_kernel_probe(30).is_err());
        assert_eq!(arena.live_allocations(), count);
        hardware_stop(&mut gt, &w, 0xdfc);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_nonpriv_failure_blocks_reload_and_ct
);

fn smoke_hardware_nonpriv_drift_retains_jobs_until_full_reset() -> TestResult {
    use crate::intel_gpu_gt_registers::RegisterError;
    for api in 0..3 {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        hardware_scheduling(&mut gt, &w);
        let probe = gt.submit_ppgtt_probe(26).unwrap();
        let weak = probe.result.weak_objects();
        let completion = probe.completion.clone();
        drop(probe);
        let mut registered = BTreeMap::new();
        for now in 27..33 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, false);
        }
        w.0.borrow_mut().regs.insert(0x24fc, 0x20002030);
        let count = arena.live_allocations();
        let result = match api {
            0 => gt.submit_kernel_probe(33).map(|_| ()),
            1 => gt.begin_context_defaults(33).map(|_| ()),
            _ => gt.submit_ppgtt_probe(33).map(|_| ()),
        };
        assert_eq!(
            result,
            Err(GtError::Registers(RegisterError::Verify(0x24fc)))
        );
        assert_eq!(gt.state(), GtState::Lost);
        assert_eq!(arena.live_allocations(), count);
        assert_eq!(completion.result(), None);
        assert_eq!(weak[1].upgrade().unwrap().busy(), 0x10001);
        assert_eq!(
            w.0.borrow().regs[&0x24fc],
            0x20002030,
            "live policy was silently repaired"
        );
        gt.begin_stop(10_000_000_000).unwrap();
        reset_done(&w);
        w.0.borrow_mut().regs.insert(0xc314, 0);
        assert!(gt.poll(10_000_000_001).is_pending());
        assert_eq!(gt.state(), GtState::ResettingEngines);
        assert_eq!(completion.result(), None);
        assert_eq!(weak[1].upgrade().unwrap().busy(), 0x10001);
        assert!(gt.poll(10_000_000_002).is_pending());
        reset_done(&w);
        assert!(gt.poll(10_000_000_003).is_pending());
        assert_eq!(
            completion.result(),
            Some(Err(crate::intel_gpu_fence::JobError::Reset))
        );
        assert!(weak.iter().all(|object| object.upgrade().is_none()));
        w.0.borrow_mut().regs.insert(0xd84, 0);
        assert!(gt.poll(10_000_000_004).is_pending());
        w.0.borrow_mut().regs.insert(0xdfc, 0);
        assert_eq!(gt.poll(10_000_000_005), Poll::Ready(Ok(GtState::Stopped)));
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_nonpriv_drift_retains_jobs_until_full_reset
);

fn smoke_hardware_register_initialization_gates_scheduling() -> TestResult {
    use crate::intel_gpu_gt_registers::RegisterError;
    for failure in 0..4 {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        let before = arena.live_allocations();
        if failure == 0 {
            w.0.borrow_mut().regs.insert(0xd8c, (20 << 22) | (4 << 14));
            assert!(matches!(
                gt.begin_scheduling(12),
                Err(GtError::Registers(_))
            ));
            assert_eq!(gt.state(), GtState::Ready);
            assert_eq!(arena.live_allocations(), before);
        } else {
            gt.begin_scheduling(12).unwrap();
            let count = arena.live_allocations();
            assert_eq!(count, before + 6); // HWSP + golden per RCS0/BCS0/BCS8
            if failure == 1 {
                w.0.borrow_mut().regs.insert(0xe7cc, u32::MAX);
                assert_eq!(
                    gt.poll(13),
                    Poll::Ready(Err(GtError::Registers(RegisterError::Unavailable)))
                );
                assert_eq!(gt.state(), GtState::Lost);
                assert_eq!(w.0.borrow().regs[&0xfd0], 1);
                assert!(!w.0.borrow().writes.iter().any(|p| p.0 == 0xb0c8));
            } else {
                w.0.borrow_mut().regs.insert(0xfd0, 0);
                for now in 13..17 {
                    assert!(gt.poll(now).is_pending());
                }
                assert_eq!(gt.state(), GtState::PreparingScheduling);
                if failure == 2 {
                    assert_eq!(
                        gt.poll(50_000_012),
                        Poll::Ready(Err(GtError::Registers(RegisterError::Timeout)))
                    );
                    assert_eq!(gt.state(), GtState::Lost);
                }
            }
            assert_eq!(arena.live_allocations(), count);
        }
        assert!(!w.0.borrow().writes.iter().any(|p| p.0 == 0x2080));
        hardware_stop(&mut gt, &w, 0xdfc);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_register_initialization_gates_scheduling
);

fn smoke_hardware_grdom_full_cleared_before_late_poll_is_not_a_timeout() -> TestResult {
    // xe_mmio_wait32(GDRST, GRDOM_FULL, 0, 5000) reads once more after its
    // deadline: a self-cleared GRDOM_FULL first observed by a poll delayed
    // past 5 ms is success. One that never clears still fails at the bound.
    for late in [true, false] {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        hardware_scheduling(&mut gt, &w);
        gt.begin_stop(10_000_000_000).unwrap();
        assert!(gt.poll(10_000_000_001).is_pending());
        reset_done(&w);
        w.0.borrow_mut().regs.insert(0xc314, 0);
        assert!(gt.poll(10_000_000_002).is_pending());
        assert_eq!(gt.state(), GtState::ResettingEngines);
        assert_eq!(w.0.borrow().regs.get(&0x941c), Some(&1));
        let mut now = 10_000_000_002 + 5_000_000;
        if late {
            reset_done(&w);
            now += 3;
            assert!(gt.poll(now).is_pending());
        } else {
            assert!(gt.poll(now - 1).is_pending());
            assert_eq!(
                gt.poll(now),
                Poll::Ready(Err(GtError::Boot(BootError::Timeout)))
            );
            assert_eq!(gt.state(), GtState::Lost);
            // Recovery re-asserts GRDOM_FULL; only its proof retires DMA.
            now += 100;
            gt.begin_stop(now).unwrap();
            assert_eq!(gt.state(), GtState::ResettingEngines);
            reset_done(&w);
            now += 1;
            assert!(gt.poll(now).is_pending());
        }
        assert_eq!(gt.state(), GtState::ReleasingRender);
        assert!(gt.poll(now + 1).is_pending());
        w.0.borrow_mut().regs.insert(0xd84, 0);
        assert!(gt.poll(now + 2).is_pending());
        w.0.borrow_mut().regs.insert(0xdfc, 0);
        assert_eq!(gt.poll(now + 3), Poll::Ready(Ok(GtState::Stopped)));
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_grdom_full_cleared_before_late_poll_is_not_a_timeout
);

fn smoke_hardware_late_polls_after_settled_ack_reset_and_semaphore() -> TestResult {
    // __wait_for / xe_mmio_wait32's final read: HardwareInit's GT ACK
    // (50 ms) and inherited GRDOM_FULL (5 ms), and RegisterInit's steering
    // semaphore (50 ms), each settle before a poll delayed past the bound.
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    gt.begin(0).unwrap();
    w.0.borrow_mut().regs.insert(0xdfc, 1);
    assert!(gt.poll(1).is_pending());
    assert_eq!(gt.state(), GtState::PreparingHardware);
    w.0.borrow_mut().regs.insert(0xd84, 1);
    let mut now = 1 + 50_000_000 + 3;
    assert!(gt.poll(now).is_pending());
    assert_eq!(w.0.borrow().regs.get(&0x941c), Some(&8));
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    now += 1;
    assert!(gt.poll(now).is_pending());
    assert_eq!(w.0.borrow().regs.get(&0x941c), Some(&1));
    reset_done(&w);
    now += 5_000_000 + 3;
    assert!(gt.poll(now).is_pending());
    assert_eq!(gt.state(), GtState::Booting);
    reset_done(&w);
    now += 1;
    assert!(gt.poll(now).is_pending());
    w.0.borrow_mut().regs.insert(0xc314, 0x10);
    now += 1;
    assert!(gt.poll(now).is_pending());
    w.0.borrow_mut().regs.insert(0xc000, 0x8000f000);
    now += 1;
    assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::Ready)));
    if gt.has_hwconfig() {
        gt.begin_hwconfig(now + 1).unwrap();
        w.0.borrow_mut().regs.insert(0x190240, 0xf000000c);
        assert!(gt.poll(now + 2).is_pending());
        hwconfig_device_write(&w, &[7, 1, 8]);
        w.0.borrow_mut().regs.insert(0x190240, 0xf0000000);
        assert_eq!(gt.poll(now + 3), Poll::Ready(Ok(GtState::Ready)));
        now += 3;
    }
    now += 1;
    let start = now;
    gt.begin_scheduling(start).unwrap();
    w.0.borrow_mut().regs.insert(0xfd0, 0);
    assert!(gt.poll(start + 1).is_pending());
    assert_eq!(gt.state(), GtState::PreparingScheduling);
    w.0.borrow_mut().regs.insert(0xfd0, 1);
    now = start + 50_000_000 + 3;
    assert!(gt.poll(now).is_pending());
    assert_eq!(gt.state(), GtState::StartingScheduling);
    // The scheduling reload then completes under its own fresh bounds.
    assert!(gt.poll(now + 1).is_pending());
    reset_done(&w);
    assert!(gt.poll(now + 2).is_pending());
    reset_done(&w);
    assert!(gt.poll(now + 3).is_pending());
    w.0.borrow_mut().regs.insert(0xc314, 0x10);
    assert!(gt.poll(now + 4).is_pending());
    w.0.borrow_mut().regs.insert(0xc000, 0x8000f000);
    assert_eq!(gt.poll(now + 5), Poll::Ready(Ok(GtState::Ready)));
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_late_polls_after_settled_ack_reset_and_semaphore
);

fn smoke_hardware_workaround_ip_change_blocks_reload() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    hardware_discovery(&mut gt, &w, 0xdfc);
    w.0.borrow_mut().regs.insert(0xd8c, (20 << 22) | (2 << 14));
    gt.begin_scheduling(12).unwrap();
    assert!(gt.poll(12).is_pending());
    assert!(gt.poll(13).is_pending());
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    let count = arena.live_allocations();
    assert_eq!(
        gt.poll(14),
        Poll::Ready(Err(GtError::Boot(BootError::Device)))
    );
    assert_eq!(gt.state(), GtState::Lost);
    assert_eq!(arena.live_allocations(), count);
    assert_eq!(
        w.0.borrow()
            .writes
            .iter()
            .filter(|p| **p == (0xc314, 0x00110011))
            .count(),
        1
    );
    hardware_stop(&mut gt, &w, 0xdfc);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_workaround_ip_change_blocks_reload
);

fn smoke_hardware_slpc_gucrc_and_optional_failures() -> TestResult {
    use crate::intel_gpu_guc_sched::SlpcState;
    for mode in 0..4 {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        hardware_scheduling(&mut gt, &w);
        SLPC_FIXTURE_MODE.store(mode, core::sync::atomic::Ordering::Relaxed);
        let before = arena.live_allocations();
        gt.begin_slpc(30).unwrap();
        assert!(matches!(gt.slpc(), SlpcState::Resetting { .. }));
        assert!(gt.begin_slpc(30).is_err(), "SLPC started twice");
        assert_eq!(arena.live_allocations(), before + 1);
        let mut registered = BTreeMap::new();
        let mut gucrc = 0;
        for now in 31..55 {
            gucrc += service_contexts(&w, &mut registered, true)
                .iter()
                .filter(|action| **action == 0x3004)
                .count();
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        }
        if mode == 3 {
            assert!(matches!(gt.slpc(), SlpcState::Resetting { .. }));
            assert_eq!(
                gt.poll(30 + 1_005_000_000),
                Poll::Ready(Ok(GtState::SchedulingReady))
            );
        }
        gucrc += service_contexts(&w, &mut registered, true)
            .iter()
            .filter(|action| **action == 0x3004)
            .count();
        let expected = if mode == 0 {
            SlpcState::Running
        } else {
            SlpcState::Unavailable
        };
        assert_eq!(gt.slpc(), expected);
        assert_eq!(gucrc, usize::from(mode == 0));
        // An optional power component never closes scheduling.
        assert!(gt.submit_kernel_probe(2_000_000_000).is_ok());
        hardware_stop(&mut gt, &w, 0xdfc);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    SLPC_FIXTURE_MODE.store(0, core::sync::atomic::Ordering::Relaxed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_slpc_gucrc_and_optional_failures
);

fn hardware_stop(gt: &mut GuCGt<Window, Arena>, w: &Window, ack: u64) {
    if w.0
        .borrow()
        .profile
        .is_some_and(GtPlatform::is_headless_integrated)
    {
        gt.begin_stop(100_000_000).unwrap();
        for now in 100_000_001..100_000_200 {
            lnl_progress(w);
            let r = gt.poll(now);
            assert!(!matches!(r, Poll::Ready(Err(_))), "{r:?}");
            if gt.state() == GtState::Stopped {
                return;
            }
        }
        panic!("LNL stop did not retire media wake");
    }
    gt.begin_stop(10_000_000_000).unwrap();
    if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        gen12_until(gt, w, 10_000_010_000, GtState::Stopped);
        return;
    }
    assert!(gt.poll(10_000_000_001).is_pending());
    reset_done(w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(10_000_000_002).is_pending());
    if gt.state() == GtState::ResettingEngines {
        assert_eq!(w.0.borrow().regs.get(&0x941c), Some(&1));
        assert!(gt.poll(10_000_000_003).is_pending());
        reset_done(w);
        assert!(gt.poll(10_000_000_004).is_pending());
    }
    assert_eq!(gt.state(), GtState::ReleasingRender);
    assert_eq!(w.0.borrow().regs.get(&0xa278), Some(&2));
    assert!(gt.poll(10_000_000_005).is_pending());
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(10_000_000_006).is_pending());
    w.0.borrow_mut().regs.insert(ack, 0);
    assert_eq!(gt.poll(10_000_000_007), Poll::Ready(Ok(GtState::Stopped)));
}

fn ct_memory(w: &Window) -> Words {
    w.0.borrow()
        .memory
        .values()
        .find(|b| b.borrow().len() == 6144)
        .expect("CT")
        .clone()
}
fn event(memory: &Words, action: u32, payload: &[u32]) {
    let mut words = memory.borrow_mut();
    let tail = words[513];
    words[2048 + (tail & 4095) as usize] = 1 + payload.len() as u32;
    words[2048 + ((tail + 1) & 4095) as usize] = 0x90000000 | action;
    for (i, word) in payload.iter().enumerate() {
        words[2048 + ((tail + 2 + i as u32) & 4095) as usize] = *word;
    }
    words[513] = (tail + 2 + payload.len() as u32) & 4095;
}
/// GuC SLPC model: 0 publishes RUNNING, 1 ERROR, 2 a RESPONSE_FAILURE to
/// the reset request, 3 never answers. 11 refuses only the media GuC's
/// SLPC_PARAM_STRATEGIES.
static SLPC_FIXTURE_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn failure_response(memory: &Words, fence: u16) {
    let mut words = memory.borrow_mut();
    let tail = words[513];
    words[2048 + (tail & 4095) as usize] = 1 | u32::from(fence) << 16;
    words[2048 + ((tail + 1) & 4095) as usize] = 0xe000_0030; // GuC FAILURE
    words[513] = (tail + 2) & 4095;
}

fn service_contexts(w: &Window, registered: &mut BTreeMap<u32, u32>, execute: bool) -> Vec<u16> {
    let memory = ct_memory(w);
    let mut requests = Vec::new();
    {
        let mut words = memory.borrow_mut();
        let mut head = words[0];
        let tail = words[1];
        while head != tail {
            let count = words[1024 + head as usize] & 0xff;
            let mut request = Vec::new();
            for i in 1..=count {
                request.push(words[1024 + ((head + i) & 1023) as usize]);
            }
            let control_fence = (words[1024 + head as usize] >> 16) as u16;
            assert_eq!(
                request[0] >> 28,
                if matches!(request[0] as u16, 0x40 | 0x302 | 0x4000)
                    || (request[0] as u16 == 0x3003 && request[1] != 2)
                {
                    0
                } else {
                    2
                }
            );
            requests.push((control_fence, request));
            head = (head + count + 1) & 1023;
        }
        words[0] = head;
    }
    let mut actions = Vec::new();
    for (control_fence, request) in requests {
        let action = request[0] as u16;
        actions.push(action);
        if matches!(action, 0x3003 | 0x3004) {
            w.0.borrow_mut().slpc_h2g.push(request.clone());
        }
        match action {
            0x7000 if request.len() == 7 => {
                // send_tlb_inval_ppgtt: XE_GUC_TLB_INVAL_PAGE_SELECTIVE,
                // heavy, with the cache flush, by ASID.
                assert_eq!(request[2], 0x80000001);
                w.0.borrow_mut().fault_h2g.push(request.clone());
                event(&memory, 0x7001, &[request[1]]);
            }
            0x7000 => {
                assert_eq!(request.len(), 3);
                assert_eq!(request[2], 0x80000003);
                event(&memory, 0x7001, &[request[1]]);
            }
            0x6003 => {
                // guc_ack_fault: PAGE_FAULT_RES_DESC, no G2H reply.
                assert_eq!(request.len(), 3);
                w.0.borrow_mut().fault_h2g.push(request.clone());
            }
            0x4502 => {
                // GUC_RENDER/BLITTER/COMPUTE_CLASS for the admitted engines;
                // physical BCS0/BCS8 share BLITTER with logical COPY0/COPY1.
                // GUC_GSC_OTHER_CLASS (5) only for the media GT's GSCCS0.
                assert!(matches!(request[3], 0..=5));
                assert_eq!(
                    &request[1..10],
                    &[1, request[2], request[3], request[4], 0, 0, 0, 0, 0]
                );
                assert_eq!(request.len(), 12);
                assert!(matches!(request[10] & 0xfff, 0x19 | 0x119));
                let image = w.0.borrow().memory[&(request[10] & !0xfff)].clone();
                assert_eq!(image.borrow()[1024 + 0x33] != 0, request[10] & 0x100 != 0);
                let logical = request[4].trailing_zeros() as usize;
                assert_ne!(request[4], 0);
                assert!(
                    request[4]
                        < 1 << if request[3] == 1 {
                            8
                        } else if request[3] == 2 || request[3] == 4 {
                            4
                        } else if request[3] == 5 {
                            1
                        } else {
                            2
                        }
                );
                let physical = {
                    let d = w.0.borrow();
                    let ads = d.memory[&0x20001000].borrow();
                    (ads[(0x123c + request[3] as usize * 32 + logical / 4 * 4) / 4]
                        >> (logical % 4 * 8))
                        & 255
                };
                let base = model_engine_base(request[3], physical) + 0x244;
                assert_eq!(image.borrow()[1024 + 2], base);
                assert_eq!(
                    request[11],
                    if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
                        // Source LRC_ENGINE_CLASS and LRC_ENGINE_INSTANCE
                        // occupy descriptor bits63:61 and53:48. The ADS map
                        // above independently identifies the physical lane.
                        (request[3] << 29) | (physical << 16)
                    } else {
                        0
                    }
                );
                if request[4].count_ones() > 1 {
                    assert!(w
                        .0
                        .borrow_mut()
                        .virtual_contexts
                        .insert(request[10] & !0xfff, (request[3], request[4]),)
                        .is_none());
                }
                assert!(registered
                    .insert(request[2], request[10] & !0xfff)
                    .is_none());
            }
            0x4601 => {
                // Independent width-parametric MULTI_LRC wire vector.
                let width = request[10] as usize;
                assert!((2..=4).contains(&width));
                assert_eq!(request.len(), 11 + width * 2);
                assert_eq!(request[1], 1);
                assert!(matches!(request[3], 3 | 4));
                assert!(request[4] != 0 && request[4] << (width - 1) < 16);
                assert_eq!([request[6], request[8]], [0; 2]);
                assert_eq!([request[7], request[9]], [request[5] + 1024, 1024]);
                let images: Vec<_> = request[11..]
                    .chunks_exact(2)
                    .map(|descriptor| {
                        assert_eq!((descriptor[0] & 0xfff, descriptor[1]), (0x119, 0));
                        descriptor[0] & !0xfff
                    })
                    .collect();
                {
                    let d = w.0.borrow();
                    assert!(d.synced.contains(&request[5]));
                    let scratch = d.memory[&request[5]].borrow();
                    assert_eq!(&scratch[..4], &[0, (width as u32 + 3) * 4, 0, 1]);
                    assert!(scratch[4..256].iter().all(|word| *word == 0));
                    let ads = d.memory[&0x20001000].borrow();
                    let first_logical = request[4].trailing_zeros() as usize;
                    for (lane, base) in images.iter().copied().enumerate() {
                        let image = d.memory[&base].borrow();
                        let logical = first_logical + lane;
                        let physical = (ads
                            [(0x123c + request[3] as usize * 32 + logical / 4 * 4) / 4]
                            >> (logical % 4 * 8))
                            & 255;
                        let bank = if request[3] == 3 {
                            match physical {
                                0 => 0x22000,
                                8 => 0x3ee000,
                                _ => panic!("COPY physical"),
                            }
                        } else {
                            [0x1a000, 0x1c000, 0x1e000, 0x26000][physical as usize]
                        };
                        assert_eq!(image[1026], bank + 0x244);
                        assert_ne!(image[1024 + 0x33], 0);
                        assert!(registered.insert(request[2] + lane as u32, base).is_none());
                    }
                }
                if request[4].count_ones() > 1 {
                    let mut d = w.0.borrow_mut();
                    for (lane, base) in images.iter().copied().enumerate() {
                        assert!(d
                            .virtual_contexts
                            .insert(base, (request[3], request[4] << lane))
                            .is_none());
                    }
                }
                assert!(w
                    .0
                    .borrow_mut()
                    .parallel_contexts
                    .insert(
                        request[2],
                        ParallelContext {
                            images,
                            scratch: request[5],
                            enabled: false,
                        }
                    )
                    .is_none());
            }
            0x1000 => {
                assert_eq!(request.len(), 2);
                let id = request[1];
                let group = w.0.borrow().parallel_contexts[&id].clone();
                assert!(group.enabled);
                let width = group.images.len();
                let lanes = {
                    let d = w.0.borrow();
                    let scratch = d.memory[&group.scratch].borrow();
                    assert_eq!(&scratch[..4], &[0, (width as u32 + 3) * 4, 0, 1]);
                    let parent = d.memory[&group.images[0]].borrow();
                    assert_eq!(
                        &scratch[256..260],
                        &[
                            ((width as u32 + 2) << 16) | 5,
                            group.images[0] | 0x119,
                            id | (parent[1024 + 7] / 8) << 18,
                            0,
                        ]
                    );
                    for (index, base) in group.images.iter().enumerate().skip(1) {
                        let child = d.memory[base].borrow();
                        assert_eq!(scratch[259 + index], child[1024 + 7] / 8);
                    }
                    d.parallel_lanes.unwrap_or((1 << width) - 1)
                };
                w.0.borrow().memory[&group.scratch].borrow_mut()[0] = (width as u32 + 3) * 4;
                if execute {
                    for (lane, base) in group.images.iter().copied().enumerate() {
                        if lanes & (1 << lane) != 0 {
                            execute_parallel_lane(w, id, base);
                        }
                    }
                }
            }
            0x100b if request.len() == 4 => {
                // __guc_context_set_prio: SCHEDULING_PRIORITY alone, for a
                // registered context, in the userspace HIGH1..NORMAL3 range.
                assert_eq!(request[2], 0x20030001);
                assert!((1..=3).contains(&request[3]));
                assert!(registered.contains_key(&request[1]));
                w.0.borrow_mut()
                    .priority_updates
                    .push((request[1], request[3]));
            }
            0x100b => {
                // User HIGH1, KMD_NORMAL2 and NORMAL3; KMD_HIGH0 remains
                // unavailable to the native userspace queue profile.
                assert!((1..=3).contains(&request[3]));
                // EXECUTION_QUANTUM: exec_queue_set_timeslice's 1..10000000 us.
                assert!((1..=10_000_000).contains(&request[5]));
                assert_eq!(request.len(), 10);
                // xe_hw_engine.c raises class OTHER's preempt timeout to at
                // least 600 ms; every other class keeps NARF's 500 ms.
                let gsc = registered
                    .get(&request[1])
                    .is_some_and(|base| w.0.borrow().memory[base].borrow()[1024 + 2] == 0x11a244);
                assert_eq!(
                    [request[2], request[4], request[6], request[7], request[8]],
                    [
                        0x20030001,
                        0x20010001,
                        0x20020001,
                        if gsc { 600_000 } else { 500_000 },
                        0x20050001
                    ]
                );
                assert!(matches!(request[9], 0 | 0x10000000));
            }
            0x1001 => {
                let id = request[1];
                let base = registered[&id];
                let first = w.0.borrow().memory[&base].borrow()[1024 + 2];
                let parallel = w.0.borrow().parallel_contexts.contains_key(&id);
                if parallel {
                    w.0.borrow_mut()
                        .parallel_contexts
                        .get_mut(&id)
                        .unwrap()
                        .enabled = request[2] == 1;
                    // Linux aliases every group ID for scheduler replies.
                    let d = w.0.borrow();
                    let reply = id
                        + d.parallel_reply_lane
                            .unwrap_or(u32::from(d.parallel_reply_child));
                    assert!(reply < id + d.parallel_contexts[&id].images.len() as u32);
                    drop(d);
                    event(&memory, 0x1002, &[reply, request[2]]);
                    continue;
                }
                if request[2] == 1 && execute {
                    execute_gen12_restore(w, base, true);
                    execute_virtual_restore(w, base, true);
                }
                if request[2] == 1
                    && execute
                    && (matches!(first, 0x22244 | 0x3ee244)
                        || (0x1c0244..=0x1f8244).contains(&first))
                {
                    execute_copy(w, base);
                } else if request[2] == 1
                    && execute
                    && matches!(first, 0x1a244 | 0x1c244 | 0x1e244 | 0x26244)
                {
                    execute_compute(w, base);
                } else if request[2] == 1 && execute {
                    let mut d = w.0.borrow_mut();
                    let gen12 = d.profile.is_some_and(GtPlatform::is_gen12);
                    let xe3 = d.profile.is_some_and(GtPlatform::is_xe3_lpg);
                    assert!(d.synced.contains(&base));
                    let image = d.memory[&base].clone();
                    let ring_base = image.borrow()[1024 + 9];
                    {
                        let data = image.borrow();
                        assert_eq!(
                            &data[1024..1031],
                            &[
                                0,
                                // First group grew by one register on both
                                // paths (issue #1821): Gen12 13 -> 14,
                                // non-Gen12 15 -> 16 (OACTXCONTROL last).
                                if gen12 { 0x1108101b } else { 0x1108101f },
                                0x2244,
                                data[1027],
                                0x2034,
                                0,
                                0x2030
                            ]
                        );
                        // A PXP RCS/CCS queue runs alone: xe_lrc_init ORs
                        // REG_MASKED_FIELD_ENABLE(CTX_CTRL_RUN_ALONE)
                        // (0x00800080) into the base value, so the registered
                        // image carries 0x00890088 (golden base 0x00090008)
                        // or 0x00890089 (template base 0x00090009).
                        assert!(matches!(
                            data[1027],
                            0x00090009 | 0x00090008 | 0x00890089 | 0x00890088
                        ));
                        assert_eq!(data[1032], 0x2038);
                        // The non-Gen12 image is cursor-based, so the extra
                        // register shifts the following groups by 2 dwords;
                        // the Gen12 image uses fixed group starts.
                        assert_eq!(data[1024 + if gen12 { 33 } else { 35 }], 0x11081011);
                        assert_eq!(data[1024 + if gen12 { 65 } else { 67 }], 0x11080001);
                        assert_eq!(data[1024 + if gen12 { 0xb9 } else { 70 }], 0x05000001);
                        // xe_lrc.c::reset_stop_ring, graphics IP >= 12.50.
                        assert_eq!(data[1024 + if gen12 { 0x61 } else { 0x71 }], 0x01000000);
                        assert_eq!(data[1024 + 0x72], if gen12 { 0x241c } else { 0 });
                    }
                    assert!(d.synced.contains(&ring_base));
                    let ring_backing = d.memory[&ring_base].clone();
                    let ring = ring_backing.borrow();
                    let tail = image.borrow()[1024 + 7];
                    let stamp = if tail == 32 {
                        ring[5]
                    } else {
                        ring[..tail as usize / 4]
                            .windows(6)
                            .find(|v| v[..4] == [0x7a000004, 0x01104080, base + 0x800, 0])
                            .expect("GGTT post-sync immediate")[4]
                    };
                    assert_ne!(stamp, 0);
                    if image.borrow()[1024 + 0x33] != 0 {
                        execute_ppgtt_probe(&d, &image.borrow(), &ring, stamp, base, false);
                    } else if tail != 32 {
                        // Hardware context-save for RING_CONTEXT_CONTROL, the
                        // image's first group address (`first`, engine base
                        // + 0x244): snapshot the live value before the ring
                        // runs, and copy it back into the image's value slot
                        // below only if the ring changed it. Other
                        // context-saved registers are not modeled.
                        let rcc_before = d.regs.get(&u64::from(first)).copied();
                        // User-context submits carry the `job_timeout::prefix`
                        // prologue ahead of the 0x04000001 ring start (8 words
                        // on render/compute, 4 on simple-ring engines);
                        // kernel rings have no prefix, so `off == 1` there
                        // and every index below is unchanged for them.
                        let prefix_len = if ring[0] == 0x12480002 {
                            if ring.len() > 4 && ring[4] == 0x10400002 {
                                8
                            } else {
                                4
                            }
                        } else {
                            0
                        };
                        let off = prefix_len + 1;
                        let (svg, used) =
                            crate::intel_gpu_context::tests::execute(&ring[off..], &mut d.regs);
                        // A privileged OA configuration job: LRI groups to
                        // source OA/NOA registers, then the owned breadcrumb.
                        let gmd = d.regs.get(&0xd8c).copied().unwrap_or(0);
                        let oa = ring[off] & 0xff00_0000 == 0x1100_0000
                            && crate::intel_gpu_oa::valid_register(
                                ((gmd >> 22) * 100 + ((gmd >> 14) & 255)) as u16,
                                ring[off + 1],
                            );
                        // A per-context OA job is likewise LRI-only: its
                        // three pairs name OACTXCONTROL, OAR/OAC_OACONTROL
                        // and RING_CONTEXT_CONTROL, in that order — header
                        // 0x1100_0005 (MI_LOAD_REGISTER_IMM for 3 registers)
                        // and the third pair's address is `first` — so it
                        // carries no state commands either.
                        let per_context = ring.len() > off + 5
                            && ring[off] == 0x1100_0005
                            && ring[off + 5] == first;
                        if oa || per_context {
                            assert!(svg.is_empty(), "OA jobs carry no state commands");
                        } else if gen12 || xe3 {
                            // Source Wa14019789679 ends at graphics20.04;
                            // neither Gen12 nor Xe3 uses this SVG seed.
                            assert!(svg.is_empty(), "Gen12/Xe3 seed has no XeHP SVG commands");
                        } else {
                            assert_eq!(svg.len(), 50);
                            assert_eq!(
                                svg[49],
                                if model_has_xe2_ring(d.regs[&0xd8c]) {
                                    0x78000002
                                } else {
                                    0x79000002
                                }
                            );
                        }
                        assert_eq!(ring[off - 1], 0x04000001);
                        assert_eq!(ring[off + used] & 0xfffffdff, 0x7a000004);
                        // Context-save: the ring ran on this context, so a
                        // RING_CONTEXT_CONTROL write it made reaches the
                        // image's value slot (image word 1027), which
                        // `ContextClaim::restore` copies into the next image
                        // and `UserJob::capture` persists as saved state.
                        if d.regs.get(&u64::from(first)).copied() != rcc_before {
                            image.borrow_mut()[1027] = d.regs[&u64::from(first)];
                        }
                        // Opaque device-saved state, outside the hand-written
                        // register restore groups. The driver must copy it.
                        image.borrow_mut()[0x2000 / 4] = 0xc01dcafe;
                        image.borrow_mut()[0x2004 / 4] = d.regs[&if gen12 {
                            0x7018
                        } else if xe3 {
                            // Xe3 has no legacy 0x7044 workaround. Its
                            // common seed resets this actual RCS selector.
                            0x20cc
                        } else {
                            0x7044
                        }];
                        // Fixture-only opaque save area, not a claimed hardware
                        // SVG layout. Capture proves every header reaches clones.
                        if !gen12 && !xe3 && !oa && !per_context {
                            image.borrow_mut()[0x2100 / 4..0x2100 / 4 + 50].copy_from_slice(&svg);
                        }
                    } else {
                        assert_eq!(
                            &ring[..8],
                            &[
                                0x04000001,
                                0,
                                0x10400002,
                                base + 0x800,
                                0,
                                stamp,
                                0x01000000,
                                0
                            ]
                        );
                        assert_eq!(tail, 32);
                    }
                    image.borrow_mut()[0x800 / 4] = stamp;
                    image.borrow_mut()[1024 + 5] = tail;
                }
                event(&memory, 0x1002, &[id, request[2]]);
            }
            0x4503 => {
                let base = registered.remove(&request[1]).expect("registered identity");
                w.0.borrow_mut().virtual_contexts.remove(&base);
                let group = w.0.borrow_mut().parallel_contexts.remove(&request[1]);
                if let Some(group) = &group {
                    assert!(!group.enabled);
                    for (index, base) in group.images.iter().enumerate().skip(1) {
                        assert_eq!(registered.remove(&(request[1] + index as u32)), Some(*base));
                        w.0.borrow_mut().virtual_contexts.remove(base);
                    }
                }
                let d = w.0.borrow();
                let lane = if group.is_some() {
                    d.parallel_reply_lane
                        .unwrap_or(u32::from(d.parallel_reply_child))
                } else {
                    0
                };
                drop(d);
                event(&memory, 0x4600, &[request[1] + lane]);
            }
            // GuC error capture: LOG_BUFFER_FILE_FLUSH_COMPLETE(STATE_CAPTURE).
            0x30 if request.get(1) == Some(&2) => {
                w.0.borrow_mut()
                    .stream_controls
                    .push((0x30, control_fence, 2))
            }
            0x40 | 0x302 | 0x30 => bcs8::stream_hw::service(w, &memory, control_fence, &request),
            0x4000 => huc_native::service_auth(w, &memory, control_fence, &request),
            0x3003 => service_slpc(w, &memory, control_fence, &request),
            // GUCRC_FIRMWARE_CONTROL; only the media GuC's stop hands RC6
            // back with GUCRC_HOST_CONTROL (xe_guc_pc_gucrc_disable).
            0x3004 if w.0.borrow().media_tlb.is_some() => {
                assert!(matches!(&request[1..], [0] | [1]))
            }
            0x3004 => assert_eq!(&request[1..], &[1]),
            _ => panic!("unexpected action {action:x}"),
        }
    }
    actions
}

// Hardware executes each private lane independently after GuC consumes the
// shared WQ. Tests may withhold one lane without forging parent completion.
fn execute_parallel_lane(w: &Window, id: u32, base: u32) {
    let group = w.0.borrow().parallel_contexts[&id].clone();
    let image = w.0.borrow().memory[&base].clone();
    let (first, tail, ring) = {
        let words = image.borrow();
        (
            words[1026],
            words[1031],
            w.0.borrow().memory[&words[1033]].clone(),
        )
    };
    let split = ring.borrow()[..tail as usize / 4]
        .iter()
        .position(|word| *word == 0x0e40c002);
    if image.borrow()[0x800 / 4] == 0 {
        // Hardware can stop at a semaphore, after executing the complete
        // payload and its first flush/breadcrumb. Decode that prefix through
        // the unchanged class model; no child completion is synthesized.
        if let Some(split) = split {
            assert_eq!(base, group.images[0]);
            image.borrow_mut()[1031] = split as u32 * 4;
        }
        w.0.borrow_mut().parallel_starts.push((id, base));
        execute_parallel_restore(w, id, base, true);
        if matches!(first, 0x22244 | 0x3ee244) {
            execute_copy(w, base);
        } else {
            execute_compute(w, base);
        }
        image.borrow_mut()[1031] = tail;
    }
    execute_parallel_join(w, id);
}

fn execute_parallel_restore(w: &Window, id: u32, base: u32, start: bool) {
    let old = w.0.borrow().virtual_pick;
    let lane = w.0.borrow().parallel_contexts[&id]
        .images
        .iter()
        .position(|image| *image == base)
        .unwrap();
    if let Some(first) = old {
        w.0.borrow_mut().virtual_pick = Some(first + lane as u32);
    }
    execute_virtual_restore(w, base, start);
    w.0.borrow_mut().virtual_pick = old;
}

fn execute_parallel_join(w: &Window, id: u32) {
    let d = w.0.borrow();
    let group = d.parallel_contexts[&id].clone();
    let image = d.memory[&group.images[0]].clone();
    let image_words = image.borrow();
    let tail = image_words[1031];
    let ring = d.memory[&image_words[1033]].borrow();
    let words = &ring[..tail as usize / 4];
    let Some(start) = words.iter().position(|word| *word == 0x0e40c002) else {
        return;
    };
    let scratch = d.memory[&group.scratch].clone();
    if scratch.borrow()[128 / 4] != 0 || image_words[0x800 / 4] == 0 {
        return;
    }
    let stamp = image_words[0x800 / 4];
    let mut i = start;
    for child in &group.images[1..] {
        assert_eq!(&words[i..i + 4], &[0x0e40c002, stamp, child + 0x800, 0]);
        if d.memory[child].borrow()[0x800 / 4] != stamp {
            drop(image_words);
            image.borrow_mut()[1029] = i as u32 * 4;
            return;
        }
        i += 4;
    }
    if d.parallel_join_hold {
        return;
    }
    assert_eq!(words[i], 0x04000000);
    i += 1;
    let copy = matches!(image_words[1026], 0x22244 | 0x3ee244);
    if copy {
        assert_eq!(&words[i..i + 4], &[0x13000002, 0, 0, 0]);
        i += 4;
    }
    assert_eq!(words[i], 0x10200003);
    let address = u64::from(words[i + 1]) | u64::from(words[i + 2]) << 32;
    let value = u64::from(words[i + 3]) | u64::from(words[i + 4]) << 32;
    let root = u64::from(image_words[1073]) << 32 | u64::from(image_words[1075]);
    i += 5;
    if copy {
        assert_eq!(
            &words[i..i + 4],
            &[0x13004002, (group.scratch + 128) | 4, 0, stamp]
        );
        i += 4;
    } else {
        assert_eq!(
            &words[i..i + 7],
            &[0, 0x7a000004, 0x01104080, group.scratch + 128, 0, stamp, 0]
        );
        i += 7;
    }
    assert_eq!(&words[i..i + 3], &[0x01000000, 0x04000001, 0x02800000]);
    assert!(words[i + 3..].iter().all(|word| *word == 0));
    let mut page = root & 0x0000_3fff_ffff_f000;
    assert_eq!(address & 7, 0);
    for &shift in fixture_page_shifts(d.profile) {
        let table = narf_memory::PhysAddr::new(page).kernel_ptr::<u64>();
        // SAFETY: real resident production PPGTT pages remain owned by the
        // group; this independent decoder never dereferences user pointers.
        let entry =
            unsafe { core::ptr::read_volatile(table.add(((address >> shift) & 511) as usize)) };
        assert_eq!(entry & 3, 3, "user fence requires a present writable leaf");
        page = entry & 0x0000_3fff_ffff_f000;
        if shift == 12 && entry & (1 << 11) != 0 {
            let cpu = FIXTURE_VRAM.load(core::sync::atomic::Ordering::Relaxed);
            assert_ne!(cpu, 0);
            page += cpu;
        }
    }
    let target = narf_memory::PhysAddr::new(page | (address & 4095)).kernel_mut_ptr::<u64>();
    // SAFETY: the walk above proved one aligned owned writable qword. The
    // single GPU store follows every independently fetched child semaphore.
    unsafe { core::ptr::write_volatile(target, value) };
    scratch.borrow_mut()[128 / 4] = stamp;
    drop(image_words);
    image.borrow_mut()[1029] = tail;
    drop(ring);
    drop(d);
    w.0.borrow_mut()
        .parallel_join_stores
        .push((id, address, value));
}

// Independent GuC choice plus hardware restore execution. The production
// driver supplies only the logical mask; the model chooses the last allowed
// engine by default, deliberately different from the first LRC template.
fn execute_virtual_restore(w: &Window, base: u32, start_ring: bool) {
    if w.0.borrow().profile.is_some_and(GtPlatform::is_gen12) {
        return;
    }
    let mut d = w.0.borrow_mut();
    let Some(&(class, mask)) = d.virtual_contexts.get(&base) else {
        return;
    };
    let logical = d.virtual_pick.unwrap_or(31 - mask.leading_zeros());
    assert_ne!(
        mask & (1 << logical),
        0,
        "GuC choice outside registered mask"
    );
    let physical = if class == 3 {
        assert!(logical <= 1);
        logical * 8
    } else {
        assert_eq!(class, 4);
        let ads = d.memory[&0x20001000].borrow();
        (ads[(0x123c + 128 + logical as usize / 4 * 4) / 4] >> (logical % 4 * 8)) & 255
    };
    let receipt = physical << 4 | if class == 4 { 5 } else { 3 };
    let image = d.memory[&base].clone();
    let mut image = image.borrow_mut();
    assert_eq!(image[1024 + 0x13], base + 0x901);
    assert_eq!(
        &image[0x900 / 4..0x920 / 4],
        &[
            0x12480002,
            0x8c,
            base + 0x818,
            0,
            0x10400002,
            base + 0x108c,
            0,
            1,
        ]
    );
    if model_has_xe2_ring(d.regs[&0xd8c]) {
        assert_eq!(
            &image[0x920 / 4..0x934 / 4],
            &[0x10400002, base + 0x1094, 0, 0, 0x05000000,]
        );
    } else {
        assert_eq!(image[0x920 / 4], 0x05000000);
    }
    image[0x818 / 4] = receipt;
    image[0x108c / 4] = 1;
    if start_ring {
        let ring = d.memory[&image[1024 + 9]].borrow();
        assert_eq!(&ring[..4], &[0x12480002, 0x3a8, base + 0x810, 0]);
        let (address, stamp) = if class == 3 {
            assert_eq!(ring[6], 0x13044002);
            (ring[7] & !7, ring[9])
        } else {
            assert_eq!(ring[4], 0x10400002);
            (ring[5], ring[7])
        };
        assert_eq!(address, base + 0x808);
        assert_ne!(stamp, 0);
        image[0x808 / 4] = stamp;
        image[0x810 / 4] = 0;
    }
    let engine_base = if class == 3 {
        if physical == 8 {
            0x3ee000
        } else {
            0x22000
        }
    } else {
        [0x1a000, 0x1c000, 0x1e000, 0x26000][physical as usize]
    };
    d.regs.insert(engine_base + 0x240, base);
    d.regs.insert(engine_base + 0x3a8, 1_000_000);
    d.virtual_restores.push((base, receipt));
}

// Execute the independently decoded Gen12 timestamp/post/mid-restore WAs.
// Their sources/targets are the retained private ring and saved image only.
fn model_engine_base(class: u32, physical: u32) -> u32 {
    match class {
        0 => {
            assert_eq!(physical, 0);
            0x2000
        }
        1 => [
            0x1c0000, 0x1c4000, 0x1d0000, 0x1d4000, 0x1e0000, 0x1e4000, 0x1f0000, 0x1f4000,
        ][physical as usize],
        2 => [0x1c8000, 0x1d8000, 0x1e8000, 0x1f8000][physical as usize],
        3 => match physical {
            0 => 0x22000,
            8 => 0x3ee000,
            _ => panic!("COPY physical"),
        },
        4 => [0x1a000, 0x1c000, 0x1e000, 0x26000][physical as usize],
        5 => {
            assert_eq!(physical, 6, "OTHER_GSC_INSTANCE");
            0x11a000
        }
        _ => panic!("class"),
    }
}
fn execute_gen12_restore(w: &Window, base: u32, start_ring: bool) {
    let mut d = w.0.borrow_mut();
    if !d.profile.is_some_and(GtPlatform::is_gen12) {
        return;
    }
    let image = d.memory[&base].clone();
    let mut image = image.borrow_mut();
    let render = image[1026] == 0x2244;
    let mut engine = image[1026] - 0x244;
    let ring_base = image[1024 + 9];
    assert!(d.synced.contains(&base) && d.synced.contains(&ring_base));
    let ring = d.memory[&ring_base].borrow().clone();
    assert!(image[1024 + 7] <= 4096);
    assert_eq!(image[1024 + 0x13], (ring_base + 4096) | 1);
    let timestamp = [
        0x14e80002,
        0x3a8,
        base + 0x108c,
        0,
        0x14e80002,
        0x3a8,
        base + 0x108c,
        0,
        0x14c80002,
        0x3a8,
        base + 0x108c,
        0,
    ];
    assert_eq!(&ring[1024..1036], &timestamp);
    let old_timestamp = image[0x108c / 4];
    let mut cursor = 1036;
    if render {
        assert_eq!(&ring[cursor..cursor + 3], &[0x11000001, 0xd8, 0x00400040]);
        cursor += 3;
        assert_eq!(image[1024 + 0x15], (ring_base + 4224) | 1);
        assert_eq!(&ring[1056..1068], &timestamp);
        assert_eq!(&ring[1068..1072], &[0; 4]);
        let old = *d.regs.get(&0x20d8).unwrap_or(&0);
        d.regs.insert(0x20d8, old | 0x40);
    } else {
        assert_eq!(image[1024 + 0x15], 0);
    }
    if let Some(&(class, mask)) = d.virtual_contexts.get(&base) {
        let logical = d.virtual_pick.unwrap_or(31 - mask.leading_zeros());
        assert_ne!(mask & (1 << logical), 0);
        let physical = {
            let ads = d.memory[&0x20001000].borrow();
            (ads[(0x123c + class as usize * 32 + logical as usize / 4 * 4) / 4]
                >> (logical % 4 * 8))
                & 255
        };
        assert_eq!(
            &ring[cursor..cursor + 4],
            &[0x12480002, 0x8c, base + 0x818, 0]
        );
        cursor += 4;
        image[0x818 / 4] = physical << 4 | class;
        engine = model_engine_base(class, physical);
        d.virtual_restores.push((base, physical << 4 | class));
    }
    let user = ring[cursor] == 0x10400002;
    if user {
        assert_eq!(
            &ring[cursor..cursor + 4],
            &[0x10400002, base + 0x108c, 0, 1]
        );
        cursor += 4;
        image[0x108c / 4] = 1;
    }
    assert_eq!(ring[cursor], 0x05000000);
    if start_ring && user {
        assert_eq!(&ring[..4], &[0x12480002, 0x3a8, base + 0x810, 0]);
        image[0x810 / 4] = old_timestamp;
        let stamp = if render {
            assert_eq!(&ring[4..7], &[0x10400002, base + 0x808, 0]);
            ring[7]
        } else {
            let aux = if engine >= 0x1c0000 { 4 } else { 0 };
            assert_eq!(ring[6 + aux], 0x13044002);
            ring[9 + aux]
        };
        image[0x808 / 4] = stamp;
    }
    d.regs.insert(u64::from(engine) + 0x240, base);
    d.regs.insert(u64::from(engine) + 0x3a8, old_timestamp);
    d.gen12_restores
        .push((base, image[1024 + 0x13], image[1024 + 0x15]));
}

// Independent BCS0 model from Linux xe_lrc.c {gen12_xcs,xe2_bcs}_offsets,
// xe_ring_ops.c::__emit_job_gen12_simple and xe_gt.c::emit_wa_job literals.
fn execute_copy(w: &Window, base: u32) {
    let mut d = w.0.borrow_mut();
    assert!(d.synced.contains(&base));
    let xe2 = model_has_xe2_ring(d.regs[&0xd8c]);
    let gen12 = d.profile.is_some_and(GtPlatform::is_gen12);
    let image = d.memory[&base].clone();
    let engine = match image.borrow()[1026] {
        0x22244 => 0x22000,
        0x3ee244 if xe2 => 0x3ee000,
        reg if gen12 && (0x1c0244..=0x1f8244).contains(&reg) => reg - 0x244,
        _ => panic!("unsupported copy register bank"),
    };
    let media = gen12 && engine >= 0x1c0000;
    let (tail, ring_base) = {
        let data = image.borrow();
        assert_eq!(data.len(), 2048);
        assert_eq!(
            &data[1024..1031],
            &[
                0,
                if xe2 { 0x1108101d } else { 0x11081019 },
                engine + 0x244,
                data[1027],
                engine + 0x34,
                0,
                engine + 0x30
            ]
        );
        assert!(matches!(data[1027], 0x00090009 | 0x00090008));
        assert_eq!((data[1032], data[1024 + 0x21]), (engine + 0x38, 0x11081011));
        assert_eq!(data[1024 + if gen12 { 0x61 } else { 0x71 }], 0x01000000);
        (data[1024 + 7], data[1024 + 9])
    };
    assert!(d.synced.contains(&ring_base));
    let ring = d.memory[&ring_base].borrow().clone();
    let mut words = &ring[..tail as usize / 4];
    if words[0] == 0x12480002 {
        assert_eq!(&words[..4], &[0x12480002, 0x3a8, base + 0x810, 0]);
        words = &words[4..];
    }
    assert_eq!(words.len() % 2, 0);
    let stamp = if tail == 32 {
        assert_eq!(&words[..3], &[0x04000001, 0, 0x10400002]);
        assert_eq!(words[3], base + 0x800);
        words[5]
    } else {
        // MI_FLUSH_DW | OP_STOREDW | IMM_DW to the GGTT breadcrumb, then
        // MI_USER_INTERRUPT, ARB_ON, ARB_CHECK.
        let at = words
            .windows(7)
            .rposition(|v| {
                v[..3] == [0x13004002, (base + 0x800) | 4, 0]
                    && v[4..] == [0x01000000, 0x04000001, 0x02800000]
            })
            .expect("copy breadcrumb");
        words[at + 3]
    };
    assert_ne!(stamp, 0);
    let root =
        (u64::from(image.borrow()[1024 + 0x31]) << 32) | u64::from(image.borrow()[1024 + 0x33]);
    if root != 0 {
        // Media AUX invalidation precedes the common start-stamp flush.
        let normalized;
        if media {
            assert_eq!(
                &words[..6],
                &[
                    0x04000001,
                    0x02800101,
                    0x11020001,
                    if (engine & 0xc000) == 0x8000 {
                        0x4238
                    } else {
                        0x4218
                    },
                    1,
                    0
                ]
            );
            normalized = words[..2]
                .iter()
                .chain(&words[6..])
                .copied()
                .collect::<Vec<_>>();
            words = &normalized;
        }
        // A PPGTT copy job begins with a TLB-invalidating start stamp.
        assert_eq!(
            &words[..7],
            &[
                0x04000001,
                0x02800101,
                0x13044002,
                (base + 0x808) | 4,
                0,
                stamp,
                0x02800100
            ]
        );
        execute_copy_ppgtt(root, &words[7..], d.profile);
    } else if tail != 32 {
        let seed_at = if gen12 {
            assert_eq!(
                &words[1..11],
                &[
                    0, 0x11000007, 0x2580, 0x00060002, 0x7018, 0x20002000, 0x7300, 0x00400040,
                    0x7304, 0x02000200
                ]
            );
            let mut saved = [0; 4];
            for (index, (reg, word)) in [
                (0x2580, 0x00060002),
                (0x7018, 0x20002000),
                (0x7300, 0x00400040),
                (0x7304, 0x02000200),
            ]
            .into_iter()
            .enumerate()
            {
                let old = d.regs.get(&reg).copied().unwrap_or(0);
                let next = old & !(word >> 16) | word & (word >> 16);
                d.regs.insert(reg, next);
                // Fixture-only opaque capture; no claimed hardware offset.
                image.borrow_mut()[0x1800 / 4 + index] = next;
                saved[index] = next;
            }
            d.nonrender_seeds.push((base, saved));
            11
        } else {
            1
        };
        if media {
            assert_eq!(words[seed_at], 0x13004002);
            image.borrow_mut()[0x800 / 4] = stamp;
            image.borrow_mut()[1024 + 5] = tail;
            return;
        }
        // emit_wa_job's non-MCR RMW of BLIT_CCTL to the uncached MOCS.
        // RING_CMD_CCTL is pinned per platform by the RCS tests; BCS0's ring
        // and BLIT_CCTL must use the same uncached MOCS index.
        let cctl = d.regs[&0x20c4];
        assert_eq!(d.regs[&u64::from(engine + 0xc4)], cctl);
        let uc = (cctl >> 1) & 0x3f;
        assert_eq!(cctl, uc << 8 | uc << 1);
        assert_eq!(
            &words[seed_at..seed_at + 27],
            &[
                0x15080001,
                (engine + 0x204),
                0x600,
                0x11080003,
                0x608,
                0x7e7e,
                0x610,
                uc << 9 | uc << 1,
                0x0d000007,
                0x08008000,
                0x48008401,
                0x10200000,
                0x18000031,
                0x08008000,
                0x08008402,
                0x10300000,
                0x18000031,
                0x15040001,
                0x600,
                (engine + 0x204),
                0x11080005,
                0x600,
                0,
                0x608,
                0,
                0x610,
                0,
            ]
        );
        let old = d
            .regs
            .get(&u64::from(engine + 0x204))
            .copied()
            .unwrap_or(0xffff_ffff);
        let value = (old & !0x7e7e) | uc << 9 | uc << 1;
        d.regs.insert(u64::from(engine + 0x204), value);
        if xe2 {
            // xe2_bcs_offsets saves BLIT_CCTL in the context image.
            image.borrow_mut()[1024 + 0x45] = value;
        }
    }
    image.borrow_mut()[0x800 / 4] = stamp;
    image.borrow_mut()[1024 + 5] = tail;
}

// Walk the production page tables for a copy job: an optional PPGTT batch
// whose literal MI_STORE_DATA_IMM is executed, then an optional user fence.
fn execute_copy_ppgtt(root: u64, words: &[u32], platform: Option<GtPlatform>) {
    let walk = |va: u64| -> u64 {
        let mut page = root & 0x0000_3fff_ffff_f000;
        for &shift in fixture_page_shifts(platform) {
            let address = narf_memory::PhysAddr::new(page).kernel_ptr::<u64>();
            // SAFETY: the fixture's production tables stay resident until
            // terminal completion; this walk never dereferences user memory.
            let entry =
                unsafe { core::ptr::read_volatile(address.add(((va >> shift) & 511) as usize)) };
            assert_eq!(entry & 1, 1);
            page = entry & 0x0000_3fff_ffff_f000;
            if shift == 12 && entry & (1 << 11) != 0 {
                if let Some(pointer) = crate::intel_gpu_exec::vram_clear::fixture_pointer(page) {
                    page = pointer;
                } else {
                    let base = FIXTURE_VRAM.load(core::sync::atomic::Ordering::Relaxed);
                    assert_ne!(base, 0, "DM leaf without fixture VRAM");
                    page += base;
                }
            }
        }
        page | (va & 4095)
    };
    let mut i = 0;
    if words[0] == 0x18800101 {
        let batch = u64::from(words[1]) | u64::from(words[2]) << 32;
        if platform.is_some_and(GtPlatform::is_headless_integrated)
            || !crate::intel_gpu_exec::vram_clear::execute_fixture(platform, root, batch)
        {
            let code = narf_memory::PhysAddr::new(walk(batch)).kernel_ptr::<u32>();
            // SAFETY: translated page is an owned resident batch BO.
            let cmd = unsafe { core::slice::from_raw_parts(code, 6) };
            assert_eq!((cmd[0], cmd[4], cmd[5]), (0x10000002, 0x05000000, 0));
            let dst = u64::from(cmd[1]) | u64::from(cmd[2]) << 32;
            let target = narf_memory::PhysAddr::new(walk(dst)).kernel_mut_ptr::<u32>();
            // SAFETY: the walk resolved one owned writable result dword.
            unsafe { core::ptr::write_volatile(target, cmd[3]) };
        }
        i = 3;
    }
    assert_eq!(words[i], 0x04000000);
    i += 1;
    if words[i] == 0x13000002 {
        assert_eq!(&words[i + 1..i + 5], &[0, 0, 0, 0x10200003]);
        let address = u64::from(words[i + 5]) | u64::from(words[i + 6]) << 32;
        let value = u64::from(words[i + 7]) | u64::from(words[i + 8]) << 32;
        let target = narf_memory::PhysAddr::new(walk(address)).kernel_mut_ptr::<u64>();
        // SAFETY: an owned, aligned, writable user-fence qword.
        unsafe { core::ptr::write_volatile(target, value) };
        i += 9;
    }
    assert_eq!(words[i], 0x13004002);
}

// Independent fixed-command device model. It follows the actual production
// table pages, verifies their PAT/permissions, fetches the private batch via
// a hardware-style page walk and writes the translated destination page.
/// Fixture LMEM: CPU physical address of device address zero. PPGTT leaves
/// with XE_PPGTT_PTE_DM resolve through it, as the GPU reaches local memory.
static FIXTURE_VRAM: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

// Independent CCS0 model: dg2_xcs/xe2_xcs image, compute PIPE_CONTROL
// masks (xe_ring_ops.c PIPE_CONTROL_3D_ENGINE_FLAGS) and the default seed.
fn execute_compute(w: &Window, base: u32) {
    let d = w.0.borrow();
    assert!(d.synced.contains(&base));
    let image = d.memory[&base].clone();
    let engine = match image.borrow()[1026] {
        0x1a244 => 0x1a000u32,
        0x1c244 => 0x1c000,
        0x1e244 => 0x1e000,
        0x26244 => 0x26000,
        _ => panic!("unknown physical compute LRC"),
    };
    let (tail, ring_base, root) = {
        let data = image.borrow();
        assert_eq!(
            &data[1024..1031],
            &[
                0,
                0x1108101d,
                engine + 0x244,
                data[1027],
                engine + 0x34,
                0,
                engine + 0x30
            ]
        );
        // A PXP CCS queue runs alone: xe_lrc_init ORs
        // REG_MASKED_FIELD_ENABLE(CTX_CTRL_RUN_ALONE) (0x00800080) into the
        // base value, so the registered image carries 0x00890088 (golden
        // base 0x00090008) or 0x00890089 (template base 0x00090009).
        assert!(matches!(
            data[1027],
            0x00090009 | 0x00090008 | 0x00890089 | 0x00890088
        ));
        assert_eq!(
            (data[1032], data[1024 + 0x1c], data[1024 + 0x21]),
            (engine + 0x38, engine + 0x120, 0x11081011)
        );
        assert_eq!(data[1024 + 0x71], 0x01000000);
        (
            data[1024 + 7],
            data[1024 + 9],
            u64::from(data[1024 + 0x31]) << 32 | u64::from(data[1024 + 0x33]),
        )
    };
    assert!(d.synced.contains(&ring_base));
    let ring = d.memory[&ring_base].borrow().clone();
    let words = &ring[..tail as usize / 4];
    let stamp = if tail == 32 {
        words[5]
    } else {
        words
            .windows(6)
            .find(|v| v[..4] == [0x7a000004, 0x01104080, base + 0x800, 0])
            .expect("compute GGTT post-sync immediate")[4]
    };
    if root != 0 {
        execute_ppgtt_probe(
            &d,
            &image.borrow(),
            &ring[..tail as usize / 4],
            stamp,
            base,
            true,
        );
    } else if tail != 32 {
        // ARB_ON, then the optional Xe2 WMTP level, then the compute flush.
        let seed = &words[1..];
        let flush = seed
            .iter()
            .position(|w| *w == 0x7a000204)
            .expect("compute flush");
        let commands = &seed[..flush
            - if model_has_xe2_ring(d.regs[&0xd8c]) {
                0
            } else {
                6
            }];
        assert!(commands.is_empty() || commands == [0x11000001, engine + 0x580, 0x00060002]);
        assert_eq!(seed[flush + 1], 0x001000a0);
    }
    image.borrow_mut()[0x800 / 4] = stamp;
    image.borrow_mut()[1024 + 5] = tail;
}

fn execute_ppgtt_probe(
    device: &Device,
    image: &[u32],
    ring: &[u32],
    id: u32,
    base: u32,
    compute: bool,
) {
    let regs = &device.regs;
    let pat = if regs.get(&0x480c) == Some(&2) {
        3
    } else if regs.get(&0x4808) == Some(&0xf) {
        2
    } else {
        0
    };
    let table_pat = if pat == 3 {
        assert_eq!(regs.get(&0x4808), Some(&0xc));
        // Xe-LPG PAT1 is Linux's non-coherent WT entry.
        assert_eq!(regs.get(&0x4804), Some(&4));
        2
    } else {
        pat
    };
    let root = (u64::from(image[1024 + 0x31]) << 32) | u64::from(image[1024 + 0x33]);
    assert_eq!(root & 0xfff, 3 | table_pat << 3);
    let walk = |va: u64, writable: bool| -> u64 {
        let mut page = root & 0x0000_3fff_ffff_f000;
        for &shift in fixture_page_shifts(device.profile) {
            let address = narf_memory::PhysAddr::new(page).kernel_ptr::<u64>();
            // SAFETY: this fixture built and retains all physical table pages;
            // the independent walk never uses an external/raw user pointer.
            let entry =
                unsafe { core::ptr::read_volatile(address.add(((va >> shift) & 511) as usize)) };
            assert_eq!(entry & 1, 1);
            assert_eq!(
                entry & 0x18,
                (if shift == 12 { pat } else { table_pat }) << 3
            );
            assert_eq!(entry & 2 != 0, shift != 12 || writable);
            page = entry & 0x0000_3fff_ffff_f000;
            if shift == 12 && entry & (1 << 11) != 0 {
                if let Some(pointer) = crate::intel_gpu_exec::vram_clear::fixture_pointer(page) {
                    page = pointer;
                } else {
                    let base = FIXTURE_VRAM.load(core::sync::atomic::Ordering::Relaxed);
                    assert_ne!(base, 0, "DM leaf without fixture VRAM");
                    page += base;
                }
            }
        }
        page | (va & 4095)
    };
    let (header, flags) = if compute {
        (0x7a000004, 0x20344c0c)
    } else {
        (0x7a000404, 0x20344c1c)
    };
    let mut expected = Vec::new();
    if ring[0] == 0x12480002 {
        expected.extend_from_slice(&[
            0x12480002,
            0x3a8,
            base + 0x810,
            0,
            0x10400002,
            base + 0x808,
            0,
            id,
        ]);
    }
    expected.extend_from_slice(&[0x04000001, 0x02800101, header, flags, 0xd0, 0, 0, 0]);
    if pat == 3 {
        expected.extend_from_slice(&[0x11020001, 0x4208, 1, 0]);
    }
    let batch = ring
        .windows(4)
        .find(|w| w[..2] == [0x02800100, 0x18800101])
        .map(|w| u64::from(w[2]) | u64::from(w[3]) << 32);
    if let Some(address) = batch {
        expected.extend_from_slice(&[
            0x02800100,
            0x18800101,
            address as u32,
            (address >> 32) as u32,
            0x04000000,
        ]);
    }
    let gen12 = regs.get(&0xd8c) == Some(&u32::MAX);
    if !gen12 && (pat == 0 || pat == 3) {
        expected.extend_from_slice(&[0x7a000004, 1, 0xd0, 0, 0, 0]);
    }
    expected.extend_from_slice(&[
        0x7a000204,
        if compute {
            0x001000a0
        } else if gen12 {
            0x101030a1
        } else {
            0x101010a1
        },
        0,
        0,
        0,
        0,
    ]);
    let user_store = ring.windows(6).find(|w| w[0] == 0x10200003);
    if let Some(store) = user_store {
        assert_eq!(store[5], 0); // qword alignment NOP
        expected.extend_from_slice(store);
    }
    expected.extend_from_slice(&[
        0x7a000004,
        0x01104080,
        base + 0x800,
        0,
        id,
        0,
        0x01000000,
        0x04000001,
        0x02800000,
    ]);
    if expected.len() % 2 != 0 {
        expected.push(0);
    }
    assert_eq!(image[1031] as usize, expected.len() * 4);
    assert_eq!(&ring[..expected.len()], expected.as_slice());
    // Literal batch from xe_mi_commands.h, independent of the producer's codec.
    if let Some(address) = batch {
        let code = narf_memory::PhysAddr::new(walk(address, false)).kernel_ptr::<u32>();
        // SAFETY: each native fixture places this six-DW batch inside one
        // resident code page. Fetch and decode independently of its producer.
        let commands = unsafe { core::slice::from_raw_parts(code, 6) };
        assert_eq!(
            (commands[0], commands[4], commands[5]),
            (0x10000002, 0x05000000, 0)
        );
        let destination = u64::from(commands[1]) | u64::from(commands[2]) << 32;
        let target = narf_memory::PhysAddr::new(walk(destination, true)).kernel_mut_ptr::<u32>();
        // SAFETY: the four-level walk proved a resident writable result dword.
        unsafe { core::ptr::write_volatile(target, commands[3]) };
    }
    if let Some(store) = user_store {
        let address = u64::from(store[1]) | u64::from(store[2]) << 32;
        let value = u64::from(store[3]) | u64::from(store[4]) << 32;
        assert_eq!(address & 7, 0);
        let target = narf_memory::PhysAddr::new(walk(address, true)).kernel_mut_ptr::<u64>();
        // SAFETY: the independent hardware walk resolved one owned aligned
        // writable qword. This models the actual ring's PPGTT store.
        unsafe { core::ptr::write_volatile(target, value) };
    }
}

fn golden_memory(w: &Window) -> Words {
    golden_for_class(w, 0)
}

fn golden_for_class(w: &Window, class: usize) -> Words {
    let d = w.0.borrow();
    let base = d.memory[&0x20001000].borrow()[0x1014 / 4 + class];
    d.memory[&base].clone()
}

fn smoke_hardware_default_context_capture_and_clone() -> TestResult {
    for (platform, ack, gmd) in [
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
        if gmd != 0 {
            w.0.borrow_mut().regs.insert(0xd8c, gmd);
        }
        hardware_discovery(&mut gt, &w, ack);
        hardware_scheduling(&mut gt, &w);
        let count = arena.live_allocations();
        let golden = golden_memory(&w);
        let copy_golden = golden_for_class(&w, 3);
        assert!(golden.borrow().iter().all(|word| *word == 0));
        assert!(copy_golden.borrow().iter().all(|word| *word == 0));
        let completion = gt.begin_context_defaults(26).unwrap();
        assert!(!gt.context_defaults_ready());
        assert!(matches!(gt.begin_context_defaults(26), Err(GtError::Busy)));
        assert!(matches!(
            gt.submit_kernel_probe(26),
            Err(GtError::Scheduling(
                crate::intel_gpu_guc_sched::SchedulingError::Busy
            ))
        ));
        {
            use core::{
                future::Future,
                task::{Context, Waker},
            };
            let mut wait = core::pin::pin!(completion.wait());
            assert!(wait
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }
        let mut registered = BTreeMap::new();
        let mut registrations = 0;
        // Engines prime in order: the k-th publishes its golden image after
        // its seed and switch contexts, i.e. after 2(k+1) registrations.
        let engines: Vec<_> = gt.engines().unwrap().iter().collect();
        let present = gt.engines().unwrap();
        let goldens: Vec<_> = engines
            .iter()
            .filter(|e| present.logical_instance(**e) == Some(0))
            .map(|e| golden_for_class(&w, e.guc_class() as usize))
            .collect();
        let mut published = alloc::vec![None; goldens.len()];
        for now in 27..200 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            for (k, golden) in goldens.iter().enumerate() {
                if published[k].is_none() && golden.borrow().iter().any(|word| *word != 0) {
                    published[k] = Some(registrations);
                }
            }
            if completion.result().is_some() {
                break;
            }
            assert!(!gt.context_defaults_ready());
            registrations += service_contexts(&w, &mut registered, true)
                .iter()
                .filter(|a| **a == 0x4502)
                .count();
        }
        let expected: Vec<_> = engines
            .iter()
            .enumerate()
            .filter(|(_, e)| present.logical_instance(**e) == Some(0))
            .map(|(k, _)| Some(2 * (k + 1)))
            .collect();
        assert_eq!(published, expected, "engines published out of order");
        assert_eq!(registrations, 2 * engines.len());
        assert_eq!(completion.result(), Some(Ok(())));
        assert!(gt.context_defaults_ready());
        assert_eq!(arena.live_allocations(), count);
        {
            let data = golden.borrow();
            assert!(data[..1024].iter().all(|word| *word == 0));
            assert_eq!(data[1027], 0x00090008);
            assert_eq!((data[1029], data[1031], data[1033]), (0, 0, 0));
            assert_eq!(data[0x2000 / 4], 0xc01dcafe);
            assert_ne!(data[0x2004 / 4] & 0x20, 0);
            assert_eq!(data[0x2100 / 4], 0x78150009);
            assert_eq!(data[0x2100 / 4 + 45], 0x78770001); // MESH_CONTROL
            assert_eq!(
                data[0x2100 / 4 + 49],
                if platform == GtPlatform::Battlemage {
                    0x78000002
                } else {
                    0x79000002
                }
            );
        }
        {
            // BCS0's retired seed image: restore enabled, ring slots cleared,
            // hardware-saved BLIT_CCTL (xe2_bcs_offsets) carried to clones.
            let data = copy_golden.borrow();
            assert_eq!(data.len(), 2048);
            assert!(data[..1024].iter().all(|word| *word == 0));
            let xe2 = platform == GtPlatform::Battlemage;
            assert_eq!(data[1025], if xe2 { 0x1108101d } else { 0x11081019 });
            assert_eq!((data[1026], data[1027]), (0x22244, 0x00090008));
            assert_eq!((data[1029], data[1031], data[1033]), (0, 0, 0));
            if xe2 {
                // RMW of the all-ones fixture reset value keeps reserved bits.
                assert_eq!(data[1024 + 0x45], (u32::MAX & !0x7e7e) | 3 << 9 | 3 << 1);
            }
            let ads = w.0.borrow().memory[&0x20001000].clone();
            let ads = ads.borrow();
            // Mapping, enable mask, state size and BCS0 register saves.
            assert_eq!(
                (ads[(0x123c + 96) / 4], ads[(0x123c + 524) / 4]),
                (
                    if xe2 { 0x20200800 } else { 0x20202000 },
                    if xe2 { 0x101 } else { 1 }
                )
            );
            assert_eq!(ads[0x1060 / 4], 8192 - 4096 - 384);
            assert_eq!(ads[0x300 / 4 + 1], if xe2 { 19 } else { 16 });
            let saves = ads_registers(&w, crate::intel_gpu_engine::Engine::Bcs0);
            assert_eq!(saves[&0x2229c].1, 0);
            assert_eq!(saves[&0x220c4].1, 1);
            assert_eq!(saves[&0x22080], (w.0.borrow().regs[&0x22080], 0));
            assert_eq!(saves[&0x220a8].1, 0);
            if !xe2 {
                assert_eq!((ads[0x340 / 4], ads[0x340 / 4 + 1]), (0, 0));
            }
        }
        if engines.contains(&crate::intel_gpu_engine::Engine::Ccs0) {
            let compute_golden = golden_for_class(&w, 4);
            let data = compute_golden.borrow();
            let xe2 = platform == GtPlatform::Battlemage;
            assert_eq!(data.len(), if xe2 { 3 * 1024 } else { 14 * 1024 });
            assert_eq!(
                (data[1025], data[1026], data[1027]),
                (0x1108101d, 0x1a244, 0x00090008)
            );
            assert_eq!((data[1029], data[1031], data[1033]), (0, 0, 0));
            let ads = w.0.borrow().memory[&0x20001000].clone();
            let ads = ads.borrow();
            assert_eq!(
                (ads[(0x123c + 128) / 4], ads[(0x123c + 528) / 4]),
                (0x20202000, 1)
            );
            assert_eq!(ads[0x400 / 4 + 1], if xe2 { 19 } else { 16 });
            // GuC follows the class/physical-instance header, not adjacency
            // to another engine's save list. An absent BCS8 leaves its own
            // reserved save range empty before CCS0's range.
            assert_ne!(ads[0x400 / 4], ads[0x300 / 4]);
            let saves = ads_registers(&w, crate::intel_gpu_engine::Engine::Ccs0);
            assert_eq!(saves[&0x1a29c].1, 0);
            assert_eq!(saves[&0x1a0c4].1, 1);
            assert_eq!(saves[&0x1a080], (w.0.borrow().regs[&0x1a080], 0));
            assert_eq!(saves[&0x1a0a8].1, 0);
            assert_eq!(w.0.borrow().regs[&0x14800] & 1, 1, "RCU_MODE_CCS_ENABLE");
        }
        // A fresh PPGTT context must inherit the device's saved opaque state,
        // restore it rather than inhibit, and receive its own ring and root.
        let probe = gt.submit_ppgtt_probe(100).unwrap();
        for now in 101..125 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, true);
            for base in registered.values() {
                let image = w.0.borrow().memory[base].clone();
                assert_eq!(image.borrow()[1027], 0x00090008);
                assert_eq!(image.borrow()[0x2000 / 4], 0xc01dcafe);
                assert_eq!(
                    &image.borrow()[0x2100 / 4..0x2100 / 4 + 50],
                    &golden.borrow()[0x2100 / 4..0x2100 / 4 + 50]
                );
                assert_ne!(image.borrow()[1033], 0);
            }
            if probe.completion.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(probe.completion.result(), Some(Ok(())));
        assert_eq!(probe.result.verify(), Ok(()));
        hardware_stop(&mut gt, &w, ack);
        assert!(!gt.context_defaults_ready());
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_default_context_capture_and_clone
);

fn smoke_hardware_defaults_failures_wait_for_full_reset() -> TestResult {
    for cpu_sync in [false, true] {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
        hardware_discovery(&mut gt, &w, 0x130044);
        hardware_scheduling(&mut gt, &w);
        let count = arena.live_allocations();
        let completion = gt.begin_context_defaults(26).unwrap();
        let mut registered = BTreeMap::new();
        let mut corrupted = false;
        let mut lost = false;
        for now in 27..90 {
            if let Poll::Ready(Err(GtError::Scheduling(_))) = gt.poll(now) {
                lost = true;
                break;
            }
            service_contexts(&w, &mut registered, true);
            if !corrupted {
                for base in registered.values() {
                    let image = w.0.borrow().memory[base].clone();
                    if image.borrow()[0x2000 / 4] == 0xc01dcafe {
                        if cpu_sync {
                            w.0.borrow_mut().fail_cpu_sync = true;
                        } else {
                            image.borrow_mut()[1025] = u32::MAX;
                        }
                        corrupted = true;
                        break;
                    }
                }
            }
        }
        assert!(corrupted && lost);
        assert_eq!(gt.state(), GtState::Lost);
        assert!(completion.result().is_none());
        assert!(!gt.context_defaults_ready());
        assert!(arena.live_allocations() > count);
        hardware_stop(&mut gt, &w, 0x130044);
        assert_eq!(
            completion.result(),
            Some(Err(crate::intel_gpu_fence::JobError::Reset))
        );
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_defaults_failures_wait_for_full_reset
);

fn smoke_hardware_default_switch_cancel_requires_full_reset() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    hardware_discovery(&mut gt, &w, 0x130044);
    hardware_scheduling(&mut gt, &w);
    let baseline = arena.live_allocations();
    let completion = gt.begin_context_defaults(26).unwrap();
    let mut registered = BTreeMap::new();
    for now in 27..60 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        if arena.live_allocations() == baseline + 3 {
            break;
        }
        service_contexts(&w, &mut registered, true);
    }
    // The seed is fully retired but deliberately retained; the second
    // context has been allocated. A GuC-only reset cannot free either one.
    assert_eq!(arena.live_allocations(), baseline + 3);
    assert!(completion.result().is_none());
    gt.begin_stop(10_000_000_000).unwrap();
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(10_000_000_001).is_pending());
    assert_eq!(gt.state(), GtState::ResettingEngines);
    assert!(completion.result().is_none());
    assert!(arena.live_allocations() >= baseline + 2);
    assert!(gt.poll(10_000_000_002).is_pending());
    reset_done(&w);
    assert!(gt.poll(10_000_000_003).is_pending());
    assert_eq!(
        completion.result(),
        Some(Err(crate::intel_gpu_fence::JobError::Reset))
    );
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(10_000_000_004).is_pending());
    w.0.borrow_mut().regs.insert(0x130044, 0);
    assert_eq!(gt.poll(10_000_000_005), Poll::Ready(Ok(GtState::Stopped)));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_default_switch_cancel_requires_full_reset
);

fn smoke_hardware_ppgtt_store_and_retirement() -> TestResult {
    for (platform, ack) in [
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
        ),
        (GtPlatform::Alchemist, 0x130044),
        (GtPlatform::Battlemage, 0xdfc),
    ] {
        let (w, arena, mut gt) = hardware_model(platform, ack);
        hardware_discovery(&mut gt, &w, ack);
        hardware_scheduling(&mut gt, &w);
        let count = arena.live_allocations();
        let probe = gt.submit_ppgtt_probe(26).unwrap();
        assert!(probe.result.verify().is_err());
        let weak = probe.result.weak_objects();
        assert!(weak.iter().all(|o| o.strong_count() == 2));
        assert_eq!(weak[0].upgrade().unwrap().busy(), 0x10000);
        assert_eq!(weak[1].upgrade().unwrap().busy(), 0x10001);
        {
            use crate::intel_gpu_exec::{ExecObject, ExecRequest};
            let count = arena.live_allocations();
            let batch = ExecRequest {
                ring: 0,
                context_id: 0,
                no_preempt: false,
                batch_va: 0x1234_0000_0000,
                batch_len: 24,
                objects: alloc::vec![
                    ExecObject {
                        object: weak[0].upgrade().unwrap(),
                        va: 0x1234_0000_0000,
                        writable: false,
                        asynchronous: false,
                        capture: false,
                    },
                    ExecObject {
                        object: weak[1].upgrade().unwrap(),
                        va: 0x2345_0000_0000,
                        writable: true,
                        asynchronous: false,
                        capture: false,
                    },
                ],
            }
            .prepare_for_gt(platform)
            .unwrap();
            // SAFETY: the fixed private probe is unchanged; its conflicting
            // writer must be rejected before any context reaches firmware.
            let rejected = unsafe { gt.submit_kernel_batch(26, batch) };
            assert!(matches!(
                rejected,
                Err(GtError::Scheduling(
                    crate::intel_gpu_guc_sched::SchedulingError::Residency(
                        narf_filesystem::FsError::WouldBlock
                    )
                ))
            ));
            assert_eq!(arena.live_allocations(), count);
        }
        let mut registered = BTreeMap::new();
        for now in 27..48 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, true);
            // Residency and the job's tables drop at retirement, after the
            // breadcrumb fence.
            if probe.completion.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(probe.completion.result(), Some(Ok(())));
        assert!(weak.iter().all(|o| o.upgrade().unwrap().busy() == 0));
        assert_eq!(probe.result.verify(), Ok(()));
        assert_eq!(arena.live_allocations(), count);
        // Priming after a resident job could capture that job's graphics
        // state, even after complete retirement. It requires a fresh GT.
        assert!(matches!(gt.begin_context_defaults(100), Err(GtError::Busy)));
        assert!(weak.iter().all(|o| o.strong_count() == 1));
        drop(probe);
        assert!(weak.iter().all(|o| o.upgrade().is_none()));
        hardware_stop(&mut gt, &w, ack);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_ppgtt_store_and_retirement
);

fn smoke_hardware_reservation_cache_failure_releases_before_retry() -> TestResult {
    use crate::intel_gpu_exec::{ExecObject, ExecRequest, PpgttProbeResult};
    let platform = GtPlatform::Battlemage;
    let (w, arena, mut gt) = hardware_model(platform, 0xdfc);
    hardware_discovery(&mut gt, &w, 0xdfc);
    hardware_scheduling(&mut gt, &w);
    let baseline = arena.live_allocations();
    let (batch, result) = PpgttProbeResult::prepare(platform).unwrap();
    let weak = result.weak_objects();
    w.0.borrow_mut().fail_sync = true;
    // SAFETY: the fixed private probe is trusted and has no mapped aliases.
    let failed = unsafe { gt.submit_kernel_batch(26, batch) };
    assert!(matches!(
        failed,
        Err(GtError::Scheduling(
            crate::intel_gpu_guc_sched::SchedulingError::Cache
        ))
    ));
    assert_eq!(arena.live_allocations(), baseline);
    assert!(weak
        .iter()
        .all(|object| object.strong_count() == 1 && object.upgrade().unwrap().busy() == 0));
    w.0.borrow_mut().fail_sync = false;
    let batch = ExecRequest {
        ring: 0,
        context_id: 0,
        no_preempt: false,
        batch_va: 0x1234_0000_0000,
        batch_len: 24,
        objects: alloc::vec![
            ExecObject {
                object: weak[0].upgrade().unwrap(),
                va: 0x1234_0000_0000,
                writable: false,
                asynchronous: false,
                capture: false,
            },
            ExecObject {
                object: weak[1].upgrade().unwrap(),
                va: 0x2345_0000_0000,
                writable: true,
                asynchronous: false,
                capture: false,
            },
        ],
    }
    .prepare_for_gt(platform)
    .unwrap();
    // SAFETY: unchanged private probe, with failed submission fully released.
    let (id, completion) = unsafe { gt.submit_kernel_batch(26, batch) }.unwrap();
    assert_eq!(
        id, 1,
        "failed pre-publication submission consumed an identity"
    );
    assert_eq!(weak[1].upgrade().unwrap().busy(), 0x10001);
    hardware_stop(&mut gt, &w, 0xdfc);
    assert_eq!(
        completion.result(),
        Some(Err(crate::intel_gpu_fence::JobError::Reset))
    );
    assert!(weak
        .iter()
        .all(|object| object.upgrade().unwrap().busy() == 0));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_reservation_cache_failure_releases_before_retry
);

fn smoke_hardware_ppgtt_cancel_and_reset() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    hardware_discovery(&mut gt, &w, 0xdfc);
    hardware_scheduling(&mut gt, &w);
    let probe = gt.submit_ppgtt_probe(26).unwrap();
    let weak = probe.result.weak_objects();
    let completion = probe.completion.clone();
    // Dropping the result and cancelling a waiter never abandons DMA owners.
    {
        use core::{
            future::Future,
            task::{Context, Waker},
        };
        let mut wait = core::pin::pin!(completion.wait());
        assert!(wait
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    drop(probe);
    let mut registered = BTreeMap::new();
    for now in 27..32 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        service_contexts(&w, &mut registered, false);
    }
    let count = arena.live_allocations();
    assert!(weak.iter().all(|o| o.strong_count() == 1));
    // A kernel job's 5 s starts at GuC's enable ACK (polls 27..31); its
    // overrun is never isolated and loses the GT.
    assert!(matches!(
        gt.poll(5_000_000_032),
        Poll::Ready(Err(GtError::Scheduling(_)))
    ));
    assert!(completion.result().is_none());
    assert_eq!(weak[1].upgrade().unwrap().busy(), 0x10001);
    gt.begin_stop(10_000_000_000).unwrap();
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(10_000_000_001).is_pending());
    assert_eq!(gt.state(), GtState::ResettingEngines);
    assert_eq!(arena.live_allocations(), count);
    assert!(weak.iter().all(|o| o.strong_count() == 1));
    assert!(gt.poll(10_000_000_002).is_pending());
    reset_done(&w);
    assert!(gt.poll(10_000_000_003).is_pending());
    assert_eq!(
        completion.result(),
        Some(Err(crate::intel_gpu_fence::JobError::Reset))
    );
    assert!(weak.iter().all(|o| o.upgrade().is_none()));
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(10_000_000_004).is_pending());
    w.0.borrow_mut().regs.insert(0xdfc, 0);
    assert_eq!(gt.poll(10_000_000_005), Poll::Ready(Ok(GtState::Stopped)));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_ppgtt_cancel_and_reset
);

fn smoke_hardware_ppgtt_admission_and_lost_proof() -> TestResult {
    use crate::{intel_gpu_exec::PpgttProbeResult, intel_gpu_guc_sched::SchedulingError};
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    hardware_discovery(&mut gt, &w, 0x130044);
    hardware_scheduling(&mut gt, &w);
    let count = arena.live_allocations();
    let (batch, result) = PpgttProbeResult::prepare(GtPlatform::Battlemage).unwrap();
    let foreign = result.weak_objects();
    // SAFETY: this is the fixed, private kernel probe; the mismatch must fail
    // before publication and release its private page-table residency.
    let admission = unsafe { gt.submit_kernel_batch(26, batch) };
    assert!(matches!(
        admission,
        Err(GtError::Scheduling(SchedulingError::Address))
    ));
    assert_eq!(arena.live_allocations(), count);
    assert!(foreign.iter().all(|o| o.strong_count() == 1));
    drop(result);
    assert!(foreign.iter().all(|o| o.upgrade().is_none()));
    let probe = gt.submit_ppgtt_probe(26).unwrap();
    let weak = probe.result.weak_objects();
    let completion = probe.completion.clone();
    drop(probe);
    let mut registered = BTreeMap::new();
    // Reach disable acknowledgment, before consuming deregistration.
    for now in 27..34 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        service_contexts(&w, &mut registered, true);
        if let Some(base) = registered.values().next() {
            let image = w.0.borrow().memory[base].clone();
            if image.borrow()[0x800 / 4] != 0 {
                // Corrupt only the saved head after device completion. The
                // breadcrumb completes the fence, but neither it nor the
                // GuC ACK can authorize retirement.
                image.borrow_mut()[1024 + 5] = 0;
                break;
            }
        }
    }
    let mut lost = false;
    for now in 34..45 {
        match gt.poll(now) {
            Poll::Ready(Err(GtError::Scheduling(SchedulingError::Protocol))) => {
                lost = true;
                break;
            }
            Poll::Ready(Ok(GtState::SchedulingReady)) => {
                service_contexts(&w, &mut registered, false);
            }
            other => panic!("unexpected retirement state {other:?}"),
        }
    }
    assert!(lost);
    // The breadcrumb signalled the fence before the head proof failed
    // (Linux xe_hw_fence_signaled reads only the seqno); the residency stays
    // owned until the full reset proves the context gone, and the signalled
    // fence keeps its first result through that reset.
    assert_eq!(completion.result(), Some(Ok(())));
    assert!(weak.iter().all(|o| o.strong_count() == 1));
    hardware_stop(&mut gt, &w, 0x130044);
    assert_eq!(completion.result(), Some(Ok(())));
    assert!(weak.iter().all(|o| o.upgrade().is_none()));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_ppgtt_admission_and_lost_proof
);

fn smoke_hardware_gt_reload_and_context_execution() -> TestResult {
    for (platform, ack) in [
        (
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            0xdfc,
        ),
        (GtPlatform::Alchemist, 0x130044),
        (GtPlatform::Battlemage, 0xdfc),
    ] {
        let (w, arena, mut gt) = hardware_model(platform, ack);
        hardware_discovery(&mut gt, &w, ack);
        {
            let d = w.0.borrow();
            let expected = match platform {
                GtPlatform::Alchemist => (0xb020, 0x00d00090),
                GtPlatform::Battlemage => (0x400c, 0x13c),
                _ => (0xb030, 0x00500050),
            };
            assert!(d.writes.contains(&expected));
            assert!(
                d.writes.iter().position(|(r, _)| *r == expected.0).unwrap()
                    < d.writes
                        .iter()
                        .position(|p| *p == (0xc314, 0x00110011))
                        .unwrap()
            );
        }
        hardware_scheduling(&mut gt, &w);
        assert_eq!(w.0.borrow().regs.get(&0xc18c), Some(&16));
        // guc_policies: valid, and GuC may reset an engine under a context
        // that fails to preempt (global_flags without DISABLE_ENGINE_RESET).
        {
            let ads = w.0.borrow().memory[&0x20001000].clone();
            assert_eq!((ads.borrow()[0x1220 / 4], ads.borrow()[0x1228 / 4]), (1, 0));
        }
        assert_eq!(
            w.0.borrow().memory[&0x20001000].borrow()[0x1054 / 4],
            if platform == GtPlatform::Battlemage {
                0x2e80
            } else {
                0xce80
            }
        );
        let count = arena.live_allocations();
        let (id, completion) = gt.submit_kernel_probe(26).unwrap();
        let (_, other) = gt.submit_kernel_probe(26).unwrap();
        assert_eq!(id, 1);
        assert_eq!(arena.live_allocations(), count + 4);
        {
            use core::{
                future::Future,
                task::{Context, Waker},
            };
            let mut wait = core::pin::pin!(completion.wait());
            assert!(wait
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }
        assert!(completion.result().is_none());
        let mut registered = BTreeMap::new();
        let mut actions = Vec::new();
        for now in 27..44 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            actions.extend(service_contexts(&w, &mut registered, true));
            if completion.result().is_some() && other.result().is_some() && gt.contexts_retired() {
                break;
            }
        }
        assert_eq!(completion.result(), Some(Ok(())));
        assert_eq!(other.result(), Some(Ok(())));
        assert_eq!(arena.live_allocations(), count);
        assert_eq!(
            &actions[..8],
            &[0x7000, 0x7000, 0x4502, 0x4502, 0x100b, 0x100b, 0x1001, 0x1001]
        );
        assert!(registered.is_empty());
        hardware_stop(&mut gt, &w, ack);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_gt_reload_and_context_execution
);

fn smoke_hardware_context_faults_require_full_reset() -> TestResult {
    for malformed in [false, true] {
        let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
        hardware_discovery(&mut gt, &w, 0xdfc);
        hardware_scheduling(&mut gt, &w);
        let (_, completion) = gt.submit_kernel_probe(26).unwrap();
        let mut registered = BTreeMap::new();
        for now in 27..32 {
            assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
            service_contexts(&w, &mut registered, false);
        }
        let count = arena.live_allocations();
        if malformed {
            event(&ct_memory(&w), 0x1002, &[0xffff, 1]);
        }
        // The kernel probe's deadline runs from its enable ACK (polls 27..31).
        let now = if malformed { 32 } else { 5_000_000_032 };
        assert!(matches!(
            gt.poll(now),
            Poll::Ready(Err(GtError::Scheduling(_)))
        ));
        assert_eq!(gt.state(), GtState::Lost);
        assert!(completion.result().is_none());
        assert_eq!(arena.live_allocations(), count);
        gt.begin_stop(10_000_000_000).unwrap();
        reset_done(&w);
        w.0.borrow_mut().regs.insert(0xc314, 0);
        assert!(gt.poll(10_000_000_001).is_pending());
        assert_eq!(gt.state(), GtState::ResettingEngines);
        assert_eq!(arena.live_allocations(), count);
        assert!(completion.result().is_none());
        assert!(gt.poll(10_000_000_002).is_pending());
        reset_done(&w);
        assert!(gt.poll(10_000_000_003).is_pending());
        assert_eq!(
            completion.result(),
            Some(Err(crate::intel_gpu_fence::JobError::Reset))
        );
        assert_eq!(arena.live_allocations(), 4);
        w.0.borrow_mut().regs.insert(0xd84, 0);
        assert!(gt.poll(10_000_000_004).is_pending());
        w.0.borrow_mut().regs.insert(0xdfc, 0);
        assert_eq!(gt.poll(10_000_000_005), Poll::Ready(Ok(GtState::Stopped)));
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_context_faults_require_full_reset
);

fn smoke_hardware_boot_failure_and_cancelled_reload() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    hardware_discovery(&mut gt, &w, 0x130044);
    gt.begin_scheduling(12).unwrap();
    gt.begin_stop(13).unwrap();
    reset_done(&w);
    w.0.borrow_mut().regs.insert(0xc314, 0);
    assert!(gt.poll(14).is_pending());
    assert_eq!(gt.state(), GtState::ResettingEngines);
    assert_eq!(
        w.0.borrow()
            .writes
            .iter()
            .filter(|p| **p == (0xc314, 0x00110011))
            .count(),
        1
    );
    reset_done(&w);
    assert!(gt.poll(15).is_pending());
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(16).is_pending());
    w.0.borrow_mut().regs.insert(0x130044, 0);
    assert_eq!(gt.poll(17), Poll::Ready(Ok(GtState::Stopped)));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);

    let (w, arena, mut gt) = hardware_model(GtPlatform::Battlemage, 0xdfc);
    hardware_discovery(&mut gt, &w, 0xdfc);
    hardware_scheduling(&mut gt, &w);
    let (_, completion) = gt.submit_kernel_probe(26).unwrap();
    assert_eq!(gt.poll(27), Poll::Ready(Ok(GtState::SchedulingReady)));
    let weak = Rc::downgrade(&w.0);
    let count = arena.live_allocations();
    drop(w);
    drop(arena);
    drop(gt);
    assert_eq!(weak.upgrade().unwrap().borrow().memory.len(), count);
    assert!(completion.result().is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_boot_failure_and_cancelled_reload
);

fn smoke_hardware_context_pressure_and_identity() -> TestResult {
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    hardware_discovery(&mut gt, &w, 0x130044);
    hardware_scheduling(&mut gt, &w);
    let baseline = arena.live_allocations();
    let mut fences = Vec::new();
    for expected in 1..=64 {
        let (id, fence) = gt.submit_kernel_probe(26).unwrap();
        assert_eq!(id, expected);
        fences.push(fence);
    }
    assert!(gt.submit_kernel_probe(26).is_err());
    let mut registered = BTreeMap::new();
    assert_eq!(gt.poll(27), Poll::Ready(Ok(GtState::SchedulingReady)));
    service_contexts(&w, &mut registered, true);
    for now in 28..31 {
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
    }
    // Registrations and policies occupy the real H2G ring. Full leaves
    // unsent phases intact and does not poison a healthy GT.
    assert!(fences.iter().all(|f| f.result().is_none()));
    for now in 31..60 {
        service_contexts(&w, &mut registered, true);
        assert_eq!(gt.poll(now), Poll::Ready(Ok(GtState::SchedulingReady)));
        if fences.iter().all(|f| f.result().is_some()) && gt.contexts_retired() {
            break;
        }
    }
    assert!(fences.iter().all(|f| f.result() == Some(Ok(()))));
    assert_eq!(arena.live_allocations(), baseline);
    let (id, _) = gt.submit_kernel_probe(61).unwrap();
    assert_eq!(id, 1, "fully retired identities are recyclable");
    hardware_stop(&mut gt, &w, 0x130044);
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_context_pressure_and_identity
);

fn smoke_hardware_cache_policy_and_current_authority() -> TestResult {
    use crate::intel_gpu_gt_hw::{AuthorizedWindow, HardwareInit};
    use crate::intel_gpu_rcs::{GgttArena, SharedArena};
    use narf_capabilities::Cap;
    let mut memory = alloc::vec![0u32; 4*1024*1024];
    let bar = narf_bus::bar::MmioRegion {
        phys: narf_memory::PhysAddr::new(0xdead0000),
        virt: memory.as_mut_ptr() as u64,
        len: 16 * 1024 * 1024,
        kind: narf_bus::bar::BarKind::Mmio64 {
            prefetchable: false,
        },
    };
    let cap: Cap<narf_bus::BusDeviceCap, narf_capabilities::Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let window = AuthorizedWindow::new(bar, cap);
    let platform = GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake);
    let mut arena = SharedArena::new(GgttArena::for_gt(bar, cap, platform));
    let mut backing = arena.alloc(1).unwrap();
    let pte = (0x800000 + u64::from(backing.ggtt_offset() / 4096) * 8) as usize / 4;
    assert_eq!(memory[pte], 0, "staging wrote live GGTT before reset");
    let mut hardware = HardwareInit::new(platform).unwrap();
    hardware.begin(&window, 0).unwrap();
    memory[0xd84 / 4] = 1;
    assert!(hardware.poll(&window, 1).is_pending());
    memory[0x941c / 4] = 0;
    memory[0xc000 / 4] = 1;
    assert!(hardware.poll(&window, 2).is_pending());
    memory[0x941c / 4] = 0;
    memory[0xfd0 / 4] = 1;
    let Poll::Ready(Ok(policy)) = hardware.poll(&window, 3) else {
        panic!("cache initialization")
    };
    assert_eq!(memory[pte], 0);
    arena.configure_cache(&mut backing, policy).unwrap();
    let entry = u64::from(memory[pte]) | u64::from(memory[pte + 1]) << 32;
    assert_eq!(entry & 0xfff0000000000fff, 0x0030000000000001);
    assert_eq!(backing.coherent_for_device(), cfg!(target_arch = "x86_64"));
    arena.free(backing);
    let scratch = arena.cleared_pte();
    assert_ne!(scratch, 0);
    assert_eq!(
        (memory[pte], memory[pte + 1]),
        (scratch as u32, (scratch >> 32) as u32)
    );
    let old = memory[0x4000 / 4];
    cap.revoke();
    assert_eq!(window.read32(0x4000), u32::MAX);
    window.write32(0x4000, 0xaabbccdd);
    assert_eq!(memory[0x4000 / 4], old, "revoked authority wrote MMIO");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_cache_policy_and_current_authority
);

fn smoke_hardware_admission_and_boot_failure() -> TestResult {
    for compatibility in [true, false] {
        let (w, arena, mut gt) = hardware_model_with_interface(
            GtPlatform::Battlemage,
            0xdfc,
            if compatibility { 0 } else { 1 },
        );
        hardware_discovery(&mut gt, &w, 0xdfc);
        let count = arena.live_allocations();
        if !compatibility {
            w.0.borrow_mut().coherent = false;
        }
        assert!(gt.begin_scheduling(12).is_err());
        assert_eq!(gt.state(), GtState::Ready);
        assert_eq!(arena.live_allocations(), count);
        assert!(!w.0.borrow().writes.iter().any(|(reg, _)| *reg == 0x2080));
        hardware_stop(&mut gt, &w, 0xdfc);
        drop(gt);
        assert_eq!(arena.live_allocations(), 0);
    }
    let (w, arena, mut gt) = hardware_model(GtPlatform::Alchemist, 0x130044);
    gt.begin(0).unwrap();
    w.0.borrow_mut().regs.insert(0x130044, 1);
    assert!(gt.poll(1).is_pending());
    w.0.borrow_mut().regs.insert(0xd84, 1);
    assert!(gt.poll(2).is_pending());
    assert!(matches!(
        gt.poll(5_000_002),
        Poll::Ready(Err(GtError::Hardware(_)))
    ));
    assert_eq!(gt.state(), GtState::Lost);
    assert!(!w
        .0
        .borrow()
        .writes
        .iter()
        .any(|(reg, _)| *reg == 0xc314 || *reg == 0xb020));
    gt.begin_stop(5_000_003).unwrap();
    w.0.borrow_mut().regs.insert(0xd84, 0);
    assert!(gt.poll(5_000_004).is_pending());
    w.0.borrow_mut().regs.insert(0x130044, 0);
    assert_eq!(gt.poll(5_000_005), Poll::Ready(Ok(GtState::Stopped)));
    drop(gt);
    assert_eq!(arena.live_allocations(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_guc_gt",
    smoke_hardware_admission_and_boot_failure
);

mod slpc_controls {
    use super::*;
    include!("intel_gpu_slpc_tests.rs");
}

mod mert {
    use super::*;
    include!("intel_gpu_mert_hw_tests.rs");
}

fn service_slpc(w: &Window, memory: &Words, control_fence: u16, request: &[u32]) {
    slpc_controls::service(w, memory, control_fence, request);
}

mod bcs8 {
    include!("intel_gpu_bcs8_tests.rs");
}

mod media_gt_sched {
    include!("intel_gpu_media_gt_sched_tests.rs");
}

mod media_huc {
    include!("intel_gpu_media_huc_tests.rs");
}

mod media_gt_power {
    include!("intel_gpu_media_gt_power_tests.rs");
}

mod media_gt_gsc {
    include!("intel_gpu_media_gt_gsc_tests.rs");
}

mod media_gt_gsccs {
    include!("intel_gpu_media_gt_gsccs_tests.rs");
}

mod coredump_exec {
    use super::*;
    include!("intel_gpu_coredump_exec_hw_tests.rs");
}

mod copy_jobs {
    include!("intel_gpu_copy_tests.rs");
}

mod gen12 {
    include!("intel_gpu_gen12_hw_tests.rs");
}

mod reset_policy {
    include!("intel_gpu_reset_policy_tests.rs");
}

mod lnl_eu_stall {
    include!("intel_gpu_eu_stall_hw_tests.rs");
}

mod oa_native {
    include!("intel_gpu_oa_hw_tests.rs");
}

mod ggtt_tlb_hw {
    use super::*;
    include!("intel_gpu_ggtt_tlb_hw_tests.rs");
}
