use super::*;
use narf_lib::tcb_arena::TcbArc;
use narf_driver_runtime::DmaBuffer;
use narf_driver_runtime::{alloc_coherent, DomainId};
use narf_kernel_test::{kernel_test_in, TestResult};

pub(crate) fn gpu() -> AmdGpu {
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
        crate::amdgpu::AMD_VENDOR,
        crate::amdgpu::PHOENIX_HAWKPOINT1,
    )
    .unwrap();
    gpu.regs.len = 1 << 20; // contains the discovered SMUIO bank1 counter pair
    gpu.ip_blocks.clear();
    for (id, version, bases) in [
        (ip::HW_ID_GC, (11, 0, 1), [0x1260, 0xa000, 0x2402c00]),
        (ip::HW_ID_MP0, (13, 0, 4), [0, 0x16000, 0]),
        (ip::HW_ID_SDMA0, (6, 0, 1), [0x18000, 0, 0]),
        (ip::HW_ID_VCN, (4, 0, 2), [0x19000, 0, 0]),
        (ip::HW_ID_DCN, (3, 1, 4), [0x1a000, 0, 0]),
        (ip::HW_ID_OSSSYS, (6, 0, 1), [0x10a0, 0, 0]),
        (ip::HW_ID_NBIF, (7, 7, 0), [0, 0, 0xd20]),
        (ip::HW_ID_HDP, (5, 2, 1), [0xf20, 0, 0]),
        (ip::HW_ID_SMUIO, (13, 0, 7), [0x16800, 0x16a00, 0x440000]),
    ] {
        let mut base_addrs = [0; ip::MAX_BASE_ADDRS];
        base_addrs[..3].copy_from_slice(&bases);
        gpu.ip_blocks.push(ip::IpBlock {
            hw_id: id,
            instance: 0,
            major: version.0,
            minor: version.1,
            revision: version.2,
            sub_revision: 0,
            variant: 0,
            num_bases: 3,
            base_addrs,
        });
    }
    gpu.gc_info = Some(ip::GcInfo {
        num_se: 1,
        num_sa_per_se: 2,
        num_cu_per_sa: 6,
        num_rb_per_se: 4,
        ..Default::default()
    });
    gpu
}
fn phoenix_client_layout_uses_nbio77_and_no_hdp52_read_cache() -> TestResult {
    let gpu = gpu();
    let cfg = config(&gpu).unwrap();
    assert_eq!(cfg.die, Gfx11Die::Phoenix);
    assert_eq!(
        (
            cfg.layout.gc_base,
            cfg.layout.gc_base_1,
            cfg.layout.oss_base
        ),
        (0x1260, 0xa000, 0x10a0)
    );
    assert_eq!(
        (
            cfg.layout.hdp_flush.req,
            cfg.layout.hdp_flush.done,
            cfg.layout.hdp_flush.gfx_mask,
            cfg.layout.hdp_flush.compute_mask
        ),
        (0xe26, 0xe27, 1, 4)
    );
    assert_eq!(cfg.layout.hdp_read_cache_invalidate, None);
    assert_eq!(cfg.inv_engines, [0, 1]);
    assert_eq!(cfg.client_vmids, (1, 7));
    for (id, version) in [
        (ip::HW_ID_NBIF, (7, 4, 0)),
        (ip::HW_ID_OSSSYS, (6, 1, 0)),
        (ip::HW_ID_HDP, (5, 0, 0)),
        (ip::HW_ID_GC, (11, 5, 0)),
    ] {
        let mut bad = super::tests::gpu();
        let block = bad.ip_blocks.iter_mut().find(|b| b.hw_id == id).unwrap();
        (block.major, block.minor, block.revision) = version;
        assert!(config(&bad).is_err());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_client_layout_uses_nbio77_and_no_hdp52_read_cache
);
fn fixture() -> (TcbArc<Backend>, DmaBuffer) {
    let bar = alloc_coherent(4096, DomainId::DRIVER_2).unwrap();
    let wb = alloc_coherent(4096, DomainId::DRIVER_2).unwrap();
    for i in (0..4096).step_by(8) {
        // SAFETY: exclusive coherent fixture allocations, bounded writes.
        unsafe {
            core::ptr::write_volatile(bar.cpu_mut_ptr_at::<u64>(i), 0);
            core::ptr::write_volatile(wb.cpu_mut_ptr_at::<u64>(i), 0);
        }
    }
    let map = MmioRegion {
        phys: bar.phys_addr(),
        virt: bar.cpu_mut_ptr_at::<u8>(0) as u64,
        len: 4096,
        kind: narf_bus::BarKind::Mmio64 {
            prefetchable: false,
        },
    };
    let gfx = GfxContext::new(crate::amdgpu_ring::doorbell_assignment::GFX_RING0).unwrap();
    let compute = ComputeContext::new(0, 0, 0, 0).unwrap();
    // SAFETY: inert fixture doorbells; no device consumes these fresh queues.
    (
        unsafe {
            Backend::new(
                gfx,
                compute,
                wb,
                map,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
            )
        },
        bar,
    )
}
fn phoenix_native_queue_slots_are_distinct_and_withdrawal_is_terminal() -> TestResult {
    let (backend, _bar) = fixture();
    let gfx = backend.fence_address(Ring::Gfx).unwrap();
    assert_eq!(backend.vm_fence_address(Ring::Gfx), Some(gfx + 8));
    assert_eq!(backend.fence_address(Ring::Compute), Some(gfx + 16));
    assert_eq!(backend.vm_fence_address(Ring::Compute), Some(gfx + 24));
    assert_eq!(backend.fence_address(Ring::GfxSecondary), None);
    for at in [64, 72, 80, 88] {
        // SAFETY: fixture models CP probe completion, never a production write.
        unsafe {
            core::ptr::write_volatile(backend.writeback.cpu_mut_ptr_at::<u32>(at), PROBE);
        }
    }
    assert_eq!(backend.completed(Ring::Gfx), Some(0));
    assert_eq!(backend.vm_completed(Ring::Compute), Some(0));
    backend.emit(Ring::Gfx, &[0xc0001000, 0]).unwrap();
    backend.emit(Ring::Compute, &[0xc0001000, 0]).unwrap();
    backend.stop();
    assert_eq!(
        backend.emit(Ring::Gfx, &[0xc0001000, 0]),
        Err(Error::NoDevice)
    );
    assert_eq!(backend.completed(Ring::Gfx), None);
    assert_eq!(backend.vm_completed(Ring::Compute), None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_native_queue_slots_are_distinct_and_withdrawal_is_terminal
);
fn phoenix_native_revoked_authority_touches_neither_queue_nor_doorbell() -> TestResult {
    let (backend, bar) = fixture();
    backend.authority.revoke();
    assert_eq!(
        backend.emit(Ring::Gfx, &[0xc0001000, 0]),
        Err(Error::NoDevice)
    );
    assert_eq!(backend.completed(Ring::Gfx), None);
    for at in (0..4096).step_by(8) {
        // SAFETY: bounded read of fixture-owned doorbell allocation.
        // SAFETY: bounded read of fixture-owned coherent doorbell backing.
        let value = unsafe { core::ptr::read_volatile(bar.cpu_ptr_at::<u64>(at)) };
        assert_eq!(value, 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_native_revoked_authority_touches_neither_queue_nor_doorbell
);

fn phoenix_native_packets_align_commits_and_refuse_full_without_advancing() -> TestResult {
    let (backend, bar) = fixture();
    let offsets = {
        let queues = backend.queues.lock();
        [
            queues.gfx.doorbell_offset(),
            queues.compute.doorbell_offset(),
        ]
    };
    for (ring, offset) in [Ring::Gfx, Ring::Compute].into_iter().zip(offsets) {
        let payload = [0xc0001000, 0];
        let capacity = crate::amdgpu_ring::RING_SIZE_DW as u64;
        for commit in 1..capacity / 256 {
            backend.emit(ring, &payload).unwrap();
            // SAFETY: inert fixture doorbell, bounded by the actual BAR2 map.
            let pointer = unsafe { core::ptr::read_volatile(bar.cpu_ptr_at::<u64>(offset)) };
            assert_eq!(pointer, commit * 256);
        }
        assert_eq!(backend.emit(ring, &payload), Err(Error::Busy));
        // SAFETY: same fixture-owned coherent doorbell slot.
        let pointer = unsafe { core::ptr::read_volatile(bar.cpu_ptr_at::<u64>(offset)) };
        assert_eq!(pointer, capacity - 256);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_native_packets_align_commits_and_refuse_full_without_advancing
);
/// After a queue reset a full ring has room again. The graphics ring goes on
/// where it was, the compute ring starts over. Forced fences are those of one
/// ring, for jobs and VM updates.
fn phoenix_reset_queues_take_packets_again() -> TestResult {
    let (backend, bar) = fixture();
    let offsets = {
        let queues = backend.queues.lock();
        [
            queues.gfx.doorbell_offset(),
            queues.compute.doorbell_offset(),
        ]
    };
    let capacity = crate::amdgpu_ring::RING_SIZE_DW as u64;
    let kinds = [
        crate::amdgpu_mes::MesQueueType::Gfx,
        crate::amdgpu_mes::MesQueueType::Compute,
    ];
    let rings = [Ring::Gfx, Ring::Compute].into_iter().zip(offsets);
    for ((ring, offset), (pointer, kind)) in rings.zip([capacity, 256].into_iter().zip(kinds)) {
        assert_eq!(backend.legacy_queue(ring).unwrap().queue_type, kind);
        while backend.emit(ring, &[0xc0001000, 0]).is_ok() {}
        // SAFETY: no engine runs the fixture's queues.
        unsafe { backend.restore(ring) }.unwrap();
        backend.emit(ring, &[0xc0001000, 0]).unwrap();
        // SAFETY: inert fixture doorbell, bounded by the actual BAR2 map.
        let doorbell = unsafe { core::ptr::read_volatile(bar.cpu_ptr_at::<u64>(offset)) };
        assert_eq!(doorbell, pointer);
    }
    assert!(backend.legacy_queue(Ring::GfxSecondary).is_none());
    backend.force_completion(Ring::Gfx, 9);
    for (ring, seq) in [(Ring::Gfx, 9), (Ring::Compute, 0)] {
        assert_eq!(backend.completed(ring), Some(seq));
        assert_eq!(backend.vm_completed(ring), Some(seq));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_queues_take_packets_again
);
fn phoenix_clock_reads_discovered_smuio13_bank1_and_honors_revocation() -> TestResult {
    let mut gpu = gpu();
    let mut words = alloc::vec![0u32; 0x20000];
    gpu.regs.virt = words.as_mut_ptr() as u64;
    gpu.regs.len = words.len() as u64 * 4;
    words[0x16a00 + 0x2d] = 0x1234;
    words[0x16a00 + 0x2e] = 0x56789abc;
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let clock = crate::amdgpu_smuio14::ClockReader::new_phoenix(&gpu, cap).unwrap();
    assert_eq!(clock.read(), Some(0x123456789abc));
    words[0xf20 + 0xcc] = u32::MAX;
    assert_eq!(clock.read(), None);
    words[0xf20 + 0xcc] = 0;
    cap.revoke();
    assert_eq!(clock.read(), None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_clock_reads_discovered_smuio13_bank1_and_honors_revocation
);

fn phoenix_client_read_pointer_crosses_32bit_wrap_without_overwriting() -> TestResult {
    let pointer = |producer, consumer| {
        crate::amdgpu_gfx::gc11_read_pointer(
            producer,
            consumer,
            crate::amdgpu_ring::GC11_RING_SIZE_DW,
        )
    };
    assert_eq!(pointer(0, 0), Some(0));
    assert_eq!(pointer(0x1_0000_0100, 0xffff_ff00), Some(0xffff_ff00));
    assert_eq!(pointer(0x1_0000_0100, 0x80), Some(0x1_0000_0080));
    assert_eq!(pointer(0x2_0000_0100, 0x100), Some(0x2_0000_0100));
    assert_eq!(pointer(0x100, 0x200), None);
    assert_eq!(pointer(0, u32::MAX), None);
    assert_eq!(pointer(2304, 256), Some(2304));
    assert_eq!(pointer(2304, 2304), Some(2304));
    assert_eq!(pointer(0x1_0002_0000, 0), Some(0x1_0002_0000));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_client_read_pointer_crosses_32bit_wrap_without_overwriting
);
