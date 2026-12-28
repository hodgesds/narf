// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Production WC/GGTT transport conversations using the native display model.
use super::*;
use crate::intel_gpu_kms::{tests::MockPlatform, Platform};
use narf_kernel_test::{kernel_test_in, TestResult};

fn transport(platform: &MockPlatform) -> Option<Owner<MockPlatform>> {
    match Owner::reserve(platform.clone(), 0x1000000) {
        Ok(owner) => Some(owner),
        Err(FsError::NotImplemented) => {
            assert!(cfg!(target_arch = "aarch64"));
            None
        }
        Err(error) => panic!("DSB transport reserve failed: {error:?}"),
    }
}
fn smoke_dsb_ggtt_ledger_exclusive_fixed_idempotent_and_per_bar() -> TestResult {
    use crate::intel_gpu_ggtt_ranges::Kind;
    let p = MockPlatform::new();
    let q = MockPlatform::new();
    let a = Ledger::for_bar(p.ggtt_key().unwrap(), 0x1000000).unwrap();
    let again = Ledger::for_bar(p.ggtt_key().unwrap(), 0x1000000).unwrap();
    assert!(narf_lib::tcb_arena::TcbArc::ptr_eq(&a, &again));
    for _ in 0..2 {
        assert!(a.allows(Kind::Console(0), 16 * 1024 * 1024, 32 * 1024 * 1024));
        assert!(a.allows(Kind::Console(3), 112 * 1024 * 1024, 32 * 1024 * 1024));
        assert!(a.allows(Kind::Primary, 160 * 1024 * 1024, 96 * 1024 * 1024));
        assert!(a.allows(Kind::Gt, 256 * 1024 * 1024, 16 * 1024 * 1024));
    }
    assert!(!a.allows(Kind::Console(3), 112 * 1024 * 1024, 32 * 1024 * 1024 + 1));
    assert!(!a.allows(Kind::Primary, 144 * 1024 * 1024, 4096));
    assert!(!a.allows(Kind::Gt, 160 * 1024 * 1024, 4096));
    assert!(matches!(
        Ledger::for_bar(p.ggtt_key().unwrap(), 0x900000),
        Err(FsError::Busy)
    ));
    let b = Ledger::for_bar(q.ggtt_key().unwrap(), 0x1000000).unwrap();
    let full = crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&a, 16 * 1024 * 1024).unwrap();
    assert!(matches!(
        crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&again, 4096),
        Err(FsError::OutOfMemory)
    ));
    let other = crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&b, 4096).unwrap();
    assert_eq!(full.start, other.start);
    drop(full);
    let free = crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&a, 4096).unwrap();
    assert_eq!(free.start, other.start);
    assert!(matches!(
        Ledger::for_bar(u64::MAX, GGTT_ARRAY_BASE),
        Err(FsError::NoDevice)
    ));
    let small = Ledger::for_bar(u64::MAX - 1, GGTT_ARRAY_BASE + 8).unwrap();
    assert!(!small.allows(Kind::Gt, 256 * 1024 * 1024, 4096));
    assert!(matches!(
        crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&small, 4096),
        Err(FsError::Unsupported)
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_ggtt_ledger_exclusive_fixed_idempotent_and_per_bar
);

fn smoke_dsb_inherited_stream_and_pte_refusal_precede_command_exposure() -> TestResult {
    for (register, value) in [
        (reg(0, 8), ENABLE),
        (reg(1, 8), BUSY),
        (reg(0, 4), 64),
        (reg(1, 0x3c), 1 << 23),
        (GGTT_ARRAY_BASE + 144 * 1024 * 1024 / 4096 * 8, 1),
    ] {
        let p = MockPlatform::new();
        p.set(register, value);
        assert!(matches!(
            Owner::reserve(p.clone(), 0x1000000),
            Err(FsError::Unsupported)
        ));
        assert!(p.dsb_writes().is_empty());
        assert_eq!(p.palette_writes(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_inherited_stream_and_pte_refusal_precede_command_exposure
);

fn smoke_dsb_native_chain_leaf_completion_preserves_irqs_and_reuses_same_pages() -> TestResult {
    let p = MockPlatform::new();
    let t = p.dsb_timing();
    p.set(IER, 8 | (1 << 5));
    p.set(IMR, u32::MAX & !8);
    p.set(IIR, 8 | (1 << 7));
    let Some(mut owner) = transport(&p) else {
        return TestResult::Pass;
    };
    let lut: Vec<u32> = (0..1024).map(|v| v * 1024).collect();
    owner
        .arm(
            t,
            &[(0x4a480, (1 << 30) | 1), (0x49028, 1 << 31)],
            Some(&lut),
            p.now(),
        )
        .unwrap();
    let mapping = p.dsb_mappings();
    assert_eq!(mapping.len(), 8);
    assert!(!owner.poll(p.now()).unwrap());
    p.step();
    assert_eq!(
        p.read32(reg(0, 0x28)) & PROG,
        0,
        "chained source emits no PROG"
    );
    assert!(!owner.poll(p.now()).unwrap());
    assert_eq!(p.palette_writes(), 0);
    p.step();
    assert_eq!(p.palette_writes(), 1024);
    assert!(
        !owner.poll(p.now()).unwrap(),
        "frame change and palette writes are insufficient before leaf PROG"
    );
    p.step();
    assert!(owner.poll(p.now()).unwrap());
    let stops: Vec<_> = p
        .dsb_writes()
        .into_iter()
        .filter(|&(r, v)| v == 0 && (r == reg(0, 8) || r == reg(1, 8)))
        .collect();
    assert_eq!(stops, [(reg(0, 8), 0), (reg(1, 8), 0)]);
    owner.shutdown().unwrap();
    assert_eq!(p.read32(IER), 8 | (1 << 5));
    assert_eq!(p.read32(IMR), u32::MAX & !8);
    assert_eq!(p.read32(IIR) & (8 | (1 << 7)), 8 | (1 << 7));
    assert_eq!(
        p.dsb_mappings(),
        mapping,
        "retirement never rebinds or frees cached command VA"
    );
    owner.arm(t, &[(0x49028, 0)], None, p.now()).unwrap();
    for _ in 0..4 {
        if owner.poll(p.now()).unwrap() {
            break;
        }
        p.step();
    }
    assert!(owner.poll(p.now()).unwrap());
    owner.shutdown().unwrap();
    assert_eq!(p.dsb_mappings(), mapping);
    assert_eq!(p.palette_writes(), 1024);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_native_chain_leaf_completion_preserves_irqs_and_reuses_same_pages
);

fn smoke_dsb_timing_psr_and_latency_refuse_before_mapping_or_controls() -> TestResult {
    for (register, value) in [
        (0x60800, ENABLE),
        (0x60900, ENABLE),
        (0x60420, ENABLE),
        (0x60420, 1 << 28),
        (0x60420, 1 << 27),
        (0x70008, 3 << 30 | 1 << 21),
        (0x60010, 0),
        (0x45780, u32::MAX),
        (0x45788, 8191 | (8191 << 16)),
    ] {
        let p = MockPlatform::new();
        let t = p.dsb_timing();
        let Some(mut owner) = transport(&p) else {
            return TestResult::Pass;
        };
        p.set(register, value);
        assert!(owner.arm(t, &[(0x49028, 0)], None, p.now()).is_err());
        assert!(!owner.exposed());
        assert!(p.dsb_writes().is_empty());
        assert!(p.dsb_mappings().is_empty());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_timing_psr_and_latency_refuse_before_mapping_or_controls
);

fn smoke_dsb_timeout_drop_retains_real_dma_pages_and_exclusive_lease() -> TestResult {
    let p = MockPlatform::new();
    let t = p.dsb_timing();
    let Some(mut owner) = transport(&p) else {
        return TestResult::Pass;
    };
    let object = narf_lib::tcb_arena::TcbArc::downgrade(owner.object.as_ref().unwrap());
    let ledger = Ledger::for_bar(p.ggtt_key().unwrap(), 0x1000000).unwrap();
    let start = owner.lease.as_ref().unwrap().start;
    p.stall_dsb(0, true);
    owner.arm(t, &[(0x49028, 0)], None, p.now()).unwrap();
    let mapping = p.dsb_mappings();
    assert_eq!(owner.poll(p.now() + 1_000_000_000), Err(FsError::TimedOut));
    assert_eq!(owner.shutdown(), Err(FsError::Busy));
    drop(owner);
    assert!(object.upgrade().is_some());
    assert_eq!(p.dsb_mappings(), mapping);
    assert!(
        crate::intel_gpu_ggtt_ranges::Ledger::reserve_dsb(&ledger, BYTES)
            .unwrap()
            .start
            >= start + BYTES
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_timeout_drop_retains_real_dma_pages_and_exclusive_lease
);

fn smoke_gen12_dsb_native_timing_w1c_mask_pat_free_and_same_va_retention() -> TestResult {
    let p = MockPlatform::new();
    let timing = p.gen12_cursor_resources(crate::intel_gpu_gt::Gen12Platform::AlderLakeP);
    p.set(IER, 8 | (1 << 5));
    p.set(IMR, u32::MAX & !8);
    p.set(IIR, 8 | (1 << 7));
    let mut owner = match Owner::reserve_gen12(p.clone(), 0x1000000, [6, 8, 10, 12, 14, 16], false)
    {
        Ok(owner) => owner,
        Err(FsError::NotImplemented) => {
            assert!(cfg!(target_arch = "aarch64"));
            return TestResult::Pass;
        }
        Err(e) => panic!("Gen12 DSB reserve: {e:?}"),
    };
    assert_eq!(owner.ints, 0x0f);
    assert_eq!(owner.errors, 0x0e);
    assert_eq!(timing.check(&p, Some([6, 8, 10, 12, 14, 16]), true), Ok(31));
    assert_eq!(
        timing.check(&p, Some([65535; 6]), true),
        Err(FsError::Unsupported)
    );
    assert_eq!(
        owner.arm_color(timing, &[], Some(&[0; 1024]), None, p.now()),
        Err(FsError::Unsupported)
    );
    assert!(p.dsb_mappings().is_empty());
    owner.arm(timing, &[(0x700a0, 0)], None, p.now()).unwrap();
    let mapping = p.dsb_mappings();
    assert!(!mapping.is_empty());
    for &(r, v) in &mapping {
        if r % 8 == 0 {
            assert_eq!(v & 4095, 1);
            assert!(p.read32(r + 4) < 128);
        } else {
            assert!(v < 128);
        }
    }
    for _ in 0..8 {
        if owner.poll(p.now()).unwrap() {
            break;
        }
        p.step();
    }
    assert!(owner.poll(p.now()).unwrap());
    owner.shutdown().unwrap();
    assert_eq!(p.read32(IER), 8 | (1 << 5));
    assert_eq!(p.read32(IMR), u32::MAX & !8);
    assert_eq!(p.read32(IIR) & (8 | (1 << 7)), 8 | (1 << 7));
    assert!(p
        .dsb_writes()
        .iter()
        .filter(|&&(r, _)| r == reg(0, 0x28) || r == reg(1, 0x28))
        .all(|&(_, v)| v & ((1 << 4) | (1 << 20)) == 0));
    assert_eq!(
        p.read32(reg(0, 0x28)) & (1 << 4),
        0,
        "nonexistent status bit must never be set by W1C"
    );
    owner.arm(timing, &[(0x700a0, 0)], None, p.now()).unwrap();
    for _ in 0..8 {
        if owner.poll(p.now()).unwrap() {
            break;
        }
        p.step();
    }
    owner.shutdown().unwrap();
    assert_eq!(p.dsb_mappings(), mapping);
    assert_eq!(p.forbidden_display_reads(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_gen12_dsb_native_timing_w1c_mask_pat_free_and_same_va_retention
);

fn smoke_gen12_dsb_reserved_ats_state_and_unsafe_timing_refuse_before_dma() -> TestResult {
    for (r, v) in [(reg(0, 0x28), 1 << 4), (reg(1, 0x28), 1 << 20)] {
        let p = MockPlatform::new();
        p.set(r, v);
        assert!(matches!(
            Owner::reserve_gen12(p.clone(), 0x1000000, [6, 8, 10, 12, 14, 16], false),
            Err(FsError::Unsupported)
        ));
        assert!(p.dsb_mappings().is_empty());
        assert!(p.dsb_writes().is_empty());
    }
    for (r, v) in [
        (0x60800, ENABLE),
        (0x60420, 1 << 27),
        (0x60010, 0),
        (0x70008, 3 << 30 | 1 << 21),
    ] {
        let p = MockPlatform::new();
        let timing = p.gen12_cursor_resources(crate::intel_gpu_gt::Gen12Platform::TigerLake);
        let mut owner =
            match Owner::reserve_gen12(p.clone(), 0x1000000, [6, 8, 10, 12, 14, 16], false) {
                Ok(owner) => owner,
                Err(FsError::NotImplemented) => return TestResult::Pass,
                Err(e) => panic!("{e:?}"),
            };
        p.set(r, v);
        assert!(owner.arm(timing, &[], None, p.now()).is_err());
        assert!(!owner.exposed());
        assert!(p.dsb_mappings().is_empty());
        assert!(p.dsb_writes().is_empty());
        assert_eq!(p.forbidden_display_reads(), 0);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_gen12_dsb_reserved_ats_state_and_unsafe_timing_refuse_before_dma
);

fn smoke_dsb_display14_timing_proves_vblank_end_only() -> TestResult {
    // intel_set_transcoder_timings clears TRANS_VBLANK's start field on
    // display 13+ (the hardware ignores it), so the display-14 proof (no
    // Gen12 latency table) compares VBLANK_END alone. The display-12 Gen12
    // proof keeps the full value the Gen12 orchestrator writes there.
    let p = MockPlatform::new();
    let t = p.dsb_timing();
    let inherited = t.check(&p, None, false);
    if inherited.is_err() {
        return TestResult::Fail("the inherited display-14 timing must prove");
    }
    p.set(0x60010, 76 << 16);
    if t.check(&p, None, false) != inherited {
        return TestResult::Fail("a cleared VBLANK_START must prove on display 14");
    }
    p.set(0x60010, 75 << 16);
    if t.check(&p, None, false) != Err(FsError::Unsupported) {
        return TestResult::Fail("a moved VBLANK_END must still refuse on display 14");
    }
    let lat = [6, 8, 10, 12, 14, 16];
    let g = MockPlatform::new();
    let timing = g.gen12_cursor_resources(crate::intel_gpu_gt::Gen12Platform::AlderLakeP);
    if timing.check(&g, Some(lat), true) != Ok(31) {
        return TestResult::Fail("the Gen12 timing must prove");
    }
    g.set(0x60010, 76 << 16);
    if timing.check(&g, Some(lat), true) != Err(FsError::Unsupported) {
        return TestResult::Fail("Gen12 keeps proving VBLANK_START");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_display14_timing_proves_vblank_end_only
);

fn smoke_dsb_display13_gen12_timing_proves_vblank_end_only() -> TestResult {
    // The Gen12 orchestrator writes TRANS_VBLANK without its start field on
    // display 13 (ADL-P, ADL-N), as intel_set_transcoder_timings does; that
    // owner's proof compares VBLANK_END alone, and TGL's keeps the start.
    let lat = [6, 8, 10, 12, 14, 16];
    let g = MockPlatform::new();
    let timing = g.gen12_cursor_resources(crate::intel_gpu_gt::Gen12Platform::AlderLakeP);
    if timing.check(&g, Some(lat), false) != Ok(31) {
        return TestResult::Fail("the display-13 timing must prove");
    }
    g.set(0x60010, 76 << 16);
    if timing.check(&g, Some(lat), false) != Ok(31) {
        return TestResult::Fail("a cleared VBLANK_START must prove on display 13");
    }
    g.set(0x60010, 75 << 16);
    if timing.check(&g, Some(lat), false) != Err(FsError::Unsupported) {
        return TestResult::Fail("a moved VBLANK_END must refuse on display 13");
    }
    for (display13, start) in [(true, false), (false, true)] {
        let p = MockPlatform::new();
        p.gen12_cursor_resources(crate::intel_gpu_gt::Gen12Platform::AlderLakeP);
        match Owner::reserve_gen12(p.clone(), 0x1000000, lat, display13) {
            Ok(owner) if owner.vblank_start == start => {}
            Err(FsError::NotImplemented) => return TestResult::Pass,
            _ => return TestResult::Fail("the owner must keep the display version's proof"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_dsb",
    smoke_dsb_display13_gen12_timing_proves_vblank_end_only
);
