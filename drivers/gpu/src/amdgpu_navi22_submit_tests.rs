// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-to-end register-model proof: a client IB queued under a user VMID on
//! each Navi22 kernel queue is fetched and executed through that VMID's
//! translation, after a ring-side TLB flush, and its fence signals.
use super::*;
use crate::amdgpu_cp_navi22::regs::RLC_CP_SCHEDULERS;
use crate::amdgpu_cp_navi22::{
    doorbell,
    tests::{enabled, hw, pool, r, run, Model},
    wait_fence, GfxEngine, GfxProof, GfxState,
};
use alloc::collections::BTreeMap;
use narf_kernel_test::{kernel_test_in, TestResult};

const VMID: u8 = 3;
const PTB: u64 = 0x0000_0001_2345_6001;
const IB_VA: u64 = 0x0000_7000_0010_0000;
const DST_VA: u64 = 0x0000_7000_0020_0000;
/// MC pages backing the two VAs (outside every queue reservation).
const IB_MC: u64 = 0x9_1000_0000;
const DST_MC: u64 = 0x9_2000_0000;

const PASID: u16 = 0x0042;

/// A VMID 0 flush with its report, and a user fence.
const WRITES: RingWrites = RingWrites {
    flush: Some((0x9_0000_1000, (4 << 32) | 6)),
    user_fence: Some((0x9_0000_2010, (2 << 32) | 5)),
};

/// Raphael's client frames keep HDP's write flush (NBIO 7.2's request/done
/// pair sits at NBIO 2.3's offsets) and drop the read-cache invalidate that
/// HDP 5.2.1 does not have, on the CP and SDMA rings alike.
fn raphael_client_frames_drop_the_hdp_invalidate() -> TestResult {
    let navi22 = crate::amdgpu_cp_navi22::tests::layout();
    let raphael = crate::amdgpu_cp_navi22::Layout {
        hdp: None,
        ..navi22
    };
    let ibs = [Ib {
        va: IB_VA,
        dwords: 8,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 4,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: VMID,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0x4000,
        seq: 2,
        wptr: 0,
        writes: RingWrites::default(),
    };
    let sdma = Frame {
        gfx: false,
        engine: 13,
        ..frame
    };
    let hdp = 0xf20 + 0xd1;
    for (with, without) in [
        (encode_cp(navi22, &frame), encode_cp(raphael, &frame)),
        (encode_sdma(navi22, &sdma), encode_sdma(raphael, &sdma)),
    ] {
        let flush = 6;
        if !with.contains(&hdp)
            || without.contains(&hdp)
            || with.get(..flush) != without.get(..flush)
        {
            return TestResult::Fail("Raphael client frames kept the HDP invalidate");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/raphael",
    raphael_client_frames_drop_the_hdp_invalidate
);

/// The IB executes in the client's VMID. All three outer rings finish on
/// their own kernel fence, with only SWITCH_BUFFER after it on GFX.
fn navi22_client_frames_end_on_the_kernel_job_fence() -> TestResult {
    let layout = crate::amdgpu_cp_navi22::tests::layout();
    let ibs = [Ib {
        va: IB_VA,
        dwords: 8,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: VMID,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0x4000,
        seq: 5,
        wptr: 0,
        writes: RingWrites::default(),
    };
    let release = pm4::release_mem(frame.fence, frame.seq);
    let mut gfx_tail = release.to_vec();
    gfx_tail.extend([packet3(PACKET3_SWITCH_BUFFER, 0), 0]);
    if !encode_cp(layout, &frame).ends_with(&gfx_tail)
        || !encode_cp(
            layout,
            &Frame {
                gfx: false,
                engine: 4,
                ..frame
            },
        )
        .ends_with(&release)
        || !encode_sdma(
            layout,
            &Frame {
                gfx: false,
                engine: 13,
                ..frame
            },
        )
        .ends_with(&pm4::sdma_fence(frame.fence, frame.seq))
    {
        return TestResult::Fail("unexpected write after the kernel job fence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_client_frames_end_on_the_kernel_job_fence
);

/// On every ring the 64-bit user fence is written after the IBs and right
/// before the job's own fence, and a flush of VMID 0 on the ring's engine
/// opens the frame, with its report behind the acknowledgement. The rest is
/// the frame of a job without them.
fn navi22_frames_write_the_user_fence_before_the_job_fence() -> TestResult {
    let layout = crate::amdgpu_cp_navi22::tests::layout();
    let ibs = [Ib {
        va: IB_VA,
        dwords: 8,
        flags: 0,
    }];
    let base = layout.segment(0);
    // DATA_SEL 2 (64 bits) and no interrupt.
    let release = pm4::release_mem_64(0x9_0000_2010, (2 << 32) | 5);
    if release[2..] != [0x4000_0000, 0x2010, 0x9, 5, 2, 0] {
        return TestResult::Fail("wrong 64-bit RELEASE_MEM");
    }
    let halves = pm4::sdma_fence_64(0x9_0000_2010, (2 << 32) | 5);
    if halves != [0x30005, 0x2010, 0x9, 5, 0x30005, 0x2014, 0x9, 2] {
        return TestResult::Fail("wrong 64-bit SDMA fence");
    }
    for (gfx, engine, sdma) in [(true, 0, false), (false, 4, false), (false, 13, true)] {
        let plain = Frame {
            gfx,
            engine,
            sync: None,
            flush: None,
            pasid_map: None,
            vm_fence: None,
            vmid: VMID,
            context_switch: false,
            gds_max_wave_id: None,
            ibs: &ibs,
            fence: 0x4000,
            seq: 5,
            wptr: 0,
            writes: RingWrites::default(),
        };
        let full = Frame {
            writes: WRITES,
            ..plain
        };
        // The report's packets end on the ring position of the plain frame's
        // start, modulo the SDMA IB's alignment of 8 dwords.
        let (plain, full, head, user, tail) = if sdma {
            let mut head = alloc::vec![
                8 | (4 << 8) | (13 << 16) | (0x1f << 24),
                invalidate_request(0),
                u32::MAX,
                1 | (0x1f << 16),
            ];
            head.extend(pm4::sdma_fence_64(0x9_0000_1000, (4 << 32) | 6));
            let plain = Frame {
                wptr: head.len() as u64,
                ..plain
            };
            let tail = pm4::sdma_fence(0x4000, 5).len();
            (
                encode_sdma(layout, &plain),
                encode_sdma(layout, &full),
                head,
                halves,
                tail,
            )
        } else {
            let mut head = wait_reg_mem(
                u32::from(gfx),
                0,
                1,
                base + INV_REQ + engine,
                base + INV_ACK + engine,
                invalidate_request(0),
                1,
                0x20,
            )
            .to_vec();
            head.extend(pm4::release_mem_64(0x9_0000_1000, (4 << 32) | 6));
            let tail = 8 + if gfx { 2 } else { 0 };
            (
                encode_cp(layout, &plain),
                encode_cp(layout, &full),
                head,
                release,
                tail,
            )
        };
        let end = head.len() + plain.len() - tail;
        if full.len() != plain.len() + head.len() + 8
            || full[..head.len()] != head[..]
            || full[head.len()..end] != plain[..plain.len() - tail]
            || full[end..end + 8] != user
            || full[end + 8..] != plain[plain.len() - tail..]
        {
            return TestResult::Fail("the frame does not flush first and end on the job fence");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_frames_write_the_user_fence_before_the_job_fence
);

/// A max-size GFX frame fits in the ring half reserved by the submitter.
fn navi22_max_gfx_frame_fits_one_ring_half() -> TestResult {
    use crate::amdgpu_cp_navi22::RING_DW;
    let layout = crate::amdgpu_cp_navi22::tests::layout();
    let half = RING_DW / 2;
    let gfx_ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC,
    };
    let gfx_ibs = alloc::vec![gfx_ib; MAX_IBS_GFX];
    let gfx = encode_cp(
        layout,
        &Frame {
            gfx: true,
            engine: 0,
            sync: Some((0x1000, 5)),
            flush: Some(vm()),
            pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
            vm_fence: Some((0x3000, 6)),
            vmid: VMID,
            context_switch: true,
            gds_max_wave_id: None,
            ibs: &gfx_ibs,
            fence: 0x2000,
            seq: 6,
            wptr: 0,
            writes: WRITES,
        },
    );
    if gfx.len() as u64 > half || gfx.len().next_multiple_of(256) as u64 > half {
        return TestResult::Fail("max-size GFX frame overflows one ring half");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_max_gfx_frame_fits_one_ring_half
);

fn navi22_client_hdp_commands_bracket_ibs() -> TestResult {
    let layout = crate::amdgpu_cp_navi22::tests::layout();
    let ibs = [Ib {
        va: IB_VA,
        dwords: 8,
        flags: 0,
    }; 2];
    let frame = Frame {
        gfx: false,
        engine: 4,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: VMID,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0x4000,
        seq: 2,
        wptr: 0,
        writes: RingWrites::default(),
    };
    // Literal Linux gfx_v10_0 / nbio_v2_3 / hdp_v5_0 ABI oracles.
    // No VM flush or optional cache-sync flag: maintenance is unconditional
    // even when a subsequent job reuses its already-programmed VMID.
    for gfx in [false, true] {
        let words = encode_cp(layout, &Frame { gfx, ..frame });
        let mask = if gfx { 1 } else { 4 };
        let flush = [
            0xc005_3c00,
            if gfx { 0x143 } else { 0x43 },
            0xd20 + 0x106,
            0xd20 + 0x107,
            mask,
            mask,
            0x20,
        ];
        let invalidation = [
            0xc003_3700,
            if gfx { 0x4010_0000 } else { 0x0010_0000 },
            0xf20 + 0xd1,
            0,
            1,
        ];
        let first_ib = if gfx { 12 } else { 7 };
        let after_ibs = first_ib + 8 + if gfx { 2 } else { 0 };
        if words.get(..7) != Some(&flush)
            || words.get(first_ib) != Some(&0xc002_3f00)
            || words.get(first_ib + 4) != Some(&0xc002_3f00)
            || words.get(after_ibs..after_ibs + 5) != Some(&invalidation)
            || words.get(after_ibs + 5) != Some(&0xc006_4900)
        {
            return TestResult::Fail(
                "CP HDP maintenance must bracket all client IBs before the fence",
            );
        }
    }
    for instance in 0..4 {
        // Nonzero ring start also checks that HDP packets participate in
        // SDMA's absolute 8-dword IB alignment.
        let wptr = 3;
        let words = encode_sdma(
            layout,
            &Frame {
                engine: 13 + instance,
                wptr,
                ..frame
            },
        );
        let flush: alloc::vec::Vec<u32> = if instance < 2 {
            let mask = 0x400 << instance;
            alloc::vec![
                0x3400_0008,
                (0xd20 + 0x107) * 4,
                (0xd20 + 0x106) * 4,
                mask,
                mask,
                0x0fff_000a
            ]
        } else {
            alloc::vec![0xf000_000e, 0x7f000 / 4, 0]
        };
        let at = flush.len() + ((2u64.wrapping_sub(wptr + flush.len() as u64) & 7) as usize);
        let second = at + 8;
        let end = second + 6;
        if !words.starts_with(&flush)
            || words.get(at) != Some(&(4 | (u32::from(VMID) << 16)))
            || words.get(second) != Some(&(4 | (u32::from(VMID) << 16)))
            || (wptr + at as u64 + 6) & 7 != 0
            || words.get(end..end + 3) != Some(&[0xf000_000e, 0xf20 + 0xd1, 1])
            || words.get(end + 3) != Some(&0x0003_0005)
        {
            return TestResult::Fail(
                "SDMA HDP maintenance ordering or IB alignment differs from Linux",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-hdp-order",
    navi22_client_hdp_commands_bracket_ibs
);

fn navi22_client_flags_reach_compute_packets() -> TestResult {
    use crate::amdgpu_uapi::{AMDGPU_IB_FLAG_EMIT_MEM_SYNC, AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID};
    let client = crate::amdgpu_cs::Ib {
        va_start: IB_VA,
        length_dw: 8,
        ip_type: crate::amdgpu_uapi::AMDGPU_HW_IP_COMPUTE,
        ip_instance: 0,
        ring: 0,
        flags: AMDGPU_IB_FLAG_EMIT_MEM_SYNC | AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
    };
    let ib = Ib::from(&client);
    let words = encode_cp(
        crate::amdgpu_cp_navi22::tests::layout(),
        &Frame {
            gfx: false,
            engine: 4,
            sync: None,
            flush: None,
            pasid_map: None,
            vm_fence: Some((0x3000, 2)),
            vmid: VMID,
            context_switch: true,
            gds_max_wave_id: Some(1279),
            ibs: &[ib],
            fence: 0x4000,
            seq: 2,
            wptr: 0,
            writes: RingWrites::default(),
        },
    );
    // Linux: VM programming witness, whole-cache ACQUIRE_MEM, GDS reset,
    // compute IB, final job fence. Numeric GCR oracle is independent of
    // the production bit helpers (gfx_v10_0_emit_mem_sync).
    if words.get(8..16) != Some(&[0xc006_5800, 0, 0xffff_ffff, 0x00ff_ffff, 0, 0, 10, 0xc3b1])
        || words.get(23..26) != Some(&[0xc001_6800, 0x20e8, 1279])
        || words.get(26..30)
            != Some(&[
                0xc002_3f00,
                IB_VA as u32,
                (IB_VA >> 32) as u32,
                8 | (u32::from(VMID) << 24) | (1 << 23),
            ])
        || words.get(35) != Some(&0xc006_4900)
    {
        return TestResult::Fail("client compute sync/GDS requests lost before IB");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22-flags",
    navi22_client_flags_reach_compute_packets
);

fn navi22_first_ib_requests_sdma_cache_rinse() -> TestResult {
    use crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC;
    let ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: AMDGPU_IB_FLAG_EMIT_MEM_SYNC,
    };
    let frame = Frame {
        gfx: false,
        engine: 13,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: VMID,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &[ib],
        fence: 0x4000,
        seq: 2,
        wptr: 0,
        writes: RingWrites::default(),
    };
    let words = encode_sdma(crate::amdgpu_cp_navi22::tests::layout(), &frame);
    if words.get(..5) != Some(&[17, 0, 0xc3a1_0000, 0, 0])
        || words.get(18..22)
            != Some(&[
                4 | (u32::from(VMID) << 16),
                IB_VA as u32,
                (IB_VA >> 32) as u32,
                8,
            ])
    {
        return TestResult::Fail("SDMA cache rinse missing or IB alignment lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22-flags",
    navi22_first_ib_requests_sdma_cache_rinse
);

fn navi22_sync_is_job_wide_and_gds_reset_is_per_compute_ib() -> TestResult {
    use crate::amdgpu_uapi::{AMDGPU_IB_FLAG_EMIT_MEM_SYNC, AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID};
    let mut ibs = [Ib {
        va: IB_VA,
        dwords: 8,
        flags: 0,
    }; 2];
    ibs[1].flags = AMDGPU_IB_FLAG_EMIT_MEM_SYNC | AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID;
    for first in [
        0,
        AMDGPU_IB_FLAG_EMIT_MEM_SYNC | AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
    ] {
        ibs[0].flags = first;
        for gfx in [false, true] {
            let frame = Frame {
                gfx,
                engine: if gfx { 0 } else { 4 },
                sync: None,
                flush: None,
                pasid_map: None,
                vm_fence: None,
                vmid: VMID,
                context_switch: true,
                gds_max_wave_id: Some(1279),
                ibs: &ibs,
                fence: 0x4000,
                seq: 2,
                wptr: 0,
                writes: RingWrites::default(),
            };
            let words = encode_cp(crate::amdgpu_cp_navi22::tests::layout(), &frame);
            let syncs = words.iter().filter(|&&w| w == 0xc006_5800).count();
            let resets = words
                .windows(3)
                .filter(|w| *w == [0xc001_6800, 0x20e8, 1279])
                .count();
            if syncs != usize::from(first != 0)
                || resets != if gfx { 0 } else { 1 + usize::from(first != 0) }
            {
                return TestResult::Fail("IB flag scope or ring type changed");
            }
            if !gfx {
                let sdma = encode_sdma(
                    crate::amdgpu_cp_navi22::tests::layout(),
                    &Frame {
                        engine: 13,
                        ..frame
                    },
                );
                if sdma
                    .windows(5)
                    .filter(|w| *w == [17, 0, 0xc3a1_0000, 0, 0])
                    .count()
                    != usize::from(first != 0)
                {
                    return TestResult::Fail("SDMA sync used a later IB's flags");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22-flags",
    navi22_sync_is_job_wide_and_gds_reset_is_per_compute_ib
);

fn navi22_unknown_gds_geometry_refuses_before_ring_access() -> TestResult {
    use crate::amdgpu_discovery::GcInfo;
    let (_pool, mut e) = gfx_engine();
    let before = (
        e.queue.wptr,
        e.queue.seq,
        e.hw.io.writes.len(),
        e.hw.io.doorbells.len(),
    );
    let ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: crate::amdgpu_uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
    };
    let good = GcInfo {
        num_se: 2,
        num_sa_per_se: 2,
        num_cu_per_sa: 10,
        ..Default::default()
    };
    let mut state = RingState::default();
    state.configure_gds(Some(good));
    if state.gds_max_wave_id != Some(1279) {
        return TestResult::Fail("GDS limit did not use discovery maxima");
    }
    for gc in [
        None,
        Some(GcInfo::default()),
        Some(GcInfo {
            num_cu_per_sa: u32::MAX,
            ..good
        }),
        Some(GcInfo {
            num_cu_per_sa: 128,
            ..good
        }),
    ] {
        state.configure_gds(gc);
        if state.gds_max_wave_id.is_some()
            || submit(
                &mut e.hw,
                &mut e.queue,
                &mut state,
                SubmitArgs {
                    ring: Ring::Compute,
                    vm: vm(),
                    context: 1,
                    ibs: &[ib],
                },
            ) != Err(Error::Invalid)
            || (
                e.queue.wptr,
                e.queue.seq,
                e.hw.io.writes.len(),
                e.hw.io.doorbells.len(),
            ) != before
        {
            return TestResult::Fail("unknown GDS limit changed a queue or used a guessed value");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22-flags",
    navi22_unknown_gds_geometry_refuses_before_ring_access
);

/// A grant that flushes and maps the PASID (a VMID's first use).
fn vm() -> VmRef {
    VmRef {
        vmid: VMID,
        page_table_base: PTB,
        pasid: PASID,
        flush: true,
        map_pasid: true,
    }
}
/// A grant reusing a VMID this space already owns (no flush, no LUT write).
fn reused() -> VmRef {
    VmRef {
        flush: false,
        map_pasid: false,
        ..vm()
    }
}
/// The client's address space and its IB: one WRITE_DATA (PM4) or
/// WRITE_LINEAR (SDMA) of `value` to `DST_VA`.
fn install(model: &mut Model, sdma: bool, value: u32) -> Ib {
    let mut space = BTreeMap::new();
    space.insert(u64::MAX, PTB);
    space.insert(IB_VA, IB_MC);
    space.insert(DST_VA, DST_MC);
    model.vms.insert(VMID, space);
    let words: alloc::vec::Vec<u32> = if sdma {
        let mut w = pm4::sdma_write(DST_VA, value).to_vec();
        w.extend([pm4::SDMA_NOP; 3]);
        w
    } else {
        pm4::write_data(DST_VA, value).to_vec()
    };
    for (k, w) in words.iter().enumerate() {
        model.mem.insert(IB_MC + k as u64 * 4, *w);
    }
    Ib {
        va: IB_VA,
        dwords: words.len() as u32,
        flags: 0,
    }
}

fn gfx_engine() -> (crate::amdgpu_vram::Pool, GfxEngine<Model>) {
    let pool = pool(1 << 20);
    let queue = Queue::new(&pool, Kind::Cp, doorbell::GFX_RING0, fence::Engine::Gfx).unwrap();
    let pipe1 = Queue::new(&pool, Kind::Cp, doorbell::GFX_RING1, fence::Engine::Gfx).unwrap();
    let mut e = GfxEngine {
        hw: hw(enabled()),
        queue,
        pipe1,
        state: GfxState::Prepared,
        proof: GfxProof::default(),
        golden: false,
        mqd_backup: None,
    };
    assert!(run(e.configure()).is_ok() && run(e.start()).is_ok() && run(e.test_ib()).is_ok());
    (pool, e)
}

fn navi22_submit_gfx_user_vmid_ib_executes_and_fences() -> TestResult {
    let (_pool, mut e) = gfx_engine();
    let ib = install(&mut e.hw.io, false, 0x1234_5678);
    let mut state = RingState::default();
    let seq = match submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &[ib],
        },
    ) {
        Ok(seq) => seq,
        Err(_) => return TestResult::Fail("gfx user submission refused"),
    };
    if run(wait_fence(&mut e.hw, &e.queue, seq)).is_err()
        || e.hw.io.word(DST_MC) != 0x1234_5678
        || e.hw.io.user_ibs != [(0, VMID)]
        || e.hw.io.flushes != [(0, VMID)]
        || e.hw.io.reg(PTB_LO_ADDR + 8 * u64::from(VMID)) != PTB as u32
        || e.hw.io.reg(LUT_ADDR + 4 * u64::from(VMID)) != u32::from(PASID)
    {
        return TestResult::Fail("gfx user IB did not run under its flushed VMID");
    }
    // Same VM again: no second flush, no context switch, new fence.
    let mut ib = install(&mut e.hw.io, false, 0x9abc_def0);
    ib.flags = crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC;
    let next = submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: reused(),
            context: 1,
            ibs: &[ib],
        },
    )
    .unwrap();
    if run(wait_fence(&mut e.hw, &e.queue, next)).is_err()
        || next != seq.wrapping_add(1)
        || e.hw.io.word(DST_MC) != 0x9abc_def0
        || e.hw.io.flushes.len() != 1
        || e.hw.io.cache_syncs != [0]
    {
        return TestResult::Fail("same VM was re-flushed or second fence lost");
    }
    // A grant that moved the VMID to another space is flushed before use.
    let third = submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 2,
            ibs: &[ib],
        },
    )
    .unwrap();
    if run(wait_fence(&mut e.hw, &e.queue, third)).is_err() || e.hw.io.flushes.len() != 2 {
        return TestResult::Fail("reassigned VMID not flushed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_gfx_user_vmid_ib_executes_and_fences
);

const PTB_LO_ADDR: u64 = crate::amdgpu_cp_navi22::tests::GC0 + 0x1667 * 4;
/// IH_VMID_0_LUT at the live OSSSYS base.
const LUT_ADDR: u64 = crate::amdgpu_cp_navi22::tests::OSS;

fn navi22_submit_compute_and_sdma_user_vmid_ibs_execute() -> TestResult {
    // Compute (MEC1 pipe 0 queue 0, invalidation engine 4).
    let vram = pool(1 << 20);
    let mut model = enabled();
    model.regs.insert(r(RLC_CP_SCHEDULERS), 0x1234_5600);
    let mut c = crate::amdgpu_kiq_navi22::Engine {
        hw: hw(model),
        kiq: Queue::new(&vram, Kind::Cp, doorbell::KIQ, fence::Engine::Kiq).unwrap(),
        compute: Queue::new(&vram, Kind::Cp, doorbell::MEC_RING0, fence::Engine::Compute).unwrap(),
        state: crate::amdgpu_kiq_navi22::State::Prepared,
        proof: Default::default(),
        mqd_backup: None,
    };
    if run(c.init_kiq()).is_err() || run(c.map_compute()).is_err() || run(c.test_ib()).is_err() {
        return TestResult::Fail("compute bring-up");
    }
    let mut ib = install(&mut c.hw.io, false, 0x00c0_ffee);
    ib.flags = crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC
        | crate::amdgpu_uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID;
    let mut state = RingState::default();
    state.configure_gds(Some(crate::amdgpu_discovery::GcInfo {
        num_se: 2,
        num_sa_per_se: 2,
        num_cu_per_sa: 10,
        ..Default::default()
    }));
    let seq = submit(
        &mut c.hw,
        &mut c.compute,
        &mut state,
        SubmitArgs {
            ring: Ring::Compute,
            vm: vm(),
            context: 9,
            ibs: &[ib],
        },
    );
    if !seq.is_ok_and(|s| run(wait_fence(&mut c.hw, &c.compute, s)).is_ok())
        || c.hw.io.word(DST_MC) != 0x00c0_ffee
        || c.hw.io.user_ibs != [(2, VMID)]
        || c.hw.io.flushes != [(4, VMID)]
        || c.hw.io.cache_syncs != [2]
        || c.hw.io.gds_limits != [1279]
    {
        return TestResult::Fail("compute user IB did not run under its flushed VMID");
    }
    // SDMA1 (engine 14), VA must be 32-byte aligned.
    let vram2 = pool(1 << 20);
    let mut s = crate::amdgpu_sdma_navi22_queues::Engine {
        hw: hw(enabled()),
        queues: [
            Queue::new(&vram2, Kind::Sdma, doorbell::SDMA0, fence::Engine::Sdma0).unwrap(),
            Queue::new(&vram2, Kind::Sdma, doorbell::SDMA1, fence::Engine::Sdma1).unwrap(),
        ]
        .into(),
        state: crate::amdgpu_sdma_navi22_queues::State::Prepared,
        proof: Default::default(),
        nbio_v7_2: None,
    };
    if run(s.start()).is_err() || run(s.test_ib()).is_err() {
        return TestResult::Fail("SDMA bring-up");
    }
    let mut ib = install(&mut s.hw.io, true, 0x5d5d_0001);
    ib.flags = crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC;
    let mut state = RingState::default();
    let seq = submit(
        &mut s.hw,
        &mut s.queues[1],
        &mut state,
        SubmitArgs {
            ring: Ring::Sdma(1),
            vm: vm(),
            context: 9,
            ibs: &[ib],
        },
    );
    if !seq.is_ok_and(|q| run(wait_fence(&mut s.hw, &s.queues[1], q)).is_ok())
        || s.hw.io.word(DST_MC) != 0x5d5d_0001
        || s.hw.io.user_ibs != [(4, VMID)]
        || s.hw.io.flushes != [(14, VMID)]
        || s.hw.io.cache_syncs != [4]
    {
        return TestResult::Fail("SDMA user IB did not run under its flushed VMID");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_compute_and_sdma_user_vmid_ibs_execute
);

fn navi22_submit_validates_and_throttles() -> TestResult {
    let ib = Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    };
    let bad = [
        validate(Ring::Gfx, VmRef { vmid: 0, ..vm() }, &[ib]),
        validate(Ring::Gfx, VmRef { vmid: 16, ..vm() }, &[ib]),
        validate(Ring::Gfx, vm(), &[]),
        validate(Ring::Gfx, vm(), &alloc::vec![ib; MAX_IBS_GFX + 1]),
        validate(Ring::Compute, vm(), &alloc::vec![ib; MAX_IBS_COMPUTE + 1]),
        validate(Ring::Sdma(0), vm(), &alloc::vec![ib; MAX_IBS_SDMA + 1]),
        validate(
            Ring::Gfx,
            vm(),
            &[Ib {
                va: 0x1002,
                dwords: 4,
                flags: 0,
            }],
        ),
        validate(
            Ring::Gfx,
            vm(),
            &[Ib {
                va: 0x1000,
                dwords: 0,
                flags: 0,
            }],
        ),
        validate(
            Ring::Sdma(0),
            vm(),
            &[Ib {
                va: 0x1010,
                dwords: 4,
                flags: 0,
            }],
        ),
    ];
    if bad.iter().any(|r| *r != Err(Error::Invalid))
        || validate(Ring::Gfx, vm(), &[ib]).is_err()
        || validate(Ring::Gfx, vm(), &alloc::vec![ib; MAX_IBS_GFX]).is_err()
        || validate(Ring::Compute, vm(), &alloc::vec![ib; MAX_IBS_COMPUTE]).is_err()
        || validate(Ring::Sdma(0), vm(), &alloc::vec![ib; MAX_IBS_SDMA]).is_err()
    {
        return TestResult::Fail("IB/VMID validation");
    }
    // A stalled CP: two submissions may be outstanding, the third is Busy
    // and nothing is written to the ring for it.
    let (_pool, mut e) = gfx_engine();
    let ib = install(&mut e.hw.io, false, 1);
    e.hw.io.stalled[0] = true;
    let mut state = RingState::default();
    let first = submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &[ib],
        },
    );
    let second = submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &[ib],
        },
    );
    let wptr = e.queue.wptr;
    let third = submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &[ib],
        },
    );
    if first.is_err() || second.is_err() || third != Err(Error::Busy) || e.queue.wptr != wptr {
        return TestResult::Fail("hw_submission throttle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_validates_and_throttles
);

/// The per-ring IB caps are ring-space bounds, not just counts: a max-size
/// frame must fit in one half of the 2048-dword ring, because two
/// submissions may be outstanding per ring and the throttle only waits out
/// the job two back. Worst case is every optional section on (pipeline
/// sync, VM flush, PASID map, VM fence, first-IB cache sync), and for
/// compute every IB flagged `RESET_GDS_MAX_WAVE_ID`. Each frame is encoded
/// here at its cap and must fit the half, including commit padding to the
/// ring's align mask — GFX 844, compute 940, SDMA 682 dwords before padding.
fn navi22_submit_max_ib_frames_fit_one_ring_half() -> TestResult {
    use crate::amdgpu_cp_navi22::RING_DW;
    let layout = crate::amdgpu_cp_navi22::tests::layout();
    let half = RING_DW / 2;
    // GFX at 192 IBs, every optional section on.
    let gfx_ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC,
    };
    let gfx_ibs = alloc::vec![gfx_ib; MAX_IBS_GFX];
    let gfx = encode_cp(
        layout,
        &Frame {
            gfx: true,
            engine: 0,
            sync: Some((0x1000, 5)),
            flush: Some(vm()),
            pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
            vm_fence: Some((0x3000, 6)),
            vmid: VMID,
            context_switch: true,
            gds_max_wave_id: None,
            ibs: &gfx_ibs,
            fence: 0x2000,
            seq: 6,
            wptr: 0,
            writes: WRITES,
        },
    );
    // Compute at 125 IBs, every IB flagged for the GDS wave-id reset.
    let compute_ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC
            | crate::amdgpu_uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
    };
    let compute_ibs = alloc::vec![compute_ib; MAX_IBS_COMPUTE];
    let compute = encode_cp(
        layout,
        &Frame {
            gfx: false,
            engine: 4,
            sync: Some((0x1000, 5)),
            flush: Some(vm()),
            pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
            vm_fence: Some((0x3000, 6)),
            vmid: VMID,
            context_switch: true,
            gds_max_wave_id: Some(1279),
            ibs: &compute_ibs,
            fence: 0x2000,
            seq: 6,
            wptr: 0,
            writes: WRITES,
        },
    );
    // CP frames commit-pad to the 256-dword align mask; the padded frame is
    // what the ring holds.
    if gfx.len() as u64 > half
        || compute.len() as u64 > half
        || gfx.len().next_multiple_of(256) as u64 > half
        || compute.len().next_multiple_of(256) as u64 > half
    {
        return TestResult::Fail("max-size CP frame overflows one ring half");
    }
    // SDMA at 49 IBs, every optional section on, at every wptr residue: the
    // per-IB NOP pad depends on the absolute ring position.
    let sdma_ib = Ib {
        va: IB_VA,
        dwords: 8,
        flags: crate::amdgpu_uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC,
    };
    let sdma_ibs = alloc::vec![sdma_ib; MAX_IBS_SDMA];
    for wptr in 0..8u64 {
        let sdma = encode_sdma(
            layout,
            &Frame {
                gfx: false,
                engine: 13,
                sync: Some((0x1000, 5)),
                flush: Some(vm()),
                pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
                vm_fence: Some((0x3000, 6)),
                vmid: VMID,
                context_switch: false,
                gds_max_wave_id: None,
                ibs: &sdma_ibs,
                fence: 0x2000,
                seq: 6,
                wptr,
                writes: WRITES,
            },
        );
        // SDMA commit pads to 16 dwords; the padded frame must fit the half.
        if sdma.len() as u64 > half || sdma.len().next_multiple_of(16) as u64 > half {
            return TestResult::Fail("max-size SDMA frame overflows one ring half");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_max_ib_frames_fit_one_ring_half
);

/// A 192-IB GFX submission — twelve times the old 16-IB cap — is accepted
/// and executes: every IB runs under the flushed VMID and the job fence
/// signals. All IBs share one installed client IB (one WRITE_DATA), so the
/// frame proves the submitter/ring path at the cap, not 192 distinct
/// programs.
fn navi22_submit_full_gfx_frame_executes() -> TestResult {
    let (_pool, mut e) = gfx_engine();
    let ib = install(&mut e.hw.io, false, 0x1234_5678);
    let mut state = RingState::default();
    let ibs = alloc::vec![ib; MAX_IBS_GFX];
    let seq = match submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &ibs,
        },
    ) {
        Ok(seq) => seq,
        Err(_) => return TestResult::Fail("192-IB gfx submission refused"),
    };
    if run(wait_fence(&mut e.hw, &e.queue, seq)).is_err()
        || e.hw.io.word(DST_MC) != 0x1234_5678
        || e.hw.io.user_ibs.len() != MAX_IBS_GFX
        || e.hw
            .io
            .user_ibs
            .iter()
            .any(|&(engine, vmid)| engine != 0 || vmid != VMID)
    {
        return TestResult::Fail("192-IB gfx submission did not execute every IB");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_full_gfx_frame_executes
);

fn navi22_submit_encodes_linux_vm_flush() -> TestResult {
    let l = crate::amdgpu_cp_navi22::tests::layout();
    let words = encode_cp(
        l,
        &Frame {
            gfx: true,
            engine: 0,
            sync: Some((0x1000, 5)),
            flush: Some(vm()),
            pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
            vm_fence: None,
            vmid: VMID,
            context_switch: true,
            gds_max_wave_id: None,
            ibs: &[],
            fence: 0x2000,
            seq: 6,
            wptr: 0,
            writes: RingWrites::default(),
        },
    );
    let base = 0x1260;
    // pipeline sync: WAIT_REG_MEM mem, wait, equal, PFP.
    let sync = [
        packet3(PACKET3_WAIT_REG_MEM, 5),
        0x113,
        0x1000,
        0,
        5,
        u32::MAX,
        4,
    ];
    let ptb = [
        packet3(PACKET3_WRITE_DATA, 3),
        (1 << 30) | (1 << 20),
        base + 0x1667 + 6,
        0,
        PTB as u32,
    ];
    let inv = [
        packet3(PACKET3_WAIT_REG_MEM, 5),
        0x143,
        base + 0x161f,
        base + 0x1631,
        (1 << VMID) | 0xf8_0000,
        1 << VMID,
        0x20,
    ];
    if words[..7] != sync
        || words[7..12] != ptb
        || words[17..24] != inv
        || words[24..26] != [packet3(PACKET3_PFP_SYNC_ME, 0), 0]
        // gmc_v10_0_emit_pasid_mapping after the flush, ENGINE_SEL(1).
        || words[26..31]
            != [
                packet3(PACKET3_WRITE_DATA, 3),
                (1 << 30) | (1 << 20),
                0x10a0 + u32::from(VMID),
                0,
                u32::from(PASID),
            ]
        || words[38..41] != [packet3(PACKET3_CONTEXT_CONTROL, 1), 0x8101_8003, 0]
    {
        return TestResult::Fail("gfx VM flush / PASID map / context control encoding");
    }
    // SDMA: the LUT write is an SRBM_WRITE after the invalidation.
    let words = encode_sdma(
        l,
        &Frame {
            gfx: false,
            engine: 13,
            sync: None,
            flush: Some(vm()),
            pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
            vm_fence: None,
            vmid: VMID,
            context_switch: false,
            gds_max_wave_id: None,
            ibs: &[],
            fence: 0x2000,
            seq: 1,
            wptr: 0,
            writes: RingWrites::default(),
        },
    );
    if words[10..13] != [14 | (0xf << 28), 0x10a0 + u32::from(VMID), u32::from(PASID)] {
        return TestResult::Fail("SDMA PASID map encoding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_submit_encodes_linux_vm_flush
);

// ── Per-client VMIDs (amdgpu_vmid_grab via amdgpu_vmid::VmidManager) ─────

/// One client of the fake engine: its address space, root and PASID, and
/// the private IB/destination pages its jobs use.
#[derive(Clone, Copy)]
struct Client {
    owner: u64,
    ptb: u64,
    pasid: u16,
    tlb_seq: u64,
    ib_mc: u64,
    dst_mc: u64,
}
const fn client(n: u64) -> Client {
    Client {
        owner: 100 + n,
        ptb: PTB + (n << 12),
        pasid: 0x100 + n as u16,
        tlb_seq: 0,
        ib_mc: IB_MC + (n << 16),
        dst_mc: DST_MC + (n << 16),
    }
}
/// The ring words emitted between two write pointers.
fn ring_words(e: &GfxEngine<Model>, from: u64, to: u64) -> alloc::vec::Vec<u32> {
    use crate::amdgpu_cp_navi22::RING_DW;
    (from..to)
        .map(|i| e.hw.io.word(e.queue.address((i % RING_DW) * 4)))
        .collect()
}
/// (pipeline syncs, IH LUT writes) among PM4 ring `words`.
fn syncs_and_lut_writes(words: &[u32]) -> (usize, usize) {
    let lut = (LUT_ADDR / 4) as u32..(LUT_ADDR / 4) as u32 + 16;
    let (mut syncs, mut luts, mut i) = (0, 0, 0);
    while i < words.len() {
        let h = words[i];
        let (op, n) = ((h >> 8) & 0xff, ((h >> 16) & 0x3fff) as usize);
        if op == 0x10 && n == 0x3fff {
            i += 1;
            continue;
        }
        if op == 0x3c && (words[i + 1] >> 4) & 3 == 1 {
            syncs += 1;
        }
        if op == 0x37 && words[i + 1] & 0xf00 == 0 && lut.contains(&words[i + 2]) {
            luts += 1;
        }
        i += 2 + n;
    }
    (syncs, luts)
}
/// The grab → submit → commit sequence `amdgpu_navi22_cs::Submitter`
/// runs, on the fake gfx ring (ticket ring index 0, recovery epoch 0).
/// Returns the job's ticket and grant, or None when no VMID is idle.
fn job(
    e: &mut GfxEngine<Model>,
    vmids: &mut crate::amdgpu_vmid::VmidManager,
    state: &mut RingState,
    c: Client,
    ctx: u32,
    value: u32,
) -> Option<(u64, crate::amdgpu_vmid::Grant)> {
    use crate::amdgpu_navi22_cs as cs;
    let done_seq = completed(&mut e.hw, &e.queue).unwrap();
    let done = |t| cs::job_done(0, [done_seq, 0, 0, 0], t);
    let request = crate::amdgpu_vmid::GrabRequest {
        owner: c.owner,
        pd_addr: c.ptb,
        tlb_seq: c.tlb_seq,
        pasid: c.pasid,
        ring: cs::ring_index(0, 0),
    };
    let grant = vmids.grab(request, &done)?;
    // The granted VMID translates through this client's tables.
    let mut space = BTreeMap::new();
    space.insert(u64::MAX, c.ptb);
    space.insert(IB_VA, c.ib_mc);
    space.insert(DST_VA, c.dst_mc);
    e.hw.io.vms.insert(grant.vmid, space);
    for (k, w) in pm4::write_data(DST_VA, value).iter().enumerate() {
        e.hw.io.mem.insert(c.ib_mc + k as u64 * 4, *w);
    }
    let ib = Ib {
        va: IB_VA,
        dwords: pm4::write_data(DST_VA, value).len() as u32,
        flags: 0,
    };
    let seq = submit(
        &mut e.hw,
        &mut e.queue,
        state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: cs::vm_ref(&request, grant),
            context: cs::entity(c.owner, ctx),
            ibs: &[ib],
        },
    )
    .ok()?;
    let ticket = u64::from(cs::ring_index(0, 0)) << 32 | u64::from(seq);
    vmids.commit(request, grant, ticket);
    Some((ticket, grant))
}

fn navi22_vmid_clients_share_a_ring_and_flush_only_on_change() -> TestResult {
    let (_pool, mut e) = gfx_engine();
    let mut vmids = crate::amdgpu_vmid::VmidManager::new(1, 7);
    let mut state = RingState::default();
    let (mut a, b) = (client(1), client(2));
    // Both clients get a VMID while the other's job is still on the ring:
    // nothing waits for a shared context.
    e.hw.io.stalled[0] = true;
    let Some((_, ga)) = job(&mut e, &mut vmids, &mut state, a, 1, 0xa1) else {
        return TestResult::Fail("first client refused");
    };
    let Some((tb, gb)) = job(&mut e, &mut vmids, &mut state, b, 1, 0xb1) else {
        return TestResult::Fail("second client waited for the first's VMID");
    };
    if ga.vmid == gb.vmid
        || !(1..8).contains(&ga.vmid)
        || !(1..8).contains(&gb.vmid)
        || !ga.needs_flush
        || !ga.map_pasid
        || !gb.needs_flush
        || !gb.map_pasid
    {
        return TestResult::Fail("first jobs must flush and map distinct client VMIDs");
    }
    e.hw.io.stalled[0] = false;
    e.queue.commit(&mut e.hw.io, e.hw.layout);
    if run(wait_fence(&mut e.hw, &e.queue, tb as u32)).is_err()
        || e.hw.io.word(a.dst_mc) != 0xa1
        || e.hw.io.word(b.dst_mc) != 0xb1
        || e.hw.io.user_ibs != [(0, ga.vmid), (0, gb.vmid)]
        || e.hw.io.flushes != [(0, ga.vmid), (0, gb.vmid)]
        || e.hw.io.reg(LUT_ADDR + 4 * u64::from(ga.vmid)) != u32::from(a.pasid)
        || e.hw.io.reg(LUT_ADDR + 4 * u64::from(gb.vmid)) != u32::from(b.pasid)
    {
        return TestResult::Fail("clients' jobs did not run under their own VMIDs");
    }
    // A again after B: same VMID, no flush, no LUT write; the entity change
    // still syncs the pipeline (need_ctx_switch).
    let from = e.queue.wptr;
    let Some((_, again)) = job(&mut e, &mut vmids, &mut state, a, 1, 0xa2) else {
        return TestResult::Fail("reuse refused");
    };
    let switched = syncs_and_lut_writes(&ring_words(&e, from, e.queue.wptr));
    // A once more: same entity, nothing but the IB and its fence.
    let from = e.queue.wptr;
    let Some((ta, same)) = job(&mut e, &mut vmids, &mut state, a, 1, 0xa3) else {
        return TestResult::Fail("reuse refused");
    };
    let steady = syncs_and_lut_writes(&ring_words(&e, from, e.queue.wptr));
    if again.vmid != ga.vmid
        || again.needs_flush
        || again.map_pasid
        || same != again
        || switched != (1, 0)
        || steady != (0, 0)
        || e.hw.io.flushes.len() != 2
        || run(wait_fence(&mut e.hw, &e.queue, ta as u32)).is_err()
        || e.hw.io.word(a.dst_mc) != 0xa3
    {
        return TestResult::Fail("a VMID its space already owns was flushed or synced");
    }
    // A removes a mapping (tlb_seq): its VMID is flushed again, still its own.
    a.tlb_seq = 1;
    let from = e.queue.wptr;
    let Some((_, after_unmap)) = job(&mut e, &mut vmids, &mut state, a, 1, 0xa4) else {
        return TestResult::Fail("unmap reuse refused");
    };
    let flushed = syncs_and_lut_writes(&ring_words(&e, from, e.queue.wptr));
    let flush_count = e.hw.io.flushes.len();
    // A new root in the same space no longer matches its VMID's context:
    // it takes the least recently used idle VMID (grab_idle) and flushes.
    let moved = Client {
        ptb: a.ptb + (64 << 12),
        ..a
    };
    let Some((tm, new_root)) = job(&mut e, &mut vmids, &mut state, moved, 1, 0xa5) else {
        return TestResult::Fail("new root refused");
    };
    if after_unmap.vmid != ga.vmid
        || !after_unmap.needs_flush
        || flushed.0 != 1
        || flush_count != 3
        || e.hw.io.flushes.len() != 4
        || !new_root.needs_flush
        || e.hw.io.reg(PTB_LO_ADDR + 8 * u64::from(new_root.vmid)) != moved.ptb as u32
        || run(wait_fence(&mut e.hw, &e.queue, tm as u32)).is_err()
        || e.hw.io.word(a.dst_mc) != 0xa5
    {
        return TestResult::Fail("TLB sequence or root change not flushed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_vmid_clients_share_a_ring_and_flush_only_on_change
);

fn navi22_vmid_exhaustion_waits_then_reuses_the_idle_vmid() -> TestResult {
    use crate::amdgpu_navi22_cs::{job_done, ring_index};
    use crate::amdgpu_vmid::{GrabRequest, VmidManager};
    let (first, last) = (1, crate::amdgpu_gmc_navi22::FIRST_KFD_VMID - 1);
    let mut vmids = VmidManager::new(first, last);
    let request = |n: u64, ring: usize| GrabRequest {
        owner: 100 + n,
        pd_addr: PTB + (n << 12),
        tlb_seq: 0,
        pasid: 0x100 + n as u16,
        ring: ring_index(0, ring),
    };
    let ticket = |ring: usize, seq: u32| u64::from(ring_index(0, ring)) << 32 | u64::from(seq);
    // Seven clients, one unfinished job each, spread over gfx and SDMA1.
    let none = [0u32; 4];
    let mut granted = alloc::vec::Vec::new();
    let mut first_owner = 0;
    for n in 1..=7u64 {
        let ring = if n % 2 == 0 { 3 } else { 0 };
        let done = |t| job_done(0, none, t);
        let Some(grant) = vmids.grab(request(n, ring), &done) else {
            return TestResult::Fail("free VMID refused");
        };
        vmids.commit(request(n, ring), grant, ticket(ring, n as u32));
        granted.push(grant.vmid);
        if n == 1 {
            first_owner = grant.vmid;
        }
    }
    granted.sort_unstable();
    if granted != (first..=last).collect::<alloc::vec::Vec<_>>() {
        return TestResult::Fail("grants left VMIDs 1-7 or touched KFD's 8-15");
    }
    // The first grant from a fresh manager is the first client VMID
    // (Linux walks `ids_lru` forward from its head).
    if first_owner != first {
        return TestResult::Fail("first grab must take the first client VMID");
    }
    // An eighth client waits: every client VMID has an unfinished job.
    let done = |t| job_done(0, none, t);
    if vmids.grab(request(8, 0), &done).is_some() {
        return TestResult::Fail("grant while every VMID is busy");
    }
    // Client 1's gfx job (seq 1) completes: the eighth takes its VMID,
    // flushing and remapping the LUT to its own PASID.
    let progress = [1, 0, 0, 0];
    let done = |t| job_done(0, progress, t);
    let Some(eighth) = vmids.grab(request(8, 0), &done) else {
        return TestResult::Fail("idle VMID not reused");
    };
    vmids.commit(request(8, 0), eighth, ticket(0, 8));
    if eighth.vmid != first_owner || !eighth.needs_flush || !eighth.map_pasid {
        return TestResult::Fail("reused VMID not flushed and remapped");
    }
    // Client 1 lost its VMID: it waits too, then flushes into whatever
    // goes idle next (client 2's, on SDMA1).
    if vmids.grab(request(1, 0), &done).is_some() {
        return TestResult::Fail("client got a VMID another space now holds");
    }
    let progress = [1, 0, 0, 2];
    let done = |t| job_done(0, progress, t);
    match vmids.grab(request(1, 0), &done) {
        Some(g) if g.needs_flush && g.map_pasid && g.vmid != eighth.vmid => TestResult::Pass,
        _ => TestResult::Fail("evicted client not flushed into the next idle VMID"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_vmid_exhaustion_waits_then_reuses_the_idle_vmid
);

fn navi22_vmid_recovery_epoch_flushes_every_vmid_again() -> TestResult {
    use crate::amdgpu_navi22_cs::{job_done, ring_index};
    use crate::amdgpu_vmid::{GrabRequest, VmidManager};
    let request = |epoch| GrabRequest {
        owner: 7,
        pd_addr: PTB,
        tlb_seq: 0,
        pasid: 0x77,
        ring: ring_index(epoch, 0),
    };
    let mut before = VmidManager::new(1, 7);
    let done = |t| job_done(0, [5, 0, 0, 0], t);
    let grant = before.grab(request(0), &done).unwrap();
    before.commit(request(0), grant, u64::from(ring_index(0, 0)) << 32 | 6);
    // Still running in epoch 0: the space reuses its VMID unflushed.
    let reuse = before.grab(request(0), &done).unwrap();
    if reuse.vmid != grant.vmid || reuse.needs_flush {
        return TestResult::Fail("same-epoch reuse flushed");
    }
    // Recovery: the epoch-0 job was abandoned (reads complete in epoch 1,
    // whose rings restart at 0), and `register` builds a fresh manager, so
    // the same space at the same root flushes and remaps before reuse, as
    // amdgpu_vm_flush does after amdgpu_vmid_had_gpu_reset.
    let done = |t| job_done(1, [0; 4], t);
    if !done(u64::from(ring_index(0, 0)) << 32 | 6) {
        return TestResult::Fail("pre-recovery ticket not abandoned");
    }
    let after = VmidManager::new(1, 7);
    match after.grab(request(1), &done) {
        Some(g) if g.needs_flush && g.map_pasid => TestResult::Pass,
        _ => TestResult::Fail("post-recovery job did not flush and remap"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_vmid_recovery_epoch_flushes_every_vmid_again
);

/// The shared-context hazard per-client VMIDs remove: two processes' jobs
/// running at once on gfx and SDMA1 must not retarget each other's
/// translations. With one manager over both rings, the SDMA job cannot take
/// the VMID the unfinished gfx job runs in, and each ring's context points at
/// its own client's root.
fn navi22_vmid_clients_on_two_rings_keep_their_own_translations() -> TestResult {
    use crate::amdgpu_navi22_cs as cs;
    let (_pool, mut g) = gfx_engine();
    let vram = pool(1 << 20);
    let mut s = crate::amdgpu_sdma_navi22_queues::Engine {
        hw: hw(enabled()),
        queues: [
            Queue::new(&vram, Kind::Sdma, doorbell::SDMA0, fence::Engine::Sdma0).unwrap(),
            Queue::new(&vram, Kind::Sdma, doorbell::SDMA1, fence::Engine::Sdma1).unwrap(),
        ]
        .into(),
        state: crate::amdgpu_sdma_navi22_queues::State::Prepared,
        proof: Default::default(),
        nbio_v7_2: None,
    };
    if run(s.start()).is_err() || run(s.test_ib()).is_err() {
        return TestResult::Fail("SDMA bring-up");
    }
    let mut vmids = crate::amdgpu_vmid::VmidManager::new(1, 7);
    let (x, y) = (client(1), client(2));
    // X's gfx job stays on the ring (stalled CP).
    g.hw.io.stalled[0] = true;
    let mut gfx_state = RingState::default();
    let Some((tx, gx)) = job(&mut g, &mut vmids, &mut gfx_state, x, 1, 0x0a) else {
        return TestResult::Fail("gfx client refused");
    };
    // Y on SDMA1 meanwhile: completed sequences as both rings report them.
    let gfx_done = completed(&mut g.hw, &g.queue).unwrap();
    let sdma_done = completed(&mut s.hw, &s.queues[1]).unwrap();
    let done = |t| cs::job_done(0, [gfx_done, 0, 0, sdma_done], t);
    let request = crate::amdgpu_vmid::GrabRequest {
        owner: y.owner,
        pd_addr: y.ptb,
        tlb_seq: 0,
        pasid: y.pasid,
        ring: cs::ring_index(0, 3),
    };
    if done(tx) {
        return TestResult::Fail("stalled gfx job reads complete");
    }
    let Some(gy) = vmids.grab(request, &done) else {
        return TestResult::Fail("SDMA client waited for the gfx client");
    };
    if gy.vmid == gx.vmid || !gy.needs_flush {
        return TestResult::Fail("SDMA job retargeted the running gfx job's VMID");
    }
    let mut space = BTreeMap::new();
    space.insert(u64::MAX, y.ptb);
    space.insert(IB_VA, y.ib_mc);
    space.insert(DST_VA, y.dst_mc);
    s.hw.io.vms.insert(gy.vmid, space);
    let mut words = pm4::sdma_write(DST_VA, 0x0b).to_vec();
    words.extend([pm4::SDMA_NOP; 3]);
    for (k, w) in words.iter().enumerate() {
        s.hw.io.mem.insert(y.ib_mc + k as u64 * 4, *w);
    }
    let mut sdma_state = RingState::default();
    let seq = submit(
        &mut s.hw,
        &mut s.queues[1],
        &mut sdma_state,
        SubmitArgs {
            ring: Ring::Sdma(1),
            vm: cs::vm_ref(&request, gy),
            context: cs::entity(y.owner, 1),
            ibs: &[Ib {
                va: IB_VA,
                dwords: words.len() as u32,
                flags: 0,
            }],
        },
    );
    let Ok(seq) = seq else {
        return TestResult::Fail("SDMA submission refused");
    };
    vmids.commit(
        request,
        gy,
        u64::from(cs::ring_index(0, 3)) << 32 | u64::from(seq),
    );
    // X's job now runs, after Y's: its context still points at X's root.
    g.hw.io.stalled[0] = false;
    g.queue.commit(&mut g.hw.io, g.hw.layout);
    let ptb = |m: &Model, vmid: u8| m.reg(PTB_LO_ADDR + 8 * u64::from(vmid));
    if run(wait_fence(&mut g.hw, &g.queue, tx as u32)).is_err()
        || run(wait_fence(&mut s.hw, &s.queues[1], seq)).is_err()
        || g.hw.io.word(x.dst_mc) != 0x0a
        || s.hw.io.word(y.dst_mc) != 0x0b
        || ptb(&g.hw.io, gx.vmid) != x.ptb as u32
        || ptb(&s.hw.io, gy.vmid) != y.ptb as u32
        || s.hw.io.flushes != [(14, gy.vmid)]
        || s.hw.io.reg(LUT_ADDR + 4 * u64::from(gy.vmid)) != u32::from(y.pasid)
    {
        return TestResult::Fail("concurrent clients' translations crossed");
    }
    // Y next on gfx while its SDMA flush may still be pending elsewhere
    // (last_flush on another ring, not yet known complete): it keeps its
    // VMID but flushes again on this ring, as grab_used requires.
    let pending = |t| cs::job_done(0, [u32::MAX, 0, 0, 0], t);
    let again = crate::amdgpu_vmid::GrabRequest {
        ring: cs::ring_index(0, 0),
        ..request
    };
    match vmids.grab(again, &pending) {
        Some(gr) if gr.vmid == gy.vmid && gr.needs_flush => TestResult::Pass,
        _ => TestResult::Fail("cross-ring reuse without the pending flush"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_vmid_clients_on_two_rings_keep_their_own_translations
);

fn rdna2_vm_writeback_precedes_client_ib_and_job_fence() -> TestResult {
    use crate::amdgpu_pm4_defs::PACKET3_RELEASE_MEM;
    let l = crate::amdgpu_cp_navi22::tests::layout();
    let ibs = [Ib {
        va: IB_VA,
        dwords: 4,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: None,
        flush: Some(vm()),
        pasid_map: Some((0x10a0 + u32::from(VMID), PASID)),
        vm_fence: Some((0x3000, 7)),
        vmid: VMID,
        context_switch: true,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0x4000,
        seq: 7,
        wptr: 0,
        writes: RingWrites::default(),
    };
    let cp = encode_cp(l, &frame);
    let releases: Vec<_> = cp
        .iter()
        .enumerate()
        .filter(|(_, w)| **w == packet3(PACKET3_RELEASE_MEM, 6))
        .map(|(i, _)| i)
        .collect();
    let indirect = cp
        .iter()
        .position(|&w| w == packet3(PACKET3_INDIRECT_BUFFER, 2))
        .unwrap();
    if releases.len() != 2
        || releases[0] >= indirect
        || releases[1] <= indirect
        || cp[releases[0] + 3] != 0x3000
        || cp[releases[1] + 3] != 0x4000
    {
        return TestResult::Fail("CP VM and job completion use wrong address/order");
    }
    let sdma = encode_sdma(l, &frame);
    let releases: Vec<_> = sdma
        .windows(4)
        .enumerate()
        .filter(|(_, w)| w[0] == 5 | 3 << 16)
        .map(|(i, _)| i)
        .collect();
    let indirect = sdma
        .iter()
        .position(|&w| w == 4 | u32::from(VMID) << 16)
        .unwrap();
    if releases.len() != 2
        || releases[0] >= indirect
        || releases[1] <= indirect
        || sdma[releases[0] + 1] != 0x3000
        || sdma[releases[1] + 1] != 0x4000
    {
        return TestResult::Fail("SDMA VM and job completion use wrong address/order");
    }
    use crate::amdgpu_vmid::{GrabRequest, VmidManager};
    let mut manager = VmidManager::new(1, 2);
    let request = GrabRequest {
        owner: 123,
        pd_addr: 0x1000,
        tlb_seq: 0,
        pasid: 1,
        ring: 0,
    };
    let grant = manager.grab(request, &|_| false).unwrap();
    manager.commit_with_flush(request, grant, 7, 7 | 1 << 63);
    let reuse = manager.grab_from_completed(request, &[0, 0]);
    if reuse.is_none_or(|g| g.vmid != grant.vmid || g.needs_flush || g.map_pasid) {
        return TestResult::Fail("same-ring ordering should settle the VM programming fence");
    }
    let cross_ring = GrabRequest { ring: 1, ..request };
    if manager.grab_from_completed(cross_ring, &[7, 0]).is_some() {
        return TestResult::Fail("a foreign VM programming fence requires its own proof");
    }
    let foreign = GrabRequest {
        owner: 456,
        ..request
    };
    let mut full = manager.clone();
    let next = full.grab_from_completed(foreign, &[0, 0]).unwrap();
    full.commit_with_flush(foreign, next, 8, 8 | 1 << 63);
    if full.grab_from_completed(request, &[0, 0]).is_some() {
        return TestResult::Fail("unobserved active jobs cannot prove an idle VMID");
    }
    if full.grab_from_completed(request, &[7, 0]) != full.grab(request, &|ticket| ticket == 7) {
        return TestResult::Fail("retired LRU job must allow the normal VMID grant");
    }
    let mut wrap = VmidManager::new(1, 1);
    let last = u64::from(u32::MAX);
    wrap.commit_with_flush(request, grant, last, last | 1 << 63);
    if wrap.grab_from_completed(foreign, &[0]).is_some()
        || wrap.grab_from_completed(foreign, &[1]).is_none()
        || wrap
            .grab_from_completed(
                GrabRequest {
                    ring: 16,
                    ..foreign
                },
                &[1],
            )
            .is_some()
    {
        return TestResult::Fail("wrapped jobs require an observed fence from their own epoch");
    }
    let grant2 = manager
        .grab(cross_ring, &|ticket| ticket & (1 << 63) != 0)
        .unwrap();
    if grant2.vmid != grant.vmid || grant2.needs_flush || grant2.map_pasid {
        return TestResult::Fail("completed VM programming waited for unrelated job completion");
    }
    let foreign = manager
        .grab(
            GrabRequest {
                owner: 456,
                ..cross_ring
            },
            &|ticket| ticket & (1 << 63) != 0,
        )
        .unwrap();
    if foreign.vmid == grant.vmid {
        return TestResult::Fail("VM fence completion freed a VMID with a running job");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_vm_writeback_precedes_client_ib_and_job_fence
);

fn rdna2_sequences_wrap_without_zero_or_false_device_loss() -> TestResult {
    let (_pool, mut e) = gfx_engine();
    let ib = install(&mut e.hw.io, false, 0x1234_5678);
    let mut state = RingState::default();
    e.queue.seq = u32::MAX - 1;
    e.hw.io.mem.insert(e.queue.address(FENCE), u32::MAX - 1);
    if submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: vm(),
            context: 1,
            ibs: &[ib],
        },
    ) != Ok(u32::MAX)
        || completed(&mut e.hw, &e.queue) != Ok(u32::MAX)
        || e.hw
            .io
            .word(e.queue.address(crate::amdgpu_cp_navi22::VM_FENCE))
            != u32::MAX
    {
        return TestResult::Fail("all-ones fence value mistaken for a removed GPU");
    }
    if submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: reused(),
            context: 1,
            ibs: &[ib],
        },
    ) != Ok(1)
        || completed(&mut e.hw, &e.queue) != Ok(1)
    {
        return TestResult::Fail("wrapped queue emitted reserved zero sequence");
    }
    // Revoke between the progress sample and frame publication: rollback
    // must restore MAX, not zero (the predecessor of the skipped sequence).
    e.queue.seq = u32::MAX;
    e.hw.io.mem.insert(e.queue.address(FENCE), u32::MAX);
    e.hw.io.revoke = Some((
        crate::amdgpu_cp_navi22::tests::layout().hdp.unwrap().get() + 0xd1 * 4,
        1,
        e.hw.authority,
    ));
    let before = e.queue.wptr;
    if submit(
        &mut e.hw,
        &mut e.queue,
        &mut state,
        SubmitArgs {
            ring: Ring::Gfx,
            vm: reused(),
            context: 1,
            ibs: &[ib],
        },
    ) != Err(Error::Revoked)
        || e.queue.seq != u32::MAX
        || e.queue.wptr != before
    {
        return TestResult::Fail("failed wrapped submission changed sequence or ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_sequences_wrap_without_zero_or_false_device_loss
);

fn rdna2_kernel_sdma_fill_copy_and_validation() -> TestResult {
    let vram = pool(1 << 20);
    let mut engine = crate::amdgpu_sdma_navi22_queues::Engine {
        hw: hw(enabled()),
        queues: alloc::vec![
            Queue::new(&vram, Kind::Sdma, doorbell::SDMA0, fence::Engine::Sdma0).unwrap()
        ],
        state: crate::amdgpu_sdma_navi22_queues::State::Prepared,
        proof: Default::default(),
        nbio_v7_2: None,
    };
    if run(engine.start()).is_err() || run(engine.test_ib()).is_err() {
        return TestResult::Fail("kernel SDMA setup");
    }
    let ops = [
        KernelOp::Fill {
            dst: IB_MC,
            bytes: 32,
            value: 0x1234_abcd,
        },
        KernelOp::Copy {
            src: IB_MC,
            dst: DST_MC,
            bytes: 32,
        },
    ];
    let seq = submit_kernel(&mut engine.hw, &mut engine.queues[0], &ops, None).unwrap();
    if run(wait_fence(&mut engine.hw, &engine.queues[0], seq)).is_err()
        || (0..8).any(|i| engine.hw.io.word(DST_MC + i * 4) != 0x1234_abcd)
    {
        return TestResult::Fail("kernel SDMA fill/copy/fence execution");
    }
    let before = (
        engine.queues[0].wptr,
        engine.queues[0].seq,
        engine.hw.io.writes.len(),
    );
    for ops in [
        alloc::vec![],
        alloc::vec![KernelOp::Fill {
            dst: 3,
            bytes: 4,
            value: 0
        }],
        alloc::vec![KernelOp::Copy {
            src: 0x1000,
            dst: 0x1004,
            bytes: 16
        }],
        alloc::vec![KernelOp::Copy {
            src: u64::MAX,
            dst: DST_MC,
            bytes: 4
        }],
        alloc::vec![KernelOp::Fill {
            dst: 0,
            bytes: 1 << 40,
            value: 0
        }],
    ] {
        if submit_kernel(&mut engine.hw, &mut engine.queues[0], &ops, None) != Err(Error::Invalid)
            || (
                engine.queues[0].wptr,
                engine.queues[0].seq,
                engine.hw.io.writes.len(),
            ) != before
        {
            return TestResult::Fail("invalid kernel job mutated ring or MMIO");
        }
    }
    let layout = engine.hw.layout;
    let words = kernel_words(
        layout,
        0,
        &[KernelOp::Fill {
            dst: IB_MC,
            bytes: MAX_PACKET_BYTES + 4,
            value: 7,
        }],
        None,
        (DST_MC, 9),
    )
    .unwrap();
    // amdgpu_ib_schedule brackets kernel copies/fills: SDMA0's NBIO HDP
    // flush poll first, the HDP read-cache invalidate right before the fence.
    let fence_words = pm4::sdma_fence(DST_MC, 9);
    let tail = words.len() - fence_words.len();
    if words[..6] != sdma_hdp_flush(layout, 0)[..]
        || words[..6]
            != [
                8 | (1 << 26) | (3 << 28),
                bank_reg(layout.nbio, HDP_FLUSH_DONE) << 2,
                bank_reg(layout.nbio, HDP_FLUSH_REQ) << 2,
                0x400,
                0x400,
                (0xfff << 16) | 10,
            ]
        || words[tail - 3..tail]
            != [
                14 | (0xf << 28),
                bank_reg(layout.hdp.unwrap().get(), HDP_READ_CACHE_INVALIDATE),
                1,
            ]
        || words[tail..] != fence_words[..]
    {
        return TestResult::Fail("kernel SDMA frame lacks Linux's HDP bracket");
    }
    if words[6..16]
        != [
            11,
            IB_MC as u32,
            (IB_MC >> 32) as u32,
            7,
            (MAX_PACKET_BYTES - 1) as u32,
            11,
            (IB_MC + MAX_PACKET_BYTES) as u32,
            ((IB_MC + MAX_PACKET_BYTES) >> 32) as u32,
            7,
            3,
        ]
    {
        return TestResult::Fail("SDMA5 multi-packet count/address encoding");
    }
    // A VMID 0 flush comes first, through SDMA0's own engine.
    let fill = [KernelOp::Fill {
        dst: IB_MC,
        bytes: MAX_PACKET_BYTES + 4,
        value: 7,
    }];
    let report = (DST_MC + 64, 5);
    let flushed = kernel_words(layout, 0, &fill, Some(report), (DST_MC, 9)).unwrap();
    let first = sdma_gart_flush(13, report);
    if flushed[..first.len()] != first[..] || flushed[first.len()..] != words[..] {
        return TestResult::Fail("the flush does not come before the operations");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_kernel_sdma_fill_copy_and_validation
);

/// Mesa places IBs in the high half (`0xffff_8xxx_xxxx_xxxx`). VM lookups use
/// the hole-stripped address, but the packet must carry the sign-extended
/// one, as Linux emits `ib->gpu_addr = chunk_ib->va_start`: the CP raises
/// `CP_GFX_ERROR.SUA_ERROR` on a stripped `0x0000_8xxx` (in-hole) address
/// and never fetches the IB (RX 6750 XT, first client GFX job).
fn navi22_high_half_ib_is_emitted_sign_extended() -> TestResult {
    let l = crate::amdgpu_cp_navi22::tests::layout();
    const CLIENT: u64 = 0xffff_8001_0021_8000;
    let client = crate::amdgpu_cs::Ib {
        va_start: crate::amdgpu_vm::strip_hole(CLIENT),
        length_dw: 0xe0,
        ip_type: 0,
        ip_instance: 0,
        ring: 0,
        flags: 0,
    };
    let ib = Ib::from(&client);
    if ib.va != 0x0000_8001_0021_8000 || ib.gpu_addr() != CLIENT {
        return TestResult::Fail("stripped lookup address or sign-extended packet address wrong");
    }
    let low = Ib {
        va: IB_VA,
        dwords: 4,
        flags: 0,
    };
    if low.gpu_addr() != IB_VA {
        return TestResult::Fail("low-half address changed by sign extension");
    }
    let ibs = [ib];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: VMID,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0x4000,
        seq: 2,
        wptr: 0,
        writes: RingWrites::default(),
    };
    let cp = encode_cp(l, &frame);
    let Some(at) = cp
        .iter()
        .position(|&w| w == packet3(PACKET3_INDIRECT_BUFFER, 2))
    else {
        return TestResult::Fail("no INDIRECT_BUFFER");
    };
    if cp[at + 1] != 0x0021_8000 || cp[at + 2] != 0xffff_8001 {
        return TestResult::Fail("gfx INDIRECT_BUFFER carries a stripped (in-hole) address");
    }
    let sdma = encode_sdma(
        l,
        &Frame {
            gfx: false,
            engine: 4,
            ..frame
        },
    );
    let Some(at) = sdma.iter().position(|&w| w == 4 | u32::from(VMID) << 16) else {
        return TestResult::Fail("no SDMA INDIRECT");
    };
    if sdma[at + 1] != 0x0021_8000 || sdma[at + 2] != 0xffff_8001 {
        return TestResult::Fail("SDMA INDIRECT carries a stripped (in-hole) address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_high_half_ib_is_emitted_sign_extended
);
