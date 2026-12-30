// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the GFX11 submitter: per-die tables, the frame
//! encoder against `gfx_v11_0.c`, fences, context switch, preamble install,
//! and end-to-end submission on a fixture ring backend. No hardware is
//! touched; the backend records emitted words and reports completion when
//! the test says so.

use super::*;
use crate::amdgpu_gart::tests as gart;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

/// A test layout with distinctive bases, so a wrong window shows up as a
/// wrong dword rather than a right-looking one. The HDP values are test
/// values, not hardware values: the layout is the platform lane's input,
/// and the test pins that the encoder puts the layout's values in the
/// right slots.
fn layout() -> Gfx11Layout {
    Gfx11Layout {
        gc_base: 0,
        gc_base_1: 0xa000,
        oss_base: 0,
        hdp_flush: HdpFlush {
            req: 0x5000,
            done: 0x5004,
            gfx_mask: 0x1,
            compute_mask: 0x4,
        },
        hdp_read_cache_invalidate: Some(0x60d1),
    }
}

fn config(die: Gfx11Die) -> SubmitterConfig {
    SubmitterConfig {
        die,
        layout: layout(),
        inv_engines: [0, 4],
        client_vmids: CLIENT_VMIDS,
        gc: None,
    }
}

/// A Navi31-like discovery geometry: 6 SE x 2 SA x 8 CU = 96 CU, so the
/// GDS wave-id limit is 96 * 32 - 1 = 3071.
fn navi31_gc() -> GcInfo {
    GcInfo {
        num_se: 6,
        num_sa_per_se: 2,
        num_cu_per_sa: 8,
        ..GcInfo::default()
    }
}

/// The ring backend tests drive: records emitted words, answers fences
/// from per-ring slots the test sets. Nothing here pretends to be hardware.
struct FixtureBackend {
    emitted: SharedRegistryLock<Vec<(Ring, Vec<u32>)>>,
    fence: [u64; 3],
    vm_fence: [u64; 3],
    completed: [AtomicU32; 3],
    vm_completed: [AtomicU32; 3],
    vm_reads: AtomicU32,
    dark: AtomicBool,
    busy: AtomicBool,
    attempts: AtomicU32,
}
impl FixtureBackend {
    fn new() -> Self {
        Self {
            emitted: SharedRegistryLock::new(Vec::new()),
            fence: [0x1000_0000, 0x2000_0000, 0],
            vm_fence: [0x1000_1000, 0x2000_1000, 0],
            completed: [const { AtomicU32::new(0) }; 3],
            vm_completed: [const { AtomicU32::new(0) }; 3],
            vm_reads: AtomicU32::new(0),
            dark: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            attempts: AtomicU32::new(0),
        }
    }
    fn id(ring: Ring) -> usize {
        match ring {
            Ring::Gfx => 0,
            Ring::Compute => 1,
            Ring::GfxSecondary => 2,
        }
    }
    fn last_emitted(&self, ring: Ring) -> Vec<u32> {
        self.emitted
            .lock()
            .iter()
            .rev()
            .find(|(r, _)| *r == ring)
            .map(|(_, w)| w.clone())
            .unwrap_or_default()
    }
    fn emitted_count(&self, ring: Ring) -> usize {
        self.emitted
            .lock()
            .iter()
            .filter(|(r, _)| *r == ring)
            .count()
    }
    /// Report sequence `seq` complete on `ring` (job fence and VM fence).
    fn complete(&self, ring: Ring, seq: u32) {
        let id = Self::id(ring);
        self.completed[id].store(seq, Ordering::Release);
        self.vm_completed[id].store(seq, Ordering::Release);
    }
    /// The device stops answering: every progress sample fails.
    fn go_dark(&self) {
        self.dark.store(true, Ordering::Release);
    }
}
impl RingBackend for FixtureBackend {
    fn fence_address(&self, ring: Ring) -> Option<u64> {
        match ring {
            Ring::GfxSecondary => None,
            _ => Some(self.fence[Self::id(ring)]),
        }
    }
    fn vm_fence_address(&self, ring: Ring) -> Option<u64> {
        match ring {
            Ring::GfxSecondary => None,
            _ => Some(self.vm_fence[Self::id(ring)]),
        }
    }
    fn emit(&self, ring: Ring, words: &[u32]) -> Result<(), Error> {
        self.attempts.fetch_add(1, Ordering::AcqRel);
        if self.busy.load(Ordering::Acquire) {
            return Err(Error::Busy);
        }
        self.emitted.lock().push((ring, words.to_vec()));
        Ok(())
    }
    fn force_completion(&self, ring: Ring, seq: u32) {
        self.complete(ring, seq);
    }
    fn completed(&self, ring: Ring) -> Option<u32> {
        if self.dark.load(Ordering::Acquire) {
            return None;
        }
        Some(self.completed[Self::id(ring)].load(Ordering::Acquire))
    }
    fn vm_completed(&self, ring: Ring) -> Option<u32> {
        self.vm_reads.fetch_add(1, Ordering::Relaxed);
        if self.dark.load(Ordering::Acquire) {
            return None;
        }
        Some(self.vm_completed[Self::id(ring)].load(Ordering::Acquire))
    }
}

/// A client space with one GTT buffer of `size` bytes mapped R/W/X at
/// `va` (sign-extended, as radeonsi passes it): the `VmState` a submit
/// runs in, with a root page table and a PASID.
fn client_space(card: u32, va: u64, size: u64) -> (crate::amdgpu_gem::GemState, VmState, u32) {
    let amd = |nr: u32| 0xc000_0000 | (0x64 << 8) | (0x40 + nr);
    let gem = crate::amdgpu_gem::GemState::new();
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&size.to_le_bytes());
    create[16..24].copy_from_slice(&u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        amd(uapi::DRM_AMDGPU_GEM_CREATE),
        create.as_mut_ptr() as usize,
        &gem,
    )
    .unwrap();
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let vm = VmState::for_card(card);
    let mut map = [0u8; 40];
    map[0..4].copy_from_slice(&handle.to_le_bytes());
    map[8..12].copy_from_slice(&uapi::AMDGPU_VA_OP_MAP.to_le_bytes());
    map[12..16].copy_from_slice(&0x0eu32.to_le_bytes());
    map[16..24].copy_from_slice(&va.to_le_bytes());
    map[32..40].copy_from_slice(&size.to_le_bytes());
    crate::amdgpu_vm::dispatch(
        amd(uapi::DRM_AMDGPU_GEM_VA),
        map.as_mut_ptr() as usize,
        &vm,
        &gem,
        None,
    )
    .unwrap();
    (gem, vm, handle)
}

/// Drive a future to completion on the calling thread, as
/// `amdgpu_cs_liveness_tests.rs` does. A closure cannot be generic, and
/// these tests drive both `submit` (`Result<u64, _>`) and `wait`
/// (`Result<bool, _>`).
fn run<F: Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn gfx_submission(ctx_id: u32, va: u64) -> crate::amdgpu_cs::Submission {
    crate::amdgpu_cs::Submission {
        ctx_id,
        ibs: alloc::vec![crate::amdgpu_cs::Ib {
            va_start: va,
            length_dw: 4,
            ip_type: uapi::AMDGPU_HW_IP_GFX,
            ip_instance: 0,
            ring: 0,
            flags: 0,
        }],
        in_syncobjs: Vec::new(),
        out_syncobjs: Vec::new(),
        bo_handles: None,
        dependencies: Vec::new(),
        user_fence: None,
        fence_buffer: None,
    }
}

fn gfx11_die_table_matches_corrected_pairing() -> TestResult {
    // Lane 1's corrected pairing: Navi31 11.0.0, Navi32 11.0.3, Navi33 11.0.2.
    for (gc, die) in [
        ((11u8, 0u8, 0u8), Gfx11Die::Navi31),
        ((11, 0, 3), Gfx11Die::Navi32),
        ((11, 0, 2), Gfx11Die::Navi33),
        ((11, 0, 1), Gfx11Die::Phoenix),
    ] {
        if Gfx11Die::from_gc(gc.0, gc.1, gc.2) != Some(die) {
            return TestResult::Fail("a corrected die did not resolve from its GC version");
        }
        if die.gc_version() != gc {
            return TestResult::Fail("a die did not round-trip its GC version");
        }
    }
    // Encoding admission never admits another generation.
    if Gfx11Die::from_gc(11, 5, 0).is_some() || Gfx11Die::from_gc(12, 0, 1).is_some() {
        return TestResult::Fail("Strix or Navi48 resolved as a GC11.0 die");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_die_table_matches_corrected_pairing
);

fn gfx11_gfxhub_tables_are_per_die() -> TestResult {
    // gfxhub_v3_0 (GC 11.0.0 offsets) for Navi31; gfxhub_v3_0_3
    // (GC 11.0.3 offsets, +0x10) for Navi32; Navi33 takes the v3_0 table
    // (gmc_v11_0_set_gfxhub_funcs defaults everything but 11.0.3 to v3_0).
    let n31 = gfxhub_regs(Gfx11Die::Navi31);
    let n32 = gfxhub_regs(Gfx11Die::Navi32);
    let n33 = gfxhub_regs(Gfx11Die::Navi33);
    if n31
        != (GfxHubRegs {
            ptb_lo: 0x16f3,
            inv_req: 0x16ab,
            inv_ack: 0x16bd,
        })
    {
        return TestResult::Fail("Navi31 must take the gfxhub_v3_0 table");
    }
    if n32
        != (GfxHubRegs {
            ptb_lo: 0x1703,
            inv_req: 0x16bb,
            inv_ack: 0x16cd,
        })
    {
        return TestResult::Fail("Navi32 must take the gfxhub_v3_0_3 table");
    }
    if n33 != n31 {
        return TestResult::Fail("Navi33 must share Navi31's gfxhub_v3_0 table");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gfx11-submit", gfx11_gfxhub_tables_are_per_die);

fn gfx11_invalidate_request_matches_linux_fields() -> TestResult {
    // PER_VMID_INVALIDATE_REQ at 0, L2_PTES/PDE0/PDE1/PDE2/L1_PTES at
    // 0x13..0x17, flush_type 0: (1 << vmid) | 0xF80000.
    for (vmid, want) in [
        (0u8, 0x00f8_0001u32),
        (1, 0x00f8_0002),
        (7, 0x00f8_0080),
        (15, 0x00f8_8000),
    ] {
        if invalidate_request(vmid) != want {
            return TestResult::Fail("the invalidate request for a VMID is wrong");
        }
    }
    // The tile-steering override is 0 on GFX11 (gfx_v11_0_constants_init).
    if TILE_STEERING_OVERRIDE != 0 {
        return TestResult::Fail("the tile-steering override must be 0");
    }
    // The GDS limit is total_cu * 32 - 1, masked to 12 bits.
    if gds_max_wave_id(Some(navi31_gc())) != Some(3071) || gds_max_wave_id(None).is_some() {
        return TestResult::Fail("the GDS wave-id limit does not follow the discovery geometry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_invalidate_request_matches_linux_fields
);

fn gfx11_release_mem_fence_matches_gfx_v11_0() -> TestResult {
    let fence = release_mem_fence(0x1234_5678_9abc_def0, 0x42);
    // PACKET3(RELEASE_MEM, 6): 0xC0064900.
    if fence[0] != 0xc006_4900 {
        return TestResult::Fail("the fence header must be PACKET3(RELEASE_MEM, 6)");
    }
    // SEQ | GL2_WB | GLM_INV | GLM_WB | CACHE_POLICY(3) | EVENT_TYPE(0x14)
    // | EVENT_INDEX(5): 0x06603514.
    if fence[1] != 0x0660_3514 {
        return TestResult::Fail("the fence GCR does not match gfx_v11_0_ring_emit_fence");
    }
    // DATA_SEL(1) | INT_SEL(2): 0x22000000.
    if fence[2] != 0x2200_0000 {
        return TestResult::Fail("the fence must write 32-bit data with an EOP interrupt");
    }
    if fence[3] != 0x9abc_def0 || fence[4] != 0x1234_5678 || fence[5] != 0x42 {
        return TestResult::Fail("the fence address or sequence landed in the wrong dword");
    }
    if fence[6] != 0 || fence[7] != 0 || fence.len() != 8 {
        return TestResult::Fail("the fence is eight dwords with a zero tail");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_release_mem_fence_matches_gfx_v11_0
);

fn gfx11_context_control_switch_bits() -> TestResult {
    // gfx_v11_0_ring_emit_cntxcntl: load_enable alone without a switch.
    if context_control(false)
        != [
            pm4::packet3(pm4::PACKET3_CONTEXT_CONTROL, 1),
            0x8000_0000,
            0,
        ]
    {
        return TestResult::Fail("CONTEXT_CONTROL without a switch must be load_enable alone");
    }
    // With a switch: load_global_config/uconfig (0x8001), load_cs_sh_regs
    // (0x01000000), load_per_context_state + load_gfx_sh_regs (0x10002).
    if context_control(true)[1] != 0x8101_8003 {
        return TestResult::Fail("CONTEXT_CONTROL with a switch has the wrong load bits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_context_control_switch_bits
);

fn gfx11_encode_gfx_frame_order() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi31);
    let ibs = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: Some((0xaaaa_0000, 7)),
        flush: Some(VmRef {
            vmid: 3,
            page_table_base: 0x0001_2345_6789_abcd,
            pasid: 5,
            flush: true,
            map_pasid: true,
        }),
        pasid_map: Some((0x3, 5)),
        vm_fence: Some((0xbbbb_0000, 9)),
        vmid: 3,
        context_switch: true,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0xcccc_0000,
        user_fence: None,
        gart_flush: None,
        seq: 11,
    };
    let w = match encode_cp(&lay, &hub, &frame) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a well-formed gfx frame was refused"),
    };
    // 7 (sync) + 5+5 (PTB) + 7 (inv wait) + 2 (PFP_SYNC_ME) + 5 (LUT)
    // + 8 (VM fence) + 7 (HDP flush) + 3 (CONTEXT_CONTROL) + 2 (FRAME start)
    // + 4 (IB) + 2 (FRAME end) + 5 (HDP invalidate) + 8 (fence)
    // + 2 (SWITCH_BUFFER) = 72.
    if w.len() != 72 {
        return TestResult::Fail("a full gfx frame must be 72 dwords");
    }
    let p3 = pm4::packet3;
    // Pipeline sync: WAIT_REG_MEM on the ring fence, function equal.
    if w[0] != p3(pm4::PACKET3_WAIT_REG_MEM, 5) || w[1] != 0x113 || w[2] != 0xaaaa_0000 || w[4] != 7
    {
        return TestResult::Fail("the pipeline sync must open the frame");
    }
    // VM flush: PTB LO/HI for VMID 3 (0x16f3 + 2*3), then the invalidate
    // request wait on engine 0.
    if w[7] != p3(pm4::PACKET3_WRITE_DATA, 3) || w[9] != 0x16f9 || w[11] != 0x6789_abcd {
        return TestResult::Fail("the PTB LO write is wrong");
    }
    if w[14] != 0x16fa || w[16] != 0x0001_2345 {
        return TestResult::Fail("the PTB HI write is wrong");
    }
    if w[17] != p3(pm4::PACKET3_WAIT_REG_MEM, 5)
        || w[18] != 0x143
        || w[19] != 0x16ab
        || w[20] != 0x16bd
        || w[21] != 0x00f8_0008
        || w[22] != 0x8
    {
        return TestResult::Fail("the invalidate wait is wrong");
    }
    // PFP_SYNC_ME, then the PASID LUT write (OSS base + 0 + VMID 3).
    if w[24] != p3(pm4::PACKET3_PFP_SYNC_ME, 0) || w[28] != 0x3 || w[30] != 5 {
        return TestResult::Fail("PFP_SYNC_ME or the PASID map is wrong");
    }
    // VM fence: RELEASE_MEM with sequence 9.
    if w[31] != 0xc006_4900 || w[36] != 9 {
        return TestResult::Fail("the VM fence must follow the PASID map");
    }
    // HDP flush: WAIT_REG_MEM on the layout's req/done with the gfx mask.
    if w[39] != p3(pm4::PACKET3_WAIT_REG_MEM, 5)
        || w[40] != 0x143
        || w[41] != 0x5000
        || w[42] != 0x5004
        || w[43] != 0x1
    {
        return TestResult::Fail("the HDP flush is wrong");
    }
    // CONTEXT_CONTROL with the switch bits, FRAME_CONTROL start.
    if w[46] != p3(pm4::PACKET3_CONTEXT_CONTROL, 1) || w[47] != 0x8101_8003 {
        return TestResult::Fail("the context switch must load the context state");
    }
    if w[49] != p3(pm4::PACKET3_FRAME_CONTROL, 0) || w[50] != 0 {
        return TestResult::Fail("FRAME_CONTROL must open the IBs");
    }
    // The IB: INDIRECT_BUFFER, vmid 3 in the control dword.
    if w[51] != p3(pm4::PACKET3_INDIRECT_BUFFER, 2) || w[52] != 0x1000 || w[54] != 0x0300_0004 {
        return TestResult::Fail("the IB packet is wrong");
    }
    // FRAME_CONTROL end, HDP invalidate, fence, SWITCH_BUFFER.
    if w[55] != p3(pm4::PACKET3_FRAME_CONTROL, 0) || w[56] != (1 << 28) {
        return TestResult::Fail("FRAME_CONTROL must close the IBs");
    }
    if w[57] != p3(pm4::PACKET3_WRITE_DATA, 3) || w[59] != 0x60d1 || w[61] != 1 {
        return TestResult::Fail("the HDP invalidate is wrong");
    }
    if w[62] != 0xc006_4900 || w[67] != 11 {
        return TestResult::Fail("the job fence must carry sequence 11");
    }
    if w[70] != p3(pm4::PACKET3_SWITCH_BUFFER, 0) || w[71] != 0 {
        return TestResult::Fail("SWITCH_BUFFER must close the frame");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gfx11-submit", gfx11_encode_gfx_frame_order);

/// The ring writes the user fence as one 64-bit RELEASE_MEM after the IBs
/// and before the job fence: the full ticket in one packet, so a polling
/// reader never sees a torn value, and nothing more once the job's end is
/// seen. With no user fence the frame is the 72-dword frame above. A flush
/// of VMID 0 and its report open the frame.
fn gfx11_encode_gfx_frame_writes_the_user_fence() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi31);
    let ibs = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: Some((0xaaaa_0000, 7)),
        flush: Some(VmRef {
            vmid: 3,
            page_table_base: 0x0001_2345_6789_abcd,
            pasid: 5,
            flush: true,
            map_pasid: true,
        }),
        pasid_map: Some((0x3, 5)),
        vm_fence: Some((0xbbbb_0000, 9)),
        vmid: 3,
        context_switch: true,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0xcccc_0000,
        // Ring index 2, sequence 11: the ticket's high dword is nonzero.
        user_fence: Some((0xdddd_0000, (2 << 32) | 11)),
        gart_flush: None,
        seq: 11,
    };
    let w = match encode_cp(&lay, &hub, &frame) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a well-formed gfx frame was refused"),
    };
    if w.len() != 80 {
        return TestResult::Fail("a gfx frame with a user fence must be 80 dwords");
    }
    // The user fence at 62: RELEASE_MEM with DATA_SEL 2 (64-bit, no
    // interrupt), the slot address, and the full ticket (low 11, high 2).
    // Then the job fence at 70, and SWITCH_BUFFER closes the frame.
    if w[70] != 0xc006_4900 || w[72] >> 29 != 1 || w[73] != 0xcccc_0000 || w[75] != 11 {
        return TestResult::Fail("the job fence must come last and carry sequence 11");
    }
    if w[62] != 0xc006_4900
        || w[63] != w[71]
        || w[64] != 0x4000_0000
        || w[65] != 0xdddd_0000
        || w[66] != 0
        || w[67] != 11
        || w[68] != 2
        || w[69] != 0
    {
        return TestResult::Fail("the user fence packet is not one 64-bit RELEASE_MEM");
    }
    if w[78] != pm4::packet3(pm4::PACKET3_SWITCH_BUFFER, 0) || w[79] != 0 {
        return TestResult::Fail("SWITCH_BUFFER must close the frame after the fences");
    }
    let plain = match encode_cp(
        &lay,
        &hub,
        &Frame {
            user_fence: None,
            ..frame
        },
    ) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a well-formed gfx frame was refused"),
    };
    if plain.len() != 72 || plain.windows(8).any(|p| p[2] == 0x4000_0000) {
        return TestResult::Fail("a frame without a user fence wrote one anyway");
    }
    let flushed = match encode_cp(
        &lay,
        &hub,
        &Frame {
            gart_flush: Some((0x9_0000_1000, (4 << 32) | 6)),
            ..frame
        },
    ) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a frame that flushes VMID 0 was refused"),
    };
    // The invalidate of VMID 0 alone on the ring's own engine, waited for,
    // then its report; the rest is the frame above.
    if flushed.len() != 95
        || flushed[15..] != w[..]
        || flushed[..7] != wait_reg_mem(1, 0, 1, 0x16ab, 0x16bd, 0x00f8_0001, 1, 0x20)
        || flushed[7..15] != release_mem_fence_64(0x9_0000_1000, (4 << 32) | 6)
    {
        return TestResult::Fail("the flush of VMID 0 and its report must open the frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_encode_gfx_frame_writes_the_user_fence
);

fn gfx11_encode_compute_frame_has_no_gfx_packets() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi31);
    let ibs = [Ib {
        va: 0x2000,
        dwords: 8,
        flags: uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
    }];
    let frame = Frame {
        gfx: false,
        engine: 4,
        sync: None,
        flush: Some(VmRef {
            vmid: 2,
            page_table_base: 0x1000,
            pasid: 3,
            flush: true,
            map_pasid: false,
        }),
        pasid_map: None,
        vm_fence: None,
        vmid: 2,
        context_switch: false,
        gds_max_wave_id: Some(3071),
        ibs: &ibs,
        fence: 0xdddd_0000,
        user_fence: None,
        gart_flush: None,
        seq: 5,
    };
    let w = match encode_cp(&lay, &hub, &frame) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a well-formed compute frame was refused"),
    };
    let p3 = pm4::packet3;
    // No CONTEXT_CONTROL, FRAME_CONTROL, SWITCH_BUFFER or PFP_SYNC_ME on a
    // compute ring.
    if w.iter().any(|&d| {
        d == p3(pm4::PACKET3_CONTEXT_CONTROL, 1)
            || d == p3(pm4::PACKET3_FRAME_CONTROL, 0)
            || d == p3(pm4::PACKET3_SWITCH_BUFFER, 0)
            || d == p3(pm4::PACKET3_PFP_SYNC_ME, 0)
    }) {
        return TestResult::Fail("a compute frame must not carry gfx-only packets");
    }
    // The GDS reset: SET_CONFIG_REG, GDS_COMPUTE_MAX_WAVE_ID, the limit.
    let Some(at) = w.windows(3).position(|t| {
        t[0] == p3(pm4::PACKET3_SET_CONFIG_REG, 1) && t[1] == GDS_COMPUTE_MAX_WAVE_ID
    }) else {
        return TestResult::Fail("the GDS reset packet is missing");
    };
    if w[at + 2] != 3071 {
        return TestResult::Fail("the GDS reset must carry the discovery limit");
    }
    // The IB: INDIRECT_BUFFER_VALID (1 << 23) set, vmid 2 in the control.
    let Some(ib) = w
        .windows(4)
        .position(|t| t[0] == p3(pm4::PACKET3_INDIRECT_BUFFER, 2))
    else {
        return TestResult::Fail("the compute IB is missing");
    };
    if w[ib + 3] != 8 | (2 << 24) | (1 << 23) {
        return TestResult::Fail("the compute IB control dword is wrong");
    }
    // The HDP flush uses ME (eng_sel 0): WAIT_REG_MEM dword 1 is 0x43.
    let Some(hdp) = w
        .windows(7)
        .position(|t| t[0] == p3(pm4::PACKET3_WAIT_REG_MEM, 5) && t[2] == 0x5000)
    else {
        return TestResult::Fail("the compute HDP flush is missing");
    };
    if w[hdp + 1] != 0x43 || w[hdp + 4] != 0x4 {
        return TestResult::Fail("the compute HDP flush must use ME with the compute mask");
    }
    // A GDS reset without a discovered limit is refused, not guessed.
    let mut no_gds = frame;
    no_gds.gds_max_wave_id = None;
    if encode_cp(&lay, &hub, &no_gds).is_ok() {
        return TestResult::Fail("a GDS reset without a limit must be refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_encode_compute_frame_has_no_gfx_packets
);

fn gfx11_encode_skips_flush_and_sync_without_switch() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi32);
    let ibs = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: 1,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0xcccc_0000,
        user_fence: None,
        gart_flush: None,
        seq: 2,
    };
    let w = match encode_cp(&lay, &hub, &frame) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a no-flush gfx frame was refused"),
    };
    let p3 = pm4::packet3;
    // No pipeline sync (WAIT_REG_MEM on the fence), no PTB writes, no
    // PASID map, no VM fence: the only WAIT_REG_MEM is the HDP flush.
    let waits = w
        .windows(7)
        .filter(|t| t[0] == p3(pm4::PACKET3_WAIT_REG_MEM, 5))
        .count();
    if waits != 1 {
        return TestResult::Fail("a no-flush frame must wait only for the HDP flush");
    }
    if w.iter().any(|&d| d == 0x1703 || d == 0x1704) {
        return TestResult::Fail("a no-flush frame must not write the Navi32 PTB regs");
    }
    // CONTEXT_CONTROL is still emitted, with load_enable alone.
    let Some(at) = w
        .windows(3)
        .position(|t| t[0] == p3(pm4::PACKET3_CONTEXT_CONTROL, 1))
    else {
        return TestResult::Fail("CONTEXT_CONTROL must still be emitted");
    };
    if w[at + 1] != 0x8000_0000 {
        return TestResult::Fail("no context switch must load nothing extra");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_encode_skips_flush_and_sync_without_switch
);

fn gfx11_encode_mem_sync_packet() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi31);
    let ibs = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC,
    }];
    let frame = Frame {
        gfx: true,
        engine: 0,
        sync: None,
        flush: None,
        pasid_map: None,
        vm_fence: None,
        vmid: 1,
        context_switch: false,
        gds_max_wave_id: None,
        ibs: &ibs,
        fence: 0xcccc_0000,
        user_fence: None,
        gart_flush: None,
        seq: 1,
    };
    let w = match encode_cp(&lay, &hub, &frame) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("a mem-sync frame was refused"),
    };
    let p3 = pm4::packet3;
    let Some(at) = w
        .windows(8)
        .position(|t| t[0] == p3(pm4::PACKET3_ACQUIRE_MEM, 6))
    else {
        return TestResult::Fail("the ACQUIRE_MEM packet is missing");
    };
    // gfx_v11_0_emit_mem_sync: coher 0 / 0xffffffff / 0xffffff / 0 / 0,
    // poll 10, GCR 0xC3B1 (GL2_INV|GL2_WB|GLM_INV|GLM_WB|GL1_INV|GLV_INV|
    // GLK_INV|GLI_INV).
    if w[at + 1] != 0
        || w[at + 2] != 0xffff_ffff
        || w[at + 3] != 0x00ff_ffff
        || w[at + 6] != 10
        || w[at + 7] != 0xC3B1
    {
        return TestResult::Fail("the ACQUIRE_MEM packet does not match gfx_v11_0_emit_mem_sync");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gfx11-submit", gfx11_encode_mem_sync_packet);

fn gfx11_validate_refuses_bad_submissions() -> TestResult {
    let lay = layout();
    let _ = lay;
    let vm = VmRef {
        vmid: 1,
        page_table_base: 0x1000,
        pasid: 1,
        flush: false,
        map_pasid: false,
    };
    let good = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    }];
    if validate(Ring::Gfx, vm, &good).is_err() {
        return TestResult::Fail("a well-formed submission was refused");
    }
    let bad_vmid = VmRef { vmid: 0, ..vm };
    let bad_vmid16 = VmRef { vmid: 16, ..vm };
    let empty: [Ib; 0] = [];
    let too_many = [Ib {
        va: 0x1000,
        dwords: 4,
        flags: 0,
    }; MAX_IBS_GFX + 1];
    let zero = [Ib {
        va: 0x1000,
        dwords: 0,
        flags: 0,
    }];
    let huge = [Ib {
        va: 0x1000,
        dwords: MAX_IB_DWORDS + 1,
        flags: 0,
    }];
    let unaligned = [Ib {
        va: 0x1002,
        dwords: 4,
        flags: 0,
    }];
    for (ring, v, ibs) in [
        (Ring::Gfx, bad_vmid, good.as_slice()),
        (Ring::Gfx, bad_vmid16, good.as_slice()),
        (Ring::Gfx, vm, empty.as_slice()),
        (Ring::Gfx, vm, too_many.as_slice()),
        (Ring::Gfx, vm, zero.as_slice()),
        (Ring::Gfx, vm, huge.as_slice()),
        (Ring::Gfx, vm, unaligned.as_slice()),
        (Ring::GfxSecondary, vm, good.as_slice()),
    ] {
        if validate(ring, v, ibs).is_ok() {
            return TestResult::Fail("an invalid submission was accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_validate_refuses_bad_submissions
);

fn gfx11_preamble_install_emits_csb_and_secondary() -> TestResult {
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::new(0x9d31_0801, config(Gfx11Die::Navi31), backend.clone());
    if submitter.preamble_installed() {
        return TestResult::Fail("the preamble must start uninstalled");
    }
    if submitter.install_preamble(2).is_err() {
        return TestResult::Fail("preamble install was refused");
    }
    if !submitter.preamble_installed() {
        return TestResult::Fail("preamble install must set the flag");
    }
    let csb = backend.last_emitted(Ring::Gfx);
    if csb.len() as u32 != amdgpu_clearstate::CSB_DWORDS || csb.len() != 960 {
        return TestResult::Fail("the CSB must be 960 dwords");
    }
    if csb[0] != pm4::packet3(pm4::PACKET3_PREAMBLE_CNTL, 0)
        || csb[1] != amdgpu_clearstate::PREAMBLE_BEGIN_CLEAR_STATE
    {
        return TestResult::Fail("the CSB must open with BEGIN_CLEAR_STATE");
    }
    let second = backend.last_emitted(Ring::GfxSecondary);
    if second.len() != 2 || second[0] != pm4::packet3(pm4::PACKET3_CLEAR_STATE, 0) || second[1] != 0
    {
        return TestResult::Fail("the second gfx ring must get only CLEAR_STATE");
    }
    // One gfx ring: no secondary emission.
    let backend1 = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let one = Navi31Submitter::new(0x9d31_0802, config(Gfx11Die::Navi31), backend1.clone());
    if one.install_preamble(1).is_err() || backend1.emitted_count(Ring::GfxSecondary) != 0 {
        return TestResult::Fail("one gfx ring must not emit a secondary CLEAR_STATE");
    }
    // A GC window-1 base outside the context aperture fails closed.
    let mut bad = config(Gfx11Die::Navi31);
    bad.layout.gc_base_1 = 0;
    let backend2 = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let bad_submitter = Navi31Submitter::new(0x9d31_0803, bad, backend2.clone());
    if bad_submitter.install_preamble(1).is_ok() || bad_submitter.preamble_installed() {
        return TestResult::Fail("a bad GC window-1 base must fail closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_preamble_install_emits_csb_and_secondary
);

fn gfx11_submitter_registers_and_answers_ring_for() -> TestResult {
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let card = 0x9d31_0804;
    let submitter = Navi31Submitter::register(card, config(Gfx11Die::Navi31), backend.clone());
    if crate::amdgpu_cs::submitter(card).is_none() {
        return TestResult::Fail("register must publish the submitter");
    }
    use crate::amdgpu_cs::Submitter as _;
    if submitter.ring_for(uapi::AMDGPU_HW_IP_GFX, 0, 0) != Some(0) {
        return TestResult::Fail("the gfx ring must resolve");
    }
    if submitter.ring_for(uapi::AMDGPU_HW_IP_COMPUTE, 0, 2) != Some(1) {
        return TestResult::Fail("compute rings 0-3 must share the one compute queue");
    }
    // DMA/VCN/JPEG belong to lanes 7 and 10: refused, not misrouted.
    for (ip, inst, ring) in [
        (uapi::AMDGPU_HW_IP_DMA, 0, 0),
        (uapi::AMDGPU_HW_IP_VCN_DEC, 0, 0),
        (uapi::AMDGPU_HW_IP_VCN_JPEG, 0, 0),
    ] {
        if submitter.ring_for(ip, inst, ring).is_some() {
            return TestResult::Fail("a non-GFX11 ring resolved");
        }
    }
    if submitter.max_ibs(0) != MAX_IBS_GFX as u32
        || submitter.max_ibs(1) != MAX_IBS_COMPUTE as u32
        || submitter.max_ibs(2) != 0
    {
        return TestResult::Fail("max_ibs is wrong");
    }
    Navi31Submitter::unregister(card);
    if crate::amdgpu_cs::submitter(card).is_some() {
        return TestResult::Fail("unregister must withdraw the submitter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_submitter_registers_and_answers_ring_for
);

fn gfx11_submit_end_to_end_on_fixture_backend() -> TestResult {
    const CARD: u32 = 0x9d31_0805;
    const VA: u64 = 0xffff_8001_0007_0000;
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let mut cfg = config(Gfx11Die::Navi31);
    cfg.gc = Some(navi31_gc());
    let submitter = Navi31Submitter::register(CARD, cfg, backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    use crate::amdgpu_cs::Submitter as _;
    // No preamble yet: refused before any ring access.
    let sub = gfx_submission(7, VA);
    if run(submitter.submit(&vm, &sub, &health, &[])) != Err(FsError::InvalidData) {
        return TestResult::Fail("a submission before the preamble must be refused");
    }
    if submitter.install_preamble(2).is_err() {
        return TestResult::Fail("preamble install was refused");
    }
    // First submission: new context, so a context switch; VMID 1, flush.
    // `submit` only queues; the drainer emits, driven here by hand (a
    // spawned drainer does not run under `block_on_spin`).
    let ticket = match run(submitter.submit(&vm, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("a well-formed submission was refused"),
    };
    run(Navi31Submitter::drain(submitter.clone(), 0));
    if ticket != 1 {
        return TestResult::Fail("the first ticket must be ring 0, sequence 1");
    }
    let frame = backend.last_emitted(Ring::Gfx);
    let p3 = pm4::packet3;
    let Some(at) = frame
        .windows(3)
        .position(|t| t[0] == p3(pm4::PACKET3_CONTEXT_CONTROL, 1))
    else {
        return TestResult::Fail("the frame must carry CONTEXT_CONTROL");
    };
    if frame[at + 1] != 0x8101_8003 {
        return TestResult::Fail("the first job of a context must switch context");
    }
    let Some(ib) = frame
        .windows(4)
        .position(|t| t[0] == p3(pm4::PACKET3_INDIRECT_BUFFER, 2))
    else {
        return TestResult::Fail("the frame must carry the IB");
    };
    if frame[ib + 3] != 4 | (1 << 24) {
        return TestResult::Fail("the IB must run under VMID 1");
    }
    // The final RELEASE_MEM is the job fence; SWITCH_BUFFER follows it.
    let fence_address = backend.fence_address(Ring::Gfx).expect("fixture gfx fence");
    let Some(fence) = frame.windows(8).rfind(|packet| {
        packet[0] == p3(pm4::PACKET3_RELEASE_MEM, 6)
            && u64::from(packet[3]) | (u64::from(packet[4]) << 32) == fence_address
    }) else {
        return TestResult::Fail("the frame must carry the job fence");
    };
    if fence[5] != 1 {
        return TestResult::Fail("the fence must carry sequence 1");
    }
    // Uncompleted: not signalled, not retired; then the backend reports
    // the fence and the job retires with a signal time.
    if submitter.signalled(ticket) || submitter.retired(ticket) {
        return TestResult::Fail("an uncompleted job must not signal or retire");
    }
    backend.complete(Ring::Gfx, 1);
    if !submitter.signalled(ticket) {
        return TestResult::Fail("a completed fence must signal");
    }
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    if run(submitter.wait(ticket, deadline)) != Ok(true) {
        return TestResult::Fail("wait must report a completed job");
    }
    if !submitter.retired(ticket) || submitter.signal_time(ticket).is_none() {
        return TestResult::Fail("a completed job must retire with a signal time");
    }
    // Second submission, same context: no switch, no flush (same VMID and
    // root), pipeline sync skipped.
    let vm_reads = backend.vm_reads.load(Ordering::Relaxed);
    let ticket2 = match run(submitter.submit(&vm, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("the second submission was refused"),
    };
    run(Navi31Submitter::drain(submitter.clone(), 0));
    if backend.vm_reads.load(Ordering::Relaxed) != vm_reads {
        return TestResult::Fail("same-ring VMID reuse read programming writebacks");
    }
    if ticket2 != 2 {
        return TestResult::Fail("the second ticket must be sequence 2");
    }
    let frame2 = backend.last_emitted(Ring::Gfx);
    let Some(at2) = frame2
        .windows(3)
        .position(|t| t[0] == p3(pm4::PACKET3_CONTEXT_CONTROL, 1))
    else {
        return TestResult::Fail("the second frame must carry CONTEXT_CONTROL");
    };
    if frame2[at2 + 1] != 0x8000_0000 {
        return TestResult::Fail("the same context must not switch again");
    }
    // The second frame's fence carries sequence 2: the queue emitted in
    // submission order, not out of order.
    let Some(fence2) = frame2.windows(8).rfind(|packet| {
        packet[0] == p3(pm4::PACKET3_RELEASE_MEM, 6)
            && u64::from(packet[3]) | (u64::from(packet[4]) << 32) == fence_address
    }) else {
        return TestResult::Fail("the second frame must carry the job fence");
    };
    if fence2[5] != 2 {
        return TestResult::Fail("the second fence must carry sequence 2");
    }
    // Third submission, another context: the switch returns.
    let sub3 = gfx_submission(8, VA);
    if run(submitter.submit(&vm, &sub3, &health, &[])).is_err() {
        return TestResult::Fail("the third submission was refused");
    }
    run(Navi31Submitter::drain(submitter.clone(), 0));
    let frame3 = backend.last_emitted(Ring::Gfx);
    let Some(at3) = frame3
        .windows(3)
        .position(|t| t[0] == p3(pm4::PACKET3_CONTEXT_CONTROL, 1))
    else {
        return TestResult::Fail("the third frame must carry CONTEXT_CONTROL");
    };
    if frame3[at3 + 1] != 0x8101_8003 {
        return TestResult::Fail("a new context must switch again");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_submit_end_to_end_on_fixture_backend
);

fn gfx11_submit_refuses_dma_and_unmapped_vm() -> TestResult {
    const CARD: u32 = 0x9d31_0806;
    const VA: u64 = 0xffff_8001_0007_0000;
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    use crate::amdgpu_cs::Submitter as _;
    if submitter.install_preamble(1).is_err() {
        return TestResult::Fail("setup: preamble install was refused");
    }
    // DMA belongs to lane 7.
    let mut dma = gfx_submission(7, VA);
    dma.ibs[0].ip_type = uapi::AMDGPU_HW_IP_DMA;
    if run(submitter.submit(&vm, &dma, &health, &[])) != Err(FsError::InvalidData) {
        return TestResult::Fail("a DMA submission must be refused");
    }
    // A VM with no root has no page-table base to flush: the submit
    // queues (the ioctl does not wait on the ring), and the drainer
    // fails the job, which `WAIT_CS` then reports.
    let empty = VmState::new();
    let sub = gfx_submission(7, VA);
    let ticket = match run(submitter.submit(&empty, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("a submission without a mapped root was refused early"),
    };
    run(Navi31Submitter::drain(submitter.clone(), 0));
    if submitter.error(ticket) != Some(FsError::InvalidData) {
        return TestResult::Fail("a submission without a mapped root must fail InvalidData");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_submit_refuses_dma_and_unmapped_vm
);

fn gfx11_dark_device_fails_waits_without_wedging() -> TestResult {
    const CARD: u32 = 0x9d31_0807;
    const VA: u64 = 0xffff_8001_0007_0000;
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    use crate::amdgpu_cs::Submitter as _;
    if submitter.install_preamble(1).is_err() {
        return TestResult::Fail("setup: preamble install was refused");
    }
    let sub = gfx_submission(7, VA);
    let ticket = match run(submitter.submit(&vm, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("setup: submission was refused"),
    };
    run(Navi31Submitter::drain(submitter.clone(), 0));
    // The device stops answering: a vanished device reports done so
    // waiters cannot wedge, and wait reports the loss.
    backend.go_dark();
    if !submitter.signalled(ticket) {
        return TestResult::Fail("a vanished device must report jobs done");
    }
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    if run(submitter.wait(ticket, deadline)) != Err(FsError::NoDevice) {
        return TestResult::Fail("wait on a dark device must fail NoDevice");
    }
    if submitter.error(ticket) != Some(FsError::NoDevice) {
        return TestResult::Fail("the dark device must surface as the job error");
    }
    // Device loss canceled the pending context, but the terminal device
    // error must still be reported on its next submission.
    if health.error() != Some(FsError::Canceled) {
        return TestResult::Fail("device loss must cancel its pending context");
    }
    if run(submitter.submit(&vm, &sub, &health, &[])) != Err(FsError::NoDevice) {
        return TestResult::Fail("a submission after device loss must be refused");
    }
    // A context already found guilty keeps its more specific error.
    health.mark_guilty();
    if run(submitter.submit(&vm, &sub, &health, &[])) != Err(FsError::TimedOut) {
        return TestResult::Fail("device loss must preserve a guilty context's error");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_dark_device_fails_waits_without_wedging
);

fn phoenix_client_epochs_separate_recovery_and_require_real_fences() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0818;
    const VA: u64 = 0xffff_8001_0009_0000;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let mut engine = Navi31Submitter::new_epoch(0, cfg, backend.clone(), 7);
    assert_eq!(Navi31Submitter::publish(&engine), Err(Error::Invalid));
    engine.install_preamble(1).unwrap();
    Navi31Submitter::bind_card(&mut engine, CARD).unwrap();
    Navi31Submitter::publish(&engine).unwrap();
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    let ticket = run(engine.submit(&vm, &gfx_submission(17, VA), &health, &[])).unwrap();
    assert!(!engine.signalled(ticket));
    assert!(!engine.retired(ticket));
    assert!(Navi31Submitter::bind_card(&mut engine, CARD + 1).is_err());
    // Withdrawal returns an error to userspace without a hardware receipt.
    Navi31Submitter::unregister(CARD);
    assert!(!engine.retired(ticket));
    let next_backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let next = Navi31Submitter::new_epoch(CARD, cfg, next_backend.clone(), 8);
    next.install_preamble(1).unwrap();
    Navi31Submitter::publish(&next).unwrap();
    assert_eq!(
        run(next.submit(&vm, &gfx_submission(18, VA), &health, &[])),
        Err(FsError::Canceled)
    );
    let fresh_health = TcbArc::new(Health::default());
    let next_ticket = run(next.submit(&vm, &gfx_submission(18, VA), &fresh_health, &[])).unwrap();
    assert_ne!(ticket, next_ticket);
    run(Navi31Submitter::drain(next.clone(), 0));
    next_backend.complete(Ring::Gfx, 1);
    assert!(next.signalled(next_ticket));
    assert!(next.retired(next_ticket));
    assert!(!engine.retired(ticket));
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_client_epochs_separate_recovery_and_require_real_fences
);

/// A client that hangs the GPU again and again gets it reset three times per
/// boot at most. Then its queues are withdrawn without a reset.
fn phoenix_automatic_recovery_is_budgeted_per_boot() -> TestResult {
    use crate::amdgpu_navi22_tdr as tdr;
    const CARD: u32 = 0x9d31_0834;
    if crate::amdgpu::pci_device().is_some() {
        return TestResult::Skip("a real GPU is bound; its recovery would run");
    }
    if !crate::amdgpu_platform::gpu_recovery_enabled() {
        return TestResult::Skip("GPU recovery is disabled");
    }
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let hang = |epoch| {
        let engine = Navi31Submitter::new_epoch(
            CARD,
            cfg,
            narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new()),
            epoch,
        );
        engine.install_preamble(1).unwrap();
        Navi31Submitter::publish(&engine).unwrap();
        engine.jobs.lock().finish(FsError::Canceled);
        run(Navi31Submitter::recover(&engine));
        // No reset replaced the queues, so none is offered any more.
        assert!(crate::amdgpu_cs::submitter(CARD).is_none());
        assert_eq!(engine.jobs.lock().terminal, Some(FsError::NoDevice));
    };
    tdr::__reset_automatic_recoveries();
    hang(20);
    hang(21);
    assert!(
        tdr::claim_automatic_recovery(),
        "each hang takes one recovery"
    );
    assert!(!tdr::claim_automatic_recovery());
    hang(22);
    tdr::__reset_automatic_recoveries();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_automatic_recovery_is_budgeted_per_boot
);

/// A mode 2 reset stops the jobs it cancels, so what was unmapped in an address
/// space that outlives it leaves the page tables then and gives its memory back.
/// Without the reset such a job still holds both.
fn phoenix_reset_retires_the_jobs_of_the_queues_it_replaced() -> TestResult {
    use crate::amdgpu_cs::Submitter;
    const CARD: u32 = 0x9d31_0833;
    const VA: u64 = 0xffff_8001_0009_0000;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let start = |epoch| {
        let engine = Navi31Submitter::new_epoch(
            CARD,
            cfg,
            narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new()),
            epoch,
        );
        engine.install_preamble(1).unwrap();
        Navi31Submitter::publish(&engine).unwrap();
        engine
    };
    // What `AMDGPU_CS` does with a job on the GFX ring.
    let submit = |engine: &narf_lib::tcb_arena::TcbArc<Navi31Submitter>,
                  vm: &VmState,
                  health: &narf_lib::tcb_arena::TcbArc<Health>| {
        let submitter: Arc<dyn Submitter> = crate::amdgpu_cs::submitter(CARD).unwrap();
        let receipt = vm
            .entity_receipt(health.timeline(0, false), health, &submitter)
            .unwrap();
        let ticket = run(engine.submit(vm, &gfx_submission(26, VA), health, &[])).unwrap();
        receipt.record(ticket);
        run(Navi31Submitter::drain(engine.clone(), 0));
        ticket
    };
    let (gem, vm, handle) = client_space(CARD, VA, 0x2000);
    let edit = |operation: u32| {
        let mut request = [0u8; 40];
        request[0..4].copy_from_slice(&handle.to_le_bytes());
        request[8..12].copy_from_slice(&operation.to_le_bytes());
        request[12..16].copy_from_slice(&0x0eu32.to_le_bytes());
        request[16..24].copy_from_slice(&VA.to_le_bytes());
        request[32..40].copy_from_slice(&0x2000u64.to_le_bytes());
        crate::amdgpu_vm::dispatch(
            0xc000_0000 | (0x64 << 8) | (0x40 + uapi::DRM_AMDGPU_GEM_VA),
            request.as_ptr() as usize,
            &vm,
            &gem,
            None,
        )
    };
    let engine = start(12);
    let (hung, survivor) = (
        TcbArc::new(Health::default()),
        TcbArc::new(Health::default()),
    );
    let lost = submit(&engine, &vm, &hung);
    // A context that closed behind its last job.
    let closed = TcbArc::new(Health::default());
    let submitter: Arc<dyn Submitter> = crate::amdgpu_cs::submitter(CARD).unwrap();
    vm.entity_receipt(closed.timeline(0, false), &closed, &submitter)
        .unwrap()
        .record(lost);
    drop((closed, submitter));
    assert_eq!(vm.last_jobs(), [lost, lost]);
    assert_eq!(edit(uapi::AMDGPU_VA_OP_UNMAP), Ok(0));
    let left = || crate::amdgpu_vm::make_edits(&run(crate::amdgpu_gem::lock_placement(CARD)));
    assert!(left());
    engine.jobs.lock().hang(0);
    Navi31Submitter::withdraw_for_reset(CARD);
    assert!(!engine.retired(lost) && left());
    let next = start(13);
    assert!(next.retired(lost) && next.signalled(lost));
    assert_eq!(next.error(lost), None);
    // A ticket of a later lifetime is not one of the stopped jobs.
    assert!(!next.retired(u64::from(ring_index(14, 0)) << 32 | 1));
    assert!(!left());
    assert!(next.poll_clients());
    assert_eq!(crate::amdgpu_cs::deferred(CARD), 0);
    // The closed context is forgotten, though its own engine knows nothing.
    // Without a mapping the job would not reach the ring, and hold nothing.
    assert_eq!(edit(uapi::AMDGPU_VA_OP_MAP), Ok(0));
    submit(&next, &vm, &survivor);
    assert_eq!(vm.last_jobs().len(), 2);
    drop((vm, gem));
    assert!(next.poll_clients());
    assert_ne!(crate::amdgpu_cs::deferred(CARD), 0);
    Navi31Submitter::withdraw_for_reset(CARD);
    let last = start(14);
    assert!(last.poll_clients());
    assert_eq!(crate::amdgpu_cs::deferred(CARD), 0);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_retires_the_jobs_of_the_queues_it_replaced
);

/// A mode 2 reset keeps VRAM (`amdgpu_ctx_query2`, `amdgpu_vm_generation`):
/// a context without an unfinished job goes on with the new queues, for which its
/// submission waits, and which make its address space's edit. Only the context
/// that lost a job is refused.
fn phoenix_reset_keeps_contexts_without_unfinished_jobs() -> TestResult {
    use crate::amdgpu_cs::CsOpen;
    use core::task::{Context, Waker};
    const CARD: u32 = 0x9d31_0835;
    const VA: u64 = 0xffff_8001_0009_0000;
    // The range that is edited: the jobs' own stays mapped.
    const EDITED: u64 = VA + 0x1_0000;
    let amd = |nr: u32| 0xc000_0000 | (0x64 << 8) | (0x40 + nr);
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let start = |epoch| {
        let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
        let engine = Navi31Submitter::new_epoch(CARD, cfg, backend.clone(), epoch);
        engine.install_preamble(1).unwrap();
        Navi31Submitter::publish(&engine).unwrap();
        (engine, backend)
    };
    let finish =
        |engine: &narf_lib::tcb_arena::TcbArc<Navi31Submitter>, backend: &FixtureBackend, seq| {
            run(Navi31Submitter::drain(engine.clone(), 0));
            backend.complete(Ring::Gfx, seq);
            crate::amdgpu_fence_navi22::notify_all();
            assert!(engine.poll_clients());
        };
    let (gem, vm, handle) = client_space(CARD, VA, 0x2000);
    let ctx = crate::amdgpu_ctx::CtxState::new();
    let (idle, busy) = (ctx.alloc(0).unwrap(), ctx.alloc(0).unwrap());
    let syncobjs =
        narf_lib::sync::SharedRegistryLock::new(crate::drm::syncobj::SyncObjTable::new());
    let lists = crate::amdgpu_bo_list::BoListTable::new();
    let open = CsOpen {
        vm: &vm,
        gem: &gem,
        ctx: &ctx,
        syncobjs: &syncobjs,
        bo_lists: &lists,
        files: None,
    };
    // One 16-byte GFX IB: drm_amdgpu_cs_chunk_ib, its chunk, the request.
    let ib = [
        0,
        0,
        VA as u32,
        (VA >> 32) as u32,
        16,
        uapi::AMDGPU_HW_IP_GFX,
        0,
        0,
    ];
    let chunk = [
        u64::from(uapi::AMDGPU_CHUNK_ID_IB) | 8 << 32,
        ib.as_ptr() as u64,
    ];
    let chunks = [chunk.as_ptr() as u64];
    let request = |id: u32| [u64::from(id), 1, chunks.as_ptr() as u64];
    let cs = |request: &mut [u64; 3]| {
        let request = request.as_mut_ptr() as usize;
        crate::out_of_line::boxed!(crate::amdgpu_cs::dispatch_async(
            CARD,
            amd(uapi::DRM_AMDGPU_CS),
            request,
            &open,
        ))
    };
    let edited = |operation: u32| {
        let mut request = [0u8; 40];
        request[0..4].copy_from_slice(&handle.to_le_bytes());
        request[8..12].copy_from_slice(&operation.to_le_bytes());
        request[12..16].copy_from_slice(&0x0eu32.to_le_bytes());
        request[16..24].copy_from_slice(&EDITED.to_le_bytes());
        request[32..40].copy_from_slice(&0x2000u64.to_le_bytes());
        request
    };
    let gem_va = amd(uapi::DRM_AMDGPU_GEM_VA);
    let map = edited(uapi::AMDGPU_VA_OP_MAP);
    assert_eq!(
        crate::amdgpu_vm::dispatch(gem_va, map.as_ptr() as usize, &vm, &gem, None),
        Ok(0)
    );
    let unmap = edited(uapi::AMDGPU_VA_OP_UNMAP);

    let (first, backend) = start(40);
    assert_eq!(run(cs(&mut request(idle))), Ok(0));
    finish(&first, &backend, 1);
    assert_eq!(run(cs(&mut request(busy))), Ok(0));
    run(Navi31Submitter::drain(first.clone(), 0));
    let mut cx = Context::from_waker(Waker::noop());
    let edit = run(crate::out_of_line::boxed!(
        crate::amdgpu_vm::dispatch_async(gem_va, unmap.as_ptr() as usize, &vm, &gem, None,)
    ));
    assert_eq!(edit, Some(Ok(0)));
    let translated = || {
        let va = crate::amdgpu_vm::strip_hole(EDITED);
        vm.leaf_entry(va)
            .is_some_and(|pte| pte & crate::amdgpu_vm::PTE_VALID != 0)
    };
    // The watcher ends the ledger. The submission waits for the next queues.
    first.jobs.lock().hang(0);
    crate::amdgpu_fence_navi22::notify_all();
    let mut late = request(idle);
    let mut submission = Box::pin(cs(&mut late));
    assert!(submission.as_mut().poll(&mut cx).is_pending());
    let gate = crate::amdgpu_gem::try_placement(CARD).unwrap();
    Navi31Submitter::withdraw_for_reset(CARD);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(submission.as_mut().poll(&mut cx).is_pending());
    crate::amdgpu_platform::count_phoenix_recovery(false);
    let (second, backend) = start(41);
    assert!(translated());
    drop(gate);
    assert_eq!(run(submission), Ok(0));
    assert!(!translated() && vm.last_update().is_none());
    assert_eq!((late[0] >> 32) as u32, ring_index(41, 0));
    finish(&second, &backend, 1);
    assert_eq!(run(cs(&mut request(busy))), Err(FsError::TimedOut));
    // Both are told of the reset. Neither lost VRAM.
    let query = |id, op| {
        let mut words = [op, 0, id, 0];
        crate::amdgpu_ctx::dispatch(
            amd(uapi::DRM_AMDGPU_CTX),
            words.as_mut_ptr() as usize,
            &ctx,
            false,
        )
        .unwrap();
        words
    };
    let reset = uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET;
    let guilty = uapi::AMDGPU_CTX_QUERY2_FLAGS_GUILTY;
    let fresh = ctx.alloc(0).unwrap();
    for (id, flags) in [(idle, reset), (busy, reset | guilty), (fresh, 0)] {
        assert_eq!(query(id, uapi::AMDGPU_CTX_OP_QUERY_STATE2)[0], flags);
    }
    for status in [uapi::AMDGPU_CTX_UNKNOWN_RESET, uapi::AMDGPU_CTX_NO_RESET] {
        assert_eq!(query(idle, uapi::AMDGPU_CTX_OP_QUERY_STATE)[3], status);
    }
    // Without a reset to wait for, a card with no queues refuses at once.
    Navi31Submitter::unregister(CARD);
    assert_eq!(run(cs(&mut request(idle))), Err(FsError::Unsupported));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_keeps_contexts_without_unfinished_jobs
);

/// Interrupt vector `source` of GC's `ring_id`, charged to `pasid`.
fn gc_event(source: u8, ring_id: u8, pasid: u16) -> crate::amdgpu_ih_phoenix::Event {
    crate::amdgpu_ih_phoenix::Event {
        ih_ring: 0,
        vector: crate::amdgpu_ih_phoenix::Vector::decode([
            0x0a | u32::from(source) << 8 | u32::from(ring_id) << 16 | 1 << 24,
            0,
            0,
            u32::from(pasid),
            0,
            0,
            0,
            0,
        ]),
    }
}

/// Deliver `events` as the Phoenix interrupt service does, with VM faults
/// answered by `status`.
fn deliver(
    engine: &Navi31Submitter,
    events: &[crate::amdgpu_ih_phoenix::Event],
    status: u32,
) -> [bool; RING_IDS] {
    let pumped = crate::amdgpu_phoenix_boot::route_events(events.iter(), |v| {
        Ok((v.source == 0).then_some(crate::amdgpu_vmid::FaultInfo {
            addr: 0x7000,
            status,
            vmhub: 0,
        }))
    })
    .unwrap();
    for ring in (0..RING_IDS).filter(|&ring| pumped.hung[ring]) {
        engine.ring_fault(ring);
    }
    pumped.hung
}

/// `gmc_v11_0_process_interrupt` records and prints a page fault. The queues
/// go on, and neither client's work is lost.
fn phoenix_vm_fault_leaves_every_client_running() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0830;
    const VA: u64 = 0xffff_8001_0009_0000;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let engine = Navi31Submitter::new_epoch(CARD, cfg, backend.clone(), 9);
    engine.install_preamble(1).unwrap();
    Navi31Submitter::publish(&engine).unwrap();
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let (faulting, other) = (
        TcbArc::new(Health::default()),
        TcbArc::new(Health::default()),
    );
    let first = run(engine.submit(&vm, &gfx_submission(21, VA), &faulting, &[])).unwrap();
    run(Navi31Submitter::drain(engine.clone(), 0));
    let pasid = crate::amdgpu_vmid::PasidHandle::alloc().unwrap();
    let status = 0x0010_0111;
    let hung = deliver(&engine, &[gc_event(0, 0, pasid.get())], status);
    assert_eq!(hung, [false; RING_IDS]);
    assert_eq!(crate::amdgpu_vmid::fault(pasid.get()).status, status);
    let mut watched = [None; RING_IDS];
    assert_eq!(engine.check_hang(&mut watched, 0), Verdict::Healthy);
    let second = run(engine.submit(&vm, &gfx_submission(22, VA), &other, &[])).unwrap();
    run(Navi31Submitter::drain(engine.clone(), 0));
    backend.complete(Ring::Gfx, 2);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(engine.poll_clients());
    assert!(engine.retired(first) && engine.retired(second));
    assert_eq!((engine.error(first), engine.error(second)), (None, None));
    assert_eq!((faulting.error(), other.error()), (None, None));
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_vm_fault_leaves_every_client_running
);

/// `drm_sched_fault`: an illegal opcode or register access hands the named
/// ring's oldest job to the hang watcher without the job timeout. A ring with
/// no job, and a queue no client uses, blame nobody.
fn phoenix_cp_fault_blames_the_faulting_rings_oldest_job() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0831;
    const VA: u64 = 0xffff_8001_0009_0000;
    // ME 1, pipe 0, queue 0 is the client compute ring.
    const COMPUTE: u8 = 1 << 2;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let engine = Navi31Submitter::new_epoch(
        CARD,
        cfg,
        narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new()),
        10,
    );
    engine.install_preamble(1).unwrap();
    Navi31Submitter::publish(&engine).unwrap();
    let mut watched = [None; RING_IDS];
    assert_eq!(
        deliver(&engine, &[gc_event(183, 0, 0)], 0),
        [true, false],
        "an idle ring reports its fault"
    );
    assert_eq!(engine.check_hang(&mut watched, 0), Verdict::Healthy);
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let (guilty, behind) = (
        TcbArc::new(Health::default()),
        TcbArc::new(Health::default()),
    );
    let ticket = run(engine.submit(&vm, &gfx_submission(23, VA), &guilty, &[])).unwrap();
    let later = run(engine.submit(&vm, &gfx_submission(24, VA), &behind, &[])).unwrap();
    run(Navi31Submitter::drain(engine.clone(), 0));
    // The fault before the job is spent; other rings' faults are not its.
    let events = [gc_event(184, COMPUTE, 0), gc_event(183, 1 << 4, 0)];
    assert_eq!(deliver(&engine, &events, 0), [false, true]);
    assert_eq!(engine.check_hang(&mut watched, 0), Verdict::Healthy);
    assert_eq!(deliver(&engine, &[gc_event(184, 0, 0)], 0), [true, false]);
    let verdict = engine.check_hang(&mut watched, 1);
    let Verdict::Hung {
        ring: 0,
        ticket: hung,
        ..
    } = verdict
    else {
        return TestResult::Fail("a CP fault waited for the job timeout");
    };
    assert_eq!(hung, ticket);
    // The reset that follows keeps the blame and cancels the rest.
    engine.jobs.lock().hang(0);
    Navi31Submitter::withdraw_for_reset(CARD);
    assert_eq!(engine.error(ticket), Some(FsError::TimedOut));
    assert_eq!(engine.error(later), Some(FsError::Canceled));
    assert_eq!(
        (guilty.error(), behind.error()),
        (Some(FsError::TimedOut), Some(FsError::Canceled))
    );
    assert_eq!(engine.check_hang(&mut watched, 2), Verdict::Gone);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_cp_fault_blames_the_faulting_rings_oldest_job
);

/// Faults on two rings reset two queues, one after the other: the second is
/// not forgotten while the first is handled.
fn phoenix_faults_on_two_rings_are_both_handled() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_083e;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (engine, backend) = phoenix_engine(CARD, 58);
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    run(engine.submit(&vm, &gfx_submission(26, VA), &health, &[])).unwrap();
    let mut compute = gfx_submission(26, VA);
    compute.ibs[0].ip_type = uapi::AMDGPU_HW_IP_COMPUTE;
    let second = run(engine.submit(&vm, &compute, &health, &[])).unwrap();
    run(Navi31Submitter::drain(engine.clone(), 0));
    run(Navi31Submitter::drain(engine.clone(), 1));
    let mut watched = [None; RING_IDS];
    engine.ring_fault(0);
    engine.ring_fault(1);
    assert!(matches!(
        engine.check_hang(&mut watched, 0),
        Verdict::Hung { ring: 0, .. }
    ));
    backend.complete(Ring::Gfx, 1);
    assert!(matches!(
        engine.check_hang(&mut watched, 1),
        Verdict::Hung { ring: 1, ticket, .. } if ticket == second
    ));
    assert_eq!(engine.check_hang(&mut watched, 2), Verdict::Healthy);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_faults_on_two_rings_are_both_handled
);

/// When the reset of a queue fails, its hung job is to blame. If that job
/// finished meanwhile, the next one on the ring is not blamed in its place.
fn phoenix_failed_queue_reset_blames_the_hung_job_only() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_083f;
    const VA: u64 = 0xffff_8001_0009_0000;
    for finished in [false, true] {
        let (engine, backend) = phoenix_engine(CARD, 59 + u64::from(finished));
        let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
        let (hung, behind) = (
            TcbArc::new(Health::default()),
            TcbArc::new(Health::default()),
        );
        let ticket = run(engine.submit(&vm, &gfx_submission(27, VA), &hung, &[])).unwrap();
        run(engine.submit(&vm, &gfx_submission(28, VA), &behind, &[])).unwrap();
        run(Navi31Submitter::drain(engine.clone(), 0));
        if finished {
            backend.complete(Ring::Gfx, 1);
            // Without the interrupt the last sample may still count.
            crate::amdgpu_fence_navi22::notify_all();
            assert!(engine.progress().is_some());
        }
        engine.give_up(0, ticket);
        let blamed = (!finished).then_some(FsError::TimedOut);
        assert_eq!(hung.error(), blamed);
        assert_eq!(behind.error(), Some(FsError::Canceled));
        Navi31Submitter::unregister(CARD);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_failed_queue_reset_blames_the_hung_job_only
);

/// A job still pending after Linux's job timeout of two seconds hangs its ring;
/// a reset can also be asked for with no job to blame.
fn phoenix_hang_watcher_times_out_jobs_and_takes_reset_requests() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0832;
    const VA: u64 = 0xffff_8001_0009_0000;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let engine = Navi31Submitter::new_epoch(CARD, cfg, backend.clone(), 11);
    engine.install_preamble(1).unwrap();
    Navi31Submitter::publish(&engine).unwrap();
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    run(engine.submit(&vm, &gfx_submission(25, VA), &health, &[])).unwrap();
    run(Navi31Submitter::drain(engine.clone(), 0));
    let mut watched = [None; RING_IDS];
    assert_eq!(engine.check_hang(&mut watched, 5), Verdict::Healthy);
    assert_eq!(
        engine.check_hang(&mut watched, 4 + 2_000_000_000),
        Verdict::Healthy
    );
    assert!(matches!(
        engine.check_hang(&mut watched, 5 + 2_000_000_000),
        Verdict::Hung { ring: 0, .. }
    ));
    engine.request_reset();
    assert_eq!(engine.check_hang(&mut watched, 6), Verdict::Reset);
    // Asked for once, taken once.
    backend.complete(Ring::Gfx, 1);
    crate::amdgpu_fence_navi22::notify_all();
    assert_eq!(engine.check_hang(&mut watched, 7), Verdict::Healthy);
    backend.go_dark();
    crate::amdgpu_fence_navi22::notify_all();
    assert_eq!(engine.check_hang(&mut watched, 8), Verdict::Gone);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_hang_watcher_times_out_jobs_and_takes_reset_requests
);

/// A system suspend waits for the job on the ring, and the one behind it stays
/// queued until the resume. No hang or reset is looked after meanwhile. A
/// suspend that ends too early or meets lost queues holds nothing.
fn phoenix_suspend_drains_the_rings_and_holds_new_jobs() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use core::task::{Context, Waker};
    const CARD: u32 = 0x9d31_0850;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (engine, backend) = phoenix_engine(CARD, 60);
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let health = narf_lib::tcb_arena::TcbArc::new(Health::default());
    let submit = || run(engine.submit(&vm, &gfx_submission(40, VA), &health, &[])).unwrap();
    let running = submit();
    run(Navi31Submitter::drain(engine.clone(), 0));
    assert_eq!(backend.emitted_count(Ring::Gfx), 2);

    assert!(run(Navi31Submitter::hold(&engine, 0)).is_none());
    assert_eq!(engine.hold.load(Ordering::Acquire), OPEN);

    let mut cx = Context::from_waker(Waker::noop());
    let mut hold = Box::pin(Navi31Submitter::hold(&engine, 10_000));
    assert!(hold.as_mut().poll(&mut cx).is_pending());
    let queued = submit();
    let mut drain = Box::pin(Navi31Submitter::drain(engine.clone(), 0));
    assert!(drain.as_mut().poll(&mut cx).is_pending());
    assert_eq!(backend.emitted_count(Ring::Gfx), 2);
    // The hang watcher still looks after the job that is waited for.
    assert!(!engine.held());
    let mut watched = [None; RING_IDS];
    assert_eq!(engine.check_hang(&mut watched, 5), Verdict::Healthy);
    assert!(watched[0].is_some());

    backend.complete(Ring::Gfx, 1);
    crate::amdgpu_fence_navi22::notify_all();
    let held = run(hold).unwrap();
    assert!(engine.held() && held.intact() && engine.retired(running));
    assert!(drain.as_mut().poll(&mut cx).is_pending());
    assert_eq!(backend.emitted_count(Ring::Gfx), 2);
    assert!(!engine.signalled(queued));
    engine.request_reset();
    assert_eq!(engine.check_hang(&mut watched, 6), Verdict::Healthy);

    drop(held);
    run(drain);
    assert_eq!(backend.emitted_count(Ring::Gfx), 3);
    assert_eq!(engine.check_hang(&mut watched, 7), Verdict::Reset);
    backend.complete(Ring::Gfx, 2);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(engine.retired(queued));

    // `amdgpu_vmid_reset_all` after an s0ix sleep: the next job flushes its
    // VMID and maps its PASID again, which the one before had no need to.
    let plain = backend.last_emitted(Ring::Gfx).len();
    let held = run(Navi31Submitter::hold(&engine, 0)).unwrap();
    held.reset_vmids();
    drop(held);
    let mapped = submit();
    run(Navi31Submitter::drain(engine.clone(), 0));
    assert!(backend.last_emitted(Ring::Gfx).len() > plain);
    backend.complete(Ring::Gfx, 3);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(engine.retired(mapped));

    // A reset that began behind the held rings is seen.
    let held = run(Navi31Submitter::hold(&engine, 0)).unwrap();
    engine.jobs.lock().finish(FsError::Canceled);
    assert!(!held.intact());
    drop(held);
    assert!(run(Navi31Submitter::hold(&engine, 0)).is_none());
    assert!(matches!(run(hold_for_suspend(0)), Err(FsError::Busy)));
    Navi31Submitter::unregister(CARD);
    // Withdrawn queues have no job to wait for.
    assert!(matches!(run(hold_for_suspend(0)), Ok(None)));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-suspend",
    phoenix_suspend_drains_the_rings_and_holds_new_jobs
);

/// A published Phoenix submitter and its backend.
fn phoenix_engine(
    card: u32,
    epoch: u64,
) -> (
    narf_lib::tcb_arena::TcbArc<Navi31Submitter>,
    narf_lib::tcb_arena::TcbArc<FixtureBackend>,
) {
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let cfg = crate::amdgpu_phoenix_client::config(&gpu).unwrap();
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let engine = Navi31Submitter::new_epoch(card, cfg, backend.clone(), epoch);
    engine.install_preamble(1).unwrap();
    Navi31Submitter::publish(&engine).unwrap();
    (engine, backend)
}

/// What a queue reset emits for `frame` if its context is guilty: NOPs from
/// the HDP flush up to the fence, which closes the frame with SWITCH_BUFFER.
fn without_ibs(engine: &Navi31Submitter, frame: &[u32]) -> Vec<u32> {
    let flush = engine.layout.hdp_flush.req;
    let start = frame.iter().position(|&w| w == flush).unwrap() - 2;
    let end = frame.len() - 10;
    let mut frame = frame.to_vec();
    frame[start..end].fill(crate::amdgpu_ring::NOP_DW);
    frame
}

/// `amdgpu_ring_reset_helper_end`: after the reset of the hung job's queue the
/// other context's job runs again, unchanged and behind the guilty one, whose
/// frame does everything but its IBs. The job queued behind goes on, with a
/// flush, and only the guilty context has an error.
fn phoenix_queue_reset_reruns_the_jobs_of_other_contexts() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use core::task::{Context, Waker};
    const CARD: u32 = 0x9d31_0836;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (engine, backend) = phoenix_engine(CARD, 50);
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let (hung, other) = (
        TcbArc::new(Health::default()),
        TcbArc::new(Health::default()),
    );
    assert!(!engine.watched());
    let submit =
        |ctx_id, health| run(engine.submit(&vm, &gfx_submission(ctx_id, VA), health, &[])).unwrap();
    let guilty = submit(30, &hung);
    let innocent = submit(31, &other);
    run(Navi31Submitter::drain(engine.clone(), 0));
    let queued = submit(31, &other);
    let mut cx = Context::from_waker(Waker::noop());
    let mut drain = Box::pin(Navi31Submitter::drain(engine.clone(), 0));
    assert!(drain.as_mut().poll(&mut cx).is_pending());
    assert!(engine.watched());
    let (_, vmid) = engine.jobs.lock().oldest(0).unwrap();
    let flush = engine.layout.gc_base + gfxhub_regs(Gfx11Die::Phoenix).ptb_lo + 2 * u32::from(vmid);
    let frames = |from: usize| -> Vec<Vec<u32>> {
        let emitted = backend.emitted.lock();
        emitted[from..].iter().map(|(_, w)| w.clone()).collect()
    };
    let first = frames(1);
    assert_eq!(first.len(), 2);
    assert!(first[0].contains(&flush) && !first[1].contains(&flush));

    let resets = crate::amdgpu_ctx::recoveries();
    engine.ring_fault(0);
    assert!(run(engine.reset_ring(0, guilty, core::future::ready(true))));
    assert_eq!(
        frames(3),
        [without_ibs(&engine, &first[0]), first[1].clone()]
    );
    assert_eq!(engine.error(guilty), Some(FsError::TimedOut));
    assert_eq!(hung.error(), Some(FsError::TimedOut));
    assert_eq!(engine.error(innocent), None);
    assert_eq!(other.error(), None);
    assert!(!engine.signalled(innocent) && !engine.retired(guilty));
    // Clients are told of a reset that kept VRAM. The fault is dealt with.
    assert_eq!(crate::amdgpu_ctx::recoveries(), resets + 1);
    assert!(!other.lost_vram());
    assert_eq!(
        engine.check_hang(&mut [None; RING_IDS], 5),
        Verdict::Healthy
    );

    backend.complete(Ring::Gfx, 2);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(engine.retired(guilty) && engine.retired(innocent));
    assert_eq!(engine.error(guilty), Some(FsError::TimedOut));
    assert_eq!(run(engine.wait(innocent, u64::MAX)), Ok(true));
    run(drain);
    assert!(backend.last_emitted(Ring::Gfx).contains(&flush));
    backend.complete(Ring::Gfx, 3);
    crate::amdgpu_fence_navi22::notify_all();
    assert_eq!(run(engine.wait(queued, u64::MAX)), Ok(true));
    // A job that finished before its reset needs none.
    assert!(run(engine.reset_ring(
        0,
        queued,
        core::future::ready(false)
    )));
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_queue_reset_reruns_the_jobs_of_other_contexts
);

/// The guilty context's other jobs on the ring lose their IBs too. If the ring
/// hangs again without them, the fences are written for it
/// (`amdgpu_fence_driver_force_completion`) and new jobs run. A failed queue
/// reset repeats nothing and leaves the jobs to the reset of the GPU.
fn phoenix_queue_reset_cancels_its_context_and_gives_up_on_repeats() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0837;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (engine, backend) = phoenix_engine(CARD, 51);
    let (_gem, vm, _) = client_space(CARD, VA, 0x2000);
    let submit = |ctx_id, health: &narf_lib::tcb_arena::TcbArc<Health>| {
        let ticket = run(engine.submit(&vm, &gfx_submission(ctx_id, VA), health, &[])).unwrap();
        run(Navi31Submitter::drain(engine.clone(), 0));
        ticket
    };
    let hung = TcbArc::new(Health::default());
    let (guilty, behind) = (submit(32, &hung), submit(32, &hung));
    let first = backend.last_emitted(Ring::Gfx);
    assert!(run(engine.reset_ring(0, guilty, core::future::ready(true))));
    assert_eq!(
        backend.last_emitted(Ring::Gfx),
        without_ibs(&engine, &first)
    );
    let errors = [Some(FsError::TimedOut), Some(FsError::Canceled)];
    assert_eq!([engine.error(guilty), engine.error(behind)], errors);
    assert_eq!(backend.emitted_count(Ring::Gfx), 5);

    assert!(run(engine.reset_ring(0, guilty, core::future::ready(true))));
    assert_eq!(backend.emitted_count(Ring::Gfx), 5);
    assert_eq!(backend.completed(Ring::Gfx), Some(2));
    assert!(engine.retired(guilty) && engine.retired(behind));
    assert_eq!([engine.error(guilty), engine.error(behind)], errors);

    let next = submit(33, &TcbArc::new(Health::default()));
    assert_eq!(backend.emitted_count(Ring::Gfx), 6);
    assert!(!run(engine.reset_ring(0, next, core::future::ready(false))));
    assert_eq!(backend.emitted_count(Ring::Gfx), 6);
    assert_eq!(engine.error(next), None);
    engine.jobs.lock().hang(0);
    assert_eq!(engine.error(next), Some(FsError::TimedOut));
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_queue_reset_cancels_its_context_and_gives_up_on_repeats
);

/// One open of a card, with a buffer mapped at `va` and one context.
struct Client {
    gem: crate::amdgpu_gem::GemState,
    vm: VmState,
    handle: u32,
    ctx: crate::amdgpu_ctx::CtxState,
    id: u32,
    syncobjs: narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>,
    lists: crate::amdgpu_bo_list::BoListTable,
}
impl Client {
    fn new(card: u32, va: u64) -> Self {
        let (gem, vm, handle) = client_space(card, va, 0x2000);
        let ctx = crate::amdgpu_ctx::CtxState::new();
        Self {
            gem,
            vm,
            handle,
            id: ctx.alloc(0).unwrap(),
            ctx,
            syncobjs: narf_lib::sync::SharedRegistryLock::new(
                crate::drm::syncobj::SyncObjTable::new(),
            ),
            lists: crate::amdgpu_bo_list::BoListTable::new(),
        }
    }
    fn open(&self) -> crate::amdgpu_cs::CsOpen<'_> {
        crate::amdgpu_cs::CsOpen {
            vm: &self.vm,
            gem: &self.gem,
            ctx: &self.ctx,
            syncobjs: &self.syncobjs,
            bo_lists: &self.lists,
            files: None,
        }
    }
}
/// An `AMDGPU_CS` of one 16-byte GFX IB: `drm_amdgpu_cs` and what it names.
struct CsRequest {
    words: Box<[u64; 3]>,
    _chunks: Box<[u64; 1]>,
    _chunk: Box<[u64; 2]>,
    _ib: Box<[u32; 8]>,
}
impl CsRequest {
    fn new(ctx_id: u32, va: u64) -> Self {
        let gfx = uapi::AMDGPU_HW_IP_GFX;
        let ib = Box::new([0, 0, va as u32, (va >> 32) as u32, 16, gfx, 0, 0]);
        let id = u64::from(uapi::AMDGPU_CHUNK_ID_IB) | 8 << 32;
        let chunk = Box::new([id, ib.as_ptr() as u64]);
        let chunks = Box::new([chunk.as_ptr() as u64]);
        Self {
            words: Box::new([u64::from(ctx_id), 1, chunks.as_ptr() as u64]),
            _chunks: chunks,
            _chunk: chunk,
            _ib: ib,
        }
    }
    fn arg(&mut self) -> usize {
        self.words.as_mut_ptr() as usize
    }
}
const fn amd(nr: u32) -> u32 {
    0xc000_0000 | (0x64 << 8) | (0x40 + nr)
}

/// The store of an ioctl's answer may have to wait for its page. Other clients
/// and a GPU reset need the placement gate meanwhile, so neither `AMDGPU_CS`
/// nor `GEM_CREATE` holds it there.
fn phoenix_answers_are_stored_without_the_placement_gate() -> TestResult {
    use crate::drm_ioctl_bridge::kernel_test_buffers::BeforeWrite;
    const CARD: u32 = 0x9d31_0838;
    const VA: u64 = 0xffff_8001_0009_0000;
    static FREE: AtomicU32 = AtomicU32::new(0);
    fn probe() -> Result<(), FsError> {
        if crate::amdgpu_gem::try_placement(CARD).is_some() {
            FREE.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
    FREE.store(0, Ordering::Release);
    let (_engine, _backend) = phoenix_engine(CARD, 52);
    let client = Client::new(CARD, VA);
    let mut request = CsRequest::new(client.id, VA);
    let gem = crate::amdgpu_gem::GemState::for_card(CARD);
    let create = amd(uapi::DRM_AMDGPU_GEM_CREATE);
    let buffer = || [4096, 0, u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT), 0];
    let _probe = BeforeWrite::new(probe);
    let open = client.open();
    let cs = crate::amdgpu_cs::dispatch_async(CARD, amd(uapi::DRM_AMDGPU_CS), request.arg(), &open);
    assert_eq!(run(cs), Ok(0));
    assert_eq!(FREE.load(Ordering::Acquire), 1);
    let mut args = buffer();
    let made = crate::amdgpu_gem::dispatch_async(create, args.as_mut_ptr() as usize, &gem);
    assert_eq!(run(made), Some(Ok(0)));
    assert_eq!(FREE.load(Ordering::Acquire), 2);
    let mut args = buffer();
    let made = crate::amdgpu_gem::dispatch(create, args.as_mut_ptr() as usize, &gem);
    assert_eq!(made, Ok(0));
    assert_eq!(FREE.load(Ordering::Acquire), 3);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_answers_are_stored_without_the_placement_gate
);

/// INFO answers from memory over a reset, as in Linux: the queues that are
/// about to be replaced still name their rings and `accel_working` stays set.
/// Without a next owner neither does.
fn phoenix_info_keeps_answering_during_a_reset() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use crate::amdgpu_info::available_rings;
    const CARD: u32 = 0x9d31_083c;
    let ips = [
        uapi::AMDGPU_HW_IP_GFX,
        uapi::AMDGPU_HW_IP_COMPUTE,
        uapi::AMDGPU_HW_IP_DMA,
    ];
    let rings = || ips.map(|ip| available_rings(Some(CARD), ip, 0));
    let (engine, _backend) = phoenix_engine(CARD, 56);
    assert!(ready(CARD));
    assert_eq!(rings(), [1, 1, 0]);
    engine.jobs.lock().finish(FsError::Canceled);
    for _ in 0..2 {
        assert!(ready(CARD));
        assert_eq!(rings(), [1, 1, 0]);
        let gfx = engine.ring_for(uapi::AMDGPU_HW_IP_GFX, 0, 0).unwrap();
        assert_eq!(engine.max_ibs(gfx), MAX_IBS_GFX as u32);
        Navi31Submitter::withdraw_for_reset(CARD);
    }
    assert!(crate::amdgpu_cs::resetting(CARD));
    Navi31Submitter::unregister(CARD);
    assert!(!ready(CARD) && !crate::amdgpu_cs::resetting(CARD));
    assert_eq!(rings(), [0; 3]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_info_keeps_answering_during_a_reset
);

/// GEM_WAIT_IDLE goes by the buffer's reservation whether or not queues run
/// (`dma_resv_wait_timeout`): another driver's pending fence keeps it busy
/// during and after a reset. A job that the reset ended does not.
fn phoenix_wait_idle_sees_foreign_fences_during_a_reset() -> TestResult {
    use narf_filesystem::dma_buf::DmaResvUsage;
    struct Foreign(AtomicBool);
    impl narf_filesystem::DrmFence for Foreign {
        fn is_signalled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }
    const CARD: u32 = 0x9d31_083d;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (engine, _backend) = phoenix_engine(CARD, 57);
    let client = Client::new(CARD, VA);
    // drm_amdgpu_gem_wait_idle: the handle and an absolute timeout that is
    // over. Out: whether the wait timed out.
    let busy = || {
        let mut args = [u64::from(client.handle), 0];
        let arg = args.as_mut_ptr() as usize;
        let open = client.open();
        let idle = amd(uapi::DRM_AMDGPU_GEM_WAIT_IDLE);
        run(crate::amdgpu_cs::dispatch_async(CARD, idle, arg, &open)).map(|_| args[0] as u32)
    };
    let object = client.gem.object(client.handle).unwrap();
    assert_eq!(busy(), Ok(0));
    let fence = TcbArc::new(Foreign(AtomicBool::new(false)));
    object
        .dma_buf()
        .resv
        .add_fence(fence.clone(), DmaResvUsage::Write);
    assert_eq!(busy(), Ok(1));
    engine.jobs.lock().finish(FsError::Canceled);
    assert_eq!(busy(), Ok(1));
    Navi31Submitter::withdraw_for_reset(CARD);
    assert_eq!(busy(), Ok(1));
    Navi31Submitter::unregister(CARD);
    assert_eq!(busy(), Ok(1));
    fence.0.store(true, Ordering::Release);
    assert_eq!(busy(), Ok(0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_wait_idle_sees_foreign_fences_during_a_reset
);

/// A reset that lost VRAM after all (`vram_lost_counter`) ends every context
/// from before it: QUERY_STATE2 adds VRAMLOST and no more jobs run.
fn phoenix_reset_that_lost_vram_ends_all_contexts() -> TestResult {
    const CARD: u32 = 0x9d31_083b;
    const VA: u64 = 0xffff_8001_0009_0000;
    let (_engine, _backend) = phoenix_engine(CARD, 55);
    let client = Client::new(CARD, VA);
    crate::amdgpu_platform::count_phoenix_recovery(true);
    let mut query = [uapi::AMDGPU_CTX_OP_QUERY_STATE2, 0, client.id, 0];
    let arg = query.as_mut_ptr() as usize;
    crate::amdgpu_ctx::dispatch(amd(uapi::DRM_AMDGPU_CTX), arg, &client.ctx, false).unwrap();
    assert_eq!(
        query[0],
        uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET | uapi::AMDGPU_CTX_QUERY2_FLAGS_VRAMLOST
    );
    let submit = |id| {
        let mut request = CsRequest::new(id, VA);
        let (cs, arg) = (amd(uapi::DRM_AMDGPU_CS), request.arg());
        run(crate::amdgpu_cs::dispatch_async(
            CARD,
            cs,
            arg,
            &client.open(),
        ))
    };
    assert_eq!(submit(client.id), Err(FsError::Canceled));
    assert_eq!(submit(client.ctx.alloc(0).unwrap()), Ok(0));
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_that_lost_vram_ends_all_contexts
);

/// `amdgpu_ctx_query2` tells a client that a reset still runs.
fn context_query_reports_a_reset_in_progress() -> TestResult {
    use crate::amdgpu_ctx::{CtxState, InReset};
    let state = CtxState::default();
    let id = state.alloc(0).unwrap();
    let flags = || {
        let mut query = [uapi::AMDGPU_CTX_OP_QUERY_STATE2, 0, id, 0];
        let arg = query.as_mut_ptr() as usize;
        crate::amdgpu_ctx::dispatch(amd(uapi::DRM_AMDGPU_CTX), arg, &state, false).map(|_| query[0])
    };
    assert_eq!(flags(), Ok(0));
    let reset = InReset::begin();
    assert_eq!(flags(), Ok(uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET_IN_PROGRESS));
    drop(reset);
    assert_eq!(flags(), Ok(0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    context_query_reports_a_reset_in_progress
);

/// A submission is made again only if no job of it was queued. One whose
/// answer cannot be stored fails with EFAULT, as in Linux, also if a reset
/// begins just then.
fn phoenix_reset_does_not_repeat_a_queued_submission() -> TestResult {
    use crate::drm_ioctl_bridge::kernel_test_buffers::BeforeWrite;
    use core::task::{Context, Poll, Waker};
    const CARD: u32 = 0x9d31_083a;
    const VA: u64 = 0xffff_8001_0009_0000;
    fn hang() -> Result<(), FsError> {
        if let Some(engine) = current().filter(|engine| engine.card == CARD) {
            engine.jobs.lock().finish(FsError::Canceled);
        }
        Err(FsError::BadAddress)
    }
    let (_engine, _backend) = phoenix_engine(CARD, 54);
    let client = Client::new(CARD, VA);
    let mut request = CsRequest::new(client.id, VA);
    let open = client.open();
    let hook = BeforeWrite::new(hang);
    let mut cs = Box::pin(crate::amdgpu_cs::dispatch_async(
        CARD,
        amd(uapi::DRM_AMDGPU_CS),
        request.arg(),
        &open,
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        cs.as_mut().poll(&mut cx),
        Poll::Ready(Err(FsError::BadAddress))
    );
    drop(hook);
    assert_eq!(client.vm.last_jobs().len(), 1);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_does_not_repeat_a_queued_submission
);

/// A submission that waits under the placement gate for another driver's
/// fence lets go of the gate when a GPU reset needs it.
fn phoenix_reset_ends_waits_under_the_placement_gate() -> TestResult {
    use core::task::{Context, Poll, Waker};
    struct Never;
    impl narf_filesystem::DrmFence for Never {
        fn is_signalled(&self) -> bool {
            false
        }
        fn wait(&self, _: u64) -> bool {
            false
        }
    }
    const CARD: u32 = 0x9d31_0839;
    let (engine, _backend) = phoenix_engine(CARD, 53);
    let never = || alloc::vec![TcbArc::new(Never) as TcbArc<dyn narf_filesystem::DrmFence>];
    let now = narf_time::monotonic_ns();
    let wait = |holds_gate| crate::amdgpu_cs::wait_kernel(CARD, never(), now, holds_gate);
    let (mut held, mut free) = (Box::pin(wait(true)), Box::pin(wait(false)));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(held.as_mut().poll(&mut cx).is_pending());
    assert!(free.as_mut().poll(&mut cx).is_pending());
    engine.jobs.lock().finish(FsError::Canceled);
    crate::amdgpu_fence_navi22::notify_all();
    assert_eq!(
        held.as_mut().poll(&mut cx),
        Poll::Ready(Err(FsError::Canceled))
    );
    assert!(free.as_mut().poll(&mut cx).is_pending());
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_reset_ends_waits_under_the_placement_gate
);

fn gfx11_submit_returns_at_once_while_throttle_blocked() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use core::task::{Context, Waker};
    const CARD: u32 = 0x9d31_0810;
    const VA: u64 = 0xffff_8001_0007_0000;
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    submitter.install_preamble(1).unwrap();
    backend.busy.store(true, Ordering::Release);
    let sub = gfx_submission(7, VA);
    // The ioctl returns the ticket at once even though the backend is
    // busy: the throttle waits in the drainer, not the submitter.
    let ticket = match run(submitter.submit(&vm, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("a submission on a busy backend was refused"),
    };
    if ticket as u32 != 1 || backend.emitted_count(Ring::Gfx) != 1 {
        return TestResult::Fail("submit on a busy backend must return ticket 1 without emitting");
    }
    // Drive the drainer one poll: it attempts the emit once, then parks
    // on the throttle instead of spinning.
    let attempts = backend.attempts.load(Ordering::Acquire);
    let mut drain = alloc::boxed::Box::pin(Navi31Submitter::drain(submitter.clone(), 0));
    let mut cx = Context::from_waker(Waker::noop());
    if drain.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the drainer must park on a busy backend, not finish");
    }
    if backend.attempts.load(Ordering::Acquire) != attempts + 1
        || backend.emitted_count(Ring::Gfx) != 1
    {
        return TestResult::Fail("the drainer must attempt the emit exactly once while busy");
    }
    drop(drain);
    backend.busy.store(false, Ordering::Release);
    run(Navi31Submitter::drain(submitter.clone(), 0));
    if backend.emitted_count(Ring::Gfx) != 2 {
        return TestResult::Fail("the queued job must emit once the backend is free");
    }
    backend.complete(Ring::Gfx, 1);
    if run(submitter.wait(ticket, u64::MAX)) != Ok(true) {
        return TestResult::Fail("wait must report the emitted job once it completes");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_submit_returns_at_once_while_throttle_blocked
);

/// A fence the test signals by hand, for queueing behind a dependency
/// that is not signalled yet.
struct Gate {
    signalled: AtomicBool,
}
impl Gate {
    fn new() -> Self {
        Self {
            signalled: AtomicBool::new(false),
        }
    }
}
impl narf_filesystem::DrmFence for Gate {
    fn is_signalled(&self) -> bool {
        self.signalled.load(Ordering::Acquire)
    }
    fn wait(&self, _: u64) -> bool {
        self.is_signalled()
    }
    fn driver_name(&self) -> &str {
        "test"
    }
}

/// Queueing returns without waiting on a fence that signals later, and
/// the per-ring FIFO keeps a later job behind it until then.
fn gfx11_submit_queues_behind_signalled_later_fence() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use core::task::{Context, Waker};
    const CARD: u32 = 0x9d31_0811;
    const VA: u64 = 0xffff_8001_0007_0000;
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    submitter.install_preamble(1).unwrap();
    let gate = TcbArc::new(Gate::new());
    let dep = gate.clone() as TcbArc<dyn narf_filesystem::DrmFence>;
    let sub = gfx_submission(7, VA);
    // Both submits return at once, though the first job's dependency is
    // still unsignalled and nothing has emitted yet.
    let first = match run(submitter.submit(&vm, &sub, &health, &[dep])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("a submission with an unsignalled dep was refused"),
    };
    let second = match run(submitter.submit(&vm, &sub, &health, &[])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("the second submission was refused"),
    };
    if first as u32 != 1 || second as u32 != 2 || backend.emitted_count(Ring::Gfx) != 1 {
        return TestResult::Fail("queued jobs must return tickets without emitting");
    }
    if submitter.signalled(first) || submitter.signalled(second) {
        return TestResult::Fail("queued jobs must not signal before emission");
    }
    // One drainer poll parks on the first job's dependency; the second
    // job stays queued behind it and nothing emits.
    let mut drain = alloc::boxed::Box::pin(Navi31Submitter::drain(submitter.clone(), 0));
    let mut cx = Context::from_waker(Waker::noop());
    if drain.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the drainer must park on the unsignalled dependency");
    }
    if backend.emitted_count(Ring::Gfx) != 1 {
        return TestResult::Fail("no job may emit before its dependency signals");
    }
    // The fence signals later: the same drainer emits both jobs, in
    // submission order.
    gate.signalled.store(true, Ordering::Release);
    run(drain);
    if backend.emitted_count(Ring::Gfx) != 3 {
        return TestResult::Fail("both queued jobs must emit once the dependency signals");
    }
    let fence_address = backend.fence_address(Ring::Gfx).expect("fixture gfx fence");
    let p3 = pm4::packet3;
    let frames: Vec<Vec<u32>> = backend
        .emitted
        .lock()
        .iter()
        .filter(|(r, _)| *r == Ring::Gfx)
        .map(|(_, w)| w.clone())
        .collect();
    let seqs: Vec<u32> = frames[1..]
        .iter()
        .map(|frame| {
            frame
                .windows(8)
                .rfind(|packet| {
                    packet[0] == p3(pm4::PACKET3_RELEASE_MEM, 6)
                        && u64::from(packet[3]) | (u64::from(packet[4]) << 32) == fence_address
                })
                .map(|fence| fence[5])
                .unwrap_or(0)
        })
        .collect();
    if seqs != [1, 2] {
        return TestResult::Fail("the FIFO must emit the queued jobs in submission order");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_submit_queues_behind_signalled_later_fence
);

/// Memory held for a queued job stays held when its ring's completed
/// sequence passes the job's ticket. Tickets are scheduler sequences and
/// a queued job has no hardware fence yet, so only the ledger may decide
/// it retired; comparing the ticket with the ring's completion would free
/// what the job will still read once it runs. The hold goes once the job
/// emits and its hardware fence completes.
fn gfx11_queued_job_hold_survives_ring_progress() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    const CARD: u32 = 0x9d31_0812;
    const VA: u64 = 0xffff_8001_0007_0000;
    struct Held(Arc<AtomicBool>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (_gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    let health = TcbArc::new(Health::default());
    submitter.install_preamble(1).unwrap();
    let gate = TcbArc::new(Gate::new());
    let dep = gate.clone() as TcbArc<dyn narf_filesystem::DrmFence>;
    let sub = gfx_submission(7, VA);
    let queued = match run(submitter.submit(&vm, &sub, &health, &[dep])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("a submission with an unsignalled dep was refused"),
    };
    let freed = Arc::new(AtomicBool::new(false));
    crate::amdgpu_cs::defer_until(
        CARD,
        alloc::vec![queued],
        alloc::boxed::Box::new(Held(freed.clone())),
    );
    // The ring's completed sequence passes the queued job's ticket while
    // the job is still waiting on its dependency.
    backend.complete(Ring::Gfx, queued as u32 + 4);
    let _ = submitter.progress_ring(0);
    if freed.load(Ordering::Acquire) {
        return TestResult::Fail("a queued job's held memory retired before the job emitted");
    }
    if submitter.signalled(queued) {
        return TestResult::Fail("a queued job must not signal before emission");
    }
    // The dependency signals, the job emits, and its fence completes.
    gate.signalled.store(true, Ordering::Release);
    run(Navi31Submitter::drain(submitter.clone(), 0));
    backend.complete(Ring::Gfx, queued as u32 + 8);
    let _ = submitter.progress_ring(0);
    if !freed.load(Ordering::Acquire) {
        return TestResult::Fail("the hold must retire once the emitted job completes");
    }
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_queued_job_hold_survives_ring_progress
);

fn gfx11_fence_park_wakes_on_notify_not_poll_cap() -> TestResult {
    use core::task::{Context, Waker};
    // A park with a far deadline must stay pending until a fence notify
    // (the IH EOP path), then resolve on the next poll — the wait no
    // longer sleeps out a fixed 1 ms interval after completion.
    let deadline = narf_time::monotonic_ns().saturating_add(60_000_000_000);
    let mut cx = Context::from_waker(Waker::noop());
    let mut proven = false;
    // The sequence is shared by every fence user, and the cap is real time:
    // another CPU's notify, or this CPU losing its host for a millisecond,
    // ends a park as well. A try that either got into proves nothing.
    for _ in 0..100 {
        let observed = crate::amdgpu_fence_navi22::change_sequence();
        let armed = narf_time::monotonic_ns();
        let below_cap = || narf_time::monotonic_ns().saturating_sub(armed) < POLL_NS;
        let mut park = alloc::boxed::Box::pin(Navi31Submitter::park(observed, deadline));
        if park.as_mut().poll(&mut cx).is_ready() {
            if crate::amdgpu_fence_navi22::change_sequence() == observed && below_cap() {
                return TestResult::Fail("a fence park must wait for a notify or its cap");
            }
            continue;
        }
        crate::amdgpu_fence_navi22::notify_all();
        if park.as_mut().poll(&mut cx).is_pending() {
            return TestResult::Fail("a fence notify must wake the park at once");
        }
        if below_cap() {
            proven = true;
            break;
        }
    }
    if !proven {
        return TestResult::Fail("no park was left alone for the test's own notify");
    }
    // A notify that landed between the caller's sample and the park is
    // not lost: the observed sequence is already stale, so the park
    // resolves immediately.
    let stale = crate::amdgpu_fence_navi22::change_sequence();
    crate::amdgpu_fence_navi22::notify_all();
    let mut park = alloc::boxed::Box::pin(Navi31Submitter::park(stale, deadline));
    if park.as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("a notify before the park must not be lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_fence_park_wakes_on_notify_not_poll_cap
);

/// Linux `amdgpu_ring_max_ibs` counts (192 GFX / 125 compute) are what
/// RADV packs to; the worst-case frame at those counts — every
/// optional packet, mem-sync on the first IB, both fences, and (on
/// compute) a GDS wave-id reset per IB — must still fit half the
/// 2048-dword GC11 ring, so two hardware submissions in flight never
/// overflow it.
fn gfx11_max_ibs_frame_fits_half_the_gc11_ring() -> TestResult {
    let lay = layout();
    let hub = gfxhub_regs(Gfx11Die::Navi31);
    let vm = VmRef {
        vmid: 3,
        page_table_base: 0x0001_2345_6789_abcd,
        pasid: 5,
        flush: true,
        map_pasid: true,
    };
    for (gfx, count, ib_flags) in [
        (true, MAX_IBS_GFX, uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC),
        (
            false,
            MAX_IBS_COMPUTE,
            uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC | uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID,
        ),
    ] {
        let mut ibs = alloc::vec![
            Ib {
                va: 0x1000,
                dwords: 4,
                flags: 0,
            };
            count
        ];
        ibs[0].flags = ib_flags;
        if !gfx {
            for ib in &mut ibs {
                ib.flags |= uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID;
            }
        }
        let frame = Frame {
            gfx,
            engine: 0,
            sync: Some((0xaaaa_0000, 7)),
            flush: Some(vm),
            pasid_map: Some((0x3, 5)),
            vm_fence: Some((0xbbbb_0000, 9)),
            vmid: 3,
            context_switch: true,
            gds_max_wave_id: Some(3071),
            ibs: &ibs,
            fence: 0xcccc_0000,
            user_fence: Some((0xdddd_0000, 11)),
            gart_flush: Some((0xeeee_0000, 1)),
            seq: 11,
        };
        let w = match encode_cp(&lay, &hub, &frame) {
            Ok(w) => w,
            Err(_) => return TestResult::Fail("a max-IB frame was refused"),
        };
        if w.len() > 1024 {
            return TestResult::Fail("a max-IB frame overflows half the GC11 ring");
        }
        let ring = if gfx { Ring::Gfx } else { Ring::Compute };
        if validate(ring, vm, &ibs).is_err() {
            return TestResult::Fail("validate refused a Linux-count submission");
        }
    }
    if max_ibs(Ring::GfxSecondary) != 0 {
        return TestResult::Fail("the secondary ring takes no client IBs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_max_ibs_frame_fits_half_the_gc11_ring
);

/// The FULLSCREEN_3D hint is Navi31-only: other GFX11 dies never touch
/// the profile, and on Navi31 with no SMU installed the send is
/// skipped and rolled back, so the next GFX submission retries it and
/// no submission is ever failed by the hint.
fn gfx11_workload_hint_is_navi31_only_and_rolls_back_without_smu() -> TestResult {
    for die in [Gfx11Die::Navi32, Gfx11Die::Navi33, Gfx11Die::Phoenix] {
        let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
        let submitter = Navi31Submitter::new(0x9d31_0901, config(die), backend);
        run(submitter.begin_gfx_workload());
        if submitter.workload.lock().is_active() || submitter.workload.lock().generation() != 0 {
            return TestResult::Fail("a non-Navi31 die touched the workload profile");
        }
    }
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::new(0x9d31_0902, config(Gfx11Die::Navi31), backend);
    run(submitter.begin_gfx_workload());
    if submitter.workload.lock().is_active() || submitter.workload.lock().watch_running() {
        return TestResult::Fail("a skipped send must roll the period back");
    }
    if submitter.workload.lock().generation() != 1 {
        return TestResult::Fail("the submission must still bump the generation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_workload_hint_is_navi31_only_and_rolls_back_without_smu
);

/// The idle watch re-arms while a GFX job is queued or running, so a
/// job outliving the idle timeout keeps the FULLSCREEN_3D mask; a
/// compute job never holds the GFX profile, and once the GFX job
/// leaves the ledger the watch may clear.
fn gfx11_workload_idle_watch_rearms_while_gfx_job_pending() -> TestResult {
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let submitter = Navi31Submitter::new(0x9d31_0903, config(Gfx11Die::Navi31), backend);
    if submitter.gfx_job_pending() {
        return TestResult::Fail("an idle submitter reported a pending GFX job");
    }
    let health = TcbArc::new(Health::default());
    submitter.jobs.lock().reserve(1, &health).unwrap();
    if submitter.gfx_job_pending() {
        return TestResult::Fail("a compute job held the GFX workload profile");
    }
    let gfx = submitter.jobs.lock().reserve(0, &health).unwrap();
    if !submitter.gfx_job_pending() {
        return TestResult::Fail("a pending GFX job did not hold the workload profile");
    }
    submitter.jobs.lock().fail_queued(gfx, FsError::Canceled);
    if submitter.gfx_job_pending() {
        return TestResult::Fail("the profile stayed held after the GFX job left");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_workload_idle_watch_rearms_while_gfx_job_pending
);

fn gfx11_late_publication_merges_irq_and_stale_samples() -> TestResult {
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let engine = Navi31Submitter::new(0x9d31_0915, config(Gfx11Die::Navi31), backend.clone());
    let health = TcbArc::new(crate::amdgpu_ctx::Health::default());
    let t = engine.jobs.lock().reserve(0, &health).unwrap();
    let other = engine.jobs.lock().reserve(1, &health).unwrap();
    backend.complete(Ring::Gfx, 7);
    assert_eq!(engine.progress_ring(0), Some(7));
    assert!(!engine.jobs.lock().retired(t));
    engine
        .jobs
        .lock()
        .published(t, u64::from(ring_index(engine.epoch, 0)) << 32 | 7, 1);
    backend.complete(Ring::Gfx, 5);
    backend.complete(Ring::Compute, 8);
    assert_eq!(engine.progress(), Some([7, 8]));
    let jobs = engine.jobs.lock();
    assert!(jobs.retired(t));
    assert!(!jobs.retired(other));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_late_publication_merges_irq_and_stale_samples
);

fn gfx11_ready_context_emits_and_retires_its_own_ticket() -> TestResult {
    use crate::amdgpu_cs::Submitter as _;
    use core::task::{Context, Waker};
    struct Gate(AtomicBool);
    impl narf_filesystem::DrmFence for Gate {
        fn is_signalled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }

    const CARD: u32 = 0x9d31_a401;
    const VA: u64 = 0xffff_8001_0007_0000;
    let window = gart::Fixture::new(CARD);
    let backend = narf_lib::tcb_arena::TcbArc::new(FixtureBackend::new());
    let driver = Navi31Submitter::register(CARD, config(Gfx11Die::Navi31), backend.clone());
    let (gem, vm, _handle) = client_space(CARD, VA, 0x2000);
    driver.install_preamble(2).unwrap();
    let a = TcbArc::new(Health::default());
    let b = TcbArc::new(Health::default());
    let gate = TcbArc::new(Gate(AtomicBool::new(false)));
    let first = gfx_submission(7, VA);
    let mut second = gfx_submission(8, VA);
    let (handle, page) = gart::page(&gem);
    second.user_fence = Some((handle, 16));
    let buffer =
        crate::amdgpu_gart::FenceBuffer::new(crate::amdgpu_gem::GemObject::mapping(&page), 16);
    second.fence_buffer = Some(buffer.clone());
    let engine: Arc<dyn crate::amdgpu_cs::Submitter> = crate::amdgpu_cs::submitter(CARD).unwrap();
    let receipt_a = vm
        .entity_receipt(a.timeline(0, false), &a, &engine)
        .unwrap();
    let receipt_b = vm
        .entity_receipt(b.timeline(0, false), &b, &engine)
        .unwrap();
    let dependency: TcbArc<dyn narf_filesystem::DrmFence> = gate.clone();
    let blocked = run(driver.submit(&vm, &first, &a, core::slice::from_ref(&dependency))).unwrap();
    receipt_a.record(blocked);
    let independent = run(driver.submit(&vm, &second, &b, &[])).unwrap();
    receipt_b.record(independent);
    let predecessor = crate::amdgpu_cs::JobFence::on_timeline(
        &engine,
        CARD,
        blocked,
        vm.owner(),
        Some(a.timeline(0, false)),
    );
    let dependent = run(driver.submit(
        &vm,
        &gfx_submission(9, VA),
        &TcbArc::new(Health::default()),
        &[predecessor],
    ))
    .unwrap();
    let mut worker = core::pin::pin!(Navi31Submitter::drain(driver.clone(), 0));
    assert!(worker
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    assert!(!driver.scheduled(blocked) && driver.scheduled(independent));
    assert!(!driver.retired(independent));
    let words = backend.last_emitted(Ring::Gfx);
    // The fences of the frame: the flush's report, the job's ticket at the
    // buffer's address in VMID 0, and the job's own fence last.
    let fences: Vec<_> = words
        .windows(8)
        .filter(|p| p[0] == pm4::packet3(pm4::PACKET3_RELEASE_MEM, 6))
        .map(|p| (p[2] >> 29, u64::from(p[4]) << 32 | u64::from(p[3])))
        .collect();
    let writes = crate::amdgpu_gart::writes(CARD, Some(&buffer), independent).unwrap();
    let (at, ticket) = writes.user_fence.unwrap();
    assert_eq!(at, gart::START + 4096 + 16);
    assert_eq!(fences.first(), Some(&(2, gart::START)));
    assert_eq!(fences[fences.len() - 2], (2, at));
    assert_eq!(fences[fences.len() - 1].0, 1);
    assert_eq!(ticket, independent);
    let user_fence = release_mem_fence_64(at, independent);
    assert!(words.windows(8).any(|p| *p == user_fence));
    window.run(writes);
    backend.complete(Ring::Gfx, 1);
    assert!(driver.retired(independent) && !driver.retired(blocked));
    let receipts = vm.last_jobs();
    assert!(receipts.contains(&blocked) && receipts.contains(&independent));
    gate.0.store(true, Ordering::Release);
    crate::amdgpu_fence_navi22::notify_all();
    assert!(worker
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    assert!(driver.scheduled(blocked) && !driver.scheduled(dependent));
    backend.complete(Ring::Gfx, 2);
    assert!(driver.retired(blocked));
    crate::amdgpu_fence_navi22::notify_all();
    run(worker);
    backend.complete(Ring::Gfx, 3);
    assert!(driver.retired(dependent));
    crate::amdgpu_cs::retire(CARD, &|_| true);
    Navi31Submitter::unregister(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx11-submit",
    gfx11_ready_context_emits_and_retires_its_own_ticket
);
