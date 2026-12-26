// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-model tests: GC12 clock gating against the writes Linux's
//! `gfx_v12_0_update_gfx_clock_gating` issues with soc24.c's flags.
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

// Two GC segment bases in dwords; any distinct values serve the model. The
// absolute dwords below are base + the gc_12_0_0_offset.h offset, written
// out rather than derived from the implementation's constants.
const GC0: u32 = 0x1260;
const GC1: u32 = 0xa000;
const RLC_CNTL_A: u32 = 0xec00; // GC1 + 0x4c00
const OVERRIDE_A: u32 = 0xec48; // GC1 + 0x4c48
const CTRL_A: u32 = 0xec49; // GC1 + 0x4c49
const CTRL_3D_A: u32 = 0xecc5; // GC1 + 0x4cc5
const SAFE_MODE_A: u32 = 0xa980; // GC1 + 0x0980
const WPTR_POLL_A: u32 = 0x21c2; // GC0 + 0x0f62
const CP_INT_A: u32 = 0x3049; // GC0 + 0x1de9
const RING0_A: u32 = 0x306a; // GC0 + 0x1e0a
const SDMA0_A: u32 = 0x12b5; // GC0 + 0x0055
const SDMA1_A: u32 = 0x18b5; // GC0 + 0x0655

struct Fake {
    regs: Vec<(u32, u32)>,
    writes: Vec<(u32, u32)>,
    reads: Vec<u32>,
    /// An access outside the modelled set, or not dword aligned.
    unexpected: bool,
    /// RLC clears RLC_SAFE_MODE.CMD once it handles a request.
    rlc_acks: bool,
    /// Reads of this dword return all ones (device lost).
    gone: Option<u32>,
}
impl Fake {
    /// After hw_init: RLC running, every override set (bit 6, MGLS, which
    /// GC12 never touches, included), the coarse-grain FSMs off with stale
    /// threshold/delay fields, and unrelated bits that must survive.
    fn new() -> Self {
        Self {
            regs: vec![
                (RLC_CNTL_A, 0x0000_0001),
                (SAFE_MODE_A, 0),
                (OVERRIDE_A, 0x0000_07ff),
                (CTRL_A, 0x8000_1234), // SIM_SILICON_EN, threshold 0x12, delay 0xd
                (CTRL_3D_A, 0x1012_3400), // CGCG_REG_CTRL, threshold 0x1234
                (WPTR_POLL_A, 0x0040_0100),
                (CP_INT_A, 0x0400_0000),
                (RING0_A, 0x0400_0000), // EOP interrupt armed
                (SDMA0_A, 0x0010_0010), // hysteresis 0x10, MCU_CGCG_ALLOW
                (SDMA1_A, 0x0010_0000),
            ],
            writes: Vec::new(),
            reads: Vec::new(),
            unexpected: false,
            rlc_acks: true,
            gone: None,
        }
    }
    fn get(&self, dword: u32) -> u32 {
        self.regs
            .iter()
            .find(|(r, _)| *r == dword)
            .map_or(0, |(_, v)| *v)
    }
    fn set(&mut self, dword: u32, value: u32) {
        match self.regs.iter_mut().find(|(r, _)| *r == dword) {
            Some(slot) => slot.1 = value,
            None => self.unexpected = true,
        }
    }
    fn dword(&mut self, address: u64) -> u32 {
        if address & 3 != 0 {
            self.unexpected = true;
        }
        (address / 4) as u32
    }
}
impl Io for Fake {
    fn read(&mut self, address: u64) -> u32 {
        let dword = self.dword(address);
        self.reads.push(dword);
        if self.gone == Some(dword) {
            return u32::MAX;
        }
        if !self.regs.iter().any(|(r, _)| *r == dword) {
            self.unexpected = true;
        }
        self.get(dword)
    }
    fn write(&mut self, address: u64, value: u32) {
        let dword = self.dword(address);
        self.writes.push((dword, value));
        let stored = if dword == SAFE_MODE_A && self.rlc_acks {
            value & !1
        } else {
            value
        };
        self.set(dword, stored);
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(3)
    }
}
fn engine() -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        layout: Layout {
            gc0: u64::from(GC0) * 4,
            gc1: u64::from(GC1) * 4,
        },
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        cg_flags: NAVI48_CG,
        sdma_count: 2,
        in_safe_mode: false,
        state: State::Idle,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn safe_mode_traffic(f: &Fake) -> bool {
    f.reads.contains(&SAFE_MODE_A) || f.writes.iter().any(|w| w.0 == SAFE_MODE_A)
}

/// Linux's GATE from `Fake::new`, in `gfx_v12_0_update_gfx_clock_gating`
/// order. Without SAFE_MODE entries and SDMA1 it is the other cases' list.
const GATE: &[(u32, u32)] = &[
    // amdgpu_gfx_rlc_enter_safe_mode: CMD | MESSAGE(1).
    (SAFE_MODE_A, 0x3),
    // Coarse grain: clear CGCG (0x8), CGLS (0x10) and GFX3D (0x80) overrides.
    (OVERRIDE_A, 0x767),
    // CGCG: threshold 0x36 + CGCG_EN; CGLS: delay 0xf + CGLS_EN ("0x363F").
    (CTRL_A, 0x8000_363f),
    (CTRL_3D_A, 0x1000_363f),
    // IDLE_POLL_COUNT 0x0090, POLL_FREQUENCY 0x0100.
    (WPTR_POLL_A, 0x0090_0100),
    // CMP_BUSY | CNTX_BUSY | CNTX_EMPTY | GFX_IDLE, written unconditionally.
    (CP_INT_A, 0x043c_0000),
    // CGCG_INT_ENABLE, SDMA0 then (num_instances > 1) SDMA1.
    (SDMA0_A, 0x0010_0012),
    (SDMA1_A, 0x0010_0002),
    // Medium grain: GRBM_CGTT_SCLK | RLC_CGTT_SCLK | GFXIP_MGCG overrides.
    (OVERRIDE_A, 0x741),
    // Repeater FGCG: GFXIP_REPEATER_FGCG | RLC_REPEATER_FGCG overrides.
    (OVERRIDE_A, 0x540),
    // SRAM FGCG: GFXIP_FGCG override.
    (OVERRIDE_A, 0x440),
    // Perf clock: PERFMON_CLOCK_STATE.
    (OVERRIDE_A, 0x040),
    // GUI idle interrupt on CP_INT_CNTL_RING0 (me 0, pipe 0).
    (RING0_A, 0x043c_0000),
    // amdgpu_gfx_rlc_exit_safe_mode: CMD alone.
    (SAFE_MODE_A, 0x1),
];
/// Linux's UNGATE from the state `GATE` leaves. The CGCG/CGLS/3D overrides,
/// the CP poll count and the CP/SDMA interrupt enables stay as gating left
/// them, as in Linux.
const UNGATE: &[(u32, u32)] = &[
    (SAFE_MODE_A, 0x3),
    // Coarse grain: clear CGCG_EN / CGLS_EN only.
    (CTRL_A, 0x8000_363c),
    (CTRL_3D_A, 0x1000_363c),
    // Medium grain, repeater FGCG, SRAM FGCG, perf clock: set the overrides.
    (OVERRIDE_A, 0x066),
    (OVERRIDE_A, 0x267),
    (OVERRIDE_A, 0x367),
    (OVERRIDE_A, 0x767),
    (RING0_A, 0x0400_0000),
    (SAFE_MODE_A, 0x1),
];

fn gfx12_gating_cg_flags_match_soc24() -> TestResult {
    // AMD_CG_SUPPORT_ GFX_MGCG 0, GFX_CGCG 2, GFX_CGLS 3, MC_LS 8, MC_MGCG 9,
    // GFX_3D_CGCG 20, GFX_3D_CGLS 21, HDP_SD 26, ATHUB_LS 28, ATHUB_MGCG 29,
    // GFX_FGCG 31, REPEATER_FGCG 32, GFX_PERF_CLK 33 (amd_shared.h).
    const SOC24: u64 = 0x0000_0003_b430_030d;
    if cg_flags(Rdna4Chip::Navi48) != SOC24 || cg_flags(Rdna4Chip::Navi44) != SOC24 {
        return TestResult::Fail("RDNA4 cg_flags differ from soc24_common_early_init");
    }
    // No MGLS, CP_LS or RLC_LS: GC12 has no such step and soc24 sets none.
    if SOC24 & (cg::GFX_MGLS | cg::GFX_CP_LS | cg::GFX_RLC_LS) != 0 {
        return TestResult::Fail("soc24 flags carry a GC10 light-sleep flag");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_cg_flags_match_soc24
);

fn gfx12_gating_gate_programs_linux_sequence_in_one_safe_mode_bracket() -> TestResult {
    let mut e = engine();
    if run(e.update_gfx_clock_gating(true)) != Ok(()) || e.state != State::Gated {
        return TestResult::Fail("GATE failed on a running RLC");
    }
    if e.io.writes != GATE || e.io.unexpected || e.in_safe_mode {
        return TestResult::Fail("GATE wrote other values or order than Linux");
    }
    // RLC_CNTL is read at entry and exit, before each safe-mode write.
    let rlc_reads = e.io.reads.iter().filter(|r| **r == RLC_CNTL_A).count();
    if rlc_reads != 2 || e.io.reads.first() != Some(&RLC_CNTL_A) {
        return TestResult::Fail("safe mode entered without the RLC_CNTL check");
    }
    // One SDMA instance: Linux skips SDMA1 and nothing else.
    let mut e = engine();
    e.sdma_count = 1;
    let expected: Vec<_> = GATE.iter().copied().filter(|w| w.0 != SDMA1_A).collect();
    if run(e.update_gfx_clock_gating(true)) != Ok(()) || e.io.writes != expected {
        return TestResult::Fail("single-SDMA GATE touched SDMA1 or changed the sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_gate_programs_linux_sequence_in_one_safe_mode_bracket
);

fn gfx12_gating_ungate_programs_linux_reverse() -> TestResult {
    let mut e = engine();
    if run(e.update_gfx_clock_gating(true)) != Ok(()) {
        return TestResult::Fail("GATE failed");
    }
    e.io.writes.clear();
    if run(e.update_gfx_clock_gating(false)) != Ok(()) || e.state != State::Ungated {
        return TestResult::Fail("UNGATE failed");
    }
    if e.io.writes != UNGATE || e.io.unexpected || e.in_safe_mode {
        return TestResult::Fail("UNGATE wrote other values or order than Linux");
    }
    // Gating again from there re-clears only what UNGATE set.
    e.io.writes.clear();
    if run(e.update_gfx_clock_gating(true)) != Ok(()) || e.io.get(OVERRIDE_A) != 0x040 {
        return TestResult::Fail("re-GATE after UNGATE did not restore gating");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_ungate_programs_linux_reverse
);

fn gfx12_gating_skips_unchanged_registers() -> TestResult {
    let mut e = engine();
    if run(e.update_gfx_clock_gating(true)) != Ok(()) {
        return TestResult::Fail("GATE failed");
    }
    e.io.writes.clear();
    // Repeat: only the safe-mode bracket and the three unconditional writes
    // (CP_INT_CNTL, SDMAn_RLC_CGCG_CTRL, CP_INT_CNTL_RING0) recur.
    if run(e.update_gfx_clock_gating(true)) != Ok(())
        || e.io.writes
            != [
                (SAFE_MODE_A, 0x3),
                (CP_INT_A, 0x043c_0000),
                (SDMA0_A, 0x0010_0012),
                (SDMA1_A, 0x0010_0002),
                (RING0_A, 0x043c_0000),
                (SAFE_MODE_A, 0x1),
            ]
    {
        return TestResult::Fail("repeated GATE rewrote an unchanged RMW register");
    }
    if run(e.update_gfx_clock_gating(false)) != Ok(()) {
        return TestResult::Fail("UNGATE failed");
    }
    e.io.writes.clear();
    if run(e.update_gfx_clock_gating(false)) != Ok(())
        || e.io.writes
            != [
                (SAFE_MODE_A, 0x3),
                (RING0_A, 0x0400_0000),
                (SAFE_MODE_A, 0x1),
            ]
    {
        return TestResult::Fail("repeated UNGATE rewrote an unchanged RMW register");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_skips_unchanged_registers
);

fn gfx12_gating_rlc_halted_programs_without_safe_mode() -> TestResult {
    // gfx_v12_0_is_rlc_enabled false: no safe-mode request, gating still
    // programmed (amdgpu_gfx_rlc_enter/exit_safe_mode return early).
    let mut e = engine();
    e.io.set(RLC_CNTL_A, 0);
    let expected: Vec<_> = GATE
        .iter()
        .copied()
        .filter(|w| w.0 != SAFE_MODE_A)
        .collect();
    if run(e.update_gfx_clock_gating(true)) != Ok(())
        || e.io.writes != expected
        || safe_mode_traffic(&e.io)
        || e.in_safe_mode
        || e.state != State::Gated
    {
        return TestResult::Fail("halted RLC: safe-mode traffic or gating not programmed");
    }
    // Without CGCG, MGCG and 3D CGCG Linux takes no safe mode either, and
    // without the coarse/medium flags no GUI idle interrupt.
    let mut e = engine();
    e.cg_flags = cg::GFX_FGCG;
    if run(e.update_gfx_clock_gating(true)) != Ok(())
        || e.io.writes != [(OVERRIDE_A, 0x6ff)]
        || safe_mode_traffic(&e.io)
    {
        return TestResult::Fail("FGCG-only flags entered safe mode or touched CP/RLC FSMs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_rlc_halted_programs_without_safe_mode
);

fn gfx12_gating_safe_mode_timeout_fails_closed() -> TestResult {
    let mut e = engine();
    e.io.rlc_acks = false;
    if run(e.update_gfx_clock_gating(true)) != Err(Error::Timeout) {
        return TestResult::Fail("unacknowledged safe-mode request did not time out");
    }
    // The request is withdrawn; no gating register is touched.
    if e.io.writes != [(SAFE_MODE_A, 0x3), (SAFE_MODE_A, 0x1)]
        || e.in_safe_mode
        || e.state != State::Failed
    {
        return TestResult::Fail("safe-mode timeout programmed gating or left the request");
    }
    let (reads, writes) = (e.io.reads.len(), e.io.writes.len());
    e.io.rlc_acks = true;
    if run(e.update_gfx_clock_gating(false)) != Err(Error::Failed)
        || e.io.reads.len() != reads
        || e.io.writes.len() != writes
    {
        return TestResult::Fail("owner reached registers after a safe-mode timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_safe_mode_timeout_fails_closed
);

fn gfx12_gating_lost_device_or_revoked_authority_fails_closed() -> TestResult {
    // All ones mid-sequence: stop there, still leave safe mode, close.
    let mut e = engine();
    e.io.gone = Some(CTRL_A);
    if run(e.update_gfx_clock_gating(true)) != Err(Error::DeviceGone)
        || e.io.writes != [(SAFE_MODE_A, 0x3), (OVERRIDE_A, 0x767), (SAFE_MODE_A, 0x1)]
        || e.in_safe_mode
        || e.state != State::Failed
    {
        return TestResult::Fail("all-ones CTRL read did not stop and close in safe mode");
    }
    e.io.gone = None;
    let writes = e.io.writes.len();
    if run(e.update_gfx_clock_gating(false)) != Err(Error::Failed) || e.io.writes.len() != writes {
        return TestResult::Fail("closed owner programmed after a lost read");
    }
    // All ones from RLC_CNTL: nothing written at all.
    let mut e = engine();
    e.io.gone = Some(RLC_CNTL_A);
    if run(e.update_gfx_clock_gating(true)) != Err(Error::DeviceGone)
        || !e.io.writes.is_empty()
        || e.state != State::Failed
    {
        return TestResult::Fail("all-ones RLC_CNTL reached a gating register");
    }
    // Revoked authority: no access, closed.
    let mut e = engine();
    e.authority.revoke();
    if run(e.update_gfx_clock_gating(true)) != Err(Error::Revoked)
        || !e.io.reads.is_empty()
        || !e.io.writes.is_empty()
        || e.state != State::Failed
        || e.clockgating_state() != Err(Error::Revoked)
    {
        return TestResult::Fail("revoked authority reached registers or left the owner open");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_lost_device_or_revoked_authority_fails_closed
);

fn gfx12_gating_clockgating_state_round_trips() -> TestResult {
    const GFX: u64 = cg::GFX_MGCG
        | cg::REPEATER_FGCG
        | cg::GFX_FGCG
        | cg::GFX_PERF_CLK
        | cg::GFX_CGCG
        | cg::GFX_CGLS
        | cg::GFX_3D_CGCG
        | cg::GFX_3D_CGLS;
    let mut e = engine();
    if e.clockgating_state() != Ok(0) {
        return TestResult::Fail("overrides set and FSMs off reported as gated");
    }
    if run(e.update_gfx_clock_gating(true)) != Ok(()) || e.clockgating_state() != Ok(GFX) {
        return TestResult::Fail("GATE state differs from the GC flags soc24 enables");
    }
    if GFX != NAVI48_CG & !(cg::ATHUB_MGCG | cg::ATHUB_LS | cg::MC_MGCG | cg::MC_LS | cg::HDP_SD) {
        return TestResult::Fail("GC part of soc24 flags not fully reported");
    }
    let writes = e.io.writes.len();
    if run(e.update_gfx_clock_gating(false)) != Ok(()) || e.clockgating_state() != Ok(0) {
        return TestResult::Fail("UNGATE state still reports gating");
    }
    if e.io.writes.len() != writes + UNGATE.len() {
        return TestResult::Fail("clockgating_state wrote a register");
    }
    // Field by field, as gfx_v12_0_get_clockgating_state decodes them.
    e.io.set(OVERRIDE_A, 0x7ff & !0x400);
    e.io.set(CTRL_A, 0x2);
    e.io.set(CTRL_3D_A, 0x1);
    if e.clockgating_state() != Ok(cg::GFX_PERF_CLK | cg::GFX_CGLS | cg::GFX_3D_CGCG) {
        return TestResult::Fail("clockgating_state misdecoded a field");
    }
    e.io.gone = Some(CTRL_3D_A);
    if e.clockgating_state() != Err(Error::DeviceGone) {
        return TestResult::Fail("all-ones read reported as gating state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_clockgating_state_round_trips
);

fn gfx12_gating_constructor_resolves_banks_flags_and_sdma_count() -> TestResult {
    let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
    gpu.ip_blocks[0].num_bases = 2;
    gpu.ip_blocks[0].base_addrs[0] = GC0;
    gpu.ip_blocks[0].base_addrs[1] = GC1;
    gpu.regs.len = u64::from(CTRL_3D_A + 1) * 4;
    // SAFETY: construction only validates discovery metadata; the inert
    // mapping is never accessed.
    let owner = match unsafe {
        Gating::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        )
    } {
        Ok(owner) => owner,
        Err(_) => return TestResult::Fail("Navi48 discovery refused"),
    };
    if owner.engine.layout.gc0 != u64::from(GC0) * 4
        || owner.engine.layout.gc1 != u64::from(GC1) * 4
        || owner.engine.cg_flags != NAVI48_CG
        || owner.engine.sdma_count != 1
        || owner.state() != State::Idle
    {
        return TestResult::Fail("constructor resolved other banks, flags or SDMA count");
    }
    // adev->sdma.num_instances counts every SDMA block discovery lists.
    let mut second = gpu.ip_blocks[2];
    second.instance = 1;
    gpu.ip_blocks.push(second);
    // SAFETY: as above.
    match unsafe {
        Gating::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        )
    } {
        Ok(owner) if owner.engine.sdma_count == 2 => {}
        _ => return TestResult::Fail("second SDMA instance not counted"),
    }
    // A GC1 bank that ends before RLC_CGCG_CGLS_CTRL_3D is refused.
    gpu.regs.len -= 4;
    // SAFETY: as above.
    if unsafe {
        Gating::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        )
    }
    .is_ok()
    {
        return TestResult::Fail("truncated GC bank accepted");
    }
    // Another generation is refused.
    let navi22 = crate::amdgpu_gfx_navi22::tests::gpu();
    // SAFETY: as above.
    if unsafe {
        Gating::new(
            &navi22,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        )
    }
    .is_ok()
    {
        return TestResult::Fail("non-RDNA4 GPU accepted");
    }
    // Revoked authority: built, but its first use fails closed before MMIO.
    gpu.regs.len += 4;
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    // SAFETY: the revoked authority keeps every access off the null mapping.
    let mut owner = match unsafe { Gating::new(&gpu, cap) } {
        Ok(owner) => owner,
        Err(_) => return TestResult::Fail("constructor touched authority"),
    };
    if run(owner.update_gfx_clock_gating(true)) != Err(Error::Revoked)
        || owner.state() != State::Failed
        || run(owner.update_gfx_clock_gating(false)) != Err(Error::Failed)
        || owner.clockgating_state() != Err(Error::Revoked)
    {
        return TestResult::Fail("revoked owner did not fail closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-gating",
    gfx12_gating_constructor_resolves_banks_flags_and_sdma_count
);
