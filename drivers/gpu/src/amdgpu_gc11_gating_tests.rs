// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-model tests: the GC11 clock-gating sequence against the writes
//! Linux's `gfx_v11_0_update_gfx_clock_gating` issues for each GC11 arm of
//! `soc21_common_early_init` NARF drives (Navi31, Phoenix, Strix Point).
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

/// GC discovery segments 0x1260 / 0xA000 (the GC11 layout): absolute dwords.
fn abs(reg: Reg) -> u32 {
    reg.offset
        + match reg.block {
            Block::Gc0 => 0x1260,
            Block::Gc1 => 0xa000,
        }
}
const SAFE_MODE: u32 = 0xa980;
const CNTL: u32 = 0xec00;
const OVERRIDE: u32 = 0xec48;
const FSM: u32 = 0xec49;
const FSM_3D: u32 = 0xecc5;
const POLL: u32 = 0x21c2;
const CP_INT: u32 = 0x3049;
const RING0: u32 = 0x306a;
const SDMA0: u32 = 0x12bc;
const SDMA1: u32 = 0x18bc;

struct Fake {
    regs: Vec<(u32, u32)>,
    writes: Vec<(u32, u32)>,
    reads: Vec<u32>,
    /// Register reads or writes outside the modelled set.
    unexpected: bool,
    /// RLC acknowledges safe-mode requests.
    rlc_acks: bool,
    /// Reads of this register return all-ones (device lost).
    gone: Option<u32>,
    /// Registers the sequence reported as lost (`Io::lost`).
    lost: Vec<u32>,
}
impl Fake {
    fn new() -> Self {
        Self {
            regs: vec![
                (CNTL, 1),               // RLC_CNTL: F32 running
                (SAFE_MODE, 0),          // RLC_SAFE_MODE
                (OVERRIDE, 0x0000_07fe), // every override bit 1..=10 set
                (FSM, 0x8000_1200),      // SIM_SILICON_EN, a stale threshold
                (FSM_3D, 0),             // RLC_CGCG_CGLS_CTRL_3D
                (POLL, 0x0040_0100),     // CP_RB_WPTR_POLL_CNTL
                (CP_INT, 0),             // CP_INT_CNTL
                (RING0, 0x0400_0000),    // CP_INT_CNTL_RING0 (EOP armed)
                (SDMA0, 0),              // SDMA0_RLC_CGCG_CTRL
                (SDMA1, 0),              // SDMA1_RLC_CGCG_CTRL
            ],
            writes: Vec::new(),
            reads: Vec::new(),
            unexpected: false,
            rlc_acks: true,
            gone: None,
            lost: Vec::new(),
        }
    }
    fn get(&self, dword: u32) -> u32 {
        self.regs
            .iter()
            .find(|(r, _)| *r == dword)
            .map_or(0, |(_, v)| *v)
    }
    fn set(&mut self, dword: u32, value: u32) {
        self.regs.iter_mut().find(|(r, _)| *r == dword).unwrap().1 = value;
    }
}
impl Io for Fake {
    fn read(&mut self, reg: Reg) -> u32 {
        let dword = abs(reg);
        self.reads.push(dword);
        if self.gone == Some(dword) {
            return u32::MAX;
        }
        match self.regs.iter().find(|(r, _)| *r == dword) {
            Some((_, value)) => *value,
            None => {
                self.unexpected = true;
                0
            }
        }
    }
    fn write(&mut self, reg: Reg, value: u32) {
        let dword = abs(reg);
        self.writes.push((dword, value));
        // RLC clears CMD once safe mode is entered/left.
        let stored = if dword == SAFE_MODE && self.rlc_acks {
            value & !1
        } else {
            value
        };
        match self.regs.iter_mut().find(|(r, _)| *r == dword) {
            Some(slot) => slot.1 = stored,
            None => self.unexpected = true,
        }
    }
    fn lost(&mut self, reg: Reg) {
        self.lost.push(abs(reg));
    }
}
fn engine(asic: Asic, sdma_count: usize) -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap(),
        cg_flags: asic.cg_flags(),
        sdma_count,
        in_safe_mode: false,
        state: State::Idle,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}

/// Linux's GATE for GC 11.0.0 (Navi31, two SDMA instances) from the
/// post-hw_init state in `Fake::new`.
const NAVI31_GATE: &[(u32, u32)] = &[
    (SAFE_MODE, 0x3),
    // coarse grain: CGCG/CGLS overrides off (no 3D flags on 11.0.0) ...
    (OVERRIDE, 0x0000_07e6),
    // ... RLC_CGCG_CGLS_CTRL RMW keeps SIM_SILICON_EN: 0x0000363F ...
    (FSM, 0x8000_363f),
    // ... the 3D FSM is untouched (no change), idle poll count ...
    (POLL, 0x0090_0100),
    // ... and the unconditional CP_INT_CNTL / SDMA CGCG_INT writes.
    (CP_INT, 0x003c_0000),
    (SDMA0, 0x2),
    (SDMA1, 0x2),
    // medium grain: GRBM/RLC CGTT SCLK and GFXIP MGCG overrides off.
    (OVERRIDE, 0x0000_07c0),
    // repeater FGCG, SRAM FGCG, perfmon clock.
    (OVERRIDE, 0x0000_05c0),
    (OVERRIDE, 0x0000_04c0),
    (OVERRIDE, 0x0000_00c0),
    // gfx_v11_0_enable_gui_idle_interrupt: ring 0 only.
    (RING0, 0x043c_0000),
    (SAFE_MODE, 0x1),
];
/// Linux's UNGATE from the gated state, in the same step order.
const NAVI31_UNGATE: &[(u32, u32)] = &[
    (SAFE_MODE, 0x3),
    (FSM, 0x8000_363c),
    (SDMA0, 0),
    (SDMA1, 0),
    (OVERRIDE, 0x0000_00e6),
    (OVERRIDE, 0x0000_02e6),
    (OVERRIDE, 0x0000_03e6),
    (OVERRIDE, 0x0000_07e6),
    (RING0, 0x0400_0000),
    (SAFE_MODE, 0x1),
];

fn gc11_clock_gating_matches_linux_order_and_values() -> TestResult {
    let mut e = engine(Asic::Navi31, 2);
    if run(e.set_clockgating(true)).is_err() || e.state != State::Gated {
        return TestResult::Fail("gate failed");
    }
    if e.io.writes != NAVI31_GATE || e.io.unexpected {
        return TestResult::Fail("Navi31 gate writes differ from Linux");
    }
    // RLC_CNTL is checked before the safe-mode request and any GC CG read.
    if e.io.reads.first() != Some(&CNTL) {
        return TestResult::Fail("RLC enable not checked first");
    }
    e.io.writes.clear();
    if run(e.set_clockgating(false)).is_err() || e.state != State::Ungated {
        return TestResult::Fail("ungate failed");
    }
    if e.io.writes != NAVI31_UNGATE || e.io.unexpected {
        return TestResult::Fail("Navi31 ungate writes differ from Linux");
    }
    // UNGATE leaves what Linux leaves: the CGCG/CGLS overrides cleared, the
    // idle poll count and CP_INT_CNTL's interrupts as gated.
    if e.io.get(OVERRIDE) != 0x7e6
        || e.io.get(POLL) != 0x0090_0100
        || e.io.get(CP_INT) != 0x003c_0000
    {
        return TestResult::Fail("ungate restored registers Linux leaves");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_clock_gating_matches_linux_order_and_values
);

/// Phoenix: Navi31's steps on one SDMA instance. Strix: the 3D FSM and
/// override as well.
fn gc11_clock_gating_follows_each_soc21_arm() -> TestResult {
    let mut e = engine(Asic::Phoenix, 1);
    run(e.set_clockgating(true)).unwrap();
    let phoenix: Vec<(u32, u32)> = NAVI31_GATE
        .iter()
        .copied()
        .filter(|(r, _)| *r != SDMA1)
        .collect();
    if e.io.writes != phoenix || e.io.unexpected {
        return TestResult::Fail("Phoenix gate writes differ from Linux");
    }
    let mut e = engine(Asic::Strix, 1);
    run(e.set_clockgating(true)).unwrap();
    let strix: &[(u32, u32)] = &[
        (SAFE_MODE, 0x3),
        // CGCG, CGLS and GFX3D_CG overrides off.
        (OVERRIDE, 0x0000_0766),
        (FSM, 0x8000_363f),
        (FSM_3D, 0x0000_363f),
        (POLL, 0x0090_0100),
        (CP_INT, 0x003c_0000),
        (SDMA0, 0x2),
        (OVERRIDE, 0x0000_0740),
        (OVERRIDE, 0x0000_0540),
        (OVERRIDE, 0x0000_0440),
        (OVERRIDE, 0x0000_0040),
        (RING0, 0x043c_0000),
        (SAFE_MODE, 0x1),
    ];
    if e.io.writes != strix || e.io.unexpected {
        return TestResult::Fail("Strix gate writes differ from Linux");
    }
    e.io.writes.clear();
    run(e.set_clockgating(false)).unwrap();
    if e.io.get(FSM_3D) & 3 != 0 || e.io.get(FSM) & 3 != 0 || e.io.get(SDMA0) != 0 {
        return TestResult::Fail("Strix ungate left an FSM enabled");
    }
    if e.io.writes.iter().any(|(r, _)| *r == SDMA1) {
        return TestResult::Fail("one-SDMA part wrote SDMA1");
    }
    // soc21_common_early_init's flags per arm.
    if NAVI31_CG & (cg::GFX_3D_CGCG | cg::GFX_3D_CGLS | cg::GFX_MGLS) != 0
        || NAVI31_PG & pg::GFX_PG != 0
        || PHOENIX_CG & (cg::GFX_3D_CGCG | cg::HDP_DS) != 0
        || STRIX_CG & cg::HDP_MGCG != 0
        || STRIX_PG != PHOENIX_PG | pg::JPEG_DPG
    {
        return TestResult::Fail("soc21 cg/pg flags");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_clock_gating_follows_each_soc21_arm
);

fn gc11_clock_gating_distinguishes_override_data_from_device_loss() -> TestResult {
    let mut e = engine(Asic::Navi31, 2);
    e.io.set(OVERRIDE, u32::MAX);
    if run(e.set_clockgating(true)).is_err() {
        return TestResult::Fail("all-set override data was classified as device loss");
    }
    // Linux's five override RMWs clear only their own bits.
    let mut expected = NAVI31_GATE.to_vec();
    let mut overrides = [
        0xffff_ffe7,
        0xffff_ffc1,
        0xffff_fdc1,
        0xffff_fcc1,
        0xffff_f8c1,
    ]
    .into_iter();
    for (reg, value) in &mut expected {
        if *reg == OVERRIDE {
            *value = overrides.next().unwrap();
        }
    }
    if e.io.writes != expected || e.io.unexpected || !e.io.lost.is_empty() {
        return TestResult::Fail("all-set override handling differs from Linux RMW");
    }
    // One RLC probe for safe mode, then a fresh one at the ambiguous read
    // (the later RMWs read back the cleared, unambiguous word).
    if e.io.reads.iter().filter(|r| **r == CNTL).count() != 2 {
        return TestResult::Fail("ambiguous override data lacked a fresh RLC probe");
    }
    for (control, error, lost) in [
        (u32::MAX, Error::DeviceGone, &[CNTL][..]),
        (0, Error::RlcHalted, &[][..]),
    ] {
        let mut io = Fake::new();
        io.set(OVERRIDE, u32::MAX);
        io.set(CNTL, control);
        let mut seq = Seq { io: &mut io };
        if seq.rd(RLC_CGTT_MGCG_OVERRIDE) != Err(error) || !io.writes.is_empty() {
            return TestResult::Fail("unhealthy RLC accepted ambiguous override data");
        }
        if io.lost != lost {
            return TestResult::Fail("lost-read report differs from the failing read");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_clock_gating_distinguishes_override_data_from_device_loss
);

/// A second GATE restores exactly the first GATE's register state and
/// rewrites only Linux's unconditional registers.
fn gc11_clock_gating_is_idempotent() -> TestResult {
    let mut e = engine(Asic::Navi31, 2);
    run(e.set_clockgating(true)).unwrap();
    let gated = e.io.regs.clone();
    run(e.set_clockgating(false)).unwrap();
    run(e.set_clockgating(true)).unwrap();
    if e.io.regs != gated {
        return TestResult::Fail("regate state differs");
    }
    e.io.writes.clear();
    run(e.set_clockgating(true)).unwrap();
    let rewritten: Vec<u32> = e.io.writes.iter().map(|(r, _)| *r).collect();
    if rewritten != [SAFE_MODE, CP_INT, SDMA0, SDMA1, RING0, SAFE_MODE] || e.io.regs != gated {
        return TestResult::Fail("idempotent gate rewrote a conditional register");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gc11-gating", gc11_clock_gating_is_idempotent);

fn gc11_clock_gating_refuses_unsafe_states() -> TestResult {
    // RLC halted: no safe mode, no GC write.
    let mut e = engine(Asic::Navi31, 2);
    e.io.set(CNTL, 0);
    if run(e.set_clockgating(true)) != Err(Error::RlcHalted)
        || !e.io.writes.is_empty()
        || e.state != State::Failed
        || run(e.set_clockgating(false)) != Err(Error::Failed)
    {
        return TestResult::Fail("halted RLC programmed or owner reusable");
    }
    // Safe mode never acknowledged: the request is withdrawn, no CG write.
    let mut e = engine(Asic::Phoenix, 1);
    e.io.rlc_acks = false;
    if run(e.set_clockgating(true)) != Err(Error::Timeout)
        || e.io.writes != [(SAFE_MODE, 0x3), (SAFE_MODE, 0x1)]
    {
        return TestResult::Fail("safe-mode timeout");
    }
    // Device lost mid-sequence: nothing derived from all-ones is written,
    // safe mode is exited, the owner is Failed.
    let mut e = engine(Asic::Strix, 1);
    e.io.gone = Some(FSM_3D);
    if run(e.set_clockgating(true)) != Err(Error::DeviceGone)
        || e.io
            .writes
            .iter()
            .any(|(r, v)| *r == FSM_3D || *v == u32::MAX)
        || e.io.writes.last() != Some(&(SAFE_MODE, 0x1))
        || e.state != State::Failed
        || e.io.lost != [FSM_3D]
    {
        return TestResult::Fail("device loss");
    }
    // Revoked authority: nothing written.
    let mut e = engine(Asic::Navi31, 2);
    e.authority.revoke();
    if run(e.set_clockgating(true)) != Err(Error::Revoked) || !e.io.writes.is_empty() {
        return TestResult::Fail("revoked authority");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_clock_gating_refuses_unsafe_states
);

/// `gfx_v11_0_ring_soft_recovery`: one SQ_CMD kills the waves of the hung
/// job's VMID alone, in safe mode where `amdgpu_gfx_rlc_enter_safe_mode` asks
/// for it. The gating state is left as it is.
fn gc11_soft_recovery_kills_the_waves_of_one_vmid() -> TestResult {
    const SQ: u32 = 0x237b;
    let mut e = engine(Asic::Phoenix, 1);
    e.io.regs.push((SQ, 0));
    run(e.kill_waves(5)).unwrap();
    assert_eq!(
        e.io.writes,
        [(SAFE_MODE, 0x3), (SQ, 0x5000_0093), (SAFE_MODE, 0x1)]
    );
    assert!(!e.io.unexpected && !e.in_safe_mode && e.state == State::Idle);
    e.io.writes.clear();
    e.cg_flags = 0;
    run(e.kill_waves(1)).unwrap();
    assert_eq!(e.io.writes, [(SQ, 0x1000_0093)]);
    // A stopped RLC or lost device gets no command.
    e.io.writes.clear();
    e.io.set(CNTL, 0);
    assert_eq!(run(e.kill_waves(1)), Err(Error::RlcHalted));
    e.io.gone = Some(CNTL);
    assert_eq!(run(e.kill_waves(1)), Err(Error::DeviceGone));
    assert!(e.io.writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_soft_recovery_kills_the_waves_of_one_vmid
);

/// `amdgpu.cg_mask` removes steps exactly as Linux's masked `cg_flags` do;
/// with every GFX flag removed nothing is read or written, and without the
/// safe-mode flags the RLC is not asked to enter safe mode.
fn gc11_clock_gating_follows_the_cg_mask() -> TestResult {
    let mut e = engine(Asic::Navi31, 2);
    e.cg_flags = NAVI31_CG & !(cg::GFX_PERF_CLK | cg::REPEATER_FGCG);
    run(e.set_clockgating(true)).unwrap();
    let expected: Vec<(u32, u32)> = NAVI31_GATE
        .iter()
        .copied()
        .filter(|w| *w != (OVERRIDE, 0x5c0) && *w != (OVERRIDE, 0xc0))
        .map(|w| {
            if w == (OVERRIDE, 0x4c0) {
                (OVERRIDE, 0x6c0)
            } else {
                w
            }
        })
        .collect();
    if e.io.writes != expected {
        return TestResult::Fail("masked repeater/perf steps");
    }
    let mut e = engine(Asic::Navi31, 2);
    e.cg_flags = NAVI31_CG & !(cg::GFX_CGCG | cg::GFX_MGCG);
    run(e.set_clockgating(true)).unwrap();
    if e.io.writes.iter().any(|(r, _)| *r == SAFE_MODE) || e.io.get(FSM) & 1 != 0 {
        return TestResult::Fail("safe mode or CGCG without their flags");
    }
    let mut e = engine(Asic::Navi31, 2);
    e.cg_flags = NAVI31_CG & !GFX_FLAGS;
    e.io.set(CNTL, 0);
    if run(e.set_clockgating(true)).is_err() || !e.io.reads.is_empty() || !e.io.writes.is_empty() {
        return TestResult::Fail("fully masked GFX gating touched GC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gc11-gating",
    gc11_clock_gating_follows_the_cg_mask
);

/// Resolution: the GC version picks the soc21 arm, the SDMA blocks give
/// the instance count, `cg_mask` is applied as a 64-bit mask, and other GC
/// versions are refused.
fn gc11_gating_resolves_each_part() -> TestResult {
    use crate::amdgpu_discovery as d;
    let build = |gc: (u8, u8, u8), sdmas: &[u16]| {
        let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
        let template = gpu.ip_blocks[0];
        let block = |id, v: (u8, u8, u8), bases: &[u32]| {
            let mut b = template;
            b.hw_id = id;
            b.instance = 0;
            (b.major, b.minor, b.revision) = v;
            b.num_bases = bases.len() as u8;
            b.base_addrs[..bases.len()].copy_from_slice(bases);
            b
        };
        gpu.ip_blocks = vec![block(d::HW_ID_GC, gc, &[0x1260, 0xa000])];
        for &id in sdmas {
            gpu.ip_blocks.push(block(id, (6, 0, 0), &[0x1260]));
        }
        gpu
    };
    // SAFETY: resolution performs no register access.
    let resolve = |gpu: &AmdGpu, mask| unsafe { Gating::new(gpu, Cap::bootstrap(), mask) };
    for (asic, sdmas) in [
        (Asic::Navi31, &[d::HW_ID_SDMA0, d::HW_ID_SDMA1][..]),
        (Asic::Phoenix, &[d::HW_ID_SDMA0][..]),
        (Asic::Strix, &[d::HW_ID_SDMA0][..]),
    ] {
        let Ok(g) = resolve(&build(asic.gc_version(), sdmas), u64::MAX) else {
            return TestResult::Fail("GC11 part refused");
        };
        if g.asic() != asic
            || g.cg_flags() != asic.cg_flags()
            || g.state() != State::Idle
            || g.engine.sdma_count != sdmas.len()
            || g.engine.io.gc0 != 0x1260 * 4
            || g.engine.io.gc1 != 0xa000 * 4
        {
            return TestResult::Fail("GC11 banks, flags or SDMA count");
        }
    }
    // A 64-bit mask: REPEATER_FGCG and PERF_CLK sit above bit 31.
    match resolve(&build((11, 0, 1), &[d::HW_ID_SDMA0]), u64::from(u32::MAX)) {
        Ok(g) if g.cg_flags() == PHOENIX_CG & !(cg::REPEATER_FGCG | cg::GFX_PERF_CLK) => {}
        _ => return TestResult::Fail("cg_mask width"),
    }
    for (gpu, why) in [
        (build((10, 3, 2), &[d::HW_ID_SDMA0]), "took GC 10.3.2"),
        (
            build((11, 0, 2), &[d::HW_ID_SDMA0]),
            "took GC 11.0.2 (no NARF owner)",
        ),
        (build((11, 0, 0), &[]), "took a GPU without SDMA"),
    ] {
        if resolve(&gpu, u64::MAX).is_ok() {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gc11-gating", gc11_gating_resolves_each_part);
