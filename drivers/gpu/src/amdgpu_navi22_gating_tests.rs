// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register-model tests: every Navi22 clock-gating sequence against the
//! writes Linux's `amdgpu_device_set_cg_state` issues for navy_flounder.
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Discovery segments of the RX 6750 XT (GC 0x1260/0xA000, MMHUB 0x1A000,
/// ATHUB 0xC00, HDP 0xF20, OSSSYS 0x10A0, SMUIO 0x16800): absolute dwords.
fn abs(reg: Reg) -> u32 {
    reg.offset
        + match reg.block {
            Block::Gc0 => 0x1260,
            Block::Gc1 => 0xa000,
            Block::Gc2 => 0x1c000,
            Block::Mmhub => 0x1a000,
            Block::Athub => 0xc00,
            Block::Hdp => 0xf20,
            Block::Osssys => 0x10a0,
            Block::Smuio => 0x16800,
        }
}
pub(super) struct Fake {
    pub regs: Vec<(u32, u32)>,
    pub writes: Vec<(u32, u32)>,
    pub reads: Vec<u32>,
    /// Register reads outside the modelled set.
    pub unexpected: bool,
    /// RLC acknowledges safe-mode requests.
    pub rlc_acks: bool,
    /// Reads of this register return all-ones (device lost).
    pub gone: Option<u32>,
    /// Registers the sequence reported as lost (`Io::lost`).
    pub lost: Vec<u32>,
}
impl Fake {
    fn new() -> Self {
        Self {
            regs: vec![
                (0xec00, 1),           // RLC_CNTL: F32 running
                (0xeca0, 0),           // RLC_SAFE_MODE
                (0xec48, 0x0001_01fe), // RLC_CGTT_MGCG_OVERRIDE: all overrides
                (0xec49, 0),           // RLC_CGCG_CGLS_CTRL
                (0xecc5, 0),           // RLC_CGCG_CGLS_CTRL_3D
                (0xec06, 0),           // RLC_MEM_SLP_CNTL
                (0x3079, 0),           // CP_MEM_SLP_CNTL
                (0x21c2, 0x0040_0100), // CP_RB_WPTR_POLL_CNTL
                (0x306a, 0x0400_0000), // CP_INT_CNTL_RING0 (EOP armed)
                (0x306b, 0),           // CP_INT_CNTL_RING1
                (0xfb31, 0x100),       // RLC_CLK_CNTL
                (0xc200, 0),           // GRBM_GFX_INDEX
                (0xf084, 0),
                (0xf085, 0),
                (0xf086, 0),
                (0x1a070, 0xfc),       // DAGB0_CNTL_MISC2: CG disabled
                (0xc09, 0),            // ATHUB_MISC_CNTL
                (0xff4, 0),            // HDP_MEM_POWER_CTRL
                (0xff8, 0xfc00_001f),  // HDP_CLK_CNTL: overrides on
                (0x117b, 0xf800_0000), // IH_CLK_CTRL: overrides on
                (0x168e4, 0x100),      // CGTT_ROM_CLK_CTRL0
                (0x127b, 0x100),       // SDMA0_CLK_CTRL
                (0x187b, 0x100),       // SDMA1_CLK_CTRL
                (0x127a, 0x100),       // SDMA0_POWER_CNTL
                (0x187a, 0x100),       // SDMA1_POWER_CNTL
            ],
            writes: Vec::new(),
            reads: Vec::new(),
            unexpected: false,
            rlc_acks: true,
            gone: None,
            lost: Vec::new(),
        }
    }
    pub fn get(&self, dword: u32) -> u32 {
        self.regs
            .iter()
            .find(|(r, _)| *r == dword)
            .map_or(0, |(_, v)| *v)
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
        let stored = if dword == 0xeca0 && self.rlc_acks {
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
fn engine() -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        cg_flags: NAVY_FLOUNDER_CG,
        sdma_count: 2,
        rom_force_on: true,
        hub: Hub::V2_0,
        athub: Athub::V2_1,
        common: true,
        in_safe_mode: false,
        state: State::Idle,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
const ALL: Blocks = Blocks::SOC.union(Blocks::GFX);

/// Linux's GATE pass for navy_flounder, in IP order common, gmc, ih, gfx,
/// sdma, from the post-hw_init state in `Fake::new`.
const GATE: &[(u32, u32)] = &[
    // hdp_v5_0_update_mem_power_gating (HDP_LS): force IPH/RC clocks, clear,
    // set IPH/RC LS + CTRL_EN, release the forced clocks.
    (0xff8, 0xfc00_001f),
    (0xff4, 0),
    (0xff4, 0x0003_0003),
    (0xff8, 0xf000_001f),
    // hdp_v5_0_update_medium_grain_clock_gating.
    (0xff8, 0x0000_001f),
    // smuio_v11_0_6 ROM: no ROM_MGCG, so the clock stays forced on.
    (0x168e4, 0xc000_0100),
    // mmhub_v2_0 (2.1.0) DAGB0_CNTL_MISC2_Sienna_Cichlid, athub_v2_1 CG + LS.
    (0x1a070, 0),
    (0xc09, 0x40),
    (0xc09, 0xc0),
    // navi10_ih IH_CG.
    (0x117b, 0),
    // gfx_v10_0: RLC safe mode (CMD | MESSAGE=1).
    (0xeca0, 0x3),
    // MGCG: broadcast index, WD/VGT/IA CGTT, clear the six MGCG overrides.
    (0xc200, 0xe000_0000),
    (0xf086, 0xff00_0000),
    (0xf084, 0xff00_0000),
    (0xf085, 0xff00_0000),
    (0xec48, 0x0000_0098),
    // 3D CGCG: clear GFX3D override, FSM 0x3601, IDLE_POLL_COUNT 0x00900100.
    (0xec48, 0x0000_0018),
    (0xecc5, 0x0000_3601),
    (0x21c2, 0x0090_0100),
    // CGCG + CGLS: clear both overrides, FSM 0x363F (poll already set).
    (0xec48, 0),
    (0xec49, 0x0000_363f),
    // gfx_v10_0_enable_gui_idle_interrupt, ME0 pipes 0/1.
    (0x306a, 0x043c_0000),
    (0x306b, 0x003c_0000),
    // exit safe mode.
    (0xeca0, 0x1),
    // sdma_v5_2: no SDMA_MGCG/LS, so the "disable" branches run.
    (0x127b, 0xfc00_0100),
    (0x187b, 0xfc00_0100),
    (0x127a, 0),
    (0x187a, 0),
];
/// UNGATE, reverse IP order sdma, gfx, ih, gmc, common, after GATE.
const UNGATE: &[(u32, u32)] = &[
    (0xeca0, 0x3),
    // CGCG/CGLS off, then 3D CGCG off, then the MGCG overrides back on.
    (0xec49, 0x0000_363c),
    (0xecc5, 0x0000_3600),
    (0xec48, 0x0001_0166),
    (0x306a, 0x0400_0000),
    (0x306b, 0),
    (0xeca0, 0x1),
    (0x117b, 0xf800_0000),
    (0x1a070, 0xfc),
    (0xc09, 0x80),
    (0xc09, 0),
    (0xff8, 0x0c00_001f),
    (0xff4, 0),
    (0xff8, 0x0000_001f),
    (0xff8, 0xfc00_001f),
];

fn navi22_clock_gating_matches_linux_order_and_values() -> TestResult {
    let mut e = engine();
    if run(e.set_clockgating(true, ALL)).is_err() || e.state != State::Gated(ALL) {
        return TestResult::Fail("gate failed");
    }
    if e.io.writes != GATE || e.io.unexpected {
        return TestResult::Fail("gate writes differ from Linux");
    }
    // The safe-mode request precedes the first GC CG write and its exit
    // follows the last; RLC_CNTL was checked first.
    let first_gc = e.io.reads.iter().position(|r| *r == 0xec00);
    if first_gc.is_none_or(|i| e.io.reads[..i].contains(&0xec48)) {
        return TestResult::Fail("RLC enable not checked before GC programming");
    }
    e.io.writes.clear();
    if run(e.set_clockgating(false, ALL)).is_err() || e.state != State::Gated(Blocks::NONE) {
        return TestResult::Fail("ungate failed");
    }
    if e.io.writes != UNGATE || e.io.unexpected {
        return TestResult::Fail("ungate writes differ from Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_matches_linux_order_and_values
);

fn navi22_clock_gating_distinguishes_override_data_from_device_loss() -> TestResult {
    let mut e = engine();
    e.io.regs.iter_mut().find(|(r, _)| *r == 0xec48).unwrap().1 = u32::MAX;
    if run(e.set_clockgating(true, ALL)).is_err() {
        return TestResult::Fail("all-set override data was classified as device loss");
    }
    // Linux's three RMWs clear the owned override bits and preserve every
    // other bit. No change to IP order, safe mode or FSM programming.
    let mut expected = GATE.to_vec();
    let mut overrides = [0xfffe_fe99, 0xfffe_fe19, 0xfffe_fe01].into_iter();
    for (reg, value) in &mut expected {
        if *reg == 0xec48 {
            *value = overrides.next().unwrap();
        }
    }
    if e.io.writes != expected || e.io.unexpected {
        return TestResult::Fail("all-set override handling differs from Linux RMW");
    }
    // Register data is not a lost device: nothing is reported for it.
    if !e.io.lost.is_empty() {
        return TestResult::Fail("all-set override data reported as a lost read");
    }
    // Re-check the independent RLC control at the ambiguous read, rather
    // than relying only on the earlier safe-mode entry check.
    if e.io.reads.iter().filter(|r| **r == 0xec00).count() != 2 {
        return TestResult::Fail("ambiguous override data lacked a fresh RLC probe");
    }
    for (control, error, lost) in [
        (u32::MAX, Error::DeviceGone, &[0xec00][..]),
        (0, Error::RlcHalted, &[][..]),
    ] {
        let mut io = Fake::new();
        io.regs.iter_mut().find(|(r, _)| *r == 0xec48).unwrap().1 = u32::MAX;
        io.regs.iter_mut().find(|(r, _)| *r == 0xec00).unwrap().1 = control;
        let mut seq = Seq { io: &mut io };
        if seq.rd(RLC_CGTT_MGCG_OVERRIDE) != Err(error) || !io.writes.is_empty() {
            return TestResult::Fail("unhealthy RLC accepted ambiguous override data");
        }
        // Only the read that fails the sequence is reported.
        if io.lost != lost {
            return TestResult::Fail("lost-read report differs from the failing read");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_distinguishes_override_data_from_device_loss
);

/// Every CG enable is undone by UNGATE, a second GATE restores exactly the
/// first GATE's register state, and repeated GATE writes only Linux's
/// unconditional registers.
fn navi22_clock_gating_is_symmetric() -> TestResult {
    let mut e = engine();
    run(e.set_clockgating(true, ALL)).unwrap();
    let gated = e.io.regs.clone();
    run(e.set_clockgating(false, ALL)).unwrap();
    let f = &e.io;
    if f.get(0xec49) & 3 != 0
        || f.get(0xecc5) & 1 != 0
        || f.get(0xec48) & 0x1_0166 != 0x1_0166
        || f.get(0x1a070) & 0xfc != 0xfc
        || f.get(0xc09) & 0xc0 != 0
        || f.get(0x117b) != 0xf800_0000
        || f.get(0xff8) & 0xfc00_0000 != 0xfc00_0000
        || f.get(0xff4) != 0
        || f.get(0x306a) != 0x0400_0000
        || f.get(0x306b) != 0
    {
        return TestResult::Fail("ungate left a block gated");
    }
    run(e.set_clockgating(true, ALL)).unwrap();
    if e.io.regs != gated {
        return TestResult::Fail("regate state differs");
    }
    e.io.writes.clear();
    run(e.set_clockgating(true, ALL)).unwrap();
    // Unconditional in Linux: HDP (4 + 1), GRBM index + 3 CGTT, gui idle x2,
    // safe mode enter/exit.
    let rewritten: Vec<u32> = e.io.writes.iter().map(|(r, _)| *r).collect();
    if rewritten
        != [
            0xff8, 0xff4, 0xff4, 0xff8, 0xff8, 0xeca0, 0xc200, 0xf086, 0xf084, 0xf085, 0x306a,
            0x306b, 0xeca0,
        ]
        || e.io.regs != gated
    {
        return TestResult::Fail("idempotent gate rewrote a conditional register");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_is_symmetric
);

/// The policy splits GC from SoC gating; each selection touches only its
/// own blocks, and an empty selection touches nothing.
fn navi22_clock_gating_selects_blocks() -> TestResult {
    let mut e = engine();
    run(e.set_clockgating(true, Blocks::NONE)).unwrap();
    if !e.io.writes.is_empty() || !e.io.reads.is_empty() {
        return TestResult::Fail("empty selection touched hardware");
    }
    run(e.set_clockgating(true, Blocks::GFX)).unwrap();
    if e.io
        .writes
        .iter()
        .any(|(r, _)| !(0xa000..0x10000).contains(r) && !(0x1260..0x3260).contains(r))
        || e.io
            .writes
            .iter()
            .any(|(r, _)| [0x127b, 0x187b, 0x127a, 0x187a].contains(r))
    {
        return TestResult::Fail("GFX selection touched SoC blocks");
    }
    let mut e = engine();
    run(e.set_clockgating(true, Blocks::SOC)).unwrap();
    if e.io
        .writes
        .iter()
        .any(|(r, _)| (0xa000..0x10000).contains(r))
        || e.io.reads.contains(&0xec00)
    {
        return TestResult::Fail("SoC selection touched GC/RLC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_selects_blocks
);

fn navi22_clock_gating_refuses_unsafe_states() -> TestResult {
    // RLC halted: no safe mode, no GC write.
    let mut e = engine();
    e.io.regs.iter_mut().find(|(r, _)| *r == 0xec00).unwrap().1 = 0;
    if run(e.set_clockgating(true, Blocks::GFX)) != Err(Error::RlcHalted)
        || !e.io.writes.is_empty()
        || e.state != State::Failed
        || run(e.set_clockgating(false, Blocks::GFX)) != Err(Error::Failed)
    {
        return TestResult::Fail("halted RLC programmed or owner reusable");
    }
    // Safe mode never acknowledged: the request is withdrawn, no CG write.
    let mut e = engine();
    e.io.rlc_acks = false;
    if run(e.set_clockgating(true, Blocks::GFX)) != Err(Error::Timeout)
        || e.io.writes != [(0xeca0, 0x3), (0xeca0, 0x1)]
    {
        return TestResult::Fail("safe-mode timeout");
    }
    // Device lost mid-sequence: nothing derived from all-ones is written,
    // safe mode is exited, the owner is Failed.
    let mut e = engine();
    e.io.gone = Some(0xecc5);
    if run(e.set_clockgating(true, Blocks::GFX)) != Err(Error::DeviceGone)
        || e.io
            .writes
            .iter()
            .any(|(r, v)| *r == 0xecc5 || *v == u32::MAX)
        || e.io.writes.last() != Some(&(0xeca0, 0x1))
        || e.state != State::Failed
        || e.io.lost != [0xecc5]
    {
        return TestResult::Fail("device loss");
    }
    // NBIO BIF gating needs the SMU-owned SMN path: refused before I/O.
    let mut e = engine();
    e.cg_flags |= cg::BIF_MGCG;
    if run(e.set_clockgating(true, Blocks::SOC)) != Err(Error::Unsupported)
        || !e.io.writes.is_empty()
    {
        return TestResult::Fail("BIF gating");
    }
    // Revoked authority: nothing written.
    let mut e = engine();
    e.authority.revoke();
    if run(e.set_clockgating(true, ALL)) != Err(Error::Revoked) || !e.io.writes.is_empty() {
        return TestResult::Fail("revoked authority");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_refuses_unsafe_states
);

/// Flags navy_flounder lacks keep their Linux sequences reachable: FGCG,
/// 3D CGLS and MGLS with CP/RLC LS (as on GC 10.3.1), checked by value.
fn navi22_clock_gating_optional_flags_follow_linux() -> TestResult {
    let mut e = engine();
    e.cg_flags = NAVY_FLOUNDER_CG
        | cg::GFX_FGCG
        | cg::GFX_3D_CGLS
        | cg::GFX_MGLS
        | cg::GFX_CP_LS
        | cg::GFX_RLC_LS;
    run(e.set_clockgating(true, Blocks::GFX)).unwrap();
    let f = &e.io;
    if f.get(0xec48) != 0
        || f.get(0xfb31) != 0
        || f.get(0xecc5) != 0x363f
        || f.get(0xec06) != 1
        || f.get(0x3079) != 1
    {
        return TestResult::Fail("optional GC gating values");
    }
    run(e.set_clockgating(false, Blocks::GFX)).unwrap();
    let f = &e.io;
    if f.get(0xec48) != 0x1_0166 | 0x100
        || f.get(0xfb31) != 0x100
        || f.get(0xecc5) != 0x363c
        || f.get(0xec06) != 0
        || f.get(0x3079) != 0
    {
        return TestResult::Fail("optional GC ungating values");
    }
    if NAVY_FLOUNDER_CG & (cg::GFX_FGCG | cg::GFX_MGLS | cg::GFX_3D_CGLS) != 0
        || NAVY_FLOUNDER_PG & pg::GFX_PG != 0
        || NAVY_FLOUNDER_CG != 0x0801_830d | cg::GFX_3D_CGCG | cg::VCN_MGCG | cg::JPEG_MGCG
    {
        return TestResult::Fail("nv.c flags");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-gating",
    navi22_clock_gating_optional_flags_follow_linux
);

fn rdna2_gating_all_profiles_and_discovered_engines() -> TestResult {
    use crate::amdgpu_discovery as ip;
    for profile in crate::amdgpu_rdna2::PROFILES {
        for count in 1..=4 {
            let mut e = engine();
            e.cg_flags = profile_flags(profile).0;
            e.sdma_count = count;
            e.rom_force_on = matches!(profile.asic, "navi22" | "navi24");
            e.io.regs.extend([
                (0x1c01b, 0x100),
                (0x1c41b, 0x100),
                (0x1c01a, 0x100),
                (0x1c41a, 0x100),
            ]);
            if run(e.set_clockgating(true, ALL)).is_err()
                || run(e.set_clockgating(false, ALL)).is_err()
                || e.io.unexpected
            {
                return TestResult::Fail("RDNA2 gate/ungate sequence");
            }
            for (i, address) in [0x127b, 0x187b, 0x1c01b, 0x1c41b].iter().enumerate() {
                if e.io.reads.contains(address) != (i < count) {
                    return TestResult::Fail("gating touched an absent SDMA or missed an engine");
                }
            }
            if e.io.reads.contains(&0x168e4) != e.rom_force_on || e.io.reads.contains(&0x168e3) {
                return TestResult::Fail("wrong SMUIO ROM backend");
            }
            let mut gpu = crate::amdgpu_cp_navi22::tests::rdna2_gpu(profile, profile.pci_ids[0]);
            for b in &mut gpu.ip_blocks {
                if b.hw_id == ip::HW_ID_MP1 {
                    (b.major, b.minor, b.revision) = profile.psp_version;
                }
            }
            let gc = gpu
                .ip_blocks
                .iter_mut()
                .find(|b| b.hw_id == ip::HW_ID_GC)
                .unwrap();
            gc.num_bases = 3;
            let sdma = *gpu
                .ip_blocks
                .iter()
                .find(|b| b.hw_id == ip::HW_ID_SDMA0)
                .unwrap();
            for i in 1..count {
                let mut b = sdma;
                b.instance = i as u8;
                gpu.ip_blocks.push(b);
            }
            for (id, base) in [(ip::HW_ID_MMHUB, 0x1a000), (ip::HW_ID_ATHUB, 0xc00)] {
                let mut b = sdma;
                b.hw_id = id;
                b.instance = 0;
                (b.major, b.minor, b.revision) = (2, 1, 0);
                b.base_addrs[0] = base;
                gpu.ip_blocks.push(b);
            }
            let mut smuio = sdma;
            smuio.hw_id = ip::HW_ID_SMUIO;
            smuio.instance = 0;
            (smuio.major, smuio.minor, smuio.revision) =
                (11, 0, if e.rom_force_on { 6 } else { 3 });
            smuio.base_addrs[0] = 0x16800;
            gpu.ip_blocks.push(smuio);
            // SAFETY: inert maps, constructor must perform no I/O.
            let owner = unsafe {
                Gating::new(
                    &gpu,
                    Cap::bootstrap_with(&crate::creator::creator())
                        .expect("creator-gated mint (#1538)"),
                )
            };
            if owner
                .as_ref()
                .map(|g| (g.engine.sdma_count, g.engine.rom_force_on))
                != Ok((count, e.rom_force_on))
            {
                return TestResult::Fail("family gating constructor rejected discovery");
            }
            gpu.ip_blocks
                .iter_mut()
                .find(|b| b.hw_id == ip::HW_ID_MP1)
                .unwrap()
                .revision = 255;
            // SAFETY: malformed discovery is refused before any register access.
            if unsafe {
                Gating::new(
                    &gpu,
                    Cap::bootstrap_with(&crate::creator::creator())
                        .expect("creator-gated mint (#1538)"),
                )
            }
            .is_ok()
            {
                return TestResult::Fail("foreign MP1 accepted for gating");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_gating_all_profiles_and_discovered_engines
);

// ── Raphael (GC 10.3.6) ─────────────────────────────────────────────────
/// `Fake::new` plus Raphael's MMHUB 2.3 registers (the test MMHUB base), the
/// ATHUB 2.0 offset, and SDMA0_POWER_CNTL with its memory override clear.
fn raphael_engine(athub: Athub) -> Engine<Fake> {
    let mut io = Fake::new();
    io.regs.extend([
        (0x1a6cf, 0xff00_8000), // MM_ATC_L2_CGTT_CLK_CTRL: overrides on
        (0x1a096, 0xfc),        // DAGB0_CNTL_MISC2: CG disabled
        (0x1a065, 0xf800_0000), // DAGB0_WR_CGTT_CLK_CTRL: LS overrides on
        (0x1a024, 0xf800_0000), // DAGB0_RD_CGTT_CLK_CTRL
        (0xc0a, 0),             // ATHUB 2.0's ATHUB_MISC_CNTL
    ]);
    if let Some(slot) = io.regs.iter_mut().find(|(r, _)| *r == 0x127a) {
        slot.1 = 0;
    }
    Engine {
        io,
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        cg_flags: RAPHAEL_CG,
        sdma_count: 1,
        rom_force_on: false,
        hub: Hub::V2_3,
        athub,
        common: false,
        in_safe_mode: false,
        state: State::Idle,
    }
}
/// Linux's GATE pass for GC 10.3.6 (nv.c's flags), in IP order common,
/// gmc, ih, gfx, sdma. NBIO 7.2 gives nv_common nothing to do.
const RAPHAEL_GATE: &[(u32, u32)] = &[
    // mmhub_v2_3: medium grain (ATC L2 soft override, DAGB0 CG disables),
    // then light sleep (ATC L2 MGLS, DAGB0 write and read LS overrides).
    (0x1a6cf, 0x0000_8000),
    (0x1a096, 0),
    (0x1a6cf, 0),
    (0x1a065, 0),
    (0x1a024, 0),
    // athub_v2_1 CG + LS.
    (0xc09, 0x40),
    (0xc09, 0xc0),
    // navi10_ih IH_CG.
    (0x117b, 0),
    // gfx_v10_0 in RLC safe mode: FGCG first (its override, then the RLC
    // SRAM clock gater override).
    (0xeca0, 0x3),
    (0xec48, 0x0001_00fe),
    (0xfb31, 0),
    // MGCG, then MGLS: RLC and CP memory light sleep.
    (0xc200, 0xe000_0000),
    (0xf086, 0xff00_0000),
    (0xf084, 0xff00_0000),
    (0xf085, 0xff00_0000),
    (0xec48, 0x0000_0098),
    (0xec06, 1),
    (0x3079, 1),
    // 3D CGCG + CGLS: FSM 0x363F, IDLE_POLL_COUNT.
    (0xec48, 0x0000_0018),
    (0xecc5, 0x0000_363f),
    (0x21c2, 0x0090_0100),
    // CGCG + CGLS.
    (0xec48, 0),
    (0xec49, 0x0000_363f),
    (0x306a, 0x043c_0000),
    (0x306b, 0x003c_0000),
    (0xeca0, 0x1),
    // sdma_v5_2, one instance: no SDMA_MGCG (clocks forced on), SDMA_LS on.
    (0x127b, 0xfc00_0100),
    (0x127a, 0x100),
];
/// UNGATE in reverse order sdma, gfx, ih, gmc, after RAPHAEL_GATE.
const RAPHAEL_UNGATE: &[(u32, u32)] = &[
    (0x127a, 0),
    (0xeca0, 0x3),
    (0xec49, 0x0000_363c),
    (0xecc5, 0x0000_363c),
    (0xec48, 0x0001_0166),
    (0x3079, 0),
    (0xec06, 0),
    // FGCG last: its override is already back; the SRAM gater override.
    (0xfb31, 0x100),
    (0x306a, 0x0400_0000),
    (0x306b, 0),
    (0xeca0, 0x1),
    (0x117b, 0xf800_0000),
    (0x1a6cf, 0xff00_0000),
    (0x1a096, 0xfc),
    (0x1a6cf, 0xff00_8000),
    (0x1a065, 0xf800_0000),
    (0x1a024, 0xf800_0000),
    (0xc09, 0x80),
    (0xc09, 0),
];

/// Raphael's clock gating against Linux: mmhub_v2_3 and athub_v2_1 for the
/// GMC, navi10_ih, every GFX10 flag GC 10.3.6 sets (MGLS, RLC and CP light
/// sleep, 3D CGLS and FGCG beside Navi22's), one SDMA with light sleep, and
/// no HDP, SMUIO or second-SDMA access at all.
fn raphael_clock_gating_matches_linux_order_and_values() -> TestResult {
    let mut e = raphael_engine(Athub::V2_1);
    if run(e.set_clockgating(true, ALL)).is_err() || e.state != State::Gated(ALL) {
        return TestResult::Fail("gate failed");
    }
    if e.io.writes != RAPHAEL_GATE || e.io.unexpected {
        return TestResult::Fail("gate writes differ from Linux");
    }
    let untouched = [0xff4, 0xff8, 0x168e4, 0x187a, 0x187b, 0x1a070];
    if e.io.reads.iter().any(|r| untouched.contains(r)) {
        return TestResult::Fail("HDP, SMUIO, SDMA1 or MMHUB 2.1 accessed");
    }
    e.io.writes.clear();
    if run(e.set_clockgating(false, ALL)).is_err() || e.state != State::Gated(Blocks::NONE) {
        return TestResult::Fail("ungate failed");
    }
    if e.io.writes != RAPHAEL_UNGATE || e.io.unexpected {
        return TestResult::Fail("ungate writes differ from Linux");
    }
    // A re-armed owner (after a reset) gates again from Idle.
    e.state = State::Failed;
    e.rearm();
    if e.state != State::Idle || run(e.set_clockgating(true, ALL)).is_err() {
        return TestResult::Fail("re-arm kept the gating state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/raphael-gating",
    raphael_clock_gating_matches_linux_order_and_values
);

/// ATHUB by version, as gmc_v10_0_set_clockgating_state chooses: 2.0 at
/// 0x000a with bits 18/19, skipping a step whose flags are missing; 2.1
/// clears such a bit instead; any other version is never touched.
fn raphael_athub_follows_its_version() -> TestResult {
    let mut e = raphael_engine(Athub::V2_0);
    if run(e.set_clockgating(true, ALL)).is_err()
        || !e.io.writes.contains(&(0xc0a, 0x4_0000))
        || !e.io.writes.contains(&(0xc0a, 0xc_0000))
        || e.io.reads.contains(&0xc09)
    {
        return TestResult::Fail("athub_v2_0 gate");
    }
    // amdgpu.cg_mask without MC_MGCG: 2.0 skips its CG step entirely.
    for (athub, cg_read) in [(Athub::V2_0, false), (Athub::V2_1, true)] {
        let mut e = raphael_engine(athub);
        e.cg_flags &= !cg::MC_MGCG;
        let misc = abs(athub.register().unwrap());
        if run(e.set_clockgating(true, ALL)).is_err()
            || e.io.reads.iter().filter(|r| **r == misc).count() != 1 + usize::from(cg_read)
        {
            return TestResult::Fail("athub step without MC_MGCG");
        }
    }
    let mut e = raphael_engine(Athub::None);
    if run(e.set_clockgating(true, ALL)).is_err()
        || e.io.reads.iter().any(|r| *r == 0xc09 || *r == 0xc0a)
    {
        return TestResult::Fail("an unlisted ATHUB was accessed");
    }
    for (version, want) in [
        (Some((2, 1, 2)), Athub::V2_1),
        (Some((2, 4, 0)), Athub::V2_1),
        (Some((2, 0, 2)), Athub::V2_0),
        (Some((1, 3, 1)), Athub::V2_0),
        (Some((2, 3, 0)), Athub::None),
        (None, Athub::None),
    ] {
        if Athub::for_version(version) != want {
            return TestResult::Fail("ATHUB version table");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/raphael-gating",
    raphael_athub_follows_its_version
);

/// Raphael's resolution: nv.c's 10.3.6 flags under amdgpu.cg_mask, MMHUB
/// 2.3's bank 1, ATHUB by version, one SDMA; MMHUB 2.1, a second SDMA0 and
/// a discrete GPU are refused.
fn raphael_gating_resolves_raphaels_blocks() -> TestResult {
    use crate::amdgpu_discovery as d;
    let build = |mmhub: (u8, u8, u8), athub: Option<(u8, u8, u8)>, sdmas: usize| {
        let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
        gpu.chip =
            crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::RAPHAEL).unwrap();
        let template = gpu.ip_blocks[0];
        let block = |id, v: (u8, u8, u8), bases: &[u32]| {
            let mut b = template;
            b.hw_id = id;
            (b.major, b.minor, b.revision) = v;
            b.num_bases = bases.len() as u8;
            b.base_addrs[..bases.len()].copy_from_slice(bases);
            b
        };
        gpu.ip_blocks = alloc::vec![
            block(d::HW_ID_GC, (10, 3, 6), &[0x1260, 0xa000]),
            block(d::HW_ID_MMHUB, mmhub, &[0, 0x1a000]),
            block(d::HW_ID_OSSSYS, (5, 2, 1), &[0x10a0]),
        ];
        if let Some(v) = athub {
            gpu.ip_blocks.push(block(d::HW_ID_ATHUB, v, &[0xc00]));
        }
        for _ in 0..sdmas {
            gpu.ip_blocks
                .push(block(d::HW_ID_SDMA0, (5, 2, 6), &[0x1260]));
        }
        gpu
    };
    // SAFETY: resolution performs no register access.
    let resolve = |gpu: &AmdGpu, mask| unsafe {
        Gating::new_raphael(
            gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            mask,
        )
    };
    let Ok(g) = resolve(&build((2, 3, 0), Some((2, 1, 2)), 1), u64::MAX) else {
        return TestResult::Fail("Raphael gating refused");
    };
    let e = &g.engine;
    if (e.hub, e.athub, e.common, e.sdma_count, e.cg_flags)
        != (Hub::V2_3, Athub::V2_1, false, 1, RAPHAEL_CG)
        || e.io.mmhub != 0x1a000 * 4
        || e.io.athub != 0xc00 * 4
        || e.io.hdp.is_some()
        || e.io.smuio.is_some()
        || e.io.gc2.is_some()
    {
        return TestResult::Fail("Raphael gating banks or flags");
    }
    match resolve(&build((2, 4, 1), Some((2, 3, 0)), 1), !cg::MC_MGCG) {
        Ok(g)
            if g.engine.athub == Athub::None
                && g.engine.io.athub == 0
                && g.engine.cg_flags == RAPHAEL_CG & !cg::MC_MGCG => {}
        _ => return TestResult::Fail("cg_mask, or an unlisted ATHUB"),
    }
    for (gpu, why) in [
        (build((2, 1, 0), Some((2, 1, 2)), 1), "took MMHUB 2.1"),
        (build((2, 3, 0), None, 2), "took a second SDMA0"),
        (build((2, 3, 0), None, 0), "took no SDMA0"),
    ] {
        if resolve(&gpu, u64::MAX).is_ok() {
            return TestResult::Fail(why);
        }
    }
    let mut navi22 = build((2, 3, 0), None, 1);
    navi22.chip =
        crate::amdgpu::__test_chip_info_for_pci_id(0x1002, crate::amdgpu::NAVI22).unwrap();
    if resolve(&navi22, u64::MAX).is_ok() {
        return TestResult::Fail("Raphael gating took a discrete GPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/raphael-gating",
    raphael_gating_resolves_raphaels_blocks
);

/// Strix Point's CG/PG flags are Phoenix's plus the `soc21.c` 11.5.0
/// arm's deltas: `GFX_3D_CGCG`, `GFX_3D_CGLS`, `HDP_DS`, `HDP_SD` in,
/// `HDP_MGCG` out; `JPEG_DPG` in. `GFX_PG` stays set: `gfx_v11_cntl_pg`
/// runs only with it.
fn strix_gating_flags_match_soc21_11_5_0() -> TestResult {
    if STRIX_CG
        != ((PHOENIX_CG & !cg::HDP_MGCG)
            | cg::GFX_3D_CGCG
            | cg::GFX_3D_CGLS
            | cg::HDP_DS
            | cg::HDP_SD)
        || STRIX_CG & cg::HDP_MGCG != 0
        || STRIX_PG != (PHOENIX_PG | pg::JPEG_DPG)
        || STRIX_PG & pg::GFX_PG == 0
    {
        return TestResult::Fail("Strix CG/PG flags");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/strix-gating",
    strix_gating_flags_match_soc21_11_5_0
);
