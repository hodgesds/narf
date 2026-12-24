// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GC11 (`gfx_v11_0`) clock gating, shared by every GC11 part NARF drives:
//! Navi31 (GC 11.0.0), Phoenix (GC 11.0.1) and Strix Point (GC 11.5.0).
//!
//! Linux: `gfx_v11_0_set_clockgating_state` calls
//! `gfx_v11_0_update_gfx_clock_gating` for every GC11 version. Inside one
//! RLC safe-mode bracket (`amdgpu_gfx_rlc_enter_safe_mode`) it runs, in this
//! order for GATE and UNGATE alike:
//! 1. `gfx_v11_0_update_coarse_grain_clock_gating`: the CGCG/CGLS and 3D
//!    overrides, the `RLC_CGCG_CGLS_CTRL{,_3D}` FSMs, the CP idle poll
//!    count, `CP_INT_CNTL`'s busy/idle interrupts and each SDMA instance's
//!    `CGCG_INT_ENABLE`;
//! 2. `gfx_v11_0_update_medium_grain_clock_gating` (MGCG overrides);
//! 3. `gfx_v11_0_update_repeater_fgcg`, `gfx_v11_0_update_sram_fgcg` and
//!    `gfx_v11_0_update_perf_clk` (one override bit each);
//! 4. `gfx_v11_0_enable_gui_idle_interrupt` (ME0 pipe 0 only on GC11:
//!    `num_pipe_per_me = 1`).
//!
//! Which steps act is `soc21_common_early_init`'s per-GC-version
//! `cg_flags`, masked by `amdgpu.cg_mask` (`amdgpu_device_ip_early_init`).
//! Every GC11 version uses the `gc_11_0_0` register headers in
//! `gfx_v11_0.c`; `gc_11_5_0_offset.h` / `_sh_mask.h` carry the same
//! offsets and fields for every register here.
//!
//! Register access follows the RDNA2 owner ([`crate::amdgpu_navi22_gating`]):
//! read-modify-writes write only when the value changes (`if (def != data)`)
//! except where Linux writes unconditionally, an all-ones override word is
//! register data once RLC_CNTL proves the RLC alive, and any other all-ones
//! read is a lost device. Two deliberate departures: a halted RLC or a
//! safe-mode request the RLC never acknowledges is refused rather than
//! programmed through, as on RDNA2.
//!
//! GFX power gating (`gfx_v11_cntl_pg`, RLC_PG_CNTL and RLC_PG_DELAY_3) stays
//! with the APU coordinators' `GcPower`, which runs it in its own safe-mode
//! bracket after this owner's; Navi31's GC 11.0.0 has no `cntl_pg` arm
//! (`gfx_v11_0_set_powergating_state` only toggles GFXOFF there).
//!
//! No GC11 hardware has run this owner: it is model-tested only.
pub use crate::amdgpu_navi22_gating::{cg, pg};
use crate::{amdgpu::AmdGpu, amdgpu_discovery as discovery};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// `soc21_common_early_init`, `case IP_VERSION(11, 0, 0)` (Navi31). The
/// 3D CGCG/CGLS flags sit under `#if 0` there, so 3D gating stays off.
pub const NAVI31_CG: u64 = cg::GFX_CGCG
    | cg::GFX_CGLS
    | cg::GFX_MGCG
    | cg::REPEATER_FGCG
    | cg::GFX_FGCG
    | cg::GFX_PERF_CLK
    | cg::VCN_MGCG
    | cg::JPEG_MGCG
    | cg::ATHUB_MGCG
    | cg::ATHUB_LS
    | cg::MC_MGCG
    | cg::MC_LS
    | cg::IH_CG
    | cg::HDP_SD;
/// The same case's `pg_flags`: no `AMD_PG_SUPPORT_GFX_PG`, so GC 11.0.0's
/// power gating is GFXOFF through PMFW; ATHUB/MMHUB PG are PMFW features.
pub const NAVI31_PG: u32 = pg::VCN | pg::VCN_DPG | pg::JPEG | pg::ATHUB | pg::MMHUB;

/// `soc21_common_early_init`, `case IP_VERSION(11, 0, 1)` (Phoenix).
pub const PHOENIX_CG: u64 = cg::GFX_CGCG
    | cg::GFX_CGLS
    | cg::GFX_MGCG
    | cg::GFX_FGCG
    | cg::REPEATER_FGCG
    | cg::GFX_PERF_CLK
    | cg::MC_MGCG
    | cg::MC_LS
    | cg::HDP_MGCG
    | cg::HDP_LS
    | cg::ATHUB_MGCG
    | cg::ATHUB_LS
    | cg::IH_CG
    | cg::BIF_MGCG
    | cg::BIF_LS
    | cg::VCN_MGCG
    | cg::JPEG_MGCG;
/// The same case's `pg_flags`: GFX_PG (which gates `gfx_v11_cntl_pg`),
/// VCN, VCN_DPG, JPEG.
pub const PHOENIX_PG: u32 = pg::GFX_PG | pg::VCN | pg::VCN_DPG | pg::JPEG;

/// `soc21_common_early_init`, `case IP_VERSION(11, 5, 0)` (Strix Point).
/// Phoenix's flags plus `GFX_3D_CGCG`, `GFX_3D_CGLS`, `HDP_DS` and
/// `HDP_SD`, minus `HDP_MGCG`.
pub const STRIX_CG: u64 = cg::GFX_CGCG
    | cg::GFX_CGLS
    | cg::GFX_MGCG
    | cg::GFX_FGCG
    | cg::REPEATER_FGCG
    | cg::GFX_PERF_CLK
    | cg::MC_MGCG
    | cg::MC_LS
    | cg::HDP_LS
    | cg::HDP_DS
    | cg::HDP_SD
    | cg::ATHUB_MGCG
    | cg::ATHUB_LS
    | cg::IH_CG
    | cg::BIF_MGCG
    | cg::BIF_LS
    | cg::VCN_MGCG
    | cg::JPEG_MGCG
    | cg::GFX_3D_CGCG
    | cg::GFX_3D_CGLS;
/// The same case's `pg_flags`: Phoenix's plus `JPEG_DPG`.
pub const STRIX_PG: u32 = pg::GFX_PG | pg::VCN | pg::VCN_DPG | pg::JPEG | pg::JPEG_DPG;

/// The GC11 versions NARF drives, each one `soc21_common_early_init` arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asic {
    /// GC 11.0.0.
    Navi31,
    /// GC 11.0.1.
    Phoenix,
    /// GC 11.5.0.
    Strix,
}
impl Asic {
    pub const ALL: [Self; 3] = [Self::Navi31, Self::Phoenix, Self::Strix];
    /// The GC IP version `soc21_common_early_init` switches on.
    pub const fn gc_version(self) -> (u8, u8, u8) {
        match self {
            Self::Navi31 => (11, 0, 0),
            Self::Phoenix => (11, 0, 1),
            Self::Strix => (11, 5, 0),
        }
    }
    /// The arm for a discovered GC version.
    pub fn of_gc(version: (u8, u8, u8)) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.gc_version() == version)
    }
    /// The arm's `adev->cg_flags`, before `amdgpu.cg_mask`.
    pub const fn cg_flags(self) -> u64 {
        match self {
            Self::Navi31 => NAVI31_CG,
            Self::Phoenix => PHOENIX_CG,
            Self::Strix => STRIX_CG,
        }
    }
    /// The arm's `adev->pg_flags`, before `amdgpu.pg_mask`.
    pub const fn pg_flags(self) -> u32 {
        match self {
            Self::Navi31 => NAVI31_PG,
            Self::Phoenix => PHOENIX_PG,
            Self::Strix => STRIX_PG,
        }
    }
}

/// SOC15 GC register: discovery base segment 0 or 1 plus the header offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Block {
    Gc0,
    Gc1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reg {
    pub block: Block,
    pub offset: u32,
}
const fn reg(block: Block, offset: u32) -> Reg {
    Reg { block, offset }
}
// gc_11_0_0_offset.h (BASE_IDX in the segment).
// linux-lit: 0x0f62=regCP_RB_WPTR_POLL_CNTL@gc1100
pub(crate) const CP_RB_WPTR_POLL_CNTL: Reg = reg(Block::Gc0, 0x0f62);
pub(crate) const CP_INT_CNTL: Reg = reg(Block::Gc0, 0x1de9); // linux-lit: 0x1de9=regCP_INT_CNTL@gc1100
                                                             // linux-lit: 0x1e0a=regCP_INT_CNTL_RING0@gc1100
pub(crate) const CP_INT_CNTL_RING0: Reg = reg(Block::Gc0, 0x1e0a);
// linux-lit: 0x005c=regSDMA0_RLC_CGCG_CTRL@gc1100
pub(crate) const SDMA0_RLC_CGCG_CTRL: Reg = reg(Block::Gc0, 0x005c);
// linux-lit: 0x065c=regSDMA1_RLC_CGCG_CTRL@gc1100
pub(crate) const SDMA1_RLC_CGCG_CTRL: Reg = reg(Block::Gc0, 0x065c);
pub(crate) const SQ_CMD: Reg = reg(Block::Gc0, 0x111b); // linux-lit: 0x111b=regSQ_CMD@gc1100
pub(crate) const RLC_SAFE_MODE: Reg = reg(Block::Gc1, 0x0980); // linux-lit: 0x0980=regRLC_SAFE_MODE@gc1100
pub(crate) const RLC_CNTL: Reg = reg(Block::Gc1, 0x4c00); // linux-lit: 0x4c00=regRLC_CNTL@gc1100
                                                          // linux-lit: 0x4c48=regRLC_CGTT_MGCG_OVERRIDE@gc1100
pub(crate) const RLC_CGTT_MGCG_OVERRIDE: Reg = reg(Block::Gc1, 0x4c48);
// linux-lit: 0x4c49=regRLC_CGCG_CGLS_CTRL@gc1100
pub(crate) const RLC_CGCG_CGLS_CTRL: Reg = reg(Block::Gc1, 0x4c49);
// linux-lit: 0x4cc5=regRLC_CGCG_CGLS_CTRL_3D@gc1100
pub(crate) const RLC_CGCG_CGLS_CTRL_3D: Reg = reg(Block::Gc1, 0x4cc5);
const GC0_LAST: u32 = 0x1e0a; // linux: regCP_INT_CNTL_RING0@gc1100
const GC1_LAST: u32 = 0x4cc5; // linux: regRLC_CGCG_CGLS_CTRL_3D@gc1100

// gc_11_0_0_sh_mask.h fields.
const RLC_ENABLE_F32: u32 = 1 << 0; // linux: RLC_CNTL__RLC_ENABLE_F32_MASK@gc1100
const SAFE_MODE_CMD: u32 = 1 << 0; // linux: RLC_SAFE_MODE__CMD_MASK@gc1100
const SAFE_MODE_MESSAGE_SHIFT: u32 = 1; // linux: RLC_SAFE_MODE__MESSAGE__SHIFT@gc1100
                                        // linux: RLC_CGTT_MGCG_OVERRIDE__RLC_CGTT_SCLK_OVERRIDE_MASK@gc1100
const OVERRIDE_RLC_CGTT_SCLK: u32 = 1 << 1;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_MGCG_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_MGCG: u32 = 1 << 2;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_CGCG_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_CGCG: u32 = 1 << 3;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_CGLS_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_CGLS: u32 = 1 << 4;
// linux: RLC_CGTT_MGCG_OVERRIDE__GRBM_CGTT_SCLK_OVERRIDE_MASK@gc1100
const OVERRIDE_GRBM_CGTT_SCLK: u32 = 1 << 5;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_GFX3D_CG_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_GFX3D_CG: u32 = 1 << 7;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_FGCG_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_FGCG: u32 = 1 << 8;
// linux: RLC_CGTT_MGCG_OVERRIDE__GFXIP_REPEATER_FGCG_OVERRIDE_MASK@gc1100
const OVERRIDE_GFXIP_REPEATER_FGCG: u32 = 1 << 9;
// linux: RLC_CGTT_MGCG_OVERRIDE__PERFMON_CLOCK_STATE_MASK@gc1100
const OVERRIDE_PERFMON_CLOCK_STATE: u32 = 1 << 10;
/// The three bits `gfx_v11_0_update_medium_grain_clock_gating` clears/sets.
const MGCG_OVERRIDES: u32 = OVERRIDE_GRBM_CGTT_SCLK | OVERRIDE_RLC_CGTT_SCLK | OVERRIDE_GFXIP_MGCG;
const CGCG_EN: u32 = 1 << 0; // linux: RLC_CGCG_CGLS_CTRL__CGCG_EN_MASK@gc1100
const CGLS_EN: u32 = 1 << 1; // linux: RLC_CGCG_CGLS_CTRL__CGLS_EN_MASK@gc1100
                             // linux: RLC_CGCG_CGLS_CTRL__CGLS_REP_COMPANSAT_DELAY_MASK@gc1100
const CGLS_REP_COMPANSAT_DELAY: u32 = 0x0000_00fc;
// linux: RLC_CGCG_CGLS_CTRL__CGLS_REP_COMPANSAT_DELAY__SHIFT@gc1100
const CGLS_REP_COMPANSAT_DELAY_SHIFT: u32 = 2;
// linux: RLC_CGCG_CGLS_CTRL__CGCG_GFX_IDLE_THRESHOLD_MASK@gc1100
const CGCG_GFX_IDLE_THRESHOLD: u32 = 0x07ff_ff00;
// linux: RLC_CGCG_CGLS_CTRL__CGCG_GFX_IDLE_THRESHOLD__SHIFT@gc1100
const CGCG_GFX_IDLE_THRESHOLD_SHIFT: u32 = 8;
/// "set IDLE_POLL_COUNT(0x00900100)": POLL_FREQUENCY 0x100 and
/// IDLE_POLL_COUNT 0x90, whose masks cover the whole register.
// linux: (0x0100 << CP_RB_WPTR_POLL_CNTL__POLL_FREQUENCY__SHIFT@gc1100) | (0x0090 << CP_RB_WPTR_POLL_CNTL__IDLE_POLL_COUNT__SHIFT@gc1100)
const WPTR_POLL_IDLE: u32 = 0x0100 | 0x0090 << 16;
/// CP_INT_CNTL / CP_INT_CNTL_RING0: CMP_BUSY, CNTX_BUSY, CNTX_EMPTY,
/// GFX_IDLE (the same bits in both registers).
// linux: CP_INT_CNTL__CMP_BUSY_INT_ENABLE_MASK@gc1100 | CP_INT_CNTL__CNTX_BUSY_INT_ENABLE_MASK@gc1100 | CP_INT_CNTL__CNTX_EMPTY_INT_ENABLE_MASK@gc1100 | CP_INT_CNTL__GFX_IDLE_INT_ENABLE_MASK@gc1100
const GUI_IDLE_INTERRUPTS: u32 = (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21);
// linux: SDMA0_RLC_CGCG_CTRL__CGCG_INT_ENABLE_MASK@gc1100
const SDMA_CGCG_INT_ENABLE: u32 = 1 << 1;
const SQ_CMD_CMD_SHIFT: u32 = 0x0; // linux: SQ_CMD__CMD__SHIFT@gc1100
const SQ_CMD_MODE_SHIFT: u32 = 0x4; // linux: SQ_CMD__MODE__SHIFT@gc1100
const SQ_CMD_CHECK_VMID_SHIFT: u32 = 0x7; // linux: SQ_CMD__CHECK_VMID__SHIFT@gc1100
const SQ_CMD_VM_ID_SHIFT: u32 = 0x1c; // linux: SQ_CMD__VM_ID__SHIFT@gc1100
/// `adev->usec_timeout` (AMDGPU_MAX_USEC_TIMEOUT): the RLC safe-mode wait.
const SAFE_MODE_TIMEOUT_MS: u64 = 100; // linux: AMDGPU_MAX_USEC_TIMEOUT / 1000
/// `amdgpu_gfx_rlc_enter_safe_mode` enters only with one of these.
const SAFE_MODE_FLAGS: u64 = cg::GFX_CGCG | cg::GFX_MGCG | cg::GFX_3D_CGCG;
/// Every flag a step of `gfx_v11_0_update_gfx_clock_gating` acts on
/// (MGLS reaches the medium-grain step but changes nothing on GC11).
const GFX_FLAGS: u64 = cg::GFX_CGCG
    | cg::GFX_CGLS
    | cg::GFX_3D_CGCG
    | cg::GFX_3D_CGLS
    | cg::GFX_MGCG
    | cg::REPEATER_FGCG
    | cg::GFX_FGCG
    | cg::GFX_PERF_CLK;
/// `gfx_v11_0_update_gfx_clock_gating` enables the GUI idle interrupt
/// with any of these.
const GUI_IDLE_FLAGS: u64 =
    cg::GFX_MGCG | cg::GFX_CGLS | cg::GFX_CGCG | cg::GFX_3D_CGCG | cg::GFX_3D_CGLS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Revoked,
    DeviceGone,
    /// RLC never acknowledged the safe-mode request.
    Timeout,
    /// RLC F32 is halted: Linux would program GC without safe mode; NARF refuses.
    RlcHalted,
    /// A previous transition failed; the owner refuses further programming.
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Owner built; no gating register has been written.
    Idle,
    Gated,
    Ungated,
    Failed,
}

pub(crate) trait Io {
    fn read(&mut self, reg: Reg) -> u32;
    fn write(&mut self, reg: Reg, value: u32);
    /// `reg` read all ones where that value cannot be register data: the
    /// sequence is about to fail with [`Error::DeviceGone`].
    fn lost(&mut self, _reg: Reg) {}
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    writes: u64,
    gc0: u64,
    gc1: u64,
}
impl Mmio {
    fn at(&self, reg: Reg) -> u64 {
        let base = match reg.block {
            Block::Gc0 => self.gc0,
            Block::Gc1 => self.gc1,
        };
        base + u64::from(reg.offset) * 4
    }
}
impl Io for Mmio {
    fn read(&mut self, reg: Reg) -> u32 {
        // SAFETY: both GC segments were bounded through the highest register
        // this module names on them at construction; callers pass constants.
        unsafe { self.regs.read32(self.at(reg)) }
    }
    fn write(&mut self, reg: Reg, value: u32) {
        self.writes = self.writes.saturating_add(1);
        // SAFETY: same bounds; the owner's contract excludes other writers of
        // these clock-gating registers.
        unsafe { self.regs.write32(self.at(reg), value) }
    }
    fn lost(&mut self, reg: Reg) {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: gc11 gating {reg:?} BAR5+{:#x} returned all ones after {} register writes",
            self.at(reg),
            self.writes
        );
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

/// Checked register access. An all-set override word is data for Linux's
/// RMW; only that word uses an independent, fresh RLC control probe.
struct Seq<'a, I: Io> {
    io: &'a mut I,
}
impl<I: Io> Seq<'_, I> {
    fn rd(&mut self, reg: Reg) -> Result<u32, Error> {
        match self.io.read(reg) {
            u32::MAX if reg == RLC_CGTT_MGCG_OVERRIDE => {
                if self.rd(RLC_CNTL)? & RLC_ENABLE_F32 == 0 {
                    return Err(Error::RlcHalted);
                }
                Ok(u32::MAX)
            }
            u32::MAX => {
                self.io.lost(reg);
                Err(Error::DeviceGone)
            }
            value => Ok(value),
        }
    }
    fn wr(&mut self, reg: Reg, value: u32) {
        self.io.write(reg, value);
    }
    /// `if (def != data) WREG32(...)`.
    fn update(&mut self, reg: Reg, def: u32, data: u32) {
        if def != data {
            self.wr(reg, data);
        }
    }
    /// One override bit, set to ungate and cleared to gate, as
    /// `gfx_v11_0_update_{repeater_fgcg,sram_fgcg,perf_clk}` do.
    fn override_bit(&mut self, bit: u32, enable: bool) -> Result<(), Error> {
        let def = self.rd(RLC_CGTT_MGCG_OVERRIDE)?;
        let data = if enable { def & !bit } else { def | bit };
        self.update(RLC_CGTT_MGCG_OVERRIDE, def, data);
        Ok(())
    }
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    /// `adev->cg_flags` after `amdgpu.cg_mask`.
    cg_flags: u64,
    /// `adev->sdma.num_instances`.
    sdma_count: usize,
    /// `adev->gfx.rlc.in_safe_mode[0]`.
    in_safe_mode: bool,
    state: State,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut Seq<'_, I>) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(&mut Seq { io })))
            .map_err(|_| Error::Revoked)
    }
    /// `amdgpu_gfx_rlc_enter_safe_mode` / `gfx_v11_0_set_safe_mode`.
    async fn enter_safe_mode(&mut self) -> Result<(), Error> {
        if self.in_safe_mode {
            return Ok(());
        }
        if self.access(|s| s.rd(RLC_CNTL))?? & RLC_ENABLE_F32 == 0 {
            return Err(Error::RlcHalted);
        }
        if self.cg_flags & SAFE_MODE_FLAGS == 0 {
            return Ok(());
        }
        self.access(|s| s.wr(RLC_SAFE_MODE, SAFE_MODE_CMD | 1 << SAFE_MODE_MESSAGE_SHIFT))?;
        let deadline = narf_time::Deadline::after_ms(SAFE_MODE_TIMEOUT_MS);
        loop {
            if self.access(|s| s.rd(RLC_SAFE_MODE))?? & SAFE_MODE_CMD == 0 {
                self.in_safe_mode = true;
                return Ok(());
            }
            if deadline.expired() {
                // Withdraw the request (unset_safe_mode) before failing.
                self.access(|s| s.wr(RLC_SAFE_MODE, SAFE_MODE_CMD))?;
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(10).as_instant()).await;
        }
    }
    /// `amdgpu_gfx_rlc_exit_safe_mode` / `gfx_v11_0_unset_safe_mode`.
    fn exit_safe_mode(&mut self) -> Result<(), Error> {
        if !self.in_safe_mode {
            return Ok(());
        }
        self.access(|s| s.wr(RLC_SAFE_MODE, SAFE_MODE_CMD))?;
        self.in_safe_mode = false;
        Ok(())
    }
    /// `gfx_v11_0_update_gfx_clock_gating`.
    async fn update_gfx_clock_gating(&mut self, enable: bool) -> Result<(), Error> {
        // With every GFX flag masked off each helper returns at once and
        // Linux only reads RLC_CNTL; there is nothing to refuse.
        if self.cg_flags & GFX_FLAGS == 0 {
            return Ok(());
        }
        self.enter_safe_mode().await?;
        let (flags, sdma_count) = (self.cg_flags, self.sdma_count);
        let result = self.access(|s| {
            coarse_grain(s, flags, sdma_count, enable)?;
            medium_grain(s, flags, enable)?;
            if flags & cg::REPEATER_FGCG != 0 {
                s.override_bit(OVERRIDE_GFXIP_REPEATER_FGCG, enable)?;
            }
            if flags & cg::GFX_FGCG != 0 {
                s.override_bit(OVERRIDE_GFXIP_FGCG, enable)?;
            }
            if flags & cg::GFX_PERF_CLK != 0 {
                s.override_bit(OVERRIDE_PERFMON_CLOCK_STATE, enable)?;
            }
            if flags & GUI_IDLE_FLAGS != 0 {
                gui_idle_interrupt(s, enable)?;
            }
            Ok(())
        });
        // Linux exits safe mode unconditionally at the end.
        let exit = self.exit_safe_mode();
        result??;
        exit
    }
    /// `gfx_v11_0_ring_soft_recovery`: inside RLC safe mode, kill (CMD 3) the
    /// waves of `vmid` on every shader engine (MODE 1).
    async fn kill_waves(&mut self, vmid: u8) -> Result<(), Error> {
        self.enter_safe_mode().await?;
        let killed = self.access(|s| {
            s.wr(
                SQ_CMD,
                // linux-lit: 0x03=SQ_CMD.CMD kill; 0x01=SQ_CMD.MODE broadcast
                0x03 << SQ_CMD_CMD_SHIFT
                    | 0x01 << SQ_CMD_MODE_SHIFT
                    | 1 << SQ_CMD_CHECK_VMID_SHIFT
                    | u32::from(vmid & 0xf) << SQ_CMD_VM_ID_SHIFT,
            )
        });
        let exit = self.exit_safe_mode();
        killed?;
        exit
    }
    async fn set_clockgating(&mut self, gate: bool) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Failed);
        }
        // Mark failed first: a cancelled future cannot leave a half-applied
        // transition looking clean.
        self.state = State::Failed;
        self.update_gfx_clock_gating(gate).await?;
        self.state = if gate { State::Gated } else { State::Ungated };
        Ok(())
    }
}

/// `gfx_v11_0_update_coarse_grain_clock_gating`.
fn coarse_grain<I: Io>(
    s: &mut Seq<'_, I>,
    flags: u64,
    sdma_count: usize,
    enable: bool,
) -> Result<(), Error> {
    let (cgcg, cgls) = (flags & cg::GFX_CGCG != 0, flags & cg::GFX_CGLS != 0);
    let (cgcg_3d, cgls_3d) = (flags & cg::GFX_3D_CGCG != 0, flags & cg::GFX_3D_CGLS != 0);
    if !(cgcg || cgls || cgcg_3d || cgls_3d) {
        return Ok(());
    }
    let sdma = [SDMA0_RLC_CGCG_CTRL, SDMA1_RLC_CGCG_CTRL];
    // "Some ASICs only have one SDMA instance, not need to configure SDMA1".
    let sdma = &sdma[..if sdma_count > 1 { 2 } else { 1 }];
    if enable {
        // Unset the CGCG/CGLS/3D overrides.
        let def = s.rd(RLC_CGTT_MGCG_OVERRIDE)?;
        let mut data = def;
        if cgcg {
            data &= !OVERRIDE_GFXIP_CGCG;
        }
        if cgls {
            data &= !OVERRIDE_GFXIP_CGLS;
        }
        if cgcg_3d || cgls_3d {
            data &= !OVERRIDE_GFXIP_GFX3D_CG;
        }
        s.update(RLC_CGTT_MGCG_OVERRIDE, def, data);
        // Enable the CGCG FSMs (0x0000363F); RLC_CGCG_CGLS_CTRL_3D shares
        // RLC_CGCG_CGLS_CTRL's field layout.
        for (fsm, cgcg, cgls) in [
            (RLC_CGCG_CGLS_CTRL, cgcg, cgls),
            (RLC_CGCG_CGLS_CTRL_3D, cgcg_3d, cgls_3d),
        ] {
            let def = s.rd(fsm)?;
            let mut data = def;
            if cgcg {
                data &= !CGCG_GFX_IDLE_THRESHOLD;
                // linux: n/a (literal 0x36 in gfx_v11_0.c:gfx_v11_0_update_coarse_grain_clock_gating)
                data |= 0x36 << CGCG_GFX_IDLE_THRESHOLD_SHIFT | CGCG_EN;
            }
            if cgls {
                data &= !CGLS_REP_COMPANSAT_DELAY;
                // linux: n/a (literal 0x000F in gfx_v11_0.c:gfx_v11_0_update_coarse_grain_clock_gating)
                data |= 0xf << CGLS_REP_COMPANSAT_DELAY_SHIFT | CGLS_EN;
            }
            s.update(fsm, def, data);
        }
        // Set IDLE_POLL_COUNT(0x00900100).
        let def = s.rd(CP_RB_WPTR_POLL_CNTL)?;
        s.update(CP_RB_WPTR_POLL_CNTL, def, WPTR_POLL_IDLE);
        // CP_INT_CNTL busy/empty/idle enables: an unconditional write.
        let data = s.rd(CP_INT_CNTL)?;
        s.wr(CP_INT_CNTL, data | GUI_IDLE_INTERRUPTS);
        for &reg in sdma {
            let data = s.rd(reg)?;
            s.wr(reg, data | SDMA_CGCG_INT_ENABLE);
        }
    } else {
        for (fsm, cgcg, cgls) in [
            (RLC_CGCG_CGLS_CTRL, cgcg, cgls),
            (RLC_CGCG_CGLS_CTRL_3D, cgcg_3d, cgls_3d),
        ] {
            let def = s.rd(fsm)?;
            let mut data = def;
            if cgcg {
                data &= !CGCG_EN;
            }
            if cgls {
                data &= !CGLS_EN;
            }
            s.update(fsm, def, data);
        }
        for &reg in sdma {
            let data = s.rd(reg)?;
            s.wr(reg, data & !SDMA_CGCG_INT_ENABLE);
        }
    }
    Ok(())
}
/// `gfx_v11_0_update_medium_grain_clock_gating`: MGLS alone reaches the
/// function but changes nothing on GC11.
fn medium_grain<I: Io>(s: &mut Seq<'_, I>, flags: u64, enable: bool) -> Result<(), Error> {
    if flags & cg::GFX_MGCG == 0 {
        return Ok(());
    }
    let def = s.rd(RLC_CGTT_MGCG_OVERRIDE)?;
    let data = if enable {
        def & !MGCG_OVERRIDES
    } else {
        def | MGCG_OVERRIDES
    };
    s.update(RLC_CGTT_MGCG_OVERRIDE, def, data);
    Ok(())
}
/// `gfx_v11_0_enable_gui_idle_interrupt`: ME0 pipe 0 only
/// (`num_me = 1`, `num_pipe_per_me = 1`), an unconditional RMW write.
fn gui_idle_interrupt<I: Io>(s: &mut Seq<'_, I>, enable: bool) -> Result<(), Error> {
    let value = s.rd(CP_INT_CNTL_RING0)?;
    s.wr(
        CP_INT_CNTL_RING0,
        if enable {
            value | GUI_IDLE_INTERRUPTS
        } else {
            value & !GUI_IDLE_INTERRUPTS
        },
    );
    Ok(())
}

/// Exclusive owner of one GC11 GPU's GFX clock-gating registers.
#[derive(Debug)]
pub struct Gating {
    engine: Engine<Mmio>,
    asic: Asic,
}
impl Gating {
    /// Resolve the GC11 arm from discovery's GC version, both GC segments
    /// and the SDMA instance count; no register access. `cg_mask` is
    /// `amdgpu.cg_mask` (`cg_flags &= amdgpu_cg_mask`).
    ///
    /// # Safety
    /// Caller exclusively owns this GC11 GPU (its graphics coordinator) with
    /// permanent mappings, and no other code writes these clock-gating
    /// registers for the owner's lifetime.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        cg_mask: u64,
    ) -> Result<Self, Error> {
        let gc =
            discovery::find_ip(&gpu.ip_blocks, discovery::HW_ID_GC, 0).ok_or(Error::Unsupported)?;
        let asic = Asic::of_gc((gc.major, gc.minor, gc.revision)).ok_or(Error::Unsupported)?;
        let bank = |index, last| {
            crate::amdgpu_psp_ring::bank(
                gpu,
                discovery::HW_ID_GC,
                &[asic.gc_version()],
                index,
                last,
            )
            .map_err(|e| match e {
                crate::amdgpu_psp_ring::Error::Invalid => Error::Invalid,
                _ => Error::Unsupported,
            })
        };
        // amdgpu_discovery_reg_base_init: one SDMA instance per SDMA0..3 block.
        let sdma_count = gpu
            .ip_blocks
            .iter()
            .filter(|b| {
                matches!(
                    b.hw_id,
                    discovery::HW_ID_SDMA0
                        | discovery::HW_ID_SDMA1
                        | discovery::HW_ID_SDMA2
                        | discovery::HW_ID_SDMA3
                )
            })
            .count();
        if sdma_count == 0 {
            return Err(Error::Unsupported);
        }
        let io = Mmio {
            regs: gpu.regs,
            writes: 0,
            gc0: bank(0, GC0_LAST)?,
            gc1: bank(1, GC1_LAST)?,
        };
        Ok(Self {
            engine: Engine {
                io,
                authority,
                cg_flags: asic.cg_flags() & cg_mask,
                sdma_count,
                in_safe_mode: false,
                state: State::Idle,
            },
            asic,
        })
    }
    pub fn asic(&self) -> Asic {
        self.asic
    }
    /// `adev->cg_flags` after `amdgpu.cg_mask`.
    pub fn cg_flags(&self) -> u64 {
        self.engine.cg_flags
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    /// `gfx_v11_0_set_clockgating_state(GATE|UNGATE)`. A failure or
    /// cancellation leaves the owner `Failed` (registers as far as the
    /// sequence got).
    ///
    /// # Safety
    /// GC is powered for the whole call (GFXOFF disallowed: a held reference
    /// or the controller's initial count), RLC firmware runs, and nothing
    /// else programs the RLC concurrently.
    pub async unsafe fn set_clockgating(&mut self, gate: bool) -> Result<(), Error> {
        self.engine.set_clockgating(gate).await
    }
    /// Kill the waves of `vmid`, a client VMID whose job hangs.
    ///
    /// # Safety
    /// As [`Self::set_clockgating`].
    pub async unsafe fn kill_waves(&mut self, vmid: u8) -> Result<(), Error> {
        self.engine.kill_waves(vmid).await
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gc11_gating_tests.rs"]
mod tests;
