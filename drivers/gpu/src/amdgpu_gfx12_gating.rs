// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GC12 (RDNA4) graphics clock gating: Linux `gfx_v12_0_update_gfx_clock_gating`
//! (coarse grain, medium grain, repeater/SRAM fine grain, perfmon clock and the
//! GUI idle interrupt) bracketed by RLC safe mode (`amdgpu_gfx_rlc_enter/
//! exit_safe_mode`, `gfx_v12_0_set/unset_safe_mode`), with the flags
//! `soc24_common_early_init` gives GC 12.0.1 (Navi48) and GC 12.0.0 (Navi44).
//! Registers are `gc_12_0_0_offset.h` / `gc_12_0_0_sh_mask.h`; both dies share
//! that header. The hub, HDP and media flags belong to their own owners.
//! Model-tested only: no RDNA4 board has run this sequence under NARF.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as ip,
    amdgpu_navi22_gating::cg,
    amdgpu_psp_ring::bank,
    amdgpu_rdna4::{Rdna4Chip, GC_VERSIONS},
};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// soc24.c `soc24_common_early_init`, `case IP_VERSION(12, 0, 1)` cg_flags.
pub const NAVI48_CG: u64 = cg::GFX_CGCG
    | cg::GFX_CGLS
    | cg::GFX_MGCG
    | cg::GFX_3D_CGCG
    | cg::GFX_3D_CGLS
    | cg::REPEATER_FGCG
    | cg::GFX_FGCG
    | cg::GFX_PERF_CLK
    | cg::ATHUB_MGCG
    | cg::ATHUB_LS
    | cg::MC_MGCG
    | cg::HDP_SD
    | cg::MC_LS;
/// The same function, `case IP_VERSION(12, 0, 0)`: identical cg_flags.
pub const NAVI44_CG: u64 = NAVI48_CG;
/// `adev->cg_flags` for the die.
pub const fn cg_flags(chip: Rdna4Chip) -> u64 {
    match chip {
        Rdna4Chip::Navi48 => NAVI48_CG,
        Rdna4Chip::Navi44 => NAVI44_CG,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seg {
    /// GC BASE_IDX 0.
    Gc0,
    /// GC BASE_IDX 1.
    Gc1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reg {
    seg: Seg,
    offset: u32,
}
const fn gc0(offset: u32) -> Reg {
    Reg {
        seg: Seg::Gc0,
        offset,
    }
}
const fn gc1(offset: u32) -> Reg {
    Reg {
        seg: Seg::Gc1,
        offset,
    }
}
// linux-lit: 0x0055=regSDMA0_RLC_CGCG_CTRL@gc1200 (BASE_IDX 0)
// linux-lit: 0x0655=regSDMA1_RLC_CGCG_CTRL@gc1200 (BASE_IDX 0)
const SDMA_RLC_CGCG_CTRL: [Reg; 2] = [gc0(0x0055), gc0(0x0655)];
const CP_RB_WPTR_POLL_CNTL: Reg = gc0(0x0f62); // linux-lit: 0x0f62=regCP_RB_WPTR_POLL_CNTL@gc1200 (BASE_IDX 0)
const CP_INT_CNTL: Reg = gc0(0x1de9); // linux-lit: 0x1de9=regCP_INT_CNTL@gc1200 (BASE_IDX 0)
const CP_INT_CNTL_RING0: Reg = gc0(0x1e0a); // linux-lit: 0x1e0a=regCP_INT_CNTL_RING0@gc1200 (BASE_IDX 0)
const RLC_SAFE_MODE: Reg = gc1(0x0980); // linux-lit: 0x0980=regRLC_SAFE_MODE@gc1200 (BASE_IDX 1)
const RLC_CNTL: Reg = gc1(0x4c00); // linux-lit: 0x4c00=regRLC_CNTL@gc1200 (BASE_IDX 1)
const RLC_CGTT_MGCG_OVERRIDE: Reg = gc1(0x4c48); // linux-lit: 0x4c48=regRLC_CGTT_MGCG_OVERRIDE@gc1200 (BASE_IDX 1)
const RLC_CGCG_CGLS_CTRL: Reg = gc1(0x4c49); // linux-lit: 0x4c49=regRLC_CGCG_CGLS_CTRL@gc1200 (BASE_IDX 1)
const RLC_CGCG_CGLS_CTRL_3D: Reg = gc1(0x4cc5); // linux-lit: 0x4cc5=regRLC_CGCG_CGLS_CTRL_3D@gc1200 (BASE_IDX 1)
/// The highest register this module names in each segment (bank bounds).
const GC0_LAST: u32 = 0x1e0a;
const GC1_LAST: u32 = 0x4cc5;

const RLC_ENABLE_F32: u32 = 1 << 0; // linux: RLC_CNTL__RLC_ENABLE_F32_MASK@gc1200
const SAFE_MODE_CMD: u32 = 1 << 0; // linux: RLC_SAFE_MODE__CMD_MASK@gc1200
const SAFE_MODE_MESSAGE_SHIFT: u32 = 1; // linux: RLC_SAFE_MODE__MESSAGE__SHIFT@gc1200

// RLC_CGTT_MGCG_OVERRIDE fields (gc_12_0_0_sh_mask.h).
const RLC_REPEATER_FGCG_OVERRIDE: u32 = 1 << 0; // linux-lit: 0x1=RLC_CGTT_MGCG_OVERRIDE__RLC_REPEATER_FGCG_OVERRIDE_MASK@gc1200
const RLC_CGTT_SCLK_OVERRIDE: u32 = 1 << 1; // linux-lit: 0x2=RLC_CGTT_MGCG_OVERRIDE__RLC_CGTT_SCLK_OVERRIDE_MASK@gc1200
const GFXIP_MGCG_OVERRIDE: u32 = 1 << 2; // linux-lit: 0x4=RLC_CGTT_MGCG_OVERRIDE__GFXIP_MGCG_OVERRIDE_MASK@gc1200
const GFXIP_CGCG_OVERRIDE: u32 = 1 << 3; // linux-lit: 0x8=RLC_CGTT_MGCG_OVERRIDE__GFXIP_CGCG_OVERRIDE_MASK@gc1200
const GFXIP_CGLS_OVERRIDE: u32 = 1 << 4; // linux-lit: 0x10=RLC_CGTT_MGCG_OVERRIDE__GFXIP_CGLS_OVERRIDE_MASK@gc1200
const GRBM_CGTT_SCLK_OVERRIDE: u32 = 1 << 5; // linux-lit: 0x20=RLC_CGTT_MGCG_OVERRIDE__GRBM_CGTT_SCLK_OVERRIDE_MASK@gc1200
const GFXIP_GFX3D_CG_OVERRIDE: u32 = 1 << 7; // linux-lit: 0x80=RLC_CGTT_MGCG_OVERRIDE__GFXIP_GFX3D_CG_OVERRIDE_MASK@gc1200
const GFXIP_FGCG_OVERRIDE: u32 = 1 << 8; // linux-lit: 0x100=RLC_CGTT_MGCG_OVERRIDE__GFXIP_FGCG_OVERRIDE_MASK@gc1200
const GFXIP_REPEATER_FGCG_OVERRIDE: u32 = 1 << 9; // linux-lit: 0x200=RLC_CGTT_MGCG_OVERRIDE__GFXIP_REPEATER_FGCG_OVERRIDE_MASK@gc1200
const PERFMON_CLOCK_STATE: u32 = 1 << 10; // linux-lit: 0x400=RLC_CGTT_MGCG_OVERRIDE__PERFMON_CLOCK_STATE_MASK@gc1200
/// gfx_v12_0_update_medium_grain_clock_gating's three overrides.
const MGCG_OVERRIDES: u32 = GRBM_CGTT_SCLK_OVERRIDE | RLC_CGTT_SCLK_OVERRIDE | GFXIP_MGCG_OVERRIDE;

// RLC_CGCG_CGLS_CTRL and RLC_CGCG_CGLS_CTRL_3D share their field layout.
const CGCG_EN: u32 = 1 << 0; // linux: RLC_CGCG_CGLS_CTRL__CGCG_EN_MASK@gc1200
const CGLS_EN: u32 = 1 << 1; // linux: RLC_CGCG_CGLS_CTRL__CGLS_EN_MASK@gc1200
const CGLS_REP_COMPANSAT_DELAY_MASK: u32 = 0x0000_00fc; // linux: RLC_CGCG_CGLS_CTRL__CGLS_REP_COMPANSAT_DELAY_MASK@gc1200
const CGLS_REP_COMPANSAT_DELAY_SHIFT: u32 = 2;
const CGCG_GFX_IDLE_THRESHOLD_MASK: u32 = 0x07ff_ff00; // linux: RLC_CGCG_CGLS_CTRL__CGCG_GFX_IDLE_THRESHOLD_MASK@gc1200
const CGCG_GFX_IDLE_THRESHOLD_SHIFT: u32 = 8;
/// gfx_v12_0_update_coarse_grain_clock_gating's idle threshold and CGLS
/// delay (the "0x0000363F" FSM value with both enables).
const CGCG_IDLE_THRESHOLD: u32 = 0x36;
const CGLS_DELAY: u32 = 0xf;
/// CP_RB_WPTR_POLL_CNTL: POLL_FREQUENCY 0x0100, IDLE_POLL_COUNT 0x0090
/// ("set IDLE_POLL_COUNT(0x00900100)"); the two fields fill the register.
const WPTR_POLL_IDLE: u32 = 0x0100 | 0x0090 << 16;
/// CMP_BUSY, CNTX_BUSY, CNTX_EMPTY and GFX_IDLE interrupt enables, the same
/// bits in CP_INT_CNTL and CP_INT_CNTL_RING0.
// linux-lit: 0x40000=CP_INT_CNTL__CMP_BUSY_INT_ENABLE_MASK@gc1200
// linux-lit: 0x80000=CP_INT_CNTL__CNTX_BUSY_INT_ENABLE_MASK@gc1200
// linux-lit: 0x100000=CP_INT_CNTL__CNTX_EMPTY_INT_ENABLE_MASK@gc1200
// linux-lit: 0x200000=CP_INT_CNTL__GFX_IDLE_INT_ENABLE_MASK@gc1200
const GUI_IDLE_INTERRUPTS: u32 = 0x0004_0000 | 0x0008_0000 | 0x0010_0000 | 0x0020_0000;
const SDMA_CGCG_INT_ENABLE: u32 = 1 << 1; // linux: SDMA0_RLC_CGCG_CTRL__CGCG_INT_ENABLE_MASK@gc1200
/// `adev->usec_timeout` (AMDGPU_MAX_USEC_TIMEOUT, 100000 us) of
/// gfx_v12_0_set_safe_mode's one-microsecond poll.
const SAFE_MODE_TIMEOUT_MS: u64 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Revoked,
    DeviceGone,
    /// RLC never acknowledged the safe-mode request.
    Timeout,
    /// A previous transition failed or was cancelled; programming is refused.
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Built; no gating register written.
    Idle,
    /// The last `update_gfx_clock_gating(true)` completed.
    Gated,
    /// The last `update_gfx_clock_gating(false)` completed.
    Ungated,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    gc0: u64,
    gc1: u64,
}
impl Layout {
    fn at(self, reg: Reg) -> u64 {
        let base = match reg.seg {
            Seg::Gc0 => self.gc0,
            Seg::Gc1 => self.gc1,
        };
        base + u64::from(reg.offset) * 4
    }
}
trait Io {
    fn read(&mut self, address: u64) -> u32;
    fn write(&mut self, address: u64, value: u32);
    /// Register models may bound the safe-mode poll by count instead of
    /// wall-clock time. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
#[derive(Debug)]
struct Mmio(MmioRegion);
impl Io for Mmio {
    fn read(&mut self, address: u64) -> u32 {
        // SAFETY: both GC banks were bounded through the highest register
        // this module names; every address comes from a constant `Reg`.
        unsafe { self.0.read32(address) }
    }
    fn write(&mut self, address: u64, value: u32) {
        // SAFETY: same bounds; the owner's contract excludes other writers
        // of these RLC/CP clock-gating registers.
        unsafe { self.0.write32(address, value) }
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

/// Checked access within one capability invocation.
struct Seq<'a, I: Io> {
    io: &'a mut I,
    layout: Layout,
}
impl<I: Io> Seq<'_, I> {
    /// All ones is a lost device, as in the other GC12 owners' `checked`.
    /// The RLC words cannot hold it as data: RLC_CNTL 31:4,
    /// RLC_CGTT_MGCG_OVERRIDE 31:11 and RLC_SAFE_MODE 31:12 are reserved.
    fn rd(&mut self, reg: Reg) -> Result<u32, Error> {
        match self.io.read(self.layout.at(reg)) {
            u32::MAX => Err(Error::DeviceGone),
            value => Ok(value),
        }
    }
    fn wr(&mut self, reg: Reg, value: u32) {
        self.io.write(self.layout.at(reg), value);
    }
    /// `if (def != data) WREG32_SOC15(...)`.
    fn update(&mut self, reg: Reg, def: u32, data: u32) {
        if def != data {
            self.wr(reg, data);
        }
    }
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    layout: Layout,
    authority: Cap<BusDeviceCap, Write>,
    cg_flags: u64,
    /// `adev->sdma.num_instances`.
    sdma_count: usize,
    /// `adev->gfx.rlc.in_safe_mode[0]`.
    in_safe_mode: bool,
    state: State,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut Seq<'_, I>) -> T) -> Result<T, Error> {
        let (io, layout) = (&mut self.io, self.layout);
        self.authority
            .invoke(Op(|| f(&mut Seq { io, layout })))
            .map_err(|_| Error::Revoked)
    }
    fn has(&self, flags: u64) -> bool {
        self.cg_flags & flags != 0
    }
    /// `gfx_v12_0_is_rlc_enabled`.
    fn rlc_enabled(&mut self) -> Result<bool, Error> {
        Ok(self.access(|s| s.rd(RLC_CNTL))?? & RLC_ENABLE_F32 != 0)
    }
    /// `amdgpu_gfx_rlc_enter_safe_mode` / `gfx_v12_0_set_safe_mode`: nothing
    /// when already in safe mode, with RLC halted, or without CGCG, MGCG or
    /// 3D CGCG. Linux polls CMD for `usec_timeout` and goes on regardless;
    /// NARF withdraws the request (`unset_safe_mode`) and fails instead.
    async fn enter_safe_mode(&mut self) -> Result<(), Error> {
        if self.in_safe_mode
            || !self.rlc_enabled()?
            || !self.has(cg::GFX_CGCG | cg::GFX_MGCG | cg::GFX_3D_CGCG)
        {
            return Ok(());
        }
        self.access(|s| s.wr(RLC_SAFE_MODE, SAFE_MODE_CMD | 1 << SAFE_MODE_MESSAGE_SHIFT))?;
        self.in_safe_mode = true;
        let deadline = narf_time::Deadline::after_ms(SAFE_MODE_TIMEOUT_MS);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        let acked = loop {
            if self.access(|s| s.rd(RLC_SAFE_MODE))?? & SAFE_MODE_CMD == 0 {
                break true;
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = polls.as_mut() {
                if *left == 0 {
                    break false;
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                break false;
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(1).as_instant()).await;
        };
        if !acked {
            self.exit_safe_mode()?;
            return Err(Error::Timeout);
        }
        Ok(())
    }
    /// `amdgpu_gfx_rlc_exit_safe_mode` / `gfx_v12_0_unset_safe_mode`.
    fn exit_safe_mode(&mut self) -> Result<(), Error> {
        if !self.in_safe_mode || !self.rlc_enabled()? {
            return Ok(());
        }
        // in_safe_mode is only set with CGCG/MGCG/3D CGCG, so the flag test
        // Linux repeats here holds.
        self.access(|s| s.wr(RLC_SAFE_MODE, SAFE_MODE_CMD))?;
        self.in_safe_mode = false;
        Ok(())
    }
    /// `gfx_v12_0_update_gfx_clock_gating`, the same order both ways.
    async fn sequence(&mut self, enable: bool) -> Result<(), Error> {
        self.enter_safe_mode().await?;
        let (flags, sdma_count) = (self.cg_flags, self.sdma_count);
        let result = self.access(|s| {
            coarse_grain(s, flags, sdma_count, enable)?;
            medium_grain(s, flags, enable)?;
            repeater_fgcg(s, flags, enable)?;
            sram_fgcg(s, flags, enable)?;
            perf_clk(s, flags, enable)?;
            if flags
                & (cg::GFX_MGCG | cg::GFX_CGLS | cg::GFX_CGCG | cg::GFX_3D_CGCG | cg::GFX_3D_CGLS)
                != 0
            {
                gui_idle_interrupt(s, enable)?;
            }
            Ok(())
        });
        // Linux leaves safe mode unconditionally at the end.
        let exit = self.exit_safe_mode();
        result??;
        exit
    }
    async fn update_gfx_clock_gating(&mut self, enable: bool) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Failed);
        }
        // Failed until the whole sequence completes: a cancelled future
        // cannot leave a half-applied transition looking clean.
        self.state = State::Failed;
        self.sequence(enable).await?;
        self.state = if enable { State::Gated } else { State::Ungated };
        Ok(())
    }
    /// `gfx_v12_0_get_clockgating_state`.
    fn clockgating_state(&mut self) -> Result<u64, Error> {
        self.access(|s| {
            let mut flags = 0;
            let data = s.rd(RLC_CGTT_MGCG_OVERRIDE)?;
            for (override_bit, flag) in [
                (GFXIP_MGCG_OVERRIDE, cg::GFX_MGCG),
                (GFXIP_REPEATER_FGCG_OVERRIDE, cg::REPEATER_FGCG),
                (GFXIP_FGCG_OVERRIDE, cg::GFX_FGCG),
                (PERFMON_CLOCK_STATE, cg::GFX_PERF_CLK),
            ] {
                if data & override_bit == 0 {
                    flags |= flag;
                }
            }
            for (reg, cgcg, cgls) in [
                (RLC_CGCG_CGLS_CTRL, cg::GFX_CGCG, cg::GFX_CGLS),
                (RLC_CGCG_CGLS_CTRL_3D, cg::GFX_3D_CGCG, cg::GFX_3D_CGLS),
            ] {
                let data = s.rd(reg)?;
                if data & CGCG_EN != 0 {
                    flags |= cgcg;
                }
                if data & CGLS_EN != 0 {
                    flags |= cgls;
                }
            }
            Ok(flags)
        })?
    }
}

/// `gfx_v12_0_update_coarse_grain_clock_gating`.
fn coarse_grain<I: Io>(
    s: &mut Seq<'_, I>,
    flags: u64,
    sdma_count: usize,
    enable: bool,
) -> Result<(), Error> {
    if flags & (cg::GFX_CGCG | cg::GFX_CGLS | cg::GFX_3D_CGCG | cg::GFX_3D_CGLS) == 0 {
        return Ok(());
    }
    let ctrl = |def: u32, cgcg: bool, cgls: bool| {
        let mut data = def;
        if enable {
            if cgcg {
                data &= !CGCG_GFX_IDLE_THRESHOLD_MASK;
                data |= CGCG_IDLE_THRESHOLD << CGCG_GFX_IDLE_THRESHOLD_SHIFT | CGCG_EN;
            }
            if cgls {
                data &= !CGLS_REP_COMPANSAT_DELAY_MASK;
                data |= CGLS_DELAY << CGLS_REP_COMPANSAT_DELAY_SHIFT | CGLS_EN;
            }
        } else {
            if cgcg {
                data &= !CGCG_EN;
            }
            if cgls {
                data &= !CGLS_EN;
            }
        }
        data
    };
    if enable {
        // Unset the CGCG/CGLS/3D overrides.
        let def = s.rd(RLC_CGTT_MGCG_OVERRIDE)?;
        let mut data = def;
        if flags & cg::GFX_CGCG != 0 {
            data &= !GFXIP_CGCG_OVERRIDE;
        }
        if flags & cg::GFX_CGLS != 0 {
            data &= !GFXIP_CGLS_OVERRIDE;
        }
        if flags & (cg::GFX_3D_CGCG | cg::GFX_3D_CGLS) != 0 {
            data &= !GFXIP_GFX3D_CG_OVERRIDE;
        }
        s.update(RLC_CGTT_MGCG_OVERRIDE, def, data);
    }
    // Enable (or stop) the CGCG FSM, then RLC_CGCG_CGLS_CTRL_3D.
    let def = s.rd(RLC_CGCG_CGLS_CTRL)?;
    let data = ctrl(def, flags & cg::GFX_CGCG != 0, flags & cg::GFX_CGLS != 0);
    s.update(RLC_CGCG_CGLS_CTRL, def, data);
    let def = s.rd(RLC_CGCG_CGLS_CTRL_3D)?;
    let data = ctrl(
        def,
        flags & cg::GFX_3D_CGCG != 0,
        flags & cg::GFX_3D_CGLS != 0,
    );
    s.update(RLC_CGCG_CGLS_CTRL_3D, def, data);
    if enable {
        // POLL_FREQUENCY and IDLE_POLL_COUNT span the whole register.
        let def = s.rd(CP_RB_WPTR_POLL_CNTL)?;
        s.update(CP_RB_WPTR_POLL_CNTL, def, WPTR_POLL_IDLE);
        // These three are written whether or not they change.
        let data = s.rd(CP_INT_CNTL)? | GUI_IDLE_INTERRUPTS;
        s.wr(CP_INT_CNTL, data);
        // "Some ASICs only have one SDMA instance, not need to configure SDMA1".
        for &reg in &SDMA_RLC_CGCG_CTRL[..sdma_count.clamp(1, 2)] {
            let data = s.rd(reg)? | SDMA_CGCG_INT_ENABLE;
            s.wr(reg, data);
        }
    }
    Ok(())
}
/// `gfx_v12_0_update_medium_grain_clock_gating`: MGCG only (MGLS has no
/// GC12 step).
fn medium_grain<I: Io>(s: &mut Seq<'_, I>, flags: u64, enable: bool) -> Result<(), Error> {
    if flags & cg::GFX_MGCG == 0 {
        return Ok(());
    }
    override_bits(s, MGCG_OVERRIDES, enable)
}
/// `gfx_v12_0_update_repeater_fgcg`.
fn repeater_fgcg<I: Io>(s: &mut Seq<'_, I>, flags: u64, enable: bool) -> Result<(), Error> {
    if flags & cg::REPEATER_FGCG == 0 {
        return Ok(());
    }
    override_bits(
        s,
        GFXIP_REPEATER_FGCG_OVERRIDE | RLC_REPEATER_FGCG_OVERRIDE,
        enable,
    )
}
/// `gfx_v12_0_update_sram_fgcg`.
fn sram_fgcg<I: Io>(s: &mut Seq<'_, I>, flags: u64, enable: bool) -> Result<(), Error> {
    if flags & cg::GFX_FGCG == 0 {
        return Ok(());
    }
    override_bits(s, GFXIP_FGCG_OVERRIDE, enable)
}
/// `gfx_v12_0_update_perf_clk`.
fn perf_clk<I: Io>(s: &mut Seq<'_, I>, flags: u64, enable: bool) -> Result<(), Error> {
    if flags & cg::GFX_PERF_CLK == 0 {
        return Ok(());
    }
    override_bits(s, PERFMON_CLOCK_STATE, enable)
}
/// Clear `bits` of RLC_CGTT_MGCG_OVERRIDE to gate, set them to ungate.
fn override_bits<I: Io>(s: &mut Seq<'_, I>, bits: u32, enable: bool) -> Result<(), Error> {
    let def = s.rd(RLC_CGTT_MGCG_OVERRIDE)?;
    let data = if enable { def & !bits } else { def | bits };
    s.update(RLC_CGTT_MGCG_OVERRIDE, def, data);
    Ok(())
}
/// `gfx_v12_0_enable_gui_idle_interrupt`: GC12 has one ME with one pipe
/// (`gfx_v12_0_sw_init`), whose `gfx_v12_0_get_cpg_int_cntl` is
/// CP_INT_CNTL_RING0; written whether or not it changes.
fn gui_idle_interrupt<I: Io>(s: &mut Seq<'_, I>, enable: bool) -> Result<(), Error> {
    let def = s.rd(CP_INT_CNTL_RING0)?;
    let data = if enable {
        def | GUI_IDLE_INTERRUPTS
    } else {
        def & !GUI_IDLE_INTERRUPTS
    };
    s.wr(CP_INT_CNTL_RING0, data);
    Ok(())
}

/// The GC12 clock-gating owner (Linux `gfx_v12_0_set_clockgating_state`).
#[derive(Debug)]
pub(crate) struct Gating {
    engine: Engine<Mmio>,
}
impl Gating {
    /// Resolve the die's flags, both GC banks and the discovered SDMA
    /// instance count (`amdgpu_discovery_reg_base_init` counts every
    /// SDMA0..3 block into `adev->sdma.num_instances`).
    ///
    /// # Safety
    /// Caller owns this GPU's RLC safe-mode handshake, the RLC/CP clock-gating
    /// and CP/SDMA interrupt-control registers exclusively, with permanent
    /// mappings, and keeps GC powered (GFXOFF disallowed) for every call.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, Error> {
        let chip = Rdna4Chip::of(gpu).ok_or(Error::Unsupported)?;
        let resolve = |index, last| {
            bank(gpu, ip::HW_ID_GC, GC_VERSIONS, index, last).map_err(|_| Error::Unsupported)
        };
        let layout = Layout {
            gc0: resolve(0, GC0_LAST)?,
            gc1: resolve(1, GC1_LAST)?,
        };
        let sdma_count = gpu
            .ip_blocks
            .iter()
            .filter(|b| {
                matches!(
                    b.hw_id,
                    ip::HW_ID_SDMA0 | ip::HW_ID_SDMA1 | ip::HW_ID_SDMA2 | ip::HW_ID_SDMA3
                )
            })
            .count();
        Ok(Self {
            engine: Engine {
                io: Mmio(gpu.regs),
                layout,
                authority,
                cg_flags: cg_flags(chip),
                sdma_count,
                in_safe_mode: false,
                state: State::Idle,
            },
        })
    }
    #[cfg(feature = "kernel-test")]
    pub(crate) fn state(&self) -> State {
        self.engine.state
    }
    /// `gfx_v12_0_update_gfx_clock_gating(adev, enable)`: GATE at late init
    /// (`amdgpu_device_set_cg_state`), UNGATE before suspend/reset/fini. A
    /// failure or cancellation leaves the owner refusing further use.
    pub(crate) async fn update_gfx_clock_gating(&mut self, enable: bool) -> Result<(), Error> {
        self.engine.update_gfx_clock_gating(enable).await
    }
    /// `gfx_v12_0_get_clockgating_state`: the `AMD_CG_SUPPORT_*` bits the
    /// registers show active.
    pub(crate) fn clockgating_state(&mut self) -> Result<u64, Error> {
        self.engine.clockgating_state()
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gfx12_gating_tests.rs"]
mod tests;
