// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 DCN3.0, Phoenix DCN3.1.4 and Raphael DCN3.1.5 DCCG: the per-DPP
//! clock dividers, the OTG pixel rate dividers and the DP stream clock routing
//! a USB4 DPIA needs. Register offsets and fields are
//! `dcn_3_1_4_offset.h`/`dcn_3_1_4_sh_mask.h` at DCCG base index 1; sequencing
//! follows Linux `dcn314_dccg.c`, `dcn31_dccg.c`, `dcn20_dccg.c` and
//! `dcn314_hwseq.c::dcn314_calculate_dccg_k1_k2_values`.
//!
//! DCN 3.1.5 builds `dccg31`, not `dccg314`. Every register this module
//! shares with it sits at the same offset in `dcn_3_1_5_offset.h`, and
//! `dccg31_update_dpp_dto` is `dccg2_update_dpp_dto` plus an early return for
//! a root-gated DPP clock, which nothing here gates. `dccg31_funcs` has no
//! `set_pixel_rate_div`, `set_dtbclk_p_src` or `trigger_dio_fifo_resync`
//! (DTBCLK_P_CNTL and OTG_PIXEL_RATE_DIV do not exist), and dcn315 has no
//! USB4 DPIA, so those operations are DCN 3.1.4's alone.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn_clk::{Clocks, Consumers, Error},
    amdgpu_dcn_profile::Profile,
};
use core::future::Future;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, CapError, CapOp, Write};

// Profile selects DCN30, DCN314 or DCN315; shared ids below were compared
// against each Linux offset and mask header. Generation differences stay
// explicit.
// linux-ctx: hdr=dcn seg=1
const DPSTREAMCLK_CNTL: u64 = 0x004a; // linux: n/a (DCN 3.1.4 path; refused on Navi22)
const DTBCLK_P_CNTL: u64 = 0x0068; // linux: n/a (DCN 3.1.4 path; refused on Navi22)
const DENTIST_DISPCLK_CNTL: u64 = 0x0064; // linux: mmDENTIST_DISPCLK_CNTL
const OTG_PIXEL_RATE_DIV: u64 = 0x006f; // linux: n/a (DCN 3.1.4 path; refused on Navi22)
const DPPCLK0_DTO_PARAM: u64 = 0x0099; // linux: mmDPPCLK0_DTO_PARAM
const DPPCLK_DTO_CTRL: u64 = 0x00b6; // linux: mmDPPCLK_DTO_CTRL
                                     // DCN35 moved DTO source selection out of the legacy DTO_ENABLE fields.
const DPPCLK_CTRL_35: u64 = 0x00a8; // linux: regDPPCLK_CTRL
const DCCG_GATE_DISABLE_CNTL6_35: u64 = 0x00a9; // linux: regDCCG_GATE_DISABLE_CNTL6
                                                // linux-ctx: hdr=dcn
                                                // One OTG's pixel clock source and its DP DTO, stride 4.
const OTG0_PIXEL_RATE_CNTL: u64 = 0x0080; // linux: mmOTG0_PIXEL_RATE_CNTL
const DP_DTO0_PHASE: u64 = 0x0081; // linux: mmDP_DTO0_PHASE
const DP_DTO0_MODULO: u64 = 0x0082; // linux: mmDP_DTO0_MODULO
const DTO_STRIDE: u64 = 4; // linux: mmOTG1_PIXEL_RATE_CNTL - mmOTG0_PIXEL_RATE_CNTL
const DP_DTO0_ENABLE: u32 = 0x0000_0010; // linux: OTG0_PIXEL_RATE_CNTL__DP_DTO0_ENABLE_MASK
/// `PIPE0_DTO_SRC_SEL` is two bits on DCN 3.1.4 (0x3000) and one on DCN 3.1.5
/// (0x1000); both select the DP DTO with 1.
const PIPE0_DTO_SRC_SEL_SHIFT: u32 = 12; // linux: OTG0_PIXEL_RATE_CNTL__PIPE0_DTO_SRC_SEL__SHIFT
/// The highest DCCG register this module touches, for the bank bound.
const LAST_REG: u32 = DPPCLK_DTO_CTRL as u32; // linux: n/a (bank bound)
/// One per pixel pipe; see [`crate::amdgpu_dcn::DCN_PIPES`].
#[cfg(feature = "kernel-test")]
const INSTANCES: u8 = crate::amdgpu_dcn::DCN_PIPES;
/// `dccg2_update_dpp_dto` always divides against a full 8-bit modulo.
const DTO_MODULO: u32 = 0xff; // linux: n/a (literal in dcn20_dccg.c:dccg2_update_dpp_dto, modulo)

/// `enum pixel_rate_div`. The encoding is not the divisor: four is 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Divider {
    By1,
    By2,
    By4,
}
impl Divider {
    pub(crate) fn code(self) -> u32 {
        match self {
            Divider::By1 => 0, // linux: n/a (DCN 3.1.4 path: enum pixel_rate_div)
            Divider::By2 => 1, // linux: n/a (DCN 3.1.4 path: enum pixel_rate_div)
            Divider::By4 => 3, // linux: n/a (DCN 3.1.4 path: enum pixel_rate_div)
        }
    }
}
/// What drives a DPIA's stream clock. `Dtbclk` is the routing an 8b/10b SST
/// tunnel uses; disabling it parks the stream clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamClock {
    Disabled,
    Dtbclk,
}

trait Io: Send {
    fn read(&mut self, reg: u64) -> u32;
    fn write(&mut self, reg: u64, value: u32);
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
#[derive(Debug)]
struct Mmio {
    regs: crate::amdgpu_reg_window::Window,
    base: u64,
}
impl Io for Mmio {
    fn read(&mut self, reg: u64) -> u32 {
        // SAFETY: constructor bounds the DCCG bank and retains the mapping.
        unsafe { self.regs.read32(self.base + reg * 4) }
    }
    fn write(&mut self, reg: u64, value: u32) {
        // SAFETY: same bounded bank; this is the sole DCCG owner.
        unsafe { self.regs.write32(self.base + reg * 4, value) };
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    /// The global DPPCLK the per-pipe dividers are taken against.
    reference_dppclk_khz: u32,
    profile: Profile,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    fn update(&mut self, reg: u64, mask: u32, value: u32) -> Result<(), Error> {
        self.access(|io| {
            let old = io.read(reg);
            if old == u32::MAX {
                return Err(Error::DeviceGone);
            }
            let new = (old & !mask) | (value & mask);
            io.write(reg, new);
            if io.read(reg) & mask != value & mask {
                return Err(Error::Invalid);
            }
            Ok(())
        })?
    }
    /// Program one pipe's DPPCLK divider. `phase / modulo` is the ratio of the
    /// pipe clock to the global clock, rounded up so the pipe is never starved.
    fn dpp_dto(&mut self, pipe: u8, requested_khz: u32) -> Result<(), Error> {
        if pipe >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        if self.profile == Profile::Dcn35 {
            return self.dpp_dto35(pipe, requested_khz);
        }
        // linux-lit: 4=DPPCLK_DTO_CTRL__DPPCLK1_DTO_ENABLE__SHIFT - DPPCLK_DTO_CTRL__DPPCLK0_DTO_ENABLE__SHIFT
        let enable = 1 << (pipe as u32 * 4);
        // linux-lit: 4=DPPCLK_DTO_CTRL__DPPCLK1_DTO_ENABLE__SHIFT
        // linux-lit: 1=DPPCLK_DTO_CTRL__DPPCLK0_DTO_DB_EN__SHIFT
        let double_buffer = 1 << (pipe as u32 * 4 + 1);
        let reference = self.reference_dppclk_khz;
        if reference == 0 || requested_khz == 0 {
            // No clock to divide: park the pipe rather than leave a stale ratio.
            return self.update(DPPCLK_DTO_CTRL, enable, 0);
        }
        let phase = (DTO_MODULO as u64 * requested_khz as u64).div_ceil(reference as u64);
        if phase > DTO_MODULO as u64 {
            // The pipe cannot be asked for more than the global clock.
            return Err(Error::Invalid);
        }
        self.access(|io| {
            io.write(
                DPPCLK0_DTO_PARAM + pipe as u64,
                // linux-lit: 16=DPPCLK0_DTO_PARAM__DPPCLK0_DTO_MODULO__SHIFT
                phase as u32 | DTO_MODULO << 16,
            )
        })?;
        self.update(DPPCLK_DTO_CTRL, enable | double_buffer, enable)
    }
    /// `dccg35_set_dppclk_rcg(false)` requires10us for the root clock to
    /// ramp. Keep this outside the synchronous clock consumer callback.
    async fn prepare_dpp(&mut self, pipe: u8) -> Result<(), Error> {
        if pipe >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        if self.profile != Profile::Dcn35 {
            return Ok(());
        }
        self.update(DCCG_GATE_DISABLE_CNTL6_35, 1 << pipe, 1 << pipe)?;
        #[cfg(feature = "kernel-test")]
        if self.io.wait_poll_limit().is_some() {
            narf_scheduler::yield_now().await;
            return Ok(());
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(10).as_instant()).await;
        Ok(())
    }
    /// dccg35_update_dpp_dto_cb: root ungated, select DCCG DTO, initialize
    /// its unity ratio, then program the requested fraction. The root stays
    /// ungated while this owner exists; disabling switches to REFCLK and a
    /// zero ratio without requiring a later synchronous ramp wait.
    fn dpp_dto35(&mut self, pipe: u8, requested_khz: u32) -> Result<(), Error> {
        let root = self.access(|io| io.read(DCCG_GATE_DISABLE_CNTL6_35))?;
        if root == u32::MAX {
            return Err(Error::DeviceGone);
        }
        if root & (1 << pipe) == 0 {
            return Err(Error::Invalid);
        }
        let select = 1 << (u32::from(pipe) * 3);
        let param = DPPCLK0_DTO_PARAM + u64::from(pipe);
        let reference = self.reference_dppclk_khz;
        if reference == 0 || requested_khz == 0 {
            self.update(DPPCLK_CTRL_35, select, 0)?;
            return self.access(|io| io.write(param, 1 << 16));
        }
        let phase =
            (u64::from(DTO_MODULO) * u64::from(requested_khz)).div_ceil(u64::from(reference));
        if phase > u64::from(DTO_MODULO) {
            return Err(Error::Invalid);
        }
        self.update(DPPCLK_CTRL_35, select, select)?;
        self.access(|io| {
            io.write(param, DTO_MODULO | DTO_MODULO << 16);
            io.write(param, phase as u32 | DTO_MODULO << 16);
        })
    }
}

impl<I: Io> Engine<I> {
    /// The OTG pixel rate dividers. A DisplayPort 8b/10b stream with one pixel
    /// per container and no ODM combine divides by one then four.
    fn set_pixel_rate_div(&mut self, otg: u8, k1: Divider, k2: Divider) -> Result<(), Error> {
        if !self.profile.is_dcn314() {
            return Err(Error::Unsupported);
        }
        if otg >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        // K1 is one bit and K2 two, three bits per OTG.
        let shift = otg as u32 * 3;
        self.update(
            OTG_PIXEL_RATE_DIV,
            0x7 << shift,
            (k1.code() | k2.code() << 1) << shift,
        )
    }
    /// Point one OTG's `DTBCLK_P` mux at DTBCLK0, or park it on DPREFCLK.
    /// `dccg314_set_dtbclk_p_src`: the source select is 2 for DTBCLK0 — zero
    /// selects DPREFCLK, so an enable alone routes the wrong clock. Three bits
    /// per OTG, a two-bit select then the enable.
    fn set_dtbclk_p_src(&mut self, otg: u8, source: StreamClock) -> Result<(), Error> {
        if !self.profile.is_dcn314() {
            return Err(Error::Unsupported);
        }
        if otg >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        let shift = otg as u32 * 3;
        let value = match source {
            StreamClock::Disabled => 0,
            StreamClock::Dtbclk => 2 | 1 << 2,
        };
        self.update(DTBCLK_P_CNTL, 0x7 << shift, value << shift)
    }
    /// Route a DPIA's stream clock from one OTG's DTBCLK_P, or park it.
    ///
    /// `dccg314_set_dpstreamclk` does two things, in this order: it points the
    /// OTG's `DTBCLK_P` mux at DTBCLK0, then selects that OTG as the DPIA's
    /// stream-clock source. Without the first the mux stays on DPREFCLK and
    /// the DPIA is clocked by whatever that happens to be; without the second
    /// every DPIA takes OTG 0, so a stream on any other pipe runs at the wrong
    /// pixel rate. Four bits per DPIA, a three-bit OTG select then the enable.
    fn set_dp_stream_clock(&mut self, dpia: u8, otg: u8, source: StreamClock) -> Result<(), Error> {
        if !self.profile.is_dcn314() {
            return Err(Error::Unsupported);
        }
        if dpia >= self.profile.pipes() || otg >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        self.set_dtbclk_p_src(otg, source)?;
        let shift = dpia as u32 * 4;
        let value = match source {
            StreamClock::Disabled => 0,
            StreamClock::Dtbclk => otg as u32 | 1 << 3,
        };
        self.update(DPSTREAMCLK_CNTL, 0xf << shift, value << shift)
    }
    /// `dcn31_program_pix_clk` for a DisplayPort 8b/10b stream: DCN 3.1.4
    /// and 3.1.5 both build `dcn31_clk_src`, which drives a DP signal's pixel
    /// clock from the OTG's DP DTO, never the VBIOS PLL command. Phase is the
    /// pixel clock and modulo the DPREFCLK it is synthesised from (the
    /// video-optimized ratio where one applies), then DP_DTO0_ENABLE with
    /// PIPE0_DTO_SRC_SEL = 1. Navi22 programs its own in `amdgpu_navi22_modeset`.
    /// `reference_khz` is the spread-adjusted DPREFCLK
    /// (`amdgpu_dcn_clk::dp_dto_reference_khz`).
    fn set_dp_dto(&mut self, otg: u8, pixel_khz: u32, reference_khz: u32) -> Result<(), Error> {
        if self.profile.is_dcn30() {
            return Err(Error::Unsupported);
        }
        if otg >= self.profile.pipes() {
            return Err(Error::Invalid);
        }
        if pixel_khz == 0 || reference_khz == 0 {
            return Err(Error::Invalid);
        }
        let (phase, modulo) = crate::amdgpu_navi22_modeset::dp_dto_ratio(pixel_khz, reference_khz);
        // A DTO divides its reference; it cannot synthesise a faster clock.
        // Linux divides the requested clock by the ODM segment count first
        // (`dcn20_build_pipe_pix_clk_params`), and no DCN 3.1.x hwseq sets
        // `is_dp_dig_pixel_rate_div_policy`, so on this one-segment path a
        // stream above DPREFCLK would need ODM combine, which it does not do.
        if phase > modulo {
            return Err(Error::Invalid);
        }
        self.write_dp_dto(otg, phase, modulo)
    }
    /// The DP DTO of `otg` with a ratio at most 1, enabled as its pixel clock.
    fn write_dp_dto(&mut self, otg: u8, phase: u32, modulo: u32) -> Result<(), Error> {
        if otg >= self.profile.pipes() || phase == 0 || phase > modulo {
            return Err(Error::Invalid);
        }
        let at = u64::from(otg) * DTO_STRIDE;
        self.access(|io| {
            io.write(DP_DTO0_PHASE + at, phase);
            io.write(DP_DTO0_MODULO + at, modulo);
        })?;
        let source = if self.profile.is_dcn314() {
            0x3 << PIPE0_DTO_SRC_SEL_SHIFT // linux: OTG0_PIXEL_RATE_CNTL__PIPE0_DTO_SRC_SEL_MASK (dcn_3_1_4)
        } else {
            0x1 << PIPE0_DTO_SRC_SEL_SHIFT // linux: OTG0_PIXEL_RATE_CNTL__PIPE0_DTO_SRC_SEL_MASK (dcn_3_1_5)
        };
        self.update(
            OTG0_PIXEL_RATE_CNTL + at,
            DP_DTO0_ENABLE | source,
            DP_DTO0_ENABLE | 1 << PIPE0_DTO_SRC_SEL_SHIFT,
        )
    }
    fn dispclk_dividers(&mut self) -> Result<(u32, u32), Error> {
        let value = self.access(|io| io.read(DENTIST_DISPCLK_CNTL))?;
        if value == u32::MAX {
            return Err(Error::DeviceGone);
        }
        // linux-lit: 0x7f=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_WDIVIDER_MASK
        // linux-lit: 8=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_RDIVIDER__SHIFT
        Ok((value & 0x7f, (value >> 8) & 0x7f))
    }
    fn resync_dio_fifo(&mut self) -> Result<(), Error> {
        // dccg31 has no trigger_dio_fifo_resync.
        if matches!(self.profile, Profile::Dcn312 | Profile::Dcn315) {
            return Err(Error::Unsupported);
        }
        let (_, read_divider) = self.dispclk_dividers()?;
        // linux-lit: 0x7f=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_WDIVIDER_MASK
        self.update(DENTIST_DISPCLK_CNTL, 0x7f, read_divider)
    }

    async fn dentist(&mut self, disp: u8, dpp: u8) -> Result<(), Error> {
        if !self.profile.is_dcn30() {
            return Err(Error::Unsupported);
        }
        if !(8..=127).contains(&disp) || !(8..=127).contains(&dpp) {
            return Err(Error::Invalid);
        }
        // dcn20_update_clocks_update_dentist. The caller has retired every
        // stream, so the DID127 FIFO add/drop-pixel loops have no consumers.
        // These are requests, not ordinary readback registers: wait for both
        // the completion bit and the actual DISP divider to settle.
        for (mask, value, done, timeout_us, interval_us) in [
            // linux-lit: 0x7f=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_WDIVIDER_MASK
            // linux-lit: 19=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_CHG_DONE__SHIFT
            (0x7f, u32::from(disp), 1 << 19, 100_000, 50),
            // linux-lit: 0x7f000000=DENTIST_DISPCLK_CNTL__DENTIST_DPPCLK_WDIVIDER_MASK
            // linux-lit: 24=DENTIST_DISPCLK_CNTL__DENTIST_DPPCLK_WDIVIDER__SHIFT
            // linux-lit: 20=DENTIST_DISPCLK_CNTL__DENTIST_DPPCLK_CHG_DONE__SHIFT
            (0x7f00_0000, u32::from(dpp) << 24, 1 << 20, 500, 5),
        ] {
            self.update(DENTIST_DISPCLK_CNTL, mask, value)?;
            let deadline = narf_time::Deadline::after_us(timeout_us);
            #[cfg(feature = "kernel-test")]
            let mut polls = self.io.wait_poll_limit();
            loop {
                let reg = self.access(|io| io.read(DENTIST_DISPCLK_CNTL))?;
                if reg == u32::MAX {
                    return Err(Error::DeviceGone);
                }
                // linux-lit: 19=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_CHG_DONE__SHIFT
                // linux-lit: 8=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_RDIVIDER__SHIFT
                // linux-lit: 0x7f=DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_RDIVIDER_MASK >> DENTIST_DISPCLK_CNTL__DENTIST_DISPCLK_RDIVIDER__SHIFT
                if reg & done != 0 && (done != 1 << 19 || (reg >> 8) & 0x7f == u32::from(disp)) {
                    break;
                }
                #[cfg(feature = "kernel-test")]
                if let Some(left) = &mut polls {
                    if *left == 0 {
                        return Err(Error::Timeout);
                    }
                    *left -= 1;
                    narf_scheduler::yield_now().await;
                    continue;
                }
                if deadline.expired() {
                    return Err(Error::Timeout);
                }
                narf_time::SleepUntil::new(narf_time::Deadline::after_us(interval_us).as_instant())
                    .await;
            }
        }
        Ok(())
    }
}

/// The sole owner of the DCN314/DCN315 clock generator. Holding it does not grant the
/// display clock mailbox: the global DISPCLK/DPPCLK still belong to
/// [`crate::amdgpu_dcn_clk::ClockManager`], and this only divides them.
#[derive(Debug)]
pub struct Dccg(Engine<Mmio>);
impl Dccg {
    /// # Safety
    /// Caller exclusively owns the DCCG register bank for this object's
    /// lifetime, holds matching PCI authority and a permanent register mapping,
    /// and must not let another client reprogram the same dividers.
    pub unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        let base = profile.bank(gpu, 1, LAST_REG)?; // linux-lit: 1=mmDENTIST_DISPCLK_CNTL_BASE_IDX
                                                    // linux-ctx: reset
        Ok(Self(Engine {
            io: Mmio {
                regs: crate::amdgpu_reg_window::Window::new(gpu.regs),
                base,
            },
            authority,
            reference_dppclk_khz: 0,
            profile,
        }))
    }
    /// Whether this DCCG has the OTG K1/K2 pixel rate dividers. Linux skips
    /// `set_pixel_rate_div` where `dccg->funcs` has none — dccg31 (DCN 3.1.5).
    pub fn has_pixel_rate_div(&self) -> bool {
        self.0.profile.is_dcn314()
    }
    pub fn set_pixel_rate_div(&mut self, otg: u8, k1: Divider, k2: Divider) -> Result<(), Error> {
        self.0.set_pixel_rate_div(otg, k1, k2)
    }
    pub fn set_dp_stream_clock(
        &mut self,
        dpia: u8,
        otg: u8,
        source: StreamClock,
    ) -> Result<(), Error> {
        self.0.set_dp_stream_clock(dpia, otg, source)
    }
    /// Clock OTG `otg` for a DisplayPort 8b/10b stream of `pixel_khz` from the
    /// DP DTO against `dprefclk_khz` (see the engine's `set_dp_dto`).
    pub fn set_dp_dto(&mut self, otg: u8, pixel_khz: u32, dprefclk_khz: u32) -> Result<(), Error> {
        self.0.set_dp_dto(otg, pixel_khz, dprefclk_khz)
    }
    /// The ratio a DP DTO had before a sleep, so that the pixel clock is the
    /// same to the last bit.
    pub(crate) fn restore_dp_dto(&mut self, otg: u8, phase: u32, modulo: u32) -> Result<(), Error> {
        self.0.write_dp_dto(otg, phase, modulo)
    }
    /// The DISPCLK divider DENTIST has applied, and the one requested.
    pub fn dispclk_dividers(&mut self) -> Result<(u32, u32), Error> {
        self.0.dispclk_dividers()
    }
    /// `dccg314_trigger_dio_fifo_resync`: copy the divider DENTIST is really
    /// running into the request field so the DIO FIFOs restart against it.
    pub fn resync_dio_fifo(&mut self) -> Result<(), Error> {
        self.0.resync_dio_fifo()
    }
    /// Record the global DPPCLK the per-pipe dividers are taken against. The
    /// clock manager supplies it; a divider programmed against a stale
    /// reference would run its pipe at the wrong rate.
    pub fn set_reference_dppclk(&mut self, global_dppclk_khz: u32) {
        self.0.reference_dppclk_khz = global_dppclk_khz;
    }
    pub fn update_dpp_dto(&mut self, pipe: u8, requested_khz: u32) -> Result<(), Error> {
        self.0.dpp_dto(pipe, requested_khz)
    }
    /// Call before a clock consumer can program this pipe. Strix must wait
    /// for its root clock to ramp; older DCNs require no preparation.
    pub async fn prepare_dpp(&mut self, pipe: u8) -> Result<(), Error> {
        self.0.prepare_dpp(pipe).await
    }
    /// Called only by the Navi22 clock owner after checking all six OTGs and
    /// stream encoders are idle. Its persistent InFlight state excludes a
    /// second operation if this future is cancelled during a divider change.
    pub(crate) async fn navi22_dentist(&mut self, disp: u8, dpp: u8) -> Result<(), Error> {
        self.0.dentist(disp, dpp).await
    }
}

/// One active pipe driven at the full global DPPCLK, with the firmware
/// notification the clock manager owes DMCUB left to the loader.
#[derive(Debug)]
pub struct SinglePipe<'a> {
    pub dccg: &'a mut Dccg,
    pub pipe: u8,
}
impl Consumers for SinglePipe<'_> {
    fn dpp_dto(&mut self, global_dppclk_khz: u32) -> Result<(), Error> {
        self.dccg.set_reference_dppclk(global_dppclk_khz);
        self.dccg.update_dpp_dto(self.pipe, global_dppclk_khz)
    }
    fn notify(&mut self, _: Clocks) -> impl Future<Output = Result<(), Error>> + Send {
        // The DMCUB clock notification needs the firmware mailbox, which this
        // module does not own. The loader sends it.
        core::future::ready(Ok(()))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcn_dccg_tests.rs"]
mod tests;
