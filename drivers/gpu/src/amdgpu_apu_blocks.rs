// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generation dispatch for the APU display clock and memory-buffer owners.
//! The pipeline keeps one sequence; each owner implements its actual protocol.
use crate::{
    amdgpu::AmdGpu, amdgpu_dcn_clk as clk, amdgpu_dcn_hubbub as hub, amdgpu_dcn_profile::Profile,
    amdgpu_vram::Pool,
};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};

#[derive(Debug)]
pub(crate) enum Clocks {
    Dcn21(crate::amdgpu_dcn21_hdmi::ClockManager),
    Dcn31(clk::ClockManager),
    Dcn35(crate::amdgpu_dcn35_clk::ClockManager),
}
impl Clocks {
    /// # Safety
    /// Same exclusive mailbox, mappings and pool ownership as the selected owner.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        cap: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, clk::Error> {
        // SAFETY: generation dispatch preserves the caller's ownership contract.
        unsafe {
            Ok(match Profile::resolve(gpu)? {
                Profile::Dcn21 => {
                    Self::Dcn21(crate::amdgpu_dcn21_hdmi::ClockManager::new(gpu, cap, pool)?)
                }
                Profile::Dcn312 | Profile::Dcn314 | Profile::Dcn315 => {
                    Self::Dcn31(clk::ClockManager::new(gpu, cap, pool)?)
                }
                Profile::Dcn35 => {
                    Self::Dcn35(crate::amdgpu_dcn35_clk::ClockManager::new(gpu, cap, pool)?)
                }
                _ => return Err(clk::Error::Unsupported),
            })
        }
    }
    pub(crate) async fn start(&mut self) -> Result<clk::Levels, clk::Error> {
        match self {
            Self::Dcn21(c) => c.start().await,
            Self::Dcn31(c) => c.start().await,
            Self::Dcn35(c) => c.start().await,
        }
    }
    pub(crate) fn levels(&self) -> Option<clk::Levels> {
        match self {
            Self::Dcn21(c) => c.levels(),
            Self::Dcn31(c) => c.levels(),
            Self::Dcn35(c) => c.levels(),
        }
    }
    pub(crate) fn dprefclk_khz(&self) -> u32 {
        match self {
            Self::Dcn21(c) => c.dprefclk_khz(),
            Self::Dcn31(c) => c.dprefclk_khz(),
            Self::Dcn35(c) => c.dprefclk_khz(),
        }
    }
    pub(crate) fn set_pstate_support(&mut self, supported: bool) {
        match self {
            Self::Dcn21(c) => c.set_pstate_support(supported),
            Self::Dcn31(c) => c.set_pstate_support(supported),
            Self::Dcn35(c) => c.set_pstate_support(supported),
        }
    }
    pub(crate) async fn update(
        &mut self,
        requested: clk::Clocks,
        safe_to_lower: bool,
        consumers: &mut impl clk::Consumers,
    ) -> Result<clk::Clocks, clk::Error> {
        match self {
            Self::Dcn21(c) => c.update(requested, safe_to_lower, consumers).await,
            Self::Dcn31(c) => c.update(requested, safe_to_lower, consumers).await,
            Self::Dcn35(c) => c.update(requested, safe_to_lower, consumers).await,
        }
    }
    pub(crate) async fn enter_low_power(&mut self) -> Result<clk::Clocks, clk::Error> {
        match self {
            Self::Dcn31(c) => c.enter_low_power().await,
            Self::Dcn21(_) | Self::Dcn35(_) => Err(clk::Error::Unsupported),
        }
    }
    pub(crate) async fn leave_low_power(&mut self) -> Result<(), clk::Error> {
        match self {
            Self::Dcn31(c) => c.leave_low_power().await,
            Self::Dcn21(_) | Self::Dcn35(_) => Err(clk::Error::Unsupported),
        }
    }
    pub(crate) async fn enter_mission_mode(&mut self) -> Result<(), clk::Error> {
        match self {
            Self::Dcn21(c) => c.enter_mission_mode().await,
            Self::Dcn31(c) => c.enter_mission_mode().await,
            Self::Dcn35(c) => c.enter_mission_mode().await,
        }
    }
}

#[derive(Debug)]
pub(crate) enum Hubbub {
    Dcn21(crate::amdgpu_dcn21_hdmi::Hubbub),
    Dcn3(hub::Hubbub),
}
impl Hubbub {
    /// # Safety
    /// Caller exclusively owns the hub arbiter and modifies only its own pipe.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        cap: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, clk::Error> {
        // SAFETY: forwarded to the exact generation's owner.
        unsafe {
            Ok(if Profile::resolve(gpu)? == Profile::Dcn21 {
                Self::Dcn21(crate::amdgpu_dcn21_hdmi::Hubbub::new(gpu, cap)?)
            } else {
                Self::Dcn3(hub::Hubbub::new(gpu, cap)?)
            })
        }
    }
    pub(crate) fn plan(
        &mut self,
        pipe: u8,
        width: u32,
        pixel_khz: u32,
        max_disp_khz: u32,
    ) -> Result<hub::Plan, clk::Error> {
        match self {
            Self::Dcn21(h) => h.plan(pipe, width, pixel_khz, max_disp_khz),
            Self::Dcn3(h) => h.plan(pipe, width, pixel_khz, max_disp_khz),
        }
    }
    pub(crate) fn others_live(&mut self, pipe: u8) -> Result<bool, clk::Error> {
        match self {
            Self::Dcn21(h) => h.others_live(pipe),
            Self::Dcn3(h) => h.others_live(pipe),
        }
    }
    pub(crate) fn program_det_size(&mut self, pipe: u8, kbytes: u32) -> Result<(), clk::Error> {
        match self {
            Self::Dcn21(h) => h.program_det_size(pipe, kbytes),
            Self::Dcn3(h) => h.program_det_size(pipe, kbytes),
        }
    }
    pub(crate) async fn wait_for_det_apply(&mut self, pipe: u8) -> Result<(), clk::Error> {
        match self {
            Self::Dcn21(h) => h.wait_for_det_apply(pipe).await,
            Self::Dcn3(h) => h.wait_for_det_apply(pipe).await,
        }
    }
    pub(crate) async fn program_compbuf_size(
        &mut self,
        kbytes: u32,
        safe_to_increase: bool,
    ) -> Result<(), clk::Error> {
        match self {
            Self::Dcn21(h) => h.program_compbuf_size(kbytes, safe_to_increase).await,
            Self::Dcn3(h) => h.program_compbuf_size(kbytes, safe_to_increase).await,
        }
    }
    pub(crate) fn program_watermarks(
        &mut self,
        wm: &hub::Watermarks,
        refclk_mhz: u32,
        mode: hub::Mode,
    ) -> Result<(), clk::Error> {
        match self {
            Self::Dcn21(h) => h.program_watermarks(wm, refclk_mhz, mode),
            Self::Dcn3(h) => h.program_watermarks(wm, refclk_mhz, mode),
        }
    }
}
