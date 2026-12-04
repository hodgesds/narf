// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retire one firmware HDMI stream before native APU modesetting.
//!
//! This is deliberately narrower than the global DCN30 GOP reset: only a
//! validated, unshared HDMI route is touched, and no PLL or power domain is
//! stopped. A single ODM segment with at most one MPCC plane is supported;
//! combined ODM and overlay trees are refused before writes. The boot GOP
//! allocation remains reserved even after success, and on failure the caller
//! must abandon the new modeset. This module never owns or frees scanout memory.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_apu_hdmi::Layout,
    amdgpu_dcn30_hdmi::{self as hdmi, DigMode, Hdmi},
    amdgpu_dcn30_takeover::Regs,
    amdgpu_dcn_clk::Error as BlockError,
    amdgpu_dcn_hubp::Hubp,
    amdgpu_dcn_inventory,
    amdgpu_dcn_otg::Otg,
    amdgpu_dcn_plane::{Mpc, Opp},
    amdgpu_dcn_profile::Profile,
    amdgpu_navi22_bios::{self as bios, Tables, Transmitter, TransmitterAction, TransmitterMode},
    amdgpu_navi22_display::{Connector, Signal},
    amdgpu_navi22_modeset::Error,
    amdgpu_reg_window::Window,
};
use alloc::{rc::Rc, vec::Vec};
use core::cell::RefCell;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};

// Logical DCN30 address, translated by the same mapper as the HDMI owner.
const DIG_FE_CNTL: u64 = 0x208b;
// Verified in dcn_2_1_0/3_1_2/3_1_4/3_1_5/3_5_0_offset.h/sh_mask.h.
const ODM_SOURCE: u64 = 0x1acb;
const HUBP_CONTROL: u64 = 0x5f3;
const HUBP_CLOCK: u64 = 0x5f4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlaneRoute {
    mpcc: u8,
    hubp: u8,
    clocked: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    frontend: u8,
    pipe: u8,
    /// None means OTG_MASTER_EN was already clear; gated plane registers
    /// must not be accessed or polled in that case.
    opp: Option<u8>,
    plane: Option<PlaneRoute>,
}

/// The first three MPCC registers and MPC_OUT mux have these layouts in the
/// five generation headers above. DCN21's MPC is in bank 2; later MPCs use 3.
fn mpc_layout(profile: Profile) -> (u8, u64, u64, u64) {
    match profile {
        Profile::Dcn21 => (2, 0x1271, 0x1b, 0x1385),
        Profile::Dcn35 => (3, 0, 0x15, 0x3d8),
        _ => (3, 0, 0x20, 0x580),
    }
}

/// Read-only admission, shared by the hardware capture and register models.
/// `read` takes a DCN bank index and a dword offset; all ones never means idle.
fn capture_route(
    profile: Profile,
    backend: u8,
    mut read: impl FnMut(u8, u64) -> Result<u32, Error>,
) -> Result<Option<Route>, Error> {
    let layout = Layout::new(profile)?;
    if backend >= profile.streams() {
        return Err(Error::Invalid);
    }
    let mut read = |bank, reg| {
        let value = read(bank, reg)?;
        if value == u32::MAX {
            return Err(Error::Block(BlockError::DeviceGone));
        }
        Ok(value)
    };
    let (control, enable) = hdmi::backend_registers(profile, backend);
    if read(2, enable)? & 1 == 0 {
        return Ok(None);
    }
    let be = read(2, control)?;
    // dcn35_link_encoder_setup moves DIG_MODE to DIG_BE_CLK_CNTL, the
    // register immediately before DIG_BE_CNTL in the DCN35 header.
    let mode = if profile == Profile::Dcn35 {
        read(2, control - 1)? & 7
    } else {
        (be >> 16) & 7
    };
    let sources = (be >> 8) & 0x7f;
    if mode != DigMode::Hdmi as u32
        || sources.count_ones() != 1
        || sources >= 1 << profile.streams()
    {
        return Err(Error::Busy);
    }
    let frontend = sources.trailing_zeros() as u8;
    let pipe = (read(2, hdmi::register(profile, DIG_FE_CNTL, frontend))? & 7) as u8;
    if pipe >= profile.pipes() {
        return Err(Error::Busy);
    }
    for other in 0..profile.streams() {
        if other == backend {
            continue;
        }
        let (other_control, other_enable) = hdmi::backend_registers(profile, other);
        if read(2, other_enable)? & 1 == 0 {
            continue;
        }
        let selected = (read(2, other_control)? >> 8) & 0x7f;
        if selected & sources != 0 || selected >= 1 << profile.streams() {
            return Err(Error::Busy);
        }
        // A different frontend can clone this OTG as well. Stopping its
        // timing would otherwise cut an unrelated active DP/HDMI connector.
        for fe in 0..profile.streams() {
            if selected & (1 << fe) != 0
                && read(2, hdmi::register(profile, DIG_FE_CNTL, fe))? & 7 == u32::from(pipe)
            {
                return Err(Error::Busy);
            }
        }
    }
    let mut route = Route {
        frontend,
        pipe,
        opp: None,
        plane: None,
    };
    if read(2, layout.otg_control + u64::from(pipe) * 0x80)? & 1 == 0 {
        return Ok(Some(route));
    }
    let shift = if profile == Profile::Dcn21 { 8 } else { 16 };
    let odm = read(2, ODM_SOURCE + u64::from(pipe) * 0x10)?;
    let opp = ((odm >> shift) & 0xf) as u8;
    if odm & 3 != 0 || opp >= profile.pipes() {
        return Err(Error::Busy);
    }
    for other in 0..profile.pipes() {
        if other == pipe || read(2, layout.otg_control + u64::from(other) * 0x80)? & 1 == 0 {
            continue;
        }
        let source = read(2, ODM_SOURCE + u64::from(other) * 0x10)?;
        let count = match source & 3 {
            0 => 1,
            1 => 2,
            3 if profile != Profile::Dcn21 => 4,
            _ => return Err(Error::Busy),
        };
        for segment in 0..count {
            if (source >> (shift + segment * 4)) & 0xf == u32::from(opp) {
                return Err(Error::Busy);
            }
        }
    }
    route.opp = Some(opp);
    let (bank, first, stride, mux) = mpc_layout(profile);
    let head = (read(bank, mux + u64::from(opp) * 4)? & 0xf) as u8;
    if head == 0xf {
        return Ok(Some(route)); // firmware's pattern-only output
    }
    if head >= profile.pipes() {
        return Err(Error::Busy);
    }
    let mpcc = first + u64::from(head) * stride;
    let hubp = (read(bank, mpcc)? & 0xf) as u8;
    if hubp >= profile.pipes()
        || read(bank, mpcc + 1)? & 0xf != 0xf
        || read(bank, mpcc + 2)? & 0xf != u32::from(opp)
    {
        return Err(Error::Busy);
    }
    // Refuse shared planes even when a firmware clone uses another OPP.
    for other in 0..profile.pipes() {
        if other == head {
            continue;
        }
        let other = first + u64::from(other) * stride;
        if read(bank, other + 2)? & 0xf != 0xf && read(bank, other)? & 0xf == u32::from(hubp) {
            return Err(Error::Busy);
        }
    }
    let clocked = read(2, HUBP_CLOCK + u64::from(hubp) * 0xdc)? & 1 != 0;
    if clocked && (read(2, HUBP_CONTROL + u64::from(hubp) * 0xdc)? >> 4) & 0xf != u32::from(pipe) {
        return Err(Error::Busy);
    }
    route.plane = Some(PlaneRoute {
        mpcc: head,
        hubp,
        clocked,
    });
    Ok(Some(route))
}

#[derive(Debug)]
pub(crate) struct Takeover {
    regs: Regs,
    mapping: MmioRegion,
    bios: Vec<u8>,
    connector: Connector,
    enable: u64,
    dig: Hdmi,
    opp: Option<Opp>,
    hubp: Option<Hubp>,
    mpc: Option<(Mpc, u8)>,
    otg: Option<Otg>,
}

/// Capture an inherited stream without writes. Call only after finding a
/// usable EDID mode, before allocating the new pipe/frontend/PLL.
///
/// # Safety
/// The caller exclusively owns this GPU's display hardware and capability,
/// retains its permanent mapping and GOP reservation, and must serialize
/// capture through retirement with all native modesets, firmware commands and
/// display clients. Console writes to the retained GOP allocation may continue;
/// they do not program display registers or transfer ownership of that memory.
pub(crate) unsafe fn capture(
    gpu: &AmdGpu,
    cap: Cap<BusDeviceCap, Write>,
    connector: Connector,
) -> Result<Option<Takeover>, Error> {
    if connector.signal != Signal::Hdmi
        || connector.path.connector != amdgpu_dcn_inventory::Connector::HdmiTypeA
    {
        return Err(Error::Unsupported);
    }
    let profile = Profile::resolve(gpu)?;
    Layout::new(profile)?;
    let dcn2 = profile.bank(gpu, 2, 0x28ff)?;
    let (mpc_bank, _, _, mux) = mpc_layout(profile);
    let mpc_base = profile.bank(gpu, usize::from(mpc_bank), (mux + 4 * 3) as u32)?;
    let mut regs = Regs {
        window: Window::new(gpu.regs),
        authority: cap,
    };
    let Some(route) = capture_route(profile, connector.path.transmitter, |bank, reg| {
        regs.read(if bank == 2 { dcn2 } else { mpc_base } + reg * 4)
    })?
    else {
        return Ok(None);
    };
    let bytes = gpu.vbios.as_ref().ok_or(Error::Unsupported)?.bytes();
    Tables::new(bytes)?;
    // SAFETY: all constructors are read-only. The validated route and caller's
    // exclusive hardware ownership cover exactly these instances.
    let (dig, opp, hubp, mpc, otg) = unsafe {
        (
            Hdmi::new(gpu, cap, route.frontend, connector.path.transmitter)?,
            route.opp.map(|id| Opp::new(gpu, cap, id)).transpose()?,
            route
                .plane
                .filter(|p| p.clocked)
                .map(|p| Hubp::new(gpu, cap, p.hubp))
                .transpose()?,
            route
                .plane
                .map(|p| Mpc::new(gpu, cap, p.mpcc).map(|mpc| (mpc, route.opp.unwrap())))
                .transpose()?,
            route
                .opp
                .map(|_| Otg::new(gpu, cap, route.pipe))
                .transpose()?,
        )
    };
    Ok(Some(Takeover {
        regs,
        mapping: gpu.regs,
        bios: bytes.to_vec(),
        connector,
        enable: dcn2 + hdmi::backend_registers(profile, connector.path.transmitter).1 * 4,
        dig,
        opp,
        hubp,
        mpc,
        otg,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Mute,
    Packets,
    Transmitter,
    Fifo,
    Disconnect,
    BackendIdle,
    BlankOpp,
    DrainHubp,
    ReleasePlane,
    StopOtg,
}
trait Retirement {
    async fn step(&mut self, step: Step) -> Result<(), Error>;
}
/// Continue safe shutdown after a failure, preserving the first error. A
/// failed fetch drain must not be reported as success or detach its plane.
async fn retire_with(owner: &mut impl Retirement, timing_live: bool) -> Result<(), Error> {
    let mut first = Ok(());
    for step in [
        Step::Mute,
        Step::Packets,
        Step::Transmitter,
        Step::Fifo,
        Step::Disconnect,
        Step::BackendIdle,
    ] {
        let result = owner.step(step).await;
        if first.is_ok() {
            first = result;
        }
    }
    if timing_live {
        let result = owner.step(Step::BlankOpp).await;
        if first.is_ok() {
            first = result;
        }
        let result = owner.step(Step::DrainHubp).await;
        let drained = result.is_ok();
        if first.is_ok() {
            first = result;
        }
        if drained {
            let result = owner.step(Step::ReleasePlane).await;
            if first.is_ok() {
                first = result;
            }
        }
        let result = owner.step(Step::StopOtg).await;
        if first.is_ok() {
            first = result;
        }
    }
    first
}
impl Takeover {
    pub(crate) async fn retire(&mut self) -> Result<(), Error> {
        let timing_live = self.otg.is_some();
        retire_with(self, timing_live).await
    }
}
impl Retirement for Takeover {
    async fn step(&mut self, step: Step) -> Result<(), Error> {
        match step {
            Step::Mute => self.dig.set_avmute(true)?,
            Step::Packets => self.dig.stop_info_packets()?,
            Step::Transmitter => {
                // SAFETY: captured permanent map and the matching authority;
                // the caller retains exclusive display programming ownership.
                let bus = Rc::new(RefCell::new(unsafe {
                    bios::Mmio::new(self.mapping, self.regs.authority)
                }));
                Tables::new(&self.bios)?.transmitter(
                    bus,
                    &Transmitter {
                        action: TransmitterAction::Disable,
                        transmitter: self.connector.path.transmitter,
                        mode: TransmitterMode::Hdmi,
                        lanes: 0,
                        hpd: self.connector.hpd,
                        connector: self.connector.object_id(),
                        symbol_khz: 0,
                    },
                )?;
            }
            Step::Fifo => self.dig.disable_fifo()?,
            Step::Disconnect => self.dig.connect_be_to_fe(false)?,
            Step::BackendIdle => {
                if !self.regs.wait(self.enable, 1, 0, 100, 1000).await? {
                    return Err(Error::Block(BlockError::Timeout));
                }
            }
            Step::BlankOpp => {
                if let Some(opp) = &mut self.opp {
                    opp.set_blank(true)?;
                }
            }
            Step::DrainHubp => {
                if let Some(hubp) = &mut self.hubp {
                    hubp.blank_strict().await?;
                }
            }
            Step::ReleasePlane => {
                if let Some((mpc, opp)) = &mut self.mpc {
                    mpc.release(*opp)?;
                }
            }
            Step::StopOtg => {
                if let Some(otg) = &mut self.otg {
                    otg.disable().await?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_apu_hdmi_takeover_tests.rs"]
mod tests;
