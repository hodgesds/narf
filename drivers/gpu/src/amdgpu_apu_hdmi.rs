// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! AMD APU HDMI TMDS output. The plane and bandwidth calculation
//! remain the APU pipeline's; this owner supplies native DDC, the PHY PLL,
//! DIG/VPG and VBIOS transmitter operations. Linux references:
//! dcn315_resource.c, dcn31_hwseq.c, dce_clock_source.c::dcn31_program_pix_clk,
//! dcn30_dio_stream_encoder.c and link_dpms.c::enable_link_hdmi.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn30_hdmi::{self as hdmi, DigMode, Hdmi},
    amdgpu_dcn30_takeover::{IpRequest, Regs},
    amdgpu_dcn_inventory::{self as inventory, Path},
    amdgpu_dcn_profile::Profile,
    amdgpu_dml::Timing,
    amdgpu_navi22_bios::{
        self as bios, PixelClock, Tables, Transmitter, TransmitterAction, TransmitterMode,
    },
    amdgpu_navi22_display::{Connector, Display, DisplayAux},
    amdgpu_navi22_modeset::Error,
    amdgpu_reg_window::Window,
};
use alloc::{rc::Rc, sync::Arc, vec::Vec};
use core::cell::RefCell;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};
use narf_lib::mutex::SharedMutex;

pub(crate) type Detection = Arc<SharedMutex<Display>>;

/// Construct once, before any native HDMI transfer. The platform serializes
/// this owner with DMUB, whose scanner excludes every board HDMI pad.
///
/// # Safety
/// The platform exclusively owns this GPU and its permanent mappings.
pub(crate) unsafe fn detector(
    gpu: &AmdGpu,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<Detection, Error> {
    let bios = gpu.vbios.as_ref().ok_or(Error::Unsupported)?.bytes();
    let paths = inventory::display_paths(gpu, bios).map_err(Error::Inventory)?;
    let crystal = inventory::dchub_refclk_khz(bios).map_err(Error::Inventory)?;
    // SAFETY: the platform owns the engine; the constructor checks all routes
    // before restricting its accesses to HDMI pads and their HPD blocks.
    let display =
        unsafe { Display::apu_hdmi(gpu, cap, &paths, crystal) }.map_err(|_| Error::Unsupported)?;
    Ok(Arc::new(SharedMutex::new(display)))
}

/// Native AUX must not drive a pad wired to an HDMI sink, even if the topology
/// is ambiguous and the HDMI detector itself consequently refuses it.
pub(crate) fn hdmi_pads(paths: &[Path]) -> u8 {
    paths
        .iter()
        .filter(|p| p.connector == inventory::Connector::HdmiTypeA)
        .filter_map(|p| p.aux)
        .filter(|&line| line < 8)
        .fold(0, |mask, line| mask | 1 << line)
}

/// RGB8 TMDS only: no FRL, deep colour or chroma subsampling in the APU plane
/// path. The common EDID/SCDC code still admits HDMI 2.0 scrambling up to the
/// board/sink ceiling; a 4:2:0-only mode is refused, never sent as RGB.
pub(crate) fn mode(edid: &[u8], timing: &Timing, hdmi6g: bool) -> Option<hdmi::Stream> {
    hdmi::stream_with_settings(
        edid,
        timing,
        hdmi::OutputSettings {
            color_format: crate::amdgpu_hdr::ColorFormat::Rgb,
            colorspace: 0,
            max_bpc: 8,
            hdr: None,
        },
        false,
        hdmi::Limits {
            hdmi6g,
            ..hdmi::Limits::DEFAULT
        },
    )
    .filter(|stream| stream.avi.is_some() && stream.format == hdmi::Format::RGB8)
}

/// The board's encoder ceiling is needed before retiring an inherited stream.
pub(crate) fn hdmi6g(bios: &[u8], transmitter: u8) -> bool {
    !matches!(inventory::encoder_caps(bios, transmitter),
        Ok(Some(caps)) if caps & inventory::ENCODER_CAP_HDMI6GBPS_EN == 0)
}

// dcn_3_1_5_offset.h/sh_mask.h. DCN315 has four OTGs and five combo PLLs.
const PIXEL_RATE: u64 = 0x80; // regOTG0_PIXEL_RATE_CNTL, bank 1
const PHYPLL_RATE: u64 = 0x83; // regOTG0_PHYPLL_PIXEL_RATE_CNTL, bank 1
const PLL_RESYNC: [u64; 5] = [0x40, 0x41, 0x42, 0x43, 0x4c];
const OPTC_CLOCK: u64 = 0x1acf;
const DOMAIN_CONFIG: u64 = 0x80;
const HUBP_CLOCK: u64 = 0x5f4;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    profile: Profile,
    pub(crate) otg_control: u64,
    otg_clock: u64,
    ip_request: u64,
    dto_mask: u32,
    plls: u8,
}
impl Layout {
    pub(crate) fn new(profile: Profile) -> Result<Self, Error> {
        let (otg_control, otg_clock, ip_request, dto_mask, plls) = match profile {
            Profile::Dcn21 => (0x1b41, 0x1b86, 0xb2, 0x10, 5),
            Profile::Dcn312 | Profile::Dcn315 => (0x1b41, 0x1b86, 0x93, 0x1000, 5),
            Profile::Dcn314 => (0x1b41, 0x1b85, 0x95, 0x3000, 5),
            Profile::Dcn35 => (0x1b43, 0x1b84, 0xa0, 0x3000, 4),
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            profile,
            otg_control,
            otg_clock,
            ip_request,
            dto_mask,
            plls,
        })
    }
}

/// Reserve a PLL without disturbing a firmware stream. A live pipe with an
/// unrecognized source is refused, rather than guessing which PLL it uses.
fn free_pll(layout: Layout, pipes: &[(u32, u32, u32); 4]) -> Result<u8, Error> {
    let mut used = 0u8;
    for &(control, rate, source) in pipes {
        if [control, rate, source].contains(&u32::MAX) {
            return Err(Error::Busy);
        }
        if control & 1 != 0 && layout.dto_mask == 0x3000 && rate & layout.dto_mask == 0x3000 {
            return Err(Error::Busy);
        }
        if control & 1 != 0 && rate & layout.dto_mask == 0 {
            if source & 0x10 != 0 || source & 7 >= u32::from(layout.plls) {
                return Err(Error::Busy);
            }
            used |= 1 << (source & 7);
        }
    }
    (0..layout.plls)
        .find(|pll| used & (1 << pll) == 0)
        .ok_or(Error::Busy)
}

#[derive(Debug)]
pub(crate) struct Output {
    regs: Regs,
    mapping: narf_bus::MmioRegion,
    dcn1: u64,
    dcn2: u64,
    layout: Layout,
    bios: Vec<u8>,
    dig: Hdmi,
    pipe: u8,
    frontend: u8,
    pll: u8,
    connector: Connector,
    detector: Detection,
    index: usize,
    selected: Option<hdmi::Stream>,
    touched: bool,
}
impl Output {
    /// # Safety
    /// The platform owns the idle pipe/frontend/backend and serializes all
    /// display programming. `detector` is its sole native HDMI DDC owner.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pipe: u8,
        frontend: u8,
        connector: Connector,
        detector: Detection,
        index: usize,
    ) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        let layout = Layout::new(profile)?;
        if pipe >= profile.pipes() || frontend >= profile.streams() {
            return Err(Error::Unsupported);
        }
        let dcn1 = profile.bank(gpu, 1, 0x8f)?;
        let dcn2 = profile.bank(gpu, 2, 0x28ff)?;
        let mut regs = Regs {
            window: Window::new(gpu.regs),
            authority,
        };
        let mut pipes = [(0, 0, 0); 4];
        for (i, state) in pipes.iter_mut().enumerate() {
            *state = (
                regs.read(dcn2 + (layout.otg_control + i as u64 * 0x80) * 4)?,
                regs.read(dcn1 + (PIXEL_RATE + i as u64 * 4) * 4)?,
                regs.read(dcn1 + (PHYPLL_RATE + i as u64 * 4) * 4)?,
            );
        }
        if pipes[usize::from(pipe)].0 & 1 != 0 {
            return Err(Error::Busy);
        }
        let pll = free_pll(layout, &pipes)?;
        for backend in 0..profile.streams() {
            // DIGn_DIG_BE_EN_CNTL / DIGn_DIG_BE_CNTL: only a lit backend
            // consumes its one-hot frontend selection.
            let (control, enable) = hdmi::backend_registers(profile, backend);
            if regs.read(dcn2 + enable * 4)? & 1 != 0
                && regs.read(dcn2 + control * 4)? & (1 << (8 + frontend)) != 0
            {
                return Err(Error::Busy);
            }
        }
        // SAFETY: validated APU profile and exclusively owned idle DIGs.
        let mut dig = unsafe { Hdmi::new(gpu, authority, frontend, connector.path.transmitter) }?;
        dig.check_idle()?;
        let bios = gpu
            .vbios
            .as_ref()
            .ok_or(Error::Unsupported)?
            .bytes()
            .to_vec();
        Ok(Self {
            regs,
            mapping: gpu.regs,
            dcn1,
            dcn2,
            layout,
            bios,
            dig,
            pipe,
            frontend,
            pll,
            connector,
            detector,
            index,
            selected: None,
            touched: false,
        })
    }
    pub(crate) fn select(&mut self, stream: hdmi::Stream) {
        self.selected = Some(stream);
    }
    pub(crate) fn hdmi6g(&self) -> bool {
        hdmi6g(&self.bios, self.connector.path.transmitter)
    }
    fn bus(&self) -> Rc<RefCell<bios::Mmio>> {
        // SAFETY: this owner's lifetime retains the bounded mapping and cap.
        Rc::new(RefCell::new(unsafe {
            bios::Mmio::new(self.mapping, self.regs.authority)
        }))
    }
    pub(crate) async fn prepare(&mut self, timing: &Timing) -> Result<(), Error> {
        let stream = self.selected.ok_or(Error::NoMode)?;
        if stream.pixel_khz != timing.pixel_clock_khz {
            return Err(Error::Invalid);
        }
        self.touched = true;
        let pipe = u64::from(self.pipe);
        // DCN21 separates HUBP and DPP; DCN31/35 group them per pipe.
        let mut request = IpRequest::acquire(self.regs, self.dcn2 + self.layout.ip_request * 4)?;
        let domains = if self.layout.profile == Profile::Dcn21 {
            (2 * pipe)..(2 * pipe + 2)
        } else {
            pipe..pipe + 1
        };
        for domain in domains {
            let config = self.dcn2 + (DOMAIN_CONFIG + 2 * domain) * 4;
            self.regs.update(config, 0x100, 0)?;
            if !self
                .regs
                .wait(config + 4, 0xc000_0000, 0, 1, 10_000)
                .await?
            {
                return Err(Error::Block(crate::amdgpu_dcn_clk::Error::Timeout));
            }
        }
        request.release()?;
        self.regs
            .update(self.dcn2 + (HUBP_CLOCK + pipe * 0xdc) * 4, 1, 1)?;
        for (reg, mask, on) in [
            (OPTC_CLOCK + pipe * 0x10, 3, 4),
            (self.layout.otg_clock + pipe * 0x80, 3, 0x100),
        ] {
            let addr = self.dcn2 + reg * 4;
            self.regs.update(addr, mask, mask)?;
            if !self.regs.wait(addr, on, on, 1, 1000).await? {
                return Err(Error::Block(crate::amdgpu_dcn_clk::Error::Timeout));
            }
        }
        // dcn31_program_pix_clk selects PHYPLL instead of the DP DTO.
        self.regs.update(
            self.dcn1 + (PIXEL_RATE + pipe * 4) * 4,
            self.layout.dto_mask,
            0,
        )?;
        let tables = Tables::new(&self.bios)?;
        tables.power_down_pixel_clock(self.bus(), self.pll)?;
        tables.set_pixel_clock(
            self.bus(),
            &PixelClock {
                otg: self.pipe,
                pll: self.pll,
                transmitter: self.connector.path.transmitter,
                pixel_100hz: timing
                    .pixel_clock_khz
                    .checked_mul(10)
                    .ok_or(Error::Invalid)?,
                deep_color: 0,
            },
        )?;
        // dce110_crtc_switch_to_clk_src: explicitly bind this OTG to the
        // allocated combo PHYPLL; an ATOM table need not perform that mux.
        self.regs.update(
            self.dcn1 + (PHYPLL_RATE + pipe * 4) * 4,
            0x17,
            u32::from(self.pll),
        )?;
        self.regs
            .update(self.dcn1 + PLL_RESYNC[usize::from(self.pll)] * 4, 0x30, 0)?;
        self.dig.connect_to_otg(self.pipe)?;
        Ok(())
    }
    pub(crate) async fn enable(&mut self) -> Result<(), Error> {
        let stream = self.selected.ok_or(Error::NoMode)?;
        let tables = Tables::new(&self.bios)?;
        self.dig.setup(DigMode::Hdmi)?;
        self.dig.setup_stereo_sync(self.pipe)?;
        tables.hdmi_stream_setup(self.bus(), self.frontend, stream.character_khz)?;
        self.dig.hdmi_stream_attribute(&stream)?;
        self.dig.enable_fifo().await?;
        self.dig.retire_reset_clock_pattern()?;
        self.dig.hdmi_info_packets(&stream).await?;
        let mut display = self.detector.lock().await;
        let mut aux = DisplayAux {
            display: &mut display,
            index: self.index,
        };
        hdmi::write_scdc_data(&mut aux, &stream).await?;
        self.dig.connect_be_to_fe(true)?;
        tables.transmitter(
            self.bus(),
            &Transmitter {
                action: TransmitterAction::Enable,
                transmitter: self.connector.path.transmitter,
                mode: TransmitterMode::Hdmi,
                lanes: 4,
                hpd: self.connector.hpd,
                connector: 0,
                symbol_khz: stream.character_khz,
            },
        )?;
        self.dig.enable_fifo().await?;
        self.dig.retire_reset_clock_pattern()?;
        self.dig.setup(DigMode::Hdmi)?;
        self.dig.connect_be_to_fe(true)?;
        self.dig.hdmi_info_packets(&stream).await?;
        self.dig.set_avmute(false)?;
        Ok(())
    }
    pub(crate) async fn disable(&mut self) -> Result<(), Error> {
        if !self.touched {
            return Ok(());
        }
        // Keep going after errors, but report the first. The platform retains
        // the pipe and scanout if any shutdown step fails.
        let mut first = Ok(());
        let mut record = |r: Result<(), Error>| {
            if first.is_ok() {
                first = r;
            }
        };
        record(self.dig.set_avmute(true).map_err(Error::Hdmi));
        record(self.dig.stop_info_packets().map_err(Error::Hdmi));
        let tables = Tables::new(&self.bios)?;
        record(
            tables
                .transmitter(
                    self.bus(),
                    &Transmitter {
                        action: TransmitterAction::Disable,
                        transmitter: self.connector.path.transmitter,
                        mode: TransmitterMode::Hdmi,
                        lanes: 0,
                        hpd: self.connector.hpd,
                        connector: self.connector.object_id(),
                        symbol_khz: 0,
                    },
                )
                .map_err(Error::Bios),
        );
        record(self.dig.disable_fifo().map_err(Error::Hdmi));
        record(self.dig.connect_be_to_fe(false).map_err(Error::Hdmi));
        if let Some(stream) = self.selected {
            let mut display = self.detector.lock().await;
            let mut aux = DisplayAux {
                display: &mut display,
                index: self.index,
            };
            hdmi::write_scdc_legacy(&mut aux, stream.scdc).await;
        }
        first
    }
    pub(crate) fn stop_clock(&mut self) -> Result<(), Error> {
        if !self.touched {
            return Ok(());
        }
        Tables::new(&self.bios)?.power_down_pixel_clock(self.bus(), self.pll)?;
        // Keep the touched latch: an earlier teardown step may have failed.
        // A retry must still disable the backend even after its PLL is down.
        Ok(())
    }
}

/// Capture before graphics can enter GFXOFF. Later modesets use this snapshot
/// (or the graphics boot topology) instead of reading powered-down GC registers.
/// # Safety
/// Exclusive boot owner, matching authority and permanent device mapping.
pub(crate) unsafe fn gb_addr_config(
    gpu: &AmdGpu,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<u32, Error> {
    use crate::amdgpu_discovery::{find_ip, HW_ID_GC};
    let profile = Profile::resolve(gpu)?;
    if !profile.is_apu() {
        return Err(Error::Unsupported);
    }
    let gc = find_ip(&gpu.ip_blocks, HW_ID_GC, 0).ok_or(Error::Unsupported)?;
    let reg = match (profile, gc.major) {
        (Profile::Dcn21, 9) => 0x063e,
        (Profile::Dcn312 | Profile::Dcn315, 10) | (Profile::Dcn314 | Profile::Dcn35, 11) => 0x13de,
        _ => return Err(Error::Unsupported),
    };
    let base =
        crate::amdgpu_psp_ring::bank(gpu, HW_ID_GC, &[(gc.major, gc.minor, gc.revision)], 0, reg)
            .map_err(|_| Error::Unsupported)?;
    let mut regs = Regs {
        window: Window::new(gpu.regs),
        authority: cap,
    };
    let value = regs.read(base + u64::from(reg) * 4)?;
    if value == 0 || value == u32::MAX {
        return Err(Error::Unsupported);
    }
    Ok(value)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_apu_hdmi_tests.rs"]
mod tests;
