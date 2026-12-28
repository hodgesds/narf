// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The panel firmware lit on Phoenix, turned off for s0ix and lit again.
//!
//! The SoC enters S0i3 only with DCN off, and DCN may go off only with every
//! panel dark. Linux turns the panel off with its last mode set
//! (`dcn31_reset_back_end_for_pipe`, `dcn314_update_clocks`) and sets the same
//! mode again after the wake. NARF never set the panel's mode, so it reads the
//! mode back from the running hardware first ([`Panel::read`]).
//!
//! A mode that this driver would not set itself is kept as its registers
//! ([`mode`]). Another output that firmware lit goes off and stays off, and sink
//! discovery finds it after the wake. A panel that stays black after a wake is
//! worse than a sleep that saves less power, so what is unknown ([`Why`]) leaves
//! the panel as it is.
//!
//! The registers firmware set once and no mode set of this driver writes are
//! kept too ([`Image`]). DMCUB restores DCN by itself after S0i3
//! (`dcn31_z10_restore`); what it did not restore is written back.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn_clk::Error as Hardware,
    amdgpu_dcn_display::{Error as Modeset, Pipeline, Platform},
    amdgpu_dcn_inventory::{self as inventory, Connector, Path},
    amdgpu_dcn_profile::Profile,
    amdgpu_dcn_stream::Depth,
    amdgpu_dio::Route,
    amdgpu_dml::Timing,
    amdgpu_dmub_boot::{Error as Firmware, Loader},
    amdgpu_edp,
    amdgpu_phoenix_kms::{self as kms, Inherited},
    amdgpu_vram::Pool,
};
use alloc::{boxed::Box, vec::Vec};
use core::future::Future;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, CapError, CapOp, Write};

#[path = "amdgpu_phoenix_mode.rs"]
mod mode;
use mode::Carrier;

/// A register: its base index (1 to 3) and its dword offset
/// (`dcn_3_1_4_offset.h`).
type Reg = (u8, u32);

const PIPES: u32 = 4;
/// DIG backends, AUX channels and HPD lines.
const LINKS: u32 = 5;
const HUBP_STRIDE: u32 = 0xdc;
const DPP_STRIDE: u32 = 0x16b;
const OPP_STRIDE: u32 = 0x5a;
const OTG_STRIDE: u32 = 0x80;
const ODM_STRIDE: u32 = 0x10;
const DIG_STRIDE: u32 = 0x100;

// Base index 1.
const OTG0_PIXEL_RATE_CNTL: u32 = 0x80;
const DP_DTO0_ENABLE: u32 = 1 << 4;
const DP_DTO0_PHASE: u32 = 0x81;
const DP_DTO0_MODULO: u32 = 0x82;
/// DPREFCLK, which the DP DTO divides.
const DPREFCLK_KHZ: u64 = 600_000;

// Base index 2.
const DOMAIN0_PG_CONFIG: u32 = 0x80;
const DOMAIN16_PG_CONFIG: u32 = 0x89;
/// The power domains: one for each pipe, then one for each DSC.
const DOMAINS: u32 = 2 * PIPES;
const DSC_DOMAIN: u32 = PIPES;
/// DOMAINn_PG_CONFIG. DOMAINn_PG_STATUS follows it.
fn domain(index: u32) -> u32 {
    match index.checked_sub(DSC_DOMAIN) {
        None => DOMAIN0_PG_CONFIG + 2 * index,
        Some(dsc) => DOMAIN16_PG_CONFIG + 2 * dsc,
    }
}
const POWER_FORCEON: u32 = 1;
const POWER_GATE: u32 = 1 << 8;
/// `DOMAIN_PGFSM_PWR_STATUS`: 0 is on, 2 is off.
const PWR_STATUS_SHIFT: u32 = 30;
const DOMAIN_ON: u32 = 0;
const DOMAIN_OFF: u32 = 2;
const DC_IP_REQUEST_CNTL: u32 = 0x95;
const IP_REQUEST_EN: u32 = 1;
const HUBP0_CLK_CNTL: u32 = 0x5f4;
const HUBP_CLOCK_ENABLE: u32 = 1;
const HUBPRET0_CONTROL: u32 = 0x66c;
/// `CROSSBAR_SRC_CB_B` = 2 and `CROSSBAR_SRC_CR_R` = 3, for ARGB8888.
const CROSSBAR_SHIFT: u32 = 20;
const CROSSBAR_ARGB: u32 = 0b1110;
const DPP_TOP0_CONTROL: u32 = 0xcc5;
const DPP_CLOCK_ENABLE: u32 = 1 << 4;
const FMT0_BIT_DEPTH_CONTROL: u32 = 0x1841;
const ODM0_DATA_SOURCE_SELECT: u32 = 0x1acb;
const ODM0_INPUT_CLOCK_CONTROL: u32 = 0x1acf;
/// `OPTC_INPUT_CLK_GATE_DIS` and `OPTC_INPUT_CLK_EN`.
const OPTC_CLOCK: u32 = 3;
const OTG0_H_TOTAL: u32 = 0x1b2a;
const OTG0_H_BLANK: u32 = 0x1b2b;
const OTG0_H_SYNC_A: u32 = 0x1b2c;
const OTG0_H_SYNC_A_CNTL: u32 = 0x1b2d;
const OTG0_H_TIMING_CNTL: u32 = 0x1b2e;
const OTG0_V_TOTAL: u32 = 0x1b2f;
const OTG0_V_TOTAL_CONTROL: u32 = 0x1b33;
const OTG0_V_BLANK: u32 = 0x1b36;
const OTG0_V_SYNC_A: u32 = 0x1b37;
const OTG0_V_SYNC_A_CNTL: u32 = 0x1b38;
const OTG0_CONTROL: u32 = 0x1b41;
const OTG_MASTER_EN: u32 = 1;
const OTG0_INTERLACE_CONTROL: u32 = 0x1b44;
const OTG0_CLOCK_CONTROL: u32 = 0x1b85;
/// `OTG_CLOCK_EN` and `OTG_CLOCK_GATE_DIS`.
const OTG_CLOCK: u32 = 3;
const DIG0_FE_CNTL: u32 = 0x208b;
const DIG0_BE_CNTL: u32 = 0x20b1;
/// `DIG_FE_SOURCE_SELECT`, one bit for each front end.
const FE_SOURCE_SHIFT: u32 = 8;
/// `DIG_MODE`: 0 is DisplayPort SST.
const DIG_MODE: u32 = 7 << 16;
const DIG0_BE_EN_CNTL: u32 = 0x20b2;
const DP0_PIXEL_FORMAT: u32 = 0x2109;
const DP_PIXEL_ENCODING: u32 = 7;
const DP_COMPONENT_DEPTH_SHIFT: u32 = 24;
/// `DP_PIXEL_PER_CYCLE_PROCESSING_MODE`: two pixels in a cycle.
const DP_TWO_PIXELS: u32 = 1 << 30;
const DP0_CONFIG: u32 = 0x210b;
const DP0_VID_STREAM_CNTL: u32 = 0x210c;
const DP0_DSC_CNTL: u32 = 0x2152;

/// The highest register used under each base index.
const LAST: [u32; 3] = [
    0xb6,   // DPPCLK_DTO_CTRL
    0x3139, // DSCC3_DSCC_MEM_POWER_CONTROL
    0x5d4,  // MPC_OUT3_CSC_C33_C34_B
];
const MPC_CLOCK_CONTROL: u32 = 0x500;

/// What firmware sets once for the whole display engine.
const COMMON: &[(u8, &[u32])] = &[
    // DCCG: clock gating, the time bases and the routes of the symbol clocks.
    (
        1,
        &[
            0x48, 0x49, 0x4a, 0x4b, 0x50, 0x65, 0x66, 0x68, 0x69, 0x6f, 0x70, 0x71, 0x74, 0x75,
            0x76, 0x7b, 0x7c, 0x7d, 0x98,
        ],
    ),
    // PHYxSYMCLK_CLOCK_CNTL, HDMISTREAMCLK_CNTL, DCCG_GATE_DISABLE_CNTL3.
    (2, &[0x52, 0x53, 0x54, 0x55, 0x56, 0x59, 0x5a]),
    // DCHUBBUB timer, reset and clocks.
    (2, &[0x524, 0x531, 0x532, 0x533]),
    // DCHUBBUB_SDPIF_CFG0 and 1, then DCN_VM_FB_* and DCN_VM_AGP_*.
    (2, &[0x46f, 0x470, 0x475, 0x476, 0x477, 0x478, 0x479, 0x47a]),
    // COMPBUF_RESERVED_SPACE, DCHUBBUB_DEBUG_CTRL_0, and of DCHUBBUB_ARB_*
    // DF_REQ_OUTSTAND, SAT_LEVEL and DRAM_STATE_CNTL.
    (2, &[0x4c4, 0x4c5, 0x4f9, 0x4fa, 0x4fc]),
    // DCN_VM_FAULT_CNTL and _ADDR.
    (2, &[0x5cb, 0x5cd, 0x5ce]),
    // OPP_TOP_CLK_CONTROL, GSL_SOURCE_SELECT, OPTC_CLOCK_CONTROL and
    // ODM_MEM_PWR_CTRL and 3.
    (2, &[0x1a5e, 0x1e2b, 0x1e2c, 0x1e2d, 0x1e2f]),
    // DIO_MEM_PWR_CTRL and 2, DIO_CLK_CNTL.
    (2, &[0x1ede, 0x1edf, 0x1ee0]),
    (3, &[MPC_CLOCK_CONTROL]),
];
/// The same for a block with several instances. All are under base index 2.
struct Block {
    registers: &'static [u32],
    stride: u32,
    count: u32,
    /// It is in its pipe's power domain, and unreadable while that is off.
    gated: bool,
}
const BLOCKS: &[Block] = &[
    // HUBP: its clock first, address control, the VM aperture, memory power.
    Block {
        registers: &[
            HUBP0_CLK_CNTL,
            0x5e6,
            0x5f7,
            0x635,
            0x636,
            0x643,
            0x65f,
            HUBPRET0_CONTROL,
            0x66d,
        ],
        stride: HUBP_STRIDE,
        count: PIPES,
        gated: true,
    },
    Block {
        registers: &[DPP_TOP0_CONTROL],
        stride: DPP_STRIDE,
        count: PIPES,
        gated: true,
    },
    // FMT with its dither, OPPBUF_CONTROL, OPP_PIPE_CONTROL.
    Block {
        registers: &[
            0x183f,
            0x1840,
            FMT0_BIT_DEPTH_CONTROL,
            0x1842,
            0x1843,
            0x1844,
            0x1845,
            0x1847,
            0x1884,
            0x188c,
        ],
        stride: OPP_STRIDE,
        count: PIPES,
        gated: false,
    },
    // OPTC: clock and data format.
    Block {
        registers: &[ODM0_INPUT_CLOCK_CONTROL, 0x1acc, 0x1acd],
        stride: ODM_STRIDE,
        count: PIPES,
        gated: false,
    },
    // OTG_CLOCK_CONTROL, OTG_DOUBLE_BUFFER_CONTROL, OTG_GLOBAL_CONTROL0 to 3.
    Block {
        registers: &[OTG0_CLOCK_CONTROL, 0x1b5b, 0x1b8f, 0x1b90, 0x1b91, 0x1b92],
        stride: OTG_STRIDE,
        count: PIPES,
        gated: false,
    },
    // DC_HPD_CONTROL, its fast training and its filter.
    Block {
        registers: &[0x1f16, 0x1f17, 0x1f18],
        stride: 8,
        count: LINKS,
        gated: false,
    },
    // AUX_CONTROL and the AUX PHY.
    Block {
        registers: &[0x1f50, 0x1f58, 0x1f59, 0x1f5a, 0x1f5b],
        stride: 0x1c,
        count: LINKS,
        gated: false,
    },
];

/// Why the panel stays as it is in a sleep, or did not light after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// No inherited mode is shown.
    NoMode,
    /// The timing is not a plain progressive one of the console's size.
    Timing,
    /// The pipe combines or compresses, or swaps colors.
    Pipe,
    /// Not one DisplayPort SST link with RGB carries the picture.
    Encoder,
    /// The board's tables do not name this output as a panel with AUX and HPD.
    Board,
    Panel(amdgpu_edp::Unknown),
    Hardware(Hardware),
    Firmware(Firmware),
    Modeset(Modeset),
}
impl From<Hardware> for Why {
    fn from(error: Hardware) -> Self {
        Self::Hardware(error)
    }
}
impl From<Firmware> for Why {
    fn from(error: Firmware) -> Self {
        Self::Firmware(error)
    }
}
impl From<Modeset> for Why {
    fn from(error: Modeset) -> Self {
        Self::Modeset(error)
    }
}

/// A plain mode as the registers of the lit pipe hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lit {
    timing: Timing,
    depth: Depth,
    /// Phase and modulo of the pixel clock's DTO.
    dto: (u32, u32),
}
/// What the panel shows, in the way it will be lit again.
#[derive(Debug)]
enum Shown {
    /// With the mode set of this driver.
    Plain(Lit),
    /// With the registers it ran on.
    Kept(Box<mode::Mode>),
}
/// An output beside the panel that firmware lit.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Other {
    otg: u32,
    pipes: Vec<u32>,
    /// The front end and the back end, unless none carries the picture.
    encoder: Option<(u32, u8)>,
    /// DIG_BE_CNTL.
    control: u32,
}
/// The registers to write back after DCN was off, with their values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Image {
    /// DOMAINn_PG_CONFIG of each pipe and DSC that had power.
    domains: [Option<u32>; DOMAINS as usize],
    common: Vec<(Reg, u32)>,
    blocks: Vec<(Reg, u32)>,
}

trait Io {
    fn read(&mut self, reg: Reg) -> u32;
    fn write(&mut self, reg: Reg, value: u32);
}
#[derive(Debug)]
struct Mmio {
    regs: crate::amdgpu_reg_window::Window,
    bases: [u64; 3],
}
impl Mmio {
    fn offset(&self, (segment, reg): Reg) -> u64 {
        self.bases[usize::from(segment) - 1] + u64::from(reg) * 4
    }
}
impl Io for Mmio {
    fn read(&mut self, reg: Reg) -> u32 {
        // SAFETY: `Registers::new` bounded each bank by `LAST`, and the
        // mapping is permanent.
        unsafe { self.regs.read32(self.offset(reg)) }
    }
    fn write(&mut self, reg: Reg, value: u32) {
        // SAFETY: as above. The panel's owner is the sole writer while the
        // display is suspended.
        unsafe { self.regs.write32(self.offset(reg), value) };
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
struct Registers<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
}
impl Registers<Mmio> {
    /// # Safety
    /// Matching PCI authority and a permanent register mapping. No other owner
    /// writes these registers while a call that writes runs.
    unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Hardware> {
        let profile = Profile::resolve(gpu)?;
        if profile != Profile::Dcn314 {
            return Err(Hardware::Unsupported);
        }
        let bank = |index: usize| profile.bank(gpu, index, LAST[index - 1]);
        Ok(Self {
            io: Mmio {
                regs: crate::amdgpu_reg_window::Window::new(gpu.regs),
                bases: [bank(1)?, bank(2)?, bank(3)?],
            },
            authority,
        })
    }
}
/// `OTG_BUSY`, and how often it is read, 1 ms apart: longer than a frame.
const OTG_BUSY: u32 = 1 << 16;
const OTG_POLLS: u32 = 50;
/// How often a power domain is asked for its state, 1 ms apart. The hardware
/// needs microseconds.
const DOMAIN_POLLS: u32 = 10;
impl<I: Io> Registers<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Hardware> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Hardware::Revoked)
    }
    fn raw(&mut self, reg: Reg) -> Result<u32, Hardware> {
        self.access(|io| io.read(reg))
    }
    /// A register that is never all ones on a device that is there.
    fn read(&mut self, reg: Reg) -> Result<u32, Hardware> {
        match self.raw(reg)? {
            u32::MAX => Err(Hardware::DeviceGone),
            value => Ok(value),
        }
    }
    fn write(&mut self, reg: Reg, value: u32) -> Result<(), Hardware> {
        self.access(|io| io.write(reg, value))
    }
    /// Decode the mode that `carrier` shows, if it is a plain one.
    fn lit(&mut self, carrier: &Carrier, size: (u32, u32)) -> Result<Lit, Why> {
        let pipe = u32::from(carrier.otg);
        let odm = self.read((2, ODM0_DATA_SOURCE_SELECT + pipe * ODM_STRIDE))?;
        let crossbar = self.read((2, HUBPRET0_CONTROL + pipe * HUBP_STRIDE))?;
        // linux: OPTC_NUM_OF_INPUT_SEGMENT and OPTC_SEG0_SRC_SEL
        if odm & 3 != 0
            || (odm >> 16) & 0xf != pipe
            || (crossbar >> CROSSBAR_SHIFT) & 0xf != CROSSBAR_ARGB
        {
            return Err(Why::Pipe);
        }
        let (timing, dto) = self.timing(pipe, size)?;
        let stream = u32::from(carrier.frontend) * DIG_STRIDE;
        let format = self.read((2, DP0_PIXEL_FORMAT + stream))?;
        let depth = match (format >> DP_COMPONENT_DEPTH_SHIFT) & 7 {
            0 => Depth::Bpc6,
            1 => Depth::Bpc8,
            2 => Depth::Bpc10,
            _ => return Err(Why::Encoder),
        };
        if format & (DP_PIXEL_ENCODING | DP_TWO_PIXELS) != 0
            || self.read((2, DP0_DSC_CNTL + stream))? & 1 != 0
        {
            return Err(Why::Encoder);
        }
        Ok(Lit { timing, depth, dto })
    }
    /// What firmware lit beside the panel on `panel`. `own` is the pipe of this
    /// driver's external stream.
    fn others(&mut self, panel: u8, own: Option<u8>) -> Result<Vec<Other>, Why> {
        let mut others = Vec::new();
        for otg in 0..PIPES {
            if otg == u32::from(panel)
                || own.map(u32::from) == Some(otg)
                || self.read((2, OTG0_CONTROL + otg * OTG_STRIDE))? & OTG_MASTER_EN == 0
            {
                continue;
            }
            let mut other = Other {
                otg,
                pipes: self.pipes(otg)?.1,
                encoder: None,
                control: 0,
            };
            for backend in 0..LINKS {
                let at = backend * DIG_STRIDE;
                if self.read((2, DIG0_BE_EN_CNTL + at))? & 1 == 0 {
                    continue;
                }
                let control = self.read((2, DIG0_BE_CNTL + at))?;
                let frontend = ((control >> FE_SOURCE_SHIFT) & 0x7f).trailing_zeros();
                if frontend < LINKS
                    && self.read((2, DIG0_FE_CNTL + frontend * DIG_STRIDE))? & 7 == otg
                {
                    other.encoder = Some((frontend, backend as u8));
                    other.control = control;
                }
            }
            others.push(other);
        }
        Ok(others)
    }
    /// The pipes of `other` dark, its stream and its timing generator off.
    async fn stop(&mut self, other: &Other) -> Result<(), Hardware> {
        self.fetch(&other.pipes, false).await?;
        if let Some((frontend, _)) = other.encoder {
            if other.control & DIG_MODE == 0 {
                self.clear(DP0_VID_STREAM_CNTL + frontend * DIG_STRIDE, 1)?;
            }
        }
        // `optc31_disable_crtc`.
        self.write(
            (2, ODM0_DATA_SOURCE_SELECT + other.otg * ODM_STRIDE),
            0xffff_0000,
        )?;
        self.clear(OTG0_CONTROL + other.otg * OTG_STRIDE, OTG_MASTER_EN)?;
        for _ in 0..OTG_POLLS {
            let clock = self.read((2, OTG0_CLOCK_CONTROL + other.otg * OTG_STRIDE))?;
            if clock & OTG_BUSY == 0 {
                break;
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
        self.release(&other.pipes)
    }
    /// The inverse of `optc1_program_timing` and of the DP DTO.
    fn timing(&mut self, pipe: u32, size: (u32, u32)) -> Result<(Timing, (u32, u32)), Why> {
        let at = pipe * OTG_STRIDE;
        if self.read((2, OTG0_CONTROL + at))? & OTG_MASTER_EN == 0
            || self.read((2, OTG0_INTERLACE_CONTROL + at))? & 1 != 0
            // The vertical total must not follow the frame rate, and the pipe
            // must send one pixel in a clock.
            || self.read((2, OTG0_V_TOTAL_CONTROL + at))? & 3 != 0
            || self.read((2, OTG0_H_TIMING_CNTL + at))? & 3 != 0
        {
            return Err(Why::Timing);
        }
        // Totals hold one less. Blank starts where the front porch does, and
        // ends an active region before that. Sync starts at 0.
        let mut axis = |total: u32,
                        blank: u32,
                        sync: u32,
                        polarity: u32,
                        active: u32|
         -> Result<(u32, u32, u32, bool), Why> {
            let total = (self.read((2, total + at))? & 0x7fff) + 1;
            let blank = self.read((2, blank + at))?;
            let (start, end) = (blank & 0x7fff, (blank >> 16) & 0x7fff);
            let sync = self.read((2, sync + at))?;
            let width = (sync >> 16) & 0x7fff;
            if end.checked_add(active) != Some(start)
                || start > total
                || sync & 0x7fff != 0
                || width == 0
                || width > end
            {
                return Err(Why::Timing);
            }
            let negative = self.read((2, polarity + at))? & 1 != 0;
            Ok((total, total - start, width, !negative))
        };
        let (h_total, h_front_porch, h_sync_width, h_sync_positive) = axis(
            OTG0_H_TOTAL,
            OTG0_H_BLANK,
            OTG0_H_SYNC_A,
            OTG0_H_SYNC_A_CNTL,
            size.0,
        )?;
        let (v_total, v_front_porch, v_sync_width, v_sync_positive) = axis(
            OTG0_V_TOTAL,
            OTG0_V_BLANK,
            OTG0_V_SYNC_A,
            OTG0_V_SYNC_A_CNTL,
            size.1,
        )?;
        let dto = pipe * 4;
        let enabled = self.read((1, OTG0_PIXEL_RATE_CNTL + dto))? & DP_DTO0_ENABLE != 0;
        let phase = self.read((1, DP_DTO0_PHASE + dto))?;
        let modulo = self.read((1, DP_DTO0_MODULO + dto))?;
        if !enabled || phase == 0 || phase > modulo {
            return Err(Why::Timing);
        }
        let pixel_clock_khz = (DPREFCLK_KHZ * u64::from(phase) / u64::from(modulo)) as u32;
        Ok((
            Timing {
                pixel_clock_khz,
                h_active: size.0,
                h_total,
                h_front_porch,
                h_sync_width,
                v_active: size.1,
                v_total,
                v_front_porch,
                v_sync_width,
                h_sync_positive,
                v_sync_positive,
            },
            (phase, modulo),
        ))
    }
    fn image(&mut self) -> Result<Image, Hardware> {
        let mut image = Image::default();
        for (index, config) in (0..DOMAINS).zip(&mut image.domains) {
            if self.read((2, domain(index) + 1))? >> PWR_STATUS_SHIFT == DOMAIN_ON {
                *config = Some(self.read((2, domain(index)))? & !POWER_GATE);
            }
        }
        for (segment, registers) in COMMON {
            for reg in *registers {
                let reg = (*segment, *reg);
                image.common.push((reg, self.raw(reg)?));
            }
        }
        for block in BLOCKS {
            for instance in 0..block.count {
                if block.gated && image.domains[instance as usize].is_none() {
                    continue;
                }
                for reg in block.registers {
                    let reg = (2, reg + instance * block.stride);
                    image.blocks.push((reg, self.raw(reg)?));
                }
            }
        }
        Ok(image)
    }
    /// Write back what does not hold its value any more.
    fn put_back(&mut self, registers: &[(Reg, u32)]) -> Result<(), Hardware> {
        for &(reg, value) in registers {
            if self.raw(reg)? != value {
                self.write(reg, value)?;
            }
        }
        Ok(())
    }
    /// `dcn31_hubp_pg_control` and `dcn314_dsc_pg_control`: the power of a pipe
    /// or a DSC, on or off.
    async fn power(&mut self, index: u32, config: u32, on: bool) -> Result<(), Hardware> {
        let request = self.read((2, DC_IP_REQUEST_CNTL))?;
        self.write((2, DC_IP_REQUEST_CNTL), request | IP_REQUEST_EN)?;
        let (config, status) = if on {
            (config, DOMAIN_ON)
        } else {
            (config & !POWER_FORCEON | POWER_GATE, DOMAIN_OFF)
        };
        self.write((2, domain(index)), config)?;
        let mut result = Err(Hardware::Timeout);
        for poll in 0..DOMAIN_POLLS {
            if poll != 0 {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
            }
            if self.read((2, domain(index) + 1))? >> PWR_STATUS_SHIFT == status {
                result = Ok(());
                break;
            }
        }
        self.write((2, DC_IP_REQUEST_CNTL), request)?;
        result
    }
    /// The clocks and the power of every dark pipe go off, as after Linux's
    /// last mode set (`enable_optc_clock(false)`, `dcn20_plane_atomic_disable`).
    async fn power_down(&mut self, image: &Image) -> Result<(), Hardware> {
        for (pipe, config) in (0..PIPES).zip(image.domains) {
            for (reg, clock) in [
                (OTG0_CLOCK_CONTROL + pipe * OTG_STRIDE, OTG_CLOCK),
                (ODM0_INPUT_CLOCK_CONTROL + pipe * ODM_STRIDE, OPTC_CLOCK),
            ] {
                self.clear(reg, clock)?;
            }
            let Some(config) = config else {
                continue;
            };
            self.clear(HUBP0_CLK_CNTL + pipe * HUBP_STRIDE, HUBP_CLOCK_ENABLE)?;
            self.clear(DPP_TOP0_CONTROL + pipe * DPP_STRIDE, DPP_CLOCK_ENABLE)?;
            self.power(pipe, config, false).await?;
        }
        for (index, config) in (0..).zip(image.domains).skip(DSC_DOMAIN as usize) {
            if let Some(config) = config {
                self.power(index, config, false).await?;
            }
        }
        Ok(())
    }
    fn clear(&mut self, reg: u32, bits: u32) -> Result<(), Hardware> {
        let value = self.read((2, reg))?;
        self.write((2, reg), value & !bits)
    }
    async fn restore(&mut self, image: &Image) -> Result<(), Hardware> {
        self.put_back(&image.common)?;
        for (index, config) in (0..).zip(image.domains) {
            let Some(config) = config else {
                continue;
            };
            let on = self.read((2, domain(index) + 1))? >> PWR_STATUS_SHIFT == DOMAIN_ON;
            if !on || self.read((2, domain(index)))? != config {
                self.power(index, config, true).await?;
            }
        }
        self.put_back(&image.blocks)
    }
    /// The dither of `pipe` as it was. A mode set of this driver turns it off,
    /// which a panel with 6 bits a color would show.
    fn dither(&mut self, image: &Image, pipe: u8) -> Result<(), Hardware> {
        let reg = (2, FMT0_BIT_DEPTH_CONTROL + u32::from(pipe) * OPP_STRIDE);
        match image.blocks.iter().find(|(saved, _)| *saved == reg) {
            Some(saved) => self.put_back(&[*saved]),
            None => Ok(()),
        }
    }
}

/// The board's path for the panel on `carrier`'s transmitter.
fn route(paths: &[Path], carrier: &Carrier) -> Option<Route> {
    let path = paths.iter().find(|path| {
        path.connector == Connector::EmbeddedDisplayPort && path.transmitter == carrier.backend
    })?;
    (path.hpd != 0).then_some(Route {
        channel: crate::amdgpu_dmub::Channel::Legacy,
        aux: path.aux?,
        backend: carrier.backend,
        frontend: carrier.frontend,
        hpd: path.hpd,
    })
}

/// Everything the relight needs, as it was when the panel was last lit.
struct Mode {
    shown: Shown,
    image: Image,
    /// What a client shows. Without one the console's picture stays where it is.
    picture: Option<Inherited>,
    others: Vec<Other>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Power {
    On,
    /// Off until the resume.
    Asleep,
    /// It did not light after a resume.
    Dark,
}
/// The panel firmware lit, as this driver's own.
pub(crate) struct Panel {
    pipeline: Pipeline,
    registers: Registers<Mmio>,
    pipe: u8,
    route: Route,
    /// Known once the clock manager has the firmware's levels.
    platform: Option<Platform>,
    mode: Mode,
    power: Power,
}
/// The steps of a sleep and of the wake, apart from their order.
trait Steps {
    fn lit(&self) -> bool;
    /// The last mode set: the panel and its pipe off.
    fn panel_off(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    /// The clocks and the power of the pipes off.
    fn pipes_off(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    /// PMFW may power DCN off.
    fn allow_idle(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    /// DMCUB runs, and has restored DCN if it saved it.
    fn firmware(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    /// PMFW may not power DCN off any more.
    fn forbid_idle(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    fn registers(&mut self) -> impl Future<Output = Result<(), Why>> + Send;
    /// The mode set that lights the panel.
    fn mode_set(&mut self, show: bool) -> impl Future<Output = Result<(), Why>> + Send;
}
/// `dcn31_reset_back_end_for_pipe`, then `dcn314_update_clocks` without a
/// display. A pipe that keeps its power is only logged, as in Linux.
async fn sleep(steps: &mut impl Steps) -> Result<(), Why> {
    if steps.lit() {
        steps.panel_off().await?;
    }
    if let Err(why) = steps.pipes_off().await {
        log(format_args!("pipes keep power: {why:?}"));
    }
    steps.allow_idle().await
}
/// How often a resume tries to light the panel.
const TRIES: u32 = 3;
/// `dm_resume`, from DMCUB up. Each try starts at the first step, since any of
/// them may be what the next one lacked.
async fn wake(steps: &mut impl Steps, show: bool) -> Result<(), Why> {
    let mut result = Ok(());
    for _ in 0..TRIES {
        if steps.lit() {
            return Ok(());
        }
        result = async {
            steps.firmware().await?;
            steps.forbid_idle().await?;
            steps.registers().await?;
            steps.mode_set(show).await
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(why) => log(format_args!("panel does not light: {why:?}")),
        }
    }
    result
}
struct Parts<'a> {
    panel: &'a mut Panel,
    loader: &'a mut Loader,
}
impl Steps for Parts<'_> {
    fn lit(&self) -> bool {
        self.panel.pipeline.streaming()
    }
    async fn panel_off(&mut self) -> Result<(), Why> {
        let Panel {
            pipeline,
            registers,
            mode: Mode { shown, others, .. },
            ..
        } = &mut *self.panel;
        for other in others.iter() {
            registers.stop(other).await?;
            if let Some((_, backend)) = other.encoder {
                self.loader
                    .command(transmitter_off(backend, other.control))
                    .await?;
                registers.clear(
                    DIG0_BE_CNTL + u32::from(backend) * DIG_STRIDE,
                    0x7f << FE_SOURCE_SHIFT,
                )?;
            }
        }
        match shown {
            Shown::Plain(_) => pipeline.disable_panel(self.loader).await?,
            Shown::Kept(mode) => {
                registers.fetch(mode.pipes(), false).await?;
                pipeline.disable_panel(self.loader).await?;
                registers.take_down(mode)?;
            }
        }
        Ok(())
    }
    async fn pipes_off(&mut self) -> Result<(), Why> {
        let Panel {
            registers, mode, ..
        } = &mut *self.panel;
        Ok(registers.power_down(&mode.image).await?)
    }
    async fn allow_idle(&mut self) -> Result<(), Why> {
        Ok(self.panel.pipeline.enter_low_power(self.loader).await?)
    }
    /// `dm_dmub_hw_resume`, `dc_z10_restore` and the notice of D0.
    async fn firmware(&mut self) -> Result<(), Why> {
        self.loader.resume_dmub(Default::default()).await?;
        self.loader.enable_notifications().await?;
        if self.loader.restore_required()? {
            self.loader.command(idle_command(0, &[])).await?;
        }
        self.loader.command(idle_command(3, &[1, 0, 0, 0])).await?;
        Ok(())
    }
    async fn forbid_idle(&mut self) -> Result<(), Why> {
        Ok(self.panel.pipeline.leave_low_power().await?)
    }
    async fn registers(&mut self) -> Result<(), Why> {
        let Panel {
            registers, mode, ..
        } = &mut *self.panel;
        Ok(registers.restore(&mode.image).await?)
    }
    async fn mode_set(&mut self, show: bool) -> Result<(), Why> {
        let Panel {
            pipeline,
            registers,
            pipe,
            platform,
            mode:
                Mode {
                    shown,
                    image,
                    picture,
                    ..
                },
            ..
        } = &mut *self.panel;
        let show = show && picture.is_none_or(|picture| picture.on);
        match shown {
            Shown::Plain(lit) => {
                let platform = platform.as_ref().ok_or(Why::NoMode)?;
                let surface = picture.ok_or(Why::NoMode)?.surface;
                pipeline
                    .enable_panel(
                        self.loader,
                        &surface,
                        &lit.timing,
                        platform,
                        lit.depth,
                        show,
                    )
                    .await?;
                Ok(registers.dither(image, *pipe)?)
            }
            Shown::Kept(mode) => {
                let address = picture.map(|picture| picture.surface.address);
                let result = relight(pipeline, registers, self.loader, mode, address, show).await;
                if result.is_err() {
                    let _ = pipeline.disable_panel(self.loader).await;
                    let _ = registers.take_down(mode);
                }
                result
            }
        }
    }
}
/// The mode set of a mode kept as its registers: clocks, pipe, timing, link,
/// stream, and the picture with the backlight last.
async fn relight(
    pipeline: &mut Pipeline,
    registers: &mut Registers<Mmio>,
    loader: &mut Loader,
    mode: &mode::Mode,
    address: Option<u64>,
    show: bool,
) -> Result<(), Why> {
    pipeline.prepare_kept(loader).await?;
    registers.set_up(mode, address)?;
    pipeline.start_kept(loader).await?;
    registers.describe(mode).await?;
    if show {
        registers.fetch(mode.pipes(), true).await?;
    }
    Ok(pipeline.show_kept(loader).await?)
}
/// `DMUB_CMD__VBIOS_DIG1_TRANSMITTER_CONTROL` with TRANSMITTER_CONTROL_DISABLE
/// for a link that firmware lit. `control` is its DIG_BE_CNTL, whose mode and
/// hot plug line the command names too.
fn transmitter_off(backend: u8, control: u32) -> [u8; 64] {
    let mode = ((control & DIG_MODE) >> 16) as u8;
    let mut command = [0; 64];
    command[0] = 128;
    command[1] = 1;
    command[3] = 60;
    command[4] = backend;
    command[6] = mode;
    command[12] = ((control >> 28) & 7) as u8 + 1;
    // CONNECTOR_ID_HDMI_TYPE_A or CONNECTOR_ID_DISPLAY_PORT
    command[14] = if mode == 3 { 0x0c } else { 0x13 };
    command
}
/// A `DMUB_CMD__IDLE_OPT` command: 0 is `DCN_RESTORE`, 3 is
/// `SET_DC_POWER_STATE`, whose first byte is 1 for D0.
fn idle_command(sub_type: u8, data: &[u8]) -> [u8; 64] {
    let mut command = [0; 64];
    command[0] = 72;
    command[1] = sub_type;
    command[3] = data.len() as u8;
    command[4..4 + data.len()].copy_from_slice(data);
    command
}
impl Panel {
    /// Read back what lighting the panel again needs, and prove that this
    /// driver can set the mode. Nothing on the screen changes. `slot` holds the
    /// owner from one sleep to the next, because the clock manager's buffer is
    /// known to firmware. A panel that is dark already keeps what is known.
    ///
    /// # Safety
    /// The caller holds the display, whose commits [`kms::suspend`] stopped.
    pub(crate) async unsafe fn read(
        slot: &mut Option<Box<Self>>,
        loader: &mut Loader,
        pool: &Pool,
        external: Option<u8>,
    ) -> Result<(), Why> {
        if slot.as_ref().is_some_and(|panel| panel.power != Power::On) {
            return Ok(());
        }
        let picture = kms::inherited().await;
        let cap = crate::amdgpu::pci_authority().ok_or(Hardware::Revoked)?;
        let gone = Why::Hardware(Hardware::DeviceGone);
        // SAFETY: forwarded from this function's contract.
        let mut registers =
            crate::amdgpu::with_controller(|gpu| unsafe { Registers::new(gpu, cap) })
                .ok_or(gone)??;
        let (paths, device) = crate::amdgpu::with_controller(|gpu| {
            let paths = inventory::display_paths(gpu, gpu.vbios.as_ref()?.bytes()).ok()?;
            Some((paths, gpu.chip.did))
        })
        .flatten()
        .ok_or(Why::Board)?;
        let panels: Vec<u8> = paths
            .iter()
            .filter(|path| path.connector == Connector::EmbeddedDisplayPort)
            .map(|path| path.transmitter)
            .collect();
        let carrier = registers.carrier(&panels)?;
        // The clients' picture must be the panel's.
        if picture.is_some_and(|picture| picture.pipe != carrier.otg) {
            return Err(Why::Board);
        }
        let route = route(&paths, &carrier).ok_or(Why::Board)?;
        let others = registers.others(carrier.otg, external)?;
        let image = registers.image()?;
        let lit = match &picture {
            Some(Inherited { surface, .. }) => {
                registers.lit(&carrier, (surface.viewport_width, surface.viewport_height))
            }
            None => Err(Why::NoMode),
        };
        let shown = match lit {
            Ok(lit) => Shown::Plain(lit),
            Err(why @ Why::Hardware(_)) => return Err(why),
            Err(_) => Shown::Kept(Box::new(registers.mode(carrier, &image.domains)?)),
        };
        let link = amdgpu_edp::Panel::read(loader, route, carrier.lanes, device)
            .await
            .map_err(Why::Panel)?;
        // A mode kept as its registers has its pixel clock among them.
        let dto = match &shown {
            Shown::Plain(lit) => lit.dto,
            Shown::Kept(_) => (0, 0),
        };
        let mode = Mode {
            shown,
            image,
            picture,
            others,
        };
        if let Some(panel) = slot.as_mut() {
            if (panel.pipe, panel.route) != (carrier.otg, route) {
                return Err(Why::Board);
            }
            panel.pipeline.refresh_panel(link, dto)?;
            panel.registers = registers;
            panel.mode = mode;
        } else {
            // SAFETY: the inherited pipe and its encoder have no other owner,
            // and the caller stopped the commits to its plane.
            let pipeline = crate::amdgpu::with_controller(|gpu| unsafe {
                Pipeline::adopt_panel(gpu, cap, pool, carrier.otg, route, link, dto)
            })
            .ok_or(gone)??;
            *slot = Some(Box::new(Self {
                pipeline,
                registers,
                pipe: carrier.otg,
                route,
                platform: None,
                mode,
                power: Power::On,
            }));
        }
        let panel = slot.as_deref_mut().ok_or(Why::NoMode)?;
        let platform = match panel.platform {
            Some(platform) => platform,
            None => {
                panel.pipeline.start().await?;
                let pipeline = &panel.pipeline;
                let platform = crate::amdgpu::with_controller(|gpu| {
                    // SAFETY: the retained VBIOS and live authority match the GPU.
                    unsafe { pipeline.platform(gpu, &cap, gpu.vbios.as_ref()?.bytes()) }.ok()
                })
                .flatten()
                .ok_or(Why::Board)?;
                panel.platform = Some(platform);
                platform
            }
        };
        if let (Shown::Plain(lit), Some(picture)) = (&panel.mode.shown, &panel.mode.picture) {
            // Firmware may run a mode that the mode math refuses.
            let planned = panel
                .pipeline
                .plan(&lit.timing, &picture.surface, &platform);
            if planned.is_err() {
                let kept = panel.registers.mode(carrier, &panel.mode.image.domains)?;
                panel.mode.shown = Shown::Kept(Box::new(kept));
            }
        }
        Ok(())
    }
    /// The panel off, then DCN and its clocks ready for S0i3. After an error
    /// [`Self::light`] brings the panel back.
    ///
    /// # Safety
    /// As [`Self::read`], and every other stream is off.
    pub(crate) async unsafe fn turn_off(&mut self, loader: &mut Loader) -> Result<(), Why> {
        self.power = Power::Asleep;
        sleep(&mut Parts {
            panel: self,
            loader,
        })
        .await
    }
    /// Bring DMCUB, DCN and the panel back, with the picture shown last. With
    /// `show` off the pipe stays dark, for a sleep that goes on.
    ///
    /// # Safety
    /// As [`Self::read`], with the memory hub running.
    pub(crate) async unsafe fn light(
        &mut self,
        loader: &mut Loader,
        show: bool,
    ) -> Result<(), Why> {
        // A client may have changed the picture while the panel was dark.
        if let Some(picture) = kms::inherited().await {
            self.mode.picture = Some(picture);
        }
        let result = wake(
            &mut Parts {
                panel: self,
                loader,
            },
            show,
        )
        .await;
        self.power = if result.is_ok() {
            Power::On
        } else {
            Power::Dark
        };
        result
    }
    /// The sleep turned off an output that firmware had lit. It stays dark until
    /// sink discovery sets it up.
    pub(crate) fn left_others_dark(&self) -> bool {
        !self.mode.others.is_empty()
    }
    /// The panel did not light after a resume.
    pub(crate) fn dark(&self) -> bool {
        self.power == Power::Dark
    }
}
fn log(what: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "amdgpu: phoenix {what}");
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_panel_tests.rs"]
mod tests;
