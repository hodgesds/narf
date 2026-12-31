// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A mode kept as the registers it runs on.
//!
//! The mode set of this driver knows one plain pipe with RGB. Firmware may light
//! a panel in more ways: compressed (DSC), as YCbCr, scaled from a smaller
//! picture, with a varying rate, or with two pipes side by side (ODM). Linux
//! computes all of these again after a sleep. Here the lit pipe already holds
//! every value that it needs, so they are read before the sleep and written back
//! after it, block by block in the order of a mode set
//! (`dce110_apply_single_controller_ctx_to_hw`, `dcn20_program_front_end_for_ctx`,
//! `link_set_dpms_on`). The clocks run at the highest level meanwhile, which
//! carries whatever ran before. The link is trained as for a plain mode.
//!
//! What registers do not hold is made again: the coefficients of a scaler from
//! its taps and ratio, and the picture parameter set of a compressed stream from
//! the encoder's own registers.
//!
//! Every register below is one that Linux's DCN 3.1.4 writes in a mode set
//! (`dcn314_resource.c`), at its offset in `dcn_3_1_4_offset.h`. Locks, status,
//! interrupts and the ports of memories are left out.
use super::{
    Hardware, Io, Reg, Registers, Why, DIG0_BE_CNTL, DIG0_BE_EN_CNTL, DIG0_FE_CNTL, DIG_MODE,
    DIG_STRIDE, DP0_CONFIG, DP0_DSC_CNTL, DP0_VID_STREAM_CNTL, DPP_STRIDE, DSC_DOMAIN,
    FE_SOURCE_SHIFT, HUBP_STRIDE, LINKS, ODM0_DATA_SOURCE_SELECT, ODM_STRIDE, OPP_STRIDE,
    OTG0_CONTROL, OTG_MASTER_EN, OTG_STRIDE, PIPES,
};
use crate::{amdgpu_dcn_color::Fixed31_32, drm_dsc::Pps};
use alloc::vec::Vec;

/// Registers of one block, for its first instance: base index, distance between
/// instances, and ranges with both ends included, in the order of writing.
struct Part {
    base: u8,
    stride: u32,
    ranges: &'static [(u32, u32)],
}

const DSC_STRIDE: u32 = 0x5c;
const MPCC_STRIDE: u32 = 0x20;
const DSCRM0_FORWARD_CONFIG: u32 = 0x1a64;
const DSC0_TOP_CONTROL: u32 = 0x3000;
const DSC0_PPS_CONFIG: u32 = 0x300e;
const PPS_WORDS: usize = 23;
pub(super) const HUBP0_CNTL: u32 = 0x5f3;
/// HUBP_BLANK_EN with HUBP_TTU_DISABLE, which `hubp2_set_blank` sets together.
const HUBP_BLANK: u32 = 1 | 1 << 12;
const HUBP_NO_OUTSTANDING_REQ: u32 = 2;
/// VTG_SEL, VREADY_AT_OR_AFTER_VSYNC, DISABLE_STOP_DATA_DURING_VM,
/// UNBOUNDED_REQ_MODE, TTU_DISABLE, TTU_MODE and the timeout's threshold and
/// interrupt. The rest is status.
const HUBP_CNTL_FIELDS: u32 = 0x0b00_f7f0;
const PRIMARY_ADDRESS: u32 = 0x60a;
const FLIP_CONTROL: u32 = 0x61b;
const VTG0_CONTROL: u32 = 0x52d;
const DET0_CTRL: u32 = 0x4bb;
const COMPBUF_CTRL: u32 = 0x4ba;
const SCL_MODE: u32 = 0xcfb;
const SCL_COEF_RAM_SELECT: u32 = 1 << 8;
const SCL_COEF_RAM_SELECT_CURRENT: u32 = 1 << 12;
const SCL_TAP_CONTROL: u32 = 0xcfc;
const SCL_COEF_RAM_TAP_SELECT: u32 = 0xcf9;
const SCL_COEF_RAM_TAP_DATA: u32 = 0xcfa;
const SCL_HORZ_RATIO: u32 = 0xd00;
const SCL_VERT_RATIO: u32 = 0xd04;
const MPC_OUT0_MUX: u32 = 0x580;
const MPCC_BOT_SEL: u32 = 1;
/// A selector that takes nothing.
const NONE: u32 = 0xf;
const DP0_MSA_MISC: u32 = 0x210e;
const DP0_SEC_CNTL: u32 = 0x212b;
const DP0_SEC_CNTL2: u32 = 0x2153;
const DP0_MSA_VBID_MISC: u32 = 0x215a;
const DP0_GSP11_CNTL: u32 = 0x2161;
const DIG0_AFMT_CNTL: u32 = 0x20b0;
const VPG0_ACCESS_CTRL: u32 = 0x2068;
const VPG0_DATA: u32 = 0x2069;
const VPG0_IMMEDIATE_UPDATE: u32 = 0x206b;
const VPG0_STATUS: u32 = 0x206c;

/// The DTOs that divide the clocks of the DPPs and DSCs, then their switches.
const DIVIDERS: Part = Part {
    base: 1,
    stride: 0,
    ranges: &[
        (0x99, 0x9c),
        (0xb6, 0xb6),
        (0x45, 0x45),
        (0x6c, 0x6e),
        (0xa7, 0xa7),
    ],
};
/// Phase and modulo of the DP DTO, then the switch.
const PIXEL_CLOCK: Part = Part {
    base: 1,
    stride: 4,
    ranges: &[(0x81, 0x82), (0x80, 0x80)],
};
/// The buffer of each pipe, the compressed buffer, the four watermark sets.
const HUB: Part = Part {
    base: 2,
    stride: 0,
    ranges: &[
        (DET0_CTRL, 0x4be),
        (COMPBUF_CTRL, COMPBUF_CTRL),
        (0x4fd, 0x521),
    ],
};
/// ODM: source, format, bytes in a pixel, width, memory.
const COMBINE: Part = Part {
    base: 2,
    stride: ODM_STRIDE,
    ranges: &[(ODM0_DATA_SOURCE_SELECT, 0x1ace), (0x1ad0, 0x1ad0)],
};
/// OTG: the timing with its rate limits, triggers, sync, update points, the
/// varying rate, the clock ratio, the start of a compressed line.
const TIMING: Part = Part {
    base: 2,
    stride: OTG_STRIDE,
    ranges: &[
        (0x1b2a, 0x1b33),
        (0x1b36, 0x1b39),
        (0x1b3b, 0x1b3b),
        (0x1b44, 0x1b44),
        (0x1b4f, 0x1b4f),
        (0x1b54, 0x1b54),
        (0x1b81, 0x1b84),
        (0x1b86, 0x1b88),
        (0x1b8b, 0x1b8e),
        (0x1b99, 0x1b9c),
        (0x1b9e, 0x1b9e),
        (OTG0_CONTROL, OTG0_CONTROL),
    ],
};
const VERTICAL: Part = Part {
    base: 2,
    stride: 1,
    ranges: &[(VTG0_CONTROL, VTG0_CONTROL)],
};
/// FMT, DPG and OPPBUF. The rest of the output pipe is in the image.
const OUTPUT: Part = Part {
    base: 2,
    stride: OPP_STRIDE,
    ranges: &[
        (0x183c, 0x183e),
        (0x1846, 0x1846),
        (0x1849, 0x1849),
        (0x1855, 0x185a),
        (0x1854, 0x1854),
        (0x1885, 0x1886),
        (0x1889, 0x1889),
    ],
};
/// The encoder with its picture parameters, then its clock.
const COMPRESSOR: Part = Part {
    base: 2,
    stride: DSC_STRIDE,
    ranges: &[
        (DSC0_TOP_CONTROL, 0x3001),
        (0x3005, 0x3006),
        (0x300a, 0x300b),
        (DSC0_PPS_CONFIG, 0x3025),
    ],
};
const FORWARD: Part = Part {
    base: 2,
    stride: 1,
    ranges: &[(DSCRM0_FORWARD_CONFIG, DSCRM0_FORWARD_CONFIG)],
};
const MIXER: Part = Part {
    base: 3,
    stride: MPCC_STRIDE,
    ranges: &[(0x0, 0xb)],
};
/// The color matrix of an output comes in two sets, and its mode names one.
const MIXER_COMMON: Part = Part {
    base: 3,
    stride: 0,
    ranges: &[(0x5a0, 0x5a0)],
};
const MIXER_OUTPUT: Part = Part {
    base: 3,
    stride: 4,
    ranges: &[(0x581, 0x583), (MPC_OUT0_MUX, MPC_OUT0_MUX)],
};
const MIXER_MATRIX: Part = Part {
    base: 3,
    stride: 0xd,
    ranges: &[(0x5a2, 0x5ad), (0x5a1, 0x5a1)],
};
/// CNVC, DSCL and the matrices of CM. Tables stay in bypass, as after a reset.
const PLANE: Part = Part {
    base: 2,
    stride: DPP_STRIDE,
    ranges: &[
        (0xccf, 0xcdb),
        (0xcdd, 0xcee),
        (SCL_MODE, 0xd0a),
        (0xd0c, 0xd15),
        (0xd17, 0xd17),
        (0xd19, 0xd1a),
        (0xd22, 0xd2d),
        (0xd2f, 0xd3c),
        (0xd20, 0xd21),
        (0xd2e, 0xd2e),
    ],
};
/// HUBP and HUBPREQ. An address latches with its low half, the picture's last.
const FETCH: Part = Part {
    base: 2,
    stride: HUBP_STRIDE,
    ranges: &[
        (0x5e5, 0x5e7),
        (0x5e9, 0x5f3),
        (0x5f5, 0x5f5),
        (0x629, 0x634),
        (0x644, 0x65e),
        (0x663, 0x668),
        (0x607, 0x609),
        (0x61c, 0x61c),
        (0x61a, 0x61b),
        (0x60d, 0x60d),
        (0x60c, 0x60c),
        (0x613, 0x613),
        (0x612, 0x612),
        (0x615, 0x615),
        (0x614, 0x614),
        (0x60b, 0x60b),
        (PRIMARY_ADDRESS, PRIMARY_ADDRESS),
    ],
};
/// The DisplayPort stream encoder: format, main stream attributes, the rate
/// ratio with its switch last, compression.
const STREAM: Part = Part {
    base: 2,
    stride: DIG_STRIDE,
    ranges: &[
        (0x2109, 0x210a),
        (DP0_MSA_MISC, DP0_MSA_MISC),
        (0x2115, 0x2115),
        (0x214c, 0x2151),
        (0x2111, 0x2112),
        (0x2110, 0x2110),
        (DP0_DSC_CNTL, DP0_DSC_CNTL),
    ],
};

/// The encoders that carry the panel's picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Carrier {
    pub(super) otg: u8,
    pub(super) frontend: u8,
    pub(super) backend: u8,
    pub(super) lanes: u8,
}
/// The lit mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mode {
    pub(super) carrier: Carrier,
    /// The hub pipes, and with them the DPPs and MPCCs.
    pipes: Vec<u32>,
    outputs: Vec<u32>,
    compressors: Vec<u32>,
    /// Everything before the timing generator starts, with dark pipes.
    setup: Vec<(Reg, u32)>,
    /// The stream encoder, once the link runs.
    stream: Vec<(Reg, u32)>,
    pps: Option<[u8; 128]>,
}
impl Mode {
    pub(super) fn pipes(&self) -> &[u32] {
        &self.pipes
    }
    fn compressed(&self) -> bool {
        self.pps.is_some()
    }
}

/// The value to write back for what `reg` (of the first instance) held: without
/// status and locks, with the pipe dark and the generators stopped.
fn settled(base: u8, reg: u32, value: u32) -> u32 {
    match (base, reg) {
        (2, HUBP0_CNTL) => value & HUBP_CNTL_FIELDS | HUBP_BLANK,
        // Without SURFACE_UPDATE_LOCK and the two status bits.
        (2, FLIP_CONTROL) => value & 0x3ff7_30f2,
        (2, OTG0_CONTROL) => value & !(OTG_MASTER_EN | 1 << 16),
        (2, VTG0_CONTROL) => value & 0x7fff_ffff,
        (2, DET0_CTRL..=0x4be) => value & 7,
        (2, COMPBUF_CTRL) => value & 0x1f,
        (2, DSCRM0_FORWARD_CONFIG) => value & 0x71,
        (3, 0x5) => value & 0xf,
        (3, MPC_OUT0_MUX) => value & 0x007f_ff0f,
        _ => value,
    }
}
/// The picture parameter set that `words`, DSCC_PPS_CONFIG0 to 22, stand for:
/// the inverse of `dsc_write_to_registers`. `engines` share a line. None if no
/// encoder can run with them.
fn picture_parameters(words: &[u32; PPS_WORDS], engines: u16) -> Option<Pps> {
    let low = |word: usize| words[word] as u16;
    let high = |word: usize| (words[word] >> 16) as u16;
    let bits =
        |word: usize, shift: u32, width: u32| (words[word] >> shift & ((1 << width) - 1)) as u8;
    let flag = |shift: u32| words[1] >> shift & 1 != 0;
    let mut pps = Pps {
        dsc_version_major: 1,
        dsc_version_minor: bits(0, 0, 4),
        line_buf_depth: bits(0, 24, 4),
        bits_per_component: bits(0, 28, 4),
        bits_per_pixel: low(1) & 0x3ff,
        vbr_enable: flag(10),
        simple_422: flag(11),
        convert_rgb: flag(12),
        block_pred_enable: flag(13),
        native_422: flag(14),
        native_420: flag(15),
        slice_chunk_size: high(1),
        pic_width: low(2).checked_mul(engines)?,
        pic_height: high(2),
        slice_width: low(3),
        slice_height: high(3),
        initial_xmit_delay: low(4) & 0x3ff,
        initial_dec_delay: high(4),
        initial_scale_value: bits(5, 0, 6),
        scale_increment_interval: high(5),
        scale_decrement_interval: low(6) & 0xfff,
        first_line_bpg_offset: bits(6, 16, 5),
        second_line_bpg_offset: bits(6, 24, 5),
        nfl_bpg_offset: low(7),
        slice_bpg_offset: high(7),
        nsl_bpg_offset: low(8),
        second_line_offset_adj: high(8),
        initial_offset: low(9),
        final_offset: high(9),
        flatness_min_qp: bits(10, 0, 5),
        flatness_max_qp: bits(10, 8, 5),
        rc_model_size: high(10),
        rc_edge_factor: bits(11, 0, 4),
        rc_quant_incr_limit0: bits(11, 8, 5),
        rc_quant_incr_limit1: bits(11, 16, 5),
        rc_tgt_offset_low: bits(11, 24, 4),
        rc_tgt_offset_high: bits(11, 28, 4),
        // DSC_MUX_WORD_SIZE_8_10_BPC and _12_BPC.
        mux_word_size: if bits(0, 28, 4) < 12 { 48 } else { 64 },
        ..Pps::default()
    };
    for (i, threshold) in pps.rc_buf_thresh.iter_mut().enumerate() {
        *threshold = u16::from(bits(12 + i / 4, 8 * (i as u32 % 4), 8));
    }
    for (i, range) in pps.rc_range_params.iter_mut().enumerate() {
        // The first range shares a word with the last two thresholds.
        let word = 15 + i.div_ceil(2);
        let shift = if i % 2 == 0 { 16 } else { 0 };
        *range = (
            bits(word, shift, 5),
            bits(word, shift + 5, 5),
            bits(word, shift + 10, 6),
        );
    }
    // The smallest slice and rate that DSC allows.
    if u32::from(pps.slice_width) * u32::from(pps.slice_height) < 15_000
        || pps.bits_per_pixel < 6 << 4
        || pps.initial_offset > pps.rc_model_size
    {
        return None;
    }
    if pps.initial_dec_delay == 0 {
        // The encoder does not need it, so Linux leaves it out of the registers.
        let mut computed = pps;
        crate::drm_dsc::compute_rc_parameters(&mut computed)?;
        pps.initial_dec_delay = computed.initial_dec_delay;
    }
    Some(pps)
}

impl<I: Io> Registers<I> {
    fn part(
        &mut self,
        part: &Part,
        instance: u32,
        to: &mut Vec<(Reg, u32)>,
    ) -> Result<(), Hardware> {
        for &(first, last) in part.ranges {
            for reg in first..=last {
                let at = (part.base, reg + instance * part.stride);
                let value = self.raw(at)?;
                to.push((at, settled(part.base, reg, value)));
            }
        }
        Ok(())
    }
    /// The encoders of the lit panel, on one of the transmitters `panels`.
    pub(super) fn carrier(&mut self, panels: &[u8]) -> Result<Carrier, Why> {
        for &backend in panels {
            let link = u32::from(backend) * DIG_STRIDE;
            if u32::from(backend) >= LINKS || self.read((2, DIG0_BE_EN_CNTL + link))? & 1 == 0 {
                continue;
            }
            let control = self.read((2, DIG0_BE_CNTL + link))?;
            let sources = (control >> FE_SOURCE_SHIFT) & 0x7f;
            let frontend = sources.trailing_zeros();
            if !sources.is_power_of_two() || frontend >= LINKS || control & DIG_MODE != 0 {
                return Err(Why::Encoder);
            }
            let stream = frontend * DIG_STRIDE;
            let otg = self.read((2, DIG0_FE_CNTL + stream))? & 7;
            if otg >= PIPES
                || self.read((2, OTG0_CONTROL + otg * OTG_STRIDE))? & OTG_MASTER_EN == 0
                || self.read((2, DP0_VID_STREAM_CNTL + stream))? & 1 == 0
            {
                return Err(Why::Encoder);
            }
            return Ok(Carrier {
                otg: otg as u8,
                frontend: frontend as u8,
                backend,
                // linux: DP_UDI_LANES, the lane count minus one
                lanes: (self.read((2, DP0_CONFIG + link))? & 3) as u8 + 1,
            });
        }
        Err(Why::Encoder)
    }
    /// The hub pipes that feed the output pipe `output`, in the mixer's tree.
    fn tree(&mut self, output: u32, pipes: &mut Vec<u32>) -> Result<(), Why> {
        let mut mixer = self.raw((3, MPC_OUT0_MUX + output * 4))? & NONE;
        while mixer < PIPES && pipes.len() < PIPES as usize {
            // linux: mpcc_inst equals the DPP's and the HUBP's instance
            if self.raw((3, mixer * MPCC_STRIDE))? & NONE != mixer || pipes.contains(&mixer) {
                return Err(Why::Pipe);
            }
            pipes.push(mixer);
            mixer = self.raw((3, MPCC_BOT_SEL + mixer * MPCC_STRIDE))? & NONE;
        }
        Ok(())
    }
    /// The output pipes that the timing generator `otg` takes, and the hub pipes
    /// that feed them.
    pub(super) fn pipes(&mut self, otg: u32) -> Result<(Vec<u32>, Vec<u32>), Why> {
        let combine = self.read((2, ODM0_DATA_SOURCE_SELECT + otg * ODM_STRIDE))?;
        let outputs: Vec<u32> = (0..(combine & 3) + 1)
            .map(|segment| combine >> (16 + 4 * segment) & 0xf)
            .collect();
        let mut pipes = Vec::new();
        for &output in &outputs {
            if output >= PIPES {
                return Err(Why::Pipe);
            }
            self.tree(output, &mut pipes)?;
        }
        Ok((outputs, pipes))
    }
    /// Read the mode that `carrier` shows. `domains` tells which power domains
    /// are on: four of pipes, then four of DSCs.
    pub(super) fn mode(&mut self, carrier: Carrier, domains: &[Option<u32>]) -> Result<Mode, Why> {
        let otg = u32::from(carrier.otg);
        let stream = u32::from(carrier.frontend) * DIG_STRIDE;
        // A stream whose colors a VSC packet describes: the packet is lost with
        // the memory of the encoder.
        if self.read((2, DP0_MSA_MISC + stream))? & 0x40 != 0 {
            return Err(Why::Encoder);
        }
        let (outputs, pipes) = self.pipes(otg)?;
        if pipes.is_empty() || pipes.iter().any(|&pipe| domains[pipe as usize].is_none()) {
            return Err(Why::Pipe);
        }
        let mut compressors = Vec::new();
        let compressed = self.read((2, DP0_DSC_CNTL + stream))? & 1 != 0;
        for dsc in (0..PIPES).filter(|_| compressed) {
            let forward = self.raw((2, DSCRM0_FORWARD_CONFIG + dsc))?;
            if forward & 1 != 0 && outputs.contains(&(forward >> 4 & 7)) {
                if domains[(DSC_DOMAIN + dsc) as usize].is_none() {
                    return Err(Why::Pipe);
                }
                compressors.push(dsc);
            }
        }
        if compressed && compressors.len() != outputs.len() {
            return Err(Why::Encoder);
        }
        let mut setup = Vec::new();
        self.part(&DIVIDERS, 0, &mut setup)?;
        self.part(&PIXEL_CLOCK, otg, &mut setup)?;
        self.part(&HUB, 0, &mut setup)?;
        for &dsc in &compressors {
            self.part(&COMPRESSOR, dsc, &mut setup)?;
            self.part(&FORWARD, dsc, &mut setup)?;
        }
        self.part(&COMBINE, otg, &mut setup)?;
        self.part(&TIMING, otg, &mut setup)?;
        self.part(&VERTICAL, otg, &mut setup)?;
        self.part(&MIXER_COMMON, 0, &mut setup)?;
        for &pipe in &pipes {
            self.part(&PLANE, pipe, &mut setup)?;
            self.part(&MIXER, pipe, &mut setup)?;
        }
        for &output in &outputs {
            for part in [&OUTPUT, &MIXER_MATRIX, &MIXER_OUTPUT] {
                self.part(part, output, &mut setup)?;
            }
        }
        for &pipe in &pipes {
            self.part(&FETCH, pipe, &mut setup)?;
        }
        let mut attributes = Vec::new();
        self.part(&STREAM, u32::from(carrier.frontend), &mut attributes)?;
        let pps = match compressors.first() {
            None => None,
            Some(dsc) => {
                let mut words = [0; PPS_WORDS];
                for (at, word) in (DSC0_PPS_CONFIG + dsc * DSC_STRIDE..).zip(&mut words) {
                    *word = self.raw((2, at))?;
                }
                let parameters =
                    picture_parameters(&words, compressors.len() as u16).ok_or(Why::Encoder)?;
                Some(crate::drm_dsc::pack_pps(&parameters))
            }
        };
        Ok(Mode {
            carrier,
            pipes,
            outputs,
            compressors,
            setup,
            stream: attributes,
            pps,
        })
    }
    fn write_all(&mut self, values: &[(Reg, u32)]) -> Result<(), Hardware> {
        self.access(|io| {
            for &(reg, value) in values {
                io.write(reg, value);
            }
        })
    }
    fn field(&mut self, reg: Reg, mask: u32, value: u32) -> Result<(), Hardware> {
        let old = self.raw(reg)?;
        self.write(reg, old & !mask | value & mask)
    }
    /// Set the mode up again, with dark pipes and a stopped timing generator.
    /// `address` is the picture of a client that has shown a newer one since.
    pub(super) fn set_up(&mut self, mode: &Mode, address: Option<u64>) -> Result<(), Hardware> {
        self.write_all(&mode.setup)?;
        for &pipe in &mode.pipes {
            self.coefficients(pipe * DPP_STRIDE)?;
        }
        if let (Some(address), &[pipe]) = (address, mode.pipes.as_slice()) {
            let at = PRIMARY_ADDRESS + pipe * HUBP_STRIDE;
            self.write((2, at + 1), (address >> 32) as u32)?;
            self.write((2, at), address as u32)?;
        }
        Ok(())
    }
    /// `dpp1_dscl_set_scl_filter` for a pipe that scales: the tables follow from
    /// the taps and the ratio.
    fn coefficients(&mut self, at: u32) -> Result<(), Hardware> {
        let scaler = self.raw((2, SCL_MODE + at))?;
        // linux: DSCL_MODE_SCALING_444_BYPASS and DSCL_MODE_DSCL_BYPASS
        if matches!(scaler & 7, 0 | 6) {
            return Ok(());
        }
        let taps = self.raw((2, SCL_TAP_CONTROL + at))?;
        let mut wrote = false;
        // linux: SCL_COEF_LUMA_VERT_FILTER is 0 and SCL_COEF_LUMA_HORZ_FILTER 1
        for (kind, taps, ratio) in [
            (1, (taps >> 4 & 7) + 1, SCL_HORZ_RATIO),
            (0, (taps & 7) + 1, SCL_VERT_RATIO),
        ] {
            // The register holds the ratio with 24 bits of fraction.
            let ratio = Fixed31_32(i64::from(self.raw((2, ratio + at))? & 0x07ff_ffff) << 8);
            let Some(words) = crate::amdgpu_dcn_plane::filter_words(taps, ratio) else {
                continue;
            };
            self.write((2, SCL_COEF_RAM_TAP_SELECT + at), kind << 16)?;
            self.access(|io| {
                for word in words {
                    io.write((2, SCL_COEF_RAM_TAP_DATA + at), word);
                }
            })?;
            wrote = true;
        }
        if wrote {
            // The tables went to the memory that is not in use.
            let select = if scaler & SCL_COEF_RAM_SELECT_CURRENT != 0 {
                0
            } else {
                SCL_COEF_RAM_SELECT
            };
            self.write((2, SCL_MODE + at), scaler & !SCL_COEF_RAM_SELECT | select)?;
        }
        Ok(())
    }
    /// Describe the stream to the panel, with its picture parameters if it is
    /// compressed (`enc3_dp_set_dsc_pps_info_packet`).
    pub(super) async fn describe(&mut self, mode: &Mode) -> Result<(), Hardware> {
        self.write_all(&mode.stream)?;
        let Some(pps) = &mode.pps else {
            return Ok(());
        };
        let at = u32::from(mode.carrier.frontend) * DIG_STRIDE;
        // DP_SEC_GSP11_PPS: a packet of 128 bytes. AFMT_AUDIO_CLOCK_EN.
        self.field((2, DP0_SEC_CNTL2 + at), 1 << 28, 1 << 28)?;
        self.field((2, DIG0_AFMT_CNTL + at), 1, 1)?;
        for (index, data) in (11..).zip(pps.chunks_exact(32)) {
            self.packet(at, index, data).await?;
        }
        // On line 2 of each frame, and VBID bit 6 on line 3.
        self.field((2, DP0_GSP11_CNTL + at), 0xffff_0000, 2 << 16)?;
        self.field((2, DP0_MSA_VBID_MISC + at), 0xffff_8000, 3 << 16)?;
        self.field((2, DP0_GSP11_CNTL + at), 1 << 4, 1 << 4)?;
        self.field((2, DP0_SEC_CNTL + at), 1, 1)
    }
    /// `vpg3_update_generic_info_packet` for one part of a parameter set.
    async fn packet(&mut self, at: u32, index: u32, data: &[u8]) -> Result<(), Hardware> {
        // The hardware reads the memory now: 50 looks, as in Linux.
        for _ in 0..50 {
            // linux: VPG_GENERIC_CONFLICT_OCCURED
            if self.raw((2, VPG0_STATUS + at))? & 2 == 0 {
                break;
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(10).as_instant()).await;
        }
        self.field((2, VPG0_STATUS + at), 1 << 4, 1 << 4)?;
        self.field((2, VPG0_ACCESS_CTRL + at), 0xff, index * 9)?;
        // The header: a PPS (0x10) with 128 bytes.
        self.write((2, VPG0_DATA + at), u32::from_le_bytes([0, 0x10, 127, 0]))?;
        for word in data.chunks_exact(4) {
            let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            self.write((2, VPG0_DATA + at), word)?;
        }
        self.field((2, VPG0_IMMEDIATE_UPDATE + at), 1 << index, 1 << index)
    }
    /// Let `pipes` fetch, or stop them all.
    pub(super) async fn fetch(&mut self, pipes: &[u32], on: bool) -> Result<(), Hardware> {
        for &pipe in pipes {
            let at = (2, HUBP0_CNTL + pipe * HUBP_STRIDE);
            let blank = if on { 0 } else { HUBP_BLANK };
            // UNDERFLOW_CLEAR and TIMEOUT_STATUS_CLEAR act when written.
            self.field(at, 0x8400_0000 | HUBP_BLANK, blank)?;
        }
        if on {
            return Ok(());
        }
        // The requests under way end within a frame (`hubp1_set_blank`).
        for &pipe in pipes {
            for _ in 0..super::DOMAIN_POLLS * 10 {
                if self.raw((2, HUBP0_CNTL + pipe * HUBP_STRIDE))? & HUBP_NO_OUTSTANDING_REQ != 0 {
                    break;
                }
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
            }
        }
        Ok(())
    }
    /// What the plain pipe's owner does not know of, once the timing generator
    /// stands still: compression off (`link_set_dsc_on_stream(false)`), and every
    /// pipe out of the mixer and without a buffer.
    pub(super) fn take_down(&mut self, mode: &Mode) -> Result<(), Hardware> {
        let stream = u32::from(mode.carrier.frontend) * DIG_STRIDE;
        if mode.compressed() {
            self.field((2, DP0_GSP11_CNTL + stream), 1 << 4, 0)?;
            self.field((2, DP0_SEC_CNTL2 + stream), 1 << 28, 0)?;
        }
        self.write((2, DP0_DSC_CNTL + stream), 0)?;
        for &dsc in &mode.compressors {
            self.field((2, DSCRM0_FORWARD_CONFIG + dsc), 1, 0)?;
            self.field((2, DSC0_TOP_CONTROL + dsc * DSC_STRIDE), 1, 0)?;
        }
        for &output in &mode.outputs {
            self.field((3, MPC_OUT0_MUX + output * 4), NONE, NONE)?;
        }
        self.release(&mode.pipes)
    }
    /// `pipes` out of the mixer's tree and without a buffer.
    pub(super) fn release(&mut self, pipes: &[u32]) -> Result<(), Hardware> {
        for &pipe in pipes {
            for selector in 0..3 {
                self.write((3, selector + pipe * MPCC_STRIDE), NONE)?;
            }
            self.write((2, DET0_CTRL + pipe), 0)?;
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_mode_tests.rs"]
mod tests;
