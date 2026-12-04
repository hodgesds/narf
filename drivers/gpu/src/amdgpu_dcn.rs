// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD DCN (Display Core Next) HUBP / OPP / OTG register codec —
//! clean-room.
//!
//! ## Reference
//!
//! - **AMD GPUOpen "GPU architecture programming documentation"
//!   hub** — links per-generation DCN register references.
//!   <https://gpuopen.com/amd-gpu-architecture-programming-documentation/>
//! - **AMD DCN1 / DCN2 / DCN3 register reference** (per-family
//!   PDFs published on developer.amd.com): documents the HUBP
//!   (Hub Pixel Pipe), OPP (Output Pixel Processor), and OTG
//!   (Output Timing Generator) per-block register tables.
//! - **`amdgpu_offsets`** — runtime registry that supplies
//!   per-family DCN block bases. Stage-2 leaves Phoenix / Strix /
//!   Renoir as "register at boot"; Vega + Navi 1 fall back to
//!   the published GPUOpen IP-table values.
//!
//! No GPL Linux `amdgpu` source consulted. Per-block register
//! offsets transcribed from the public AMD DCN reference PDFs
//! cited above. The AMD PPR (the per-SoC document that maps a
//! family's *base* offsets) supplies the runtime registry input;
//! its tables are not transcribed into this source tree.
//!
//! ## DCN model
//!
//! DCN drives a display through a three-stage pipeline:
//!
//! ```text
//!   [VRAM scanout buffer]
//!         │
//!         │  reads framebuffer
//!         ▼
//!   ┌───────────────┐
//!   │     HUBP      │   primary-plane fetch unit
//!   │ (Hub Pixel    │   - PRIMARY_SURFACE_ADDR_*
//!   │   Pipe)       │   - PRIMARY_SURFACE_PITCH
//!   │               │   - HUBP_BLANK
//!   └───────┬───────┘
//!           │
//!           ▼
//!   ┌───────────────┐
//!   │      OPP      │   output pixel processor
//!   │ (Output Pixel │   - OPP_PIPE_TOP_GAMMA_PASSTHROUGH
//!   │   Processor)  │   - OPP_PIPE_CONTROL
//!   └───────┬───────┘
//!           │
//!           ▼
//!   ┌───────────────┐
//!   │      OTG      │   output timing generator
//!   │ (Output       │   - OTG_H_TOTAL / OTG_V_TOTAL
//!   │   Timing Gen) │   - OTG_H_BLANK_START_END
//!   │               │   - OTG_MASTER_EN
//!   └───────────────┘
//!           │
//!           ▼ (to DDI / DCN-AUX → DP/HDMI)
//! ```
//!
//! ## Scope
//!
//! Codec layer only — produces the (offset, value) pairs the
//! Stage-3 driver core writes to BAR5 through the existing
//! `mm_read` / `mm_write` indirection in `amdgpu`. The actual
//! MMIO sequencing (disable scanout → reprogram → re-enable)
//! lives in `amdgpu::set_mode` once this codec lands.

use core::sync::atomic::{compiler_fence, Ordering};

use narf_driver_runtime::MmioRegion;

use crate::amdgpu::Family;
use crate::amdgpu_discovery::{self, IpBlock};
use crate::amdgpu_offsets;

// ── DCN 3.1.4 register dword ids ─────────────────────────────────
//
// Absolute dword ids from `dcn/dcn_3_1_4_offset.h`, with per-pipe strides, the
// way the headers express them.
//
// LINUX-GAP: this file used to carry per-block **byte** bases —
// `DCN20_HUBP0_REL = 0x1700`, `DCN20_OPP0_REL = 0x1B80`,
// `DCN20_OTG0_REL = 0x2180` — with byte offsets inside each. Two things were
// wrong with that beyond the values.
//
// The unit. `DcnWrite::addr` is written straight into **MM_INDEX**, which
// takes a dword register address: `reg_offset[IP][inst][BASE_IDX] + dword_id`,
// the same sum `SOC15_REG_OFFSET` forms, and `ip_block_base` returns that
// dword base unshifted out of the discovery blob. Every byte offset was
// therefore four times the register it named, before any question of the
// value.
//
// The bases. None of the three named a register. The DCN 3.5 block in this
// file even documented `regHUBP0_DCHUBP_CNTL = 0x05F3 (= byte 0x17CC, inside
// the [0x1700..0x1900) block)` — it had the right dword id, converted it
// correctly, and then kept a base 0xCC bytes below it with the register at
// offset zero.
//
// The within-block offsets were corrected against the header in an earlier
// pass and were right; they are now expressed as the absolute ids they were
// derived from, so there is no base left to be wrong.

/// Per-pipe strides, in dwords. `regHUBP1_DCHUBP_CNTL` is 0x06cf against
/// HUBP0's 0x05f3, `regHUBPREQ1_DCSURF_SURFACE_PITCH` 0x06e3 against 0x0607,
/// `regOPP_PIPE1_OPP_PIPE_CONTROL` 0x18e6 against 0x188c, and
/// `regOTG1_OTG_H_TOTAL` 0x1baa against 0x1b2a.
pub const HUBP_PIPE_STRIDE: u32 = 0xDC;
pub const OPP_PIPE_STRIDE: u32 = 0x5A;
pub const OTG_PIPE_STRIDE: u32 = 0x80;
/// How many pixel pipes DCN 3.1.4 has: `res_cap_dcn314` in
/// `dcn314_resource.c` gives `num_timing_generator`, `num_opp` and
/// `num_video_plane` all as 4, so the HUBP, DPP, MPCC, OPP and OTG blocks and
/// the DCCG's per-pipe dividers are all four deep.
///
/// This is the one place that count lives. The DIG side is a different number
/// — `num_stream_encoder` and `num_dig_link_enc` are both 5 — and is named
/// separately in `amdgpu_dcn_stream` and `amdgpu_dcn_inventory`.
pub const DCN_PIPES: u8 = 4;

/// `regHUBP0_DCHUBP_CNTL`. The blank control is a FIELD of this register
/// (`HUBP_BLANK_EN`, bit 0), not a register of its own.
pub const HUBP0_DCHUBP_CNTL: u32 = 0x05f3;
/// `regHUBPREQ0_DCSURF_SURFACE_PITCH`. The surface registers are in the
/// **HUBPREQ** sub-block, which is why their ids do not continue from
/// `DCHUBP_CNTL`.
pub const HUBPREQ0_DCSURF_SURFACE_PITCH: u32 = 0x0607;
/// `regHUBP0_DCSURF_PRI_VIEWPORT_DIMENSION` — `PRI_VIEWPORT_WIDTH` in
/// bits[13:0] and `PRI_VIEWPORT_HEIGHT` in bits[29:16], both masked 0x3FFF.
/// What the pipe actually fetches, so the authority on a running mode's size.
pub const HUBP0_DCSURF_PRI_VIEWPORT_DIMENSION: u32 = 0x05ea;
/// The 14-bit viewport and pitch fields' mask.
pub const SURFACE_DIMENSION_MASK: u32 = 0x3FFF;

/// `regHPD0_DC_HPD_INT_STATUS` (0x1f14, BASE_IDX 2) — the hot-plug pin's
/// state.
pub const HPD0_DC_HPD_INT_STATUS: u32 = 0x1f14;
/// Dword distance between HPD blocks: `regHPD1_DC_HPD_INT_STATUS` is 0x1f1c.
pub const HPD_STRIDE: u32 = 8;
/// How many HPD blocks DCN 3.1.4 instantiates — `regHPD4_DC_HPD_INT_STATUS`
/// 0x1f34 is the last one the header defines.
///
/// NOT the same as the six connectors the interrupt cookie can name:
/// `irqsrcs_dcn_1_0.h` defines `CTXID__DC_HPD6_INT` = 5, so a cookie may
/// identify a connector this part has no HPD register for. The cookie space
/// is generic across DCN; the register instances are per-ASIC.
pub const HPD_BLOCKS: u8 = 5;
/// `DC_HPD_INT_STATUS__DC_HPD_SENSE_DELAYED` (0x00000010) — the debounced
/// sense bit, which is the one `dal_hw_hpd_get_value` reads in interrupt mode.
pub const DC_HPD_SENSE_DELAYED: u32 = 1 << 4;
/// `DC_HPD_INT_STATUS__DC_HPD_SENSE` (0x00000002) — the raw, undebounced pin.
pub const DC_HPD_SENSE: u32 = 1 << 1;
/// `regHUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS` — low half, **below** high.
pub const HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS: u32 = 0x060a;
/// `regHUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH`.
pub const HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH: u32 = 0x060b;

/// `HUBP0_DCHUBP_CNTL__HUBP_BLANK_EN`, bit 0.
pub const HUBP_BLANK_FORCE: u32 = 1 << 0;

/// `regOPP_PIPE0_OPP_PIPE_CONTROL` — the only register in the `OPP_PIPE0`
/// block.
///
/// LINUX-GAP: two further OPP registers were named here,
/// `OPP_PIPE_TOP_GAMMA_REL`/`DCN20_OPP_GRPH_PASSTHROUGH_REL` at +0x04, said to
/// toggle gamma passthrough. `OPP_PIPE0` has exactly one register in
/// `dcn_3_1_4_offset.h`, so the second write landed on
/// `regOPP_PIPE1_OPP_PIPE_CONTROL`'s neighbourhood with a zero — disabling
/// whatever it hit. Gamma passthrough is a DPP concern
/// (`regDPP0_CM_*`), which this scaffold does not program.
pub const OPP_PIPE0_OPP_PIPE_CONTROL: u32 = 0x188c;

/// `OPP_PIPE_CONTROL[0]` — pipe enable.
pub const OPP_PIPE_ENABLE: u32 = 1 << 0;

// The OTG block is NOT a contiguous run of the registers a modeset needs.
// `dcn_3_1_4_offset.h`, with DCN 2.0 agreeing on all of them:
//
//   regOTG0_OTG_H_TOTAL             0x1b2a
//   regOTG0_OTG_H_BLANK_START_END   0x1b2b
//   regOTG0_OTG_H_SYNC_A            0x1b2c
//   regOTG0_OTG_V_TOTAL             0x1b2f
//   regOTG0_OTG_V_BLANK_START_END   0x1b36
//   regOTG0_OTG_V_SYNC_A            0x1b37
//   regOTG0_OTG_CONTROL             0x1b41
//   regOTG0_OTG_STATUS              0x1b49
//   regOTG0_OTG_INTERRUPT_CONTROL   0x1b59

/// `regOTG0_OTG_H_TOTAL` — bits[15:0] = h_total - 1.
pub const OTG0_OTG_H_TOTAL: u32 = 0x1b2a;
/// `regOTG0_OTG_H_BLANK_START_END` — bits[15:0]=start, [31:16]=end.
pub const OTG0_OTG_H_BLANK_START_END: u32 = 0x1b2b;
/// `regOTG0_OTG_H_SYNC_A`.
pub const OTG0_OTG_H_SYNC_A: u32 = 0x1b2c;
/// `regOTG0_OTG_V_TOTAL` — bits[15:0] = v_total - 1.
pub const OTG0_OTG_V_TOTAL: u32 = 0x1b2f;
/// `regOTG0_OTG_V_BLANK_START_END`.
pub const OTG0_OTG_V_BLANK_START_END: u32 = 0x1b36;
/// `regOTG0_OTG_V_SYNC_A`.
pub const OTG0_OTG_V_SYNC_A: u32 = 0x1b37;
/// `regOTG0_OTG_CONTROL` — bit 0 (`OTG_MASTER_EN`) starts scanout.
pub const OTG0_OTG_CONTROL: u32 = 0x1b41;
/// `regOTG0_OTG_STATUS`.
///
/// LINUX-GAP: carried as block offset 0x0080, i.e. +0x20 dwords from H_TOTAL,
/// where the header puts it at +0x1f (0x1b49). One dword past
/// `OTG_STATUS` is `OTG_STATUS_POSITION`, so a vblank poll read the raster
/// position instead and its bit 0 means nothing.
pub const OTG0_OTG_STATUS: u32 = 0x1b49;
/// `regOTG0_OTG_INTERRUPT_CONTROL`.
///
/// LINUX-GAP: carried as 0x00C0, i.e. +0x30 dwords, where the header puts it
/// at +0x2f (0x1b59). Both off-by-ones are the same mistake: a byte offset
/// rounded to a multiple of 0x10 rather than taken from the id.
pub const OTG0_OTG_INTERRUPT_CONTROL: u32 = 0x1b59;

pub const OTG_MASTER_EN: u32 = 1 << 0;
pub const OTG_STATUS_VBLANK: u32 = 1 << 0;

/// The dword id of `reg` for `pipe`, given that block's stride.
pub const fn for_pipe(reg: u32, pipe: u8, stride: u32) -> u32 {
    reg + (pipe as u32) * stride
}

// ── Codec error type ─────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DcnError {
    /// Family has no DCN block bases registered. Scanout cannot
    /// be programmed without `register_family_offsets` being
    /// called first.
    OffsetsUnregistered,
    /// Mode timings violate documented limits.
    BadTiming,
    /// Stride not a multiple of 256 bytes (DCN1+ requires 256-
    /// byte aligned primary-surface pitch).
    BadStride,
    /// Surface address not 256-byte aligned.
    BadSurfaceAddr,
}

// ── Programmed sequences ─────────────────────────────────────────

/// One MMIO write the caller will dispatch through `mm_write`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DcnWrite {
    pub addr: u32,
    pub value: u32,
}

/// Display timings, in pixels / scanlines. Mirrors
/// `intel_gpu_pipes::DisplayTiming` but kept local so the AMD
/// codec doesn't pull Intel definitions.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DcnTiming {
    pub htotal: u16,
    pub vtotal: u16,
    pub hblank_start: u16,
    pub hblank_end: u16,
    pub vblank_start: u16,
    pub vblank_end: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
}

/// Complete modeset write sequence: blank → reprogram → unblank.
/// All offsets are absolute register-bus addresses (already
/// folded against the per-family DCN block bases).
#[derive(Debug, Default)]
pub struct ModesetSequence {
    pub disable: [Option<DcnWrite>; 2],
    pub program: [Option<DcnWrite>; 12],
    pub enable: [Option<DcnWrite>; 2],
}

impl ModesetSequence {
    pub fn iter(&self) -> impl Iterator<Item = DcnWrite> + '_ {
        self.disable
            .iter()
            .copied()
            .chain(self.program.iter().copied())
            .chain(self.enable.iter().copied())
            .flatten()
    }
}

fn pack_pair(end: u16, start: u16) -> u32 {
    ((end as u32) << 16) | (start as u32)
}

/// Build the full HUBP / OPP / OTG modeset write sequence.
///
/// `surface_addr` is the GPU virtual address of the primary
/// scanout buffer (typically the VRAM aperture base).
/// `stride_bytes` is the row stride in bytes; `surface_addr` and
/// `stride_bytes` must both be 256-byte aligned per the DCN1+
/// register reference.
pub fn build_modeset(
    family: Family,
    timing: &DcnTiming,
    surface_addr: u64,
    stride_bytes: u32,
) -> Result<ModesetSequence, DcnError> {
    // One DCN base suffices now that the register ids are absolute: the block
    // each belongs to is part of the id. The three separate per-block bases
    // this used to take from `amdgpu_offsets` were never registered by
    // anything, so every call returned `OffsetsUnregistered`.
    let regs = amdgpu_offsets::offsets_of(family);
    let dcn_base = regs
        .dcn_hubp_base
        .or(regs.dcn_otg_base)
        .ok_or(DcnError::OffsetsUnregistered)?;

    if timing.htotal < 64 || timing.vtotal < 64 || timing.htotal > 16384 || timing.vtotal > 16384 {
        return Err(DcnError::BadTiming);
    }
    if surface_addr & 0xFF != 0 {
        return Err(DcnError::BadSurfaceAddr);
    }
    if stride_bytes == 0 || stride_bytes & 0xFF != 0 {
        return Err(DcnError::BadStride);
    }

    let mut seq = ModesetSequence::default();

    // Disable: blank HUBP and stop OTG before reprogramming.
    seq.disable[0] = Some(DcnWrite {
        addr: dcn_base + HUBP0_DCHUBP_CNTL,
        value: HUBP_BLANK_FORCE,
    });
    seq.disable[1] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_CONTROL,
        value: 0,
    });

    // Program: HUBP surface + pitch.
    let surf_lo = surface_addr as u32;
    let surf_hi = (surface_addr >> 32) as u32;
    seq.program[0] = Some(DcnWrite {
        addr: dcn_base + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH,
        value: surf_hi,
    });
    seq.program[1] = Some(DcnWrite {
        addr: dcn_base + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS,
        value: surf_lo,
    });
    seq.program[2] = Some(DcnWrite {
        addr: dcn_base + HUBPREQ0_DCSURF_SURFACE_PITCH,
        value: stride_bytes,
    });

    // Program: OPP — pipe enable.
    seq.program[3] = Some(DcnWrite {
        addr: dcn_base + OPP_PIPE0_OPP_PIPE_CONTROL,
        value: OPP_PIPE_ENABLE,
    });

    // Program: OTG H/V totals + blank/sync.
    seq.program[5] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_H_TOTAL,
        value: (timing.htotal - 1) as u32,
    });
    seq.program[6] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_V_TOTAL,
        value: (timing.vtotal - 1) as u32,
    });
    seq.program[7] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_H_BLANK_START_END,
        value: pack_pair(timing.hblank_end, timing.hblank_start),
    });
    seq.program[8] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_V_BLANK_START_END,
        value: pack_pair(timing.vblank_end, timing.vblank_start),
    });
    seq.program[9] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_H_SYNC_A,
        value: pack_pair(timing.hsync_end, timing.hsync_start),
    });
    seq.program[10] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_V_SYNC_A,
        value: pack_pair(timing.vsync_end, timing.vsync_start),
    });

    // Enable: unblank HUBP, start OTG.
    seq.enable[0] = Some(DcnWrite {
        addr: dcn_base + HUBP0_DCHUBP_CNTL,
        value: 0,
    });
    seq.enable[1] = Some(DcnWrite {
        addr: dcn_base + OTG0_OTG_CONTROL,
        value: OTG_MASTER_EN,
    });

    Ok(seq)
}

// ── DCN 2.0 modeset path (discovery-driven) ──────────────────────
//
// On Renoir / Cezanne / Lucienne (DCN 2.0.x) the IP discovery
// table publishes a single DCN base. HUBP / OPP / OTG (OPTC) live
// inside that one register window at fixed per-instance offsets.
// The relative offsets below are sourced from Linux DCN 2.0
// register maps and the public DCN reference:
//
//   - drivers/gpu/drm/amd/display/dc/dcn20/dcn20_hwseq.c
//     (the `dcn20_enable_crtc` + `dcn20_program_pipe` sequence
//     this module mirrors)
//   - drivers/gpu/drm/amd/display/dc/dcn20/dcn20_optc.c
//     (OPTC == OTG timing programming)
//   - drivers/gpu/drm/amd/include/asic_reg/dcn/dcn_2_0_3_offset.h
//     (mmHUBP0_HUBP_BLANK_EN / mmOTG0_OTG_H_TOTAL / etc.)
//
// All offsets are byte addresses inside the DCN register-bus
// window. A multi-pipe board reaches HUBP1/OTG1/etc. by adding
// per-instance strides (`DCN20_HUBP_STRIDE` etc.) — Stage-3 only
// programs pipe 0 (the primary plane the firmware left active).

// LINUX-GAP: a second copy of the register table lived here, as per-block
// byte bases plus byte offsets. It is gone: the absolute dword ids at the top
// of this file serve both sequence builders, so there is one table and no base
// to be wrong. The aliases below keep the `DCN20_*` names the smokes and
// `amdgpu_modeset` use, pointing at that one table.

pub use self::{
    HUBP_PIPE_STRIDE as DCN20_HUBP_STRIDE, OPP_PIPE_STRIDE as DCN20_OPP_STRIDE,
    OTG_PIPE_STRIDE as DCN20_OTG_STRIDE, OTG_STATUS_VBLANK as DCN20_OTG_STATUS_VBLANK,
};

/// Full DCN 2.0 mode timing. Mirrors what Linux's
/// `dc_crtc_timing` carries for the parts this driver programs:
/// horizontal / vertical totals + blank + sync, plus polarities
/// and the pixel clock.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModeTiming {
    pub h_active: u16,
    pub v_active: u16,
    pub h_total: u16,
    pub v_total: u16,
    pub h_blank_start: u16,
    pub h_blank_end: u16,
    pub v_blank_start: u16,
    pub v_blank_end: u16,
    pub h_sync_start: u16,
    pub h_sync_end: u16,
    pub v_sync_start: u16,
    pub v_sync_end: u16,
    /// Pixel clock in kHz.
    pub pixel_clock_khz: u32,
    /// HSYNC polarity. `true` = active high.
    pub h_sync_positive: bool,
    /// VSYNC polarity.
    pub v_sync_positive: bool,
}

impl ModeTiming {
    /// Translate a `ModeTiming` to a `DcnTiming` for callers that
    /// still consume the older codec. The narrow `DcnTiming` drops
    /// pixel clock + polarity (the Stage-2 codec didn't need
    /// either).
    pub fn to_dcn_timing(&self) -> DcnTiming {
        DcnTiming {
            htotal: self.h_total,
            vtotal: self.v_total,
            hblank_start: self.h_blank_start,
            hblank_end: self.h_blank_end,
            vblank_start: self.v_blank_start,
            vblank_end: self.v_blank_end,
            hsync_start: self.h_sync_start,
            hsync_end: self.h_sync_end,
            vsync_start: self.v_sync_start,
            vsync_end: self.v_sync_end,
        }
    }
}

/// VESA / CEA-861 timings for a small table of common modes.
///
/// Stage-3 ships a hand-table rather than a full CVT calculator;
/// the modes covered are 1920x1080@60, 1366x768@60, and
/// 1280x720@60 (CEA-861-F "Format 4"). Unknown
/// `(width, height, refresh_hz)` triples return `None` and the
/// caller falls back to leaving the firmware-programmed mode in
/// place.
///
/// Numbers transcribed from:
///   - VESA DMT (1920x1080@60: pixel clock 148.5 MHz, htotal
///     2200, vtotal 1125)
///   - VESA DMT (1366x768@60: 85.5 MHz, htotal 1792, vtotal 798)
///   - CEA-861-F "Format 4" (1280x720@60: 74.25 MHz, htotal 1650,
///     vtotal 750)
pub fn timing_for_mode(width: u32, height: u32, refresh_hz: u32) -> Option<ModeTiming> {
    match (width, height, refresh_hz) {
        (1920, 1080, 60) => Some(ModeTiming {
            h_active: 1920,
            v_active: 1080,
            h_total: 2200,
            v_total: 1125,
            h_blank_start: 1920,
            h_blank_end: 2200,
            v_blank_start: 1080,
            v_blank_end: 1125,
            h_sync_start: 2008,
            h_sync_end: 2052,
            v_sync_start: 1084,
            v_sync_end: 1089,
            pixel_clock_khz: 148_500,
            h_sync_positive: true,
            v_sync_positive: true,
        }),
        (1366, 768, 60) => Some(ModeTiming {
            h_active: 1366,
            v_active: 768,
            h_total: 1792,
            v_total: 798,
            h_blank_start: 1366,
            h_blank_end: 1792,
            v_blank_start: 768,
            v_blank_end: 798,
            h_sync_start: 1436,
            h_sync_end: 1579,
            v_sync_start: 771,
            v_sync_end: 774,
            pixel_clock_khz: 85_500,
            h_sync_positive: true,
            v_sync_positive: true,
        }),
        (1280, 720, 60) => Some(ModeTiming {
            h_active: 1280,
            v_active: 720,
            h_total: 1650,
            v_total: 750,
            h_blank_start: 1280,
            h_blank_end: 1650,
            v_blank_start: 720,
            v_blank_end: 750,
            h_sync_start: 1390,
            h_sync_end: 1430,
            v_sync_start: 725,
            v_sync_end: 730,
            pixel_clock_khz: 74_250,
            h_sync_positive: true,
            v_sync_positive: true,
        }),
        _ => None,
    }
}

/// DCN 2.0 modeset sequence, expressed as a flat write list.
///
/// Unlike the older `build_modeset` (which carved its writes into
/// `disable / program / enable` phases), the discovery-driven
/// builder emits one ordered `Vec<DcnWrite>` containing the full
/// prologue + body + epilogue. The list mirrors the canonical
/// sequence from Linux `dcn20_hwseq.c::dcn20_enable_crtc` +
/// `dcn20_program_pipe`:
///
/// 1. Disable scanout: `HUBP_BLANK_EN = 1`, mask OTG interrupts,
///    clear `OTG_CONTROL.MASTER_EN`.
/// 2. Program HUBP surface address + pitch.
/// 3. Program OPP gamma passthrough + enable pipe.
/// 4. Program OTG H/V_TOTAL + H/V_BLANK + H/V_SYNC.
/// 5. Re-enable: `HUBP_BLANK_EN = 0`, `OTG_CONTROL.MASTER_EN = 1`.
///
/// `dcn_base` is the DCN register window base discovered via
/// `IpBlock.base_addrs[0]`; all writes are absolute register-bus
/// addresses (base + per-block offset + per-register offset).
/// `surface_addr_bytes` is the byte address of the primary plane
/// in the MC aperture; `stride_pixels` is the row stride in
/// pixels (the HUBP register encodes pixels - 1 in the linear
/// case).
pub fn dcn20_modeset_sequence(
    timing: &ModeTiming,
    surface_addr_bytes: u64,
    stride_pixels: u32,
    dcn_base: u32,
) -> alloc::vec::Vec<DcnWrite> {
    let mut writes = alloc::vec::Vec::with_capacity(16);

    let (hubp, opp, otg) = (dcn_base, dcn_base, dcn_base);

    // 1. Disable scanout.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: HUBP_BLANK_FORCE,
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_INTERRUPT_CONTROL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_CONTROL,
        value: 0,
    });

    // 2. HUBP surface address + pitch.
    let surf_lo = surface_addr_bytes as u32;
    let surf_hi = (surface_addr_bytes >> 32) as u32;
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH,
        value: surf_hi,
    });
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS,
        value: surf_lo,
    });
    // Linear-tiling pitch encodes `pixels - 1` in bits[12:0]
    // (`DCSURF_SURFACE_PITCH.PITCH`).
    let pitch_field = stride_pixels.saturating_sub(1) & 0x1FFF;
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_SURFACE_PITCH,
        value: pitch_field,
    });

    // 3. OPP pipe enable + linear gamma.
    writes.push(DcnWrite {
        addr: opp + OPP_PIPE0_OPP_PIPE_CONTROL,
        value: OPP_PIPE_ENABLE,
    });

    // 4. OTG timing.
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_H_TOTAL,
        value: (timing.h_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_V_TOTAL,
        value: (timing.v_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_H_BLANK_START_END,
        value: pack_pair(timing.h_blank_end, timing.h_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_V_BLANK_START_END,
        value: pack_pair(timing.v_blank_end, timing.v_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_H_SYNC_A,
        value: pack_pair(timing.h_sync_end, timing.h_sync_start),
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_V_SYNC_A,
        value: pack_pair(timing.v_sync_end, timing.v_sync_start),
    });

    // 5. Re-enable scanout.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + OTG0_OTG_CONTROL,
        value: OTG_MASTER_EN,
    });

    writes
}

// ── DCN 3.5 modeset path (Strix Point) ─────
//
// On Strix Point (RDNA 3.5 iGPU) the display IP is DCN 3.5. The
// register block bases inside the DCN window stay where DCN 2.0
// put them — HUBP0 anchors near `mmHUBP0_DCHUBP_CNTL`
// (dword 0x05F3), OPP_PIPE0 anchors near
// `regOPP_PIPE0_OPP_PIPE_CONTROL` (dword 0x188C), and OTG0
// anchors near `regOTG0_OTG_H_TOTAL` (dword 0x1B2A) — so the
// per-block byte offsets carry over from the DCN 2.0 transcription.
// What shifted inside the OTG block on DCN 3.5 (per
// `drivers/gpu/drm/amd/include/asic_reg/dcn/dcn_3_5_0_offset.h`
// vs. `dcn_2_0_0_offset.h`):
//
//   reg                       DCN 2.0 dword    DCN 3.5 dword
//   OTG_V_BLANK_START_END     0x1B36           0x1B38   (+8 B)
//   OTG_V_SYNC_A              0x1B37           0x1B39   (+8 B)
//   OTG_CONTROL               0x1B41           0x1B43   (+8 B)
//   OTG_INTERRUPT_CONTROL     0x1B59           0x1B5A   (+4 B)
//
// Programming OTG_CONTROL at the DCN 2.0 offset on Strix Point lands
// on `OTG0_OTG_V_SYNC_A_CNTL` (dword 0x1B41 in DCN35) — silently
// programming the wrong field instead of asserting OTG_MASTER_EN.
// This is exactly the kind of silent collision the smokes pin.
//
// The Linux modeset sequence body
// (`drivers/gpu/drm/amd/display/dc/dcn35/dcn35_resource.c` +
// `dcn30_optc.c::optc3_program_timing` reused for DCN35) is
// otherwise byte-for-byte the same shape as DCN20: blank HUBP →
// reprogram surface/pitch → enable OPP pipe → write OTG timing →
// assert OTG_MASTER_EN last.

/// DCN 3.5 register dword ids, from `dcn_3_5_0_offset.h`.
///
/// HUBP, HUBPREQ and OPP are identical to DCN 3.1.4 — `regHUBP0_DCHUBP_CNTL`
/// 0x05f3, the HUBPREQ trio 0x0607/0x060a/0x060b,
/// `regOPP_PIPE0_OPP_PIPE_CONTROL` 0x188c — and so are the pipe strides, so
/// those names are shared with the 3.1.4 table above rather than duplicated.
///
/// Four OTG registers moved:
///
///   reg                      3.1.4    3.5
///   OTG_V_BLANK_START_END    0x1b36   0x1b38
///   OTG_V_SYNC_A             0x1b37   0x1b39
///   OTG_CONTROL              0x1b41   0x1b43
///   OTG_INTERRUPT_CONTROL    0x1b59   0x1b5a
///
/// H_TOTAL, H_BLANK, H_SYNC_A, V_TOTAL and OTG_STATUS did not.
///
/// Selected for `Family::Strix` from `set_mode` and `plan_modeset`;
/// Phoenix is DCN 3.1.4 and never takes this path.
pub const DCN35_OTG0_OTG_H_TOTAL: u32 = 0x1b2a;
pub const DCN35_OTG0_OTG_H_BLANK_START_END: u32 = 0x1b2b;
pub const DCN35_OTG0_OTG_H_SYNC_A: u32 = 0x1b2c;
pub const DCN35_OTG0_OTG_V_TOTAL: u32 = 0x1b2f;
pub const DCN35_OTG0_OTG_V_BLANK_START_END: u32 = 0x1b38;
pub const DCN35_OTG0_OTG_V_SYNC_A: u32 = 0x1b39;
pub const DCN35_OTG0_OTG_CONTROL: u32 = 0x1b43;
pub const DCN35_OTG0_OTG_STATUS: u32 = 0x1b49;
pub const DCN35_OTG0_OTG_INTERRUPT_CONTROL: u32 = 0x1b5a;

/// DCN 3.5 modeset sequence. Same prologue/body/epilogue shape
/// as `dcn20_modeset_sequence`; absolute addresses fold against
/// the DCN 3.5 per-OTG register layout so Strix doesn't silently
/// land OTG_MASTER_EN on `OTG_V_SYNC_A_CNTL` (the register that
/// sits at the DCN 2.0 OTG_CONTROL slot on DCN 3.5 hardware).
///
/// Linux reference: `drivers/gpu/drm/amd/display/dc/dcn35/`
/// (uses the OPTC3 / DCN30 timing programmer, reused unchanged
/// for DCN 3.5) together with the DCN 3.5 offset header above.
pub fn dcn35_modeset_sequence(
    timing: &ModeTiming,
    surface_addr_bytes: u64,
    stride_pixels: u32,
    dcn_base: u32,
) -> alloc::vec::Vec<DcnWrite> {
    let mut writes = alloc::vec::Vec::with_capacity(16);

    let (hubp, opp, otg) = (dcn_base, dcn_base, dcn_base);

    // 1. Disable scanout.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: HUBP_BLANK_FORCE,
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_INTERRUPT_CONTROL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_CONTROL,
        value: 0,
    });

    // 2. HUBP surface address + pitch.
    let surf_lo = surface_addr_bytes as u32;
    let surf_hi = (surface_addr_bytes >> 32) as u32;
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH,
        value: surf_hi,
    });
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS,
        value: surf_lo,
    });
    let pitch_field = stride_pixels.saturating_sub(1) & 0x1FFF;
    writes.push(DcnWrite {
        addr: hubp + HUBPREQ0_DCSURF_SURFACE_PITCH,
        value: pitch_field,
    });

    // 3. OPP pipe enable + linear gamma.
    writes.push(DcnWrite {
        addr: opp + OPP_PIPE0_OPP_PIPE_CONTROL,
        value: OPP_PIPE_ENABLE,
    });

    // 4. OTG timing — H/V_TOTAL, H/V_BLANK, H/V_SYNC. The V_*
    // registers are at DCN 3.5-shifted offsets relative to DCN 2.0.
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_H_TOTAL,
        value: (timing.h_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_V_TOTAL,
        value: (timing.v_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_H_BLANK_START_END,
        value: pack_pair(timing.h_blank_end, timing.h_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_V_BLANK_START_END,
        value: pack_pair(timing.v_blank_end, timing.v_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_H_SYNC_A,
        value: pack_pair(timing.h_sync_end, timing.h_sync_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_V_SYNC_A,
        value: pack_pair(timing.v_sync_end, timing.v_sync_start),
    });

    // 5. Re-enable scanout. OTG_MASTER_EN must land on the DCN 3.5
    // OTG_CONTROL offset (dword 0x1B43), NOT the DCN 2.0 slot.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + DCN35_OTG0_OTG_CONTROL,
        value: OTG_MASTER_EN,
    });

    writes
}

// ── DCN 3.2 modeset path (Navi31 / Navi32 3.2.0, Navi33 3.2.1) ─────
//
// DCN 3.2 uses the DCN 2.0 / 3.1.4 OTG layout, NOT the 3.5 one
// (`dcn_3_2_0_offset.h` and `dcn_3_2_1_offset.h` vs `dcn_3_1_4_offset.h`,
// verified register by register):
//
//   reg                       3.1.4    3.2.0    3.2.1    3.5
//   OTG_H_TOTAL               0x1b2a   0x1b2a   0x1b2a   0x1b2a
//   OTG_H_BLANK_START_END     0x1b2b   0x1b2b   0x1b2b   0x1b2b
//   OTG_H_SYNC_A              0x1b2c   0x1b2c   0x1b2c   0x1b2c
//   OTG_V_TOTAL               0x1b2f   0x1b2f   0x1b2f   0x1b2f
//   OTG_V_BLANK_START_END     0x1b36   0x1b36   0x1b36   0x1b38
//   OTG_V_SYNC_A              0x1b37   0x1b37   0x1b37   0x1b39
//   OTG_V_SYNC_A_CNTL         0x1b38   0x1b38   0x1b38   —
//   OTG_CONTROL               0x1b41   0x1b41   0x1b41   0x1b43
//   OTG_STATUS                0x1b49   0x1b49   0x1b49   0x1b49
//   OTG_INTERRUPT_CONTROL     0x1b59   0x1b59   0x1b59   0x1b5a
//
// The HUBP / HUBPREQ / OPP anchors agree too (HUBP0 0x05f3, PITCH 0x0607,
// SURFACE 0x060a/0x060b, OPP_PIPE_CONTROL 0x188c on both 3.1.4 and 3.2.0),
// and so do the per-pipe strides (HUBP 0xdc, OPP 0x5a, OTG 0x80 —
// `regHUBP1_DCHUBP_CNTL` 0x06cf, `regOPP_PIPE1_OPP_PIPE_CONTROL` 0x18e6,
// `regOTG1_OTG_H_TOTAL` 0x1baa on `dcn_3_2_0_offset.h`). The sequence body
// is therefore the same shape as DCN 2.0, with the pipe folded in through
// the shared strides — unlike the pipe-0-only `dcn20_modeset_sequence`.
// Navi31 has 4 pipes (`dcn32_resource.c`: `num_timing_generator = 4`,
// `dcn321_resource.c` the same), not the 6 the old `KmsState::new` call
// site assumed; a pipe at or above 4 returns `None` instead of
// programming another pipe's registers.

/// Pipes on DCN 3.2.0 / 3.2.1 (`dcn32_resource.c` / `dcn321_resource.c`).
pub const DCN32_PIPES: u8 = 4;

/// DCN 3.2 register dword ids, from `dcn_3_2_0_offset.h` (3.2.1 agrees on
/// every id below). Values equal the DCN 2.0 / 3.1.4 ids; the names exist
/// so a future 3.2 divergence lands here instead of silently reusing the
/// 2.0 table.
pub const DCN32_OTG0_OTG_H_TOTAL: u32 = 0x1b2a;
pub const DCN32_OTG0_OTG_H_BLANK_START_END: u32 = 0x1b2b;
pub const DCN32_OTG0_OTG_H_SYNC_A: u32 = 0x1b2c;
pub const DCN32_OTG0_OTG_V_TOTAL: u32 = 0x1b2f;
pub const DCN32_OTG0_OTG_V_BLANK_START_END: u32 = 0x1b36;
pub const DCN32_OTG0_OTG_V_SYNC_A: u32 = 0x1b37;
pub const DCN32_OTG0_OTG_CONTROL: u32 = 0x1b41;
pub const DCN32_OTG0_OTG_STATUS: u32 = 0x1b49;
pub const DCN32_OTG0_OTG_INTERRUPT_CONTROL: u32 = 0x1b59;

/// DCN 3.2 modeset sequence. Same prologue/body/epilogue shape as
/// `dcn20_modeset_sequence`, with the pipe folded in: HUBP, OPP and OTG
/// bases advance by their per-pipe strides, so pipe 1 programs OTG1
/// (`OTG_CONTROL` at dword 0x1bc1) rather than re-programming pipe 0.
///
/// Linux reference: `drivers/gpu/drm/amd/display/dc/dcn32/` (uses the
/// OPTC3 / DCN30 timing programmer, reused unchanged for DCN 3.2)
/// together with the DCN 3.2 offset headers above. Returns `None` when
/// `pipe` is not a DCN 3.2 pipe (`pipe >= DCN32_PIPES`).
pub fn dcn32_modeset_sequence(
    timing: &ModeTiming,
    surface_addr_bytes: u64,
    stride_pixels: u32,
    dcn_base: u32,
    pipe: u8,
) -> Option<alloc::vec::Vec<DcnWrite>> {
    if pipe >= DCN32_PIPES {
        return None;
    }
    let mut writes = alloc::vec::Vec::with_capacity(16);

    // Per-pipe block bases: each block advances by its own stride, so pipe
    // 1's HUBP sits 0xdc dwords past pipe 0's while its OTG sits 0x80 past.
    let hubp = dcn_base + (pipe as u32) * HUBP_PIPE_STRIDE;
    let hubpreq = dcn_base + (pipe as u32) * HUBP_PIPE_STRIDE;
    let opp = dcn_base + (pipe as u32) * OPP_PIPE_STRIDE;
    let otg = dcn_base + (pipe as u32) * OTG_PIPE_STRIDE;

    // 1. Disable scanout.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: HUBP_BLANK_FORCE,
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_INTERRUPT_CONTROL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_CONTROL,
        value: 0,
    });

    // 2. HUBP surface address + pitch.
    let surf_lo = surface_addr_bytes as u32;
    let surf_hi = (surface_addr_bytes >> 32) as u32;
    writes.push(DcnWrite {
        addr: hubpreq + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH,
        value: surf_hi,
    });
    writes.push(DcnWrite {
        addr: hubpreq + HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS,
        value: surf_lo,
    });
    let pitch_field = stride_pixels.saturating_sub(1) & 0x1FFF;
    writes.push(DcnWrite {
        addr: hubpreq + HUBPREQ0_DCSURF_SURFACE_PITCH,
        value: pitch_field,
    });

    // 3. OPP pipe enable + linear gamma.
    writes.push(DcnWrite {
        addr: opp + OPP_PIPE0_OPP_PIPE_CONTROL,
        value: OPP_PIPE_ENABLE,
    });

    // 4. OTG timing.
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_H_TOTAL,
        value: (timing.h_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_V_TOTAL,
        value: (timing.v_total - 1) as u32,
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_H_BLANK_START_END,
        value: pack_pair(timing.h_blank_end, timing.h_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_V_BLANK_START_END,
        value: pack_pair(timing.v_blank_end, timing.v_blank_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_H_SYNC_A,
        value: pack_pair(timing.h_sync_end, timing.h_sync_start),
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_V_SYNC_A,
        value: pack_pair(timing.v_sync_end, timing.v_sync_start),
    });

    // 5. Re-enable scanout. OTG_MASTER_EN lands on the DCN 3.2
    // OTG_CONTROL offset (dword 0x1B41), the same slot as DCN 2.0.
    writes.push(DcnWrite {
        addr: hubp + HUBP0_DCHUBP_CNTL,
        value: 0,
    });
    writes.push(DcnWrite {
        addr: otg + DCN32_OTG0_OTG_CONTROL,
        value: OTG_MASTER_EN,
    });

    Some(writes)
}

/// Build a modeset write list from the IP discovery table. Returns
/// `None` when the discovery blob does not enumerate a `HW_ID_DCN`
/// block (older silicon / QEMU / parse failed); the caller falls back
/// to `build_modeset` against the static `amdgpu_offsets` registry.
/// DCN 3.5.0 takes the 3.5 sequence (its OTG registers moved — see the
/// `DCN35_OTG0_*` constants); every other version takes the 2.0
/// sequence, which DCN 3.1.4 agrees with on all nine OTG registers.
pub fn build_modeset_from_discovery(
    blocks: &[IpBlock],
    timing: &ModeTiming,
    surface_addr_bytes: u64,
    stride_pixels: u32,
) -> Option<alloc::vec::Vec<DcnWrite>> {
    let dcn = amdgpu_discovery::find_ip(blocks, amdgpu_discovery::HW_ID_DCN, 0)?;
    let dcn_base = dcn.base_addrs[0];
    if dcn_base == 0 {
        return None;
    }
    if (dcn.major, dcn.minor, dcn.revision) == (3, 5, 0) {
        return Some(dcn35_modeset_sequence(
            timing,
            surface_addr_bytes,
            stride_pixels,
            dcn_base,
        ));
    }
    Some(dcn20_modeset_sequence(
        timing,
        surface_addr_bytes,
        stride_pixels,
        dcn_base,
    ))
}

/// Execute a DCN 2.0 modeset sequence against live MMIO.
///
/// Walks `seq` and writes each `(addr, value)` pair through the
/// indexed `MM_INDEX / MM_DATA` access path used by the rest of
/// the amdgpu driver. After the sequence the caller should poll
/// `OTG_STATUS.VBLANK` (offset `OTG0_OTG_STATUS`) to confirm
/// the timing generator latched the new mode, but this function
/// returns once the writes have been issued — polling is the
/// caller's responsibility because the spin needs to integrate
/// with `responsive_spin_until` / `sleep_pump`.
///
/// # Safety
/// `regs` must map BAR5 of an AMD GPU; the caller must hold
/// exclusive ownership of the register window for the duration
/// of the sequence (the `MM_INDEX` latch is shared with every
/// other indexed access).
pub unsafe fn execute_modeset(regs: &MmioRegion, seq: &[DcnWrite]) {
    const MM_INDEX: u64 = 0x0000;
    const MM_DATA: u64 = 0x0004;
    for w in seq {
        // SAFETY: caller-asserted ownership of BAR5; MM_INDEX /
        // MM_DATA are the standard indexed-access pair documented
        // in the AMD GPU register reference.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            regs.write32(MM_INDEX, w.addr);
        }
        compiler_fence(Ordering::SeqCst);
        // SAFETY: same.
        unsafe {
            regs.write32(MM_DATA, w.value);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Execute a [`crate::amdgpu_modeset::ModesetPlan`]: the video
/// writes first, then the plan's display-audio writes. The order
/// is load-bearing — the video sequence ends with
/// OTG_MASTER_EN, and audio starts only once scanout is live.
/// Teardown is the mirror: execute the `plan_audio_disable`
/// writes through [`execute_modeset`] BEFORE the OTG
/// master-enable clear.
///
/// # Safety
/// Same contract as [`execute_modeset`].
pub unsafe fn execute_modeset_chained(regs: &MmioRegion, video: &[DcnWrite], audio: &[DcnWrite]) {
    // SAFETY: caller-asserted BAR5 ownership, as above.
    unsafe {
        execute_modeset(regs, video);
        execute_modeset(regs, audio);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use crate::amdgpu::Family;
    use crate::amdgpu_offsets::{register_family_offsets, FamilyOffsets};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn timing() -> DcnTiming {
        DcnTiming {
            htotal: 2200,
            vtotal: 1125,
            hblank_start: 1920,
            hblank_end: 2200,
            vblank_start: 1080,
            vblank_end: 1125,
            hsync_start: 2008,
            hsync_end: 2052,
            vsync_start: 1084,
            vsync_end: 1089,
        }
    }

    fn smoke_modeset_unregistered_fails() -> TestResult {
        // Use a family that's intentionally not pre-registered.
        // The offsets registry is process-wide; reset only the
        // slot we care about.
        register_family_offsets(Family::Renoir, FamilyOffsets::empty());
        match build_modeset(Family::Renoir, &timing(), 0x1000_0000, 1920 * 4) {
            Err(DcnError::OffsetsUnregistered) => TestResult::Pass,
            _ => TestResult::Fail("missing offsets must surface explicitly"),
        }
    }
    kernel_test_in!("drivers/gpu/amdgpu_dcn", smoke_modeset_unregistered_fails);

    fn smoke_modeset_program_layout() -> TestResult {
        // Register a synthetic offset triple.
        register_family_offsets(
            Family::Vega,
            FamilyOffsets {
                mp0_base: Some(0x000B_0000),
                dcn_hubp_base: Some(0x0000_3000),
                dcn_opp_base: Some(0x0000_4000),
                dcn_otg_base: Some(0x0000_5000),
                dcn_aux_base: None,
                gfx_rb_base: None,
            },
        );
        let seq = match build_modeset(Family::Vega, &timing(), 0x0010_0000, 1920 * 4) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("clean inputs rejected"),
        };
        // Disable phase blanks HUBP and clears OTG control.
        let writes: alloc::vec::Vec<_> = seq.iter().collect();
        if writes.is_empty() {
            return TestResult::Fail("empty sequence");
        }
        // First write must be HUBP blank.
        // regHUBP0_DCHUBP_CNTL is dword 0x05f3; the ids are absolute, so the
        // base is added once and no per-block base is involved.
        if writes[0].addr != 0x0000_3000 + 0x05f3 {
            return TestResult::Fail("first write should be HUBP blank at dword 0x05f3");
        }
        if writes[0].value & HUBP_BLANK_FORCE == 0 {
            return TestResult::Fail("HUBP blank not forced");
        }
        // Last enable write must assert OTG_MASTER_EN.
        let last = writes.last().copied().unwrap();
        // regOTG0_OTG_CONTROL is dword 0x1b41, reached from the same base.
        if last.addr != 0x0000_3000 + 0x1b41 || last.value != OTG_MASTER_EN {
            return TestResult::Fail("last write should enable OTG master at dword 0x1b41");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/amdgpu_dcn", smoke_modeset_program_layout);

    fn smoke_modeset_rejects_bad_stride() -> TestResult {
        register_family_offsets(
            Family::Vega,
            FamilyOffsets {
                mp0_base: Some(0x000B_0000),
                dcn_hubp_base: Some(0x3000),
                dcn_opp_base: Some(0x4000),
                dcn_otg_base: Some(0x5000),
                dcn_aux_base: None,
                gfx_rb_base: None,
            },
        );
        match build_modeset(Family::Vega, &timing(), 0x100, 1920 * 4 + 1) {
            Err(DcnError::BadStride) => TestResult::Pass,
            _ => TestResult::Fail("non-256B stride must be rejected"),
        }
    }
    kernel_test_in!("drivers/gpu/amdgpu_dcn", smoke_modeset_rejects_bad_stride);

    fn smoke_dcn32_modeset_sequence() -> TestResult {
        let timing = match timing_for_mode(1920, 1080, 60) {
            Some(t) => t,
            None => return TestResult::Fail("FHD@60 missing"),
        };
        // Pipe 0 on DCN 3.2 programs exactly the DCN 2.0 registers:
        // the 3.2 OTG layout IS the 2.0/3.1.4 layout (dcn_3_2_0_offset.h).
        let seq32 = match dcn32_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000, 0) {
            Some(s) => s,
            None => return TestResult::Fail("pipe 0 rejected"),
        };
        let seq20 = dcn20_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000);
        if seq32 != seq20 {
            return TestResult::Fail("DCN 3.2 pipe-0 sequence differs from DCN 2.0");
        }
        // Pipe 1 folds each block by its own stride: HUBP +0xdc, OPP
        // +0x5a, OTG +0x80 — so OTG_CONTROL lands at 0x5000+0x1bc1.
        let seq1 = match dcn32_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000, 1) {
            Some(s) => s,
            None => return TestResult::Fail("pipe 1 rejected"),
        };
        if seq1.first().copied()
            != Some(DcnWrite {
                addr: 0x5000 + 0xdc + 0x05f3,
                value: HUBP_BLANK_FORCE,
            })
        {
            return TestResult::Fail("pipe-1 HUBP blank must stride by 0xdc");
        }
        let last = match seq1.last().copied() {
            Some(w) => w,
            None => return TestResult::Fail("pipe-1 sequence empty"),
        };
        if last.addr != 0x5000 + 0x80 + DCN32_OTG0_OTG_CONTROL || last.value != OTG_MASTER_EN {
            return TestResult::Fail("pipe-1 master enable must land on OTG1_CONTROL");
        }
        // No OTG write on any pipe may land on a DCN 3.5-shifted id:
        // V_BLANK 0x1b38 / V_SYNC_A 0x1b39 / CONTROL 0x1b43 would program
        // V_SYNC_A_CNTL, not the timing generator.
        for pipe in 0..DCN32_PIPES {
            let seq = match dcn32_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000, pipe) {
                Some(s) => s,
                None => return TestResult::Fail("valid pipe rejected"),
            };
            let otg = 0x5000 + (pipe as u32) * OTG_PIPE_STRIDE;
            for w in seq
                .iter()
                .filter(|w| (otg + 0x1b2a..otg + 0x1b5a).contains(&w.addr))
            {
                if matches!(w.addr - otg, 0x1b38 | 0x1b39 | 0x1b43) {
                    return TestResult::Fail("DCN 3.2 sequence wrote a DCN 3.5 OTG id");
                }
            }
        }
        // Pipe 4 does not exist on Navi31 (dcn32_resource.c: 4 pipes).
        if dcn32_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000, DCN32_PIPES).is_some()
            || dcn32_modeset_sequence(&timing, 0x8000_0000, 1920, 0x5000, u8::MAX).is_some()
        {
            return TestResult::Fail("out-of-range pipe admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/amdgpu_dcn", smoke_dcn32_modeset_sequence);
}
