// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DCN 3.0 (Navi22) display mode math and HUBP register derivation for up to
//! six planes, one per stream, planned jointly. A plane may be positioned and
//! scaled: its DSCL ratios, taps and recout come in as
//! `resource_build_scaling_params` produces them ([`Scale`]). Parameters are
//! `dcn3_0_ip` / `dcn3_0_soc` from Linux `dml/dcn30/dcn30_fpu.c`; the
//! algorithm follows `display_mode_vba_30.c` — the ODM choice of
//! `dml30_ModeSupportAndSystemConfigurationFull` and
//! `DISPCLKDPPCLKDCFCLKDeepSleepPrefetchParametersWatermarksAndPerformanceCalculation`
//! with the helpers it calls — under the prefetch-mode policy of
//! `dcn30_internal_validate_bw`, and the register encoding follows
//! `display_rq_dlg_calc_30.c`. The fixed-point type and the shared result
//! structures come from [`crate::amdgpu_dml`]; none of its DCN3.1.4 constants
//! are used here.
//!
//! Scope, as Linux would see it: GPUVM and HostVM disabled (DCN30 scanout uses
//! physical MC addresses), no DCC, no dynamic metadata, no writeback, at most
//! the one 256-wide 32-bpp cursor `dcn20_populate_dml_pipes_from_context`
//! always budgets for a graphics plane (`number_of_cursors` = 1), progressive
//! scan, packed linear RGB, scaled through the 4:4:4 RGB DSCL path (one ratio
//! and tap pair, no chroma); ODM 2:1 where mode support needs it (never 4:1),
//! DSC as an input (slices and compressed bpp), no MPC combine (DCN30's
//! `MPC_SPLIT_DYNAMIC` may split a plane to stay at a lower state; here the
//! voltage-level search moves up to the lowest state one pipe per plane
//! supports, as `MPC_SPLIT_AVOID` would), and OTGs never synchronized
//! (`disable_timing_sync`). The bounding box is `dcn30_update_bw_bounding_box`'s
//! ([`States`]); the plan is the lowest state `dcn30_internal_validate_bw`
//! accepts ([`plan_joint_lowest`]), with `dcn30_fpu_calculate_wm_and_dlg`'s
//! watermark sets A–D. Every plane shares one DISPCLK, one DPPCLK DFS step,
//! the return bandwidth, the VStartup search and the watermark sets; each
//! pipe gets its own DLG/TTU.
//! With GPUVM disabled `CalculateVMAndRowBytes` returns zero page-table and
//! meta bytes, so `CalculatePrefetchSchedule`'s bandwidth cases 1 and 3 can
//! never be selected (they need row bytes at least the row trip time); only
//! cases 2 and 4 remain and are written out below. Everything else is the
//! Linux formula, in checked fixed point, with Linux's own truncations at the
//! register boundary (`(unsigned int)` casts floor).
use crate::{
    amdgpu_dml::{
        ceil_multiple, log2_floor, ClockState, Config, Error, Fx, Geometry, Prefetch, Watermarks,
    },
    amdgpu_dml_regs::{
        LatencyRegisters, Registers, RequestRegisters, Requests, ThrottleRegisters,
        W_DLG_VBLANK_END, W_DST_Y_AFTER_SCALER, W_DST_Y_PER_PTE_ROW_NOM_L, W_DST_Y_PER_ROW_VBLANK,
        W_DST_Y_PER_VM_VBLANK, W_DST_Y_PREFETCH, W_MIN_DST_Y_NEXT_START, W_MIN_TTU_VBLANK,
        W_QOS_LEVEL_WM, W_REFCYC_H_BLANK_END, W_REFCYC_PER_HTOTAL, W_REFCYC_PER_LINE_DELIVERY,
        W_REFCYC_PER_PTE_GROUP_NOM_L, W_REFCYC_PER_PTE_GROUP_VBLANK_L, W_REFCYC_PER_REQ_DELIVERY,
        W_REFCYC_X_AFTER_SCALER, W_REF_FREQ_TO_PIX_FREQ, W_VRATIO_PREFETCH,
    },
};
use alloc::vec::Vec;

// ── dcn3_0_ip ──────────────────────────────────────────────────────────
/// `det_buffer_size_kbytes`.
pub const DET_BUFFER_KBYTES: u64 = 184; // linux: n/a (dcn30_fpu.c dcn3_0_ip.det_buffer_size_kbytes)
                                        // linux: n/a (dcn30_fpu.c dcn3_0_ip.line_buffer_size_bits)
const LINE_BUFFER_SIZE_BITS: u64 = 789_504;
/// `dm_lb_16`, which `dcn20_populate_dml_pipes_from_context` always selects.
const LB_BIT_PER_PIXEL: u64 = 48; // linux: n/a (display_mode_vba.c: dm_lb_16 lb_depth 48)
const MAX_LINE_BUFFER_LINES: i64 = 12; // linux: n/a (dcn30_fpu.c dcn3_0_ip.max_line_buffer_lines)
const MAX_SCL_TAPS: u32 = 8; // linux: n/a (dcn30_fpu.c dcn3_0_ip.max_hscl_taps / max_vscl_taps)
/// `max_hscl_ratio` / `max_vscl_ratio`: the DSCL's 6:1 downscale limit.
const MAX_SCL_RATIO: i64 = 6; // linux: n/a (dcn30_fpu.c dcn3_0_ip.max_hscl_ratio / max_vscl_ratio)
/// `max_dchub_pscl_bw_pix_per_clk`: pixels per DPPCLK DCHUB feeds the PSCL.
const MAX_DCHUB_TO_PSCL: i64 = 4; // linux: n/a (dcn30_fpu.c dcn3_0_ip.max_dchub_pscl_bw_pix_per_clk)
/// `max_pscl_lb_bw_pix_per_clk`: pixels per DPPCLK the PSCL hands the LB.
const MAX_PSCL_TO_LB: i64 = 2; // linux: n/a (dcn30_fpu.c dcn3_0_ip.max_pscl_lb_bw_pix_per_clk)
/// `dpte_buffer_size_in_pte_reqs_luma`; DCN30 sets no chroma share, so a
/// single-plane surface gets exactly this.
// linux: n/a (dcn30_fpu.c dcn3_0_ip.dpte_buffer_size_in_pte_reqs_luma)
const DPTE_BUFFER_IN_PTE_REQS: u64 = 84;
const PTE_GROUP_BYTES: u64 = 2048; // linux: n/a (dcn30_fpu.c dcn3_0_ip.pte_group_size_bytes)
                                   // linux: n/a (dcn30_fpu.c dcn3_0_ip.gpuvm_max_page_table_levels)
const GPUVM_MAX_PAGE_TABLE_LEVELS: i64 = 4;
const PIXEL_CHUNK_KBYTES: i64 = 8; // linux: n/a (dcn30_fpu.c dcn3_0_ip.pixel_chunk_size_kbytes)
const DPPCLK_DELAY_SUBTOTAL: i64 = 46; // linux: n/a (dcn30_fpu.c dcn3_0_ip.dppclk_delay_subtotal)
const DPPCLK_DELAY_SCL: i64 = 50; // linux: n/a (dcn30_fpu.c dcn3_0_ip.dppclk_delay_scl)
                                  // linux: n/a (dcn30_fpu.c dcn3_0_ip.dppclk_delay_scl_lb_only)
const DPPCLK_DELAY_SCL_LB_ONLY: i64 = 16;
// linux: n/a (dcn30_fpu.c dcn3_0_ip.dppclk_delay_cnvc_formatter)
const DPPCLK_DELAY_CNVC_FORMATTER: i64 = 27;
/// `dppclk_delay_cnvc_cursor`, per cursor.
// linux: n/a (dcn30_fpu.c dcn3_0_ip.dppclk_delay_cnvc_cursor)
const DPPCLK_DELAY_CNVC_CURSOR: i64 = 6;
/// `cursor_buffer_size` in KiB and `number_of_cursors`.
const CURSOR_BUFFER_KBYTES: u64 = 8; // linux: n/a (dcn30_fpu.c dcn3_0_ip.cursor_buffer_size)
const MAX_CURSORS: u32 = 1; // linux: n/a (dcn30_fpu.c dcn3_0_ip.number_of_cursors)
/// `cur0_src_width` 256 at `dm_cur_32bit`.
// linux: n/a (dcn20_fpu.c dcn20_populate_dml_pipes_from_context: cur0_src_width = 256)
pub const CURSOR_WIDTH: u64 = 256;
const CURSOR_BPP: u64 = 32; // linux: n/a (display_mode_vba.c: dm_cur_32bit = 32 bpp)
                            // linux: n/a (dcn30_fpu.c dcn3_0_ip.dispclk_delay_subtotal)
const DISPCLK_DELAY_SUBTOTAL: i64 = 119;
// linux: n/a (dcn30_fpu.c dcn3_0_ip.max_inter_dcn_tile_repeaters)
const MAX_INTER_DCN_TILE_REPEATERS: i64 = 8;
/// `dispclk_ramp_margin_percent` = 1 and `dcn_downspread_percent` = 0.5.
// linux: n/a (dcn30_fpu.c dcn3_0_ip.dispclk_ramp_margin_percent = 1)
const DISPCLK_RAMP_MARGIN_HUNDREDTHS: i64 = 100;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.dcn_downspread_percent = 0.5)
const DOWNSPREAD_HUNDREDTHS: i64 = 50;
/// Linear surfaces: `MaximumSwathWidthSupportLuma`.
// linux: n/a (literal 8192 in display_mode_vba_30.c, dm_sw_linear)
const MAX_SWATH_WIDTH_LINEAR: u64 = 8192;
// rq sizing (`get_surf_rq_param`).
// linux: n/a (display_rq_dlg_calc_30.c get_surf_rq_param: chunk_bytes)
const CHUNK_BYTES: u64 = 8192;
// linux: n/a (display_rq_dlg_calc_30.c get_surf_rq_param: min_chunk_bytes)
const MIN_CHUNK_BYTES: u64 = 1024;
// linux: n/a (display_rq_dlg_calc_30.c get_surf_rq_param: meta_chunk_bytes)
const META_CHUNK_BYTES: u64 = 2048;
// linux: n/a (display_rq_dlg_calc_30.c get_surf_rq_param: min_meta_chunk_bytes)
const MIN_META_CHUNK_BYTES: u64 = 256;
// linux: n/a (display_rq_dlg_calc_30.c get_surf_rq_param: mpte_group_bytes, no hostvm)
const MPTE_GROUP_BYTES: u64 = 2048;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.gpuvm_min_page_size_bytes)
const GPUVM_MIN_PAGE_BYTES: u64 = 4096;

// ── dcn3_0_soc ─────────────────────────────────────────────────────────
/// `sr_exit_time_us` 15.5 and `sr_enter_plus_exit_time_us` 20 (WM_A inputs).
const SR_EXIT_US_TENTHS: i64 = 155; // linux: n/a (dcn30_fpu.c dcn3_0_soc.sr_exit_time_us = 15.5)
                                    // linux: n/a (dcn30_fpu.c dcn3_0_soc.sr_enter_plus_exit_time_us)
const SR_ENTER_PLUS_EXIT_US: i64 = 20;
/// `urgent_latency_*_us`: all three are 4.0, so the max3 collapses.
// linux: n/a (dcn30_fpu.c dcn3_0_soc.urgent_latency_us and the pixel/vm variants)
const URGENT_LATENCY_US: i64 = 4;
/// `do_urgent_latency_adjustment` with a 1.0 us component at 1000 MHz.
// linux: n/a (dcn30_fpu.c dcn3_0_soc.urgent_latency_adjustment_fabric_clock_component_us)
const URGENT_ADJUST_COMPONENT_US: i64 = 1;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.urgent_latency_adjustment_fabric_clock_reference_mhz)
const URGENT_ADJUST_REFERENCE_MHZ: i64 = 1000;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.urgent_out_of_order_return_per_channel_pixel_only_bytes)
const URGENT_OUT_OF_ORDER_BYTES_PER_CHANNEL: i64 = 4096;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.pct_ideal_dram_sdp_bw_after_urgent_pixel_only)
const PCT_IDEAL_AFTER_URGENT_PIXEL_ONLY: i64 = 80;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.fabric_datapath_to_dcn_data_return_bytes)
const FABRIC_DATAPATH_TO_DCN_RETURN_BYTES: i64 = 64;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.return_bus_width_bytes)
const RETURN_BUS_WIDTH_BYTES: i64 = 64;
// linux: n/a (dcn30_fpu.c dcn3_0_soc.round_trip_ping_latency_dcfclk_cycles)
const ROUND_TRIP_PING_LATENCY_DCFCLK_CYCLES: i64 = 191;
/// `dram_clock_change_latency_us`, the WM_A p-state latency.
// linux: n/a (dcn30_fpu.c dcn3_0_soc.dram_clock_change_latency_us)
pub const DRAM_CLOCK_CHANGE_LATENCY_US: i64 = 404;
/// `dcn3_fpu_build_wm_range_table`'s `dummy_pstate_table`: the set C
/// p-state latency (µs) by DRAM speed (MT/s).
// linux: n/a (dcn30_fpu.c dcn3_fpu_build_wm_range_table dummy_pstate_table[0..3])
const DUMMY_PSTATE: [(u32, i64); 4] = [(1600, 38), (8000, 9), (10000, 8), (16000, 5)];
/// `dcn30_fpu_calculate_wm_and_dlg`'s `min_dram_speed_mts_margin`.
// linux: n/a (literal 160 in dcn30_fpu.c dcn30_fpu_calculate_wm_and_dlg)
const DUMMY_PSTATE_MARGIN_MTS: u32 = 160;
/// `dcn30_update_bw_bounding_box`'s `dcfclk_sta_targets` (MHz).
// linux: n/a (dcn30_resource.c dcn30_update_bw_bounding_box dcfclk_sta_targets)
const DCFCLK_STA_TARGETS_MHZ: [u32; 4] = [694, 875, 1000, 1200];
/// The bounding-box states a board can produce: the STA targets plus the
/// top DCFCLK, and one per UCLK DPM level the DAL table holds.
// linux: n/a (NARF bound; Linux clock_limits holds DC__VOLTAGE_STATES = 40)
pub const MAX_STATES: usize = 24;
/// `max_avg_sdp_bw_use_normal_percent` and `max_avg_dram_bw_use_normal_percent`.
const MAX_AVG_SDP_PERCENT: i64 = 60;
const MAX_AVG_DRAM_PERCENT: i64 = 40;
/// `rob_buffer_size_kbytes`.
const ROB_BUFFER_KBYTES: i64 = 184;
/// DCN30's prefetch search starts here (`v->VStartupLines = 13`).
// linux: n/a (literal in display_mode_vba_30.c: v->VStartupLines = 13)
const FIRST_VSTARTUP_LINES: u32 = 13;
/// `max_vratio_pre`.
// linux: n/a (literal 4 in display_mode_vba_30.c: VRatioPrefetchY > 4; soc.max_vratio_pre unset)
const MAX_VRATIO_PREFETCH: i64 = 4;

/// The SoC state the plan is computed for, taken from the board: the clock
/// ceilings and memory rate from the running DAL DPM table, the channel count
/// and width from the VBIOS `vram_info`, and the DENTIST VCO and DCHUB
/// reference clock from the clock owner and HUBBUB timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Soc {
    /// DCN3.0, 3.0.2 or 3.0.3 bounding-box parameters.
    pub dcn_revision: u8,
    pub dcfclk_khz: u32,
    /// `fabricclk_mhz`: DCN30's bounding box copies DCFCLK into it.
    pub fabric_khz: u32,
    pub socclk_khz: u32,
    /// `memclk_mhz * 16`, as `dcn30_update_bw_bounding_box` forms it.
    pub dram_speed_mts: u32,
    pub channels: u32,
    pub channel_width_bytes: u32,
    pub max_dispclk_khz: u32,
    pub max_dppclk_khz: u32,
    pub max_phyclk_khz: u32,
    pub dentist_vco_khz: u32,
    pub dchub_refclk_khz: u32,
}
/// `dcn3_0_soc.min_dcfclk`: `dcn30_fpu_calculate_wm_and_dlg` runs the
/// watermark and DLG calculation with at least this DCFCLK whatever the
/// state (a lower state's own DCFCLK decides mode support), and
/// `dcn3_update_clocks` then holds DCEFCLK at it. A board whose top DCFCLK is
/// lower would get watermarks for a clock it cannot run; such a board is
/// refused.
// linux: n/a (dcn30_fpu.c dcn3_0_soc.min_dcfclk = 500.0)
const MIN_DCFCLK_KHZ: u32 = 500_000;

impl Soc {
    fn pipes(&self) -> usize {
        match self.dcn_revision {
            2 => 5,
            3 => 2,
            _ => 6,
        }
    }
    fn sr_exit(&self) -> Fx {
        Fx::ratio(
            match self.dcn_revision {
                2 => 265,
                3 => 355,
                _ => SR_EXIT_US_TENTHS,
            },
            10,
        )
    }
    fn sr_enter_exit(&self) -> Fx {
        Fx::int(match self.dcn_revision {
            2 => 31,
            3 => 40,
            _ => SR_ENTER_PLUS_EXIT_US,
        })
    }
    fn ping_cycles(&self) -> i64 {
        if self.dcn_revision == 0 {
            ROUND_TRIP_PING_LATENCY_DCFCLK_CYCLES
        } else {
            156
        }
    }
    fn dpte_buffer(&self) -> u64 {
        if self.dcn_revision == 0 {
            DPTE_BUFFER_IN_PTE_REQS
        } else {
            64
        }
    }
    pub fn for_gpu(mut self, gpu: &crate::amdgpu::AmdGpu) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        self.dcn_revision = profile.dcn_version.2;
        if !self.valid() {
            return Err(Error::Invalid);
        }
        Ok(self)
    }
    fn valid(&self) -> bool {
        matches!(self.dcn_revision, 0 | 2 | 3)
            && self.dcfclk_khz > 0
            && self.fabric_khz > 0
            && self.socclk_khz > 0
            && self.dram_speed_mts > 0
            && (1..=32).contains(&self.channels)
            && matches!(self.channel_width_bytes, 2 | 4 | 8)
            && self.max_dispclk_khz > 0
            && self.max_dppclk_khz > 0
            && self.max_phyclk_khz > 0
            && self.dentist_vco_khz > 0
            && self.dchub_refclk_khz > 0
    }
}

impl Soc {
    /// The top DCN30 bounding-box state from the running board: DCFCLK (also
    /// the fabric clock, as `dcn30_fpu_update_bw_bounding_box` sets it),
    /// SOCCLK and `memclk * 16` from the DAL DPM table, the DENTIST-reachable
    /// display/DPP ceilings, VBIOS channels, and the HUBBUB reference.
    pub fn from_board(
        levels: &crate::amdgpu_dcn30_clk::Levels,
        channels: u32,
        channel_width_bytes: u32,
        dchub_refclk_khz: u32,
    ) -> Result<Self, Error> {
        use crate::amdgpu_dcn30_clk::Clock;
        let dcfclk = levels.range(Clock::Dcf).max_khz();
        let soc = Self {
            dcn_revision: 0,
            dcfclk_khz: dcfclk,
            fabric_khz: dcfclk,
            socclk_khz: levels.range(Clock::Soc).max_khz(),
            dram_speed_mts: levels.range(Clock::Memory).max_khz() / 1000 * 16,
            channels,
            channel_width_bytes,
            max_dispclk_khz: levels.ceiling(Clock::Display).map_err(|_| Error::Invalid)?,
            max_dppclk_khz: levels.ceiling(Clock::Pixel).map_err(|_| Error::Invalid)?,
            max_phyclk_khz: levels.range(Clock::Phy).max_khz(),
            dentist_vco_khz: levels.vco_khz,
            dchub_refclk_khz,
        };
        if !soc.valid() || soc.dcfclk_khz < MIN_DCFCLK_KHZ {
            return Err(Error::Invalid);
        }
        Ok(soc)
    }
}

/// The DCN30 bounding box: `dcn3_0_soc.clock_limits`, ascending. Each state
/// is the board's top state with its own DCFCLK (also the fabric clock) and
/// DRAM speed; the display, DPP and PHY ceilings are the board's in every
/// state, as `dcn30_fpu_update_bw_bounding_box` fills them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct States {
    /// The board: top DCFCLK, and the last UCLK level's `memclk * 16`
    /// (`clk_table.entries[num_entries - 1]`, what `dcn3_update_clocks`
    /// pins UCLK to without p-state support).
    board: Soc,
    /// `(dcfclk_khz, dram_speed_mts)` per state.
    clocks: [(u32, u32); MAX_STATES],
    count: u8,
}
impl States {
    /// One state, the board itself (a bounding box Linux has no UCLK table
    /// for, and the planning tests).
    pub fn single(board: Soc) -> Self {
        let mut clocks = [(0, 0); MAX_STATES];
        clocks[0] = (board.dcfclk_khz, board.dram_speed_mts);
        Self {
            board,
            clocks,
            count: 1,
        }
    }
    /// The bounding box for the running board: `dcn30_update_bw_bounding_box`
    /// over the DAL DPM table for DCN 3.0. DCN 3.0.2 and 3.0.3 build theirs
    /// from VBIOS bounding-box data (`dcn302/303_fpu_update_bw_bounding_box`),
    /// which is not modelled: they keep the one top state.
    pub fn for_board(board: Soc, levels: &crate::amdgpu_dcn30_clk::Levels) -> Result<Self, Error> {
        use crate::amdgpu_dcn30_clk::Clock;
        if board.dcn_revision != 0 {
            return Ok(Self::single(board));
        }
        Self::bounding_box(
            board,
            levels.range(Clock::Dcf).mhz(),
            levels.range(Clock::Memory).mhz(),
        )
    }
    /// `dcn30_update_bw_bounding_box` for `board` from the DAL table's
    /// DCEFCLK levels (`clk_table.entries[i].dcfclk_mhz`) and UCLK levels
    /// (`entries[i].memclk_mhz`, ascending): each DCFCLK STA target paired
    /// with the lowest UCLK whose bandwidth needs more DCFCLK than it, merged
    /// with each UCLK at the DCFCLK that just carries its bandwidth, up to
    /// the board's top DCFCLK.
    pub fn bounding_box(board: Soc, dcfclk_mhz: &[u16], memclk_mhz: &[u16]) -> Result<Self, Error> {
        if !board.valid()
            || board.dcfclk_khz < MIN_DCFCLK_KHZ
            || memclk_mhz.first().is_none_or(|&m| m == 0)
            || memclk_mhz.len() > MAX_STATES
        {
            return Err(Error::Invalid);
        }
        let max_dcfclk = dcfclk_mhz.iter().map(|&m| u32::from(m)).max().unwrap_or(0);
        let min_dcfclk = dcfclk_mhz.first().map_or(0, |&m| u32::from(m));
        if max_dcfclk == 0 {
            return Err(Error::Invalid);
        }
        // The STA targets: the top DCFCLK appended above them, or the first
        // target above it capped to it and the rest dropped.
        let mut targets = [0u32; DCFCLK_STA_TARGETS_MHZ.len() + 1];
        targets[..DCFCLK_STA_TARGETS_MHZ.len()].copy_from_slice(&DCFCLK_STA_TARGETS_MHZ);
        let mut num_targets = DCFCLK_STA_TARGETS_MHZ.len();
        let last = targets[num_targets - 1];
        if max_dcfclk > last {
            targets[num_targets] = max_dcfclk;
            num_targets += 1;
        } else if max_dcfclk < last {
            let mut i = 0;
            while i < num_targets {
                if targets[i] > max_dcfclk {
                    targets[i] = max_dcfclk;
                    break;
                }
                i += 1;
            }
            num_targets = i + 1;
        }
        let targets = &targets[..num_targets];
        // dcn30_fpu_get_optimal_dcfclk_fclk_for_uclk: the DCFCLK whose
        // return bus (60% of 64 bytes per clock) carries 40% of the UCLK's
        // DRAM bandwidth, at least the lowest DCFCLK level. Exact rational
        // here; Linux's doubles can truncate an exact quotient one lower.
        let uclk_mts = |j: usize| u32::from(memclk_mhz[j]) * 16;
        let mut optimal = [0u32; MAX_STATES];
        for (j, o) in optimal.iter_mut().enumerate().take(memclk_mhz.len()) {
            let bytes = u64::from(uclk_mts(j))
                * u64::from(board.channels)
                * u64::from(board.channel_width_bytes)
                * MAX_AVG_DRAM_PERCENT as u64;
            let per_dcfclk = RETURN_BUS_WIDTH_BYTES as u64 * MAX_AVG_SDP_PERCENT as u64;
            *o = ((bytes / per_dcfclk) as u32).max(min_dcfclk);
        }
        let optimal = &optimal[..memclk_mhz.len()];
        // Each STA target's UCLK: the first whose optimal DCFCLK exceeds it,
        // else the top UCLK.
        let mut target_uclk = [0u32; DCFCLK_STA_TARGETS_MHZ.len() + 1];
        for (t, u) in targets.iter().zip(target_uclk.iter_mut()) {
            *u = optimal
                .iter()
                .position(|&o| *t < o)
                .map_or(uclk_mts(memclk_mhz.len() - 1), uclk_mts);
        }
        let mut clocks = [(0u32, 0u32); MAX_STATES];
        let mut n = 0;
        let (mut i, mut j) = (0, 0);
        while i < targets.len() && j < optimal.len() && n < MAX_STATES {
            if targets[i] < optimal[j] {
                clocks[n] = (targets[i] * 1000, target_uclk[i]);
                n += 1;
                i += 1;
            } else if optimal[j] <= max_dcfclk {
                clocks[n] = (optimal[j] * 1000, uclk_mts(j));
                n += 1;
                j += 1;
            } else {
                j = optimal.len();
            }
        }
        while i < targets.len() && n < MAX_STATES {
            clocks[n] = (targets[i] * 1000, target_uclk[i]);
            n += 1;
            i += 1;
        }
        while j < optimal.len() && n < MAX_STATES && optimal[j] <= max_dcfclk {
            clocks[n] = (optimal[j] * 1000, uclk_mts(j));
            n += 1;
            j += 1;
        }
        let states = Self {
            board,
            clocks,
            count: n as u8,
        };
        if n == 0 || (0..n).any(|k| states.state(k).is_none_or(|s| !s.valid())) {
            return Err(Error::Invalid);
        }
        Ok(states)
    }
    pub fn len(&self) -> usize {
        usize::from(self.count)
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// State `i` (`clock_limits[i]`): its DCFCLK is also its fabric clock.
    pub fn state(&self, i: usize) -> Option<Soc> {
        let &(dcfclk_khz, dram_speed_mts) = self.clocks[..self.len()].get(i)?;
        Some(Soc {
            dcfclk_khz,
            fabric_khz: dcfclk_khz,
            dram_speed_mts,
            ..self.board
        })
    }
    /// The top state, which mode-only validation checks
    /// (`validate_max_state`).
    pub fn top(&self) -> Soc {
        self.state(self.len().saturating_sub(1))
            .unwrap_or(self.board)
    }
    /// `clk_table.entries[num_entries - 1].memclk_mhz * 16`.
    pub fn max_dram_speed_mts(&self) -> u32 {
        self.board.dram_speed_mts
    }
    /// The top UCLK level, kHz: the hard minimum without p-state support.
    pub fn max_memclk_khz(&self) -> u32 {
        self.board.dram_speed_mts / 16 * 1000
    }
}

/// HUBBUB watermark set, in reference-clock cycles, as `hubbub21_program_*`
/// would write it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatermarkSet {
    pub urgent: u32,
    pub urgent_latency: u32,
    pub sr_enter: u32,
    pub sr_exit: u32,
    pub dram_clock_change: u32,
    /// `frac_urg_bw_nom` / `frac_urg_bw_flip`, thousandths.
    pub frac_urg_bw_nom: u32,
    pub frac_urg_bw_flip: u32,
}

/// `struct dcn_watermark_set`: HUBBUB sets A–D as
/// `dcn30_fpu_calculate_wm_and_dlg` fills them. B carries set A's latencies
/// (WM_B is not valid on DCN30), C the dummy p-state latency, A the 404 µs
/// p-state latency (C's values with no p-state watermark when the DRAM
/// clock change is unsupported), and D is A until MALL is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatermarkSets {
    pub a: WatermarkSet,
    pub b: WatermarkSet,
    pub c: WatermarkSet,
    pub d: WatermarkSet,
}
impl WatermarkSets {
    /// One set in all four slots.
    pub const fn same(set: WatermarkSet) -> Self {
        Self {
            a: set,
            b: set,
            c: set,
            d: set,
        }
    }
    /// A, B, C, D, in register order.
    pub const fn sets(&self) -> [WatermarkSet; 4] {
        [self.a, self.b, self.c, self.d]
    }
    /// The set `index` (0 = A).
    pub fn set_mut(&mut self, index: usize) -> Option<&mut WatermarkSet> {
        match index {
            0 => Some(&mut self.a),
            1 => Some(&mut self.b),
            2 => Some(&mut self.c),
            3 => Some(&mut self.d),
            _ => None,
        }
    }
}

/// Whether the DRAM may switch p-state in this configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DramClockChange {
    Vactive,
    Vblank,
    Unsupported,
}

/// A validated single-plane plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The prefetch mode the support search settled on (0 keeps DRAM p-state
    /// and self refresh allowed in vblank, 2 allows neither).
    pub prefetch_mode: u8,
    pub geometry: Geometry,
    pub clocks: ClockState,
    pub watermarks: Watermarks,
    pub prefetch: Prefetch,
    pub registers: Registers,
    pub hubbub: WatermarkSets,
    pub dram_clock_change: DramClockChange,
    /// `dramclk_khz` (`DRAMSpeed * 1000 / 16`): the planned state's UCLK.
    pub dramclk_khz: u32,
    /// Fraction of the urgent return bandwidth this plane needs, thousandths.
    pub urgent_bandwidth_thousandths: u32,
    /// `DCN_CUR0_TTU_CNTL0/1` for the budgeted cursor (`calculate_ttu_cursor`),
    /// or `None` without one.
    pub cursor: Option<CursorTtu>,
}
impl Plan {
    /// The context clocks `dcn3_update_clocks` applies for this plan
    /// (`dcn20_calculate_dlg_params`).
    pub fn dc_clocks(&self) -> crate::amdgpu_dcn30_clk::DcClocks {
        dc_clocks(&self.clocks, self.dramclk_khz, self.dram_clock_change)
    }
}
fn dc_clocks(
    clocks: &ClockState,
    dramclk_khz: u32,
    change: DramClockChange,
) -> crate::amdgpu_dcn30_clk::DcClocks {
    crate::amdgpu_dcn30_clk::DcClocks {
        dcfclk_khz: clocks.dcfclk_khz,
        dcfclk_deep_sleep_khz: clocks.deep_sleep_dcfclk_khz,
        dramclk_khz,
        p_state_change_support: change != DramClockChange::Unsupported,
    }
}
/// The cursor's request pacing, as `dml30_rq_dlg_get_dlg_reg` fills
/// `refcyc_per_req_delivery_{pre_,}cur0`, `qos_level_fixed_cur0` and
/// `qos_ramp_disable_cur0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorTtu {
    /// U?.10 reference cycles per request.
    pub refcyc_per_req_delivery: u32,
    pub refcyc_per_req_delivery_pre: u32,
    pub qos_level_fixed: u32,
    pub qos_ramp_disable: u32,
}

fn mhz(khz: u32) -> Fx {
    Fx::ratio(khz as i64, 1000)
}
fn one_plus_hundredths(hundredths: i64) -> Fx {
    Fx::ONE.plus(Fx::ratio(hundredths, 10_000))
}
/// `RoundToDFSGranularityUp/Down`.
fn dfs_up(clock: Fx, vco: Fx) -> Fx {
    let quad = vco.times(Fx::int(4));
    quad.over(Fx::int(quad.over(clock).floor().max(1)))
}
fn dfs_down(clock: Fx, vco: Fx) -> Fx {
    let quad = vco.times(Fx::int(4));
    quad.over(Fx::int(quad.over(clock).ceil().max(1)))
}
/// `dml_ceil(4 * value / unit, 1) / 4`.
fn quarter_up(value: Fx, unit: Fx) -> Fx {
    Fx::ratio(Fx::int(4).times(value).over(unit).ceil(), 4)
}
/// `(unsigned int)(value * 2^frac)`, refused when it does not fit the field.
fn field(value: Fx, frac: u32, bits: u32) -> Result<u32, Error> {
    let scaled = value.times(Fx::int(1i64 << frac)).floor();
    if scaled < 0 || scaled >= 1i64 << bits {
        return Err(Error::Unsupported);
    }
    Ok(scaled as u32)
}
fn whole(value: u64, bits: u32) -> Result<u32, Error> {
    if value >= 1u64 << bits {
        return Err(Error::Unsupported);
    }
    Ok(value as u32)
}

// ── Joint admission (several streams, ODM 2:1, DSC) ────────────────────
/// `max_num_dpp` / `max_num_otg`.
pub const MAX_PIPES: usize = 6;
/// `DCN30_MAX_DSC_IMAGE_WIDTH`.
const MAX_DSC_IMAGE_WIDTH: u32 = 5184;
/// `dsc_input_bpc`, which `dcn20_populate_dml_pipes_from_context` fixes at 12.
const DSC_INPUT_BPC: u32 = 12;
/// `DSTXAfterScaler`'s ODM combine allowance (`CalculatePrefetchSchedule`).
const ODM_DST_X_PIXELS: i64 = 18;

/// ODM combine, as `dml30_ModeSupportAndSystemConfigurationFull` chooses it:
/// only when one pipe's DISPCLK would exceed the DFS-rounded ceiling, or a
/// compressed line is wider than one DSC engine takes. 4:1 is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Odm {
    None,
    TwoToOne,
}
impl Odm {
    pub const fn pipes(self) -> u32 {
        match self {
            Odm::None => 1,
            Odm::TwoToOne => 2,
        }
    }
}

/// DSC on a stream, as DML sees it (`dout.dsc_slices`, `dout.output_bpp`
/// from `dsc_cfg.bits_per_pixel`): slices per line and the compressed rate in
/// 1/16 bpp. DML assumes 12-bit DSC input on a 4:4:4 stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dsc {
    pub slices: u32,
    pub bits_per_pixel_x16: u32,
}

/// A plane's scaler as `resource_build_scaling_params` leaves it and
/// `dcn20_populate_dml_pipes_from_context` hands it to DML: the U3.19 ratios
/// (`scale_ratio_depth.hscl_ratio` / `vscl_ratio`, source over destination)
/// and the whole plane's recout (`dest.full_recout_width`, `recout_height`).
/// The taps are the plane's [`crate::amdgpu_dml::Plane::h_taps`] /
/// `v_taps`. The DSCL is enabled (`scl_enable`) when either ratio is not 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scale {
    pub h_ratio: Fx,
    pub v_ratio: Fx,
    pub recout_width: u32,
    pub recout_height: u32,
}

/// One stream of a configuration: its single plane, its DSC, and the PHY
/// clock its link needs (the TMDS character clock, or the DP symbol clock),
/// which must fit `max_phyclk`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream {
    pub config: Config,
    pub dsc: Option<Dsc>,
    pub phy_khz: u32,
    /// The least ODM combine the caller drives this stream with. Mode
    /// support may still choose more, and still checks the result.
    pub odm: Odm,
    /// The plane's scaler; None for an unscaled plane, whose recout is its
    /// viewport.
    pub scale: Option<Scale>,
}
impl Stream {
    /// An uncompressed 8-bpc TMDS stream: the PHY runs at the pixel clock.
    pub const fn tmds(config: Config) -> Self {
        Self {
            phy_khz: config.timing.pixel_clock_khz,
            config,
            dsc: None,
            odm: Odm::None,
            scale: None,
        }
    }
}

/// The scaler terms DML reads for one plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scaler {
    h_ratio: Fx,
    v_ratio: Fx,
    h_taps: u32,
    v_taps: u32,
    /// `full_recout_width`: the plane's recout across every ODM slice.
    recout_width: u32,
    /// `scl_enable`: either ratio differs from 1.
    enabled: bool,
}
impl Scaler {
    fn of(stream: &Stream) -> Self {
        let p = &stream.config.plane;
        let (h_ratio, v_ratio, recout_width) = match stream.scale {
            Some(s) => (s.h_ratio, s.v_ratio, s.recout_width),
            None => (Fx::ONE, Fx::ONE, p.viewport_width),
        };
        Self {
            h_ratio,
            v_ratio,
            h_taps: p.h_taps,
            v_taps: p.v_taps,
            recout_width,
            enabled: h_ratio != Fx::ONE || v_ratio != Fx::ONE,
        }
    }
    /// `PSCL_THROUGHPUT_LUMA` / `PSCL_FACTOR`: pixels per DPPCLK the
    /// scaler sustains.
    fn pscl_throughput(&self) -> Fx {
        let dchub = Fx::int(MAX_DCHUB_TO_PSCL);
        let lb = Fx::int(MAX_PSCL_TO_LB);
        if self.h_ratio > Fx::ONE {
            let taps = Fx::ratio(self.h_taps as i64, 6).ceil().max(1);
            dchub.min(lb.times(self.h_ratio).over(Fx::int(taps)))
        } else {
            dchub.min(lb)
        }
    }
    /// `DPPCLKUsingSingleDPPLuma` / `MinDPPCLKUsingSingleDPP` for an RGB
    /// plane: the DPPCLK one pipe needs for `pixel_clock`, in MHz.
    fn single_dpp_clock(&self, pixel_clock: Fx) -> Fx {
        let factor = Fx::ratio(self.v_taps as i64, 6)
            .times(Fx::ONE.min(self.h_ratio))
            .max(
                self.h_ratio
                    .times(self.v_ratio)
                    .over(self.pscl_throughput())
                    .max(Fx::ONE),
            );
        let clock = pixel_clock.times(factor);
        let doubled = pixel_clock.times(Fx::int(2));
        if (self.h_taps > 6 || self.v_taps > 6) && clock < doubled {
            doubled
        } else {
            clock
        }
    }
    /// `hscale_pixel_rate_l` of `dml_rq_dlg_get_dlg_params`: the DPPCLK
    /// multiple the horizontal scaler delivers at.
    fn hscale_factor(&self) -> Fx {
        let four = Fx::int(4);
        if self.h_ratio <= Fx::ONE {
            Fx::int(2)
        } else if self.h_taps <= 6 {
            self.h_ratio.times(Fx::int(2)).min(four)
        } else {
            self.h_ratio.min(four)
        }
    }
}

/// What one HUBP of a plane fetches: its ODM slice of the surface and the
/// pacing `dml30_rq_dlg_get_dlg_reg` gives that pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipePlan {
    /// `DCSURF_PRI_VIEWPORT_START.X` and the slice width.
    pub viewport_x: u32,
    pub viewport_width: u32,
    pub registers: Registers,
    pub cursor: Option<CursorTtu>,
}

/// One stream's plane in a joint plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanePlan {
    pub odm: Odm,
    /// Per pipe: an ODM slice's swath.
    pub geometry: Geometry,
    pub prefetch: Prefetch,
    /// `DPPCLK_calculated`: the DPP DTO of each of this plane's pipes.
    pub dppclk_khz: u32,
    /// `DSCDelay`, pixels.
    pub dsc_delay: u32,
    /// The ODM slices left to right; the second only for 2:1.
    pub pipes: [Option<PipePlan>; 2],
}

/// The admission of a whole configuration: the shared clocks and the one
/// HUBBUB watermark set every stream runs under, and each stream's plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JointPlan {
    /// The prefetch mode Linux's validation settles on: 0, or 1 when mode 0
    /// fails or leaves the DRAM clock change unsupported.
    pub prefetch_mode: u8,
    /// DISPCLK, the highest plane DPPCLK and deep-sleep DCFCLK; DCFCLK is
    /// the watermark calculation's (the state's, at least `min_dcfclk`),
    /// FCLK the state's, SOCCLK the board's.
    pub clocks: ClockState,
    /// The calculation set A (or, without DRAM clock change support, set C)
    /// ran: its latencies and bandwidth.
    pub watermarks: Watermarks,
    pub hubbub: WatermarkSets,
    /// Mode support's `DRAMClockChangeSupport` at the chosen state.
    pub dram_clock_change: DramClockChange,
    /// `dramclk_khz` (`DRAMSpeed * 1000 / 16`): the chosen state's UCLK.
    pub dramclk_khz: u32,
    pub urgent_bandwidth_thousandths: u32,
    /// In the order the streams were given.
    pub planes: Vec<PlanePlan>,
}
impl JointPlan {
    /// The context clocks `dcn3_update_clocks` applies for this plan.
    pub fn dc_clocks(&self) -> crate::amdgpu_dcn30_clk::DcClocks {
        dc_clocks(&self.clocks, self.dramclk_khz, self.dram_clock_change)
    }
    /// HUBP/DPP pipes the configuration occupies.
    pub fn pipes(&self) -> u32 {
        self.planes.iter().map(|p| p.odm.pipes()).sum()
    }
}

fn validate(stream: &Stream) -> Result<(), Error> {
    let config = &stream.config;
    let t = &config.timing;
    let p = &config.plane;
    if t.pixel_clock_khz == 0
        || t.h_active == 0
        || t.v_active == 0
        || t.h_total <= t.h_active
        || t.v_total <= t.v_active
        || t.h_front_porch == 0
        || t.v_front_porch == 0
        || t.h_front_porch >= t.h_total - t.h_active
        || t.v_front_porch >= t.v_total - t.v_active
        || t.h_sync_width == 0
        || t.v_sync_width == 0
        || t.h_sync_width > t.h_blank_end()
        || t.v_sync_width > t.v_blank_end()
    {
        return Err(Error::Invalid);
    }
    if p.viewport_width == 0
        || p.viewport_height == 0
        || p.surface_width < p.viewport_width
        || p.surface_height < p.viewport_height
        || p.pitch < p.surface_width
    {
        return Err(Error::Invalid);
    }
    // The recout lies in the active area (resource_build_scaling_params
    // clips it to the stream); an unscaled plane's recout is its viewport.
    let (recout_width, recout_height) = match stream.scale {
        Some(s) => (s.recout_width, s.recout_height),
        None => (p.viewport_width, p.viewport_height),
    };
    if recout_width == 0
        || recout_height == 0
        || recout_width > t.h_active
        || recout_height > t.v_active
    {
        return Err(Error::Invalid);
    }
    if p.h_taps == 0 || p.v_taps == 0 || p.h_taps > MAX_SCL_TAPS || p.v_taps > MAX_SCL_TAPS {
        return Err(Error::Unsupported);
    }
    // ScaleRatioAndTapsSupport for a 4:4:4 plane: a bypassed scaler takes
    // one tap each way; an enabled one an even horizontal tap count (or
    // one), at most 6:1, and no ratio above its taps.
    let s = Scaler::of(stream);
    let max_ratio = Fx::int(MAX_SCL_RATIO);
    if (!s.enabled && (s.h_taps != 1 || s.v_taps != 1))
        || (s.h_taps > 1 && s.h_taps % 2 == 1)
        || s.h_ratio > max_ratio
        || s.v_ratio > max_ratio
        || s.h_ratio > Fx::int(s.h_taps as i64)
        || s.v_ratio > Fx::int(s.v_taps as i64)
        || s.h_ratio <= Fx::ZERO
        || s.v_ratio <= Fx::ZERO
        || config.cursors > MAX_CURSORS
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// `CalculateSwathWidth` + `CalculateSwathAndDETConfiguration` for one linear
/// RGB plane on `odm`'s pipes: swath height is one line, the DET (one per
/// pipe) holds only luma, and an ODM pipe's swath is its half of the active
/// width in source pixels (`dml_round(HActive / 2.0 * HRatio)`). The line
/// buffer bounds the swath by the scaler's taps and ratios
/// (`MaximumSwathWidthInLineBufferLuma`).
fn geometry(config: &Config, odm: Odm, s: &Scaler) -> Result<Geometry, Error> {
    let format = config.plane.format;
    let bytes_per_pixel = format.bytes_per_pixel();
    let block_height_256 = 1;
    let block_width_256 = 256 / bytes_per_pixel;
    let viewport = config.plane.viewport_width as u64;
    let swath_width = match odm {
        Odm::None => viewport,
        Odm::TwoToOne => {
            let half = Fx::ratio(config.timing.h_active as i64, 2).times(s.h_ratio);
            viewport.min(half.plus(Fx::ratio(1, 2)).floor().max(0) as u64)
        }
    };
    let surface_width_ub = ceil_multiple(config.plane.surface_width as u64, block_width_256);
    let swath_width_ub =
        surface_width_ub.min(ceil_multiple(swath_width - 1, block_width_256) + block_width_256);
    let swath_height = block_height_256;
    let det_bytes = DET_BUFFER_KBYTES * 1024;
    // RoundedUpMinSwathSizeBytesY must fit half the DET (double buffering).
    if swath_width_ub * bytes_per_pixel * swath_height > det_bytes / 2 {
        return Err(Error::ViewportTooLarge);
    }
    // MaximumSwathWidthLuma: the linear limit and the line buffer, which
    // holds vtaps lines plus what a downscale past 2:1 consumes per line.
    let lines = s.v_taps as i64 + (s.v_ratio.ceil() - 2).max(0);
    let line_buffer = Fx::int(LINE_BUFFER_SIZE_BITS as i64)
        .times(s.h_ratio.max(Fx::ONE))
        .over(Fx::int(LB_BIT_PER_PIXEL as i64))
        .over(Fx::int(lines));
    if swath_width > MAX_SWATH_WIDTH_LINEAR || Fx::int(swath_width as i64) > line_buffer {
        return Err(Error::ViewportTooLarge);
    }
    Ok(Geometry {
        bytes_per_pixel,
        block_width_256,
        block_height_256,
        swath_width,
        swath_width_ub,
        swath_height,
        det_buffer_bytes: det_bytes,
        h_ratio: s.h_ratio,
        v_ratio: s.v_ratio,
    })
}

/// `dscceComputeDelay` for 4:4:4 at 12-bit input, in pixels.
fn dscce_delay(bits_per_pixel_x16: u32, slice_width: u32, slices: u32) -> u32 {
    // initalXmitDelay = dml_round(rcModelSize / 2 / BPP)
    let initial = (131_072 + bits_per_pixel_x16) / (2 * bits_per_pixel_x16);
    // ssm delay for 12 bpc
    let d = match DSC_INPUT_BPC {
        8 => 81,
        10 => 89,
        _ => 113,
    };
    let w = slice_width;
    let ix = initial + 45;
    let wx = w.div_ceil(3);
    let p = 3 * wx - w;
    let l0 = ix / w;
    let a = ix + p * l0;
    let ax = a.div_ceil(3) + d + 6 + 1;
    let l = ax.div_ceil(wx);
    let lstall = u32::from(ix % w == 0 && p != 0);
    let delay = l * wx * slices.saturating_sub(1) + ax + lstall + 22;
    delay * 3
}
/// `dscComputeDelay` for 4:4:4: the DSC wrapper's fixed pipeline.
const DSC_WRAPPER_DELAY: u32 = 2 + 3 + 12 + 2 + 7 + 1 + 2 + 1;
/// `DSCDelay[k]` (PixelClockBackEnd equals PixelClock for progressive).
fn dsc_delay(dsc: &Dsc, h_active: u32, odm: Odm) -> Result<u32, Error> {
    if dsc.slices == 0 || dsc.bits_per_pixel_x16 == 0 {
        return Err(Error::Invalid);
    }
    let slice_width = h_active.div_ceil(dsc.slices);
    Ok(match odm {
        Odm::None => dscce_delay(dsc.bits_per_pixel_x16, slice_width, dsc.slices),
        // NumberOfDSCSlices / 2.0 passed as unsigned int
        Odm::TwoToOne => 2 * dscce_delay(dsc.bits_per_pixel_x16, slice_width, dsc.slices / 2),
    } + DSC_WRAPPER_DELAY)
}

/// The values every plane's prefetch, watermark and register stages share.
struct Global {
    dispclk: Fx,
    deep_sleep: Fx,
    return_bw: Fx,
    extra_latency: Fx,
    urgent_latency: Fx,
    t_calc: Fx,
}

/// One plane's DCN30 values the prefetch, watermark and register stages use.
struct PlaneCalc {
    config: Config,
    scaler: Scaler,
    odm: Odm,
    dpp: u32,
    geometry: Geometry,
    dsc_delay: u32,
    line_time: Fx,
    pixel_clock: Fx,
    dppclk: Fx,
    /// `ReadBandwidthPlaneLuma`, the whole plane.
    read_bandwidth: Fx,
    /// `cursor_bw` per unit VRatio: cursors x 256 x 32 / 8 bytes per line.
    cursor_bandwidth: Fx,
    dst_x_after_scaler: Fx,
    dst_y_after_scaler: u32,
    after_scaler_lines: Fx,
    t_setup: Fx,
    v_update_offset: Fx,
    v_update_width: Fx,
    v_ready_offset: Fx,
    source_lines: Fx,
    v_init_pre_fill: Fx,
    max_num_swath: u32,
    max_v_startup: u32,
    /// `UrgentBurstFactorLuma/Cursor` at the plane's VRatio.
    burst: Fx,
    cursor_burst: Fx,
}

/// `CalculateTWait` with the soc's `dram_clock_change_latency_us`.
fn t_wait(mode: u8, urgent: Fx, sr: Fx, pstate: Fx) -> Fx {
    match mode {
        0 => pstate.plus(urgent).max(sr.max(urgent)),
        1 => sr.max(urgent),
        _ => urgent,
    }
}

/// One `CalculatePrefetchSchedule` result for a VStartup, or `None` for
/// `MyError`.
#[derive(Clone, Copy)]
struct Schedule {
    dst_y_prefetch: Fx,
    dst_y_per_vm_vblank: Fx,
    dst_y_per_row_vblank: Fx,
    lines_for_pixel_data: Fx,
    v_ratio_prefetch: Fx,
    required_bandwidth: Fx,
    bandwidth: Fx,
}

fn schedule(g: &Global, p: &PlaneCalc, v_startup: u32, t_wait: Fx) -> Option<Schedule> {
    let line_time = p.line_time;
    let geometry = &p.geometry;
    let bytes_per_pixel = Fx::int(geometry.bytes_per_pixel as i64);
    let ub = Fx::int(geometry.swath_width_ub as i64);
    // Tdmdl with GPUVM disabled.
    let t_dmdl = t_wait.plus(g.extra_latency);
    let mut equ = Fx::int(v_startup as i64)
        .minus(
            p.t_setup
                .plus(t_wait.plus(g.t_calc).max(t_dmdl))
                .over(line_time),
        )
        .minus(p.after_scaler_lines);
    // U6.2 DST_Y_PREFETCH limit; values are negative-safe in Fx.
    equ = equ.min(Fx::ratio(6375, 100));
    let lsw = p.source_lines;
    let t_sw_oto = lsw.times(line_time);
    let sw_bytes = lsw.times(ub).times(bytes_per_pixel);
    let prefetch_bw_oto = sw_bytes.over(t_sw_oto);
    let t_vm_oto = line_time.over(Fx::int(4));
    let t_r0_oto = line_time.minus(t_vm_oto).over(Fx::int(2));
    let dst_y_prefetch_oto = quarter_up(t_vm_oto, line_time)
        .plus(Fx::int(2).times(quarter_up(t_r0_oto, line_time)))
        .plus(lsw);
    // dml_floor(4 * (equ + 0.125), 1) / 4, on a possibly negative value.
    let quarters = Fx::int(4).times(equ.plus(Fx::ratio(125, 1000))).raw() >> 24;
    let equ = Fx::ratio(quarters, 4);
    if equ <= Fx::ONE {
        return None;
    }
    let trip = g.urgent_latency;
    let t_vm_trips = g
        .extra_latency
        .plus(trip.times(Fx::int(GPUVM_MAX_PAGE_TABLE_LEVELS - 1)));
    let t_r0_trips = trip;
    // Tpre_rounded, Tvm_trips_rounded, Tr0_trips_rounded and Tno_bw (one line
    // with no GPUVM or DCC) are all whole quarter lines, so both slacks are
    // compared in exact quarter-line integers: DML's double arithmetic lands
    // exactly on zero there, and a truncated fixed-point product must not
    // turn that into a tiny positive slack and an enormous bandwidth.
    let q_vm = Fx::int(4).times(t_vm_trips).over(line_time).ceil();
    let q_r0 = Fx::int(4).times(t_r0_trips).over(line_time).ceil();
    let q_no_bw = 4;
    let slack = |q: i64| (q > 0).then(|| sw_bytes.over(Fx::ratio(q, 4).times(line_time)));
    let bw2 = slack(quarters - q_no_bw - 2 * q_r0).unwrap_or(Fx::ZERO);
    let bw4 = slack(quarters - q_vm - 2 * q_r0).unwrap_or(Fx::ZERO);
    // Case2OK: Tno_bw + 0 >= Tvm_trips_rounded and 0 < Tr0_trips_rounded.
    let case2 = bw2 > Fx::ZERO && q_no_bw >= q_vm && q_r0 > 0;
    let bw_equ = if case2 { bw2 } else { bw4 };
    let (t_vm_equ, t_r0_equ) = if bw_equ > Fx::ZERO {
        let vm = line_time.over(Fx::int(4));
        (vm, line_time.minus(vm).over(Fx::int(2)))
    } else {
        (Fx::ZERO, Fx::ZERO)
    };
    let (dst_y_prefetch, fetch_vm, fetch_row, bandwidth) = if dst_y_prefetch_oto < equ {
        (dst_y_prefetch_oto, t_vm_oto, t_r0_oto, prefetch_bw_oto)
    } else {
        (equ, t_vm_equ, t_r0_equ, bw_equ)
    };
    let vm = quarter_up(fetch_vm, line_time);
    let row = quarter_up(fetch_row, line_time);
    let lines = dst_y_prefetch.minus(vm).minus(Fx::int(2).times(row));
    if lines <= Fx::ZERO || bw_equ <= Fx::ZERO {
        return None;
    }
    let v_ratio_prefetch = lsw.over(lines).max(Fx::ONE);
    let required = lsw
        .over(lines)
        .times(bytes_per_pixel)
        .times(ub)
        .over(line_time);
    Some(Schedule {
        dst_y_prefetch,
        dst_y_per_vm_vblank: vm,
        dst_y_per_row_vblank: row,
        lines_for_pixel_data: lines,
        v_ratio_prefetch,
        required_bandwidth: required,
        bandwidth,
    })
}

/// `CalculateUrgentBurstFactor` for luma; `None` is `NotEnoughUrgentLatencyHiding`.
fn urgent_burst(geometry: &Geometry, line_time: Fx, urgent: Fx, v_ratio: Fx) -> Option<Fx> {
    let lines = geometry.det_buffer_bytes / geometry.bytes_per_pixel / geometry.swath_width_ub;
    let lines = lines / geometry.swath_height * geometry.swath_height;
    let time = Fx::int(lines as i64).times(line_time).over(v_ratio);
    if time <= urgent {
        return None;
    }
    Some(time.over(time.minus(urgent)))
}

/// The cursor half of `CalculateUrgentBurstFactor`: the cursor buffer holds
/// `2^floor(log2(8 KiB / 1 KiB per line))` = 8 lines. `None` is
/// `NotEnoughUrgentLatencyHiding`; a plane without a cursor (CursorWidth 0)
/// has no cursor factor to hide.
fn cursor_burst(cursors: u32, line_time: Fx, urgent: Fx, v_ratio: Fx) -> Option<Fx> {
    if cursors == 0 {
        return Some(Fx::ONE);
    }
    let lines = 1u64 << log2_floor(CURSOR_BUFFER_KBYTES * 1024 / (CURSOR_WIDTH * CURSOR_BPP / 8));
    let time = Fx::int(lines as i64).times(line_time).over(v_ratio);
    if time <= urgent {
        return None;
    }
    Some(time.over(time.minus(urgent)))
}

/// `pixel_clock / n`, exact for one pipe.
fn per_pipe(clock: Fx, pipes: u32) -> Fx {
    if pipes == 1 {
        clock
    } else {
        clock.over(Fx::int(pipes as i64))
    }
}

/// Mode support plus the performance calculation for one plane on one
/// state ([`plan_stream`]). Fails before any hardware is touched when the
/// board cannot carry the mode.
pub fn plan(config: &Config, soc: &Soc) -> Result<Plan, Error> {
    plan_stream(&Stream::tmds(*config), soc)
}

/// Mode-only validation of `config` at `soc`, the top state ([`States::top`]),
/// as `dm_validate_stream_and_context` checks the modes a sink offers:
/// `dcn30_internal_validate_bw` without `DC_VALIDATE_MODE_AND_PROGRAMMING`
/// runs only its second search, at the top state (`validate_max_state`)
/// with prefetch mode 1 (`dm_allow_self_refresh`). The ODM mode support
/// chose for it.
pub fn validate_mode(config: &Config, soc: &Soc) -> Result<Odm, Error> {
    let joint = joint(
        &[Stream::tmds(*config)],
        soc,
        soc.dcfclk_khz,
        1,
        Fx::int(DRAM_CLOCK_CHANGE_LATENCY_US),
    )?;
    Ok(joint.planes.first().ok_or(Error::Invalid)?.odm)
}

/// [`plan`] for one stream whose plane may be positioned or scaled
/// (`Stream::scale`), on one pipe, at the one state `soc`.
pub fn plan_stream(stream: &Stream, soc: &Soc) -> Result<Plan, Error> {
    plan_stream_lowest(stream, &States::single(*soc)).map(|(_, plan)| plan)
}

/// [`plan_stream`] at the lowest of `states` the voltage-level search of
/// `dcn30_internal_validate_bw` accepts, and that state's index.
pub fn plan_stream_lowest(stream: &Stream, states: &States) -> Result<(usize, Plan), Error> {
    let (state, joint) = plan_joint_lowest(core::slice::from_ref(stream), states)?;
    let plane = joint.planes.first().ok_or(Error::Invalid)?;
    let pipe = plane.pipes[0].ok_or(Error::Invalid)?;
    if plane.odm != Odm::None {
        // The single-stream callers drive one pipe.
        return Err(Error::Unsupported);
    }
    Ok((
        state,
        Plan {
            prefetch_mode: joint.prefetch_mode,
            geometry: plane.geometry,
            clocks: joint.clocks,
            watermarks: joint.watermarks,
            prefetch: plane.prefetch,
            registers: pipe.registers,
            hubbub: joint.hubbub,
            dram_clock_change: joint.dram_clock_change,
            dramclk_khz: joint.dramclk_khz,
            urgent_bandwidth_thousandths: joint.urgent_bandwidth_thousandths,
            cursor: pipe.cursor,
        },
    ))
}

/// One stream's plan on at least `odm`'s pipes at the one state `soc`:
/// [`plan`]'s first-pipe view, and the plane with every ODM slice for the
/// caller that drives them.
pub fn plan_odm(config: &Config, soc: &Soc, odm: Odm) -> Result<(Plan, PlanePlan), Error> {
    plan_odm_lowest(config, &States::single(*soc), odm).map(|(_, plan, plane)| (plan, plane))
}

/// [`plan_odm`] at the lowest of `states` the voltage-level search accepts.
pub fn plan_odm_lowest(
    config: &Config,
    states: &States,
    odm: Odm,
) -> Result<(usize, Plan, PlanePlan), Error> {
    let stream = Stream {
        odm,
        ..Stream::tmds(*config)
    };
    let (state, joint) = plan_joint_lowest(&[stream], states)?;
    let plane = *joint.planes.first().ok_or(Error::Invalid)?;
    let pipe = plane.pipes[0].ok_or(Error::Invalid)?;
    Ok((
        state,
        Plan {
            prefetch_mode: joint.prefetch_mode,
            geometry: plane.geometry,
            clocks: joint.clocks,
            watermarks: joint.watermarks,
            prefetch: plane.prefetch,
            registers: pipe.registers,
            hubbub: joint.hubbub,
            dram_clock_change: joint.dram_clock_change,
            dramclk_khz: joint.dramclk_khz,
            urgent_bandwidth_thousandths: joint.urgent_bandwidth_thousandths,
            cursor: pipe.cursor,
        },
        plane,
    ))
}

/// The voltage-level search of `dcn30_internal_validate_bw` for
/// `DC_VALIDATE_MODE_AND_PROGRAMMING` (`dcn20_validate_apply_pipe_split_flags`
/// aside: no MPC combine), then `dcn30_fpu_calculate_wm_and_dlg` at the
/// state found. "DML favors voltage over p-state, but we're more interested
/// in supporting p-state over voltage": the prefetch mode is first capped
/// at 0 (`dm_allow_self_refresh_and_mclk_switch`) and the lowest state
/// whose mode support passes is taken (`dml_get_voltage_level`); when none
/// does, or that state leaves the DRAM clock change unsupported, the search
/// runs again over every state with prefetch mode 1
/// (`dm_allow_self_refresh`). Mode support runs at each state's own DCFCLK
/// (`DCFCLKState`); the plan's watermarks and DLG at least `min_dcfclk`.
pub fn plan_joint_lowest(streams: &[Stream], states: &States) -> Result<(usize, JointPlan), Error> {
    let wm_a = Fx::int(DRAM_CLOCK_CHANGE_LATENCY_US);
    let mut last = Error::Unsupported;
    let mut first = None;
    for i in 0..states.len() {
        let soc = states.state(i).ok_or(Error::Invalid)?;
        match joint(streams, &soc, soc.dcfclk_khz, 0, wm_a) {
            Ok(support) => {
                first = Some((i, soc, support.dram_clock_change));
                break;
            }
            Err(e) => last = e,
        }
    }
    if let Some((i, soc, change)) = first {
        if change != DramClockChange::Unsupported {
            return program(streams, &soc, states, 0, change).map(|plan| (i, plan));
        }
    }
    for i in 0..states.len() {
        let soc = states.state(i).ok_or(Error::Invalid)?;
        match joint(streams, &soc, soc.dcfclk_khz, 1, wm_a) {
            Ok(support) => {
                return program(streams, &soc, states, 1, support.dram_clock_change)
                    .map(|plan| (i, plan))
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// `dcn30_fpu_calculate_wm_and_dlg` at `soc`, the state mode support chose
/// with prefetch mode `mode` and `change`: the calculation runs at the
/// state's DCFCLK raised to `min_dcfclk` (its return bandwidth, fabric and
/// DRAM clocks stay the state's). Set B with set A's latencies (WM_B is not
/// valid), set C with the dummy p-state latency for the state's DRAM speed
/// (the top UCLK's without p-state support; firmware-based vblank stretch
/// is not used), then set A with the 404 µs latency — or, without p-state
/// support, set C's values with no p-state watermark. D is A. The DLG
/// follows the last calculation: A's, or C's without p-state support.
fn program(
    streams: &[Stream],
    soc: &Soc,
    states: &States,
    mode: u8,
    change: DramClockChange,
) -> Result<JointPlan, Error> {
    let dcfclk_khz = soc.dcfclk_khz.max(MIN_DCFCLK_KHZ);
    let pstate_en = change != DramClockChange::Unsupported;
    let b = joint(
        streams,
        soc,
        dcfclk_khz,
        mode,
        Fx::int(DRAM_CLOCK_CHANGE_LATENCY_US),
    )?;
    let min_dram_speed_mts = if pstate_en {
        soc.dram_speed_mts
    } else {
        states.max_dram_speed_mts()
    };
    let c = joint(
        streams,
        soc,
        dcfclk_khz,
        mode,
        Fx::int(dummy_pstate_latency_us(min_dram_speed_mts)),
    )?;
    let set_b = b.hubbub.a;
    let set_c = c.hubbub.a;
    let mut plan = if pstate_en { b } else { c };
    let set_a = if pstate_en {
        set_b
    } else {
        WatermarkSet {
            dram_clock_change: 0,
            ..set_c
        }
    };
    plan.hubbub = WatermarkSets {
        a: set_a,
        b: set_b,
        c: set_c,
        d: set_a,
    };
    plan.dram_clock_change = change;
    plan.dramclk_khz = (u64::from(soc.dram_speed_mts) * 1000 / 16) as u32;
    Ok(plan)
}

/// Set C's latency: the largest `dummy_pstate_table` entry whose speed is
/// below `dram_speed_mts` plus the 160 MT/s margin, DPM0's below them all.
fn dummy_pstate_latency_us(dram_speed_mts: u32) -> i64 {
    let index = (1..DUMMY_PSTATE.len())
        .rev()
        .find(|&i| dram_speed_mts + DUMMY_PSTATE_MARGIN_MTS > DUMMY_PSTATE[i].0)
        .unwrap_or(0);
    DUMMY_PSTATE[index].1
}

/// Joint mode support and the performance calculation for every stream of a
/// configuration at once, as `dcn30_validate_bandwidth` runs DML30 on the
/// whole context, at the one state `soc` ([`plan_joint_lowest`]).
pub fn plan_joint(streams: &[Stream], soc: &Soc) -> Result<JointPlan, Error> {
    plan_joint_lowest(streams, &States::single(*soc)).map(|(_, plan)| plan)
}

/// One DML30 pass over the configuration at state `soc` with prefetch mode
/// `mode` and p-state latency `pstate`: ODM per stream, one DISPCLK and
/// DPPCLK DFS step for all, the summed read bandwidth against the state's
/// return bandwidth, one VStartup search across every plane, one
/// urgent/stutter/p-state watermark set (in every slot of `hubbub`), and
/// each pipe's DLG/TTU registers. `dcfclk_khz` is the DCFCLK the extra
/// latency runs at: the state's for mode support (`DCFCLKState`), the
/// watermark calculation's (`clks_cfg.dcfclk_mhz`) for the plan. Fails
/// before any hardware is touched.
fn joint(
    streams: &[Stream],
    soc: &Soc,
    dcfclk_khz: u32,
    mode: u8,
    pstate: Fx,
) -> Result<JointPlan, Error> {
    if streams.is_empty() || streams.len() > soc.pipes() {
        return Err(Error::Unsupported);
    }
    let vco_khz = streams[0].config.dentist_vco_khz;
    for s in streams {
        validate(s)?;
        if s.config.dentist_vco_khz != vco_khz {
            return Err(Error::Invalid);
        }
        if s.phy_khz == 0 || s.phy_khz > soc.max_phyclk_khz {
            return Err(Error::Unsupported);
        }
    }
    if !soc.valid() || vco_khz == 0 {
        return Err(Error::Invalid);
    }
    if dcfclk_khz == 0 || mode > 1 {
        return Err(Error::Invalid);
    }
    let vco = mhz(vco_khz);
    let downspread = one_plus_hundredths(DOWNSPREAD_HUNDREDTHS);
    let ramp = one_plus_hundredths(DISPCLK_RAMP_MARGIN_HUNDREDTHS);
    // The state's DCFCLK bounds its return bandwidth and reorder buffer;
    // the extra latency runs at `dcfclk_khz`.
    let state_dcfclk = mhz(soc.dcfclk_khz);
    let dcfclk = mhz(dcfclk_khz);
    let fabric = mhz(soc.fabric_khz);
    let max_dispclk = mhz(soc.max_dispclk_khz);
    let max_dispclk_down = dfs_down(max_dispclk, vco);
    let max_dppclk_down = dfs_down(mhz(soc.max_dppclk_khz), vco);

    // ModeSupport at the top state: ODM where one pipe cannot carry the
    // pixel rate (DCN30's ramping margin is dropped where it alone would
    // exceed the ceiling), or where DSC is wider than one engine.
    let mut odm = [Odm::None; MAX_PIPES];
    for (k, s) in streams.iter().enumerate() {
        let pixel_clock = mhz(s.config.timing.pixel_clock_khz);
        let required = |pipes: u32| {
            let with = per_pipe(pixel_clock, pipes).times(downspread).times(ramp);
            if with >= max_dispclk {
                per_pipe(pixel_clock, pipes).times(downspread)
            } else {
                with
            }
        };
        if required(2) > max_dispclk_down {
            return Err(Error::Unsupported);
        }
        odm[k] = if required(1) > max_dispclk_down || s.odm == Odm::TwoToOne {
            Odm::TwoToOne
        } else {
            Odm::None
        };
        let h_active = s.config.timing.h_active;
        if s.dsc.is_some() && h_active > MAX_DSC_IMAGE_WIDTH {
            if h_active / 2 > MAX_DSC_IMAGE_WIDTH {
                return Err(Error::Unsupported);
            }
            odm[k] = Odm::TwoToOne;
        }
        let pipes = odm[k].pipes();
        // The pipes split the active line in half on whole pixels.
        if pipes == 2 && h_active % 2 != 0 {
            return Err(Error::Unsupported);
        }
        // MinDPPCLKUsingSingleDPP over this plane's pipes. More pipes than
        // ODM gives (MPC combine) are never used, so a scaler one pipe per
        // slice cannot clock is refused.
        let dpp_needed = per_pipe(Scaler::of(s).single_dpp_clock(pixel_clock), pipes);
        if required(pipes) > max_dispclk_down || dpp_needed.times(downspread) > max_dppclk_down {
            return Err(Error::Unsupported);
        }
    }
    let odm = &odm[..streams.len()];
    let total_dpp: u32 = odm.iter().map(|o| o.pipes()).sum();
    if total_dpp as usize > soc.pipes() {
        return Err(Error::Unsupported);
    }

    // IdealSDPPortBandwidthPerState and ReturnBW (HostVM disabled).
    let ideal = Fx::int(RETURN_BUS_WIDTH_BYTES)
        .times(state_dcfclk)
        .min(
            Fx::int(soc.dram_speed_mts as i64)
                .times(Fx::int(soc.channels as i64))
                .times(Fx::int(soc.channel_width_bytes as i64)),
        )
        .min(fabric.times(Fx::int(FABRIC_DATAPATH_TO_DCN_RETURN_BYTES)));
    let return_bw = ideal
        .times(Fx::int(PCT_IDEAL_AFTER_URGENT_PIXEL_ONLY))
        .over(Fx::int(100));
    let dram_bw = Fx::int(soc.dram_speed_mts as i64)
        .times(Fx::int(soc.channels as i64))
        .times(Fx::int(soc.channel_width_bytes as i64));
    let reorder = Fx::int(soc.channels as i64 * URGENT_OUT_OF_ORDER_BYTES_PER_CHANNEL);
    // ROBSupport: the reorder buffer outlasts the round trip.
    if Fx::int((ROB_BUFFER_KBYTES - PIXEL_CHUNK_KBYTES) * 1024).over(return_bw)
        <= Fx::int(soc.ping_cycles() + 32)
            .over(state_dcfclk)
            .plus(reorder.over(return_bw))
    {
        return Err(Error::Unsupported);
    }

    // DISPCLK with and without ramping across every plane, against the
    // DFS-rounded ceiling.
    let mut with = Fx::ZERO;
    let mut without = Fx::ZERO;
    for (s, o) in streams.iter().zip(odm) {
        let clock = per_pipe(mhz(s.config.timing.pixel_clock_khz), o.pipes()).times(downspread);
        with = with.max(clock.times(ramp));
        without = without.max(clock);
    }
    let without = dfs_up(without, vco);
    let with = dfs_up(with, vco);
    let dispclk = if without > max_dispclk_down {
        without
    } else if with > max_dispclk_down {
        max_dispclk_down
    } else {
        with
    };
    // DPPCLK_calculated: each plane's DPPCLKUsingSingleDPP over its pipes;
    // one DFS step for every plane, then each plane's 1/255 DTO share of it.
    let mut needed = [Fx::ZERO; MAX_PIPES];
    for ((n, s), o) in needed.iter_mut().zip(streams).zip(odm) {
        let single = Scaler::of(s).single_dpp_clock(mhz(s.config.timing.pixel_clock_khz));
        *n = per_pipe(single, o.pipes()).times(downspread);
    }
    let needed = &needed[..streams.len()];
    let global_dppclk = dfs_up(needed.iter().fold(Fx::ZERO, |a, b| a.max(*b)), vco);
    if dispclk > max_dispclk || global_dppclk > mhz(soc.max_dppclk_khz) {
        return Err(Error::Unsupported);
    }

    // Per plane: geometry, read bandwidth, DSC delay.
    let mut planes: Vec<PlaneCalc> = Vec::new();
    planes
        .try_reserve_exact(streams.len())
        .map_err(|_| Error::Unsupported)?;
    let mut total_read = Fx::ZERO;
    let mut deep_sleep = Fx::int(8);
    for ((s, o), dpp_needed) in streams.iter().zip(odm).zip(needed) {
        let config = s.config;
        let scaler = Scaler::of(s);
        let t = &config.timing;
        let geometry = geometry(&config, *o, &scaler)?;
        let pixel_clock = mhz(t.pixel_clock_khz);
        let line_time = Fx::int(t.h_total as i64).over(pixel_clock);
        let bytes_per_pixel = Fx::int(geometry.bytes_per_pixel as i64);
        // DPPCLK_calculated = Global / 255 * ceil(DPPCLK * 255 / Global).
        let dppclk = global_dppclk.over(Fx::int(255)).times(Fx::int(
            dpp_needed.times(Fx::int(255)).over(global_dppclk).ceil(),
        ));
        // ReadBandwidthPlaneLuma, the whole viewport, bytes per microsecond:
        // VRatio source lines per destination line.
        let read_bandwidth = Fx::int(config.plane.viewport_width as i64)
            .times(bytes_per_pixel)
            .over(line_time)
            .times(scaler.v_ratio);
        total_read = total_read.plus(read_bandwidth);
        // CalculateDCFCLKDeepSleep: delivery time cancels the swath width.
        // Up to VRatio 1 a line is delivered at the destination pixel rate
        // (SwathWidthY x DPPPerPlane / HRatio / PixelClock), above it at the
        // scaler's (SwathWidthY / PSCL_THROUGHPUT / DPPCLK).
        let bytes_per_us = Fx::ratio(11, 10).times(bytes_per_pixel).over(Fx::int(64));
        let per_plane = if scaler.v_ratio <= Fx::ONE {
            per_pipe(
                bytes_per_us.times(pixel_clock).times(scaler.h_ratio),
                o.pipes(),
            )
        } else {
            bytes_per_us.times(scaler.pscl_throughput()).times(dppclk)
        }
        .max(pixel_clock.over(Fx::int(16)));
        deep_sleep = deep_sleep.max(per_plane);
        let dsc_delay = match &s.dsc {
            Some(dsc) => dsc_delay(dsc, t.h_active, *o)?,
            None => 0,
        };
        let cursor_bandwidth =
            Fx::int((config.cursors as u64 * CURSOR_WIDTH * CURSOR_BPP / 8) as i64).over(line_time);
        planes.push(PlaneCalc {
            config,
            scaler,
            odm: *o,
            dpp: o.pipes(),
            geometry,
            dsc_delay,
            line_time,
            pixel_clock,
            dppclk,
            read_bandwidth,
            cursor_bandwidth,
            dst_x_after_scaler: Fx::ZERO,
            dst_y_after_scaler: 0,
            after_scaler_lines: Fx::ZERO,
            t_setup: Fx::ZERO,
            v_update_offset: Fx::ZERO,
            v_update_width: Fx::ZERO,
            v_ready_offset: Fx::ZERO,
            source_lines: Fx::ZERO,
            v_init_pre_fill: Fx::ZERO,
            max_num_swath: 0,
            max_v_startup: 0,
            burst: Fx::ONE,
            cursor_burst: Fx::ONE,
        });
    }
    let deep_sleep = deep_sleep.max(total_read.over(Fx::int(RETURN_BUS_WIDTH_BYTES)));
    // TotalVerticalActiveBandwidthSupport: the planes' active reads within
    // the share of SDP and DRAM bandwidth display may use in normal operation.
    let vactive_limit = ideal
        .times(Fx::int(MAX_AVG_SDP_PERCENT))
        .over(Fx::int(100))
        .min(
            dram_bw
                .times(Fx::int(MAX_AVG_DRAM_PERCENT))
                .over(Fx::int(100)),
        );
    if total_read > vactive_limit {
        return Err(Error::Unsupported);
    }

    // CalculateExtraLatency (every active DPP's pixel chunk) and
    // CalculateUrgentLatency.
    let extra_latency = Fx::int(soc.ping_cycles() + 32).over(dcfclk).plus(
        reorder
            .plus(Fx::int(total_dpp as i64 * PIXEL_CHUNK_KBYTES * 1024))
            .over(return_bw),
    );
    let urgent_latency = Fx::int(URGENT_LATENCY_US).plus(
        Fx::int(URGENT_ADJUST_COMPONENT_US)
            .times(Fx::int(URGENT_ADJUST_REFERENCE_MHZ).over(fabric))
            .minus(Fx::int(URGENT_ADJUST_COMPONENT_US)),
    );
    if urgent_latency <= Fx::ZERO {
        return Err(Error::Invalid);
    }
    let global = Global {
        dispclk,
        deep_sleep,
        return_bw,
        extra_latency,
        urgent_latency,
        t_calc: Fx::int(24).over(deep_sleep),
    };

    for p in planes.iter_mut() {
        let t = p.config.timing;
        let pixel_clock = p.pixel_clock;
        let h_total = Fx::int(t.h_total as i64);
        // CalculateDynamicMetadataParameters (Tsetup only).
        let repeater = Fx::int(MAX_INTER_DCN_TILE_REPEATERS)
            .times(Fx::int(2).over(p.dppclk).plus(Fx::int(3).over(dispclk)));
        p.v_update_width = Fx::int(14)
            .over(deep_sleep)
            .plus(Fx::int(12).over(p.dppclk))
            .plus(repeater)
            .times(pixel_clock);
        p.v_ready_offset = Fx::int(150)
            .over(p.dppclk)
            .max(
                repeater
                    .plus(Fx::int(20).over(deep_sleep))
                    .plus(Fx::int(10).over(p.dppclk)),
            )
            .times(pixel_clock);
        p.v_update_offset = Fx::int(t.h_total.div_ceil(4) as i64);
        p.t_setup = p
            .v_update_offset
            .plus(p.v_update_width)
            .plus(p.v_ready_offset)
            .over(pixel_clock);

        // DSTXAfterScaler / DSTYAfterScaler: DSC delay, ODM's 18 pixels and
        // the other pipes' recout (DPP_RECOUT_WIDTH, SwathWidthY / HRatio).
        let scaler = p.scaler.enabled;
        let dpp_cycles = DPPCLK_DELAY_SUBTOTAL
            + DPPCLK_DELAY_CNVC_FORMATTER
            + p.config.cursors as i64 * DPPCLK_DELAY_CNVC_CURSOR
            + if scaler {
                DPPCLK_DELAY_SCL
            } else {
                DPPCLK_DELAY_SCL_LB_ONLY
            };
        let mut after_scaler = Fx::int(dpp_cycles).times(pixel_clock).over(p.dppclk).plus(
            Fx::int(DISPCLK_DELAY_SUBTOTAL)
                .times(pixel_clock)
                .over(dispclk),
        );
        if p.dsc_delay != 0 {
            after_scaler = after_scaler.plus(Fx::int(p.dsc_delay as i64));
        }
        if p.odm != Odm::None {
            let recout = Fx::int(p.geometry.swath_width as i64)
                .over(p.scaler.h_ratio)
                .floor();
            after_scaler =
                after_scaler.plus(Fx::int(ODM_DST_X_PIXELS + (p.dpp as i64 - 1) * recout));
        }
        p.dst_y_after_scaler = after_scaler.over(h_total).floor().max(0) as u32;
        p.dst_x_after_scaler =
            after_scaler.minus(Fx::int(p.dst_y_after_scaler as i64).times(h_total));
        p.after_scaler_lines =
            Fx::int(p.dst_y_after_scaler as i64).plus(p.dst_x_after_scaler.over(h_total));

        // CalculatePrefetchSourceLines, viewport positioning honoured.
        let pre_fill = p
            .scaler
            .v_ratio
            .plus(Fx::int(p.config.plane.v_taps as i64))
            .plus(Fx::ONE)
            .over(Fx::int(2))
            .floor()
            .max(0) as u64;
        let swath_height = p.geometry.swath_height;
        let max_num_swath = pre_fill.saturating_sub(1).div_ceil(swath_height) + 1;
        let partial = if pre_fill > 1 {
            (pre_fill - 2) % swath_height
        } else {
            (pre_fill + swath_height - 2) % swath_height
        }
        .max(1);
        p.source_lines = Fx::int((max_num_swath * swath_height + partial) as i64);
        p.v_init_pre_fill = Fx::int(pre_fill as i64);
        p.max_num_swath = max_num_swath as u32;
        // MaxVStartupLines: progressive, no writeback.
        p.max_v_startup = (t.v_total - t.v_active).saturating_sub(1);

        // UrgentBurstFactorLuma/Cursor in active (the plane's VRatio): no
        // VStartup can hide a latency the DET or cursor buffer cannot.
        let v_ratio = p.scaler.v_ratio;
        p.burst = urgent_burst(&p.geometry, p.line_time, urgent_latency, v_ratio)
            .ok_or(Error::NoTimeForPrefetch)?;
        p.cursor_burst = cursor_burst(p.config.cursors, p.line_time, urgent_latency, v_ratio)
            .ok_or(Error::NoTimeForPrefetch)?;
    }
    let maximum_max_v_startup = planes.iter().map(|p| p.max_v_startup).max().unwrap_or(0);

    // DML's VStartup search at the prefetch mode the voltage-level search
    // fixed (`MinPrefetchMode` = `MaxPrefetchMode`, as
    // `CalculateMinAndMaxPrefetchMode` gives for either capped mode): one
    // VStartupLines for every plane, each capped at its own
    // MaxVStartupLines, until the configuration fits.
    let mut schedules: Vec<Schedule> = Vec::new();
    schedules
        .try_reserve_exact(planes.len())
        .map_err(|_| Error::Unsupported)?;
    let wait = t_wait(mode, urgent_latency, soc.sr_enter_exit(), pstate);
    let mut lines = FIRST_VSTARTUP_LINES;
    loop {
        schedules.clear();
        let mut total = Fx::ZERO;
        let mut fits = true;
        for p in &planes {
            let v_startup = lines.min(p.max_v_startup);
            let Some(s) = schedule(&global, p, v_startup, wait) else {
                fits = false;
                break;
            };
            let pre = urgent_burst(&p.geometry, p.line_time, urgent_latency, s.v_ratio_prefetch);
            let cursor_pre = cursor_burst(
                p.config.cursors,
                p.line_time,
                urgent_latency,
                s.v_ratio_prefetch,
            );
            let (Some(pre), Some(cursor_pre)) = (pre, cursor_pre) else {
                fits = false;
                break;
            };
            // MaxTotalRDBandwidth: active fetch plus cursor, or every
            // pipe's prefetch plus the cursor at the prefetch VRatio.
            total = total.plus(
                p.read_bandwidth
                    .times(p.burst)
                    .plus(
                        p.cursor_bandwidth
                            .times(p.scaler.v_ratio)
                            .times(p.cursor_burst),
                    )
                    .max(
                        Fx::int(p.dpp as i64)
                            .times(s.required_bandwidth.times(pre))
                            .plus(
                                p.cursor_bandwidth
                                    .times(s.v_ratio_prefetch)
                                    .times(cursor_pre),
                            ),
                    ),
            );
            if s.dst_y_prefetch < Fx::int(2) || s.v_ratio_prefetch > Fx::int(MAX_VRATIO_PREFETCH) {
                fits = false;
                break;
            }
            schedules.push(s);
        }
        if fits && total <= return_bw {
            return finish(
                soc, &global, &planes, &schedules, mode, lines, pstate, dcfclk_khz,
            );
        }
        lines += 1;
        if lines > maximum_max_v_startup {
            return Err(Error::NoTimeForPrefetch);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish(
    soc: &Soc,
    g: &Global,
    planes: &[PlaneCalc],
    schedules: &[Schedule],
    mode: u8,
    lines: u32,
    pstate_latency: Fx,
    dcfclk_khz: u32,
) -> Result<JointPlan, Error> {
    let n = planes.len();
    // CalculateWatermarksAndDRAMSpeedChangeSupport.
    let sr_exit = soc.sr_exit();
    let sr_enter_plus_exit = soc.sr_enter_exit();
    let urgent_wm = g.urgent_latency.plus(g.extra_latency);
    let pstate_wm = pstate_latency.plus(urgent_wm);
    let wake = Fx::int(10).over(g.deep_sleep);
    let stutter_exit = sr_exit.plus(g.extra_latency).plus(wake);
    let mut min_margin: Option<(usize, Fx)> = None;
    let mut margins = [Fx::ZERO; MAX_PIPES];
    let mut critical: Option<(Fx, Fx)> = None;
    for (k, p) in planes.iter().enumerate() {
        let geometry = &p.geometry;
        let line_time = p.line_time;
        let v_ratio = p.scaler.v_ratio;
        let lines_in_det =
            geometry.det_buffer_bytes / geometry.bytes_per_pixel / geometry.swath_width;
        let lines_rounded = lines_in_det / geometry.swath_height * geometry.swath_height;
        let full_det_time = Fx::int(lines_rounded as i64).times(line_time).over(v_ratio);
        // ActiveDRAMClockChangeLatencyMargin, luma only, less the other
        // planes' share of a swath when several are active. The line buffer
        // holds destination-width lines (SwathWidthY / max(HRatio, 1)) and
        // drains VRatio source lines per line.
        let lb_width = Fx::int(geometry.swath_width as i64).over(p.scaler.h_ratio.max(Fx::ONE));
        let lb_fit = Fx::int((LINE_BUFFER_SIZE_BITS / LB_BIT_PER_PIXEL) as i64)
            .over(lb_width)
            .floor();
        let lb_lines =
            Fx::int(MAX_LINE_BUFFER_LINES.min(lb_fit) - (p.config.plane.v_taps as i64 - 1));
        let mut margin = lb_lines
            .over(v_ratio)
            .times(line_time)
            .plus(full_det_time)
            .minus(urgent_wm)
            .minus(line_time.times(p.after_scaler_lines))
            .minus(pstate_wm);
        if n > 1 {
            margin = margin.minus(
                Fx::ONE
                    .minus(Fx::ratio(1, n as i64))
                    .times(Fx::int(geometry.swath_height as i64))
                    .times(line_time)
                    .over(v_ratio),
            );
        }
        margins[k] = margin;
        if min_margin.is_none_or(|(_, m)| margin < m) {
            min_margin = Some((k, margin));
        }
        // TimeToFinishSwathTransferStutterCriticalPlane: the plane with the
        // shortest full-DET buffering time (the last of equals).
        if critical.is_none_or(|(t, _)| full_det_time <= t) {
            let finish_swath = Fx::int(geometry.swath_height as i64)
                .minus(
                    Fx::ratio(
                        geometry.det_buffer_bytes as i64,
                        (geometry.bytes_per_pixel * geometry.swath_width) as i64,
                    )
                    .minus(Fx::int(lines_rounded as i64)),
                )
                .times(line_time)
                .over(v_ratio)
                .max(Fx::ZERO);
            critical = Some((full_det_time, finish_swath));
        }
    }
    let (min_plane, min_margin) = min_margin.ok_or(Error::Invalid)?;
    // SecondMinActiveDRAMClockChangeMarginOneDisplayInVBLank.
    let second = margins[..n]
        .iter()
        .enumerate()
        .filter(|(k, _)| *k != min_plane)
        .map(|(_, m)| *m)
        .min();
    // SynchronizedVBlank is false: this driver never synchronizes OTGs.
    let dram_clock_change = if min_margin > Fx::ZERO {
        DramClockChange::Vactive
    } else if mode == 0 && (n == 1 || second.is_some_and(|m| m > Fx::ZERO)) {
        DramClockChange::Vblank
    } else {
        DramClockChange::Unsupported
    };
    let stutter_enter = sr_enter_plus_exit
        .plus(g.extra_latency)
        .plus(wake)
        .max(critical.map_or(Fx::ZERO, |(_, f)| f));
    let watermarks = Watermarks {
        urgent_us: urgent_wm,
        pstate_change_us: pstate_wm,
        stutter_exit_us: stutter_exit,
        stutter_enter_plus_exit_us: stutter_enter,
        z8_stutter_exit_us: Fx::ZERO,
        z8_stutter_enter_plus_exit_us: Fx::ZERO,
        urgent_latency_us: g.urgent_latency,
        extra_latency_us: g.extra_latency,
        return_bandwidth_bytes_per_us: g.return_bw,
        pstate_latency_us: pstate_latency,
        sr_exit_us: sr_exit,
        sr_enter_plus_exit_us: sr_enter_plus_exit,
    };
    // MinTTUVBlank for the selected prefetch mode, plus TCalc.
    let min_ttu_vblank = g.t_calc.plus(match mode {
        0 => pstate_wm.max(stutter_enter.max(urgent_wm)),
        1 => stutter_enter.max(urgent_wm),
        _ => urgent_wm,
    });
    let khz = |clock: Fx| clock.times(Fx::int(1000)).ceil().clamp(0, u32::MAX as i64) as u32;
    let mut out: Vec<PlanePlan> = Vec::new();
    out.try_reserve_exact(n).map_err(|_| Error::Unsupported)?;
    let mut fraction = Fx::ZERO;
    for (p, s) in planes.iter().zip(schedules) {
        // VBA values the DLG layer reads back through `(unsigned int)` casts.
        let prefetch = Prefetch {
            v_startup: lines.min(p.max_v_startup),
            max_v_startup: p.max_v_startup,
            dst_y_prefetch: s.dst_y_prefetch,
            dst_y_per_vm_vblank: s.dst_y_per_vm_vblank,
            dst_y_per_row_vblank: s.dst_y_per_row_vblank,
            lines_for_prefetch_pixel_data: s.lines_for_pixel_data,
            v_ratio_prefetch: s.v_ratio_prefetch,
            required_prefetch_bandwidth_bytes_per_us: s.required_bandwidth,
            prefetch_bandwidth_bytes_per_us: s.bandwidth,
            dst_x_after_scaler: p.dst_x_after_scaler.floor().max(0) as u32,
            dst_y_after_scaler: p.dst_y_after_scaler,
            v_update_offset_pix: p.v_update_offset.floor().max(0) as u32,
            v_update_width_pix: p.v_update_width.floor().max(0) as u32,
            v_ready_offset_pix: p.v_ready_offset.floor().max(0) as u32,
            t_setup_us: p.t_setup,
            t_calc_us: g.t_calc,
            t_wait_us: t_wait(mode, g.urgent_latency, soc.sr_enter_exit(), pstate_latency),
            prefetch_source_lines: p.source_lines,
            v_init_pre_fill: p.v_init_pre_fill,
            max_num_swath: p.max_num_swath,
        };
        // FractionOfUrgentBandwidth: MaxTotalRDBandwidthNoUrgentBurst.
        fraction = fraction.plus(
            p.read_bandwidth
                .plus(p.cursor_bandwidth.times(p.scaler.v_ratio))
                .max(
                    Fx::int(p.dpp as i64)
                        .times(s.required_bandwidth)
                        .plus(p.cursor_bandwidth.times(s.v_ratio_prefetch)),
                ),
        );
        let mut pipes = [None; 2];
        let slice = p.config.timing.h_active / p.dpp;
        for (index, pipe) in pipes.iter_mut().take(p.dpp as usize).enumerate() {
            let registers = registers(
                p,
                &prefetch,
                min_ttu_vblank,
                soc.dchub_refclk_khz,
                index as u32,
                soc.dpte_buffer(),
            )?;
            *pipe = Some(PipePlan {
                viewport_x: slice * index as u32,
                viewport_width: if p.dpp == 1 {
                    p.config.plane.viewport_width
                } else {
                    slice
                },
                registers,
                cursor: cursor_ttu(p, &prefetch, soc.dchub_refclk_khz)?,
            });
        }
        out.push(PlanePlan {
            odm: p.odm,
            geometry: p.geometry,
            prefetch,
            dppclk_khz: khz(p.dppclk),
            dsc_delay: p.dsc_delay,
            pipes,
        });
    }
    let fraction = fraction.over(g.return_bw);
    // linux-lit: 0x3ff=DCHUBBUB_ARB_FRAC_URG_BW_NOM_A__DCHUBBUB_ARB_FRAC_URG_BW_NOM_A_MASK
    let frac_urg_bw_nom = fraction.times(Fx::int(1000)).floor().clamp(0, 0x3ff) as u32;
    // convert_and_clamp(ns, refclk): ns is already truncated by the caller.
    let cycles = |us: Fx| -> u32 {
        let ns = us.times(Fx::int(1000)).floor().max(0);
        // linux: n/a (clamp 0x1fffff, literal in dcn21_hubbub.c convert_and_clamp calls)
        (ns as u64 * (soc.dchub_refclk_khz as u64 / 1000) / 1000).min(0x1f_ffff) as u32
    };
    // This pass's set; `program` assigns the passes to sets A–D.
    let hubbub = WatermarkSets::same(WatermarkSet {
        urgent: cycles(urgent_wm),
        urgent_latency: cycles(g.urgent_latency),
        sr_enter: cycles(stutter_enter),
        sr_exit: cycles(stutter_exit),
        dram_clock_change: cycles(pstate_wm),
        frac_urg_bw_nom,
        frac_urg_bw_flip: 0,
    });
    let clocks = ClockState {
        dcfclk_khz,
        fclk_khz: soc.fabric_khz,
        socclk_khz: soc.socclk_khz,
        dispclk_khz: khz(g.dispclk),
        dppclk_khz: out.iter().map(|p| p.dppclk_khz).max().unwrap_or(0),
        deep_sleep_dcfclk_khz: khz(g.deep_sleep),
    };
    Ok(JointPlan {
        prefetch_mode: mode,
        clocks,
        watermarks,
        hubbub,
        dram_clock_change,
        dramclk_khz: (u64::from(soc.dram_speed_mts) * 1000 / 16) as u32,
        urgent_bandwidth_thousandths: frac_urg_bw_nom,
        planes: out,
    })
}

/// `calculate_ttu_cursor` for one 256-wide 32-bpp cursor: 256-byte requests
/// of 64 pixels, four per line, paced over `cur_src_width / hscl_ratio`
/// destination pixels. None without a cursor.
fn cursor_ttu(
    p: &PlaneCalc,
    prefetch: &Prefetch,
    refclk_khz: u32,
) -> Result<Option<CursorTtu>, Error> {
    if p.config.cursors == 0 {
        return Ok(None);
    }
    let refclk = mhz(refclk_khz);
    let ref_to_pix = refclk.over(p.pixel_clock);
    let req_width = 256 / (CURSOR_BPP / 8);
    let req_per_width = CURSOR_WIDTH.div_ceil(req_width) as i64;
    let hactive_cur = Fx::int(CURSOR_WIDTH as i64).over(p.scaler.h_ratio);
    let hscale_pixel_rate = p.scaler.hscale_factor().times(p.dppclk);
    let delivery = |v_ratio: Fx| {
        if v_ratio <= Fx::ONE {
            hactive_cur.times(ref_to_pix).over(Fx::int(req_per_width))
        } else {
            refclk
                .times(Fx::int(CURSOR_WIDTH as i64))
                .over(hscale_pixel_rate)
                .over(Fx::int(req_per_width))
        }
    };
    // linux: n/a (refcyc_per_req_delivery_cur0 * 2^10, display_rq_dlg_calc_30.c)
    Ok(Some(CursorTtu {
        refcyc_per_req_delivery: field(delivery(p.scaler.v_ratio), 10, 23)?,
        refcyc_per_req_delivery_pre: field(delivery(prefetch.v_ratio_prefetch), 10, 23)?,
        qos_level_fixed: 8, // linux: n/a (qos_level_fixed_cur0 = 8, display_rq_dlg_calc_30.c)
        qos_ramp_disable: 0,
    }))
}

/// `get_refcyc_per_delivery`. With ODM 2:1 Linux paces a pipe's slice of
/// the full recout, `2 x min(recout, hactive / 2)` destination pixels.
#[allow(clippy::too_many_arguments)]
fn refcyc_per_delivery(
    refclk: Fx,
    pixel_clock: Fx,
    odm: Odm,
    recout_width: u64,
    h_active: u64,
    v_ratio: Fx,
    hscale_pixel_rate: Fx,
    delivery_width: u64,
    req_per_swath_ub: u64,
) -> Fx {
    if v_ratio <= Fx::ONE {
        let width = match odm {
            Odm::None => Fx::int(recout_width as i64),
            Odm::TwoToOne => {
                Fx::int(2).times(Fx::int(recout_width as i64).min(Fx::ratio(h_active as i64, 2)))
            }
        };
        refclk
            .times(width)
            .over(pixel_clock)
            .over(Fx::int(req_per_swath_ub as i64))
    } else {
        refclk
            .times(Fx::int(delivery_width as i64))
            .over(hscale_pixel_rate)
            .over(Fx::int(req_per_swath_ub as i64))
    }
}

/// `dml30_rq_dlg_get_rq_reg` + `dml30_rq_dlg_get_dlg_reg` for ODM slice
/// `slice` of the plane (0 without ODM).
fn registers(
    p: &PlaneCalc,
    prefetch: &Prefetch,
    min_ttu_vblank: Fx,
    dchub_refclk_khz: u32,
    slice: u32,
    dpte_buffer: u64,
) -> Result<Registers, Error> {
    let config = &p.config;
    let geometry = &p.geometry;
    let t = &config.timing;
    let refclk = mhz(dchub_refclk_khz);
    let ref_to_pix = refclk.over(p.pixel_clock);
    if ref_to_pix >= Fx::int(4) {
        return Err(Error::Unsupported);
    }
    let h_total = t.h_total as u64;
    let bytes_per_pixel = geometry.bytes_per_pixel;
    let pitch = config.plane.pitch as u64;
    // get_surf_rq_param: an ODM pipe's viewport is its slice of the active
    // width in source pixels, min(hscl_ratio x full_recout_width,
    // hscl_ratio x hactive / 2), each truncated; the swath upper bound
    // (get_meta_and_pte_attr) is capped at the pitch.
    let scaler = &p.scaler;
    let vp_width = match p.odm {
        Odm::None => config.plane.viewport_width as u64,
        Odm::TwoToOne => {
            let full = scaler
                .h_ratio
                .times(Fx::int(scaler.recout_width as i64))
                .floor();
            let half = scaler
                .h_ratio
                .times(Fx::int((t.h_active / 2) as i64))
                .floor();
            full.min(half).max(1) as u64
        }
    };
    let mut swath_width_ub =
        ceil_multiple(vp_width - 1, geometry.block_width_256) + geometry.block_width_256;
    if pitch >= geometry.block_width_256 && swath_width_ub > pitch && pitch >= vp_width {
        swath_width_ub = pitch;
    }
    let req_per_swath_ub = swath_width_ub >> log2_floor(geometry.block_width_256);
    // Linear dpte: 8 PTEs per 64-byte request, row height from the pitch.
    let log2_vmpg_width = log2_floor(GPUVM_MIN_PAGE_BYTES) - log2_floor(bytes_per_pixel);
    let dpte_req_width = 1u64 << (log2_vmpg_width + 3);
    let log2_row = log2_floor(dpte_buffer * dpte_req_width / pitch.max(1));
    if log2_row < 3 {
        return Err(Error::Unsupported);
    }
    let dpte_row_height = 1u64 << log2_row.min(7);
    let dpte_row_width_ub =
        ceil_multiple(pitch * dpte_row_height - 1, dpte_req_width) + dpte_req_width;
    let dpte_group_width = (PTE_GROUP_BYTES / 64) * dpte_req_width;
    let dpte_groups_per_row_ub = dpte_row_width_ub.div_ceil(dpte_group_width);
    let requests = Requests {
        dpte_req_width,
        dpte_row_height,
        dpte_row_width_ub,
        dpte_req_per_row_ub: dpte_row_width_ub / dpte_req_width,
        dpte_groups_per_row_ub,
        req_per_swath_ub,
    };
    let rq = RequestRegisters {
        // linux: n/a (dml_log2(chunk_bytes) - 10, display_rq_dlg_calc_30.c:extract_rq_sizing_regs)
        chunk_size: log2_floor(CHUNK_BYTES) - 10,
        // linux: n/a (dml_log2(min_chunk_bytes) - 8 + 1, display_rq_dlg_calc_30.c)
        min_chunk_size: log2_floor(MIN_CHUNK_BYTES) - 8 + 1,
        // linux: n/a (dml_log2(meta_chunk_bytes) - 10, display_rq_dlg_calc_30.c)
        meta_chunk_size: log2_floor(META_CHUNK_BYTES) - 10,
        // linux: n/a (dml_log2(min_meta_chunk_bytes) - 6 + 1, display_rq_dlg_calc_30.c)
        min_meta_chunk_size: log2_floor(MIN_META_CHUNK_BYTES) - 6 + 1,
        // linux: n/a (dml_log2(dpte_group_bytes) - 6, display_rq_dlg_calc_30.c)
        dpte_group_size: log2_floor(PTE_GROUP_BYTES) - 6,
        // linux: n/a (dml_log2(mpte_group_bytes) - 6, display_rq_dlg_calc_30.c)
        mpte_group_size: log2_floor(MPTE_GROUP_BYTES) - 6,
        // Linear: log2 swath height 0.
        swath_height: 0,
        // linux: n/a (dml_log2(dpte_row_height) - 3, display_rq_dlg_calc_30.c)
        pte_row_height_linear: log2_floor(dpte_row_height) - 3,
        // linux: n/a (drq_expansion_mode = 2, display_rq_dlg_calc_30.c:dml30_rq_dlg_get_rq_reg)
        drq_expansion_mode: 2,
        prq_expansion_mode: 1, // linux: n/a (prq_expansion_mode = 1, display_rq_dlg_calc_30.c)
        mrq_expansion_mode: 1, // linux: n/a (mrq_expansion_mode = 1, display_rq_dlg_calc_30.c)
        crq_expansion_mode: 1, // linux: n/a (crq_expansion_mode = 1, display_rq_dlg_calc_30.c)
    };
    let vready_sum = (prefetch.v_ready_offset_pix
        + prefetch.v_update_width_pix
        + prefetch.v_update_offset_pix) as i64;
    let vready_after_vcount0 = u32::from(
        Fx::int(prefetch.v_startup as i64).minus(Fx::ratio(vready_sum, h_total as i64))
            <= Fx::int(t.v_blank_end() as i64),
    );
    // dlg_vblank_start = vtotal - front porch.
    let vblank_start = (t.v_total - t.v_front_porch) as u64;
    let hscale_pixel_rate = scaler.hscale_factor().times(p.dppclk);
    let recout = scaler.recout_width as u64;
    let h_active = t.h_active as u64;
    let delivery = |v_ratio: Fx, width: u64, requests: u64| {
        refcyc_per_delivery(
            refclk,
            p.pixel_clock,
            p.odm,
            recout,
            h_active,
            v_ratio,
            hscale_pixel_rate,
            width,
            requests,
        )
    };
    let line_delivery = delivery(scaler.v_ratio, swath_width_ub, 1);
    let line_delivery_pre = delivery(prefetch.v_ratio_prefetch, swath_width_ub, 1);
    let req_delivery = delivery(scaler.v_ratio, vp_width, req_per_swath_ub);
    let req_delivery_pre = delivery(prefetch.v_ratio_prefetch, vp_width, req_per_swath_ub);
    // dst_y_per_pte_row_nom_l: a PTE row of source lines spans
    // dpte_row_height / vratio destination lines.
    let row_lines = Fx::int(dpte_row_height as i64).over(scaler.v_ratio);
    let groups = Fx::int(dpte_groups_per_row_ub as i64);
    let pte_group_nom = row_lines
        .times(Fx::int(h_total as i64))
        .times(ref_to_pix)
        .over(groups)
        .floor()
        .clamp(0, (1 << 23) - 1); // linux: n/a (dml_pow(2, 23) - 1 clamp, display_rq_dlg_calc_30.c)
                                  // An ODM pipe's horizontal blank ends where its slice starts.
    let h_blank_end = t.h_blank_end() as i64 + (slice * (t.h_active / p.dpp)) as i64;
    let dlg = LatencyRegisters {
        // linux: n/a (ref_freq_to_pix_freq * dml_pow(2, 19), display_rq_dlg_calc_30.c)
        ref_freq_to_pix_freq: field(ref_to_pix, 19, W_REF_FREQ_TO_PIX_FREQ)?,
        // linux: n/a (refcyc_per_htotal * dml_pow(2, 8), display_rq_dlg_calc_30.c)
        refcyc_per_htotal: field(
            ref_to_pix.times(Fx::int(h_total as i64)),
            8,
            W_REFCYC_PER_HTOTAL,
        )?,
        refcyc_h_blank_end: field(
            Fx::int(h_blank_end).times(ref_to_pix),
            0,
            W_REFCYC_H_BLANK_END,
        )?,
        dlg_vblank_end: whole(t.v_blank_end() as u64, W_DLG_VBLANK_END)?,
        // linux: n/a (min_dst_y_next_start * dml_pow(2, 2), display_rq_dlg_calc_30.c)
        min_dst_y_next_start: whole(vblank_start * 4, W_MIN_DST_Y_NEXT_START)?,
        refcyc_x_after_scaler: field(
            Fx::int(prefetch.dst_x_after_scaler as i64).times(ref_to_pix),
            0,
            W_REFCYC_X_AFTER_SCALER,
        )?,
        dst_y_after_scaler: whole(prefetch.dst_y_after_scaler as u64, W_DST_Y_AFTER_SCALER)?,
        // linux: n/a (dst_y_prefetch * dml_pow(2, 2), display_rq_dlg_calc_30.c)
        dst_y_prefetch: field(prefetch.dst_y_prefetch, 2, W_DST_Y_PREFETCH)?,
        // linux: n/a (dst_y_per_vm_vblank * dml_pow(2, 2), display_rq_dlg_calc_30.c)
        dst_y_per_vm_vblank: field(prefetch.dst_y_per_vm_vblank, 2, W_DST_Y_PER_VM_VBLANK)?,
        // linux: n/a (dst_y_per_row_vblank * dml_pow(2, 2), display_rq_dlg_calc_30.c)
        dst_y_per_row_vblank: field(prefetch.dst_y_per_row_vblank, 2, W_DST_Y_PER_ROW_VBLANK)?,
        // linux: n/a (vratio_prefetch * dml_pow(2, 19), display_rq_dlg_calc_30.c)
        vratio_prefetch: field(prefetch.v_ratio_prefetch, 19, W_VRATIO_PREFETCH)?,
        vready_after_vcount0,
        // linux: n/a (dst_y_per_pte_row_nom_l * dml_pow(2, 2), display_rq_dlg_calc_30.c)
        dst_y_per_pte_row_nom_l: field(row_lines, 2, W_DST_Y_PER_PTE_ROW_NOM_L)?,
        refcyc_per_pte_group_nom_l: whole(pte_group_nom as u64, W_REFCYC_PER_PTE_GROUP_NOM_L)?,
        refcyc_per_pte_group_vblank_l: field(
            prefetch
                .dst_y_per_row_vblank
                .times(Fx::int(h_total as i64))
                .times(ref_to_pix)
                .over(groups),
            0,
            W_REFCYC_PER_PTE_GROUP_VBLANK_L,
        )?,
        refcyc_per_line_delivery_l: field(line_delivery, 0, W_REFCYC_PER_LINE_DELIVERY)?,
        refcyc_per_line_delivery_pre_l: field(line_delivery_pre, 0, W_REFCYC_PER_LINE_DELIVERY)?,
        // linux: n/a (dst_y_delta_drq_limit = 0x7fff "off", display_rq_dlg_calc_30.c)
        dst_y_delta_drq_limit: 0x7fff,
        // linux: n/a (chunk_hdl_adjust_cur0 = 3, display_rq_dlg_calc_30.c)
        chunk_hdl_adjust_cur0: 3,
        dst_y_offset_cur0: 0,
    };
    let ttu = ThrottleRegisters {
        min_ttu_vblank: field(min_ttu_vblank.times(refclk), 0, W_MIN_TTU_VBLANK)?,
        qos_level_low_wm: 0, // linux: n/a (qos_level_low_wm = 0, display_rq_dlg_calc_30.c)
        // linux: n/a (4.0 * htotal * ref_freq_to_pix_freq, display_rq_dlg_calc_30.c)
        qos_level_high_wm: field(
            Fx::int(4).times(Fx::int(h_total as i64)).times(ref_to_pix),
            0,
            W_QOS_LEVEL_WM,
        )?,
        qos_level_flip: 14, // linux: n/a (qos_level_flip = 14, display_rq_dlg_calc_30.c)
        // linux: n/a (refcyc_per_req_delivery_l * dml_pow(2, 10), display_rq_dlg_calc_30.c)
        refcyc_per_req_delivery_l: field(req_delivery, 10, W_REFCYC_PER_REQ_DELIVERY)?,
        // linux: n/a (refcyc_per_req_delivery_pre_l * dml_pow(2, 10), display_rq_dlg_calc_30.c)
        refcyc_per_req_delivery_pre_l: field(req_delivery_pre, 10, W_REFCYC_PER_REQ_DELIVERY)?,
        qos_level_fixed_l: 8, // linux: n/a (qos_level_fixed_l = 8, display_rq_dlg_calc_30.c)
        qos_ramp_disable_l: 0,
    };
    Ok(Registers {
        requests,
        rq,
        dlg,
        ttu,
    })
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dml30_tests.rs"]
mod tests;
