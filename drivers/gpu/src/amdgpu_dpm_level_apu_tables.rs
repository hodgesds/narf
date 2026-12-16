// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright 2019 Advanced Micro Devices, Inc.
// Copyright 2020 Advanced Micro Devices, Inc.
// Copyright 2022 Advanced Micro Devices, Inc.
// Copyright 2023 Advanced Micro Devices, Inc.
// Copyright (C) 2026 NARF contributors
// Linux sources for portions of this file:
// - drivers/gpu/drm/amd/pm/swsmu/inc/pmfw_if/smu12_driver_if.h,
//   smu13_driver_if_yellow_carp.h, smu13_driver_if_v13_0_4.h,
//   smu13_driver_if_v13_0_5.h, smu14_driver_if_v14_0_0.h (MIT):
//   DpmClocks_t, SmuMetrics_t, TABLE_DPMCLOCKS
// - drivers/gpu/drm/amd/pm/swsmu/smu12/renoir_ppt.c,
//   smu13/yellow_carp_ppt.c, smu13/smu_v13_0_4_ppt.c,
//   smu13/smu_v13_0_5_ppt.c, smu14/smu_v14_0_0_ppt.c (MIT):
//   *_get_dpm_freq_by_index, *_get_dpm_level_count, *_get_smu_metrics_data
//   Derived work from Linux v7.1-rc5 (https://github.com/torvalds/linux/tree/v7.1-rc5).
//   Original authors: Advanced Micro Devices, Inc
// Modified for NARF 2026-12-16: the APU clocks tables decoded into one type
// for the APU perf-level owner. License texts are in the repository LICENSES
// directory.

//! The APU `DpmClocks_t` tables (`TABLE_DPMCLOCKS`) and the current clocks
//! of `SmuMetrics_t`, as the APU power-play files read them:
//!
//! * Renoir, MP1 12.0.0/12.0.1 (`renoir_ppt.c`): `{Freq, Vol}` pairs, read
//!   up to the array sizes (`NUM_*_DPM_LEVELS`), not the enabled counts;
//!   MCLK and FCLK both read `FClocks`.
//! * Rembrandt, MP1 13.0.1/13.0.3 (`yellow_carp_ppt.c`), and Phoenix, MP1
//!   13.0.4/13.0.11 (`smu_v13_0_4_ppt.c`): the same 304-byte table, MCLK
//!   and FCLK from `DfPstateTable`.
//! * Raphael, MP1 13.0.5 (`smu_v13_0_5_ppt.c`): four-level arrays and a
//!   12-byte `DfPstateTable_t`.
//! * Strix Point, MP1 14.0.0 (`smu_v14_0_0_ppt.c`): FCLK from
//!   `FclkClocks_Freq`, MCLK from `MemPstateTable`.
//!
//! Every offset below was taken with `offsetof`/`sizeof` from those headers
//! (Linux v7.1-rc5) and is pinned by the tests. A table whose enabled
//! counts exceed its arrays is refused: Linux would index past them.

use crate::amdgpu_pp_dpm::Clock;
use crate::amdgpu_smu_apu_telemetry::MetricsLayout;

/// `TABLE_DPMCLOCKS`: 4 in every APU driver interface.
pub const TABLE_DPMCLOCKS: u32 = 4; // linux: TABLE_DPMCLOCKS

/// The most levels any APU array holds.
pub const MAX_LEVELS: usize = 8;

/// The APU power-play implementation `*_set_ppt_funcs` selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    /// `renoir_ppt.c`, MP1 12.0.0/12.0.1.
    Renoir,
    /// `yellow_carp_ppt.c`, MP1 13.0.1/13.0.3 (Rembrandt).
    YellowCarp,
    /// `smu_v13_0_4_ppt.c`, MP1 13.0.4/13.0.11 (Phoenix, Hawk Point).
    Phoenix,
    /// `smu_v13_0_5_ppt.c`, MP1 13.0.5 (Raphael).
    Raphael,
    /// `smu_v14_0_0_ppt.c`, MP1 14.0.0 (Strix Point).
    Strix,
}

impl Generation {
    /// The generation of a telemetry layout; the two are chosen by the same
    /// MP1 IP (`MetricsLayout::for_mp1`).
    pub const fn for_layout(layout: MetricsLayout) -> Self {
        match layout {
            MetricsLayout::V12 => Generation::Renoir,
            MetricsLayout::YellowCarp => Generation::YellowCarp,
            MetricsLayout::V13_0_4 => Generation::Phoenix,
            MetricsLayout::V13_0_5 => Generation::Raphael,
            MetricsLayout::V14_0_0 => Generation::Strix,
        }
    }
    /// The `SmuMetrics_t` this generation transfers.
    pub const fn layout(self) -> MetricsLayout {
        match self {
            Generation::Renoir => MetricsLayout::V12,
            Generation::YellowCarp => MetricsLayout::YellowCarp,
            Generation::Phoenix => MetricsLayout::V13_0_4,
            Generation::Raphael => MetricsLayout::V13_0_5,
            Generation::Strix => MetricsLayout::V14_0_0,
        }
    }
    /// `sizeof(DpmClocks_t)`.
    pub const fn table_bytes(self) -> usize {
        match self {
            Generation::Renoir => 328,
            Generation::YellowCarp | Generation::Phoenix => 304,
            Generation::Raphael => 176,
            Generation::Strix => 404,
        }
    }
}

/// The PMFW messages of the APU perf-level owner (Linux `enum
/// smu_message_type`). Each generation maps them through its
/// `*_message_map`; a message the map lacks has no id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpmMsg {
    /// Argument 0 answers features 31:0, argument 1 features 63:32
    /// (`smu_cmn_get_enabled_mask`).
    GetEnabledSmuFeatures,
    GetGfxclkFrequency,
    GetFclkFrequency,
    GetMinGfxclkFrequency,
    GetMaxGfxclkFrequency,
    SetHardMinGfxClk,
    SetSoftMaxGfxClk,
    SetHardMinFclkByFreq,
    SetSoftMaxFclkByFreq,
    SetHardMinSocclkByFreq,
    SetSoftMaxSocclkByFreq,
    /// `SetHardMinVcn0` on 14.0.0.
    SetHardMinVcn,
    /// `SetSoftMaxVcn0` on 14.0.0.
    SetSoftMaxVcn,
}

impl Generation {
    /// The PMFW id of `msg` (`smu_v12_0_ppsmc.h`, `smu_v13_0_1_ppsmc.h`,
    /// `smu_v13_0_4_ppsmc.h`, `smu_v13_0_5_ppsmc.h`, `smu_v14_0_0_ppsmc.h`),
    /// or `None` where the generation's message map has no entry.
    pub const fn message(self, msg: DpmMsg) -> Option<u32> {
        use DpmMsg as M;
        match self {
            Generation::Renoir => match msg {
                M::GetEnabledSmuFeatures => None,
                M::GetGfxclkFrequency => Some(0x2a), // linux: PPSMC_MSG_GetGfxclkFrequency
                M::GetFclkFrequency => Some(0x2b),   // linux: PPSMC_MSG_GetFclkFrequency
                M::GetMinGfxclkFrequency => Some(0x2c), // linux: PPSMC_MSG_GetMinGfxclkFrequency
                M::GetMaxGfxclkFrequency => Some(0x2d), // linux: PPSMC_MSG_GetMaxGfxclkFrequency
                M::SetHardMinGfxClk => Some(0x31),   // linux: PPSMC_MSG_SetHardMinGfxClk
                M::SetSoftMaxGfxClk => Some(0x30),   // linux: PPSMC_MSG_SetSoftMaxGfxClk
                M::SetHardMinFclkByFreq => Some(0x3f), // linux: PPSMC_MSG_SetHardMinFclkByFreq
                M::SetSoftMaxFclkByFreq => Some(0x33), // linux: PPSMC_MSG_SetSoftMaxFclkByFreq
                M::SetHardMinSocclkByFreq => Some(0x21), // linux: PPSMC_MSG_SetHardMinSocclkByFreq
                M::SetSoftMaxSocclkByFreq => Some(0x32), // linux: PPSMC_MSG_SetSoftMaxSocclkByFreq
                M::SetHardMinVcn => Some(0x10),      // linux: PPSMC_MSG_SetHardMinVcn
                M::SetSoftMaxVcn => Some(0x34),      // linux: PPSMC_MSG_SetSoftMaxVcn
            },
            // smu_v13_0_1_ppsmc.h and smu_v13_0_4_ppsmc.h number these alike.
            Generation::YellowCarp | Generation::Phoenix => match msg {
                M::GetEnabledSmuFeatures => Some(0x12), // linux: PPSMC_MSG_GetEnabledSmuFeatures
                M::GetGfxclkFrequency => Some(0x17),    // linux: PPSMC_MSG_GetGfxclkFrequency
                M::GetFclkFrequency => Some(0x18),      // linux: PPSMC_MSG_GetFclkFrequency
                M::GetMinGfxclkFrequency | M::GetMaxGfxclkFrequency => None,
                M::SetHardMinGfxClk => Some(0x1c), // linux: PPSMC_MSG_SetHardMinGfxClk
                M::SetSoftMaxGfxClk => Some(0x1b), // linux: PPSMC_MSG_SetSoftMaxGfxClk
                M::SetHardMinFclkByFreq => Some(0x23), // linux: PPSMC_MSG_SetHardMinFclkByFreq
                M::SetSoftMaxFclkByFreq => Some(0x1e), // linux: PPSMC_MSG_SetSoftMaxFclkByFreq
                M::SetHardMinSocclkByFreq => Some(0x13), // linux: PPSMC_MSG_SetHardMinSocclkByFreq
                M::SetSoftMaxSocclkByFreq => Some(0x1d), // linux: PPSMC_MSG_SetSoftMaxSocclkByFreq
                M::SetHardMinVcn => Some(0x08),    // linux: PPSMC_MSG_SetHardMinVcn
                M::SetSoftMaxVcn => Some(0x1f),    // linux: PPSMC_MSG_SetSoftMaxVcn
            },
            Generation::Raphael => match msg {
                M::GetEnabledSmuFeatures => Some(16), // linux: PPSMC_MSG_GetEnabledSmuFeatures
                M::GetGfxclkFrequency => Some(15),    // linux: PPSMC_MSG_GetGfxclkFrequency
                M::SetHardMinGfxClk => Some(21),      // linux: PPSMC_MSG_SetHardMinGfxClk
                M::SetSoftMaxGfxClk => Some(20),      // linux: PPSMC_MSG_SetSoftMaxGfxClk
                M::SetHardMinVcn => Some(7),          // linux: PPSMC_MSG_SetHardMinVcn
                M::SetSoftMaxVcn => Some(17),         // linux: PPSMC_MSG_SetSoftMaxVcn
                _ => None,
            },
            Generation::Strix => match msg {
                M::GetEnabledSmuFeatures => Some(0x12), // linux: PPSMC_MSG_GetEnabledSmuFeatures
                M::SetHardMinGfxClk => Some(0x1c),      // linux: PPSMC_MSG_SetHardMinGfxClk
                M::SetSoftMaxGfxClk => Some(0x1b),      // linux: PPSMC_MSG_SetSoftMaxGfxClk
                M::SetHardMinFclkByFreq => Some(0x23),  // linux: PPSMC_MSG_SetHardMinFclkByFreq
                M::SetSoftMaxFclkByFreq => Some(0x1e),  // linux: PPSMC_MSG_SetSoftMaxFclkByFreq
                M::SetHardMinSocclkByFreq => Some(0x13), // linux: PPSMC_MSG_SetHardMinSocclkByFreq
                M::SetSoftMaxSocclkByFreq => Some(0x1d), // linux: PPSMC_MSG_SetSoftMaxSocclkByFreq
                M::SetHardMinVcn => Some(0x08),         // linux: PPSMC_MSG_SetHardMinVcn0
                M::SetSoftMaxVcn => Some(0x1f),         // linux: PPSMC_MSG_SetSoftMaxVcn0
                _ => None,
            },
        }
    }
    /// The PMFW feature bit `*_clk_dpm_is_enabled` tests for a clock
    /// (`FEA_MAP_HALF_REVERSE(GFX)`, `FEA_MAP_REVERSE(FCLK)`,
    /// `FEA_MAP_REVERSE(SOCCLK)`, `FEA_MAP(VCN_DPM)` over
    /// `smu_v13_0_1_pmfw.h`, `smu_v13_0_4_pmfw.h`, `smu_v13_0_5_pmfw.h`,
    /// `smu_v14_0_0_pmfw.h`). `None` on Renoir: `renoir_get_enabled_mask`
    /// reports every feature enabled.
    pub const fn feature_bit(self, clock: Clock) -> Option<u32> {
        // (GFX_DPM, FCLK_DPM, SOCCLK_DPM, VCN_DPM)
        let (gfx, fclk, socclk, vcn) = match self {
            Generation::Renoir => return None,
            Generation::YellowCarp => (19, 13, 14, 11),
            Generation::Phoenix | Generation::Strix => (20, 12, 13, 10),
            Generation::Raphael => (31, 9, 44, 36),
        };
        Some(match clock {
            Clock::Sclk => gfx,
            Clock::Mclk | Clock::Fclk => fclk,
            Clock::Socclk => socclk,
            Clock::Vclk | Clock::Dclk => vcn,
        })
    }
}

/// `smu12_driver_if.h`: arrays of `DpmClock_t {Freq, Vol}`.
mod renoir {
    pub const STRIDE: usize = 8;
    pub const SOCCLK: usize = 64;
    pub const FCLK: usize = 128;
    pub const VCLK: usize = 192;
    pub const DCLK: usize = 256;
    /// `NUM_SOCCLK_DPM_LEVELS`, `NUM_FCLK_DPM_LEVELS`, `NUM_VCN_DPM_LEVELS`.
    pub const SOCCLK_LEVELS: u8 = 8;
    pub const FCLK_LEVELS: u8 = 4;
    pub const VCN_LEVELS: u8 = 8;
}

/// `smu13_driver_if_yellow_carp.h` and `smu13_driver_if_v13_0_4.h`.
mod v13 {
    pub const SOCCLK: usize = 96;
    pub const VCLK: usize = 128;
    pub const DCLK: usize = 160;
    /// `DfPstateTable_t {FClk, MemClk, Voltage, WckRatio, Spare[3]}`.
    pub const DF_PSTATE: usize = 224;
    pub const DF_STRIDE: usize = 16;
    pub const LEVELS: u8 = 8;
    pub const DF_PSTATES: u8 = 4;
    pub const SOCCLK_COUNT: usize = 290;
    pub const VCN_COUNT: usize = 291;
    pub const DF_COUNT: usize = 292;
    pub const MIN_GFXCLK: usize = 296;
    pub const MAX_GFXCLK: usize = 300;
}

/// `smu13_driver_if_v13_0_5.h`.
mod v13_0_5 {
    pub const SOCCLK: usize = 48;
    pub const VCLK: usize = 64;
    pub const DCLK: usize = 80;
    /// `DfPstateTable_t {FClk, MemClk, Voltage}`.
    pub const DF_PSTATE: usize = 112;
    pub const DF_STRIDE: usize = 12;
    pub const LEVELS: u8 = 4;
    pub const DF_PSTATES: u8 = 4;
    pub const SOCCLK_COUNT: usize = 162;
    pub const VCN_COUNT: usize = 163;
    pub const DF_COUNT: usize = 164;
    pub const MIN_GFXCLK: usize = 168;
    pub const MAX_GFXCLK: usize = 172;
}

/// `smu14_driver_if_v14_0_0.h`.
mod v14_0_0 {
    pub const SOCCLK: usize = 96;
    pub const VCLK: usize = 128;
    pub const DCLK: usize = 160;
    pub const FCLK: usize = 224;
    /// `MemPstateTable_t {UClk, MemClk, Voltage, WckRatio, Spare[3]}`.
    pub const MEM_PSTATE: usize = 320;
    pub const MEM_STRIDE: usize = 16;
    pub const LEVELS: u8 = 8;
    pub const MEM_PSTATES: u8 = 4;
    pub const SOCCLK_COUNT: usize = 386;
    pub const VCN_COUNT: usize = 387;
    pub const MEM_COUNT: usize = 389;
    pub const FCLK_COUNT: usize = 390;
    pub const MIN_GFXCLK: usize = 396;
    pub const MAX_GFXCLK: usize = 400;
}

/// One clock's levels: the frequencies in MHz and how many are enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Levels {
    freq: [u32; MAX_LEVELS],
    count: u8,
}

impl Levels {
    /// `*_get_dpm_level_count` (Renoir: the array size).
    pub fn count(&self) -> u32 {
        u32::from(self.count)
    }
    /// `*_get_dpm_freq_by_index` / `renoir_get_dpm_clk_limited`: `None`
    /// (Linux `-EINVAL`) at or past the count.
    pub fn get(&self, index: u32) -> Option<u32> {
        (index < self.count()).then(|| self.freq[index as usize])
    }
    /// The top level, `count - 1`; `None` with no level enabled.
    pub fn last(&self) -> Option<u32> {
        self.get(self.count().checked_sub(1)?)
    }
}

/// A decoded `DpmClocks_t` (`smu->smu_table.clocks_table`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DpmClocks {
    pub generation: Generation,
    pub socclk: Levels,
    pub fclk: Levels,
    /// `pp_dpm_mclk`'s source: `FClocks` on Renoir, the DF or memory
    /// p-state `MemClk` elsewhere.
    pub mclk: Levels,
    pub vclk: Levels,
    pub dclk: Levels,
    /// `MinGfxClk`/`MaxGfxClk` (`*_set_fine_grain_gfx_freq_parameters`);
    /// Renoir's table has none and asks PMFW instead.
    pub gfx: Option<(u32, u32)>,
}

impl DpmClocks {
    /// The levels a clock's `*_get_dpm_freq_by_index` reads; `None` for
    /// SCLK, which has no level table.
    pub fn levels(&self, clock: Clock) -> Option<&Levels> {
        match clock {
            Clock::Sclk => None,
            Clock::Mclk => Some(&self.mclk),
            Clock::Fclk => Some(&self.fclk),
            Clock::Socclk => Some(&self.socclk),
            Clock::Vclk => Some(&self.vclk),
            Clock::Dclk => Some(&self.dclk),
        }
    }
}

fn u16_at(t: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([t[o], t[o + 1]])
}
fn u32_at(t: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([t[o], t[o + 1], t[o + 2], t[o + 3]])
}

/// `size` entries of `stride` bytes from `base`, `count` of them enabled.
fn levels(t: &[u8], base: usize, stride: usize, size: u8, count: u8) -> Option<Levels> {
    if count > size || usize::from(size) > MAX_LEVELS {
        return None;
    }
    let mut out = Levels {
        freq: [0; MAX_LEVELS],
        count,
    };
    for (index, freq) in out.freq.iter_mut().take(size.into()).enumerate() {
        *freq = u32_at(t, base + index * stride);
    }
    Some(out)
}

/// Decode a transferred `DpmClocks_t`. `None` for a short table or for
/// enabled counts larger than the arrays.
pub fn parse(generation: Generation, t: &[u8]) -> Option<DpmClocks> {
    if t.len() < generation.table_bytes() {
        return None;
    }
    match generation {
        Generation::Renoir => {
            use renoir as f;
            let fclk = levels(t, f::FCLK, f::STRIDE, f::FCLK_LEVELS, f::FCLK_LEVELS)?;
            Some(DpmClocks {
                generation,
                socclk: levels(t, f::SOCCLK, f::STRIDE, f::SOCCLK_LEVELS, f::SOCCLK_LEVELS)?,
                fclk,
                mclk: fclk,
                vclk: levels(t, f::VCLK, f::STRIDE, f::VCN_LEVELS, f::VCN_LEVELS)?,
                dclk: levels(t, f::DCLK, f::STRIDE, f::VCN_LEVELS, f::VCN_LEVELS)?,
                gfx: None,
            })
        }
        Generation::YellowCarp | Generation::Phoenix => {
            use v13 as f;
            let (soc, vcn, df) = (t[f::SOCCLK_COUNT], t[f::VCN_COUNT], t[f::DF_COUNT]);
            Some(DpmClocks {
                generation,
                socclk: levels(t, f::SOCCLK, 4, f::LEVELS, soc)?,
                fclk: levels(t, f::DF_PSTATE, f::DF_STRIDE, f::DF_PSTATES, df)?,
                mclk: levels(t, f::DF_PSTATE + 4, f::DF_STRIDE, f::DF_PSTATES, df)?,
                vclk: levels(t, f::VCLK, 4, f::LEVELS, vcn)?,
                dclk: levels(t, f::DCLK, 4, f::LEVELS, vcn)?,
                gfx: Some((u32_at(t, f::MIN_GFXCLK), u32_at(t, f::MAX_GFXCLK))),
            })
        }
        Generation::Raphael => {
            use v13_0_5 as f;
            let (soc, vcn, df) = (t[f::SOCCLK_COUNT], t[f::VCN_COUNT], t[f::DF_COUNT]);
            Some(DpmClocks {
                generation,
                socclk: levels(t, f::SOCCLK, 4, f::LEVELS, soc)?,
                fclk: levels(t, f::DF_PSTATE, f::DF_STRIDE, f::DF_PSTATES, df)?,
                mclk: levels(t, f::DF_PSTATE + 4, f::DF_STRIDE, f::DF_PSTATES, df)?,
                vclk: levels(t, f::VCLK, 4, f::LEVELS, vcn)?,
                dclk: levels(t, f::DCLK, 4, f::LEVELS, vcn)?,
                gfx: Some((u32_at(t, f::MIN_GFXCLK), u32_at(t, f::MAX_GFXCLK))),
            })
        }
        Generation::Strix => {
            use v14_0_0 as f;
            let (soc, vcn) = (t[f::SOCCLK_COUNT], t[f::VCN_COUNT]);
            let (mem, fclk) = (t[f::MEM_COUNT], t[f::FCLK_COUNT]);
            Some(DpmClocks {
                generation,
                socclk: levels(t, f::SOCCLK, 4, f::LEVELS, soc)?,
                fclk: levels(t, f::FCLK, 4, f::LEVELS, fclk)?,
                mclk: levels(t, f::MEM_PSTATE + 4, f::MEM_STRIDE, f::MEM_PSTATES, mem)?,
                vclk: levels(t, f::VCLK, 4, f::LEVELS, vcn)?,
                dclk: levels(t, f::DCLK, 4, f::LEVELS, vcn)?,
                gfx: Some((u32_at(t, f::MIN_GFXCLK), u32_at(t, f::MAX_GFXCLK))),
            })
        }
    }
}

/// The current clocks `*_emit_clk_levels` marks, in MHz, from a transferred
/// `SmuMetrics_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clocks {
    pub gfxclk: u32,
    pub socclk: u32,
    /// `None` where the metrics table has no FCLK and Linux asks PMFW
    /// (`GetFclkFrequency`) or shows none.
    pub fclk: Option<u32>,
    /// `METRICS_AVERAGE_UCLK`; Renoir's `pp_dpm_mclk` marks
    /// `ClockFrequency[CLOCK_FCLK]` instead.
    pub memclk: u32,
    pub vclk: u32,
    pub dclk: u32,
}

/// `smu12_driver_if.h` `CLOCK_IDs_e`: `ClockFrequency[]` indices.
mod renoir_clock {
    pub const SOCCLK: usize = 1;
    pub const VCLK: usize = 5;
    pub const DCLK: usize = 7;
    pub const FCLK: usize = 15;
    pub const GFXCLK: usize = 17;
}

/// The 13.0.x `SmuMetrics_t` prefix shared by yellow carp, 13.0.4 and
/// 13.0.5: `GfxclkFrequency`, `SocclkFrequency`, `VclkFrequency`,
/// `DclkFrequency`, `MemclkFrequency`.
mod v13_metrics {
    pub const GFXCLK: usize = 0x00;
    pub const SOCCLK: usize = 0x02;
    pub const VCLK: usize = 0x04;
    pub const DCLK: usize = 0x06;
    pub const MEMCLK: usize = 0x08;
}

/// `smu14_driver_if_v14_0_0.h` `SmuMetrics_t`.
mod v14_metrics {
    pub const GFXCLK: usize = 0x6e;
    pub const FCLK: usize = 0x70;
    pub const SOCCLK: usize = 0x74;
    pub const VCLK: usize = 0x76;
    pub const MEMCLK: usize = 0xd0;
}

/// The `*_get_smu_metrics_data` clock members of a metrics table. `None`
/// for a table shorter than the generation's `SmuMetrics_t`.
pub fn current_clocks(generation: Generation, t: &[u8]) -> Option<Clocks> {
    if t.len() < generation.layout().bytes() {
        return None;
    }
    let at = |o: usize| u32::from(u16_at(t, o));
    Some(match generation {
        // renoir_emit_clk_levels: metrics.ClockFrequency[CLOCK_*].
        Generation::Renoir => {
            use renoir_clock as c;
            let clock = |index: usize| at(index * 2);
            Clocks {
                gfxclk: clock(c::GFXCLK),
                socclk: clock(c::SOCCLK),
                fclk: Some(clock(c::FCLK)),
                memclk: clock(c::FCLK),
                vclk: clock(c::VCLK),
                dclk: clock(c::DCLK),
            }
        }
        Generation::YellowCarp | Generation::Phoenix | Generation::Raphael => {
            use v13_metrics as f;
            Clocks {
                gfxclk: at(f::GFXCLK),
                socclk: at(f::SOCCLK),
                fclk: None,
                memclk: at(f::MEMCLK),
                vclk: at(f::VCLK),
                dclk: at(f::DCLK),
            }
        }
        // smu_v14_0_0_get_smu_metrics_data reports METRICS_AVERAGE_DCLK as 0.
        Generation::Strix => {
            use v14_metrics as f;
            Clocks {
                gfxclk: at(f::GFXCLK),
                socclk: at(f::SOCCLK),
                fclk: Some(at(f::FCLK)),
                memclk: at(f::MEMCLK),
                vclk: at(f::VCLK),
                dclk: 0,
            }
        }
    })
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dpm_level_apu_tables_tests.rs"]
mod tests;
