// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright 2019 Advanced Micro Devices, Inc.
// Copyright 2020 Advanced Micro Devices, Inc.
// Copyright 2022 Advanced Micro Devices, Inc.
// Copyright 2023 Advanced Micro Devices, Inc.
// Copyright (C) 2026 NARF contributors
// Linux sources for portions of this file:
// - drivers/gpu/drm/amd/pm/swsmu/smu12/renoir_ppt.c (MIT):
//   renoir_get_dpm_ultimate_freq, renoir_force_dpm_limit_value,
//   renoir_unforce_dpm_levels, renoir_set_peak_clock_by_device,
//   renior_set_dpm_profile_freq, renoir_set_performance_level,
//   renoir_emit_clk_levels
// - drivers/gpu/drm/amd/pm/swsmu/smu12/smu_v12_0.c (MIT):
//   smu_v12_0_set_soft_freq_limited_range
// - drivers/gpu/drm/amd/pm/swsmu/smu13/yellow_carp_ppt.c,
//   smu13/smu_v13_0_4_ppt.c, smu13/smu_v13_0_5_ppt.c,
//   smu14/smu_v14_0_0_ppt.c (MIT): *_clk_dpm_is_enabled,
//   *_get_dpm_ultimate_freq, *_get_dpm_profile_freq,
//   *_set_soft_freq_limited_range, *_set_performance_level,
//   *_emit_clk_levels, *_get_umd_pstate_clk_default
// - drivers/gpu/drm/amd/pm/swsmu/smu_cmn.c (MIT): smu_cmn_get_enabled_mask,
//   smu_cmn_feature_is_enabled
// - drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c (MIT):
//   smu_adjust_power_state_dynamic, smu_enable_umd_pstate
// - drivers/gpu/drm/amd/pm/amdgpu_pm.c (MIT): amdgpu_get_pp_dpm_clock,
//   amdgpu_set_power_dpm_force_performance_level, pp_dpm_clk_default_attr_update
//   Derived work from Linux v7.1-rc5 (https://github.com/torvalds/linux/tree/v7.1-rc5).
//   Original authors: Advanced Micro Devices, Inc
// Modified for NARF 2026-12-16: one perf-level owner for the five APU
// power-play files, over a message trait. License texts are in the
// repository LICENSES directory.

//! The APU perf-level owner: `power_dpm_force_performance_level` and the
//! `pp_dpm_*` files of Renoir (`renoir_ppt.c`), Rembrandt
//! (`yellow_carp_ppt.c`), Phoenix (`smu_v13_0_4_ppt.c`), Raphael
//! (`smu_v13_0_5_ppt.c`) and Strix Point (`smu_v14_0_0_ppt.c`).
//!
//! `ApuDpm::set_level` is `amdgpu_dpm_force_performance_level` →
//! `smu_force_performance_level` → `smu_adjust_power_state_dynamic` →
//! `*_set_performance_level`: the level is kept only when the clocks were
//! accepted, and any failure is `-EINVAL` (`InvalidData`), as
//! `amdgpu_set_power_dpm_force_performance_level` returns. The SMU half of
//! `smu_enable_umd_pstate` (GPO, GFX ULV, deep sleep) has nothing to do on
//! these APUs: none of their power-play files implements those callbacks.
//!
//! `ApuDpm::pp_dpm` is `amdgpu_get_pp_dpm_clock` over `*_emit_clk_levels`
//! (an empty answer reads as `"\n"`).
//!
//! The enabled-feature mask is read once per level change; Linux reads it
//! for every `*_clk_dpm_is_enabled` check, and PMFW does not change it in
//! between. Linux sets a clock whose DPM feature is off to its VBIOS boot
//! clock, which `*_set_soft_freq_limited_range` then refuses; NARF has no
//! APU VBIOS boot clocks and refuses at the same step.

use super::apu_tables::{Clocks, DpmClocks, DpmMsg, Generation};
use super::{transition, ForcedLevel};
use crate::amdgpu_pp_dpm::Clock;
use alloc::string::String;
use core::fmt::Write as _;
use narf_filesystem::FsError;

/// The PMFW side of the owner: one `smu_context`, through whichever route
/// owns the APU's MP1 mailbox.
pub(crate) trait DpmSmu {
    /// `smu_cmn_send_smc_msg_with_param`: the response argument. A message
    /// the generation has no id for fails without mailbox traffic.
    async fn send(&mut self, msg: DpmMsg, arg: u32) -> Result<u32, FsError>;
    /// `smu->smu_table.clocks_table` (`TABLE_DPMCLOCKS`).
    async fn dpm_clocks(&mut self) -> Result<DpmClocks, FsError>;
    /// The current clocks of the metrics table
    /// (`smu_cmn_get_metrics_table(smu, .., false)`, cached).
    async fn clocks(&mut self) -> Result<Clocks, FsError>;
}

/// `RENOIR_UMD_PSTATE_VCNCLK`: VCLK and DCLK packed for `SetHardMinVcn`.
pub const RENOIR_UMD_PSTATE_VCNCLK: u32 = 0x022D_01D8;

/// The UMD stable-pstate clock in MHz (`*_UMD_PSTATE_*CLK`); 0 where the
/// generation has none (`*_get_umd_pstate_clk_default`).
pub const fn umd_pstate(generation: Generation, clock: Clock) -> u32 {
    match (generation, clock) {
        (Generation::Renoir, Clock::Sclk) => 700, // linux: RENOIR_UMD_PSTATE_GFXCLK
        (Generation::Renoir, Clock::Socclk) => 678, // linux: RENOIR_UMD_PSTATE_SOCCLK
        (Generation::Renoir, Clock::Fclk | Clock::Mclk) => 800, // linux: RENOIR_UMD_PSTATE_FCLK
        (Generation::YellowCarp, Clock::Sclk) => 700, // linux: SMU_13_0_1_UMD_PSTATE_GFXCLK
        (Generation::YellowCarp, Clock::Socclk) => 678, // linux: SMU_13_0_1_UMD_PSTATE_SOCCLK
        (Generation::YellowCarp, Clock::Fclk) => 1800, // linux: SMU_13_0_1_UMD_PSTATE_FCLK
        (Generation::Phoenix, Clock::Sclk) => 938, // linux: SMU_13_0_4_UMD_PSTATE_GFXCLK
        (Generation::Phoenix, Clock::Socclk) => 938, // linux: SMU_13_0_4_UMD_PSTATE_SOCCLK
        (Generation::Phoenix, Clock::Fclk) => 1875, // linux: SMU_13_0_4_UMD_PSTATE_FCLK
        (Generation::Raphael, Clock::Sclk) => 700, // linux: SMU_13_0_5_UMD_PSTATE_GFXCLK
        (Generation::Strix, Clock::Sclk) => 700,  // linux: SMU_14_0_0_UMD_PSTATE_GFXCLK
        (Generation::Strix, Clock::Socclk) => 678, // linux: SMU_14_0_0_UMD_PSTATE_SOCCLK
        (Generation::Strix, Clock::Fclk) => 1800, // linux: SMU_14_0_0_UMD_PSTATE_FCLK
        _ => 0,
    }
}

/// The middle `pp_dpm_sclk` line while GFXCLK is at neither end.
const fn sclk_middle(generation: Generation) -> u32 {
    match generation {
        // linux: smu_v13_0_4/smu_v14_0_0_emit_clk_levels "UMD PSTATE GFXCLK 1100"
        Generation::Phoenix | Generation::Strix => 1100,
        _ => umd_pstate(generation, Clock::Sclk),
    }
}

/// Whether a clock's levels run from the highest down (`DfPstateTable`,
/// `MemPstateTable`, Renoir's `FClocks`): its maximum is index 0 and
/// `*_emit_clk_levels` lists it reversed.
const fn top_down(generation: Generation, clock: Clock) -> bool {
    match clock {
        Clock::Mclk => true,
        Clock::Fclk => !matches!(generation, Generation::Strix),
        _ => false,
    }
}

/// The `pp_dpm_*` files Linux creates for an APU
/// (`pp_dpm_clk_default_attr_update`): `pp_dpm_vclk`/`pp_dpm_dclk` only on
/// GC 10.3.3, 10.3.6, 11.0.1, 11.0.4 and 11.5.0, so not on Renoir.
pub const fn pp_dpm_clocks(generation: Generation) -> &'static [Clock] {
    match generation {
        Generation::Renoir => &[Clock::Sclk, Clock::Mclk, Clock::Fclk, Clock::Socclk],
        _ => &Clock::ALL,
    }
}

/// [`pp_dpm_clocks`] as file names.
pub const fn pp_dpm_names(generation: Generation) -> &'static [&'static str] {
    match generation {
        Generation::Renoir => &["pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"],
        _ => &[
            "pp_dpm_sclk",
            "pp_dpm_mclk",
            "pp_dpm_fclk",
            "pp_dpm_socclk",
            "pp_dpm_vclk",
            "pp_dpm_dclk",
        ],
    }
}

/// The enabled-feature mask of one operation (`smu_cmn_get_enabled_mask`:
/// `GetEnabledSmuFeatures` 0 for bits 31:0, then 1 for bits 63:32); `None`
/// on Renoir, whose features all count as enabled.
#[derive(Clone, Copy)]
struct Features(Option<u64>);

impl Features {
    async fn read(smu: &mut impl DpmSmu, generation: Generation) -> Result<Self, FsError> {
        if generation.message(DpmMsg::GetEnabledSmuFeatures).is_none() {
            return Ok(Self(None));
        }
        let low = smu.send(DpmMsg::GetEnabledSmuFeatures, 0).await?;
        let high = smu.send(DpmMsg::GetEnabledSmuFeatures, 1).await?;
        Ok(Self(Some((u64::from(high) << 32) | u64::from(low))))
    }
    /// `*_clk_dpm_is_enabled`.
    fn enabled(self, generation: Generation, clock: Clock) -> bool {
        match (self.0, generation.feature_bit(clock)) {
            (Some(mask), Some(bit)) => mask & (1u64 << bit) != 0,
            _ => true,
        }
    }
}

/// `*_get_dpm_ultimate_freq` maximum of an enabled clock on SMU 13/14;
/// `None` where the index lookup fails and Linux leaves the output as it
/// was.
fn ultimate_max(table: &DpmClocks, clock: Clock) -> Option<u32> {
    if clock == Clock::Sclk {
        return table.gfx.map(|(_, max)| max);
    }
    let levels = table.levels(clock)?;
    if top_down(table.generation, clock) {
        levels.get(0)
    } else {
        levels.last()
    }
}

/// The minimum, as [`ultimate_max`].
fn ultimate_min(table: &DpmClocks, clock: Clock) -> Option<u32> {
    if clock == Clock::Sclk {
        return table.gfx.map(|(min, _)| min);
    }
    let levels = table.levels(clock)?;
    if top_down(table.generation, clock) {
        levels.last()
    } else {
        levels.get(0)
    }
}

/// The `(min, max)` an SMU 13/14 `*_set_performance_level` computes for an
/// enabled clock; a 0 bound skips the clock.
fn level_range(table: &DpmClocks, level: ForcedLevel, clock: Clock) -> (u32, u32) {
    match level {
        ForcedLevel::High => {
            let max = ultimate_max(table, clock).unwrap_or(0);
            (max, max)
        }
        ForcedLevel::Low => {
            let min = ultimate_min(table, clock).unwrap_or(0);
            (min, min)
        }
        // A failed maximum lookup returns before the minimum is read.
        ForcedLevel::Auto => match ultimate_max(table, clock) {
            Some(max) => (ultimate_min(table, clock).unwrap_or(0), max),
            None => (0, 0),
        },
        // *_get_dpm_profile_freq: the UMD clock unless the level asks for
        // an end and the lookup answers; VCLK/DCLK run at their maximum.
        _ => {
            let peak = level == ForcedLevel::ProfilePeak;
            let end = match clock {
                Clock::Sclk | Clock::Socclk | Clock::Fclk if peak => ultimate_max(table, clock),
                Clock::Sclk if level == ForcedLevel::ProfileMinSclk => ultimate_min(table, clock),
                Clock::Fclk if level == ForcedLevel::ProfileMinMclk => ultimate_min(table, clock),
                Clock::Vclk | Clock::Dclk => ultimate_max(table, clock),
                _ => None,
            };
            let freq = end.unwrap_or(umd_pstate(table.generation, clock));
            (freq, freq)
        }
    }
}

/// The hard-minimum and soft-maximum messages of a clock.
const fn range_messages(clock: Clock) -> (DpmMsg, DpmMsg) {
    match clock {
        Clock::Sclk => (DpmMsg::SetHardMinGfxClk, DpmMsg::SetSoftMaxGfxClk),
        Clock::Fclk | Clock::Mclk => (DpmMsg::SetHardMinFclkByFreq, DpmMsg::SetSoftMaxFclkByFreq),
        Clock::Socclk => (
            DpmMsg::SetHardMinSocclkByFreq,
            DpmMsg::SetSoftMaxSocclkByFreq,
        ),
        Clock::Vclk | Clock::Dclk => (DpmMsg::SetHardMinVcn, DpmMsg::SetSoftMaxVcn),
    }
}

/// `smu_v12_0_set_soft_freq_limited_range`: hard minimum, then soft
/// maximum; MCLK takes the FCLK messages, DCLK has none.
async fn renoir_range(
    smu: &mut impl DpmSmu,
    clock: Clock,
    min: u32,
    max: u32,
) -> Result<(), FsError> {
    if clock == Clock::Dclk {
        return Err(FsError::InvalidData);
    }
    let (hard_min, soft_max) = range_messages(clock);
    smu.send(hard_min, min).await?;
    smu.send(soft_max, max).await?;
    Ok(())
}

/// `*_set_soft_freq_limited_range` on SMU 13/14: refused for a clock whose
/// DPM feature is off or that the message map lacks (13.0.5 FCLK/SOCCLK,
/// MCLK everywhere). SMU 13 carries VCLK in the upper half of the VCN
/// argument (`SMU_13_VCLK_SHIFT`); 14.0.0 sends each nonzero bound and
/// answers the last message's result.
async fn range(
    smu: &mut impl DpmSmu,
    generation: Generation,
    features: Features,
    clock: Clock,
    min: u32,
    max: u32,
) -> Result<(), FsError> {
    if !features.enabled(generation, clock) || clock == Clock::Mclk {
        return Err(FsError::InvalidData);
    }
    let (hard_min, soft_max) = range_messages(clock);
    if generation.message(hard_min).is_none() || generation.message(soft_max).is_none() {
        return Err(FsError::InvalidData);
    }
    if generation == Generation::Strix {
        // linux: smu_v14_0_0_set_soft_freq_limited_range keeps only the
        // last message's result.
        let mut result = Err(FsError::InvalidData);
        if min != 0 {
            result = smu.send(hard_min, min).await;
        }
        if max != 0 {
            result = smu.send(soft_max, max).await;
        }
        return result.map(|_| ());
    }
    let shift = if clock == Clock::Vclk { 16 } else { 0 };
    smu.send(hard_min, min << shift).await?;
    smu.send(soft_max, max << shift).await?;
    Ok(())
}

/// `renoir_get_dpm_ultimate_freq(.., &min, &max)` for an enabled clock:
/// GFXCLK asks PMFW for its maximum, then its minimum; the others read the
/// table (`renoir_get_profiling_clk_mask(PROFILE_PEAK)` for the maximum).
async fn renoir_ultimate(
    smu: &mut impl DpmSmu,
    table: Option<&DpmClocks>,
    clock: Clock,
) -> Result<(u32, u32), FsError> {
    if clock == Clock::Sclk {
        let max = smu.send(DpmMsg::GetMaxGfxclkFrequency, 0).await?;
        let min = smu.send(DpmMsg::GetMinGfxclkFrequency, 0).await?;
        return Ok((min, max));
    }
    let levels = table
        .and_then(|table| table.levels(clock))
        .ok_or(FsError::InvalidData)?;
    let (min, max) = if top_down(Generation::Renoir, clock) {
        (levels.last(), levels.get(0))
    } else {
        (levels.get(0), levels.last())
    };
    Ok((
        min.ok_or(FsError::InvalidData)?,
        max.ok_or(FsError::InvalidData)?,
    ))
}

/// One `pp_dpm_*` line: `"%d: %uMhz %s\n"`.
fn line(out: &mut String, index: u32, value: u32, current: bool) {
    let mark = if current { "*" } else { "" };
    let _ = writeln!(out, "{index}: {value}Mhz {mark}");
}

/// `pp_dpm_sclk`: GFXCLK has no level table, so the lines are the minimum,
/// the current clock when it is at neither end (`middle` otherwise) and
/// the maximum.
fn sclk_lines(out: &mut String, min: u32, cur: u32, max: u32, middle: u32) {
    let at = if cur == max {
        2
    } else if cur == min {
        0
    } else {
        1
    };
    let values = [min, if at == 1 { cur } else { middle }, max];
    for (index, value) in (0u32..).zip(values) {
        line(out, index, value, index == at);
    }
}

/// The clock `*_emit_clk_levels` marks, from a metrics table.
fn current(clocks: &Clocks, clock: Clock) -> u32 {
    match clock {
        Clock::Sclk => clocks.gfxclk,
        Clock::Mclk => clocks.memclk,
        Clock::Fclk => clocks.fclk.unwrap_or(0),
        Clock::Socclk => clocks.socclk,
        Clock::Vclk => clocks.vclk,
        Clock::Dclk => clocks.dclk,
    }
}

/// The perf-level state Linux keeps in `smu_dpm_context` and `smu_context`
/// for one APU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApuDpm {
    generation: Generation,
    /// `smu_dpm_ctx->dpm_level`.
    level: ForcedLevel,
    /// `smu_dpm_ctx->saved_dpm_level`.
    saved: ForcedLevel,
    /// `gfx_actual_hard_min_freq`/`gfx_actual_soft_max_freq`: 0 until a
    /// level sets GFXCLK (`*_set_fine_grain_gfx_freq_parameters`). Renoir
    /// resets them on every level and shows them only in
    /// `pp_od_clk_voltage`, which NARF does not publish.
    gfx_actual: (u32, u32),
}

impl ApuDpm {
    /// The state after `smu_sw_init`: `auto`.
    pub const fn new(generation: Generation) -> Self {
        Self {
            generation,
            level: ForcedLevel::Auto,
            saved: ForcedLevel::Auto,
            gfx_actual: (0, 0),
        }
    }

    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// `amdgpu_get_power_dpm_force_performance_level`.
    pub const fn level(&self) -> ForcedLevel {
        self.level
    }

    /// `amdgpu_set_power_dpm_force_performance_level` for an accepted
    /// spelling. An unchanged level is a no-op, `profile_exit` returns to
    /// the level saved on entering profiling, and the new level is kept
    /// only once its clocks were accepted.
    pub(crate) async fn set_level(
        &mut self,
        smu: &mut impl DpmSmu,
        requested: ForcedLevel,
    ) -> Result<(), FsError> {
        let Some(step) = transition(self.level, self.saved, requested)? else {
            return Ok(());
        };
        let applied = match self.generation {
            Generation::Renoir => self.apply_renoir(smu, step.target).await,
            _ => self.apply(smu, step.target).await,
        };
        applied.map_err(|_| FsError::InvalidData)?;
        self.level = step.target;
        self.saved = step.saved;
        Ok(())
    }

    /// `smu_v13_0_4_set_performance_level`, `yellow_carp_*`,
    /// `smu_v13_0_5_*` and `smu_v14_0_common_*`: every clock's range,
    /// then each set in order, stopping at the first refusal.
    async fn apply(&mut self, smu: &mut impl DpmSmu, level: ForcedLevel) -> Result<(), FsError> {
        let generation = self.generation;
        match level {
            ForcedLevel::Manual | ForcedLevel::ProfileExit => return Ok(()),
            ForcedLevel::PerfDeterminism => return Err(FsError::InvalidData),
            // linux: "The performance level profile_min_mclk is not supported."
            ForcedLevel::ProfileMinMclk if generation == Generation::Raphael => {
                return Err(FsError::OperationNotSupported);
            }
            _ => {}
        }
        let table = smu.dpm_clocks().await?;
        let features = Features::read(smu, generation).await?;
        let clocks: &[Clock] = match generation {
            Generation::Raphael => &[Clock::Sclk, Clock::Vclk, Clock::Dclk],
            _ => &[
                Clock::Sclk,
                Clock::Fclk,
                Clock::Socclk,
                Clock::Vclk,
                Clock::Dclk,
            ],
        };
        for &clock in clocks {
            if !features.enabled(generation, clock) {
                // The VBIOS boot clock Linux takes here is refused below.
                return Err(FsError::InvalidData);
            }
            let (min, max) = level_range(&table, level, clock);
            if min == 0 || max == 0 {
                continue;
            }
            range(smu, generation, features, clock, min, max).await?;
            if clock == Clock::Sclk {
                self.gfx_actual = (min, max);
            }
        }
        Ok(())
    }

    /// `renoir_set_performance_level`.
    async fn apply_renoir(&self, smu: &mut impl DpmSmu, level: ForcedLevel) -> Result<(), FsError> {
        const FORCED: [Clock; 3] = [Clock::Sclk, Clock::Mclk, Clock::Socclk];
        match level {
            // renoir_force_dpm_limit_value / renoir_unforce_dpm_levels.
            ForcedLevel::High | ForcedLevel::Low | ForcedLevel::Auto => {
                let table = smu.dpm_clocks().await?;
                for clock in FORCED {
                    let (min, max) = renoir_ultimate(smu, Some(&table), clock).await?;
                    let (min, max) = match level {
                        ForcedLevel::High => (max, max),
                        ForcedLevel::Low => (min, min),
                        _ => (min, max),
                    };
                    renoir_range(smu, clock, min, max).await?;
                }
            }
            ForcedLevel::ProfileStandard => {
                let gfx = umd_pstate(Generation::Renoir, Clock::Sclk);
                let fclk = umd_pstate(Generation::Renoir, Clock::Fclk);
                let soc = umd_pstate(Generation::Renoir, Clock::Socclk);
                let vcn = RENOIR_UMD_PSTATE_VCNCLK;
                let sends = [
                    (DpmMsg::SetHardMinGfxClk, gfx),
                    (DpmMsg::SetHardMinFclkByFreq, fclk),
                    (DpmMsg::SetHardMinSocclkByFreq, soc),
                    (DpmMsg::SetHardMinVcn, vcn),
                    (DpmMsg::SetSoftMaxGfxClk, gfx),
                    (DpmMsg::SetSoftMaxFclkByFreq, fclk),
                    (DpmMsg::SetSoftMaxSocclkByFreq, soc),
                    (DpmMsg::SetSoftMaxVcn, vcn),
                ];
                for (msg, arg) in sends {
                    smu.send(msg, arg).await?;
                }
            }
            // renior_set_dpm_profile_freq for SCLK, MCLK and SOCCLK; Linux
            // ignores each result, and a failed lookup keeps the UMD clock.
            ForcedLevel::ProfileMinSclk | ForcedLevel::ProfileMinMclk => {
                let umd = umd_pstate(Generation::Renoir, Clock::Sclk);
                let sclk = match level {
                    ForcedLevel::ProfileMinSclk => smu
                        .send(DpmMsg::GetMinGfxclkFrequency, 0)
                        .await
                        .unwrap_or(umd),
                    _ => umd,
                };
                if sclk != 0 {
                    let _ = renoir_range(smu, Clock::Sclk, sclk, sclk).await;
                }
                let umd = umd_pstate(Generation::Renoir, Clock::Fclk);
                let fclk = match level {
                    ForcedLevel::ProfileMinMclk => smu
                        .dpm_clocks()
                        .await
                        .ok()
                        .and_then(|table| table.fclk.last())
                        .unwrap_or(umd),
                    _ => umd,
                };
                if fclk != 0 {
                    let _ = renoir_range(smu, Clock::Fclk, fclk, fclk).await;
                }
                let socclk = umd_pstate(Generation::Renoir, Clock::Socclk);
                let _ = renoir_range(smu, Clock::Socclk, socclk, socclk).await;
            }
            // renoir_set_peak_clock_by_device: GFXCLK, then UCLK, at their
            // maximum (renoir_get_dpm_ultimate_freq asked for the maximum
            // only).
            ForcedLevel::ProfilePeak => {
                let sclk = smu.send(DpmMsg::GetMaxGfxclkFrequency, 0).await?;
                renoir_range(smu, Clock::Sclk, sclk, sclk).await?;
                let table = smu.dpm_clocks().await?;
                let uclk = table.mclk.get(0).ok_or(FsError::InvalidData)?;
                renoir_range(smu, Clock::Mclk, uclk, uclk).await?;
            }
            ForcedLevel::Manual | ForcedLevel::ProfileExit | ForcedLevel::PerfDeterminism => {}
        }
        Ok(())
    }

    /// `amdgpu_get_pp_dpm_clock` → `*_emit_clk_levels`: an error is the
    /// read's error, an empty answer reads as `"\n"`.
    pub(crate) async fn pp_dpm(
        &self,
        smu: &mut impl DpmSmu,
        clock: Clock,
    ) -> Result<String, FsError> {
        let mut out = String::new();
        match self.generation {
            Generation::Renoir => Self::emit_renoir(smu, clock, &mut out).await?,
            _ => self.emit(smu, clock, &mut out).await?,
        }
        if out.is_empty() {
            out.push('\n');
        }
        Ok(out)
    }

    /// `renoir_emit_clk_levels`: the metrics table first; zero levels are
    /// skipped, and a current clock matching no level gets its own line.
    async fn emit_renoir(
        smu: &mut impl DpmSmu,
        clock: Clock,
        out: &mut String,
    ) -> Result<(), FsError> {
        let cur = current(&smu.clocks().await?, clock);
        if clock == Clock::Sclk {
            let (min, max) = renoir_ultimate(smu, None, Clock::Sclk).await?;
            sclk_lines(out, min, cur, max, sclk_middle(Generation::Renoir));
            return Ok(());
        }
        let table = smu.dpm_clocks().await?;
        let levels = table.levels(clock).ok_or(FsError::InvalidData)?;
        let count = levels.count();
        let mut matched = false;
        for index in 0..count {
            let at = if top_down(Generation::Renoir, clock) {
                count - index - 1
            } else {
                index
            };
            let value = levels.get(at).ok_or(FsError::InvalidData)?;
            if value == 0 {
                continue;
            }
            line(out, index, value, cur == value);
            matched |= cur == value;
        }
        if !matched {
            let _ = writeln!(out, "   {cur}Mhz *");
        }
        Ok(())
    }

    /// `yellow_carp_emit_clk_levels`, `smu_v13_0_4_*`, `smu_v13_0_5_*` and
    /// `smu_v14_0_0_*`: GFXCLK and (13.0.1/13.0.4) FCLK are asked of PMFW,
    /// the other clocks come from the metrics table (all of them on
    /// 14.0.0); 13.0.5 shows no FCLK.
    async fn emit(
        &self,
        smu: &mut impl DpmSmu,
        clock: Clock,
        out: &mut String,
    ) -> Result<(), FsError> {
        let generation = self.generation;
        if generation == Generation::Raphael && clock == Clock::Fclk {
            return Ok(());
        }
        let cur = match (generation, clock) {
            (Generation::Strix, _) => current(&smu.clocks().await?, clock),
            (_, Clock::Sclk) => smu.send(DpmMsg::GetGfxclkFrequency, 0).await?,
            (_, Clock::Fclk) => smu.send(DpmMsg::GetFclkFrequency, 0).await?,
            _ => current(&smu.clocks().await?, clock),
        };
        let table = smu.dpm_clocks().await?;
        if clock == Clock::Sclk {
            let (default_min, default_max) = table.gfx.unwrap_or((0, 0));
            let (actual_min, actual_max) = self.gfx_actual;
            let min = if actual_min > 0 {
                actual_min
            } else {
                default_min
            };
            let max = if actual_max > 0 {
                actual_max
            } else {
                default_max
            };
            sclk_lines(out, min, cur, max, sclk_middle(generation));
            return Ok(());
        }
        let levels = table.levels(clock).ok_or(FsError::InvalidData)?;
        let count = levels.count();
        for index in 0..count {
            let at = if top_down(generation, clock) {
                count - index - 1
            } else {
                index
            };
            let value = levels.get(at).ok_or(FsError::InvalidData)?;
            line(out, index, value, cur == value);
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dpm_level_apu_tests.rs"]
mod tests;
