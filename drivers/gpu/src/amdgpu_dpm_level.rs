// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright 2011 Advanced Micro Devices, Inc.
// Copyright 2019 Advanced Micro Devices, Inc.
// Copyright (C) 2026 NARF contributors
// Linux sources for portions of this file:
// - drivers/gpu/drm/amd/pm/amdgpu_pm.c (MIT):
//   amdgpu_set_power_dpm_force_performance_level, amdgpu_get_power_dpm_force_performance_level
// - drivers/gpu/drm/amd/pm/amdgpu_dpm.c (MIT): amdgpu_dpm_force_performance_level
// - drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c (MIT): smu_enable_umd_pstate,
//   smu_switch_power_profile, smu_adjust_power_state_dynamic
// - drivers/gpu/drm/amd/include/amd_shared.h (MIT): enum amd_dpm_forced_level
//   Derived work from Linux v7.1-rc5 (https://github.com/torvalds/linux/tree/v7.1-rc5).
//   Original authors: Advanced Micro Devices, Inc
// Modified for NARF 2026-12-14: one shared level type and transition rule
// for the discrete RDNA owners. License texts are in the repository LICENSES
// directory.

//! Linux `enum amd_dpm_forced_level` and its transition rules, shared by the
//! discrete RDNA power owners (RDNA2 `amdgpu_rdna2_power_controls`, Navi31
//! `amdgpu_navi31_power`, Navi48 `amdgpu_navi48_power`).
//!
//! * [`ForcedLevel::parse`]/[`ForcedLevel::name`] are the
//!   `power_dpm_force_performance_level` spellings
//!   (`amdgpu_set_power_dpm_force_performance_level`).
//! * [`transition`] is `amdgpu_dpm_force_performance_level` plus
//!   `smu_enable_umd_pstate`: an unchanged level is a no-op, `profile_exit`
//!   outside a profiling level is refused, entering a `profile_*` level from
//!   a non-profiling one saves the current level and enters the UMD stable
//!   pstate, and leaving it exits the stable pstate; `profile_exit` resolves
//!   to the saved level.
//! * [`freezes_workload`] is the `MANUAL`/`PERF_DETERMINISM` check of
//!   `smu_switch_power_profile` and `smu_adjust_power_state_dynamic`: every
//!   other level keeps the GFX workload hint (FULLSCREEN_3D) running.
pub use crate::amdgpu_smu_navi48::GfxLevel;
use narf_filesystem::FsError;

/// Linux `enum amd_dpm_forced_level` (amd_shared.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForcedLevel {
    Auto,
    Low,
    High,
    Manual,
    ProfileStandard,
    ProfileMinSclk,
    ProfileMinMclk,
    ProfilePeak,
    ProfileExit,
    PerfDeterminism,
}

/// Every level, in `amd_dpm_forced_level` order.
pub const LEVELS: [ForcedLevel; 10] = [
    ForcedLevel::Auto,
    ForcedLevel::Low,
    ForcedLevel::High,
    ForcedLevel::Manual,
    ForcedLevel::ProfileStandard,
    ForcedLevel::ProfileMinSclk,
    ForcedLevel::ProfileMinMclk,
    ForcedLevel::ProfilePeak,
    ForcedLevel::ProfileExit,
    ForcedLevel::PerfDeterminism,
];

impl ForcedLevel {
    /// `amdgpu_set_power_dpm_force_performance_level`'s `sysfs_streq`
    /// spellings; surrounding whitespace (the trailing newline) is ignored.
    pub fn parse(text: &str) -> Result<Self, FsError> {
        let text = text.trim();
        LEVELS
            .into_iter()
            .find(|level| level.name() == text)
            .ok_or(FsError::InvalidData)
    }
    /// `amdgpu_get_power_dpm_force_performance_level`'s output.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Low => "low",
            Self::High => "high",
            Self::Manual => "manual",
            Self::ProfileStandard => "profile_standard",
            Self::ProfileMinSclk => "profile_min_sclk",
            Self::ProfileMinMclk => "profile_min_mclk",
            Self::ProfilePeak => "profile_peak",
            Self::ProfileExit => "profile_exit",
            Self::PerfDeterminism => "perf_determinism",
        }
    }
    /// `profile_mode_mask`: the UMD stable-pstate (profiling) levels.
    pub const fn is_profile(self) -> bool {
        matches!(
            self,
            Self::ProfileStandard | Self::ProfileMinSclk | Self::ProfileMinMclk | Self::ProfilePeak
        )
    }
    /// A compact code for an atomic, and its inverse.
    pub const fn code(self) -> u8 {
        self as u8
    }
    pub fn from_code(code: u8) -> Option<Self> {
        LEVELS.get(code as usize).copied()
    }
}

/// What a level change does to the UMD stable pstate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Umd {
    /// Neither side is a profiling level, or both are.
    Stay,
    /// `smu_enable_umd_pstate` entry: save the current level, disallow GPO,
    /// GFX ULV and deep sleep; `amdgpu_dpm_enter_umd_state` ungates GFX.
    Enter,
    /// The reverse, in reverse order.
    Exit,
}

/// One accepted level change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    /// The level the hardware is set to (`profile_exit` resolved to the
    /// saved level).
    pub target: ForcedLevel,
    /// The level to save for a later `profile_exit` (`saved_dpm_level`).
    pub saved: ForcedLevel,
    pub umd: Umd,
}

/// `amdgpu_dpm_force_performance_level` + `smu_enable_umd_pstate` for a
/// request from `current` (with `saved` as the last saved level). `Ok(None)`
/// is the unchanged-level no-op; `InvalidData` is Linux's `-EINVAL` for
/// `profile_exit` outside a profiling level.
pub fn transition(
    current: ForcedLevel,
    saved: ForcedLevel,
    requested: ForcedLevel,
) -> Result<Option<Transition>, FsError> {
    if requested == current {
        return Ok(None);
    }
    if !current.is_profile() && requested == ForcedLevel::ProfileExit {
        return Err(FsError::InvalidData);
    }
    let (umd, saved) = if !current.is_profile() && requested.is_profile() {
        (Umd::Enter, current)
    } else if current.is_profile() && !requested.is_profile() {
        (Umd::Exit, saved)
    } else {
        (Umd::Stay, saved)
    };
    let target = if requested == ForcedLevel::ProfileExit {
        saved
    } else {
        requested
    };
    Ok(Some(Transition { target, saved, umd }))
}

/// `smu_switch_power_profile`/`smu_adjust_power_state_dynamic`: under these
/// levels the workload refcounts and the workload mask stay as they are.
pub const fn freezes_workload(level: ForcedLevel) -> bool {
    matches!(level, ForcedLevel::Manual | ForcedLevel::PerfDeterminism)
}

/// The GFXCLK-only owners (Navi31, Navi48) implement `auto`, `low` and
/// `high`; every other level is `EOPNOTSUPP` there.
pub fn gfx_level(level: ForcedLevel) -> Result<GfxLevel, FsError> {
    match level {
        ForcedLevel::Auto => Ok(GfxLevel::Auto),
        ForcedLevel::Low => Ok(GfxLevel::Low),
        ForcedLevel::High => Ok(GfxLevel::High),
        _ => Err(FsError::Unsupported),
    }
}

/// [`ForcedLevel`] of a GFXCLK-only level.
pub const fn from_gfx_level(level: GfxLevel) -> ForcedLevel {
    match level {
        GfxLevel::Auto => ForcedLevel::Auto,
        GfxLevel::Low => ForcedLevel::Low,
        GfxLevel::High => ForcedLevel::High,
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dpm_level_tests.rs"]
mod tests;
