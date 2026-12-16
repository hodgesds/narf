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
// - drivers/gpu/drm/amd/pm/swsmu/smu13/smu_v13_0.c,
//   drivers/gpu/drm/amd/pm/swsmu/smu14/smu_v14_0.c (MIT):
//   smu_v13_0_set_performance_level, smu_v14_0_set_performance_level,
//   smu_v13_0_set_soft_freq_limited_range, smu_v14_0_set_soft_freq_limited_range
//   Derived work from Linux v7.1-rc5 (https://github.com/torvalds/linux/tree/v7.1-rc5).
//   Original authors: Advanced Micro Devices, Inc
// Modified for NARF 2026-12-14: one shared level type and transition rule
// for the discrete RDNA owners, plus the NARF-only `amdgpu.performance_level=`
// boot option. Modified for NARF 2026-12-16: every level moves the clocks
// Linux's *_set_performance_level moves on all three discrete generations.
// License texts are in the repository LICENSES directory.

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
//!
//! ## `amdgpu.performance_level=<level>` (NARF, deliberate Linux divergence)
//!
//! Linux has no such module parameter and boots every device at `auto`.
//! NARF boots discrete amdgpu (Navi22 / Sienna Cichlid family, Navi31,
//! Navi48) at `high` and APUs (Phoenix, Raphael, Rembrandt, Renoir, Strix)
//! at `auto` (Stage 5 targets battery-powered laptops); the option overrides
//! either default with any spelling `power_dpm_force_performance_level`
//! accepts. The level is applied once DPM and the SMU are up, through the
//! same path a sysfs write takes (so a read of
//! `power_dpm_force_performance_level` reports it), and that file stays the
//! runtime control (`auto` returns to PMFW's own ramp). An unknown value
//! logs one console warning and keeps the default. Decided by the project
//! owner on 2026-12-14; a comparison with Linux must therefore set `auto`
//! explicitly on NARF.
//!
//! ## What each level moves (Linux parity)
//!
//! A level moves the clocks Linux's `*_set_performance_level` moves, each
//! only while its DPM feature runs (`smu_cmn_clk_dpm_is_enabled`), through
//! SoftMax then SoftMin: `high` pins every one at its DPM table's top level
//! (`SMU_DPM_TABLE_MAX`, soft min = soft max) and `low` at its first
//! (`SMU_DPM_TABLE_MIN`); `auto` gives each back PMFW's whole range (the
//! automatic 0xffff/0 bounds).
//!
//! * Navi22 family: GFXCLK, UCLK and SOCCLK
//!   (`smu_v11_0_set_performance_level`,
//!   drivers/gpu/drm/amd/pm/swsmu/smu11/smu_v11_0.c:1781).
//! * Navi31 family: GFXCLK, UCLK, SOCCLK, VCLK, DCLK and FCLK
//!   (`smu_v13_0_set_performance_level`, smu13/smu_v13_0.c:1540), from the
//!   DPM tables built at boot.
//! * Navi48 family: the same six (`smu_v14_0_set_performance_level`,
//!   smu14/smu_v14_0.c:1183), from the `GetDpmFreqByIndex` walk the
//!   `pp_dpm_*` files read.
//!
//! GFXCLK's top level on Navi31 and Navi48 is [`reported_gfx_max_mhz`], the
//! table's GameClockAc cap. A soft range never lowers a display floor: the
//! display owners' DAL hard minimums go through the separate DALSMC mailbox
//! and PMFW keeps every clock at or above its hard minimum whatever the soft
//! maximum, so `low` on memory stops at the scanout floor, as on Linux.
//!
//! The GFX workload hint (FULLSCREEN_3D) keeps running under every level but
//! `manual` and `perf_determinism`, as in Linux. Navi31 and Navi48 implement
//! `auto`, `low`, `high` and `manual`; a profiling level there is
//! `EOPNOTSUPP`, and as a boot level warns and keeps the default.
//!
//! ## `manual` and `pp_dpm_*` writes
//!
//! `manual` sends nothing: every clock keeps the bounds the previous level
//! left (`*_set_performance_level` returns at once for
//! `AMD_DPM_FORCED_LEVEL_MANUAL`), and the GFX workload hint is frozen. A
//! `pp_dpm_*` write is refused with `EINVAL` unless the level is `manual`
//! (`smu_force_smuclk_levels`, drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2608)
//! on every generation. Linux applies a level write before `write()`
//! returns; NARF queues it to a task, so a store checks the level its queued
//! writes leave ([`PendingLevel`]) and the task checks the applied level
//! again before it pins. Queued writes apply in order, one at a time: once
//! `manual` keeps whatever bounds it finds, folding `auto` then `manual`
//! into `manual` alone would leave a different device than Linux leaves.
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

#[path = "amdgpu_dpm_level_apu.rs"]
pub mod apu;
#[path = "amdgpu_dpm_level_apu_tables.rs"]
pub mod apu_tables;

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

/// Which default a device boots with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuClass {
    /// Navi22 (Sienna Cichlid family), Navi31, Navi48.
    Discrete,
    /// Phoenix, Raphael, Rembrandt, Renoir, Strix.
    Apu,
}

/// The kernel default when `amdgpu.performance_level=` is absent (see the
/// module documentation for the divergence from Linux).
pub const fn default_level(class: GpuClass) -> ForcedLevel {
    match class {
        GpuClass::Discrete => ForcedLevel::High,
        GpuClass::Apu => ForcedLevel::Auto,
    }
}

/// The boot option's parse: the level to apply and, for an unknown value,
/// that value (the caller warns once and keeps the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootLevel<'a> {
    pub level: ForcedLevel,
    /// The option's text when it named no level.
    pub rejected: Option<&'a str>,
}

/// `amdgpu.performance_level=<level>` from a kernel command line, read with
/// the other amdgpu options (`amdgpu_rdna2_options::BootOptions`: the first
/// occurrence wins, a bare key is an empty, unknown value).
pub fn boot_level(cmdline: &str, class: GpuClass) -> BootLevel<'_> {
    let default = default_level(class);
    let option = crate::amdgpu_rdna2::options::BootOptions::parse(cmdline).performance_level;
    match option {
        None => BootLevel {
            level: default,
            rejected: None,
        },
        Some(text) => match ForcedLevel::parse(text) {
            Ok(level) => BootLevel {
                level,
                rejected: None,
            },
            Err(_) => BootLevel {
                level: default,
                rejected: Some(text),
            },
        },
    }
}

/// [`boot_level`] on the running kernel's command line, with the one
/// console warning for an unknown value.
pub fn boot_level_from_args(class: GpuClass, owner: &str) -> ForcedLevel {
    let boot = boot_level(narf_boot::args().raw(), class);
    if let Some(text) = boot.rejected {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: {owner}: unknown amdgpu.performance_level={text}; keeping {}",
            boot.level.name()
        );
    }
    boot.level
}

/// The levels the Navi31 and Navi48 owners implement: `auto`, `low`, `high`
/// and `manual`; every other level is `EOPNOTSUPP` there.
pub fn soft_limit_level(level: ForcedLevel) -> Result<ForcedLevel, FsError> {
    match level {
        ForcedLevel::Auto | ForcedLevel::Low | ForcedLevel::High | ForcedLevel::Manual => Ok(level),
        _ => Err(FsError::Unsupported),
    }
}

/// The level a device's queued `power_dpm_force_performance_level` writes
/// leave it at. Linux applies a level write before `write()` returns, so a
/// `pp_dpm_*` store right after `manual` sees `manual`
/// (`smu_force_smuclk_levels`) and a `profile_exit` is checked against the
/// level the writes before it set; NARF applies level writes on a task, so
/// its stores ask this instead of the applied level. It mirrors
/// `smu_dpm_context`'s `dpm_level` and `saved_dpm_level` for the queued
/// writes through [`transition`]; the owner's task checks the applied level
/// again, so a queued write PMFW refuses cannot admit a later pin.
pub struct PendingLevel {
    state: IrqSafeSpinLock<Queue>,
}

struct Queue {
    /// The last ticket handed out.
    ticket: u64,
    /// The newest unfinished write's resolved level.
    pending: Option<ForcedLevel>,
    /// `saved_dpm_level` as the queued writes leave it.
    saved: ForcedLevel,
}

impl PendingLevel {
    pub const fn new() -> Self {
        Self {
            state: IrqSafeSpinLock::new(Queue {
                ticket: 0,
                pending: None,
                saved: ForcedLevel::Auto,
            }),
        }
    }
    /// Accept a level write over `applied` and the writes queued before it:
    /// `InvalidData` for `profile_exit` outside a profiling level, as
    /// `amdgpu_dpm_force_performance_level`; otherwise, until the returned
    /// ticket is dropped, the queue ends at the write's level
    /// (`profile_exit` resolved to the saved level).
    pub fn push(
        &'static self,
        applied: ForcedLevel,
        requested: ForcedLevel,
    ) -> Result<LevelTicket, FsError> {
        let mut queue = self.state.lock();
        let current = queue.pending.unwrap_or(applied);
        let target = match transition(current, queue.saved, requested)? {
            Some(step) => {
                queue.saved = step.saved;
                step.target
            }
            None => current,
        };
        queue.ticket = queue.ticket.wrapping_add(1);
        queue.pending = Some(target);
        Ok(LevelTicket {
            queue: self,
            ticket: queue.ticket,
        })
    }
    /// The level once every queued write has run: the newest unfinished
    /// write's level, else `applied`.
    pub fn level(&self, applied: ForcedLevel) -> ForcedLevel {
        self.state.lock().pending.unwrap_or(applied)
    }
    /// A fresh SMU owner (boot or recovery) runs at `auto` with nothing
    /// saved.
    pub fn reset_saved(&self) {
        self.state.lock().saved = ForcedLevel::Auto;
    }
    fn finish(&self, ticket: u64) {
        let mut queue = self.state.lock();
        if queue.ticket == ticket {
            queue.pending = None;
        }
    }
}

impl Default for PendingLevel {
    fn default() -> Self {
        Self::new()
    }
}

/// One queued level write, held by its task. Dropped when the write was
/// applied, refused, or its task went away: once no newer write is
/// queued, the applied level answers [`PendingLevel::level`] again.
pub struct LevelTicket {
    queue: &'static PendingLevel,
    ticket: u64,
}

impl Drop for LevelTicket {
    fn drop(&mut self) {
        self.queue.finish(self.ticket);
    }
}

/// One clock's `(soft max, soft min)` under `level` on the SMU 13/14 owners,
/// as `smu_v13_0_set_performance_level` (smu13/smu_v13_0.c:1540) and
/// `smu_v14_0_set_performance_level` (smu14/smu_v14_0.c:1183) hand it to
/// `smu_v1x_0_set_soft_freq_limited_range` (smu_v13_0.c:1495,
/// smu_v14_0.c:1099): `auto` is PMFW's automatic 0xffff/0; `low` and `high`
/// pin the DPM table's first or top level (`bounds`, `SMU_DPM_TABLE_MIN`/
/// `MAX`), with `SMU_V13_SOFT_FREQ_ROUND`/`SMU_V14_SOFT_FREQ_ROUND` (+1) on
/// the maximum. `None` when there is nothing to send: a level that moves no
/// clock, or a pinned level with no table for the clock.
pub fn soft_limit_range(level: ForcedLevel, bounds: Option<(u32, u32)>) -> Option<(u32, u32)> {
    let round = |mhz: u32| mhz.saturating_add(1).min(0xffff);
    match level {
        ForcedLevel::Auto => Some((0xffff, 0)),
        ForcedLevel::Low => bounds.map(|(min, _)| (round(min), min)),
        ForcedLevel::High => bounds.map(|(_, max)| (round(max), max)),
        _ => None,
    }
}

/// The boot level the Navi31 and Navi48 owners apply:
/// [`boot_level_from_args`], with a level they do not implement warned
/// about and replaced by the default.
pub fn boot_soft_limit_level_from_args(owner: &str) -> ForcedLevel {
    let class = GpuClass::Discrete;
    let level = boot_level_from_args(class, owner);
    soft_limit_level(level).unwrap_or_else(|_| {
        use core::fmt::Write as _;
        let default = default_level(class);
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: {owner}: amdgpu.performance_level={} is not supported here; keeping {}",
            level.name(),
            default.name()
        );
        default
    })
}

/// The GFXCLK DPM table's top level as SMU 13.0.0 and 14.0.2 report it
/// (`smu_v13_0_0_set_default_dpm_table`, `smu_v14_0_2_set_default_dpm_table`):
/// PMFW's maximum, lowered to the board's `SkuTable.DriverReportedClocks.
/// GameClockAc` when that is set and lower. `high` pins this level; the
/// hardware may still boost past it.
pub const fn reported_gfx_max_mhz(max_mhz: u32, game_clock_ac_mhz: u16) -> u32 {
    let game = game_clock_ac_mhz as u32;
    if game != 0 && max_mhz > game {
        game
    } else {
        max_mhz
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dpm_level_tests.rs"]
mod tests;
