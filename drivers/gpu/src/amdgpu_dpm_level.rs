// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright 2011 Advanced Micro Devices, Inc.
// Copyright 2019 Advanced Micro Devices, Inc.
// Copyright (C) 2026 NARF contributors
// Linux sources for portions of this file:
// - drivers/gpu/drm/amd/pm/amdgpu_pm.c (MIT):
//   amdgpu_set_power_dpm_force_performance_level, amdgpu_get_power_dpm_force_performance_level
// - drivers/gpu/drm/amd/pm/amdgpu_dpm.c (MIT): amdgpu_dpm_force_performance_level
// - drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c (MIT): smu_enable_umd_pstate,
//   smu_switch_power_profile, smu_adjust_power_state_dynamic,
//   smu_force_smuclk_levels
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
// Linux's *_set_performance_level moves on all three discrete generations;
// `manual` on SMU 13/14, queued control writes applied in acceptance order,
// and the NARF-only `amdgpu.pp_dpm_*=` boot knobs.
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
//! again before it pins. Queued writes apply in order, one at a time
//! ([`ControlQueue`]): once `manual` keeps whatever bounds it finds, folding
//! `auto` then `manual` into `manual` alone would leave a different device
//! than Linux leaves.
//!
//! ## `amdgpu.pp_dpm_{sclk,mclk,socclk,fclk}=` (NARF, deliberate Linux divergence)
//!
//! Like `amdgpu.performance_level=`, these boot options have no Linux
//! counterpart. Each sets one clock's DPM range at boot, as a write of
//! that `pp_dpm_*` file would: `auto` all its levels, `min` (or `low`) the
//! first, `max` (or `high`) the top one, or level indices `N` / `N,M,...`
//! (the range from the lowest to the highest named, as a `pp_dpm_*` mask
//! selects). They apply once, right after the boot level, through the same
//! code as the sysfs writes ([`plan_knobs`] decides, the owner's level and
//! `pp_dpm_*` paths apply):
//!
//! * Every given knob that names what the effective level already sets for
//!   its clock changes nothing, and the level stays (`high` with
//!   `amdgpu.pp_dpm_sclk=max` reads `high`). Under `auto` (and `manual`,
//!   which keeps a fresh owner's automatic bounds) that is `auto`; under
//!   `low`/`high` it is `min`/`max` for a clock the level moves and `auto`
//!   for one it does not (Navi22's FCLK); a profiling level never matches.
//! * If any knob differs, the device goes to `manual` first, which keeps
//!   the level's bounds on every other clock, then each knob is written as
//!   a `pp_dpm_*` mask in the order sclk, mclk, socclk, fclk. With
//!   `amdgpu.performance_level=high amdgpu.pp_dpm_mclk=auto` the core and
//!   SoC clocks (and on Navi31/Navi48 the media and fabric clocks) stay at
//!   their top level, memory gets its whole range, and the level reads
//!   `manual`.
//! * An unknown value, a level past the clock's table, or a clock the
//!   device cannot pin is one console line naming the option; that knob
//!   is ignored and the rest still apply.
//!
//! The APUs' perf-level owner takes no `pp_dpm_*` writes, so they warn
//! once and ignore every knob.
use crate::amdgpu_pp_dpm::Clock;
use alloc::{collections::VecDeque, vec::Vec};
use narf_filesystem::FsError;
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};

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
#[derive(Debug)]
pub struct PendingLevel {
    state: SharedRegistryLock<Queue>,
}

#[derive(Debug)]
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
            state: SharedRegistryLock::new(Queue {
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
#[derive(Debug)]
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

/// A device's accepted control writes (`power_dpm_force_performance_level`,
/// `pp_dpm_*`, the boot knobs), in acceptance order. A store pushes its
/// write and spawns one task that calls [`Self::run_next`], which applies
/// the oldest write not applied yet under the device's serializing mutex.
/// The executor may poll those tasks in any order, on any CPU, so a task
/// does not apply its own write: the writes still apply one at a time, in
/// the order the stores accepted them, as Linux applies each before its
/// `write()` returns.
#[derive(Debug)]
pub struct ControlQueue<R> {
    pending: SharedRegistryLock<VecDeque<R>>,
}

impl<R> ControlQueue<R> {
    pub const fn new() -> Self {
        Self {
            pending: SharedRegistryLock::new(VecDeque::new()),
        }
    }
    /// Record an accepted write; the caller spawns one [`Self::run_next`]
    /// for it.
    pub fn push(&self, request: R) {
        self.pending.lock().push_back(request);
    }
    /// Under `serial`, apply the oldest accepted write not applied yet.
    pub async fn run_next<F, Fut>(&self, serial: &SharedMutex<()>, apply: F)
    where
        F: FnOnce(R) -> Fut,
        Fut: core::future::Future<Output = ()>,
    {
        let _serial = serial.lock().await;
        let request = { self.pending.lock().pop_front() };
        if let Some(request) = request {
            apply(request).await;
        }
    }
}

impl<R> Default for ControlQueue<R> {
    fn default() -> Self {
        Self::new()
    }
}

/// The clocks `low`/`high` move on SMU 11 (`smu_v11_0_set_performance_level`).
pub const SMU11_LEVEL_CLOCKS: &[Clock] = &[Clock::Sclk, Clock::Mclk, Clock::Socclk];
/// The clocks `low`/`high` move on SMU 13/14 (`smu_v13_0_set_performance_level`,
/// `smu_v14_0_set_performance_level`).
pub const SMU13_14_LEVEL_CLOCKS: &[Clock] = &[
    Clock::Sclk,
    Clock::Mclk,
    Clock::Socclk,
    Clock::Vclk,
    Clock::Dclk,
    Clock::Fclk,
];

/// One `amdgpu.pp_dpm_<clock>=` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Knob {
    /// `auto`: every level.
    All,
    /// `min` / `low`: the first level.
    Min,
    /// `max` / `high`: the top level.
    Max,
    /// `N` or `N,M,...`: these levels (indices 0..=31), as a `pp_dpm_*` mask.
    Levels(u32),
}

impl Knob {
    /// The spellings above; anything else (an empty list item, a level past
    /// 31, a sign) is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::All),
            "min" | "low" => Some(Self::Min),
            "max" | "high" => Some(Self::Max),
            _ => text
                .split(',')
                .try_fold(0u32, |mask, index| {
                    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    let level = index.parse::<u32>().ok().filter(|&level| level <= 31)?;
                    Some(mask | 1 << level)
                })
                .map(Self::Levels),
        }
    }
    /// The `pp_dpm_*` mask this knob writes on a table of `count` levels;
    /// `None` for an empty table.
    pub fn mask(self, count: usize) -> Option<u32> {
        let top = u32::try_from(count.checked_sub(1)?).ok()?.min(31);
        Some(match self {
            Self::All => u32::MAX >> (31 - top),
            Self::Min => 1,
            Self::Max => 1 << top,
            Self::Levels(mask) => mask,
        })
    }
}

/// The boot knobs, in the order they are written.
pub const KNOB_OPTIONS: [(Clock, &str); 4] = [
    (Clock::Sclk, "amdgpu.pp_dpm_sclk"),
    (Clock::Mclk, "amdgpu.pp_dpm_mclk"),
    (Clock::Socclk, "amdgpu.pp_dpm_socclk"),
    (Clock::Fclk, "amdgpu.pp_dpm_fclk"),
];

/// One boot knob as given on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootKnob<'a> {
    pub clock: Clock,
    /// The option's name, for its console line.
    pub option: &'static str,
    /// The value as written (a bare key reads as empty).
    pub text: &'a str,
    /// The parsed value; `None` when the text names none.
    pub knob: Option<Knob>,
}

/// The `amdgpu.pp_dpm_*` options on a kernel command line, in
/// [`KNOB_OPTIONS`] order, read with the other amdgpu options
/// (`amdgpu_rdna2_options::BootOptions`: the first occurrence wins).
pub fn boot_knobs(cmdline: &str) -> Vec<BootKnob<'_>> {
    let options = crate::amdgpu_rdna2::options::BootOptions::parse(cmdline);
    KNOB_OPTIONS
        .into_iter()
        .filter_map(|(clock, option)| {
            let text = match clock {
                Clock::Sclk => options.pp_dpm_sclk,
                Clock::Mclk => options.pp_dpm_mclk,
                Clock::Socclk => options.pp_dpm_socclk,
                _ => options.pp_dpm_fclk,
            }?;
            Some(BootKnob {
                clock,
                option,
                text,
                knob: Knob::parse(text),
            })
        })
        .collect()
}

/// Why a boot knob is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnobRefusal {
    /// The value is not `auto`, `min`, `max` or a level list.
    Unknown,
    /// The device has no DPM table to pin for this clock.
    NoTable,
    /// A named level is past the clock's table.
    OutOfRange,
    /// The level or `pp_dpm_*` write failed.
    Failed,
}

/// Print a boot knob's one console line.
pub fn warn_knob(owner: &str, knob: &BootKnob<'_>, refusal: KnobRefusal) {
    use core::fmt::Write as _;
    let reason = match refusal {
        KnobRefusal::Unknown => "is not auto, min, max or a level list",
        KnobRefusal::NoTable => "names a clock this device cannot pin",
        KnobRefusal::OutOfRange => "names a level past the clock's DPM table",
        KnobRefusal::Failed => "failed",
    };
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: {owner}: {}={} {reason}; ignoring it",
        knob.option,
        knob.text
    );
}

/// The given knobs on the running kernel's command line, each unknown
/// value reported once and dropped.
pub fn boot_knobs_from_args(owner: &str) -> Vec<BootKnob<'static>> {
    let mut knobs = boot_knobs(narf_boot::args().raw());
    knobs.retain(|knob| {
        if knob.knob.is_none() {
            warn_knob(owner, knob, KnobRefusal::Unknown);
        }
        knob.knob.is_some()
    });
    knobs
}

/// The one console line for an owner that takes no `pp_dpm_*` writes (the
/// APUs): every given knob by name, ignored. `None` without knobs.
pub fn unsupported_knobs_line(
    owner: &str,
    knobs: &[BootKnob<'_>],
) -> Option<alloc::string::String> {
    use core::fmt::Write as _;
    if knobs.is_empty() {
        return None;
    }
    let mut line = alloc::format!("amdgpu: {owner}:");
    for knob in knobs {
        let _ = write!(line, " {}={}", knob.option, knob.text);
    }
    line.push_str(" ignored: this device takes no pp_dpm_* writes");
    Some(line)
}

/// [`unsupported_knobs_line`] for the running kernel's command line,
/// printed once by the caller's own once-per-boot path.
pub fn warn_unsupported_knobs(owner: &str) {
    use core::fmt::Write as _;
    if let Some(line) = unsupported_knobs_line(owner, &boot_knobs(narf_boot::args().raw())) {
        let _ = writeln!(narf_console::Writer, "{line}");
    }
}

/// What `level` leaves a clock at, as a knob, when the boot knobs are
/// applied: `auto` (and `manual`, which keeps a fresh owner's automatic
/// bounds) every level; `low`/`high` the first/top level of a clock they
/// move and every level of one they do not; `None` (never matched) for a
/// profiling level.
pub fn level_knob(level: ForcedLevel, moved: bool) -> Option<Knob> {
    match level {
        ForcedLevel::Auto | ForcedLevel::Manual => Some(Knob::All),
        ForcedLevel::Low => Some(if moved { Knob::Min } else { Knob::All }),
        ForcedLevel::High => Some(if moved { Knob::Max } else { Knob::All }),
        _ => None,
    }
}

/// One step of the boot knobs, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnobStep {
    /// Set the `manual` level (through the level write path).
    Manual,
    /// A `pp_dpm_*` mask write for the knob at this index of the input.
    Write { knob: usize, mask: u32 },
}

/// The boot knobs' plan: the steps to take and the knobs to warn about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnobPlan {
    pub steps: Vec<KnobStep>,
    pub ignored: Vec<(usize, KnobRefusal)>,
}

/// Decide the boot knobs over the effective `level`. `tables[i]` is
/// knob `i`'s clock table as `(level count, fine-grained)`, `None` when
/// the device cannot pin that clock; `moved` lists the clocks `low`/`high`
/// move on this owner. A knob whose levels (as
/// [`crate::amdgpu_pp_dpm::resolve_levels`] selects them) equal the
/// level's own for that clock ([`level_knob`]) changes nothing; if any
/// differs the plan is `manual` (unless already there), then every
/// accepted knob's mask write in input order.
pub fn plan_knobs(
    level: ForcedLevel,
    moved: &[Clock],
    knobs: &[BootKnob<'_>],
    tables: &[Option<(usize, bool)>],
) -> KnobPlan {
    let mut plan = KnobPlan::default();
    let mut writes = Vec::new();
    let mut diverges = false;
    for (index, knob) in knobs.iter().enumerate() {
        let Some(value) = knob.knob else {
            plan.ignored.push((index, KnobRefusal::Unknown));
            continue;
        };
        let Some(&Some((count, fine_grained))) = tables.get(index) else {
            plan.ignored.push((index, KnobRefusal::NoTable));
            continue;
        };
        let select = |value: Knob| {
            let mask = value.mask(count)?;
            crate::amdgpu_pp_dpm::resolve_levels(count, mask, fine_grained)
                .ok()
                .map(|levels| (mask, levels))
        };
        let Some((mask, levels)) = select(value) else {
            plan.ignored.push((index, KnobRefusal::OutOfRange));
            continue;
        };
        let current = level_knob(level, moved.contains(&knob.clock))
            .and_then(select)
            .map(|(_, levels)| levels);
        diverges |= current != Some(levels);
        writes.push(KnobStep::Write { knob: index, mask });
    }
    if diverges {
        if level != ForcedLevel::Manual {
            plan.steps.push(KnobStep::Manual);
        }
        plan.steps.extend(writes);
    }
    plan
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dpm_level_tests.rs"]
mod tests;
