// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright (C) 2026 NARF contributors
// Linux kernel credits: see LICENSES.md (drivers/gpu/drm/amd/pm/amdgpu_dpm.c,
// amdgpu_pm.c, swsmu/amdgpu_smu.c, v7.1-rc5).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Every Linux spelling round-trips; whitespace is ignored; anything else
/// is `-EINVAL`.
fn dpm_level_parses_every_linux_spelling() -> TestResult {
    for level in LEVELS {
        if ForcedLevel::parse(level.name()) != Ok(level)
            || ForcedLevel::from_code(level.code()) != Some(level)
        {
            return TestResult::Fail("level spelling or code round trip");
        }
    }
    if ForcedLevel::parse(" profile_peak\n") != Ok(ForcedLevel::ProfilePeak)
        || ForcedLevel::parse("turbo") != Err(FsError::InvalidData)
        || ForcedLevel::parse("") != Err(FsError::InvalidData)
        || ForcedLevel::parse("HIGH") != Err(FsError::InvalidData)
        || ForcedLevel::from_code(10).is_some()
    {
        return TestResult::Fail("invalid spellings accepted");
    }
    let profiles: alloc::vec::Vec<_> = LEVELS.into_iter().filter(|l| l.is_profile()).collect();
    if profiles
        != [
            ForcedLevel::ProfileStandard,
            ForcedLevel::ProfileMinSclk,
            ForcedLevel::ProfileMinMclk,
            ForcedLevel::ProfilePeak,
        ]
    {
        return TestResult::Fail("profile_mode_mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_parses_every_linux_spelling
);

/// amdgpu_dpm_force_performance_level + smu_enable_umd_pstate.
fn dpm_level_transitions_follow_amdgpu_dpm_force_performance_level() -> TestResult {
    use ForcedLevel::*;
    // Unchanged: no-op.
    if transition(High, Auto, High) != Ok(None) {
        return TestResult::Fail("unchanged level not a no-op");
    }
    // profile_exit outside profiling: -EINVAL.
    if transition(Auto, Auto, ProfileExit) != Err(FsError::InvalidData)
        || transition(Manual, Auto, ProfileExit) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("profile_exit outside a profile");
    }
    // Entering saves the current level.
    let enter = transition(High, Auto, ProfileStandard).unwrap().unwrap();
    if enter.umd != Umd::Enter || enter.saved != High || enter.target != ProfileStandard {
        return TestResult::Fail("UMD entry");
    }
    // Profile to profile stays inside, keeps the saved level.
    let stay = transition(ProfileStandard, High, ProfilePeak)
        .unwrap()
        .unwrap();
    if stay.umd != Umd::Stay || stay.saved != High || stay.target != ProfilePeak {
        return TestResult::Fail("profile to profile");
    }
    // profile_exit restores the saved level.
    let exit = transition(ProfilePeak, High, ProfileExit).unwrap().unwrap();
    if exit.umd != Umd::Exit || exit.target != High {
        return TestResult::Fail("profile_exit restore");
    }
    // Leaving to an explicit level exits too.
    let leave = transition(ProfileMinSclk, Low, Auto).unwrap().unwrap();
    if leave.umd != Umd::Exit || leave.target != Auto {
        return TestResult::Fail("explicit exit");
    }
    // auto <-> high is a plain round trip.
    let up = transition(Auto, Auto, High).unwrap().unwrap();
    let down = transition(High, Auto, Auto).unwrap().unwrap();
    if up.umd != Umd::Stay || up.target != High || down.umd != Umd::Stay || down.target != Auto {
        return TestResult::Fail("auto/high round trip");
    }
    // The workload hint keeps running except under manual/perf_determinism.
    if LEVELS
        .into_iter()
        .any(|l| freezes_workload(l) != matches!(l, Manual | PerfDeterminism))
    {
        return TestResult::Fail("freezes_workload");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_transitions_follow_amdgpu_dpm_force_performance_level
);

/// The boot option: dGPU default high, APU default auto, any sysfs
/// spelling overrides, an unknown value keeps the default and is reported.
fn dpm_level_boot_option_and_per_class_default() -> TestResult {
    use ForcedLevel::*;
    if default_level(GpuClass::Discrete) != High || default_level(GpuClass::Apu) != Auto {
        return TestResult::Fail("per-class defaults");
    }
    let cases: [(&str, GpuClass, ForcedLevel, Option<&str>); 9] = [
        ("", GpuClass::Discrete, High, None),
        ("", GpuClass::Apu, Auto, None),
        (
            "quiet amdgpu.performance_level=auto",
            GpuClass::Discrete,
            Auto,
            None,
        ),
        ("amdgpu.performance_level=high", GpuClass::Apu, High, None),
        (
            "amdgpu.performance_level=profile_peak",
            GpuClass::Discrete,
            ProfilePeak,
            None,
        ),
        (
            "amdgpu.performance_level=manual",
            GpuClass::Apu,
            Manual,
            None,
        ),
        (
            "amdgpu.performance_level=turbo",
            GpuClass::Discrete,
            High,
            Some("turbo"),
        ),
        ("amdgpu.performance_level=", GpuClass::Apu, Auto, Some("")),
        // The first occurrence wins, as for every amdgpu.* option.
        (
            "amdgpu.performance_level=low amdgpu.performance_level=auto",
            GpuClass::Discrete,
            Low,
            None,
        ),
    ];
    for (cmdline, class, level, rejected) in cases {
        let boot = boot_level(cmdline, class);
        if boot.level != level || boot.rejected != rejected {
            return TestResult::Fail("boot option parse");
        }
    }
    // A similar-looking key is not the option; a bare key is unknown.
    if boot_level("xamdgpu.performance_level=low", GpuClass::Discrete).level != High
        || boot_level("amdgpu.performance_level", GpuClass::Apu)
            != (BootLevel {
                level: Auto,
                rejected: Some(""),
            })
    {
        return TestResult::Fail("prefixed or bare key");
    }
    // The SMU 13/14 owners: auto/low/high/manual, the rest is EOPNOTSUPP.
    if LEVELS.into_iter().any(|l| {
        soft_limit_level(l)
            != if matches!(l, Auto | Low | High | Manual) {
                Ok(l)
            } else {
                Err(FsError::Unsupported)
            }
    }) {
        return TestResult::Fail("SMU 13/14 level set");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_boot_option_and_per_class_default
);

/// `high` pins the GFXCLK table's top level, which SMU 13.0.0/14.0.2 cap at
/// GameClockAc; an unset (0) or higher GameClockAc leaves PMFW's maximum.
fn dpm_level_gfx_max_is_capped_at_game_clock() -> TestResult {
    if reported_gfx_max_mhz(3100, 2520) != 2520
        || reported_gfx_max_mhz(2500, 0) != 2500
        || reported_gfx_max_mhz(2500, 2600) != 2500
        || reported_gfx_max_mhz(2500, 2500) != 2500
    {
        return TestResult::Fail("GameClockAc cap");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_gfx_max_is_capped_at_game_clock
);

/// `smu_v13_0_set_performance_level`/`smu_v14_0_set_performance_level`'s
/// bounds for one clock, as sent: `auto` the automatic 0xffff/0 whatever
/// the table, `low`/`high` the table's first/top level with the `+1`
/// SoftMax rounding, nothing for a pinned level without a table or a level
/// that moves no clock.
fn dpm_level_soft_limit_range_follows_smu13_and_smu14() -> TestResult {
    use ForcedLevel::*;
    let table = Some((500, 2500));
    let cases = [
        (Auto, table, Some((0xffff, 0))),
        (Auto, None, Some((0xffff, 0))),
        (Low, table, Some((501, 500))),
        (High, table, Some((2501, 2500))),
        (High, Some((500, 0xffff)), Some((0xffff, 0xffff))),
        (Low, None, None),
        (High, None, None),
        (Manual, table, None),
        (ProfilePeak, table, None),
    ];
    for (level, bounds, sent) in cases {
        if soft_limit_range(level, bounds) != sent {
            return TestResult::Fail("soft limit range");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_soft_limit_range_follows_smu13_and_smu14
);

/// The queued-level mirror: a `pp_dpm_*` store after `manual` sees
/// `manual` before the level task ran, `profile_exit` is checked against
/// the level the queued writes leave and resolves to the level saved on
/// entering profiling (`smu_enable_umd_pstate`), and once every write has
/// finished the applied level answers again, even when an older write's
/// task ends last.
fn dpm_level_pending_level_mirrors_queued_writes() -> TestResult {
    use ForcedLevel::*;
    static QUEUE: PendingLevel = PendingLevel::new();
    if QUEUE.level(High) != High {
        return TestResult::Fail("empty queue answers the applied level");
    }
    // profile_exit with nothing queued outside a profile: EINVAL.
    if QUEUE.push(High, ProfileExit).err() != Some(FsError::InvalidData) {
        return TestResult::Fail("profile_exit outside a profile accepted");
    }
    let Ok(manual) = QUEUE.push(High, Manual) else {
        return TestResult::Fail("manual refused");
    };
    if QUEUE.level(High) != Manual {
        return TestResult::Fail("manual not visible before it ran");
    }
    // manual -> profile_peak saves manual; profile_exit returns to it.
    let Ok(peak) = QUEUE.push(High, ProfilePeak) else {
        return TestResult::Fail("profile_peak refused");
    };
    let Ok(exit) = QUEUE.push(High, ProfileExit) else {
        return TestResult::Fail("profile_exit inside a queued profile refused");
    };
    if QUEUE.level(High) != Manual {
        return TestResult::Fail("profile_exit did not resolve to the saved level");
    }
    // Older tasks finishing leave the newest write's level.
    drop(manual);
    drop(peak);
    if QUEUE.level(Auto) != Manual {
        return TestResult::Fail("an older write ended the queue");
    }
    drop(exit);
    if QUEUE.level(Low) != Low {
        return TestResult::Fail("finished queue did not answer the applied level");
    }
    // An unchanged level is accepted and changes nothing.
    match QUEUE.push(Low, Low) {
        Ok(same) if QUEUE.level(Low) == Low => drop(same),
        _ => return TestResult::Fail("unchanged level"),
    }
    // A fresh owner has nothing saved: profile_peak from auto saves auto.
    QUEUE.reset_saved();
    let Ok(peak) = QUEUE.push(Auto, ProfilePeak) else {
        return TestResult::Fail("profile_peak refused");
    };
    drop(peak);
    let Ok(exit) = QUEUE.push(ProfilePeak, ProfileExit) else {
        return TestResult::Fail("profile_exit from an applied profile refused");
    };
    if QUEUE.level(ProfilePeak) != Auto {
        return TestResult::Fail("saved level after reset");
    }
    drop(exit);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_pending_level_mirrors_queued_writes
);
