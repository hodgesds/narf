// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright (C) 2026 NARF contributors
// Linux kernel credits: see LICENSES.md (drivers/gpu/drm/amd/pm/amdgpu_dpm.c,
// amdgpu_pm.c, swsmu/amdgpu_smu.c, v7.1-rc5).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// One `plan_knobs` input: the level, the clocks it moves, the boot knobs,
/// and each knob's DPM table as (level count, fine-grained).
type KnobCase<'a> = (
    ForcedLevel,
    &'a [Clock],
    &'a [BootKnob<'static>],
    &'a [Option<(usize, bool)>],
);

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

/// Queued control writes apply one at a time, in the order the stores
/// accepted them, whichever spawned task the executor polls first: each
/// task applies the oldest write, so `auto` then `manual` leaves what
/// Linux leaves (`auto`'s bounds kept by `manual`), never the reverse. A
/// task waiting for the mutex and then dropped leaves its write queued for
/// the next task.
fn dpm_level_control_queue_applies_in_acceptance_order() -> TestResult {
    use alloc::boxed::Box;
    use core::{
        cell::RefCell,
        future::Future,
        task::{Context, Poll, Waker},
    };
    use narf_lib::mutex::SharedMutex;
    use ForcedLevel::*;
    let queue: ControlQueue<ForcedLevel> = ControlQueue::new();
    let serial = SharedMutex::new(());
    let applied = RefCell::new(Vec::new());
    let record = |level: ForcedLevel| {
        applied.borrow_mut().push(level);
        core::future::ready(())
    };
    let mut cx = Context::from_waker(Waker::noop());
    queue.push(Auto);
    let mut first = Box::pin(queue.run_next(&serial, record));
    queue.push(Manual);
    let mut second = Box::pin(queue.run_next(&serial, record));
    // The second write's task runs first: it applies the first write.
    if second.as_mut().poll(&mut cx) != Poll::Ready(())
        || first.as_mut().poll(&mut cx) != Poll::Ready(())
        || *applied.borrow() != [Auto, Manual]
    {
        return TestResult::Fail("writes applied out of acceptance order");
    }
    // A task dropped while it waits leaves its write for the next task.
    let held = serial.try_lock();
    queue.push(High);
    let mut dropped = Box::pin(queue.run_next(&serial, record));
    if dropped.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("ran while the mutex was held");
    }
    drop(dropped);
    drop(held);
    let mut next = Box::pin(queue.run_next(&serial, record));
    if next.as_mut().poll(&mut cx) != Poll::Ready(()) || *applied.borrow() != [Auto, Manual, High] {
        return TestResult::Fail("a dropped task lost its write");
    }
    // Nothing queued: a task applies nothing.
    let mut idle = Box::pin(queue.run_next(&serial, record));
    if idle.as_mut().poll(&mut cx) != Poll::Ready(()) || applied.borrow().len() != 3 {
        return TestResult::Fail("an empty queue applied a write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_control_queue_applies_in_acceptance_order
);

/// `amdgpu.pp_dpm_*=` values: `auto`, `min`/`low`, `max`/`high`, one index
/// or a comma list (indices 0..=31); anything else names no value. On a
/// table of `count` levels `auto` writes every level, `min` the first,
/// `max` the top one, a list its own mask.
fn dpm_level_boot_knob_values_parse() -> TestResult {
    let cases = [
        ("auto", Some(Knob::All)),
        ("min", Some(Knob::Min)),
        ("low", Some(Knob::Min)),
        ("max", Some(Knob::Max)),
        ("high", Some(Knob::Max)),
        ("0", Some(Knob::Levels(1))),
        ("3", Some(Knob::Levels(1 << 3))),
        ("1,3", Some(Knob::Levels(0b1010))),
        ("3,1,3", Some(Knob::Levels(0b1010))),
        ("31", Some(Knob::Levels(1 << 31))),
        ("32", None),
        ("", None),
        ("1,", None),
        (",1", None),
        ("1,,2", None),
        ("1 2", None),
        ("-1", None),
        ("+1", None),
        ("0x3", None),
        ("AUTO", None),
        ("manual", None),
    ];
    if cases.iter().any(|&(text, want)| Knob::parse(text) != want) {
        return TestResult::Fail("knob spellings");
    }
    if Knob::All.mask(3) != Some(0b111)
        || Knob::All.mask(1) != Some(1)
        || Knob::Min.mask(3) != Some(1)
        || Knob::Max.mask(3) != Some(0b100)
        || Knob::Max.mask(16) != Some(1 << 15)
        || Knob::Levels(0b110).mask(2) != Some(0b110)
        || Knob::All.mask(0).is_some()
        || Knob::All.mask(40) != Some(u32::MAX)
    {
        return TestResult::Fail("knob masks");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dpm-level", dpm_level_boot_knob_values_parse);

/// The four options are read with the other amdgpu options (first
/// occurrence wins, a bare key is an empty, unknown value) and returned in
/// write order sclk, mclk, socclk, fclk whatever the command-line order.
fn dpm_level_boot_knobs_read_the_command_line() -> TestResult {
    let knobs = boot_knobs(
        "quiet amdgpu.pp_dpm_fclk=max amdgpu.pp_dpm_mclk=auto amdgpu.pp_dpm_mclk=min \
         amdgpu.performance_level=high amdgpu.pp_dpm_sclk=0,2 amdgpu.pp_dpm_socclk",
    );
    let want = [
        (Clock::Sclk, "0,2", Some(Knob::Levels(0b101))),
        (Clock::Mclk, "auto", Some(Knob::All)),
        (Clock::Socclk, "", None),
        (Clock::Fclk, "max", Some(Knob::Max)),
    ];
    let options = [
        "amdgpu.pp_dpm_sclk",
        "amdgpu.pp_dpm_mclk",
        "amdgpu.pp_dpm_socclk",
        "amdgpu.pp_dpm_fclk",
    ];
    if knobs.len() != want.len()
        || knobs.iter().zip(want.into_iter().zip(options)).any(
            |(k, ((clock, text, knob), option))| {
                k.clock != clock || k.text != text || k.knob != knob || k.option != option
            },
        )
    {
        return TestResult::Fail("boot knob options");
    }
    if !boot_knobs("amdgpu.performance_level=low xamdgpu.pp_dpm_sclk=1").is_empty() {
        return TestResult::Fail("a prefixed key is not a knob");
    }
    // The APUs name every given knob on one line.
    let line = unsupported_knobs_line("APU", &knobs[..2]);
    if line.as_deref()
        != Some(
            "amdgpu: APU: amdgpu.pp_dpm_sclk=0,2 amdgpu.pp_dpm_mclk=auto ignored: \
             this device takes no pp_dpm_* writes",
        )
        || unsupported_knobs_line("APU", &[]).is_some()
    {
        return TestResult::Fail("APU knob line");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_boot_knobs_read_the_command_line
);

fn write(knob: usize, mask: u32) -> KnobStep {
    KnobStep::Write { knob, mask }
}

fn knob(clock: Clock, text: &'static str) -> BootKnob<'static> {
    let option = KNOB_OPTIONS
        .iter()
        .find(|(c, _)| *c == clock)
        .map_or("", |&(_, option)| option);
    BootKnob {
        clock,
        option,
        text,
        knob: Knob::parse(text),
    }
}

/// Knobs that name what the boot level already sets change nothing and
/// the level stays; Navi22's `high` leaves FCLK at its whole range, SMU
/// 13/14's pins it; a fine-grained clock compares after the two-level
/// clamp; under `manual` (a fresh owner's automatic bounds) only `auto`
/// matches.
fn dpm_level_boot_knobs_matching_the_level_change_nothing() -> TestResult {
    use ForcedLevel::*;
    let smu11 = SMU11_LEVEL_CLOCKS;
    let smu13 = SMU13_14_LEVEL_CLOCKS;
    let four = Some((4, false));
    let fine = Some((2, true));
    let none = KnobPlan::default();
    let cases: [KnobCase<'_>; 8] = [
        (
            High,
            smu13,
            &[knob(Clock::Sclk, "max"), knob(Clock::Fclk, "high")],
            &[four, four],
        ),
        // Index 3 is the top of a four-level table.
        (High, smu13, &[knob(Clock::Mclk, "3")], &[four]),
        (Low, smu13, &[knob(Clock::Socclk, "0")], &[four]),
        (Auto, smu13, &[knob(Clock::Mclk, "auto")], &[four]),
        (Auto, smu13, &[knob(Clock::Mclk, "0,3")], &[four]),
        // Navi22's levels do not move FCLK.
        (High, smu11, &[knob(Clock::Fclk, "auto")], &[four]),
        // Fine-grained: level 5 clamps to level 1, the top.
        (High, smu11, &[knob(Clock::Sclk, "5")], &[fine]),
        (Manual, smu13, &[knob(Clock::Sclk, "auto")], &[four]),
    ];
    for (level, moved, knobs, tables) in cases {
        if plan_knobs(level, moved, knobs, tables) != none {
            return TestResult::Fail("a matching knob changed the device");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_boot_knobs_matching_the_level_change_nothing
);

/// Any knob that differs from the level sends the device to `manual`
/// first, then writes every accepted knob in order: `high` with
/// `amdgpu.pp_dpm_mclk=auto` keeps the other clocks pinned by `high` and
/// gives memory its whole range. Already `manual`, no level write; a
/// profiling level never matches.
fn dpm_level_boot_knobs_that_differ_go_manual_then_write() -> TestResult {
    use ForcedLevel::*;
    let smu11 = SMU11_LEVEL_CLOCKS;
    let smu13 = SMU13_14_LEVEL_CLOCKS;
    let four = Some((4, false));
    let plan = plan_knobs(High, smu13, &[knob(Clock::Mclk, "auto")], &[four]);
    if plan.steps != [KnobStep::Manual, write(0, 0b1111)] || !plan.ignored.is_empty() {
        return TestResult::Fail("high + mclk=auto");
    }
    // One differing knob writes the matching ones too, in input order.
    let knobs = [
        knob(Clock::Sclk, "max"),
        knob(Clock::Mclk, "1,2"),
        knob(Clock::Socclk, "max"),
    ];
    let plan = plan_knobs(High, smu11, &knobs, &[four, four, four]);
    if plan.steps
        != [
            KnobStep::Manual,
            write(0, 0b1000),
            write(1, 0b110),
            write(2, 0b1000),
        ]
    {
        return TestResult::Fail("manual first, then every knob in order");
    }
    // Navi22 `high` + fclk=max: FCLK is not a level clock there.
    let plan = plan_knobs(High, smu11, &[knob(Clock::Fclk, "max")], &[four]);
    if plan.steps != [KnobStep::Manual, write(0, 0b1000)] {
        return TestResult::Fail("Navi22 FCLK under high");
    }
    // SMU 13/14 `high` + fclk=auto: FCLK is pinned there.
    let plan = plan_knobs(High, smu13, &[knob(Clock::Fclk, "auto")], &[four]);
    if plan.steps != [KnobStep::Manual, write(0, 0b1111)] {
        return TestResult::Fail("SMU 13/14 FCLK under high");
    }
    // Already manual: the writes only.
    let plan = plan_knobs(Manual, smu13, &[knob(Clock::Sclk, "min")], &[four]);
    if plan.steps != [write(0, 1)] {
        return TestResult::Fail("manual boot level");
    }
    // A profiling level (Navi22) never matches.
    let plan = plan_knobs(ProfilePeak, smu11, &[knob(Clock::Sclk, "max")], &[four]);
    if plan.steps != [KnobStep::Manual, write(0, 0b1000)] {
        return TestResult::Fail("profiling level");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_boot_knobs_that_differ_go_manual_then_write
);

/// An unknown value, a clock without a table and a level past the table
/// are each ignored with their reason; the other knobs still decide and
/// apply.
fn dpm_level_boot_knobs_ignore_bad_ones_and_keep_the_rest() -> TestResult {
    use ForcedLevel::*;
    let smu13 = SMU13_14_LEVEL_CLOCKS;
    let four = Some((4, false));
    let knobs = [
        knob(Clock::Sclk, "fast"),
        knob(Clock::Mclk, "7"),
        knob(Clock::Socclk, "min"),
        knob(Clock::Fclk, "max"),
    ];
    let plan = plan_knobs(High, smu13, &knobs, &[four, four, four, None]);
    if plan.ignored
        != [
            (0, KnobRefusal::Unknown),
            (1, KnobRefusal::OutOfRange),
            (3, KnobRefusal::NoTable),
        ]
        || plan.steps != [KnobStep::Manual, write(2, 1)]
    {
        return TestResult::Fail("bad knobs not ignored one by one");
    }
    // Only bad knobs: nothing changes.
    let plan = plan_knobs(High, smu13, &knobs[..2], &[four, four]);
    if !plan.steps.is_empty() || plan.ignored.len() != 2 {
        return TestResult::Fail("bad knobs alone changed the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dpm-level",
    dpm_level_boot_knobs_ignore_bad_ones_and_keep_the_rest
);
