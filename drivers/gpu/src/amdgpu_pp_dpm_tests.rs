// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the shared `pp_dpm_*` surface: the level list is
//! real PMFW data on hardware, so the pure layer is pinned here against
//! a hand-made table (the SMU walk itself is covered by the per-ASIC
//! power tests' fake owners).
use super::*;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_pp_dpm_format_marks_the_running_level() -> TestResult {
    let levels = [500, 800, 1200];
    if format_levels(&levels, Some(800)) != "0: 500Mhz \n1: 800Mhz *\n2: 1200Mhz \n" {
        return TestResult::Fail("current level not marked with ' *'");
    }
    if format_levels(&levels, None) != "0: 500Mhz \n1: 800Mhz \n2: 1200Mhz \n" {
        return TestResult::Fail("no current frequency must mark no level");
    }
    if !format_levels(&[], Some(800)).is_empty() {
        return TestResult::Fail("an empty table formats as nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/pp_dpm",
    smoke_pp_dpm_format_marks_the_running_level
);

fn smoke_pp_dpm_marker_falls_on_the_nearest_level() -> TestResult {
    // A transition frequency between levels marks the nearest one, so a
    // read mid-ramp still names one running level.
    if mark_index(&[500, 800, 1200], Some(1100)) != Some(2) {
        return TestResult::Fail("1100 MHz should mark the 1200 MHz level");
    }
    if mark_index(&[500, 800, 1200], Some(600)) != Some(0) {
        return TestResult::Fail("600 MHz should mark the 500 MHz level");
    }
    if mark_index(&[], Some(800)).is_some() {
        return TestResult::Fail("an empty table marks nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/pp_dpm",
    smoke_pp_dpm_marker_falls_on_the_nearest_level
);

fn smoke_pp_dpm_parse_rejects_non_indices() -> TestResult {
    if parse_level(b"3\n") != Ok(3) {
        return TestResult::Fail("\"3\\n\" must parse as index 3");
    }
    for bad in [
        &b""[..],
        b"\n",
        b"  ",
        b"x",
        b"-1",
        b"1.5",
        b"0xff",
        b"99999999999999999999",
    ] {
        if parse_level(bad).is_ok() {
            return TestResult::Fail("a non-decimal store must fail the write itself");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/pp_dpm", smoke_pp_dpm_parse_rejects_non_indices);

fn smoke_pp_dpm_resolve_pin_bounds_checks() -> TestResult {
    let levels = [500, 800, 1200];
    if resolve_pin(&levels, 1) != Ok(Pin { index: 1, mhz: 800 }) {
        return TestResult::Fail("index 1 must resolve to 800 MHz");
    }
    if resolve_pin(&levels, 3) != Err(FsError::InvalidData) {
        return TestResult::Fail("index 3 is out of range for a 3-level table");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/pp_dpm", smoke_pp_dpm_resolve_pin_bounds_checks);

fn smoke_pp_dpm_clock_names_and_ppclk_ids() -> TestResult {
    // The PPCLK numbers are the shared SMU11/13/14 `PPCLK_e` indices
    // for the first four; VCLK_0/DCLK_0 (5/4) are SMU13/SMU14 only.
    // A wrong one would walk a different domain's table.
    for (clock, name, ppclk) in [
        (Clock::Sclk, "pp_dpm_sclk", 0),
        (Clock::Mclk, "pp_dpm_mclk", 2),
        (Clock::Fclk, "pp_dpm_fclk", 3),
        (Clock::Socclk, "pp_dpm_socclk", 1),
        (Clock::Vclk, "pp_dpm_vclk", 5),
        (Clock::Dclk, "pp_dpm_dclk", 4),
    ] {
        if clock.name() != name || clock.ppclk() != ppclk || Clock::parse(name) != Some(clock) {
            return TestResult::Fail("clock name / PPCLK id mismatch");
        }
    }
    if Clock::parse("pp_dpm_sclk\n").is_some() || Clock::parse("pp_dpm_pcie").is_some() {
        return TestResult::Fail("unknown names must not parse as a clock");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/pp_dpm", smoke_pp_dpm_clock_names_and_ppclk_ids);

fn smoke_power_dpm_state_is_the_linux_user_state() -> TestResult {
    // Linux `amdgpu_set_dpm_state` prefix-parses battery/balanced/
    // performance and rejects the rest; the show reads the recorded
    // state back. It is never a PCI D-state.
    let saved = dpm_state();
    for (text, want) in [
        ("battery\n", DpmState::Battery),
        ("balanced\n", DpmState::Balanced),
        ("performance\n", DpmState::Performance),
    ] {
        if set_dpm_state(text).is_err() || dpm_state() != want || dpm_state().name() != text.trim()
        {
            return TestResult::Fail("power_dpm_state store/show mismatch");
        }
    }
    for bad in ["", "D0\n", "auto\n", "batter\n"] {
        if set_dpm_state(bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("a non-state power_dpm_state store must fail");
        }
    }
    if dpm_state() != DpmState::Performance {
        return TestResult::Fail("a rejected store must not move the state");
    }
    let _ = set_dpm_state(saved.name());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/pp_dpm",
    smoke_power_dpm_state_is_the_linux_user_state
);
