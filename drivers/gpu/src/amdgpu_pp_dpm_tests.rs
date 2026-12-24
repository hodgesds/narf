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

/// `amdgpu_read_mask`: whitespace-separated `kstrtoul` base-0 indices
/// (decimal, `0x` hex, leading-`0` octal, optional `+`), each setting one
/// bit; the first empty token ends the list; a level past 31, a negative,
/// fractional or otherwise malformed token is `EINVAL`.
fn smoke_pp_dpm_parse_mask_follows_amdgpu_read_mask() -> TestResult {
    let cases: [(&[u8], Result<u32, FsError>); 23] = [
        (b"3\n", Ok(1 << 3)),
        (b"3", Ok(1 << 3)),
        (b"0 2\n", Ok(0b101)),
        (b"2 0", Ok(0b101)),
        (b"1\n2\n", Ok(0b110)),
        (b"0x1f", Ok(1 << 31)),
        (b"0X3", Ok(1 << 3)),
        (b"010", Ok(1 << 8)),
        (b"+4", Ok(1 << 4)),
        (b"31", Ok(1 << 31)),
        // The first empty token ends the list.
        (b"1  5", Ok(1 << 1)),
        (b"\n", Ok(0)),
        (b"", Ok(0)),
        (b" 3", Ok(0)),
        (b"1\n\nxyz", Ok(1 << 1)),
        // A NUL ends the store.
        (b"2\0 9", Ok(1 << 2)),
        (b"32", Err(FsError::InvalidData)),
        (b"-1", Err(FsError::InvalidData)),
        (b"1.5", Err(FsError::InvalidData)),
        (b"0x", Err(FsError::InvalidData)),
        (b"08", Err(FsError::InvalidData)),
        (b"1\t2", Err(FsError::InvalidData)),
        (b"99999999999999999999", Err(FsError::InvalidData)),
    ];
    for (store, want) in cases {
        if parse_mask(store) != want {
            return TestResult::Fail("pp_dpm store differs from amdgpu_read_mask");
        }
    }
    // Only the first AMDGPU_MASK_BUF_MAX (416) bytes are read: a token
    // past them is never seen.
    let mut long = alloc::vec![b'0'; 415];
    long.extend_from_slice(b"1 xyz");
    if parse_mask(&long) != Ok(1 << 1) {
        return TestResult::Fail("store not truncated at AMDGPU_MASK_BUF_MAX");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/pp_dpm",
    smoke_pp_dpm_parse_mask_follows_amdgpu_read_mask
);

/// `*_force_clk_levels`: soft min at `ffs(mask) - 1`, soft max at
/// `fls(mask) - 1`, level 0 for the empty mask; a fine-grained table
/// clamps both to level 1; a level past a discrete table is `EINVAL`.
fn smoke_pp_dpm_resolve_mask_follows_force_clk_levels() -> TestResult {
    let levels = [500, 800, 1200];
    let range = |mask, fine_grained| {
        resolve_mask(&levels, mask, fine_grained)
            .map(|r| (r.min_level, r.max_level, r.min_mhz, r.max_mhz))
    };
    if mask_levels(0) != (0, 0)
        || mask_levels(1 << 5) != (5, 5)
        || mask_levels(0b1010_0100) != (2, 7)
        || mask_levels(1 << 31) != (31, 31)
    {
        return TestResult::Fail("ffs/fls of the mask");
    }
    if range(1 << 1, false) != Ok((1, 1, 800, 800))
        || range(0b101, false) != Ok((0, 2, 500, 1200))
        || range(0b111, false) != Ok((0, 2, 500, 1200))
        || range(0, false) != Ok((0, 0, 500, 500))
        || range(1 << 3, false) != Err(FsError::InvalidData)
        || range(0b1001, false) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("discrete table range");
    }
    let fine = [400, 2500];
    if resolve_mask(&fine, 1 << 6, true).map(|r| (r.min_mhz, r.max_mhz)) != Ok((2500, 2500))
        || resolve_mask(&fine, 0b1_0001, true).map(|r| (r.min_mhz, r.max_mhz)) != Ok((400, 2500))
        || resolve_mask(&fine, 1 << 6, false).is_ok()
    {
        return TestResult::Fail("fine-grained clamp");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/pp_dpm",
    smoke_pp_dpm_resolve_mask_follows_force_clk_levels
);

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
