// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright (C) 2026 NARF contributors
// Linux kernel credits: see LICENSES.md (drivers/gpu/drm/amd/pm/amdgpu_pm.c,
// swsmu/smu11/sienna_cichlid_ppt.c, v7.1-rc5).

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A table whose GFXCLK block carries recognisable values at each field.
fn table() -> ActivityMonitor {
    let mut bytes = [0; ACTIVITY_MONITOR_BYTES];
    bytes[0] = 0x11; // Gfx_ActiveHystLimit (not printed)
    bytes[2] = 60; // Gfx_FPS
    bytes[3] = 1; // Gfx_MinActiveFreqType
    bytes[4] = 2; // Gfx_BoosterFreqType
    bytes[5] = 5; // Gfx_MinFreqStep
    bytes[6..8].copy_from_slice(&800u16.to_le_bytes()); // Gfx_MinActiveFreq
    bytes[8..10].copy_from_slice(&2500u16.to_le_bytes()); // Gfx_BoosterFreq
    bytes[20..24].copy_from_slice(&0x8000_0000u32.to_le_bytes()); // limit_c
    bytes[24..28].copy_from_slice(&3u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&4u32.to_le_bytes());
    bytes[32 + 2] = 30; // Fclk_FPS
    bytes[64 + 6..64 + 8].copy_from_slice(&1000u16.to_le_bytes()); // Mem_MinActiveFreq
    bytes[100] = 0x77; // Mem_UpHystLimit (not printed)
    ActivityMonitor(bytes)
}

/// DpmActivityMonitorCoeffInt_t field offsets, and
/// sienna_cichlid_set_power_profile_mode_coeff's per-clock update.
fn navi22_power_profile_activity_monitor_layout() -> TestResult {
    let t = table();
    if t.row(0) != [60, 5, 1, 800, 2, 2500, 0x8000_0000, 3, 4]
        || t.row(1) != [30, 0, 0, 0, 0, 0, 0, 0, 0]
        || t.row(2) != [0, 0, 0, 1000, 0, 0, 0, 0, 0]
    {
        return TestResult::Fail("decoded fields");
    }
    let mut custom: CustomParams = [[0; CUSTOM_PARAMS]; CUSTOM_CLOCKS];
    // MEMCLK flagged; the long values truncate to each field's width.
    custom[2] = [1, 0x1_2c, 7, 1, 0x1_0400, 2, 1500, -1, 9, 10];
    let mut updated = t;
    updated.apply(&custom);
    if updated.row(2) != [0x2c, 7, 1, 0x0400, 2, 1500, u32::MAX, 9, 10]
        || updated.row(0) != t.row(0)
        || updated.row(1) != t.row(1)
        || updated.0[0] != 0x11
        || updated.0[100] != 0x77
    {
        return TestResult::Fail("custom update");
    }
    // Unflagged clocks are untouched even with values present.
    custom[2][0] = 0;
    let mut same = t;
    same.apply(&custom);
    if same != t || transfer_argument(6) != 0x6_0007 {
        return TestResult::Fail("unflagged clock or transfer argument");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power-profile",
    navi22_power_profile_activity_monitor_layout
);

/// sienna_cichlid_get_power_profile_mode's text, byte for byte.
fn navi22_power_profile_format_matches_linux() -> TestResult {
    let tables = vec![table(); 7];
    let text = format(&tables, PowerProfile::Compute);
    let mut lines = text.lines();
    let header = "PROFILE_INDEX(NAME) CLOCK_TYPE(NAME) FPS MinFreqType MinActiveFreqType \
MinActiveFreq BoosterFreqType BoosterFreq PD_Data_limit_c PD_Data_error_coeff \
PD_Data_error_rate_coeff";
    if lines.next() != Some(header) {
        return TestResult::Fail("header");
    }
    if lines.next() != Some(" 0 BOOTUP_DEFAULT :")
        || lines.next()
            != Some(
                "                    0(       GFXCLK)      60       5       1     800       2    \
2500 -2147483648       3       4",
            )
        || lines.next()
            != Some(
                "                    1(       SOCCLK)      30       0       0       0       0       \
0       0       0       0",
            )
    {
        return TestResult::Fail("first profile");
    }
    if !text.contains("\n 5        COMPUTE*:\n")
        || !text.contains("\n 1 3D_FULL_SCREEN :\n")
        || !text.contains("\n 6         CUSTOM :\n")
        || text.contains("WINDOW_3D")
        || text.lines().count() != 1 + 7 * 4
        || !text.ends_with('\n')
    {
        return TestResult::Fail("profile lines");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power-profile",
    navi22_power_profile_format_matches_linux
);

/// amdgpu_set_pp_power_profile_mode + sienna_cichlid_set_power_profile_mode
/// argument checks.
fn navi22_power_profile_parse_follows_amdgpu_pm() -> TestResult {
    let select = |profile| {
        Ok(ProfileWrite {
            profile,
            params: Vec::new(),
        })
    };
    // The first byte selects; the rest of a non-CUSTOM write is ignored.
    if parse("1\n") != select(PowerProfile::Fullscreen3d)
        || parse("0") != select(PowerProfile::BootupDefault)
        || parse("5 junk") != select(PowerProfile::Compute)
        || parse("6\n") != select(PowerProfile::Custom)
    {
        return TestResult::Fail("profile selection");
    }
    // CUSTOM needs 2..=127 bytes; no mapping for 7..9 on Sienna Cichlid.
    for bad in ["", "x", " 1", "6", "7\n", "8", "9", "a"] {
        if parse(bad).is_ok() {
            return TestResult::Fail("invalid write accepted");
        }
    }
    let full = parse("6 2 60 0x5 1 01000 2 2500 -1 +9 10\n");
    if full
        != Ok(ProfileWrite {
            profile: PowerProfile::Custom,
            params: vec![2, 60, 5, 1, 0o1000, 2, 2500, -1, 9, 10],
        })
    {
        return TestResult::Fail("custom parameters");
    }
    // Ten parameters exactly, clock index 0..3 (negative refused too).
    for bad in [
        "6 1 2 3\n",
        "6 3 1 1 1 1 1 1 1 1 1\n",
        "6 -1 1 1 1 1 1 1 1 1 1\n",
        "6 0 1 1 1 1 1 1 1 1 1 1\n",
        "6 0 1 1 1 1 1 1 1 1 08\n",
        "6 0 1 1 1 1 1 1 1 1 0x\n",
        "6 0 1 1 1 1 1 1 1 1 1\t\n",
    ] {
        if parse(bad).is_ok() {
            return TestResult::Fail("bad custom parameters accepted");
        }
    }
    // Leading whitespace of a token is skipped, as Linux's isspace loop.
    if parse("6\t 0  1 1 1 1 1 1 1 1 \t1\n").map(|w| w.params.len()) != Ok(10) {
        return TestResult::Fail("token whitespace");
    }
    if parse(&alloc::format!("6 {}", "0 ".repeat(63))).is_ok() {
        return TestResult::Fail("over-long write accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power-profile",
    navi22_power_profile_parse_follows_amdgpu_pm
);
