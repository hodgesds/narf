// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_smu_navi31_telemetry::{Limits, Metrics};
use narf_kernel_test::{kernel_test_in, TestResult};

fn limits() -> Limits {
    Limits {
        edge_crit_milli: 100_000,
        edge_emergency_milli: 105_000,
        hotspot_crit_milli: 110_000,
        hotspot_emergency_milli: 115_000,
        mem_crit_milli: 108_000,
        mem_emergency_milli: 113_000,
        software_shutdown_c: 118,
        software_shutdown_offset_c: -10,
        fan_max_rpm: Some(3300),
        ppt_default_w: 304,
        ppt_min_w: 273,
        ppt_max_w: 340,
    }
}
fn metrics(edge_milli: i32, hotspot_milli: i32) -> Metrics {
    Metrics {
        edge_milli,
        hotspot_milli,
        mem_milli: 58_000,
        vr_gfx_milli: 49_000,
        vr_soc_milli: 44_000,
        fan_rpm: 1350,
        fan_pwm: 114,
        socket_power_w: 186,
        board_power_w: 210,
        vddgfx_mv: 1050,
        vddsoc_mv: Some(950),
        gfx_mhz: 600,
        fclk_mhz: 1500,
        mem_mhz: 1000,
        uclk_mhz: 2000,
        gfx_activity: 10,
        mem_activity: 7,
        // A throttler PMFW already counts at the first read: no report
        // may come of a metrics read.
        throttlers: 1 << 16,
        pcie_rate: 3,
        pcie_width: 16,
        ..Metrics::default()
    }
}

fn navi31_power_hwmon_reads_limits_and_samples() -> TestResult {
    let snap = Snapshot {
        metrics: None,
        limits: Some(limits()),
        ppt_limit_w: Some(300),
        level: crate::amdgpu_dpm_level::ForcedLevel::Auto,
        error: None,
    };
    let m = Some(metrics(51_000, 63_000));
    assert_eq!(show(Some(&snap), m, "temp1_input"), "51000\n");
    assert_eq!(show(Some(&snap), m, "temp2_input"), "63000\n");
    assert_eq!(show(Some(&snap), m, "temp1_crit"), "100000\n");
    assert_eq!(show(Some(&snap), m, "temp1_crit_hyst"), "-273150\n");
    assert_eq!(show(Some(&snap), m, "temp1_emergency"), "105000\n");
    assert_eq!(show(Some(&snap), m, "fan1_input"), "1350\n");
    assert_eq!(show(Some(&snap), m, "fan1_max"), "3300\n");
    // Power reads in microwatts, clocks in hertz.
    assert_eq!(show(Some(&snap), m, "power1_average"), "186000000\n");
    assert_eq!(show(Some(&snap), m, "power1_cap"), "300000000\n");
    assert_eq!(show(Some(&snap), m, "power1_cap_default"), "304000000\n");
    assert_eq!(show(Some(&snap), m, "power1_cap_min"), "273000000\n");
    assert_eq!(show(Some(&snap), m, "power1_cap_max"), "340000000\n");
    assert_eq!(show(Some(&snap), m, "freq1_input"), "600000000\n");
    assert_eq!(show(Some(&snap), m, "freq2_input"), "2000000000\n");
    // Board limits need no metrics read; a measurement without one is
    // empty, never the previous reader's value.
    assert_eq!(show(Some(&snap), None, "temp1_crit"), "100000\n");
    assert_eq!(show(Some(&snap), None, "power1_cap"), "300000000\n");
    assert_eq!(show(Some(&snap), None, "temp1_input"), "");
    // Empty until limits exist: never a fake zero.
    assert_eq!(show(None, None, "temp1_input"), "");
    assert_eq!(show(None, None, "power1_cap_min"), "");
    assert!(attributes(true).contains(&"power1_cap_min"));
    assert!(attributes(false).contains(&"temp1_input"));
    // power1_cap writes validate against the board range, in microwatts.
    assert_eq!(power_cap_request(Some(limits()), b"300000000\n"), Ok(300));
    assert_eq!(power_cap_request(Some(limits()), b"273000000"), Ok(273));
    assert_eq!(power_cap_request(Some(limits()), b"340000000"), Ok(340));
    for bad in [&b"272999999"[..], b"341000000", b"0", b"", b"-5"] {
        assert_eq!(
            power_cap_request(Some(limits()), bad),
            Err(FsError::InvalidData)
        );
    }
    assert_eq!(
        power_cap_request(None, b"300000000"),
        Err(FsError::NoDevice)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-power",
    navi31_power_hwmon_reads_limits_and_samples
);

/// Navi31/32/33 publish the `pp_dpm_*` controls through the SMU13
/// owner: with no live owner installed (this test boots no card) the
/// reads answer -EBUSY, never Unsupported and never the Navi22
/// platform's levels.
fn rdna3_dispatch_has_pp_dpm_controls() -> TestResult {
    use crate::drm_registry::DrmCard;
    for device in crate::amdgpu_rdna3::KNOWN_DEVICES {
        let card = crate::drm_devfs_bridge::AmdgpuCard::new(
            alloc::string::String::new(),
            crate::amdgpu::AMD_VENDOR,
            device.did,
            0,
            0,
            None,
        );
        if !card.pp_dpm_clocks() {
            return TestResult::Fail("an RDNA3 DID must get pp_dpm controls");
        }
        if card.pp_dpm_sclk() != Err(FsError::Busy) || card.pp_dpm_mclk() != Err(FsError::Busy) {
            return TestResult::Fail("an RDNA3 DID without a live owner must answer -EBUSY");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-power",
    rdna3_dispatch_has_pp_dpm_controls
);

/// `pp_features` renders Linux's header plus the SMU13.0.0 map, and a
/// write may only restate the running mask.
fn navi31_pp_features_format_and_validate() -> TestResult {
    let running = (1u64 << 1) | (1 << 24) | (1 << 47);
    let text = format_features(running);
    if !text.starts_with("features high: 0x00008000 low: 0x01000002\n") {
        return TestResult::Fail("pp_features header");
    }
    if !text.contains("01. DPM_GFXCLK") || !text.contains("( 1) : enabled") {
        return TestResult::Fail("pp_features enabled row");
    }
    if !text.contains("19. GFXOFF") || !text.contains("(19) : disabled") {
        return TestResult::Fail("pp_features disabled row");
    }
    if text.lines().count() != 52 {
        return TestResult::Fail("pp_features row count");
    }
    if validate_feature_mask(running, running).is_err()
        || validate_feature_mask(running | (1 << 19), running)
            != Err(FsError::OperationNotPermitted)
        || validate_feature_mask(running & !(1 << 24), running)
            != Err(FsError::OperationNotPermitted)
    {
        return TestResult::Fail("pp_features write validation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-power",
    navi31_pp_features_format_and_validate
);

/// `smu_v13_0_0_force_clk_levels`: a discrete table's range runs from the
/// mask's lowest level to its highest and refuses a level past its count;
/// a fine-grained table clamps any level past 0 to level 1, the
/// (GameClockAc-capped) top of a two-level GFXCLK table; the empty mask
/// pins level 0.
fn navi31_pp_dpm_pin_follows_force_clk_levels() -> TestResult {
    let discrete = smu::DpmTable {
        levels: alloc::vec![500, 1500, 2400],
        fine_grained: false,
    };
    let fine = smu::DpmTable {
        levels: alloc::vec![500, 2400],
        fine_grained: true,
    };
    let mhz = |table: &smu::DpmTable, mask| {
        mask_range(table, mask).map(|range| (range.min_mhz, range.max_mhz))
    };
    if mhz(&discrete, 1 << 1) != Ok((1500, 1500))
        || mhz(&discrete, 1 << 2) != Ok((2400, 2400))
        || mhz(&discrete, (1 << 0) | (1 << 2)) != Ok((500, 2400))
        || mhz(&discrete, 0) != Ok((500, 500))
        || mhz(&discrete, 1 << 3).is_ok()
        || mhz(&discrete, (1 << 1) | (1 << 3)).is_ok()
        || mhz(&fine, 1 << 0) != Ok((500, 500))
        || mhz(&fine, 1 << 1) != Ok((2400, 2400))
        || mhz(&fine, 1 << 7) != Ok((2400, 2400))
        || mhz(&fine, (1 << 0) | (1 << 9)) != Ok((500, 2400))
    {
        return TestResult::Fail("pp_dpm range differs from smu_v13_0_0_force_clk_levels");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-power",
    navi31_pp_dpm_pin_follows_force_clk_levels
);

/// `manual` is one of this owner's levels, as `smu_v13_0_set_performance_level`
/// takes it; the profiling levels and `perf_determinism` are `EOPNOTSUPP`,
/// malformed text `EINVAL`. A pin without a live owner is `ENODEV`, after
/// malformed text.
fn navi31_performance_levels_include_manual() -> TestResult {
    for (text, want) in [
        ("auto", Ok(ForcedLevel::Auto)),
        ("low\n", Ok(ForcedLevel::Low)),
        ("high", Ok(ForcedLevel::High)),
        (" manual ", Ok(ForcedLevel::Manual)),
        ("profile_peak", Err(FsError::Unsupported)),
        ("profile_exit", Err(FsError::Unsupported)),
        ("perf_determinism", Err(FsError::Unsupported)),
        ("turbo", Err(FsError::InvalidData)),
    ] {
        if parse_level(text) != want {
            return TestResult::Fail("navi31 level spellings");
        }
    }
    if request_dpm_level("pp_dpm_sclk", "x") != Err(FsError::InvalidData)
        || request_dpm_level("pp_dpm_sclk", "1 32") != Err(FsError::InvalidData)
        || request_dpm_level("pp_dpm_bogus", "1") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("malformed pin accepted");
    }
    let live = controls_live(snapshot());
    if !live && request_dpm_level("pp_dpm_sclk", "1") != Err(FsError::NoDevice) {
        return TestResult::Fail("pin without an owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-power",
    navi31_performance_levels_include_manual
);
