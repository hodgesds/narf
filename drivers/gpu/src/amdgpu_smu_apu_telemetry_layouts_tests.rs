// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// `offsetof`/`sizeof` from the Linux headers (gcc, Linux 7.4-rc2): the
/// yellow-carp table is Phoenix's 13.0.4 table cut at `DeviceState`, so a
/// 13.0.4 decode on it would overrun; 13.0.5 is the short 36-byte table;
/// 14.0.0 puts the per-core arrays first.
fn apu_metrics_layouts_match_linux_headers() -> TestResult {
    if YELLOW_CARP_BYTES != 116
        || V13_0_5_BYTES != 36
        || V14_0_0_BYTES != 272
        || YELLOW_CARP_BYTES >= MetricsLayout::V13_0_4.bytes()
    {
        return TestResult::Fail("SmuMetrics_t sizes");
    }
    if (
        yellow_carp::GFX_TEMPERATURE,
        yellow_carp::SOC_TEMPERATURE,
        yellow_carp::THROTTLER_STATUS,
        yellow_carp::CURRENT_SOCKET_POWER,
    ) != (0x50, 0x52, 0x54, 0x56)
        || (
            v13_0_5::GFX_TEMPERATURE,
            v13_0_5::SOC_TEMPERATURE,
            v13_0_5::THROTTLER_STATUS,
            v13_0_5::CURRENT_SOCKET_POWER,
        ) != (0x1c, 0x1e, 0x20, 0x22)
        || (
            v14_0_0::GFX_TEMPERATURE,
            v14_0_0::GFXCLK,
            v14_0_0::GFX_ACTIVITY,
            v14_0_0::SOCKET_POWER,
            v14_0_0::MEMCLK,
        ) != (0x60, 0x6e, 0x72, 0xc0, 0xd0)
    {
        return TestResult::Fail("SmuMetrics_t offsets");
    }
    for (ip, layout) in [
        ((12, 0, 0), Some(MetricsLayout::V12)),
        ((13, 0, 4), Some(MetricsLayout::V13_0_4)),
        ((13, 0, 11), Some(MetricsLayout::V13_0_4)),
        ((13, 0, 1), Some(MetricsLayout::YellowCarp)),
        ((13, 0, 3), Some(MetricsLayout::YellowCarp)),
        ((13, 0, 5), Some(MetricsLayout::V13_0_5)),
        ((14, 0, 0), Some(MetricsLayout::V14_0_0)),
        ((14, 0, 1), None),
        ((13, 0, 0), None),
        ((11, 0, 7), None),
    ] {
        if MetricsLayout::for_mp1(ip) != layout {
            return TestResult::Fail("MP1 IP to layout");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_metrics_layouts_match_linux_headers
);

/// `yellow_carp_get_smu_metrics_data` and `smu_v13_0_5_get_smu_metrics_data`:
/// activities divide by 100, temperatures are centi-Celsius truncated to
/// whole degrees, voltages are `Voltage[0..2]`, and a short table is
/// refused.
fn apu_metrics_yellow_carp_and_v13_0_5_decode() -> TestResult {
    let mut yc = vec![0u8; YELLOW_CARP_BYTES];
    put16(&mut yc, 0x00, 2200);
    put16(&mut yc, 0x0c, 4275);
    put16(&mut yc, 0x0e, 900);
    put16(&mut yc, 0x10, 1050);
    put16(&mut yc, 0x12, 875);
    put16(&mut yc, 0x50, 5299);
    put16(&mut yc, 0x52, 6100);
    put16(&mut yc, 0x54, 0x40);
    put16(&mut yc, 0x56, 15000);
    let Some(m) = parse_yellow_carp(&yc) else {
        return TestResult::Fail("yellow carp table refused");
    };
    if (m.gfxclk_mhz, m.gfx_activity_percent, m.vcn_activity_percent) != (2200, 42, 9)
        || (m.vddgfx_mv, m.vddsoc_mv) != (1050, 875)
        || m.edge_temperature_milli_c() != 52_000
        || m.hotspot_temperature_milli_c() != 61_000
        || m.throttler_status != Some(0x40)
        || m.socket_power_mw != 15000
        || parse_yellow_carp(&yc[..YELLOW_CARP_BYTES - 1]).is_some()
    {
        return TestResult::Fail("yellow carp decode");
    }
    let mut r = vec![0u8; V13_0_5_BYTES];
    put16(&mut r, 0x00, 2200);
    put16(&mut r, 0x08, 2400);
    put16(&mut r, 0x0c, 1000);
    put16(&mut r, 0x10, 1100);
    put16(&mut r, 0x12, 1000);
    put16(&mut r, 0x1c, 4550);
    put16(&mut r, 0x1e, 4700);
    put16(&mut r, 0x22, 9000);
    let Some(m) = parse_v13_0_5(&r) else {
        return TestResult::Fail("13.0.5 table refused");
    };
    if (m.gfxclk_mhz, m.memclk_mhz, m.gfx_activity_percent) != (2200, 2400, 10)
        || (m.vddgfx_mv, m.vddsoc_mv) != (1100, 1000)
        || m.edge_temperature_milli_c() != 45_000
        || m.hotspot_temperature_milli_c() != 47_000
        || m.socket_power_mw != 9000
        || parse_v13_0_5(&r[..V13_0_5_BYTES - 2]).is_some()
    {
        return TestResult::Fail("13.0.5 decode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_metrics_yellow_carp_and_v13_0_5_decode
);

/// `smu_v14_0_0_get_smu_metrics_data`: `GfxActivity` is centi-percent up
/// to PMFW 0x5d4600 and whole percent after; DCLK and both voltages are 0;
/// `SocketPower` is a 32-bit mW field.
fn apu_metrics_v14_0_0_decode_follows_pmfw_version() -> TestResult {
    let mut s = vec![0u8; V14_0_0_BYTES];
    put16(&mut s, 0x60, 6050);
    put16(&mut s, 0x62, 7000);
    put16(&mut s, 0x6e, 2900);
    put16(&mut s, 0x70, 2000);
    put16(&mut s, 0x72, 37);
    put16(&mut s, 0x78, 1200);
    put32(&mut s, 0xc0, 28_500);
    put16(&mut s, 0xd0, 3200);
    let (Some(new), Some(old)) = (parse_v14_0_0(&s, 0x5d4601), parse_v14_0_0(&s, 0x5d4600)) else {
        return TestResult::Fail("14.0.0 table refused");
    };
    if new.gfx_activity_percent != 37 || old.gfx_activity_percent != 0 {
        return TestResult::Fail("14.0.0 GfxActivity scaling");
    }
    if (new.gfxclk_mhz, new.fclk_mhz, new.memclk_mhz) != (2900, Some(2000), 3200)
        || new.vcn_activity_percent != 12
        || (new.dclk_mhz, new.vddgfx_mv, new.vddsoc_mv) != (0, 0, 0)
        || new.edge_temperature_milli_c() != 60_000
        || new.hotspot_temperature_milli_c() != 70_000
        || new.socket_power_mw != 28_500
        || new.throttler_status.is_some()
        || parse_v14_0_0(&s[..V14_0_0_BYTES - 1], 0x5d4601).is_some()
    {
        return TestResult::Fail("14.0.0 decode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_metrics_v14_0_0_decode_follows_pmfw_version
);
