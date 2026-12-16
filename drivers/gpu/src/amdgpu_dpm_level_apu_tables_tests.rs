// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright (C) 2026 NARF contributors
// Linux kernel credits: see LICENSES.md (drivers/gpu/drm/amd/pm/swsmu/
// inc/pmfw_if/smu12_driver_if.h, smu13_driver_if_yellow_carp.h,
// smu13_driver_if_v13_0_4.h, smu13_driver_if_v13_0_5.h,
// smu14_driver_if_v14_0_0.h, v7.1-rc5).

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// `offsetof`/`sizeof` of `DpmClocks_t` from the Linux headers (gcc,
/// v7.1-rc5).
fn apu_dpm_clocks_offsets_match_linux_headers() -> TestResult {
    let sizes = [
        Generation::Renoir.table_bytes(),
        Generation::YellowCarp.table_bytes(),
        Generation::Phoenix.table_bytes(),
        Generation::Raphael.table_bytes(),
        Generation::Strix.table_bytes(),
    ];
    if sizes != [328, 304, 304, 176, 404] || TABLE_DPMCLOCKS != 4 {
        return TestResult::Fail("DpmClocks_t sizes or TABLE_DPMCLOCKS");
    }
    if (renoir::SOCCLK, renoir::FCLK, renoir::VCLK, renoir::DCLK) != (64, 128, 192, 256) {
        return TestResult::Fail("smu12 DpmClocks_t offsets");
    }
    if (v13::SOCCLK, v13::VCLK, v13::DCLK, v13::DF_PSTATE) != (96, 128, 160, 224)
        || (v13::SOCCLK_COUNT, v13::VCN_COUNT, v13::DF_COUNT) != (290, 291, 292)
        || (v13::MIN_GFXCLK, v13::MAX_GFXCLK) != (296, 300)
    {
        return TestResult::Fail("yellow carp / 13.0.4 DpmClocks_t offsets");
    }
    if (v13_0_5::SOCCLK, v13_0_5::VCLK, v13_0_5::DCLK) != (48, 64, 80)
        || (v13_0_5::DF_PSTATE, v13_0_5::DF_STRIDE) != (112, 12)
        || (v13_0_5::SOCCLK_COUNT, v13_0_5::VCN_COUNT, v13_0_5::DF_COUNT) != (162, 163, 164)
        || (v13_0_5::MIN_GFXCLK, v13_0_5::MAX_GFXCLK) != (168, 172)
    {
        return TestResult::Fail("13.0.5 DpmClocks_t offsets");
    }
    if (v14_0_0::SOCCLK, v14_0_0::VCLK, v14_0_0::DCLK, v14_0_0::FCLK) != (96, 128, 160, 224)
        || v14_0_0::MEM_PSTATE != 320
        || (v14_0_0::SOCCLK_COUNT, v14_0_0::VCN_COUNT) != (386, 387)
        || (v14_0_0::MEM_COUNT, v14_0_0::FCLK_COUNT) != (389, 390)
        || (v14_0_0::MIN_GFXCLK, v14_0_0::MAX_GFXCLK) != (396, 400)
    {
        return TestResult::Fail("14.0.0 DpmClocks_t offsets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_clocks_offsets_match_linux_headers
);

/// Each generation decodes the arrays `*_get_dpm_freq_by_index` reads, bounded
/// by the enabled counts (Renoir by the array sizes, MCLK from `FClocks`).
fn apu_dpm_clocks_decode_each_generation() -> TestResult {
    // Renoir: {Freq, Vol} pairs.
    let mut t = vec![0u8; 328];
    put32(&mut t, renoir::SOCCLK + 7 * 8, 1200);
    put32(&mut t, renoir::FCLK, 1600);
    put32(&mut t, renoir::FCLK + 3 * 8, 400);
    put32(&mut t, renoir::VCLK + 8, 600);
    let Some(r) = parse(Generation::Renoir, &t) else {
        return TestResult::Fail("renoir table refused");
    };
    if r.socclk.get(7) != Some(1200)
        || r.socclk.get(8).is_some()
        || r.fclk.get(0) != Some(1600)
        || r.mclk.get(3) != Some(400)
        || r.mclk.count() != 4
        || r.vclk.get(1) != Some(600)
        || r.gfx.is_some()
    {
        return TestResult::Fail("renoir levels");
    }
    // Phoenix: DF p-states of 16 bytes, MinGfxClk/MaxGfxClk.
    let mut t = vec![0u8; 304];
    put32(&mut t, v13::SOCCLK + 4, 800);
    put32(&mut t, v13::DF_PSTATE + 16, 1400);
    put32(&mut t, v13::DF_PSTATE + 16 + 4, 2800);
    put32(&mut t, v13::DCLK + 4 * 2, 900);
    t[v13::SOCCLK_COUNT] = 2;
    t[v13::VCN_COUNT] = 3;
    t[v13::DF_COUNT] = 2;
    put32(&mut t, v13::MIN_GFXCLK, 400);
    put32(&mut t, v13::MAX_GFXCLK, 2800);
    let Some(p) = parse(Generation::Phoenix, &t) else {
        return TestResult::Fail("13.0.4 table refused");
    };
    if p.socclk.last() != Some(800)
        || p.fclk.get(1) != Some(1400)
        || p.mclk.get(1) != Some(2800)
        || p.mclk.get(2).is_some()
        || p.dclk.last() != Some(900)
        || p.gfx != Some((400, 2800))
        || parse(Generation::YellowCarp, &t).map(|y| y.mclk) != Some(p.mclk)
    {
        return TestResult::Fail("13.0.4 / yellow carp levels");
    }
    // Raphael: four-level arrays, 12-byte DF p-states.
    let mut t = vec![0u8; 176];
    put32(&mut t, v13_0_5::DF_PSTATE + 12 * 3, 1000);
    put32(&mut t, v13_0_5::DF_PSTATE + 12 * 3 + 4, 2400);
    t[v13_0_5::DF_COUNT] = 4;
    t[v13_0_5::VCN_COUNT] = 1;
    put32(&mut t, v13_0_5::VCLK, 700);
    put32(&mut t, v13_0_5::MAX_GFXCLK, 2200);
    let Some(g) = parse(Generation::Raphael, &t) else {
        return TestResult::Fail("13.0.5 table refused");
    };
    if g.fclk.last() != Some(1000)
        || g.mclk.last() != Some(2400)
        || g.vclk.last() != Some(700)
        || g.gfx != Some((0, 2200))
    {
        return TestResult::Fail("13.0.5 levels");
    }
    // Strix: FCLK array of its own, memory p-states.
    let mut t = vec![0u8; 404];
    put32(&mut t, v14_0_0::FCLK + 4 * 5, 2000);
    put32(&mut t, v14_0_0::MEM_PSTATE + 4, 3200);
    t[v14_0_0::FCLK_COUNT] = 6;
    t[v14_0_0::MEM_COUNT] = 1;
    let Some(s) = parse(Generation::Strix, &t) else {
        return TestResult::Fail("14.0.0 table refused");
    };
    if s.fclk.last() != Some(2000) || s.mclk.get(0) != Some(3200) || s.socclk.last().is_some() {
        return TestResult::Fail("14.0.0 levels");
    }
    // Counts past the arrays, and short tables, are refused.
    t[v14_0_0::MEM_COUNT] = 5;
    if parse(Generation::Strix, &t).is_some() || parse(Generation::Strix, &t[..403]).is_some() {
        return TestResult::Fail("14.0.0 overrun accepted");
    }
    let mut t = vec![0u8; 176];
    t[v13_0_5::SOCCLK_COUNT] = 5;
    if parse(Generation::Raphael, &t).is_some() {
        return TestResult::Fail("13.0.5 overrun accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_clocks_decode_each_generation
);

/// The current clocks come from the members `*_get_smu_metrics_data`
/// serves: Renoir's `ClockFrequency[CLOCK_*]`, the 13.0.x prefix, 14.0.0's
/// own offsets (DCLK reported as 0).
fn apu_current_clocks_from_metrics() -> TestResult {
    let mut t = vec![0u8; MetricsLayout::V12.bytes()];
    put16(&mut t, 17 * 2, 1800);
    put16(&mut t, 15 * 2, 1600);
    put16(&mut t, 2, 1000);
    let r = current_clocks(Generation::Renoir, &t);
    if r.map(|c| (c.gfxclk, c.fclk, c.memclk, c.socclk)) != Some((1800, Some(1600), 1600, 1000)) {
        return TestResult::Fail("renoir ClockFrequency indices");
    }
    let mut t = vec![0u8; MetricsLayout::V13_0_5.bytes()];
    put16(&mut t, 0, 2200);
    put16(&mut t, 4, 500);
    put16(&mut t, 8, 2400);
    let g = current_clocks(Generation::Raphael, &t);
    if g.map(|c| (c.gfxclk, c.vclk, c.memclk, c.fclk)) != Some((2200, 500, 2400, None)) {
        return TestResult::Fail("13.0.x metrics clocks");
    }
    let mut t = vec![0u8; MetricsLayout::V14_0_0.bytes()];
    put16(&mut t, 0x6e, 2900);
    put16(&mut t, 0x70, 2000);
    put16(&mut t, 0xd0, 3200);
    let s = current_clocks(Generation::Strix, &t);
    if s.map(|c| (c.gfxclk, c.fclk, c.memclk, c.dclk)) != Some((2900, Some(2000), 3200, 0))
        || current_clocks(Generation::Strix, &t[..0x10f]).is_some()
    {
        return TestResult::Fail("14.0.0 metrics clocks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_current_clocks_from_metrics
);

/// Message ids from each generation's `*_ppsmc.h`, present only where its
/// `*_message_map` has them; feature bits from its `*_pmfw.h`.
fn apu_dpm_messages_and_features_match_linux() -> TestResult {
    use DpmMsg as M;
    let ids = |g: Generation| {
        [
            M::GetEnabledSmuFeatures,
            M::GetGfxclkFrequency,
            M::GetFclkFrequency,
            M::GetMinGfxclkFrequency,
            M::GetMaxGfxclkFrequency,
            M::SetHardMinGfxClk,
            M::SetSoftMaxGfxClk,
            M::SetHardMinFclkByFreq,
            M::SetSoftMaxFclkByFreq,
            M::SetHardMinSocclkByFreq,
            M::SetSoftMaxSocclkByFreq,
            M::SetHardMinVcn,
            M::SetSoftMaxVcn,
        ]
        .map(|m| g.message(m))
    };
    let s = Some;
    if ids(Generation::Renoir)
        != [
            None,
            s(0x2a),
            s(0x2b),
            s(0x2c),
            s(0x2d),
            s(0x31),
            s(0x30),
            s(0x3f),
            s(0x33),
            s(0x21),
            s(0x32),
            s(0x10),
            s(0x34),
        ]
    {
        return TestResult::Fail("smu_v12_0_ppsmc.h ids");
    }
    let v13 = [
        s(0x12),
        s(0x17),
        s(0x18),
        None,
        None,
        s(0x1c),
        s(0x1b),
        s(0x23),
        s(0x1e),
        s(0x13),
        s(0x1d),
        s(0x08),
        s(0x1f),
    ];
    if ids(Generation::Phoenix) != v13 || ids(Generation::YellowCarp) != v13 {
        return TestResult::Fail("smu_v13_0_1/4_ppsmc.h ids");
    }
    if ids(Generation::Raphael)
        != [
            s(16),
            s(15),
            None,
            None,
            None,
            s(21),
            s(20),
            None,
            None,
            None,
            None,
            s(7),
            s(17),
        ]
    {
        return TestResult::Fail("smu_v13_0_5_ppsmc.h ids");
    }
    if ids(Generation::Strix)
        != [
            s(0x12),
            None,
            None,
            None,
            None,
            s(0x1c),
            s(0x1b),
            s(0x23),
            s(0x1e),
            s(0x13),
            s(0x1d),
            s(0x08),
            s(0x1f),
        ]
    {
        return TestResult::Fail("smu_v14_0_0_ppsmc.h ids");
    }
    let bits = |g: Generation| {
        [
            Clock::Sclk,
            Clock::Fclk,
            Clock::Mclk,
            Clock::Socclk,
            Clock::Vclk,
            Clock::Dclk,
        ]
        .map(|c| g.feature_bit(c))
    };
    if bits(Generation::Renoir) != [None; 6]
        || bits(Generation::YellowCarp) != [s(19), s(13), s(13), s(14), s(11), s(11)]
        || bits(Generation::Phoenix) != [s(20), s(12), s(12), s(13), s(10), s(10)]
        || bits(Generation::Strix) != bits(Generation::Phoenix)
        || bits(Generation::Raphael) != [s(31), s(9), s(9), s(44), s(36), s(36)]
    {
        return TestResult::Fail("feature bits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_messages_and_features_match_linux
);
