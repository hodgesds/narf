// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright (C) 2026 NARF contributors
// Tests for the APU perf-level owner, derived from the Linux v7.1-rc5
// behaviour of drivers/gpu/drm/amd/pm/swsmu/smu12/renoir_ppt.c,
// smu13/yellow_carp_ppt.c, smu13/smu_v13_0_4_ppt.c, smu13/smu_v13_0_5_ppt.c
// and smu14/smu_v14_0_0_ppt.c (MIT). See amdgpu_dpm_level_apu.rs for the
// full notice.

use super::*;
use crate::amdgpu_dpm_level::apu_tables::parse;
use alloc::{vec, vec::Vec};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
use crate::amdgpu_dpm_level::apu_tables::DpmMsg as M;

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
}

/// One APU's PMFW: answers from fixed values, every message logged.
struct Fake {
    generation: Generation,
    table: Option<DpmClocks>,
    clocks: Clocks,
    features: u64,
    /// `GetGfxclkFrequency`, `GetFclkFrequency`.
    gfx: u32,
    fclk: u32,
    /// Renoir `GetMinGfxclkFrequency`/`GetMaxGfxclkFrequency`.
    gfx_range: (u32, u32),
    refuse: Option<DpmMsg>,
    sent: Vec<(DpmMsg, u32)>,
}

impl Fake {
    fn new(generation: Generation, table: Option<DpmClocks>, features: u64) -> Self {
        Self {
            generation,
            table,
            clocks: Clocks::default(),
            features,
            gfx: 0,
            fclk: 0,
            gfx_range: (0, 0),
            refuse: None,
            sent: Vec::new(),
        }
    }
    /// The messages after the enabled-feature query.
    fn sets(&self) -> Vec<(DpmMsg, u32)> {
        self.sent
            .iter()
            .copied()
            .filter(|(msg, _)| *msg != M::GetEnabledSmuFeatures)
            .collect()
    }
}

impl DpmSmu for Fake {
    async fn send(&mut self, msg: DpmMsg, arg: u32) -> Result<u32, FsError> {
        if self.generation.message(msg).is_none() {
            return Err(FsError::Unsupported);
        }
        self.sent.push((msg, arg));
        if self.refuse == Some(msg) {
            return Err(FsError::NoDevice);
        }
        Ok(match msg {
            M::GetEnabledSmuFeatures => (self.features >> (32 * arg)) as u32,
            M::GetGfxclkFrequency => self.gfx,
            M::GetFclkFrequency => self.fclk,
            M::GetMinGfxclkFrequency => self.gfx_range.0,
            M::GetMaxGfxclkFrequency => self.gfx_range.1,
            _ => 0,
        })
    }
    async fn dpm_clocks(&mut self) -> Result<DpmClocks, FsError> {
        self.table.ok_or(FsError::NoDevice)
    }
    async fn clocks(&mut self) -> Result<Clocks, FsError> {
        Ok(self.clocks)
    }
}

/// `values` as little-endian `u32`s every `stride` bytes from `at`.
fn put(t: &mut [u8], at: usize, stride: usize, values: &[u32]) {
    for (index, value) in values.iter().enumerate() {
        let o = at + index * stride;
        t[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
}

/// A 13.0.4 `DpmClocks_t`: five SOCCLK levels, three VCN levels, four DF
/// p-states (highest first), GFXCLK 400..2800.
fn phoenix_table() -> Option<DpmClocks> {
    let mut t = vec![0u8; 304];
    put(&mut t, 96, 4, &[400, 600, 800, 1000, 1200]);
    put(&mut t, 128, 4, &[400, 600, 800]);
    put(&mut t, 160, 4, &[300, 500, 700]);
    put(&mut t, 224, 16, &[1800, 1600, 1400, 1200]);
    put(&mut t, 228, 16, &[2800, 2400, 2000, 1600]);
    (t[290], t[291], t[292]) = (5, 3, 4);
    put(&mut t, 296, 4, &[400, 2800]);
    parse(Generation::Phoenix, &t)
}

/// `smu_v13_0_4_pmfw.h`: GFX_DPM 20, FCLK_DPM 12, SOCCLK_DPM 13, VCN_DPM 10.
const PHOENIX_DPM: u64 = (1 << 20) | (1 << 12) | (1 << 13) | (1 << 10);

/// A 13.0.5 `DpmClocks_t`: four SOCCLK levels, two VCN levels, three DF
/// p-states, GFXCLK 600..2200.
fn raphael_table() -> Option<DpmClocks> {
    let mut t = vec![0u8; 176];
    put(&mut t, 48, 4, &[400, 600, 800, 1000]);
    put(&mut t, 64, 4, &[400, 700]);
    put(&mut t, 80, 4, &[300, 600]);
    put(&mut t, 112, 12, &[1600, 1400, 1200]);
    put(&mut t, 116, 12, &[2400, 2000, 1600]);
    (t[162], t[163], t[164]) = (4, 2, 3);
    put(&mut t, 168, 4, &[600, 2200]);
    parse(Generation::Raphael, &t)
}

/// `smu_v13_0_5_pmfw.h`: GFX_DPM 31, VCN_DPM 36.
const RAPHAEL_DPM: u64 = (1 << 31) | (1 << 36);

/// A 14.0.0 `DpmClocks_t`: FCLK lowest first, memory p-states highest
/// first, GFXCLK 600..2900.
fn strix_table() -> Option<DpmClocks> {
    let mut t = vec![0u8; 404];
    put(&mut t, 96, 4, &[400, 800, 1200]);
    put(&mut t, 128, 4, &[500, 900]);
    put(&mut t, 160, 4, &[400, 800]);
    put(&mut t, 224, 4, &[800, 1400, 2000]);
    put(&mut t, 324, 16, &[3200, 2400, 1600]);
    (t[386], t[387], t[389], t[390]) = (3, 2, 3, 3);
    put(&mut t, 396, 4, &[600, 2900]);
    parse(Generation::Strix, &t)
}

/// A Renoir `DpmClocks_t` (`{Freq, Vol}` pairs): eight SOCCLK levels, four
/// FCLK levels highest first, one nonzero VCLK level.
fn renoir_table() -> Option<DpmClocks> {
    let mut t = vec![0u8; 328];
    put(&mut t, 64, 8, &[200, 300, 400, 500, 600, 700, 800, 900]);
    put(&mut t, 128, 8, &[1600, 1333, 1067, 933]);
    put(&mut t, 192, 8, &[0, 400]);
    parse(Generation::Renoir, &t)
}

/// `smu_v13_0_4_set_performance_level`: each level's range from the
/// clocks table, set GFXCLK, FCLK, SOCCLK, VCLK (`<< 16`), DCLK in that
/// order after one feature query; profiling enters at the UMD clocks and
/// `profile_exit` returns to the saved level.
fn apu_dpm_phoenix_levels_follow_smu_v13_0_4() -> TestResult {
    let mut smu = Fake::new(Generation::Phoenix, phoenix_table(), PHOENIX_DPM);
    let mut dpm = ApuDpm::new(Generation::Phoenix);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)).is_err() || dpm.level() != ForcedLevel::High
    {
        return TestResult::Fail("high refused");
    }
    let high = [
        (M::GetEnabledSmuFeatures, 0),
        (M::GetEnabledSmuFeatures, 1),
        (M::SetHardMinGfxClk, 2800),
        (M::SetSoftMaxGfxClk, 2800),
        (M::SetHardMinFclkByFreq, 1800),
        (M::SetSoftMaxFclkByFreq, 1800),
        (M::SetHardMinSocclkByFreq, 1200),
        (M::SetSoftMaxSocclkByFreq, 1200),
        (M::SetHardMinVcn, 800 << 16),
        (M::SetSoftMaxVcn, 800 << 16),
        (M::SetHardMinVcn, 700),
        (M::SetSoftMaxVcn, 700),
    ];
    if smu.sent != high {
        return TestResult::Fail("high messages");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileStandard)).is_err()
        || smu.sets()
            != [
                (M::SetHardMinGfxClk, 938),
                (M::SetSoftMaxGfxClk, 938),
                (M::SetHardMinFclkByFreq, 1875),
                (M::SetSoftMaxFclkByFreq, 1875),
                (M::SetHardMinSocclkByFreq, 938),
                (M::SetSoftMaxSocclkByFreq, 938),
                (M::SetHardMinVcn, 800 << 16),
                (M::SetSoftMaxVcn, 800 << 16),
                (M::SetHardMinVcn, 700),
                (M::SetSoftMaxVcn, 700),
            ]
    {
        return TestResult::Fail("profile_standard: UMD clocks, VCN at its maximum");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileMinMclk)).is_err()
        || smu.sets()[..6]
            != [
                (M::SetHardMinGfxClk, 938),
                (M::SetSoftMaxGfxClk, 938),
                (M::SetHardMinFclkByFreq, 1200),
                (M::SetSoftMaxFclkByFreq, 1200),
                (M::SetHardMinSocclkByFreq, 938),
                (M::SetSoftMaxSocclkByFreq, 938),
            ]
    {
        return TestResult::Fail("profile_min_mclk: FCLK at its lowest DF p-state");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileMinSclk)).is_err()
        || smu.sets()[..2] != [(M::SetHardMinGfxClk, 400), (M::SetSoftMaxGfxClk, 400)]
    {
        return TestResult::Fail("profile_min_sclk: MinGfxClk");
    }
    // Entered profiling from `high`: profile_exit returns there.
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileExit)).is_err()
        || dpm.level() != ForcedLevel::High
        || smu.sent != high
    {
        return TestResult::Fail("profile_exit must restore the saved level");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::Auto)).is_err()
        || smu.sets()
            != [
                (M::SetHardMinGfxClk, 400),
                (M::SetSoftMaxGfxClk, 2800),
                (M::SetHardMinFclkByFreq, 1200),
                (M::SetSoftMaxFclkByFreq, 1800),
                (M::SetHardMinSocclkByFreq, 400),
                (M::SetSoftMaxSocclkByFreq, 1200),
                (M::SetHardMinVcn, 400 << 16),
                (M::SetSoftMaxVcn, 800 << 16),
                (M::SetHardMinVcn, 300),
                (M::SetSoftMaxVcn, 700),
            ]
    {
        return TestResult::Fail("auto: the full ranges");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::Auto)).is_err() || !smu.sent.is_empty() {
        return TestResult::Fail("an unchanged level must send nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_phoenix_levels_follow_smu_v13_0_4
);

/// A refused or impossible level keeps the old one: a clock whose DPM
/// feature is off fails at its turn, a PMFW refusal fails the write,
/// `perf_determinism` and a `profile_exit` outside profiling are `-EINVAL`,
/// and `manual` sends nothing.
fn apu_dpm_refusals_keep_the_level() -> TestResult {
    let no_vcn = PHOENIX_DPM & !(1 << 10);
    let mut smu = Fake::new(Generation::Phoenix, phoenix_table(), no_vcn);
    let mut dpm = ApuDpm::new(Generation::Phoenix);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)) != Err(FsError::InvalidData)
        || dpm.level() != ForcedLevel::Auto
        || smu.sets().len() != 6
    {
        return TestResult::Fail("VCN_DPM off: GFX, FCLK, SOCCLK set, then -EINVAL");
    }
    let mut smu = Fake::new(Generation::Phoenix, phoenix_table(), PHOENIX_DPM);
    smu.refuse = Some(M::SetSoftMaxFclkByFreq);
    if run(dpm.set_level(&mut smu, ForcedLevel::Low)) != Err(FsError::InvalidData)
        || dpm.level() != ForcedLevel::Auto
        || smu.sets().last() != Some(&(M::SetSoftMaxFclkByFreq, 1200))
    {
        return TestResult::Fail("a PMFW refusal must stop the level");
    }
    smu.refuse = None;
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::PerfDeterminism)) != Err(FsError::InvalidData)
        || run(dpm.set_level(&mut smu, ForcedLevel::ProfileExit)) != Err(FsError::InvalidData)
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("perf_determinism / profile_exit must be -EINVAL, unsent");
    }
    if run(dpm.set_level(&mut smu, ForcedLevel::Manual)).is_err()
        || dpm.level() != ForcedLevel::Manual
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("manual changes no clock");
    }
    // A table the coordinator cannot supply fails without a message.
    let mut smu = Fake::new(Generation::Phoenix, None, PHOENIX_DPM);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)) != Err(FsError::InvalidData)
        || dpm.level() != ForcedLevel::Manual
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("no clocks table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_refusals_keep_the_level
);

/// `smu_v13_0_5_set_performance_level` sets GFXCLK and VCN only (13.0.5
/// has no FCLK or SOCCLK setters) and refuses `profile_min_mclk`.
fn apu_dpm_raphael_sets_gfx_and_vcn_only() -> TestResult {
    let mut smu = Fake::new(Generation::Raphael, raphael_table(), RAPHAEL_DPM);
    let mut dpm = ApuDpm::new(Generation::Raphael);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)).is_err()
        || smu.sent
            != [
                (M::GetEnabledSmuFeatures, 0),
                (M::GetEnabledSmuFeatures, 1),
                (M::SetHardMinGfxClk, 2200),
                (M::SetSoftMaxGfxClk, 2200),
                (M::SetHardMinVcn, 700 << 16),
                (M::SetSoftMaxVcn, 700 << 16),
                (M::SetHardMinVcn, 600),
                (M::SetSoftMaxVcn, 600),
            ]
    {
        return TestResult::Fail("13.0.5 high: GFX and VCN, VCN_DPM in the high word");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileMinMclk)) != Err(FsError::InvalidData)
        || dpm.level() != ForcedLevel::High
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("13.0.5 profile_min_mclk must be refused unsent");
    }
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileStandard)).is_err()
        || smu.sets()[..2] != [(M::SetHardMinGfxClk, 700), (M::SetSoftMaxGfxClk, 700)]
    {
        return TestResult::Fail("13.0.5 profile_standard: GFXCLK 700");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_raphael_sets_gfx_and_vcn_only
);

/// 14.0.0: FCLK levels run upwards, VCLK is not shifted, and
/// `smu_v14_0_0_set_soft_freq_limited_range` answers only its last
/// message, so a refused hard minimum with an accepted soft maximum keeps
/// the level.
fn apu_dpm_strix_follows_smu_v14_0_0() -> TestResult {
    let mut smu = Fake::new(Generation::Strix, strix_table(), PHOENIX_DPM);
    let mut dpm = ApuDpm::new(Generation::Strix);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)).is_err()
        || smu.sets()
            != [
                (M::SetHardMinGfxClk, 2900),
                (M::SetSoftMaxGfxClk, 2900),
                (M::SetHardMinFclkByFreq, 2000),
                (M::SetSoftMaxFclkByFreq, 2000),
                (M::SetHardMinSocclkByFreq, 1200),
                (M::SetSoftMaxSocclkByFreq, 1200),
                (M::SetHardMinVcn, 900),
                (M::SetSoftMaxVcn, 900),
                (M::SetHardMinVcn, 800),
                (M::SetSoftMaxVcn, 800),
            ]
    {
        return TestResult::Fail("14.0.0 high");
    }
    smu.sent.clear();
    smu.refuse = Some(M::SetHardMinGfxClk);
    if run(dpm.set_level(&mut smu, ForcedLevel::Low)).is_err()
        || dpm.level() != ForcedLevel::Low
        || smu.sets()[..4]
            != [
                (M::SetHardMinGfxClk, 600),
                (M::SetSoftMaxGfxClk, 600),
                (M::SetHardMinFclkByFreq, 800),
                (M::SetSoftMaxFclkByFreq, 800),
            ]
    {
        return TestResult::Fail("14.0.0 keeps the last message's result");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_strix_follows_smu_v14_0_0
);

/// `renoir_set_performance_level`: GFXCLK limits are asked of PMFW, no
/// feature query, MCLK takes the FCLK messages, profile_standard sends
/// the eight UMD messages, the profile_min_* results are ignored, and
/// `perf_determinism` is accepted without a message.
fn apu_dpm_renoir_follows_renoir_ppt() -> TestResult {
    let mut smu = Fake::new(Generation::Renoir, renoir_table(), 0);
    smu.gfx_range = (200, 1750);
    let mut dpm = ApuDpm::new(Generation::Renoir);
    if run(dpm.set_level(&mut smu, ForcedLevel::High)).is_err()
        || smu.sent
            != [
                (M::GetMaxGfxclkFrequency, 0),
                (M::GetMinGfxclkFrequency, 0),
                (M::SetHardMinGfxClk, 1750),
                (M::SetSoftMaxGfxClk, 1750),
                (M::SetHardMinFclkByFreq, 1600),
                (M::SetSoftMaxFclkByFreq, 1600),
                (M::SetHardMinSocclkByFreq, 900),
                (M::SetSoftMaxSocclkByFreq, 900),
            ]
    {
        return TestResult::Fail("renoir high");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileStandard)).is_err()
        || smu.sent
            != [
                (M::SetHardMinGfxClk, 700),
                (M::SetHardMinFclkByFreq, 800),
                (M::SetHardMinSocclkByFreq, 678),
                (M::SetHardMinVcn, 0x022D_01D8),
                (M::SetSoftMaxGfxClk, 700),
                (M::SetSoftMaxFclkByFreq, 800),
                (M::SetSoftMaxSocclkByFreq, 678),
                (M::SetSoftMaxVcn, 0x022D_01D8),
            ]
    {
        return TestResult::Fail("renoir profile_standard");
    }
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileMinMclk)).is_err()
        || smu.sent
            != [
                (M::SetHardMinGfxClk, 700),
                (M::SetSoftMaxGfxClk, 700),
                (M::SetHardMinFclkByFreq, 933),
                (M::SetSoftMaxFclkByFreq, 933),
                (M::SetHardMinSocclkByFreq, 678),
                (M::SetSoftMaxSocclkByFreq, 678),
            ]
    {
        return TestResult::Fail("renoir profile_min_mclk: FClocks[3]");
    }
    smu.sent.clear();
    smu.refuse = Some(M::GetMinGfxclkFrequency);
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfileMinSclk)).is_err()
        || smu.sent[..3]
            != [
                (M::GetMinGfxclkFrequency, 0),
                (M::SetHardMinGfxClk, 700),
                (M::SetSoftMaxGfxClk, 700),
            ]
    {
        return TestResult::Fail("renoir profile_min_sclk keeps 700 when PMFW refuses");
    }
    smu.refuse = None;
    smu.sent.clear();
    if run(dpm.set_level(&mut smu, ForcedLevel::ProfilePeak)).is_err()
        || smu.sent
            != [
                (M::GetMaxGfxclkFrequency, 0),
                (M::SetHardMinGfxClk, 1750),
                (M::SetSoftMaxGfxClk, 1750),
                (M::SetHardMinFclkByFreq, 1600),
                (M::SetSoftMaxFclkByFreq, 1600),
            ]
    {
        return TestResult::Fail("renoir profile_peak: GFXCLK then UCLK maxima");
    }
    smu.sent.clear();
    let mut fresh = ApuDpm::new(Generation::Renoir);
    if run(fresh.set_level(&mut smu, ForcedLevel::PerfDeterminism)).is_err()
        || fresh.level() != ForcedLevel::PerfDeterminism
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("renoir accepts perf_determinism without a message");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_dpm_renoir_follows_renoir_ppt
);

/// `*_emit_clk_levels` through `amdgpu_get_pp_dpm_clock`.
fn apu_pp_dpm_text_matches_emit_clk_levels() -> TestResult {
    // 13.0.4: FCLK asked of PMFW and listed lowest first; MCLK from the
    // metrics; SCLK from the table's defaults until a level sets them.
    let mut smu = Fake::new(Generation::Phoenix, phoenix_table(), PHOENIX_DPM);
    (smu.gfx, smu.fclk) = (1500, 1600);
    smu.clocks.memclk = 2000;
    let mut dpm = ApuDpm::new(Generation::Phoenix);
    let fclk = run(dpm.pp_dpm(&mut smu, Clock::Fclk));
    let mclk = run(dpm.pp_dpm(&mut smu, Clock::Mclk));
    let sclk = run(dpm.pp_dpm(&mut smu, Clock::Sclk));
    if fclk.as_deref() != Ok("0: 1200Mhz \n1: 1400Mhz \n2: 1600Mhz *\n3: 1800Mhz \n")
        || mclk.as_deref() != Ok("0: 1600Mhz \n1: 2000Mhz *\n2: 2400Mhz \n3: 2800Mhz \n")
        || sclk.as_deref() != Ok("0: 400Mhz \n1: 1500Mhz *\n2: 2800Mhz \n")
        || smu.sent != [(M::GetFclkFrequency, 0), (M::GetGfxclkFrequency, 0)]
    {
        return TestResult::Fail("13.0.4 fclk/mclk/sclk text");
    }
    smu.gfx = 2800;
    let high = run(dpm.set_level(&mut smu, ForcedLevel::High));
    if high.is_err()
        || run(dpm.pp_dpm(&mut smu, Clock::Sclk)).as_deref()
            != Ok("0: 2800Mhz \n1: 1100Mhz \n2: 2800Mhz *\n")
    {
        return TestResult::Fail("13.0.4 sclk follows the level's GFX range");
    }
    smu.refuse = Some(M::GetFclkFrequency);
    if run(dpm.pp_dpm(&mut smu, Clock::Fclk)) != Err(FsError::NoDevice) {
        return TestResult::Fail("a failed read is the read's error");
    }
    // 13.0.5 shows no FCLK.
    let mut smu = Fake::new(Generation::Raphael, raphael_table(), RAPHAEL_DPM);
    smu.clocks.memclk = 2000;
    let raphael = ApuDpm::new(Generation::Raphael);
    if run(raphael.pp_dpm(&mut smu, Clock::Fclk)).as_deref() != Ok("\n")
        || run(raphael.pp_dpm(&mut smu, Clock::Mclk)).as_deref()
            != Ok("0: 1600Mhz \n1: 2000Mhz *\n2: 2400Mhz \n")
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("13.0.5 fclk/mclk text");
    }
    // 14.0.0: every current clock from the metrics, FCLK upwards.
    let mut smu = Fake::new(Generation::Strix, strix_table(), PHOENIX_DPM);
    (smu.clocks.fclk, smu.clocks.gfxclk) = (Some(1400), 2900);
    let strix = ApuDpm::new(Generation::Strix);
    if run(strix.pp_dpm(&mut smu, Clock::Fclk)).as_deref()
        != Ok("0: 800Mhz \n1: 1400Mhz *\n2: 2000Mhz \n")
        || run(strix.pp_dpm(&mut smu, Clock::Sclk)).as_deref()
            != Ok("0: 600Mhz \n1: 1100Mhz \n2: 2900Mhz *\n")
        || !smu.sent.is_empty()
    {
        return TestResult::Fail("14.0.0 fclk/sclk text");
    }
    // Renoir: SCLK limits from PMFW; zero levels skipped; an unmatched
    // current clock gets its own line.
    let mut smu = Fake::new(Generation::Renoir, renoir_table(), 0);
    smu.gfx_range = (200, 1750);
    smu.clocks = Clocks {
        gfxclk: 200,
        socclk: 678,
        fclk: Some(1333),
        memclk: 1333,
        vclk: 400,
        dclk: 0,
    };
    let renoir = ApuDpm::new(Generation::Renoir);
    let soc = "0: 200Mhz \n1: 300Mhz \n2: 400Mhz \n3: 500Mhz \n\
               4: 600Mhz \n5: 700Mhz \n6: 800Mhz \n7: 900Mhz \n   678Mhz *\n";
    if run(renoir.pp_dpm(&mut smu, Clock::Sclk)).as_deref()
        != Ok("0: 200Mhz *\n1: 700Mhz \n2: 1750Mhz \n")
        || run(renoir.pp_dpm(&mut smu, Clock::Mclk)).as_deref()
            != Ok("0: 933Mhz \n1: 1067Mhz \n2: 1333Mhz *\n3: 1600Mhz \n")
        || run(renoir.pp_dpm(&mut smu, Clock::Socclk)).as_deref() != Ok(soc)
        || run(renoir.pp_dpm(&mut smu, Clock::Vclk)).as_deref() != Ok("1: 400Mhz *\n")
        || smu.sent != [(M::GetMaxGfxclkFrequency, 0), (M::GetMinGfxclkFrequency, 0)]
    {
        return TestResult::Fail("renoir sclk/mclk/socclk/vclk text");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_pp_dpm_text_matches_emit_clk_levels
);

/// `pp_dpm_clk_default_attr_update`: no `pp_dpm_vclk`/`pp_dpm_dclk` on
/// Renoir (GC 9.3.0); the UMD clocks of each `*_ppt.c`.
fn apu_pp_dpm_files_and_umd_clocks() -> TestResult {
    if pp_dpm_names(Generation::Renoir).len() != 4
        || pp_dpm_clocks(Generation::Renoir).contains(&Clock::Vclk)
    {
        return TestResult::Fail("renoir pp_dpm files");
    }
    for generation in [
        Generation::YellowCarp,
        Generation::Phoenix,
        Generation::Raphael,
        Generation::Strix,
    ] {
        let names = pp_dpm_names(generation);
        let clocks = pp_dpm_clocks(generation);
        if names.len() != 6 || clocks.iter().zip(names).any(|(c, n)| c.name() != *n) {
            return TestResult::Fail("13.x/14.0.0 pp_dpm files");
        }
    }
    let renoir = pp_dpm_names(Generation::Renoir);
    if pp_dpm_clocks(Generation::Renoir)
        .iter()
        .zip(renoir)
        .any(|(c, n)| c.name() != *n)
    {
        return TestResult::Fail("renoir names and clocks disagree");
    }
    let umd = |g: Generation| {
        [Clock::Sclk, Clock::Socclk, Clock::Fclk, Clock::Vclk].map(|c| umd_pstate(g, c))
    };
    if umd(Generation::Renoir) != [700, 678, 800, 0]
        || umd(Generation::YellowCarp) != [700, 678, 1800, 0]
        || umd(Generation::Phoenix) != [938, 938, 1875, 0]
        || umd(Generation::Raphael) != [700, 0, 0, 0]
        || umd(Generation::Strix) != [700, 678, 1800, 0]
        || RENOIR_UMD_PSTATE_VCNCLK != 0x022D_01D8
    {
        return TestResult::Fail("UMD pstate clocks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dpm_level_apu",
    apu_pp_dpm_files_and_umd_clocks
);
