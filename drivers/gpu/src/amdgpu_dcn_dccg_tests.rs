// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

struct Fake {
    values: Vec<u32>,
    writes: Vec<(u64, u32)>,
    gone: bool,
    acknowledge: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            values: vec![0; LAST_REG as usize + 1],
            writes: Vec::new(),
            gone: false,
            acknowledge: false,
        }
    }
}
impl Io for Fake {
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model acknowledges synchronously in write(), so the first
        // poll after the divider write already reads done; sixteen polls
        // is pure margin, and an unacknowledged divider reaches its
        // Timeout by count instead of burning the 100 ms deadline under
        // the spin executor (#879).
        Some(16)
    }
    fn read(&mut self, reg: u64) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        self.values[reg as usize]
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.writes.push((reg, value));
        self.values[reg as usize] = value;
        if self.acknowledge && reg == 0x64 {
            self.values[reg as usize] = (value & !0x7f00) | (value & 0x7f) << 8 | 0x180000;
        }
    }
}
fn dccg() -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        reference_dppclk_khz: 0,
        profile: Profile::Dcn314,
    }
}
fn dccg35_requires_root_ramp_and_selects_separate_dto_source() -> TestResult {
    let mut d = dccg();
    d.profile = Profile::Dcn35;
    d.reference_dppclk_khz = 600_000;
    assert_eq!(d.dpp_dto(2, 300_000), Err(Error::Invalid));
    assert!(d.io.writes.is_empty());
    // Adjacent pipe selectors, gate controls and legacy DB fields survive.
    d.io.values[0xa8] = 1;
    d.io.values[0xa9] = 1;
    d.io.values[0xb6] = 0x2222;
    narf_scheduler::block_on_spin(d.prepare_dpp(2)).unwrap();
    d.dpp_dto(2, 300_000).unwrap();
    assert_eq!(
        d.io.writes,
        [
            (0xa9, 5),
            (0xa8, 0x41),
            (0x9b, 0x00ff00ff),
            (0x9b, 0x00ff0080)
        ]
    );
    assert_eq!(d.io.values[0xb6], 0x2222);
    d.io.writes.clear();
    d.dpp_dto(2, 0).unwrap();
    assert_eq!(d.io.writes, [(0xa8, 1), (0x9b, 0x10000)]);
    assert_eq!(d.io.values[0xa9], 5);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg35_requires_root_ramp_and_selects_separate_dto_source
);

fn dccg35_rejects_invalid_pipe_ratio_and_removed_bank() -> TestResult {
    let mut d = dccg();
    d.profile = Profile::Dcn35;
    d.reference_dppclk_khz = 600_000;
    narf_scheduler::block_on_spin(d.prepare_dpp(3)).unwrap();
    d.io.writes.clear();
    assert_eq!(d.dpp_dto(3, 600_001), Err(Error::Invalid));
    assert_eq!(d.dpp_dto(4, 300_000), Err(Error::Invalid));
    assert_eq!(
        narf_scheduler::block_on_spin(d.prepare_dpp(4)),
        Err(Error::Invalid)
    );
    assert!(d.io.writes.is_empty());
    d.io.gone = true;
    assert_eq!(
        narf_scheduler::block_on_spin(d.prepare_dpp(3)),
        Err(Error::DeviceGone)
    );
    assert_eq!(d.dpp_dto(3, 300_000), Err(Error::DeviceGone));
    assert!(d.io.writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg35_rejects_invalid_pipe_ratio_and_removed_bank
);

fn dccg_renoir_and_rembrandt_keep_legacy_dto_enable_fields() -> TestResult {
    for profile in [Profile::Dcn21, Profile::Dcn312] {
        let mut d = dccg();
        d.profile = profile;
        d.reference_dppclk_khz = 600_000;
        narf_scheduler::block_on_spin(d.prepare_dpp(1)).unwrap();
        assert!(d.io.writes.is_empty());
        d.dpp_dto(1, 300_000).unwrap();
        assert_eq!(d.io.writes, [(0x9a, 0x00ff0080), (0xb6, 0x10)]);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_renoir_and_rembrandt_keep_legacy_dto_enable_fields
);
fn dccg_navi22_has_six_dtos_and_no_phoenix_pixel_mux() -> TestResult {
    let mut dccg = dccg();
    dccg.profile = Profile::Navi22;
    dccg.reference_dppclk_khz = 600_000;
    dccg.dpp_dto(5, 300_000).unwrap();
    if dccg.io.values[0x9e] != 0x00ff0080 || dccg.io.values[0xb6] & 0x300000 != 0x100000 {
        return TestResult::Fail("DCN30 sixth DPP DTO");
    }
    let count = dccg.io.writes.len();
    if dccg.set_pixel_rate_div(0, Divider::By1, Divider::By4) != Err(Error::Unsupported)
        || dccg.set_dp_stream_clock(0, 0, StreamClock::Dtbclk) != Err(Error::Unsupported)
        || dccg.dpp_dto(6, 300_000) != Err(Error::Invalid)
        || dccg.io.writes.len() != count
    {
        return TestResult::Fail("Phoenix mux used on DCN30");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_navi22_has_six_dtos_and_no_phoenix_pixel_mux
);
fn dccg_pixel_rate_dividers_are_per_otg_three_bit_fields() -> TestResult {
    let mut dccg = dccg();
    // DisplayPort 8b/10b, one pixel per container, no ODM: divide by 1 then 4.
    // The divide-by-four code is 3, not 4.
    if dccg
        .set_pixel_rate_div(0, Divider::By1, Divider::By4)
        .is_err()
    {
        return TestResult::Fail("OTG0 divider rejected");
    }
    if dccg.io.values[OTG_PIXEL_RATE_DIV as usize] != 0b110 {
        return TestResult::Fail("OTG0 divider encoding");
    }
    // Each OTG owns three bits, so programming one must not disturb another.
    if dccg
        .set_pixel_rate_div(2, Divider::By1, Divider::By2)
        .is_err()
    {
        return TestResult::Fail("OTG2 divider rejected");
    }
    if dccg.io.values[OTG_PIXEL_RATE_DIV as usize] != 0b010_000_110 {
        return TestResult::Fail("OTG2 divider disturbed another OTG");
    }
    if dccg
        .set_pixel_rate_div(INSTANCES, Divider::By1, Divider::By4)
        .is_ok()
    {
        return TestResult::Fail("out-of-range OTG accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_pixel_rate_dividers_are_per_otg_three_bit_fields
);

fn dccg_dpp_divider_rounds_up_against_the_global_clock() -> TestResult {
    let mut dccg = dccg();
    // Without a reference clock there is nothing to divide, so the pipe is
    // parked rather than left on a stale ratio.
    if dccg.dpp_dto(0, 600_000).is_err() {
        return TestResult::Fail("unreferenced pipe not parked");
    }
    if dccg.io.values[DPPCLK_DTO_CTRL as usize] & 1 != 0 {
        return TestResult::Fail("pipe enabled without a reference clock");
    }
    dccg.reference_dppclk_khz = 600_000;
    // A pipe at the full global clock takes the whole modulo.
    if dccg.dpp_dto(1, 600_000).is_err() {
        return TestResult::Fail("full-rate pipe rejected");
    }
    if dccg.io.values[(DPPCLK0_DTO_PARAM + 1) as usize] != 0xff | 0xff << 16 {
        return TestResult::Fail("full-rate phase/modulo");
    }
    // Enable and double-buffer bits are four apart, per pipe.
    if dccg.io.values[DPPCLK_DTO_CTRL as usize] != 1 << 4 {
        return TestResult::Fail("pipe enable bit");
    }
    // Half rate rounds up: ceil(255 * 300000 / 600000) = 128, not 127.
    if dccg.dpp_dto(1, 300_000).is_err() {
        return TestResult::Fail("half-rate pipe rejected");
    }
    if dccg.io.values[(DPPCLK0_DTO_PARAM + 1) as usize] & 0xffff != 128 {
        return TestResult::Fail("divider rounded down and starved the pipe");
    }
    // A pipe cannot be asked for more than the global clock provides.
    if dccg.dpp_dto(1, 700_000).is_ok() {
        return TestResult::Fail("pipe above the global clock accepted");
    }
    // Requesting zero parks the pipe.
    if dccg.dpp_dto(1, 0).is_err() || dccg.io.values[DPPCLK_DTO_CTRL as usize] & 1 << 4 != 0 {
        return TestResult::Fail("zero request did not park the pipe");
    }
    if dccg.dpp_dto(INSTANCES, 600_000).is_ok() {
        return TestResult::Fail("out-of-range pipe accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_dpp_divider_rounds_up_against_the_global_clock
);

fn dccg_stream_clock_and_dentist_resync() -> TestResult {
    let mut dccg = dccg();
    // DPIA 2 fed from OTG 1, the case that distinguishes a correct source
    // select from an enable alone.
    if dccg.set_dp_stream_clock(2, 1, StreamClock::Dtbclk).is_err() {
        return TestResult::Fail("DPIA stream clock rejected");
    }
    // Four bits per DPIA; the enable sits above the three source-select bits,
    // and the select carries the OTG instance. Literal so that a wrong field
    // layout fails rather than being restated.
    if dccg.io.values[DPSTREAMCLK_CNTL as usize] != 0x0900 {
        return TestResult::Fail("DPIA stream clock must select its own OTG, not OTG 0");
    }
    // The OTG's DTBCLK_P mux has to be pointed at DTBCLK0 first, and source
    // select 2 is DTBCLK0 — zero would leave it on DPREFCLK. Three bits per
    // OTG, so OTG 1 occupies bits 5:3: select 2, enable set.
    if dccg.io.values[DTBCLK_P_CNTL as usize] != 0x0030 {
        return TestResult::Fail("DTBCLK_P mux not pointed at DTBCLK0 for the OTG");
    }
    if dccg
        .set_dp_stream_clock(2, 1, StreamClock::Disabled)
        .is_err()
        || dccg.io.values[DPSTREAMCLK_CNTL as usize] != 0
        || dccg.io.values[DTBCLK_P_CNTL as usize] != 0
    {
        return TestResult::Fail("DPIA stream clock not parked");
    }
    if dccg
        .set_dp_stream_clock(INSTANCES, 0, StreamClock::Dtbclk)
        .is_ok()
    {
        return TestResult::Fail("out-of-range DPIA accepted");
    }
    if dccg
        .set_dp_stream_clock(0, INSTANCES, StreamClock::Dtbclk)
        .is_ok()
    {
        return TestResult::Fail("out-of-range OTG accepted");
    }
    // A resync copies the divider DENTIST is really running into the request
    // field, so the DIO FIFOs restart against the live divider.
    dccg.io.values[DENTIST_DISPCLK_CNTL as usize] = 0x20 | 0x35 << 8;
    if dccg.resync_dio_fifo().is_err() {
        return TestResult::Fail("resync rejected");
    }
    if dccg.dispclk_dividers() != Ok((0x35, 0x35)) {
        return TestResult::Fail("resync did not adopt the live divider");
    }
    // A vanished device must not read as a divider of all ones.
    dccg.io.gone = true;
    if dccg.dispclk_dividers() != Err(Error::DeviceGone) {
        return TestResult::Fail("vanished device accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dcn-dccg", dccg_stream_clock_and_dentist_resync);

fn dccg_single_pipe_consumer_tracks_the_global_clock() -> TestResult {
    let mut device = dccg();
    // The clock manager's divider callback must adopt the new global clock as
    // its reference, not divide against whatever was there before, which is
    // exactly what SinglePipe::dpp_dto does for the owned pipe.
    device.reference_dppclk_khz = 500_000;
    if device.dpp_dto(3, 500_000).is_err() {
        return TestResult::Fail("consumer divider rejected");
    }
    if device.reference_dppclk_khz != 500_000 {
        return TestResult::Fail("reference clock not adopted");
    }
    if device.io.values[DPPCLK_DTO_CTRL as usize] != 1 << 12 {
        return TestResult::Fail("consumer enabled the wrong pipe");
    }
    if device.io.values[(DPPCLK0_DTO_PARAM + 3) as usize] & 0xffff != 0xff {
        return TestResult::Fail("consumer did not run the pipe at full rate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_single_pipe_consumer_tracks_the_global_clock
);

fn dccg_navi22_dentist_waits_for_both_clock_changes() -> TestResult {
    let mut e = dccg();
    if narf_scheduler::block_on_spin(e.dentist(0x51, 0x52)) != Err(Error::Unsupported) {
        return TestResult::Fail("Navi22 DENTIST used on Phoenix");
    }
    e.profile = Profile::Navi22;
    e.io.acknowledge = true;
    narf_scheduler::block_on_spin(e.dentist(0x51, 0x52)).unwrap();
    if e.io.writes != [(0x64, 0x51), (0x64, 0x52185151)] {
        return TestResult::Fail("DISP completion not observed before DPP request");
    }
    let n = e.io.writes.len();
    if narf_scheduler::block_on_spin(e.dentist(7, 0x52)) != Err(Error::Invalid)
        || e.io.writes.len() != n
    {
        return TestResult::Fail("invalid DENTIST id written");
    }
    e.io.acknowledge = false;
    e.io.values[0x64] = 0;
    if narf_scheduler::block_on_spin(e.dentist(0x51, 0x52)) != Err(Error::Timeout)
        || e.io.writes.len() != n + 1
    {
        return TestResult::Fail("stalled DISP change advanced to DPP");
    }
    e.authority.revoke();
    let n = e.io.writes.len();
    if narf_scheduler::block_on_spin(e.dentist(0x51, 0x52)) != Err(Error::Revoked)
        || e.io.writes.len() != n
    {
        return TestResult::Fail("revoked DENTIST write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_navi22_dentist_waits_for_both_clock_changes
);

/// DCN 3.1.5 (`dccg31_funcs`): the DPP DTOs are DCN 3.1.4's registers
/// (`dcn_3_1_5_offset.h` regDPPCLK0_DTO_PARAM 0x0099, regDPPCLK_DTO_CTRL
/// 0x00b6), four of them; the K1/K2 dividers, DTBCLK_P mux, DPIA stream clock
/// and DIO FIFO resync are dccg314's and are refused without a write.
fn dccg_dcn315_keeps_dpp_dtos_and_refuses_dccg314_only_operations() -> TestResult {
    let mut dccg = dccg();
    dccg.profile = Profile::Dcn315;
    dccg.reference_dppclk_khz = 600_000;
    if dccg.dpp_dto(3, 300_000).is_err()
        || dccg.io.values[0x9c] != 128 | 0xff << 16
        || dccg.io.values[0xb6] & 0x3000 != 0x1000
    {
        return TestResult::Fail("DCN 3.1.5 fourth DPP DTO");
    }
    if dccg.dpp_dto(4, 300_000) != Err(Error::Invalid) {
        return TestResult::Fail("DCN 3.1.5 has four DPPs");
    }
    let count = dccg.io.writes.len();
    if dccg.set_pixel_rate_div(0, Divider::By1, Divider::By4) != Err(Error::Unsupported)
        || dccg.set_dtbclk_p_src(0, StreamClock::Dtbclk) != Err(Error::Unsupported)
        || dccg.set_dp_stream_clock(0, 0, StreamClock::Dtbclk) != Err(Error::Unsupported)
        || dccg.resync_dio_fifo() != Err(Error::Unsupported)
        || dccg.io.writes.len() != count
    {
        return TestResult::Fail("a dccg314-only operation ran on DCN 3.1.5");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_dcn315_keeps_dpp_dtos_and_refuses_dccg314_only_operations
);

/// `dcn31_program_pix_clk` for DP 8b/10b on DCN 3.1.4 and 3.1.5: phase and
/// modulo first, then DP_DTO0_ENABLE with PIPE0_DTO_SRC_SEL = 1. OTG2's DTO is
/// regOTG2_PIXEL_RATE_CNTL 0x0088 / DP_DTO2_PHASE 0x0089 / DP_DTO2_MODULO
/// 0x008a in both headers. A /1.001 rate takes the video-optimized ratio.
fn dccg_dp_dto_clocks_the_otg_from_dprefclk() -> TestResult {
    for (profile, src_mask) in [(Profile::Dcn314, 0x3000u32), (Profile::Dcn315, 0x1000)] {
        let mut dccg = dccg();
        dccg.profile = profile;
        // A stale source select from the boot firmware, and on DCN 3.1.5 a
        // neighbouring bit that is not part of the field.
        dccg.io.values[0x88] = 0x2000 | 0x0800;
        if dccg.set_dp_dto(2, 148_350, 600_000).is_err() {
            return TestResult::Fail("DP DTO rejected");
        }
        if dccg.io.values[0x89] != 148_500 * 1000 || dccg.io.values[0x8a] != 600_000 * 1001 {
            return TestResult::Fail("148.35 MHz is 148.5 MHz / 1.001 against 600 MHz");
        }
        let cntl = dccg.io.values[0x88];
        if cntl & (0x10 | src_mask) != 0x10 | 0x1000 || cntl & 0x0800 == 0 {
            return TestResult::Fail("DTO enable or source select");
        }
        if profile == Profile::Dcn315 && cntl & 0x2000 == 0 {
            return TestResult::Fail("DCN 3.1.5 clobbered a bit outside PIPE0_DTO_SRC_SEL");
        }
        // Phase and modulo land before the enable.
        let w = &dccg.io.writes;
        let (Some(phase), Some(enable)) = (
            w.iter().position(|&(r, _)| r == 0x89),
            w.iter().position(|&(r, v)| r == 0x88 && v & 0x10 != 0),
        ) else {
            return TestResult::Fail("DP DTO writes");
        };
        if phase > enable {
            return TestResult::Fail("DTO enabled before its ratio");
        }
        // An ordinary rate is Hz over Hz.
        dccg.set_dp_dto(0, 154_000, 600_000).unwrap();
        if dccg.io.values[0x81] != 154_000_000 || dccg.io.values[0x82] != 600_000_000 {
            return TestResult::Fail("plain DP DTO ratio");
        }
        // A DTO cannot run faster than its reference, nor past the pipes.
        if dccg.set_dp_dto(0, 600_001, 600_000) != Err(Error::Invalid)
            || dccg.set_dp_dto(4, 154_000, 600_000) != Err(Error::Invalid)
            || dccg.set_dp_dto(0, 0, 600_000) != Err(Error::Invalid)
        {
            return TestResult::Fail("impossible DP DTO accepted");
        }
    }
    // Navi22 programs its DTO in its own modeset.
    let mut navi = dccg();
    navi.profile = Profile::Navi22;
    if navi.set_dp_dto(0, 154_000, 730_000) != Err(Error::Unsupported) || !navi.io.writes.is_empty()
    {
        return TestResult::Fail("DCN30 DP DTO taken by the DCN 3.1.x path");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-dccg",
    dccg_dp_dto_clocks_the_otg_from_dprefclk
);

/// A panel gets back the very ratio firmware chose, whatever its units.
fn dccg_restores_a_dp_dto_as_it_was() -> TestResult {
    let mut dccg = dccg();
    if dccg.write_dp_dto(1, 0x1234_5678, 0x2345_6789).is_err()
        || (dccg.io.values[0x85], dccg.io.values[0x86]) != (0x1234_5678, 0x2345_6789)
        || dccg.io.values[0x84] & 0x1010 != 0x1010
    {
        return TestResult::Fail("the ratio or its enable");
    }
    for (otg, phase, modulo) in [(4, 1, 2), (1, 0, 2), (1, 3, 2)] {
        if dccg.write_dp_dto(otg, phase, modulo) != Err(Error::Invalid) {
            return TestResult::Fail("an impossible ratio");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dcn-dccg", dccg_restores_a_dp_dto_as_it_was);
