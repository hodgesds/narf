// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

struct Fake {
    values: Vec<u32>,
    writes: Vec<(u64, u32)>,
    busy: bool,
    gone: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            values: vec![0; (LAST_REG as usize + 1).max(0x39ee)],
            writes: Vec::new(),
            busy: false,
            gone: false,
        }
    }
}
impl Io for Fake {
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model is a plain register map: an idle generator reads idle
        // on the first poll, so sixteen polls is pure margin; a busy one
        // reaches its Timeout by count instead of burning the 100 ms
        // deadline under the spin executor (#879).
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
    }
}
fn engine(instance: u8) -> Engine<Fake> {
    let mut io = Fake::new();
    // The vertical timing generator and OTG clock start quiescent.
    io.values[OTG_CLOCK_CONTROL as usize + instance as usize * OTG_STRIDE as usize] = 0;
    Engine {
        io,
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        instance,
        state: State::Idle,
        profile: Profile::Dcn314,
        timing: None,
        drr: None,
        drr_dirty: false,
    }
}
fn timing() -> Timing {
    Timing {
        pixel_clock_khz: 148_500,
        h_active: 1920,
        h_total: 2200,
        h_front_porch: 88,
        h_sync_width: 44,
        v_active: 1080,
        v_total: 1125,
        v_front_porch: 4,
        v_sync_width: 5,
        h_sync_positive: true,
        v_sync_positive: true,
    }
}
fn sync() -> GlobalSync {
    GlobalSync {
        v_startup_lines: 9,
        v_update_offset_pix: 550,
        v_update_width_pix: 247,
        v_ready_offset_pix: 328,
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn otg_navi22_uses_dcn30_sync_fields_and_disable_point() -> TestResult {
    let mut otg = engine(0);
    otg.profile = Profile::Navi22;
    otg.instance = 5;
    otg.io.values.resize(0x1e0a, 0);
    otg.program_timing(&timing(), &sync()).unwrap();
    // Literal DCN30 instance-5 register ids and field encodings from Linux.
    for (reg, value) in [
        (0x1daa, 2199),
        (0x1daf, 1124),
        (0x1e07, 9),
        (0x1e08, 550 | 247 << 16),
        (0x1e09, 328),
        (0x1b1b, 0x00fff500),
    ] {
        if otg.io.values[reg] != value {
            return TestResult::Fail("DCN30 OTG layout");
        }
    }
    otg.enable().unwrap();
    if otg.io.values[0x052d] != (1121 << 16) | (1 << 31) || otg.io.values[0x1dc1] & 0x301 != 0x301 {
        return TestResult::Fail("DCN30 VTG or disable point");
    }
    run(otg.disable()).unwrap();
    if otg.io.values[0x052d] & (1 << 31) != 0
        || otg.io.values[0x1dc1] & 0x301 != 0x300
        || otg.io.values[0x1b1b] != 0x00fff500
    {
        return TestResult::Fail("DCN30 disable cut live ODM routing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_navi22_uses_dcn30_sync_fields_and_disable_point
);

fn otg_timing_counters_hold_one_less_than_the_total() -> TestResult {
    let mut otg = engine(0);
    if otg.program_timing(&timing(), &sync()).is_err() {
        return TestResult::Fail("1080p timing rejected");
    }
    let v = &otg.io.values;
    // Counters hold total - 1.
    if v[OTG_H_TOTAL as usize] != 2199 || v[OTG_V_TOTAL as usize] != 1124 {
        return TestResult::Fail("totals");
    }
    // With V_TOTAL_CONTROL off, min and max must match or a variable-refresh
    // range left by firmware would retime the stream.
    if v[OTG_V_TOTAL_MIN as usize] != 1124 || v[OTG_V_TOTAL_MAX as usize] != 1124 {
        return TestResult::Fail("V_TOTAL min/max not pinned");
    }
    // Blank starts after active plus front porch and ends an active later.
    if v[OTG_H_BLANK_START_END as usize] != 2112 | 192 << 16 {
        return TestResult::Fail("horizontal blank");
    }
    if v[OTG_V_BLANK_START_END as usize] != 1121 | 41 << 16 {
        return TestResult::Fail("vertical blank");
    }
    // Sync starts at zero and runs for its width.
    if v[OTG_H_SYNC_A as usize] != 44 << 16 || v[OTG_V_SYNC_A as usize] != 5 << 16 {
        return TestResult::Fail("sync position");
    }
    // The polarity field means negative, so a positive mode programs zero.
    if v[OTG_H_SYNC_A_CNTL as usize] & 1 != 0 || v[OTG_V_SYNC_A_CNTL as usize] & 1 != 0 {
        return TestResult::Fail("sync polarity inverted");
    }
    let mut negative = timing();
    negative.h_sync_positive = false;
    negative.v_sync_positive = false;
    let mut otg = engine(0);
    otg.program_timing(&negative, &sync()).unwrap();
    if otg.io.values[OTG_H_SYNC_A_CNTL as usize] & 1 != 1
        || otg.io.values[OTG_V_SYNC_A_CNTL as usize] & 1 != 1
    {
        return TestResult::Fail("negative polarity not programmed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_timing_counters_hold_one_less_than_the_total
);

fn otg_single_segment_and_global_sync() -> TestResult {
    let mut otg = engine(2);
    if otg.program_timing(&timing(), &sync()).is_err() {
        return TestResult::Fail("timing rejected");
    }
    let odm = |reg: u64| reg + 2 * ODM_STRIDE;
    let otg_reg = |reg: u64| reg + 2 * OTG_STRIDE;
    // One OPP segment feeds this OTG; the other three are parked.
    if otg.io.values[odm(OPTC_DATA_SOURCE_SELECT) as usize]
        != 2 << 16 | SEGMENT_PARKED << 20 | SEGMENT_PARKED << 24 | SEGMENT_PARKED << 28
    {
        return TestResult::Fail("segment source select");
    }
    // No ODM combine means no horizontal timing division and no memory split.
    if otg.io.values[otg_reg(OTG_H_TIMING_CNTL) as usize] & 3 != 0
        || otg.io.values[odm(OPTC_MEMORY_CONFIG) as usize] != 0
    {
        return TestResult::Fail("ODM bypass");
    }
    if otg.io.values[odm(OPTC_WIDTH_CONTROL) as usize] & 0x1fff != 1920 {
        return TestResult::Fail("segment width");
    }
    // DisplayPort counts from the blank's first line, with no field number.
    if otg.io.values[otg_reg(OTG_CONTROL) as usize] & (1 << 12 | 1 << 13) != 1 << 12 {
        return TestResult::Fail("start point or field number");
    }
    // Global sync, with the VUPDATE width in the upper half.
    if otg.io.values[otg_reg(OTG_VSTARTUP_PARAM) as usize] != 9
        || otg.io.values[otg_reg(OTG_VUPDATE_PARAM) as usize] != 550 | 247 << 16
        || otg.io.values[otg_reg(OTG_VREADY_PARAM) as usize] != 328
    {
        return TestResult::Fail("global sync");
    }
    // A zero VStartup would never give the detile buffer time to prefetch.
    if otg
        .program_global_sync(&GlobalSync {
            v_startup_lines: 0,
            ..sync()
        })
        .is_ok()
    {
        return TestResult::Fail("zero VStartup accepted");
    }
    // VSTARTUP is ten bits and the VUPDATE width ten; neither may wrap.
    for bad in [
        GlobalSync {
            v_startup_lines: 1024,
            ..sync()
        },
        GlobalSync {
            v_update_width_pix: 1024,
            ..sync()
        },
        GlobalSync {
            v_ready_offset_pix: 1 << 16,
            ..sync()
        },
    ] {
        if otg.program_global_sync(&bad).is_ok() {
            return TestResult::Fail("global sync field overflow accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dcn-otg", otg_single_segment_and_global_sync);

fn otg_enable_sequences_vtg_before_master() -> TestResult {
    let mut otg = engine(1);
    // Enabling before a mode is programmed would start an undefined timing.
    if otg.enable().is_ok() {
        return TestResult::Fail("enabled an unprogrammed generator");
    }
    otg.program_timing(&timing(), &sync()).unwrap();
    otg.io.writes.clear();
    if otg.enable().is_err() {
        return TestResult::Fail("enable rejected");
    }
    if otg.state != State::Running {
        return TestResult::Fail("state after enable");
    }
    // The vertical timing generator must come up before the master enable.
    let vtg = VTG_CONTROL + 1;
    let control = OTG_CONTROL + OTG_STRIDE;
    let vtg_at = otg.io.writes.iter().position(|(r, _)| *r == vtg);
    let master_at = otg
        .io
        .writes
        .iter()
        .position(|(r, v)| *r == control && v & 1 != 0);
    if vtg_at.is_none() || master_at.is_none() || vtg_at >= master_at {
        return TestResult::Fail("master enable preceded the timing generator");
    }
    // The request stays disabled until the first line of the blank.
    if otg.io.values[control as usize] & 0x301 != 2 << 8 | 1 {
        return TestResult::Fail("disable point or master enable");
    }
    // Retiming a running generator would tear.
    if otg.program_timing(&timing(), &sync()) != Err(Error::Busy) {
        return TestResult::Fail("retimed a running generator");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_enable_sequences_vtg_before_master
);

fn otg_disable_parks_segments_and_waits_for_idle() -> TestResult {
    let mut otg = engine(0);
    otg.program_timing(&timing(), &sync()).unwrap();
    otg.enable().unwrap();
    if run(otg.disable()).is_err() {
        return TestResult::Fail("disable rejected");
    }
    if otg.state != State::Idle {
        return TestResult::Fail("state after disable");
    }
    // Every segment parked, the master enable dropped and the timing generator
    // stopped.
    if otg.io.values[OPTC_DATA_SOURCE_SELECT as usize]
        != SEGMENT_PARKED << 16 | SEGMENT_PARKED << 20 | SEGMENT_PARKED << 24 | SEGMENT_PARKED << 28
    {
        return TestResult::Fail("segments not parked");
    }
    if otg.io.values[OTG_CONTROL as usize] & 1 != 0
        || otg.io.values[VTG_CONTROL as usize] & 1 << 31 != 0
    {
        return TestResult::Fail("generator left running");
    }
    // A generator that never reports idle must time out, not be called stopped.
    let mut stuck = engine(0);
    stuck.program_timing(&timing(), &sync()).unwrap();
    stuck.enable().unwrap();
    stuck.io.values[OTG_CLOCK_CONTROL as usize] = 1 << 16;
    stuck.io.busy = true;
    if run(stuck.disable()) != Err(Error::Timeout) {
        return TestResult::Fail("busy generator reported as stopped");
    }
    if stuck.state == State::Idle {
        return TestResult::Fail("busy generator marked idle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_disable_parks_segments_and_waits_for_idle
);

fn otg_tmds_timing_counts_from_start_point_zero() -> TestResult {
    let mut otg = engine(0);
    otg.profile = Profile::Navi22;
    otg.io.values.resize(0x1e0a, 0);
    if otg.program_tmds_timing(&timing(), &sync()).is_err()
        || otg.io.values[OTG_CONTROL as usize] & (1 << 12 | 1 << 13) != 0
        || otg.state != State::Programmed
    {
        return TestResult::Fail("HDMI start point");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_tmds_timing_counts_from_start_point_zero
);

fn otg_vtg_parameters_follow_blank_and_prefetch_start() -> TestResult {
    for profile in [Profile::Navi22, Profile::Dcn314] {
        for instance in [0, 5] {
            // 1080p: v_init = 1125 - 4 = 1121; blank_end = 41.
            // FP2 = max(0, vstartup - blank_end - 1), including the
            // zero boundary and a prefetch start before VSYNC.
            for (startup, fp2) in [(9, 0), (42, 0), (59, 17)] {
                let mut otg = engine(0);
                otg.profile = profile;
                otg.instance = instance;
                otg.io.values.resize(0x1e0a, 0);
                let vtg = otg.otg_vtg() as usize;
                // Poison both fields; bit 15 is outside the Linux update.
                otg.io.values[vtg] = 0x7fff_ffff;
                let mut sync = sync();
                sync.v_startup_lines = startup;
                if otg.program_tmds_timing(&timing(), &sync).is_err() {
                    return TestResult::Fail("VTG timing rejected");
                }
                let expected = (1121 << 16) | fp2 | (1 << 15);
                if otg.io.values[vtg] != expected {
                    return TestResult::Fail(
                        "VTG VCOUNT_INIT / FP2 inherited instead of programmed",
                    );
                }
                if otg.enable().is_err() || otg.io.values[vtg] != expected | (1 << 31) {
                    return TestResult::Fail("VTG parameters lost when enabling");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_vtg_parameters_follow_blank_and_prefetch_start
);

fn otg_progressive_timing_clears_inherited_interlace() -> TestResult {
    for profile in [Profile::Navi22, Profile::Dcn314] {
        let mut otg = engine(0);
        otg.profile = profile;
        // OTG0_OTG_INTERLACE_CONTROL, common offset on both profiles.
        otg.io.values[0x1b44] = 0x0003_0001;
        if otg.program_tmds_timing(&timing(), &sync()).is_err()
            || otg.io.values[0x1b44] != 0x0003_0000
        {
            return TestResult::Fail("progressive timing inherited interlace enable");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_progressive_timing_clears_inherited_interlace
);

fn dcn30_otg_new_fixed_timing_retires_inherited_drr_triggers() -> TestResult {
    let mut e = engine(0);
    e.profile = Profile::Navi22;
    // Firmware can leave min/max/MID event selection and manual-trigger
    // routing live even though this new owner initially wants fixed refresh.
    e.io.values[0x1b33] = 0xffff_ffbf;
    e.io.values[0x1b32] = 0x1234;
    e.io.values[0x1b39] = 0x1234;
    e.io.values[0x1b82] = 0x0002_0800;
    if e.program_timing(&timing(), &sync()).is_err()
        || e.io.values[0x1b33] & 0xffff_ff9f != 0
        || e.io.values[0x1b32] != 0
        || e.io.values[0x1b39] != 0
        || e.io.values[0x1b82] & 0x800 != 0
    {
        return TestResult::Fail("fixed timing inherited DRR event, MID or TRIGA state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    dcn30_otg_new_fixed_timing_retires_inherited_drr_triggers
);

fn dcn30_otg_drr_bounds_manual_trigger_and_fixed_restore() -> TestResult {
    use crate::amdgpu_freesync::Drr;
    let mut e = engine(1);
    e.profile = Profile::Navi22;
    if e.program_timing(&timing(), &sync()).is_err() {
        return TestResult::Fail("DRR timing setup");
    }
    e.state = State::Running;
    let base = OTG_STRIDE as usize;
    e.io.values[base + 0x1b82] = 0x0100_0400;
    let bounds = Drr {
        v_total_min: 1125,
        v_total_max: 1688,
    };
    let start = e.io.writes.len();
    if e.configure_dcn30_drr(Some(bounds)) != Ok(Some(bounds))
        || e.io.values[base + 0x1b31] != 1687
        || e.io.values[base + 0x1b30] != 1124
        || e.io.values[base + 0x1b33] & 0xffff_ff9f != 0x0002_0003
        || e.io.values[base + 0x1b39] != 0x8001_0035
        || e.io.values[base + 0x1b82] & 0xd1ff_ffff != 0x0002_0800
        || e.io.writes[start].0 != 0x1bb1
        || e.io.writes[start + 1].0 != 0x1bb0
    {
        return TestResult::Fail(
            "DRR totals, TRIGA routing, static-screen state or register order",
        );
    }
    let writes = e.io.writes.len();
    if e.configure_dcn30_drr(Some(bounds)).is_err() || e.io.writes.len() != writes {
        return TestResult::Fail("unchanged DRR reprogrammed");
    }
    for bad in [
        Drr {
            v_total_min: 1124,
            ..bounds
        },
        Drr {
            v_total_min: 1689,
            ..bounds
        },
        Drr {
            v_total_max: 32768,
            ..bounds
        },
    ] {
        if e.configure_dcn30_drr(Some(bad)) != Err(Error::Invalid) || e.io.writes.len() != writes {
            return TestResult::Fail("invalid DRR wrote hardware");
        }
    }
    if e.configure_dcn30_drr(None) != Ok(None)
        || e.io.values[base + 0x1b31] != 1124
        || e.io.values[base + 0x1b33] & 0xffff_ff9f != 0
        || e.io.values[base + 0x1b39] != 0
        || e.io.values[base + 0x1b82] & 0xd1ff_ffff != 0x0100_0400
    {
        return TestResult::Fail("fixed refresh did not restore totals and static-screen state");
    }
    e.profile = Profile::Dcn314;
    let writes = e.io.writes.len();
    if e.configure_dcn30_drr(Some(bounds)) != Err(Error::Unsupported) || e.io.writes.len() != writes
    {
        return TestResult::Fail("DRR used an unverified register layout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    dcn30_otg_drr_bounds_manual_trigger_and_fixed_restore
);

/// DCN30 LFC end to end, mirroring the DCN401 BTR apply: a 48-144 Hz
/// range on a 144 Hz mode admits DRR bounds 1497..4491, admits BTR, a
/// 100 ms render engages insertion (seven 14285 us frames, first repeat
/// total 3079 lines), the seven VUPDATEs run the insertion out and the
/// admitted range resumes, and a fast render disengages BTR.
fn dcn30_otg_lfc_engages_inserts_and_disengages() -> TestResult {
    use crate::amdgpu_freesync::{drr, Drr, LfcConfig, VrrRange};
    let t = Timing {
        pixel_clock_khz: 586_322,
        h_active: 2560,
        h_total: 2720,
        h_front_porch: 48,
        h_sync_width: 32,
        v_active: 1440,
        v_total: 1497,
        v_front_porch: 3,
        v_sync_width: 5,
        h_sync_positive: true,
        v_sync_positive: false,
    };
    let range = VrrRange {
        min_hz: 48,
        max_hz: 144,
    };
    let bounds = drr(&t, range).unwrap();
    if bounds
        != (Drr {
            v_total_min: 1497,
            v_total_max: 4491,
        })
    {
        return TestResult::Fail("DRR bounds for 48-144 Hz on a 144 Hz mode");
    }
    let config = LfcConfig::new(&t, range).unwrap();
    if config.base() != bounds {
        return TestResult::Fail("LFC base is not the admitted DRR bounds");
    }
    let mut e = engine(1);
    e.profile = Profile::Navi22;
    if e.program_timing(&t, &sync()).is_err() {
        return TestResult::Fail("DRR timing setup");
    }
    e.state = State::Running;
    let base = OTG_STRIDE as usize;
    // No DRR yet: BTR has nothing to insert into.
    if e.configure_dcn30_lfc(Some(config)) != Err(Error::Busy) {
        return TestResult::Fail("LFC admitted without DRR");
    }
    if e.configure_dcn30_drr(Some(bounds)) != Ok(Some(bounds)) {
        return TestResult::Fail("DRR setup");
    }
    // A config for other bounds is refused without writes. The other
    // range still holds the 144 Hz mode (a range that does not has no LFC
    // config at all: mod_freesync_build_vrr_params leaves it inactive).
    let writes = e.io.writes.len();
    let Some(other) = LfcConfig::new(
        &t,
        VrrRange {
            min_hz: 60,
            max_hz: 144,
        },
    )
    .filter(|other| other.base() != bounds) else {
        return TestResult::Fail("no LFC config for a 60-144 Hz range on a 144 Hz mode");
    };
    if e.configure_dcn30_lfc(Some(other)) != Err(Error::Invalid) || e.io.writes.len() != writes {
        return TestResult::Fail("LFC admitted for foreign bounds");
    }
    if e.configure_dcn30_lfc(Some(config)).is_err() || !e.dcn30_lfc_active() {
        return TestResult::Fail("LFC admission");
    }
    let writes = e.io.writes.len();
    if e.configure_dcn30_lfc(Some(config)).is_err() || e.io.writes.len() != writes {
        return TestResult::Fail("unchanged LFC reprogrammed");
    }
    // Frame 0 was snapshotted at admission; one VUPDATE, then a first
    // flip at t=0 records the render clock without engaging.
    e.io.values[base + 0x1b4c] = 1;
    if e.dcn30_lfc_preflip(0, false).is_err()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("first preflip changed the totals");
    }
    // A 100 ms render engages BTR (seven 14285 us frames); entering BTR
    // waits for the next VUPDATE, so the totals stay admitted for now.
    e.io.values[base + 0x1b4c] = 2;
    if e.dcn30_lfc_preflip(100_000, false).is_err()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("BTR engage changed the totals early");
    }
    // The first VUPDATE repeats one 14285 us frame (3079 lines, DP floor).
    let repeat = config.total_from_duration(14_285, false).unwrap();
    if repeat != 3079 {
        return TestResult::Fail("BTR repeat total for a 14285 us frame");
    }
    e.io.values[base + 0x1b4c] = 3;
    if e.dcn30_lfc_progress(false).is_err()
        || e.io.values[base + 0x1b31] != repeat - 1
        || e.io.values[base + 0x1b30] != repeat - 1
    {
        return TestResult::Fail("first BTR VUPDATE did not fix the repeat total");
    }
    // The remaining six VUPDATEs run the insertion out; the last one
    // restores the admitted variable range.
    for frame in 4..=9 {
        e.io.values[base + 0x1b4c] = frame;
        if e.dcn30_lfc_progress(false).is_err() {
            return TestResult::Fail("BTR VUPDATE");
        }
    }
    if e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("BTR exit did not restore the admitted range");
    }
    // A 16 ms render is back inside the range: BTR disengages.
    e.io.values[base + 0x1b4c] = 10;
    if e.dcn30_lfc_preflip(116_000, false).is_err()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("fast render did not disengage BTR");
    }
    // A missed VUPDATE discards the cycle instead of shortening the
    // wrong frame: re-engage, then jump the frame count by two.
    e.io.values[base + 0x1b4c] = 11;
    if e.dcn30_lfc_preflip(116_000, false).is_err() {
        return TestResult::Fail("re-engage setup");
    }
    e.io.values[base + 0x1b4c] = 12;
    if e.dcn30_lfc_preflip(216_000, false).is_err() {
        return TestResult::Fail("re-engage");
    }
    e.io.values[base + 0x1b4c] = 14;
    if e.dcn30_lfc_progress(false).is_err()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("missed VUPDATE did not restore the admitted range");
    }
    // Resync re-snapshots the frame count and restores the range.
    if e.dcn30_lfc_resync().is_err()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("LFC resync");
    }
    // Retiring BTR leaves the admitted range programmed.
    if e.configure_dcn30_lfc(None).is_err()
        || e.dcn30_lfc_active()
        || e.io.values[base + 0x1b31] != bounds.v_total_max - 1
        || e.io.values[base + 0x1b30] != bounds.v_total_min - 1
    {
        return TestResult::Fail("LFC retire");
    }
    // Re-admitting, then returning to fixed refresh, retires BTR with it.
    if e.configure_dcn30_lfc(Some(config)).is_err() || !e.dcn30_lfc_active() {
        return TestResult::Fail("LFC re-admission");
    }
    if e.configure_dcn30_drr(None) != Ok(None) || e.dcn30_lfc_active() {
        return TestResult::Fail("fixed refresh did not retire BTR");
    }
    if e.configure_dcn30_lfc(Some(config)) != Err(Error::Busy) {
        return TestResult::Fail("LFC admitted without DRR after retire");
    }
    e.profile = Profile::Dcn314;
    if e.configure_dcn30_lfc(Some(config)) != Err(Error::Unsupported) {
        return TestResult::Fail("LFC used an unverified register layout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    dcn30_otg_lfc_engages_inserts_and_disengages
);

fn otg_dcn30_live_global_sync_follows_dcn20_program_tg() -> TestResult {
    let mut otg = engine(1);
    otg.profile = Profile::Navi22;
    if otg.program_timing(&timing(), &sync()).is_err() {
        return TestResult::Fail("timing");
    }
    otg.state = State::Running;
    let vtg = otg.otg_vtg() as usize;
    let status = otg.otg(OTG_STATUS_DCN30) as usize;
    // In active display, as optc1_wait_for_state waits for.
    otg.io.values[status] = OTG_V_ACTIVE_DISP;
    let next = GlobalSync {
        v_startup_lines: 44,
        v_update_offset_pix: 550,
        v_update_width_pix: 250,
        v_ready_offset_pix: 330,
    };
    otg.io.writes.clear();
    let done = narf_scheduler::block_on_spin(async {
        otg.program_global_sync(&next)?;
        otg.wait_vactive().await?;
        otg.vtg_params(&next)
    });
    if done.is_err() {
        return TestResult::Fail("global sync update");
    }
    // DCN30's sync quartet sits one dword later; VSTARTUP 44 is past the
    // 41-line blank end (1125 - 4 - 1080), so FP2 = 44 - 42 = 2, and
    // VCOUNT_INIT is the blank start (1121).
    let reg = |r: u64| otg.io.values[otg.otg(r) as usize];
    if reg(OTG_VSTARTUP_PARAM) != 44
        || reg(OTG_VUPDATE_PARAM) != 550 | 250 << 16
        || reg(OTG_VREADY_PARAM) != 330
        || otg.io.values[vtg] & 0x7fff_7fff != 1121 << 16 | 2
    {
        return TestResult::Fail("global sync registers");
    }
    // A VStartup inside the blank leaves FP2 zero.
    if otg.vtg_params(&sync()).is_err() || otg.io.values[vtg] & 0x7fff != 0 {
        return TestResult::Fail("FP2 inside the blank");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_dcn30_live_global_sync_follows_dcn20_program_tg
);

/// DCN 3.1.5 (optc31): the timing block and OTG_CONTROL are DCN 3.1.4's, the
/// clock and global-sync quartet sits one dword higher (`dcn_3_1_5_offset.h`
/// regOTG0_OTG_CLOCK_CONTROL 0x1b86 .. regOTG0_OTG_VREADY_PARAM 0x1b89), and
/// disable clears the OPTC underflow after the generator idles.
fn otg_dcn315_moves_sync_quartet_and_clears_underflow_on_disable() -> TestResult {
    let mut otg = engine(1);
    otg.profile = Profile::Dcn315;
    let stride = OTG_STRIDE;
    if otg.otg(OTG_H_TOTAL) != 0x1b2a + stride
        || otg.otg(OTG_CONTROL) != 0x1b41 + stride
        || otg.otg(OTG_CLOCK_CONTROL) != 0x1b86 + stride
        || otg.otg(OTG_VSTARTUP_PARAM) != 0x1b87 + stride
        || otg.otg(OTG_VUPDATE_PARAM) != 0x1b88 + stride
        || otg.otg(OTG_VREADY_PARAM) != 0x1b89 + stride
    {
        return TestResult::Fail("DCN 3.1.5 OTG register layout");
    }
    // The inserted register is the boundary: the one below it is unmoved.
    if layout_shift(Profile::Dcn315, DCN315_INSERTED - 1) != 0
        || layout_shift(Profile::Dcn315, DCN315_INSERTED) != 1
        || layout_shift(Profile::Dcn314, OTG_VREADY_PARAM) != 0
        || layout_shift(Profile::Navi22, OTG_VREADY_PARAM) != 1
    {
        return TestResult::Fail("layout shift boundaries");
    }
    if otg.program_timing(&timing(), &sync()).is_err() {
        return TestResult::Fail("timing rejected");
    }
    let reg = |otg: &Engine<Fake>, r: u64| otg.io.values[otg.otg(r) as usize];
    if reg(&otg, OTG_VSTARTUP_PARAM) != 9
        || reg(&otg, OTG_VUPDATE_PARAM) != 550 | 247 << 16
        || reg(&otg, OTG_VREADY_PARAM) != 328
        // Nothing landed at DCN 3.1.4's quartet offsets.
        || otg.io.values[(OTG_VSTARTUP_PARAM + stride) as usize] != 0
    {
        return TestResult::Fail("DCN 3.1.5 global sync");
    }
    // Segment fields are DCN31's (SEG0 at bit 16), as on DCN 3.1.4.
    if otg.io.values[(OPTC_DATA_SOURCE_SELECT + ODM_STRIDE) as usize]
        != 1 << 16 | SEGMENT_PARKED << 20 | SEGMENT_PARKED << 24 | SEGMENT_PARKED << 28
    {
        return TestResult::Fail("DCN 3.1.5 segment select");
    }
    otg.enable().unwrap();
    if reg(&otg, OTG_CONTROL) & 0x301 != 2 << 8 | 1 {
        return TestResult::Fail("DCN 3.1.5 disable point");
    }
    if run(otg.disable()).is_err() || otg.state != State::Idle {
        return TestResult::Fail("DCN 3.1.5 disable");
    }
    let underflow = (OPTC_INPUT_GLOBAL_CONTROL + ODM_STRIDE) as usize;
    if otg.io.values[underflow] & OPTC_UNDERFLOW_CLEAR == 0
        || otg.io.values[(OPTC_DATA_SOURCE_SELECT + ODM_STRIDE) as usize]
            != SEGMENT_PARKED << 16
                | SEGMENT_PARKED << 20
                | SEGMENT_PARKED << 24
                | SEGMENT_PARKED << 28
    {
        return TestResult::Fail("DCN 3.1.5 disable must park segments and clear underflow");
    }
    // DCN 3.1.4 does not touch the underflow latch.
    let mut phoenix = engine(1);
    phoenix.program_timing(&timing(), &sync()).unwrap();
    phoenix.enable().unwrap();
    run(phoenix.disable()).unwrap();
    if phoenix
        .io
        .writes
        .iter()
        .any(|(r, _)| *r == underflow as u64)
    {
        return TestResult::Fail("DCN 3.1.4 wrote the OPTC underflow latch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_dcn315_moves_sync_quartet_and_clears_underflow_on_disable
);

fn otg_dcn21_uses_two_segments_and_legacy_disable() -> TestResult {
    let mut o = engine(2);
    o.profile = Profile::Dcn21;
    o.io.values[0x1c2e] = 2; // reserved high DIV field on DCN21
    o.io.values[0x1c33] = 0xffff_ff9f;
    o.io.values[0x1c82] = 0xd1ff_ffff;
    if o.program_tmds_timing(&timing(), &sync()).is_err() || o.enable().is_err() {
        return TestResult::Fail("DCN21 timing rejected");
    }
    for (reg, value) in [
        (0x1c87, 9),
        (0x1c88, 550 | 247 << 16),
        (0x1c89, 328),
        (0x1aeb, 0xf200),
    ] {
        if o.io.values[reg] != value {
            return TestResult::Fail("DCN21 timing address/ODM segments");
        }
    }
    if o.io.values[0x52a] & (1 << 31) == 0
        || o.io.values[0x1c41] & 0x301 != 0x301
        || o.io.values[0x1c2e] != 2
        || o.io.values[0x1c33] != 0
        || o.io.values[0x1c82] != 0
    {
        return TestResult::Fail("DCN21 VTG/enable/divider fields");
    }
    if run(o.disable()).is_err() || o.io.values[0x1c41] & 0x301 != 0x300 {
        return TestResult::Fail("DCN21 must retire at blank before releasing mux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-otg",
    otg_dcn21_uses_two_segments_and_legacy_disable
);

fn otg_dcn35_uses_relocated_vtg() -> TestResult {
    let mut o = engine(0);
    o.profile = Profile::Dcn35;
    if o.program_tmds_timing(&timing(), &sync()).is_err() || o.enable().is_err() {
        return TestResult::Fail("DCN35 OTG programming");
    }
    if o.io.values[0x537] & (1 << 31) == 0
        || o.io.values[0x52d] != 0
        || o.io.values[0x1b85] != 9
        || o.io.values[0x1b43] & 0x301 != 0x201
    {
        return TestResult::Fail("DCN35 VTG/OTG layout");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dcn-otg", otg_dcn35_uses_relocated_vtg);
