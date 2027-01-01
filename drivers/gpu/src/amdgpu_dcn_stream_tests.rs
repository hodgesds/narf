// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

struct Fake {
    values: Vec<u32>,
    writes: Vec<(u64, u32)>,
    /// The stream never reports stopped, to exercise the timeouts.
    stuck: bool,
    /// DIG_FIFO_RESET_DONE stops following DIG_FIFO_RESET.
    fifo_stuck: bool,
}
impl Fake {
    fn new() -> Self {
        Self {
            values: vec![0; LAST_REG as usize + 1],
            writes: Vec::new(),
            stuck: false,
            fifo_stuck: false,
        }
    }
}
impl Io for Fake {
    fn wait_poll_limit(&self) -> Option<u32> {
        // A stopped stream reads stopped on the first poll (the stuck flag
        // only ever withholds that read), so sixteen polls is pure margin;
        // a stuck stream reaches its Timeout by count instead of burning
        // the 50 ms deadline under the spin executor (#879).
        Some(16)
    }
    fn read(&mut self, reg: u64) -> u32 {
        let value = self.values[reg as usize];
        if reg % STRIDE == DP_VID_STREAM_CNTL % STRIDE && self.stuck {
            return value | 1 << 16;
        }
        value
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.writes.push((reg, value));
        let mut value = value;
        // The FIFO reports a reset done once it has seen the reset.
        if reg % STRIDE == DIG_FIFO_CTRL0 % STRIDE && !self.fifo_stuck {
            value = value & !DIG_FIFO_RESET_DONE
                | if value & DIG_FIFO_RESET != 0 {
                    DIG_FIFO_RESET_DONE
                } else {
                    0
                };
        }
        self.values[reg as usize] = value;
    }
}
fn engine(instance: u8) -> Engine<Fake> {
    Engine {
        io: Fake::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        instance,
        state: State::Idle,
        profile: Profile::Dcn314,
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
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn stream_navi22_resets_dig_and_preserves_reserved_pixel_bit() -> TestResult {
    let mut stream = engine(0);
    stream.profile = Profile::Navi22;
    stream.instance = 5;
    stream.io.values.resize(0x2650, 0);
    stream.io.values[0x2609] = 1 << 30;
    stream.program(&timing(), Depth::Bpc8).unwrap();
    stream.program_rate(148_500, 0x14).unwrap();
    run(stream.unblank()).unwrap();
    if stream.io.values[0x2609] & (1 << 30) == 0 {
        return TestResult::Fail("reserved DCN30 pixel bit changed");
    }
    let writes = &stream.io.writes;
    let reset = writes
        .iter()
        .position(|&(r, v)| r == 0x258b && v & 0x400 != 0)
        .unwrap();
    let release = writes
        .iter()
        .position(|&(r, v)| r == 0x258b && v & 0x400 == 0)
        .unwrap();
    let steer = writes
        .iter()
        .position(|&(r, v)| r == 0x260d && v & 1 != 0)
        .unwrap();
    let enable = writes
        .iter()
        .position(|&(r, v)| r == 0x260c && v & 1 != 0)
        .unwrap();
    if !(reset < release && release < steer && steer < enable) {
        return TestResult::Fail("DCN20 DIG/steering reset sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_navi22_resets_dig_and_preserves_reserved_pixel_bit
);

fn stream_main_attributes_describe_the_timing_to_the_sink() -> TestResult {
    let mut stream = engine(1);
    let at = |reg: u64| reg + STRIDE;
    // `DP0_DP_PIXEL_FORMAT__DP_PIXEL_PER_CYCLE_PROCESSING_MODE_MASK` is
    // 0x40000000 — one bit at 30. Seed reserved bit 31 so an over-wide mask
    // shows up as a cleared bit.
    stream.io.values[at(DP_PIXEL_FORMAT) as usize] = 0x8000_0000;
    if stream.program(&timing(), Depth::Bpc8).is_err() {
        return TestResult::Fail("stream attributes rejected");
    }
    let v = &stream.io.values;
    // Uncompressed RGB at eight bits per component. DP_PIXEL_ENCODING is
    // 0x00000007 and DP_COMPONENT_DEPTH 0x07000000.
    let format = v[at(DP_PIXEL_FORMAT) as usize];
    if format & 0x0000_0007 != PIXEL_ENCODING_RGB || (format & 0x0700_0000) >> 24 != 1 {
        return TestResult::Fail("pixel format");
    }
    // One pixel per cycle: no ODM combine on this path.
    if format & 0x4000_0000 != 0 {
        return TestResult::Fail("pixel-per-cycle processing mode");
    }
    if format & 0x8000_0000 == 0 {
        return TestResult::Fail("DP_PIXEL_FORMAT's reserved bit 31 was cleared");
    }
    // MISC0 carries the colorimetry depth in bits 7:5 of the byte at bit 24.
    if v[at(DP_MSA_COLORIMETRY) as usize] != 1 << 5 << 24 {
        return TestResult::Fail("colorimetry");
    }
    // No VSC SDP override and not Y-only.
    if v[at(DP_MSA_MISC) as usize] & 0xc0 != 0 {
        return TestResult::Fail("MISC1");
    }
    if v[at(DP_MSA_TIMING_PARAM1) as usize] != 1125 | 2200 << 16 {
        return TestResult::Fail("MSA totals");
    }
    // Active starts at sync plus back porch: 44 + (280 - 88 - 44) = 192, and
    // vertically at 1125 - 1080 - 4 = 41. Both match the timing generator's
    // blank-end counts.
    if v[at(DP_MSA_TIMING_PARAM2) as usize] != 41 | 192 << 16 {
        return TestResult::Fail("MSA active start");
    }
    if v[at(DP_MSA_TIMING_PARAM3) as usize] != 5 | 44 << 16 {
        return TestResult::Fail("MSA sync widths or polarity");
    }
    if v[at(DP_MSA_TIMING_PARAM4) as usize] != 1080 | 1920 << 16 {
        return TestResult::Fail("MSA active size");
    }
    // A negative-polarity mode sets both polarity bits, which mean "negative".
    let mut negative = timing();
    negative.h_sync_positive = false;
    negative.v_sync_positive = false;
    let mut stream = engine(1);
    stream.program(&negative, Depth::Bpc8).unwrap();
    let param3 = stream.io.values[at(DP_MSA_TIMING_PARAM3) as usize];
    if param3 & 1 << 15 == 0 || param3 & 1 << 31 == 0 {
        return TestResult::Fail("negative sync polarity");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_main_attributes_describe_the_timing_to_the_sink
);

fn stream_rate_ratio_seeds_the_measurement_below_one() -> TestResult {
    let mut stream = engine(0);
    stream.program(&timing(), Depth::Bpc8).unwrap();
    // HBR2 is link-rate code 20, so 540000 kHz: M = 32768 * 148500 / 540000.
    if stream.program_rate(148_500, 20).is_err() {
        return TestResult::Fail("rate ratio rejected");
    }
    if stream.io.values[DP_VID_N as usize] != N_VID {
        return TestResult::Fail("N seed");
    }
    if stream.io.values[DP_VID_M as usize] != 9011 {
        return TestResult::Fail("M seed");
    }
    // The generator is disabled while M and N are seeded, then enabled.
    let gen_off = stream
        .io
        .writes
        .iter()
        .position(|(r, v)| *r == DP_VID_TIMING && v & 1 << 8 == 0);
    let m_at = stream.io.writes.iter().position(|(r, _)| *r == DP_VID_M);
    let gen_on = stream
        .io
        .writes
        .iter()
        .rposition(|(r, v)| *r == DP_VID_TIMING && v & 1 << 8 != 0);
    if gen_off.is_none() || m_at.is_none() || gen_off >= m_at || m_at >= gen_on {
        return TestResult::Fail("M and N seeded outside the disabled window");
    }
    // One pixel per container, so no N multiplier.
    if stream.io.values[DP_VID_TIMING as usize] >> 10 & 0x3 != 0 {
        return TestResult::Fail("N multiplier");
    }
    // A stream faster than its link cannot be carried: RBR is 162000 kHz.
    if stream.program_rate(300_000, 6) != Err(Error::Invalid) {
        return TestResult::Fail("stream faster than its link accepted");
    }
    if stream.program_rate(148_500, 0) != Err(Error::Invalid) {
        return TestResult::Fail("zero link rate accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_rate_ratio_seeds_the_measurement_below_one
);

fn stream_unblank_resets_the_steering_fifo_first() -> TestResult {
    let mut stream = engine(2);
    // An unprogrammed encoder has no attributes for the sink to read.
    if run(stream.unblank()) != Err(Error::Busy) {
        return TestResult::Fail("unblanked an unprogrammed encoder");
    }
    stream.program(&timing(), Depth::Bpc8).unwrap();
    stream.program_rate(148_500, 20).unwrap();
    stream.io.writes.clear();
    if run(stream.unblank()).is_err() {
        return TestResult::Fail("unblank rejected");
    }
    if stream.state != State::Streaming {
        return TestResult::Fail("state after unblank");
    }
    let cntl = DP_VID_STREAM_CNTL + 2 * STRIDE;
    let fifo = DP_STEER_FIFO + 2 * STRIDE;
    // The stream is stopped, the FIFO reset and released, and only then is the
    // stream enabled: a mode transition's overflow must not persist.
    let stop = stream
        .io
        .writes
        .iter()
        .position(|(r, v)| *r == cntl && v & 1 == 0);
    let reset = stream
        .io
        .writes
        .iter()
        .position(|(r, v)| *r == fifo && v & 1 != 0);
    let release = stream
        .io
        .writes
        .iter()
        .position(|(r, v)| *r == fifo && v & 1 == 0);
    let enable = stream
        .io
        .writes
        .iter()
        .rposition(|(r, v)| *r == cntl && v & 1 != 0);
    if stop.is_none() || reset.is_none() || release.is_none() || enable.is_none() {
        return TestResult::Fail("unblank sequence incomplete");
    }
    if !(stop < reset && reset < release && release < enable) {
        return TestResult::Fail("unblank ordering");
    }
    // Reprogramming a live stream would show corrupt pixels.
    if stream.program(&timing(), Depth::Bpc8) != Err(Error::Busy) {
        return TestResult::Fail("reprogrammed a live stream");
    }
    if run(stream.blank()).is_err() || stream.state != State::Programmed {
        return TestResult::Fail("blank rejected");
    }
    if stream.io.values[cntl as usize] & 1 != 0 {
        return TestResult::Fail("stream left enabled");
    }
    // An encoder that never reports stopped must time out rather than be
    // treated as quiet while it is still sending.
    let mut stuck = engine(2);
    stuck.program(&timing(), Depth::Bpc8).unwrap();
    // Live: enabled, and its status never drops.
    stuck.io.values[cntl as usize] |= DP_VID_STREAM_ENABLE;
    stuck.io.stuck = true;
    if run(stuck.blank()) != Err(Error::Timeout) {
        return TestResult::Fail("live stream reported as stopped");
    }
    if run(stuck.unblank()) != Err(Error::Timeout) {
        return TestResult::Fail("unblank proceeded over a live stream");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_unblank_resets_the_steering_fifo_first
);

fn stream_rejects_timings_the_attributes_cannot_describe() -> TestResult {
    let mut stream = engine(0);
    for bad in [
        // Front porch plus sync exceeds the whole blank.
        Timing {
            h_front_porch: 250,
            h_sync_width: 44,
            ..timing()
        },
        // Active wider than the line.
        Timing {
            h_active: 2400,
            ..timing()
        },
        // Vertical active plus front porch exceeds the frame.
        Timing {
            v_active: 1124,
            v_front_porch: 4,
            ..timing()
        },
        // Beyond the 15-bit MSA counts.
        Timing {
            h_total: 0x8000,
            ..timing()
        },
    ] {
        if stream.program(&bad, Depth::Bpc8) != Err(Error::Invalid) {
            return TestResult::Fail("undescribable timing accepted");
        }
    }
    // Every supported depth has a distinct wire code and bit count.
    if Depth::Bpc6.code() != 0 || Depth::Bpc8.code() != 1 || Depth::Bpc10.code() != 2 {
        return TestResult::Fail("depth codes");
    }
    if Depth::Bpc6.bits_per_pixel() != 18
        || Depth::Bpc8.bits_per_pixel() != 24
        || Depth::Bpc10.bits_per_pixel() != 30
    {
        return TestResult::Fail("bits per pixel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_rejects_timings_the_attributes_cannot_describe
);

/// DCN 3.1.5 runs `enc2_stream_encoder_dp_unblank` (`dcn30_str_enc_funcs`):
/// the DIG_FE_CNTL.DIG_START pulse precedes the steering-FIFO reset and the
/// stream enable, and nothing touches DP_PIXEL_PER_CYCLE_PROCESSING_MODE,
/// which `dcn_3_1_5_sh_mask.h` does not define. DIG1_DIG_FE_CNTL is 0x218b.
fn stream_dcn315_unblank_pulses_dig_start_like_dcn30() -> TestResult {
    let mut stream = engine(1);
    stream.profile = Profile::Dcn315;
    stream.io.values[(DP_PIXEL_FORMAT + STRIDE) as usize] = DP_PIXEL_PER_CYCLE_PROCESSING_MODE;
    stream.program(&timing(), Depth::Bpc8).unwrap();
    stream.program_rate(148_500, 0x14).unwrap();
    run(stream.unblank()).unwrap();
    if stream.io.values[(DP_PIXEL_FORMAT + STRIDE) as usize] & DP_PIXEL_PER_CYCLE_PROCESSING_MODE
        == 0
    {
        return TestResult::Fail("DCN 3.1.5 cleared a bit its header does not define");
    }
    let writes = &stream.io.writes;
    let at = |want: &dyn Fn(u64, u32) -> bool| writes.iter().position(|&(r, v)| want(r, v));
    let (Some(reset), Some(release), Some(steer), Some(enable)) = (
        at(&|r, v| r == 0x218b && v & 0x400 != 0),
        at(&|r, v| r == 0x218b && v & 0x400 == 0),
        at(&|r, v| r == DP_STEER_FIFO + STRIDE && v & 1 != 0),
        at(&|r, v| r == DP_VID_STREAM_CNTL + STRIDE && v & 1 != 0),
    ) else {
        return TestResult::Fail("DCN 3.1.5 unblank skipped a step");
    };
    if !(reset < release && release < steer && steer < enable) {
        return TestResult::Fail("DCN 3.1.5 DIG/steering reset order");
    }
    // DCN 3.1.4 has no DIG_START ("removed from the register spec").
    let mut phoenix = engine(1);
    phoenix.program(&timing(), Depth::Bpc8).unwrap();
    phoenix.program_rate(148_500, 0x14).unwrap();
    run(phoenix.unblank()).unwrap();
    if phoenix.io.writes.iter().any(|&(r, _)| r == 0x218b) {
        return TestResult::Fail("DCN 3.1.4 pulsed the removed DIG_START");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_dcn315_unblank_pulses_dig_start_like_dcn30
);

/// `enc314_stream_encoder_dp_unblank` ends with `enc314_enable_fifo`, after
/// DP_VID_STREAM_ENABLE "per HW docs": read start level 7, a reset pulse whose
/// edges wait for DIG_FIFO_RESET_DONE while DIG_SYMCLK_FE_ON, then
/// DIG_FIFO_ENABLE. `setup_dio_stream_encoder` sets one pixel per container,
/// and `reset` (`reset_dio_stream_encoder`) disables the FIFO again. DIG2's
/// DIG_FIFO_CTRL0 is 0x2291 (`dcn_3_1_4_offset.h` regDIG0 0x2091 + 2 * 0x100).
fn stream_dcn314_unblank_enables_the_dig_fifo_after_the_stream() -> TestResult {
    let ctrl = (DIG_FIFO_CTRL0 + 2 * STRIDE) as usize;
    if ctrl != 0x2291 || DIG_FE_CNTL + 2 * STRIDE != 0x228b {
        return TestResult::Fail("DIG FIFO register ids");
    }
    let mut stream = engine(2);
    // A boot firmware that left two pixels per container and the FIFO off.
    stream.io.values[ctrl] = DIG_FIFO_OUTPUT_PIXEL_MODE;
    stream.io.values[(DIG_FE_CNTL + 2 * STRIDE) as usize] = DIG_SYMCLK_FE_ON;
    stream.program(&timing(), Depth::Bpc8).unwrap();
    if stream.io.values[ctrl] & DIG_FIFO_OUTPUT_PIXEL_MODE != 0 {
        return TestResult::Fail("input mode not one pixel per container");
    }
    stream.program_rate(148_500, 20).unwrap();
    stream.io.writes.clear();
    if run(stream.unblank()).is_err() || stream.state != State::Streaming {
        return TestResult::Fail("unblank with the DIG FIFO");
    }
    let writes = &stream.io.writes;
    let at = |want: &dyn Fn(u64, u32) -> bool| writes.iter().position(|&(r, v)| want(r, v));
    let cntl = DP_VID_STREAM_CNTL + 2 * STRIDE;
    let ctrl = ctrl as u64;
    let (Some(video), Some(reset), Some(release), Some(enable)) = (
        at(&|r, v| r == cntl && v & 1 != 0),
        at(&|r, v| r == ctrl && v & DIG_FIFO_RESET != 0),
        writes
            .iter()
            .rposition(|&(r, v)| r == ctrl && v & DIG_FIFO_RESET == 0 && v & DIG_FIFO_ENABLE == 0),
        at(&|r, v| r == ctrl && v & DIG_FIFO_ENABLE != 0),
    ) else {
        return TestResult::Fail("DIG FIFO enable skipped a step");
    };
    if !(video < reset && reset < release && release < enable) {
        return TestResult::Fail("DIG FIFO must reset and enable after the video stream");
    }
    let value = stream.io.values[ctrl as usize];
    if value & DIG_FIFO_READ_START_LEVEL != 7 << 2
        || value & (DIG_FIFO_ENABLE | DIG_FIFO_RESET) != DIG_FIFO_ENABLE
    {
        return TestResult::Fail("DIG FIFO read start level or final state");
    }
    // Teardown releases it.
    run(stream.blank()).unwrap();
    if stream.reset().is_err() || stream.io.values[ctrl as usize] & DIG_FIFO_ENABLE != 0 {
        return TestResult::Fail("reset left the DIG FIFO enabled");
    }

    // With the symbol clock running, a reset that never reports done times out.
    let mut stuck = engine(2);
    stuck.io.values[(DIG_FE_CNTL + 2 * STRIDE) as usize] = DIG_SYMCLK_FE_ON;
    stuck.io.fifo_stuck = true;
    stuck.program(&timing(), Depth::Bpc8).unwrap();
    stuck.program_rate(148_500, 20).unwrap();
    if run(stuck.unblank()) != Err(Error::Timeout) {
        return TestResult::Fail("a stuck DIG FIFO reset was treated as done");
    }
    // Without it, Linux only waits 10 µs per edge: no RESET_DONE poll.
    let mut cold = engine(2);
    cold.io.fifo_stuck = true;
    cold.program(&timing(), Depth::Bpc8).unwrap();
    cold.program_rate(148_500, 20).unwrap();
    if run(cold.unblank()).is_err() || cold.io.values[ctrl as usize] & DIG_FIFO_ENABLE == 0 {
        return TestResult::Fail("DIG FIFO without a symbol clock");
    }

    // DCN30 and DCN 3.1.5 have no explicit FIFO enable: DIG_START resets it.
    for profile in [Profile::Navi22, Profile::Dcn315] {
        let mut other = engine(2);
        other.profile = profile;
        other.program(&timing(), Depth::Bpc8).unwrap();
        other.program_rate(148_500, 20).unwrap();
        run(other.unblank()).unwrap();
        if other.reset().is_err() || other.io.writes.iter().any(|&(r, _)| r == ctrl) {
            return TestResult::Fail("a non-DCN 3.1.4 encoder touched DIG_FIFO_CTRL0");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_dcn314_unblank_enables_the_dig_fifo_after_the_stream
);

/// `enc1_stream_encoder_dp_blank`, on every profile: an enabled stream gets
/// DP_VID_STREAM_DIS_DEFER = 2 (next vertical blank) before the enable drops,
/// and DP_STEER_FIFO_RESET only once DP_VID_STREAM_STATUS reads 0. A stream
/// that is not enabled is not touched, and a blank never makes an
/// unprogrammed encoder programmed.
fn stream_blank_defers_to_vblank_and_resets_steering_after_stop() -> TestResult {
    for profile in [Profile::Navi22, Profile::Dcn314, Profile::Dcn315] {
        let mut stream = engine(1);
        stream.profile = profile;
        stream.program(&timing(), Depth::Bpc8).unwrap();
        stream.program_rate(148_500, 20).unwrap();
        run(stream.unblank()).unwrap();
        stream.io.writes.clear();
        if run(stream.blank()).is_err() || stream.state != State::Programmed {
            return TestResult::Fail("blank of a live stream");
        }
        let cntl = DP_VID_STREAM_CNTL + STRIDE;
        let steer = DP_STEER_FIFO + STRIDE;
        let writes = &stream.io.writes;
        let at = |want: &dyn Fn(u64, u32) -> bool| writes.iter().position(|&(r, v)| want(r, v));
        let (Some(defer), Some(stop), Some(reset)) = (
            at(&|r, v| r == cntl && v & DP_VID_STREAM_DIS_DEFER == 2 << 8 && v & 1 != 0),
            at(&|r, v| r == cntl && v & 1 == 0),
            at(&|r, v| r == steer && v & DP_STEER_FIFO_RESET != 0),
        ) else {
            return TestResult::Fail("blank skipped the defer, stop or steering reset");
        };
        if !(defer < stop && stop < reset) {
            return TestResult::Fail("steering reset must follow the confirmed stop");
        }
        if stream.io.values[cntl as usize] & (DP_VID_STREAM_ENABLE | DP_VID_STREAM_DIS_DEFER)
            != 2 << 8
            || stream.io.values[steer as usize] & DP_STEER_FIFO_RESET == 0
        {
            return TestResult::Fail("blanked encoder state");
        }
        // A second blank finds the stream already off and writes nothing.
        stream.io.writes.clear();
        if run(stream.blank()).is_err() || !stream.io.writes.is_empty() {
            return TestResult::Fail("blank touched a stream that was not enabled");
        }
        // Blanking an encoder nobody programmed leaves it unprogrammed.
        let mut idle = engine(1);
        idle.profile = profile;
        if run(idle.blank()).is_err()
            || idle.state != State::Idle
            || run(idle.unblank()) != Err(Error::Busy)
        {
            return TestResult::Fail("blank made an unprogrammed encoder programmed");
        }
        // A stream that never reports stopped times out, and the steering
        // FIFO is not reset over it.
        let mut stuck = engine(1);
        stuck.profile = profile;
        stuck.program(&timing(), Depth::Bpc8).unwrap();
        stuck.io.values[cntl as usize] |= DP_VID_STREAM_ENABLE;
        stuck.io.stuck = true;
        if run(stuck.blank()) != Err(Error::Timeout)
            || stuck.io.writes.iter().any(|&(r, _)| r == steer)
        {
            return TestResult::Fail("steering reset issued over a live stream");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_blank_defers_to_vblank_and_resets_steering_after_stop
);

/// The front end takes the pixels of the named generator, and nothing else of
/// its control register changes.
fn stream_connects_its_front_end_to_the_otg() -> TestResult {
    let mut e = engine(1);
    let control = (DIG_FE_CNTL + STRIDE) as usize;
    e.io.values[control] = 0x0100_0004;
    if e.connect_to_otg(2).is_err() || e.io.values[control] != 0x0100_0002 {
        return TestResult::Fail("the source of the front end");
    }
    if e.connect_to_otg(4) != Err(Error::Invalid) {
        return TestResult::Fail("a generator that is not there");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn-stream",
    stream_connects_its_front_end_to_the_otg
);
