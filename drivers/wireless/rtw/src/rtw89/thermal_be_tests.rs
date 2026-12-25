//! Thermal-stat fixtures pinned to Linux `phy.c` / `fw.c` / `core.h`,
//! never to the production code under test. Every constant below
//! names its Linux source; the multi-sample / multi-path vectors
//! defeat single-sample masking (one good-looking sample hid
//! framing errors before).
use super::*;
use alloc::vec::Vec;
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};

/// The fake completes every await immediately.
fn ready<T>(future: impl core::future::Future<Output = T>) -> T {
    let mut future = core::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("thermal_be fake future pending"),
    }
}

/// `Io` fake: canned per-path samples plus a log of sent TX-duty
/// bodies. `fail_thermal` / `fail_duty` model a dead radio / dead
/// firmware transport.
struct Fake {
    samples: [Thermal; 2],
    sent: Vec<[u8; TX_DUTY_LEN]>,
    fail_thermal: bool,
    fail_duty: bool,
}
impl Fake {
    fn new(samples: [Thermal; 2]) -> Self {
        Self {
            samples,
            sent: Vec::new(),
            fail_thermal: false,
            fail_duty: false,
        }
    }
}
impl Io for Fake {
    async fn thermal(&mut self, path: u8) -> Result<Thermal, rfk::Error> {
        if self.fail_thermal {
            return Err(rfk::Error::Terminal);
        }
        Ok(self.samples[usize::from(path)])
    }
    async fn tx_duty(&mut self, body: &[u8; TX_DUTY_LEN]) -> Result<(), rfk::Error> {
        if self.fail_duty {
            return Err(rfk::Error::Terminal);
        }
        self.sent.push(*body);
        Ok(())
    }
}

fn smoke_thermal_be_ewma_matches_linux() -> TestResult {
    // DECLARE_EWMA(thermal, 4, 4): the first sample seeds, then 3/4
    // decay — `((avg << 2) - avg + scaled) >> 2` on `sample << 4`.
    let mut ewma = Ewma::default();
    for (sample, expected) in [(100u8, 100u8), (110, 102), (90, 99), (120, 104)] {
        ewma.add(sample);
        if ewma.read() != expected {
            return TestResult::Fail("thermal EWMA step differs from DECLARE_EWMA(thermal,4,4)");
        }
    }
    // A zero sample is unavailable: it never replaces the mean.
    ewma.add(0);
    if ewma.read() != 104 {
        return TestResult::Fail("zero thermal sample replaced the EWMA mean");
    }
    for _ in 0..200 {
        ewma.add(80);
    }
    if !(80..=81).contains(&ewma.read()) {
        return TestResult::Fail("thermal EWMA does not converge to a steady sample");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_ewma_matches_linux
);

fn smoke_thermal_be_update_multi_path() -> TestResult {
    // Two paths, two ticks: per-path averages stay independent and
    // `last_thermal_max` is the RAW max, not an EWMA.
    let mut stat = ThermalStat::new(THERMAL_TH_120C);
    stat.update([Thermal::Measured(100), Thermal::Measured(80)]);
    if stat.average(0) != 100 || stat.average(1) != 80 || stat.last_max() != 100 {
        return TestResult::Fail("thermal update first tick differs from phy.c:5831");
    }
    stat.update([Thermal::Measured(110), Thermal::Measured(90)]);
    if stat.average(0) != 102 || stat.average(1) != 82 || stat.last_max() != 110 {
        return TestResult::Fail("thermal update second tick differs from phy.c:5831");
    }
    // Zero read (`if (th)`): no EWMA sample, but still the raw max
    // input on its own path.
    stat.update([Thermal::Measured(0), Thermal::Measured(50)]);
    if stat.average(0) != 102 || stat.average(1) != 74 || stat.last_max() != 50 {
        return TestResult::Fail("zero thermal read replaced an EWMA sample");
    }
    // Disabled-profile path contributes no sample and no max.
    stat.update([Thermal::DisabledByProfile, Thermal::Measured(60)]);
    if stat.average(0) != 102 || stat.last_max() != 60 {
        return TestResult::Fail("disabled thermal path contributed a sample");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/rtw89", smoke_thermal_be_update_multi_path);

fn smoke_thermal_be_protect_hysteresis() -> TestResult {
    // `rtw89_phy_thermal_protect` (phy.c:5806) at threshold 0xb4:
    // step up when th_max > th, step down when th_max < th - 2,
    // clamp 0..=LV_MAX. The boundary values themselves never move.
    let mut stat = ThermalStat::new(THERMAL_TH_120C);
    let hot = [Thermal::Measured(181), Thermal::Measured(170)];
    stat.update(hot);
    if stat.protect() != Some(1) {
        return TestResult::Fail("thermal protect did not step up above 0xb4");
    }
    for (sample, why) in [
        (180u8, "th_max == th moved the level"),
        (179, "th_max == th - 1 moved the level"),
        (178, "th_max == th - 2 moved the level"),
    ] {
        stat.update([Thermal::Measured(sample), Thermal::Measured(170)]);
        if stat.protect().is_some() {
            return TestResult::Fail(why);
        }
    }
    stat.update([Thermal::Measured(177), Thermal::Measured(170)]);
    if stat.protect() != Some(0) {
        return TestResult::Fail("thermal protect did not step down below th - 2");
    }
    // Clamp at LV_MAX 5: repeated hot ticks stop at 5, then hold.
    for _ in 0..6 {
        stat.update(hot);
        stat.protect();
    }
    if stat.level() != LV_MAX {
        return TestResult::Fail("thermal protect level exceeded LV_MAX");
    }
    stat.update(hot);
    if stat.protect().is_some() {
        return TestResult::Fail("thermal protect stepped past LV_MAX");
    }
    // Clamp at 0: repeated cold ticks stop at 0, then hold.
    let cold = [Thermal::Measured(100), Thermal::Measured(100)];
    for _ in 0..6 {
        stat.update(cold);
        stat.protect();
    }
    if stat.level() != 0 {
        return TestResult::Fail("thermal protect level went below 0");
    }
    stat.update(cold);
    if stat.protect().is_some() {
        return TestResult::Fail("thermal protect stepped below 0");
    }
    // Threshold 0: no protection at all (`if (!hal->thermal_prot_th)`).
    let mut off = ThermalStat::new(0);
    off.update([Thermal::Measured(255), Thermal::Measured(255)]);
    if off.protect().is_some() || off.level() != 0 {
        return TestResult::Fail("thermal protect ran with threshold 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_protect_hysteresis
);

fn smoke_thermal_be_tx_duty_bytes_match_linux() -> TestResult {
    // `rtw89_fw_h2c_tx_duty` (fw.c:5746): active = 100 - lv * 5,
    // pause = 100 - active; w0 = pause[15:0] | active[31:16]; w1
    // STOP bit 0 only when lv == 0 or lv > LV_MAX.
    let expected: [(u8, [u8; TX_DUTY_LEN]); 7] = [
        (0, [0, 0, 0, 0, 1, 0, 0, 0]),
        (1, [0x05, 0x00, 0x5f, 0x00, 0, 0, 0, 0]),
        (2, [0x0a, 0x00, 0x5a, 0x00, 0, 0, 0, 0]),
        (3, [0x0f, 0x00, 0x55, 0x00, 0, 0, 0, 0]),
        (4, [0x14, 0x00, 0x50, 0x00, 0, 0, 0, 0]),
        (5, [0x19, 0x00, 0x4b, 0x00, 0, 0, 0, 0]),
        (6, [0, 0, 0, 0, 1, 0, 0, 0]),
    ];
    for (level, body) in expected {
        if tx_duty(level) != body {
            return TestResult::Fail("TX-duty H2C body differs from fw.c:5746");
        }
    }
    if CMD_TX_DUTY.cat != H2C_CAT_MAC
        || CMD_TX_DUTY.class != H2C_CL_MAC_FW_OFLD
        || CMD_TX_DUTY.func != H2C_FUNC_TX_DUTY
        || H2C_FUNC_TX_DUTY != 0x18
    {
        return TestResult::Fail("TX-duty H2C identity differs from fw.c:5746 / fw.h:4851");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_tx_duty_bytes_match_linux
);

fn smoke_thermal_be_tick_drives_two_second_loop() -> TestResult {
    let mut stat = ThermalStat::new(THERMAL_TH_120C);
    let mut io = Fake::new([Thermal::Measured(181), Thermal::Measured(170)]);
    // First tick (now 0) is due: hot max steps to 1, one duty H2C.
    match ready(stat.tick(&mut io, 0)) {
        Ok(Some(1)) => {}
        _ => return TestResult::Fail("first thermal tick did not step to level 1"),
    }
    if io.sent.len() != 1 || io.sent[0] != tx_duty(1) {
        return TestResult::Fail("first thermal tick did not send the level-1 TX-duty H2C");
    }
    // 1 s later: not due (`track::PERIOD_MS` 2000), no read, no H2C.
    match ready(stat.tick(&mut io, 1000)) {
        Ok(None) => {}
        _ => return TestResult::Fail("thermal tick ran before the 2 s period"),
    }
    if io.sent.len() != 1 {
        return TestResult::Fail("thermal tick sent an H2C before the 2 s period");
    }
    // At 2 s: due again, still hot, steps to 2.
    match ready(stat.tick(&mut io, 2000)) {
        Ok(Some(2)) => {}
        _ => return TestResult::Fail("second thermal tick did not step to level 2"),
    }
    if io.sent.len() != 2 || io.sent[1] != tx_duty(2) {
        return TestResult::Fail("second thermal tick did not send the level-2 TX-duty H2C");
    }
    // Level unchanged at th_max == th: due tick, no H2C (idempotence).
    io.samples = [Thermal::Measured(180), Thermal::Measured(170)];
    match ready(stat.tick(&mut io, 4000)) {
        Ok(None) => {}
        _ => return TestResult::Fail("thermal tick sent an H2C with an unchanged level"),
    }
    if io.sent.len() != 2 {
        return TestResult::Fail("unchanged thermal level sent an H2C");
    }
    // Failed send retries the same step next period instead of
    // losing it: the level commits only after the H2C succeeds.
    io.samples = [Thermal::Measured(181), Thermal::Measured(170)];
    io.fail_duty = true;
    if ready(stat.tick(&mut io, 6000)).is_ok() {
        return TestResult::Fail("failed TX-duty send did not fail the tick");
    }
    if stat.level() != 2 || io.sent.len() != 2 {
        return TestResult::Fail("failed TX-duty send committed the level step");
    }
    io.fail_duty = false;
    match ready(stat.tick(&mut io, 8000)) {
        Ok(Some(3)) => {}
        _ => return TestResult::Fail("thermal tick did not retry the failed level step"),
    }
    // Failed read aborts the tick with no send and no level change.
    io.fail_thermal = true;
    if ready(stat.tick(&mut io, 10000)).is_ok() {
        return TestResult::Fail("failed thermal read did not fail the tick");
    }
    if stat.level() != 3 || io.sent.len() != 3 {
        return TestResult::Fail("failed thermal read changed thermal state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_tick_drives_two_second_loop
);

fn smoke_thermal_be_tick_disabled_sends_nothing() -> TestResult {
    // Threshold 0 (no PCI thermal quirk): the in-tree read is the
    // typed `DisabledByProfile` fallback, protect never runs, and
    // no H2C is ever sent.
    let mut stat = ThermalStat::new(0);
    let mut io = Fake::new([Thermal::DisabledByProfile; 2]);
    match ready(stat.tick(&mut io, 0)) {
        Ok(None) => {}
        _ => return TestResult::Fail("disabled thermal tick reported a level change"),
    }
    if !io.sent.is_empty() {
        return TestResult::Fail("disabled thermal tick sent an H2C");
    }
    // Even a live-looking sample cannot move a threshold-0 stat.
    let mut stat = ThermalStat::new(0);
    let mut io = Fake::new([Thermal::Measured(255), Thermal::Measured(255)]);
    match ready(stat.tick(&mut io, 0)) {
        Ok(None) => {}
        _ => return TestResult::Fail("threshold-0 thermal tick reported a level change"),
    }
    if !io.sent.is_empty() {
        return TestResult::Fail("threshold-0 thermal tick sent an H2C");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_tick_disabled_sends_nothing
);

fn smoke_thermal_be_track_work_queues_scans_and_stops() -> TestResult {
    // Linux `rtw89_track_work`: queued at core start, skipped
    // while scanning without consuming the period, cancelled at
    // stop. Threshold 0xad (110 C); samples above it step the
    // protect level once per 2 s period.
    let mut work = TrackWork::new(THERMAL_TH_110C);
    let mut io = Fake::new([Thermal::Measured(181), Thermal::Measured(170)]);
    // Not queued yet: no tick, no send, however late the poll.
    match ready(work.run(&mut io, 60_000, false)) {
        Ok(None) if io.sent.is_empty() && !work.due(60_000, false) => {}
        _ => return TestResult::Fail("unqueued track work ticked"),
    }
    work.start();
    work.start();
    if !work.queued() || !work.due(0, false) || work.due(0, true) {
        return TestResult::Fail("queued track work due state differs");
    }
    // Scanning skips without consuming the cadence: the first
    // non-scanning poll still ticks immediately.
    match ready(work.run(&mut io, 0, true)) {
        Ok(None) if io.sent.is_empty() => {}
        _ => return TestResult::Fail("scanning track work ticked"),
    }
    match ready(work.run(&mut io, 0, false)) {
        Ok(Some(1)) if io.sent.len() == 1 => {}
        _ => return TestResult::Fail("first queued track-work tick differs"),
    }
    // Inside the 2 s period: no second tick.
    match ready(work.run(&mut io, 1999, false)) {
        Ok(None) if io.sent.len() == 1 => {}
        _ => return TestResult::Fail("track work ticked inside its period"),
    }
    match ready(work.run(&mut io, 2000, false)) {
        Ok(Some(2)) if io.sent.len() == 2 => {}
        _ => return TestResult::Fail("second track-work period differs"),
    }
    // Stop cancels: later polls never tick; state persists.
    work.stop();
    match ready(work.run(&mut io, 600_000, false)) {
        Ok(None) if io.sent.len() == 2 && work.stat().level() == 2 => {}
        _ => return TestResult::Fail("stopped track work ticked or lost state"),
    }
    // Restart queues again and the retained level steps on.
    work.start();
    match ready(work.run(&mut io, 600_000, false)) {
        Ok(Some(3)) if io.sent.len() == 3 => {}
        _ => return TestResult::Fail("restarted track work did not resume"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_thermal_be_track_work_queues_scans_and_stops
);
