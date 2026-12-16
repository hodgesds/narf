// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

fn iv(client: u8, src: u8, context: u32) -> Iv {
    let mut dw = [0u32; 8];
    dw[0] = u32::from(client) | u32::from(src) << 8;
    dw[4] = context;
    Iv::decode(dw)
}
fn limits(shutdown_c: u16) -> Limits {
    Limits {
        edge_crit_milli: 100_000,
        edge_emergency_milli: 105_000,
        hotspot_crit_milli: 110_000,
        hotspot_emergency_milli: 115_000,
        mem_crit_milli: 100_000,
        mem_emergency_milli: 105_000,
        software_shutdown_c: shutdown_c,
        fan_max_rpm: Some(3300),
        ppt_table_w: 203,
        // Same board as the power-service fixture: PPT overdrive with a
        // 30% minimum (ppt_range(203, Some(30)) = (142, 203)) and a
        // fine-grained GFXCLK / discrete UCLK.
        ppt_min_w: 142,
        ppt_max_w: 203,
        gfx_fine_grained: true,
        uclk_fine_grained: false,
        socclk_fine_grained: false,
        fclk_fine_grained: false,
        thermal_controller: 0x13,
        dc_by_gpio: false,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Effect {
    Delay(u64),
    Hotspot,
    Ack,
    Acdc,
    LogThrottling,
    PowerOff(Shutdown),
}
struct Model {
    hotspot: Option<i32>,
    limits: Option<Limits>,
    ack: Result<(), smu::Error>,
    effects: Vec<Effect>,
    /// The monotonic clock the handler reads.
    now_ns: u64,
    throttling: crate::amdgpu_smu_throttle::Throttling,
}
impl Platform for Model {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn throttling(&self) -> &crate::amdgpu_smu_throttle::Throttling {
        &self.throttling
    }
    async fn log_throttling(&mut self) {
        self.effects.push(Effect::LogThrottling);
    }
    async fn hotspot(&mut self) -> Option<i32> {
        self.effects.push(Effect::Hotspot);
        self.hotspot
    }
    fn limits(&self) -> Option<Limits> {
        self.limits
    }
    fn ack(&mut self) -> Result<(), smu::Error> {
        self.effects.push(Effect::Ack);
        self.ack
    }
    async fn reenable_acdc(&mut self) -> Result<(), smu::Error> {
        self.effects.push(Effect::Acdc);
        Ok(())
    }
    async fn delay_ms(&mut self, ms: u64) {
        self.effects.push(Effect::Delay(ms));
    }
    fn power_off(&mut self, reason: Shutdown) {
        self.effects.push(Effect::PowerOff(reason));
    }
}
fn model(hotspot: Option<i32>, limits: Option<Limits>) -> Model {
    Model {
        hotspot,
        limits,
        ack: Ok(()),
        effects: Vec::new(),
        now_ns: 0,
        throttling: crate::amdgpu_smu_throttle::Throttling::new(),
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}

fn navi22_thermal_sources_match_smu_v11_0_register_irq_handler() -> TestResult {
    let ids: Vec<(u8, u8)> = SOURCES.iter().map(|s| (s.client, s.src)).collect();
    if ids != [(0x0f, 0), (0x0f, 1), (0x16, 83), (0x1f, 0xfe)] {
        return TestResult::Fail("THM L2H/H2L, SMUIO GPIO19, MP1 0xfe");
    }
    for (iv, action) in [
        (iv(0x0f, 0, 0), Action::ConfirmSoftwareCtf),
        (iv(0x0f, 1, 0), Action::UnderTemperature),
        (iv(0x0f, 9, 0), Action::UnknownThermal(9)),
        (iv(0x16, 83, 0), Action::PowerOff(Shutdown::HardwareCtf)),
        (iv(0x1f, 0xfe, 7), Action::SmuToDriver(7)),
        (iv(0x1f, 0x10, 7), Action::Ignore),
        (iv(0x14, 181, 0), Action::Ignore),
    ] {
        if classify(&iv) != action {
            return TestResult::Fail("IV classification");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-thermal",
    navi22_thermal_sources_match_smu_v11_0_register_irq_handler
);

fn navi22_thermal_escalates_exactly_as_linux() -> TestResult {
    // Hardware CTF: immediate power-off, no delay or telemetry.
    let mut m = model(Some(40_000), Some(limits(118)));
    run(handle(&mut m, &iv(0x16, 83, 0)));
    if m.effects != vec![Effect::PowerOff(Shutdown::HardwareCtf)] {
        return TestResult::Fail("HW CTF must power off at once");
    }
    // L2H with a cool hotspot after the delay: nothing.
    let mut m = model(Some(117_999), Some(limits(118)));
    run(handle(&mut m, &iv(0x0f, 0, 0)));
    if m.effects != vec![Effect::Delay(SWCTF_DELAY_MS), Effect::Hotspot] {
        return TestResult::Fail("transient L2H escalated");
    }
    // L2H confirmed at the limit.
    let mut m = model(Some(118_000), Some(limits(118)));
    run(handle(&mut m, &iv(0x0f, 0, 0)));
    if m.effects.last()
        != Some(&Effect::PowerOff(Shutdown::SoftwareCtf {
            hotspot_milli: Some(118_000),
        }))
    {
        return TestResult::Fail("SW CTF not escalated");
    }
    // Unreadable hotspot, no board limit, or no limits at all: escalate.
    for (hotspot, limits) in [
        (None, Some(limits(118))),
        (Some(20_000), Some(limits(0))),
        (Some(20_000), None),
    ] {
        let mut m = model(hotspot, limits);
        run(handle(&mut m, &iv(0x0f, 0, 0)));
        if !matches!(
            m.effects.last(),
            Some(Effect::PowerOff(Shutdown::SoftwareCtf { .. }))
        ) {
            return TestResult::Fail("smu_swctf_delayed_work_handler fallback");
        }
    }
    // H2L only logs.
    let mut m = model(Some(20_000), Some(limits(118)));
    run(handle(&mut m, &iv(0x0f, 1, 0)));
    if !m.effects.is_empty() {
        return TestResult::Fail("H2L had effects");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-thermal",
    navi22_thermal_escalates_exactly_as_linux
);

fn navi22_smu_to_driver_acks_before_context_handling() -> TestResult {
    let mut m = model(None, Some(limits(118)));
    run(handle(&mut m, &iv(0x1f, 0xfe, CONTEXT_THERMAL_THROTTLING)));
    if m.effects != vec![Effect::Ack, Effect::LogThrottling] || m.throttling.count() != 1 {
        return TestResult::Fail("throttling context must ack, count, then log");
    }
    let mut m = model(None, Some(limits(118)));
    run(handle(&mut m, &iv(0x1f, 0xfe, CONTEXT_DC)));
    if m.effects != vec![Effect::Ack, Effect::Acdc] || status().ac != Some(false) {
        return TestResult::Fail("DC context must ack then re-arm AC/DC");
    }
    let mut m = model(None, Some(limits(118)));
    m.ack = Err(smu::Error::DeviceGone);
    run(handle(&mut m, &iv(0x1f, 0xfe, 0x2)));
    if m.effects != vec![Effect::Ack] || status().last_error != Some(smu::Error::DeviceGone) {
        return TestResult::Fail("unknown context / failed ack");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-thermal",
    navi22_smu_to_driver_acks_before_context_handling
);

/// PMFW reports throttling through the SMU-to-driver interrupt and nothing
/// else does: every interrupt is acknowledged and counted
/// (`smu->throttle_int_counter`), and the ASIC logger runs once per
/// `throttling_logging_rs` window however long the storm lasts.
fn navi22_throttling_interrupt_logs_once_per_window() -> TestResult {
    use crate::amdgpu_smu_throttle::LOG_INTERVAL_NS;
    let throttle = iv(0x1f, 0xfe, CONTEXT_THERMAL_THROTTLING);
    // The first interrupt may arrive at any uptime.
    let mut m = model(None, Some(limits(118)));
    m.now_ns = 31_000_000_000;
    let start = m.now_ns;
    for _ in 0..200 {
        run(handle(&mut m, &throttle));
        m.now_ns += 250_000_000;
    }
    // 200 interrupts over 50 s: one window.
    let logs = |m: &Model| {
        m.effects
            .iter()
            .filter(|e| **e == Effect::LogThrottling)
            .count()
    };
    let acks = |m: &Model| m.effects.iter().filter(|e| **e == Effect::Ack).count();
    if (logs(&m), acks(&m), m.throttling.count()) != (1, 200, 200) {
        return TestResult::Fail("one log per window, every interrupt acked and counted");
    }
    if m.effects[..2] != [Effect::Ack, Effect::LogThrottling] {
        return TestResult::Fail("the first interrupt of a window is the one logged");
    }
    // The first interrupt past the window logs again, once.
    m.now_ns = start + LOG_INTERVAL_NS + 1;
    run(handle(&mut m, &throttle));
    run(handle(&mut m, &throttle));
    if (logs(&m), m.throttling.count()) != (2, 202) {
        return TestResult::Fail("the window must reopen");
    }
    // Other contexts never reach the logger or the counter.
    let mut m = model(None, Some(limits(118)));
    run(handle(&mut m, &iv(0x1f, 0xfe, 0x2)));
    run(handle(&mut m, &iv(0x0f, 1, 0)));
    if logs(&m) != 0 || m.throttling.count() != 0 {
        return TestResult::Fail("only THERMAL_THROTTLING is throttling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-thermal",
    navi22_throttling_interrupt_logs_once_per_window
);
