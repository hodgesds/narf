// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn limits(fan: bool) -> Limits {
    Limits {
        edge_crit_milli: 100_000,
        edge_emergency_milli: 105_000,
        hotspot_crit_milli: 110_000,
        hotspot_emergency_milli: 115_000,
        mem_crit_milli: 100_000,
        mem_emergency_milli: 105_000,
        software_shutdown_c: 118,
        fan_max_rpm: fan.then_some(3300),
        ppt_table_w: 203,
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
fn metrics(hotspot_c: i32, throttlers: u32) -> Metrics {
    Metrics {
        edge_milli: 52_000,
        hotspot_milli: hotspot_c * 1000,
        mem_milli: 60_000,
        fan_rpm: 1450,
        socket_power_w: 171,
        vddsoc_mv: Some(1000),
        gfx_mhz: 2554,
        uclk_mhz: 1000,
        throttlers,
        ..Metrics::default()
    }
}
fn state(limits: Option<Limits>, ppt_default_w: Option<u32>) -> Snapshot {
    Snapshot {
        limits,
        ppt_default_w,
        error: None,
        metrics: None,
        reads: 0,
    }
}

/// The SMU owner as a sensor reader sees it: every read that reaches it is
/// recorded, in order.
struct Smu {
    metrics: Metrics,
    answer: Result<(), smu::Error>,
    reads: Vec<Sensor>,
}
impl Source for Smu {
    async fn read(&mut self, sensor: Sensor) -> Result<Value, smu::Error> {
        self.reads.push(sensor);
        self.answer?;
        Ok(match sensor {
            Sensor::Metrics => Value::Metrics(self.metrics),
            Sensor::FanPwm => Value::FanPwm(Some(96)),
            Sensor::Vddgfx => Value::Vddgfx(1150),
            Sensor::PowerLimit => Value::PowerLimit(186),
        })
    }
}
fn owner(hotspot_c: i32) -> Smu {
    Smu {
        metrics: metrics(hotspot_c, 0),
        answer: Ok(()),
        reads: Vec::new(),
    }
}
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
/// Run `test` against a scratch published snapshot, then restore the one
/// that was there.
fn with_published<T>(test: impl FnOnce() -> T) -> T {
    let saved = *SNAPSHOT.lock();
    *SNAPSHOT.lock() = None;
    let result = test();
    *SNAPSHOT.lock() = saved;
    result
}

/// Starting an owner spawns no poller and asks PMFW nothing: an idle system
/// has no SMU sensor traffic. (The removed monitor was a task spawned here
/// that sampled at once and every second after.)
fn navi22_power_start_polls_nothing() -> TestResult {
    with_published(|| {
        let tasks = narf_scheduler::total_task_count();
        seed(Some(limits(true)), Some(186));
        if narf_scheduler::total_task_count() != tasks {
            return TestResult::Fail("starting the power owner spawned a task");
        }
        let s = snapshot().unwrap();
        if (s.reads, s.metrics, s.error) != (0, None, None) {
            return TestResult::Fail("a new owner already carries a reading");
        }
        // Nothing to report to the power service until a reader asks.
        if s.edge_milli(0, u64::MAX).is_some() {
            return TestResult::Fail("temperature without a read");
        }
        // A recovered owner keeps the PMFW default it could not re-read.
        seed(Some(limits(true)), None);
        if snapshot().unwrap().ppt_default_w != Some(186) {
            return TestResult::Fail("default power limit lost across recovery");
        }
        TestResult::Pass
    })
}
kernel_test_in!("drivers/gpu/navi22-power", navi22_power_start_polls_nothing);

/// A hwmon read asks the owner for exactly what Linux's getter for that
/// attribute reads, when it is read; labels and board limits ask nothing.
fn navi22_hwmon_reads_each_attribute_on_demand() -> TestResult {
    let s = state(Some(limits(true)), Some(186));
    let mut smu = owner(77);
    for name in [
        "temp1_label",
        "temp2_crit",
        "temp3_crit_hyst",
        "temp2_emergency",
        "pwm1_enable",
        "pwm1_max",
        "fan1_max",
        "fan1_enable",
        "in0_label",
        "power1_cap_default",
        "power1_label",
        "freq2_label",
    ] {
        if run(show(&mut smu, Some(&s), name)).unwrap().is_empty() {
            return TestResult::Fail("static attribute without a value");
        }
    }
    if !smu.reads.is_empty() {
        return TestResult::Fail("a label or board limit reached the SMU");
    }
    for (name, sensor) in [
        ("temp1_input", Sensor::Metrics),
        ("temp2_input", Sensor::Metrics),
        ("temp3_input", Sensor::Metrics),
        ("fan1_input", Sensor::Metrics),
        ("fan1_target", Sensor::Metrics),
        ("in1_input", Sensor::Metrics),
        ("power1_average", Sensor::Metrics),
        ("power1_input", Sensor::Metrics),
        ("freq1_input", Sensor::Metrics),
        ("freq2_input", Sensor::Metrics),
        ("pwm1", Sensor::FanPwm),
        ("in0_input", Sensor::Vddgfx),
        ("power1_cap", Sensor::PowerLimit),
    ] {
        smu.reads.clear();
        if run(show(&mut smu, Some(&s), name)).unwrap().is_empty() || smu.reads != vec![sensor] {
            return TestResult::Fail("one read of the attribute's own sensor");
        }
    }
    // Every read is fresh: the value shown is the one the owner returned
    // for this read, not one kept from an earlier reader.
    assert_eq!(
        run(show(&mut smu, Some(&s), "temp2_input")).unwrap(),
        "77000\n"
    );
    smu.metrics = metrics(81, 0);
    assert_eq!(
        run(show(&mut smu, Some(&s), "temp2_input")).unwrap(),
        "81000\n"
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_hwmon_reads_each_attribute_on_demand
);

fn navi22_hwmon_follows_linux_amdgpu_units_and_visibility() -> TestResult {
    let names = attributes(true);
    if names.len() != 39 || !names.contains(&"fan1_target") || !names.contains(&"fan1_enable") {
        return TestResult::Fail("SMU11 fan attributes");
    }
    if attributes(false)
        .iter()
        .any(|n| n.starts_with("pwm") || n.starts_with("fan"))
    {
        return TestResult::Fail("fanless board exposes fan attributes");
    }
    let mut smu = owner(77);
    // Without board limits a limit reads empty, never as a fake zero.
    let bare = state(None, None);
    for name in [
        "temp2_crit",
        "fan1_max",
        "power1_cap_default",
        "power1_cap_min",
        "power1_cap_max",
    ] {
        if !run(show(&mut smu, Some(&bare), name)).unwrap().is_empty() {
            return TestResult::Fail("fake value before data");
        }
    }
    let table = state(Some(limits(true)), None);
    if run(show(&mut smu, Some(&table), "power1_cap_default")).unwrap() != "203000000\n" {
        return TestResult::Fail("table AC limit fallback");
    }
    let s = state(Some(limits(true)), Some(186));
    for (name, value) in [
        ("temp1_input", "52000\n"),
        ("temp2_input", "77000\n"),
        ("temp3_input", "60000\n"),
        ("temp2_label", "junction\n"),
        ("temp1_crit", "100000\n"),
        ("temp2_crit", "110000\n"),
        ("temp3_crit_hyst", "-273150\n"),
        ("temp2_emergency", "115000\n"),
        ("pwm1", "96\n"),
        ("pwm1_enable", "2\n"),
        ("fan1_input", "1450\n"),
        ("fan1_target", "1450\n"),
        ("fan1_enable", "0\n"),
        ("fan1_max", "3300\n"),
        ("in0_input", "1150\n"),
        ("in1_input", "1000\n"),
        ("in1_label", "vddsoc\n"),
        ("power1_average", "171000000\n"),
        ("power1_input", "171000000\n"),
        ("power1_cap", "186000000\n"),
        ("power1_cap_default", "186000000\n"),
        ("power1_cap_min", "142000000\n"),
        ("power1_cap_max", "203000000\n"),
        ("freq1_input", "2554000000\n"),
        ("freq2_input", "1000000000\n"),
    ] {
        if run(show(&mut smu, Some(&s), name)).unwrap() != value {
            return TestResult::Fail("hwmon value or unit");
        }
    }
    for name in &names {
        if run(show(&mut smu, Some(&s), name)).unwrap().is_empty() {
            return TestResult::Fail("visible attribute without a value");
        }
    }
    smu.metrics.vddsoc_mv = None;
    smu.metrics.socket_power_w = u16::MAX;
    assert_eq!(run(show(&mut smu, Some(&s), "in1_input")).unwrap(), "");
    assert_eq!(run(show(&mut smu, Some(&s), "power1_input")).unwrap(), "");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_hwmon_follows_linux_amdgpu_units_and_visibility
);

/// A `power1_cap` write is validated like Linux's `smu_set_ppt_limit`:
/// out-of-range values are rejected, never clamped (Linux -EINVAL), and 0
/// does not mean the default for the current limit type hwmon uses.
fn navi22_power_cap_write_validates_like_linux() -> TestResult {
    let limits = Some(limits(true));
    if power_cap_request(limits, b"186000000\n") != Ok(186)
        || power_cap_request(limits, b"142000000") != Ok(142)
        || power_cap_request(limits, b"203000000\n") != Ok(203)
        || power_cap_request(limits, b"186500000\n") != Ok(186)
    {
        return TestResult::Fail("valid cap write");
    }
    for bytes in [
        b"141000000\n".as_slice(),
        b"204000000\n",
        b"0\n",
        b"186W\n",
        b"",
    ] {
        if power_cap_request(limits, bytes) != Err(FsError::InvalidData) {
            return TestResult::Fail("out-of-range cap write must be rejected");
        }
    }
    if power_cap_request(None, b"186000000\n") != Err(FsError::NoDevice) {
        return TestResult::Fail("cap write without board limits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_power_cap_write_validates_like_linux
);

/// `pp_dpm_*` files are Linux's `smu_cmn_print_dpm_clk_levels`: the DPM
/// levels with the current level marked, a fine-grained clock's range
/// instead of a level list, and deep sleep as an `S:` line.
fn navi22_pp_dpm_renders_linux_format() -> TestResult {
    // Discrete: the current level is marked, the rest carry a trailing space.
    if render_pp_dpm(&[500, 1000, 2000], 1000, false) != "0: 500Mhz \n1: 1000Mhz *\n2: 2000Mhz \n" {
        return TestResult::Fail("discrete level marking");
    }
    // Within 25 MHz of a level marks that level.
    if render_pp_dpm(&[500, 1000, 2000], 1010, false) != "0: 500Mhz \n1: 1000Mhz *\n2: 2000Mhz \n" {
        return TestResult::Fail("25 MHz level match");
    }
    // Deep sleep: the S: line, then levels numbered from 1, no mark.
    if render_pp_dpm(&[500, 1000, 2000], 200, false)
        != "S: 200Mhz *\n1: 500Mhz \n2: 1000Mhz \n3: 2000Mhz \n"
    {
        return TestResult::Fail("deep sleep levels");
    }
    // Fine-grained: the current clock at the max, between min and max, and
    // in deep sleep.
    if render_pp_dpm(&[500, 2622], 2622, true) != "0: 500Mhz \n1: 2622Mhz *\n"
        || render_pp_dpm(&[500, 2622], 1830, true) != "0: 500Mhz \n1: 1830Mhz *\n2: 2622Mhz \n"
        || render_pp_dpm(&[500, 2622], 200, true) != "S: 200Mhz *\n1: 500Mhz \n2: 2622Mhz \n"
    {
        return TestResult::Fail("fine-grained range");
    }
    // A single-level fine-grained table prints the one level.
    if render_pp_dpm(&[1000], 1000, true) != "0: 1000Mhz *\n"
        || !render_pp_dpm(&[], 1000, false).is_empty()
    {
        return TestResult::Fail("single or empty level table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_pp_dpm_renders_linux_format
);

/// A failed read is that read's errno and nothing else: static attributes
/// still answer, and the next read asks again.
fn navi22_hwmon_failed_read_and_recovery() -> TestResult {
    let s = state(Some(limits(true)), Some(186));
    for (cause, errno) in [
        (smu::Error::Timeout, FsError::TransferTimedOut),
        (smu::Error::TelemetryPending, FsError::TransferTimedOut),
        (smu::Error::Rejected(0xfd), FsError::InvalidData),
        (smu::Error::Busy, FsError::Busy),
        (smu::Error::DeviceGone, FsError::NoDevice),
    ] {
        let mut smu = owner(73);
        smu.answer = Err(cause);
        for attr in [
            "freq1_input",
            "freq2_input",
            "power1_average",
            "power1_input",
            "power1_cap",
            "temp2_input",
            "in0_input",
            "fan1_input",
            "pwm1",
        ] {
            assert_eq!(run(show(&mut smu, Some(&s), attr)), Err(errno));
        }
        let asked = smu.reads.len();
        for (attr, value) in [
            ("freq1_label", "sclk\n"),
            ("temp2_crit", "110000\n"),
            ("power1_cap_default", "186000000\n"),
            ("fan1_max", "3300\n"),
        ] {
            assert_eq!(run(show(&mut smu, Some(&s), attr)).unwrap(), value);
        }
        assert_eq!(smu.reads.len(), asked);
        smu.answer = Ok(());
        smu.metrics = metrics(65, 0);
        assert_eq!(
            run(show(&mut smu, Some(&s), "temp2_input")).unwrap(),
            "65000\n"
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_hwmon_failed_read_and_recovery
);

/// A suspended, recovering or lost owner refuses readers with its error
/// before anything waits on the platform owner (Linux
/// `amdgpu_pm_get_access_if_active`).
fn navi22_power_stopped_owner_refuses_readers() -> TestResult {
    assert_eq!(gate(None), Err(smu::Error::Busy));
    assert_eq!(gate(Some(&state(Some(limits(true)), None))), Ok(()));
    with_published(|| {
        // No owner: a reader is refused without reaching the platform.
        assert_eq!(run(read(Sensor::Metrics)), Err(smu::Error::Busy));
        seed(Some(limits(true)), Some(186));
        note(&Ok(Value::Metrics(metrics(70, 0))), 1_000);
        stop(None);
        assert_eq!(run(read(Sensor::Metrics)), Err(smu::Error::Busy));
        // A read that was already at the owner is not recorded.
        note(&Ok(Value::Metrics(metrics(90, 0))), 2_000);
        let s = snapshot().unwrap();
        assert_eq!((s.reads, s.metrics), (1, Some((1_000, metrics(70, 0)))));
        // Nor is the stopped owner's last reading a current temperature.
        assert_eq!(s.edge_milli(1_000, u64::MAX), None);
        stop(Some(smu::Error::DeviceGone));
        assert_eq!(run(read(Sensor::Vddgfx)), Err(smu::Error::DeviceGone));
        // Recovery starts a clean owner.
        seed(Some(limits(true)), None);
        let s = snapshot().unwrap();
        assert_eq!((s.reads, s.metrics, s.error), (0, None, None));
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_power_stopped_owner_refuses_readers
);

/// The first metrics read is a reading, not an event. PMFW's throttler
/// status is a field of it; throttling is reported by PMFW's interrupt
/// (`amdgpu_navi22_thermal`), so a read with throttlers set, at boot or
/// later, counts and reports nothing.
fn navi22_power_first_read_reports_no_throttling() -> TestResult {
    with_published(|| {
        let before = crate::amdgpu_navi22_thermal::status().throttling;
        seed(Some(limits(true)), Some(186));
        // THROTTLER_TEMP_HOTSPOT_BIT (2): "temp-hotspot", as the removed
        // poller reported 31 s into every boot.
        let first = metrics(70, 1 << 2);
        note(&Ok(Value::Metrics(first)), 31_000_000_000);
        let s = snapshot().unwrap();
        if (s.reads, s.metrics, s.error) != (1, Some((31_000_000_000, first)), None) {
            return TestResult::Fail("the read is recorded as a reading");
        }
        note(&Ok(Value::Metrics(metrics(70, 0))), 32_000_000_000);
        note(&Ok(Value::Metrics(metrics(70, 1 << 2))), 33_000_000_000);
        if crate::amdgpu_navi22_thermal::status().throttling != before {
            return TestResult::Fail("a metrics read was counted as throttling");
        }
        // Only a metrics read replaces the reading; every read is counted.
        note(&Ok(Value::Vddgfx(1150)), 34_000_000_000);
        note(&Err(smu::Error::Rejected(0xfe)), 35_000_000_000);
        let s = snapshot().unwrap();
        if s.reads != 5 || s.metrics.map(|(at, _)| at) != Some(33_000_000_000) {
            return TestResult::Fail("reads counted, last metrics kept");
        }
        // The power service sees that reading while it is current.
        assert_eq!(s.edge_milli(33_000_000_000 + 5, 10), Some(52_000));
        assert_eq!(s.edge_milli(33_000_000_000 + 11, 10), None);
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    navi22_power_first_read_reports_no_throttling
);

/// Restore a `None`-returning GPU provider after the end-to-end test,
/// mirroring the hwmon CPU-provider tests: the fused snapshot must not keep
/// a test's provider afterwards.
fn restore_none_gpu_provider() {
    use alloc::sync::Arc;
    let cap = narf_power::bootstrap_power_authority();
    let providers = narf_power::service::StateProviders {
        ac_adapter: None,
        lid: None,
        battery: None,
        cpu_temp_mc: None,
        gpu_temp_mc: Some(Arc::new(|| None)),
    };
    let _ = narf_power::service::register_state_providers(&cap, providers);
}

/// End to end: what a sensor reader fetched from the Navi22 owner reaches
/// the power service's fused snapshot as `gpu_temp_mc` once the provider is
/// registered, and a snapshot before any reader asked carries none: the
/// power service itself never asks the SMU.
fn smu_temp_provider_fuses_into_power_snapshot() -> TestResult {
    with_published(|| {
        seed(Some(limits(true)), Some(186));
        crate::amdgpu_smu_temp::register_gpu_temp_provider();
        // Taking the service's snapshot runs the provider. It asks this
        // owner for nothing, and the owner has nothing to report yet.
        let _ = narf_power::service::snapshot();
        let now = narf_time::monotonic_ns();
        let idle = crate::amdgpu_smu_temp::gpu_temp_mc_from(snapshot(), None, None, now);
        let reads = snapshot().unwrap().reads;
        note(&Ok(Value::Metrics(metrics(70, 0))), now);
        let direct = crate::amdgpu_smu_temp::gpu_temp_mc();
        let fused = narf_power::service::snapshot().gpu_temp_mc;
        restore_none_gpu_provider();
        if idle.is_some() || reads != 0 {
            return TestResult::Fail("the power service snapshot read a sensor");
        }
        if direct != Some(52_000) {
            return TestResult::Fail("provider must report the reader's Navi22 edge reading");
        }
        if fused != Some(52_000) {
            return TestResult::Fail("snapshot gpu_temp_mc must carry the edge reading");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/gpu/smu-temp",
    smu_temp_provider_fuses_into_power_snapshot
);

/// The #3195 surface covers every RDNA2 discrete ASIC, not just Navi22:
/// `claim_navi22`/`for_pci_id` match Navi21/22/23/24, so the DRM card
/// dispatch serves all four from the Navi22 platform. A foreign vendor
/// never gets the controls.
fn rdna2_discrete_dispatch_covers_all_four_asics() -> TestResult {
    use crate::drm_registry::DrmCard;
    for profile in crate::amdgpu_rdna2::PROFILES {
        let card = crate::drm_devfs_bridge::AmdgpuCard::new(
            alloc::string::String::new(),
            crate::amdgpu::AMD_VENDOR,
            profile.pci_ids[0],
            0,
            0,
            None,
        );
        if !card.pp_dpm_clocks() {
            return TestResult::Fail("an RDNA2 discrete DID must get pp_dpm controls");
        }
    }
    let foreign = crate::drm_devfs_bridge::AmdgpuCard::new(
        alloc::string::String::new(),
        0x8086,
        crate::amdgpu_rdna2::NAVI22.pci_ids[0],
        0,
        0,
        None,
    );
    if foreign.pp_dpm_clocks() {
        return TestResult::Fail("a non-AMD card must not get pp_dpm controls");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    rdna2_discrete_dispatch_covers_all_four_asics
);
