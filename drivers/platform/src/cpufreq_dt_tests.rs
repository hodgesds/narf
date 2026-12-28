// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for cpufreq-dt, with a clock and a regulator that write down what is asked
//! of them.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::cpufreq_policy::bench::Bench;
use narf_power::cpufreq_policy::Driver;
use narf_power::energy_model;
use narf_regulator::{Constraints, RegulatorProvider};

use super::*;
use crate::bcm2835_mbox::{Error, FirmwareClockProvider, FirmwareClockTransport};

const CLOCKS: u32 = 0x7c01;
const RAIL: u32 = 0x7c02;
const TABLE: u32 = 0x7c03;
const PI_CLOCKS: u32 = 0x7c04;
/// Nobody registers it.
const MISSING: u32 = 0x7c05;

/// What was asked of the hardware, in its order: a rate of the clock in Hz, or a
/// voltage of the regulator in uV.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Asked {
    Rate(u64),
    Voltage(u32),
}
use Asked::{Rate, Voltage};

#[derive(Debug)]
struct Hardware {
    rate: IrqSafeSpinLock<u64>,
    asked: IrqSafeSpinLock<Vec<Asked>>,
    /// How often the regulator was turned on.
    enabled: AtomicU32,
    /// The fastest rate that the clock takes.
    fastest: IrqSafeSpinLock<u64>,
}

impl Hardware {
    fn new(rate: u64) -> Arc<Self> {
        Arc::new(Self {
            rate: IrqSafeSpinLock::new(rate),
            asked: IrqSafeSpinLock::new(Vec::new()),
            enabled: AtomicU32::new(0),
            fastest: IrqSafeSpinLock::new(u64::MAX),
        })
    }

    /// What was asked since the last call.
    fn asked(&self) -> Vec<Asked> {
        core::mem::take(&mut *self.asked.lock())
    }
}

struct FakeClock(Arc<Hardware>);

impl narf_clk::ClockProvider for FakeClock {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, ClockError> {
        Ok(*self.0.rate.lock())
    }

    fn set_rate(&self, _specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        if rate_hz > *self.0.fastest.lock() {
            return Err(ClockError::Hardware);
        }
        self.0.asked.lock().push(Rate(rate_hz));
        *self.0.rate.lock() = rate_hz;
        Ok(rate_hz)
    }

    fn round_rate(&self, _specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        Ok(rate_hz)
    }
}

#[derive(Debug)]
struct FakeRail(Arc<Hardware>);

impl RegulatorProvider for FakeRail {
    fn enable(&self) -> Result<(), RegulatorError> {
        self.0.enabled.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn disable(&self) -> Result<(), RegulatorError> {
        Ok(())
    }

    fn set_voltage_uv(&self, min_uv: u32, _max_uv: u32) -> Result<u32, RegulatorError> {
        self.0.asked.lock().push(Voltage(min_uv));
        Ok(min_uv)
    }

    fn voltage_uv(&self) -> u32 {
        0
    }

    fn is_enabled(&self) -> bool {
        self.0.enabled.load(Ordering::Relaxed) != 0
    }
}

/// The tree of a machine `machine` with these CPUs. `points` writes the properties of
/// the points of the table [`TABLE`], which all CPUs may share.
fn tree(
    machine: &str,
    cpus: &[&dyn Fn(&mut FdtBuilder)],
    points: &[&dyn Fn(&mut FdtBuilder)],
) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.string("compatible", machine);
    b.begin("clock-controller");
    b.cells("#clock-cells", &[1]).cells("phandle", &[CLOCKS]);
    b.end();
    b.begin("absent-controller");
    b.cells("#clock-cells", &[1]).cells("phandle", &[MISSING]);
    b.end();
    b.begin("cpus");
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    for (at, properties) in cpus.iter().enumerate() {
        b.begin(&format!("cpu@{at}"));
        b.string("device_type", "cpu").cells("reg", &[at as u32]);
        properties(&mut b);
        b.end();
    }
    b.end();
    b.begin("opp-table");
    b.string("compatible", "operating-points-v2");
    b.prop("opp-shared", &[]).cells("phandle", &[TABLE]);
    for (at, properties) in points.iter().enumerate() {
        b.begin(&format!("opp-{at}"));
        properties(&mut b);
        b.end();
    }
    b.end();
    b.finish()
}

/// A point of `mhz`.
fn point(b: &mut FdtBuilder, mhz: u32, microvolt: &[u32]) {
    b.cells("opp-hz", &[0, mhz * 1_000_000])
        .cells("opp-microvolt", microvolt);
}

fn logical(affinity: u32) -> Option<u32> {
    (affinity < 8).then(|| Bench::cpu(affinity as usize))
}

fn present(count: usize) -> CpuMask {
    (0..count).map(|at| Bench::cpu(at) as usize).collect()
}

/// The policy of two CPUs whose clock starts at 600 MHz.
fn clock_and_voltage(bench: &Bench, hardware: &Hardware) -> Result<(), &'static str> {
    if bench.online(0).is_err() || bench.online(1).is_err() {
        return Err("the CPUs get no policy");
    }
    let both = format!("{} {}\n", Bench::cpu(0), Bench::cpu(1));
    let shown = [
        ("scaling_driver", "cpufreq-dt\n"),
        ("related_cpus", both.as_str()),
        ("scaling_available_frequencies", "600000 1000000 1200000 \n"),
        ("scaling_boost_frequencies", "1500000 \n"),
        ("cpuinfo_transition_latency", "300000\n"),
        ("cpuinfo_cur_freq", "600000\n"),
    ];
    if shown.iter().any(|(file, text)| !bench.shows(0, file, text)) {
        return Err("a file does not show what Linux's does");
    }
    // 100 * 0.8^2 * 600 mW, and so on.
    let model = energy_model::perf_domain(Bench::cpu(1)).unwrap_or_default();
    let states = model.states.iter();
    let states: Vec<_> = states.map(|state| (state.frequency, state.power)).collect();
    let expected = [
        (600_000, 38_400),
        (1_000_000, 81_000),
        (1_200_000, 120_000),
        (1_500_000, 216_000),
    ];
    if model.cpus != present(2) || states != expected {
        return Err("the CPUs do not get the energy model of their points");
    }
    if bench.write(0, "scaling_governor", "userspace").is_err() {
        return Err("there is no userspace governor");
    }
    let _ = hardware.asked();
    let steps = [
        // The voltage goes up first, and down last.
        ("1200000", [Voltage(1_000_000), Rate(1_200_000_000)]),
        ("600000", [Rate(600_000_000), Voltage(800_000)]),
        ("1000000", [Voltage(900_000), Rate(1_000_000_000)]),
    ];
    for (speed, expected) in steps {
        if bench.write(0, "scaling_setspeed", speed).is_err() || hardware.asked() != expected {
            return Err("clock and voltage do not change in Linux's order");
        }
    }
    if hardware.enabled.load(Ordering::Relaxed) != 1 {
        return Err("the regulator is not turned on once");
    }
    // The clock refuses: the frequency stays what it was.
    *hardware.fastest.lock() = 1_100_000_000;
    let _ = bench.write(0, "scaling_setspeed", "1200000");
    if hardware.asked() != [Voltage(1_000_000)] || !bench.shows(0, "scaling_cur_freq", "1000000\n")
    {
        return Err("a clock that refuses is not noticed");
    }
    *hardware.fastest.lock() = u64::MAX;
    let _ = bench.write(0, "scaling_setspeed", "1200000");
    bench.suspend();
    if *hardware.rate.lock() != 1_000_000_000 {
        return Err("the CPUs do not sleep at the point for that");
    }
    bench.resume();
    // The policy keeps its limits while its CPUs are gone.
    if bench.write(0, "scaling_max_freq", "1000000").is_err() {
        return Err("the policy takes no limit");
    }
    bench.offline(1);
    bench.offline(0);
    if bench.online(0).is_err() || !bench.shows(0, "scaling_max_freq", "1000000\n") {
        return Err("the limits do not outlive the CPUs");
    }
    Ok(())
}

/// `dev_pm_opp_set_rate`, and what the table says of the policy.
fn smoke_cpufreq_dt_clock_and_voltage() -> TestResult {
    let hardware = Hardware::new(600_000_000);
    narf_clk::register_provider(CLOCKS, Arc::new(FakeClock(hardware.clone())));
    let rail = Arc::new(FakeRail(hardware.clone()));
    let constraints = Constraints {
        min_uv: 700_000,
        max_uv: 1_250_000,
        always_on: false,
        boot_on: false,
    };
    if narf_regulator::register_provider(RAIL, "vdd-cpufreq-dt", rail, constraints).is_err() {
        return TestResult::Fail("the regulator is not registered");
    }
    let cpu = |b: &mut FdtBuilder| {
        b.cells("clocks", &[CLOCKS, 0])
            .cells("operating-points-v2", &[TABLE])
            .cells("cpu-supply", &[RAIL])
            .cells("dynamic-power-coefficient", &[100]);
    };
    let blob = tree(
        "test,board",
        &[&cpu, &cpu],
        &[
            &|b| {
                point(b, 600, &[800_000]);
                b.cells("clock-latency-ns", &[300_000]);
            },
            &|b| {
                point(b, 1000, &[900_000, 850_000, 950_000]);
                b.prop("opp-suspend", &[]);
            },
            &|b| point(b, 1200, &[1_000_000]),
            // More than the regulator gives.
            &|b| point(b, 1400, &[1_300_000]),
            &|b| {
                point(b, 1500, &[1_200_000]);
                b.prop("turbo-mode", &[]);
            },
        ],
    );
    let driver = CpufreqDt::new(&blob, &present(2), &logical);
    let Ok(Some(driver)) = driver else {
        return TestResult::Fail("the machine gets no driver");
    };
    let bench = Bench::new(Arc::new(driver));
    let result = clock_and_voltage(&bench, &hardware);
    drop(bench);
    narf_clk::unregister_provider(CLOCKS);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/platform/cpufreq_dt",
    smoke_cpufreq_dt_clock_and_voltage
);

/// `cpufreq_dt_platdev_init` and `dt_cpufreq_early_init`.
fn smoke_cpufreq_dt_machines() -> TestResult {
    narf_clk::register_provider(CLOCKS, Arc::new(FakeClock(Hardware::new(600_000_000))));
    let v2 = |b: &mut FdtBuilder| {
        b.cells("clocks", &[CLOCKS, 0])
            .cells("operating-points-v2", &[TABLE]);
    };
    // kHz and uV.
    let v1 = |b: &mut FdtBuilder| {
        b.cells("clocks", &[CLOCKS, 0])
            .cells("operating-points", &[1_000_000, 900_000, 600_000, 800_000]);
    };
    let bare = |b: &mut FdtBuilder| {
        b.cells("clocks", &[CLOCKS, 0]);
    };
    let no_clock = |b: &mut FdtBuilder| {
        b.cells("operating-points-v2", &[TABLE]);
    };
    let later = |b: &mut FdtBuilder| {
        b.cells("clocks", &[MISSING, 0])
            .cells("operating-points-v2", &[TABLE]);
    };
    // What the driver of two such CPUs has, as groups of CPUs, or why there is none.
    let of = |machine: &str, cpus: [&dyn Fn(&mut FdtBuilder); 2]| {
        let blob = tree(machine, &cpus, &[&|b| point(b, 600, &[800_000])]);
        CpufreqDt::new(&blob, &present(2), &logical).map(|driver| {
            driver.map(|driver| {
                let groups = driver.groups.iter();
                let sizes: Vec<usize> = groups.map(|group| group.of.cpus.count()).collect();
                (sizes, driver.flags().governor_per_policy)
            })
        })
    };
    type Found = Result<Option<(Vec<usize>, bool)>, DtError>;
    let one = |per_policy: bool| -> Found { Ok(Some((alloc::vec![2], per_policy))) };
    let empty: Found = Err(DtError::Refused("OPP table can't be empty"));
    let clk: Found = Err(DtError::Refused("failed to get clk"));
    let cases = [
        (of("test,board", [&v2, &v2]), one(false)),
        // Its CPUs have a driver of their own.
        (of("qcom,sdm845", [&v2, &v2]), Ok(None)),
        // The old property is only for machines that are known to need it.
        (of("test,board", [&v1, &v1]), Ok(None)),
        (of("rockchip,rk3288", [&v1, &v1]), one(false)),
        (of("rockchip,rk3399", [&v2, &v2]), one(true)),
        // All CPUs, or none.
        (of("test,board", [&v2, &bare]), empty.clone()),
        (of("rockchip,rk3288", [&bare, &bare]), empty),
        (of("test,board", [&no_clock, &no_clock]), clk),
        (of("test,board", [&later, &later]), Err(DtError::Deferred)),
    ];
    narf_clk::unregister_provider(CLOCKS);
    match cases.iter().all(|(found, expected)| found == expected) {
        true => TestResult::Pass,
        false => TestResult::Fail("a machine gets another driver than from Linux"),
    }
}
kernel_test_in!("drivers/platform/cpufreq_dt", smoke_cpufreq_dt_machines);

/// The firmware of a Raspberry Pi, whose clock goes from 600 to 1750 MHz.
struct PiFirmware(Arc<AtomicU32>);

impl FirmwareClockTransport for PiFirmware {
    fn get_clock_rate(&self, _clock: ClockId) -> Result<u32, Error> {
        Ok(self.0.load(Ordering::Relaxed))
    }

    fn set_clock_rate(&self, _clock: ClockId, rate_hz: u32) -> Result<u32, Error> {
        self.0.store(rate_hz, Ordering::Relaxed);
        Ok(rate_hz)
    }

    fn clock_rate_range(&self, _clock: ClockId) -> Result<(u32, u32), Error> {
        Ok((600_000_000, 1_750_000_000))
    }
}

/// `raspberrypi_cpufreq_probe`.
fn smoke_cpufreq_raspberrypi() -> TestResult {
    let mut b = FdtBuilder::new();
    b.string("compatible", "raspberrypi,4-model-b");
    b.begin("clocks");
    b.string("compatible", FIRMWARE_CLOCKS_COMPATIBLE);
    b.cells("#clock-cells", &[1]).cells("phandle", &[PI_CLOCKS]);
    b.end();
    let blob = b.finish();
    let new = || CpufreqDt::new(&blob, &present(4), &logical);
    if new().err() != Some(DtError::Deferred) {
        return TestResult::Fail("the driver does not wait for the firmware's clocks");
    }
    let rate = Arc::new(AtomicU32::new(600_000_000));
    let provider = FirmwareClockProvider::new(PiFirmware(rate.clone()));
    narf_clk::register_provider(PI_CLOCKS, Arc::new(provider));
    let driver = new();
    narf_clk::unregister_provider(PI_CLOCKS);
    let Ok(Some(driver)) = driver else {
        return TestResult::Fail("a Raspberry Pi gets no driver");
    };
    let bench = Bench::new(Arc::new(driver));
    if (0..4).any(|at| bench.online(at).is_err()) || bench.dir(Some(1)).is_some() {
        return TestResult::Fail("the CPUs do not share one policy");
    }
    // Every 100 MHz, the last one above what the clock can do.
    let mut all = alloc::string::String::new();
    for khz in (600_000..=1_800_000).step_by(100_000) {
        all += &format!("{khz} ");
    }
    all.push('\n');
    if !bench.shows(0, "scaling_available_frequencies", &all) {
        return TestResult::Fail("the frequencies are not Linux's");
    }
    let set = |khz: &str| {
        let _ = bench.write(0, "scaling_governor", "userspace");
        let _ = bench.write(0, "scaling_setspeed", khz);
        rate.load(Ordering::Relaxed)
    };
    if set("1000000") != 1_000_000_000 || set("1800000") != 1_750_000_000 {
        return TestResult::Fail("the firmware is not asked for the frequency");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/cpufreq_dt", smoke_cpufreq_raspberrypi);
