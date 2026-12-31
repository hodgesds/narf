// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the policies: a driver without hardware, for CPUs that no machine
//! has. The tests do the work of the policies' tasks themselves, and say what time
//! it is.

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::affinity::CpuId;
use narf_scheduler::{CpuState, FreqHint};

use super::bench::Bench;
use super::dbs::Sample;
use super::follow;
use super::schedutil::{raw_khz, SugovCpu};
use super::{CpuFreqError, Driver, Flags, Frequency, PolicyOps, Relation, Running, Setup, Table};
use crate::freq_scale;

/// The hardware: the frequency that it has, and what was asked of it.
struct Machine {
    khz: u32,
    /// `(frequency, from the scheduler)`.
    asked: Vec<(u32, bool)>,
    offline: u32,
    fails: bool,
}

#[derive(Clone, Copy)]
struct Kind {
    flags: Flags,
    fast_switch: bool,
    /// How many CPUs share a policy.
    shared: usize,
}

struct Fake {
    kind: Kind,
    machine: Arc<IrqSafeSpinLock<Machine>>,
}

struct FakeOps(Arc<IrqSafeSpinLock<Machine>>);

const fn frequency(khz: u32, boost: bool) -> Frequency {
    Frequency {
        khz,
        data: khz / 1000,
        boost,
    }
}

const FREQUENCIES: [Frequency; 4] = [
    frequency(2_000_000, true),
    frequency(500_000, false),
    frequency(1_500_000, false),
    frequency(1_000_000, false),
];

impl Driver for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn flags(&self) -> Flags {
        self.kind.flags
    }

    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError> {
        let first = cpu as usize / self.kind.shared * self.kind.shared;
        Ok(Setup {
            cpus: (first..first + self.kind.shared).collect(),
            table: FREQUENCIES.to_vec(),
            range: (0, 0),
            transition_latency_ns: 20_000,
            transition_delay_us: 0,
            any_cpu: true,
            fast_switch: self.kind.fast_switch,
            suspend_khz: 1_000_000,
            boost: false,
            ops: Box::new(FakeOps(self.machine.clone())),
        })
    }
}

impl PolicyOps for FakeOps {
    fn get(&self, _cpu: u32) -> u32 {
        self.0.lock().khz
    }

    fn target(&self, _cpu: u32, to: Frequency) -> Result<(), CpuFreqError> {
        let mut machine = self.0.lock();
        if machine.fails {
            return Err(CpuFreqError::Io);
        }
        machine.khz = to.data * 1000;
        machine.asked.push((to.khz, false));
        Ok(())
    }

    fn fast_switch(&self, _cpu: u32, khz: u32) -> Option<u32> {
        let mut machine = self.0.lock();
        machine.khz = khz;
        machine.asked.push((khz, true));
        Some(khz)
    }

    fn offline(&self, _cpu: u32) {
        self.0.lock().offline += 1;
    }
}

struct Test {
    bench: Bench,
    machine: Arc<IrqSafeSpinLock<Machine>>,
}

impl core::ops::Deref for Test {
    type Target = Bench;

    fn deref(&self) -> &Bench {
        &self.bench
    }
}

impl Test {
    fn new(kind: Kind) -> Self {
        let machine = Arc::new(IrqSafeSpinLock::new(Machine {
            khz: 1_000_000,
            asked: Vec::new(),
            offline: 0,
            fails: false,
        }));
        let driver = Arc::new(Fake {
            kind,
            machine: machine.clone(),
        });
        Self {
            bench: Bench::new(driver),
            machine,
        }
    }

    fn khz(&self) -> u32 {
        self.machine.lock().khz
    }

    /// [`Bench::update`], and the frequency then.
    fn update(&self, at: usize, now: u64, io_wait: bool) -> Option<u32> {
        self.bench.update(at, now, io_wait).then(|| self.khz())
    }
}

const PAIR: Kind = Kind {
    flags: Flags {
        need_update_limits: false,
        initial_check: true,
        governor_per_policy: false,
        light_offline: false,
    },
    fast_switch: false,
    shared: 2,
};

/// `cpufreq_frequency_table_target` and `cpufreq_frequency_table_verify`.
fn smoke_cpufreq_table_as_linux() -> TestResult {
    let Ok(table) = Table::new(FREQUENCIES.to_vec()) else {
        return TestResult::Fail("a good table is refused");
    };
    let twice = Table::new(alloc::vec![frequency(1, false), frequency(1, true)]);
    if twice.is_ok() {
        return TestResult::Fail("two equal frequencies are taken");
    }
    let all = (500_000, 2_000_000);
    let at = |khz, limits, relation, efficient| {
        let found = table.target(khz, limits, relation, efficient);
        found.and_then(|at| table.get(at)).map(|found| found.khz)
    };
    let cases = [
        // (wanted, limits, relation) -> frequency.
        (1_200_000, all, Relation::Low, 1_500_000),
        (1_200_000, all, Relation::High, 1_000_000),
        (1_200_000, all, Relation::Closest, 1_000_000),
        (1_300_000, all, Relation::Closest, 1_500_000),
        // Half way: the lower one.
        (1_250_000, all, Relation::Closest, 1_000_000),
        (1, all, Relation::High, 500_000),
        (u32::MAX, all, Relation::Low, 2_000_000),
        // The limits come first.
        (2_000_000, (500_000, 1_000_000), Relation::Low, 1_000_000),
        (500_000, (1_500_000, 1_500_000), Relation::High, 1_500_000),
    ];
    for (khz, limits, relation, expected) in cases {
        if at(khz, limits, relation, false) != Some(expected) {
            return TestResult::Fail("another frequency than Linux's stands for a target");
        }
    }
    // One that costs more than a faster one is skipped, unless the limits leave
    // nothing else.
    if !table.set_inefficient(1_000_000) || table.set_inefficient(1_100_000) {
        return TestResult::Fail("an inefficient frequency cannot be marked");
    }
    if at(900_000, all, Relation::Low, true) != Some(1_500_000)
        || at(900_000, all, Relation::Low, false) != Some(1_000_000)
        || at(900_000, (500_000, 1_000_000), Relation::Low, true) != Some(1_000_000)
    {
        return TestResult::Fail("inefficient frequencies are not skipped as in Linux");
    }
    // Limits without a frequency in between go down to one that is there.
    let verify = |limits| table.verify((500_000, 1_500_000), limits);
    if verify((1_100_000, 1_400_000)) != (1_000_000, 1_000_000)
        || verify((0, u32::MAX)) != (500_000, 1_500_000)
        || verify((1_500_000, 600_000)) != (500_000, 500_000)
    {
        return TestResult::Fail("limits are not verified as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_cpufreq_table_as_linux);

/// The files of a policy, the governors without a measure, and what the limits do.
fn smoke_cpufreq_policy_files() -> TestResult {
    let test = Test::new(PAIR);
    if test.online(0).is_err() || test.online(1).is_err() {
        return TestResult::Fail("the CPUs get no policy");
    }
    let (first, second) = (Bench::cpu(0), Bench::cpu(1));
    let both = format!("{first} {second}\n");
    let shown = [
        ("cpuinfo_min_freq", "500000\n"),
        ("cpuinfo_max_freq", "1500000\n"),
        ("cpuinfo_transition_latency", "20000\n"),
        ("cpuinfo_cur_freq", "1000000\n"),
        ("scaling_cur_freq", "1000000\n"),
        ("scaling_min_freq", "500000\n"),
        ("scaling_max_freq", "1500000\n"),
        ("scaling_driver", "fake\n"),
        ("scaling_available_frequencies", "500000 1000000 1500000 \n"),
        ("scaling_boost_frequencies", "2000000 \n"),
        ("scaling_setspeed", "<unsupported>\n"),
        ("affected_cpus", both.as_str()),
        ("related_cpus", both.as_str()),
        ("boost", "0\n"),
    ];
    for (file, expected) in shown {
        if !test.shows(0, file, expected) {
            return TestResult::Fail("a file does not show what Linux's does");
        }
    }
    let target = format!("../cpufreq/policy{first}");
    if test.link(0).as_deref() != Some(target.as_str())
        || test.link(1) != test.link(0)
        || test.dir(Some(1)).is_some()
    {
        return TestResult::Fail("not every CPU links to the one policy");
    }
    // (file, value) -> (outcome, frequency).
    let steps = [
        ("scaling_governor", "performance\n", true, 1_500_000),
        ("scaling_governor", "PowerSave", true, 500_000),
        ("scaling_governor", "nonsense", false, 500_000),
        // Only `userspace` takes a frequency.
        ("scaling_setspeed", "1000000", false, 500_000),
        ("scaling_governor", "userspace", true, 500_000),
        ("scaling_setspeed", "1200000\n", true, 1_500_000),
        ("scaling_setspeed", "1x", false, 1_500_000),
        // The limits count at once, and what was wanted comes back after them.
        ("scaling_max_freq", "1200000", true, 1_000_000),
        ("scaling_max_freq", "-1", false, 1_000_000),
        ("scaling_max_freq", "0x16e360", true, 1_500_000),
        ("scaling_min_freq", "1000001", true, 1_500_000),
        ("scaling_governor", "powersave", true, 1_500_000),
        ("scaling_min_freq", "0", true, 500_000),
    ];
    for (file, value, taken, khz) in steps {
        if test.write(0, file, value).is_ok() != taken || test.khz() != khz {
            return TestResult::Fail("a write does not do what it does in Linux");
        }
    }
    // A minimum above a maximum gives way.
    let limits = test.write(0, "scaling_max_freq", "1000000").is_ok()
        && test.write(0, "scaling_min_freq", "1500000").is_ok()
        && test.shows(0, "scaling_min_freq", "1000000\n")
        && test.shows(0, "scaling_max_freq", "1000000\n");
    if !limits {
        return TestResult::Fail("the limits are not the highest and lowest of all");
    }
    // Hardware that refuses.
    let _ = test.write(0, "scaling_min_freq", "0");
    test.machine.lock().fails = true;
    let _ = test.write(0, "scaling_governor", "performance");
    if test.khz() != 500_000 || !test.shows(0, "scaling_cur_freq", "500000\n") {
        return TestResult::Fail("a change that failed counts");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_cpufreq_policy_files);

/// `cpufreq_boost_trigger_state` and `store_local_boost`.
fn smoke_cpufreq_policy_boost() -> TestResult {
    let test = Test::new(PAIR);
    if test.online(0).is_err() || test.write(0, "scaling_governor", "performance").is_err() {
        return TestResult::Fail("the CPU gets no policy");
    }
    let global = |value: &str| {
        let dir = test.dir(None);
        dir.and_then(|dir| dir.attr_store("boost", value.as_bytes()))
    };
    if test.write(0, "boost", "1").is_ok() {
        return TestResult::Fail("a policy boosts though boost is off");
    }
    if global("on") != Some(Ok(())) || test.khz() != 2_000_000 || !test.shows(0, "boost", "1\n") {
        return TestResult::Fail("boost does not bring the policy its highest frequency");
    }
    if test.write(0, "boost", "0").is_err() || test.khz() != 1_500_000 {
        return TestResult::Fail("one policy cannot do without boost");
    }
    // Linux leaves the maximum of the hardware where boost has put it.
    let _ = test.write(0, "boost", "1");
    if global("0") != Some(Ok(()))
        || test.khz() != 1_500_000
        || !test.shows(0, "cpuinfo_max_freq", "2000000\n")
        || !test.shows(0, "scaling_max_freq", "1500000\n")
    {
        return TestResult::Fail("the end of boost does not count");
    }
    // What the user wants stays, whatever boost and the CPUs do.
    if test.write(0, "scaling_max_freq", "1000000").is_err()
        || global("1") != Some(Ok(()))
        || !test.shows(0, "scaling_max_freq", "1000000\n")
    {
        return TestResult::Fail("boost takes the maximum of the user away");
    }
    test.offline(0);
    if test.online(0).is_err() || !test.shows(0, "scaling_max_freq", "1000000\n") {
        return TestResult::Fail("a policy comes back without the maximum of the user");
    }
    if test.write(0, "scaling_max_freq", "2000000").is_err() || test.khz() != 2_000_000 {
        return TestResult::Fail("a policy does not come back with its boost");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_cpufreq_policy_boost);

/// CPU offline and online, the sleep of the machine, and a frequency that the
/// firmware left.
fn smoke_cpufreq_policy_comes_and_goes() -> TestResult {
    let test = Test::new(PAIR);
    // Not in the table: the next higher one.
    test.machine.lock().khz = 1_234_567;
    if test.online(1).is_err() || test.khz() != 1_500_000 {
        return TestResult::Fail("a frequency that is not in the table stays");
    }
    let number = 1;
    let _ = test.online(0);
    let _ = test.write(number, "scaling_governor", "powersave");
    test.offline(1);
    let left = format!("{}\n", Bench::cpu(0));
    let manages = test.policy(0).map(|policy| policy.cpu());
    if !test.shows(number, "affected_cpus", &left) || manages != Some(Bench::cpu(0)) {
        return TestResult::Fail("the CPU that is left does not manage the policy");
    }
    test.offline(0);
    if test.machine.lock().offline != 1
        || test.read(number, "scaling_governor") != Err(FsError::Busy)
        || test.read(number, "affected_cpus") != Err(FsError::Busy)
    {
        return TestResult::Fail("a policy without a CPU is not inactive");
    }
    if test.online(0).is_err()
        || !test.shows(number, "scaling_governor", "powersave\n")
        || test.khz() != 500_000
    {
        return TestResult::Fail("a policy does not come back with its governor");
    }
    test.suspend();
    // `policy->suspended`: a new governor waits too.
    let _ = test.write(number, "scaling_governor", "performance");
    let _ = test.write(number, "scaling_governor", "powersave");
    if test.khz() != 1_000_000 {
        return TestResult::Fail("the machine does not sleep at the suspend frequency");
    }
    test.resume();
    if test.khz() != 500_000 {
        return TestResult::Fail("the governor does not go on after the sleep");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_cpufreq_policy_comes_and_goes);

/// `sugov_update_shared` and `sugov_update_single_freq`: the frequency for a
/// utilisation, the rate limit, and who changes it.
fn smoke_schedutil_frequencies() -> TestResult {
    const MS: u64 = 1_000_000;
    if raw_khz(511, 1_500_000, 1024) != 748_535 {
        return TestResult::Fail("map_util_freq rounds in another way");
    }
    for fast_switch in [false, true] {
        let test = Test::new(Kind {
            fast_switch,
            ..PAIR
        });
        if test.online(0).is_err() || test.online(1).is_err() {
            return TestResult::Fail("the CPUs get no policy");
        }
        if !test.shows(0, "scaling_governor", "schedutil\n") {
            // The command line names another one.
            let _ = test.write(0, "scaling_governor", "schedutil");
        }
        let hint = |at: usize, permille: u16| test.hint(at, FreqHint::Util(permille));
        // The utilisation counts with a quarter on top, in 1/1024 of 1.5 GHz.
        hint(0, 400);
        hint(1, 0);
        if test.update(0, 10 * MS, false) != Some(1_000_000) {
            return TestResult::Fail("a CPU at 40% does not get 50% of the frequency");
        }
        // The other CPU needs more.
        hint(1, 600);
        if test.update(1, 20 * MS, false) != Some(1_500_000) {
            return TestResult::Fail("the busiest CPU does not count");
        }
        hint(0, 200);
        hint(1, 200);
        // 30 µs by the latency of the driver.
        if test.update(0, 20 * MS + 29_999, false) != Some(1_500_000)
            || test.update(0, 20 * MS + 30_000, false) != Some(500_000)
        {
            return TestResult::Fail("the rate limit is not kept");
        }
        // A frequency that a scheduling policy names.
        test.hint(0, FreqHint::TargetKhz(900_000));
        if test.update(0, 30 * MS, false) != Some(1_000_000) {
            return TestResult::Fail("a frequency that was asked for is not set");
        }
        let by_scheduler = |machine: &Machine| machine.asked.last().map(|asked| asked.1);
        if by_scheduler(&test.machine.lock()) != Some(fast_switch) {
            return TestResult::Fail("the wrong context changes the frequency");
        }
        // The user's tunable, for all policies.
        let limits = test.dir(None).and_then(|dir| dir.get_child("schedutil"));
        let Some(limits) = limits else {
            return TestResult::Fail("schedutil has no directory");
        };
        let set = limits.attr_store("rate_limit_us", b"5000\n") == Some(Ok(()));
        hint(0, 1000);
        if !set
            || test.update(0, 34 * MS, false) != Some(1_000_000)
            || test.update(0, 35 * MS, false) != Some(1_500_000)
        {
            return TestResult::Fail("rate_limit_us does not count");
        }
        // The last policy that leaves takes the directory with it.
        let _ = test.write(0, "scaling_governor", "powersave");
        if test
            .dir(None)
            .is_some_and(|dir| dir.get_child("schedutil").is_some())
        {
            return TestResult::Fail("the tunables of a governor that nobody uses stay");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_schedutil_frequencies);

/// `sugov_hold_freq`, `sugov_iowait_boost` and `sugov_iowait_apply`.
fn smoke_schedutil_keeps_a_busy_cpu_fast() -> TestResult {
    const MS: u64 = 1_000_000;
    let test = Test::new(Kind { shared: 1, ..PAIR });
    if test.online(0).is_err() || test.write(0, "scaling_governor", "schedutil").is_err() {
        return TestResult::Fail("the CPU gets no policy");
    }
    test.hint(0, FreqHint::Util(1000));
    let _ = test.update(0, 10 * MS, false);
    test.hint(0, FreqHint::Clear);
    // It was not idle since the last look, then it is.
    let idle = || follow::cpu_state_changed(CpuId(Bench::cpu(0)), CpuState::Active, CpuState::Idle);
    idle();
    if test.update(0, 20 * MS, false) != Some(500_000) {
        return TestResult::Fail("a CPU that was idle does not get slower");
    }
    test.hint(0, FreqHint::Util(1000));
    let _ = test.update(0, 30 * MS, false);
    test.hint(0, FreqHint::Clear);
    if test.update(0, 40 * MS, false) != Some(1_500_000) {
        return TestResult::Fail("a CPU that never slept gets slower");
    }

    let mut of = SugovCpu::default();
    // (time, a wake after I/O) -> boost of 1024. A tick is a millisecond.
    let steps = [
        (10 * MS, true, 128),
        (10 * MS + 100, true, 256),
        (10 * MS + 200, true, 512),
        (10 * MS + 300, true, 1024),
        (10 * MS + 400, true, 1024),
        (10 * MS + 500, false, 512),
        (10 * MS + 600, false, 256),
        (10 * MS + 700, false, 128),
        (10 * MS + 800, false, 0),
        (10 * MS + 900, true, 128),
        (10 * MS + 950, true, 256),
        // More than a tick later it starts anew.
        (12 * MS, true, 128),
        (14 * MS, false, 0),
    ];
    for (now, io_wait, expected) in steps {
        of.note_io(now, io_wait);
        of.last_update = now;
        if of.apply_io_boost(now, 1024) != expected {
            return TestResult::Fail("the boost after I/O is not Linux's");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cpufreq_policy",
    smoke_schedutil_keeps_a_busy_cpu_fast
);

/// `od_update` and `cs_dbs_update` by load, and their tunables.
fn smoke_ondemand_and_conservative() -> TestResult {
    const MS: u64 = 1_000_000;
    let test = Test::new(PAIR);
    if test.online(0).is_err() || test.write(0, "scaling_governor", "ondemand").is_err() {
        return TestResult::Fail("ondemand does not start");
    }
    let Some(policy) = test.policy(0) else {
        return TestResult::Fail("the CPU has no policy");
    };
    let governor = || match policy.lock().governor.as_ref() {
        Some(Running::Dbs(governor)) => Some(governor.clone()),
        _ => None,
    };
    let tunable = |name: &str, file: &str, value: &str| {
        let dir = test.dir(None).and_then(|dir| dir.get_child(name));
        dir.and_then(|dir| dir.attr_store(file, value.as_bytes()))
    };
    let Some(ondemand) = governor() else {
        return TestResult::Fail("ondemand is not there");
    };
    // The sampling rate is two ticks, 2000 µs. (load) -> (next look, frequency).
    let refused = [("up_threshold", "101"), ("sampling_rate", "1999")];
    if refused.map(|(file, value)| tunable("ondemand", file, value))
        != [Some(Err(FsError::InvalidData)); 2]
        || tunable("ondemand", "sampling_down_factor", "3") != Some(Ok(()))
    {
        return TestResult::Fail("the tunables of ondemand are not checked as in Linux");
    }
    for (load, delay, khz) in [
        // 500 MHz and 95% of the 1000 MHz to the highest: 1450 MHz.
        (95, 2000, 1_500_000),
        (50, 2000, 1_000_000),
        (20, 2000, 500_000),
        // It looks less often at full speed.
        (96, 6000, 1_500_000),
        (100, 6000, 1_500_000),
        (0, 2000, 500_000),
    ] {
        if ondemand.ondemand(&policy, load) != delay || test.khz() != khz {
            return TestResult::Fail("ondemand chooses another frequency than Linux's");
        }
    }
    // A fifth less than 1.5 GHz: 800 µs at that and 1200 µs at 1 GHz.
    let _ = tunable("ondemand", "sampling_down_factor", "1");
    if tunable("ondemand", "powersave_bias", "200") != Some(Ok(()))
        || ondemand.ondemand(&policy, 100) != 800
        || test.khz() != 1_500_000
    {
        return TestResult::Fail("powersave_bias does not start with the higher frequency");
    }
    ondemand.set_delay(800);
    if test.update(0, 10 * MS, false) != Some(1_000_000) {
        return TestResult::Fail("powersave_bias does not mix two frequencies");
    }
    drop(ondemand);

    if test.write(0, "scaling_governor", "conservative").is_err() {
        return TestResult::Fail("conservative does not start");
    }
    let Some(conservative) = governor() else {
        return TestResult::Fail("conservative is not there");
    };
    let refused = [("up_threshold", "20"), ("down_threshold", "80")];
    if refused.map(|(file, value)| tunable("conservative", file, value))
        != [Some(Err(FsError::InvalidData)); 2]
        || tunable("conservative", "freq_step", "20") != Some(Ok(()))
    {
        return TestResult::Fail("the tunables of conservative are not checked as in Linux");
    }
    // From 1 GHz in steps of 300 MHz. (load, measured load, idle periods) -> frequency.
    for (load, measured, idle_periods, khz) in [
        // 1300 MHz is wanted: not above it.
        (81, 81, None, 1_000_000),
        (81, 81, None, 1_500_000),
        (50, 50, None, 1_500_000),
        // 1200 MHz: not below it. Then 900 MHz, 600 MHz and the lowest.
        (19, 19, None, 1_500_000),
        (19, 19, None, 1_000_000),
        (19, 19, None, 1_000_000),
        (19, 19, None, 500_000),
        (81, 81, None, 500_000),
        // Three periods without a look: from 800 MHz to the lowest, and a step up.
        (81, 19, Some(3), 500_000),
        // They do not count for a CPU that was busy meanwhile: 1100 MHz.
        (81, 20, Some(3), 1_000_000),
        (100, 100, None, 1_000_000),
        (100, 100, None, 1_500_000),
    ] {
        let sample = Sample {
            load,
            measured,
            idle_periods,
        };
        if conservative.conservative(&policy, sample) != 2000 || test.khz() != khz {
            return TestResult::Fail("conservative chooses another frequency than Linux's");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_ondemand_and_conservative);

/// A machine without a driver has no policy and no file of one, passive cooling
/// changes nothing, and its CPUs count as at their highest frequency.
fn smoke_cpufreq_machine_without_driver() -> TestResult {
    if super::driver_name().is_some() {
        return TestResult::Skip("this machine has a cpufreq driver");
    }
    if freq_scale::invariant() {
        return TestResult::Fail("somebody tells the frequency of the CPUs");
    }
    let left = super::thermal_limit_permille();
    super::set_thermal_limit_permille(500);
    super::set_thermal_limit_permille(left);
    for cpu in 0..narf_lib::smp::cpu_count() {
        if super::policy(cpu).is_some() || super::set_inefficient(cpu, 1_000_000) {
            return TestResult::Fail("a CPU has a policy");
        }
        if freq_scale::freq_scale(cpu as usize) != 1024 {
            return TestResult::Fail("a CPU counts as slower than it is");
        }
        // x86 has its own drivers and files.
        if cfg!(target_arch = "aarch64") && has_files(cpu) {
            return TestResult::Fail("a CPU has the files of a policy");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_policy", smoke_cpufreq_machine_without_driver);

/// Whether `/sys/devices/system/cpu/` has a policy with the number of `cpu`, a link
/// from `cpu` to one, or `cpufreq/boost`.
fn has_files(cpu: u32) -> bool {
    let root = narf_filesystem::sysfs::get_root();
    let dir = ["devices", "system", "cpu"]
        .into_iter()
        .try_fold(root, |dir, name| dir.get_child(name));
    dir.is_some_and(|dir| {
        let device = dir.get_child(&format!("cpu{cpu}"));
        let link = device.and_then(|device| device.get_symlink("cpufreq"));
        let all = dir.get_child("cpufreq");
        let any = all.is_some_and(|all| {
            all.has_attr("boost") || all.get_child(&format!("policy{cpu}")).is_some()
        });
        link.is_some() || any
    })
}
