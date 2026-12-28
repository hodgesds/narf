// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Energy aware placement against what Linux decides. A model of Linux v7.4's
//! `find_energy_efficient_cpu`, outside this repository, gave the CPUs that the
//! tests expect. It agreed with [`Search::run`] on 400,000 random machines.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// The suite runs one test at a time, and each one here builds the machine that
/// it needs.
static TOPOLOGY: SchedTopology = SchedTopology::new();

const LITTLE: u64 = 512;
const BIG: u64 = 1024;

const fn state(performance: u64, power: u64, cost: u64) -> PerfState {
    PerfState {
        performance,
        frequency: performance * 1000,
        power,
        cost,
        inefficient: false,
    }
}

/// The energy model of `Documentation/scheduler/sched-energy.rst`, example 2, in
/// microwatts for milliwatts. CPUs 0 and 1 are LITTLE, 2 and 3 are big.
fn domains() -> [PerfDomain; 2] {
    let little = [
        state(170, 50_000, 2941),
        state(341, 150_000, 4398),
        state(512, 300_000, 5859),
    ];
    let big = [
        state(512, 400_000, 7812),
        state(768, 800_000, 10416),
        state(1024, 1_700_000, 16601),
    ];
    // Linux looks at the domain that was built last first.
    [(0b1100, big), (0b0011, little)].map(|(cpus, states)| PerfDomain {
        cpus: CpuMask::from_u64(cpus),
        states: states.into(),
        min_state: 0,
        max_state: 2,
        skip_inefficient: false,
    })
}

/// One wake on that machine.
struct Landscape {
    /// What the fair tasks of each CPU use.
    util: [u64; 4],
    /// What the task uses, and where it slept.
    task: u64,
    home: usize,
    /// Its load is still in the averages of `home`.
    averaged: bool,
    allowed: u64,
    online: u64,
    /// `(uclamp_min, uclamp_max)` where clamps are used.
    clamps: Option<(u64, u64)>,
    /// What a frequency limit leaves of the LITTLE and of the big CPUs.
    limits: (u64, u64),
    /// More about CPU 1.
    one: Usage,
}

impl Landscape {
    fn new(util: [u64; 4], task: u64, home: usize) -> Self {
        Self {
            util,
            task,
            home,
            averaged: false,
            allowed: 0b1111,
            online: 0b1111,
            clamps: None,
            limits: (LITTLE, BIG),
            one: Usage::default(),
        }
    }

    fn wake(&self) -> usize {
        TOPOLOGY.__reset_for_test();
        for cpu in 0..4usize {
            let (capacity, left) = match cpu < 2 {
                true => (LITTLE, self.limits.0),
                false => (BIG, self.limits.1),
            };
            TOPOLOGY.register(cpu, None, Some(0));
            TOPOLOGY.set_cpu_capacity(cpu, capacity as u32);
            TOPOLOGY.set_cpu_limit(cpu, left, capacity);
        }
        TOPOLOGY.rebuild_capacity_domains();
        let there = self.averaged.then_some(self.home);
        let search = Search {
            topology: &TOPOLOGY,
            domains: &domains(),
            wakee: Wakee {
                home: self.home,
                load: WakeLoad {
                    util: self.task,
                    runnable: self.task,
                    estimate: self.task,
                    averaged_on: there,
                    counted_on: there,
                },
                clamps: self.clamps.unwrap_or((0, SCALE)),
            },
            clamped: self.clamps.is_some(),
            online: &|cpu| (self.online >> cpu) & 1 != 0,
            allowed: &|cpu| (self.allowed >> cpu) & 1 != 0,
            used: &|cpu| {
                let util = self.util[cpu];
                let more = if cpu == 1 { self.one } else { Usage::default() };
                CpuUse {
                    usage: Usage {
                        util,
                        runnable: util,
                        estimate: util,
                        ..more
                    },
                    clamps: (0, SCALE),
                    clamps_idle: true,
                }
            },
        };
        search.run()
    }
}

/// `em_pd_get_efficient_state` and `em_cpu_energy`.
fn smoke_sched_energy_of_a_domain_matches_linux() -> TestResult {
    let mut states: TcbVec<PerfState> = [
        state(204, 300, 14),
        state(409, 310, 7),
        state(614, 900, 14),
        state(1024, 2600, 25),
    ]
    .into();
    states[0].inefficient = true;
    let mut domain = PerfDomain {
        cpus: CpuMask::from_u64(0b11),
        states,
        min_state: 0,
        max_state: 3,
        skip_inefficient: false,
    };
    let utils = [0, 204, 205, 409, 410, 700, 2000];
    let costs = |domain: &PerfDomain| utils.map(|util| domain.cpu_energy(util, 100, 1024));
    if costs(&domain) != [1400, 1400, 700, 700, 1400, 2500, 2500] {
        return TestResult::Fail("not the lowest frequency that is enough");
    }
    if domain.cpu_energy(1024, 100, 300) != 700 || domain.cpu_energy(500, 0, 1024) != 0 {
        return TestResult::Fail("a limit, or an idle domain, does not cost less");
    }
    domain.skip_inefficient = true;
    if costs(&domain) != [700, 700, 700, 700, 1400, 2500, 2500] {
        return TestResult::Fail("an inefficient frequency is used");
    }
    (domain.min_state, domain.max_state) = (1, 2);
    if costs(&domain) != [700, 700, 700, 700, 1400, 1400, 1400] {
        return TestResult::Fail("a frequency outside the limits is used");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_sched_energy_of_a_domain_matches_linux
);

/// `find_energy_efficient_cpu` on the machine of the documentation.
fn smoke_sched_energy_picks_the_cpu_that_linux_picks() -> TestResult {
    let doc = [160, 80, 600, 500];
    let cases = [
        // On CPU 1 both LITTLE CPUs can stay below their highest frequency.
        (Landscape::new(doc, 160, 0), 1),
        // The same while the averages of CPU 0 have the task.
        (
            Landscape {
                averaged: true,
                ..Landscape::new([320, 80, 600, 500], 160, 0)
            },
            1,
        ),
        // Equal costs are no reason to move.
        (Landscape::new([40, 40, 0, 0], 40, 0), 0),
        (Landscape::new([40, 40, 0, 0], 40, 1), 1),
        (Landscape::new([40, 41, 0, 0], 40, 1), 1),
        // The LITTLE CPUs would all have to run faster.
        (Landscape::new([100, 100, 250, 250], 50, 0), 2),
        // It does not fit on a LITTLE CPU.
        (Landscape::new([0, 0, 300, 100], 450, 0), 3),
        (Landscape::new([0, 0, 0, 0], 100, 2), 0),
        // Nothing is known of it.
        (Landscape::new([0, 0, 0, 0], 0, 3), 3),
    ];
    for (landscape, expected) in &cases {
        if landscape.wake() != *expected {
            return TestResult::Fail("a task does not go where Linux puts it");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_sched_energy_picks_the_cpu_that_linux_picks
);

/// Affinity, offline CPUs, frequency limits, and what realtime tasks, deadline
/// tasks and interrupts do to CPU 1, which gets the task otherwise.
fn smoke_sched_energy_heeds_masks_and_pressure() -> TestResult {
    let doc = || Landscape::new([160, 80, 600, 500], 160, 0);
    let one = |one: Usage| Landscape { one, ..doc() };
    let none = Usage::default();
    let cases = [
        (
            Landscape {
                allowed: 0b1101,
                ..doc()
            },
            0,
        ),
        (
            Landscape {
                allowed: 0b1100,
                ..doc()
            },
            3,
        ),
        (
            Landscape {
                online: 0b1101,
                ..doc()
            },
            0,
        ),
        (
            Landscape {
                limits: (300, BIG),
                ..doc()
            },
            3,
        ),
        (one(Usage { other: 200, ..none }), 0),
        (one(Usage { irq: 200, ..none }), 0),
        (
            one(Usage {
                deadline: 400,
                ..none
            }),
            0,
        ),
        (
            one(Usage {
                realtime: true,
                ..none
            }),
            0,
        ),
    ];
    for (landscape, expected) in &cases {
        if landscape.wake() != *expected {
            return TestResult::Fail("a mask, a limit or pressure is not heeded as in Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_sched_energy_heeds_masks_and_pressure
);

/// `util_fits_cpu` and the clamps of a task in `find_energy_efficient_cpu`.
fn smoke_sched_energy_understands_clamps() -> TestResult {
    let clamped = |landscape: Landscape, min: u64, max: u64| Landscape {
        clamps: Some((min, max)),
        ..landscape
    };
    let light = || Landscape::new([160, 80, 300, 200], 50, 0);
    let heavy = || Landscape::new([0, 0, 600, 500], 450, 3);
    let slow = Landscape {
        limits: (300, 700),
        ..Landscape::new([0, 0, 0, 0], 50, 0)
    };
    let cases = [
        (light(), 0),
        (clamped(light(), 400, 1024), 3),
        (clamped(light(), 600, 1024), 3),
        (heavy(), 3),
        // It may not get more than a LITTLE CPU has.
        (clamped(heavy(), 0, 512), 0),
        // No CPU is fast enough. The fastest one is next best.
        (clamped(slow, 900, 1024), 2),
    ];
    for (landscape, expected) in &cases {
        if landscape.wake() != *expected {
            return TestResult::Fail("a clamped task does not go where Linux puts it");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/energy", smoke_sched_energy_understands_clamps);

/// `cpu_overutilized`: more than 80% of what is left of the CPU.
fn smoke_sched_overutilized_from_four_fifths() -> TestResult {
    TOPOLOGY.__reset_for_test();
    TOPOLOGY.register(0, None, Some(0));
    TOPOLOGY.set_cpu_capacity(0, LITTLE as u32);
    let over = |util: u64, estimate: u64, other: u64, cap: Option<u64>| {
        let used = CpuUse {
            usage: Usage {
                util,
                estimate,
                other,
                ..Usage::default()
            },
            clamps: (0, cap.unwrap_or(SCALE)),
            clamps_idle: false,
        };
        cpu_overutilized(&TOPOLOGY, 0, &used, cap.is_some())
    };
    if over(409, 0, 0, None) || !over(410, 0, 0, None) || !over(0, 410, 0, None) {
        return TestResult::Fail("80% of a CPU is not the limit");
    }
    if over(329, 0, 100, None) || !over(330, 0, 100, None) {
        return TestResult::Fail("what realtime tasks use is not taken off");
    }
    if over(500, 0, 0, Some(LITTLE)) || !over(500, 0, 0, Some(LITTLE + 1)) {
        return TestResult::Fail("a CPU whose tasks are capped to it is overutilized");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_sched_overutilized_from_four_fifths
);

/// The machine that the test runs on, with one CPU made a little smaller than
/// the others and a lot cheaper, and placing tasks by energy. Until this goes.
pub(crate) struct Machine {
    switches: Switches,
    cpus: CpuMask,
    small: usize,
}

impl Machine {
    /// `None` if the machine does not have what it takes.
    pub(crate) fn with_small(small: usize) -> Option<Self> {
        let cpus = root_domain();
        let topology = crate::topology::current();
        if cpus.count() < 2
            || !cpus.contains(small)
            || topology.asym_capacity()
            || topology.smt_active()
        {
            return None;
        }
        let machine = Self {
            switches: Switches::__now(),
            cpus,
            small,
        };
        machine.resize(1000);
        set_perf_domains(machine.domains());
        machine.on().__turn();
        Self::hold(false);
        Some(machine)
    }

    fn resize(&self, capacity: u64) {
        crate::cpu_capacity::set_cpu_capacity(self.small as u32, capacity, SCALE);
        crate::cpu_capacity::rebuild_sched_domains();
    }

    /// The small CPU by itself, and the others.
    fn domains(&self) -> TcbVec<PerfDomain> {
        let small = CpuMask::single(self.small);
        [
            (small, state(1000, 1000, 10)),
            (self.cpus.and_not(&small), state(1024, 10_240, 100)),
        ]
        .map(|(cpus, state)| PerfDomain {
            cpus,
            states: [state].into(),
            ..PerfDomain::default()
        })
        .into()
    }

    fn on(&self) -> Switches {
        Switches {
            aware: true,
            frequency_invariant: true,
            frequency_follows_load: self.cpus,
        }
    }

    /// Say that the machine is overutilized, or is not, and have no balance pass
    /// look into it. A CPU that is short of capacity still says so.
    pub(crate) fn hold(overutilized: bool) {
        NEXT_BALANCE.store(u64::MAX, Ordering::Relaxed);
        STATE.overutilized.store(overutilized, Ordering::Relaxed);
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.resize(SCALE);
        set_perf_domains(TcbVec::new());
        self.switches.__turn();
        STATE.overutilized.store(false, Ordering::Relaxed);
        NEXT_BALANCE.store(0, Ordering::Relaxed);
    }
}

/// `sched_is_eas_possible` and `build_perf_domains`: tasks are placed by energy
/// only as long as nothing is missing for it, and a machine of equal CPUs never
/// does it.
fn smoke_sched_energy_needs_all_its_conditions() -> TestResult {
    if enabled() {
        return TestResult::Skip("the machine places its tasks by energy as it is");
    }
    let small = root_domain().last().unwrap_or(0);
    let Some(machine) = Machine::with_small(small) else {
        return TestResult::Skip("needs two CPUs that are equal, and no SMT");
    };
    let on = machine.on();
    if !enabled() || energy_aware() != Some(true) {
        return TestResult::Fail("it is off although nothing is missing");
    }
    let missing = [
        Switches {
            frequency_invariant: false,
            ..on
        },
        Switches {
            frequency_follows_load: on.frequency_follows_load.without(small),
            ..on
        },
    ];
    for switches in missing {
        switches.__turn();
        if enabled() || energy_aware().is_some() || set_energy_aware(true).is_ok() {
            return TestResult::Fail("it is on without the right frequencies");
        }
    }
    on.__turn();
    if set_energy_aware(false).is_err() || enabled() || energy_aware() != Some(false) {
        return TestResult::Fail("the administrator cannot turn it off");
    }
    if set_energy_aware(true).is_err() || !enabled() {
        return TestResult::Fail("the administrator cannot turn it on");
    }
    machine.resize(SCALE);
    if enabled() || in_charge() || energy_aware().is_some() {
        return TestResult::Fail("it is on although the CPUs are equal");
    }
    machine.resize(1000);
    let mut some = machine.domains();
    some.truncate(1);
    set_perf_domains(some);
    if enabled() || energy_aware() != Some(true) {
        return TestResult::Fail("it is on although a CPU has no table");
    }
    set_perf_domains(machine.domains());
    if !enabled() {
        return TestResult::Fail("it does not come back");
    }
    drop(machine);
    if enabled() {
        return TestResult::Fail("it stays on without a model");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_sched_energy_needs_all_its_conditions
);

/// `dl_se->dl_bw` and `cpu_bw_dl`: a deadline task's share of a CPU.
fn smoke_sched_energy_deadline_bandwidth() -> TestResult {
    let bandwidth = |runtime_cycles: u64, period_cycles: u64| {
        crate::user_policy::DeadlineParams {
            runtime_cycles,
            deadline_cycles: period_cycles,
            period_cycles,
            ..Default::default()
        }
        .bandwidth()
    };
    if bandwidth(250, 1000) != 1 << 18 || bandwidth(1000, 1000) != 1 << 20 || bandwidth(0, 0) != 0 {
        return TestResult::Fail("a quarter of a CPU is not 2^18");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/energy", smoke_sched_energy_deadline_bandwidth);
