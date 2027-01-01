// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Placement on models of machines whose CPUs are of unequal capacity, against
//! what Linux decides (kernel/sched/fair.c, kernel/sched/topology.c).

use super::misfit::{is_misfit, Pass};
use super::*;
use crate::affinity::CpuId;
use crate::fork_balance::{find_dst_cpu, Capacities, Request, RunQueue};
use narf_kernel_test::{kernel_test_in, TestResult};

/// The suite runs one test at a time, and each one here builds the machine that
/// it needs.
static MODEL: SchedTopology = SchedTopology::new();

const LITTLE: u32 = 446;
const BIG: u32 = SCHED_CAPACITY_SCALE;

/// The CPUs of the model beyond which the test machine may have others.
const MODELLED: u64 = 0xffff;

/// Four LITTLE cores and four big ones, each four with a cache of their own, or
/// all with one (`DynamIQ`).
fn big_little(one_cache: bool) {
    MODEL.__reset_for_test();
    for cpu in 0..8usize {
        let cache = if one_cache { 0 } else { cpu as u64 / 4 };
        MODEL.register(cpu, None, Some(cache));
        MODEL.set_cpu_capacity(cpu, if cpu < 4 { LITTLE } else { BIG });
    }
    MODEL.set_nodes(|cpu| (cpu < 8).then_some(0));
    MODEL.rebuild_capacity_domains();
}

/// Four P cores with two threads each (0 to 7) and eight E cores, one cache.
fn hybrid() {
    MODEL.__reset_for_test();
    for cpu in 0..16usize {
        let core = if cpu < 8 { cpu / 2 } else { cpu };
        MODEL.register(cpu, Some(core as u64), Some(0));
        MODEL.set_cpu_capacity(cpu, if cpu < 8 { BIG } else { 600 });
    }
    MODEL.set_nodes(|cpu| (cpu < 16).then_some(0));
    MODEL.rebuild_capacity_domains();
}

/// Eight equal CPUs, two caches.
fn equal() {
    MODEL.__reset_for_test();
    for cpu in 0..8usize {
        MODEL.register(cpu, None, Some(cpu as u64 / 4));
        MODEL.set_cpu_capacity(cpu, BIG);
    }
    MODEL.set_nodes(|cpu| (cpu < 8).then_some(0));
    MODEL.rebuild_capacity_domains();
}

fn has(cpus: u64, cpu: usize) -> bool {
    cpu < 64 && (cpus >> cpu) & 1 != 0
}

/// [`wake_with`] for a task without clamps that uses `util`.
fn wake(
    target: usize,
    util: u64,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    wake_with(target, Need::unclamped(util), busy, allowed, taken)
}

/// Where a wakee that needs `need` goes from `target`, when the CPUs of `busy`
/// are busy and other things take `taken` of a CPU's capacity.
fn wake_with(
    target: usize,
    need: Need,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    MODEL.select_idle_capacity(
        target,
        &CapacityScan {
            need,
            usable: &|cpu| has(allowed & MODELLED, cpu),
            idle: &|cpu| !has(busy, cpu),
            sibling_idle: &|cpu| !has(busy, cpu),
            capacity_of: &|cpu| u64::from(MODEL.cpu_capacity(cpu)).saturating_sub(taken(cpu)),
        },
    )
}

/// The machine as a balance pass sees it: the CPUs of `running` have as many
/// tasks as their digit says (CPU 0 is the lowest), each of which uses all of its
/// CPU, and the misfits of `loads` run on the CPUs with these numbers.
struct Machine<'a> {
    running: u64,
    loads: &'a [(usize, u64)],
    taken: &'a dyn Fn(usize) -> u64,
}

impl Machine<'_> {
    fn nr(&self, cpu: usize) -> u32 {
        match cpu < 16 {
            true => (self.running >> (4 * cpu)) as u32 & 0xf,
            false => 0,
        }
    }

    fn capacity(&self, cpu: usize) -> u64 {
        u64::from(MODEL.cpu_capacity(cpu)).saturating_sub((self.taken)(cpu))
    }

    fn pass<R>(&self, f: impl FnOnce(&Pass<'_>) -> R) -> R {
        let idle = |cpu: usize| cpu < 16 && self.nr(cpu) == 0;
        f(&Pass {
            topology: &MODEL,
            domain: MODEL.registered_cpus(),
            idle: &idle,
            sibling_idle: &idle,
            run_queue: &|cpu| RunQueue {
                nr_running: self.nr(cpu),
                load: u64::from(self.nr(cpu)) * 1024,
                util: u64::from(self.nr(cpu).min(1)) * 1024,
                ..RunQueue::default()
            },
            capacity_of: &|cpu| self.capacity(cpu),
            overutilized: None,
            misfit_load: &|cpu| {
                let load = self.loads.iter().find(|(at, _)| *at == cpu);
                load.map_or(0, |(_, load)| *load)
            },
        })
    }

    /// Where the task on `src` is pushed.
    fn push(&self, src: usize, allowed: u64) -> Option<usize> {
        self.pass(|pass| pass.destination(src, &CpuMask::from_u64(allowed)))
    }
}

/// Where the misfit that runs alone on `src` is pushed when the CPUs of `busy`
/// have a task each.
fn misfit(src: usize, busy: u64, allowed: u64, taken: &dyn Fn(usize) -> u64) -> Option<usize> {
    let running = (0..16)
        .filter(|&cpu| cpu == src || has(busy, cpu))
        .map(|cpu| 1u64 << (4 * cpu))
        .sum();
    Machine {
        running,
        loads: &[(src, 1024)],
        taken,
    }
    .push(src, allowed)
}

/// Where a task on `cpu` is placed that uses `util`: 0 for a fork.
fn place(cpu: usize, util: u64, busy: u64) -> usize {
    place_with(cpu, Need::unclamped(util), busy)
}

/// Where a task on `cpu` is placed that needs `need`.
fn place_with(cpu: usize, need: Need, busy: u64) -> usize {
    let capacity_of = |cpu: usize| u64::from(MODEL.cpu_capacity(cpu));
    find_dst_cpu(&Request {
        topology: &MODEL,
        domain: CpuMask::from_u64(0xff),
        allowed: CpuMask::FULL,
        cpu,
        first: cpu,
        idle_policy: false,
        numa_preferred: None,
        footprint: None,
        size_bias_pct: 0,
        fits: &|_| true,
        run_queue: &|cpu| match has(busy, cpu) {
            false => RunQueue::default(),
            true => RunQueue {
                nr_running: 1,
                load: 1024,
                util: 1024,
                ..RunQueue::default()
            },
        },
        capacities: MODEL.asym_capacity().then_some(Capacities {
            need,
            capacity_of: &capacity_of,
        }),
    })
}

fn nothing(_cpu: usize) -> u64 {
    0
}

/// `fits_capacity`, `capacity_greater` and `scale_rt_capacity`.
fn smoke_sched_capacity_margins_match_linux() -> TestResult {
    if !fits_capacity(0, 1) || !fits_capacity(819, 1024) || fits_capacity(820, 1024) {
        return TestResult::Fail("a task fits when a fifth of the capacity stays free");
    }
    if capacity_greater(1024, 1024) || capacity_greater(1024, 973) || !capacity_greater(1024, 972) {
        return TestResult::Fail("one capacity is greater from about 5% on");
    }
    if scale_rt_capacity(1024, 0, 0) != 1024
        || scale_rt_capacity(1024, 256, 0) != 768
        || scale_rt_capacity(1024, 256, 512) != 384
        || scale_rt_capacity(446, 446, 0) != 1
        || scale_rt_capacity(446, 0, 1024) != 1
    {
        return TestResult::Fail("realtime tasks and interrupts are not taken off as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_capacity_margins_match_linux
);

/// `asym_cpu_capacity_classify`: the flag is up only where CPUs differ, and the
/// domain is the smallest one that has every capacity.
fn smoke_sched_capacity_domains() -> TestResult {
    equal();
    if MODEL.asym_capacity() || MODEL.scale_clock(0, 512) != 512 {
        return TestResult::Fail("a machine of equal CPUs counts as asymmetric");
    }
    big_little(false);
    if !MODEL.asym_capacity() || MODEL.capacity_span(1) != CpuMask::from_u64(0xff) {
        return TestResult::Fail("the domain of two clusters is not their node");
    }
    if MODEL.scale_clock(0, SCHED_CAPACITY_SCALE) != LITTLE
        || MODEL.scale_clock(0, 512) != LITTLE / 2
        || MODEL.scale_clock(4, 512) != 512
    {
        return TestResult::Fail("the clock of the load averages does not follow the capacity");
    }
    // A second node, which has LITTLE cores only.
    for cpu in 8..12usize {
        MODEL.register(cpu, None, Some(2));
        MODEL.set_cpu_capacity(cpu, LITTLE);
    }
    MODEL.set_nodes(|cpu| (cpu < 12).then_some(u32::from(cpu >= 8)));
    MODEL.rebuild_capacity_domains();
    if MODEL.capacity_span(1) != CpuMask::from_u64(0xff)
        || !CpuMask::from_u64(0xfff).is_subset_of(&MODEL.capacity_span(9))
    {
        return TestResult::Fail("a node without big cores does not look beyond itself");
    }
    // DynamIQ: one cache has both.
    big_little(true);
    if MODEL.capacity_span(6) != CpuMask::from_u64(0xff) {
        return TestResult::Fail("the domain of one cluster is not its cache");
    }
    // Withdrawn: equal again.
    for cpu in 0..4usize {
        MODEL.set_cpu_capacity(cpu, BIG);
    }
    MODEL.rebuild_capacity_domains();
    if MODEL.asym_capacity() {
        return TestResult::Fail("equal capacities did not end the asymmetry");
    }
    // Nothing measures the frequency: the next tick has to end the slow clock.
    if MODEL.scale_clock(0, SCHED_CAPACITY_SCALE) != SCHED_CAPACITY_SCALE {
        return TestResult::Fail("a CPU that is a whole one again keeps its slow clock");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_capacity_domains);

/// On arm64 the CPUs start without a known cache and learn it from the firmware
/// one by one. After each of them every search has CPUs of both sizes, and in the
/// end it is held to one cache where that has both.
fn smoke_sched_capacity_domains_follow_the_caches() -> TestResult {
    const CACHE: u64 = 4 * 1024 * 1024;
    // How many CPUs know their cache, and what CPUs 0 and 9 search then. The
    // CPUs that do not know theirs yet count as one cache.
    type Step = (usize, u64, u64);
    type Case<'a> = (fn(usize) -> u64, &'a [Step]);
    let cases: [Case<'_>; 2] = [
        // Two caches with four LITTLE cores and four big ones each.
        (
            |cpu| cpu as u64 / 8,
            &[
                (0, 0xffff, 0xffff),
                (4, 0xffff, 0xfff0),
                (5, 0x1f, 0xffe0),
                (8, 0xff, 0xff00),
                (12, 0xff, 0xffff),
                (16, 0xff, 0xff00),
            ],
        ),
        // A cache for each four cores of one size.
        (
            |cpu| cpu as u64 / 4,
            &[
                (0, 0xffff, 0xffff),
                (4, 0xffff, 0xfff0),
                (16, 0xffff, 0xffff),
            ],
        ),
    ];
    for (cache_of, steps) in cases {
        MODEL.__reset_for_test();
        for cpu in 0..16usize {
            MODEL.register(cpu, None, None);
            MODEL.set_cpu_capacity(cpu, if cpu % 8 < 4 { LITTLE } else { BIG });
        }
        MODEL.set_nodes(|cpu| (cpu < 16).then_some(0));
        MODEL.rebuild_capacity_domains();
        for known in 0..=16usize {
            if let Some(cpu) = known.checked_sub(1) {
                MODEL.learn_llc(cpu, cache_of(cpu), CACHE);
            }
            for cpu in 0..16usize {
                let span = MODEL.capacity_span(cpu);
                if !span.contains(cpu) || !MODEL.capacities_differ(&span) {
                    return TestResult::Fail("a search does not reach CPUs of both sizes");
                }
            }
            let Some((_, first, ninth)) = steps.iter().find(|(at, ..)| *at == known) else {
                continue;
            };
            if MODEL.capacity_span(0) != CpuMask::from_u64(*first)
                || MODEL.capacity_span(9) != CpuMask::from_u64(*ninth)
            {
                return TestResult::Fail("the domain is not the smallest with every capacity");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_capacity_domains_follow_the_caches
);

/// `cpufreq_update_pressure` and `dl_bw_capacity`.
fn smoke_sched_capacity_limits_and_sums() -> TestResult {
    big_little(false);
    let (one, all) = (CpuMask::single(4), CpuMask::from_u64(0xff));
    if MODEL.total_capacity(&one) != 1024 || MODEL.total_capacity(&all) != 4 * 1024 + 4 * 446 {
        return TestResult::Fail("small CPUs count as whole ones for deadline tasks");
    }
    MODEL.set_cpu_limit(4, 30, 60);
    MODEL.set_cpu_limit(1, 60, 60);
    MODEL.set_cpu_limit(2, 10, 0);
    if MODEL.actual_capacity(4) != 512
        || MODEL.actual_capacity(1) != 446
        || MODEL.actual_capacity(2) != 446
        || MODEL.cpu_capacity(4) != 1024
    {
        return TestResult::Fail("a frequency limit does not take its part of the capacity");
    }
    equal();
    if MODEL.actual_capacity(4) != 1024 || MODEL.total_capacity(&all) != 8 * 1024 {
        return TestResult::Fail("equal CPUs without a limit are not whole ones");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_capacity_limits_and_sums);

/// A deadline task with this much runtime in 1000 cycles.
fn reservation(runtime_cycles: u64) -> DeadlineParams {
    DeadlineParams {
        runtime_cycles,
        deadline_cycles: 1000,
        period_cycles: 2000,
        overrun: false,
        reclaim: false,
    }
}

/// `dl_task_fits_capacity`: 436 in 1000 is 446/1024 and a bit, which is what a
/// small CPU has.
fn smoke_sched_deadline_task_fits_by_density() -> TestResult {
    big_little(false);
    let (light, heavy) = (reservation(436), reservation(437));
    if DeadlineParams::default().needed_capacity() != 0
        || light.needed_capacity() != LITTLE
        || heavy.needed_capacity() != LITTLE + 1
        || reservation(1000).needed_capacity() != BIG
    {
        return TestResult::Fail("the density of a reservation is not what it needs of a CPU");
    }
    if !MODEL.fits_deadline_task(0, light.needed_capacity())
        || MODEL.fits_deadline_task(0, heavy.needed_capacity())
        || !MODEL.fits_deadline_task(4, BIG)
    {
        return TestResult::Fail("dl_task_fits_capacity differs from Linux");
    }
    if !MODEL.bigger_for_deadline_task(4, 0, heavy.needed_capacity())
        || MODEL.bigger_for_deadline_task(0, 4, heavy.needed_capacity())
        || MODEL.bigger_for_deadline_task(4, 5, BIG)
        || MODEL.bigger_for_deadline_task(4, 0, light.needed_capacity())
    {
        return TestResult::Fail(
            "what a CPU has beyond the need of a task counts, or its lack not",
        );
    }
    equal();
    if !MODEL.fits_deadline_task(0, BIG) || MODEL.bigger_for_deadline_task(4, 0, BIG) {
        return TestResult::Fail("equal CPUs are of unequal use to a deadline task");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_deadline_task_fits_by_density
);

/// `cpudl_find`: a CPU without a deadline task that is big enough, else the
/// biggest one.
fn smoke_sched_deadline_task_finds_a_cpu_that_fits() -> TestResult {
    big_little(false);
    let find = |needed: u32, free: u64, idle: u64| {
        MODEL.deadline_target(0, needed, &CpuMask::from_u64(free), &|cpu| has(idle, cpu))
    };
    if find(BIG, 0xff, 0xff) != Some(4) || find(BIG, 0xff, 0b1100_0000) != Some(6) {
        return TestResult::Fail("a deadline task did not go to an idle CPU that fits");
    }
    if find(BIG, 0b1000_1111, 0b1111) != Some(7) {
        return TestResult::Fail("an idle CPU that is too small came before a busy one that fits");
    }
    if find(BIG, 0b1111, 0b1110) != Some(0) || find(BIG, 0b1110, 0b1100) != Some(2) {
        return TestResult::Fail("without a CPU that fits it did not take one of the biggest");
    }
    if find(BIG, 0, 0xff).is_some() {
        return TestResult::Fail("a deadline task went to a CPU that has one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_deadline_task_finds_a_cpu_that_fits
);

/// `select_idle_capacity` without SMT: the first idle CPU that fits, else the
/// one with the most capacity.
fn smoke_sched_wake_finds_a_cpu_that_fits() -> TestResult {
    const ALL: u64 = 0xff;
    for one_cache in [false, true] {
        big_little(one_cache);
        if wake(0, 100, 1 << 0, ALL, &nothing) != Some(1) {
            return TestResult::Fail("a small task did not stay among the small CPUs");
        }
        if wake(0, 600, 0, ALL, &nothing) != Some(4) {
            return TestResult::Fail("a big task was left on an idle CPU that is too small");
        }
        if wake(0, 600, 1 << 4, ALL, &|cpu| if cpu == 5 { 700 } else { 0 }) != Some(6) {
            return TestResult::Fail("a CPU that realtime tasks keep busy counted as big");
        }
        if wake(0, 600, 0xf1, ALL, &|cpu| if cpu == 1 { 50 } else { 0 }) != Some(2) {
            return TestResult::Fail("without a big idle CPU the best small one was not taken");
        }
        if wake(5, 600, 1 << 5, 0b10_0110, &nothing) != Some(1) {
            return TestResult::Fail("the search left the task's affinity, or found nothing in it");
        }
        if wake(0, 100, ALL, ALL, &nothing).is_some() {
            return TestResult::Fail("a busy CPU was taken for an idle one");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_wake_finds_a_cpu_that_fits);

/// `select_idle_capacity` with SMT: an idle core that is too small comes before
/// a thread that is big enough beside a busy one (`enum asym_fits_state`).
fn smoke_sched_wake_weighs_idle_cores_and_capacity() -> TestResult {
    const ALL: u64 = 0xffff;
    const P_HALF: u64 = 0b0101_0101;
    hybrid();
    MODEL.set_idle_cores(0, true);
    if wake(0, 700, 0b11, ALL, &nothing) != Some(2) {
        return TestResult::Fail("an idle P core was not found");
    }
    if wake(0, 700, P_HALF, ALL, &nothing) != Some(8) {
        return TestResult::Fail("the thread of a busy core came before an idle E core");
    }
    if !MODEL.test_idle_cores(0) {
        return TestResult::Fail("the hint was cleared while a core is idle");
    }
    if wake(0, 700, P_HALF | 0xff00, ALL, &nothing) != Some(1) {
        return TestResult::Fail("the last idle thread was not found");
    }
    if MODEL.test_idle_cores(0) {
        return TestResult::Fail("a scan that found no idle core left the hint set");
    }
    // Without an idle core to look for, the first CPU that fits.
    if wake(0, 700, P_HALF, ALL, &nothing) != Some(1) {
        return TestResult::Fail("a thread that fits was passed over");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_wake_weighs_idle_cores_and_capacity
);

/// `update_misfit_status`: which task is a misfit.
fn smoke_sched_misfit_status() -> TestResult {
    big_little(false);
    let status = |cpu: usize, util: u64, left: u64, others: u64| {
        is_misfit(
            &MODEL,
            cpu,
            &Need::unclamped(util),
            left,
            &CpuMask::from_u64(others),
        )
    };
    // 446 * 1024 / 1280 is 356.8.
    if !status(0, 357, 446, 0xfe) || status(0, 356, 446, 0xfe) {
        return TestResult::Fail("a task is a misfit without a fifth of the capacity to spare");
    }
    if !status(0, 300, 246, 0xfe) {
        return TestResult::Fail("a CPU that lost capacity has a task that still fits");
    }
    if status(5, 1024, 1024, 0xdf) || status(0, 1024, 446, 0b1110) || status(0, 1024, 446, 0) {
        return TestResult::Fail("a task on the biggest CPU that it may use is a misfit");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_misfit_status);

/// The order of `_nohz_idle_balance`, `should_we_balance` and the group rules
/// for `group_misfit_task`.
fn smoke_sched_misfit_task_moves_up() -> TestResult {
    const ALL: u64 = 0xff;
    for one_cache in [false, true] {
        big_little(one_cache);
        // CPU 1 balances for all the idle ones, itself last. 2 and 3 are no
        // bigger.
        if misfit(0, 0, ALL, &nothing) != Some(4) {
            return TestResult::Fail("a task that outgrew its CPU did not go to a big one");
        }
        if misfit(0, 0b1_0000, ALL, &nothing) != Some(5) {
            return TestResult::Fail("the first idle big CPU did not get the task");
        }
        // 5 has more left, but 4 is the first that has more than 446.
        let taken = |cpu: usize| if cpu == 4 { 300 } else { 0 };
        if misfit(0, 0, ALL, &taken) != Some(4) {
            return TestResult::Fail("a bigger CPU came before the first one that balances");
        }
        if misfit(0, 0xf0, ALL, &nothing).is_some() {
            return TestResult::Fail("a misfit was moved to a busy CPU, or to an equal one");
        }
        if misfit(0, 0, 0b1111, &nothing).is_some() {
            return TestResult::Fail("a misfit left its affinity");
        }
        // Now CPU 4 balances for all, and 5 comes first. In a cache of its own
        // 4 is the one to do it.
        let first = if one_cache { 5 } else { 4 };
        if misfit(2, 0b1111, ALL, &nothing) != Some(first) {
            return TestResult::Fail("the idle CPUs did not balance in Linux's order");
        }
    }
    // Two caches: CPU 4 balances for its own, and may not have the task, or
    // has not enough left.
    big_little(false);
    let taken = |cpu: usize| if cpu == 4 { 600 } else { 0 };
    if misfit(0, 0, 0b1110_0001, &nothing).is_some() || misfit(0, 0, ALL, &taken).is_some() {
        return TestResult::Fail("a CPU balanced that is not the first idle one of its cache");
    }
    // One cache: every CPU is a group of its own.
    big_little(true);
    if misfit(0, 0, 0b1110_0001, &nothing) != Some(5) || misfit(0, 0, ALL, &taken) != Some(5) {
        return TestResult::Fail("a CPU did not balance although it is a group of its own");
    }
    // A thread beside a busy one is passed over (`env->dst_core_idle`), however
    // much capacity its CPU has.
    hybrid();
    if misfit(8, 0b0001_0101, 0xffff, &nothing) != Some(6) {
        return TestResult::Fail("a misfit did not go to the P core that is all idle");
    }
    if misfit(8, 0b0101_0101, 0xffff, &nothing).is_some() {
        return TestResult::Fail("a misfit went to the other thread of a busy core");
    }
    // CPU 2 balances for all, not CPU 1, whose core is busy (`find_new_ilb`).
    if misfit(8, 0b0000_0001, 0xffff, &nothing) != Some(4) {
        return TestResult::Fail("the first CPU on an idle core did not balance for the others");
    }
    if misfit(8, 0b1111_1111, 0xffff, &nothing).is_some() {
        return TestResult::Fail("a misfit went to a P core without an idle thread");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_misfit_task_moves_up);

/// `update_sd_pick_busiest` with several misfits, and with groups that come
/// before a misfit or that need nothing.
fn smoke_sched_biggest_misfit_goes_first() -> TestResult {
    const ALL: u64 = 0xff;
    let on = |running: u64, loads: &[(usize, u64)], src: usize| {
        let machine = Machine {
            running,
            loads,
            taken: &nothing,
        };
        machine.push(src, ALL)
    };
    for one_cache in [false, true] {
        big_little(one_cache);
        let two = [(0, 1024), (1, 3121)];
        if on(0x11, &two, 1) != Some(4) || on(0x11, &two, 0).is_some() {
            return TestResult::Fail("the task with the most load did not come first");
        }
        let equal = [(0, 1024), (1, 1024)];
        if on(0x11, &equal, 0) != Some(4) || on(0x11, &equal, 1).is_some() {
            return TestResult::Fail("of equal misfits the first one was not taken");
        }
    }
    // A small CPU with a second task: in a cache with idle CPUs that is no
    // overload, and the misfit goes. Alone in its group it is one, and its
    // queued task goes first.
    big_little(false);
    if on(0x2, &[(0, 1024)], 0) != Some(4) {
        return TestResult::Fail("a queued task held back a misfit");
    }
    if on(0x2111, &[(0, 1024)], 0).is_some() {
        return TestResult::Fail("an overloaded cache gave away its misfit first");
    }
    big_little(true);
    if on(0x2, &[(0, 1024)], 0).is_some() {
        return TestResult::Fail("an overloaded CPU gave away its misfit first");
    }
    // The big ones have a queue: their cache has nothing to spare.
    big_little(false);
    if on(0x0222_0001, &[(0, 1024)], 0).is_some() {
        return TestResult::Fail("a cache without spare capacity took a misfit");
    }
    // A CPU that has just run out of work takes the task whatever its place.
    let taken = |cpu: usize| if cpu == 4 { 600 } else { 0 };
    let machine = Machine {
        running: 0x1,
        loads: &[(0, 1024)],
        taken: &taken,
    };
    let sources = machine.pass(|pass| [pass.source(6, false), pass.source(6, true)]);
    if sources != [None, Some(0)] {
        return TestResult::Fail("a CPU that ran out of work did not take the misfit");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_biggest_misfit_goes_first);

/// `sched_reduced_capacity`: among CPUs of one size, a task that is alone leaves
/// one that realtime tasks or interrupts keep busy.
fn smoke_sched_lone_task_leaves_a_cpu_with_little_left() -> TestResult {
    big_little(false);
    let on = |taken: &dyn Fn(usize) -> u64| {
        let machine = Machine {
            running: 0x10_0000,
            loads: &[],
            taken,
        };
        machine.push(5, 0xff)
    };
    // 1024 * 100 / 117 is 875.2.
    if on(&|cpu| if cpu == 5 { 149 } else { 0 }) != Some(4) {
        return TestResult::Fail("a task stayed on a CPU with reduced capacity");
    }
    if on(&|cpu| if cpu == 5 { 148 } else { 0 }).is_some() || on(&nothing).is_some() {
        return TestResult::Fail("a task left a CPU that has nearly all of its capacity");
    }
    // 4 has 850, 6 all of it.
    if on(&|cpu| if (4..6).contains(&cpu) { 174 } else { 0 }) != Some(6) {
        return TestResult::Fail("a task went to a CPU that has as little left");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_lone_task_leaves_a_cpu_with_little_left
);

/// `sched_balance_find_dst_group`: an exec leaves CPUs that are too small for
/// what the task used, and a fork, which has used nothing, goes by the number
/// of idle CPUs, as on equal ones.
fn smoke_sched_exec_leaves_cpus_that_are_too_small() -> TestResult {
    big_little(false);
    if place(0, 600, 0) < 4 {
        return TestResult::Fail("an exec stayed among CPUs that are too small");
    }
    if place(0, 600, 0b1111_0000) < 4 {
        return TestResult::Fail("busy CPUs that fit come before idle ones that do not");
    }
    if place(5, 600, 0) != 5 || place(0, 100, 0) != 0 {
        return TestResult::Fail("an exec left an idle CPU that fits");
    }
    if place(0, 0, 0) != 0 || place(0, 0, 0b1) != 4 {
        return TestResult::Fail("a fork did not go by the number of idle CPUs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_exec_leaves_cpus_that_are_too_small
);

/// `util_fits_cpu` of Linux v7.4 for the same input, summed up.
fn smoke_sched_clamps_fit_as_in_linux() -> TestResult {
    big_little(false);
    MODEL.set_cpu_limit(5, 1, 2);
    for (cpu, linux) in [
        (0, 1_704_076_130),
        (4, 3_806_319_458),
        // At half of its frequency.
        (5, 284_115_521),
    ] {
        let capacity = MODEL.actual_capacity(cpu) * 7 / 8;
        let mut sum = 0u32;
        for util in (0..=1024u64).step_by(32) {
            for min in (0..=1024).step_by(64) {
                for max in (0..=1024).step_by(64) {
                    let fits = match MODEL.fits(cpu, &Need { util, min, max }, capacity) {
                        Fit::MinMissed => 0,
                        Fit::No => 1,
                        Fit::Yes => 2,
                    };
                    sum = sum.wrapping_mul(31).wrapping_add(fits);
                }
            }
        }
        if sum != linux {
            return TestResult::Fail("util_fits_cpu differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_clamps_fit_as_in_linux);

/// Clamps in `select_idle_capacity`: a task that asks for a lot goes to a big CPU
/// though it uses little, and one that may use little stays on a small one. Where
/// no idle CPU reaches the minimum, the one that comes closest is taken, but a
/// core that is all idle comes first (`enum asym_fits_state`).
fn smoke_sched_wake_goes_by_the_clamps() -> TestResult {
    const ALL: u64 = 0xff;
    let need = |util: u64, min: u32, max: u32| Need { util, min, max };
    big_little(false);
    if wake_with(0, need(50, 1024, 1024), 0, ALL, &nothing) != Some(4)
        || wake_with(0, need(50, LITTLE, 1024), 0, ALL, &nothing) != Some(0)
    {
        return TestResult::Fail("a boosted task was left on a CPU that is too small");
    }
    if wake_with(0, need(1000, 0, LITTLE), 0, ALL, &nothing) != Some(0)
        || wake_with(0, need(1000, 0, LITTLE + 1), 0, ALL, &nothing) != Some(4)
    {
        return TestResult::Fail("a capped task did not stay on a small CPU");
    }
    if wake_with(0, need(50, 1024, 300), 0, ALL, &nothing) != Some(0) {
        return TestResult::Fail("a minimum above the maximum was looked for");
    }
    // What realtime tasks take of a CPU is not taken off for the minimum.
    let taken = |cpu: usize| if cpu >= 4 { 100 } else { 0 };
    if wake_with(0, need(50, 1024, 1024), 0, ALL, &taken) != Some(4) {
        return TestResult::Fail("a little pressure hid the capacity of a CPU");
    }
    // The big CPUs are held at half of their frequency, and one at more.
    for cpu in 4..8usize {
        MODEL.set_cpu_limit(cpu, if cpu == 6 { 3 } else { 2 }, 4);
    }
    if wake_with(0, need(50, 1024, 1024), 0, ALL, &nothing) != Some(6)
        || wake_with(0, need(50, 1024, 1024), 1 << 6, ALL, &nothing) != Some(4)
    {
        return TestResult::Fail("the CPU that comes closest to the minimum was not taken");
    }

    hybrid();
    MODEL.set_idle_cores(0, true);
    // The idle E cores miss the minimum. Before a busy P core they do that better.
    if wake_with(0, need(50, 1024, 1024), 0b0101_0101, 0xffff, &nothing) != Some(8) {
        return TestResult::Fail("the thread of a busy core came before an idle core");
    }
    if !MODEL.test_idle_cores(0) {
        return TestResult::Fail("the hint was cleared while a core is idle");
    }
    // An idle core that is too small even for the utilisation comes next.
    let got = wake_with(
        8,
        need(50, 1024, 1024),
        0b0101_0101 | 0xfe00,
        0xffff,
        &|cpu| {
            if cpu == 8 {
                600
            } else {
                0
            }
        },
    );
    if got != Some(8) {
        return TestResult::Fail("an idle core that fits nothing did not come first");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_wake_goes_by_the_clamps);

/// `update_misfit_status` and `update_sg_wakeup_stats` with clamps.
fn smoke_sched_misfit_and_fork_go_by_the_clamps() -> TestResult {
    let need = |util: u64, min: u32, max: u32| Need { util, min, max };
    let misfit = |cpu: usize, need: Need| {
        let left = u64::from(MODEL.cpu_capacity(cpu));
        is_misfit(
            &MODEL,
            cpu,
            &need,
            left,
            &CpuMask::from_u64(0xff).without(cpu),
        )
    };
    big_little(false);
    if !misfit(0, need(50, 600, 1024)) {
        return TestResult::Fail("a boosted task stayed on a small CPU");
    }
    if misfit(0, need(1024, 0, 400)) {
        return TestResult::Fail("a capped task counted as too big for its CPU");
    }
    if misfit(4, need(50, 1024, 1024)) {
        return TestResult::Fail("a boosted task left one of the biggest CPUs");
    }
    if place_with(0, need(0, 1024, 1024), 0) < 4 {
        return TestResult::Fail("the child of a boosted task started on a small CPU");
    }
    if place_with(0, need(1000, 0, 400), 0) != 0 {
        return TestResult::Fail("a capped task that execs left a small CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_misfit_and_fork_go_by_the_clamps
);

/// `rt_task_fits_capacity`.
fn smoke_sched_realtime_task_fits_by_its_minimum() -> TestResult {
    big_little(false);
    if MODEL.fits_realtime_task(0, BIG)
        || !MODEL.fits_realtime_task(4, BIG)
        || !MODEL.fits_realtime_task(0, LITTLE)
        || MODEL.fits_realtime_task(0, LITTLE + 1)
    {
        return TestResult::Fail("a realtime task does not go by its minimum");
    }
    equal();
    if !MODEL.fits_realtime_task(0, BIG) {
        return TestResult::Fail("a realtime task does not fit one of several equal CPUs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_realtime_task_fits_by_its_minimum
);

/// Equal CPUs: every choice is the one of a topology that was never told a
/// capacity, and no capacity is asked for.
fn smoke_sched_equal_capacities_change_nothing() -> TestResult {
    let mut choices = [0u64; 2];
    for (told, sum) in choices.iter_mut().enumerate() {
        equal();
        if told == 0 {
            // `equal` told it. Forget that.
            MODEL.__reset_for_test();
            for cpu in 0..8usize {
                MODEL.register(cpu, None, Some(cpu as u64 / 4));
            }
            MODEL.set_nodes(|cpu| (cpu < 8).then_some(0));
        }
        if MODEL.asym_capacity() {
            return TestResult::Fail("equal CPUs count as asymmetric");
        }
        for busy in 0..256u64 {
            for cpu in 0..8usize {
                let forked = place(cpu, 0, busy) as u64;
                let woken = MODEL
                    .select_idle_sibling(
                        CpuId(cpu as u32),
                        CpuId(cpu as u32),
                        &|cpu| cpu.0 < 8,
                        &|cpu| !has(busy, cpu.0 as usize),
                        &|cpu| cpu.0 < 8,
                    )
                    .map_or(8, |cpu| u64::from(cpu.0));
                *sum = sum.wrapping_mul(31).wrapping_add(forked * 9 + woken);
            }
        }
    }
    if choices[0] != choices[1] {
        return TestResult::Fail("equal capacities changed a placement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_equal_capacities_change_nothing
);

/// An idle CPU that is asked to pull a task is no smaller than the one that has
/// it, if there is such a one.
fn smoke_sched_pull_prefers_no_smaller_cpu() -> TestResult {
    big_little(false);
    let idle = CpuMask::from_u64(0b0011_1110);
    if MODEL.no_smaller(&idle, 6) != CpuMask::from_u64(0b0011_0000)
        || MODEL.no_smaller(&idle, 0) != idle
    {
        return TestResult::Fail("a smaller CPU counts as one that can take over");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_pull_prefers_no_smaller_cpu
);
