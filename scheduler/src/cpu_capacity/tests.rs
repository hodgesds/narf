// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Placement on models of machines whose CPUs are of unequal capacity, against
//! what Linux decides (kernel/sched/fair.c, kernel/sched/topology.c).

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

/// Where a wakee that uses `util` goes from `target`, when the CPUs of `busy`
/// are busy and other things take `taken` of a CPU's capacity.
fn wake(
    target: usize,
    util: u64,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    MODEL.select_idle_capacity(
        target,
        &CapacityScan {
            util,
            usable: &|cpu| has(allowed & MODELLED, cpu),
            idle: &|cpu| !has(busy, cpu),
            sibling_idle: &|cpu| !has(busy, cpu),
            capacity_of: &|cpu| u64::from(MODEL.cpu_capacity(cpu)).saturating_sub(taken(cpu)),
        },
    )
}

/// Where the task that runs alone on `src` and uses `util` is pushed.
fn misfit(
    src: usize,
    util: u64,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    let busy = busy | (1 << src);
    MODEL
        .misfit_target(
            src,
            util,
            CpuMask::from_u64(allowed & MODELLED).without(src),
            &|cpu| u64::from(MODEL.cpu_capacity(cpu)).saturating_sub(taken(cpu)),
            &CpuView {
                idle: &|cpu| !has(busy, cpu),
                running: &|cpu| has(busy, cpu),
                present: &|cpu| has(MODELLED, cpu),
            },
        )
        .map(|push| push.dst)
}

/// Where a task on `cpu` is placed that uses `util`: 0 for a fork.
fn place(cpu: usize, util: u64, busy: u64) -> usize {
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
            util,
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
    }
}

/// `dl_task_fits_capacity` and `dl_scaled_delta_exec`: on a CPU that is big
/// enough the runtime lasts longer the less gets done, and is used up by the
/// deadline. On one that is too small it is used up at full speed, so that the
/// task is throttled at all.
fn smoke_sched_deadline_runtime_follows_capacity() -> TestResult {
    big_little(false);
    let (light, heavy) = (reservation(435), reservation(436));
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
    let window = MODEL.runtime_window(0, light.runtime_cycles, &light);
    if window <= light.runtime_cycles
        || window > light.deadline_cycles
        || MODEL.scale_runtime(0, window, &light) < light.runtime_cycles
        || MODEL.scale_runtime(0, window - 1, &light) >= light.runtime_cycles
    {
        return TestResult::Fail("the window on a small CPU does not end with the runtime");
    }
    if MODEL.runtime_window(0, 436, &heavy) != 436 || MODEL.scale_runtime(0, 436, &heavy) != 436 {
        return TestResult::Fail("a task that is too big for its CPU is never throttled");
    }
    if MODEL.runtime_window(4, 436, &heavy) != 436 {
        return TestResult::Fail("a big CPU stretches the runtime");
    }
    equal();
    if MODEL.runtime_window(0, 435, &light) != 435
        || MODEL.scale_runtime(0, 435, &light) != 435
        || !MODEL.fits_deadline_task(0, BIG)
    {
        return TestResult::Fail("equal CPUs change the runtime of a deadline task");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_sched_deadline_runtime_follows_capacity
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

/// `update_misfit_status` and the balance for `group_misfit_task`.
fn smoke_sched_misfit_task_moves_up() -> TestResult {
    const ALL: u64 = 0xff;
    big_little(false);
    if misfit(0, 500, 0, ALL, &nothing) != Some(4) {
        return TestResult::Fail("a task that outgrew its CPU did not go to a big one");
    }
    if misfit(0, 300, 0, ALL, &nothing).is_some() {
        return TestResult::Fail("a task that fits its CPU was moved");
    }
    if misfit(0, 300, 0, ALL, &|cpu| if cpu == 0 { 200 } else { 0 }) != Some(4) {
        return TestResult::Fail("a CPU that lost capacity kept a task that no longer fits");
    }
    if misfit(5, 1024, 0, ALL, &nothing).is_some() {
        return TestResult::Fail("a task on one of the biggest CPUs is no misfit");
    }
    if misfit(0, 500, 0xf0, ALL, &nothing).is_some() {
        return TestResult::Fail("a misfit was moved to a busy CPU, or to an equal one");
    }
    if misfit(0, 500, 0, 0b1111, &nothing).is_some() {
        return TestResult::Fail("a misfit left its affinity");
    }
    if misfit(0, 500, 0, ALL, &|cpu| if cpu == 4 { 300 } else { 0 }) != Some(5) {
        return TestResult::Fail("the misfit did not go to the CPU with the most capacity");
    }
    // A P core with one busy thread is no better place than an E core.
    hybrid();
    if misfit(8, 700, 0b0001_0101, 0xffff, &nothing) != Some(6) {
        return TestResult::Fail("a misfit did not go to the idle P core");
    }
    if misfit(8, 700, 0b0101_0101, 0xffff, &nothing).is_some() {
        return TestResult::Fail("a misfit went beside a busy thread");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/capacity", smoke_sched_misfit_task_moves_up);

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
