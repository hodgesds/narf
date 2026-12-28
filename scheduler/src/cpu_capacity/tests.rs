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

/// [`misfit_with`] for a task without clamps that uses `util`.
fn misfit(
    src: usize,
    util: u64,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    misfit_with(src, Need::unclamped(util), busy, allowed, taken)
}

/// Where the task that runs alone on `src` and needs `need` is pushed.
fn misfit_with(
    src: usize,
    need: Need,
    busy: u64,
    allowed: u64,
    taken: &dyn Fn(usize) -> u64,
) -> Option<usize> {
    let busy = busy | (1 << src);
    MODEL
        .misfit_target(
            src,
            &need,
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
    const ALL: u64 = 0xff;
    let need = |util: u64, min: u32, max: u32| Need { util, min, max };
    big_little(false);
    if misfit_with(0, need(50, 600, 1024), 0, ALL, &nothing) != Some(4) {
        return TestResult::Fail("a boosted task stayed on a small CPU");
    }
    if misfit_with(0, need(1024, 0, 400), 0, ALL, &nothing).is_some() {
        return TestResult::Fail("a capped task counted as too big for its CPU");
    }
    if misfit_with(4, need(50, 1024, 1024), 0, ALL, &nothing).is_some() {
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

/// `rt_task_fits_capacity`, and `cpu_bw_dl`.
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
    if DeadlineParams::default().bandwidth().is_some()
        || reservation(500).bandwidth() != Some(256)
        || reservation(1).bandwidth() != Some(1)
    {
        return TestResult::Fail("the bandwidth of a reservation is not its share of the period");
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
