// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! perf_event scheduling and timekeeping, as Linux kernel/events/core.c and
//! arch/x86/events define them, exercised on the pure state the perf core
//! keeps per event. QEMU TCG exposes no PMU, so hardware counters are never
//! scheduled in the functional tests; these drive the same state machine
//! with explicit timestamps and a simulated counter pool.

use crate::perf_event::sched::{
    event_filter_match, group_needs_sched_in, initially_enabled, mux_handler_rearms,
    rotated_pass_selects, FlexibleSchedIn, SchedState, Slot, TaskCount, TaskCounts, TimeLedger,
    NO_TASK,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

const MS: u64 = 1_000_000;
/// A base far from 0: a zero timestamp means "closed" in the ledger.
const T0: u64 = 1_000 * MS;
const TASK: u64 = 42;

fn slot(counter: u8) -> Slot<u8> {
    Slot {
        counter,
        prev: 0,
        metric: None,
    }
}

/// A task event's time_enabled advances only while its task context is
/// switched in (perf_event_time is the task context's time), so a task that
/// sleeps 200 ms between two 7 ms slices reports 14 ms enabled and 14 ms
/// running, not the 214 ms of wall time.
fn perf_task_times_follow_context_switches() -> TestResult {
    let mut state = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    state.task_ctx_in(0, TASK, T0, true);
    state.install(0, slot(1), T0);
    if state.task_ctx_out(0, TASK, T0 + 7 * MS) != Some(slot(1)) || state.ctx_in(0) {
        return TestResult::Fail("switch-out did not hand back the counter");
    }
    state.task_ctx_in(3, TASK, T0 + 207 * MS, true);
    state.install(3, slot(2), T0 + 207 * MS);
    if state.times.read(T0 + 214 * MS) != (14 * MS, 14 * MS) {
        return TestResult::Fail("sleep counted into time_enabled/time_running");
    }
    // A context switched in while the event is disabled accrues nothing;
    // enabling it there starts time_enabled from the enable.
    let mut idle = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    idle.task_ctx_in(1, TASK, T0, false);
    idle.times.start_enabled(1, T0 + 4 * MS);
    if idle.times.read(T0 + 10 * MS) != (6 * MS, 0) || idle.ctx_cpus() != CpuMask::single(1) {
        return TestResult::Fail("enable inside a switched-in context miscounted");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_task_times_follow_context_switches);

/// Hybrid filter: a `cpu_atom` task event on a P-core is INACTIVE
/// (event_filter_match -> intel_pmu_filter fails): time_enabled advances
/// with the context, time_running does not, until the task runs on an
/// E-core. An event bound to a CPU is filtered the same way elsewhere.
fn perf_hybrid_filter_keeps_event_inactive() -> TestResult {
    // CPUs 4-11 are E-cores.
    let atom_cpus = &CpuMask::from_u64(0xff0);
    if event_filter_match(-1, atom_cpus, 1)
        || !event_filter_match(-1, atom_cpus, 5)
        || event_filter_match(6, atom_cpus, 5)
        || !event_filter_match(5, atom_cpus, 5)
        || !event_filter_match(-1, &CpuMask::FULL, 63)
        || !event_filter_match(-1, &CpuMask::FULL, narf_lib::percpu::MAX_CPUS - 1)
    {
        return TestResult::Fail("event_filter_match ignored the PMU's CPUs or the event CPU");
    }
    let mut state = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    // P-core slice: the scheduler offers the CPU but the filter declines.
    state.task_ctx_in(1, TASK, T0, true);
    if event_filter_match(-1, atom_cpus, 1) {
        state.install(1, slot(0), T0);
    }
    let _ = state.task_ctx_out(1, TASK, T0 + 10 * MS);
    if state.times.read(T0 + 10 * MS) != (10 * MS, 0) {
        return TestResult::Fail("cpu_atom event ran on a P-core");
    }
    // E-core slice: it counts.
    state.task_ctx_in(5, TASK, T0 + 20 * MS, true);
    if event_filter_match(-1, atom_cpus, 5) {
        state.install(5, slot(3), T0 + 20 * MS);
    }
    if state.times.read(T0 + 25 * MS) != (15 * MS, 5 * MS)
        || state.active_cpus() != CpuMask::single(5)
    {
        return TestResult::Fail("cpu_atom event did not run on an E-core");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_hybrid_filter_keeps_event_inactive);

/// Inherited children run concurrently: Linux sums the child events' times
/// (perf_event_read_value), so two CPUs switched in together advance
/// time_enabled twice as fast. A rotation (event_sched_out without leaving
/// the context) stops time_running only; disable stops both everywhere, and
/// time_running never exceeds time_enabled.
fn perf_times_sum_children_and_rotation() -> TestResult {
    let mut times = TimeLedger::new(narf_lib::percpu::MAX_CPUS);
    times.start_running(0, T0);
    times.start_running(2, T0);
    if times.read(T0 + 5 * MS) != (10 * MS, 10 * MS) {
        return TestResult::Fail("concurrent children were not summed");
    }
    times.stop_running(2, T0 + 5 * MS);
    if times.read(T0 + 9 * MS) != (18 * MS, 14 * MS) || !times.enabled_on(2) || times.running_on(2)
    {
        return TestResult::Fail("rotation stopped time_enabled or kept time_running");
    }
    times.stop_all(T0 + 10 * MS);
    if times.read(T0 + 50 * MS) != (20 * MS, 15 * MS) || times.enabled_on(0) {
        return TestResult::Fail("disable did not freeze both times");
    }
    let mut skew = TimeLedger::new(narf_lib::percpu::MAX_CPUS);
    skew.start_running(0, 10);
    skew.stop_enabled(0, 5);
    if skew.read(5) != (0, 0) {
        return TestResult::Fail("a non-monotonic close produced negative time");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_times_sum_children_and_rotation);

/// `sync_child_event`: an inherited event keeps what each task counted, for a
/// record about one of them. A child that exits leaves its count and its times
/// with its parent (`child_count`, `child_total_time_*`), and
/// `PERF_EVENT_IOC_RESET` zeroes the parent's own count and those of the live
/// children, but not what was left.
fn perf_inherited_counts_are_kept_by_task() -> TestResult {
    const CHILD: u64 = TASK + 1;
    let mut state = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    state.tasks = TaskCounts::of(TASK, false);
    state.tasks.follow(CHILD);
    state.task_ctx_in(0, TASK, T0, true);
    state.install(0, slot(1), T0);
    state.task_ctx_in(1, CHILD, T0, true);
    state.install(1, slot(2), T0 + MS);
    state.tasks.credit(TASK, 100);
    state.tasks.credit(CHILD, 7);
    state.tasks.credit(CHILD + 1, 1000);
    let child = TaskCount {
        count: 7,
        enabled: 3 * MS,
        running: 2 * MS,
    };
    if state.task_count(CHILD, T0 + 3 * MS) != Some(child)
        || state.task_count(CHILD + 1, T0).is_some()
    {
        return TestResult::Fail("a live child's count or open interval is wrong");
    }
    if state.task_ctx_out(1, CHILD, T0 + 3 * MS) != Some(slot(2))
        || state.tasks.sync_child(CHILD) != Some(child)
        || state.tasks.exited() != child
        || state.task_count(CHILD, T0 + 4 * MS).is_some()
    {
        return TestResult::Fail("an exited child did not leave its count with its parent");
    }
    if state.reset_tasks(T0 + 4 * MS) != 7
        || state.task_count(TASK, T0 + 4 * MS)
            != Some(TaskCount {
                count: 0,
                enabled: 4 * MS,
                running: 4 * MS,
            })
        || state.times.read(T0 + 4 * MS) != (7 * MS, 6 * MS)
    {
        return TestResult::Fail("a reset changed the times or an exited child's count");
    }

    // A clock counts its running time.
    let mut clock = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    clock.tasks = TaskCounts::of(TASK, true);
    clock.task_ctx_in(0, TASK, T0, true);
    clock.times.start_running(0, T0);
    let counted = |state: &SchedState<u8>, at| state.task_count(TASK, at).map(|own| own.count);
    if counted(&clock, T0 + 2 * MS) != Some(2 * MS)
        || clock.reset_tasks(T0 + 3 * MS) != 0
        || counted(&clock, T0 + 5 * MS) != Some(2 * MS)
        || clock.times.read(T0 + 5 * MS) != (5 * MS, 5 * MS)
    {
        return TestResult::Fail("a clock's count is not its running time since the reset");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_inherited_counts_are_kept_by_task);

/// merge_sched_in walks the flexible groups in rotated order and stops
/// adding hardware at the first group that does not fit (can_add_hw = 0),
/// even if a later, smaller one would; any group left waiting sets
/// rotate_necessary. perf_rotate_context then moves the first group to the
/// tail, so successive intervals shift the scheduled window by one.
fn perf_flexible_merge_and_rotation() -> TestResult {
    fn schedule(groups: &[u8], counters: u8, start: usize) -> (u32, bool) {
        let mut free = counters;
        let mut active = 0u32;
        let mut merge = FlexibleSchedIn::new();
        for pass in 0..2 {
            for (ordinal, &need) in groups.iter().enumerate() {
                if !rotated_pass_selects(pass, ordinal, start) {
                    continue;
                }
                if merge.visit(|| {
                    if need <= free {
                        free -= need;
                        true
                    } else {
                        false
                    }
                }) {
                    active |= 1 << ordinal;
                }
            }
        }
        (active, merge.rotate_necessary)
    }
    let order: [usize; 4] = core::array::from_fn(|i| {
        let start = 2;
        (0..2)
            .flat_map(|pass| (0..4).filter(move |&o| rotated_pass_selects(pass, o, start)))
            .nth(i)
            .unwrap()
    });
    if order != [2, 3, 0, 1] {
        return TestResult::Fail("rotated walk is not [start..] then [..start]");
    }
    // Three 2-counter groups on a 4-counter PMU rotate through every pair.
    if schedule(&[2, 2, 2], 4, 0) != (0b011, true)
        || schedule(&[2, 2, 2], 4, 1) != (0b110, true)
        || schedule(&[2, 2, 2], 4, 2) != (0b101, true)
    {
        return TestResult::Fail("flexible groups did not rotate through the counters");
    }
    // can_add_hw: the 1-counter group behind a failed 4-counter group waits.
    if schedule(&[3, 4, 1], 4, 0) != (0b001, true) {
        return TestResult::Fail("a group after the first failure was still scheduled");
    }
    if schedule(&[1, 1], 4, 0) != (0b11, false) {
        return TestResult::Fail("rotation was requested with every group on the PMU");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_flexible_merge_and_rotation);

/// The CLI opens a metric group leader disabled=1, siblings disabled=0,
/// and enables only the leader: a slot sibling starts enabled (INACTIVE,
/// scheduled with its group), or system-wide leaders rotate alone
/// through the counters and members count exactly zero. A non-slot
/// sibling has no group scheduling to wait behind and stays disabled
/// until enabled, and disabled=1 always starts disabled.
fn perf_sibling_starts_enabled() -> TestResult {
    if initially_enabled(true, true, true)
        || initially_enabled(true, false, true)
        || !initially_enabled(false, true, true)
        || !initially_enabled(false, false, true)
        || initially_enabled(false, false, false)
        || !initially_enabled(false, true, false)
    {
        return TestResult::Fail("sibling initial enabled state is wrong");
    }
    // The mux handler re-arms when the pass left a group waiting, and
    // when a restart landed during a pass that found nothing waiting;
    // only the quiet pass with no restart stops the timer.
    if !mux_handler_rearms(true, false)
        || !mux_handler_rearms(false, true)
        || !mux_handler_rearms(true, true)
        || mux_handler_rearms(false, false)
    {
        return TestResult::Fail("mux handler re-arm decision is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_sibling_starts_enabled);

/// A metric group end to end on a simulated counter pool: the leader
/// opens disabled=1, the sibling disabled=0, and only the leader is
/// enabled. The sibling starts enabled, so the group pass installs
/// leader and sibling on distinct counters together, both accrue the
/// same time_running across a rotation out and back in, and neither is
/// left waiting while the other counts. A sibling enabled after its
/// leader is already ACTIVE is still added by a later pass, even after
/// a waiting group cleared `can_add_hw`.
fn perf_group_leader_and_sibling_both_count() -> TestResult {
    let leader_enabled = initially_enabled(true, true, true);
    let sibling_enabled = initially_enabled(false, false, true);
    if leader_enabled || !sibling_enabled {
        return TestResult::Fail("metric group open states are wrong");
    }
    // The leader enable makes the whole group schedulable: the sibling
    // needs no enable of its own, and a disabled sibling never blocks.
    if !group_needs_sched_in(false, [(sibling_enabled, false)])
        || group_needs_sched_in(true, [(false, false)])
        || group_needs_sched_in(true, [(sibling_enabled, true)])
    {
        return TestResult::Fail("group_sched_in need is misjudged");
    }
    let mut leader = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    let mut sibling = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    leader.times.start_enabled(0, T0);
    sibling.times.start_enabled(0, T0);
    // group_sched_in on a 2-counter pool: both install, on distinct
    // counters, or neither does.
    let mut free = 2u8;
    let mut merge = FlexibleSchedIn::new();
    let scheduled = merge.visit_member_addition(false, || {
        if free < 2 {
            return false;
        }
        free -= 2;
        leader.install(0, slot(0), T0);
        sibling.install(0, slot(1), T0);
        true
    });
    if !scheduled
        || leader.active_cpus() != CpuMask::single(0)
        || sibling.active_cpus() != CpuMask::single(0)
        || leader.slots[0] == sibling.slots[0]
    {
        return TestResult::Fail("leader and sibling did not go on together");
    }
    // Rotation out and back in moves both; time_running stays equal, so
    // the sibling's count is scaled by the same interval as the leader's.
    if leader.uninstall(0, T0 + 10 * MS) != Some(slot(0))
        || sibling.uninstall(0, T0 + 10 * MS) != Some(slot(1))
    {
        return TestResult::Fail("rotation did not hand back both counters");
    }
    leader.install(0, slot(1), T0 + 20 * MS);
    sibling.install(0, slot(0), T0 + 20 * MS);
    if leader.times.read(T0 + 25 * MS) != (25 * MS, 15 * MS)
        || sibling.times.read(T0 + 25 * MS) != (25 * MS, 15 * MS)
    {
        return TestResult::Fail("sibling time_running diverged from the leader");
    }
    // The remote-enable race: leader ACTIVE, sibling enabled but not on
    // a counter. A waiting group ahead of it cleared can_add_hw, yet the
    // member addition is still tried and lands.
    let mut race_leader = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    let mut race_sibling = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    race_leader.install(0, slot(0), T0);
    if !group_needs_sched_in(true, [(sibling_enabled, false)]) {
        return TestResult::Fail("active leader with waiting sibling needs no pass");
    }
    let mut merge = FlexibleSchedIn::new();
    if merge.visit(|| false) {
        return TestResult::Fail("a group that cannot fit was scheduled");
    }
    let added = merge.visit_member_addition(true, || {
        race_sibling.install(0, slot(1), T0 + MS);
        true
    });
    if !added || race_sibling.active_cpus() != CpuMask::single(0) {
        return TestResult::Fail("waiting sibling was not added to its active leader");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_group_leader_and_sibling_both_count);

/// The per-CPU context bookkeeping a switch hook and an exit rely on.
fn perf_ctx_bookkeeping() -> TestResult {
    let mut state = SchedState::<u8>::new(narf_lib::percpu::MAX_CPUS);
    state.task_ctx_in(4, TASK, 0, true);
    state.task_ctx_in(7, TASK + 1, 0, true);
    if state.ctx_cpus() != CpuMask::from_u64((1 << 4) | (1 << 7)) || state.ctx_task[7] != TASK + 1 {
        return TestResult::Fail("context CPUs not recorded");
    }
    // A different task leaving CPU 4 does not clear TASK's context there.
    let _ = state.task_ctx_out(4, TASK + 9, 1);
    if state.ctx_task[4] != TASK {
        return TestResult::Fail("another task's switch-out cleared the context");
    }
    state.install(7, slot(9), 1);
    if state.uninstall(7, 2) != Some(slot(9)) || state.ctx_task[7] == NO_TASK {
        return TestResult::Fail("rotation left the context");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_ctx_bookkeeping);

/// An event keeps state only for the CPU ids that existed when it was made:
/// a later id reads as idle and its context and times are never recorded.
fn perf_state_covers_only_its_cpus() -> TestResult {
    let mut state = SchedState::<u8>::new(4);
    if !state.covers(3) || state.covers(4) {
        return TestResult::Fail("coverage does not match the CPU count");
    }
    state.task_ctx_in(9, TASK, 1, true);
    if state.ctx_in(9) || !state.ctx_cpus().is_empty() || state.slots[9].is_some() {
        return TestResult::Fail("an uncovered CPU recorded a context");
    }
    if state.task_ctx_out(9, TASK, 5).is_some() || state.times.read(10) != (0, 0) {
        return TestResult::Fail("an uncovered CPU accumulated time");
    }
    state.task_ctx_in(3, TASK, 2, true);
    state.install(3, slot(1), 2);
    if state.active_cpus() != CpuMask::single(3) || state.times.read(6) != (4, 4) {
        return TestResult::Fail("a covered CPU did not count");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/perf", perf_state_covers_only_its_cpus);

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use crate::errno::{EINVAL, ENOENT, EOPNOTSUPP};
    use crate::perf_event::sched::{
        check_event_cpu, check_group_pmu, check_topdown, group_pmu, resolve_errno,
    };
    use narf_arch::x86_64::pmu_hybrid::{topology_from, CorePmu, CounterClass, ResolveError};
    use narf_lib::percpu::CpuType;

    fn i3_1220p() -> [CpuType; 12] {
        let mut types = [CpuType::Atom; 12];
        types[..4].fill(CpuType::Core);
        types
    }

    /// perf_init_event / x86_pmu_event_init errnos, the hybrid CPU check,
    /// and the group PMU rule.
    fn perf_hybrid_open_rules() -> TestResult {
        if resolve_errno(ResolveError::NoEnt) != ENOENT
            || resolve_errno(ResolveError::Inval) != EINVAL
            || resolve_errno(ResolveError::OpNotSupp) != EOPNOTSUPP
        {
            return TestResult::Fail("resolution errors map to the wrong errno");
        }
        let hybrid = topology_from(&i3_1220p(), true);
        let plain = topology_from(&[CpuType::Unknown; 4], true);
        if check_event_cpu(&hybrid, CorePmu::Atom, 1) != Err(ENOENT)
            || check_event_cpu(&hybrid, CorePmu::Core, 6) != Err(ENOENT)
            || check_event_cpu(&hybrid, CorePmu::Atom, 6).is_err()
            || check_event_cpu(&hybrid, CorePmu::Atom, -1).is_err()
            || check_event_cpu(&plain, CorePmu::Cpu, 3).is_err()
        {
            return TestResult::Fail("cpu-bound event outside its PMU is not ENOENT");
        }
        if group_pmu([None, Some(CorePmu::Atom), Some(CorePmu::Core)]) != Some(CorePmu::Atom)
            || check_group_pmu(Some(CorePmu::Core), Some(CorePmu::Atom)) != Err(EINVAL)
            || check_group_pmu(Some(CorePmu::Atom), Some(CorePmu::Atom)).is_err()
            || check_group_pmu(Some(CorePmu::Core), None).is_err()
            || check_group_pmu(None, Some(CorePmu::Atom)).is_err()
        {
            return TestResult::Fail("group mixed hardware events of two PMUs");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", perf_hybrid_open_rules);

    /// intel_pmu_hw_config: a metric event needs a non-sampling slots
    /// leader and may not sample itself.
    fn perf_topdown_group_rules() -> TestResult {
        let metric = CounterClass::Metric(0);
        let counter = CounterClass::Counter {
            gp_mask: 0xff,
            fixed: None,
        };
        let slots_leader = Some((Some(CounterClass::Slots), false));
        if check_topdown(metric, false, slots_leader).is_err()
            || check_topdown(metric, true, slots_leader) != Err(EINVAL)
            || check_topdown(metric, false, None) != Err(EINVAL)
            || check_topdown(metric, false, Some((Some(counter), false))) != Err(EINVAL)
            || check_topdown(metric, false, Some((None, false))) != Err(EINVAL)
            || check_topdown(metric, false, Some((Some(CounterClass::Slots), true))) != Err(EINVAL)
            || check_topdown(counter, true, None).is_err()
            || check_topdown(CounterClass::Slots, false, None).is_err()
        {
            return TestResult::Fail("topdown group rules differ from intel_pmu_hw_config");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", perf_topdown_group_rules);

    /// With no PMU (QEMU TCG) every core-PMU type opens as ENODEV, which
    /// perf's evsel__fallback turns into cpu-clock; software types are not
    /// core-PMU events.
    fn perf_core_routing_without_pmu() -> TestResult {
        if narf_arch::x86_64::pmu::detect().is_some() {
            return TestResult::Skip("a PMU is present");
        }
        let attr = |type_, config| narf_linux_perf_uapi::PerfEventAttr {
            type_,
            config,
            ..Default::default()
        };
        if crate::perf_event::resolve_core_errno_for_test(&attr(0, 0)) != Some(crate::errno::ENODEV)
            || crate::perf_event::resolve_core_errno_for_test(&attr(4, 0x3c))
                != Some(crate::errno::ENODEV)
            || crate::perf_event::resolve_core_errno_for_test(&attr(1, 0)).is_some()
        {
            return TestResult::Fail("core-PMU routing without a PMU");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", perf_core_routing_without_pmu);
}
