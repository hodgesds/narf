// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/fair.c
//   Original authors: Ingo Molnar, Peter Zijlstra
// - kernel/sched/topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/topology.c
// Modified for NARF, 2026-12-24. sched_balance_find_dst_cpu,
// sched_balance_find_dst_group, sched_balance_find_dst_group_cpu,
// update_sg_wakeup_stats, update_pick_idlest, group_classify,
// adjust_numa_imbalance and the calculation of imb_numa_nr are adapted from
// those files. The scheduling domains are worked out from the topology's CPU
// masks on each call instead of being kept as a tree.

//! Where a new task starts and where an exec goes on: Linux's slow path for
//! `WF_FORK` and `WF_EXEC` (`sched_balance_find_dst_cpu`).
//!
//! The search goes down the scheduling domains of the CPU that asks: the
//! nodes within `node_reclaim_distance`, its node, its last-level cache, the
//! cores that share its L2, its core. At each level it compares the groups (the
//! domains one level below) and goes on in the group with the most idle CPUs,
//! or in its own when no other is really better. Across nodes a small imbalance
//! is allowed, so a few tasks that work together stay near each other.
//!
//! Where last-level caches differ in size, that size can decide between two of
//! them ([`Request::cache_bias`]); this part is not Linux's.
//!
//! Nothing here takes a lock. The caller's [`Request::run_queue`] says what a
//! CPU has to do, and the result is advisory like every other placement.

use narf_lib::cpumask::CpuMask;

use crate::cpu_capacity::{capacity_greater, Need, SCHED_CAPACITY_SCALE};
use crate::topology::SchedTopology;
use crate::uclamp::Fit;

/// Linux `SCHED_CAPACITY_SCALE`, the capacity of every CPU of a machine whose
/// CPUs are equal.
const CAPACITY: u64 = SCHED_CAPACITY_SCALE as u64;

/// Linux `NUMA_IMBALANCE_MIN`.
const NUMA_IMBALANCE_MIN: u32 = 2;

/// One CPU as `update_sg_wakeup_stats` and `sched_balance_find_dst_group_cpu`
/// read it, without the task that is to be placed.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RunQueue {
    /// Linux `rq->nr_running`: the running task, the queued ones that may run
    /// and those on their way.
    pub nr_running: u32,
    /// Linux `sched_idle_rq`: all of these have the `SCHED_IDLE` policy.
    pub sched_idle: bool,
    /// Linux `cpu_load`: the weighted load average of its fair tasks.
    pub load: u64,
    /// Linux `cpu_util`, up to 1024.
    pub util: u64,
    /// `exit_latency` of the idle state the CPU is in, in microseconds;
    /// `u32::MAX` when it is in none.
    pub exit_latency: u32,
}

/// One search.
pub(crate) struct Request<'a> {
    pub topology: &'a SchedTopology,
    /// The CPUs that have a scheduling domain: active, and not isolated.
    pub domain: CpuMask,
    /// Linux `p->cpus_ptr`.
    pub allowed: CpuMask,
    /// The CPU that asks, which is the task's (`task_cpu(p)`).
    pub cpu: usize,
    /// Where to start looking among equals. Linux takes a random idle CPU of
    /// those with the same exit latency; a caller that rotates this spreads a
    /// burst whose tasks sleep before the next one is placed.
    pub first: usize,
    /// Linux `task_has_idle_policy(p)`.
    pub idle_policy: bool,
    /// Linux `p->numa_preferred_nid`, where NUMA balancing found most of the
    /// task's memory.
    pub numa_preferred: Option<u32>,
    /// The memory in bytes that the task will work with, if anything is known
    /// about it: the resident set of the process that it joins as a thread.
    pub footprint: Option<u64>,
    /// `tunables::llc_size_bias_pct`.
    pub size_bias_pct: u32,
    /// Linux `sched_core_cookie_match`: whether the task may run beside what
    /// the core of a CPU runs.
    pub fits: &'a dyn Fn(usize) -> bool,
    pub run_queue: &'a dyn Fn(usize) -> RunQueue,
    /// `None` on a machine whose CPUs are equal.
    pub capacities: Option<Capacities<'a>>,
}

/// CPUs of unequal capacity, and what the task needs of one.
pub(crate) struct Capacities<'a> {
    pub need: Need,
    /// Linux `capacity_of(cpu)`.
    pub capacity_of: &'a dyn Fn(usize) -> u64,
}

/// The levels of the scheduling domains, lowest first.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    /// The threads of a core.
    Smt,
    /// The cores that share an L2 (Linux `SD_CLUSTER`).
    Cluster,
    /// The CPUs of a last-level cache.
    Llc,
    /// The CPUs of a NUMA node.
    Node,
    /// The nodes up to this distance.
    Numa(u32),
}

/// Linux `enum group_type`, those that the slow wakeup path knows.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum GroupType {
    HasSpare,
    FullyBusy,
    /// The task fits none of the group's CPUs.
    MisfitTask,
    Overloaded,
}

/// Linux `struct sg_lb_stats`.
#[derive(Copy, Clone, Debug)]
struct Group {
    span: CpuMask,
    kind: GroupType,
    nr_running: u32,
    idle_cpus: u32,
    util: u64,
    avg_load: u64,
    /// `sgc->max_capacity`.
    max_capacity: u64,
}

/// What [`group_classify`] looks at.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Sums {
    pub weight: u32,
    pub nr_running: u32,
    pub util: u64,
    /// The runnable average is not kept per CPU here; the tasks that are
    /// runnable now stand for it, each for the capacity of its CPU.
    pub runnable: u64,
    pub capacity: u64,
    /// `sgs->group_misfit_task_load`.
    pub misfit: bool,
    /// Linux `sched_energy_enabled() && !sgs->group_overutilized`.
    pub not_overutilized: bool,
}

/// Linux `group_classify`, `group_is_overloaded` and `group_has_capacity`. Where
/// tasks are placed by energy, a group is overloaded only with an overutilized
/// CPU, and the slow wakeup path does not look for one
/// (`update_sg_wakeup_stats`).
pub(crate) fn group_classify(imbalance_pct: u64, sums: &Sums) -> GroupType {
    let Sums {
        weight,
        nr_running,
        util,
        runnable,
        capacity,
        misfit,
        not_overutilized,
    } = *sums;
    let queues = capacity * imbalance_pct < runnable * 100;
    let overloaded = nr_running > weight && (capacity * 100 < util * imbalance_pct || queues);
    if overloaded && !not_overutilized {
        return GroupType::Overloaded;
    }
    if misfit {
        return GroupType::MisfitTask;
    }
    if nr_running < weight || (!queues && capacity * 100 > util * imbalance_pct) {
        GroupType::HasSpare
    } else {
        GroupType::FullyBusy
    }
}

/// Linux `update_pick_idlest`: whether `group` is idler than the idlest so
/// far. `bias` is what [`Request::cache_bias`] adds to the idle CPUs of each.
fn idler(group: &Group, idlest: &Group, bias: (u32, u32)) -> bool {
    if group.kind != idlest.kind {
        return group.kind < idlest.kind;
    }
    match group.kind {
        GroupType::Overloaded | GroupType::FullyBusy => group.avg_load < idlest.avg_load,
        GroupType::MisfitTask => group.max_capacity > idlest.max_capacity,
        GroupType::HasSpare => {
            let (own, best) = (group.idle_cpus + bias.0, idlest.idle_cpus + bias.1);
            own > best || (own == best && group.util < idlest.util)
        }
    }
}

/// Linux `adjust_numa_imbalance`: an imbalance between nodes that is small
/// while few tasks run counts as none.
fn adjust_numa_imbalance(imbalance: u32, dst_running: u32, imb_numa_nr: u32) -> u32 {
    if dst_running <= imb_numa_nr && imbalance <= NUMA_IMBALANCE_MIN {
        0
    } else {
        imbalance
    }
}

/// `sd->imbalance_pct` (`sd_init`).
pub(crate) const fn imbalance_pct(level: Level) -> u64 {
    match level {
        Level::Smt => 110,
        Level::Cluster | Level::Llc | Level::Node | Level::Numa(_) => 117,
    }
}

impl Request<'_> {
    /// Call `f` with one CPU of each NUMA node in the domains and that node's
    /// span.
    pub(crate) fn each_node(&self, f: &mut dyn FnMut(usize, &CpuMask)) {
        let mut rest = self.domain;
        while let Some(cpu) = rest.first() {
            let node = self.topology.node_peers(cpu).with(cpu);
            f(cpu, &node);
            rest = rest.and_not(&node);
        }
    }

    /// The nodes up to `distance` away from `cpu` (`sched_domains_numa_masks`).
    fn nodes_within(&self, cpu: usize, distance: u32) -> CpuMask {
        let mut span = CpuMask::EMPTY;
        self.each_node(&mut |other, node| {
            if self.topology.node_distance(cpu, other) <= distance {
                span |= node;
            }
        });
        span
    }

    /// The distance of the furthest node from `cpu` that is not its own and
    /// nearer than `limit`: the NUMA level below that distance.
    fn numa_level_below(&self, cpu: usize, limit: u32) -> Option<u32> {
        let local = self.topology.node_distance(cpu, cpu);
        let mut furthest: Option<u32> = None;
        self.each_node(&mut |other, _| {
            let distance = self.topology.node_distance(cpu, other);
            if distance > local && distance < limit {
                furthest = furthest.max(Some(distance));
            }
        });
        furthest
    }

    /// Linux `sched_domain_span(sd)`.
    pub(crate) fn span(&self, cpu: usize, level: Level) -> CpuMask {
        let mut span = self.topology.smt_mask(cpu);
        if level == Level::Cluster {
            span |= self.topology.cluster_span(cpu);
        } else if level != Level::Smt {
            span |= self.topology.llc_peers(cpu);
        }
        if matches!(level, Level::Node | Level::Numa(_)) {
            span |= self.topology.node_peers(cpu);
        }
        if let Level::Numa(distance) = level {
            span |= self.nodes_within(cpu, distance);
        }
        (span & self.domain).with(cpu)
    }

    /// Linux `sched_group_span`: the span of `cpu`'s domain below `level`.
    pub(crate) fn group_span(&self, cpu: usize, level: Level) -> CpuMask {
        match level {
            Level::Smt => CpuMask::single(cpu),
            Level::Cluster => self.span(cpu, Level::Smt),
            Level::Llc => self.span(cpu, self.below_llc()),
            Level::Node => self.span(cpu, Level::Llc),
            Level::Numa(distance) => match distance.checked_sub(1) {
                Some(nearer) => self.span(cpu, Level::Numa(nearer)),
                None => self.span(cpu, Level::Node),
            },
        }
    }

    /// The level below the last-level cache. A cluster that is only the threads
    /// of its core, or the whole cache, makes one group there and is passed
    /// over, as Linux drops such a domain (`sd_parent_degenerate`).
    fn below_llc(&self) -> Level {
        if self.topology.cluster_active() {
            Level::Cluster
        } else {
            Level::Smt
        }
    }

    /// `sd->child`.
    fn child(&self, cpu: usize, level: Level) -> Option<Level> {
        match level {
            Level::Smt => None,
            Level::Cluster => Some(Level::Smt),
            Level::Llc => Some(self.below_llc()),
            Level::Node => Some(Level::Llc),
            Level::Numa(distance) => Some(
                self.numa_level_below(cpu, distance)
                    .map_or(Level::Node, Level::Numa),
            ),
        }
    }

    /// The highest domain of `cpu` that balances forks and execs. `sd_init`
    /// takes `SD_BALANCE_FORK` and `SD_BALANCE_EXEC` from the levels beyond
    /// `node_reclaim_distance`.
    fn top(&self, cpu: usize) -> Level {
        let limit = self.topology.node_reclaim_distance().saturating_add(1);
        self.numa_level_below(cpu, limit)
            .map_or(Level::Node, Level::Numa)
    }

    /// Linux `sd->imb_numa_nr` (kernel/sched/topology.c,
    /// `adjust_numa_imbalance`) of `cpu`'s domain that has `weight` CPUs.
    fn imb_numa_nr(&self, cpu: usize, weight: u32) -> u32 {
        let llc = self.span(cpu, Level::Llc).count() as u32;
        let node = self.span(cpu, Level::Node).count() as u32;
        let imbalance = match node / llc.max(1) {
            0 | 1 => node >> 3,
            llcs => llcs,
        }
        .max(1);
        // The first NUMA domain: the nearest other nodes.
        let local = self.topology.node_distance(cpu, cpu);
        let mut nearest: Option<u32> = None;
        self.each_node(&mut |other, _| {
            let distance = self.topology.node_distance(cpu, other);
            if distance > local && nearest.is_none_or(|nearest| distance < nearest) {
                nearest = Some(distance);
            }
        });
        let first = nearest.map_or(node, |nearest| {
            self.span(cpu, Level::Numa(nearest)).count() as u32
        });
        imbalance.saturating_mul((weight / first.max(1)).max(1))
    }

    /// Linux `update_sg_wakeup_stats`. `asym` is `SD_ASYM_CPUCAPACITY` of the
    /// domain that the group is one of.
    #[inline(never)]
    fn stats(&self, span: CpuMask, level: Level, asym: bool) -> Group {
        let mut sums = Sums {
            weight: span.count() as u32,
            // "Assume that task can't fit any CPU of the group".
            misfit: asym,
            not_overutilized: self.capacities.is_some() && crate::energy::enabled(),
            ..Sums::default()
        };
        // `update_group_capacity`.
        let mut max_capacity = CAPACITY;
        match &self.capacities {
            None => sums.capacity = u64::from(sums.weight) * CAPACITY,
            Some(capacities) => {
                max_capacity = 0;
                for cpu in span.iter() {
                    let capacity = (capacities.capacity_of)(cpu);
                    sums.capacity += capacity;
                    max_capacity = max_capacity.max(capacity);
                }
            }
        }
        let (mut idle_cpus, mut load) = (0u32, 0u64);
        for cpu in (span & self.allowed).iter() {
            let queue = (self.run_queue)(cpu);
            let mut most = CAPACITY;
            if let Some(capacities) = &self.capacities {
                most = u64::from(self.topology.cpu_capacity(cpu));
                // `task_fits_cpu`.
                sums.misfit = sums.misfit
                    && self
                        .topology
                        .fits(cpu, &capacities.need, (capacities.capacity_of)(cpu))
                        != Fit::Yes;
            }
            sums.nr_running = sums.nr_running.saturating_add(queue.nr_running);
            sums.runnable += u64::from(queue.nr_running) * most;
            sums.util += queue.util.min(most);
            idle_cpus += u32::from(queue.nr_running == 0);
            load = load.saturating_add(queue.load);
        }
        Group {
            span,
            kind: group_classify(imbalance_pct(level), &sums),
            nr_running: sums.nr_running,
            idle_cpus,
            util: sums.util,
            avg_load: load.saturating_mul(CAPACITY) / sums.capacity.max(1),
            max_capacity,
        }
    }

    /// Linux `sched_balance_find_dst_group`: the group of `cpu`'s domain at
    /// `level` to go on in, or `None` to stay in `cpu`'s own.
    #[inline(never)]
    fn find_group(&self, cpu: usize, level: Level, span: &CpuMask) -> Option<CpuMask> {
        // One group has nowhere else to go, so do not read its queues. Linux
        // has no such domains (`sd_parent_degenerate`).
        if self.group_span(cpu, level) & span == *span {
            return None;
        }
        let asym = self.capacities.is_some() && self.topology.capacities_differ(span);
        let (mut local, mut idlest): (Option<Group>, Option<Group>) = (None, None);
        let mut covered = CpuMask::EMPTY;
        // The groups of a NUMA domain may overlap and are built from the
        // CPU's own on (`build_overlap_sched_groups`).
        let from = match level {
            Level::Numa(_) => cpu,
            _ if span.contains(self.first) => self.first,
            _ => cpu,
        };
        for at in span.iter_wrap(from) {
            if covered.contains(at) {
                continue;
            }
            let group = self.group_span(at, level) & span;
            covered |= &group;
            // No allowed CPU, or none that fits (`sched_group_cookie_match`).
            if !(group & self.allowed).iter().any(self.fits) {
                continue;
            }
            let group = self.stats(group, level, asym);
            if group.span.contains(cpu) {
                local = Some(group);
                continue;
            }
            let better = match &idlest {
                Some(idlest) => idler(&group, idlest, self.cache_bias(level, &group, idlest)),
                None => true,
            };
            if better {
                idlest = Some(group);
            }
        }
        let idlest = idlest?;
        // Affinity, or its cookie, left the own group out.
        let Some(local) = local else {
            return Some(idlest.span);
        };
        if local.kind != idlest.kind {
            return (local.kind > idlest.kind).then_some(idlest.span);
        }
        let pct = imbalance_pct(level);
        let go = match local.kind {
            GroupType::Overloaded | GroupType::FullyBusy => {
                // `scale_load_down(NICE_0_LOAD) * (sd->imbalance_pct-100) / 100`
                let imbalance = CAPACITY * (pct - 100) / 100;
                let near = matches!(level, Level::Numa(_))
                    && idlest.avg_load + imbalance >= local.avg_load;
                !near
                    && idlest.avg_load < local.avg_load + imbalance
                    && 100 * local.avg_load > pct * idlest.avg_load
            }
            GroupType::MisfitTask => local.max_capacity < idlest.max_capacity,
            GroupType::HasSpare => self
                .numa_choice(cpu, level, span, &local, &idlest)
                .unwrap_or_else(|| {
                    let (own, other) = self.cache_bias(level, &local, &idlest);
                    local.idle_cpus + own < idlest.idle_cpus + other
                }),
        };
        go.then_some(idlest.span)
    }

    /// How many idle CPUs the last-level caches `a` and `b` of one node count
    /// for more than they have, because the larger cache suits the task better.
    ///
    /// Linux has nothing like it: the slow path of `select_task_rq_fair` takes
    /// caches of any size as equal. Here a task whose memory does not fit the
    /// smaller cache prefers the larger one, within these bounds:
    ///
    /// - Only a group with spare capacity and a wholly idle core gets the bias,
    ///   so it never makes a task wait or share a core while others idle.
    /// - It is worth `size_bias_pct` percent of the smaller group's CPUs, at
    ///   least one. Past that the number of idle CPUs decides as in Linux.
    /// - The platform's core ranking comes first. While asym packing is on, a
    ///   group with a more preferred core is not passed over for its smaller
    ///   cache, since balancing would bring the task back. On AMD parts with
    ///   extra L3 on one die `amd_x3d_mode` sets that ranking: "cache" ranks
    ///   the die with the large cache first and agrees with the bias,
    ///   "frequency" ranks the other one first and turns the bias off.
    /// - Nor is a group with a CPU of more capacity passed over.
    ///
    /// A machine whose caches are all of one size pays one load.
    #[inline]
    fn cache_bias(&self, level: Level, a: &Group, b: &Group) -> (u32, u32) {
        if level != Level::Node || !self.topology.llc_sizes_differ() {
            return (0, 0);
        }
        self.size_bias(a, b)
    }

    #[inline(never)]
    fn size_bias(&self, a: &Group, b: &Group) -> (u32, u32) {
        let Some(footprint) = self.footprint.filter(|_| self.size_bias_pct != 0) else {
            return (0, 0);
        };
        let (a_bytes, b_bytes) = (self.cache_bytes(&a.span), self.cache_bytes(&b.span));
        let (large, small, small_bytes) = if a_bytes > b_bytes {
            (a, b, b_bytes)
        } else {
            (b, a, a_bytes)
        };
        if a_bytes == b_bytes || small_bytes == 0 || footprint <= small_bytes {
            return (0, 0);
        }
        if capacity_greater(small.max_capacity, large.max_capacity) {
            return (0, 0);
        }
        // Fewer tasks than cores leave a core idle.
        let usable = large.span & self.allowed;
        let cores = usable
            .iter()
            .filter(|&cpu| (self.topology.smt_mask(cpu) & usable).first() == Some(cpu));
        if large.kind != GroupType::HasSpare || large.nr_running as usize >= cores.count() {
            return (0, 0);
        }
        if self.topology.asym_packing() {
            let best = |group: &Group| {
                let ranks = (group.span & self.allowed).iter();
                ranks.map(|cpu| self.topology.core_prio(cpu)).max()
            };
            if best(small) > best(large) {
                return (0, 0);
            }
        }
        let weight = large.span.count().min(small.span.count()) as u64;
        let bias = (weight * u64::from(self.size_bias_pct) / 100).max(1) as u32;
        if a_bytes > b_bytes {
            (bias, 0)
        } else {
            (0, bias)
        }
    }

    /// Linux `get_effective_llc_bytes`: what the CPUs of `span` can use of
    /// their last-level cache when some of its CPUs are in another partition.
    fn cache_bytes(&self, span: &CpuMask) -> u64 {
        let Some(cpu) = span.first() else {
            return 0;
        };
        let sharers = self.topology.llc_span(cpu).count() as u64;
        let bytes = self.topology.llc_bytes(cpu);
        match sharers {
            0 => bytes,
            _ => bytes.saturating_mul(span.count() as u64) / sharers,
        }
    }

    /// The `SD_NUMA` part of `sched_balance_find_dst_group` for groups with
    /// spare capacity: whether to leave the own group, or `None` when the
    /// number of idle CPUs decides.
    fn numa_choice(
        &self,
        cpu: usize,
        level: Level,
        span: &CpuMask,
        local: &Group,
        idlest: &Group,
    ) -> Option<bool> {
        if !matches!(level, Level::Numa(_)) {
            return None;
        }
        // "If there is spare capacity at NUMA, try to select the preferred
        // node."
        if self.numa_preferred.is_some() {
            if self.topology.node_of(cpu) == self.numa_preferred {
                return Some(false);
            }
            let there = idlest.span.first();
            if there.and_then(|cpu| self.topology.node_of(cpu)) == self.numa_preferred {
                return Some(true);
            }
        }
        let mut allowance = self.imb_numa_nr(cpu, span.count() as u32);
        // A task bound to some CPUs may have fewer of them here.
        if self.allowed != CpuMask::FULL {
            allowance = allowance.min((local.span & self.allowed).count() as u32);
        }
        let imbalance = local.idle_cpus.abs_diff(idlest.idle_cpus);
        let running = local.nr_running.saturating_add(1);
        match adjust_numa_imbalance(imbalance, running, allowance) {
            0 => Some(false),
            _ => None,
        }
    }

    /// Linux `sched_balance_find_dst_group_cpu`: a CPU that only has
    /// `SCHED_IDLE` tasks, else the idle one that wakes soonest, else the one
    /// with the least load.
    #[inline(never)]
    fn find_cpu(&self, cpu: usize, group: &CpuMask) -> usize {
        if group.count() == 1 {
            return group.first().unwrap_or(cpu);
        }
        let mut idle: Option<(usize, u32)> = None;
        let mut least: Option<(usize, u64)> = None;
        for at in (*group & self.allowed).iter_wrap(self.first) {
            if !(self.fits)(at) {
                continue;
            }
            let queue = (self.run_queue)(at);
            if queue.sched_idle && !self.idle_policy {
                return at;
            }
            if queue.nr_running == 0 {
                if idle.is_none_or(|(_, latency)| queue.exit_latency < latency) {
                    idle = Some((at, queue.exit_latency));
                }
            } else if least.is_none_or(|(_, load)| queue.load < load) {
                least = Some((at, queue.load));
            }
        }
        idle.map(|(at, _)| at)
            .or(least.map(|(at, _)| at))
            .unwrap_or(cpu)
    }
}

/// Linux `select_task_rq_fair` for `WF_FORK` and `WF_EXEC`, with
/// `sched_balance_find_dst_cpu`. The answer can be a CPU outside
/// [`Request::allowed`] when no domain holds an allowed one: Linux then
/// returns `prev_cpu` and leaves the rest to `select_fallback_rq`.
pub(crate) fn find_dst_cpu(request: &Request<'_>) -> usize {
    let mut cpu = request.cpu;
    // An isolated CPU has no domain: its new tasks stay with it.
    if !request.domain.contains(cpu) {
        return cpu;
    }
    let mut level = request.top(cpu);
    let mut span = request.span(cpu, level);
    if !span.intersects(&request.allowed) {
        return cpu;
    }
    loop {
        let found = request
            .find_group(cpu, level, &span)
            .map_or(cpu, |group| request.find_cpu(cpu, &group));
        if found == cpu {
            // Balance at the next lower level of the same CPU.
            let Some(child) = request.child(cpu, level) else {
                return cpu;
            };
            level = child;
            span = request.span(cpu, level);
            continue;
        }
        // Go on in the highest domain of the new CPU that is smaller.
        cpu = found;
        let weight = span.count();
        level = request.top(cpu);
        span = request.span(cpu, level);
        while span.count() >= weight {
            let Some(child) = request.child(cpu, level) else {
                return cpu;
            };
            level = child;
            span = request.span(cpu, level);
        }
    }
}

/// Linux `__select_fallback_rq`: of the CPUs that a task may use, the first on
/// the node of `cpu`, where it cannot run, else the first.
pub(crate) fn fallback_cpu(
    topology: &SchedTopology,
    cpu: usize,
    usable: &CpuMask,
) -> Option<usize> {
    (topology.node_peers(cpu) & usable)
        .first()
        .or_else(|| usable.first())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use core::cell::Cell;

    use super::{fallback_cpu, find_dst_cpu, group_classify, GroupType, Request, RunQueue, Sums};
    use crate::topology::SchedTopology;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::cpumask::CpuMask;

    /// The kernel-test suite runs one test at a time, and each one here
    /// builds this topology anew.
    static MODEL: SchedTopology = SchedTopology::new();

    /// Two nodes `distance` apart, each with two caches of four CPUs.
    fn two_nodes(distance: u32) {
        MODEL.__reset_for_test();
        for cpu in 0..16usize {
            MODEL.register(cpu, None, Some(cpu as u64 / 4));
        }
        MODEL.set_nodes(|cpu| (cpu < 16).then_some(cpu as u32 / 8));
        MODEL.set_node_distances(|from, to| if from == to { 10 } else { distance });
    }

    /// Place a task of `cpu` when the CPUs of `busy` run one normal task each.
    fn place(cpu: usize, busy: u64, allowed: CpuMask, domain: u64) -> usize {
        place_near(cpu, busy, allowed, domain, None)
    }

    /// [`place`] for a task that NUMA balancing wants on `node`.
    fn place_near(
        cpu: usize,
        busy: u64,
        allowed: CpuMask,
        domain: u64,
        node: Option<u32>,
    ) -> usize {
        let queues = |at: usize| match (busy >> at) & 1 {
            0 => RunQueue::default(),
            _ => RunQueue {
                nr_running: 1,
                load: 1024,
                util: 1024,
                ..RunQueue::default()
            },
        };
        find_dst_cpu(&Request {
            topology: &MODEL,
            domain: CpuMask::from_u64(domain),
            allowed,
            cpu,
            first: 1,
            idle_policy: false,
            numa_preferred: node,
            footprint: None,
            size_bias_pct: 0,
            fits: &|_| true,
            run_queue: &queues,
            capacities: None,
        })
    }

    /// Core scheduling: a group goes only if a CPU in it fits, and only such a
    /// CPU is taken. A task that fits nowhere stays where it is.
    fn smoke_sched_fork_balance_follows_cookies() -> TestResult {
        two_nodes(20);
        let place = |fits: &dyn Fn(usize) -> bool| {
            find_dst_cpu(&Request {
                topology: &MODEL,
                domain: CpuMask::from_u64(0xffff),
                allowed: CpuMask::FULL,
                cpu: 0,
                first: 1,
                idle_policy: false,
                numa_preferred: None,
                footprint: None,
                size_bias_pct: 0,
                fits,
                run_queue: &|_| RunQueue::default(),
                capacities: None,
            })
        };
        if place(&|cpu| cpu == 6) != 6 {
            return TestResult::Fail("a task did not find the one CPU that fits it");
        }
        if place(&|cpu| cpu / 4 == 1) != 4 {
            return TestResult::Fail("a task stayed with a cache that does not fit it");
        }
        if place(&|_| false) != 0 {
            return TestResult::Fail("a task that fits nowhere moved");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_follows_cookies
    );

    /// Without a cache identity the node counts as the cache
    /// (`cpu_coregroup_mask`): the imbalance allowed between nodes is an eighth
    /// of the node, not one task per CPU.
    fn smoke_sched_fork_balance_without_cache_identities() -> TestResult {
        const ALL: u64 = 0xffff;
        MODEL.__reset_for_test();
        for cpu in 0..16usize {
            MODEL.register(cpu, None, None);
        }
        MODEL.set_nodes(|cpu| (cpu < 16).then_some(cpu as u32 / 8));
        MODEL.set_node_distances(|from, to| if from == to { 10 } else { 20 });
        if place(0, 0b1, CpuMask::FULL, ALL) != 8 {
            return TestResult::Fail("the second task did not go to the idle node");
        }
        let node = CpuMask::from_u64(0xff);
        if place(0, 0b1, node, ALL) != 1 {
            return TestResult::Fail("the second task did not find an idle CPU on its node");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_without_cache_identities
    );

    /// CPUs that the firmware's table leaves out are a node of their own, for
    /// the span and the distance alike.
    fn smoke_sched_fork_balance_with_cpus_outside_the_srat() -> TestResult {
        const ALL: u64 = 0xff;
        MODEL.__reset_for_test();
        for cpu in 0..8usize {
            MODEL.register(cpu, None, None);
        }
        MODEL.set_nodes(|cpu| (cpu < 4).then_some(0));
        MODEL.set_node_distances(|_, _| 10);
        if MODEL.node_peers(5) != CpuMask::FULL.and_not(&CpuMask::from_u64(0xf))
            || MODEL.node_peers(1) != CpuMask::from_u64(0xf)
        {
            return TestResult::Fail("the CPUs without a node are not one group");
        }
        if place(5, 0, CpuMask::FULL, ALL) != 5 || place(0, 0, CpuMask::FULL, ALL) != 0 {
            return TestResult::Fail("a task left an idle CPU");
        }
        if place(5, 1 << 5, CpuMask::FULL, ALL) >= 4 {
            return TestResult::Fail("a CPU without a node did not reach the known node");
        }
        if place(0, 0b1, CpuMask::FULL, ALL) < 4 {
            return TestResult::Fail("the known node did not reach the CPUs without one");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_with_cpus_outside_the_srat
    );

    /// A level of one group chooses nothing, so it reads no queue: a search
    /// over one node with one cache looks at each CPU once.
    fn smoke_sched_fork_balance_reads_each_queue_once() -> TestResult {
        MODEL.__reset_for_test();
        for cpu in 0..8usize {
            MODEL.register(cpu, None, Some(7));
        }
        MODEL.set_nodes(|cpu| (cpu < 8).then_some(0));
        let reads = Cell::new(0usize);
        let at = find_dst_cpu(&Request {
            topology: &MODEL,
            domain: CpuMask::from_u64(0xff),
            allowed: CpuMask::FULL,
            cpu: 0,
            first: 1,
            idle_policy: false,
            numa_preferred: None,
            footprint: None,
            size_bias_pct: 0,
            fits: &|_| true,
            run_queue: &|_| {
                reads.set(reads.get() + 1);
                RunQueue::default()
            },
            capacities: None,
        });
        if at != 0 {
            return TestResult::Fail("a task left an idle CPU");
        }
        if reads.get() != 8 {
            return TestResult::Fail("fork balance read the queues of a level with one group");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_reads_each_queue_once
    );

    /// `__select_fallback_rq`: a CPU of the same node, else the first.
    fn smoke_sched_fallback_cpu_stays_on_the_node() -> TestResult {
        two_nodes(20);
        let usable = CpuMask::from_u64(0b1_0000_0000_0010);
        if fallback_cpu(&MODEL, 9, &usable) != Some(12)
            || fallback_cpu(&MODEL, 3, &usable) != Some(1)
        {
            return TestResult::Fail("a task did not go to a CPU of the same node");
        }
        if fallback_cpu(&MODEL, 9, &CpuMask::from_u64(0b110)) != Some(1) {
            return TestResult::Fail("without one on the node the first CPU was not taken");
        }
        if fallback_cpu(&MODEL, 9, &CpuMask::EMPTY).is_some() {
            return TestResult::Fail("a CPU was found among none");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fallback_cpu_stays_on_the_node
    );

    /// `sched_balance_find_dst_group` across nodes and caches: a first few
    /// tasks stay on their node, on the cache with the most idle CPUs; more
    /// go to the other node, unless it is too far away.
    fn smoke_sched_fork_balance_reads_nodes_and_caches() -> TestResult {
        const ALL: u64 = 0xffff;
        let any = CpuMask::FULL;
        two_nodes(20);
        if place(0, 0b1, any, ALL) != 4 {
            return TestResult::Fail("the second task did not go to the node's idle cache");
        }
        if place(0, 0b1_0011, any, ALL) != 8 {
            return TestResult::Fail("a node over its allowed imbalance kept a new task");
        }
        // Bound to one CPU of the node, the task may leave no imbalance.
        let far = CpuMask::single(12);
        if place(0, 0b1, far, ALL) != 12 {
            return TestResult::Fail("affinity did not reach the other node");
        }
        // With room on both, the node that holds the task's memory wins.
        if place_near(0, 0b1, any, ALL, Some(1)) != 8
            || place_near(0, 0b1_0011, any, ALL, Some(0)) >= 8
        {
            return TestResult::Fail("the preferred node did not decide");
        }
        // Beyond node_reclaim_distance, no fork or exec balancing.
        two_nodes(40);
        let at = place(0, 0xff, any, ALL);
        if at >= 8 {
            return TestResult::Fail("fork balance crossed node_reclaim_distance");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_reads_nodes_and_caches
    );

    /// A CPU of an isolated partition has no domain (`select_task_rq_fair`
    /// returns `prev_cpu`), and no other CPU's search ends there.
    fn smoke_sched_fork_balance_leaves_isolated_cpus_alone() -> TestResult {
        two_nodes(20);
        let domain = 0xffff & !(1 << 5);
        if place(5, 1 << 5, CpuMask::FULL, domain) != 5 {
            return TestResult::Fail("a task of an isolated CPU was placed elsewhere");
        }
        for busy in [0b1u64, 0b1_0001, 0xffff & !(1 << 5)] {
            if place(0, busy, CpuMask::FULL, domain) == 5 {
                return TestResult::Fail("fork balance chose an isolated CPU");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_leaves_isolated_cpus_alone
    );

    /// `sched_balance_find_dst_group_cpu`: a CPU with only `SCHED_IDLE` tasks
    /// is as good as free, then the shallowest idle state wins, then the
    /// lowest load.
    fn smoke_sched_fork_balance_picks_the_cpu_of_a_group() -> TestResult {
        two_nodes(20);
        let busy = |load: u64| RunQueue {
            nr_running: 1,
            load,
            ..RunQueue::default()
        };
        let idle = |exit_latency: u32| RunQueue {
            exit_latency,
            ..RunQueue::default()
        };
        let sched_idle = RunQueue {
            sched_idle: true,
            ..busy(3)
        };
        let pick = |queues: [RunQueue; 4], idle_policy: bool| {
            let group = CpuMask::from_u64(0b1111);
            Request {
                topology: &MODEL,
                domain: group,
                allowed: CpuMask::FULL,
                cpu: 0,
                first: 0,
                idle_policy,
                numa_preferred: None,
                footprint: None,
                size_bias_pct: 0,
                fits: &|_| true,
                run_queue: &|cpu| queues[cpu],
                capacities: None,
            }
            .find_cpu(0, &group)
        };
        let all_busy = [busy(2048), busy(1024), sched_idle, busy(1)];
        if pick(all_busy, false) != 2 {
            return TestResult::Fail("a CPU with only SCHED_IDLE tasks did not count as free");
        }
        if pick(all_busy, true) != 3 {
            return TestResult::Fail("a SCHED_IDLE task did not go to the least loaded CPU");
        }
        if pick([busy(0), idle(200), idle(1), idle(1)], false) != 2 {
            return TestResult::Fail("the shallowest idle CPU was not taken");
        }
        if pick([busy(2048), busy(1024), busy(15), busy(88761)], false) != 2 {
            return TestResult::Fail("the lowest weighted load was not taken");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_picks_the_cpu_of_a_group
    );

    /// An idle core comes before the idle thread of a busy one, and a group
    /// is what `group_classify` says.
    fn smoke_sched_fork_balance_prefers_an_idle_core() -> TestResult {
        MODEL.__reset_for_test();
        for cpu in 0..12usize {
            MODEL.register(cpu, Some(cpu as u64 / 2), Some(7));
        }
        MODEL.set_nodes(|cpu| (cpu < 12).then_some(0));
        if place(0, 0b1_0101, CpuMask::FULL, 0xfff) != 6 {
            return TestResult::Fail("a half-busy core was chosen before an idle one");
        }
        if place(0, 0xfff & !(1 << 3), CpuMask::FULL, 0xfff) != 3 {
            return TestResult::Fail("the last idle thread was not found");
        }
        let classify = |nr_running: u32, util: u64, misfit: bool| {
            let sums = Sums {
                weight: 4,
                nr_running,
                util,
                runnable: u64::from(nr_running) * 1024,
                capacity: 4096,
                misfit,
                not_overutilized: false,
            };
            let no_short_cpu = Sums {
                not_overutilized: true,
                ..sums
            };
            (
                group_classify(117, &sums),
                group_classify(117, &no_short_cpu),
            )
        };
        let same = |kind: GroupType| (kind, kind);
        // No group is overloaded where tasks are placed by energy.
        if classify(3, 4096, false) != same(GroupType::HasSpare)
            || classify(4, 4096, false) != same(GroupType::FullyBusy)
            || classify(4, 400, false) != same(GroupType::HasSpare)
            || classify(5, 4096, false) != (GroupType::Overloaded, GroupType::FullyBusy)
            || classify(3, 400, true) != same(GroupType::MisfitTask)
            || classify(5, 4096, true) != (GroupType::Overloaded, GroupType::MisfitTask)
        {
            return TestResult::Fail("group_classify differs from Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_fork_balance_prefers_an_idle_core
    );
}
