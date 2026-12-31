// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux source for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. There is one root domain. The bandwidth of a
// CPU's server is not in the CPU's sum, but added where that is read.

//! What reservations take of the CPUs: of all together, so that no more is
//! promised than there is (`struct dl_bw`), and of each one, so that a task may
//! use what others leave (GRUB, `this_bw` and `running_bw`).

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::SharedRegistryLock;

use super::entity::{to_ratio, Entity, Params, BW_SHIFT, BW_UNIT};
use super::server;
use crate::cpu_capacity::SCHED_CAPACITY_SCALE;
use crate::policy::{cpu_state, CpuState};
use crate::CpuId;

/// `RATIO_SHIFT`.
const RATIO_SHIFT: u32 = 8;

/// `max_bw` and `bw_ratio`: what `sched_rt_runtime_us` lets reservations have of
/// a CPU, and a whole CPU divided by that. The first is also `dl_b->bw`, unless
/// there is no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Limits {
    pub max: u64,
    pub ratio: u64,
    pub limited: bool,
}

impl Limits {
    /// `init_dl_rq_bw_ratio`.
    pub(super) fn of(period_us: u64, runtime_us: i64) -> Self {
        match u64::try_from(runtime_us) {
            Ok(runtime) => Self {
                max: to_ratio(period_us, runtime),
                ratio: to_ratio(runtime, period_us) >> (BW_SHIFT - RATIO_SHIFT),
                limited: true,
            },
            Err(_) => Self {
                max: BW_UNIT,
                ratio: 1 << RATIO_SHIFT,
                limited: false,
            },
        }
    }

    fn now() -> Self {
        Self::of(
            crate::tunables::rt_period_us(),
            crate::tunables::rt_runtime_us(),
        )
    }

    /// `__dl_overflow`: `total` is more than CPUs that can do `capacity`
    /// together have for reservations.
    pub(super) fn overflows(&self, capacity: u64, total: u64) -> bool {
        self.limited && (self.max * capacity) / u64::from(SCHED_CAPACITY_SCALE) < total
    }

    /// `grub_reclaim`: the runtime that an entity of bandwidth `own` uses up in
    /// `ran`. `unused` is what others on the CPU have reserved and do not use,
    /// and `extra` what nobody has reserved (`extra_bw`).
    pub(super) fn reclaim(&self, own: u64, unused: u64, extra: u64, ran: u64) -> u64 {
        let free = unused.saturating_add(extra);
        let active = if free > self.max.saturating_sub(own) {
            own
        } else {
            self.max - free
        };
        let active = u128::from((active * self.ratio) >> RATIO_SHIFT);
        ((u128::from(ran) * active) >> BW_SHIFT) as u64
    }
}

/// `dl_b->total_bw` without the servers.
static TASKS: SharedRegistryLock<u64> = SharedRegistryLock::new(0);
/// `extra_bw`, which is the same for all CPUs of a root domain.
static EXTRA: AtomicU64 = AtomicU64::new(BW_UNIT);

/// `this_bw` without that of the server, and `running_bw` with it.
#[repr(align(64))]
struct OnCpu {
    this: AtomicU64,
    running: AtomicU64,
}
static CPUS: [OnCpu; MAX_CPUS] = [const {
    OnCpu {
        this: AtomicU64::new(0),
        running: AtomicU64::new(0),
    }
}; MAX_CPUS];

fn add(sum: &AtomicU64, bandwidth: u64) {
    sum.fetch_add(bandwidth, Ordering::Relaxed);
}

/// Not below zero: a test may have started over with a task still about.
fn sub(sum: &AtomicU64, bandwidth: u64) {
    let _ = sum.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |sum| {
        Some(sum.saturating_sub(bandwidth))
    });
}

fn went_offline(cpu: usize) -> bool {
    cpu_state(CpuId(cpu as u32)) == CpuState::Offline
}

/// Whether `cpu` is one of [`cpus`].
pub(super) fn has_part(cpu: usize) -> bool {
    narf_lib::smp::is_online(cpu as u32) && !went_offline(cpu)
}

/// The CPUs that have a part in it (`cpu_active_mask`).
fn cpus() -> CpuMask {
    let online = narf_lib::smp::online_bitmap();
    let offline = |&cpu: &usize| went_offline(cpu);
    let gone: CpuMask = online.iter().filter(offline).collect();
    online.and_not(&gone)
}

/// `dl_b->total_bw`, and the number of CPUs and their `dl_bw_capacity`.
fn total(tasks: u64) -> (u64, u64, u64) {
    total_of(tasks, &cpus())
}

fn total_of(tasks: u64, online: &CpuMask) -> (u64, u64, u64) {
    let servers: u64 = online.iter().map(server::bandwidth).sum();
    let capacity = crate::cpu_capacity::total_capacity(online);
    let cpus = online.count().max(1) as u64;
    let capacity = capacity.max(u64::from(SCHED_CAPACITY_SCALE));
    (tasks.saturating_add(servers), cpus, capacity)
}

fn publish_extra(tasks: u64) {
    let (total, cpus, _) = total(tasks);
    let extra = Limits::now().max.saturating_sub(total / cpus);
    EXTRA.store(extra, Ordering::Relaxed);
}

/// The CPUs, a server or the limits have changed (`sched_dl_do_global`).
pub(crate) fn refresh() {
    let tasks = TASKS.lock();
    publish_extra(*tasks);
}

/// `sched_dl_overflow`, and the same for a server: have `new` promised in place
/// of `old`, both as [`to_ratio`] gives them. `false` when the CPUs do not have
/// that much.
pub(super) fn reserve(old: u64, new: u64) -> bool {
    let mut tasks = TASKS.lock();
    let (total, _, capacity) = total(*tasks);
    let wanted = total.saturating_sub(old).saturating_add(new);
    if Limits::now().overflows(capacity, wanted) {
        return false;
    }
    *tasks = tasks.saturating_sub(old).saturating_add(new);
    publish_extra(*tasks);
    true
}

/// The same for a server, whose new bandwidth `store` publishes.
pub(super) fn replace_server((old, new): (u64, u64), store: impl FnOnce()) -> bool {
    let tasks = TASKS.lock();
    let (total, _, capacity) = total(*tasks);
    let wanted = total.saturating_sub(old).saturating_add(new);
    if Limits::now().overflows(capacity, wanted) {
        return false;
    }
    store();
    publish_extra(*tasks);
    true
}

/// `__dl_sub` and `__dl_add`: have `new` promised in place of `old`, whether
/// there is that much or not.
pub fn exchange(old: u64, new: u64) {
    if old != new {
        let mut tasks = TASKS.lock();
        *tasks = tasks.saturating_sub(old).saturating_add(new);
        publish_extra(*tasks);
    }
}

/// Nobody has `bandwidth` any more.
pub fn give_back(bandwidth: u64) {
    exchange(bandwidth, 0);
}

/// `dl_bw_deactivate`: whether the other CPUs have enough for the deadline tasks
/// when `cpu` goes offline. Its server goes with it.
pub(crate) fn can_do_without(cpu: usize) -> bool {
    let tasks = TASKS.lock();
    if *tasks == 0 {
        return true;
    }
    let cpus = cpus();
    if !cpus.contains(cpu) {
        // It has no part in the bandwidth (already offline, or never online),
        // so taking it offline takes nothing away. Refusing here would
        // re-validate the promises of the CPUs that stay against a capacity
        // this CPU never contributed to.
        return true;
    }
    let rest = cpus.without(cpu);
    let (total, _, capacity) = total_of(*tasks, &rest);
    !rest.is_empty() && !Limits::now().overflows(capacity, total)
}

/// `sched_dl_global_validate`: whether what is promised already is within new
/// limits.
pub(crate) fn within(period_us: u64, runtime_us: i64) -> bool {
    let tasks = TASKS.lock();
    let (total, cpus, _) = total(*tasks);
    Limits::of(period_us, runtime_us).max.saturating_mul(cpus) >= total
}

/// `dl_scaled_delta_exec`: what of its runtime a task has used up after it ran
/// on `cpu` for `ran`. The runtime is that of the best CPU at its highest
/// frequency.
pub(super) fn scaled(cpu: usize, se: &Entity, ran: u64) -> u64 {
    if se.reclaim {
        let (unused, extra) = spare(cpu);
        return Limits::now().reclaim(se.bandwidth, unused, extra, ran);
    }
    // `cap_scale` by the frequency and by the capacity.
    ((u128::from(ran) * u128::from(speed(cpu))) >> 10) as u64
}

/// For how long a task may run on `cpu` until it has used up `runtime`: the
/// other way round than [`scaled`]. Linux has the timer of its tick
/// (`start_hrtick_dl`) take the runtime itself, and looks again.
pub(super) fn unscaled(cpu: usize, se: &Entity, runtime: u64) -> u64 {
    let (num, den) = if se.reclaim {
        let (unused, extra) = spare(cpu);
        let unit = 1 << 32;
        let used = Limits::now().reclaim(se.bandwidth, unused, extra, unit);
        (unit, used)
    } else {
        (1 << 10, u64::from(speed(cpu)))
    };
    let ran = (u128::from(runtime) * u128::from(num)).div_ceil(u128::from(den.max(1)));
    u64::try_from(ran).unwrap_or(u64::MAX)
}

/// Linux `cpu_bw_dl`: what the deadline tasks of `cpu` and its server use, or
/// used until their 0-lag times come, in 1/1024 of a CPU.
pub(crate) fn running_bandwidth(cpu: usize) -> u32 {
    let running = CPUS
        .get(cpu)
        .map_or(0, |on_cpu| on_cpu.running.load(Ordering::Relaxed));
    let share = (running * u64::from(SCHED_CAPACITY_SCALE)) >> BW_SHIFT;
    share.min(u64::from(SCHED_CAPACITY_SCALE)) as u32
}

/// `u_inact` and `extra_bw`.
fn spare(cpu: usize) -> (u64, u64) {
    let Some(on_cpu) = CPUS.get(cpu) else {
        return (0, 0);
    };
    let this = on_cpu.this.load(Ordering::Relaxed) + server::bandwidth(cpu);
    let unused = this.saturating_sub(on_cpu.running.load(Ordering::Relaxed));
    (unused, EXTRA.load(Ordering::Relaxed))
}

/// `arch_scale_freq_capacity` of `arch_scale_cpu_capacity`, in 1/1024 of the
/// best CPU at its highest frequency. The tick keeps the product for the load
/// averages. Before the first one that is the highest frequency.
fn speed(cpu: usize) -> u32 {
    let queue = crate::pelt::QUEUES.get(cpu);
    let rate = queue.map_or(SCHED_CAPACITY_SCALE, |queue| queue.clock_rate());
    rate.min(crate::cpu_capacity::cpu_capacity(cpu as u32))
}

/// Whether an entity uses its bandwidth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Activity {
    #[default]
    Inactive,
    Contending,
    /// `dl_non_contending`: it sleeps, and its 0-lag time has not come.
    NonContending,
}

/// An entity and the bandwidth that is counted for it on one CPU.
#[derive(Debug, Default)]
pub(super) struct Reservation {
    pub se: Entity,
    /// The CPU, if its bandwidth is in one's sum.
    cpu: Option<usize>,
    /// A server's is not in the sum.
    server: bool,
    activity: Activity,
    /// When `inactive_timer` fires, while it is queued.
    pub zero_lag: Option<u64>,
}

impl Reservation {
    pub(super) const fn of(se: Entity, cpu: Option<usize>) -> Self {
        Self {
            server: se.server,
            se,
            cpu,
            activity: Activity::Inactive,
            zero_lag: None,
        }
    }

    fn on_cpu(&self) -> Option<&'static OnCpu> {
        CPUS.get(self.cpu?)
    }

    /// `dl_rq_change_utilization` with the new parameters.
    pub(super) fn set_params(&mut self, params: Params) {
        let was = self.se.bandwidth;
        self.se.set_params(params);
        let now = self.se.bandwidth;
        let Some(on_cpu) = self.on_cpu() else {
            return;
        };
        if !self.server {
            sub(&on_cpu.this, was);
            add(&on_cpu.this, now);
        }
        if self.activity != Activity::Inactive {
            sub(&on_cpu.running, was);
            add(&on_cpu.running, now);
        }
    }

    /// The task is on `cpu` now, or on none (`sub_rq_bw`, `add_rq_bw` and the
    /// same for the running bandwidth).
    pub(super) fn move_to(&mut self, cpu: Option<usize>) {
        if self.cpu == cpu {
            return;
        }
        let bandwidth = self.se.bandwidth;
        let running = self.activity != Activity::Inactive;
        if let Some(old) = self.on_cpu() {
            sub(&old.this, bandwidth);
            if running {
                sub(&old.running, bandwidth);
            }
        }
        self.cpu = cpu;
        if let Some(new) = self.on_cpu() {
            add(&new.this, bandwidth);
            if running {
                add(&new.running, bandwidth);
            }
        }
    }

    pub(super) fn cpu(&self) -> Option<usize> {
        self.cpu
    }

    pub(super) fn contending(&self) -> bool {
        self.activity == Activity::Contending
    }

    /// `task_contending`.
    pub(super) fn contend(&mut self) {
        if self.activity == Activity::Inactive {
            if let Some(on_cpu) = self.on_cpu() {
                add(&on_cpu.running, self.se.bandwidth);
            }
        }
        self.activity = Activity::Contending;
        self.zero_lag = None;
    }

    /// `task_non_contending`. The bandwidth stays in use until the 0-lag time.
    pub(super) fn rest(&mut self, now: u64) {
        if self.activity != Activity::Contending {
            return;
        }
        if self.se.params.runtime == 0 {
            // "If this is a non-deadline task that has been boosted, do
            // nothing". It has no bandwidth.
            self.activity = Activity::Inactive;
            return;
        }
        self.activity = Activity::NonContending;
        self.zero_lag = Some(self.se.zero_lag());
        self.pass_zero_lag(now);
    }

    /// `inactive_task_timer`, for the bandwidth of the CPU.
    pub(super) fn pass_zero_lag(&mut self, now: u64) {
        if self.zero_lag.is_some_and(|at| at <= now) {
            self.zero_lag = None;
            self.activity = Activity::Inactive;
            if let Some(on_cpu) = self.on_cpu() {
                sub(&on_cpu.running, self.se.bandwidth);
            }
        }
    }
}

/// `this_bw` and `running_bw` of `cpu`, for the tests.
#[cfg(feature = "kernel-test")]
pub(super) fn on_cpu(cpu: usize) -> (u64, u64) {
    let on_cpu = &CPUS[cpu];
    (
        on_cpu.this.load(Ordering::Relaxed),
        on_cpu.running.load(Ordering::Relaxed),
    )
}

/// Bandwidth promised to tasks, for the tests.
#[doc(hidden)]
pub fn __test_promised() -> u64 {
    *TASKS.lock()
}

pub(super) fn reset_for_test() {
    for on_cpu in &CPUS {
        on_cpu.this.store(0, Ordering::Relaxed);
        on_cpu.running.store(0, Ordering::Relaxed);
    }
    refresh();
}
