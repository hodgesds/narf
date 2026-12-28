// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/core.c (GPL-2.0), the uclamp_* functions
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/core.c
//   Original author of the clamps: Patrick Bellasi
// - kernel/sched/syscalls.c (GPL-2.0), uclamp_validate, uclamp_reset and
//   __setscheduler_uclamp
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/syscalls.c
// - kernel/sched/fair.c (GPL-2.0), util_fits_cpu
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
// - kernel/sched/cpufreq_schedutil.c (GPL-2.0), sugov_effective_cpu_perf
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/cpufreq_schedutil.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The functions named above are adapted. A
// task has a lock of its own for its clamps in place of the run queue's, each
// CPU one for its buckets, and the task says itself where it is runnable.

//! Utilisation clamps: the least and the most that a task, a group of tasks or
//! the whole system asks of a CPU, from 0 to 1024 (Linux
//! `CONFIG_UCLAMP_TASK` and `CONFIG_UCLAMP_TASK_GROUP`).
//!
//! A task asks with `sched_setattr`, a group with `cpu.uclamp.min` and
//! `cpu.uclamp.max`, and the system with `kernel.sched_util_clamp_min` and
//! `_max`. What counts in the end is the task's *effective* clamp
//! ([`eff`]): what it asked for, held between the two values of its group and
//! below the one of the system. A realtime task that asked for nothing asks for
//! `kernel.sched_util_clamp_min_rt_default`, which is all of a CPU.
//!
//! Two things go by it:
//!
//! - The placement on CPUs of unequal capacity ([`fits_cpu`], and
//!   [`crate::cpu_capacity`]): a task with a high minimum wants a big CPU even
//!   if it uses little, and one with a low maximum is content with a small one
//!   whatever it uses.
//! - The frequency. A CPU has the highest minimum and the highest maximum of
//!   the tasks that are runnable on it ([`rq`]), and the governor holds what it
//!   asks for between them ([`perf_request`]).
//!
//! The values of a CPU's runnable tasks are counted in five buckets per clamp,
//! so that the highest one is found again when a task leaves. That costs a lock
//! at each wake and each sleep, and is not done before somebody has set a clamp
//! ([`used`]). Until then a hot path pays for one relaxed load.
//!
//! # Locks
//!
//! [`TaskClamps`] has a lock for the state of the task, and each CPU one for its
//! buckets, which is taken below the first. Both mask interrupts. Below a
//! task's lock nothing else is taken but the registry of the cgroups' values.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::SharedRegistryLock;

use crate::cpu_capacity::SCHED_CAPACITY_SCALE;
use crate::{CpuId, TaskId, WakeCell};

#[cfg(feature = "kernel-test")]
mod tests;

/// Linux `enum uclamp_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Clamp {
    Min = 0,
    Max = 1,
}

const BOTH: [Clamp; 2] = [Clamp::Min, Clamp::Max];

/// A value for each clamp, indexed by [`Clamp`].
type Pair = [u16; 2];

const SCALE: u16 = SCHED_CAPACITY_SCALE as u16;

impl Clamp {
    /// Linux `uclamp_none`: the value that clamps nothing.
    pub const fn none(self) -> u32 {
        match self {
            Self::Min => 0,
            Self::Max => SCHED_CAPACITY_SCALE,
        }
    }
}

/// Linux `UCLAMP_BUCKETS` with the default of `CONFIG_UCLAMP_BUCKETS_COUNT`.
const BUCKETS: usize = 5;
/// Linux `UCLAMP_BUCKET_DELTA`, rounded to the closest.
const BUCKET_DELTA: u16 = (SCALE + BUCKETS as u16 / 2) / BUCKETS as u16;

/// Linux `uclamp_bucket_id`.
const fn bucket_of(value: u16) -> usize {
    let id = (value / BUCKET_DELTA) as usize;
    if id < BUCKETS {
        id
    } else {
        BUCKETS - 1
    }
}

/// Linux `sched_uclamp_used`. It is never cleared.
static USED: AtomicBool = AtomicBool::new(false);

/// Linux `uclamp_is_used`: whether anybody has ever set a clamp.
#[inline(always)]
pub fn used() -> bool {
    USED.load(Ordering::Relaxed)
}

/// Linux `sched_uclamp_enable`.
fn enable() {
    if !used() {
        USED.store(true, Ordering::SeqCst);
    }
}

// ── The system's values ─────────────────────────────────────────────

/// Linux `sysctl_sched_uclamp_util_min` and `_max`: what every task is held to.
static SYSTEM: [AtomicU16; 2] = [const { AtomicU16::new(SCALE) }; 2];
/// Linux `sysctl_sched_uclamp_util_min_rt_default`.
static RT_DEFAULT: AtomicU16 = AtomicU16::new(SCALE);
/// Linux `uclamp_mutex`, for the check of one value against the other.
static SYSCTL: SharedRegistryLock<()> = SharedRegistryLock::new(());

/// The files of `sysctl_sched_uclamp_handler`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClampSysctl {
    /// `kernel.sched_util_clamp_min`.
    Min,
    /// `kernel.sched_util_clamp_max`.
    Max,
    /// `kernel.sched_util_clamp_min_rt_default`.
    MinRtDefault,
}

/// The value of one of the three sysctls.
pub fn sysctl(which: ClampSysctl) -> u32 {
    let value = match which {
        ClampSysctl::Min => &SYSTEM[Clamp::Min as usize],
        ClampSysctl::Max => &SYSTEM[Clamp::Max as usize],
        ClampSysctl::MinRtDefault => &RT_DEFAULT,
    };
    u32::from(value.load(Ordering::Relaxed))
}

/// Linux `sysctl_sched_uclamp_handler`: store one of the three. `false` changes
/// nothing: no value is above 1024, and the minimum not above the maximum.
///
/// Every user task that is runnable follows at once. Linux updates those of the
/// root group and of the groups whose values change with it, and leaves the
/// others to their next wake, as this leaves kernel tasks.
pub fn set_sysctl(which: ClampSysctl, value: u32) -> bool {
    let Ok(value) = u16::try_from(value) else {
        return false;
    };
    {
        let _one = SYSCTL.lock_without_shared_window();
        let at = |clamp: Clamp| &SYSTEM[clamp as usize];
        let (stored, fits) = match which {
            ClampSysctl::Min => (
                at(Clamp::Min),
                value <= at(Clamp::Max).load(Ordering::Relaxed),
            ),
            ClampSysctl::Max => (
                at(Clamp::Max),
                value <= SCALE && value >= at(Clamp::Min).load(Ordering::Relaxed),
            ),
            ClampSysctl::MinRtDefault => (&RT_DEFAULT, value <= SCALE),
        };
        if !fits {
            return false;
        }
        if stored.load(Ordering::Relaxed) == value {
            return true;
        }
        // First, so that whoever sees the value counts.
        enable();
        stored.store(value, Ordering::SeqCst);
    }
    // `uclamp_sync_util_min_rt_default`, for realtime tasks that nobody gave
    // the default to: they may have become ones together with a clamp.
    let realtime = which == ClampSysctl::MinRtDefault;
    crate::user_policy::for_each_task(|_, clamps, is_realtime| {
        if realtime && is_realtime {
            clamps.sync_rt_default(&QUEUES);
        } else {
            clamps.refresh(&QUEUES);
        }
    });
    true
}

// ── CPUs ────────────────────────────────────────────────────────────

/// Linux `struct uclamp_bucket`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// The highest value of the tasks here, as of the last time that there were
    /// none.
    value: u16,
    tasks: u32,
}

/// Linux `struct uclamp_rq` for both clamps, and `rq->uclamp_flags`: what the
/// runnable tasks of a CPU ask for.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct ClampQueue {
    /// How far the CPU's value is from [`Clamp::none`], by clamp. All zeroes
    /// is a CPU that is not clamped.
    off: [AtomicU16; 2],
    /// Not Linux's `UCLAMP_FLAG_IDLE`: a task is runnable. While none is, the
    /// CPU keeps the maximum of the last one, so that what is left of its
    /// utilisation does not ask for a higher frequency.
    busy: AtomicBool,
    /// A value of the CPU is another one since its last tick.
    changed: AtomicBool,
    /// Linux `cpu_bw_dl`: the share of the CPU that its deadline tasks have
    /// reserved, which no clamp takes from them.
    reserved: AtomicU32,
    buckets: SharedRegistryLock<[[Bucket; BUCKETS]; 2]>,
}

/// By CPU.
static QUEUES: [ClampQueue; MAX_CPUS] = [const { ClampQueue::new() }; MAX_CPUS];

impl ClampQueue {
    /// Linux `init_uclamp_rq`.
    const fn new() -> Self {
        Self {
            off: [const { AtomicU16::new(0) }; 2],
            busy: AtomicBool::new(false),
            changed: AtomicBool::new(false),
            reserved: AtomicU32::new(0),
            buckets: SharedRegistryLock::new([[Bucket { value: 0, tasks: 0 }; BUCKETS]; 2]),
        }
    }

    /// Linux `uclamp_rq_get`.
    fn get(&self, clamp: Clamp) -> u16 {
        let off = self.off[clamp as usize].load(Ordering::Relaxed);
        (clamp.none() as u16).abs_diff(off)
    }

    /// Linux `uclamp_rq_set`.
    fn set(&self, clamp: Clamp, value: u16) {
        let off = (clamp.none() as u16).abs_diff(value);
        if self.off[clamp as usize].swap(off, Ordering::Relaxed) != off {
            self.changed.store(true, Ordering::Relaxed);
        }
    }

    /// Linux `uclamp_rq_inc_id`.
    fn inc(&self, buckets: &mut [Bucket; BUCKETS], clamp: Clamp, value: u16) {
        let bucket = &mut buckets[bucket_of(value)];
        bucket.tasks += 1;
        // `uclamp_idle_reset`: the maximum that was kept ends with the idle time.
        if !self.busy.load(Ordering::Relaxed) {
            self.set(clamp, value);
        }
        if bucket.tasks == 1 || value > bucket.value {
            bucket.value = value;
        }
        if value > self.get(clamp) {
            self.set(clamp, value);
        }
    }

    /// Linux `uclamp_rq_dec_id`.
    fn dec(&self, buckets: &mut [Bucket; BUCKETS], clamp: Clamp, value: u16) {
        let bucket = &mut buckets[bucket_of(value)];
        bucket.tasks = bucket.tasks.saturating_sub(1);
        // The bucket keeps its value until it is empty, and may boost those that
        // stay a little too much.
        if bucket.tasks != 0 || bucket.value < self.get(clamp) {
            return;
        }
        // `uclamp_rq_max_value`.
        let next = buckets.iter().rev().find(|bucket| bucket.tasks != 0);
        let next = next.map(|bucket| bucket.value);
        self.set(
            clamp,
            match (next, clamp) {
                (Some(value), _) => value,
                (None, Clamp::Min) => 0,
                // `uclamp_idle_value`.
                (None, Clamp::Max) => {
                    self.busy.store(false, Ordering::Relaxed);
                    value
                }
            },
        );
    }

    /// Linux `uclamp_rq_inc`: a task with these values is runnable here.
    fn enter(&self, values: Pair) {
        let mut buckets = self.buckets.lock_without_shared_window();
        for clamp in BOTH {
            self.inc(&mut buckets[clamp as usize], clamp, values[clamp as usize]);
        }
        self.busy.store(true, Ordering::Relaxed);
    }

    /// Linux `uclamp_rq_dec`.
    fn leave(&self, values: Pair) {
        let mut buckets = self.buckets.lock_without_shared_window();
        for clamp in BOTH {
            self.dec(&mut buckets[clamp as usize], clamp, values[clamp as usize]);
        }
    }

    /// Linux `uclamp_rq_reinc_id` for both: a task that stays runnable here has
    /// other values.
    fn change(&self, old: Pair, new: Pair) {
        let mut buckets = self.buckets.lock_without_shared_window();
        for clamp in BOTH {
            let id = clamp as usize;
            self.dec(&mut buckets[id], clamp, old[id]);
            self.inc(&mut buckets[id], clamp, new[id]);
        }
        self.busy.store(true, Ordering::Relaxed);
    }

    /// Linux `sugov_effective_cpu_perf` with the limits of `effective_cpu_util`:
    /// what a CPU of `capacity` asks for that by itself would ask for `wanted`,
    /// of which interrupts take `irq`. All in 1/1024 of the best CPU.
    ///
    /// The maximum holds back the tasks that are counted here, and not what
    /// interrupts and reservations need.
    fn perf(&self, wanted: u32, irq: u32, capacity: u32) -> u32 {
        let reserved = irq + self.reserved.load(Ordering::Relaxed);
        let least = reserved.max(u32::from(self.get(Clamp::Min)));
        let most = u32::from(self.get(Clamp::Max)).min(capacity);
        least.max(wanted.min(most)).min(capacity)
    }
}

// ── Tasks ───────────────────────────────────────────────────────────

/// Linux `uclamp_se.user_defined`, beside a value that was asked for.
const USER_DEFINED: u16 = 1 << 14;
/// The value asked for is [`RT_DEFAULT`], whatever that is now.
const FOLLOWS_RT_DEFAULT: u16 = 1 << 15;
const VALUE: u16 = USER_DEFINED - 1;

/// In place of a CPU.
const NOWHERE: u32 = u32::MAX;
/// In place of the value that a task is counted with.
const NOT_COUNTED: u16 = u16::MAX;

/// Whether the clamps of a task mean something (Linux
/// `sched_class->uclamp_enabled`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Clamped,
    /// A deadline task, with its bandwidth in 1/1024 of a CPU. It gets what it
    /// has reserved.
    Deadline(u32),
    /// The governor's own worker, or a task that is gone.
    Exempt,
}

/// The clamps of a task: `p->uclamp_req`, `p->uclamp`, and those of its group.
/// In its [`crate::cputime::TaskCputime`].
#[derive(Debug)]
pub(crate) struct TaskClamps {
    /// What it asked for, by clamp.
    request: [AtomicU16; 2],
    /// The effective values of its cgroup without those of the system
    /// (`task_group(p)->uclamp`), by clamp. Those of the root group clamp
    /// nothing.
    group: [AtomicU16; 2],
    /// The effective values that its CPU counts it with, or [`NOT_COUNTED`]
    /// (`p->uclamp[].active`).
    counted: [AtomicU16; 2],
    /// Where it is runnable, or [`NOWHERE`]. Kept up only while clamps are
    /// [`used`].
    on: AtomicU32,
    class: SharedRegistryLock<Class>,
}

const fn unclamped() -> [AtomicU16; 2] {
    [
        AtomicU16::new(Clamp::Min.none() as u16),
        AtomicU16::new(Clamp::Max.none() as u16),
    ]
}

/// What `sched_setattr` says about the clamps of a task: `None` where the flag
/// is not given (`SCHED_FLAG_UTIL_CLAMP_MIN`, `_MAX`), and -1 to go back to the
/// value that the task had if nobody had asked for one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClampRequest {
    pub min: Option<i32>,
    pub max: Option<i32>,
}

impl ClampRequest {
    fn of(&self, clamp: Clamp) -> Option<i32> {
        match clamp {
            Clamp::Min => self.min,
            Clamp::Max => self.max,
        }
    }

    /// Whether neither flag is given.
    pub fn is_empty(&self) -> bool {
        self.min.is_none() && self.max.is_none()
    }

    /// The checks of Linux `uclamp_validate`, for a task that asked for `had`
    /// so far. Each value is one of 0 to 1024 or -1, and the minimum is not
    /// above the maximum. Linux compares as signed numbers and lets -2 and
    /// less pass, to store some of their bits.
    fn is_valid(&self, had: [u32; 2]) -> bool {
        let scale = SCHED_CAPACITY_SCALE as i32;
        let asked = BOTH.map(|clamp| self.of(clamp));
        if asked
            .iter()
            .flatten()
            .any(|value| !(-1..=scale).contains(value))
        {
            return false;
        }
        let [min, max] = BOTH.map(|clamp| self.of(clamp).unwrap_or(had[clamp as usize] as i32));
        min == -1 || max == -1 || min <= max
    }
}

impl TaskClamps {
    pub(crate) const fn new() -> Self {
        Self {
            request: unclamped(),
            group: unclamped(),
            counted: [const { AtomicU16::new(NOT_COUNTED) }; 2],
            on: AtomicU32::new(NOWHERE),
            class: SharedRegistryLock::new(Class::Clamped),
        }
    }

    /// `p->uclamp_req[clamp].value`.
    pub(crate) fn requested(&self, clamp: Clamp) -> u32 {
        let request = self.request[clamp as usize].load(Ordering::Relaxed);
        u32::from(match request & FOLLOWS_RT_DEFAULT {
            0 => request & VALUE,
            _ => RT_DEFAULT.load(Ordering::Relaxed),
        })
    }

    /// Linux `uclamp_eff_get`: what the task asked for, or `request` in its
    /// place, held by its group (`uclamp_tg_restrict`) and by the system. The
    /// values of the system are those of the root group too, above which no
    /// group gets (`uclamp_update_root_tg`).
    fn restrict(&self, clamp: Clamp, request: u32) -> u32 {
        let read = |values: &[AtomicU16; 2]| {
            BOTH.map(|clamp| u32::from(values[clamp as usize].load(Ordering::Relaxed)))
        };
        let (system, group) = (read(&SYSTEM), read(&self.group));
        let [least, most] = BOTH.map(|clamp| group[clamp as usize].min(system[clamp as usize]));
        request.max(least).min(most).min(system[clamp as usize])
    }

    /// Linux `uclamp_eff_value`.
    pub(crate) fn eff(&self, clamp: Clamp) -> u32 {
        match self.counted[clamp as usize].load(Ordering::Relaxed) {
            NOT_COUNTED => self.restrict(clamp, self.requested(clamp)),
            value => u32::from(value),
        }
    }

    /// Both effective values, the minimum first.
    pub(crate) fn both(&self) -> (u32, u32) {
        (self.eff(Clamp::Min), self.eff(Clamp::Max))
    }

    fn wanted(&self) -> Pair {
        BOTH.map(|clamp| self.restrict(clamp, self.requested(clamp)) as u16)
    }

    /// The values that `queue` counts the task with. Under the lock.
    fn counted(&self) -> Option<Pair> {
        let values = BOTH.map(|clamp| self.counted[clamp as usize].load(Ordering::Relaxed));
        (values[0] != NOT_COUNTED).then_some(values)
    }

    fn set_counted(&self, values: Pair) {
        for (counted, value) in self.counted.iter().zip(values) {
            counted.store(value, Ordering::Relaxed);
        }
    }

    /// Count the task on `cpu`, whose class is `class`. Under the lock.
    fn add(&self, class: Class, cpu: u32, queues: &[ClampQueue]) {
        let Some(queue) = queues.get(cpu as usize) else {
            return;
        };
        match class {
            Class::Clamped => {
                let values = self.wanted();
                self.set_counted(values);
                queue.enter(values);
            }
            Class::Deadline(bandwidth) => {
                queue.reserved.fetch_add(bandwidth, Ordering::Relaxed);
            }
            Class::Exempt => {}
        }
    }

    /// The other way round than [`Self::add`]. Under the lock.
    fn remove(&self, class: Class, cpu: u32, queues: &[ClampQueue]) {
        let Some(queue) = queues.get(cpu as usize) else {
            return;
        };
        if let Class::Deadline(bandwidth) = class {
            queue.reserved.fetch_sub(bandwidth, Ordering::Relaxed);
        }
        if let Some(values) = self.counted() {
            queue.leave(values);
            self.set_counted([NOT_COUNTED; 2]);
        }
    }

    /// The task is runnable on `cpu` now, whether it was before or not
    /// (`uclamp_rq_inc` as it is queued, after `uclamp_rq_dec` if it comes from
    /// another CPU).
    #[inline(never)]
    pub(crate) fn enter(&self, cpu: usize, queues: &[ClampQueue]) {
        let cpu = cpu as u32;
        if self.on.load(Ordering::Relaxed) == cpu {
            return;
        }
        let class = self.class.lock_without_shared_window();
        let was = self.on.swap(cpu, Ordering::Relaxed);
        if was != cpu {
            self.remove(*class, was, queues);
            self.add(*class, cpu, queues);
        }
    }

    /// The task is woken, to run on `cpu`. One that still runs, or was woken
    /// before, stays counted where it is.
    #[inline(never)]
    pub(crate) fn wake(&self, cpu: usize, queues: &[ClampQueue]) {
        if self.on.load(Ordering::Relaxed) == NOWHERE {
            self.enter(cpu, queues);
        }
    }

    /// The task sleeps (`uclamp_rq_dec`). A wake that comes as it leaves its
    /// CPU may be undone here. The executor finds the task runnable then, and
    /// counts it as it queues it.
    #[inline(never)]
    pub(crate) fn leave(&self, queues: &[ClampQueue]) {
        let class = self.class.lock_without_shared_window();
        let was = self.on.swap(NOWHERE, Ordering::Relaxed);
        self.remove(*class, was, queues);
    }

    /// The task is gone. Whoever still has a waker of it may wake it, and that
    /// counts for nothing.
    pub(crate) fn retire(&self, queues: &[ClampQueue]) {
        self.set_class(Class::Exempt, queues);
    }

    /// `sched_change`: the task leaves the count of its CPU as one of its old
    /// class, and comes back as one of the new.
    fn set_class(&self, to: Class, queues: &[ClampQueue]) {
        let mut class = self.class.lock_without_shared_window();
        if *class == to {
            return;
        }
        let on = self.on.load(Ordering::Relaxed);
        self.remove(*class, on, queues);
        *class = to;
        self.add(to, on, queues);
    }

    /// Linux `uclamp_update_active`: something changed that the effective
    /// values go by. A task that is not runnable sees that at its next wake.
    pub(crate) fn refresh(&self, queues: &[ClampQueue]) {
        self.update(queues, |_| {});
    }

    /// Let `change` write what the effective values go by, and count the task
    /// anew. One at a time, so that the last one counts what the last one wrote.
    fn update(&self, queues: &[ClampQueue], change: impl FnOnce(&Self)) {
        let _class = self.class.lock_without_shared_window();
        change(self);
        let Some(old) = self.counted() else {
            return;
        };
        let new = self.wanted();
        if new == old {
            return;
        }
        self.set_counted(new);
        if let Some(queue) = queues.get(self.on.load(Ordering::Relaxed) as usize) {
            queue.change(old, new);
        }
    }

    /// Linux `__setscheduler_uclamp`, after the policy has changed: `realtime`
    /// is `rt_task(p)` as of now.
    fn set_scheduler(&self, asked: &ClampRequest, realtime: bool, queues: &[ClampQueue]) {
        self.update(queues, |clamps| {
            for clamp in BOTH {
                let request = &clamps.request[clamp as usize];
                let had = request.load(Ordering::Relaxed);
                let value = asked.of(clamp);
                // `uclamp_reset`: also "on sched class change for a non
                // user-defined clamp value".
                let reset =
                    (asked.is_empty() && had & USER_DEFINED == 0) || value.is_some_and(|v| v < 0);
                let now = match value {
                    _ if reset && realtime && clamp == Clamp::Min => FOLLOWS_RT_DEFAULT,
                    _ if reset => clamp.none() as u16,
                    Some(value) => value as u16 | USER_DEFINED,
                    // One that is not realtime any more keeps the number.
                    None if had & FOLLOWS_RT_DEFAULT != 0 && !realtime => {
                        clamps.requested(clamp) as u16
                    }
                    None => had,
                };
                request.store(now, Ordering::Relaxed);
            }
        });
    }

    /// Linux `uclamp_update_util_min_rt_default`, for a realtime task.
    fn sync_rt_default(&self, queues: &[ClampQueue]) {
        self.update(queues, |clamps| {
            let request = &clamps.request[Clamp::Min as usize];
            if request.load(Ordering::Relaxed) & USER_DEFINED == 0 {
                request.store(FOLLOWS_RT_DEFAULT, Ordering::Relaxed);
            }
        });
    }

    /// Linux `uclamp_fork` and `uclamp_post_fork`: a new task, or one that a
    /// thread goes on as, asks for what `parent` does and is in its group, or
    /// starts from nothing if `reset`.
    fn copy(&self, parent: &Self, reset: bool, realtime: bool, queues: &[ClampQueue]) {
        let request = BOTH.map(|clamp| match reset {
            true => clamp.none() as u16,
            false => parent.request[clamp as usize].load(Ordering::Relaxed),
        });
        let group = BOTH.map(|clamp| parent.group[clamp as usize].load(Ordering::Relaxed));
        self.update(queues, |clamps| {
            let mine = clamps.request.iter().chain(&clamps.group);
            for (mine, value) in mine.zip(request.into_iter().chain(group)) {
                mine.store(value, Ordering::Relaxed);
            }
        });
        if realtime {
            self.sync_rt_default(queues);
        }
    }

    /// The task may be in another group now, or its group has other values:
    /// those that `group` finds. It is asked under the lock, so that of two
    /// calls at once the last one asks last.
    #[cfg(feature = "cgroup")]
    fn set_group(&self, group: impl FnOnce() -> Limits, queues: &[ClampQueue]) {
        self.update(queues, |clamps| {
            let limits = group();
            for (held, value) in clamps.group.iter().zip([limits.min, limits.max]) {
                held.store(value, Ordering::Relaxed);
            }
        });
    }
}

// ── The scheduler's side ────────────────────────────────────────────

/// A task became runnable on its CPU `cpu` ([`WakeCell::publish_wake`]).
pub(crate) fn note_wake(clamps: &TaskClamps, cpu: usize) {
    clamps.wake(cpu, &QUEUES);
}

/// The runnable task of `cell` is about to be queued on `cpu`.
#[inline(never)]
pub(crate) fn note_queued(cell: &WakeCell, cpu: usize) {
    if let Some(cputime) = cell.cputime.as_deref() {
        cputime.clamps.enter(cpu, &QUEUES);
    }
}

/// The task came to `cpu`, over whatever way.
pub(crate) fn note_arrive(clamps: &TaskClamps, cpu: usize) {
    clamps.enter(cpu, &QUEUES);
}

/// The task left its CPU to sleep.
pub(crate) fn note_sleep(clamps: &TaskClamps) {
    clamps.leave(&QUEUES);
}

/// The task is over.
pub(crate) fn note_exit(clamps: &TaskClamps) {
    clamps.retire(&QUEUES);
}

/// The task is a deadline task with this bandwidth in 1/1024 of a CPU, or, with
/// `None`, one whose clamps count.
pub(crate) fn note_deadline(clamps: &TaskClamps, bandwidth: Option<u32>) {
    let class = bandwidth.map_or(Class::Clamped, Class::Deadline);
    clamps.set_class(class, &QUEUES);
}

/// A kernel task is realtime from the start (`sched_set_fifo`). The default for
/// those reaches it at its next wake.
pub(crate) fn note_realtime(clamps: &TaskClamps) {
    clamps.sync_rt_default(&QUEUES);
}

/// Leave the running task out of what its CPU asks for: the worker that sets the
/// frequency of the CPU, and looks at its clamps to do so. Linux gives that work
/// to a task whose class has no clamps (`SCHED_FLAG_SUGOV`).
pub fn exempt_current() {
    crate::cputime::with_current_task(|task| task.clamps.set_class(Class::Exempt, &QUEUES));
}

/// Linux `uclamp_eff_value`: what the task of `cell` asks of a CPU after all
/// limits.
pub(crate) fn eff(cell: &WakeCell, clamp: Clamp) -> u32 {
    let clamps = cell.cputime.as_deref().map(|cputime| &cputime.clamps);
    clamps.map_or(clamp.none(), |clamps| clamps.eff(clamp))
}

/// How big a CPU the realtime task of `cell` needs (Linux
/// `rt_task_fits_capacity`): its minimum, which is 1024 unless somebody has asked
/// for less. 0 where the CPUs are equal.
#[inline]
pub(crate) fn realtime_capacity(cell: &WakeCell) -> u32 {
    if !crate::topology::current().asym_capacity() {
        return 0;
    }
    eff(cell, Clamp::Min).min(eff(cell, Clamp::Max))
}

/// The effective clamps that a child of the running task starts with, one that
/// goes by `sched_reset_on_fork` if `reset`. A child uses nothing yet, so that
/// they decide alone which CPUs suit it.
pub(crate) fn of_child(reset: bool) -> (u32, u32) {
    let mut clamps = (Clamp::Min.none(), Clamp::Max.none());
    crate::cputime::with_current_task(|task| {
        let parent = &task.clamps;
        let of = |clamp: Clamp| {
            let request = match reset {
                true => clamp.none(),
                false => parent.requested(clamp),
            };
            parent.restrict(clamp, request)
        };
        clamps = (of(Clamp::Min), of(Clamp::Max));
    });
    clamps
}

/// Linux `uclamp_rq_get`: the highest value among the tasks that are runnable on
/// `cpu`. An idle CPU keeps the maximum of its last task.
pub fn rq(cpu: usize, clamp: Clamp) -> u32 {
    let queue = QUEUES.get(cpu).filter(|_| used());
    queue.map_or(clamp.none(), |queue| u32::from(queue.get(clamp)))
}

/// Linux `uclamp_rq_is_idle`: no task whose clamps count is runnable on `cpu`.
pub fn rq_is_idle(cpu: usize) -> bool {
    QUEUES
        .get(cpu)
        .is_none_or(|queue| !queue.busy.load(Ordering::Relaxed))
}

/// Linux `uclamp_rq_is_capped`: the tasks of `cpu` use as much as they are
/// allowed to.
pub fn rq_is_capped(cpu: usize) -> bool {
    let most = rq(cpu, Clamp::Max);
    if most == SCHED_CAPACITY_SCALE {
        return false;
    }
    let Some(queue) = crate::pelt::QUEUES.get(cpu) else {
        return false;
    };
    let now = narf_time::now_cycles();
    let (_, util) = queue.averages(now);
    let (other, _) = queue.pressure(now);
    util + other >= u64::from(most)
}

/// How a CPU suits a task (the three values of Linux `util_fits_cpu`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    /// 0: too small.
    No,
    /// -1: big enough for what the task uses, and not for the minimum that it
    /// asks for.
    MinMissed,
    /// 1.
    Yes,
}

/// Linux `util_fits_cpu`: whether a task that uses `util` and has the effective
/// clamps `min` and `max` fits `cpu`.
pub fn fits_cpu(util: u64, min: u32, max: u32, cpu: usize) -> Fit {
    let need = crate::cpu_capacity::Need { util, min, max };
    let capacity = crate::cpu_capacity::capacity_of(cpu, narf_time::now_cycles());
    crate::topology::current().fits(cpu, &need, capacity)
}

// ── The frequency ───────────────────────────────────────────────────

/// What `cpu` asks the governor for, in thousandths of its own capacity, when it
/// would ask for `wanted` without clamps: no less than the highest minimum of
/// its runnable tasks, and no more than their highest maximum. Deadline tasks and
/// interrupts get what they need all the same. This is Linux
/// `sugov_effective_cpu_perf` with the limits of `effective_cpu_util`.
pub fn perf_request(cpu: usize, wanted: u16) -> u16 {
    let Some(queue) = QUEUES.get(cpu).filter(|_| used()) else {
        return wanted;
    };
    let capacity = crate::cpu_capacity::cpu_capacity(cpu as u32).max(1);
    let irq = crate::pelt::QUEUES
        .get(cpu)
        .map_or(0, |queue| queue.pressure(narf_time::now_cycles()).1);
    let by_itself = u32::from(wanted.min(1000)) * capacity / 1000;
    let perf = queue.perf(by_itself, irq as u32, capacity);
    if perf == by_itself {
        return wanted;
    }
    // Rounded up, so that a minimum is reached.
    (perf * 1000).div_ceil(capacity).min(1000) as u16
}

/// Told by the tick of a CPU that its clamps have changed.
static CHANGE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Have `f` called in the tick of a CPU whose highest minimum or maximum is
/// another one since the last tick, so that the governor looks at it before its
/// next round is due (`cpufreq_update_util` as a task is queued). It runs in
/// hard interrupt context.
pub fn set_change_hook(f: fn(CpuId)) {
    CHANGE_HOOK.store(f as usize, Ordering::Release);
}

/// The tick of `cpu`, this CPU, while clamps are [`used`].
#[inline(never)]
pub(crate) fn tick(cpu: usize) {
    let changed = QUEUES.get(cpu).is_some_and(|queue| {
        queue.changed.load(Ordering::Relaxed) && queue.changed.swap(false, Ordering::Relaxed)
    });
    let hook = CHANGE_HOOK.load(Ordering::Acquire);
    if !changed || hook == 0 {
        return;
    }
    // SAFETY: the only value but 0 is a function of this type, from
    // `set_change_hook`.
    let tell = unsafe { core::mem::transmute::<usize, fn(CpuId)>(hook) };
    tell(CpuId(cpu as u32));
}

// ── sched_setattr and fork ──────────────────────────────────────────

/// A clamp that is out of range, or a minimum above the maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidClamps;

/// Linux `uclamp_validate`: whether the user task `task` may ask for `asked`.
/// From then on clamps are [`used`].
pub fn validate(task: TaskId, asked: &ClampRequest) -> Result<(), InvalidClamps> {
    let (min, max) = requested(task);
    if !asked.is_valid([min, max]) {
        return Err(InvalidClamps);
    }
    enable();
    Ok(())
}

/// Linux `__setscheduler_uclamp`: the user task `task` has a new policy, or new
/// parameters, or asks for the clamps in `asked`, which [`validate`] has
/// accepted. After the policy is published.
pub fn set_scheduler(task: TaskId, asked: &ClampRequest) {
    crate::user_policy::with_clamps(task, |clamps, realtime| {
        clamps.set_scheduler(asked, realtime, &QUEUES);
    });
}

/// `p->uclamp_req`: the clamps that the user task `task` asked for, the minimum
/// first. Those of a task that never asked if there is no such task.
pub fn requested(task: TaskId) -> (u32, u32) {
    let mut found = (Clamp::Min.none(), Clamp::Max.none());
    crate::user_policy::with_clamps(task, |clamps, _| {
        found = (clamps.requested(Clamp::Min), clamps.requested(Clamp::Max));
    });
    found
}

/// Linux `uclamp_eff_value` for both clamps of the user task `task`, the minimum
/// first.
pub fn effective(task: TaskId) -> (u32, u32) {
    let mut found = (Clamp::Min.none(), Clamp::Max.none());
    crate::user_policy::with_clamps(task, |clamps, _| found = clamps.both());
    found
}

/// The new user task `child` asks for what `parent` does, or for nothing with
/// `reset` (`p->sched_reset_on_fork`). Before the child runs, and after its
/// policy is published. Also for a thread that execs and goes on as its leader.
pub fn fork(parent: TaskId, child: TaskId, reset: bool) {
    crate::user_policy::with_two_clamps(parent, child, |parent, child, realtime| {
        child.copy(parent, reset, realtime, &QUEUES);
    });
}

// ── Groups ──────────────────────────────────────────────────────────

/// The clamps of a cgroup: what it asks for, or what is left of that below the
/// groups above it. The default clamps nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub min: u16,
    pub max: u16,
}

impl Limits {
    pub const NONE: Self = Self {
        min: Clamp::Min.none() as u16,
        max: Clamp::Max.none() as u16,
    };

    /// Linux `cpu_util_update_eff` for one group: what it asks for, below the
    /// effective values `above` of its parent, and the minimum below the
    /// maximum.
    #[must_use]
    pub fn below(self, above: Self) -> Self {
        let max = self.max.min(above.max);
        Self {
            min: self.min.min(above.min).min(max),
            max,
        }
    }

    /// The effective values of the root group before the system's are applied,
    /// which happens when a task's are worked out: `uclamp_none(UCLAMP_MAX)` for
    /// both, so that a group below gets what it asks for.
    pub const ROOT: Self = Self {
        min: SCALE,
        max: SCALE,
    };
}

/// Somebody is about to set `cpu.uclamp.min` or `.max` of a group
/// (`cpu_uclamp_write`).
pub fn enable_for_group() {
    enable();
}

/// The task has the group limits that `group` finds, which it asks for under the
/// task's lock.
#[cfg(feature = "cgroup")]
pub(crate) fn set_group(clamps: &TaskClamps, group: impl FnOnce() -> Limits) {
    clamps.set_group(group, &QUEUES);
}

/// Test only: make the system's values, and whether clamps are used, what they
/// were at boot. Tasks that are counted stay so until they come to a CPU or go.
#[doc(hidden)]
pub fn __test_reset() {
    for value in SYSTEM.iter().chain([&RT_DEFAULT]) {
        value.store(SCALE, Ordering::SeqCst);
    }
    USED.store(false, Ordering::SeqCst);
}
