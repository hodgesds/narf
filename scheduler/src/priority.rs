// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Task priority + scheduling class.
//!
//! Spec: `scheduler/specification/spec.md` §3.3 + §3.4.
//! `EevdfScheduler` (the default) and `ClassScheduler` apply strict inter-class
//! order; the first shares each class's time by weight, and the second uses
//! `Priority` within a class. Alternative policies receive these values as
//! read-only metadata through the public policy interface.

use crate::uclamp::Limits;

/// Linux-like scheduling-class order. Inter-class dispatch is strict:
/// `Deadline` (SCHED_DEADLINE, EDF) outranks `Realtime`, then
/// `Interactive`, `Default`, `Batch`, and `Idle`.
/// Policy implementations may replace the ordering algorithm, but the core
/// retains task ownership, eligibility checks, and context switching.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SchedClass {
    Idle,
    Batch,
    #[default]
    Default,
    Interactive,
    Realtime,
    Deadline,
}

/// Kind of execution being accounted. This is descriptive scheduling
/// metadata, not authority: the core assigns/validates attribution and charges
/// hard-IRQ time outside the schedulable task model.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum WorkKind {
    UserThread,
    KernelThread,
    #[default]
    AsyncTask,
    SoftIrq,
    Idle,
}

impl SchedClass {
    /// Number of classes; ranks are dense in `0..COUNT`. Size any
    /// rank-indexed array with this, never a literal — the buddy
    /// eligibility gate's per-class vruntime arrays were sized for the
    /// five pre-`Deadline` classes and panicked indexing rank 5.
    pub const COUNT: usize = 6;

    /// Compatibility spelling retained for existing callers.
    #[allow(non_upper_case_globals)]
    pub const Normal: Self = Self::Default;
    /// Compatibility spelling retained for existing callers.
    #[allow(non_upper_case_globals)]
    pub const RealTime: Self = Self::Realtime;

    /// Strict inter-class ordering used by [`crate::ClassScheduler`].
    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Batch => 1,
            Self::Default => 2,
            Self::Interactive => 3,
            Self::Realtime => 4,
            Self::Deadline => 5,
        }
    }

    /// Inverse of [`rank`](Self::rank): reconstruct a class from its rank. Used
    /// to rehydrate a class published as a compact rank in the per-CPU running
    /// snapshot (`CurrentTask`). An out-of-range rank maps to `Default`.
    #[inline]
    pub const fn from_rank(rank: u8) -> Self {
        match rank {
            0 => Self::Idle,
            1 => Self::Batch,
            3 => Self::Interactive,
            4 => Self::Realtime,
            5 => Self::Deadline,
            _ => Self::Default,
        }
    }

    /// Canonical lowercase name, matching the boot-arg spellings and the
    /// `UserPolicy` mapping. Diagnostics (debugfs `sched/classes`) spell
    /// the classes a policy dispatches with this; previously no name
    /// mapping existed anywhere in the tree.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Batch => "batch",
            Self::Default => "default",
            Self::Interactive => "interactive",
            Self::Realtime => "realtime",
            Self::Deadline => "deadline",
        }
    }
}

/// Nice-style priority within a scheduling class. `0` is the default;
/// negative values increase priority, positive values decrease it.
/// Stage-4 uses this to break ties inside a class.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(pub i8);

impl Priority {
    pub const HIGH: Priority = Priority(-10);
    pub const NORMAL: Priority = Priority(0);
    pub const LOW: Priority = Priority(10);

    #[inline]
    pub const fn raw(self) -> i8 {
        self.0
    }
}

/// SMT-sharing policy (spec §3.3). Stage-4 governor consults this
/// when placing tasks on SMT-sibling cores. Kept here so `TaskSpec`
/// can carry a policy that will be acted on later without a surface
/// break.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SmtSharePolicy {
    /// Don't co-schedule with sibling threads — the classic avoid
    /// path when LLC contention would hurt p99 latency.
    #[default]
    Avoid,
    /// Ambivalent — placer decides.
    Allow,
    /// Opt-in to sibling co-scheduling (latency-sensitive driver
    /// pairs that benefit from sharing the LLC).
    Require,
}

/// Default `cpu.weight` (Linux): a task outside any weighted cgroup, or in
/// one whose whole ancestor chain sits at the default, carries this.
pub const CGROUP_CPU_WEIGHT_DEFAULT: u32 = 100;

/// Effective cgroup-v2 `cpu` configuration for one task, resolved by the
/// cgroupfs `cpu` controller from the task's whole ancestor chain and
/// carried on the slot SEPARATELY from `Priority`/nice and from the RT
/// priority encoding (`Priority(-rt_priority)`): a `cpu.weight` write must
/// never rewrite a task's nice or demote a `SCHED_FIFO` task.
///
/// - `weight`: hierarchical effective weight (1..=10000, default 100).
///   Fair-class vruntime is charged at the nice weight scaled by
///   `weight / 100` (see `eevdf::weight`), so a
///   weight-200 task accrues virtual time at half rate and is picked
///   roughly twice as often as a weight-100 peer. RT tasks are exempt:
///   `cpu.weight` does not apply to the realtime class in Linux either.
/// - `idle`: `cpu.idle` on any ancestor. Fair-class tasks in an idle
///   cgroup are picked only after non-idle fair peers (Linux idle
///   scheduling class semantics for the group).
/// - `quota`: the scheduler quota group of the nearest level, from the task's
///   own cgroup up, that has a `cpu.max`; 0 = none. The groups themselves
///   (quota/period/burst, the shared pool, and the next group above) live in
///   `scheduler::cgroup`; every member task takes its time from the same
///   groups, so each cap is per-cgroup, not per-thread.
/// - `clamps`: the effective `cpu.uclamp.min` and `cpu.uclamp.max` of the
///   task's own cgroup. They act through [`crate::uclamp`] and say nothing about
///   the order in which tasks run.
/// - `key` / `tid_key`: the membership keys this config was resolved
///   for — outer pid, plus the Linux tid when the task is a non-leader
///   thread (a threaded-cgroup config keyed by `tid_key` wins over the
///   pid config). 0 = none. Lets a config write update already-queued
///   slots of that process without resolving every queued task's pid,
///   and lets the fold generation check shard by key.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CgroupCpuConfig {
    pub weight: u32,
    pub idle: bool,
    pub quota: u64,
    pub clamps: Limits,
    pub key: u64,
    pub tid_key: u64,
}

impl Default for CgroupCpuConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl CgroupCpuConfig {
    /// The unconstrained config, for `const` spec constructors.
    pub const DEFAULT: Self = Self {
        weight: CGROUP_CPU_WEIGHT_DEFAULT,
        idle: false,
        quota: 0,
        clamps: Limits::NONE,
        key: 0,
        tid_key: 0,
    };

    /// True when this config imposes nothing (default weight, not idle,
    /// no quota, no clamps). `key` is identity, not policy, and is ignored.
    #[inline]
    pub const fn is_default(&self) -> bool {
        self.runs_as_default()
            && self.clamps.min == Limits::NONE.min
            && self.clamps.max == Limits::NONE.max
    }

    /// True when this config leaves the order and the time of the task's runs
    /// alone, as a direct handoff wants it. Clamps do.
    #[inline]
    pub const fn runs_as_default(&self) -> bool {
        self.weight == CGROUP_CPU_WEIGHT_DEFAULT && !self.idle && self.quota == 0
    }

    /// The cgroup-only component of the vruntime charge for `elapsed`
    /// real cycles (`elapsed * 100 / weight`). The scheduler's actual
    /// charge composes this with the nice weight in
    /// `eevdf::weight`/`calc_delta_fair`; this helper is the isolated
    /// `cpu.weight` scaling, kept for callers that need it alone.
    #[inline]
    pub const fn weighted_vruntime(&self, elapsed: u64) -> u64 {
        let weight = if self.weight == 0 {
            CGROUP_CPU_WEIGHT_DEFAULT
        } else {
            self.weight
        };
        if weight == CGROUP_CPU_WEIGHT_DEFAULT {
            return elapsed;
        }
        ((elapsed as u128 * CGROUP_CPU_WEIGHT_DEFAULT as u128) / weight as u128) as u64
    }
}
