// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pluggable scheduler-policy seam — Wave D of the modular-cores plan
//! (`docs/PLUGGABILITY.md`). See
//! [`specification/scheduling-policies.md`](../specification/scheduling-policies.md)
//! for the policy-authoring guide (core/policy split, the method contract, the
//! `vruntime` metadata, and the EEVDF-lite default with its Linux lineage).
//! Mirrors `power::GovernorPolicy` shape:
//!
//! - `pub trait Scheduler: Send + Sync + 'static` defines the policy.
//! - one generation-stamped CPU-local slot holds the active impl per CPU;
//!   dispatch takes no global policy lock.
//! - `install_scheduler(&cap, impl)` performs a lifecycle-hooked rolling swap
//!   under a `Cap<SchedPolicy, Grant>` check.
//! - The default, `EevdfScheduler`, shares the CPU by weight within a class.
//! - `ClassScheduler` provides strict Linux-like class ordering.
//! - `BoostScheduler` is the default plus a budgeted preference for tasks that
//!   use little CPU (`crate::boost`).
//! - Alternative `PriorityScheduler` picks the slot with the lowest
//!   `Priority::raw()` value (numerically lower = scheduling-higher;
//!   see `Priority::HIGH`).
//!
//! The `RunQueue` / `TaskHandle` / `TaskMeta` projections expose the
//! per-CPU `ArenaDeque<TaskSlot>` to policy impls without leaking the
//! private `TaskSlot` body. `RunQueue` itself is constructed in
//! `lib.rs` (where `TaskSlot` is visible) and the projection methods
//! are implemented here against the `pub(crate)` field.

use narf_lib::tcb_arena::TcbArc;

use crate::tcb::{ArenaDeque, ArenaDyn};
use core::any::{Any, TypeId};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use narf_lib::cpumask::CpuMask;

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};
use narf_lib::sync::SharedRegistryLock;

use crate::affinity::{Affinity, CpuId};
use crate::budget::{BudgetAccount, BudgetEligibility, BudgetView, ResourceBudget};
use crate::priority::{Priority, SchedClass, WorkKind};
use crate::topology::SchedTopology;
use crate::TaskId;

mod blocking;

/// Authority to install a scheduler policy. Cap-gated via
/// `install_scheduler`; revocation is observed lazily on the next
/// install attempt.
#[derive(Copy, Clone, Debug)]
pub struct SchedPolicy;

impl CapType for SchedPolicy {
    const KIND: CapKind = CapKind::SchedPolicy;
}

/// Errors `install_scheduler` can return.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SchedulerError {
    /// The install cap has been revoked.
    CapRevoked,
    /// No scheduler is installed — `init()` hasn't run yet.
    NotInstalled,
    /// A concurrently installed newer generation won the publication race.
    /// The caller's policy has already been detached from every CPU on which
    /// it was briefly visible and will receive `on_uninstall` once its last
    /// reference is released.
    Superseded,
    /// The policy declared [`QuantumUnit::Cycles`], but PMU work-cycle
    /// scheduling is unavailable — either the `pmu` feature is not compiled in,
    /// or no usable hardware cycle source (APERF / fixed / GP PMC) was found at
    /// install (e.g. an un-virtualized-PMU VM). `Cycles` is refused rather than
    /// silently downgraded so `quantum_unit()` stays a truthful contract.
    CycleModeUnavailable,
    /// Instruction quanta are not compiled in, or at least one online CPU
    /// lacks a prepared, advancing, dedicated retired-instruction counter.
    InstructionModeUnavailable,
    /// The named policy is not one of the five built-ins (`eevdf`, `boost`,
    /// `class`, `fifo`, `priority`) — returned by [`install_builtin_policy`].
    UnknownPolicy,
}

impl From<CapError> for SchedulerError {
    fn from(_: CapError) -> Self {
        SchedulerError::CapRevoked
    }
}

/// Opaque handle into the per-CPU ready queue. Returned by
/// `RunQueue::iter_meta` and reported back from `Scheduler::pick_next`.
/// The body is the underlying `TaskId::raw()`
/// of the slot the handle names — stable across re-queues so a policy
/// can refer to a task it previously observed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskHandle(pub(crate) u64);

impl TaskHandle {
    /// Construct from a raw `TaskId`. Crate-internal helper.
    #[inline]
    pub(crate) const fn from_id(id: TaskId) -> Self {
        TaskHandle(id.raw())
    }

    /// Underlying task id. Useful for policies that want to log or
    /// trace the slot they just picked.
    #[inline]
    pub const fn task_id(self) -> TaskId {
        TaskId(self.0)
    }
}

/// Read-only metadata snapshot exposed to policy impls. Mirrors the
/// scheduling-relevant slice of `TaskSpec` plus the slot's `id`.
#[derive(Copy, Clone, Debug)]
pub struct TaskMeta {
    /// Stable RT FIFO position, retained across involuntary preemption.
    pub rt_order: i64,
    pub wake_reason: Option<WakeReason>,
    pub id: TaskId,
    /// What kind of execution this slot represents. The core copies this from
    /// admitted task metadata; it is not an accounting identity or authority.
    pub work_kind: WorkKind,
    pub priority: Priority,
    pub class: SchedClass,
    /// Absolute monotonic-cycle deadline used only as an equal-priority
    /// realtime tie-breaker. `None` is ordered after a concrete deadline.
    pub deadline_cycles: Option<u64>,
    /// Immutable copy of the configured budget. Mutating this copy in an
    /// out-of-tree policy cannot alter the core-owned task budget.
    pub budget: ResourceBudget,
    /// Immutable snapshot of consumption at policy-dispatch time.
    pub account: BudgetAccount,
    /// Core-computed periodic eligibility. Policies can order work within an
    /// eligibility tier but cannot make throttled work dispatchable.
    pub budget_state: BudgetView,
    /// Whether the task is currently signalled runnable. Policies should not
    /// choose parked work while runnable work exists; the core validates this
    /// rule even for buggy external implementations.
    pub runnable: bool,
    pub affinity: Affinity,
    /// True when the slot carries an address space (a user /
    /// process-bearing task). Such tasks must never be stolen across
    /// CPUs: the global single-in-flight-user-task assumptions
    /// (`CURRENT`, `CURRENT_TASK`, `ACTIVE_USER_AS`) make full
    /// user-task SMP a separate effort. The default steal strategy
    /// refuses these unconditionally — a hard safety floor that holds
    /// even if a user task were mis-pinned to `Affinity::any()`.
    pub addr_space: bool,
    /// Accumulated weighted virtual runtime (EEVDF; see
    /// `specification/scheduling-policies.md` §4): charged
    /// `elapsed * NICE_0_LOAD / weight`, so it advances faster the lower
    /// the task's weight. Frozen while parked, and at most one base slice of
    /// real time behind the CPU's floor for its class once it wakes — the
    /// sleeper credit an eligibility policy (`EevdfScheduler`) uses to order
    /// picks and decide wake-preemption. Read-only projection of core state.
    pub vruntime: u64,
    /// Effective cgroup-v2 `cpu` config (hierarchical weight, idle,
    /// quota groups), separate from `priority`/nice/RT priority.
    pub cgroup: crate::priority::CgroupCpuConfig,
}

impl TaskMeta {
    pub(crate) fn from_slot(slot: &crate::TaskSlot) -> Self {
        Self::from_slot_at(slot, narf_time::now_cycles())
    }

    /// Like [`from_slot`](Self::from_slot) but reuses a caller-supplied
    /// timestamp instead of reading the cycle counter. `pick_next` projects
    /// EVERY queued slot on each dispatch, so calling `now_cycles()` inside the
    /// per-slot projection cost one rdtsc per queued task per pick (a top
    /// dispatch hotspot under a deep run queue). Hoisting it to one read per
    /// scan also evaluates every slot's budget eligibility at the SAME instant,
    /// which is more consistent than staggering it across the walk.
    pub(crate) fn from_slot_at(slot: &crate::TaskSlot, now: u64) -> Self {
        Self {
            rt_order: crate::user_policy::order(slot),
            wake_reason: slot
                .awake
                .blocking_wake
                .load(Ordering::Acquire)
                .then_some(WakeReason::BlockingIo),
            id: slot.id,
            work_kind: slot.spec.work_kind,
            priority: slot.spec.priority,
            class: slot.spec.class,
            // A DL task's absolute CBS deadline is its EDF key; native
            // budgeted tasks keep their spec deadline.
            deadline_cycles: crate::user_policy::dl_abs_deadline(slot)
                .or(slot.spec.budget.deadline_cycles),
            budget: slot.spec.budget,
            account: slot.account,
            budget_state: crate::user_policy::budget_view(slot, now),
            runnable: slot.awake.executor_runnable(),
            affinity: slot.spec.affinity,
            addr_space: slot.awake.mm.is_user(),
            vruntime: slot.sched_vruntime(),
            cgroup: slot.spec.cgroup,
        }
    }
}

/// Per-CPU load snapshot for tick-driven load balancing. A policy gathers these
/// for every balance-eligible CPU via [`crate::peer_loads`] inside `on_tick`,
/// then decides whether to shed work (calling [`crate::migrate_task`]). Carries
/// exactly what a balance decision needs and the core can read cheaply (O(1) per
/// CPU): the queued length, whether the CPU is idle-halted, and its EEVDF
/// virtual-time floor for the default class (so a vruntime-ordered policy can
/// compare virtual time across CPUs). `nr_queued` is the runnable-queue length (sleepers live in a
/// separate parked map) and `u16::MAX` for a CPU whose queue was momentarily
/// lock-contended (reported busy so it is never mistaken for a light target).
/// The running task is off-queue during its poll, so `nr_queued` counts only
/// queued runnable tasks.
#[derive(Copy, Clone, Debug)]
pub struct CpuLoad {
    pub cpu: CpuId,
    pub nr_queued: u16,
    pub idle: bool,
    pub vfloor: u64,
}

/// Snapshot of the task currently running on a CPU, published by the core at
/// dispatch and handed to [`Scheduler::wakeup_preempt`]. The running task's
/// slot is detached from the queue during its poll, so this is how a policy
/// sees the runner. `vdeadline` is the runner's EEVDF virtual-deadline
/// protection horizon (`vruntime`-at-dispatch + request slice / weight).
/// Fair policies
/// honor that protection first and test current's runnable eligibility once
/// it has run out. See `specification/scheduling-policies.md` §5.
#[derive(Copy, Clone, Debug)]
pub struct CurrentTask {
    pub id: TaskId,
    pub class: SchedClass,
    pub priority: Priority,
    /// True for a batch task: native `SchedClass::Batch`, or a Linux
    /// `SCHED_BATCH` user task projected into the fair `Default` class.
    /// Wake-preemption treats a batch wakee as mildly disfavored (it does
    /// not preempt a non-batch fair runner) and a batch runner as
    /// CPU-intensive (a non-batch fair wakee is not held off by the
    /// runner's protected slice) — Linux's `SCHED_BATCH` wakeup penalty,
    /// without projecting batch into a strict lower class.
    pub batch: bool,
    /// Virtual runtime at dispatch, in TSC cycles.
    pub vruntime: u64,
    /// Protected virtual deadline = `vruntime`-at-dispatch + request
    /// slice (custom, else fair base, else kernel horizon) over weight.
    pub vdeadline: u64,
    /// Effective cgroup `cpu` config at dispatch (weight/idle; quota
    /// groups are core-enforced and not projected here).
    pub cgroup: crate::priority::CgroupCpuConfig,
    /// The task's [`SchedRow::boost_level`] when it was dispatched.
    pub boost_level: u8,
}

/// Wake-preemption decision for the current dispatch. `After` retains a
/// deferred check at user-return/tick boundaries without expiring the quantum
/// or installing a recovery timer. Its value is elapsed TSC cycles in this
/// dispatch, not a wall-clock deadline; the core rejects non-future values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakePreemption {
    KeepRunning,
    Now,
    After(u64),
}

/// Per-CPU scheduling context handed to a policy's decision hooks. Assembled by
/// the core from cached per-CPU state (the dispatch-time [`CurrentTask`] snapshot
/// plus the CPU's virtual-time floor) — a `Copy` view, never a heap allocation
/// and never rebuilt from the task slot. Bundling these means a policy reads
/// `ctx.vfloor` / `ctx.current` / `ctx.topology` directly instead of calling back into the core,
/// and new per-CPU scheduling state can be added here without changing every
/// hook signature.
#[derive(Copy, Clone, Debug)]
pub struct CpuSchedContext {
    pub cpu: CpuId,
    /// The live CPU topology ([`crate::topology::current`]): SMT/LLC/NUMA
    /// spans, core priorities, and the placement helpers. The core fills
    /// this in when it assembles the context, so a policy reads topology
    /// from the context it is handed instead of reaching for the global —
    /// the sched_ext shape, where the core passes the policy its context.
    /// Read-only for policies; registration and ranking stay with the
    /// core and the cpufreq driver (see `crate::topology`).
    pub topology: &'static SchedTopology,
    /// This CPU's EEVDF virtual-time floor for the class of `current` (see
    /// `specification/scheduling-policies.md` §4).
    pub vfloor: u64,
    /// Snapshot of the task currently running on `cpu`.
    pub current: CurrentTask,
    /// TSC cycles the running task has executed since its current dispatch. Lets
    /// a policy account current's live service before checking eligibility and
    /// virtual request protection, as Linux update_curr does before wake picks.
    pub elapsed: u64,
    /// The resolved [`QuantumUnit`] the core enforces the per-task SLICE in:
    /// `Nanos` compares TSC-elapsed against the slice, `Cycles` compares APERF
    /// work-cycles. `Instructions` uses `StackfulOptions::instruction_limit`
    /// alongside the independent TSC `slice_cycles` ceiling.
    /// NOTE: only slice expiry is unit-aware — `elapsed`, `vfloor`, and
    /// `current.vruntime`/`vdeadline` are always TSC cycles (the EEVDF virtual
    /// clock is TSC-based regardless of the quantum unit). Equals the installed
    /// policy's `quantum_unit()` by the install-time validation.
    pub quantum_unit: QuantumUnit,
}

impl CpuSchedContext {
    /// Ask the cpufreq governor for `hint` on this CPU (Linux
    /// `cpufreq_update_util` with a value: the schedutil input is the
    /// scheduler's utilisation, and a policy that knows its workload
    /// may state the frequency directly instead). Delivered through
    /// the installed frequency-hint hook ([`crate::set_freq_hint`]);
    /// a no-op while no governor installed one. Safe from any hook
    /// the core calls the policy from — the hook itself only stores
    /// atomics and wakes the governor, never a lock or an MSR write.
    #[inline]
    pub fn set_freq_hint(&self, hint: FreqHint) {
        crate::set_freq_hint(self.cpu, hint);
    }

    /// Withdraw any frequency hint this policy set on this CPU; the
    /// CPU returns to governor/policy control. See
    /// [`CpuSchedContext::set_freq_hint`].
    #[inline]
    pub fn clear_freq_hint(&self) {
        crate::set_freq_hint(self.cpu, FreqHint::Clear);
    }
}

/// A scheduler policy's frequency request for one CPU.
///
/// This is the value-carrying half of the Linux `cpufreq_update_util`
/// shape: schedutil's input is the scheduler's utilisation (PELT),
/// and a policy that knows its workload may state the frequency
/// directly instead. The hint is advisory to the governor, not a
/// hardware program: the cpufreq side translates it per backend (the
/// governor worker on HWP / `_PSS`, a minimum-frequency request on
/// amd-pstate's setpolicy driver, where there is no governor to steer)
/// and the thermal ceiling still binds. A hint is sticky until
/// replaced or cleared — the governor keeps honouring it on every
/// tick, it is not a one-shot.
///
/// Delivered through the frequency-hint hook ([`crate::set_freq_hint`]);
/// policies never name the `power` crate or a backend, so an
/// out-of-tree policy sets frequency through this type alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FreqHint {
    /// schedutil-style utilisation, permille 0..=1000. Values above
    /// 1000 saturate to 1000 at the consumer.
    Util(u16),
    /// Explicit frequency target in kHz.
    TargetKhz(u64),
    /// Withdraw any hint: the CPU returns to governor/policy control.
    Clear,
}

/// Lean per-slot projection for eligibility policies (`EevdfScheduler`) — only
/// the fields a dispatch/wake decision needs, WITHOUT materialising the full
/// [`TaskMeta`] (which copies the budget, account, and view). Produced by
/// [`RunQueue::iter_sched`], which computes each slot's eligibility tier once
/// with a single shared timestamp, so an eligibility scan pays no per-slot
/// budget/account copy. `Copy`, so a scan never allocates.
#[derive(Copy, Clone, Debug)]
pub struct SchedRow {
    pub wake_reason: Option<WakeReason>,
    pub handle: TaskHandle,
    pub class: SchedClass,
    pub priority: Priority,
    /// Batch wake behaviour applies (see [`CurrentTask::batch`]).
    pub batch: bool,
    /// Core-computed periodic eligibility tier at scan time.
    pub eligibility: BudgetEligibility,
    pub runnable: bool,
    /// True for user / process-bearing tasks (never stolen cross-CPU).
    pub addr_space: bool,
    /// Accumulated weighted virtual runtime (see `TaskMeta::vruntime`).
    pub vruntime: u64,
    /// Effective cgroup `cpu` config (see `TaskMeta::cgroup`).
    pub cgroup: crate::priority::CgroupCpuConfig,
    /// Absolute SCHED_DEADLINE deadline in cycles, once armed: the EDF
    /// ordering key within the deadline class. `None` otherwise.
    pub dl_deadline_cycles: Option<u64>,
    /// EEVDF request slice in TSC cycles: the custom `sched_setattr`
    /// slice, else the fair base slice for a user task, else the EEVDF
    /// base horizon. The virtual deadline is `vruntime + slice / weight`.
    pub slice_cycles: u64,
    /// How much the boost policy favours the task (`crate::boost`); 0 for not
    /// at all, and under every other policy.
    pub boost_level: u8,
}

/// Why a task entered a policy's CPU-local queue ownership.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TaskEnqueueReason {
    Admitted,
    Requeued,
    Migrated,
    PolicyReplacement,
}

/// Why a task left a policy's CPU-local queue ownership.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TaskDequeueReason {
    Selected,
    Migrated,
    PolicyReplacement,
}

/// Balanced notification that a task entered or left one CPU policy's
/// selectable set. Metadata is copied; no queue node or execution state is
/// exposed.
#[derive(Copy, Clone, Debug)]
pub enum TaskQueueEvent {
    Enqueued {
        task: TaskMeta,
        reason: TaskEnqueueReason,
    },
    Dequeued {
        task: TaskMeta,
        reason: TaskDequeueReason,
    },
}

/// Provider-supplied wake metadata, without a queue node or continuation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeReason {
    BlockingIo,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DispatchReason {
    Policy,
    Wakeup,
    /// [`Scheduler::pick_boosted`] chose the task ahead of its turn.
    Boost,
}

/// Actual core-charged execution, excluding IRQ and direct-peer execution.
/// The run of a direct-transfer target is its own record, delivered when the
/// target switches away.
#[derive(Copy, Clone, Debug)]
pub struct TaskRuntime {
    pub task: TaskHandle,
    pub cycles: u64,
    pub reason: DispatchReason,
}

/// Copied scheduler-core state supplied on a CPU's transition to idle.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuIdleMeta {
    pub queued: usize,
    pub parked: usize,
    pub throttled: usize,
    pub borrowable: usize,
    pub next_budget_replenishment: Option<u64>,
}

/// Core-observed CPU scheduler state. `Starting` and `Draining` bracket
/// hot-plug transitions; `Idle`/`Active` are executor run-state transitions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum CpuState {
    #[default]
    Offline = 0,
    Starting = 1,
    Active = 2,
    Idle = 3,
    Draining = 4,
}

impl CpuState {
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Starting,
            2 => Self::Active,
            3 => Self::Idle,
            4 => Self::Draining,
            _ => Self::Offline,
        }
    }
}

/// Edge-triggered state-change notification delivered without a run-queue
/// lock held. `idle` is populated only when entering `CpuState::Idle`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CpuStateChange {
    pub previous: CpuState,
    pub current: CpuState,
    pub idle: Option<CpuIdleMeta>,
}

/// Read-only borrow of one CPU's ready queue, scoped to a single
/// `pick_next` call. The interior `ArenaDeque<TaskSlot>` is private to
/// the scheduler crate — policies see only immutable metadata.
///
/// A policy returns an opaque [`TaskHandle`]. The executor validates that the
/// handle still names a candidate and performs the removal itself. Policy code
/// can therefore never detach, drop, duplicate, or reorder a core-owned task
/// slot.
pub struct RunQueue<'a> {
    pub(crate) inner: &'a ArenaDeque<crate::TaskSlot>,
    /// A runnable task of this CPU that is in no queue; see
    /// [`RunQueue::with_waiting`].
    pub(crate) waiting: Option<SchedRow>,
    /// Only the tasks that the deadline server is for.
    fair: bool,
}

impl<'a> fmt::Debug for RunQueue<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunQueue")
            .field("len", &self.len())
            .finish()
    }
}

impl<'a> RunQueue<'a> {
    /// Wrap an immutable `ArenaDeque<TaskSlot>` borrow into a `RunQueue`
    /// projection. Crate-internal; callers go through
    /// `pick_next_for_cpu`.
    #[inline]
    pub(crate) fn projected(q: &'a ArenaDeque<crate::TaskSlot>) -> Self {
        Self {
            inner: q,
            waiting: None,
            fair: false,
        }
    }

    /// [`projected`](Self::projected) without the realtime and deadline tasks,
    /// for a pick on behalf of the deadline server.
    fn fair(q: &'a ArenaDeque<crate::TaskSlot>) -> Self {
        Self {
            fair: true,
            ..Self::projected(q)
        }
    }

    fn slots(&self) -> impl Iterator<Item = &'a crate::TaskSlot> + 'a {
        let fair = self.fair;
        self.inner
            .iter()
            .filter(move |slot| !fair || slot.spec.class.rank() < SchedClass::Realtime.rank())
    }

    /// [`projected`](Self::projected) for a wake-preemption decision, plus
    /// one runnable task of this CPU that is in no queue: the woken root of a
    /// direct handoff, whose slot its executor keeps while the target runs.
    /// [`iter_sched`](Self::iter_sched) yields it after the queued slots, so
    /// a hook that weighs the running task against its peers counts it. It
    /// has no slot to pick: `len`, `front` and `iter_meta` describe the queue
    /// alone.
    #[inline]
    pub(crate) fn with_waiting(
        q: &'a ArenaDeque<crate::TaskSlot>,
        waiting: Option<SchedRow>,
    ) -> Self {
        Self {
            waiting,
            ..Self::projected(q)
        }
    }

    /// Number of slots currently on the queue.
    #[inline]
    pub fn len(&self) -> usize {
        match self.fair {
            true => self.slots().count(),
            false => self.inner.len(),
        }
    }

    /// True iff the queue has no slots.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slots().next().is_none()
    }

    /// Iterate metadata for every queued slot in queue order. Does
    /// not allocate.
    pub fn iter_meta(&self) -> impl Iterator<Item = (TaskHandle, TaskMeta)> + '_ {
        // One cycle-counter read for the whole scan, not one per slot: a policy
        // `pick_next` walks every queued slot, so this turns N rdtsc reads per
        // dispatch into one and evaluates all slots at a single instant.
        let now = narf_time::now_cycles();
        self.slots().map(move |slot| {
            (
                TaskHandle::from_id(slot.id),
                TaskMeta::from_slot_at(slot, now),
            )
        })
    }

    /// How big a CPU the queued realtime task `handle` needs, 0 for any.
    pub(crate) fn realtime_capacity(&self, handle: TaskHandle) -> u32 {
        let task = self.inner.iter().find(|slot| slot.id.raw() == handle.0);
        task.map_or(0, |slot| crate::uclamp::realtime_capacity(&slot.awake))
    }

    /// Lean projection for eligibility policies (see [`SchedRow`]). Like
    /// [`iter_meta`](Self::iter_meta) but yields only the decision fields, with
    /// NO per-slot `TaskMeta` (budget/account/view) copy — an EevdfScheduler
    /// pick/preempt scan is O(n) in cheap `Copy` rows. One shared `now_cycles()`
    /// for the whole scan. Does not allocate.
    ///
    /// In a wake-preemption decision the scan can end with one row for a
    /// runnable task that is in no queue (the woken root of a direct handoff).
    /// A pick never sees that row.
    pub fn iter_sched(&self) -> impl Iterator<Item = SchedRow> + '_ {
        let now = narf_time::now_cycles();
        self.slots()
            .map(move |slot| SchedRow {
                wake_reason: slot
                    .awake
                    .blocking_wake
                    .load(Ordering::Acquire)
                    .then_some(WakeReason::BlockingIo),
                handle: TaskHandle::from_id(slot.id),
                class: slot.spec.class,
                priority: slot.spec.priority,
                batch: slot.spec.class == SchedClass::Batch || crate::user_policy::is_batch(slot),
                eligibility: crate::user_policy::budget_view(slot, now).eligibility,
                runnable: slot.awake.executor_runnable(),
                addr_space: slot.awake.mm.is_user(),
                vruntime: slot.sched_vruntime(),
                cgroup: slot.spec.cgroup,
                dl_deadline_cycles: crate::user_policy::dl_abs_deadline(slot),
                slice_cycles: crate::user_policy::request_slice_cycles(slot),
                boost_level: crate::boost::level(slot),
            })
            .chain(self.waiting)
    }

    /// Handle for the front-most candidate, without detaching it.
    #[inline]
    pub fn front(&self) -> Option<TaskHandle> {
        self.slots().next().map(|slot| TaskHandle::from_id(slot.id))
    }
}

/// Pluggable scheduler policy. Implementors decide which slot to poll
/// next; the executor owns slot lifecycles and IRQ-safety guarantees.
///
/// **Hot-path constraint**: `pick_next` is called once per dispatched
/// task with the per-CPU queue lock held. Impls must not allocate,
/// must not re-enter the scheduler, and must not touch any
/// `SharedRegistryLock` that an IRQ handler could be waiting on. The
/// detached slot is owned by the executor for the duration of the
/// poll and re-enqueued after.
/// The time base a scheduler policy schedules against — a first-class, truthful
/// property: the unit the slice is ACTUALLY enforced in, resolved at install and
/// reported via [`current_scheduler_quantum_unit`]. Linux has no analogue (it is
/// always ns); NARF makes the slice unit a pluggable policy declaration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QuantumUnit {
    /// Calibrated wall-time (TSC-derived nanoseconds). The default; always
    /// available. Enforced coarsely on the periodic tick, or precisely by a
    /// per-task one-shot slice timer when the `hrtick` feature is active.
    Nanos = 0,
    /// PMU work-cycles — actual, frequency-invariant cycles consumed on-core
    /// (APERF / fixed counter / reserved GP PMC). A genuine computation metric,
    /// distinct from wall-time. Available only with the `pmu` feature AND a
    /// usable hardware source; otherwise install is refused with
    /// [`SchedulerError::CycleModeUnavailable`].
    Cycles = 1,
    /// Dedicated retired-instruction allowance, sampled on timer ticks with
    /// syscall rescheduling deferred to safe exit. Requires `instruction-quantum`
    /// and a prepared counter on every online CPU. `instruction_limit` and
    /// `slice_cycles` are separate: either exhausted boundary ends the slice
    /// when another task is runnable. Virtual runtime and bandwidth caps remain
    /// time-based. Unsupported explicit installs are refused.
    Instructions = 2,
}

pub trait Scheduler: Any + Send + Sync + 'static {
    /// Stable identifier — surfaced by `current_scheduler_name`.
    fn name(&self) -> &'static str;

    /// The time base this policy schedules against. Default
    /// [`QuantumUnit::Nanos`]: the in-tree policies schedule on calibrated
    /// wall-time. A policy returns [`QuantumUnit::Cycles`] to opt into PMU
    /// work-cycle scheduling; the core validates a usable hardware source at
    /// install (else refuses the install) and publishes the resolved base via
    /// [`current_scheduler_quantum_unit`]. This is a truthful contract — the core
    /// enforces the slice in exactly the returned unit, never a silent downgrade.
    fn quantum_unit(&self) -> QuantumUnit {
        QuantumUnit::Nanos
    }

    /// Per-timer-tick hook for the task currently running on `ctx.cpu` — NARF's
    /// analogue of Linux `task_tick`/`entity_tick`. Advance this policy's
    /// per-task accounting (eligibility / virtual runtime) here, then drive at
    /// most one of the tick's four actions for the running task T, all as side
    /// effects (the hook returns nothing):
    ///   1. let T keep running — call nothing.
    ///   2. preempt T with a queued task on `ctx.cpu` (LOCAL) —
    ///      [`crate::resched_current`] (Linux `resched_curr`); the slice quantum
    ///      is untouched and refills next dispatch, so a forced yield never
    ///      starves T.
    ///   3. migrate the running task to another CPU (rare) —
    ///      [`crate::migrate_task`]`(T's handle, to)`.
    ///   4. migrate a queued task to a less-loaded/idle CPU —
    ///      [`crate::migrate_task`]`(handle, to)`.
    ///
    /// Only 3 and 4 cross CPUs; the core issues the kick (a reschedule IPI, fired
    /// only if the target is idle) and does the dequeue/move on `ctx.cpu`'s next
    /// executor round. To decide 3/4, read cross-CPU load — dispatchable counts,
    /// idle state, and per-CPU virtual-time floors — via [`crate::peer_loads`].
    ///
    /// Runs in timer-IRQ / slice-ISR context (IF=0): must be allocation-free and
    /// must not block or re-enter scheduler installation. Best-effort — the core
    /// invokes it under non-blocking locks, so a tick may be skipped under
    /// contention. Default no-op: FIFO / priority keep the core-owned slice
    /// behaviour until a policy opts in; class and EEVDF run the periodic
    /// balance pass ([`periodic_balance_tick`]).
    fn on_tick(&self, _ctx: &CpuSchedContext, _queue: &RunQueue<'_>) {}

    /// Choose one slot from `queue`. Returning `None`, a stale handle, or a
    /// wrong-tier task causes a core-side fallback to the first candidate in
    /// the highest available eligibility tier; policy code cannot strand
    /// core-owned work or override throttling.
    fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle>;

    /// Optional preference among provider-identified wakees in TaskMeta. Default None uses
    /// ordinary pick_next ordering. The result undergoes the same core budget
    /// validation; ClassScheduler additionally retains class/priority ordering.
    /// Runs under the CPU policy and ready-queue locks, with pick_next's
    /// allocation-free/non-reentrant contract. Returning None leaves the wake
    /// metadata pending until the task actually begins another dispatch.
    fn pick_wakeup(&self, _cpu: CpuId, _queue: &RunQueue<'_>) -> Option<TaskHandle> {
        None
    }

    /// Optional choice of a task to run ahead of its turn. Default None. It is
    /// asked before `pick_next`, under the same contract, and stands in for that
    /// answer. If the task is dispatched, the run is reported to
    /// `on_task_runtime` as [`DispatchReason::Boost`], costs less virtual
    /// runtime (`crate::boost`), and moves the CPU's virtual-time floor to no
    /// more than a base slice behind it.
    fn pick_boosted(&self, _cpu: CpuId, _queue: &RunQueue<'_>) -> Option<TaskHandle> {
        None
    }

    /// Observe charged execution: at an executor boundary, or as the target
    /// of a direct transfer switches away. No READY lock is held. The
    /// currently installed policy receives the event; execution may
    /// have begun under a prior policy during replacement. This never changes
    /// core budget charging. Must not allocate, block or re-enter scheduling.
    fn on_task_runtime(&self, _cpu: CpuId, _runtime: TaskRuntime) {}

    /// Boolean wake-preemption hook, evaluated on the target after activation.
    /// The core owns context switching; the installed policy owns this decision.
    /// Default false preserves batching for policies which do not implement it.
    /// Policies with slice protection should also implement wakeup_preemption
    /// so a declined wake can request reconsideration when protection expires.
    fn wakeup_preempt(&self, _ctx: &CpuSchedContext, _queue: &RunQueue<'_>) -> bool {
        false
    }

    /// Extended wake decision. Existing policies retain their boolean hook;
    /// policies with slice protection can request a deferred reconsideration.
    fn wakeup_preemption(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> WakePreemption {
        if self.wakeup_preempt(ctx, queue) {
            WakePreemption::Now
        } else {
            WakePreemption::KeepRunning
        }
    }

    /// Wake-time CPU placement — NARF's analogue of Linux `select_task_rq`.
    /// This is the POLICY's decision of WHERE a just-woken task should run; the
    /// scheduler CORE performs the mechanical migrate + enqueue + IPI
    /// (`ttwu_queue`). Consulted on the wake path when the wakee's `prev_cpu`
    /// (its cache-warm home CPU) is BUSY, backlogged or not rescheduling.
    /// Returns `Some(cpu)` to run the wakee on an idle sibling now, or `None`
    /// for no preference. With `None` the core keeps a merely backlogged
    /// wakee on `prev_cpu`, but for a `prev_cpu` that is running another task
    /// or not rescheduling it applies `select_idle_sibling` itself, so a
    /// policy cannot strand a wake. `waker_cpu` is the CPU issuing the wake.
    ///
    /// On CPUs of unequal capacity ([`SchedTopology::asym_capacity`]) the core
    /// places the wakees of the built-in policies by their size, also those
    /// whose `prev_cpu` is idle but too small. Any other policy places its own:
    /// it finds each CPU's size in [`SchedTopology::cpu_capacity`].
    ///
    /// The core supplies `is_online`, `is_idle`, and an affinity predicate.
    /// Implementations must honor `allowed`; the core still validates affinity
    /// and CPU state before migrating, and notifies the existing owner if
    /// placement cannot complete.
    ///
    /// Allocation-free and a bounded CPU scan: the raw-waker path that calls
    /// this can be IRQ context.
    ///
    /// `topology` is the live placement context, threaded in by the core
    /// (sched_ext shape: the core passes the policy what it needs to
    /// decide, rather than the policy reaching for a global). A policy
    /// that factors its placement over a `&SchedTopology` can unit-test it
    /// against a fabricated topology
    /// ([`SchedTopology::new`](crate::topology::SchedTopology::new) +
    /// [`register`](crate::topology::SchedTopology::register)); the core
    /// passes [`current`](crate::topology::current) at the call site.
    /// `pick_next` takes no topology — it chooses among tasks already
    /// queued on one CPU — and the context hooks (`on_tick`,
    /// `wakeup_preempt`, `wakeup_preemption`) read it from
    /// [`CpuSchedContext::topology`].
    fn select_task_rq(
        &self,
        prev_cpu: CpuId,
        waker_cpu: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
        topology: &SchedTopology,
    ) -> Option<CpuId> {
        let _ = (prev_cpu, waker_cpu, is_online, is_idle, allowed, topology);
        None
    }

    /// Called once before this policy is published to any CPU. Constructors
    /// should perform fallible setup before `install_scheduler`; lifecycle
    /// callbacks themselves are infallible and may allocate but must not
    /// re-enter scheduler policy installation.
    fn on_install(&self) {}

    /// Called before this policy becomes selectable on `cpu`.
    fn on_cpu_attach(&self, _cpu: CpuId) {}

    /// Called after `cpu` can no longer enter this policy and all of that
    /// CPU's in-flight policy callbacks have returned.
    fn on_cpu_detach(&self, _cpu: CpuId) {}

    /// Called for every transition into or out of this policy's CPU-local
    /// selectable set. Events are serialized with `pick_next` on that CPU and
    /// balanced across dispatch, migration, and policy replacement. The core
    /// remains the source of truth; implementations must not allocate, block,
    /// or re-enter the scheduler from this callback.
    fn on_task_queue_event(&self, _cpu: CpuId, _event: TaskQueueEvent) {}

    /// Called once after the policy has been detached from every CPU and its
    /// final in-flight callback/reference has completed.
    fn on_uninstall(&self) {}

    /// Notification after a CPU changes scheduler state. The core retains
    /// authority over hot-plug, stealing, deadlines, and architecture halt;
    /// this callback is observational and must not block or re-enter the
    /// scheduler.
    fn on_cpu_state_change(&self, _cpu: CpuId, _change: CpuStateChange) {}
}

/// The in-tree stateless policies inherit the default no-op queue-event hook.
/// Avoid materialising a full `TaskMeta` (including an RDTSC-backed budget
/// snapshot) merely to make that no-op virtual call on every dequeue/requeue.
/// External policies remain observable by default.
#[inline]
pub(crate) fn observes_queue_events(scheduler: &dyn Scheduler) -> bool {
    let kind = scheduler.type_id();
    kind != TypeId::of::<FifoScheduler>()
        && kind != TypeId::of::<PriorityScheduler>()
        && kind != TypeId::of::<ClassScheduler>()
        && kind != TypeId::of::<crate::eevdf::EevdfScheduler>()
        && kind != TypeId::of::<crate::boost::BoostScheduler>()
}

/// First-in-first-out scheduler — today's stage-3+ behaviour.
#[derive(Copy, Clone, Debug, Default)]
pub struct FifoScheduler;

impl Scheduler for FifoScheduler {
    fn name(&self) -> &'static str {
        "fifo"
    }

    fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        queue
            .iter_meta()
            .find_map(|(handle, meta)| {
                (meta.runnable && meta.budget_state.eligibility == BudgetEligibility::Eligible)
                    .then_some(handle)
            })
            .or_else(|| {
                queue.iter_meta().find_map(|(handle, meta)| {
                    (meta.runnable
                        && meta.budget_state.eligibility == BudgetEligibility::Borrowable)
                        .then_some(handle)
                })
            })
            .or_else(|| queue.front())
    }
}

/// Priority-aware scheduler: picks the slot with the lowest
/// `Priority::raw()` value (numerically lower = scheduling-higher;
/// `Priority::HIGH == Priority(-10)`). Ties resolved by queue order
/// (first wins) so FIFO semantics survive among equal-priority peers.
#[derive(Copy, Clone, Debug, Default)]
pub struct PriorityScheduler;

impl Scheduler for PriorityScheduler {
    fn name(&self) -> &'static str {
        "priority"
    }

    fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        let mut best: Option<(TaskHandle, TaskMeta)> = None;
        for (h, meta) in queue.iter_meta() {
            if !meta.runnable || meta.budget_state.eligibility == BudgetEligibility::Throttled {
                continue;
            }
            match best {
                None => best = Some((h, meta)),
                Some((_, current))
                    if (meta.budget_state.eligibility == BudgetEligibility::Eligible
                        && current.budget_state.eligibility == BudgetEligibility::Borrowable)
                        || (meta.budget_state.eligibility == current.budget_state.eligibility
                            && meta.class != SchedClass::Realtime
                            && !meta.cgroup.idle
                            && current.cgroup.idle)
                        || (meta.budget_state.eligibility == current.budget_state.eligibility
                            && meta.cgroup.idle == current.cgroup.idle
                            && meta.priority.raw() < current.priority.raw()) =>
                {
                    best = Some((h, meta));
                }
                _ => {}
            }
        }
        best.map(|(h, _)| h)
    }
}

/// Linux-like strict class dispatcher. Deadline outranks Realtime,
/// which outranks Interactive,
/// Default, Batch, and Idle. Within a class, numerically lower priority wins;
/// equal-priority realtime tasks use the earliest concrete deadline as a
/// tie-breaker, then preserve queue FIFO order.
#[derive(Copy, Clone, Debug, Default)]
pub struct ClassScheduler;

/// Shared wake-time idle-CPU selection — Linux `select_idle_sibling`
/// intersected with the wakee's affinity, policy-agnostic: wake-affine
/// first (the waker's CPU when idle and cache-local: the producer→consumer
/// IPC shape), then inside `prev_cpu`'s last-level cache a fully idle core
/// before an idle SMT thread, steered by the LLC's idle-core hint, then the
/// node, then any CPU. `None` keeps the wakee on `prev_cpu` rather than
/// stacking it onto another BUSY CPU. The rules and their Linux sources are
/// on [`crate::topology::SchedTopology::select_idle_sibling`].
///
/// Both the EEVDF and Class policies use this. The Class policy — the boot
/// DEFAULT — previously inherited the trait's `None` stub, so a wake NEVER
/// migrated: a wake-all storm enqueued every wakee on its (shared) home CPU
/// and a 1000-thread exit storm ran at measured concurrency 1.02 on 16
/// vCPUs, its wall time exactly the serial sum of per-exit costs.
pub(crate) fn select_idle_sibling(
    prev_cpu: CpuId,
    waker_cpu: CpuId,
    is_online: &dyn Fn(CpuId) -> bool,
    is_idle: &dyn Fn(CpuId) -> bool,
    allowed: &dyn Fn(CpuId) -> bool,
    topology: &SchedTopology,
) -> Option<CpuId> {
    topology.select_idle_sibling(prev_cpu, waker_cpu, is_online, is_idle, allowed)
}

impl Scheduler for ClassScheduler {
    fn on_cpu_attach(&self, cpu: CpuId) {
        blocking::reset(cpu.0 as usize);
    }

    fn pick_wakeup(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        blocking::pick(cpu, queue)
    }

    fn on_task_runtime(&self, cpu: CpuId, runtime: TaskRuntime) {
        blocking::charge(cpu.0 as usize, runtime);
    }

    fn select_task_rq(
        &self,
        prev_cpu: CpuId,
        waker_cpu: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
        topology: &SchedTopology,
    ) -> Option<CpuId> {
        select_idle_sibling(prev_cpu, waker_cpu, is_online, is_idle, allowed, topology)
    }

    fn wakeup_preempt(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> bool {
        self.wakeup_preemption(ctx, queue) == WakePreemption::Now
    }

    fn wakeup_preemption(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> WakePreemption {
        let mut fair = crate::eevdf::FairWake::new(ctx);
        let mut unprotected = false;
        for row in queue.iter_sched() {
            if !row.runnable
                || row.eligibility == BudgetEligibility::Throttled
                || row.handle.task_id() == ctx.current.id
            {
                continue;
            }
            if row.class != ctx.current.class {
                if row.class.rank() > ctx.current.class.rank() {
                    return WakePreemption::Now;
                }
                continue;
            }
            // cpu.idle: a non-idle fair peer preempts an idle-cgroup
            // runner at once; an idle peer never preempts a non-idle
            // runner (it is not observed by the fair decision either).
            if row.class != SchedClass::Realtime && row.cgroup.idle != ctx.current.cgroup.idle {
                if ctx.current.cgroup.idle {
                    return WakePreemption::Now;
                }
                continue;
            }
            if row.priority != ctx.current.priority {
                if row.priority.raw() < ctx.current.priority.raw() {
                    return WakePreemption::Now;
                }
                continue;
            }
            if row.class == SchedClass::Deadline {
                // EDF within the class: the runner's absolute deadline
                // is not in the context snapshot, so a DL wakee always
                // preempts and the core pick re-orders by deadline.
                return WakePreemption::Now;
            }
            // Same class, equal priority. A batch wakee does not preempt a
            // non-batch runner (the SCHED_BATCH wakeup penalty); a
            // non-batch wakee against a batch runner is not held off by
            // the protected slice. Idle and Batch peers are observed like
            // fair peers, so a same-class wake can preempt past the slice
            // instead of waiting out the whole quantum. Equal-priority
            // realtime stays FIFO/RR core-owned.
            if row.batch && !ctx.current.batch {
                continue;
            }
            if row.class != SchedClass::Realtime {
                fair.observe(row.vruntime, row.class, row.priority, row.cgroup.weight);
                unprotected |= !row.batch && ctx.current.batch;
            }
        }
        // Second pass for the eligible-peer deadline, as in the EEVDF
        // policy: eligibility needs the final weighted sums. Only the
        // equal-priority fair peers observed above can win it; a strict
        // priority difference was already decided in the first pass.
        let peer_wins = queue.iter_sched().any(|row| {
            row.runnable
                && row.eligibility != BudgetEligibility::Throttled
                && row.handle.task_id() != ctx.current.id
                && row.class == ctx.current.class
                && row.class != SchedClass::Realtime
                && row.priority == ctx.current.priority
                && (!row.batch || ctx.current.batch)
                && (!row.cgroup.idle || ctx.current.cgroup.idle)
                && fair.peer_wins(
                    row.vruntime,
                    row.class,
                    row.priority,
                    row.cgroup.weight,
                    row.slice_cycles,
                )
        });
        if unprotected {
            fair.decision_unprotected(peer_wins)
        } else {
            fair.decision(peer_wins)
        }
    }

    fn name(&self) -> &'static str {
        "class"
    }

    fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        let mut best: Option<(TaskHandle, TaskMeta)> = None;
        for (handle, meta) in queue.iter_meta() {
            if !meta.runnable || meta.budget_state.eligibility == BudgetEligibility::Throttled {
                continue;
            }
            let replace = match best {
                None => true,
                Some((_, current)) => {
                    let eligibility_rank = |value| match value {
                        BudgetEligibility::Eligible => 2,
                        BudgetEligibility::Borrowable => 1,
                        BudgetEligibility::Throttled => 0,
                    };
                    if meta.budget_state.eligibility != current.budget_state.eligibility {
                        eligibility_rank(meta.budget_state.eligibility)
                            > eligibility_rank(current.budget_state.eligibility)
                    } else if meta.class.rank() != current.class.rank() {
                        meta.class.rank() > current.class.rank()
                    } else if meta.class != SchedClass::Realtime
                        && meta.cgroup.idle != current.cgroup.idle
                    {
                        // cpu.idle demotes within the fair classes only;
                        // RT ordering is untouched by cgroup cpu policy.
                        !meta.cgroup.idle
                    } else if meta.priority != current.priority {
                        meta.priority.raw() < current.priority.raw()
                    } else if matches!(meta.class, SchedClass::Realtime | SchedClass::Deadline) {
                        // RT: earliest native deadline, then FIFO order.
                        // DL: earliest absolute deadline (EDF), then FIFO.
                        match (meta.deadline_cycles, current.deadline_cycles) {
                            (Some(candidate), Some(incumbent)) => candidate < incumbent,
                            (Some(_), None) => true,
                            (None, Some(_)) => false,
                            _ => meta.rt_order < current.rt_order,
                        }
                    } else {
                        false
                    }
                }
            };
            if replace {
                best = Some((handle, meta));
            }
        }
        best.map(|(handle, _)| handle)
    }

    fn on_tick(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
        periodic_balance_tick(ctx, queue);
    }
}

/// Periodic load balance (Linux `scheduler_tick` -> `load_balance` /
/// `push_rt_tasks` / `pull_rt_task`), shared by the class and EEVDF
/// policies: every [`BALANCE_INTERVAL`] ticks, push a blocked RT task to
/// the lowest-priority allowed CPU, pull one from an overloaded peer
/// when this CPU runs weaker work, or shed one fair task to a clearly
/// lighter peer. A non-balance tick pays only the counter bump.
pub(crate) fn periodic_balance_tick(ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
    let cpu = ctx.cpu.0 as usize;
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    let n = BALANCE_TICKS[cpu]
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    if n % BALANCE_INTERVAL == 0 {
        periodic_balance_pass(ctx, queue);
    }
}

/// Per-CPU counter gating the balance pass (keeps per-tick cost
/// to a single relaxed bump and migrations gentle). Padded to its own cache line:
/// every CPU bumps its own counter every tick, so an unpadded `[AtomicU32; N]`
/// (16 per line) would false-share, matching the padding on every other per-CPU
/// counter in the crate ([`crate::VFloorCell`] / the handoff flags).
#[repr(align(64))]
struct BalanceTickCell(AtomicU32);

impl core::ops::Deref for BalanceTickCell {
    type Target = AtomicU32;
    fn deref(&self) -> &AtomicU32 {
        &self.0
    }
}

static BALANCE_TICKS: [BalanceTickCell; narf_lib::percpu::MAX_CPUS] =
    [const { BalanceTickCell(AtomicU32::new(0)) }; narf_lib::percpu::MAX_CPUS];

/// Run the balance pass at most once per this many ticks per CPU.
const BALANCE_INTERVAL: u32 = 8;

/// Test-only: clear the balancer's per-CPU tick counters so a request cadence
/// from one smoke does not carry into the next. Called by
/// [`crate::__reset_queues_for_test`].
#[doc(hidden)]
pub(crate) fn __reset_balance_state_for_test() {
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        blocking::reset(cpu);
    }
    crate::boost::__reset_for_test();
    for cell in BALANCE_TICKS.iter() {
        cell.store(0, Ordering::Relaxed);
    }
}

/// Fair-balance shed ranking for [`periodic_balance_pass`]: larger sheds
/// first — (budget-eligibility tier, class rank, `Reverse(vruntime)` so the
/// earliest virtual deadline is largest, negated raw priority).
type FairShedKey = (u8, u8, core::cmp::Reverse<u64>, i16);

/// One balance pass for `ctx.cpu`: RT push/pull first (see
/// [`periodic_balance_tick`]), then fair balance — the least-loaded peer
/// (idle preferred) and, only on a clear imbalance, the best runnable,
/// un-pinned, non-user task whose affinity permits that peer. Kept cheap for the tick path:
/// an O(1) `len()` early-out, O(1)-per-peer load visits (`for_each_peer_load`,
/// no `MAX_CPUS`-wide buffer: at 1024 CPUs that alone would fill the 16 KiB IRQ
/// stack this runs on), then a SINGLE local-queue scan that both counts
/// runnable work and finds the shed candidate for the chosen target.
#[inline(never)]
fn periodic_balance_pass(ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
    let cpu = ctx.cpu;
    // RT push (Linux `push_rt_tasks`): a queued RT task blocked by this
    // CPU's stronger-or-equal RT current — or by a DL current, which
    // outranks every RT task — goes to the lowest-priority allowed CPU
    // it can preempt, busy fair CPUs included — one queued task is
    // enough, no load imbalance is required, and the cache-hot window
    // does not apply (the core's `push_migratable` exempts RT/DL).
    // Only an RT/DL current can block an RT task, so other CPUs skip
    // the scan.
    if matches!(
        ctx.current.class,
        SchedClass::Realtime | SchedClass::Deadline
    ) {
        let mut blocked: Option<(TaskHandle, Priority, i64, CpuMask)> = None;
        for (handle, meta) in queue.iter_meta() {
            if !meta.runnable
                || meta.class != SchedClass::Realtime
                || meta.budget_state.eligibility == BudgetEligibility::Throttled
                || (meta.addr_space && !crate::user_task_smp_enabled())
                || !crate::priority_blocked_by(
                    SchedClass::Realtime,
                    meta.priority,
                    crate::CurrentPriority::Known(ctx.current.class, ctx.current.priority),
                )
            {
                continue;
            }
            let better = blocked.as_ref().is_none_or(|(_, priority, order, _)| {
                meta.priority.raw() < priority.raw()
                    || (meta.priority == *priority && meta.rt_order < *order)
            });
            if better {
                blocked = Some((
                    handle,
                    meta.priority,
                    meta.rt_order,
                    meta.affinity.allowed.mask(),
                ));
            }
        }
        if let Some((handle, priority, _, allowed)) = blocked {
            let needed = queue.realtime_capacity(handle);
            if let Some(target) =
                crate::lowest_priority_allowed(cpu.0 as usize, allowed, priority, needed)
            {
                crate::migrate_task(handle, CpuId(target as u32));
                return;
            }
        }
    } else if let Some(victim) =
        crate::rt_pull_victim(cpu.0 as usize, ctx.current.class, ctx.current.priority)
    {
        // RT pull (Linux `pull_rt_task`): this CPU runs weaker work while
        // a peer's RT current blocks an RT task that would preempt us.
        // The move itself runs at this CPU's next executor round.
        crate::request_rt_pull(cpu.0 as usize, victim);
        return;
    }
    // Fair balance. Cheap gate: fewer than two queued tasks can never leave
    // a runnable task local AND shed one, so skip the peer snapshot entirely.
    if queue.len() < 2 {
        return;
    }
    // The load visits already exclude this CPU's own (lock-contended) entry as busy
    // and reports only Active/Idle peers; pick the lightest, idle preferred.
    // Among equals, a CPU whose SMT siblings are idle too comes before the
    // idle thread of a busy core (Linux `should_we_balance`), and under asym
    // packing the most preferred core first: where the task would be moved
    // next anyway.
    let topology = crate::topology::current();
    let (smt, asym) = (topology.smt_active(), topology.asym_packing());
    let (mut present, mut idle) = (CpuMask::EMPTY, CpuMask::EMPTY);
    if smt {
        crate::for_each_peer_load(|load| {
            present.set(load.cpu.0 as usize);
            // `load.idle` is only CPU_HALTED: a halted CPU with a task staged
            // in its wake inbox / wake list (nr_queued == 0, not in READY)
            // is not an idle core. Use the same test every other placement
            // path uses (`cpu_available_idle`): halted, schedulable, and
            // with no wake on its way to it.
            let available =
                load.idle && load.nr_queued == 0 && crate::cpu_available_idle(load.cpu.0 as usize);
            if available {
                idle.set(load.cpu.0 as usize);
            }
        });
    }
    let sibling_idle = |c: usize| !present.contains(c) || idle.contains(c);
    let rank = |l: &CpuLoad| {
        let c = l.cpu.0 as usize;
        (
            l.nr_queued,
            !l.idle,
            smt && !topology.is_core_idle(c, &sibling_idle),
            core::cmp::Reverse(if asym { topology.core_prio(c) } else { 0 }),
        )
    };
    // The first least-ranked peer, as `min_by_key` would pick.
    let mut best = None;
    crate::for_each_peer_load(|load| {
        if load.cpu == cpu {
            return;
        }
        let key = rank(&load);
        if best.as_ref().is_none_or(|(k, _)| key < *k) {
            best = Some((key, load));
        }
    });
    let Some((_, target)) = best else {
        return;
    };
    // Single local scan: count runnable work AND remember the best task
    // that could move to `target` — eligibility tier, then class, then
    // earliest virtual deadline, then nice — rather than the first.
    // Realtime and deadline tasks are not shed here: a blocked RT task
    // was pushed above, and an unblocked RT/DL task preempts this CPU's
    // current at the next round.
    let mut my = 0u32;
    let mut shed: Option<(TaskHandle, FairShedKey)> = None;
    for (handle, meta) in queue.iter_meta() {
        if !meta.runnable {
            continue;
        }
        my += 1;
        if meta.addr_space
            || matches!(meta.class, SchedClass::Realtime | SchedClass::Deadline)
            || meta.budget_state.eligibility == BudgetEligibility::Throttled
            || !meta.affinity.allowed.contains(target.cpu)
        {
            continue;
        }
        let tier = match meta.budget_state.eligibility {
            BudgetEligibility::Eligible => 2,
            BudgetEligibility::Borrowable => 1,
            BudgetEligibility::Throttled => 0,
        };
        // Larger key sheds first; `Reverse(vruntime)` makes the earliest
        // virtual deadline the largest.
        let key = (
            tier,
            meta.class.rank(),
            core::cmp::Reverse(meta.vruntime),
            -(meta.priority.raw() as i16),
        );
        if shed.as_ref().is_none_or(|(_, best)| key > *best) {
            shed = Some((handle, key));
        }
    }
    let shed = shed.map(|(handle, _)| handle);
    // Keep at least one runnable task local, and shed only on a clear imbalance.
    if my < 2 || (my as u16) <= target.nr_queued.saturating_add(1) {
        return;
    }
    if let Some(handle) = shed {
        crate::migrate_task(handle, target.cpu);
    }
}

struct PolicyInstance {
    policy: ArenaDyn<dyn Scheduler>,
}

impl Drop for PolicyInstance {
    fn drop(&mut self) {
        self.policy.on_uninstall();
    }
}

struct PublishedScheduler {
    generation: u64,
    instance: TcbArc<PolicyInstance>,
}

/// One policy publication slot per CPU. Dispatch has no global lock or shared
/// refcount write: it locks only its CPU-local slot and invokes the policy
/// through the resident reference. Installation is a rare rolling update.
#[repr(align(64))]
struct SchedulerCell(SharedRegistryLock<Option<PublishedScheduler>>);

impl core::ops::Deref for SchedulerCell {
    type Target = SharedRegistryLock<Option<PublishedScheduler>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static CPU_SCHEDULERS: [SchedulerCell; narf_lib::percpu::MAX_CPUS] =
    [const { SchedulerCell(SharedRegistryLock::new(None)) }; narf_lib::percpu::MAX_CPUS];

/// Total order for concurrent rolling publications. This is an atomic ticket,
/// not a dispatch lock; the newest issued generation wins each CPU slot.
static NEXT_SCHEDULER_GENERATION: AtomicU64 = AtomicU64::new(1);

static CPU_STATES: [AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU8::new(CpuState::Offline as u8) }; narf_lib::percpu::MAX_CPUS];

/// Last scheduler state observed for `cpu`.
pub fn cpu_state(cpu: CpuId) -> CpuState {
    CPU_STATES
        .get(cpu.0 as usize)
        .map(|state| CpuState::from_raw(state.load(Ordering::Acquire)))
        .unwrap_or(CpuState::Offline)
}

/// Publish one edge-triggered CPU-state transition and notify policy after all
/// core locks relevant to the transition have been released.
pub(crate) fn notify_cpu_state(cpu: CpuId, current: CpuState, idle: Option<CpuIdleMeta>) {
    let Some(state) = CPU_STATES.get(cpu.0 as usize) else {
        return;
    };
    let previous = CpuState::from_raw(state.swap(current as u8, Ordering::AcqRel));
    if previous == current {
        return;
    }
    with_scheduler(cpu, |scheduler| {
        if let Some(scheduler) = scheduler {
            scheduler.on_cpu_state_change(
                cpu,
                CpuStateChange {
                    previous,
                    current,
                    idle,
                },
            );
        }
    });
    // Governor hook: the same edge, delivered with the same
    // lock-free guarantee (no run-queue/lifecycle lock held).
    if let Some(hook) = crate::cpu_state_hook() {
        hook(cpu, previous, current);
    }
    // `cpuset_cpu_active` and `cpuset_cpu_inactive` build the domains again.
    crate::energy::cpus_changed();
}

/// Publish an executor-owned Active/Idle edge without racing a lifecycle
/// transition. Once a control CPU has published Draining or Offline, a late
/// poll completion must not overwrite that state and reopen dispatch.
pub(crate) fn notify_cpu_executor_state(cpu: CpuId, current: CpuState, idle: Option<CpuIdleMeta>) {
    debug_assert!(matches!(current, CpuState::Active | CpuState::Idle));
    let Some(state) = CPU_STATES.get(cpu.0 as usize) else {
        return;
    };
    loop {
        let previous = CpuState::from_raw(state.load(Ordering::Acquire));
        if previous == current
            || matches!(
                previous,
                CpuState::Offline | CpuState::Starting | CpuState::Draining
            )
        {
            return;
        }
        if state
            .compare_exchange(
                previous as u8,
                current as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            continue;
        }
        with_scheduler(cpu, |scheduler| {
            if let Some(scheduler) = scheduler {
                scheduler.on_cpu_state_change(
                    cpu,
                    CpuStateChange {
                        previous,
                        current,
                        idle,
                    },
                );
            }
        });
        // Governor hook: the same edge, delivered with the same
        // lock-free guarantee (no run-queue/lifecycle lock held).
        if let Some(hook) = crate::cpu_state_hook() {
            hook(cpu, previous, current);
        }
        return;
    }
}

#[doc(hidden)]
pub fn __reset_cpu_states_for_test() {
    for (cpu, state) in CPU_STATES.iter().enumerate() {
        let reset = if cpu == CpuId::BOOT.0 as usize || narf_lib::smp::is_online(cpu as u32) {
            CpuState::Active
        } else {
            CpuState::Offline
        };
        state.store(reset as u8, Ordering::Release);
    }
}

/// Test hook: force a CPU's published scheduler state. A fixture that fakes a
/// remote CPU online (`smp::__test_fake_online`) must also give it a realistic
/// executor state — a halted, drain-ready AP is `Idle`, not the default
/// `Offline` — or the wake path's `target_drains` gate (which mirrors Linux
/// `ttwu_queue_cond`'s `cpu_active` check) treats it as quiesced and skips the
/// cross-core kick.
#[doc(hidden)]
pub fn __test_set_cpu_state(cpu: CpuId, state: CpuState) {
    if let Some(cell) = CPU_STATES.get(cpu.0 as usize) {
        cell.store(state as u8, Ordering::Release);
    }
}

/// Install a scheduler policy. Cap-gated on `Cap<SchedPolicy, Grant>`.
/// Replaces the previous active policy; the displaced instance is
/// dropped. Kernel code without a cap installs a built-in by name via
/// [`install_builtin_policy`] instead.
pub fn install_scheduler<S: Scheduler>(
    cap: &Cap<SchedPolicy, Grant>,
    s: S,
) -> Result<(), SchedulerError> {
    cap.check_live()?;
    install_boxed_policy(ArenaDyn::new(s, |s| s as &mut dyn Scheduler))
}

/// Install a boxed policy through the rolling-swap publication path shared
/// by [`install_scheduler`] and [`install_builtin_policy`].
fn install_boxed_policy(policy: ArenaDyn<dyn Scheduler>) -> Result<(), SchedulerError> {
    // Resolve + validate the policy's declared time base BEFORE publishing it to
    // any CPU: a `Cycles` policy with no usable backend is refused here, so there
    // is no partial install. Publishing the base right before the policy goes
    // live keeps dispatch's (policy, base) pair consistent.
    let base = resolve_quantum_unit(policy.quantum_unit())?;
    // Compute the tick gate before `policy` is moved into the published instance.
    let wants_tick = policy_uses_tick(policy.as_ref());
    let replacement = TcbArc::new(PolicyInstance { policy });
    replacement.policy.on_install();
    let generation = publish_policy(replacement, false);
    // This acquire load is the install operation's linearization point. If no
    // newer ticket exists, our completed walk necessarily published this
    // generation to every CPU. A ticket issued after the load is a later
    // install; a ticket issued before it makes this caller the explicit loser.
    if NEXT_SCHEDULER_GENERATION.load(Ordering::Acquire) == generation.wrapping_add(1) {
        // Won the linearization: publish the resolved base + tick gate NOW, on the
        // winning path only. Storing them before the generation check (as before)
        // let a superseded install leave the live winner with the LOSER's base /
        // tick flags — e.g. the balancer silently off, or a `Cycles` policy run
        // under Nanos enforcement (the silent downgrade the design refuses).
        store_active_quantum_unit(base);
        POLICY_WANTS_TICK.store(wants_tick, Ordering::Release);
        Ok(())
    } else {
        Err(SchedulerError::Superseded)
    }
}

/// Install one of the five built-in policies by name, for kernel code that
/// holds no userspace capability (the debugfs `sched/policy` knob;
/// `scheduler/specification/scheduling-policies.md` §6). Unknown names are
/// refused with [`SchedulerError::UnknownPolicy`] before any state changes.
///
/// This deliberately does NOT mint a fresh `Cap::bootstrap_with` per call:
/// each mint consumes a fresh object-table entry
/// (`capabilities/src/object_table.rs::register`, which panics on
/// exhaustion), so a write loop could panic the kernel. Instead the swap
/// goes through the same internal publication path as the boot default
/// (`install_default_if_unset`); access control is the debugfs file's mode,
/// as for the `wake_next` / `wake_preempt` knobs, which likewise mutate
/// scheduler state without presenting a cap. A cap-gated debugfs path
/// remains the open design point noted in #2683.
pub fn install_builtin_policy(name: &str) -> Result<(), SchedulerError> {
    let policy: ArenaDyn<dyn Scheduler> = match name {
        "eevdf" => ArenaDyn::new(crate::eevdf::EevdfScheduler, |s| s as &mut dyn Scheduler),
        "boost" => ArenaDyn::new(crate::boost::BoostScheduler, |s| s as &mut dyn Scheduler),
        "class" => ArenaDyn::new(ClassScheduler, |s| s as &mut dyn Scheduler),
        "fifo" => ArenaDyn::new(FifoScheduler, |s| s as &mut dyn Scheduler),
        "priority" => ArenaDyn::new(PriorityScheduler, |s| s as &mut dyn Scheduler),
        _ => return Err(SchedulerError::UnknownPolicy),
    };
    install_boxed_policy(policy)
}

/// Snapshot this CPU's active scheduler name. During a rolling replacement,
/// another CPU may already report the newer policy.
pub fn current_scheduler_name() -> Option<&'static str> {
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    CPU_SCHEDULERS[cpu]
        .lock()
        .as_ref()
        .map(|published| published.instance.policy.name())
}

/// Whether the scheduler installed on the current CPU is the built-in
/// [`ClassScheduler`] — the only in-tree policy that dispatches
/// [`SchedClass`] classes. Diagnostics (debugfs `sched/classes`) use this
/// rather than string-matching the policy name, so an out-of-tree policy
/// that happens to call itself `"class"` cannot fake a class list.
pub fn current_scheduler_is_class() -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    with_scheduler(CpuId(cpu as u32), |scheduler| {
        scheduler.is_some_and(|s| s.type_id() == TypeId::of::<ClassScheduler>())
    })
}

/// Whether the scheduler installed on the current CPU dispatches
/// [`SchedClass`] classes at all: the Class policy (strict class order)
/// and the EEVDF and boost policies (eligibility tier, then class, then virtual
/// deadline — so RT > interactive > fair > batch > idle, with the idle
/// tiny-share bypass). Diagnostics (debugfs `sched/classes`) use this to
/// decide whether the class list and the default-class write are live:
/// under EEVDF both are, and reporting `(none)` while the write silently
/// reclassed new spawns was the incoherence this replaces. FIFO/priority
/// and external policies dispatch no classes, so the knob reads `(none)`
/// and refuses writes there.
pub fn current_scheduler_dispatches_classes() -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    with_scheduler(CpuId(cpu as u32), |scheduler| {
        scheduler.is_some_and(|s| {
            s.type_id() == TypeId::of::<ClassScheduler>()
                || s.type_id() == TypeId::of::<crate::eevdf::EevdfScheduler>()
                || s.type_id() == TypeId::of::<crate::boost::BoostScheduler>()
        })
    })
}

/// The resolved active [`QuantumUnit`], set once at scheduler install — the
/// single source of truth for the core's clock-selection branch and for the
/// unit a policy sees. `0` == `Nanos`.
static ACTIVE_QUANTUM_UNIT: AtomicU8 = AtomicU8::new(QuantumUnit::Nanos as u8);

fn store_active_quantum_unit(base: QuantumUnit) {
    ACTIVE_QUANTUM_UNIT.store(base as u8, Ordering::Release);
}

/// The active scheduling time base the core is enforcing (O(1) atomic read).
/// The hot path selects its clock on this; policy hooks read it (also via
/// `CpuSchedContext::quantum_unit`) to interpret the values they are handed.
pub fn active_quantum_unit() -> QuantumUnit {
    match ACTIVE_QUANTUM_UNIT.load(Ordering::Acquire) {
        1 => QuantumUnit::Cycles,
        2 => QuantumUnit::Instructions,
        _ => QuantumUnit::Nanos,
    }
}

/// Public reporter for the active scheduling time base (mirrors
/// [`current_scheduler_name`]). Diagnostics surface this so an operator can see
/// whether the box is scheduling on wall-time or PMU work-cycles.
pub fn current_scheduler_quantum_unit() -> QuantumUnit {
    active_quantum_unit()
}

/// Override the active quantum unit live (the debugfs
/// `sched/quantum_unit` knob). The unit is validated exactly as at
/// policy install ([`resolve_quantum_unit`]: `Cycles` needs a usable
/// PMU source, `Instructions` a prepared counter on every online CPU)
/// and refused, with no state change, when the hardware cannot honour
/// it — never a silent downgrade. The slice-enforcement path reads
/// [`active_quantum_unit`] per slice, so the write takes effect on the
/// next slice on every CPU. The next policy install re-resolves the
/// unit from the incoming policy's declaration, replacing the
/// override.
pub fn set_quantum_unit(unit: QuantumUnit) -> Result<(), SchedulerError> {
    let resolved = resolve_quantum_unit(unit)?;
    store_active_quantum_unit(resolved);
    Ok(())
}

/// Resolve a policy's declared time base to the enforceable active base,
/// validating hardware support. `Nanos` is always enforceable. `Cycles` needs
/// the `pmu` feature and a usable hardware source (wired in a later commit);
/// until then it has no backend, so refuse rather than silently downgrade —
/// keeping `quantum_unit()` a truthful contract.
fn resolve_quantum_unit(base: QuantumUnit) -> Result<QuantumUnit, SchedulerError> {
    match base {
        QuantumUnit::Nanos => Ok(QuantumUnit::Nanos),
        // Cycles needs the `pmu` feature AND a usable APERF work-cycle source
        // (absent on an un-vPMU VM). Refuse otherwise — no silent downgrade.
        QuantumUnit::Cycles => {
            #[cfg(feature = "pmu")]
            {
                if crate::pmu::available() {
                    Ok(QuantumUnit::Cycles)
                } else {
                    Err(SchedulerError::CycleModeUnavailable)
                }
            }
            #[cfg(not(feature = "pmu"))]
            {
                Err(SchedulerError::CycleModeUnavailable)
            }
        }
        QuantumUnit::Instructions => {
            #[cfg(feature = "instruction-quantum")]
            if crate::instructions::available() {
                return Ok(QuantumUnit::Instructions);
            }
            Err(SchedulerError::InstructionModeUnavailable)
        }
    }
}

/// Whether the installed policy uses the per-tick `on_tick` hook — resolved once
/// at install. Purely an OVERHEAD gate for the policy DECISION: it lets the tick
/// path skip the `on_tick` machinery (context build + policy/run-queue locks + a
/// virtual call) for policies that don't use it, paying only one atomic-bool
/// load. It never gates scheduling STATE (`NEED_RESCHED` is honored regardless),
/// so no reschedule can be dropped by it. `false` == skip the no-op hook.
static POLICY_WANTS_TICK: AtomicBool = AtomicBool::new(false);

/// These in-tree ZST policies never override `on_tick` (they ride the core's
/// slice mechanism), so exclude them by type — the tick path then skips a
/// guaranteed no-op. Mirrors [`observes_queue_events`]. `ClassScheduler` and
/// `EevdfScheduler` are NOT excluded: both override `on_tick` to run the
/// periodic balance pass (Linux `scheduler_tick` -> `load_balance`), so the
/// boot-default EEVDF policy takes the tick. Unknown/external policies
/// default to `true` (safe: they may override `on_tick`), so the gate never
/// silently drops a real decision. When a built-in later opts into
/// `on_tick`, drop it from this exclusion list.
fn policy_uses_tick(scheduler: &dyn Scheduler) -> bool {
    let kind = scheduler.type_id();
    kind != TypeId::of::<FifoScheduler>() && kind != TypeId::of::<PriorityScheduler>()
}

fn store_policy_wants_tick(scheduler: &dyn Scheduler) {
    POLICY_WANTS_TICK.store(policy_uses_tick(scheduler), Ordering::Release);
}

/// Whether the installed policy uses `on_tick` (see [`policy_uses_tick`]). Read
/// once per tick by the preempt path to skip the hook for the in-tree policies.
#[inline]
pub(crate) fn policy_wants_tick() -> bool {
    POLICY_WANTS_TICK.load(Ordering::Acquire)
}

/// Install the default scheduler if no scheduler is yet
/// installed. Idempotent — re-calling after an explicit
/// `install_scheduler` is a no-op. Called from `crate::init`.
/// Which built-in policy [`install_default_if_unset`] installs at boot. Set
/// before `narf_scheduler` init via [`set_default_policy`] (e.g. from a
/// `sched_policy=` boot arg). `eevdf` is the boot default (the Phase-5
/// flip, Daniel 2026-12-13, resolving #3137): the eligibility policy is
/// the normal-task scheduler, as EEVDF is Linux's `SCHED_OTHER` class.
/// The direct-handoff gate already admits EEVDF alongside class/FIFO
/// (`policy_allows_direct_handoff`, H3), so the flip does not disable
/// #3112's pipe sync handoff. `class` remains selectable via boot arg
/// or the debugfs `sched/policy` knob.
static DEFAULT_POLICY: AtomicU8 = AtomicU8::new(POLICY_EEVDF);
const POLICY_EEVDF: u8 = 0;
const POLICY_CLASS: u8 = 1;
const POLICY_FIFO: u8 = 2;
const POLICY_PRIORITY: u8 = 3;
const POLICY_BOOST: u8 = 4;

/// Choose the built-in policy installed as the boot default. Returns `false`
/// for an unknown name (the current default is left unchanged). Must be called
/// before scheduler init; after init, use [`install_scheduler`] to swap live.
pub fn set_default_policy(name: &str) -> bool {
    let v = match name {
        "eevdf" => POLICY_EEVDF,
        "boost" => POLICY_BOOST,
        "class" => POLICY_CLASS,
        "fifo" => POLICY_FIFO,
        "priority" => POLICY_PRIORITY,
        _ => return false,
    };
    DEFAULT_POLICY.store(v, Ordering::Release);
    true
}

fn default_policy_boxed() -> ArenaDyn<dyn Scheduler> {
    match DEFAULT_POLICY.load(Ordering::Acquire) {
        POLICY_CLASS => ArenaDyn::new(ClassScheduler, |s| s as &mut dyn Scheduler),
        POLICY_FIFO => ArenaDyn::new(FifoScheduler, |s| s as &mut dyn Scheduler),
        POLICY_PRIORITY => ArenaDyn::new(PriorityScheduler, |s| s as &mut dyn Scheduler),
        POLICY_BOOST => ArenaDyn::new(crate::boost::BoostScheduler, |s| s as &mut dyn Scheduler),
        _ => ArenaDyn::new(crate::eevdf::EevdfScheduler, |s| s as &mut dyn Scheduler),
    }
}

/// Reinstall the boot-default policy, displacing whatever a test
/// installed. `__reset_queues_for_test` calls this so each smoke
/// starts from the policy the box booted with (`eevdf` unless a
/// `sched_policy=` boot arg chose otherwise) instead of inheriting
/// the previous smoke's install — a leaked `class` restore used to
/// make the next smoke's boot-default assertion fail, and a leaked
/// custom policy silently redefined every later dispatch.
pub(crate) fn reinstall_default_for_test() {
    let _ = install_boxed_policy(default_policy_boxed());
}

pub(crate) fn install_default_if_unset() {
    if CPU_SCHEDULERS.iter().all(|slot| slot.lock().is_some()) {
        return;
    }
    let policy = default_policy_boxed();
    // The in-tree defaults are all `Nanos`. Resolve for consistency; if a future
    // boot default ever declared `Cycles` with no backend, fall back to `Nanos`
    // rather than refuse — the boot default MUST install something or the box is
    // unschedulable. (Explicit `install_scheduler` still refuses.)
    let base = resolve_quantum_unit(policy.quantum_unit()).unwrap_or(QuantumUnit::Nanos);
    let replacement = TcbArc::new(PolicyInstance { policy });
    replacement.policy.on_install();
    store_active_quantum_unit(base);
    store_policy_wants_tick(replacement.policy.as_ref());
    let _ = publish_policy(replacement, true);
}

fn publish_policy(instance: TcbArc<PolicyInstance>, only_if_empty: bool) -> u64 {
    let generation = NEXT_SCHEDULER_GENERATION.fetch_add(1, Ordering::AcqRel);
    for (index, slot) in CPU_SCHEDULERS.iter().enumerate() {
        let eligible = {
            let current = slot.lock();
            match current.as_ref() {
                None => true,
                Some(_) if only_if_empty => false,
                Some(current) => current.generation <= generation,
            }
        };
        if !eligible {
            continue;
        }

        let cpu = CpuId(index as u32);
        instance.policy.on_cpu_attach(cpu);
        let publication = PublishedScheduler {
            generation,
            instance: instance.clone(),
        };
        let displaced = {
            let mut current = slot.lock();
            let still_eligible = match current.as_ref() {
                None => true,
                Some(_) if only_if_empty => false,
                Some(current) => current.generation <= generation,
            };
            if !still_eligible {
                None
            } else {
                // Policy-slot -> local-runqueue is the same order as dispatch
                // and enqueue. Rebalance every queued task while both are
                // stable. A task currently executing already left the old
                // policy at selection and enters whichever policy is current
                // only if it later requeues.
                let queue = crate::READY[index].lock();
                if let Some(queue) = queue.as_ref() {
                    if let Some(old) = current.as_ref() {
                        for task in queue {
                            old.instance.policy.on_task_queue_event(
                                cpu,
                                TaskQueueEvent::Dequeued {
                                    task: TaskMeta::from_slot(task),
                                    reason: TaskDequeueReason::PolicyReplacement,
                                },
                            );
                        }
                    }
                    for task in queue {
                        instance.policy.on_task_queue_event(
                            cpu,
                            TaskQueueEvent::Enqueued {
                                task: TaskMeta::from_slot(task),
                                reason: TaskEnqueueReason::PolicyReplacement,
                            },
                        );
                    }
                }
                Some(current.replace(publication))
            }
        };
        match displaced {
            Some(displaced) => {
                if let Some(displaced) = displaced {
                    displaced.instance.policy.on_cpu_detach(cpu);
                    drop(displaced);
                }
            }
            None => instance.policy.on_cpu_detach(cpu),
        }
    }
    generation
}

/// Invoke the active policy through a CPU-local slot. The closure may take this
/// CPU's run-queue lock. Replacement waits only for this CPU-local callback;
/// no global dispatch lock or per-dispatch refcount clone exists.
pub(crate) fn with_scheduler<R>(cpu: CpuId, f: impl FnOnce(Option<&dyn Scheduler>) -> R) -> R {
    let cpu = (cpu.0 as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    let published = CPU_SCHEDULERS[cpu].lock();
    f(published
        .as_ref()
        .map(|entry| entry.instance.policy.as_ref()))
}

/// Direct task-to-task transfer is deliberately limited to the built-in
/// policies whose ordering the core can validate without invoking a callback.
/// External policies must observe every dispatch and therefore always return
/// through the executor. `EevdfScheduler` is admitted (#3137 H3): the
/// handoff target is the sync-wake partner, already the core's first choice
/// (see the urgent-next shortcut in `pick_next_slot`), and ordinary EEVDF
/// dispatch keeps its deadline-ordered policy pick plus the core validation
/// scan — only the direct-transfer gate changes, never EEVDF's pick order.
/// `BoostScheduler` is admitted on the same terms; a block or a yield goes
/// through the executor while a boosted task waits (`crate::boost::wants_pick`).
pub(crate) fn policy_allows_direct_handoff(scheduler: Option<&dyn Scheduler>) -> bool {
    is_built_in(scheduler)
}

/// Whether [`Scheduler::select_task_rq`] of this policy is [`select_idle_sibling`]
/// or nothing, so that the core may place a wakee without asking it. So it is
/// for the built-in policies. Of another one the core does not know.
pub(crate) fn uses_core_placement(scheduler: Option<&dyn Scheduler>) -> bool {
    is_built_in(scheduler)
}

fn is_built_in(scheduler: Option<&dyn Scheduler>) -> bool {
    scheduler.is_none_or(|scheduler| {
        scheduler.type_id() == TypeId::of::<ClassScheduler>()
            || scheduler.type_id() == TypeId::of::<FifoScheduler>()
            || scheduler.type_id() == TypeId::of::<crate::eevdf::EevdfScheduler>()
            || scheduler.type_id() == TypeId::of::<crate::boost::BoostScheduler>()
    })
}

pub(crate) fn direct_handoff_allowed(cpu: CpuId) -> bool {
    with_scheduler(cpu, policy_allows_direct_handoff)
}

/// Non-blocking `with_scheduler`: run `f` against `cpu`'s policy slot only if
/// the slot lock is uncontended, otherwise return `None` without spinning.
///
/// This is the cross-CPU variant. `with_scheduler` blocks, which is correct for
/// a CPU acting on its own slot (dispatch) or an operation that must complete
/// (a cross-core enqueue). A remote *best-effort* caller — work-stealing — must
/// instead skip a contended victim: blocking on a remote `CPU_SCHEDULERS[victim]`
/// lets a horde of idle thieves starve the victim's own dispatch of its slot
/// (the SPIN-NOT-POLLING stall on a queue-rich victim). Skipping is always safe
/// for stealing: the slot stays for the lock holder or another thief. Mirrors
/// the non-blocking `READY[victim].try_lock()` the steal path already uses.
pub(crate) fn try_with_scheduler<R>(
    cpu: CpuId,
    f: impl FnOnce(Option<&dyn Scheduler>) -> R,
) -> Option<R> {
    let cpu = (cpu.0 as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    let published = CPU_SCHEDULERS[cpu].try_lock()?;
    Some(f(published
        .as_ref()
        .map(|entry| entry.instance.policy.as_ref())))
}

/// Test hook for the steal-path contention fix: hold `cpu`'s policy slot and
/// probe `try_with_scheduler` against it, returning `(skipped_while_held,
/// ran_when_free)`. Lives here because `CPU_SCHEDULERS` is module-private. A
/// *blocking* `with_scheduler` in its place would deadlock this single thread —
/// which is exactly the cross-core starvation the non-blocking variant avoids.
#[doc(hidden)]
pub fn __try_with_scheduler_contention_probe(cpu: CpuId) -> (bool, bool) {
    let idx = (cpu.0 as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    let held = CPU_SCHEDULERS[idx].lock();
    let skipped_while_held = try_with_scheduler(cpu, |_| ()).is_none();
    drop(held);
    let ran_when_free = try_with_scheduler(cpu, |_| ()).is_some();
    (skipped_while_held, ran_when_free)
}

/// Deliver an already-computed execution span to the current CPU policy.
pub(crate) fn account_task_runtime(cpu: usize, task: TaskId, cycles: u64, reason: DispatchReason) {
    let cpu = CpuId(cpu as u32);
    with_scheduler(cpu, |scheduler| {
        if let Some(scheduler) = scheduler {
            scheduler.on_task_runtime(
                cpu,
                TaskRuntime {
                    task: TaskHandle::from_id(task),
                    cycles,
                    reason,
                },
            );
        }
    });
}

/// Deliver the run of a direct-transfer target to `cpu`'s policy.
///
/// The executor reports every dispatch it charges. A direct run has no
/// executor round: it is reported as the target switches away, on `cpu`,
/// with interrupts masked and no queue lock held. A wake dispatch is always
/// reported. An ordinary one is reported only while the built-in
/// blocking-I/O credit or the boost credit has room for it to fill, which is
/// all the policies that permit direct transfers do with it; that keeps the policy slot lock
/// off the common direct switch.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn account_direct_runtime(
    cpu: usize,
    task: TaskId,
    cycles: u64,
    reason: DispatchReason,
) {
    if reason == DispatchReason::Policy && blocking::settled(cpu) && crate::boost::settled(cpu) {
        return;
    }
    account_task_runtime(cpu, task, cycles, reason);
}

/// Test hook: `cpu`'s blocking-I/O wake credit, in cycles.
#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn blocking_credit(cpu: usize) -> i64 {
    blocking::credit(cpu)
}

/// Picks that took the homogeneous-FIFO shortcut below, for the tests that
/// prove the shortcut is in use.
#[cfg(any(test, feature = "kernel-test"))]
static CLASS_FIFO_FAST_PICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn class_fifo_fast_pick_count() -> u64 {
    CLASS_FIFO_FAST_PICKS.load(core::sync::atomic::Ordering::Acquire)
}

/// Picks that offered the queue to the policy's `pick_wakeup`, for the test
/// that proves the offer stops once no blocking-I/O wakee is queued.
#[cfg(any(test, feature = "kernel-test"))]
static WAKEUP_SCANS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn wakeup_scan_count() -> u64 {
    WAKEUP_SCANS.load(core::sync::atomic::Ordering::Acquire)
}

/// Whether the urgent buddy at `pos` may take the EEVDF shortcut: no
/// awake higher-class peer, no periodic-budget peer (its eligibility tier
/// is the full scan's to judge), and the buddy is vruntime-eligible
/// against its awake same-class peers under the bounded sleeper-credit
/// view (`v_eff <= average`, exact wide sums as in `FairWake`).
fn eevdf_buddy_eligible(q: &ArenaDeque<crate::TaskSlot>, pos: usize, cpu: CpuId) -> bool {
    let buddy = &q[pos];
    let clamp =
        crate::vfloor(cpu.0 as usize, buddy.spec.class).saturating_sub(crate::EEVDF_BASE_SLICE);
    let v_buddy = u128::from(buddy.sched_vruntime().max(clamp));
    let mut sum: u128 = 0;
    let mut count: u64 = 0;
    for slot in q {
        if !slot.awake.executor_runnable() {
            continue;
        }
        if slot.spec.budget.period.is_some() || slot.spec.class.rank() > buddy.spec.class.rank() {
            return false;
        }
        if slot.spec.class == buddy.spec.class {
            sum += u128::from(slot.sched_vruntime().max(clamp));
            count += 1;
        }
    }
    count > 0 && v_buddy * u128::from(count) <= sum
}

/// Pop a validated policy selection from the CPU's ready queue.
pub(crate) fn pick_next_slot(
    scheduler: Option<&dyn Scheduler>,
    cpu: CpuId,
    q: &mut ArenaDeque<crate::TaskSlot>,
) -> Option<(TaskHandle, crate::TaskSlot)> {
    pick_slot(scheduler, cpu, q, true)
}

/// [`pick_next_slot`] for an executor round that runs kernel tasks only and
/// puts user tasks back as they were. A user task that wins one pick therefore
/// wins the next, and boosted ones often would: they are charged little. Under
/// the boost policy the winner gives way to a kernel task, if one can run: the
/// first in the queue of the highest class.
pub(crate) fn pick_next_slot_in_turn(
    scheduler: Option<&dyn Scheduler>,
    cpu: CpuId,
    q: &mut ArenaDeque<crate::TaskSlot>,
) -> Option<(TaskHandle, crate::TaskSlot)> {
    let picked = pick_slot(scheduler, cpu, q, false)?;
    if !picked.1.awake.mm.is_user() || !crate::boost::active(cpu.0 as usize) {
        return Some(picked);
    }
    let mut kernel: Option<(usize, u8)> = None;
    for (index, slot) in q.iter().enumerate() {
        let rank = slot.spec.class.rank();
        if !slot.awake.mm.is_user()
            && slot.awake.executor_runnable()
            && slot.spec.budget.period.is_none()
            && kernel.is_none_or(|(_, best)| rank > best)
        {
            kernel = Some((index, rank));
        }
    }
    let Some(slot) = kernel.and_then(|(index, _)| q.remove(index)) else {
        return Some(picked);
    };
    q.push_back(picked.1);
    Some((TaskHandle::from_id(slot.id), slot))
}

fn pick_slot(
    scheduler: Option<&dyn Scheduler>,
    cpu: CpuId,
    q: &mut ArenaDeque<crate::TaskSlot>,
    boost: bool,
) -> Option<(TaskHandle, crate::TaskSlot)> {
    crate::user_policy::refresh_queue(cpu.0 as usize, q);
    // Fuse the built-in class policy into the mandatory validation scan below.
    // External policies remain untrusted and still run their pick followed by
    // the core pass that enforces work conservation and budget eligibility.
    let builtin_class = scheduler.is_some_and(|s| s.type_id() == TypeId::of::<ClassScheduler>());
    let enforce_rt =
        crate::has_higher_possible_class(cpu.0 as usize, SchedClass::Interactive.rank());
    let builtin_fifo = scheduler.is_some_and(|s| s.type_id() == TypeId::of::<FifoScheduler>());
    // The boost policy orders as EEVDF does wherever the core has a hand in it.
    let builtin_eevdf = scheduler.is_some_and(|s| {
        s.type_id() == TypeId::of::<crate::eevdf::EevdfScheduler>()
            || s.type_id() == TypeId::of::<crate::boost::BoostScheduler>()
    });
    let urgent_id = crate::take_urgent_next(cpu.0);

    // A successful synchronous handoff is already the core's first choice at
    // the highest dispatch tier. Default tasks have no periodic budget, so an
    // awake exact-id match can be proven top-tier without walking every parked
    // slot first. Search from the back because a waiter that just parked was
    // requeued there. ClassScheduler also checks the conservative per-CPU
    // possible-class and uniform-metadata summaries, so higher classes and
    // mixed priorities force the full scan. Leave RUNNABLE_PEER conservative:
    // a later full scan can refine its stale true
    // without risking a false store racing another wake.
    //
    // EEVDF is admitted to this shortcut (#3137 H3) for the same reason the
    // direct-handoff gate admits it: the urgent id names the sync-handoff
    // partner, and the full scan below would select that same task anyway
    // (the wake-next buddy wins at the top tier), so the shortcut changes
    // cost, not selection. The class-specific guards stay class-gated and
    // are inert for EEVDF. External schedulers still receive their normal
    // pick callback and use the mandatory validation scan below.
    // Periodic-budget tasks also stay on that path so strict throttle/borrow
    // eligibility remains authoritative.
    if urgent_id != 0
        && !enforce_rt
        && (builtin_class || builtin_fifo || builtin_eevdf || scheduler.is_none())
    {
        let urgent_pos = q.iter().rposition(|slot| {
            slot.id.raw() == urgent_id
                && slot.spec.budget.period.is_none()
                && slot.awake.executor_runnable()
        });
        // The class guards apply under EEVDF too, not only Class: EEVDF
        // orders by class before virtual deadline, so an urgent buddy in a
        // lower class (idle/batch) must not jump a queued higher class
        // (interactive/default/RT), and a same-class buddy must be
        // vruntime-eligible against its queued peers (Linux
        // `pick_eevdf` takes `cfs_rq->next` only `entity_eligible`).
        // `has_higher_possible_class` is the conservative mask check; the
        // eligibility scan declines the shortcut on any periodic-budget
        // peer, whose tier only the full scan can judge.
        let higher_class_awake = urgent_pos.is_some_and(|pos| {
            (builtin_class || builtin_eevdf)
                && crate::has_higher_possible_class(cpu.0 as usize, q[pos].spec.class.rank())
        });
        let mixed_class_queue = builtin_class && !crate::class_fifo_uniform(cpu.0 as usize);
        let eevdf_buddy_ok =
            !builtin_eevdf || urgent_pos.is_some_and(|pos| eevdf_buddy_eligible(q, pos, cpu));
        if let Some(pos) =
            urgent_pos.filter(|_| !higher_class_awake && !mixed_class_queue && eevdf_buddy_ok)
        {
            let slot = q
                .remove(pos)
                .expect("urgent next-buddy position disappeared under queue lock");
            if !q.is_empty() {
                // Never clear this hint on the shortcut: another wake can race
                // this pick, and remaining runnable slots make a stale true
                // safer than a false negative. The next full scan refines it.
                crate::publish_runnable_peer(cpu.0 as usize, true);
            }
            return Some((TaskHandle::from_id(slot.id), slot));
        }
    }

    // Providers identify a wakee; the installed policy decides whether that
    // information changes its selection. The usual validation scan below
    // retains authority over eligibility, class and priority. The policy is
    // asked only while such a wakee is in the queue.
    let wake_request = if urgent_id == 0 && crate::blocking::queued(cpu.0 as usize, q) {
        #[cfg(any(test, feature = "kernel-test"))]
        WAKEUP_SCANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        scheduler.and_then(|policy| policy.pick_wakeup(cpu, &RunQueue::projected(q)))
    } else {
        None
    };

    // Consume the one-shot buddy before considering the FIFO shortcut. An
    // outstanding buddy must retain its normal precedence even when every
    // resident task otherwise has identical scheduling metadata. When an
    // urgent hint exists, keep the generic buddy untouched as before.
    let wake_next_id = if urgent_id != 0 {
        urgent_id
    } else {
        crate::take_wake_next(cpu.0)
    };

    // EEVDF is deliberately NOT admitted here (#3137 H3): this shortcut pops
    // the deque head, which is the next pick only under FIFO ordering. EEVDF
    // orders by virtual deadline, so its next pick is the policy's O(n) scan
    // honored by the validation scan below. Admitting EEVDF to a head-pop
    // would silently replace deadline order with arrival order. An O(1)
    // EEVDF pick is the H4 work, not this wiring fix.
    let class_fifo_fast = builtin_class
        && wake_next_id == 0
        && wake_request.is_none()
        && crate::class_fifo_uniform(cpu.0 as usize)
        && q.front().is_some_and(|slot| slot.awake.executor_runnable());

    // The common executor queue contains only always-eligible Default/NORMAL
    // tasks. Enqueue and live-priority mutation count an exception on this
    // CPU before it becomes queue-visible, and the count falls again when the
    // exception parks, moves or is dropped, so with a zero count the head is the
    // ClassScheduler's next FIFO position. Sleeping tasks are owned by the
    // per-CPU PARKED map, so READY's head is runnable except during a bounded
    // direct-handoff claim. This turns each common pick into one deque pop;
    // buddy ordering, a claimed head, mixed classes/priorities, budgets, and
    // cap-gated tasks retain the authoritative scan below.
    if class_fifo_fast {
        #[cfg(any(test, feature = "kernel-test"))]
        CLASS_FIFO_FAST_PICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // Mirror the full scan's peer refresh before detaching the winner. A
        // queue with one slot has no peer; retaining a stale true there makes
        // sched_yield repeatedly switch to an empty executor. Publish before
        // removal so a later racing wake can restore true, exactly like the
        // full-scan store-before-observe ordering below.
        crate::publish_runnable_peer(cpu.0 as usize, q.len() > 1);
        let slot = q
            .pop_front()
            .expect("ClassScheduler FIFO head disappeared under queue lock");
        return Some((TaskHandle::from_id(slot.id), slot));
    }

    let boosted = if builtin_class || !boost {
        None
    } else {
        scheduler.and_then(|s| s.pick_boosted(cpu, &RunQueue::projected(q)))
    };
    let requested = if builtin_class {
        None
    } else if boosted.is_some() {
        boosted
    } else {
        let rq = RunQueue::projected(q);
        match scheduler {
            Some(s) => s.pick_next(cpu, &rq),
            None => FifoScheduler.pick_next(cpu, &rq),
        }
    };

    // Core-side validation is load-bearing: a buggy external policy may return
    // a stale/foreign/wrong-tier handle or decline despite runnable candidates.
    // Keep the executor work-conserving without allowing policy to bypass a
    // strict throttle or run idle-borrow work ahead of regular eligibility.
    let mut now = None;
    let mut dispatch_tier = |slot: &crate::TaskSlot, awake: bool| {
        if !awake {
            return 0u8;
        }
        let eligibility = if slot.spec.budget.period.is_none()
            // The other policies leave out those that `cpu.max` holds themselves.
            && (!builtin_class || slot.spec.cgroup.quota == 0)
            && slot
                .user_scheduling
                .as_ref()
                .is_none_or(|u| !u.control.is_rt_or_dl())
        {
            BudgetEligibility::Eligible
        } else {
            let timestamp = *now.get_or_insert_with(narf_time::now_cycles);
            crate::user_policy::budget_view(slot, timestamp).eligibility
        };
        match eligibility {
            BudgetEligibility::Eligible => 2,
            BudgetEligibility::Borrowable => 1,
            BudgetEligibility::Throttled => 0,
        }
    };
    // Single pass over the queue: evaluate each slot's dispatch tier exactly
    // once while tracking the best tier seen, the earliest slot that reaches
    // it, and the policy's requested slot (if present) with its tier. This
    // fuses what were three separate O(n) scans plus per-slot re-evaluation
    // (max-tier, first-dispatchable, requested-position) into one. It matters
    // because the executor calls this once per queued task per poll round, so
    // the round was O(n^2) in queue length with a large constant (an atomic
    // load and a budget `view()` per slot per scan).
    let requested_id = requested.map(|h| h.task_id());
    // Wake-next ("next buddy"): the id of the most recently woken task on this
    // CPU, read-and-cleared here so the boost is one-shot (Linux clears
    // `cfs_rq->next` on pick). 0 when the feature is off or nothing is queued.
    let mut best_tier = 0u8;
    let mut best_pos: Option<usize> = None;
    let mut requested_hit: Option<(usize, u8)> = None;
    let mut wake_next_hit: Option<(usize, u8)> = None;
    let mut wake_request_hit: Option<(usize, u8)> = None;
    let mut dispatchable_count = 0usize;
    let mut waiting = false;
    // Per eligibility tier: the highest class rank dispatchable at that
    // tier, and same-class weight-weighted vruntime sums for the EEVDF
    // buddy eligibility gate below (Linux `vruntime_eligible` against
    // the weighted average, bounded-credit view as in the wake decision).
    // Indexed [tier][class rank].
    let mut tier_class_rank = [0u8; 3];
    let mut class_vruntime_sum = [[0u128; SchedClass::COUNT]; 3];
    let mut class_weight_sum = [[0u128; SchedClass::COUNT]; 3];
    let floors = crate::vfloors(cpu.0 as usize);
    let mut class_pick: Option<(usize, u8, SchedClass, Priority, Option<u64>, i64)> = None;
    let mut deadlines = crate::deadline::Waiting::default();
    let mut fair_waits = false;
    // Clear before scanning. A wake that races after this store raises the
    // hint and is never overwritten; a wake that completed before the store
    // has already made its slot awake and is counted by the scan below.
    crate::publish_runnable_peer(cpu.0 as usize, false);
    for (index, slot) in q.iter().enumerate() {
        let awake = slot.awake.executor_runnable();
        let tier = dispatch_tier(slot, awake);
        waiting |= awake && tier == 0 && slot.spec.cgroup.quota != 0;
        if tier != 0 {
            dispatchable_count += 1;
            let rank = slot.spec.class.rank();
            tier_class_rank[tier as usize] = tier_class_rank[tier as usize].max(rank);
            let w =
                crate::eevdf::weight(slot.spec.class, slot.spec.priority, slot.spec.cgroup.weight);
            class_vruntime_sum[tier as usize][rank as usize] += u128::from(w)
                * u128::from(crate::eevdf::v_eff(
                    slot.sched_vruntime(),
                    floors[rank as usize],
                    w,
                ));
            class_weight_sum[tier as usize][rank as usize] += u128::from(w);
            fair_waits |= rank < SchedClass::Realtime.rank();
        }
        // `best_tier` only ever rises, so the index at which it reaches its
        // final value is the earliest top-tier slot — identical to the old
        // `position(tier == best_tier)` scan.
        if tier > best_tier {
            best_tier = tier;
            best_pos = Some(index);
        }
        if requested_id == Some(slot.id) {
            requested_hit = Some((index, tier));
        }
        if wake_request.is_some_and(|request| request.task_id() == slot.id) {
            wake_request_hit = Some((index, tier));
        }
        if wake_next_id != 0 && wake_next_id == slot.id.raw() {
            wake_next_hit = Some((index, tier));
        }
        if (builtin_class || enforce_rt) && tier != 0 {
            let candidate = (
                index,
                tier,
                slot.spec.class,
                slot.spec.priority,
                crate::user_policy::dl_abs_deadline(slot).or(slot.spec.budget.deadline_cycles),
                crate::user_policy::order(slot),
            );
            let replace = match class_pick {
                None => true,
                Some((
                    _,
                    current_tier,
                    current_class,
                    current_priority,
                    current_deadline,
                    current_order,
                )) => {
                    if tier != current_tier {
                        tier > current_tier
                    } else if slot.spec.class.rank() != current_class.rank() {
                        slot.spec.class.rank() > current_class.rank()
                    } else if slot.spec.priority != current_priority {
                        slot.spec.priority.raw() < current_priority.raw()
                    } else if matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
                    {
                        match (
                            crate::user_policy::dl_abs_deadline(slot)
                                .or(slot.spec.budget.deadline_cycles),
                            current_deadline,
                        ) {
                            (Some(candidate), Some(incumbent)) => candidate < incumbent,
                            (Some(_), None) => true,
                            (None, Some(_)) => false,
                            _ => crate::user_policy::order(slot) < current_order,
                        }
                    } else {
                        false
                    }
                }
            };
            if replace {
                class_pick = Some(candidate);
            }
            if slot.spec.class == SchedClass::Deadline {
                deadlines.note(candidate.4);
            }
        }
    }
    if let Some((index, tier, ..)) = class_pick.filter(|(_, _, class, ..)| {
        builtin_class || matches!(class, SchedClass::Realtime | SchedClass::Deadline)
    }) {
        requested_hit = Some((index, tier));
    }
    let server = if crate::deadline::server_competes(cpu.0 as usize) {
        crate::deadline::pick_server(cpu.0 as usize, deadlines.first(), fair_waits)
    } else {
        None
    };
    if enforce_rt || server.is_some() {
        deadlines.publish(cpu.0 as usize, server);
    }
    if server.is_some() {
        // The realtime and deadline tasks that are left wait for this one.
        crate::publish_runnable_peer(cpu.0 as usize, true);
        if let Some(index) = pick_served(scheduler, cpu, q) {
            return detach(scheduler, cpu, q, index, DispatchReason::Policy);
        }
    }
    // One that waits for the time of its `cpu.max` is a peer when that comes, and
    // nothing says so here at that moment.
    if dispatchable_count > 1 || (dispatchable_count == 1 && waiting) {
        crate::publish_runnable_peer(cpu.0 as usize, true);
    }
    if best_tier == 0 {
        // No dispatchable work. Detach one slot for core maintenance so cap
        // revocation and affinity cleanup remain observable even while every
        // task is parked or period-throttled; the executor rechecks
        // eligibility before polling and requeues a still-live slot.
        let slot = q.pop_front()?;
        if let Some(scheduler) = scheduler.filter(|policy| observes_queue_events(*policy)) {
            scheduler.on_task_queue_event(
                cpu,
                TaskQueueEvent::Dequeued {
                    task: TaskMeta::from_slot(&slot),
                    reason: TaskDequeueReason::Selected,
                },
            );
        }
        return Some((TaskHandle::from_id(slot.id), slot));
    }
    // Pick priority, each honored ONLY at the top eligibility tier so none can
    // bypass a strict throttle (mirrors Linux `pick_next_entity` taking
    // `cfs_rq->next` only `&& entity_eligible`). Class-policy buddies must also
    // match the winning class, priority and realtime deadline:
    //   1. the wake-next buddy — a just-woken task jumps ahead of the tasks
    //      queued in front of it (latency, not fairness — the buddy is cleared
    //      above so it is a single boost),
    //   2. the policy's requested pick,
    //   3. the earliest top-tier slot (the default FIFO order).
    // Under EEVDF the buddy must additionally be in the highest class
    // dispatchable at the top tier (same-or-higher class than every queued
    // peer it would jump) and vruntime-eligible against its same-class
    // top-tier peers — a lower-class or ineligible buddy falls back to the
    // policy's ordinary deadline-ordered pick instead of crossing classes.
    let wake_next_class_ok = |wake_pos: usize| {
        if builtin_class
            || class_pick.is_some_and(|(_, _, class, ..)| {
                matches!(class, SchedClass::Realtime | SchedClass::Deadline)
            })
        {
            return class_pick.is_some_and(|(_, _, class, priority, deadline, order)| {
                let wake = &q[wake_pos].spec;
                wake.class == class
                    && wake.priority == priority
                    && (!matches!(class, SchedClass::Realtime | SchedClass::Deadline)
                        || (crate::user_policy::dl_abs_deadline(&q[wake_pos])
                            .or(wake.budget.deadline_cycles)
                            == deadline
                            && crate::user_policy::order(&q[wake_pos]) == order))
            });
        }
        if builtin_eevdf {
            let wake = &q[wake_pos];
            let rank = wake.spec.class.rank();
            if rank < tier_class_rank[best_tier as usize] {
                return false;
            }
            let weight_sum = class_weight_sum[best_tier as usize][rank as usize];
            let w =
                crate::eevdf::weight(wake.spec.class, wake.spec.priority, wake.spec.cgroup.weight);
            return weight_sum > 0
                && crate::eevdf::eligible(
                    crate::eevdf::v_eff(wake.sched_vruntime(), floors[rank as usize], w),
                    class_vruntime_sum[best_tier as usize][rank as usize],
                    weight_sum,
                );
        }
        true
    };
    let preferred =
        wake_request_hit.filter(|(pos, tier)| *tier == best_tier && wake_next_class_ok(*pos));
    let ordinary_pos = match wake_next_hit {
        Some((wake_pos, wake_tier)) if wake_tier == best_tier && wake_next_class_ok(wake_pos) => {
            wake_pos
        }
        _ => match requested_hit {
            Some((requested_pos, requested_tier)) if requested_tier == best_tier => requested_pos,
            _ => best_pos.expect("best_tier > 0 guarantees a top-tier position"),
        },
    };
    let pos = preferred.map_or(ordinary_pos, |(pos, _)| pos);
    // Charge every granted dispatch, including an ordinary-order winner, so
    // repeated wake/selection pairs cannot obtain unaccounted preference.
    let reason = if preferred.is_some() {
        DispatchReason::Wakeup
    } else if boosted.is_some_and(|handle| handle.task_id() == q[pos].id) {
        DispatchReason::Boost
    } else {
        DispatchReason::Policy
    };
    detach(scheduler, cpu, q, pos, reason)
}

/// `__pick_task_fair` for the deadline server: where the ordinary task is that
/// the policy would run if there were no others. `None` if none can run.
#[cold]
#[inline(never)]
fn pick_served(
    scheduler: Option<&dyn Scheduler>,
    cpu: CpuId,
    q: &ArenaDeque<crate::TaskSlot>,
) -> Option<usize> {
    let rq = RunQueue::fair(q);
    let wanted = match scheduler {
        Some(policy) => policy.pick_next(cpu, &rq),
        None => FifoScheduler.pick_next(cpu, &rq),
    };
    let now = narf_time::now_cycles();
    let mut best: Option<(usize, bool, bool, u8)> = None;
    for (index, slot) in q.iter().enumerate() {
        let rank = slot.spec.class.rank();
        if rank >= SchedClass::Realtime.rank() || !slot.awake.executor_runnable() {
            continue;
        }
        // As in every pick: nobody before one that may run without borrowing.
        let regular = match crate::user_policy::budget_view(slot, now).eligibility {
            BudgetEligibility::Throttled => continue,
            eligibility => eligibility == BudgetEligibility::Eligible,
        };
        let asked = wanted.is_some_and(|handle| handle.task_id() == slot.id);
        let key = (regular, asked, rank);
        if best.is_none_or(|(_, regular, asked, rank)| key > (regular, asked, rank)) {
            best = Some((index, regular, asked, rank));
        }
    }
    best.map(|(index, ..)| index)
}

/// Take the slot at `index` out of `q` to run it.
fn detach(
    scheduler: Option<&dyn Scheduler>,
    cpu: CpuId,
    q: &mut ArenaDeque<crate::TaskSlot>,
    index: usize,
    reason: DispatchReason,
) -> Option<(TaskHandle, crate::TaskSlot)> {
    let mut slot = q.remove(index)?;
    slot.dispatch_reason = reason;
    let handle = TaskHandle::from_id(slot.id);
    if let Some(scheduler) = scheduler.filter(|policy| observes_queue_events(*policy)) {
        scheduler.on_task_queue_event(
            cpu,
            TaskQueueEvent::Dequeued {
                task: TaskMeta::from_slot(&slot),
                reason: TaskDequeueReason::Selected,
            },
        );
    }
    Some((handle, slot))
}
