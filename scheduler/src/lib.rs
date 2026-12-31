// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-scheduler — cooperative async executor.
//!
//! Spec: `scheduler/specification/spec.md`. Stage-1 subset per STAGE1.md
//! #10: single-CPU cooperative executor, intrusive-esque ready queue,
//! `spawn`, `yield_now`, `block_on`, no preemption.
//!
//! Stage 2 adds real per-task wakers (see ── Waker plumbing ──): a
//! Pending task whose waker has not fired since its last poll is
//! skipped on the next round, so futures driven by external signals
//! (IRQ handlers, IPC events) no longer cost a poll per loop iteration.
//! The halt-on-no-progress backstop is kept so self-waking futures
//! (today's `SleepUntil`, `yield_now`) still idle the CPU between
//! rounds until a hardware tick resumes us.
//!
//! Stage 3 adds CPU budgets, affinity types, and the scaffolding for
//! direct context transfer. Single-CPU reality keeps the work-stealing
//! and SMP pieces structural; what the executor *does* act on:
//! - `TaskSpec { affinity, budget, budget_cap }` on every spawn.
//! - A live `Cap<CpuBudget, Spend>`, when attached, is
//!   `check_live`-gated on every poll — revoke → task dropped next
//!   round.
//! - Per-task `BudgetAccount` accumulates measured poll cycles and
//!   ticks `overruns` when a poll blows the burst allowance.
//!
//! Stage 4 adds per-CPU run queues + opt-in work stealing. Each CPU
//! owns one slot of `READY: [_; MAX_CPUS]`; `spawn` routes by the
//! task's `affinity.preferred` (when online) or the current CPU. APs
//! enter `run_forever` after bring-up and drain their own queue;
//! `enable_work_stealing()` lets idle CPUs steal from siblings.
//! Off by default so the BSP-only test harness sees stable single-
//! CPU FIFO ordering.
//!
//! Stage 5 lands the spec's post-Stage-4 features in three waves:
//! budget-credit donation with head enqueue, domain-state save/restore at
//! cooperative yield points, and fair-share enforcement + NUMA-aware steal.
//!
//! Donation fast path (spec §3.3): `donate_to(target, &Cap<Task,
//! Invoke>)` deducts the donor's remaining burst quantum from its
//! `BudgetAccount`, credits it to the target, and head-enqueues
//! the target so the next dispatch services it first. Revoking
//! the donation cap before the donee polls refunds both sides
//! atomically at the donee's next pop (`settle_donation`).
//!
//! Architecture-neutral domain state is saved around every poll. On x86_64
//! this preserves PKRS (or the PCID fallback); on aarch64 it preserves the MTE
//! tag-check mode. The representation and switching mechanics remain private
//! to `narf_memory`, so scheduling policies cannot bypass this boundary.
//!
//! Burst-overrun handling + NUMA-aware steal (spec §3.4 / §3.2):
//! `BudgetAccount::charge` compares each completed poll with the configured
//! burst and returns a `ChargeOutcome` the executor acts on — `Throttle`
//! clears the awake flag until an external wake,
//! `Demote` reclassifies the slot as `SchedClass::Idle`, `Kill`
//! drops the slot O(1). `PeriodBudget` adds core-owned replenishment, strict
//! throttling, and bounded idle borrowing with debt repayment. `share_ppm`
//! remains descriptive unless a consistent period contract is attached.
//! `try_steal_one` prefers same-NUMA-node
//! victims (`narf_acpi::cpu_node`) before crossing nodes; design
//! follows Vyukov's CPPCON work-stealing notes
//! (https://www.1024cores.net/).

#![no_std]
#![feature(allocator_api)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

#[cfg(feature = "native-ring")]
mod authority;
mod creator;
#[cfg(all(feature = "kernel-test", feature = "native-ring"))]
pub use authority::__set_task_active_domain_for_test;
#[cfg(feature = "native-ring")]
pub use authority::{
    create_user_authority, enter_domain_scope, exit_domain_scope, prepare_user_authority,
    release_caller_authority, task_authority, AuthorityControl, AuthorityWatch, CallerAuthority,
};

#[cfg(not(feature = "native-ring"))]
pub use narf_arch::{enter_domain_scope, exit_domain_scope};

pub mod accounting;
pub mod admission;
pub mod affinity;
mod blocking;
pub(crate) mod boost;
pub mod bootstrap_install_rollback;
pub mod bootstrap_ring_admission;
pub mod bootstrap_slot_plan;
pub mod budget;
#[cfg(target_arch = "x86_64")]
pub mod cache_allocation;
pub mod cache_aware;
#[cfg(feature = "kernel-test")]
mod cache_tests;
pub mod callback_gate;
pub mod callback_state;
#[cfg(feature = "cgroup")]
pub mod cgroup;
mod core_sched;
pub mod cpu_capacity;
pub mod cpu_hotplug;
pub mod cpu_lifecycle;
pub mod cpufreq;
pub mod cputime;
#[cfg(feature = "kernel-test")]
mod cputime_tests;
pub mod deadline;
pub mod device_lock;
pub mod domain_scope;
pub mod donation;
pub mod eevdf;
pub mod energy;
mod fork_balance;
pub mod frame_close;
pub mod isolation;
pub mod loadavg;
pub mod lock_order;
pub mod notifier;
pub mod numa;
pub mod pelt;
pub mod policy;
pub mod priority;
pub mod psi;
pub mod schedstat;
pub mod stackful;
pub mod steal;
mod sync_wakes;
mod task_mm;
pub mod task_trace;
pub mod tcb;
mod topology;
pub mod tunables;
pub mod uclamp;
pub mod unwind;
mod user_policy;
mod wake_affine;
pub mod workqueue;
mod workqueue_tests;

#[cfg(feature = "hrtick")]
mod hrtick;

#[cfg(feature = "pmu")]
mod pmu;

#[cfg(feature = "instruction-quantum")]
mod instructions;

#[cfg(feature = "kernel-test")]
mod default_affinity_tests;
mod idle_poll_tests;
mod strand_tests;
mod tests;
#[cfg(feature = "kernel-test")]
mod tmigr_race_tests;

pub use accounting::{
    hardirq_cycles, interrupt_account_enter, nmi_cycles, InterruptAccountGuard, InterruptKind,
};
pub use admission::{realtime_bandwidth, AdmissionError, RealtimeBandwidth, RT_CPU_LIMIT_PPM};
pub use affinity::{Affinity, CpuId, CpuSet};
pub use blocking::blocking_io_waker;
pub use boost::tunables::{BoostTunable, BOOST_TUNABLES};
pub use boost::BoostScheduler;
pub use budget::{
    BudgetAccount, BudgetEligibility, BudgetView, ChargeOutcome, CpuBudget, ExhaustionPolicy,
    OverrunPolicy, PeriodBudget, ResourceBudget,
};
#[cfg(feature = "cgroup")]
pub use cgroup::{
    apply_affinity, apply_cgroup_cpu, apply_cgroup_cpu_batch, cgroup_cpu_config_for_key,
    cgroup_cycles_for, cgroup_forced_idle_for, cgroup_quota_stats, cgroup_set_affinity,
    clear_affinity, clear_cgroup_cpu, current_cgroup_pid, install_cgroup_affinity_hook,
    install_memory_pid_provider, install_memory_pid_resolver, install_process_task_resolver,
    install_task_tid_resolver, link_cgroup_quota_groups, set_cgroup_mems, set_cgroup_quota_group,
    AffinityHook, CgroupQuotaStats,
};
pub use core_sched::{__test_assume_smt, core_sched_available};
pub use cpu_lifecycle::{
    cpu_bring_up, cpu_online, cpu_take_offline, online_count, CpuLifecycle, HotPlugError,
};
pub use cputime::{cpu_times, nr_context_switches, CpuTimes, TaskCputime, TaskTimes};
pub use donation::{
    current_donation_policy_name, install_donation_policy, BackQueueDonation, Donation,
    DonationError, DonationPolicy, EnqueueDonee, HeadQueueDonation,
};
pub use eevdf::EevdfScheduler;
/// The CPU-set type topology spans and affinity masks are built from.
pub use narf_lib::cpumask::CpuMask;
pub use numa::{clear_task_mems_allowed, set_task_mems_allowed, task_mems_allowed, ALL_NUMA_NODES};
pub(crate) use policy::policy_wants_tick;
pub use policy::{
    active_quantum_unit, cpu_state, current_scheduler_dispatches_classes,
    current_scheduler_is_class, current_scheduler_name, current_scheduler_quantum_unit,
    install_builtin_policy, install_scheduler, set_default_policy, set_quantum_unit,
    ClassScheduler, CpuIdleMeta, CpuLoad, CpuSchedContext, CpuState, CpuStateChange, CurrentTask,
    DispatchReason, FifoScheduler, FreqHint, PriorityScheduler, QuantumUnit, RunQueue, SchedPolicy,
    SchedRow, Scheduler, SchedulerError, TaskDequeueReason, TaskEnqueueReason, TaskHandle,
    TaskMeta, TaskQueueEvent, TaskRuntime, WakeReason,
};
pub use priority::{
    CgroupCpuConfig, Priority, SchedClass, SmtSharePolicy, WorkKind, CGROUP_CPU_WEIGHT_DEFAULT,
};
pub use stackful::{preempt_count, preempt_disable, PreemptGuard};
pub use steal::{
    current_steal_strategy_name, install_builtin_steal_strategy, install_steal_strategy, llc_id,
    set_default_steal_policy, LlcAwareSteal, NumaAwareSteal, Pick2Steal, RandomSteal, Steal,
    StealError, StealStrategy,
};
pub use sync_wakes::SyncWakes;
pub use topology::{
    current, sched_clear_itmt_support, sched_set_itmt_core_prio, sched_set_itmt_support,
    ActivePush, CpuView, SchedTopology, ACTIVE_BALANCE_TRIES, MAX_CPUS,
};
pub use user_policy::{
    alloc_user_task_id, core_sched_cookie, core_sched_create, core_sched_exec, core_sched_fork,
    core_sched_set_group, core_sched_share, current_is_deadline, inherit_user_scheduling,
    release_user_scheduling, set_user_scheduling, set_user_scheduling_lent, take_dl_overrun,
    user_scheduling, user_task_cputime, yield_user_scheduling, DeadlineParams, UserPolicy,
    UserScheduling, UserSchedulingAuthority, UserSchedulingError,
};

// re-export the Invoke rights marker for callers who need to type a
// donation cap — saves one import line at every call site.
pub use narf_capabilities::Invoke;

// Re-export user-mode primitives so downstream crates that already
// depend on `narf-scheduler` (notably `narf-userspace`, where user
// tasks live as scheduler futures) can name them without taking a
// fresh direct dep on `narf-arch` — adding a fresh direct dep
// perturbs link-time test-registration ordering enough to expose
// latent flakes in the e2e suite. The transitive dep already
// exists (`narf-scheduler` → `narf-arch`); this just exposes it.
#[cfg(target_arch = "x86_64")]
pub use narf_arch::x86_64::{
    enter_user_mode, enter_user_mode_at_top, enter_user_mode_resume, enter_user_mode_resume_at_top,
    enter_user_mode_with_arg, enter_user_mode_with_arg_at_top, longjmp, set_user_fs_base, setjmp,
    JmpBuf, UserState, USER_RFLAGS,
};

#[cfg(target_arch = "aarch64")]
pub use narf_arch::aarch64::{
    enter_user_mode, enter_user_mode_at_top, enter_user_mode_resume, enter_user_mode_resume_at_top,
    enter_user_mode_with_arg, enter_user_mode_with_arg_at_top, longjmp, set_user_tls_base, setjmp,
    JmpBuf, UserFpState, UserState, USER_SPSR,
};

// `halt_forever` is the right "I should never reach here" sink for
// the user-task hook fast-paths in `narf-userspace`. Re-exported
// for the same reason the user-mode primitives are: avoids a fresh
// direct `narf-arch` dep on `narf-userspace` that re-perturbs link
// ordering.
pub use narf_arch::halt_forever;

// Re-export the time crate so `narf-userspace` (already a downstream
// of `narf-scheduler`) can read the monotonic clock without taking a
// direct `narf-time` dep — same dep-cycle / link-ordering rationale
// as the `narf-arch` re-export above.
pub use narf_time;

use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use narf_lib::tcb_arena::{TcbArc, TcbBox, TcbVec};
use tcb::{ArenaDeque, ArenaFuture};

use core::sync::atomic::AtomicU32;
use core::sync::atomic::AtomicU64;

use narf_capabilities::{Cap, CapKind, CapType, Spend};
#[cfg(feature = "native-ring")]
use narf_capabilities::{CapError, CapSlot, Rights};
use narf_lib::id::DomainId;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SharedRegistryLock};
use narf_lib::tracepoint::{self, Tp};
use narf_memory::AddressSpace;
use narf_time::Instant;

/// A pinned erased future representing one kernel task, in
/// TCB-arena storage (see [`tcb::ArenaFuture`]): the spawner's
/// domain never keys the future the executor polls.
type BoxedTask = ArenaFuture;

/// Per-CPU runnable queues. Sleeping tasks live in [`PARKED`], not here, so
/// the built-in FIFO/class scheduler can select the runnable head in O(1),
/// matching Linux's `activate_task`/`deactivate_task` split. `spawn` enqueues
/// onto the CPU named by the task's affinity hint (or the current CPU if no
/// hint). `run_until_empty` drains the caller's queue then attempts to steal
/// one runnable task from another CPU's queue.
#[repr(align(64))]
struct ReadyQueueCell(IrqSafeSpinLock<Option<ArenaDeque<TaskSlot>>>);

impl core::ops::Deref for ReadyQueueCell {
    type Target = IrqSafeSpinLock<Option<ArenaDeque<TaskSlot>>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const NEW_QUEUE: ReadyQueueCell = ReadyQueueCell(IrqSafeSpinLock::new(None));
static READY: [ReadyQueueCell; narf_lib::percpu::MAX_CPUS] =
    [NEW_QUEUE; narf_lib::percpu::MAX_CPUS];

/// A non-runnable task retains ownership of its future here until a false→true
/// wake transition activates it. The remembered reason is delivered to an
/// observing policy only when the task re-enters the selectable runnable set.
struct ParkedSlot {
    slot: TaskSlot,
    reason: policy::TaskEnqueueReason,
}

/// Per-CPU reusable slots. The wake cell publishes a `(cpu, index)` token, so
/// parking and wake activation are O(1). Cold introspection/affinity APIs may
/// still search by TaskId. Every token lookup also checks that id, preventing
/// a stale wake from claiming a different task after the index is reused.
///
/// Growth never allocates under the PARKED lock (an allocation there can
/// enter reclaim against a lock the parker's caller holds — the donation
/// path parks with the READY lock held): a parker first claims a
/// reservation ([`ParkedTasks::claim`]), growing the buffers from spare
/// allocations made outside the lock when no claimed capacity is left,
/// and [`ParkedTasks::insert`] then only writes into claimed room.
struct ParkedTasks {
    slots: TcbVec<ParkedEntry>,
    free: Option<usize>,
    len: usize,
    /// Parked tasks that are idle workers ([`WakeCell::idle_worker`]).
    idle_workers: usize,
    capped: TcbVec<usize>,
    /// Slot claims held by parkers between claim and insert.
    reserved: usize,
    /// Of `reserved`, claims that will also push onto `capped`.
    reserved_capped: usize,
}

struct ParkedEntry {
    task: Option<ParkedSlot>,
    next_free: Option<usize>,
}

const NOT_PARKED: usize = usize::MAX;

impl ParkedTasks {
    const fn new() -> Self {
        Self {
            slots: TcbVec::new(),
            free: None,
            len: 0,
            idle_workers: 0,
            capped: TcbVec::new(),
            reserved: 0,
            reserved_capped: 0,
        }
    }

    /// Claim room for one insert (`capped_task`: it will also push
    /// onto `capped`). `false` when the buffers must grow first —
    /// the caller drops the PARKED lock, allocates spares, installs
    /// them with [`Self::install_spares`], and claims again. A free
    /// slot needs no slot room, but a capped task still needs
    /// `capped` room.
    fn claim(&mut self, capped_task: bool) -> bool {
        // Live entries plus outstanding claims must stay inside the
        // buffer: an insert either reuses a free slot or pushes, and
        // either way the live count afterwards is `len + 1`.
        let slot_room = self.len + self.reserved < self.slots.capacity();
        let capped_room =
            !capped_task || self.capped.len() + self.reserved_capped < self.capped.capacity();
        if slot_room && capped_room {
            self.reserved += 1;
            if capped_task {
                self.reserved_capped += 1;
            }
            true
        } else {
            false
        }
    }

    /// Capacities a spare pair must reach for the next claim to fit.
    fn growth_targets(&self) -> (usize, usize) {
        let slots = (self.slots.capacity() * 2).max(self.slots.len() + self.reserved + 1);
        let capped = (self.capped.capacity() * 2).max(self.capped.len() + self.reserved_capped + 1);
        (slots.max(8), capped.max(8))
    }

    /// Swap in spare buffers allocated outside the lock, moving the
    /// live entries across (no allocation: the spares are sized by
    /// [`Self::growth_targets`]). A spare that no longer beats the
    /// live buffer (another parker grew it first) is dropped.
    fn install_spares(&mut self, mut slots: TcbVec<ParkedEntry>, mut capped: TcbVec<usize>) {
        if slots.capacity() > self.slots.capacity() {
            slots.append(&mut self.slots);
            self.slots = slots;
        }
        if capped.capacity() > self.capped.capacity() {
            capped.extend_from_slice(&self.capped);
            self.capped = capped;
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    /// Parked tasks that are work: all but idle workers.
    fn busy_len(&self) -> usize {
        self.len - self.idle_workers
    }

    fn values(&self) -> impl Iterator<Item = &ParkedSlot> {
        self.slots.iter().filter_map(|entry| entry.task.as_ref())
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut ParkedSlot> {
        self.slots
            .iter_mut()
            .filter_map(|entry| entry.task.as_mut())
    }

    fn iter(&self) -> impl Iterator<Item = (&TaskId, &ParkedSlot)> {
        self.values().map(|entry| (&entry.slot.id, entry))
    }

    fn keys(&self) -> impl Iterator<Item = &TaskId> {
        self.values().map(|entry| &entry.slot.id)
    }

    fn get(&self, id: &TaskId) -> Option<&ParkedSlot> {
        self.values().find(|entry| entry.slot.id == *id)
    }

    fn get_mut(&mut self, id: &TaskId) -> Option<&mut ParkedSlot> {
        self.values_mut().find(|entry| entry.slot.id == *id)
    }

    fn contains_key(&self, id: &TaskId) -> bool {
        self.get(id).is_some()
    }

    /// Insert into room claimed by [`Self::claim`]: never grows.
    fn insert(&mut self, cpu: usize, entry: ParkedSlot) -> usize {
        debug_assert!(
            self.reserved > 0,
            "scheduler: parked insert without a claim"
        );
        self.reserved -= 1;
        if entry.slot.spec.budget_cap.is_some() {
            self.reserved_capped -= 1;
        }
        let index = match self.free {
            Some(index) => {
                self.free = self.slots[index].next_free;
                index
            }
            None => {
                let index = self.slots.len();
                self.slots.push(ParkedEntry {
                    task: None,
                    next_free: None,
                });
                index
            }
        };
        let token = index * narf_lib::percpu::MAX_CPUS + cpu;
        assert_eq!(
            entry
                .slot
                .awake
                .parked_location
                .swap(token, Ordering::SeqCst),
            NOT_PARKED,
            "scheduler: task already has parked ownership"
        );
        if entry.slot.spec.budget_cap.is_some() {
            self.capped.push(index);
            PARKED_CAPPED_COUNT[cpu].store(self.capped.len(), Ordering::Release);
        }
        if entry.slot.awake.idle_worker.load(Ordering::Acquire) {
            self.idle_workers += 1;
        }
        self.slots[index].task = Some(entry);
        self.len += 1;
        // Maintained parked count (issue #2134): balances `take`/`clear`.
        PARKED_TASKS.fetch_add(1, Ordering::Relaxed);
        index
    }

    fn take(&mut self, index: usize, id: TaskId) -> Option<ParkedSlot> {
        let entry = self.slots.get_mut(index)?;
        if entry.task.as_ref()?.slot.id != id {
            return None;
        }
        let task = entry.task.take()?;
        let token = task
            .slot
            .awake
            .parked_location
            .swap(NOT_PARKED, Ordering::SeqCst);
        if task.slot.spec.budget_cap.is_some() {
            let pos = self
                .capped
                .iter()
                .position(|candidate| *candidate == index)
                .expect("scheduler: capped parked slot missing maintenance entry");
            self.capped.swap_remove(pos);
            PARKED_CAPPED_COUNT[token % narf_lib::percpu::MAX_CPUS]
                .store(self.capped.len(), Ordering::Release);
        }
        entry.next_free = self.free;
        self.free = Some(index);
        self.len -= 1;
        // Maintained parked count (issue #2134): balances `insert`.
        PARKED_TASKS.fetch_sub(1, Ordering::Relaxed);
        // Stable while parked: only the task itself changes it, when it runs.
        if task.slot.awake.idle_worker.load(Ordering::Acquire) {
            self.idle_workers -= 1;
        }
        Some(task)
    }

    fn remove(&mut self, id: &TaskId) -> Option<ParkedSlot> {
        let index = self.slots.iter().position(|entry| {
            entry
                .task
                .as_ref()
                .is_some_and(|entry| entry.slot.id == *id)
        })?;
        self.take(index, *id)
    }

    fn for_cell(&self, cpu: usize, cell: &WakeCell) -> Option<(usize, &ParkedSlot)> {
        let token = cell.parked_location.load(Ordering::Relaxed);
        if token == NOT_PARKED || token % narf_lib::percpu::MAX_CPUS != cpu {
            return None;
        }
        let index = token / narf_lib::percpu::MAX_CPUS;
        let entry = self.slots.get(index)?.task.as_ref()?;
        (entry.slot.id.raw() == cell.task && core::ptr::eq(entry.slot.awake.as_ptr(), cell))
            .then_some((index, entry))
    }

    fn for_cell_mut(&mut self, cpu: usize, cell: &WakeCell) -> Option<&mut ParkedSlot> {
        let (index, _) = self.for_cell(cpu, cell)?;
        self.slots.get_mut(index)?.task.as_mut()
    }

    fn clear(&mut self) {
        // Maintained parked count (issue #2134): every live entry below
        // is dropped, so subtract the whole count once at the end.
        let parked = self.len;
        for entry in self.slots.iter_mut() {
            if let Some(task) = entry.task.take() {
                let token = task
                    .slot
                    .awake
                    .parked_location
                    .swap(NOT_PARKED, Ordering::SeqCst);
                PARKED_CAPPED_COUNT[token % narf_lib::percpu::MAX_CPUS].store(0, Ordering::Release);
            }
        }
        self.slots.clear();
        self.free = None;
        self.len = 0;
        PARKED_TASKS.fetch_sub(parked, Ordering::Relaxed);
        self.idle_workers = 0;
        self.capped.clear();
        self.reserved = 0;
        self.reserved_capped = 0;
    }
}

#[repr(align(64))]
struct ParkedQueueCell(IrqSafeSpinLock<Option<ParkedTasks>>);

impl core::ops::Deref for ParkedQueueCell {
    type Target = IrqSafeSpinLock<Option<ParkedTasks>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const NEW_PARKED_QUEUE: ParkedQueueCell = ParkedQueueCell(IrqSafeSpinLock::new(None));
static PARKED: [ParkedQueueCell; narf_lib::percpu::MAX_CPUS] =
    [NEW_PARKED_QUEUE; narf_lib::percpu::MAX_CPUS];
static PARKED_CAPPED_COUNT: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Monotonic task identifier. Minted at `spawn` time. `0` is reserved
/// as "no task"; the first spawn gets `TaskId(1)`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

impl TaskId {
    pub const NONE: TaskId = TaskId(0);

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Read-only, per-CPU demand sample for the separately capability-gated power
/// governor. This is observation only: scheduler policies cannot set
/// frequencies and power governors cannot mutate a run queue.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuDemand {
    pub state: CpuState,
    pub runnable: usize,
    pub realtime_runnable: usize,
    pub softirq_runnable: usize,
    pub kernel_threads_runnable: usize,
    pub user_threads_runnable: usize,
    pub next_deadline_cycles: Option<u64>,
    pub realtime_reserved_ppm: u64,
    pub hardirq_cycles: u64,
    pub nmi_cycles: u64,
}

/// Snapshot scheduler demand without calling policy code or taking any
/// cross-CPU/global scheduler lock.
pub fn cpu_demand(cpu: CpuId) -> CpuDemand {
    let index = cpu.0 as usize;
    let mut sample = CpuDemand {
        state: policy::cpu_state(cpu),
        realtime_reserved_ppm: admission::realtime_bandwidth(cpu).cpu_reserved_ppm,
        hardirq_cycles: accounting::hardirq_cycles(cpu),
        nmi_cycles: accounting::nmi_cycles(cpu),
        ..CpuDemand::default()
    };
    let Some(ready) = READY.get(index) else {
        return sample;
    };
    let queue = ready.lock();
    let Some(queue) = queue.as_ref() else {
        return sample;
    };
    let now = narf_time::now_cycles();
    for slot in queue {
        if !slot.awake.executor_runnable() {
            continue;
        }
        let view = user_policy::budget_view(slot, now);
        if view.eligibility == BudgetEligibility::Throttled {
            sample.next_deadline_cycles =
                min_deadline(sample.next_deadline_cycles, view.replenish_at_cycles);
            continue;
        }
        sample.runnable += 1;
        sample.realtime_runnable += usize::from(matches!(
            slot.spec.class,
            SchedClass::Realtime | SchedClass::Deadline
        ));
        sample.softirq_runnable += usize::from(slot.spec.work_kind == WorkKind::SoftIrq);
        sample.kernel_threads_runnable +=
            usize::from(slot.spec.work_kind == WorkKind::KernelThread);
        sample.user_threads_runnable += usize::from(slot.spec.work_kind == WorkKind::UserThread);
        sample.next_deadline_cycles = min_deadline(
            sample.next_deadline_cycles,
            min_deadline(slot.spec.budget.deadline_cycles, view.replenish_at_cycles),
        );
    }
    sample
}

#[inline]
fn min_deadline(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

/// Cap-type marker for `Cap<Task, R>`. `Cap<Task, Invoke>` is the
/// `scheduler/` spec §3.3 donation-authority type: the caller proves
/// prior permission to donate its time slice to the target.
#[derive(Copy, Clone, Debug)]
pub struct Task;

impl CapType for Task {
    const KIND: CapKind = CapKind::Task;
}

static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);

/// Live user-task count (processes + threads) for the fork-bomb guard.
static LIVE_USER_TASKS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Live `TaskSlot` count (every kernel + user task), maintained by the
/// three `TaskSlot` construction sites (`spawn_placed`,
/// `spawn_realtime_with_options`, `spawn_user`) and `Drop for TaskSlot`
/// — the O(1) source for `/proc/stat`'s `processes` and `/proc/loadavg`'s
/// total, replacing the per-read `all_task_ids()` enumeration (issue
/// #2134). Diagnostic only: no scheduling decision reads this counter,
/// so a transient miscount could only skew `/proc` numbers, never
/// dispatch, preemption, affinity, budgets, or domain transitions.
static TOTAL_TASKS: AtomicUsize = AtomicUsize::new(0);

/// Live parked-slot count (tasks sitting in a per-CPU PARKED map),
/// maintained by `ParkedTasks::insert` / `take` / `clear` — the O(1)
/// counterpart to `TOTAL_TASKS`. `TOTAL_TASKS - PARKED_TASKS` is the
/// runnable-or-running count (Linux `nr_running` analogue) that
/// `/proc/loadavg` and `/proc/stat` render without scanning queues.
static PARKED_TASKS: AtomicUsize = AtomicUsize::new(0);

/// Linux `MAX_THREADS` (`kernel/fork.c`, `FUTEX_TID_MASK`): the largest
/// value `kernel.threads-max` may take — a tid must fit the futex tid field.
pub const MAX_THREADS: usize = 0x3fff_ffff;

/// Linux `MIN_THREADS`: the floor `set_max_threads` clamps a tiny machine's
/// RAM-derived count to.
pub const MIN_THREADS: usize = 20;

/// Linux `max_threads`: the system-wide task bound `fork`/`clone` refuse at
/// (`copy_process`: `nr_threads >= max_threads` → -EAGAIN), which is also the
/// `kernel.threads-max` sysctl. Sized from RAM by [`fork_init`]; until then
/// only the type's ceiling applies.
static MAX_THREADS_LIMIT: AtomicUsize = AtomicUsize::new(MAX_THREADS);

/// The value [`fork_init`] derived from RAM — what init's RLIMIT_NPROC is
/// half of. A later `threads-max` write changes [`max_threads`], not this,
/// as on Linux, where `fork_init` sets init's limit once.
static BOOT_MAX_THREADS: AtomicUsize = AtomicUsize::new(MAX_THREADS);

/// Linux `set_max_threads`: the task count whose kernel stacks fit in an
/// eighth of `ram_bytes`, clamped to `[MIN_THREADS, MAX_THREADS]`. Linux's
/// `THREAD_SIZE` is the per-task kernel stack; NARF's is
/// [`stackful::DEFAULT_KERNEL_STACK_BYTES`], so the same eighth of RAM holds
/// the same share of stacks.
pub fn threads_for_ram(ram_bytes: u64) -> usize {
    let per_task = (stackful::DEFAULT_KERNEL_STACK_BYTES as u64).saturating_mul(8);
    let threads = (ram_bytes / per_task).min(MAX_THREADS as u64) as usize;
    threads.clamp(MIN_THREADS, MAX_THREADS)
}

/// Linux `fork_init`'s `set_max_threads(MAX_THREADS)`: size `max_threads`
/// from the RAM the frame allocator manages. Called by [`init`], after the
/// frame allocator is up; a boot without one keeps the ceiling.
pub fn fork_init() {
    let stats = narf_memory::frame::stats();
    let pages = stats.total.saturating_sub(stats.reserved) as u64;
    if pages == 0 {
        return;
    }
    let threads = threads_for_ram(pages.saturating_mul(narf_memory::PAGE_SIZE));
    BOOT_MAX_THREADS.store(threads, Ordering::Relaxed);
    MAX_THREADS_LIMIT.store(threads, Ordering::Relaxed);
}

/// The live `kernel.threads-max`.
pub fn max_threads() -> usize {
    MAX_THREADS_LIMIT.load(Ordering::Relaxed)
}

/// The RAM-derived `max_threads` [`fork_init`] computed (init's
/// RLIMIT_NPROC is half of it).
pub fn boot_max_threads() -> usize {
    BOOT_MAX_THREADS.load(Ordering::Relaxed)
}

/// `kernel.threads-max` was written outside `[1, MAX_THREADS]`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThreadsMaxOutOfRange;

/// Linux `sysctl_max_threads`: set `max_threads` to `threads`, which must
/// lie in `[1, MAX_THREADS]`. Live tasks above a lowered bound keep running;
/// only new ones are refused.
pub fn set_max_threads(threads: usize) -> Result<(), ThreadsMaxOutOfRange> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err(ThreadsMaxOutOfRange);
    }
    MAX_THREADS_LIMIT.store(threads, Ordering::Relaxed);
    Ok(())
}

/// RAII decrement for a live user task, stored in the slot by `spawn_user`.
/// Fires on the slot's final drop (completion / kill / budget-drop), so the
/// count stays balanced no matter which removal path ran. Moving the slot
/// between queues does not drop it, so the count tracks task lifetime.
struct NprocGuard;
impl NprocGuard {
    #[inline]
    fn new() -> Self {
        LIVE_USER_TASKS.fetch_add(1, Ordering::Relaxed);
        NprocGuard
    }
}
impl Drop for NprocGuard {
    #[inline]
    fn drop(&mut self) {
        LIVE_USER_TASKS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Stable task-id → mm ownership for every live user task. Queue scans are
/// necessarily transient on SMP: a slot can be moving between queues or be
/// locally owned by an executor. This registry is installed at user-task
/// spawn, updated by exec, and removed only with the final slot drop.
type LiveUserAddressSpaces = tcb::ArenaMap<TaskId, Arc<AddressSpace>>;
static LIVE_USER_ADDRESS_SPACES: SharedRegistryLock<LiveUserAddressSpaces> =
    SharedRegistryLock::new(LiveUserAddressSpaces::new());

fn register_live_user_address_space(id: TaskId, address_space: &Arc<AddressSpace>) {
    narf_memory::as_origin::note_owner(address_space, id.raw());
    let before = LIVE_USER_ADDRESS_SPACES
        .lock()
        .insert(id, address_space.clone());
    debug_assert!(before.is_none());
}

/// Test-only: the synthetic user task `id` runs in `space`, until [`exit_mm`].
#[doc(hidden)]
pub fn __test_register_user_address_space(id: TaskId, space: &Arc<AddressSpace>) {
    space.scheduler_attach_user_task();
    register_live_user_address_space(id, space);
}

fn replace_live_user_address_space(id: TaskId, address_space: &Arc<AddressSpace>) {
    narf_memory::as_origin::note_owner(address_space, id.raw());
    let before = LIVE_USER_ADDRESS_SPACES
        .lock()
        .get_mut(&id)
        .map(|existing| core::mem::replace(existing, address_space.clone()));
    // Dropped without the lock.
    drop(before);
}

fn live_user_address_space(id: TaskId) -> Option<Arc<AddressSpace>> {
    LIVE_USER_ADDRESS_SPACES.lock().get(&id).cloned()
}

/// Remove `id`'s registry entry, returning the address space it named. The
/// entry is the task's user reference (`mm_users`): it is taken at spawn and
/// moved by exec in step with `scheduler_attach_user_task`, so whoever takes
/// it out owns the matching detach.
fn take_live_user_address_space(id: TaskId) -> Option<Arc<AddressSpace>> {
    LIVE_USER_ADDRESS_SPACES.lock().remove(&id)
}

/// Linux `mmput`: drop one user of `space`; the last one tears it down.
fn mmput(space: &Arc<AddressSpace>) {
    if space.scheduler_detach_user_task() {
        let start = narf_time::monotonic_ns();
        space.exit_mmap();
        note_exit_mmap_ns(narf_time::monotonic_ns().saturating_sub(start));
    }
}

/// Bound on address-space teardowns deferred to the background reclaimer
/// (below). Caps the memory a burst of execs can hold past the execve
/// syscall: past the bound the exec path tears down inline, exactly as
/// before. Tunable; 4 is small enough to bound deferred memory and large
/// enough that an exec storm still defers in the common case.
const MAX_DEFERRED_AS_TEARDOWNS: usize = 4;

/// Teardowns accepted by `mmput_deferred` and not yet run by the reclaimer.
static DEFERRED_AS_TEARDOWNS: AtomicUsize = AtomicUsize::new(0);

/// A displaced address space queued for background teardown. `work` is the
/// first field so the work function recovers the container from the
/// `WorkRef` by cast, as `DelayedWork` and the `Counted` workqueue-test
/// work do.
#[repr(C)]
struct AsTeardownWork {
    work: workqueue::WorkStruct,
    space: Option<Arc<AddressSpace>>,
}

/// Retired `AsTeardownWork` containers, singly linked through
/// the first word. The container is allocated on the exec path
/// (a user domain's scope) and freed by a `system_wq` worker
/// (FRAME), so its storage lives in the TCB arena and is
/// recycled here — bounded by `MAX_DEFERRED_AS_TEARDOWNS` plus
/// in-flight work — rather than freed through a `TcbBox`
/// handle the worker no longer has.
static AS_TEARDOWN_FREE: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);

fn as_teardown_alloc(work: AsTeardownWork) -> *mut AsTeardownWork {
    let recycled = {
        let mut head = AS_TEARDOWN_FREE.lock();
        if *head == 0 {
            None
        } else {
            let ptr = *head as *mut AsTeardownWork;
            // SAFETY: free-list storage written by
            // `as_teardown_recycle`.
            *head = unsafe { ptr.cast::<usize>().read() };
            Some(ptr)
        }
    };
    match recycled {
        Some(ptr) => {
            // SAFETY: recycled storage holds no live value.
            unsafe { ptr.write(work) };
            ptr
        }
        None => {
            let mut boxed = TcbBox::new(work);
            let ptr = &mut *boxed as *mut AsTeardownWork;
            core::mem::forget(boxed);
            ptr
        }
    }
}

fn as_teardown_recycle(ptr: *mut AsTeardownWork) {
    // SAFETY: the caller owns the container exclusively and it
    // is neither pending nor running.
    unsafe { core::ptr::drop_in_place(ptr) };
    let mut head = AS_TEARDOWN_FREE.lock();
    // SAFETY: payload dropped; storage is ours to link.
    unsafe { ptr.cast::<usize>().write(*head) };
    *head = ptr as usize;
}

/// The background reclaimer: run the deferred `mmput` (detach → `exit_mmap`
/// iff the last user), drop our `Arc`, and free the container. Runs on a
/// `system_wq` pool worker in task context, where `exit_mmap`'s locks,
/// shootdowns and allocations are legal — the same context class `exit_mm`
/// runs it in on process exit.
fn as_teardown_work_fn(r: workqueue::WorkRef) {
    // SAFETY: only `mmput_deferred` queues this function, and `work` is the
    // first field of the repr(C) container, so the cast recovers it.
    let container = unsafe { &mut *(r.as_ptr() as *mut AsTeardownWork) };
    if let Some(space) = container.space.take() {
        mmput(&space);
    }
    DEFERRED_AS_TEARDOWNS.fetch_sub(1, Ordering::AcqRel);
    // The container was arena-allocated by `mmput_deferred` for this
    // single queueing; the workqueue never touches it after the function
    // returns, and nothing else holds a pointer to it.
    as_teardown_recycle(container as *mut AsTeardownWork);
}

/// True when the executing CPU's NUMA node is under its `low` watermark —
/// the per-node signal its `kswapd<node>` should reclaim — or, when SRAT
/// topology wasn't published, when free memory is under the global `low`
/// watermark. `mmput_deferred` keys its inline fallback off this instead of
/// a global free-frames count: on a multi-node machine one pressured node
/// must not force every teardown inline, and a low global count with no node
/// under reclaim pressure is not a reason to stop deferring.
///
/// Why the local node, not the displaced space's exact nodes:
/// `AddressSpace` only exposes per-node residency via
/// `numa_regions_snapshot()`, which walks all regions and allocates a `Vec`
/// — too expensive for a fallback predicate on the execve path. The
/// exec'ing task runs on the current CPU and its pages were allocated
/// preferentially on that node, so the local node is the faithful cheap
/// proxy. `low`, not `min`: `low` is the "reclaim should run" signal;
/// `min` is the emergency reserve.
fn node_under_reclaim_pressure() -> bool {
    match local_node() {
        Some(node) => narf_memory::reclaim::under_low_watermark_node(node as usize),
        None => narf_memory::reclaim::under_low_watermark(),
    }
}

/// Deferred `mmput` for a displaced address space (execve E2).
///
/// Instead of running `exit_mmap` inline on the execve path, hand the
/// displaced `Arc` to a `system_wq` worker, which runs the exact same
/// `mmput` (detach → `exit_mmap` iff the last user) and then drops it.
///
/// Why the deferred `Drop` cannot free a live root: the scheduler's
/// active-mm handoff strongly owns every installed root — `prepare`
/// activates the next root before replacing `active`, `restore` restores
/// the incoming root before dropping it, and `finish_poll` restores on
/// mismatch — so reaching the last `Arc` drop proves every CPU has
/// switched away (`Drop for AddressSpace` contract), and the tag
/// retirement shootdowns stale TLB entries before the tag can be reused.
/// The worker's clone is additional, never a replacement for the
/// handoff's `Arc`, and `exit_mmap` still runs only after the detach's
/// zero transition, which proves no task can execute, fault or map
/// through the space again. The one new window (swap → worker detach)
/// leaves the old space fully mapped with count 1; no task can reach it
/// — every scheduler publication already names the new space — and the
/// only new attachers, `mmget_not_zero` readers, bump the count and
/// thereby prevent the zero transition.
///
/// Falls back to inline `mmput` when the deferred queue is at its bound,
/// when the executing CPU's NUMA node is under its `low` watermark (or the
/// global `low` watermark when topology is unpublished), or when no
/// workqueue pool exists yet (pre-boot). `exit_mm` (process exit) keeps the
/// inline path.
fn mmput_deferred(space: &Arc<AddressSpace>) {
    // `exec_mmap` is done with the old files before the new program starts, and
    // with a driver's buffers, which only an unmap gives back.
    if space.release_unused() {
        mmput(space);
        return;
    }
    let previous = DEFERRED_AS_TEARDOWNS.fetch_add(1, Ordering::AcqRel);
    if previous >= MAX_DEFERRED_AS_TEARDOWNS || node_under_reclaim_pressure() {
        DEFERRED_AS_TEARDOWNS.fetch_sub(1, Ordering::AcqRel);
        mmput(space);
        return;
    }
    let raw = as_teardown_alloc(AsTeardownWork {
        work: workqueue::WorkStruct::new(workqueue::WorkFn::Sync(as_teardown_work_fn)),
        space: Some(Arc::clone(space)),
    });
    // SAFETY: the container stays at its address until the work
    // function recycles it; queue failure recycles it here instead.
    let queued = unsafe { workqueue::queue_work(workqueue::system_wq(), &(*raw).work) };
    if !queued {
        DEFERRED_AS_TEARDOWNS.fetch_sub(1, Ordering::AcqRel);
        // Queueing failed, so the work is neither pending nor
        // running; recycle the container.
        as_teardown_recycle(raw);
        mmput(space);
    }
}

/// Tests drive the bound fallback through this setter. The pending count
/// is reset by `__reset_queues_for_test` alongside the pools.
#[doc(hidden)]
pub fn __set_deferred_as_teardowns_for_test(n: usize) {
    DEFERRED_AS_TEARDOWNS.store(n, Ordering::Release);
}

/// Tests read the pending count through this getter (deferred-proof: the
/// count is nonzero while the reclaimer work is queued, zero after it ran).
#[doc(hidden)]
pub fn __deferred_as_teardowns_for_test() -> usize {
    DEFERRED_AS_TEARDOWNS.load(Ordering::Acquire)
}

static EXIT_MMAP_COUNT: AtomicU64 = AtomicU64::new(0);
static EXIT_MMAP_TOTAL_NS: AtomicU64 = AtomicU64::new(0);
static EXIT_MMAP_MAX_NS: AtomicU64 = AtomicU64::new(0);
static EXIT_MMAP_IN_TASK: AtomicU64 = AtomicU64::new(0);

fn note_exit_mmap_ns(ns: u64) {
    EXIT_MMAP_COUNT.fetch_add(1, Ordering::Relaxed);
    EXIT_MMAP_TOTAL_NS.fetch_add(ns, Ordering::Relaxed);
    EXIT_MMAP_MAX_NS.fetch_max(ns, Ordering::Relaxed);
}

/// `(count, total ns, max ns, run in the exiting task)` of the `exit_mmap`
/// teardowns the scheduler has run (`/proc/narf/pgtables`).
pub fn exit_mmap_stats() -> (u64, u64, u64, u64) {
    (
        EXIT_MMAP_COUNT.load(Ordering::Relaxed),
        EXIT_MMAP_TOTAL_NS.load(Ordering::Relaxed),
        EXIT_MMAP_MAX_NS.load(Ordering::Relaxed),
        EXIT_MMAP_IN_TASK.load(Ordering::Relaxed),
    )
}

/// Linux `exit_mm`: the exiting task `id` gives up its address space — its
/// user reference (`mm_users`) goes now, in its own context, and when it was
/// the last one `exit_mmap` runs here, before the exit is reported to the
/// parent, not later in the executor when the slot is dropped. The task must
/// not touch user memory afterwards; its root stays installed (lazy active
/// root) until it switches away. Returns whether the task had one to give up
/// (a second call, or a task without a user space, is a no-op).
pub fn exit_mm(id: TaskId) -> bool {
    let Some(space) = take_live_user_address_space(id) else {
        return false;
    };
    // Only the task itself: others may look at one that waits.
    if id == current_task_id() {
        cputime::with_running_task(cache_aware::exit_mm);
    }
    let before = EXIT_MMAP_COUNT.load(Ordering::Relaxed);
    mmput(&space);
    if EXIT_MMAP_COUNT.load(Ordering::Relaxed) != before {
        EXIT_MMAP_IN_TASK.fetch_add(1, Ordering::Relaxed);
    }
    true
}

// Task-id selection is a cold management operation. Dispatch retains the
// task-owned CallerAuthority and never calls these adapters per submission.
#[cfg(feature = "native-ring")]
pub fn lookup_task_cap(task: TaskId, presented: CapSlot) -> Result<CapSlot, CapError> {
    task_authority(task)
        .ok_or(CapError::Revoked)?
        .lookup(presented)
}

#[cfg(feature = "native-ring")]
pub fn install_task_bootstrap_cap<T: CapType, R: Rights>(
    task: TaskId,
    cap: &Cap<T, R>,
) -> Result<u32, CapError> {
    task_authority(task)
        .ok_or(CapError::Revoked)?
        .install_bootstrap(cap)
}

#[cfg(feature = "native-ring")]
pub fn transfer_task_cap(
    sender: TaskId,
    receiver: TaskId,
    grant: CapSlot,
    cap: CapSlot,
) -> Result<u32, CapError> {
    let sender = task_authority(sender).ok_or(CapError::Revoked)?;
    let receiver = task_authority(receiver).ok_or(CapError::Revoked)?;
    sender.transfer_to(&receiver, grant, cap)
}

impl Drop for TaskSlot {
    fn drop(&mut self) {
        // Maintained live-task count (issue #2134): balances the
        // construction-site increment. The slot's final drop is the
        // one place every task lifetime ends, whatever removal path ran.
        TOTAL_TASKS.fetch_sub(1, Ordering::Relaxed);
        // Whatever path removed the slot, it no longer shapes a run queue.
        retire_class_fifo_shape(self);
        // Nor does it ask anything of a CPU, though its account may be read on.
        if let Some(cputime) = self.awake.cputime.as_deref() {
            uclamp::note_exit(&cputime.clamps);
        }
        // The task's user reference, unless its exit already gave it up
        // (`exit_mm`). The registry entry, not `addr_space`, is the one
        // `scheduler_attach_user_task` paired with: an exec moves it at once,
        // while the slot's own field follows at the next reconciliation.
        let user = take_live_user_address_space(self.id);
        #[cfg(feature = "native-ring")]
        {
            self.authority.retire();
            authority::unregister(self.id);
        }
        if let Some(address_space) = user.as_ref() {
            // Final slot drop is the execution-liveness boundary for this MM:
            // the future cannot be polled again after Drop begins. Passive Arc
            // owners may outlive it, but no task represented by this slot can
            // fault or enter a VMA critical section after this decrement.
            //
            // The last user is Linux `mmput` reaching zero `mm_users`: tear the
            // mappings and page tables down now (`exit_mmap`), not when the
            // last passive `Arc` happens to drop — a zombie's bookkeeping, a
            // lazily active root or a leaked reference would otherwise keep
            // the whole process image alive. A task that exits through the
            // user exit path has already done this in its own context
            // (`exit_mm`); this covers every other end of a user slot.
            mmput(address_space);
        }
        // A stored waker can keep the wake cell for longer than the task
        // lives; it must not keep the address space.
        drop(self.awake.mm.take());
        if let Some(task) = self.awake.cputime.as_deref() {
            cache_aware::exit_mm(task);
        }
        unregister_task_affinity(self.id);
        if self.user_scheduling.is_some() {
            user_policy::release_user_scheduling(self.id);
        }
    }
}

/// Current number of live user tasks (processes + threads).
pub fn live_user_task_count() -> usize {
    LIVE_USER_TASKS.load(Ordering::Relaxed)
}

/// Current number of live scheduler tasks (kernel + user). O(1)
/// maintained count (issue #2134) — the `/proc/stat` `processes` and
/// `/proc/loadavg` total source. Counts every live `TaskSlot`, including
/// one currently being polled by an executor (which no queue scan can
/// see); that makes it exact where `all_task_ids().len()` is only a
/// transient snapshot, and it never locks a queue or allocates.
pub fn total_task_count() -> usize {
    TOTAL_TASKS.load(Ordering::Relaxed)
}

/// Current number of live tasks sitting in a per-CPU PARKED map. O(1)
/// maintained count (issue #2134).
pub fn parked_task_count() -> usize {
    PARKED_TASKS.load(Ordering::Relaxed)
}

/// Runnable-or-running task count: live tasks NOT parked — READY queues
/// + wake inboxes + tasks currently being polled. O(1) maintained
///   counts (issue #2134); the `/proc/loadavg` R field, the loadavg EWMA
///   sample, and `/proc/stat` `procs_running` source. This is Linux's
///   `nr_running` analogue: it counts budget-throttled READY slots and
///   the currently-running task, where [`runnable_task_count`] counts
///   only dispatchable READY slots. The stall watchdog keeps the exact
///   dispatchable scan; `/proc` takes this cheaper value because a
///   throttled-or-running task is still load from a monitor's view.
pub fn unparked_task_count() -> usize {
    total_task_count().saturating_sub(parked_task_count())
}

/// Linux `copy_process`'s `nr_threads >= max_threads` test, inverted:
/// whether another user task (process or thread) may be created under
/// [`max_threads`]. `fork` and `clone` return `EAGAIN` when it is false. It
/// binds every uid, root included — Linux: "the check is only there to stop
/// root fork bombs"; per-user bombs are RLIMIT_NPROC's. Like Linux's
/// `data_race` read, concurrent forks may overshoot by at most their number.
pub fn user_nproc_available() -> bool {
    live_user_task_count() < max_threads()
}

/// Master switch for cross-CPU work stealing. Off by default so the
/// BSP-only test harness sees stable single-CPU FIFO semantics. Boot
/// code (or a runtime toggle) flips it on once the system is past
/// the sequential setup phase, after which APs in `run_forever`
/// drain their own queue first and steal from siblings only when
/// idle.
static STEAL_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable cross-CPU work stealing on this kernel. Callable from boot
/// once the BSP has finished publishing its initial spawn batch and
/// is ready to share work with online APs.
pub fn enable_work_stealing() {
    STEAL_ENABLED.store(true, Ordering::Release);
}

/// Disable work stealing. The toggle is process-wide; useful for
/// tests that need the single-CPU FIFO invariant back.
pub fn disable_work_stealing() {
    STEAL_ENABLED.store(false, Ordering::Release);
}

// Wake-time placement (`wake_place_hint` — NARF's `select_task_rq`) is
// unconditional: the scheduler policy owns the decision via
// `Scheduler::select_task_rq` (default `None` = keep prev_cpu), so a policy
// without a placement model never places, and no separate global switch is
// needed.

/// Wake-next ("next buddy") dispatch. When a task is woken, record it as its
/// home CPU's preferred next pick, so [`pick_next_slot`] runs it AHEAD of the
/// other already-runnable tasks queued in front of it instead of at its FIFO
/// position. This is the analogue of Linux CFS `set_next_buddy` on wakeup: a
/// just-woken task is almost always latency-critical (it just received the
/// event it was parked on — a network RX, an IPC reply), whereas the tasks
/// ahead of it in the ready queue have merely been runnable. Cutting the
/// "poll N others first" hop is the single biggest lever on a wake-bound
/// request/response workload (redis PING is halted ~97% of the time; the RTT
/// is dominated by the scheduling hop, not syscall bodies).
///
/// Off by default (opt-in via debugfs `sched/wake_next`): giving every wakeup
/// head-of-line priority is a fairness/throughput tradeoff — it favors latency
/// over the strict FIFO the default policy provides — so it stays a tunable,
/// exactly as Linux gates the same behaviour behind the `NEXT_BUDDY` /
/// `PICK_BUDDY` sched_feats (kernel/sched/fair.c).
///
/// It never overrides eligibility: the buddy is honored only when it is in the
/// top dispatch tier (awake + not throttled), mirroring Linux `pick_next_entity`,
/// which takes `cfs_rq->next` only `&& entity_eligible(cfs_rq, cfs_rq->next)`
/// ("Picking the ->next buddy will affect latency but not fairness") — so a
/// strict budget throttle still wins (see `pick_next_slot`).
///
/// Linux keeps a single `cfs_rq->next` per runqueue and, in `set_preempt_buddy`,
/// KEEPS an existing buddy when its EEVDF deadline precedes the new wakee's.
/// NARF's default policy is FIFO (no per-task deadline), so the natural analogue
/// is most-recently-woken-wins: the latest wakeup is the freshest event, and a
/// single-slot O(1) hint stays alloc-free on the IRQ waker path.
static WAKE_NEXT_ENABLED: AtomicBool = AtomicBool::new(false);

/// Per-CPU "next buddy" task id (0 = none). Set by the raw waker on the woken
/// task's home CPU, consumed (cleared) by `pick_next_slot` when it honors the
/// hint. A single slot — the most recently woken task wins — so this is O(1)
/// and alloc-free, safe on the IRQ-context waker path.
static WAKE_NEXT: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Futex-style synchronous handoffs have their own always-live next-buddy
/// slot. They are narrower than the opt-in generic wake-next policy: a value is
/// published only after a real waiter was removed from its wait queue and was
/// observed runnable on this CPU.
#[repr(align(64))]
struct UrgentWakeHint {
    /// Read-only empty check on ordinary dispatch. Every writer holds `cell`.
    task: AtomicU64,
    /// The waker that published `task` was running on this CPU: it is the
    /// one expected to block and hand the CPU over. Written under `cell`
    /// before `task`, and meaningful only beside a nonzero `task`.
    local: AtomicBool,
    cell: SharedRegistryLock<Option<WakeRef>>,
}

impl UrgentWakeHint {
    const NEW: Self = Self {
        task: AtomicU64::new(0),
        local: AtomicBool::new(false),
        cell: SharedRegistryLock::new(None),
    };

    /// A scalar hint, always published by a waker on this CPU.
    fn publish_id(&self, task: u64) {
        let replaced = {
            let mut cell = self.cell.lock();
            let old = if cell.as_ref().is_some_and(|cell| cell.task == task) {
                None
            } else {
                cell.take()
            };
            self.local.store(true, Ordering::Relaxed);
            self.task.store(task, Ordering::Release);
            old
        };
        drop(replaced);
    }

    fn publish_cell(&self, task: u64, owned: Option<WakeRef>, local: bool) {
        let replaced = {
            let mut cell = self.cell.lock();
            let old = core::mem::replace(&mut *cell, owned);
            self.local.store(local, Ordering::Relaxed);
            self.task.store(task, Ordering::Release);
            old
        };
        drop(replaced);
    }

    fn take_cell(&self) -> Option<WakeRef> {
        if self.task.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut cell = self.cell.lock();
        let owned = cell.take();
        if owned.is_some() {
            self.task.store(0, Ordering::Release);
        }
        owned
    }

    fn take_task(&self) -> u64 {
        if self.task.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let (task, owned) = {
            let mut cell = self.cell.lock();
            let owned = cell.take();
            let task = self.task.load(Ordering::Relaxed);
            self.task.store(0, Ordering::Release);
            (task, owned)
        };
        drop(owned);
        task
    }

    /// A third task's scalar-only hint also prevents a direct root return.
    /// Leave that hint intact for ordinary executor dispatch.
    fn take_for_root(&self, root: u64) -> Result<Option<WakeRef>, ()> {
        if self.task.load(Ordering::Acquire) == 0 {
            return Ok(None);
        }
        let mut cell = self.cell.lock();
        let task = self.task.load(Ordering::Relaxed);
        if task != 0 && task != root {
            return Err(());
        }
        let owned = cell.take();
        self.task.store(0, Ordering::Release);
        Ok(owned)
    }
}

static URGENT_WAKE: [UrgentWakeHint; narf_lib::percpu::MAX_CPUS] =
    [const { UrgentWakeHint::NEW }; narf_lib::percpu::MAX_CPUS];

/// [`WakeCell::exec_cpu`]: the task has not asked to move.
const NO_EXEC_CPU: u32 = u32::MAX;
/// [`WakeCell::wake_cpu`]: no [`wake_on`] destination pending.
const NO_WAKE_CPU: u32 = u32::MAX;

/// Narrow directed wake for I/O owners only (boot flag `io_next`). The generic
/// `WAKE_NEXT` path names EVERY wake its CPU's next-buddy and was measured to
/// thrash this cooperative executor (redis throughput halved, #235). This
/// instead sets the next-buddy ONLY from `wake_io_owner` — the targeted wake a
/// socket/pipe readiness edge fires at its owning task — so a just-woken redis
/// jumps ahead of the maintenance tasks queued in front of it (the measured
/// non-halted round-robin ordering tail, see the `wake_race` instrument)
/// WITHOUT boosting the RX forwarder or the periodic pumps. Reuses the same
/// `WAKE_NEXT` slot + `pick_next_slot` honor; gated separately so enabling it
/// does NOT turn on the generic every-wake path. The forwarder drains its RX
/// ring to empty before yielding, so redis running next still sees the full
/// batch — no de-batch.
static IO_NEXT_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable narrow I/O-owner directed wake (boot param `io_next`).
pub fn enable_io_next() {
    IO_NEXT_ENABLED.store(true, Ordering::Release);
}

/// Whether narrow I/O-owner directed wake is enabled.
pub fn io_next_enabled() -> bool {
    IO_NEXT_ENABLED.load(Ordering::Acquire)
}

/// Name `task` the current CPU's next-buddy because a targeted I/O readiness
/// wake just fired at it. No-op unless `io_next` is enabled. Called from the
/// I/O owner-wake path (`wake_io_owner`), NOT the generic waker — that
/// narrowness is the whole point. The task's home CPU is the CPU running this
/// wake (the readiness edge is dispatched on the owner's core), so the boost
/// lands on the queue `pick_next_slot` will scan; a cross-core miss is harmless
/// (the id simply won't match any local slot and is cleared on the next take).
pub fn hint_io_next(task: u64) {
    if task == 0 || !IO_NEXT_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if cpu < WAKE_NEXT.len() {
        WAKE_NEXT[cpu].store(task, Ordering::Release);
    }
}

/// Name the target of an urgent synchronous handoff as this CPU's one-shot
/// next-buddy. Unlike the opt-in generic wake-next experiment, only a wake path
/// that dequeued a real waiter may use it.
pub(crate) fn hint_urgent_next(task: u64) {
    if task == 0 {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if let Some(hint) = URGENT_WAKE.get(cpu) {
        hint.publish_id(task);
    }
}

/// Publish a synchronous-handoff next-buddy on the wakee's home run queue.
/// The caller must have obtained `home` from that task's live [`WakeCell`].
#[inline]
fn hint_urgent_next_on(home: u32, task: u64, cell: *const WakeCell) {
    if task != 0 && (home as usize) < URGENT_WAKE.len() {
        let direct = !cell.is_null()
            // SAFETY: the raw-waker caller holds a live Arc for `cell`.
            && unsafe { (*cell).direct_eligible.load(Ordering::Acquire) };
        let owned = if direct {
            // SAFETY: the raw-waker caller holds a live Arc for `cell`.
            // Increment before publication; the locked hint owns that new
            // reference until replacement or one-shot consumption.
            unsafe { WakeRef::increment_strong_count(cell) };
            // SAFETY: the increment above transfers one owned reference.
            Some(unsafe { WakeRef::from_raw(cell) })
        } else {
            None
        };
        let local = home as usize == narf_lib::percpu::current_cpu();
        URGENT_WAKE[home as usize].publish_cell(task, owned, local);
    }
}

/// Whether `cpu`'s exact synchronous-wake hint names `task` and came from a
/// waker running on `cpu`, as opposed to one on another CPU, which does not
/// give `cpu` up when it blocks.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn local_exact_wake_names(cpu: usize, task: u64) -> bool {
    URGENT_WAKE.get(cpu).is_some_and(|hint| {
        task != 0 && hint.task.load(Ordering::Acquire) == task && hint.local.load(Ordering::Relaxed)
    })
}

/// Consume the exact synchronous-wake cell on `cpu`. Used first by a running
/// stackful task attempting a direct handoff; if that path declines, it
/// republishes the scalar id for the ordinary executor next-buddy path.
pub(crate) fn take_urgent_wake_cell(cpu: usize) -> Option<WakeRef> {
    URGENT_WAKE.get(cpu)?.take_cell()
}

pub(crate) fn take_urgent_for_root(cpu: usize, root: u64) -> Result<Option<WakeRef>, ()> {
    URGENT_WAKE.get(cpu).ok_or(())?.take_for_root(root)
}

/// Wake-preemption (boot flag `wake_preempt`, debugfs `sched/wake_preempt`).
///
/// NARF's analogue of Linux `try_to_wake_up` → `wakeup_preempt` →
/// `resched_curr`: when a wake makes a peer runnable, ask the currently-running
/// task to cede at its next cooperative preemption point (syscall exit) so the
/// wakee runs promptly, instead of only at the fair-quantum floor
/// (`slice / FAIR_QUANTUM_DIV`). A spinning waker — stress-ng `--futex`'s tight
/// `FUTEX_WAKE` loop that never blocks — otherwise monopolizes a single vCPU
/// and a wait/wake handoff costs one quantum (~ms) instead of ~µs.
///
/// On by default (Linux parity: `SCHED_FEAT(WAKEUP_PREEMPTION, true)` in
/// `kernel/sched/features.h` at torvalds/linux v7.4-rc5; the Sponza
/// diagnosis carried wake-preemption as a policy call, settled by deferring
/// to Linux). It trades a little batching for handoff latency and lives in
/// the same risk zone as [`WAKE_NEXT_ENABLED`] (reverted for de-batching redis
/// pipelines, #235) — if a regression shows up, turn it off at runtime via
/// debugfs `sched/wake_preempt` and report it rather than silently
/// re-flipping the default.
///
/// This is only the ENABLE gate; the per-CPU one-shot request flag and its
/// syscall-exit consumer live next to the other own-stack yield machinery in
/// `stackful` (see `note_wake_preempt`). The yield *policy* itself is decided in
/// the pure, unit-testable `syscall_exit_yield_decision` — the seam a future
/// pluggable `Scheduler` could own as a `wakeup_preempt` method.
static WAKE_PREEMPT_ENABLED: AtomicBool = AtomicBool::new(true);

/// Enable wake-preemption (on by default; see [`WAKE_PREEMPT_ENABLED`]).
pub fn enable_wake_preempt() {
    WAKE_PREEMPT_ENABLED.store(true, Ordering::Release);
}

/// Disable wake-preemption.
pub fn disable_wake_preempt() {
    WAKE_PREEMPT_ENABLED.store(false, Ordering::Release);
}

/// Whether wake-preemption is currently enabled.
pub fn wake_preempt_enabled() -> bool {
    WAKE_PREEMPT_ENABLED.load(Ordering::Acquire)
}

/// Gaming/latency mode ("PREEMPT_SHORT"). When on, the EEVDF wakeup decision
/// drops the running task's protected slice so a freshly-woken, eligible peer
/// with an earlier-or-equal virtual deadline preempts immediately
/// (`eevdf::FairWake::decision_inner`) — Linux's `PREEMPT_SHORT` behaviour,
/// minimizing wakeup-latency tail for interactive/gaming workloads.
///
/// DEFAULT OFF. NARF's default protects the slice, which trades a worse wakeup
/// tail under heavy oversubscription for higher throughput (fewer context
/// switches → measured +98% schbench rps vs Linux at `-m4 -t16`). Keeping this
/// off preserves that win; a latency-sensitive workload opts in at runtime via
/// debugfs `sched/features PREEMPT_SHORT` (no rebuild, no reboot). This is the
/// ENABLE gate only; the decision that reads it is the pure, unit-testable
/// `decision_inner`.
static PREEMPT_SHORT_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable gaming/latency mode (off by default; see [`PREEMPT_SHORT_ENABLED`]).
pub fn enable_preempt_short() {
    PREEMPT_SHORT_ENABLED.store(true, Ordering::Release);
}

/// Disable gaming/latency mode.
pub fn disable_preempt_short() {
    PREEMPT_SHORT_ENABLED.store(false, Ordering::Release);
}

/// Whether gaming/latency mode (PREEMPT_SHORT) is currently enabled.
pub fn preempt_short_enabled() -> bool {
    PREEMPT_SHORT_ENABLED.load(Ordering::Acquire)
}

/// Enable wake-next dispatch. Opt-in (see [`WAKE_NEXT_ENABLED`]).
pub fn enable_wake_next() {
    WAKE_NEXT_ENABLED.store(true, Ordering::Release);
}

/// Disable wake-next dispatch.
pub fn disable_wake_next() {
    WAKE_NEXT_ENABLED.store(false, Ordering::Release);
}

/// Whether wake-next dispatch is currently enabled.
pub fn wake_next_enabled() -> bool {
    WAKE_NEXT_ENABLED.load(Ordering::Acquire)
}

/// Record `task` as `cpu`'s preferred next pick (no-op when disabled or the id
/// is unset). Called from the raw waker after it flags the task awake.
fn record_wake_next(cpu: u32, task: u64) {
    if task == 0 || !WAKE_NEXT_ENABLED.load(Ordering::Acquire) {
        return;
    }
    if (cpu as usize) < WAKE_NEXT.len() {
        WAKE_NEXT[cpu as usize].store(task, Ordering::Release);
    }
}

/// Read-and-clear `cpu`'s urgent synchronous-handoff hint (0 = none).
///
/// Keep this separate from the opt-in generic wake-next slot: the built-in
/// policies can validate and select this narrow hint before their mandatory
/// full queue scan, while an external policy still consumes it through the
/// ordinary core validation pass.
pub(crate) fn take_urgent_next(cpu: u32) -> u64 {
    URGENT_WAKE
        .get(cpu as usize)
        .map_or(0, UrgentWakeHint::take_task)
}

/// Read-and-clear `cpu`'s opt-in generic next-buddy hint (0 = none).
/// `pick_next_slot` calls this once per pick; clearing on read makes the boost
/// a one-shot so a buddy that turns out not to be top-tier does not stick.
pub(crate) fn take_wake_next(cpu: u32) -> u64 {
    if (cpu as usize) >= WAKE_NEXT.len() {
        return 0;
    }
    // Honored when EITHER the generic every-wake path or the narrow I/O-owner
    // path is enabled; both feed the same single-slot hint.
    if !WAKE_NEXT_ENABLED.load(Ordering::Acquire) && !IO_NEXT_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    WAKE_NEXT[cpu as usize].swap(0, Ordering::AcqRel)
}

/// Master switch for running *user* tasks on multiple CPUs. Off by
/// default. Boot flips it on once APs are online and every munmap /
/// mprotect / madvise / COW-resolve invalidates peer TLBs, which a thread
/// group sharing an address space across cores needs: by the shootdown
/// IPI on x86_64 (the `invlpg_global` broadcast hook), by the broadcast
/// `TLBI` on aarch64. While it is off user
/// tasks remain BOOT-pinned (see [`TaskSpec::user_task`] and the
/// `addr_space` floor in `steal::StealStrategy::allow_steal`).
static USER_SMP_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable user-task SMP (migration + AP initial placement). Call once
/// at boot, when TLB invalidations reach other CPUs and APs are online.
/// Idempotent.
pub fn enable_user_task_smp() {
    USER_SMP_ENABLED.store(true, Ordering::Release);
}

/// Test-only: set whether user-task SMP is enabled and return the previous
/// value. With it on, an idle CPU halts with interrupts enabled (as in a
/// production boot) instead of spin-polling with them masked.
#[doc(hidden)]
pub fn __test_set_user_task_smp(on: bool) -> bool {
    USER_SMP_ENABLED.swap(on, Ordering::AcqRel)
}

/// Whether user tasks may run on application processors. Consulted by
/// [`TaskSpec::user_task`] (initial affinity) and the steal floor.
#[inline]
pub fn user_task_smp_enabled() -> bool {
    USER_SMP_ENABLED.load(Ordering::Acquire)
}

/// Id of the task currently being polled by the executor on each CPU,
/// or `0` when that CPU is between polls. Syscall handlers read THIS
/// CPU's slot to identify the caller — the syscall trap runs on the
/// same CPU as the task that issued it. Per-CPU is required once user
/// tasks run on multiple CPUs concurrently; a single global would
/// report the wrong task to a syscall on a different core.
#[repr(align(64))]
struct CurrentTaskCell(AtomicU64);

impl core::ops::Deref for CurrentTaskCell {
    type Target = AtomicU64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static CURRENT_TASK: [CurrentTaskCell; narf_lib::percpu::MAX_CPUS] = {
    const ZERO: CurrentTaskCell = CurrentTaskCell(AtomicU64::new(0));
    [ZERO; narf_lib::percpu::MAX_CPUS]
};

/// This CPU's current-task cell.
#[inline]
fn current_task_slot() -> &'static AtomicU64 {
    &CURRENT_TASK[narf_lib::percpu::current_cpu()].0
}

pub(crate) fn cpu_running_task(cpu: CpuId) -> bool {
    CURRENT_TASK
        .get(cpu.0 as usize)
        .map(|task| task.load(Ordering::Acquire) != TaskId::NONE.raw())
        .unwrap_or(false)
}

/// Address space of the currently-polling task on each CPU — published
/// before `poll` so syscall handlers can resolve it without searching
/// the run-queue (the slot has been popped and isn't visible to
/// `address_space_of` during the poll body). Cleared on the way out.
/// Per-CPU for the same reason as `CURRENT_TASK`.
///
/// `identity` mirrors the published address space's
/// [`AddressSpace::identity`] (0 for none) for readers that may not take
/// the lock or clone the `Arc`: the task-switch hooks, like Linux's
/// `switch_mm_irqs_off` reading `cpu_tlbstate.loaded_mm`. Every guard stores
/// it before the lock is released, so it changes only with the slot.
#[repr(align(64))]
struct ActiveUserAsCell {
    slot: narf_lib::sync::SharedRegistryLock<Option<Arc<AddressSpace>>>,
    identity: AtomicU64,
}

impl ActiveUserAsCell {
    const fn new() -> Self {
        Self {
            slot: narf_lib::sync::SharedRegistryLock::new(None),
            identity: AtomicU64::new(0),
        }
    }

    #[inline]
    fn lock(&self) -> ActiveUserAsGuard<'_> {
        ActiveUserAsGuard {
            guard: self.slot.lock(),
            identity: &self.identity,
        }
    }
}

/// The lock of an [`ActiveUserAsCell`]; republishes the cell's identity on
/// release.
struct ActiveUserAsGuard<'a> {
    guard: narf_lib::sync::SharedRegistryLockGuard<'a, Option<Arc<AddressSpace>>>,
    identity: &'a AtomicU64,
}

impl core::ops::Deref for ActiveUserAsGuard<'_> {
    type Target = Option<Arc<AddressSpace>>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for ActiveUserAsGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for ActiveUserAsGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Runs before the `guard` field releases the lock.
        let identity = self.guard.as_ref().map_or(0, |space| space.identity());
        if self.identity.load(Ordering::Relaxed) != identity {
            self.identity.store(identity, Ordering::Release);
        }
    }
}

static ACTIVE_USER_AS: [ActiveUserAsCell; narf_lib::percpu::MAX_CPUS] = {
    const EMPTY: ActiveUserAsCell = ActiveUserAsCell::new();
    [EMPTY; narf_lib::percpu::MAX_CPUS]
};

/// This CPU's active-user-AS cell.
#[inline]
fn active_user_as_slot() -> &'static ActiveUserAsCell {
    &ACTIVE_USER_AS[narf_lib::percpu::current_cpu()]
}

/// [`AddressSpace::identity`] of the address space published as active on
/// `cpu`, 0 for none or for a CPU out of range. Lock-free; the value can
/// change as soon as it is read, so a caller deciding per-CPU state from it
/// must pair the read with an interrupt to `cpu` from whoever changes what
/// it decided on (Linux `mm_cpumask` + `on_each_cpu_mask`).
#[inline]
pub fn active_user_as_identity(cpu: usize) -> u64 {
    ACTIVE_USER_AS
        .get(cpu)
        .map_or(0, |cell| cell.identity.load(Ordering::Acquire))
}

/// The online CPUs that run a user task whose address space `selects` picks,
/// for a memory barrier on all of them (Linux `membarrier` reads
/// `cpu_rq(cpu)->curr->mm`).
///
/// A CPU publishes the address space under the lock of its cell before the task
/// runs, and takes it back under that lock when it has run. So a task that this
/// does not see either ran before, and what it did in memory is visible to the
/// caller, or runs later, and sees what the caller did before: the caller needs
/// a full barrier only on the CPUs returned.
pub fn cpus_running_user(
    mut selects: impl FnMut(&AddressSpace) -> bool,
) -> narf_lib::cpumask::CpuMask {
    let mut cpus = narf_lib::cpumask::CpuMask::EMPTY;
    for cpu in narf_lib::smp::online_bitmap().iter() {
        let Some(cell) = ACTIVE_USER_AS.get(cpu) else {
            continue;
        };
        let active = cell.lock();
        if active.as_deref().is_some_and(&mut selects) {
            cpus.set(cpu);
        }
    }
    cpus
}

/// Read the currently-polling task's id on this CPU. Returns
/// `TaskId::NONE` when called outside any `poll` context (e.g. from
/// boot or between rounds).
#[inline]
pub fn current_task_id() -> TaskId {
    current_task_id_on(narf_lib::percpu::current_cpu())
}

#[inline]
pub(crate) fn current_task_id_on(cpu: usize) -> TaskId {
    debug_assert!(cpu < CURRENT_TASK.len(), "CPU id out of task-slot range");
    TaskId(CURRENT_TASK[if cpu < CURRENT_TASK.len() { cpu } else { 0 }].load(Ordering::Acquire))
}

fn publish_budget_window(cpu: usize, started: u64, view: BudgetView, budget: &ResourceBudget) {
    let Some(period) = budget.period else {
        // Every period-budgeted dispatch clears its window before returning
        // to the executor. An unthrottled dispatch therefore inherits the
        // already-clear state and need not dirty three per-CPU atomics twice
        // per context switch.
        return;
    };
    let borrow_available = if period.exhaustion == ExhaustionPolicy::IdleBorrow {
        period
            .max_borrow_cycles
            .saturating_sub(view.borrowed_cycles)
    } else {
        0
    };
    let soft_end = started.saturating_add(view.remaining_cycles);
    let hard_end = soft_end
        .saturating_add(borrow_available)
        .min(view.replenish_at_cycles.unwrap_or(u64::MAX));
    CURRENT_BUDGET_SOFT_END[cpu].store(soft_end, Ordering::Release);
    CURRENT_BUDGET_HARD_END[cpu].store(hard_end, Ordering::Release);
    arm_scheduler_deadline(soft_end.min(hard_end));
    CURRENT_BUDGET_BORROWING[cpu].store(
        view.eligibility == BudgetEligibility::Borrowable,
        Ordering::Release,
    );
}

fn publish_user_rt_window(cpu: usize, started: u64, view: BudgetView) {
    let end = started
        .saturating_add(view.remaining_cycles)
        .min(view.replenish_at_cycles.unwrap_or(u64::MAX));
    let native = CURRENT_BUDGET_HARD_END[cpu].load(Ordering::Acquire);
    let end = if native == 0 { end } else { end.min(native) };
    CURRENT_BUDGET_SOFT_END[cpu].store(end, Ordering::Release);
    CURRENT_BUDGET_HARD_END[cpu].store(end, Ordering::Release);
    arm_scheduler_deadline(end);
}

fn clear_budget_window(cpu: usize) -> bool {
    CURRENT_BUDGET_SOFT_END[cpu].store(0, Ordering::Release);
    CURRENT_BUDGET_HARD_END[cpu].store(0, Ordering::Release);
    CURRENT_BUDGET_BORROWING[cpu].swap(false, Ordering::AcqRel)
}

/// Timer-trap decision for a currently running stackful task. A strict budget
/// forces a switch at its soft boundary. Idle-borrow work keeps the current
/// continuation running—with no idle-thread round trip—until regular work
/// appears or its bounded hard limit is reached.
pub(crate) fn tick_preemption_required(current: u64, now: u64, slice_expired: bool) -> bool {
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    // An evicted task leaves whether or not another waits here.
    if user_policy::request_pending(cpu) || core_sched::must_leave(cpu) {
        return true;
    }
    let soft_end = CURRENT_BUDGET_SOFT_END[cpu].load(Ordering::Acquire);
    let hard_end = CURRENT_BUDGET_HARD_END[cpu].load(Ordering::Acquire);
    if hard_end != 0 && now >= hard_end {
        return true;
    }
    if soft_end != 0 && now >= soft_end {
        if has_other_runnable_work(current) {
            return true;
        }
        CURRENT_BUDGET_BORROWING[cpu].store(true, Ordering::Release);
        return false;
    }
    slice_expired && has_other_runnable_work(current)
}

/// Resolve the address space of the currently-polling task. This
/// is the syscall-side companion to `address_space_of` that works
/// during a poll body (when the slot has been popped from the
/// run-queue and is no longer findable by id). Returns `None`
/// when the active task is kernel-only (no AS) or the executor
/// isn't currently polling.
/// Mark the task that owns `waker` as an idle worker (or not) — call it
/// before returning `Pending` to park idle, and with `false` once woken.
/// A CPU whose only parked tasks are idle workers counts as empty for
/// [`run_until_empty`]. No effect for a waker that is not a task's.
pub fn set_idle_worker(waker: &Waker, idle: bool) {
    if let Some(cell) = scheduler_wake_cell(waker) {
        cell.idle_worker.store(idle, Ordering::Release);
    }
}

pub fn current_address_space() -> Option<Arc<AddressSpace>> {
    active_user_as_slot().lock().clone()
}

/// [`current_address_space`] for NMI context: `None` as well when this CPU's
/// slot lock is held, possibly by the code the NMI interrupted. The slot is
/// per-CPU and only this CPU replaces it, so the reference taken here is
/// never the last one and its drop frees nothing.
pub fn try_current_address_space() -> Option<Arc<AddressSpace>> {
    active_user_as_slot().slot.try_lock()?.clone()
}

/// A task's wake state, shared between its scheduler-owned slot and every
/// `Waker` it has handed out. `flag` is the "needs-repoll" bit; `cpu` is
/// the CPU whose runnable queue, parked map, or in-flight poll owns the slot —
/// the reschedule-IPI target so a cross-core wake un-halts an idle owner
/// immediately instead of leaving it to wake at its next timer tick.
pub(crate) struct WakeCell {
    /// [`WakeRef`] strong count. The cell allocation lives in
    /// the TCB arena (see [`WakeRef::new`]), never in the
    /// spawning domain's slab.
    /// `ManuallyDrop`: the counts outlive the payload drop at
    /// strong-zero (weak handles still read them), exactly as
    /// `Arc`'s counts sit outside the payload.
    strong: core::mem::ManuallyDrop<AtomicUsize>,
    /// [`WakeWeak`] count, including the implicit weak held by
    /// all strong references (the `Arc` shape).
    weak: core::mem::ManuallyDrop<AtomicUsize>,
    /// Advisory provider wake reason, consumed when a dispatch begins.
    blocking_wake: AtomicBool,
    flag: AtomicBool,
    cpu: AtomicU32,
    /// Packed `(parked slot index, cpu)`, or NOT_PARKED while runnable/running.
    /// SeqCst publication plus the post-insert flag recheck pairs with the
    /// waker's flag swap followed by token load: both sides cannot miss.
    parked_location: AtomicUsize,
    /// One intrusive activation node per task, pinned by an inbox-owned Arc
    /// while queued. Producers may modify wake_next only after claiming
    /// activation_queued; the consumer reads next before releasing that claim.
    activation_queued: AtomicBool,
    wake_next: AtomicPtr<WakeCell>,
    /// Which public inbox list this node is on: [`ParkedWakeHead::stamp`] of
    /// the list at the moment it was linked, or 0. Written under that list's
    /// gate when the node is linked and when it is unlinked. A detach does not
    /// touch the nodes; it moves the list's generation on, so every detached
    /// node's stamp stops matching. Read under a list's gate, it says whether
    /// the node is on that list without walking it.
    wake_list: AtomicU64,
    /// The owning task's id, so the raw waker can name it as its CPU's
    /// wake-next buddy (see [`record_wake_next`]). Immutable after creation.
    task: u64,
    /// Instrument (boot flag `wake_race`): the cycle a wake flipped `flag`
    /// false→true, and the value of `HALT_GEN[home]` at that instant. Read at
    /// dispatch to measure wake→run latency and whether a HLT intervened (a
    /// lost-wakeup) vs the task merely waiting extra passes (pure ordering).
    /// Zero when never externally woken. The halt-generation half is off-path
    /// unless `wake_race` is set; the cycle half is the wake-arrival stamp
    /// that feeds `sched_info` run delay — every false→true transition
    /// stamps it, a task that stops running while runnable restamps it
    /// (`stamp_depart`), and a dispatch consumes it exactly once via
    /// `take_wake_stamp` (`wake_race_dispatch` on the executor path,
    /// `stackful::stamp_slice_start` on the stackful paths).
    wake_cyc: AtomicU64,
    wake_halt_gen: AtomicU64,
    /// Stable stackful continuation, published after slot construction and
    /// cleared synchronously before the adapter is retired through RCU.
    stackful: AtomicPtr<stackful::KernelTask>,
    /// This task satisfies the deliberately narrow direct-handoff contract:
    /// built-in default class, no capability/budget gate, and stackful state.
    direct_eligible: AtomicBool,
    user_rt: AtomicBool,
    /// Published `sched_priority` (1..=99) while `user_rt` holds, 0
    /// otherwise. Written by `user_policy` wherever it publishes
    /// `user_rt`, so the raw-waker path can place an RT wake without
    /// taking the home queue lock to find the slot's spec.
    rt_priority: core::sync::atomic::AtomicI8,
    /// How big a CPU a deadline task needs
    /// ([`DeadlineParams::needed_capacity`]) and at least 1, 0 for every other
    /// task. Written with `rt_priority`, for the same reader.
    dl_capacity: AtomicU32,
    /// A wake left the task on its CPU without asking [`energy`] for a better
    /// one: with interrupts masked, or because it could not be moved from there.
    /// Its activation asks ([`energy_enqueue_target`]).
    unplaced: AtomicBool,
    /// Excludes executor dispatch/work stealing while another task is directly
    /// running this continuation. Protected by the home run-queue lock when it
    /// transitions false->true; cleared before control returns to the executor.
    direct_claimed: AtomicBool,
    /// Runtime accumulated while this resident slot ran through a direct
    /// handoff. Queue projections include it until dispatch or migration folds it.
    direct_runtime_cycles: AtomicU64,
    /// The task blocked since it was last placed against its CPU's
    /// virtual-time floor ([`TaskSlot::place_after_sleep`]). Set where a block
    /// is known: when the slot parks, when the task blocks as the root of a
    /// direct handoff, whose slot stays off every queue, and when a direct
    /// target blocks, whose slot may stay in `READY`.
    slept: AtomicBool,
    /// What the boost policy knows about the task. Kept up only on the CPUs
    /// that have the policy.
    boost: boost::TaskBoost,
    /// The address space the task runs on next (Linux `task_struct::mm`):
    /// the only record of it, whichever path switches to the task. Empty
    /// while the task runs and for a kernel task.
    mm: task_mm::TaskMm,
    /// Most recent cycle at which this task returned from execution. Idle
    /// balancing uses it as Linux's `se.exec_start`-shaped cache-hot signal;
    /// zero means the task has never run and remains freely placeable.
    last_run_cycles: AtomicU64,
    /// How often idle CPUs of other last-level caches were kept from the task,
    /// and when last ([`cache_aware::Pull::refuses`]); zero for never. A dispatch
    /// leaves it alone.
    cache_held: AtomicU64,
    /// Whom the task wakes synchronously, how often it changes partners, and
    /// whether it sleeps right after.
    wakee_flips: wake_affine::WakeeFlips,
    /// One-shot CPU on which the running task asked to go on
    /// (`stackful::migrate_current`), or [`NO_EXEC_CPU`]. The executor serves
    /// it when it requeues the task ([`take_exec_request`]).
    exec_cpu: AtomicU32,
    /// One-shot CPU a [`wake_on`] asked the woken task to run on, or
    /// [`NO_WAKE_CPU`]. Consumed by the task's next runnable [`enqueue_on`].
    wake_cpu: AtomicU32,
    /// The task is an idle worker waiting for work (a workqueue worker
    /// parked on its pool's idle list, Linux `WORKER_IDLE`). Set by the task
    /// itself before it parks, cleared when it runs again, so it is stable
    /// while parked. A parked idle worker is not work: `run_until_empty`
    /// treats a CPU whose only parked tasks are idle workers as empty.
    idle_worker: AtomicBool,
    /// The task stopped on its way to user mode, or before its first step, so it
    /// holds nothing of the kernel's: `cpu.max` may keep it waiting
    /// (`throttle_cfs_rq_work`). Set right before such a stop
    /// (`stackful::stops_at_user`) and cleared when the task goes on.
    at_user: AtomicBool,
    /// Linux `task_struct::core_cookie` (`core_sched`): zero for none. Written
    /// by `user_policy`, which owns the cookie itself.
    core_cookie: AtomicU64,
    /// The task was refused its core at this epoch of its CPU
    /// ([`core_sched::holds_back`]).
    core_epoch: AtomicU64,
    /// Cycles that siblings were forced idle while the task ran (Linux
    /// `core_forceidle_sum`).
    core_forced_idle: AtomicU64,
    /// The task's utime/stime (`cputime`). Shared with `UserControl` for a
    /// user task so the process layer reads it without a queue scan. `None`
    /// only for a `block_on` bridge cell, which is never dispatched.
    pub(crate) cputime: Option<TcbArc<cputime::TaskCputime>>,
}

/// Strong handle to a [`WakeCell`]: the `Arc<WakeCell>`
/// replacement. `TcbArc` cannot serve here — the raw-waker
/// vtable, the parked-wake inbox, and the urgent-wake hint all
/// manipulate the reference through the bare `*const WakeCell`
/// (increment / decrement / from-raw), which `TcbArc` does not
/// expose. So the cell carries its own counts and its storage
/// is a `TcbBox` allocation in the TCB arena: a domain-spawned
/// task's wake cell is never keyed to the spawner, and FRAME /
/// IRQ wakers touch arena storage from any scope.
///
/// A retired cell's storage is recycled through a free list
/// (bounded by the live-cell high-water mark) rather than
/// returned to the arena, because the final weak drop has no
/// `TcbBox` handle left to free through — the same reason the
/// arena provider itself recycles blocks internally. Clone and
/// drop are allocation-free; only the final weak drop takes
/// the free-list lock, briefly, with IRQs masked by the lock
/// itself, and never while a payload destructor runs.
pub(crate) struct WakeRef {
    ptr: core::ptr::NonNull<WakeCell>,
}

/// Weak handle to a [`WakeCell`] (the `Weak<WakeCell>`
/// replacement): upgrade fails once the last strong reference
/// has dropped the payload.
pub(crate) struct WakeWeak {
    /// `None` is the dead weak (`Weak::new`): never upgrades,
    /// allocates nothing.
    ptr: Option<core::ptr::NonNull<WakeCell>>,
}

// SAFETY: `WakeCell` is shared exactly as it was under `Arc`
// (atomics + locked/atomically-published fields); the counts
// make the payload lifetime sound across CPUs.
unsafe impl Send for WakeRef {}
// SAFETY: as above.
unsafe impl Sync for WakeRef {}
// SAFETY: as above.
unsafe impl Send for WakeWeak {}
// SAFETY: as above.
unsafe impl Sync for WakeWeak {}

/// Retired `WakeCell` storage, singly linked through the first
/// word of each cell. 0 = empty.
static WAKE_CELL_FREE: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);

fn wake_cell_recycle(ptr: *mut WakeCell) {
    let mut head = WAKE_CELL_FREE.lock();
    // SAFETY: the payload is dropped and no strong or weak
    // reference remains, so the storage is ours to link.
    unsafe { ptr.cast::<usize>().write(*head) };
    *head = ptr as usize;
}

impl WakeRef {
    fn new(cell: WakeCell) -> Self {
        let ptr = {
            let mut head = WAKE_CELL_FREE.lock();
            if *head == 0 {
                None
            } else {
                let ptr = *head as *mut WakeCell;
                // SAFETY: free-list storage written by
                // `wake_cell_recycle`.
                *head = unsafe { ptr.cast::<usize>().read() };
                Some(ptr)
            }
        };
        let ptr = match ptr {
            Some(ptr) => ptr,
            None => {
                let mut boxed = TcbBox::new(cell);
                let ptr = &mut *boxed as *mut WakeCell;
                core::mem::forget(boxed);
                return Self {
                    // SAFETY: fresh arena allocation.
                    ptr: unsafe { core::ptr::NonNull::new_unchecked(ptr) },
                };
            }
        };
        // SAFETY: recycled storage holds no live value.
        unsafe { ptr.write(cell) };
        Self {
            // SAFETY: recycled arena allocation, non-null.
            ptr: unsafe { core::ptr::NonNull::new_unchecked(ptr) },
        }
    }

    pub(crate) fn as_ptr(&self) -> *const WakeCell {
        self.ptr.as_ptr()
    }

    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        self.ptr == other.ptr
    }

    pub(crate) fn strong_count(&self) -> usize {
        // SAFETY: a strong reference keeps the payload live.
        unsafe { self.ptr.as_ref() }.strong.load(Ordering::Acquire)
    }

    pub(crate) fn downgrade(&self) -> WakeWeak {
        // SAFETY: as above.
        unsafe { self.ptr.as_ref() }
            .weak
            .fetch_add(1, Ordering::Relaxed);
        WakeWeak {
            ptr: Some(self.ptr),
        }
    }

    pub(crate) fn into_raw(this: Self) -> *const WakeCell {
        let ptr = this.ptr.as_ptr();
        core::mem::forget(this);
        ptr
    }

    /// # Safety
    /// `ptr` came from [`WakeRef::into_raw`] (or an increment
    /// paired with this reconstruction) and that reference is
    /// still owned by the caller.
    pub(crate) unsafe fn from_raw(ptr: *const WakeCell) -> Self {
        Self {
            // SAFETY: caller contract; a live cell is non-null.
            ptr: unsafe { core::ptr::NonNull::new_unchecked(ptr.cast_mut()) },
        }
    }

    /// # Safety
    /// `ptr` names a live cell (some strong reference exists);
    /// the new reference must be consumed by a matching
    /// `from_raw` drop or `decrement_strong_count`.
    pub(crate) unsafe fn increment_strong_count(ptr: *const WakeCell) {
        // SAFETY: caller contract.
        let old = unsafe { (*ptr).strong.fetch_add(1, Ordering::Relaxed) };
        assert!(old < usize::MAX / 2, "WakeCell refcount overflow");
    }

    /// # Safety
    /// One strong reference for `ptr` is owned by the caller
    /// and is consumed by this call.
    pub(crate) unsafe fn decrement_strong_count(ptr: *const WakeCell) {
        // SAFETY: caller contract; reconstructing and dropping
        // consumes exactly that reference.
        drop(unsafe { Self::from_raw(ptr) });
    }
}

impl Clone for WakeRef {
    fn clone(&self) -> Self {
        // SAFETY: `self` is a live strong reference.
        unsafe { Self::increment_strong_count(self.ptr.as_ptr()) };
        Self { ptr: self.ptr }
    }
}

impl core::ops::Deref for WakeRef {
    type Target = WakeCell;
    fn deref(&self) -> &WakeCell {
        // SAFETY: a strong reference keeps the payload live.
        unsafe { self.ptr.as_ref() }
    }
}

impl core::fmt::Debug for WakeRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakeRef")
            .field("task", &self.task)
            .finish_non_exhaustive()
    }
}

impl Drop for WakeRef {
    fn drop(&mut self) {
        // SAFETY: this handle owns one strong reference.
        let cell = unsafe { self.ptr.as_ref() };
        if cell.strong.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Last strong reference: drop the payload in place.
            // No free-list lock is held here, so a destructor
            // that drops another cell's waker cannot deadlock
            // against the recycle below.
            // SAFETY: strong count reached zero exactly once.
            unsafe { core::ptr::drop_in_place(self.ptr.as_ptr()) };
            // Release the implicit weak.
            WakeWeak {
                ptr: Some(self.ptr),
            }
            .drop_weak();
        }
    }
}

impl WakeWeak {
    pub(crate) fn new() -> Self {
        Self { ptr: None }
    }

    pub(crate) fn upgrade(&self) -> Option<WakeRef> {
        let ptr = self.ptr?;
        // SAFETY: a weak reference keeps the storage (not the
        // payload) live, so the counts are readable.
        let cell = unsafe { ptr.as_ref() };
        let mut cur = cell.strong.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return None;
            }
            match cell.strong.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(WakeRef { ptr }),
                Err(next) => cur = next,
            }
        }
    }

    fn drop_weak(self) {
        if let Some(ptr) = self.ptr {
            // SAFETY: this handle owns one weak reference; the
            // storage outlives the count read.
            let cell = unsafe { ptr.as_ref() };
            if cell.weak.fetch_sub(1, Ordering::AcqRel) == 1 {
                wake_cell_recycle(ptr.as_ptr());
            }
        }
        core::mem::forget(self);
    }
}

impl Clone for WakeWeak {
    fn clone(&self) -> Self {
        if let Some(ptr) = self.ptr {
            // SAFETY: a weak reference keeps the storage live.
            unsafe { ptr.as_ref() }.weak.fetch_add(1, Ordering::Relaxed);
        }
        Self { ptr: self.ptr }
    }
}

impl core::fmt::Debug for WakeWeak {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakeWeak").finish_non_exhaustive()
    }
}

impl Drop for WakeWeak {
    fn drop(&mut self) {
        if let Some(ptr) = self.ptr.take() {
            // SAFETY: this handle owns one weak reference.
            let cell = unsafe { ptr.as_ref() };
            if cell.weak.fetch_sub(1, Ordering::AcqRel) == 1 {
                wake_cell_recycle(ptr.as_ptr());
            }
        }
    }
}

impl WakeCell {
    #[inline]
    fn executor_runnable(&self) -> bool {
        self.flag.load(Ordering::Acquire) && !self.direct_claimed.load(Ordering::Acquire)
    }

    /// Take the pending wake-arrival stamp (TSC cycles), if any, clearing
    /// it so the wake→dispatch wait is charged exactly once. Zero means no
    /// wake is outstanding for this cell: either it was already consumed
    /// by a dispatch, or the task became runnable without a wake (e.g. a
    /// fresh spawn is stamped at creation instead). The two dispatch-side
    /// consumers — `wake_race_dispatch` (executor poll loop) and
    /// `stackful::stamp_slice_start` (direct handoff, poll entry,
    /// preempt/yield resume) — both take through here, so whichever runs
    /// first for a given wake owns the feed and the other sees zero.
    #[inline]
    pub(crate) fn take_wake_stamp(&self) -> u64 {
        let stamp = self.wake_cyc.swap(0, Ordering::Relaxed);
        if stamp != 0 {
            self.boost.end_sleep(stamp);
        }
        stamp
    }

    /// Publish a wake: set the runnable bit, and return whether it was set
    /// already. A dispatch takes the stamp as soon as it has seen the bit, and
    /// on another CPU that can be before this returns, so the start of the
    /// wait is written first (Linux stamps in `enqueue_task`, under the
    /// run-queue lock the pick needs). A stamp written after the bit could
    /// land after that dispatch: the wait it starts is over, and the task's
    /// next one, however long after, would be charged from it.
    ///
    /// Wakers that race may both stamp; one of them sets the bit, and it
    /// stamped before it did. A stamp can be lost only to a dispatch between
    /// the two steps, and then the wait counts as none.
    #[inline]
    pub(crate) fn publish_wake(&self, order: Ordering) -> bool {
        if !self.flag.load(Ordering::Relaxed) {
            wake_race_stamp(self);
        }
        self.flag.swap(true, order)
    }

    /// Count a sleep that a wake has ended as the task is queued, so that the
    /// pick knows. The stamp of the wake stays for the dispatch, which counts
    /// the sleep of a direct target whose slot never left the queue.
    #[inline]
    fn count_sleep(&self) {
        let woken = self.wake_cyc.load(Ordering::Relaxed);
        if woken != 0 {
            self.boost.end_sleep(woken);
        }
    }

    /// The task stops running here. If it is still runnable its wait for a
    /// CPU starts now (Linux `sched_info_depart`), whatever an earlier wake
    /// stamped: a wake that found it running, such as a signal raised by its
    /// own timer, started no wait. A wake after this stamps for itself.
    #[inline]
    pub(crate) fn stamp_depart(&self) {
        let runnable = self.flag.load(Ordering::Acquire);
        let now = narf_time::now_cycles();
        if runnable {
            self.wake_cyc.store(now, Ordering::Relaxed);
        } else {
            self.wakee_flips.note_sleep(now);
        }
        self.boost.depart(now);
        if let Some(cputime) = self.cputime.as_ref() {
            cputime.note_depart(runnable, now);
        }
    }

    /// An executor poll of the task returned at cycle `end`. A stackful task
    /// stamped its own departure where it switched out, which for the root of
    /// a direct handoff was before the target ran; a stackless one ran on the
    /// executor's stack until now.
    #[inline]
    fn note_poll_end(&self, end: u64) {
        self.last_run_cycles.store(end, Ordering::Release);
        if self.stackful.load(Ordering::Acquire).is_null() {
            self.stamp_depart();
        }
    }
}

pub(crate) struct DirectHandoffTarget {
    pub task: *mut stackful::KernelTask,
    pub id: u64,
    pub cell: WakeRef,
    pub sched: policy::CurrentTask,
    /// Why the pick chose this slot. A wake dispatch is charged to the policy
    /// when the run ends, as the executor charges the one it grants.
    pub reason: policy::DispatchReason,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn direct_handoff_slot_eligible(slot: &TaskSlot, destination: CpuId) -> bool {
    user_policy::up_to_date(slot)
        && slot.awake.executor_runnable()
        && slot.spec.affinity.allowed.contains(destination)
        && slot.spec.class == SchedClass::Default
        && slot.spec.priority == Priority::NORMAL
        && slot.spec.cgroup.runs_as_default()
        && slot.spec.budget == ResourceBudget::unthrottled()
        && slot.spec.budget_cap.is_none()
        && slot.donation.is_none()
}

#[inline]
pub(crate) fn direct_handoff_is_local(home: usize, destination: usize) -> bool {
    home == destination
}

/// Whether a synchronous wake on `current` may bring over a wakee that last ran
/// on `source`: Linux `select_task_rq_fair`, which wants a wake affine unless
/// `wake_wide` says otherwise, and `wake_affine_idle` with `WF_SYNC`, which
/// picks the waking CPU when `rq->nr_running == 1`.
fn sync_wake_affine_wanted(source: usize, current: usize, wakee: &WakeCell) -> bool {
    wakee.direct_eligible.load(Ordering::Acquire)
        && cpu_schedulable(current)
        // The one running task is the waker, which is about to sleep. From an
        // interrupt of an idle CPU there is none, and a CPU that takes many
        // interrupts would collect the tasks they wake.
        && cpu_running_task(CpuId(current as u32))
        // NARF takes the running task off READY, so any published runnable
        // peer is a second task. Decline before taking the remote queue locks:
        // a batch of synchronous wakes must not migrate every sleeping
        // endpoint onto one writer CPU.
        && sync_wake_affine_has_local_capacity(
            RUNNABLE_STATE[current].peer.load(Ordering::Acquire),
        )
        // Linux asks `find_energy_efficient_cpu` before it thinks of affinity.
        && !energy::in_charge()
        // An isolated CPU is in no scheduling domain with the other one, and
        // the domains that hold far nodes together take no affine wakes.
        && !isolation::is_isolated(current)
        && !isolation::is_isolated(source)
        && topology::current().wake_affine_spans(source, current)
        && !wake_affine::current_wakes_wide(current, wakee)
        && wakee_fits_cpu(current, wakee)
}

/// What `wakee`, a fair task, needs of a CPU.
fn wakee_need(wakee: &WakeCell) -> cpu_capacity::Need {
    let cputime = wakee.cputime.as_deref();
    cputime.map_or(cpu_capacity::Need::unclamped(0), TaskCputime::need)
}

/// Linux `task_fits_cpu`: on CPUs of unequal capacity, whether `cpu` is big
/// enough for what `wakee` used of late and for its clamps. A deadline task goes
/// by its reservation, and a realtime task by the least that it asks for.
#[inline]
fn wakee_fits_cpu(cpu: usize, wakee: &WakeCell) -> bool {
    let topology = topology::current();
    if !topology.asym_capacity() {
        return true;
    }
    if wakee.user_rt.load(Ordering::Acquire) {
        return fits_strict_task(topology, cpu, wakee);
    }
    let capacity = cpu_capacity::capacity_of(cpu, narf_time::now_cycles());
    topology.fits(cpu, &wakee_need(wakee), capacity) == uclamp::Fit::Yes
}

/// Linux `asym_fits_cpu`: [`wakee_fits_cpu`] for a `cpu` that is idle. On CPUs of
/// unequal capacity its core has to be idle too, for a busy thread beside it
/// takes some of what it has.
#[inline]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wakee_fits_idle_cpu(cpu: usize, wakee: &WakeCell) -> bool {
    let topology = topology::current();
    (!topology.asym_capacity() || topology.is_core_idle(cpu, &cpu_sibling_idle))
        && wakee_fits_cpu(cpu, wakee)
}

/// Whether `cpu` is big enough for `wakee`, a realtime or deadline task (Linux
/// `rt_task_fits_capacity`, `dl_task_fits_capacity`).
fn fits_strict_task(topology: &topology::SchedTopology, cpu: usize, wakee: &WakeCell) -> bool {
    match wakee.dl_capacity.load(Ordering::Acquire) {
        0 => topology.fits_realtime_task(cpu, uclamp::realtime_capacity(wakee)),
        needed => topology.fits_deadline_task(cpu, needed),
    }
}

/// [`SchedTopology::select_idle_capacity`] from `start` on, for `wakee`, which
/// needs `need`. A CPU whose core runs another cookie than the wakee's is not
/// idle for it. Linux asks that (`sched_cpu_cookie_match`) only on equal CPUs,
/// in `__select_idle_cpu`, and here the wakee would wait on a CPU that is forced
/// idle.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn select_idle_by_capacity(
    start: usize,
    wakee: &WakeCell,
    need: cpu_capacity::Need,
    idle: &dyn Fn(usize) -> bool,
) -> Option<usize> {
    let now = narf_time::now_cycles();
    let allowed = task_affinity(TaskId(wakee.task));
    let cookie = wakee.core_cookie.load(Ordering::Relaxed);
    let idle = |cpu: usize| idle(cpu) && core_sched::accepts(cpu).admits(cookie);
    let usable = |cpu: usize| {
        cpu_schedulable(cpu)
            && !isolation::is_isolated(cpu)
            && allowed.is_none_or(|set| set.contains(CpuId(cpu as u32)))
    };
    topology::current().select_idle_capacity(
        start,
        &cpu_capacity::CapacityScan {
            need,
            usable: &usable,
            idle: &idle,
            sibling_idle: &cpu_sibling_idle,
            capacity_of: &|cpu| cpu_capacity::capacity_of(cpu, now),
        },
    )
}

/// Linux `select_idle_sibling` for a synchronous wake that is affine: the
/// wakee's own CPU `source` if it is idle and shares a cache with the waker's
/// CPU `current`, else an idle CPU that does. `None` if there is none, and the
/// wakee then queues behind its waker. On CPUs of unequal capacity its own CPU
/// has to be big enough, on an idle core, and the other one is
/// `select_idle_capacity`'s.
// Out of line: several CPU masks, which no other wake should reserve.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn sync_wake_idle_cpu(source: usize, current: usize, wakee: &WakeCell) -> Option<u32> {
    let topology = topology::current();
    // Linux `__select_idle_cpu` asks `sched_cpu_cookie_match` as well.
    let cookie = wakee.core_cookie.load(Ordering::Relaxed);
    let fits = |cpu: usize| core_sched::accepts(cpu).admits(cookie);
    let source_idle = (cpu_available_idle(source) || waker_cpu_idle(source))
        && topology.llc_peers(current).contains(source)
        && wakee_fits_idle_cpu(source, wakee)
        && fits(source);
    if source_idle && (!topology.cluster_active() || topology.share_resources(source, current)) {
        return Some(source as u32);
    }
    if topology.asym_capacity() {
        return select_idle_by_capacity(current, wakee, wakee_need(wakee), &cpu_available_idle)
            .map(|cpu| cpu as u32);
    }
    let allowed_set = task_affinity(TaskId(wakee.task));
    let allowed = |cpu: CpuId| {
        allowed_set.is_none_or(|set| set.contains(cpu)) && !isolation::is_isolated(cpu.0 as usize)
    };
    let is_online = |cpu: CpuId| cpu_schedulable(cpu.0 as usize);
    let is_idle = |cpu: CpuId| cpu_available_idle(cpu.0 as usize) && fits(cpu.0 as usize);
    topology
        .select_idle_in_cache(
            CpuId(source as u32),
            CpuId(current as u32),
            &is_online,
            &is_idle,
            &allowed,
        )
        .map(|cpu| cpu.0)
        // An idle CPU of its own in another cluster is the next best (`prev_aff`).
        .or(source_idle.then_some(source as u32))
}

/// Linux `WF_SYNC` wake affinity for an exact sleeping partner: it moves to
/// the waker's side, either to an idle CPU of the waker's cache or to the
/// waker's CPU, which is about to be free. Returns the CPU it moved to, or
/// `None` when the wake is an ordinary one.
///
/// Linux takes the waker's CPU only when no CPU of its cache is idle
/// (`wake_affine` chooses the target, `select_idle_sibling` the CPU). Here it
/// also takes it when the waker is about to block and switches to the wakee
/// directly ([`wake_affine::current_hands_over`]), with no IPI and no idle
/// exit.
///
/// With interrupts masked no idle CPU is looked for, as in
/// [`wake_place_and_kick`], and the waker's CPU is all that is left.
///
/// The two moves take cross-CPU locks without blocking: if the source policy or
/// run queue is busy, ownership stays unchanged.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn try_sync_wake_affine(home: u32, cell: *const WakeCell) -> Option<u32> {
    let source = home as usize;
    let current = narf_lib::percpu::current_cpu();
    if cell.is_null()
        || source >= READY.len()
        || current >= READY.len()
        || source == current
        // SAFETY: the wake path's live Waker pins cell through this call.
        || !sync_wake_affine_wanted(source, current, unsafe { &*cell })
        || !policy::direct_handoff_allowed(CpuId(current as u32))
    {
        return None;
    }
    if STEAL_ENABLED.load(Ordering::Acquire)
        && narf_arch::interrupts_enabled()
        && !wake_affine::current_hands_over(class_fifo_uniform(current))
    {
        // SAFETY: the wake path's live Waker pins cell through this call.
        if let Some(idle) = sync_wake_idle_cpu(source, current, unsafe { &*cell }) {
            // An idle CPU of its own keeps the wakee: an ordinary wake.
            if idle == home || !try_migrate_wakee_to(home, idle, cell) {
                return None;
            }
            note_wake_placement(WakePlacement::Moved);
            schedstat::note_ttwu_move(home, idle, false);
            return Some(idle);
        }
    }
    if !try_bring_wakee(home, current, cell) {
        return None;
    }
    schedstat::note_ttwu_move(home, current as u32, true);
    Some(current as u32)
}

/// Move the sleeping wakee `cell` from `home` to `current`, the waker's CPU, if
/// it may be switched to directly there. A successful move uses the ordinary
/// migration enqueue path, including policy events and affinity/lifecycle
/// validation, and an idle CPU that this enqueue kicks may take the wakee over
/// from a waker that goes on running.
// Out of line: moves a 688-byte `TaskSlot` through `Option` layers, and
// inlined into the raw-waker path it made every wake reserve that frame.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn try_bring_wakee(home: u32, current: usize, cell: *const WakeCell) -> bool {
    let source = home as usize;
    let slot = policy::try_with_scheduler(CpuId(home), |scheduler| {
        if !policy::policy_allows_direct_handoff(scheduler) {
            return None;
        }
        let ready_slot = {
            let mut ready = READY[source].try_lock()?;
            let queue = ready.as_mut()?;
            let position = queue.iter().position(|slot| {
                core::ptr::eq(slot.awake.as_ptr(), cell)
                    && direct_handoff_slot_eligible(slot, CpuId(current as u32))
                    && core_sched::may_switch_to(
                        current,
                        slot.awake.core_cookie.load(Ordering::Relaxed),
                    )
            });
            position.and_then(|position| queue.remove(position))
        };
        if let Some(slot) = ready_slot {
            if let Some(scheduler) =
                scheduler.filter(|policy| policy::observes_queue_events(*policy))
            {
                scheduler.on_task_queue_event(
                    CpuId(home),
                    policy::TaskQueueEvent::Dequeued {
                        task: policy::TaskMeta::from_slot(&slot),
                        reason: policy::TaskDequeueReason::Migrated,
                    },
                );
            }
            return Some(slot);
        }
        let mut parked = PARKED[source].try_lock()?;
        let slots = parked.as_mut()?;
        // SAFETY: the wake path's live Waker pins cell through this call.
        let (index, entry) = slots.for_cell(source, unsafe { &*cell })?;
        let cookie = entry.slot.awake.core_cookie.load(Ordering::Relaxed);
        if !direct_handoff_slot_eligible(&entry.slot, CpuId(current as u32))
            || !core_sched::may_switch_to(current, cookie)
        {
            return None;
        }
        let id = entry.slot.id;
        let slot = slots.take(index, id)?.slot;
        unlink_parked_wake(source, &slot.awake);
        Some(slot)
    });
    let Some(Some(slot)) = slot else {
        return false;
    };
    enqueue_on(current, slot, policy::TaskEnqueueReason::Migrated);
    true
}

#[inline]
fn sync_wake_affine_has_local_capacity(runnable_peer: bool) -> bool {
    !runnable_peer
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn claim_direct_handoff_slot(cpu: usize, slot: &mut TaskSlot) -> Option<DirectHandoffTarget> {
    if !slot.awake.direct_eligible.load(Ordering::Acquire)
        || !direct_handoff_slot_eligible(slot, CpuId(cpu as u32))
        // One of another cookie needs the consent of the core.
        || !core_sched::may_switch_to(cpu, slot.awake.core_cookie.load(Ordering::Relaxed))
    {
        return None;
    }
    let task = slot.awake.stackful.load(Ordering::Acquire);
    if task.is_null() {
        return None;
    }
    // The home queue lock excludes every executor removal/steal of this slot.
    // Publish the claim before consuming the wake bit so all later scans skip
    // it even if another wake races the direct continuation.
    slot.awake.direct_claimed.store(true, Ordering::Release);
    slot.awake.flag.store(false, Ordering::Release);
    slot.awake.blocking_wake.store(false, Ordering::Release);
    slot.awake.at_user.store(false, Ordering::Release);
    // The run about to start is a dispatch without the executor.
    slot.settle_for_dispatch(cpu);
    let vruntime = slot.sched_vruntime();
    Some(DirectHandoffTarget {
        task,
        id: slot.awake.task,
        cell: slot.awake.clone(),
        sched: policy::CurrentTask {
            id: slot.id,
            class: slot.spec.class,
            priority: slot.spec.priority,
            batch: slot.spec.class == SchedClass::Batch || user_policy::is_batch(slot),
            vruntime,
            vdeadline: vruntime.saturating_add(eevdf::calc_delta_fair(
                user_policy::request_slice_cycles(slot),
                slot.sched_weight(),
            )),
            cgroup: slot.spec.cgroup,
            boost_level: boost::level(slot),
        },
        reason: policy::DispatchReason::Policy,
    })
}

/// Select and claim the first eligible local `sched_yield` peer under one
/// authoritative run-queue lock. Exact synchronous-wake publications are
/// consumed before this fallback is attempted.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn claim_direct_yield_target(cpu: usize, current: u64) -> Option<DirectHandoffTarget> {
    if cpu >= READY.len()
        || current == TaskId::NONE.raw()
        || !class_fifo_uniform(cpu)
        || !policy::direct_handoff_allowed(CpuId(cpu as u32))
    {
        return None;
    }
    let mut ready = READY[cpu].lock();
    let queue = ready.as_mut()?;
    if boost::wants_pick(cpu, queue) {
        return None;
    }
    let slot = queue.iter_mut().find(|slot| {
        slot.awake.task != current
            && slot.awake.direct_eligible.load(Ordering::Acquire)
            && direct_handoff_slot_eligible(slot, CpuId(cpu as u32))
    })?;
    claim_direct_handoff_slot(cpu, slot)
}

/// The lock-free conditions of [`claim_direct_block_target`]: `cpu`'s shape
/// is uniform, and nothing is published that the executor's pick would act on
/// first (a reschedule request, a scheduling-policy update, an exact wake or
/// a buddy).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn direct_block_pick_open(cpu: usize) -> bool {
    class_fifo_uniform(cpu)
        && !need_resched_pending(cpu)
        && !user_policy::request_pending(cpu)
        && URGENT_WAKE[cpu].task.load(Ordering::Acquire) == 0
        && WAKE_NEXT[cpu].load(Ordering::Acquire) == 0
}

/// Fold the wakes staged for `cpu` into `READY[cpu]` on the stack of a task
/// that is about to block there, so that its pick of a successor sees them.
/// Returns how many were folded.
///
/// Linux activates a local wake at once (`ttwu_do_activate`) and folds a
/// remote one in `sched_ttwu_pending`, so the queue `__schedule` picks from
/// holds every wakee (`kernel/sched/core.c`). Here a wake of a parked task is
/// staged, and folded at the next executor round or return to user mode. A
/// task that wakes another and then blocks inside the same system call
/// reaches neither in between: its wakee was left in the inbox, and the block
/// went through the executor to fetch it.
///
/// Nothing is folded unless the block could still pick on this stack: the
/// conditions of [`direct_block_pick_open`] hold and the installed policy
/// permits direct transfers, which also means no policy callback observes the
/// enqueue from here. Otherwise the executor round the block is about to
/// take folds as before.
///
/// Must run on `cpu`, on the blocking task's own stack, with interrupts
/// enabled, no scheduler lock held, and the task no longer preemptible: the
/// same context as the fold at the return to user mode.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn fold_wakes_before_block(cpu: usize) -> usize {
    if cpu >= READY.len()
        || !wake_list_pending(cpu)
        || !direct_block_pick_open(cpu)
        || !policy::direct_handoff_allowed(CpuId(cpu as u32))
    {
        return 0;
    }
    activate_pending_wakes(cpu)
}

/// Claim the slot the executor would dispatch next, for a task that blocks on
/// `cpu` without an exact wakee: pick the next task and switch to it from the
/// blocking task's own stack (Linux `__schedule` -> `pick_next_task` ->
/// `context_switch`, `kernel/sched/core.c`).
///
/// Only the cases [`policy::pick_next_slot`] decides without its full scan
/// are taken here, so the choice is the one the executor round would have
/// made: the CPU's shape is uniform, no reschedule or scheduling-policy
/// update is waiting for the executor, no exact or buddy wake is pending for
/// the pick, no wake waits to be folded into `READY`, and the head of `READY`
/// is runnable. The pick is then the head, unless a queued slot carries a
/// blocking-I/O wake and the policy's `pick_wakeup` prefers one. In a uniform
/// queue the executor takes that runnable choice as it is and charges its
/// run to the policy as a wake dispatch; here the claim carries the reason
/// ([`DirectHandoffTarget::reason`]) and the end of the direct run charges
/// it. Anything else returns `None` and the block goes through the executor,
/// which owns the full scan. The caller folds the wakes staged before the
/// block first ([`fold_wakes_before_block`]); one that arrives after that
/// fold still sends the block through the executor.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn claim_direct_block_target(cpu: usize, current: u64) -> Option<DirectHandoffTarget> {
    if cpu >= READY.len()
        || current == TaskId::NONE.raw()
        || !direct_block_pick_open(cpu)
        || wake_list_pending(cpu)
    {
        return None;
    }
    let cpu_id = CpuId(cpu as u32);
    // The policy slot, then the queue: the order of the executor's own pick.
    policy::with_scheduler(cpu_id, |scheduler| {
        if !policy::policy_allows_direct_handoff(scheduler) {
            return None;
        }
        let mut ready = READY[cpu].lock();
        let queue = ready.as_mut()?;
        if !queue.front()?.awake.executor_runnable() || boost::wants_pick(cpu, queue) {
            return None;
        }
        // The executor offers a queued blocking-I/O wakee to the policy
        // before its FIFO pick. Make the same offer. A stale or unrunnable
        // answer leaves the decision to the executor's validation.
        let preferred = if blocking::queued(cpu, queue) {
            scheduler
                .and_then(|policy| policy.pick_wakeup(cpu_id, &policy::RunQueue::projected(queue)))
        } else {
            None
        };
        let (slot, reason) = match preferred {
            Some(handle) => (
                queue
                    .iter_mut()
                    .find(|slot| slot.id == handle.task_id() && slot.awake.executor_runnable())?,
                policy::DispatchReason::Wakeup,
            ),
            None => (queue.front_mut()?, policy::DispatchReason::Policy),
        };
        if slot.awake.task == current {
            return None;
        }
        let mut target = claim_direct_handoff_slot(cpu, slot)?;
        target.reason = reason;
        Some(target)
    })
}

/// Claim one exact urgent wakee for direct execution on `cpu`.
///
/// The target must already reside on `cpu` and remains in that queue under an
/// atomic claim. A remote target stays on its authoritative home and follows
/// ordinary executor dispatch, which owns cross-CPU task and address-space
/// migration.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn claim_direct_handoff_target(
    cpu: usize,
    cell: &WakeRef,
) -> Option<DirectHandoffTarget> {
    if cpu >= READY.len()
        || !class_fifo_uniform(cpu)
        || !cell.direct_eligible.load(Ordering::Acquire)
        || cell.direct_claimed.load(Ordering::Acquire)
        || !policy::direct_handoff_allowed(CpuId(cpu as u32))
    {
        return None;
    }

    let home = cell.cpu.load(Ordering::Acquire) as usize;
    if home >= READY.len() || !direct_handoff_is_local(home, cpu) {
        return None;
    }

    // Exact sleeping partners advertise their indexed owner. Claim under
    // that one lock instead of probing an unrelated runnable queue first.
    // A concurrent ownership change simply declines the optional handoff;
    // the durable activation node still drives ordinary dispatch.
    if cell.parked_location.load(Ordering::Acquire) != NOT_PARKED {
        let mut parked = PARKED[cpu].lock();
        let entry = parked.as_mut()?.for_cell_mut(cpu, cell)?;
        return claim_direct_handoff_slot(cpu, &mut entry.slot);
    }

    let mut ready = READY[cpu].lock();
    let queue = ready.as_mut()?;
    if let Some(slot) = queue.iter_mut().find(|slot| slot.awake.ptr_eq(cell)) {
        return claim_direct_handoff_slot(cpu, slot);
    }
    drop(ready);
    let mut parked = PARKED[cpu].lock();
    let entry = parked.as_mut()?.for_cell_mut(cpu, cell)?;
    claim_direct_handoff_slot(cpu, &mut entry.slot)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn release_direct_handoff_target(cell: &WakeCell, completed: bool) {
    if completed {
        cell.flag.store(true, Ordering::SeqCst);
    } else if !cell.flag.load(Ordering::SeqCst) {
        // It blocked, and sleeps wherever its slot is: in PARKED, or still in
        // READY if it was claimed from there.
        cell.slept.store(true, Ordering::Relaxed);
    }
    cell.direct_claimed.store(false, Ordering::SeqCst);
    // A wake may have arrived while direct_claimed suppressed activation.
    // Re-stage after release, including completion so the adapter is reaped.
    if cell.flag.load(Ordering::SeqCst) {
        let notified = if try_activate_parked_local(cell) {
            None
        } else {
            parked_wake_push(cell)
        };
        let home = cell.cpu.load(Ordering::Acquire);
        note_runnable_peer(home, cell.task);
        user_policy::note_rt_wake(cell, home);
        notify_wake_cpu_once(home, notified);
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn fallback_urgent_wake(cell: &WakeRef) {
    let home = cell.cpu.load(Ordering::Acquire);
    hint_urgent_next_on(home, cell.task, cell.as_ptr());
    // The wake placed the task on `home` when it was issued, and the source
    // that blocks now leaves that CPU to it: kick `home`, look for no other.
    notify_wake_cpu(home);
}

/// Publish a direct target's identity/address space before its continuation is
/// entered, returning ownership of the displaced active address space. The
/// active slot stays locked and the old Arc stays locally owned across the
/// hardware transition, so no live page-table root can be freed or observed
/// half-published. On failure nothing changed and `next` comes back to the
/// caller, which still owns it for the task.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn activate_direct_task(
    id: u64,
    next: Option<Arc<AddressSpace>>,
) -> Result<Option<Arc<AddressSpace>>, Option<Arc<AddressSpace>>> {
    let mut active = active_user_as_slot().lock();
    let same = match (active.as_ref(), next.as_ref()) {
        (Some(active), Some(next)) => Arc::ptr_eq(active, next),
        (None, None) => true,
        _ => false,
    };
    if !same {
        let activated = next.as_ref().is_some_and(|next| next.activate().is_ok());
        if !activated {
            return Err(next);
        }
        note_root_load();
    }
    let previous = core::mem::replace(&mut *active, next);
    // Retarget the task id while the active-AS lock is still held, so the
    // (task id, address space) pair is never observed half-switched under
    // that lock: `address_space_of_running` reads the id under the same lock
    // and would otherwise attribute the new task's root to the old task.
    current_task_slot().store(id, Ordering::Release);
    drop(active);
    Ok(previous)
}

/// For a new task without a user part. It starts with the load that every new
/// task has, a kernel thread included (`sched_fork`, `wake_up_new_task`).
fn new_wake_cell(id: TaskId, cpu: u32, direct_eligible: bool) -> WakeRef {
    new_wake_cell_with_cputime(
        id,
        cpu,
        direct_eligible,
        TcbArc::new(cputime::TaskCputime::new_child()),
    )
}

fn new_wake_cell_with_cputime(
    id: TaskId,
    cpu: u32,
    direct_eligible: bool,
    cputime: TcbArc<cputime::TaskCputime>,
) -> WakeRef {
    cputime.trace.bind(id.raw());
    // Wakers run in IRQ and foreign-domain contexts; the cell must
    // not be keyed to the spawning domain.
    WakeRef::new(WakeCell {
        strong: core::mem::ManuallyDrop::new(AtomicUsize::new(1)),
        weak: core::mem::ManuallyDrop::new(AtomicUsize::new(1)),
        blocking_wake: AtomicBool::new(false),
        flag: AtomicBool::new(true),
        cpu: AtomicU32::new(cpu),
        parked_location: AtomicUsize::new(NOT_PARKED),
        activation_queued: AtomicBool::new(false),
        wake_next: AtomicPtr::new(core::ptr::null_mut()),
        wake_list: AtomicU64::new(0),
        task: id.raw(),
        // Runnable from creation (`flag` starts set): Linux's
        // `wake_up_new_task` → `sched_info_enqueue` stamps the new task's
        // `last_queued` too, so its first run delay counts from here and a
        // task that never runs at all is visible to `dbg_oldest_runnable`.
        wake_cyc: AtomicU64::new(narf_time::now_cycles()),
        wake_halt_gen: AtomicU64::new(0),
        stackful: AtomicPtr::new(core::ptr::null_mut()),
        user_rt: AtomicBool::new(false),
        rt_priority: core::sync::atomic::AtomicI8::new(0),
        dl_capacity: AtomicU32::new(0),
        unplaced: AtomicBool::new(false),
        idle_worker: AtomicBool::new(false),
        at_user: AtomicBool::new(true),
        direct_eligible: AtomicBool::new(direct_eligible),
        direct_claimed: AtomicBool::new(false),
        direct_runtime_cycles: AtomicU64::new(0),
        slept: AtomicBool::new(false),
        boost: boost::TaskBoost::new(),
        mm: task_mm::TaskMm::new(),
        last_run_cycles: AtomicU64::new(0),
        cache_held: AtomicU64::new(0),
        wakee_flips: wake_affine::WakeeFlips::new(),
        exec_cpu: AtomicU32::new(NO_EXEC_CPU),
        wake_cpu: AtomicU32::new(NO_WAKE_CPU),
        core_cookie: AtomicU64::new(0),
        core_epoch: AtomicU64::new(0),
        core_forced_idle: AtomicU64::new(0),
        cputime: Some(cputime),
    })
}

/// Per-CPU "about to halt / halted" flag, used to gate the reschedule
/// IPI: only kick a CPU that is actually idle (a running CPU sees the
/// awake flag on its next round, no IPI needed). The wake side and the
/// idle side fence around this (Dekker) so a wake racing a halt is never
/// both un-IPI'd AND unobserved.
#[repr(align(64))]
struct PerCpuHandoffFlag(AtomicBool);

impl core::ops::Deref for PerCpuHandoffFlag {
    type Target = AtomicBool;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Fresh wakes targeting each CPU since its executor last began a dispatch
/// round. Written by wakers (any CPU), reset by the owning executor once per
/// round; `wake_place_and_kick` reads it as the migration backlog gate. A
/// round-scoped counter cannot drift: whatever a round leaves behind, the
/// next round's reset clears.
static WAKE_PRESSURE: [core::sync::atomic::AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];

static CPU_HALTED: [PerCpuHandoffFlag; narf_lib::percpu::MAX_CPUS] =
    [const { PerCpuHandoffFlag(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

/// Per-CPU idle word: NARF's `TIF_POLLING_NRFLAG` and the store that ends a
/// polling idle. It has a cache line to itself because an idle CPU in a
/// polling state (MWAIT C1, poll) MONITORs exactly this line.
///
/// Bits, all owned by this CPU's executor idle commit except [`IDLE_KICKED`]:
/// - [`IDLE_EXEC`]: committed to idle in its executor. That commit consumed
///   `WAKE_PENDING` under the `CPU_HALTED` fence, so a `WAKE_PENDING` seen set
///   while this bit is set was set after the commit by a waker that took the
///   false→true edge and has already sent the kick (Linux: `llist_add` only
///   IPIs the first entry of `call_single_queue`). Never set by the `block_on`
///   bridge or lifecycle parking, which do not consume `WAKE_PENDING`.
/// - [`IDLE_POLLING`]: the idle state watches this word. A waker sets
///   [`IDLE_KICKED`] instead of sending an IPI (Linux `set_nr_if_polling`).
/// - [`IDLE_KICKED`]: a waker's store; the CPU leaves idle on it, then runs
///   its executor round, which observes the wake the waker published first.
///
/// Written with the same SeqCst discipline as `CPU_HALTED`: the bits are set
/// before `CPU_HALTED` and its Dekker fence, and cleared (swap to 0) after
/// the CPU leaves idle.
#[repr(align(64))]
struct IdleWord(core::sync::atomic::AtomicU32);

static IDLE_WORD: [IdleWord; narf_lib::percpu::MAX_CPUS] =
    [const { IdleWord(core::sync::atomic::AtomicU32::new(0)) }; narf_lib::percpu::MAX_CPUS];

const IDLE_EXEC: u32 = 1 << 0;
const IDLE_POLLING: u32 = 1 << 1;
const IDLE_KICKED: u32 = 1 << 2;

/// Publish this CPU's executor idle commit (and, for a polling plan, that it
/// polls). Must precede the `CPU_HALTED` store and its fence. Returns the
/// value the idle entry waits on while it is still undisturbed.
#[inline]
fn idle_word_arm(cpu: usize, polls: bool) -> u32 {
    let armed = IDLE_EXEC | if polls { IDLE_POLLING } else { 0 };
    if let Some(word) = IDLE_WORD.get(cpu) {
        word.0.store(armed, Ordering::SeqCst);
    }
    armed
}

/// Leave idle: drop every bit, consuming a kick. Runs after the CPU has left
/// its idle state and before it next runs its executor round, so a kick that
/// landed here is covered by that round's view of the waker's wake.
#[inline]
fn idle_word_disarm(cpu: usize) {
    if let Some(word) = IDLE_WORD.get(cpu) {
        word.0.swap(0, Ordering::SeqCst);
    }
}

/// Linux `set_nr_if_polling`: if `cpu` idles in a polling state, end that
/// state with a store to its monitored word and report that no interrupt is
/// needed. The caller published its wake (queue node, `WAKE_PENDING` or
/// `NEED_RESCHED`) and fenced before calling, so the woken CPU's executor
/// round, which follows its acquire swap of this word, sees it.
///
/// Returns `false` when `cpu` is not polling: it is running, halted in a
/// non-polling state (HLT, an ACPI I/O C-state), or between idle states, and
/// only an interrupt reaches it.
#[inline]
fn set_kick_if_polling(cpu: usize) -> bool {
    IDLE_WORD
        .get(cpu)
        .is_some_and(|word| kick_word_if_polling(&word.0))
}

/// [`set_kick_if_polling`] on an explicit word (tests drive it directly).
#[inline]
fn kick_word_if_polling(word: &core::sync::atomic::AtomicU32) -> bool {
    let mut value = word.load(Ordering::SeqCst);
    loop {
        if value & IDLE_POLLING == 0 {
            return false;
        }
        if value & IDLE_KICKED != 0 {
            return true;
        }
        match word.compare_exchange_weak(
            value,
            value | IDLE_KICKED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(seen) => value = seen,
        }
    }
}

/// Whether `cpu` has committed to idle in its executor (see [`IDLE_EXEC`]).
#[inline]
fn idle_committed_in_executor(cpu: usize) -> bool {
    IDLE_WORD
        .get(cpu)
        .is_some_and(|word| word.0.load(Ordering::SeqCst) & IDLE_EXEC != 0)
}

/// "The CPU is halted in a `block_on` bridge, not in its executor." The
/// bridge (`bridge_idle_wait`) publishes `CPU_HALTED` like the executor's
/// idle path — so a waker IPIs it through the unchanged `resched_remote`
/// handshake and its HLT is broken by the wake, not by the CPU's next
/// unrelated interrupt — and this flag beside it. Wake-time placement
/// (`cpu_halted_and_schedulable`) reads both: a halted executor will run
/// whatever is migrated to it; a CPU parked in `block_on` — outside its
/// executor, possibly for the whole of a boot-time mount — will not, and a
/// task moved there could be the very one the bridged future waits for.
static BRIDGE_HALTED: [PerCpuHandoffFlag; narf_lib::percpu::MAX_CPUS] =
    [const { PerCpuHandoffFlag(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

/// Wake delivery is distinct from a policy-approved preemption. The producer
/// publishes queue ownership before this flag; the target clears it BEFORE
/// activation, so a concurrent producer cannot have its notification erased.
/// A false->true edge interrupts even a busy remote CPU. The idle side also
/// consumes it under the CPU_HALTED Dekker handshake.
static WAKE_PENDING: [PerCpuHandoffFlag; narf_lib::percpu::MAX_CPUS] =
    [const { PerCpuHandoffFlag(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

/// Policy/timer/control request to reconsider the running task. Wake delivery
/// uses WAKE_PENDING instead: receiving a wake does not by itself expire the
/// current task's quantum. Both channels participate in the idle handshake.
static NEED_RESCHED: [PerCpuHandoffFlag; narf_lib::percpu::MAX_CPUS] =
    [const { PerCpuHandoffFlag(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

/// Per-CPU virtual-time floors (EEVDF-lite; see
/// `specification/scheduling-policies.md` §4), one per scheduling class: the
/// maximum `vruntime` this CPU has dispatched in that class, less a base slice
/// for a boosted run, see [`TaskSlot::advance_vfloor`] (for the idle
/// class, plus the fair service since: see [`bump_vfloor`]). Monotone
/// (`fetch_max` at dispatch, and at the ticks of a task that runs on alone past
/// its slice, see [`advance_lone_vfloor`]). A newly admitted task is
/// placed here so it neither starves the queue (starting at 0 = infinite credit)
/// nor jumps ahead; a long sleeper is placed no further than one base slice of
/// real time behind it (`vfloor - BASE * NICE_0_LOAD / weight`) when it wakes,
/// and cross-CPU origin skew after a steal is renormalised against it.
///
/// Classes have a floor each because a class is only ever ordered by virtual
/// runtime within itself, while a higher one can take the CPU for as long as it
/// likes. With one floor for all of them, seconds of a realtime task or of the
/// interactive receive pump would place every task that wakes in the default
/// class seconds behind the ones that stayed runnable there. Linux keeps
/// realtime work out of `cfs_rq` virtual time for the same reason.
///
/// Read-only to policies via the core helper below.
/// Cache-line-padded per-CPU cell — each CPU bumps its own floors at
/// every dispatch, so padding to 64 bytes stops one CPU's write from
/// invalidating a neighbour's line (no false sharing).
#[repr(align(64))]
struct VFloorCell([AtomicU64; SchedClass::COUNT]);
static VFLOOR: [VFloorCell; narf_lib::percpu::MAX_CPUS] =
    [const { VFloorCell([const { AtomicU64::new(0) }; SchedClass::COUNT]) };
        narf_lib::percpu::MAX_CPUS];

/// EEVDF virtual-deadline horizon and lag-clamp width, in TSC cycles. Derived
/// from the existing time-slice constant rather than a new wall-clock magic
/// number — `DEFAULT_SLICE_CYCLES / 16` is ~625 µs at the 10 ms default,
/// comparable to Linux's `sysctl_sched_base_slice` (700 µs). This is the
/// batching hysteresis a wake-preemption policy protects (Linux `RUN_TO_PARITY`
/// with the base slice); it is NOT a run-time floor. Tick/CPL3 slice preemption
/// and the `FAIR_QUANTUM_DIV` fair-share floor remain the untouched backstops.
/// It is the request slice of a kernel task and the bounded sleeper-credit
/// width for every task; a user task's request is its custom `sched_setattr`
/// slice, else the fair base slice (`tunables::base_slice_ns`, 2.5 ms), as in
/// Linux, where the EEVDF slice is `sysctl_sched_base_slice`.
pub(crate) const EEVDF_BASE_SLICE: u64 = stackful::DEFAULT_SLICE_CYCLES / 16;

/// Read a CPU's virtual-time floor for `class` (see [`VFLOOR`]). `0` before the
/// CPU has dispatched anything of it.
#[inline]
pub(crate) fn vfloor(cpu: usize, class: SchedClass) -> u64 {
    VFLOOR.get(cpu).map_or(0, |floors| {
        floors.0[class.rank() as usize].load(Ordering::Relaxed)
    })
}

/// Every class's floor on `cpu`, indexed by [`SchedClass::rank`], for a scan
/// that meets several classes.
#[inline]
pub(crate) fn vfloors(cpu: usize) -> [u64; SchedClass::COUNT] {
    VFLOOR.get(cpu).map_or([0; SchedClass::COUNT], |floors| {
        core::array::from_fn(|rank| floors.0[rank].load(Ordering::Relaxed))
    })
}

/// Advance a CPU's virtual-time floor for `class` to at least `v` (monotone).
/// Called at dispatch with the picked task's `vruntime`, on the CPU itself.
///
/// Fair service also moves the idle class's floor on by as much. That class
/// gets its tiny share by how far the work above it has come since it last ran
/// (`eevdf::IDLE_BYPASS_INTERVAL`).
#[inline]
fn bump_vfloor(cpu: usize, class: SchedClass, v: u64) {
    let Some(floors) = VFLOOR.get(cpu) else {
        return;
    };
    let before = floors.0[class.rank() as usize].fetch_max(v, Ordering::Relaxed);
    if v > before && matches!(class, SchedClass::Batch | SchedClass::Default) {
        floors.0[SchedClass::Idle.rank() as usize].fetch_add(v - before, Ordering::Relaxed);
    }
}

/// Bring this CPU's virtual-time floor up to the running task `current`, which
/// has been on the CPU for `ran` cycles of its own and stays there because
/// nothing else here can run.
///
/// Such a task is not dispatched again, so the floor would stand still at its
/// last dispatch while its runtime grows. A task placed at that old floor would
/// then hold the CPU for as long as `current` had run alone. Linux has no such
/// gap: `update_curr` runs on every tick, and `place_entity` places against an
/// average that includes `rq->curr`.
///
/// `ran` must not exceed what the executor will charge for the time so far. A
/// floor past the task's own runtime would leave it behind everything placed
/// there, and so make it the one that holds the CPU.
pub(crate) fn advance_lone_vfloor(current: u64, ran: u64) {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= CURRENT_SCHED.len() {
        return;
    }
    let snap = &CURRENT_SCHED[cpu];
    // A nested poll leaves the snapshot of the task that it ran.
    if snap.id.load(Ordering::Relaxed) != current {
        return;
    }
    // Up to a base slice of a boosted run may cost next to nothing.
    let ran = match snap.boost_level.load(Ordering::Relaxed) {
        0 => ran,
        _ => ran.saturating_sub(tunables::base_slice_cycles()),
    };
    let class = SchedClass::from_rank(snap.class_rank.load(Ordering::Relaxed));
    let weight = eevdf::weight(
        class,
        Priority(snap.priority.load(Ordering::Relaxed)),
        snap.cgroup_weight.load(Ordering::Relaxed),
    );
    bump_vfloor(
        cpu,
        class,
        snap.vruntime
            .load(Ordering::Relaxed)
            .saturating_add(eevdf::calc_delta_fair(ran, weight)),
    );
}

/// Per-CPU snapshot of the running task's scheduling identity, published ONCE at
/// dispatch and reused by every wake-preemption check during that dispatch — so
/// the check never rebuilds it from the (unreachable) `TaskSlot` or allocates.
/// It exists because the check runs LATER, in the task's own-stack syscall-exit
/// where the slot is detached. Same-CPU reads are never concurrent with the
/// publish, so relaxed atomics plus an id guard suffice there. Cross-CPU
/// readers (RT push/pull placement, [`current_priority`]) additionally
/// validate `seq`: the publisher bumps it odd before the fields and even
/// after (a seqlock), so a remote reader never pairs one dispatch's id with
/// another's class/priority.
#[repr(align(64))]
struct CurrentSched {
    seq: AtomicU64,
    id: core::sync::atomic::AtomicU64,
    vruntime: core::sync::atomic::AtomicU64,
    vdeadline: core::sync::atomic::AtomicU64,
    class_rank: core::sync::atomic::AtomicU8,
    priority: core::sync::atomic::AtomicI8,
    batch: AtomicBool,
    cgroup_weight: core::sync::atomic::AtomicU32,
    cgroup_idle: AtomicBool,
    boost_level: core::sync::atomic::AtomicU8,
}
static CURRENT_SCHED: [CurrentSched; narf_lib::percpu::MAX_CPUS] = [const {
    CurrentSched {
        seq: AtomicU64::new(0),
        id: core::sync::atomic::AtomicU64::new(0),
        vruntime: core::sync::atomic::AtomicU64::new(0),
        vdeadline: core::sync::atomic::AtomicU64::new(0),
        class_rank: core::sync::atomic::AtomicU8::new(0),
        priority: core::sync::atomic::AtomicI8::new(0),
        batch: AtomicBool::new(false),
        cgroup_weight: core::sync::atomic::AtomicU32::new(priority::CGROUP_CPU_WEIGHT_DEFAULT),
        cgroup_idle: AtomicBool::new(false),
        boost_level: core::sync::atomic::AtomicU8::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// O(1) hints for peer presence and strict-class shortcut safety. The core
/// refreshes `peer` from the authoritative dispatch scan; wake and enqueue
/// paths may only change it false->true. A stale true costs one harmless
/// executor round, while a wake cannot be hidden behind a stale false as long
/// as every false->true runnable transition calls `note_runnable_peer`.
/// `class_mask` is deliberately monotone; see [`publish_possible_class`].
/// `class_fifo_exceptions` counts the slots that currently break the uniform
/// shape; see [`publish_class_fifo_shape`].
#[repr(align(64))]
struct PerCpuRunnableState {
    peer: AtomicBool,
    class_mask: core::sync::atomic::AtomicU8,
    /// Number of slots published on this CPU that need more than default-class
    /// FIFO selection: a non-default class or priority, a periodic budget or a
    /// budget cap. It covers the slots in READY, in the wake inbox and the one
    /// the executor is running; a parked slot is not counted. Zero means the
    /// direct handoff and the O(1) FIFO pick cannot bypass class, priority or
    /// budget ordering. Each counted slot records its CPU in
    /// `TaskSlot::class_fifo_cpu`, so the count falls again when the slot
    /// parks, moves or is dropped (Linux keeps the same kind of live count in
    /// `rq->nr_running != rq->cfs.h_nr_queued`, `__pick_next_task`).
    class_fifo_exceptions: core::sync::atomic::AtomicU32,
}
static RUNNABLE_STATE: [PerCpuRunnableState; narf_lib::percpu::MAX_CPUS] = [const {
    PerCpuRunnableState {
        peer: AtomicBool::new(false),
        class_mask: core::sync::atomic::AtomicU8::new(0),
        class_fifo_exceptions: core::sync::atomic::AtomicU32::new(0),
    }
};
    narf_lib::percpu::MAX_CPUS];

/// `TaskSlot::class_fifo_cpu` of a slot no CPU counts.
const CLASS_FIFO_UNCOUNTED: u32 = u32::MAX;

#[inline]
pub(crate) fn publish_runnable_peer(cpu: usize, present: bool) {
    if cpu < RUNNABLE_STATE.len() {
        RUNNABLE_STATE[cpu].peer.store(present, Ordering::Release);
    }
}

/// Record a class that can appear on this CPU. The mask is monotone outside
/// hermetic test resets: stale high bits only disable the shortcut, while a
/// missing high bit could violate strict class ordering. Admission/migration
/// publishes before the slot becomes visible on the destination queue.
#[inline]
fn publish_possible_class(cpu: usize, rank: u8) {
    if cpu < RUNNABLE_STATE.len() {
        let bit = 1u8 << rank;
        if RUNNABLE_STATE[cpu].class_mask.load(Ordering::Relaxed) & bit != 0 {
            return;
        }
        RUNNABLE_STATE[cpu]
            .class_mask
            .fetch_or(bit, Ordering::Release);
    }
}

/// Whether `slot` needs more than default-class FIFO selection.
#[inline]
fn slot_breaks_class_fifo(slot: &TaskSlot) -> bool {
    slot.spec.class != SchedClass::Default
        || slot.spec.priority != Priority::NORMAL
        || !slot.spec.cgroup.runs_as_default()
        || slot.spec.budget != ResourceBudget::unthrottled()
        || slot.spec.budget_cap.is_some()
}

/// Publish whether `slot` preserves the default ClassScheduler's homogeneous
/// FIFO shape on `cpu`. Call it before the slot becomes visible in READY or
/// the wake inbox, and again under the queue lock after every change to the
/// slot's class, priority or budget while it is there. The count is a
/// shortcut guard, never dispatch authority.
///
/// A slot is counted on at most one CPU. The new CPU is counted before the
/// old one is released, so a move never opens a window in which neither CPU
/// sees the exception. A missed release only keeps a CPU on the full scan; a
/// missed publication is the unsafe direction, which is why every path that
/// makes a slot runnable goes through here.
#[inline]
fn publish_class_fifo_shape(cpu: usize, slot: &mut TaskSlot) {
    let counted = if cpu < RUNNABLE_STATE.len() && slot_breaks_class_fifo(slot) {
        cpu as u32
    } else {
        CLASS_FIFO_UNCOUNTED
    };
    if slot.class_fifo_cpu == counted {
        return;
    }
    if counted != CLASS_FIFO_UNCOUNTED {
        RUNNABLE_STATE[cpu]
            .class_fifo_exceptions
            .fetch_add(1, Ordering::AcqRel);
    }
    retire_class_fifo_shape(slot);
    slot.class_fifo_cpu = counted;
}

/// Stop counting `slot` on the CPU that counts it. Parking and the slot's
/// final drop call this; a slot that moves is retired by the publication on
/// its destination.
#[inline]
fn retire_class_fifo_shape(slot: &mut TaskSlot) {
    let counted = core::mem::replace(&mut slot.class_fifo_cpu, CLASS_FIFO_UNCOUNTED);
    if let Some(state) = RUNNABLE_STATE.get(counted as usize) {
        let before = state.class_fifo_exceptions.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(before != 0, "class FIFO exception count underflow");
    }
}

/// Whether every slot now published on this CPU has the same always-eligible
/// class and priority and no budget. The Acquire pairs with the publisher's
/// increment, which precedes the slot becoming visible in READY or the wake
/// inbox.
#[inline]
pub(crate) fn class_fifo_uniform(cpu: usize) -> bool {
    cpu < RUNNABLE_STATE.len()
        && RUNNABLE_STATE[cpu]
            .class_fifo_exceptions
            .load(Ordering::Acquire)
            == 0
}

#[inline]
pub(crate) fn has_higher_possible_class(cpu: usize, rank: u8) -> bool {
    if cpu >= RUNNABLE_STATE.len() {
        return true;
    }
    // The mask remembers every class this CPU has ever seen. The live count
    // is exact: with no exception published, every runnable slot here is in
    // the default class, so nothing outranks a default or higher class.
    if rank >= SchedClass::Default.rank() && class_fifo_uniform(cpu) {
        return false;
    }
    let higher = u8::MAX << rank.saturating_add(1);
    RUNNABLE_STATE[cpu].class_mask.load(Ordering::Acquire) & higher != 0
}

/// A task became runnable on `home`. Do not count a wake of the task already
/// executing there as a peer; its own cooperative re-arm is the hot case.
///
/// A direct handoff retargets the snapshot while its blocking source may be
/// woken from another CPU; it looks at the wake bit again afterwards
/// (`stackful::try_direct_handoff`). The load here follows the waker's swap
/// of that bit, and is `SeqCst` for that pairing.
#[inline]
fn note_runnable_peer(home: u32, task: u64) {
    let cpu = home as usize;
    if task == 0 || cpu >= RUNNABLE_STATE.len() {
        return;
    }
    if CURRENT_SCHED[cpu].id.load(Ordering::SeqCst) != task {
        RUNNABLE_STATE[cpu].peer.store(true, Ordering::Release);
    }
}

/// Publish the dispatched task's scheduling snapshot for this CPU (see
/// [`CURRENT_SCHED`]). Four relaxed stores, once per dispatch — the cache the
/// per-wake check reuses.
#[inline]
fn publish_current_sched(cpu: usize, slot: &TaskSlot) {
    if cpu >= CURRENT_SCHED.len() {
        return;
    }
    if let Some(cputime) = slot.awake.cputime.as_ref() {
        cputime.note_vruntime(slot.vruntime);
    }
    let s = &CURRENT_SCHED[cpu];
    // Seqlock write side (see [`CurrentSched`]): odd while the fields move.
    s.seq.fetch_add(1, Ordering::AcqRel);
    s.vruntime.store(slot.vruntime, Ordering::Relaxed);
    // The protected virtual deadline: dispatch vruntime plus the request
    // slice (custom, else fair base, else kernel horizon) over weight.
    s.vdeadline.store(
        slot.vruntime.saturating_add(eevdf::calc_delta_fair(
            user_policy::request_slice_cycles(slot),
            slot.sched_weight(),
        )),
        Ordering::Relaxed,
    );
    s.class_rank
        .store(slot.spec.class.rank(), Ordering::Relaxed);
    s.priority
        .store(slot.spec.priority.raw(), Ordering::Relaxed);
    s.batch.store(
        slot.spec.class == SchedClass::Batch || user_policy::is_batch(slot),
        Ordering::Relaxed,
    );
    s.cgroup_weight
        .store(slot.spec.cgroup.weight, Ordering::Relaxed);
    s.cgroup_idle
        .store(slot.spec.cgroup.idle, Ordering::Relaxed);
    s.boost_level.store(boost::level(slot), Ordering::Relaxed);
    // id LAST: a same-CPU reader that sees the matching id has, by program
    // order, also seen the fields above.
    s.id.store(slot.id.raw(), Ordering::Relaxed);
    s.seq.fetch_add(1, Ordering::Release);
}

/// Same-CPU dispatch identity used while a direct transfer suspends its root.
pub(crate) fn current_sched_snapshot(cpu: usize) -> policy::CurrentTask {
    let s = &CURRENT_SCHED[cpu];
    policy::CurrentTask {
        id: TaskId(s.id.load(Ordering::Relaxed)),
        class: SchedClass::from_rank(s.class_rank.load(Ordering::Relaxed)),
        priority: Priority(s.priority.load(Ordering::Relaxed)),
        batch: s.batch.load(Ordering::Relaxed),
        vruntime: s.vruntime.load(Ordering::Relaxed),
        vdeadline: s.vdeadline.load(Ordering::Relaxed),
        cgroup: priority::CgroupCpuConfig {
            weight: s.cgroup_weight.load(Ordering::Relaxed),
            idle: s.cgroup_idle.load(Ordering::Relaxed),
            ..Default::default()
        },
        boost_level: s.boost_level.load(Ordering::Relaxed),
    }
}

pub(crate) fn publish_sched_snapshot(cpu: usize, saved: policy::CurrentTask) {
    let s = &CURRENT_SCHED[cpu];
    s.seq.fetch_add(1, Ordering::AcqRel);
    s.vruntime.store(saved.vruntime, Ordering::Relaxed);
    s.vdeadline.store(saved.vdeadline, Ordering::Relaxed);
    s.class_rank.store(saved.class.rank(), Ordering::Relaxed);
    s.priority.store(saved.priority.raw(), Ordering::Relaxed);
    s.batch.store(saved.batch, Ordering::Relaxed);
    s.cgroup_weight
        .store(saved.cgroup.weight, Ordering::Relaxed);
    s.cgroup_idle.store(saved.cgroup.idle, Ordering::Relaxed);
    s.boost_level.store(saved.boost_level, Ordering::Relaxed);
    s.id.store(saved.id.raw(), Ordering::Relaxed);
    s.seq.fetch_add(1, Ordering::Release);
}

/// What another CPU can know about the task running on one CPU: Linux's
/// `rq->curr` priority as `find_lowest_rq` reads it. `Idle` is no task
/// current (the weakest possible occupant); `Unknown` is a snapshot that
/// would not validate (a dispatch in flight, or a nested pump whose outer
/// task is current again) — placement must not choose an unknown CPU over
/// a known weaker one, nor push off a home it cannot prove is blocked.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CurrentPriority {
    Idle,
    Known(SchedClass, Priority),
    Unknown,
}

/// Cross-CPU read of `cpu`'s published current priority. Validates the
/// [`CurrentSched`] seqlock and that the snapshot still names the task
/// `CURRENT_TASK` says is running there, so a task that has since blocked
/// or exited reads `Idle`/`Unknown`, never its stale priority.
pub(crate) fn current_priority(cpu: usize) -> CurrentPriority {
    let Some(running) = CURRENT_TASK.get(cpu) else {
        return CurrentPriority::Unknown;
    };
    let running = running.0.load(Ordering::Acquire);
    if running == TaskId::NONE.raw() {
        return CurrentPriority::Idle;
    }
    if deadline::serves(cpu) {
        // An ordinary task that the deadline server runs.
        return CurrentPriority::Known(SchedClass::Deadline, Priority::NORMAL);
    }
    read_current_sched(cpu, running, |s| {
        let class = SchedClass::from_rank(s.class_rank.load(Ordering::Relaxed));
        let priority = Priority(s.priority.load(Ordering::Relaxed));
        CurrentPriority::Known(class, priority)
    })
    .unwrap_or(CurrentPriority::Unknown)
}

/// Whether the task that runs on this CPU has a real-time or a deadline policy, or for now
/// the priority of one (Linux `rt_or_dl_task(current)`). Takes no lock.
pub fn current_is_realtime() -> bool {
    let current =
        narf_lib::sync::without_interrupts(|| current_priority(narf_lib::percpu::current_cpu()));
    matches!(
        current,
        CurrentPriority::Known(SchedClass::Realtime | SchedClass::Deadline, _)
    )
}

/// The reading side of the [`CurrentSched`] seqlock: `read` of `cpu`'s
/// snapshot, from any CPU, if it is one whole snapshot and names `running`,
/// the task that `CURRENT_TASK` says runs there.
#[inline]
fn read_current_sched<R>(cpu: usize, running: u64, read: impl Fn(&CurrentSched) -> R) -> Option<R> {
    let s = CURRENT_SCHED.get(cpu)?;
    for _ in 0..4 {
        let seq = s.seq.load(Ordering::Acquire);
        if seq % 2 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let id = s.id.load(Ordering::Relaxed);
        let value = read(s);
        if s.seq.load(Ordering::Acquire) != seq {
            continue;
        }
        let same = id == running && CURRENT_TASK[cpu].0.load(Ordering::Acquire) == running;
        return same.then_some(value);
    }
    None
}

/// Whether a task of (`class`, `priority`) would preempt `current`:
/// strictly higher class, or same class at a strictly stronger priority
/// (numerically lower raw; RT99 is `Priority(-99)`). An idle CPU is
/// preempted by anything; an unknown one by nothing we can prove.
#[inline]
pub(crate) fn priority_outranks(
    class: SchedClass,
    priority: Priority,
    current: CurrentPriority,
) -> bool {
    match current {
        CurrentPriority::Idle => true,
        CurrentPriority::Unknown => false,
        CurrentPriority::Known(c, p) => {
            class.rank() > c.rank() || (class == c && priority.raw() < p.raw())
        }
    }
}

/// Whether `current` keeps a task of (`class`, `priority`) from running:
/// it outranks the task, or matches it in class and priority — an equal
/// RT task ahead in FIFO order blocks just as a stronger one does, which
/// is why Linux pushes an RT wakee off a CPU running its own priority
/// when a lower-priority CPU exists.
#[inline]
pub(crate) fn priority_blocked_by(
    class: SchedClass,
    priority: Priority,
    current: CurrentPriority,
) -> bool {
    match current {
        CurrentPriority::Known(c, p) => {
            c.rank() > class.rank() || (c == class && p.raw() <= priority.raw())
        }
        CurrentPriority::Idle | CurrentPriority::Unknown => false,
    }
}

/// The weakest occupant a task of (`class`, `priority`) can preempt, among
/// `candidates` (CPU, published current): Linux `find_lowest_rq`. Idle
/// CPUs are weakest, then lower class, then weaker priority; ties keep
/// the first (lowest-numbered) candidate. Pure so the RT placement
/// fixture is testable without live CPUs.
fn lowest_priority_cpu(
    candidates: impl Iterator<Item = (usize, CurrentPriority)>,
    class: SchedClass,
    priority: Priority,
) -> Option<usize> {
    // Weakness key, larger is weaker: idle CPU first, then inverse class
    // rank, then the raw priority (higher raw = weaker).
    let weakness = |current: CurrentPriority| match current {
        CurrentPriority::Idle => (1u8, u8::MAX, i8::MAX),
        CurrentPriority::Known(c, p) => (0, u8::MAX - c.rank(), p.raw()),
        CurrentPriority::Unknown => (0, 0, i8::MIN),
    };
    let mut best: Option<(usize, (u8, u8, i8))> = None;
    for (cpu, current) in candidates {
        if !priority_outranks(class, priority, current) {
            continue;
        }
        let key = weakness(current);
        if best.is_none_or(|(_, best_key)| key > best_key) {
            best = Some((cpu, key));
        }
    }
    best.map(|(cpu, _)| cpu)
}

/// [`lowest_priority_cpu`] over the live CPUs in `allowed` other than
/// `exclude` that take part in scheduling, for a realtime task that needs a CPU
/// of `needed` ([`uclamp::realtime_capacity`]). Linux `cpupri_find_fitness`: a CPU
/// that is big enough comes before one that runs something weaker, and without
/// such a CPU the size does not count.
pub(crate) fn lowest_priority_allowed(
    exclude: usize,
    allowed: CpuMask,
    priority: Priority,
    needed: u32,
) -> Option<usize> {
    let topology = topology::current();
    let among = |fits: &dyn Fn(usize) -> bool| {
        lowest_priority_cpu(
            allowed
                .without(exclude)
                .iter()
                .filter(|&cpu| cpu_schedulable(cpu) && fits(cpu))
                .map(|cpu| (cpu, current_priority(cpu))),
            SchedClass::Realtime,
            priority,
        )
    };
    if topology.asym_capacity() {
        let big_enough = among(&|cpu| topology.fits_realtime_task(cpu, needed));
        if big_enough.is_some() {
            return big_enough;
        }
    }
    among(&|_| true)
}

/// Where an RT task of `priority` homed on `home` should run instead:
/// `None` while it can preempt (or is already running ahead of) home's
/// current task; otherwise the lowest-priority allowed CPU it can
/// preempt — busy fair CPUs included, not only idle siblings (Linux
/// `select_task_rq_rt` / `find_lowest_rq`). It also leaves a `home` that is too
/// small for `needed`, but only for a CPU that is not.
fn rt_wake_target(home: usize, allowed: CpuMask, priority: Priority, needed: u32) -> Option<usize> {
    let blocked = priority_blocked_by(SchedClass::Realtime, priority, current_priority(home));
    let topology = topology::current();
    if !blocked && topology.fits_realtime_task(home, needed) {
        return None;
    }
    lowest_priority_allowed(home, allowed, priority, needed)
        .filter(|&target| blocked || topology.fits_realtime_task(target, needed))
}

/// Boolean adapter for callers that do not retain a deferred wake decision.
/// The policy reads a same-CPU dispatch snapshot and a local queue projection;
/// a stale snapshot or a contended policy/queue declines this optional check.
pub fn wake_preempt_policy_check(current_id: u64, elapsed: u64) -> bool {
    wake_preempt_policy_decision(current_id, elapsed) == policy::WakePreemption::Now
}

pub(crate) fn wake_preempt_policy_decision(
    current_id: u64,
    elapsed: u64,
) -> policy::WakePreemption {
    use policy::WakePreemption;
    // WAKEUP_PREEMPTION off gates every ordinary wake-preemption
    // decision, including the cross-CPU wake folded at
    // `finish_user_return` — not only the local `note_wake_preempt`
    // hint. Slice expiry, budget, policy-update and urgent synchronous
    // handoff requests are separate channels and stay live.
    if !wake_preempt_enabled() {
        return WakePreemption::KeepRunning;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= CURRENT_SCHED.len() {
        return WakePreemption::KeepRunning;
    }
    let snap = &CURRENT_SCHED[cpu];
    if snap.id.load(Ordering::Relaxed) != current_id {
        return WakePreemption::KeepRunning;
    }
    // Publish the runner's dispatch vruntime + how long it has run (`elapsed`).
    // The policy forms the runner's current clock as `vruntime + elapsed`,
    // protects its virtual request, and tests eligibility once that has run
    // out. See `EevdfScheduler::wakeup_preemption`.
    let dispatch_vruntime = snap.vruntime.load(Ordering::Relaxed);
    let class = SchedClass::from_rank(snap.class_rank.load(Ordering::Relaxed));
    let ctx = policy::CpuSchedContext {
        cpu: CpuId(cpu as u32),
        topology: topology::current(),
        vfloor: vfloor(cpu, class),
        elapsed,
        quantum_unit: policy::active_quantum_unit(),
        current: policy::CurrentTask {
            id: TaskId(current_id),
            class,
            priority: crate::priority::Priority(snap.priority.load(Ordering::Relaxed)),
            batch: snap.batch.load(Ordering::Relaxed),
            vruntime: dispatch_vruntime,
            vdeadline: snap.vdeadline.load(Ordering::Relaxed),
            cgroup: priority::CgroupCpuConfig {
                weight: snap.cgroup_weight.load(Ordering::Relaxed),
                idle: snap.cgroup_idle.load(Ordering::Relaxed),
                ..Default::default()
            },
            boost_level: snap.boost_level.load(Ordering::Relaxed),
        },
    };
    let cpu_id = CpuId(cpu as u32);
    // The root of a direct handoff is in no queue, and is a runnable peer of
    // the target running here once a wake has reached it.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let waiting = stackful::runnable_direct_root(cpu);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let waiting = None;
    policy::try_with_scheduler(cpu_id, |scheduler| match scheduler {
        Some(s) => match READY[cpu].try_lock() {
            Some(q) => q
                .as_ref()
                .map(|d| s.wakeup_preemption(&ctx, &policy::RunQueue::with_waiting(d, waiting)))
                .unwrap_or(WakePreemption::KeepRunning),
            None => WakePreemption::KeepRunning,
        },
        None => WakePreemption::KeepRunning,
    })
    .unwrap_or(WakePreemption::KeepRunning)
}

/// Request a reschedule of the CURRENT CPU's running task — NARF's
/// `resched_curr`. Sets this CPU's `NEED_RESCHED`; the preempt path
/// (`try_preempt`/`try_preempt_user`) honors it at the next tick (alongside
/// slice expiry), switching to the executor to re-pick. A policy calls this from
/// `Scheduler::on_tick` to force a yield WITHOUT touching the slice quantum,
/// which refills normally at the next dispatch — so a forced yield never starves
/// the task.
pub fn resched_current() {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu < NEED_RESCHED.len() {
        NEED_RESCHED[cpu].store(true, Ordering::Release);
    }
}

/// Peek this CPU's pending reschedule request without consuming it. The preempt
/// path folds a `resched_current()`/waker request into its slice decision and,
/// when it actually commits the switch, consumes it via [`clear_need_resched`]
/// (Linux `clear_tsk_need_resched` in `__schedule`). A peek that does NOT lead to
/// a preempt (nothing else runnable) leaves the flag set for the next check; the
/// halt-commit `swap(false)` is the backstop that clears it when the CPU idles.
#[inline]
pub(crate) fn need_resched_pending(cpu: usize) -> bool {
    cpu < NEED_RESCHED.len() && NEED_RESCHED[cpu].load(Ordering::Acquire)
}

/// Consume a policy/timer/control request when committing an executor switch.
/// Wake delivery is independently retained by WAKE_PENDING and queue ownership.
#[inline]
pub(crate) fn clear_need_resched(cpu: usize) {
    if cpu < NEED_RESCHED.len() {
        NEED_RESCHED[cpu].store(false, Ordering::SeqCst);
    }
}

// ── Active balance (Linux `need_active_balance` → `active_load_balance_cpu_stop`) ──
//
// A task that runs alone on its CPU is in no queue, so no idle CPU can pull
// it. Linux moves it all the same in three cases: a more preferred idle core
// exists (asym packing, `asym_active_balance`), its process prefers another
// last-level cache that has an idle CPU (`group_llc_balance`, `cache_aware`),
// or the task shares its core with another running task while a whole core is
// idle (`group_smt_balance`).
// There the idle CPU's balance pass finds nothing to detach and has the busy
// CPU's stopper push its running task (`rq->active_balance`, `rq->push_cpu`).
// The fourth case, a task that needs a bigger CPU, is `cpu_capacity::misfit`'s,
// which has the move done here.
//
// Here the busy CPU decides on its own tick, where Linux also evaluates the
// trigger (`nohz_balancer_kick`: `sched_asym(sd, i, cpu)` over the idle CPUs,
// `nr_busy_cpus > 1`), and carries the move out at the point where it owns
// the task's slot again: the poll-return boundary, the same one a sync wake
// hint and an affinity change use. The tick records the destination and
// requests a reschedule; the preempted task's slot then goes to the
// destination through `enqueue_on(.., Migrated)` instead of back to this
// CPU's queue. Every word below is written by its own CPU only.

/// Linux `rq->active_balance` and `rq->push_cpu` for one CPU, with the three
/// words of its multi-core domain the decision needs (`sd->last_balance` plus
/// the interval, and `sd->nr_balance_failed` for each of two reasons).
#[repr(align(64))]
struct ActiveBalance {
    /// Destination CPU + 1; zero when no push is pending. With
    /// [`PUSH_FOR_CACHE`] the push is one of `migrate_llc_task`, and with
    /// [`PUSH_FOR_CAPACITY`] one of `migrate_misfit`.
    push_cpu: AtomicU32,
    /// Consecutive passes that found this CPU's core shared while a core was
    /// idle, without moving the task.
    failed: AtomicU32,
    /// Consecutive passes that would have moved the task to the cache that its
    /// process prefers, and did not.
    cache_failed: AtomicU32,
    /// The running task the pending push names.
    task: AtomicU64,
    /// The tick does not look again before this cycle count.
    next: AtomicU64,
}

/// In [`ActiveBalance::push_cpu`]: the task goes to its preferred last-level
/// cache (`LBF_ACTIVE_LB_LLC`).
const PUSH_FOR_CACHE: u32 = 1 << 31;

/// The same for a task that goes to a CPU of more capacity.
const PUSH_FOR_CAPACITY: u32 = 1 << 30;

static ACTIVE_BALANCE: [ActiveBalance; narf_lib::percpu::MAX_CPUS] = [const {
    ActiveBalance {
        push_cpu: AtomicU32::new(0),
        failed: AtomicU32::new(0),
        cache_failed: AtomicU32::new(0),
        task: AtomicU64::new(0),
        next: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// The tick's half of active balancing, on the CPU `cpu` it interrupted.
///
/// Costs four loads of read-mostly flags on a machine with neither SMT, a core
/// ranking, CPUs of unequal capacity nor a second last-level cache, and this
/// CPU's own line otherwise, until a pass is due: once per balance interval,
/// which is Linux's for an idle CPU at the multi-core level, one millisecond per
/// CPU of the span while it finds an imbalance and twice that while it does not
/// (`sd->min_interval`, `sd->max_interval`).
/// A pass reads the task's affinity under a `try_lock` and other CPUs' halted
/// flags and priorities; it takes no queue lock and sends no IPI.
fn active_balance_from_tick(cpu: usize) {
    let topology = topology::current();
    let by_cache = cache_aware::active();
    let by_capacity = topology.asym_capacity();
    if !topology.asym_packing() && !topology.smt_active() && !by_cache && !by_capacity {
        return;
    }
    let task = CURRENT_TASK[cpu].0.load(Ordering::Acquire);
    if task == TaskId::NONE.raw() {
        return;
    }
    let state = &ACTIVE_BALANCE[cpu];
    if state.push_cpu.load(Ordering::Relaxed) != 0 {
        if state.task.load(Ordering::Relaxed) == task {
            // Still running: ask again, as the stopper would preempt it.
            NEED_RESCHED[cpu].store(true, Ordering::Release);
            return;
        }
        // The named task no longer runs here (it exited, or handed the
        // CPU to another task): the decision was about a task running alone.
        state.push_cpu.store(0, Ordering::Relaxed);
    }
    if !topology.asym_packing() && !topology.smt_active() && !by_cache {
        // What is left of it is `cpu_capacity::misfit`'s.
        return;
    }
    let now = narf_time::now_cycles();
    if now < state.next.load(Ordering::Relaxed) {
        return;
    }
    // Queued work is the pull side's: a CPU with a second runnable task has
    // that one taken (Linux detaches a queued task; only a source whose lone
    // task is running is active-balanced). A nested round runs on top of
    // another task's stack, which is not a lone task either.
    if !STEAL_ENABLED.load(Ordering::Acquire)
        || idle_balance_work_held(cpu)
        || in_nested_round(cpu)
        || isolation::is_isolated(cpu)
    {
        return;
    }
    // Realtime tasks are placed by admission and stay where it put them.
    let sched = &CURRENT_SCHED[cpu];
    if sched.id.load(Ordering::Relaxed) != task
        || matches!(
            SchedClass::from_rank(sched.class_rank.load(Ordering::Relaxed)),
            SchedClass::Realtime | SchedClass::Deadline
        )
    {
        return;
    }
    // The registry is what an affinity change updates first. The tick cannot
    // have interrupted a holder on this CPU (the lock masks interrupts); a
    // holder elsewhere postpones the pass to the next tick.
    let allowed = {
        let id = TaskId(task);
        let Some(entries) = TASK_AFFINITY[task_affinity_shard(id)].try_lock() else {
            return;
        };
        entries.get(&id).map(|entry| entry.affinity.allowed.mask())
    };
    let online = narf_lib::smp::online_bitmap();
    let span_ms = ((topology.balance_span(cpu) & online).count() as u64).max(1);
    let interval = |balanced: bool| {
        now.saturating_add(narf_time::ns_to_cycles(
            span_ms * if balanced { 2_000_000 } else { 1_000_000 },
        ))
    };
    let candidates = isolation::balanced((allowed.unwrap_or(CpuMask::EMPTY) & online).without(cpu));
    // "Skip cache aware tagging if nr_balanced_failed is sufficiently high."
    let cache_failed = state.cache_failed.load(Ordering::Relaxed);
    let mut for_cache = false;
    let push = if candidates.is_empty() {
        None
    } else {
        with_placement_view(|view| {
            if energy::in_charge() {
                // Without an overutilized CPU, only a misfit task is a reason to
                // balance (`sched_balance_find_src_group`), and
                // [`cpu_capacity::misfit`] sees to those.
                return None;
            }
            let push = topology.active_balance_target(cpu, candidates, view);
            if !by_cache || push.is_some_and(|push| push.immediate) {
                return push;
            }
            // `llc_balance`: asym packing and a task that is too big for its CPU
            // come first. `group_classify`: `group_smt_balance` comes after,
            // unless asym packing makes it immediate.
            let mut to_cache = || {
                if cpu_capacity::misfit::is_marked(cpu) || !cache_aware::insists(cache_failed) {
                    return None;
                }
                let dst = cache_aware::push_target(cpu, candidates, now, view)?;
                for_cache = true;
                Some(ActivePush {
                    dst,
                    immediate: true,
                })
            };
            to_cache().or(push)
        })
    };
    if by_cache {
        let failed = if for_cache { cache_failed + 1 } else { 0 };
        state.cache_failed.store(failed, Ordering::Relaxed);
    }
    let Some(push) = push else {
        // Linux `out_balanced`.
        state.failed.store(0, Ordering::Relaxed);
        state.next.store(interval(true), Ordering::Relaxed);
        return;
    };
    state.next.store(interval(false), Ordering::Relaxed);
    if !push.immediate {
        // Linux `imbalanced_active_balance`.
        let failed = state.failed.load(Ordering::Relaxed).saturating_add(1);
        state.failed.store(failed, Ordering::Relaxed);
        if failed <= topology::ACTIVE_BALANCE_TRIES {
            return;
        }
    }
    state.task.store(task, Ordering::Relaxed);
    let how = if for_cache { PUSH_FOR_CACHE } else { 0 };
    state
        .push_cpu
        .store((push.dst as u32 + 1) | how, Ordering::Release);
    NEED_RESCHED[cpu].store(true, Ordering::Release);
}

/// Have the executor of `cpu`, this CPU, move the running `task` to `dst`,
/// which has more capacity for it. From the tick, with no push pending.
fn push_misfit(cpu: usize, task: u64, dst: usize) {
    let state = &ACTIVE_BALANCE[cpu];
    state.task.store(task, Ordering::Relaxed);
    state
        .push_cpu
        .store((dst as u32 + 1) | PUSH_FOR_CAPACITY, Ordering::Release);
    NEED_RESCHED[cpu].store(true, Ordering::Release);
}

/// Whether a push is pending on `cpu` for its running task `current`: the
/// executor must get the task back to move it. One load of this CPU's own
/// line when none is.
#[inline]
fn active_push_pending(cpu: usize, current: u64) -> bool {
    let state = &ACTIVE_BALANCE[cpu];
    state.push_cpu.load(Ordering::Relaxed) != 0 && state.task.load(Ordering::Relaxed) == current
}

/// A push that the tick recorded: the task, where it goes, and what for.
#[derive(Copy, Clone)]
struct PendingPush {
    task: u64,
    dst: usize,
    kind: PushKind,
}

/// What a running task is pushed for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PushKind {
    /// A core of its own, or a more preferred one.
    Core,
    /// To be with its process ([`PUSH_FOR_CACHE`]).
    Cache,
    /// More capacity ([`PUSH_FOR_CAPACITY`], [`cpu_capacity::misfit`]).
    Capacity,
}

/// Take `cpu`'s pending push: all of it, or only one naming `task`. Interrupts
/// are masked for the pair, which this CPU's tick writes.
fn take_active_push(cpu: usize, task: Option<u64>) -> Option<PendingPush> {
    let state = ACTIVE_BALANCE.get(cpu)?;
    if state.push_cpu.load(Ordering::Relaxed) == 0 {
        return None;
    }
    narf_lib::sync::without_interrupts(|| {
        let dst = state.push_cpu.load(Ordering::Relaxed);
        let named = state.task.load(Ordering::Relaxed);
        if dst == 0 || task.is_some_and(|task| task != named) {
            return None;
        }
        state.push_cpu.store(0, Ordering::Relaxed);
        Some(PendingPush {
            task: named,
            dst: (dst & !(PUSH_FOR_CACHE | PUSH_FOR_CAPACITY)) as usize - 1,
            kind: match dst {
                _ if dst & PUSH_FOR_CACHE != 0 => PushKind::Cache,
                _ if dst & PUSH_FOR_CAPACITY != 0 => PushKind::Capacity,
                _ => PushKind::Core,
            },
        })
    })
}

/// The push that `cpu` took was carried out (Linux: "Active balancing done, reset
/// the failure counter").
fn active_push_done(cpu: usize) {
    let state = &ACTIVE_BALANCE[cpu];
    state.failed.store(0, Ordering::Relaxed);
    state.cache_failed.store(0, Ordering::Relaxed);
}

/// Whether `slot` may be pushed as `push` says now. The destination is checked
/// again because the decision is a tick old: it must still be an idle CPU on
/// an idle core, so two sources that chose it do not both land there. For a
/// misfit the CPU alone has to be idle ([`cpu_capacity::misfit::may_take`]), and
/// for the cache of its process, which must still prefer that cache
/// (`migrate_llc_task_wrong_dst`). The task passes what an idle
/// thief's steal requires of it, except the cache-hot test, which a running task
/// always fails and Linux's active balance skips (`LBF_ACTIVE_LB`). An idle core
/// takes a task of any cookie (`sched_core_cookie_match`), and a busy one those of
/// its own.
fn active_push_allowed(
    slot: &TaskSlot,
    push: PendingPush,
    now: u64,
    strategy: Option<&dyn crate::steal::StealStrategy>,
) -> bool {
    let dst = push.dst;
    let to = CpuId(dst as u32);
    let free = match push.kind {
        PushKind::Core => {
            cpu_available_idle(dst) && topology::current().is_core_idle(dst, &cpu_sibling_idle)
        }
        PushKind::Cache | PushKind::Capacity => {
            let cookie = slot.awake.core_cookie.load(Ordering::Relaxed);
            cpu_capacity::misfit::may_take(dst, cookie)
        }
    };
    STEAL_ENABLED.load(Ordering::Acquire)
        && narf_lib::smp::is_online(to.0)
        && free
        && slot.rt_reservation.is_none()
        && !matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
        && slot.spec.affinity.allowed.contains(to)
        && slot_is_dispatchable(slot, now)
        && (push.kind != PushKind::Cache || cache_aware::slot_prefers(slot, dst))
        && strategy.is_some_and(|strategy| {
            strategy.allow_steal(to, &policy::TaskMeta::from_slot_at(slot, now))
        })
}

/// The destination of a push pending for `slot`, which `cpu`'s executor is
/// about to requeue: Linux `active_load_balance_cpu_stop` for the task that
/// was running. A push naming another task stays pending for the next round
/// ([`run_pending_active_push`]).
fn active_push_target(cpu: usize, slot: &TaskSlot) -> Option<usize> {
    let push = take_active_push(cpu, Some(slot.id.raw()))?;
    let strategy = crate::steal::snapshot();
    if !active_push_allowed(
        slot,
        push,
        narf_time::now_cycles(),
        strategy.as_deref().map(|s| &**s),
    ) {
        return None;
    }
    active_push_done(cpu);
    Some(push.dst)
}

/// Executor-round handler for a push still pending on `cpu`: the named task
/// did not come back as the slot being requeued (a direct handoff ran it; it
/// stays resident in the queue). Move it out of the queue if it is there and
/// still eligible, as [`run_pending_migration`] does; drop the request
/// otherwise (the task slept, exited or was stolen).
fn run_pending_active_push(cpu: usize) {
    let Some(push) = take_active_push(cpu, None) else {
        return;
    };
    let strategy = crate::steal::snapshot();
    let now = narf_time::now_cycles();
    let cpu_id = CpuId(cpu as u32);
    let slot = policy::with_scheduler(cpu_id, |scheduler| {
        let mut q = READY[cpu].lock();
        let dq = q.as_mut()?;
        let pos = dq.iter().position(|slot| {
            slot.id.raw() == push.task
                && active_push_allowed(slot, push, now, strategy.as_deref().map(|s| &**s))
        })?;
        let slot = dq.remove(pos)?;
        if let Some(scheduler) = scheduler.filter(|p| policy::observes_queue_events(*p)) {
            scheduler.on_task_queue_event(
                cpu_id,
                policy::TaskQueueEvent::Dequeued {
                    task: policy::TaskMeta::from_slot(&slot),
                    reason: policy::TaskDequeueReason::Migrated,
                },
            );
        }
        Some(slot)
    });
    if let Some(slot) = slot {
        active_push_done(cpu);
        enqueue_on(push.dst, slot, policy::TaskEnqueueReason::Migrated);
    }
}

// ── Tick-driven load balancing (Linux `scheduler_tick` -> load_balance) ──────
//
// From a tick, a policy's `on_tick` can drive one of four actions for the
// running task T on CPU C:
//   1. let T keep running        — call nothing
//   2. preempt T with a queued task on C (LOCAL) — `resched_current()`
//   3. migrate the running task elsewhere (rare) — `migrate_task(T, to)`
//   4. migrate a queued task to another CPU + kick — `migrate_task(handle, to)`
// Only 3 and 4 cross CPUs, so only they carry a kick; 1 and 2 are local. To
// decide 3/4 the policy needs cross-CPU load, which it reads via `peer_loads`.
//
// `migrate_task` only RECORDS the request (it runs in the tick ISR, IF=0, so it
// must not mutate a run queue): the core dequeues the named slot and moves it on
// CPU C's next executor round via `run_pending_migration` -> `enqueue_on(to,
// Migrated)`, whose remote path stages onto the target's wake list and kicks it
// (the IPI fires iff the target is idle-halted). One migration request per CPU
// is held at a time — the balance pass sheds at most one task per tick.

/// This CPU has a pending `migrate_task` request. Cheap relaxed-read gate so the
/// executor round pays a single load when nothing is pending (the common case).
static MIGRATE_PENDING: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// The pending request itself: `(task_id, target_cpu)`. Touched from both the
/// tick ISR (`migrate_task`) and task context (`run_pending_migration`), so it
/// uses an IRQ-masking lock (the ISR can't be interrupted while the executor
/// holds it, and vice-versa).
static PENDING_MIGRATE: [SharedRegistryLock<Option<(u64, u32)>>; narf_lib::percpu::MAX_CPUS] =
    [const { SharedRegistryLock::new(None) }; narf_lib::percpu::MAX_CPUS];

/// Fill `buf` with a load snapshot of every balance-eligible CPU and return the
/// filled prefix — NARF's analogue of the per-CPU stats Linux `load_balance`
/// reads from each `rq`. A policy calls this from `on_tick` to decide whether
/// (and where) to shed work; size `buf` to the CPU count
/// ([`narf_lib::smp::cpu_id_bound`]). On the tick path prefer
/// [`for_each_peer_load`]: a `MAX_CPUS`-wide buffer is 16 KiB of stack.
///
/// Cheap and ISR-safe: per CPU it takes a single `try_lock` + O(1) `len()` (never
/// walks a peer's queue), then releases. A CPU whose queue is momentarily
/// contended (mid-dispatch, a remote wake/steal in flight) is reported BUSY
/// (`nr_queued = u16::MAX`) rather than empty — matching `select_fork_cpu`'s
/// contended-is-busy convention, so the balancer never mistakes a busy CPU for a
/// light target. Only `Active`/`Idle` CPUs are included; a `Draining`/`Starting`
/// CPU is not a migration target and is skipped. `nr_queued` is the runnable
/// queue length; sleepers are absent exactly as they are from Linux's
/// `rq->nr_running`.
pub fn peer_loads(buf: &mut [policy::CpuLoad]) -> &[policy::CpuLoad] {
    let mut n = 0usize;
    for_each_peer_load(|load| {
        if let Some(slot) = buf.get_mut(n) {
            *slot = load;
            n += 1;
        }
    });
    &buf[..n]
}

/// [`peer_loads`] one record at a time, with no buffer: `f` sees every
/// balance-eligible CPU's load in CPU order.
pub fn for_each_peer_load(mut f: impl FnMut(policy::CpuLoad)) {
    for c in 0..narf_lib::smp::cpu_id_bound() {
        if c != 0 && !narf_lib::smp::is_online(c as u32) {
            continue;
        }
        // Balance-eligible lifecycle only; a Draining/Starting CPU won't drain a
        // migrated task (it parks on lifecycle state, not a work re-scan).
        if !matches!(
            policy::cpu_state(CpuId(c as u32)),
            policy::CpuState::Active | policy::CpuState::Idle
        ) {
            continue;
        }
        // O(1) queued length under try_lock; contended => reported busy.
        let nr = match READY[c].try_lock() {
            Some(g) => g
                .as_ref()
                .map(|d| d.len().min(u16::MAX as usize) as u16)
                .unwrap_or(0),
            None => u16::MAX,
        };
        f(policy::CpuLoad {
            cpu: CpuId(c as u32),
            nr_queued: nr,
            idle: CPU_HALTED[c].load(Ordering::SeqCst),
            vfloor: vfloor(c, SchedClass::Default),
        });
    }
}

/// Request that the task named by `handle` migrate off the current CPU to `to` —
/// NARF's analogue of Linux moving a task in `load_balance` / active migration. A
/// side effect a policy issues from [`policy::Scheduler::on_tick`] (actions 3/4;
/// see the module note above). Records the request only; the current CPU's next
/// executor round dequeues the slot and performs the move + kick. No-op for a
/// self-target or an out-of-range CPU. The core re-validates at move time, so a
/// task that parked, throttled, exited, or lost affinity to `to` in between is
/// simply not moved.
pub fn migrate_task(handle: policy::TaskHandle, to: CpuId) {
    let cpu = narf_lib::percpu::current_cpu();
    let target = to.0 as usize;
    if cpu >= narf_lib::percpu::MAX_CPUS || target >= narf_lib::percpu::MAX_CPUS || target == cpu {
        return;
    }
    *PENDING_MIGRATE[cpu].lock() = Some((handle.task_id().raw(), to.0));
    MIGRATE_PENDING[cpu].store(true, Ordering::Release);
}

/// Whether `slot` may be pushed off its CPU to `to`: `to` must be in the task's
/// affinity, a user/address-space task only migrates once user-task SMP is enabled
/// (mirroring the steal floor), and — like the pull side (`try_steal_from`) — a
/// just-run, cache-hot task is left in place rather than bounced. A realtime
/// task is exempt from the cache-hot window: `migration_cost` must not keep
/// an RT task queued behind a stronger RT task while a weaker CPU runs fair
/// work (Linux's RT push/pull has no `task_hot` gate). An admitted RT
/// reservation stays pinned to its admission CPU.
fn push_migratable(slot: &TaskSlot, to: CpuId, now: u64) -> bool {
    if slot.rt_reservation.is_some() {
        return false;
    }
    if slot.awake.mm.is_user() && !user_task_smp_enabled() {
        return false;
    }
    if !slot.spec.affinity.allowed.contains(to) {
        return false;
    }
    !migration_hot_for(slot, now, tunables::migration_cost_cycles())
}

/// The cache-hot test as migration paths apply it: every class but
/// realtime and deadline (Linux's RT/DL push/pull has no `task_hot`
/// gate). See [`push_migratable`].
#[inline]
fn migration_hot_for(slot: &TaskSlot, now: u64, migration_cost: u64) -> bool {
    !matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
        && task_is_migration_hot(
            slot.awake.last_run_cycles.load(Ordering::Acquire),
            now,
            migration_cost,
        )
}

/// Executor-round handler for a pending [`migrate_task`] on `cpu`: dequeue the
/// named slot (re-validated) and hand it to `enqueue_on(target, Migrated)`, which
/// stages it on the target's wake list and kicks it. Runs outside the tick ISR,
/// so the queue mutation + possible target IPI are legal here. The `READY[cpu]`
/// lock is dropped before `enqueue_on` (which locks the target's state) to avoid
/// a `READY[cpu]` -> target inversion.
fn run_pending_migration(cpu: usize) {
    let pending = {
        let mut g = PENDING_MIGRATE[cpu].lock();
        MIGRATE_PENDING[cpu].store(false, Ordering::Release);
        g.take()
    };
    let Some((task_id, target_raw)) = pending else {
        return;
    };
    // Linux runs a policy-requested rebalance from `SCHED_SOFTIRQ`.
    let _softirq = narf_lib::kstat::softirq_enter(narf_lib::kstat::vector::SCHED);
    let target = target_raw as usize;
    if target >= narf_lib::percpu::MAX_CPUS
        || target == cpu
        || !narf_lib::smp::is_online(target_raw)
        // Lifecycle re-check (state may have changed since the tick chose it): a
        // Draining/Starting CPU won't drain a migrated task, so never push there.
        || !matches!(
            policy::cpu_state(CpuId(target_raw)),
            policy::CpuState::Active | policy::CpuState::Idle
        )
    {
        return;
    }
    let to = CpuId(target_raw);
    let now = narf_time::now_cycles();
    let cpu_id = CpuId(cpu as u32);
    // Select + remove the slot AND notify the source policy of the dequeue under
    // the (CPU_SCHEDULERS[cpu] -> READY[cpu]) lock order; `enqueue_on` runs after
    // both drop. The `Dequeued{Migrated}` event pairs with the target side's
    // `Enqueued{Migrated}`, so an observing policy's per-task shadow stays balanced.
    let slot = policy::with_scheduler(cpu_id, |scheduler| {
        let mut q = READY[cpu].lock();
        let dq = q.as_mut()?;
        let pos = dq.iter().position(|s| {
            s.id.raw() == task_id && slot_is_dispatchable(s, now) && push_migratable(s, to, now)
        })?;
        let slot = dq.remove(pos)?;
        if let Some(scheduler) = scheduler.filter(|p| policy::observes_queue_events(*p)) {
            scheduler.on_task_queue_event(
                cpu_id,
                policy::TaskQueueEvent::Dequeued {
                    task: policy::TaskMeta::from_slot(&slot),
                    reason: policy::TaskDequeueReason::Migrated,
                },
            );
        }
        Some(slot)
    });
    if let Some(slot) = slot {
        enqueue_on(target, slot, policy::TaskEnqueueReason::Migrated);
    }
}

/// Run the installed policy's per-tick hook for the running task (Linux
/// `task_tick`). Called once per timer tick from the preempt path. Reads the
/// cached `CURRENT_SCHED` snapshot (id-guarded; a stale snapshot → skip) to form
/// the lean context, then invokes `on_tick` under the same non-blocking
/// (`try_lock`) discipline as `wake_preempt_policy_check` — best-effort and
/// IRQ-safe: on policy-slot or run-queue contention the tick is simply skipped.
/// The policy forces a reschedule, if it wants one, by calling
/// `resched_current()` inside `on_tick`; this returns nothing.
pub(crate) fn scheduler_on_tick(current_id: u64, elapsed: u64) {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= CURRENT_SCHED.len() {
        return;
    }
    let snap = &CURRENT_SCHED[cpu];
    if snap.id.load(Ordering::Relaxed) != current_id {
        return;
    }
    let dispatch_vruntime = snap.vruntime.load(Ordering::Relaxed);
    let class = SchedClass::from_rank(snap.class_rank.load(Ordering::Relaxed));
    let ctx = policy::CpuSchedContext {
        cpu: CpuId(cpu as u32),
        topology: topology::current(),
        vfloor: vfloor(cpu, class),
        elapsed,
        quantum_unit: policy::active_quantum_unit(),
        current: policy::CurrentTask {
            id: TaskId(current_id),
            class,
            priority: crate::priority::Priority(snap.priority.load(Ordering::Relaxed)),
            batch: snap.batch.load(Ordering::Relaxed),
            vruntime: dispatch_vruntime,
            vdeadline: snap.vdeadline.load(Ordering::Relaxed),
            cgroup: priority::CgroupCpuConfig {
                weight: snap.cgroup_weight.load(Ordering::Relaxed),
                idle: snap.cgroup_idle.load(Ordering::Relaxed),
                ..Default::default()
            },
            boost_level: snap.boost_level.load(Ordering::Relaxed),
        },
    };
    let cpu_id = CpuId(cpu as u32);
    let _ = policy::try_with_scheduler(cpu_id, |scheduler| {
        if let Some(s) = scheduler {
            if let Some(q) = READY[cpu].try_lock() {
                if let Some(d) = q.as_ref() {
                    s.on_tick(&ctx, &policy::RunQueue::projected(d));
                }
            }
        }
    });
}

// ── Wake→run race instrument (boot flag `wake_race`) ────────────────────
// Nails the redis in-guest p99 tail: is a just-woken task's dispatch delayed
// because the executor HLTed despite it being runnable (LOST-WAKEUP), or
// because it simply waited extra round-robin passes (PURE ORDERING)? Every
// external wake stamps the wake cycle + this CPU's HALT_GEN; dispatch measures
// wake→run latency and whether HALT_GEN advanced (a real HLT ran in between).
// Default off — a single relaxed load gates the hot wake/dispatch paths.
static WAKE_RACE_ENABLED: AtomicBool = AtomicBool::new(false);
/// Per-CPU count of committed idle HLTs (`idle_halt_then_disable`). Bumped once
/// per real halt so a wake→dispatch that spans a halt is detectable.
static HALT_GEN: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
/// wake→run latency buckets (µs): <1,<5,<10,<25,<50,<100,<150,<200,<300,>=300.
const WR_BOUNDS_US: [u64; 9] = [1, 5, 10, 25, 50, 100, 150, 200, 300];
static WR_HIST: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
/// Of the samples in each bucket, how many spanned ≥1 HLT (lost-wakeup).
static WR_HIST_HALTED: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
static WR_SAMPLES: AtomicU64 = AtomicU64::new(0);
static WR_MAX_US: AtomicU64 = AtomicU64::new(0);
const WR_DUMP_EVERY: u64 = 20_000;

/// One specific task id (0 = none) whose wake→run samples are ALSO recorded in
/// a SEPARATE histogram, so a single hot task (e.g. the RX forwarder — which
/// wakes on an IRQ waiter, NOT `wake_io_owner`, so `io_next` can't touch it) can
/// be isolated from the aggregate. Registered by the task itself via
/// `wake_race_track`. This is the RX-side blind spot `rxtx_hist` can't see
/// (it starts at `handle_in_established`, already inside the forwarder's run).
static WAKE_RACE_TRACK: AtomicU64 = AtomicU64::new(0);
static WR_FWD_HIST: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
static WR_FWD_HALTED: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
static WR_FWD_SAMPLES: AtomicU64 = AtomicU64::new(0);
static WR_FWD_MAX_US: AtomicU64 = AtomicU64::new(0);
const WR_FWD_DUMP_EVERY: u64 = 5_000;

/// Enable the wake→run race instrument (boot param `wake_race`).
pub fn enable_wake_race() {
    WAKE_RACE_ENABLED.store(true, Ordering::Release);
}

/// Register `task_id` as the extra task tracked in the forwarder histogram.
/// Called by the RX forwarder on its first poll when `wake_race` is on. No-op
/// when the instrument is off, so it costs nothing in normal boots.
pub fn wake_race_track(task_id: u64) {
    if WAKE_RACE_ENABLED.load(Ordering::Relaxed) {
        WAKE_RACE_TRACK.store(task_id, Ordering::Relaxed);
    }
}

/// Wake side, before the runnable bit is set ([`WakeCell::publish_wake`]):
/// stamp the wake cycle (the start of Linux's `sched_info` run delay) and, for
/// the wake-race instrument, the home CPU's current HALT_GEN.
#[inline]
fn wake_race_stamp(cell: &WakeCell) {
    cell.wake_cyc
        .store(narf_time::now_cycles(), Ordering::Relaxed);
    // The task becomes runnable on its home CPU (`psi_enqueue`).
    if let Some(cputime) = cell.cputime.as_ref() {
        let home = cell.cpu.load(Ordering::Relaxed) as usize;
        cputime.psi.wake(home);
        if uclamp::used() {
            uclamp::note_wake(&cputime.clamps, home);
        }
        cputime.trace.wake(home);
    }
    if !WAKE_RACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let home = cell.cpu.load(Ordering::Relaxed) as usize;
    let g = HALT_GEN
        .get(home)
        .map_or(0, |halts| halts.load(Ordering::Relaxed));
    cell.wake_halt_gen.store(g, Ordering::Relaxed);
}

/// `wake_up_new_task`: the task of `cell` is about to be runnable on `cpu` for
/// the first time.
#[inline]
fn trace_new_task(cell: &WakeCell, cpu: usize) {
    if tracepoint::enabled(Tp::SchedWakeupNew) {
        if let Some(cputime) = cell.cputime.as_ref() {
            tracepoint::sched_wakeup_new(&cputime.trace.info(), cpu);
        }
    }
}

/// `set_task_cpu`: the task of `cell` goes from the CPU `from` to `to`.
#[inline]
fn trace_migration(cell: &WakeCell, from: usize, to: usize) {
    if tracepoint::enabled(Tp::SchedMigrateTask) {
        if let Some(cputime) = cell.cputime.as_ref() {
            tracepoint::sched_migrate_task(&cputime.trace.info(), from, to);
        }
    }
}

/// Wake-to-run delays at least this long are kept for the stall watchdog
/// to report (a woken task that waited a second for its CPU: a lost kick or
/// a CPU monopolised by something that does not reach a scheduling point).
const LONG_RUN_DELAY_NS: u64 = 1_000_000_000;

/// Per CPU, the longest wake-to-run delay (cycles) of at least
/// [`LONG_RUN_DELAY_NS`] since the watchdog last took it, and its task.
#[repr(C, align(64))]
struct LongRunDelay {
    cycles: AtomicU64,
    task: AtomicU64,
}

static LONG_RUN_DELAY: [LongRunDelay; narf_lib::percpu::MAX_CPUS] = [const {
    LongRunDelay {
        cycles: AtomicU64::new(0),
        task: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

#[inline]
fn note_long_run_delay(cpu: usize, task: u64, waited: u64) {
    let Some(slot) = LONG_RUN_DELAY.get(cpu) else {
        return;
    };
    if waited < narf_time::ns_to_cycles(LONG_RUN_DELAY_NS)
        || waited <= slot.cycles.load(Ordering::Relaxed)
    {
        return;
    }
    // Only the time in which the CPU could have run it.
    let served = EXECUTOR_PRESENCE[cpu].entered.load(Ordering::Relaxed);
    let waited = waited.min(narf_time::now_cycles().saturating_sub(served));
    if waited < narf_time::ns_to_cycles(LONG_RUN_DELAY_NS) {
        return;
    }
    // Two stores, read together only by the watchdog: a torn pair names
    // one of two long waiters, which is still a report worth having.
    slot.task.store(task, Ordering::Relaxed);
    slot.cycles.store(waited, Ordering::Release);
}

/// Take `cpu`'s longest wake-to-run delay of at least a second since the last
/// call: `(task, ns)`. The stall watchdog reports it.
pub fn dbg_take_long_run_delay(cpu: usize) -> Option<(u64, u64)> {
    let slot = LONG_RUN_DELAY.get(cpu)?;
    let cycles = slot.cycles.swap(0, Ordering::Acquire);
    (cycles != 0).then(|| {
        (
            slot.task.load(Ordering::Relaxed),
            narf_time::cycles_to_ns(cycles),
        )
    })
}

/// Dispatch side: a slot with a set awake flag is about to run on `cpu`. Charge
/// the wake→run delay to this CPU's and the task's `sched_info` (Linux
/// `sched_info_arrive`), and for the wake-race instrument record the latency
/// and whether a HLT intervened since the wake.
#[inline]
fn wake_race_dispatch(cell: &WakeCell, cpu: usize) {
    let w = cell.take_wake_stamp();
    let now = if w == 0 { 0 } else { narf_time::now_cycles() };
    let waited = now.saturating_sub(w);
    schedstat::note_dispatch(waited);
    if let Some(cputime) = cell.cputime.as_ref() {
        cputime.note_run_delay(waited);
    }
    note_long_run_delay(cpu, cell.task, waited);
    if w == 0 || !WAKE_RACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let us = narf_time::cycles_to_ns(now.wrapping_sub(w)) / 1000;
    let halted = cpu < HALT_GEN.len()
        && HALT_GEN[cpu].load(Ordering::Relaxed) != cell.wake_halt_gen.load(Ordering::Relaxed);
    let mut idx = WR_BOUNDS_US.len();
    for (i, b) in WR_BOUNDS_US.iter().enumerate() {
        if us < *b {
            idx = i;
            break;
        }
    }
    WR_HIST[idx].fetch_add(1, Ordering::Relaxed);
    if halted {
        WR_HIST_HALTED[idx].fetch_add(1, Ordering::Relaxed);
    }
    WR_MAX_US.fetch_max(us, Ordering::Relaxed);
    // Same sample, also folded into the isolated per-task (forwarder) histogram.
    let track = WAKE_RACE_TRACK.load(Ordering::Relaxed);
    if track != 0 && cell.task == track {
        WR_FWD_HIST[idx].fetch_add(1, Ordering::Relaxed);
        if halted {
            WR_FWD_HALTED[idx].fetch_add(1, Ordering::Relaxed);
        }
        WR_FWD_MAX_US.fetch_max(us, Ordering::Relaxed);
        let fnn = WR_FWD_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
        if fnn % WR_FWD_DUMP_EVERY == 0 {
            let mut c = [0u64; 10];
            let mut h = [0u64; 10];
            for i in 0..10 {
                c[i] = WR_FWD_HIST[i].load(Ordering::Relaxed);
                h[i] = WR_FWD_HALTED[i].load(Ordering::Relaxed);
            }
            narf_console::klog!(
                "[wake_race:fwd] n={} <1:{}({}) <5:{}({}) <10:{}({}) <25:{}({}) <50:{}({}) <100:{}({}) <150:{}({}) <200:{}({}) <300:{}({}) >=300:{}({}) max={}us",
                fnn, c[0],h[0], c[1],h[1], c[2],h[2], c[3],h[3], c[4],h[4],
                c[5],h[5], c[6],h[6], c[7],h[7], c[8],h[8], c[9],h[9],
                WR_FWD_MAX_US.load(Ordering::Relaxed)
            );
        }
    }
    let n = WR_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if n % WR_DUMP_EVERY == 0 {
        let mut c = [0u64; 10];
        let mut h = [0u64; 10];
        for i in 0..10 {
            c[i] = WR_HIST[i].load(Ordering::Relaxed);
            h[i] = WR_HIST_HALTED[i].load(Ordering::Relaxed);
        }
        // Each bucket prints total(halted). A tail bucket with halted≈total ⇒
        // lost-wakeup; halted≈0 ⇒ pure round-robin ordering.
        narf_console::klog!(
            "[wake_race] n={} <1:{}({}) <5:{}({}) <10:{}({}) <25:{}({}) <50:{}({}) <100:{}({}) <150:{}({}) <200:{}({}) <300:{}({}) >=300:{}({}) max={}us",
            n, c[0],h[0], c[1],h[1], c[2],h[2], c[3],h[3], c[4],h[4],
            c[5],h[5], c[6],h[6], c[7],h[7], c[8],h[8], c[9],h[9],
            WR_MAX_US.load(Ordering::Relaxed)
        );
    }
}

/// Per-CPU periodic-budget boundaries for the currently polling slot. Zero
/// means no period budget. The timer trap reads these without touching the
/// private task slot or accounting object.
static CURRENT_BUDGET_SOFT_END: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
static CURRENT_BUDGET_HARD_END: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
static CURRENT_BUDGET_BORROWING: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// Installed at boot: sends a fixed reschedule IPI to `cpu`. A hook (not
/// a direct call) keeps `narf-scheduler` free of an `narf-interrupts`
/// dependency. `0` = not installed (single-CPU / pre-boot) → no IPI.
static RESCHED_IPI_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the reschedule-IPI sender (boot installs the x2APIC ICR write).
pub fn set_resched_ipi_hook(f: fn(u32)) {
    RESCHED_IPI_HOOK.store(f as usize, Ordering::Release);
}

/// CPU-state edge hook for the built-in cpufreq governor (Linux
/// `cpufreq_update_util` analogue: the governor learns about
/// Idle↔Active transitions from the scheduler instead of polling
/// for them). `0` = not installed → no notification. A hook (not
/// a direct call) keeps `narf-scheduler` free of a `power`
/// dependency; the governor installs it once from `start_workers`.
static CPU_STATE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the CPU-state edge hook. The hook runs in the scheduler's
/// `notify_cpu_state` path, after the run-queue/lifecycle locks
/// are released, on every CPU-state edge — so it must be
/// nonblocking, must not allocate, and must not take any scheduler
/// lock. It may run in interrupt context; a hook that needs more
/// than atomics must defer the work (e.g. via a stored waker).
pub fn set_cpu_state_hook(f: fn(CpuId, CpuState, CpuState)) {
    CPU_STATE_HOOK.store(f as usize, Ordering::Release);
}

/// The installed CPU-state edge hook, if any.
pub(crate) fn cpu_state_hook() -> Option<fn(CpuId, CpuState, CpuState)> {
    let p = CPU_STATE_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: `p` was set by `set_cpu_state_hook` from a
    // `fn(CpuId, CpuState, CpuState)`.
    Some(unsafe { core::mem::transmute::<usize, fn(CpuId, CpuState, CpuState)>(p) })
}

/// Frequency-hint hook for the built-in cpufreq governor (Linux
/// `cpufreq_update_util` with a value: the governor's schedutil input
/// is the scheduler's utilisation, and a policy that knows its
/// workload may state the frequency directly). `0` = not installed →
/// hints are dropped. A hook (not a direct call) keeps
/// `narf-scheduler` free of a `power` dependency; the governor
/// installs it once from `start_workers`.
static FREQ_HINT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the frequency-hint hook. The hook runs wherever a policy
/// calls [`CpuSchedContext::set_freq_hint`] / [`set_freq_hint`] —
/// inside a policy hook, possibly in interrupt context — so it must
/// be nonblocking, must not allocate, and must not take any scheduler
/// lock. It may run in interrupt context; a hook that needs more
/// than atomics must defer the work (e.g. via a stored waker), as
/// the cpufreq side does.
pub fn set_freq_hint_hook(f: fn(CpuId, policy::FreqHint)) {
    FREQ_HINT_HOOK.store(f as usize, Ordering::Release);
}

/// Who wants to know that a task goes on after a wait for I/O. 0: nobody.
static IO_WAIT_END_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Have `f` called on a CPU when a task goes on there after it waited for I/O,
/// as Linux calls `cpufreq_update_util` with `SCHED_CPUFREQ_IOWAIT` when it puts
/// such a task on a run queue. In the task's context. `f` may not sleep or
/// allocate.
pub fn set_io_wait_end_hook(f: fn()) {
    IO_WAIT_END_HOOK.store(f as usize, Ordering::Release);
}

/// A task goes on after it waited for I/O.
#[inline]
pub(crate) fn note_io_wait_end() {
    let hook = IO_WAIT_END_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return;
    }
    // SAFETY: the only value but 0 is a `fn()`, from `set_io_wait_end_hook`.
    let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
    f();
}

/// Deliver a frequency hint for `cpu` to the installed governor hook,
/// if any. No-op while no governor installed one. This is the
/// context-less form of [`CpuSchedContext::set_freq_hint`], for the
/// hooks that take no context (`on_install`, `on_cpu_attach` /
/// `on_cpu_detach`, `on_task_queue_event`) and for policy background
/// logic.
#[inline]
pub fn set_freq_hint(cpu: CpuId, hint: policy::FreqHint) {
    let p = FREQ_HINT_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return;
    }
    // SAFETY: `p` was set by `set_freq_hint_hook` from a
    // `fn(CpuId, FreqHint)`.
    let f: fn(CpuId, policy::FreqHint) =
        unsafe { core::mem::transmute::<usize, fn(CpuId, policy::FreqHint)>(p) };
    f(cpu, hint);
}

/// Hook to arm a one-shot architecture clockevent at the given cycle value
/// (x86 boot wires `apic::arm_tsc_deadline_if_earlier`). Used for execution
/// budget boundaries, budget replenishment, and restarting the periodic
/// tick on leaving tickless idle. Idle does not arm a recovery deadline;
/// wake delivery relies on the halted-publish/recheck handshake below.
/// `0` = not installed (single-CPU / pre-boot).
static IDLE_BACKSTOP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the scheduler deadline arm (boot installs the LAPIC TSC-deadline
/// write). The historical name is retained for API compatibility.
pub fn set_idle_backstop_hook(f: fn(u64)) {
    IDLE_BACKSTOP_HOOK.store(f as usize, Ordering::Release);
}

/// Installed at boot: retarget the running CPU's kernel-entry stack (TSS.rsp0
/// and the SYSCALL `gs:[8]` kernel_stack_top) to `top`, so a trap/syscall from
/// the currently-running user task lands on THAT task's own kernel stack
/// (Linux `update_task_stack` model). `top == 0` restores the per-CPU baseline
/// (the boot-time rsp0 stack). A hook keeps `narf-scheduler` free of an
/// `narf-frame` dependency (frame owns the TSS / PerCpu). `0`-ptr = not
/// installed (single-CPU / pre-boot) → no-op.
#[cfg(target_arch = "x86_64")]
static SET_KERNEL_STACK_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the per-task kernel-stack retargeting (boot installs the TSS.rsp0 +
/// `gs:[8]` write + lazy per-CPU baseline capture).
#[cfg(target_arch = "x86_64")]
pub fn set_kernel_stack_hook(f: fn(u64)) {
    SET_KERNEL_STACK_HOOK.store(f as usize, Ordering::Release);
}

/// Reads the running CPU's current SYSCALL kernel-stack top (`gs:[8]`). Boot
/// installs `percpu::kernel_stack_top`. Used by `poll_to_yield` to snapshot the
/// rsp0 that was live on entry so a NESTED poll (a stackful task pumping
/// `poll_one_round` from a sync wait) restores the OUTER task's stack top on
/// switch-back instead of blindly resetting to the executor baseline — which
/// would leave the outer user task's subsequent syscalls landing on the
/// executor stack and corrupting its saved switch context.
#[cfg(target_arch = "x86_64")]
static GET_KERNEL_STACK_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the kernel-stack-top reader (boot installs `percpu::kernel_stack_top`).
#[cfg(target_arch = "x86_64")]
pub fn set_get_kernel_stack_hook(f: fn() -> u64) {
    GET_KERNEL_STACK_HOOK.store(f as usize, Ordering::Release);
}

/// Current rsp0 / `gs:[8]` top, or 0 if no reader is installed.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn current_kernel_stack_top() -> u64 {
    let p = GET_KERNEL_STACK_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return 0;
    }
    // SAFETY: `p` was stored by `set_get_kernel_stack_hook` from a `fn() -> u64`.
    let f: fn() -> u64 = unsafe { core::mem::transmute::<usize, fn() -> u64>(p) };
    f()
}

/// Point the running CPU's kernel-entry stack at `top` (or, when `top == 0`,
/// restore the per-CPU baseline). No-op if no hook is installed.
///
/// Wired into the stackful switch-in/out path (`poll_to_yield`) for the
/// per-task-own-stack model.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn retarget_kernel_stack(top: u64) {
    let p = SET_KERNEL_STACK_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return;
    }
    // SAFETY: `p` was stored by `set_kernel_stack_hook` from a real `fn(u64)`.
    let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(p) };
    f(top);
}

/// Arm the architecture clockevent no later than `deadline`.
fn arm_scheduler_deadline(deadline: u64) {
    let p = IDLE_BACKSTOP_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return;
    }
    // SAFETY: `p` was set by `set_idle_backstop_hook` from a `fn(u64)`.
    let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(p) };
    f(deadline);
}

/// Cache-line-isolated read-only telemetry written by the executing CPU.
/// Watchdog and test readers aggregate all CPUs only when they need a snapshot,
/// keeping remote-wake and bounded-completion paths off shared counter lines.
#[repr(C, align(64))]
struct SchedulerTelemetry {
    /// Reschedule IPIs this CPU sent (wakes, reschedule requests, kicks).
    resched_sent: AtomicU64,
    /// Remote wakes/requests that needed no IPI: the target is awake and
    /// already has the notification pending.
    resched_skip: AtomicU64,
    /// Remote wakes/requests that ended a polling idle with a store instead
    /// of an IPI (Linux `set_nr_if_polling` / `sched_wake_idle_without_ipi`).
    resched_poll_skip: AtomicU64,
    /// Remote wakes to a CPU halted in its executor whose kick was already
    /// in flight from the wake that set its notification.
    resched_dup_skip: AtomicU64,
    forward_progress: AtomicU64,
    /// Scheduling points this CPU's top-level executor has passed (a round
    /// started, a polled task returned, a direct handoff). Written only by
    /// the owning CPU (see [`note_sched_pass`]).
    sched_passes: AtomicU64,
    /// `sched_passes + 1` as this CPU's timer tick last saw it while wakes
    /// were staged here (see [`kick_idle_balance_from_tick`]). Owner-only.
    staged_tick_pass: AtomicU64,
    /// Staged wakes this CPU pulled from other CPUs as an idle thief.
    staged_pulls: AtomicU64,
    /// Back-off state of this CPU's idle-balance kick during one stall: the
    /// number of entries staged at the last stalled tick in the high half,
    /// stalled ticks since that number last changed in the low half (see
    /// [`staged_kick_backoff`]). Owner-only, written from its tick.
    staged_kick: AtomicU64,
    /// Cycle stamp of this CPU's latest scheduling point (see
    /// [`note_sched_pass`]). Owner-written; wakers, enqueuers and idle thieves
    /// read it to tell a CPU that is not rescheduling from one that is
    /// ([`cpu_not_rescheduling`]).
    sched_pass_cycles: AtomicU64,
}

impl SchedulerTelemetry {
    const fn new() -> Self {
        Self {
            resched_sent: AtomicU64::new(0),
            resched_skip: AtomicU64::new(0),
            resched_poll_skip: AtomicU64::new(0),
            resched_dup_skip: AtomicU64::new(0),
            forward_progress: AtomicU64::new(0),
            sched_passes: AtomicU64::new(0),
            staged_tick_pass: AtomicU64::new(0),
            staged_pulls: AtomicU64::new(0),
            staged_kick: AtomicU64::new(0),
            sched_pass_cycles: AtomicU64::new(0),
        }
    }
}

const _: () = assert!(core::mem::size_of::<SchedulerTelemetry>() == 128);

static SCHEDULER_TELEMETRY: [SchedulerTelemetry; narf_lib::percpu::MAX_CPUS] =
    [const { SchedulerTelemetry::new() }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn local_scheduler_telemetry() -> &'static SchedulerTelemetry {
    &SCHEDULER_TELEMETRY[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
}

fn sum_scheduler_telemetry(select: fn(&SchedulerTelemetry) -> &AtomicU64) -> u64 {
    SCHEDULER_TELEMETRY.iter().fold(0u64, |total, cpu| {
        total.wrapping_add(select(cpu).load(Ordering::Relaxed))
    })
}

/// Publish a completed unit of kernel work to fatal-path watchdogs.
///
/// Long operations can legitimately remain inside one syscall for seconds
/// (for example, faulting a desktop's DSOs from a block device). Callers mark
/// bounded completions so watchdogs distinguish that work from a true stall.
#[inline]
pub fn note_forward_progress() {
    local_scheduler_telemetry()
        .forward_progress
        .fetch_add(1, Ordering::Relaxed);
}

/// Per CPU: whether it is inside its executor — a dispatch loop
/// ([`run_forever`], [`run_until_empty`]) or a driven round
/// ([`poll_one_round`]), including every task poll those make — and since
/// when. A CPU outside its executor runs synchronous code that does not
/// serve its queue by design: the boot CPU's initcalls, a kernel-test
/// harness, a `block_on` bridge before the executor starts. The stall
/// watchdog judges a CPU's queue only while this says it is being served,
/// as Linux's workqueue watchdog judges pools only once workqueues run.
/// Written on executor entry and exit and after a sleep of the system, never
/// per poll.
#[repr(C, align(64))]
struct ExecutorPresence {
    /// Executor scopes this CPU is inside (they nest: a task poll may
    /// drive a round of its own).
    depth: AtomicU32,
    /// Cycle counter when the outermost scope was entered, or at
    /// [`touch_stall_watchdog`] since then.
    entered: AtomicU64,
}

static EXECUTOR_PRESENCE: [ExecutorPresence; narf_lib::percpu::MAX_CPUS] = [const {
    ExecutorPresence {
        depth: AtomicU32::new(0),
        entered: AtomicU64::new(0),
    }
};
    narf_lib::percpu::MAX_CPUS];

/// This CPU is inside its executor until the scope drops.
struct ExecutorScope {
    cpu: usize,
}

impl ExecutorScope {
    #[inline]
    fn enter(cpu: usize) -> Self {
        let presence = &EXECUTOR_PRESENCE[cpu];
        if presence.depth.load(Ordering::Relaxed) == 0 {
            presence
                .entered
                .store(narf_time::now_cycles(), Ordering::Relaxed);
        }
        presence.depth.fetch_add(1, Ordering::Release);
        Self { cpu }
    }
}

impl Drop for ExecutorScope {
    #[inline]
    fn drop(&mut self) {
        EXECUTOR_PRESENCE[self.cpu]
            .depth
            .fetch_sub(1, Ordering::Release);
    }
}

/// The cycle since which `cpu` serves its queue in its executor, or `None` while
/// it is outside it (see [`ExecutorPresence`]). Two loads; never blocks.
pub fn dbg_cpu_in_executor(cpu: usize) -> Option<u64> {
    let presence = EXECUTOR_PRESENCE.get(cpu)?;
    (presence.depth.load(Ordering::Acquire) != 0).then(|| presence.entered.load(Ordering::Relaxed))
}

/// `touch_all_softlockup_watchdogs` and `wq_watchdog_touch`: no CPU ran a task
/// on purpose up to now, as while the system is suspended to idle. The stall
/// watchdog starts to count again. Call it only while no other CPU does run
/// tasks: they are parked ([`cpu_lifecycle::cpu_park`]).
pub fn touch_stall_watchdog() {
    let now = narf_time::now_cycles();
    let cpus = EXECUTOR_PRESENCE.iter().enumerate();
    for (cpu, presence) in cpus.take(narf_lib::smp::cpu_id_bound()) {
        presence.entered.store(now, Ordering::Relaxed);
        note_sched_pass(cpu);
    }
}

/// Count one scheduling point on `cpu`: a dispatch round started, a polled
/// task returned to the executor, or one task handed the CPU directly to
/// another. Only the owning CPU writes the counter and its time stamp, so
/// plain loads/stores are enough and no locked instruction is issued.
#[inline]
pub(crate) fn note_sched_pass(cpu: usize) {
    if let Some(telemetry) = SCHEDULER_TELEMETRY.get(cpu) {
        let passes = telemetry.sched_passes.load(Ordering::Relaxed);
        telemetry
            .sched_passes
            .store(passes.wrapping_add(1), Ordering::Relaxed);
        telemetry
            .sched_pass_cycles
            .store(narf_time::now_cycles(), Ordering::Relaxed);
    }
}

/// How long a CPU that is awake may go without passing a scheduling point
/// before wakers, enqueuers and idle thieves stop treating it as about to run
/// what is queued for it. One millisecond: far longer than a healthy executor
/// takes between scheduling points, and far shorter than any wait a user would
/// notice.
const NOT_RESCHEDULING_NS: u64 = 1_000_000;

/// Whether `cpu` is awake but has passed no scheduling point for
/// [`NOT_RESCHEDULING_NS`]: inside a long task poll or kernel section, or
/// stuck in executor maintenance, possibly with interrupts masked. Work
/// queued there waits for it, and a reschedule IPI does not help when its
/// interrupts are masked. A halted CPU is not counted: an IPI wakes it.
///
/// Reads the halted flag and the owner's pass stamp (two loads on lines the
/// owner writes); never blocks. The answer is advisory: whoever acts on it
/// re-checks ownership under the usual locks.
#[inline]
fn cpu_not_rescheduling(cpu: usize, now: u64) -> bool {
    let (Some(halted), Some(telemetry)) = (CPU_HALTED.get(cpu), SCHEDULER_TELEMETRY.get(cpu))
    else {
        return false;
    };
    !halted.load(Ordering::Acquire)
        && now.saturating_sub(telemetry.sched_pass_cycles.load(Ordering::Relaxed))
            >= narf_time::ns_to_cycles(NOT_RESCHEDULING_NS)
}

/// Scheduling points `cpu` has passed (Linux `rq->sched_count`).
pub(crate) fn cpu_sched_passes(cpu: usize) -> u64 {
    SCHEDULER_TELEMETRY.get(cpu).map_or(0, |telemetry| {
        telemetry.sched_passes.load(Ordering::Relaxed)
    })
}

/// What one CPU's reschedule kicks did since boot (it is the sender).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReschedKickStats {
    /// Reschedule IPIs sent.
    pub ipi_sent: u64,
    /// No IPI: the awake target already had the notification pending.
    pub skip_pending: u64,
    /// No IPI: the target polled in idle and was woken by a store.
    pub skip_polling: u64,
    /// No IPI: the halted target's kick was already in flight.
    pub skip_in_flight: u64,
}

/// `cpu`'s reschedule-kick counters. Zero for an out-of-range CPU.
pub fn resched_kick_stats(cpu: usize) -> ReschedKickStats {
    SCHEDULER_TELEMETRY
        .get(cpu)
        .map_or(ReschedKickStats::default(), |t| ReschedKickStats {
            ipi_sent: t.resched_sent.load(Ordering::Relaxed),
            skip_pending: t.resched_skip.load(Ordering::Relaxed),
            skip_polling: t.resched_poll_skip.load(Ordering::Relaxed),
            skip_in_flight: t.resched_dup_skip.load(Ordering::Relaxed),
        })
}

/// Whether `cpu` is idle in a polling state right now (diagnostic snapshot).
pub fn cpu_idle_polling(cpu: usize) -> bool {
    IDLE_WORD
        .get(cpu)
        .is_some_and(|word| word.0.load(Ordering::Acquire) & IDLE_POLLING != 0)
}

/// Monotonic completed-work counter used by fatal-path watchdogs.
pub fn forward_progress_count() -> u64 {
    sum_scheduler_telemetry(|cpu| &cpu.forward_progress)
}

/// `(resched_ipis_sent, cross_core_wakes_skipped_not_halted)`.
pub fn dbg_resched_counts() -> (u64, u64) {
    (
        sum_scheduler_telemetry(|cpu| &cpu.resched_sent),
        sum_scheduler_telemetry(|cpu| &cpu.resched_skip),
    )
}

/// Test-only: undo the scheduler-side publication that
/// [`replace_address_space`] performs when it targets the *current* task — the
/// per-CPU `ACTIVE_USER_AS` cell.
///
/// In production it is correct and load-bearing: after an `execve` the task
/// really does run on the new address space, and the reference returns to the
/// task's `TaskMm` when it stops. A test that longjmps past that poll never
/// stops, so the publication keeps the new address space alive — and any "did
/// this exec leak?" assertion then measures the fixture rather than the code
/// under test. Worse, whether it exists at all depends on whether `CURRENT_TASK` for this CPU happened to hold
/// the test's task id, which makes such an assertion silently nondeterministic:
/// it passed or failed with unrelated changes to the crate.
#[doc(hidden)]
pub fn __test_clear_published_address_space(id: TaskId) {
    if current_task_id() != id {
        return;
    }
    let active = active_user_as_slot().lock().take();
    if let Some(address_space) = active.as_ref() {
        // `replace_address_space` transferred the synthetic current task's
        // live count to this publication. A test which bypasses the normal
        // poll reconciliation must retire that count as well as the Arc.
        address_space.scheduler_detach_user_task();
    }
}

/// Test-only: force a CPU's published halted flag, so the kernel-test
/// suite can pin the cross-core wake/spawn kick protocol (`enqueue_on` →
/// `resched_remote`) without a second physical CPU. Never call outside
/// tests — the flag is owned by that CPU's idle path.
#[doc(hidden)]
pub fn __test_set_cpu_halted(cpu: usize, halted: bool) {
    if cpu < narf_lib::percpu::MAX_CPUS {
        CPU_HALTED[cpu].store(halted, Ordering::SeqCst);
    }
}

/// Test-only: read a CPU's published halted flag.
#[doc(hidden)]
pub fn __test_cpu_halted(cpu: usize) -> bool {
    cpu < narf_lib::percpu::MAX_CPUS && CPU_HALTED[cpu].load(Ordering::SeqCst)
}

/// Test-only: read a CPU's published reschedule request (`NEED_RESCHED`).
#[doc(hidden)]
pub fn __test_need_resched(cpu: usize) -> bool {
    cpu < narf_lib::percpu::MAX_CPUS && NEED_RESCHED[cpu].load(Ordering::SeqCst)
}

/// Test-only: clear a CPU's reschedule request so a wake's publish is
/// observable from a known-zero baseline (the idle commit clears it in the
/// live path).
#[doc(hidden)]
pub fn __test_clear_need_resched(cpu: usize) {
    if cpu < narf_lib::percpu::MAX_CPUS {
        NEED_RESCHED[cpu].store(false, Ordering::SeqCst);
    }
}

/// Seed a CPU's wake-next buddy directly (bypassing the enabled gate that
/// `record_wake_next` applies) so a test can drive the honor path in
/// `pick_next_slot` without racing the real IRQ waker.
#[doc(hidden)]
pub fn __test_set_wake_next(cpu: u32, task: u64) {
    if (cpu as usize) < WAKE_NEXT.len() {
        WAKE_NEXT[cpu as usize].store(task, Ordering::Release);
    }
}

/// Kick remote `target_cpu`, whose wake or request the caller has already
/// published and fenced: end its polling idle with a store when it polls
/// (Linux `set_nr_if_polling`), otherwise send the reschedule IPI.
#[inline]
fn kick_remote_cpu(target_cpu: u32) {
    let telemetry = local_scheduler_telemetry();
    if set_kick_if_polling(target_cpu as usize) {
        telemetry.resched_poll_skip.fetch_add(1, Ordering::Relaxed);
        return;
    }
    telemetry.resched_sent.fetch_add(1, Ordering::Relaxed);
    send_resched_ipi(target_cpu);
}

/// Publish runnable work after queue publication. Batch remote IPIs until the
/// target claims the notification, including while the target runs user code.
///
/// Linux `__ttwu_queue_wakelist`: the first entry on an empty wake list kicks
/// the target (`llist_add` returned true) and later entries ride on that kick;
/// the kick is a store, not an IPI, when the target polls in idle
/// (`send_call_function_single_ipi` → `set_nr_if_polling`).
#[inline]
fn notify_wake_cpu(target_cpu: u32) {
    let cpu = target_cpu as usize;
    if cpu >= WAKE_PENDING.len() {
        return;
    }
    // Masked from the edge to the kick: a waker preempted in between would
    // leave a notification that every other waker takes for a kick under way.
    narf_lib::sync::without_interrupts(|| {
        let pending = WAKE_PENDING[cpu].swap(true, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        if cpu == narf_lib::percpu::current_cpu() {
            return;
        }
        if !pending {
            kick_remote_cpu(target_cpu);
        } else if CPU_HALTED[cpu].load(Ordering::SeqCst) {
            // A halted target with the notification already set. Its executor
            // idle commit consumed `WAKE_PENDING` under the halted fence, so the
            // waker that set it since took the false→true edge above and kicked
            // it; a second IPI wakes nothing (`IDLE_EXEC`). A `block_on` bridge
            // or a lifecycle park halts without consuming it, so it is kicked.
            if idle_committed_in_executor(cpu) {
                local_scheduler_telemetry()
                    .resched_dup_skip
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                kick_remote_cpu(target_cpu);
            }
        } else {
            local_scheduler_telemetry()
                .resched_skip
                .fetch_add(1, Ordering::Relaxed);
        }
    });
}

/// Leave the notification for a wake that another CPU was asked to pull
/// ([`masked_wake_pulled`]). An awake target gets no IPI: it consumes the
/// notification at its next round, return to user mode or idle commit, and
/// until then, for a tick at most, later wakes there ride on it. A target that
/// committed to idle after the caller last looked at it gets one, because every
/// later waker reads a set `WAKE_PENDING` on a committed CPU as a kick already
/// under way ([`notify_wake_cpu`]): set silently, it would leave the CPU halted
/// over all of their wakes until an unrelated interrupt. The caller has
/// interrupts masked. Linux keeps the same rule: who
/// makes `call_single_queue` non-empty sends the IPI or ends the polling idle
/// (`__smp_call_single_queue`).
#[inline]
fn notify_pulled_wake(target_cpu: u32) {
    let cpu = target_cpu as usize;
    if cpu >= WAKE_PENDING.len() {
        return;
    }
    let pending = WAKE_PENDING[cpu].swap(true, Ordering::SeqCst);
    // Pairs with the executor's idle commit, its `CPU_HALTED` store and fence:
    // either that commit consumes the notification, or this load sees the CPU
    // halted.
    core::sync::atomic::fence(Ordering::SeqCst);
    if CPU_HALTED[cpu].load(Ordering::SeqCst) && !(pending && idle_committed_in_executor(cpu)) {
        kick_remote_cpu(target_cpu);
    }
}

#[inline]
pub(crate) fn wake_notification_pending(cpu: usize) -> bool {
    cpu < WAKE_PENDING.len() && WAKE_PENDING[cpu].load(Ordering::Acquire)
}

/// Runs on the target's task stack, outside hard IRQ context. Claim before
/// drain so concurrent wakes retain their notification for the exit loop.
pub(crate) fn activate_pending_wakes(cpu: usize) -> usize {
    WAKE_PENDING[cpu].swap(false, Ordering::SeqCst);
    activate_wake_list(cpu)
}

#[inline]
fn resched_remote(target_cpu: u32) {
    // Masked from the request to the kick, as in `notify_wake_cpu`.
    narf_lib::sync::without_interrupts(|| {
        let me = narf_lib::percpu::current_cpu() as u32;
        if target_cpu == me || target_cpu as usize >= narf_lib::percpu::MAX_CPUS {
            return;
        }
        // Publish the reschedule request BEFORE the Dekker fence so a target that
        // commits to halt after this point observes it in its halt-commit check
        // (see NEED_RESCHED). Authoritative even when the IPI below is skipped.
        let already_requested = NEED_RESCHED[target_cpu as usize].swap(true, Ordering::AcqRel);
        // Pair with the idle side's `mark_halted(true); fence; final-scan`.
        core::sync::atomic::fence(Ordering::SeqCst);
        // A request that was already pending on a halted target has its IPI on
        // the way (Linux `set_nr_and_not_polling` sends only on the first setter):
        // the halt commit consumes the flag before halting, so a set flag on a
        // halted CPU was set after its commit, and that setter saw it halted and
        // sends. A second IPI for the same request is a wake storm, not a wake.
        if already_requested || !CPU_HALTED[target_cpu as usize].load(Ordering::SeqCst) {
            local_scheduler_telemetry()
                .resched_skip
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        kick_remote_cpu(target_cpu);
    });
}

/// Publish a policy/timer/control request and interrupt a remote CPU even if
/// it is busy. Ordinary runnable delivery uses notify_wake_cpu instead. A
/// target polling in idle is ended with a store instead (Linux `resched_curr`
/// → `set_nr_and_not_polling`): its executor round then sees the request.
#[inline]
pub(crate) fn resched_remote_force(target_cpu: u32) {
    let me = narf_lib::percpu::current_cpu() as u32;
    if target_cpu == me || target_cpu as usize >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    // Publish the reschedule request before the fence (authoritative even
    // though this path always IPIs) so a target committing to halt in the same
    // window catches it via NEED_RESCHED rather than sleeping over the staged
    // slot.
    NEED_RESCHED[target_cpu as usize].store(true, Ordering::Release);
    // Pair the push (release) with the target's drain (acquire): the staged slot
    // must be visible before the IPI lands and the handler drains.
    core::sync::atomic::fence(Ordering::SeqCst);
    kick_remote_cpu(target_cpu);
}

/// `wake_up_all_idle_cpus`: every other CPU that waits in an idle state leaves
/// it and chooses again, as after a new limit for the exit latency. A CPU that
/// goes idle meanwhile sees the request first.
pub fn wake_up_all_idle_cpus() {
    let here = narf_lib::percpu::current_cpu();
    for cpu in narf_lib::smp::online_bitmap().without(here).iter() {
        if CPU_HALTED[cpu].load(Ordering::SeqCst) {
            resched_remote_force(cpu as u32);
        }
    }
}

/// Timer-tick half of the idle balance: ask one idle CPU to come and look
/// (Linux `sched_balance_trigger` -> `nohz_balancer_kick` -> `kick_ilb`).
///
/// An idle CPU pulls work only when it runs a balance pass, and a halted CPU
/// with nothing queued may not run one for a long time. So the CPU that is
/// holding the work speaks up: when its tick finds wakes staged or runnable
/// tasks queued ([`idle_balance_work_held`]) and its executor has passed no
/// scheduling point since the previous tick that found the same, it sends one
/// reschedule kick to a halted CPU that could run one of them. Queued tasks
/// count as staged wakes do: a task its own drain activated just before the
/// CPU went into a long poll, or into executor maintenance, waits for it just
/// as long (Linux kicks on `nr_running >= 2` and on a runnable task whose CPU
/// lost its capacity, `check_cpu_capacity`). The kick carries no task; the woken CPU's ordinary steal pass
/// decides what, if anything, it may take. A CPU making progress (its pass
/// counter moves between ticks) drains its own inbox and never kicks.
///
/// The kick is aimed and rationed, as Linux's is (`find_new_ilb` picks from
/// the idle housekeeping CPUs, and `NOHZ_BALANCE_KICK` keeps a pending kick
/// from being repeated):
///
/// - The target must be allowed to run at least one of the staged tasks
///   ([`staged_pull_mask`]); if no other CPU is, nothing is sent. Wakes pinned
///   to this CPU, and nodes whose task has gone back to sleep, kick nobody.
/// - The target must be schedulable: online, halted, and `Active`/`Idle`. A
///   logically offlined CPU also publishes itself halted and stays in the
///   online bitmap, but it parks without running a steal pass.
/// - A target whose `NEED_RESCHED` is still set has a kick (or a wake) on its
///   way that it has not consumed yet; it is not kicked again.
/// - Within one stall the kick backs off ([`staged_kick_backoff`]): stalled
///   ticks 1, 2, 4, 8, … send, and a change in the number of staged entries
///   starts over. A thief that came and could take nothing (the task was
///   cache-hot, throttled, or refused by the steal strategy) is therefore not
///   woken again every tick for as long as the stall lasts.
///
/// A kicked CPU consumes `NEED_RESCHED` at its next halt commit, so one kick
/// gives it two looks at the staged work: one on waking and one before it
/// halts again.
///
/// Runs in the tick's hard-IRQ context on the busy CPU. Until a kick is due it
/// loads only this CPU's own gauges and counters. A due kick reads this CPU's
/// staged entries under `try_lock`s — the tick cannot have interrupted a
/// holder on its own CPU, since those locks mask interrupts — and then other
/// CPUs' halted flags and states. With tickless idle a halted CPU has no
/// periodic tick of its own, so a kick is what starts its steal pass. A CPU
/// with interrupts masked takes no tick and sends no kick, so this is only the
/// second line: wakers and enqueuers already moved the work or kicked an idle
/// CPU for it ([`wake_place_and_kick`], [`kick_idle_puller`]).
pub(crate) fn kick_idle_balance_from_tick() {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    deadline::tick(cpu);
    energy::tick(cpu, || current_is_fair(cpu));
    let now = narf_time::now_cycles();
    cache_aware::tick(cpu, now);
    // A task running alone is moved by its own CPU ([`active_balance_from_tick`]);
    // the rest of this function offers queued work to an idle CPU.
    active_balance_from_tick(cpu);
    cpu_capacity::misfit::from_tick(cpu);
    refresh_idle_scan(cpu, now);
    if !idle_balance_work_held(cpu) {
        return;
    }
    let telemetry = &SCHEDULER_TELEMETRY[cpu];
    let passes = telemetry.sched_passes.load(Ordering::Relaxed);
    if !staged_wakes_stalled(&telemetry.staged_tick_pass, passes) {
        // First sighting at this pass count: if a stall follows, it is new.
        telemetry.staged_kick.store(0, Ordering::Relaxed);
        return;
    }
    if !STEAL_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let queued = READY[cpu]
        .try_lock()
        .and_then(|ready| ready.as_ref().map(|queue| queue.len()))
        .unwrap_or(0);
    let staged = WAKE_INBOX_LEN[cpu]
        .load(Ordering::Relaxed)
        .saturating_add(PARKED_WAKE_INBOX[cpu].len.load(Ordering::Relaxed))
        .saturating_add(queued);
    let (state, due) = staged_kick_backoff(
        telemetry.staged_kick.load(Ordering::Relaxed),
        staged.min(u32::MAX as usize) as u32,
    );
    telemetry.staged_kick.store(state, Ordering::Relaxed);
    if !due {
        return;
    }
    if isolation::is_isolated(cpu) {
        return;
    }
    let candidates = isolation::balanced(idle_pull_mask(cpu) & narf_lib::smp::online_bitmap());
    if candidates.is_empty() {
        return;
    }
    let ready = |target: usize| {
        CPU_HALTED[target].load(Ordering::Relaxed)
            && !NEED_RESCHED[target].load(Ordering::Relaxed)
            && matches!(
                policy::cpu_state(CpuId(target as u32)),
                CpuState::Active | CpuState::Idle
            )
    };
    if let Some(target) = idle_puller_target(cpu, candidates, ready) {
        kick_idle_balance(target);
    }
}

/// Whether `cpu`, this CPU, runs a task that Linux's fair class would have.
fn current_is_fair(cpu: usize) -> bool {
    let task = CURRENT_TASK[cpu].0.load(Ordering::Acquire);
    let sched = &CURRENT_SCHED[cpu];
    task != TaskId::NONE.raw()
        && sched.id.load(Ordering::Relaxed) == task
        && !matches!(
            SchedClass::from_rank(sched.class_rank.load(Ordering::Relaxed)),
            SchedClass::Realtime | SchedClass::Deadline
        )
}

/// Whether `cpu` holds work an idle CPU could take from it: staged wakes, or
/// a runnable task in its ready queue (the owner's conservative runnable-peer
/// hint; [`idle_pull_mask`] then looks at the tasks themselves). Linux's
/// `nohz_balancer_kick` likewise looks at the run queue (`nr_running >= 2`,
/// or a runnable task on a CPU that lost capacity), not at how its tasks got
/// there. Two loads per tick.
#[inline]
fn idle_balance_work_held(cpu: usize) -> bool {
    wake_list_pending(cpu)
        || RUNNABLE_STATE
            .get(cpu)
            .is_some_and(|state| state.peer.load(Ordering::Acquire))
}

/// CPUs other than `cpu` that may run work `cpu` holds: its staged wakes
/// ([`staged_pull_mask`]) and its ready queue ([`ready_pull_mask`]).
fn idle_pull_mask(cpu: usize) -> CpuMask {
    staged_pull_mask(cpu) | ready_pull_mask(cpu)
}

/// Add to `mask` the CPUs that may pull `slot`: those of its hard affinity, if
/// it is runnable and may leave its CPU. While there are cookies, only the idle
/// ones whose core lets them run it, for a kick of another one finds nothing to
/// take.
fn add_pullers(mask: &mut CpuMask, slot: &TaskSlot, user_smp: bool) {
    if !slot.awake.executor_runnable() || (slot.awake.mm.is_user() && !user_smp) {
        return;
    }
    let allowed = slot.spec.affinity.allowed.mask();
    if !core_sched::enabled() {
        *mask |= allowed;
        return;
    }
    let idle = allowed
        .and_not(mask)
        .iter()
        .filter(|&cpu| cpu_halted_and_schedulable(cpu))
        .collect();
    *mask |= core_sched::accepting(idle, slot.awake.core_cookie.load(Ordering::Relaxed));
}

/// The ready-queue half of [`idle_pull_mask`]: the hard affinity masks of the
/// runnable tasks among the first [`STAGED_STEAL_SCAN`] of `READY[cpu]`,
/// with the same user-task rule as [`staged_pull_mask`]. `try_lock`: from the
/// tick on `cpu` itself the lock cannot be held by what it interrupted (it
/// masks interrupts), and a holder elsewhere just contributes nothing this
/// tick.
fn ready_pull_mask(cpu: usize) -> CpuMask {
    let user_smp = user_task_smp_enabled();
    let mut mask = CpuMask::EMPTY;
    if let Some(ready) = READY.get(cpu).and_then(|ready| ready.try_lock()) {
        if let Some(queue) = ready.as_ref() {
            for slot in queue.iter().take(STAGED_STEAL_SCAN) {
                add_pullers(&mut mask, slot, user_smp);
            }
        }
    }
    mask.without(cpu)
}

/// Advance the kick's back-off for one more stalled tick that found `staged`
/// entries, and say whether this tick sends.
///
/// `state` packs the entry count seen at the previous stalled tick (high half)
/// and the stalled ticks since it last changed (low half); zero is a fresh
/// stall. Ticks 1, 2, 4, 8, … of an unchanged count send. A changed count —
/// something new was staged, or a thief took something — restarts at 1, so new
/// work is advertised at once while a set nobody could take is advertised
/// only logarithmically often.
#[inline]
fn staged_kick_backoff(state: u64, staged: u32) -> (u64, bool) {
    let seen = (state >> 32) as u32;
    let ticks = state as u32;
    let ticks = if seen == staged {
        ticks.saturating_add(1)
    } else {
        1
    };
    (
        (u64::from(staged) << 32) | u64::from(ticks),
        ticks.is_power_of_two(),
    )
}

/// CPUs other than `cpu` that may run at least one of the wakes staged on
/// `cpu`: the union of the hard affinity masks of its staged, runnable tasks,
/// looking at up to [`STAGED_STEAL_SCAN`] entries in each holding place.
///
/// For the tick-side kick on `cpu` itself, so everything is `try_lock`: a lock
/// that another CPU holds this instant just contributes nothing this tick.
/// User tasks count only when they may run off their boot CPU, mirroring
/// `StealStrategy::allow_steal`. Cache-hot and throttled tasks are not
/// filtered here; the thief judges those, and the back-off absorbs a kick
/// that finds nothing to take. Under the gate this only reads: the token, the
/// parked slot it names, and that slot's flags and mask.
fn staged_pull_mask(cpu: usize) -> CpuMask {
    let user_smp = user_task_smp_enabled();
    let mut mask = CpuMask::EMPTY;
    let mut consider = |slot: &TaskSlot| add_pullers(&mut mask, slot, user_smp);
    if let Some(inbox) = WAKE_INBOX[cpu].try_lock() {
        for (slot, _) in inbox.iter().take(STAGED_STEAL_SCAN) {
            consider(slot);
        }
    }
    if let Some(parked) = PARKED[cpu].try_lock() {
        let inbox = &PARKED_WAKE_INBOX[cpu];
        if let (Some(slots), Some(_gate)) = (parked.as_ref(), inbox.gate.try_lock()) {
            let mut node = inbox.head.load(Ordering::Relaxed);
            for _ in 0..STAGED_STEAL_SCAN {
                if node.is_null() {
                    break;
                }
                // SAFETY: linked under the gate, hence kept alive by the
                // inbox's reference; links change only under the gate.
                let cell = unsafe { &*node };
                if let Some((_, entry)) = slots.for_cell(cpu, cell) {
                    consider(&entry.slot);
                }
                node = cell.wake_next.load(Ordering::Relaxed);
            }
        }
    }
    mask.without(cpu)
}

/// Whether a tick that found wakes staged has seen this scheduling-pass count
/// at an earlier such tick, i.e. the executor went a whole tick period without
/// a scheduling point. The first sighting only records the count, giving the
/// executor one period to reach a boundary on its own. `seen` holds
/// `passes + 1` so that zero means "nothing recorded".
#[inline]
fn staged_wakes_stalled(seen: &AtomicU64, passes: u64) -> bool {
    let stamp = passes.wrapping_add(1);
    if seen.load(Ordering::Relaxed) == stamp {
        return true;
    }
    seen.store(stamp, Ordering::Relaxed);
    false
}

/// The halted online CPU to kick from `cpu`: nearest higher-numbered first,
/// wrapping, so kicks from different busy CPUs do not all land on the
/// lowest-numbered idle one.
#[inline]
fn idle_balance_kick_target(
    cpu: usize,
    online: CpuMask,
    halted: impl Fn(usize) -> bool,
) -> Option<u32> {
    online
        .without(cpu)
        .iter_wrap(cpu + 1)
        .find(|&target| halted(target))
        .map(|target| target as u32)
}

/// Linux `kick_process()`: if `task` is running on ANOTHER CPU right now,
/// interrupt that CPU so the task passes through a kernel exit to user mode
/// promptly. Signal generation calls this after making a signal pending for
/// a task (`signal_wake_up_state` -> `kick_process`): a task parked in a
/// syscall is woken through its waker instead, but a task RUNNING user code
/// would otherwise not look at its pending set until an unrelated interrupt.
/// The IPI carries no request of its own; the interrupted CPU's return-to-user
/// path performs signal delivery.
///
/// No-op when the task is not currently running, or runs on this CPU (the
/// caller's own exit to user mode handles it).
pub fn kick_task(task: u64) {
    if task == 0 {
        return;
    }
    let me = narf_lib::percpu::current_cpu();
    for (cpu, slot) in CURRENT_TASK.iter().enumerate() {
        if cpu != me && slot.0.load(Ordering::Acquire) == task {
            send_resched_ipi(cpu as u32);
            return;
        }
    }
}

#[inline]
fn send_resched_ipi(target_cpu: u32) {
    let p = RESCHED_IPI_HOOK.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: `p` was set by `set_resched_ipi_hook` from a `fn(u32)`.
        let f: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(p) };
        f(target_cpu);
    }
}

pub(crate) struct TaskSlot {
    user_scheduling: Option<user_policy::UserSlot>,
    /// What the task runs: the future's type name, set at spawn. Diagnostic
    /// only (`task_origins`): names a task that has no pid, comm or registry
    /// entry, such as a kernel helper a soak finds accumulating.
    pub(crate) origin: &'static str,
    /// Where it was spawned (`spawn`'s caller; for the other spawn wrappers,
    /// the wrapper). Diagnostic only, with `origin`.
    pub(crate) site: &'static core::panic::Location<'static>,
    /// Why the policy selected this dispatch; copied into its runtime event.
    pub(crate) dispatch_reason: policy::DispatchReason,
    task: BoxedTask,
    // Per-task wake state. The slot owns one `WakeRef`; each
    // handed-out `Waker` owns another clone, so it outlives the slot if
    // the future stashed its waker. The scheduler swaps `flag` to
    // `false` before polling; if the poll returns `Pending` and nothing
    // re-set it, the slot is skipped until a waker flips it back.
    awake: WakeRef,
    /// Monotonic identifier stamped at spawn time so `donate_to` has
    /// a stable handle into the ready queue. `pub(crate)` so the
    /// `policy` module's `RunQueue` projection can read it.
    pub(crate) id: TaskId,
    /// Stage-3 §3.3/§3.4 per-task metadata: affinity, CPU budget, the
    /// `Cap<CpuBudget, Spend>` that gates scheduling, and the running
    /// `BudgetAccount`. `pub(crate)` so the `policy` module's
    /// `RunQueue` projection can read its `priority`/`class`/
    /// `affinity` fields.
    pub(crate) spec: TaskSpec,
    /// Stable caller identity, grants and domain state, prepared before the
    /// slot is published. Dispatchers borrow this same owner directly.
    #[cfg(feature = "native-ring")]
    authority: TcbArc<CallerAuthority>,
    #[cfg(not(feature = "native-ring"))]
    domain: narf_lib::id::DomainId,
    /// Last affinity-registry generation folded into `spec.affinity`. Most
    /// dispatches only compare this against one shard-local atomic; the
    /// registry lock is taken only after an actual affinity update.
    affinity_generation: u64,
    account: BudgetAccount,
    /// Pending time-slice donation (§3.3). Set by `donate_to` so the
    /// next pop either consumes the credit (cap live) or refunds
    /// the donor (cap revoked). `None` outside an active donation.
    donation: Option<DonationClaim>,
    /// Architecture-neutral PKRS / PCID / MTE-TCF task state. `None` before
    /// first dispatch: the task starts with the kernel's neutral rights;
    /// every later dispatch restores the captured value before polling.
    domain_saved: Option<narf_memory::DomainSavedState>,
    /// Shared-allocation window depth this task suspended with
    /// (a shared-mutex/registry guard held across `.await`):
    /// restored on dispatch, saved on poll return, so FRAME
    /// routing neither leaks to the next task nor is lost.
    shared_depth: u8,
    /// Present only for tasks admitted through `spawn_realtime`. Its `Drop`
    /// releases per-CPU, system, and authority-domain bandwidth atomically.
    rt_reservation: Option<admission::RealtimeReservation>,
    /// RAII fork-bomb counter. `Some` for user tasks (decrements
    /// `LIVE_USER_TASKS` on the slot's final drop), `None` for kernel tasks.
    /// Held purely for its `Drop` side-effect — never read, hence the allow.
    #[allow(dead_code)]
    nproc_guard: Option<NprocGuard>,
    /// Accumulated virtual runtime in TSC cycles (weighted EEVDF; see
    /// `specification/scheduling-policies.md` §4). Charged
    /// `elapsed * NICE_0_LOAD / weight` at the same charge sites as
    /// `account` — no extra `rdtsc`. Frozen while the task is parked (not
    /// dispatched), and brought forward to within one base slice of the CPU's
    /// floor when it wakes ([`TaskSlot::place_after_sleep`]): what is left is
    /// the sleeper credit an eligibility policy reads. Core-owned metadata
    /// projected read-only to policies via `TaskMeta::vruntime`; a policy never
    /// writes it. Initialised to the target CPU's `VFLOOR` at admission so a new
    /// task gets no unbounded head-start.
    pub(crate) vruntime: u64,
    /// The CPU whose `class_fifo_exceptions` counts this slot, or
    /// [`CLASS_FIFO_UNCOUNTED`]. Written only by
    /// [`publish_class_fifo_shape`] and [`retire_class_fifo_shape`].
    class_fifo_cpu: u32,
    /// Last cgroup-cpu config generation folded into `spec.cgroup`
    /// (see `cgroup::refresh_slot_cgroup`). 0 = never folded. Only
    /// read/written by the `cgroup`-feature fold, so the field itself
    /// is gated on that feature (otherwise it is dead code in the
    /// default build).
    #[cfg(feature = "cgroup")]
    cgroup_generation: u64,
    /// The quota group that `spec.cgroup.quota` names, folded along with it.
    #[cfg(feature = "cgroup")]
    quota_group: Option<TcbArc<cgroup::QuotaGroup>>,
}

impl TaskSlot {
    /// This slot's EEVDF load weight (Linux `load_weight`).
    #[inline]
    fn sched_weight(&self) -> u32 {
        eevdf::weight(self.spec.class, self.spec.priority, self.spec.cgroup.weight)
    }

    /// Charge a dispatch's real `elapsed` cycles to virtual runtime at
    /// this slot's weight (Linux `calc_delta_fair` in `update_curr`).
    #[inline]
    fn charge_vruntime(&mut self, elapsed: u64) {
        self.vruntime = self
            .vruntime
            .wrapping_add(eevdf::calc_delta_fair(elapsed, self.sched_weight()));
    }

    /// Charge a run that the executor dispatched. A boosted one costs less.
    #[inline]
    fn charge_dispatch(&mut self, elapsed: u64) {
        if self.dispatch_reason == policy::DispatchReason::Boost {
            let delta = boost::boosted_delta(
                elapsed,
                self.sched_weight(),
                self.awake.boost.dispatched_level(),
            );
            self.vruntime = self.vruntime.wrapping_add(delta);
        } else {
            self.charge_vruntime(elapsed);
        }
    }

    /// Advance the virtual-time floor of `cpu` to this slot, which it is about
    /// to run. A boosted task runs ahead of its turn, and others must not start
    /// behind it by as much. They must not start further back than a boosted
    /// task may be ahead either: a light task that has the CPU to itself is
    /// boosted at every wake, and would leave the floor behind for good.
    #[inline]
    fn advance_vfloor(&self, cpu: usize) {
        let ahead = if self.dispatch_reason == policy::DispatchReason::Boost {
            boost::reach(self.sched_weight())
        } else {
            0
        };
        bump_vfloor(cpu, self.spec.class, self.vruntime.saturating_sub(ahead));
    }

    /// Include service accrued while the slot remained in the run queue,
    /// charged at the same weight as an executor dispatch.
    #[inline]
    fn sched_vruntime(&self) -> u64 {
        self.vruntime.wrapping_add(eevdf::calc_delta_fair(
            self.awake.direct_runtime_cycles.load(Ordering::Acquire),
            self.sched_weight(),
        ))
    }

    /// The executor exclusively owns the slot at dispatch and migration.
    #[inline]
    fn fold_direct_runtime(&mut self) {
        let direct = self.awake.direct_runtime_cycles.swap(0, Ordering::AcqRel);
        self.charge_vruntime(direct);
    }

    /// Place a task that slept ([`WakeCell::slept`]) and is about to compete or
    /// run on `cpu`: at most one base slice of real time behind the CPU's
    /// floor, whatever it slept through.
    ///
    /// A bound that a policy only reads the runtime through
    /// ([`eevdf::v_eff`]) does not do: it moves with the floor, and a runtime
    /// left far behind it stays there however much the task runs, so the task
    /// would win every pick until it had run for as long as it had slept. Linux `place_entity` likewise
    /// writes the new `se->vruntime` when it enqueues a waking entity.
    ///
    /// Once per sleep. A task that stayed runnable is owed whatever it lags by.
    #[inline]
    fn place_after_sleep(&mut self, cpu: usize) {
        if !self.awake.slept.load(Ordering::Relaxed) {
            return;
        }
        self.awake.slept.store(false, Ordering::Relaxed);
        self.awake.count_sleep();
        self.fold_direct_runtime();
        let floor = vfloor(cpu, self.spec.class);
        if self.vruntime < floor {
            self.vruntime = eevdf::v_eff(self.vruntime, floor, self.sched_weight());
        }
    }

    /// Settle the runtime of a task that is about to run on `cpu`: placed after
    /// a sleep that nothing placed it for yet, and no further behind the floor
    /// than [`eevdf::lag_limit`].
    #[inline]
    fn settle_for_dispatch(&mut self, cpu: usize) {
        self.place_after_sleep(cpu);
        let floor = vfloor(cpu, self.spec.class);
        if self.sched_vruntime() < floor {
            let slice = user_policy::request_slice_cycles(self);
            let least = floor.saturating_sub(eevdf::lag_limit(slice, self.sched_weight()));
            if self.sched_vruntime() < least {
                self.fold_direct_runtime();
                self.vruntime = self.vruntime.max(least);
            }
        }
    }

    /// Move the task to `class`, whose virtual time is another clock: it keeps
    /// its lag, to within one base slice.
    fn set_class(&mut self, cpu: usize, class: SchedClass) {
        let old = self.spec.class;
        if old == class {
            return;
        }
        self.fold_direct_runtime();
        let old_weight = self.sched_weight();
        self.spec.class = class;
        self.vruntime = eevdf::rebase_vruntime(
            self.vruntime,
            vfloor(cpu, old),
            vfloor(cpu, class),
            old_weight,
            self.sched_weight(),
        );
    }
}

/// One in-flight time-slice donation handed to a task by
/// `donate_to`. The donee carries the claim until its next
/// dispatch round; `settle_donation` then either keeps the credit
/// (cap still live) or reverts both sides (cap revoked → refund
/// donor + revert donee's credit). Stored on the donee so the
/// executor resolves revocation O(1) at pop time.
struct DonationClaim {
    donor: TaskId,
    /// Snapshot of the donor's `TaskMeta` at donation time. Passed
    /// to `DonationPolicy::on_revoke` if the donation is cancelled
    /// between donate and settle, so the policy can attribute the
    /// refund without re-walking the ready queues.
    donor_meta: crate::policy::TaskMeta,
    cycles: u64,
    cap: Cap<Task, Invoke>,
}

impl core::fmt::Debug for DonationClaim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DonationClaim")
            .field("donor", &self.donor)
            .field("cycles", &self.cycles)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for TaskSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TaskSlot")
            .field("id", &self.id)
            .field("awake", &self.awake.flag.load(Ordering::Relaxed))
            .field("spec", &self.spec)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Poll one task with domain state treated as task context rather than CPU
/// context. Capture of the returned task state is the first operation after
/// `poll`; the executor state is restored before accounting, queue mutation,
/// or any other scheduler-owned data is touched.
#[inline]
fn poll_with_domain(slot: &mut TaskSlot, ctx: &mut Context<'_>) -> Poll<()> {
    // A task may read RCU-protected data: if this CPU has been idle since its
    // last poll, it rejoins the grace-period census first (Linux
    // `rcu_eqs_exit`). One load when it was not idle.
    narf_rcu::exit_idle();
    #[cfg(feature = "native-ring")]
    let _authority = authority::CurrentGuard::enter(&slot.authority);
    // CPU time from here to the matching exit belongs to this task (system,
    // or softirq for a NAPI-style poller); user-mode spans inside a stackful
    // poll are split off at the trap boundary.
    let cputime_dispatcher = slot
        .awake
        .cputime
        .as_deref()
        .map(|task| cputime::dispatch_enter(task, slot.spec.work_kind == WorkKind::SoftIrq));
    // `dispatch_enter` counts it as this vector.
    const NET_RX: u32 = narf_lib::kstat::vector::NET_RX as u32;
    let softirq = cputime_dispatcher.is_some() && slot.spec.work_kind == WorkKind::SoftIrq;
    if softirq {
        tracepoint::softirq_entry(NET_RX);
    }
    let executor_domain = narf_memory::save_domain_state();
    // A task that never ran starts with the kernel's own rights. Those of the
    // caller are something else in a nested round: a waiter's scope, which the
    // task would keep for good.
    let own_domain = slot
        .domain_saved
        .unwrap_or_else(narf_memory::DomainSavedState::neutral);
    let task_domain = own_domain.on_this_stack();
    // Avoid an identity restore.  On the stackful user path the outer
    // scheduler has already activated this task's address space, so the
    // initial task state normally equals the live executor state.  A PCID
    // restore is a serialising MOV CR3 even with NOFLUSH and was paid twice
    // per futex handoff for no state change.
    if !task_domain.same_rights(&executor_domain) {
        narf_memory::restore_domain_state(&task_domain);
    }

    #[cfg(feature = "native-ring")]
    let reported = slot.authority.domain.load(Ordering::Acquire);
    #[cfg(not(feature = "native-ring"))]
    let reported = slot.domain.raw();
    let executor_routing =
        narf_arch::replace_routing(narf_arch::AllocRouting::new(reported, slot.shared_depth));
    let result = slot.task.poll(ctx);
    #[cfg(not(feature = "native-ring"))]
    {
        slot.domain = DomainId::new(narf_arch::current_domain_byte());
    }

    let returned_task_domain = narf_memory::save_domain_state();
    // A stackful task's kernel_switch restores the suspended executor domain
    // before poll returns.  Preserve the generic future case (which may have
    // changed domains during poll), but do not serialise the CPU when the
    // exact saved state is already live.
    if !returned_task_domain.same_rights(&executor_domain) {
        narf_memory::restore_domain_state(&executor_domain);
    }
    slot.shared_depth = narf_arch::replace_routing(executor_routing).windows();
    // Rights that the poll left as they were stay without this stack's key.
    slot.domain_saved = Some(if returned_task_domain.same_rights(&task_domain) {
        own_domain
    } else {
        returned_task_domain
    });
    if softirq {
        tracepoint::softirq_exit(NET_RX);
    }
    if let Some(dispatcher) = cputime_dispatcher {
        cputime::dispatch_exit(dispatcher);
    }
    result
}

/// Per-task scheduling metadata — spec §3.3 + §3.4.
///
/// A `TaskSpec` with `budget_cap = None` behaves like a Stage-2 task:
/// always runnable, no accounting. Attaching a live
/// `Cap<CpuBudget, Spend>` makes the executor `check_live`-gate every
/// poll; revoking the cap takes the task off the scheduler in O(1) on
/// the next round.
#[derive(Copy, Clone, Debug)]
pub struct TaskSpec {
    pub affinity: Affinity,
    pub budget: ResourceBudget,
    pub budget_cap: Option<Cap<CpuBudget, Spend>>,
    /// Kind of execution requested for this task. This is visible to policy,
    /// but the core retains ownership of accounting and attribution and this
    /// value grants no authority by itself.
    pub work_kind: WorkKind,
    /// Scheduling class used by the default strict-class dispatcher.
    pub class: SchedClass,
    /// Nice-style priority within `class`. For a realtime user task
    /// this carries the `Priority(-rt_priority)` encoding; cgroup cpu
    /// policy never writes it (see `cgroup`).
    pub priority: Priority,
    /// Effective cgroup-v2 `cpu` config (hierarchical `cpu.weight`,
    /// `cpu.idle`, `cpu.max` quota groups), resolved by the cgroupfs
    /// controller and folded in by the core. Separate from `priority`
    /// so a weight write cannot overwrite nice or RT priority.
    pub cgroup: priority::CgroupCpuConfig,
    /// SMT-sibling co-scheduling preference.
    pub smt: SmtSharePolicy,
    /// The spawner names no CPU ([`TaskSpec::unthrottled`]), so the task stays
    /// on the boot CPU until [`release_boot_tasks`]. Without effect on a spec
    /// whose `affinity` was changed.
    pub held_at_boot: bool,
}

/// Until [`release_boot_tasks`], a kernel task whose spawner names no CPU stays
/// on the boot CPU.
static BOOT_TASKS_HELD: AtomicBool = AtomicBool::new(true);

/// The initcalls are done: the kernel tasks they spawned without naming a CPU
/// may now run on any, and those that are queued go to idle CPUs. From here on
/// such a task is free from its start. Called once by every boot path.
///
/// The boot CPU serves its queue only after the last initcall. A task held
/// there therefore finds what later initcalls set up: the firmware of the root
/// filesystem, hooks, bridges between drivers. Linux gives a task no such
/// promise, so a Linux driver that needs one of them waits for it; here a task
/// may count on it.
///
/// Tasks that name their CPUs, or [`TaskSpec::kernel_any`], are never held
/// ([`run_after_initcalls`] is for one that has to wait all the same), and with
/// `kthreads=boot` the others are bound to the boot CPU for good.
///
/// Takes one lock at a time and visits each held task once.
pub fn release_boot_tasks() {
    // A task that is registered after its shard was swept sees this under the
    // shard's lock; one registered before is found by the sweep.
    BOOT_TASKS_HELD.store(false, Ordering::Release);
    move_to_housekeeping(true, |entry, _| entry.placement.held);
}

/// Run `start` when the initcalls are done: at once if they are, else in a
/// default task, which is held until then ([`release_boot_tasks`]). `start`
/// spawns a task that names its CPU, but counts on what later initcalls set up
/// as a default one does: the poller of a module that is loaded during boot. The
/// CPU is chosen when `start` runs, so the scheduler knows all of them by then.
///
/// `start` runs on the caller's stack or in the executor and must not wait.
#[track_caller]
pub fn run_after_initcalls(start: impl FnOnce() + Send + 'static) {
    if BOOT_TASKS_HELD.load(Ordering::Acquire) {
        spawn(async move { start() });
    } else {
        start();
    }
}

/// Test-only hook: hold default tasks as during the initcalls, until the next
/// [`release_boot_tasks`].
#[doc(hidden)]
pub fn __hold_boot_tasks_for_test() {
    BOOT_TASKS_HELD.store(true, Ordering::Release);
}

/// Boot argument `kthreads=boot`: a kernel task whose spawner names no CPU
/// runs on the boot CPU. Off, it runs on any CPU, as in Linux.
static KTHREADS_ON_BOOT_CPU: AtomicBool = AtomicBool::new(false);

/// Choose where a kernel task runs whose spawner names no CPU
/// ([`TaskSpec::unthrottled`] and every `spawn*` without a spec), by the value
/// of the boot argument `kthreads=`: `any` (the default) or `boot`. Returns
/// whether `name` is one of them; anything else changes nothing.
///
/// With `boot` two kernel tasks never run at once unless they ask for it, so
/// one boot tells whether a freeze or a lost wake comes from that. A spawner
/// that names CPUs, or any CPU ([`TaskSpec::kernel_any`]), gets those either
/// way, and tasks that exist already stay as they are.
pub fn set_kthreads_default(name: &str) -> bool {
    let boot = match name {
        "any" => false,
        "boot" => true,
        _ => return false,
    };
    KTHREADS_ON_BOOT_CPU.store(boot, Ordering::Release);
    true
}

/// Test-only hook: run `f` with the default of [`set_kthreads_default`] as
/// `kthreads=boot` (`on_boot_cpu`) or `kthreads=any` has it, then put the old
/// one back. A kernel-test boot runs with `boot`.
#[doc(hidden)]
pub fn __with_kthreads_default_for_test<R>(on_boot_cpu: bool, f: impl FnOnce() -> R) -> R {
    let before = KTHREADS_ON_BOOT_CPU.swap(on_boot_cpu, Ordering::AcqRel);
    let result = f();
    KTHREADS_ON_BOOT_CPU.store(before, Ordering::Release);
    result
}

impl Default for TaskSpec {
    /// [`TaskSpec::unthrottled`].
    fn default() -> Self {
        Self::unthrottled()
    }
}

impl TaskSpec {
    /// Return this spec with descriptive work classification changed. The
    /// value affects policy selection only; it does not change the task's
    /// capability, domain, or accounting identity.
    pub const fn with_work_kind(mut self, work_kind: WorkKind) -> Self {
        self.work_kind = work_kind;
        self
    }

    /// The default: any CPU, unthrottled, no cap gate. Linux binds no kthread
    /// either unless its creator asks (`kthread_run`, `kthread_bind`), so what
    /// a task shares with others has to hold when both run at once: see
    /// `scheduler/specification/spec.md` §3.3 ("Kernel tasks run on any CPU").
    /// One spawned by an initcall stays on the boot CPU until the last initcall
    /// is done ([`release_boot_tasks`]).
    /// A task that needs the boot CPU says so with [`boot_cpu`](Self::boot_cpu).
    ///
    /// Not `const`: the boot argument `kthreads=boot`
    /// ([`set_kthreads_default`]) binds these tasks to the boot CPU.
    pub fn unthrottled() -> Self {
        let affinity = if KTHREADS_ON_BOOT_CPU.load(Ordering::Acquire) {
            Affinity::pinned(crate::affinity::CpuId::BOOT)
        } else {
            Affinity::any()
        };
        Self {
            affinity,
            work_kind: WorkKind::AsyncTask,
            held_at_boot: true,
            ..Self::kernel_any()
        }
    }

    /// Bound to the boot CPU, whatever `kthreads=` says. For a task that needs
    /// that CPU, with the reason at the call: suspend and reboot, ACPI events
    /// whose firmware expects it, a device whose driver cannot run on two CPUs
    /// at once.
    pub const fn boot_cpu() -> Self {
        Self {
            affinity: Affinity::pinned(crate::affinity::CpuId::BOOT),
            ..Self::kernel_any()
        }
    }

    /// Any CPU, whatever `kthreads=` says and also while the initcalls run:
    /// [`unthrottled`](Self::unthrottled)
    /// for a task that has to get off a stuck boot CPU, or that says itself
    /// which CPUs it takes, and for tests that run tasks on several.
    pub const fn kernel_any() -> Self {
        Self {
            affinity: Affinity::any(),
            budget: ResourceBudget::unthrottled(),
            budget_cap: None,
            work_kind: WorkKind::KernelThread,
            class: SchedClass::Normal,
            priority: Priority::NORMAL,
            cgroup: priority::CgroupCpuConfig::DEFAULT,
            smt: SmtSharePolicy::Avoid,
            held_at_boot: false,
        }
    }

    /// Spec for a USER task (one carrying an address space, spawned
    /// via [`spawn_user`]). Eligible to run on any online CPU when
    /// user-task SMP is enabled ([`enable_user_task_smp`] — set at
    /// boot iff cross-CPU TLB shootdown is wired), otherwise bound to
    /// the boot CPU. User tasks are SMP-safe to migrate: their
    /// per-in-flight state is per-CPU (`CURRENT`, `CURRENT_TASK`,
    /// `ACTIVE_USER_AS`, the executor jmpbuf) and the rest is per-task-keyed; the shared-AS TLB hazard is covered by
    /// the broadcast shootdown that gates the enable flag.
    ///
    /// Not `const`: the affinity depends on the runtime enable flag.
    pub fn user_task() -> Self {
        let affinity = if user_task_smp_enabled() {
            // Prefer the CPUs without an RX forwarder, so that receiving and
            // request processing pipeline across cores, or the APs when there
            // is no forwarder. On a two-CPU topology the placement
            // policy includes both CPUs: excluding the BSP there would put
            // every user process on the sole AP and serialize fork bursts.
            // See `user_ap_affinity`.
            user_ap_affinity()
        } else {
            Affinity::pinned(crate::affinity::CpuId::BOOT)
        };
        Self {
            affinity,
            budget: ResourceBudget::unthrottled(),
            budget_cap: None,
            work_kind: WorkKind::UserThread,
            class: SchedClass::Normal,
            priority: Priority::NORMAL,
            cgroup: priority::CgroupCpuConfig::DEFAULT,
            smt: SmtSharePolicy::Avoid,
            held_at_boot: false,
        }
    }

    /// Budgeted spec: charge every poll against `budget`, and
    /// `check_live` the cap each round. Runs where
    /// [`unthrottled`](Self::unthrottled) does.
    pub fn budgeted(budget: ResourceBudget, cap: Cap<CpuBudget, Spend>) -> Self {
        Self {
            budget,
            budget_cap: Some(cap),
            ..Self::unthrottled()
        }
    }

    /// Shorthand: realtime task with an absolute cycle deadline.
    pub const fn realtime(deadline_cycles: u64) -> Self {
        Self {
            affinity: Affinity::any(),
            budget: ResourceBudget {
                share_ppm: 1_000_000,
                burst_cycles: u64::MAX,
                deadline_cycles: Some(deadline_cycles),
                policy: OverrunPolicy::Ignore,
                period: None,
            },
            budget_cap: None,
            work_kind: WorkKind::KernelThread,
            class: SchedClass::RealTime,
            priority: Priority::HIGH,
            cgroup: priority::CgroupCpuConfig::DEFAULT,
            smt: SmtSharePolicy::Avoid,
            held_at_boot: false,
        }
    }

    /// Realtime task with a strict core-enforced runtime/period reservation.
    /// The scheduling policy sees the deadline and budget snapshot, but only
    /// the executor replenishes or throttles this contract.
    pub const fn realtime_periodic(
        runtime_cycles: u64,
        period_cycles: u64,
        deadline_cycles: u64,
    ) -> Self {
        let mut spec = Self::realtime(deadline_cycles);
        let share = if period_cycles == 0 {
            0
        } else {
            let raw = ((runtime_cycles as u128) * 1_000_000u128) / (period_cycles as u128);
            if raw > 1_000_000 {
                1_000_000
            } else {
                raw as u32
            }
        };
        spec.budget.share_ppm = share;
        spec.budget.period = Some(PeriodBudget::strict(runtime_cycles, period_cycles));
        spec
    }
}

/// Call once at boot before spawning anything. Initialises every
/// per-CPU ready queue. Idempotent within a test run: re-init drops
/// any tasks left over from a prior round, which is what test setup
/// wants.
///
/// **Smoke tests using `spawn` + `run_until_empty` MUST call
/// `init()` first.** The boot-time queue carries long-lived
/// kernel async tasks (USB HID supervisor, FB drain, scheduler
/// step pump, etc.) that are parked indefinitely on
/// `sleep_cycles` / `wait_for_irq`. Without re-initialising the
/// queue, a smoke's `run_until_empty` would try to drive those
/// zombies too — round 1 polls them all (each returns Pending),
/// `ready_this_round = 0`, `local_empty = false` → executor
/// hits `halt_until_irq` and waits forever for an IRQ that
/// would only re-arm one of the zombies (typically a timer tick
/// that satisfies a sleep deadline far in the future).
pub fn init() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static INITIALIZED: AtomicBool = AtomicBool::new(false);
    if INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // Double-init is a *bug*. Pre-fix this path
        // unconditionally re-built every per-CPU VecDeque, silently
        // dropping any task spawned in between (cursor pump + USB
        // HID supervisor were historic victims — both spawned
        // during Stage::Late initcalls and disappeared when
        // bare_main re-init'd before run_async_demo). Panic now so
        // the mistake surfaces at the call site instead of becoming
        // a silent kill weeks later. Tests that need a fresh queue
        // call `__reset_queues_for_test` explicitly.
        panic!("narf_scheduler::init() called twice — would wipe spawned tasks; use __reset_queues_for_test in tests");
    }
    fork_init();
    // Plain spinlocks pin their holder to its CPU from here on, so
    // the per-CPU held-lock count the allocator consults cannot be
    // stranded by migration (see `stackful::plain_lock_preempt`).
    narf_lib::sync::set_plain_lock_preempt_hook(stackful::plain_lock_preempt);
    steal::register_current_cpu();
    #[cfg(feature = "instruction-quantum")]
    instructions::init_current_cpu();
    // Softirq handlers below the scheduler (timer wheel, RCU) report their
    // CPU time through `narf_lib::kstat`.
    cputime::init();
    // Pressure stall accounting: the system group and the I/O-wait hook.
    psi::init();
    task_trace::init();
    // Uninterruptible kernel waits (async mutex, btrfs transaction gate)
    // name the task they block, for the hung-task detector.
    narf_lib::hung_task::set_hooks(|| current_task_id().raw(), narf_time::monotonic_ns);
    // Hrtimer sleepers whose waker is ours expire in hard IRQ: our
    // `wake_by_ref` only publishes the awake bit and places the wake (no
    // allocation, no free). Every other waker expires from the executor.
    narf_time::hrtimer::hrtimers_init();
    narf_time::hrtimer::set_hardirq_waker_predicate(is_scheduler_waker);
    for (cpu, q) in READY.iter().enumerate() {
        blocking::reset(cpu);
        *q.lock() = Some(ArenaDeque::new());
        *PARKED[cpu].lock() = Some(ParkedTasks::new());
        RUNNABLE_STATE[cpu].peer.store(false, Ordering::Release);
        RUNNABLE_STATE[cpu].class_mask.store(0, Ordering::Release);
        let _ = URGENT_WAKE[cpu].take_task();
    }
    // Per-CPU preparation for every CPU already online (the boot
    // CPU, and any AP that came up before the scheduler): queue
    // ring floors, workqueue pools, timer/hrtimer bases -- all
    // allocated now, in sleepable context, so first use on those
    // CPUs never allocates under a lock. APs that come up later
    // prepare themselves in `run_forever` before going Active.
    for cpu in narf_lib::smp::online_bitmap().iter() {
        prepare_cpu(cpu);
    }
    prepare_cpu(narf_lib::percpu::current_cpu());
    prepare_cpu(0);
    // Wire the default policy into the policy slot
    // before any `run_until_empty` call dispatches. Idempotent — if a
    // smoke installed an alternative impl ahead of init, leave it.
    policy::install_default_if_unset();
    policy::notify_cpu_state(CpuId::BOOT, CpuState::Active, None);
    // Wave E: wire the default `HeadQueueDonation` so `donate_to`'s
    // policy-driven placement and cycle-ceiling lookups return the
    // pre-Wave-E hardcoded behaviour byte-for-byte. Idempotent for the
    // same reason `policy::install_default_if_unset` is.
    donation::install_default_if_unset();
    // Wave F: wire the staged boot steal policy (normally `NumaAwareSteal`)
    // so policy-driven victim ordering and per-task allow_steal checks
    // return the pre-Wave-F two-phase same-node-first behaviour
    // byte-for-byte. Idempotent for the same reason the wave D/E
    // installs are.
    steal::install_default_if_unset();
    // `workqueue_init`: the boot CPU's worker pools (already
    // prepared above) and the system workqueues. Other CPUs' pools
    // are prepared at their bring-up; workers are created when work
    // is queued.
    workqueue::workqueue_init();
}

/// Test-only hook: clear every ready queue without re-running
/// `init()`. Hermetic isolation between verification smokes that
/// build their own task graph and need an empty queue without
/// touching the one-shot `INITIALIZED` flag in `init`.
#[doc(hidden)]
pub fn __reset_queues_for_test() {
    // The worker tasks of every pool go with the queues: the next use of a
    // workqueue creates fresh pools.
    workqueue::__reset_for_test();
    // Deferred address-space teardowns go with the pools: a test that
    // triggers one must drain the executor (run_until_empty) before
    // returning, so no teardown work is pending here. Reset the count
    // alongside the pools it is accounted against.
    DEFERRED_AS_TEARDOWNS.store(0, Ordering::Release);
    for (cpu, q) in READY.iter().enumerate() {
        blocking::reset(cpu);
        if let Some(d) = q.lock().as_mut() {
            d.clear();
        }
        if let Some(d) = PARKED[cpu].lock().as_mut() {
            d.clear();
        }
        RUNNABLE_STATE[cpu].peer.store(false, Ordering::Release);
        RUNNABLE_STATE[cpu].class_mask.store(0, Ordering::Release);
        let _ = URGENT_WAKE[cpu].take_task();
        IDLE_BALANCE_KICKED[cpu].store(false, Ordering::Relaxed);
    }
    // Clear any tasks left staged on the per-CPU wake inboxes so they don't
    // carry over between tests. Dropping the `TaskSlot`s runs their normal Drop.
    for (cpu, inbox) in WAKE_INBOX.iter().enumerate() {
        inbox.lock().clear();
        WAKE_INBOX_LEN[cpu].store(0, Ordering::Release);
        reset_parked_wakes(cpu);
        WAKE_PENDING[cpu].store(false, Ordering::Release);
    }
    LIVE_USER_ADDRESS_SPACES.lock().clear();
    // Same for the per-task cap-table registry: slots dropped above
    // already unregistered via `Drop`, but a test that discards a
    // slot without dropping it (staged wake inbox, deferred exec
    // replacement) must not leak its table into the next test.
    #[cfg(feature = "native-ring")]
    authority::reset();
    // Reset the per-CPU virtual-time floors too. `bump_vfloor` advances them
    // monotonically at every dispatch, so without this they accumulate across
    // the whole suite — and since a newly admitted task is initialised to the
    // floor, a test that spawns late inherits whatever every earlier test left
    // behind. `smoke_scheduler_vruntime_accumulates_and_floor_inits` asserts
    // the admitted vruntime is small "with the test's fresh queues", which is
    // only true if the floor is part of what gets freshened.
    for floor in VFLOOR.iter().flat_map(|cell| cell.0.iter()) {
        floor.store(0, Ordering::Release);
    }
    // Clear pending tick-rebalance migrations + the balancer's per-CPU tick
    // counter so a request recorded by one smoke can't carry into the next.
    for (cpu, pending) in PENDING_MIGRATE.iter().enumerate() {
        *pending.lock() = None;
        MIGRATE_PENDING[cpu].store(false, Ordering::Release);
    }
    for pending in RT_PULL_PENDING.iter() {
        pending.store(0, Ordering::Relaxed);
    }
    for state in ACTIVE_BALANCE.iter() {
        state.push_cpu.store(0, Ordering::Relaxed);
        state.failed.store(0, Ordering::Relaxed);
        state.cache_failed.store(0, Ordering::Relaxed);
        state.task.store(0, Ordering::Relaxed);
        state.next.store(0, Ordering::Relaxed);
    }
    cpu_capacity::misfit::reset_for_test();
    policy::__reset_balance_state_for_test();
    eevdf::__reset_idle_bypass_for_test();
    user_policy::reset_for_test();
    // The installed policy is part of the fresh state too: reinstall
    // the boot default so a smoke that installed (or restored to) a
    // non-default policy cannot leak it into the next smoke. A smoke
    // that needs a specific policy installs it after resetting.
    policy::reinstall_default_for_test();
}

/// Test-only hook: build a scheduler waker for a synthetic parked waiter.
/// The cell is homed on `cpu` with the given direct-eligibility, and its
/// awake flag starts clear — the sleep state of a real parked waiter (a
/// fresh cell starts runnable). Lets a non-scheduler crate drive
/// `wake_preempt_task` through a real `Waker` and observe the routing.
#[doc(hidden)]
pub fn __make_waker_for_test(id: TaskId, cpu: u32, direct_eligible: bool) -> Waker {
    let cell = new_wake_cell(id, cpu, direct_eligible);
    cell.flag.store(false, Ordering::Release);
    make_waker(cell)
}

/// Test-only hook: take the exact synchronous-handoff waker published on
/// `cpu`, if one was published. The returned waker names the same cell the
/// publisher held, so `will_wake` against the original proves the exact
/// handle — not just a scalar next-buddy id — was published.
#[doc(hidden)]
pub fn __take_urgent_wake_waker_for_test(cpu: usize) -> Option<Waker> {
    take_urgent_wake_cell(cpu).map(make_waker)
}

/// Test-only hook: run `start`, then wait up to `ns` nanoseconds for `done`
/// while this CPU polls no task, as if one long poll held it. Placement and
/// work stealing are as after boot meanwhile, with `kthreads=any`, so what
/// `start` spawns has to finish on another CPU: a task bound to this one never
/// does. Where no other CPU came up, this one polls the tasks. Returns the last
/// answer of `done`.
#[doc(hidden)]
pub fn __wait_off_this_cpu_for_test(
    start: impl FnOnce(),
    mut done: impl FnMut() -> bool,
    ns: u64,
) -> bool {
    let me = narf_lib::percpu::current_cpu();
    let peers = (narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap()).without(me);
    // An earlier test may have left a running CPU marked as taking no work.
    for cpu in peers.iter().map(|cpu| CpuId(cpu as u32)) {
        if !matches!(policy::cpu_state(cpu), CpuState::Active | CpuState::Idle) {
            policy::__test_set_cpu_state(cpu, CpuState::Idle);
        }
    }
    let stealing = STEAL_ENABLED.swap(!peers.is_empty(), Ordering::AcqRel);
    let on_boot_cpu = KTHREADS_ON_BOOT_CPU.swap(false, Ordering::AcqRel);
    start();
    let deadline = narf_time::Deadline::after_ns(ns);
    let finished = loop {
        if done() {
            break true;
        }
        if deadline.expired() {
            break done();
        }
        if peers.is_empty() {
            let _ = poll_one_round();
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
        }
        // This CPU may run masked, and a peer may wait for its answer.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    };
    KTHREADS_ON_BOOT_CPU.store(on_boot_cpu, Ordering::Release);
    STEAL_ENABLED.store(stealing, Ordering::Release);
    finished
}

/// Test-only hook: read the awake flag behind a scheduler waker (`None`
/// for a foreign waker). Proves a wake was published even when the direct
/// handoff was correctly declined.
#[doc(hidden)]
pub fn __waker_flag_for_test(waker: &Waker) -> Option<bool> {
    scheduler_wake_cell(waker).map(|cell| cell.flag.load(Ordering::Acquire))
}

/// Authoritative affinity for every live scheduler task.
///
/// A slot is absent from both runnable and parked ownership while its future is
/// being polled.
/// Keeping the mask independently makes `sched_getaffinity(2)` exact during
/// that interval and lets a concurrent setter publish an update that the slot
/// consumes at the next cooperative poll boundary.
///
/// The user request and the cpuset constraint are separate masks, as in
/// Linux (`user_cpus_ptr` vs the cpuset's effective set): neither writer
/// destroys the other's mask. `affinity` caches the effective
/// intersection the executor dispatches on — see [`compose_effective`].
#[derive(Copy, Clone)]
struct TaskAffinityEntry {
    id: TaskId,
    placement: Placement,
    /// `sched_setaffinity(2)` mask (or the spawn mask until the task
    /// first sets one). Restored verbatim when the cpuset constraint
    /// is detached.
    user_mask: CpuSet,
    /// `cpuset.cpus.effective` of the task's cgroup; `CpuSet::ALL`
    /// when no cpuset constrains the task. Never empty: an empty
    /// effective set is refused, never widened to `ALL`.
    cpuset_mask: CpuSet,
    /// Cached effective affinity: `user_mask ∩ cpuset_mask`, with the
    /// disjoint fallback documented on [`compose_effective`].
    affinity: Affinity,
    realtime_pinned: bool,
    inherit_request: bool,
    /// `false` for a pending entry created by a cpuset attach that
    /// raced ahead of spawn registration (fork inheritance attaches
    /// the child to its cgroup before publishing it). Registration
    /// merges into such an entry instead of dropping its cpuset mask.
    registered: bool,
    /// The CPUs that its masks name are offline: `affinity` is a stand-in until
    /// one of them is back (`cpu_hotplug::return_tasks`).
    displaced: bool,
}

/// What decides where a task may run besides its own masks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Placement {
    /// The task runs on the housekeeping CPUs, away from isolated ones, and
    /// moves when that set changes: Linux does this for a kthread that may run
    /// anywhere (`kthread_affine_node`) and for the workers of unbound
    /// workqueues (`wq_unbound_cpumask`).
    housekeeping: bool,
    /// Its CPUs are the kernel's decision, not user space's
    /// (`PF_NO_SETAFFINITY`).
    fixed: bool,
    /// It waits on the boot CPU for [`release_boot_tasks`].
    held: bool,
}

impl Placement {
    const USER: Self = Self {
        housekeeping: false,
        fixed: false,
        held: false,
    };

    /// Of a kernel task spawned with `affinity`. One that is not to run
    /// everywhere is bound to its CPUs (`kthread_bind`).
    fn of_kernel_task(affinity: &Affinity) -> Self {
        let anywhere = affinity.allowed == CpuSet::ALL;
        Self {
            housekeeping: anywhere,
            fixed: !anywhere,
            held: false,
        }
    }
}

/// Compose the effective dispatch mask from the user and cpuset masks.
///
/// Normally the intersection. When the two are disjoint — a task
/// pinned to CPU 0 moved into a `{1}` cpuset — the cpuset is the hard
/// constraint and wins outright (Linux forces the task into the
/// cpuset's effective set on a cgroup move while retaining the user
/// mask for detach), so the result is `cpuset_mask`, never empty and
/// never widened to `ALL`. An empty `cpuset_mask` (which the setters
/// refuse to store) falls back to the user mask rather than widening.
fn compose_effective(user_mask: CpuSet, cpuset_mask: CpuSet) -> CpuSet {
    let both = user_mask.intersection(cpuset_mask);
    if !both.is_empty() {
        both
    } else if !cpuset_mask.is_empty() {
        cpuset_mask
    } else {
        user_mask
    }
}

/// Effective [`Affinity`] for a mask pair. `preferred` is what the spawner
/// asked for: it is kept while the composition allows it and is never made
/// up, so `None` always means that nobody named a CPU.
fn effective_affinity(
    user_mask: CpuSet,
    cpuset_mask: CpuSet,
    preferred: Option<CpuId>,
) -> Affinity {
    let allowed = compose_effective(user_mask, cpuset_mask);
    Affinity {
        allowed,
        preferred: preferred.filter(|cpu| allowed.contains(*cpu)),
    }
}

type TaskAffinities = tcb::ArenaMap<TaskId, TaskAffinityEntry>;
const NEW_TASK_AFFINITY_SHARD: IrqSafeSpinLock<TaskAffinities> =
    IrqSafeSpinLock::new(TaskAffinities::new());
static TASK_AFFINITY: [IrqSafeSpinLock<TaskAffinities>; narf_lib::percpu::MAX_CPUS] =
    [NEW_TASK_AFFINITY_SHARD; narf_lib::percpu::MAX_CPUS];
static TASK_AFFINITY_GENERATION: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(1) }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn task_affinity_shard(id: TaskId) -> usize {
    id.raw() as usize % narf_lib::percpu::MAX_CPUS
}

/// Register a kernel task.
fn register_task_affinity(
    id: TaskId,
    affinity: Affinity,
    realtime_pinned: bool,
) -> (u64, Affinity) {
    let placement = Placement::of_kernel_task(&affinity);
    register_placed_task(id, placement, affinity, realtime_pinned, false)
}

/// Register a user task.
fn register_task_affinity_with_inheritance(
    id: TaskId,
    affinity: Affinity,
    realtime_pinned: bool,
    inherit_request: bool,
) -> (u64, Affinity) {
    register_placed_task(
        id,
        Placement::USER,
        affinity,
        realtime_pinned,
        inherit_request,
    )
}

fn register_placed_task(
    id: TaskId,
    mut placement: Placement,
    mut affinity: Affinity,
    realtime_pinned: bool,
    inherit_request: bool,
) -> (u64, Affinity) {
    let shard = task_affinity_shard(id);
    let mut entries = TASK_AFFINITY[shard].lock();
    // Under the shard's lock: a change of the isolated CPUs and the end of the
    // initcalls either are seen here, or find this entry
    // (`update_unbound_kernel_tasks`, `release_boot_tasks`).
    placement.held = placement.held && BOOT_TASKS_HELD.load(Ordering::Acquire);
    if placement.held {
        affinity = Affinity::pinned(CpuId::BOOT);
    } else if placement.housekeeping {
        affinity.allowed = isolation::housekeeping_cpus();
    }
    // A pending entry (cpuset attach and/or an explicit setaffinity
    // that landed before spawn publication) carries state newer than
    // the spawn spec: keep its cpuset mask, and keep its user mask
    // when it came from an explicit request rather than the spec.
    let pending = entries.get(&id).copied();
    let (user_mask, cpuset_mask, inherit_request) = match pending {
        Some(pending) if !pending.registered => (
            if pending.inherit_request {
                pending.user_mask
            } else {
                affinity.allowed
            },
            pending.cpuset_mask,
            inherit_request || pending.inherit_request,
        ),
        _ => (affinity.allowed, CpuSet::ALL, inherit_request),
    };
    let affinity = effective_affinity(user_mask, cpuset_mask, affinity.preferred);
    let entry = TaskAffinityEntry {
        id,
        placement,
        user_mask,
        cpuset_mask,
        affinity,
        realtime_pinned,
        inherit_request,
        registered: true,
        displaced: false,
    };
    entries.insert(id, entry);
    let generation = TASK_AFFINITY_GENERATION[shard]
        .fetch_add(1, Ordering::Release)
        .wrapping_add(1);
    (generation, affinity)
}

fn unregister_task_affinity(id: TaskId) {
    let shard = task_affinity_shard(id);
    TASK_AFFINITY[shard].lock().remove(&id);
    TASK_AFFINITY_GENERATION[shard].fetch_add(1, Ordering::Release);
}

/// Snapshot the online CPU set used by Linux affinity syscalls and cgroups.
pub fn online_cpu_set() -> CpuSet {
    CpuSet::from_mask(narf_lib::smp::online_bitmap())
}

/// Select a CPU for a new kernel task: Linux `select_task_rq` with `WF_FORK`.
/// `None` when no allowed CPU is online. Linux forks such a task from
/// `kthreadd`, so it has neither the core-scheduling cookie nor the idle policy
/// of the task that runs here.
///
/// The search ([`fork_balance`]) goes from the nodes over the caches and cores
/// to the idlest CPU, and stays with this CPU unless another place is really
/// better. `first` breaks a tie between equal CPUs: callers rotate it across
/// siblings, so a burst of children that park during setup does not collapse
/// onto the first idle CPU. A child on an isolated CPU stays there, which has
/// no scheduling domain to balance in.
///
/// The result is only a soft initial-placement hint. Queue state can change as
/// soon as it is observed, and normal affinity validation, stealing, and CPU
/// lifecycle checks remain authoritative when the task is admitted.
pub fn select_fork_cpu(allowed: CpuSet, first: CpuId) -> Option<CpuId> {
    let here = narf_lib::percpu::current_cpu();
    let need = child_need(None, false);
    select_balanced_cpu(
        here,
        allowed,
        first,
        None,
        None,
        need,
        MemoryHome::default(),
    )
}

/// [`select_fork_cpu`] for a child of the user task that runs here. One that
/// shares the memory of its parent prefers to be on `node`, where NUMA
/// balancing found most of it (`p->numa_preferred_nid`).
/// `footprint` is how many bytes of that memory are resident; it matters on a
/// machine whose last-level caches differ in size
/// ([`last_level_caches_differ`]). `reset` says that the child does not get the
/// clamps of its parent (`p->sched_reset_on_fork`).
pub fn select_fork_cpu_near(
    allowed: CpuSet,
    first: CpuId,
    node: Option<u32>,
    footprint: Option<u64>,
    reset: bool,
) -> Option<CpuId> {
    let here = narf_lib::percpu::current_cpu();
    let parent = Some(current_task_id());
    let need = child_need(parent, reset);
    let memory = MemoryHome { node, footprint };
    select_balanced_cpu(here, allowed, first, parent, None, need, memory)
}

/// Whether placement asks for the size of a process
/// ([`select_fork_cpu_near`]): the machine has last-level caches of different
/// sizes, and `tunables::llc_size_bias_pct` is not 0.
#[inline]
pub fn last_level_caches_differ() -> bool {
    topology::current().llc_sizes_differ() && tunables::llc_size_bias_pct() != 0
}

/// The task that a new one with `spec` is forked from: the task that runs here
/// for a user task, and none for a kernel task, which Linux forks from
/// `kthreadd`.
fn fork_parent(spec: &TaskSpec) -> Option<TaskId> {
    (spec.work_kind == WorkKind::UserThread).then(current_task_id)
}

/// The core-scheduling cookie of `parent`, which its child has as well
/// (`sched_core_fork`). None without a parent ([`fork_parent`]), or while no
/// task has a cookie.
fn placement_cookie(parent: Option<TaskId>) -> u64 {
    parent
        .filter(|_| core_sched::enabled())
        .map_or(0, core_sched_cookie)
}

/// What the task that execs adds to the averages of its CPU.
#[derive(Copy, Clone)]
struct ExecLoad {
    load: u64,
    util: u64,
}

/// What a new task needs of a CPU: nothing yet
/// (`init_entity_runnable_average`), but for the clamps that a user task has
/// from its parent, the running task. Those are the default ones if `reset`
/// (`sched_reset_on_fork`).
fn child_need(parent: Option<TaskId>, reset: bool) -> cpu_capacity::Need {
    let mut need = cpu_capacity::Need::unclamped(0);
    if parent.is_some() && topology::current().asym_capacity() {
        (need.min, need.max) = uclamp::of_child(reset);
    }
    need
}

/// What is known of the memory that a task to be placed works with.
#[derive(Clone, Copy, Debug, Default)]
struct MemoryHome {
    /// The node that holds most of it (`p->numa_preferred_nid`).
    node: Option<u32>,
    /// How many bytes of it are resident.
    footprint: Option<u64>,
}

/// Linux `select_task_rq`: [`fork_balance::find_dst_cpu`] from the CPU `from`,
/// and `select_fallback_rq` when its answer is not allowed. `parent` is the task
/// whose cookie and policy the placed one has, if any: [`fork_parent`], or the
/// task that execs. `exec` is the load of the running task when that task itself
/// is to be placed (`WF_EXEC`). `need` is what the placed one needs, and counts on
/// CPUs of unequal capacity.
#[inline(never)]
fn select_balanced_cpu(
    from: usize,
    allowed: CpuSet,
    first: CpuId,
    parent: Option<TaskId>,
    exec: Option<ExecLoad>,
    need: cpu_capacity::Need,
    memory: MemoryHome,
) -> Option<CpuId> {
    let eligible = match schedulable_cpu_bits(allowed) {
        active if active.is_empty() => allowed.intersection(online_cpu_set()).mask(),
        active => active,
    };
    let here = narf_lib::percpu::current_cpu();
    let now = narf_time::now_cycles();
    let topology = topology::current();
    let capacity_of = |cpu: usize| cpu_capacity::capacity_of(cpu, now);
    let capacities = topology
        .asym_capacity()
        .then_some(fork_balance::Capacities {
            need,
            capacity_of: &capacity_of,
        });
    let cookie = placement_cookie(parent);
    let cpu = fork_balance::find_dst_cpu(&fork_balance::Request {
        topology,
        domain: isolation::balanced(schedulable_cpu_bits(CpuSet::ALL)),
        allowed: allowed.mask(),
        cpu: from,
        first: first.0 as usize,
        // A child has its parent's policy.
        idle_policy: parent.is_some() && current_is_sched_idle(here),
        numa_preferred: memory.node,
        footprint: memory.footprint,
        size_bias_pct: tunables::llc_size_bias_pct(),
        fits: &|cpu| core_sched::fits(cpu, cookie),
        run_queue: &|cpu| balance_run_queue(cpu, here, exec, now),
        capacities,
    });
    if eligible.contains(cpu) {
        return Some(CpuId(cpu as u32));
    }
    fork_balance::fallback_cpu(topology::current(), from, &eligible).map(|cpu| CpuId(cpu as u32))
}

/// Linux `sched_exec`: a task that is about to replace its program has the
/// least memory and cache to lose, so it goes on on the CPU that suits it best
/// now. `node` is the one that holds most of its memory, if NUMA balancing
/// knows it. Returns whether it moved.
///
/// The running task calls this for itself, on its own kernel stack, at a point
/// where it could sleep: a move is a trip through the executor.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub fn sched_exec(node: Option<u32>) -> bool {
    if !user_task_smp_enabled() || narf_lib::smp::online_count() < 2 {
        return false;
    }
    // `select_task_rq_rt` and `select_task_rq_dl` leave the task of an exec
    // where it is.
    let Some((load, util)) = stackful::current_fair_contribution() else {
        return false;
    };
    let me = current_task_id();
    let Some(affinity) = registered_affinity(me) else {
        return false;
    };
    let here = narf_lib::percpu::current_cpu();
    let first = CpuId(here as u32);
    let need = topology::current()
        .asym_capacity()
        .then(stackful::current_fair_need)
        .flatten()
        .unwrap_or(cpu_capacity::Need::unclamped(0));
    let exec = Some(ExecLoad { load, util });
    // Nothing is known yet about the memory of the new program.
    let memory = MemoryHome {
        node,
        footprint: None,
    };
    match select_balanced_cpu(here, affinity.allowed, first, Some(me), exec, need, memory) {
        Some(target) if target != first => stackful::migrate_current(target.0),
        _ => false,
    }
}

/// Without own-stack tasks there is no running task that could move.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn sched_exec(_node: Option<u32>) -> bool {
    false
}

/// Queued tasks looked at one by one for their policy and budget. Those beyond
/// count as ordinary tasks, so a long queue bounds the time its lock is held.
const BALANCE_QUEUE_SCAN: usize = 32;

/// `task_has_idle_policy`, or a task of a `cpu.idle` cgroup, which
/// `cfs_rq->h_nr_idle` counts as well.
fn slot_is_sched_idle(slot: &TaskSlot) -> bool {
    slot.spec.class == SchedClass::Idle || slot.spec.cgroup.idle
}

/// [`slot_is_sched_idle`] for the task that runs on `cpu`, as it was
/// dispatched. False while that cannot be told.
fn current_is_sched_idle(cpu: usize) -> bool {
    let Some(running) = CURRENT_TASK.get(cpu) else {
        return false;
    };
    let running = running.load(Ordering::Acquire);
    running != TaskId::NONE.raw()
        && read_current_sched(cpu, running, |sched| {
            sched.class_rank.load(Ordering::Relaxed) == SchedClass::Idle.rank()
                || sched.cgroup_idle.load(Ordering::Relaxed)
        })
        .unwrap_or(false)
}

/// `cpu`'s run queue as fork and exec placement counts it (Linux
/// `update_sg_wakeup_stats`): the running task, the queued ones, and those
/// staged for it. A throttled task is not on Linux's queue and does not count.
/// The CPU that asks (`here`) is running the caller, whether that is a task or
/// not, unless the caller is the task to be placed (`exec`).
fn balance_run_queue(
    cpu: usize,
    here: usize,
    exec: Option<ExecLoad>,
    now: u64,
) -> fork_balance::RunQueue {
    let (mut nr, mut idle) = (0usize, 0usize);
    match READY[cpu].try_lock() {
        // Someone is changing it: busy, for this best-effort snapshot.
        None => nr = 1,
        Some(ready) => {
            if let Some(queue) = ready.as_ref() {
                // Then there is neither a policy nor a budget to look for.
                let uniform = class_fifo_uniform(cpu);
                for slot in queue.iter().take(BALANCE_QUEUE_SCAN) {
                    // A task that another one switched to directly keeps its
                    // place here while it runs, and after it has blocked.
                    if !slot.awake.executor_runnable() {
                        continue;
                    }
                    if !uniform {
                        if user_policy::throttled_hint(slot, now) {
                            continue;
                        }
                        idle += usize::from(slot_is_sched_idle(slot));
                    }
                    nr += 1;
                }
                nr += queue.len().saturating_sub(BALANCE_QUEUE_SCAN);
            }
        }
    }
    nr = nr
        .saturating_add(WAKE_INBOX_LEN[cpu].load(Ordering::Acquire))
        .saturating_add(PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire));
    let (mut load, mut util) = pelt::QUEUES[cpu].averages(now);
    let runs = match exec {
        Some(own) if cpu == here => {
            // `cpu_load_without`, `cpu_util_without`.
            load = load.saturating_sub(own.load);
            util = util.saturating_sub(own.util);
            false
        }
        _ => cpu == here || cpu_running_task(CpuId(cpu as u32)),
    };
    if runs {
        nr += 1;
        idle += usize::from(current_is_sched_idle(cpu));
    }
    fork_balance::RunQueue {
        nr_running: nr.min(u32::MAX as usize) as u32,
        sched_idle: nr != 0 && idle == nr,
        load,
        util,
        exit_latency: IDLE_EXIT_LATENCY[cpu]
            .0
            .load(Ordering::Relaxed)
            .wrapping_sub(1),
    }
}

/// `idle_get_state(rq)->exit_latency` of one CPU, in microseconds plus one;
/// zero while it is in no idle state. The CPU writes it on every idle entry
/// and exit, so each has a cache line of its own.
#[repr(align(64))]
struct IdleExitLatency(AtomicU32);
static IDLE_EXIT_LATENCY: [IdleExitLatency; narf_lib::percpu::MAX_CPUS] =
    [const { IdleExitLatency(AtomicU32::new(0)) }; narf_lib::percpu::MAX_CPUS];

/// Linux `idle_set_state`: `cpu`, this CPU, enters the state of `plan`, or
/// leaves it.
#[inline]
fn note_idle_state(cpu: usize, plan: Option<&narf_power_core::executor::IdlePlan>) {
    let latency = plan.map_or(0, |plan| plan.state().exit_latency_us.saturating_add(1));
    IDLE_EXIT_LATENCY[cpu].0.store(latency, Ordering::Relaxed);
}

/// Return a live task's effective affinity mask: the user mask
/// intersected with its cpuset constraint (see [`compose_effective`]).
/// This is what `sched_getaffinity(2)` reports.
pub fn task_affinity(id: TaskId) -> Option<CpuSet> {
    TASK_AFFINITY[task_affinity_shard(id)]
        .lock()
        .get(&id)
        .map(|entry| entry.affinity.allowed)
}

/// Explicit affinity requests inherited by Linux fork/clone descendants.
/// Native placement pins (notably boot init/getty/shell) are per-task only.
///
/// Only the *user* mask is inherited: the cpuset constraint is not a
/// family pin — a forked child re-derives it by joining the parent's
/// cgroup, and a child later moved out of the cpuset must not stay
/// pinned by its parent's placement.
pub fn inheritable_task_affinity(id: TaskId) -> Option<CpuSet> {
    TASK_AFFINITY[task_affinity_shard(id)]
        .lock()
        .get(&id)
        .filter(|entry| entry.inherit_request)
        .map(|entry| entry.user_mask)
}

/// Whether the CPUs of `id` are the kernel's decision (Linux
/// `PF_NO_SETAFFINITY`), so that a request from user space to move it is
/// refused: a kernel task that is bound to some CPUs, and every worker and
/// rescuer of a workqueue. The kernel itself may still move it with
/// [`set_task_affinity`], as an interrupt thread follows its interrupt.
pub fn task_affinity_is_bound(id: TaskId) -> bool {
    TASK_AFFINITY[task_affinity_shard(id)]
        .lock()
        .get(&id)
        .is_some_and(|entry| entry.placement.fixed)
}

/// Move the kernel tasks that may run anywhere to the housekeeping CPUs after
/// the isolated set changed: Linux `housekeeping_update` with
/// `kthreads_update_housekeeping` and `workqueue_unbound_housekeeping_update`.
/// Like Linux, this replaces a mask that `sched_setaffinity` gave such a task.
///
/// Takes one lock at a time and visits each task that has to change once.
pub(crate) fn update_unbound_kernel_tasks() {
    move_to_housekeeping(false, |entry, allowed| {
        entry.placement.housekeeping && !entry.placement.held && entry.user_mask != allowed
    });
}

/// Let every task that is `due` run on all housekeeping CPUs, which `due` gets
/// as well and which has to end its being due. `spread` places those that are
/// queued like new ones; else they stay where they are allowed to.
fn move_to_housekeeping(spread: bool, due: impl Fn(&TaskAffinityEntry, CpuSet) -> bool) {
    for (shard, tasks) in TASK_AFFINITY.iter().enumerate() {
        loop {
            let changed = {
                let mut entries = tasks.lock();
                let allowed = isolation::housekeeping_cpus();
                entries
                    .values_mut()
                    .find(|entry| due(entry, allowed))
                    .map(|entry| {
                        // Nobody asked for the CPU of a held task.
                        let held = core::mem::replace(&mut entry.placement.held, false);
                        let preferred = entry.affinity.preferred.filter(|_| !held);
                        entry.user_mask = allowed;
                        entry.displaced = false;
                        entry.affinity = effective_affinity(allowed, entry.cpuset_mask, preferred);
                        let generation = TASK_AFFINITY_GENERATION[shard]
                            .fetch_add(1, Ordering::Release)
                            .wrapping_add(1);
                        (entry.id, entry.affinity, generation)
                    })
            };
            let Some((id, affinity, generation)) = changed else {
                break;
            };
            publish_task_affinity(id, affinity, generation, spread);
        }
    }
}

/// Failure from [`set_task_affinity`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SetAffinityError {
    /// The requested task has already exited or never existed.
    TaskNotFound,
    /// The supplied set has no online CPU.
    NoOnlineCpu,
    /// Admitted realtime reservations remain pinned to their admission CPU.
    RealtimePinned,
}

/// Last CPU (`0..`) a live user task was dispatched onto (for `/proc/[pid]/stat`
/// field 39 `processor`), falling back to its home CPU before its first slice.
pub fn task_last_cpu(id: TaskId) -> Option<u32> {
    user_policy::last_cpu(id)
}

/// Change a task's user affinity mask and migrate a queued slot when
/// necessary.
///
/// Only the user mask is replaced; the cpuset constraint is untouched
/// and the effective mask is recomposed. A request with no online CPU
/// inside the task's cpuset is refused (`NoOnlineCpu`, Linux's
/// `-EINVAL` from `__set_cpus_allowed_ptr`) and leaves both masks
/// unchanged — `sched_setaffinity(2)` cannot escape a cpuset. The
/// full online part of the request is retained as the user mask, so
/// CPUs the cpuset currently excludes come back on detach.
///
/// A currently-polled task observes the registry update immediately through
/// [`task_affinity`] and is re-homed when that poll returns `Pending`. This is
/// the cooperative equivalent of Linux's `__set_cpus_allowed_ptr()` boundary:
/// never move a live kernel continuation, and never dispatch the next slice
/// outside the new mask.
pub fn set_task_affinity(id: TaskId, requested: CpuSet) -> Result<(), SetAffinityError> {
    let user_mask = requested.intersection(online_cpu_set());
    if user_mask.is_empty() {
        return Err(SetAffinityError::NoOnlineCpu);
    }
    let (affinity, affinity_generation) = {
        let shard = task_affinity_shard(id);
        let mut entries = TASK_AFFINITY[shard].lock();
        let entry = entries.get_mut(&id).ok_or(SetAffinityError::TaskNotFound)?;
        if entry.realtime_pinned && entry.user_mask != user_mask {
            return Err(SetAffinityError::RealtimePinned);
        }
        // The request must name an online CPU the cpuset permits;
        // otherwise it is refused whole, user mask included.
        if user_mask.intersection(entry.cpuset_mask).is_empty() {
            return Err(SetAffinityError::NoOnlineCpu);
        }
        entry.user_mask = user_mask;
        // Somebody named its CPUs, so `release_boot_tasks` leaves it alone.
        entry.placement.held = false;
        entry.inherit_request = true;
        entry.displaced = false;
        entry.affinity = effective_affinity(user_mask, entry.cpuset_mask, None);
        let generation = TASK_AFFINITY_GENERATION[shard]
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        (entry.affinity, generation)
    };
    publish_task_affinity(id, affinity, affinity_generation, false);
    Ok(())
}

/// Apply a cpuset constraint (`cpuset.cpus.effective`) to a task.
///
/// Only the cpuset mask is replaced; the user mask survives for
/// detach. The effective mask is recomposed, forcing the task into
/// the cpuset when its user mask is disjoint (see
/// [`compose_effective`]). An empty mask — or one naming no online
/// CPU — is refused and the previous constraint kept: an empty
/// effective set must never widen a task to every CPU.
///
/// A task with no registry entry yet (fork inheritance attaches the
/// child to its cgroup before spawn publication) gets a pending
/// entry that registration later merges, so the constraint is not
/// lost in that window. Returns `false` when the mask was refused.
pub fn set_task_cpuset_mask(id: TaskId, mask: CpuSet) -> bool {
    if mask.intersection(online_cpu_set()).is_empty() {
        return false;
    }
    let (affinity, affinity_generation) = {
        let shard = task_affinity_shard(id);
        let mut entries = TASK_AFFINITY[shard].lock();
        let entry = entries.get_or_insert_with(id, || TaskAffinityEntry {
            id,
            placement: Placement::USER,
            user_mask: CpuSet::ALL,
            cpuset_mask: CpuSet::ALL,
            affinity: Affinity::any(),
            realtime_pinned: false,
            inherit_request: false,
            registered: false,
            displaced: false,
        });
        if entry.cpuset_mask == mask {
            return true;
        }
        let affinity = effective_affinity(entry.user_mask, mask, entry.affinity.preferred);
        if entry.realtime_pinned && entry.affinity != affinity {
            return false;
        }
        entry.cpuset_mask = mask;
        entry.affinity = affinity;
        entry.displaced = false;
        if !entry.registered {
            // Not in any queue yet: its registration takes this along.
            return true;
        }
        let generation = TASK_AFFINITY_GENERATION[shard]
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        (affinity, generation)
    };
    publish_task_affinity(id, affinity, affinity_generation, false);
    true
}

/// Drop a task's cpuset constraint, restoring its user mask as the
/// effective affinity. The detach half of [`set_task_cpuset_mask`]:
/// leaving a cpuset returns the task to exactly the mask
/// `sched_setaffinity(2)` last asked for, never to every CPU.
/// Returns `false` when the task is unknown.
pub fn clear_task_cpuset_mask(id: TaskId) -> bool {
    let (affinity, affinity_generation) = {
        let shard = task_affinity_shard(id);
        let mut entries = TASK_AFFINITY[shard].lock();
        let Some(entry) = entries.get_mut(&id) else {
            return false;
        };
        if !entry.registered && !entry.inherit_request {
            // A pending entry that only ever carried the cpuset mask:
            // nothing to restore, drop it so it cannot leak into a
            // later registration under a recycled id.
            entries.remove(&id);
            TASK_AFFINITY_GENERATION[shard].fetch_add(1, Ordering::Release);
            return true;
        }
        let affinity = effective_affinity(entry.user_mask, CpuSet::ALL, entry.affinity.preferred);
        if entry.realtime_pinned && entry.affinity != affinity {
            return false;
        }
        entry.cpuset_mask = CpuSet::ALL;
        entry.affinity = affinity;
        entry.displaced = false;
        let generation = TASK_AFFINITY_GENERATION[shard]
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        (affinity, generation)
    };
    publish_task_affinity(id, affinity, affinity_generation, false);
    true
}

/// Push a recomposed effective affinity into the task's queued or
/// parked slot, migrating it when its current CPU is no longer
/// allowed. A mid-poll task has no slot in either queue; its requeue
/// path reads the registry. With `spread` a queued slot goes where a new task
/// would, also from a CPU that is allowed.
#[inline(never)]
fn publish_task_affinity(id: TaskId, affinity: Affinity, affinity_generation: u64, spread: bool) {
    // If the task is queued, update and (when its old CPU is no longer
    // allowed) move it before it can dispatch again. At most one READY lock is
    // held at a time; enqueue_on acquires the destination only after removal.
    // The queued and parked halves are separate frames: each holds a whole
    // task slot while it migrates it, and keeping both slot locals (and the
    // enqueue under them) in this frame made it several slots deep on every
    // path that publishes an affinity.
    for cpu in 0..READY.len() {
        if publish_queued_affinity(cpu, id, affinity, affinity_generation, spread)
            || publish_parked_affinity(cpu, id, affinity, affinity_generation)
        {
            return;
        }
    }

    // The live slot is currently being polled (or is in the tiny
    // poll-return to requeue interval). Its requeue path reads TASK_AFFINITY.
    // It may have no other reason to come back to its executor, so a CPU that
    // it has to leave is told to switch (`affine_move_task`). The fence pairs
    // with the one of the CPU that dispatches it: whoever comes second sees the
    // other.
    core::sync::atomic::fence(Ordering::SeqCst);
    for cpu in online_cpu_set().mask().iter() {
        if current_task_id_on(cpu) == id && !affinity.allowed.contains(CpuId(cpu as u32)) {
            user_policy::request_resched(cpu);
        }
    }
}

/// The queued half of [`publish_task_affinity`] for one CPU: `true` when the
/// task was there (updated in place, or removed and re-enqueued).
#[inline(never)]
fn publish_queued_affinity(
    cpu: usize,
    id: TaskId,
    affinity: Affinity,
    affinity_generation: u64,
    spread: bool,
) -> bool {
    let cpu_id = CpuId(cpu as u32);
    let ready = &READY[cpu];
    let found = policy::with_scheduler(cpu_id, |scheduler| {
        let mut queue = ready.lock();
        let queue = queue.as_mut()?;
        let pos = queue.iter().position(|slot| slot.id == id)?;
        if !spread && affinity.allowed.contains(cpu_id) {
            queue[pos].spec.affinity = affinity;
            queue[pos].affinity_generation = affinity_generation;
            return Some(None);
        }
        let mut slot = queue.remove(pos).expect("affinity slot disappeared");
        slot.spec.affinity = affinity;
        slot.affinity_generation = affinity_generation;
        if let Some(scheduler) = scheduler.filter(|policy| policy::observes_queue_events(*policy)) {
            scheduler.on_task_queue_event(
                cpu_id,
                policy::TaskQueueEvent::Dequeued {
                    task: policy::TaskMeta::from_slot(&slot),
                    reason: policy::TaskDequeueReason::Migrated,
                },
            );
        }
        Some(Some(slot))
    });
    let Some(moved) = found else {
        return false;
    };
    if let Some(moved) = moved {
        let target = if spread {
            target_cpu(&moved.spec)
        } else {
            requeue_cpu_for_affinity(affinity, cpu)
        };
        enqueue_on(target, moved, policy::TaskEnqueueReason::Migrated);
    }
    true
}

/// The parked half of [`publish_task_affinity`] for one CPU.
#[inline(never)]
fn publish_parked_affinity(
    cpu: usize,
    id: TaskId,
    affinity: Affinity,
    affinity_generation: u64,
) -> bool {
    let cpu_id = CpuId(cpu as u32);
    let parked = {
        let mut parked = PARKED[cpu].lock();
        let Some(slots) = parked.as_mut() else {
            return false;
        };
        let Some(entry) = slots.get_mut(&id) else {
            return false;
        };
        entry.slot.spec.affinity = affinity;
        entry.slot.affinity_generation = affinity_generation;
        if affinity.allowed.contains(cpu_id) {
            return true;
        }
        slots.remove(&id)
    };
    let Some(entry) = parked else {
        return false;
    };
    // A wake may already have staged this task's activation node on
    // the CPU it is leaving; take the node along.
    unlink_parked_wake(cpu, &entry.slot.awake);
    let target = requeue_cpu_for_affinity(affinity, cpu);
    enqueue_on(target, entry.slot, policy::TaskEnqueueReason::Migrated);
    true
}

fn registered_affinity(id: TaskId) -> Option<Affinity> {
    TASK_AFFINITY[task_affinity_shard(id)]
        .lock()
        .get(&id)
        .map(|entry| entry.affinity)
}

/// Fold any newly published cgroup `cpu` config into the slot (see
/// `cgroup::refresh_slot_cgroup`). Generation-gated: one relaxed load
/// when nothing changed. Called at enqueue, dispatch, requeue and
/// slice-end charge so a config write reaches queued, parked, running
/// and not-yet-spawned threads alike.
#[inline]
fn refresh_slot_cgroup(slot: &mut TaskSlot) {
    #[cfg(feature = "cgroup")]
    crate::cgroup::refresh_slot_cgroup(slot);
    // Pressure counts follow a cgroup move from the same boundaries.
    if let Some(cputime) = slot.awake.cputime.as_ref() {
        cputime.psi.refresh_groups(slot.id.raw());
    }
}

/// See `cgroup::fold_before_queueing`. One look at the slot for a task without a
/// `cpu.max`.
#[inline]
fn fold_before_queueing(slot: &mut TaskSlot, cpu: usize) {
    #[cfg(feature = "cgroup")]
    crate::cgroup::fold_before_queueing(slot, cpu);
    #[cfg(not(feature = "cgroup"))]
    let _ = (slot, cpu);
}

fn refresh_slot_affinity(slot: &mut TaskSlot) {
    let shard = task_affinity_shard(slot.id);
    let generation = TASK_AFFINITY_GENERATION[shard].load(Ordering::Acquire);
    if slot.affinity_generation == generation {
        return;
    }
    if let Some(affinity) = registered_affinity(slot.id) {
        slot.spec.affinity = affinity;
    }
    slot.affinity_generation = generation;
}

/// Where each CPU's last [`distribute_allowed_cpu`] ended: Linux
/// `distribute_cpu_mask_prev`.
static DISTRIBUTE_CPU_PREV: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];

/// The CPU for a task that may not stay where it is: the next allowed active
/// CPU after the one this CPU handed out last, so a group of tasks whose mask
/// changes (a cpuset) is spread over the new mask. Linux
/// `__set_cpus_allowed_ptr_locked`, `cpumask_any_and_distribute`.
fn distribute_allowed_cpu(allowed: CpuSet) -> Option<CpuId> {
    let active = schedulable_cpu_bits(allowed);
    let candidates = if active.is_empty() {
        allowed.intersection(online_cpu_set()).mask()
    } else {
        active
    };
    let here = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let prev = &DISTRIBUTE_CPU_PREV[here];
    let next = candidates.next_wrap(prev.load(Ordering::Relaxed) as usize)?;
    prev.store(next as u32, Ordering::Relaxed);
    Some(CpuId(next as u32))
}

fn cpu_allowed_online(allowed: CpuSet, cpu: usize) -> bool {
    cpu < narf_lib::percpu::MAX_CPUS
        && narf_lib::smp::is_online(cpu as u32)
        && allowed.contains(CpuId(cpu as u32))
}

/// Where a new task starts when its placement is not balanced: the CPU its
/// spawner asked for, else the spawning CPU, else any allowed one.
fn target_cpu_for_affinity(affinity: Affinity, fallback: usize) -> usize {
    if let Some(preferred) = affinity.preferred {
        let cpu = preferred.0 as usize;
        if cpu_allowed_online(affinity.allowed, cpu) {
            return cpu;
        }
    }
    requeue_cpu_for_affinity(affinity, fallback)
}

/// Where a live task goes when its affinity may have changed: it stays while
/// its CPU is allowed (Linux `affine_move_task`), else it moves to the next
/// allowed CPU in rotation. `affinity.preferred` is the spawner's wish for
/// the first placement and has no say here.
fn requeue_cpu_for_affinity(affinity: Affinity, current: usize) -> usize {
    if cpu_allowed_online(affinity.allowed, current) {
        return current;
    }
    distribute_allowed_cpu(affinity.allowed)
        .map(|cpu| cpu.0 as usize)
        .unwrap_or(0)
}

/// Make an infallible spawn request runnable on the current online topology.
///
/// Unlike `set_task_affinity`, the historic spawn API cannot return
/// `NoOnlineCpu`. Internal callers can nevertheless construct a stale
/// `TaskSpec` while CPUs are being hot-unplugged. Retaining an empty
/// `allowed ∩ online` set would make the new slot bounce between dispatch and
/// requeue forever, so an impossible initial mask falls back to the caller's
/// online CPU. A valid mask remains a hard constraint.
fn normalize_spawn_affinity(affinity: Affinity) -> Affinity {
    let eligible = affinity.allowed.intersection(online_cpu_set());
    if eligible.is_empty() {
        let here = narf_lib::percpu::current_cpu();
        let fallback = if here < narf_lib::percpu::MAX_CPUS && narf_lib::smp::is_online(here as u32)
        {
            CpuId(here as u32)
        } else {
            CpuId::BOOT
        };
        return Affinity::pinned(fallback);
    }
    let preferred = affinity
        .preferred
        .filter(|cpu| narf_lib::smp::is_online(cpu.0) && eligible.contains(*cpu));
    Affinity {
        allowed: affinity.allowed,
        preferred,
    }
}

fn enqueue_after_poll(cpu: usize, mut slot: TaskSlot) {
    refresh_slot_affinity(&mut slot);
    refresh_slot_cgroup(&mut slot);
    let exec_target = take_exec_request(cpu, &slot);
    // An active-balance push decided on this CPU's tick for this task is
    // carried out here as well; what the task itself asked for comes first.
    // The push is consumed either way.
    let push_target = active_push_target(cpu, &slot);
    let target = exec_target
        .or(push_target)
        .unwrap_or_else(|| requeue_cpu_for_affinity(slot.spec.affinity, cpu));
    // A hard-affinity update can move the live slot just as a request can.
    // All of them must enter the destination's time domain through Migrated: an
    // ordinary requeue carries the old CPU's absolute vruntime and can strand
    // a runnable task behind a destination whose virtual-time floor is lower.
    let reason = if target == cpu {
        policy::TaskEnqueueReason::Requeued
    } else {
        policy::TaskEnqueueReason::Migrated
    };
    enqueue_on(target, slot, reason);
}

/// The core of `cpu`, which runs `core_cookie`, refused `slot`
/// (`core_sched::start`): put it back. Returns the cookie to pick by next, or
/// `None` if no queued task has it: the CPU is forced idle over what it has, and
/// an idle CPU of a core that `slot` fits is asked to come for it.
#[cold]
#[inline(never)]
fn core_refused(cpu: usize, slot: TaskSlot, core_cookie: u64) -> Option<u64> {
    let allowed = slot.spec.affinity.allowed.mask();
    let cookie = slot.awake.core_cookie.load(Ordering::Relaxed);
    let pullable = user_task_smp_enabled() || !slot.awake.mm.is_user();
    enqueue_after_poll(cpu, slot);
    if core_sched::has_matching(cpu, core_cookie) {
        return Some(core_cookie);
    }
    if pullable {
        kick_idle_puller(cpu, allowed.without(cpu), cookie);
    }
    None
}

/// The CPU that `slot`, which just ran on `cpu`, asked to go on on, if it may
/// run there: Linux `migration_cpu_stop`, where `__migrate_task` checks
/// `is_cpu_allowed`. The request is used up either way. One load while there is
/// none.
fn take_exec_request(cpu: usize, slot: &TaskSlot) -> Option<usize> {
    let request = &slot.awake.exec_cpu;
    if request.load(Ordering::Acquire) == NO_EXEC_CPU {
        return None;
    }
    let target = request.swap(NO_EXEC_CPU, Ordering::AcqRel) as usize;
    (target != cpu
        && cpu_schedulable(target)
        && slot.spec.affinity.allowed.contains(CpuId(target as u32)))
    .then_some(target)
}

/// Where a task of the CPU `source` goes when that one goes offline.
fn offline_migration_target(slot: &TaskSlot, source: usize) -> Option<usize> {
    if slot.rt_reservation.is_some() {
        return None;
    }
    let usable = schedulable_cpu_bits(slot.spec.affinity.allowed).without(source);
    fork_balance::fallback_cpu(topology::current(), source, &usable)
}

/// Drain one quiesced CPU without holding its runnable/parked locks while
/// taking a destination lock. Returns false if any resident task is pinned
/// there.
pub(crate) fn drain_cpu_queue(cpu: CpuId) -> bool {
    let source = cpu.0 as usize;
    let Some(ready) = READY.get(source) else {
        return false;
    };
    // Fold any cross-core wakes staged for this CPU into READY first, so a task
    // a remote waker pushed onto the offlining CPU's wake list is migrated with
    // the rest rather than stranded (the CPU is quiesced and won't drain itself).
    drain_wake_list(source);
    let mut moved: alloc::vec::Vec<(usize, TaskSlot)> = alloc::vec::Vec::new();
    let drained = policy::with_scheduler(cpu, |scheduler| {
        let mut queue = ready.lock();
        let Some(queue) = queue.as_mut() else {
            return false;
        };
        let mut parked = PARKED[source].lock();
        let Some(parked) = parked.as_mut() else {
            return false;
        };
        let mut destinations = alloc::vec::Vec::with_capacity(queue.len());
        for slot in queue.iter() {
            let Some(target) = offline_migration_target(slot, source) else {
                return false;
            };
            destinations.push(target);
        }
        let mut parked_destinations = alloc::vec::Vec::with_capacity(parked.len());
        for (id, entry) in parked.iter() {
            let Some(target) = offline_migration_target(&entry.slot, source) else {
                return false;
            };
            parked_destinations.push((*id, target));
        }
        for (slot, target) in queue.drain(..).zip(destinations) {
            if let Some(scheduler) =
                scheduler.filter(|policy| policy::observes_queue_events(*policy))
            {
                scheduler.on_task_queue_event(
                    cpu,
                    policy::TaskQueueEvent::Dequeued {
                        task: policy::TaskMeta::from_slot(&slot),
                        reason: policy::TaskDequeueReason::Migrated,
                    },
                );
            }
            moved.push((target, slot));
        }
        for (id, target) in parked_destinations {
            let entry = parked
                .remove(&id)
                .expect("validated parked task disappeared under queue lock");
            moved.push((target, entry.slot));
        }
        true
    });
    if !drained {
        return false;
    }
    for (target, slot) in moved {
        enqueue_on(target, slot, policy::TaskEnqueueReason::Migrated);
    }
    // Pair with the producer's token recheck under the inbox gate. Every node
    // published before parked ownership moved is now discarded or forwarded;
    // later producers observe the new owner and cannot strand a node here.
    drain_parked_wakes(source);
    true
}

/// Rotating round-robin tie-breaker for the initial placement of tasks that
/// prefer no CPU across least-loaded schedulable CPUs.
static NEXT_KERNEL_CPU: AtomicU32 = AtomicU32::new(0);

/// Mask of online CPUs within `allowed` whose policy state accepts queued work.
fn schedulable_cpu_bits(allowed: CpuSet) -> CpuMask {
    allowed
        .intersection(online_cpu_set())
        .mask()
        .iter()
        .filter(|&cpu| {
            matches!(
                policy::cpu_state(CpuId(cpu as u32)),
                policy::CpuState::Active | policy::CpuState::Idle
            )
        })
        .collect()
}

/// Pick the `ordinal`-th set CPU (wrapping) in a non-empty CPU set.
fn nth_set_cpu(mask: &CpuMask, ordinal: usize) -> Option<CpuId> {
    let count = mask.count();
    if count == 0 {
        return None;
    }
    mask.nth(ordinal % count).map(|cpu| CpuId(cpu as u32))
}

/// Pick the CPU index a task with `spec` should land on. Honours
/// `affinity.preferred` when the named CPU is online; when unpreferred and SMP
/// work-stealing is active with multiple schedulable CPUs, balances like a fork
/// ([`select_fork_cpu`], breaking ties round-robin) instead of piling onto the
/// spawning CPU. Falls back to the current CPU, then any allowed one.
///
/// A spawner may hold locks and may have interrupts masked: the search only
/// tries the run queues' locks and reads each CPU a few times at most. With core
/// scheduling on it takes each core's lock for a moment, and for a user task the
/// one of the cookies. Linux searches with interrupts masked as well
/// (`wake_up_new_task`). In a hard interrupt, where Linux creates no task but
/// can queue work, the task starts on the interrupted CPU
/// (`wq_select_unbound_cpu`), and an idle one takes it if that CPU is busy.
///
/// Out of line: every generic `spawn*` instance calls this, and inlining the
/// load scan into each would grow every spawning caller's stack frame.
#[inline(never)]
fn target_cpu(spec: &TaskSpec) -> usize {
    let here = narf_lib::percpu::current_cpu();
    // A user task may leave the spawning CPU only once user SMP is enabled
    // (the same gate `enqueue_on` applies to pulling one).
    if spec.affinity.preferred.is_none()
        && (spec.work_kind != WorkKind::UserThread || user_task_smp_enabled())
        && STEAL_ENABLED.load(Ordering::Acquire)
        && narf_lib::smp::online_count() > 1
        && !narf_lib::context::in_irq()
        && !narf_lib::context::in_trap_handler()
    {
        let schedulable = schedulable_cpu_bits(spec.affinity.allowed);
        if schedulable.count() > 1 {
            let seq = NEXT_KERNEL_CPU.fetch_add(1, Ordering::Relaxed) as usize;
            if let Some(first) = nth_set_cpu(&schedulable, seq) {
                // Linux forks a kernel thread from `kthreadd`, which keeps off
                // isolated CPUs. A spawner on one has no domain to search in,
                // so the search starts from the rotation's CPU.
                let from = if isolation::is_isolated(here) {
                    first.0 as usize
                } else {
                    here
                };
                let allowed = spec.affinity.allowed;
                let parent = fork_parent(spec);
                let need = child_need(parent, false);
                let memory = MemoryHome::default();
                let chosen = select_balanced_cpu(from, allowed, first, parent, None, need, memory);
                if let Some(chosen) = chosen {
                    return chosen.0 as usize;
                }
            }
        }
    }
    target_cpu_for_affinity(spec.affinity, here)
}

/// Round-robin cursor for spreading user tasks across application
/// processors (see [`user_ap_affinity`]).
static NEXT_USER_AP: AtomicU32 = AtomicU32::new(0);

/// The CPUs that carry a kernel RX-forwarder task, so that
/// `user_ap_affinity` steers user tasks (the server workers) to the
/// REMAINING cores. The virtio-net driver adds the CPUs its forwarders
/// follow their interrupts to. Empty = no reservation (no such device),
/// which keeps user tasks off the boot CPU only. Forwarders and workers on
/// disjoint cores keep RX dispatch from contending the workers.
static RX_FORWARDER_CPUS: narf_lib::cpumask::AtomicCpuMask =
    narf_lib::cpumask::AtomicCpuMask::new();

/// The CPUs that new user tasks are spread over, of those `online`, with RX
/// forwarders on `forwarders`. When these leave no CPU, or only the boot CPU,
/// every AP is one, so workers are never without a second CPU to go to.
fn user_placement_cpus(online: &CpuMask, forwarders: &CpuMask) -> CpuMask {
    let boot = crate::affinity::CpuId::BOOT.0 as usize;
    if forwarders.is_empty() {
        return online.without(boot);
    }
    let free = online.and_not(forwarders);
    if free.without(boot).is_empty() {
        return online.without(boot);
    }
    free
}

/// Convert the CPUs of [`user_placement_cpus`] into a user-task affinity.
///
/// The sole-AP topology is special only in the mathematical sense: a round
/// robin over one AP has one element and therefore performs no balancing.
/// Include the BSP in that degenerate case so consecutive user-task spawns
/// alternate across both allowed CPUs. With more CPUs the round robin takes
/// the list as it is, which has the BSP when RX forwarders are on others.
fn user_affinity_from_aps(aps: &CpuMask, sequence: u32) -> Affinity {
    let boot = crate::affinity::CpuId::BOOT.0 as usize;
    // A sole AP shares initial placement with the BSP (see `user_ap_affinity`).
    let candidates = if aps.count() == 1 && !aps.contains(boot) {
        aps.with(boot)
    } else {
        *aps
    };
    let n = candidates.count();
    if n == 0 {
        return Affinity::any();
    }
    Affinity {
        allowed: crate::affinity::CpuSet::ALL,
        preferred: candidates
            .nth(sequence as usize % n)
            .map(|cpu| crate::affinity::CpuId(cpu as u32)),
    }
}

/// Note that `cpus` carry RX forwarders (see [`RX_FORWARDER_CPUS`]), besides
/// those noted before. Idempotent; the driver calls this for each device once
/// it knows where its forwarders run.
pub fn reserve_rx_forwarder_cores(cpus: &CpuMask) {
    RX_FORWARDER_CPUS.fetch_or(cpus, Ordering::Relaxed);
}

/// Affinity for a user task when user-task SMP is live: **`preferred`
/// biased to round-robin online application processors (or BSP+AP on
/// a two-CPU system), `allowed` left wide open** (every CPU). A soft
/// initial-placement hint, not a pin.
///
/// A virtio-net RX forwarder runs where its queue's interrupt arrives, and is
/// bound there. A user task spawned with `Affinity::any()` can land on that
/// CPU and be re-polled there before an idle CPU steals it. Steering the
/// initial placement to the other CPUs establishes the intended forwarder ↔
/// application pipeline. Without a forwarder the boot CPU, which serves most
/// device interrupts, is the one left out.
///
/// `allowed` stays `CpuSet::ALL` deliberately. On a topology with only one
/// AP, initial placement alternates over the BSP and the AP: relying on later
/// stealing left every short-lived fork/exec child serialized on the AP
/// while BSP housekeeping prevented timely steals.
///
/// Falls back to `Affinity::any()` if — against the
/// `user_task_smp_enabled()` precondition — no AP is online, so a task
/// is never left unrunnable.
fn user_ap_affinity() -> Affinity {
    // SOFT bias, not a hard pin: `allowed` stays ALL so a user task can
    // still fall back to a forwarder's CPU under load. `preferred` steers
    // initial placement over the other CPUs on larger systems and over BSP+AP
    // on a two-CPU system. A hard "APs only" mask exiled every user task to the single
    // AP on a 2-vCPU box, starving co-resident user tasks (observed:
    // net-smoke's netserve never reached `listen`) while the BSP sat
    // kernel-idle. Larger systems keep the forwarder↔app pipeline
    // for hot servers without that degenerate-topology starvation.
    let cpus = user_placement_cpus(
        &narf_lib::smp::online_bitmap(),
        &RX_FORWARDER_CPUS.load(Ordering::Relaxed),
    );
    user_affinity_from_aps(&cpus, NEXT_USER_AP.fetch_add(1, Ordering::Relaxed))
}

/// ── Cross-core wake list (Linux `ttwu_queue_wakelist` analogue) ──
///
/// One node in a CPU's lock-free wake list. Boxed and CAS-pushed by a remote
/// waker (`wake_list_push`), reclaimed by the target CPU when it folds the list
/// into its own run queue (`drain_wake_list`).
/// Per-CPU cross-core wake inbox (Linux `ttwu_queue` staging + `sched_ttwu_pending`).
/// A *remote* waker pushes a task here under a lightweight per-CPU lock and sends
/// a reschedule IPI, instead of taking the target's `CPU_SCHEDULERS[target]`
/// policy slot (which the direct enqueue holds across the policy `Enqueued`
/// callback). The target folds the inbox into its own `READY[target]` under its
/// own slot in `drain_wake_list` (activate on the target, as in Linux). This
/// keeps a herd of cross-core wakers from spinning on — and starving — a
/// queue-rich target's own dispatch of that slot lock.
///
/// The inbox is an arena deque that RETAINS its ring-buffer capacity across
/// push/drain (`push_back`/`pop_front` never free it), so a steady wake stream
/// allocates nothing. This is deliberate: an earlier lock-free `llist` design
/// boxed a node PER WAKE, and under a stress-ng wake storm that serialized all
/// 16 CPUs on the global heap-allocator lock and wedged the executor (CPU 0
/// spinning in `Box::new`). The inbox lock is held only for an O(1)
/// `push_back`/`pop_front` — never across a policy callback or a blocking op — so
/// its cross-core critical section is a small fraction of the policy slot's, and
/// it is a leaf lock (never held while acquiring another), so it cannot deadlock.
///
/// The owner is not the only consumer. An idle CPU's balance pass may remove
/// one entry under a `try_lock` and a scan bounded by [`STAGED_STEAL_SCAN`]
/// (`try_steal_staged`), so a task enqueued here is not hostage to this CPU
/// reaching an executor boundary.
static WAKE_INBOX: [IrqSafeSpinLock<ArenaDeque<(TaskSlot, policy::TaskEnqueueReason)>>;
    narf_lib::percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new(ArenaDeque::new()) }; narf_lib::percpu::MAX_CPUS];

/// Lockless depth of `cpu`'s wake inbox, mirrored from `WAKE_INBOX` under its
/// lock. Lets the idle-halt Dekker final-scan and the halt-poll spin probe the
/// inbox on every check without taking its lock.
static WAKE_INBOX_LEN: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Ring capacity each online CPU's `READY` / `WAKE_INBOX` is given at
/// bring-up (`prepare_cpu_queues`), so the wake/enqueue paths -- which
/// run under the queue lock, in IRQ-adjacent contexts, and on behalf
/// of allocator-lock holders -- never allocate. Growth past the
/// floor is still possible, but only from sleepable context and
/// only outside the queue lock (`ensure_ready_capacity` /
/// `ensure_wake_capacity` swap in a larger ring allocated unlocked;
/// the old ring is freed after the lock drops). A push that would
/// grow the ring under its lock is a bug and asserts
/// (`push_ready_no_grow`), instead of taking the allocator lock
/// under a scheduler lock -- the lock-order inversion behind the
/// allocator deadlock.
const READY_PREALLOC: usize = 64;
const WAKE_INBOX_PREALLOC: usize = 64;

/// Push onto `READY[cpu]`; the caller must have ensured capacity
/// (`ensure_ready_capacity`, a bring-up floor, or a net-zero move).
#[inline]
fn push_ready_no_grow(queue: &mut ArenaDeque<TaskSlot>, slot: TaskSlot) {
    assert!(
        queue.len() < queue.capacity(),
        "scheduler: READY push would grow the ring under its lock (len {} cap {});          ensure capacity outside the lock first",
        queue.len(),
        queue.capacity()
    );
    queue.push_back(slot);
}

/// Head-of-queue form of [`push_ready_no_grow`] (donation placement).
#[inline]
fn push_ready_front_no_grow(queue: &mut ArenaDeque<TaskSlot>, slot: TaskSlot) {
    assert!(
        queue.len() < queue.capacity(),
        "scheduler: READY push_front would grow the ring under its lock (len {} cap {})",
        queue.len(),
        queue.capacity()
    );
    queue.push_front(slot);
}

/// Make room for `extra` more slots in `READY[cpu]` without
/// allocating under its lock. No-op when the ring already fits
/// them (the steady state after bring-up). Growth allocates the
/// new ring unlocked, moves the slots under the lock, and frees
/// the old ring after dropping it. Growth from atomic context
/// (IRQ, or a spinlock held) panics: that caller is exactly the
/// one that must never allocate here, and the bring-up floor is
/// what it was given to stay inside.
fn ensure_ready_capacity(cpu: usize, extra: usize) {
    loop {
        let (len, cap) = {
            let queue = READY[cpu].lock();
            match queue.as_ref() {
                Some(queue) => (queue.len(), queue.capacity()),
                // Before init there is no queue to grow; enqueue
                // panics on that itself, with its own message.
                None => return,
            }
        };
        if len + extra <= cap {
            return;
        }
        assert!(
            narf_lib::context::may_sleep(),
            "scheduler: READY[{cpu}] would grow in atomic context (len {len} cap {cap}              extra {extra}); bring-up preallocation exhausted"
        );
        let want = (len + extra).max(cap.saturating_mul(2)).max(READY_PREALLOC);
        let mut fresh = ArenaDeque::with_capacity(want);
        let old = {
            let mut queue = READY[cpu].lock();
            let queue = queue.as_mut().expect("scheduler: READY vanished");
            if queue.len() + extra <= queue.capacity() || queue.len() > fresh.capacity() {
                None
            } else {
                fresh.take_from(queue);
                Some(core::mem::replace(queue, fresh))
            }
        };
        // Free the old ring (or the unused fresh one) unlocked.
        drop(old);
    }
}

/// [`ensure_ready_capacity`] for `WAKE_INBOX[cpu]`.
fn ensure_wake_capacity(cpu: usize, extra: usize) {
    loop {
        let (len, cap) = {
            let inbox = WAKE_INBOX[cpu].lock();
            (inbox.len(), inbox.capacity())
        };
        if len + extra <= cap {
            return;
        }
        assert!(
            narf_lib::context::may_sleep(),
            "scheduler: WAKE_INBOX[{cpu}] would grow in atomic context (len {len} cap {cap}              extra {extra}); bring-up preallocation exhausted"
        );
        let want = (len + extra)
            .max(cap.saturating_mul(2))
            .max(WAKE_INBOX_PREALLOC);
        let mut fresh = ArenaDeque::with_capacity(want);
        let old = {
            let mut inbox = WAKE_INBOX[cpu].lock();
            if inbox.len() + extra <= inbox.capacity() || inbox.len() > fresh.capacity() {
                None
            } else {
                fresh.take_from(&mut *inbox);
                Some(core::mem::replace(&mut *inbox, fresh))
            }
        };
        drop(old);
    }
}

/// Per-CPU queue preparation at bring-up: give `cpu`'s `READY` and
/// `WAKE_INBOX` their preallocated floors before the CPU is
/// published Active, so no wake or enqueue on it allocates under a
/// queue lock. Sleepable context only (boot, AP entry, hotplug);
/// idempotent, and a no-op once the floors are in place.
pub(crate) fn prepare_cpu_queues(cpu: usize) {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    ensure_ready_capacity(cpu, READY_PREALLOC);
    ensure_wake_capacity(cpu, WAKE_INBOX_PREALLOC);
}

/// Everything per-CPU that must exist before `cpu` runs work, so
/// that no first use allocates under a lock: the scheduler queues'
/// ring floors, the workqueue pools, the timer-wheel and
/// hrtimer bases, and the deadline server. Called at boot for the
/// online CPUs, on AP entry (`run_forever`, before the CPU is published Active), and from
/// `cpu_bring_up` before a hotplugged CPU is published online.
/// Sleepable context; every step is idempotent. The lazy
/// first-use paths that remain (`pool_for`, `this_cpu_bases`,
/// `this_cpu_base`) are fallbacks for a CPU that somehow was not
/// prepared, and they refuse to allocate in atomic context.
pub(crate) fn prepare_cpu(cpu: usize) {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    prepare_cpu_queues(cpu);
    workqueue::workqueue_prepare_cpu(cpu);
    narf_time::timer::timers_prepare_cpu(cpu);
    narf_time::hrtimer::hrtimers_prepare_cpu(cpu);
    deadline::prepare_cpu(cpu);
}

/// False→true wake transitions for tasks owned by [`PARKED`]. The raw waker
/// cannot move a `TaskSlot` itself because it may run in IRQ context; it stages
/// its task-owned intrusive node and the owning CPU performs activation at an
/// executor or completed user-return boundary, like Linux's `ttwu_queue` /
/// `sched_ttwu_pending`.
/// The inbox owns one Arc reference per queued node, so IRQ wakes never allocate
/// storage and an exited task's waker cannot leave a dangling link. Repeated
/// wakes coalesce. Running tasks have no parked token; poll return observes
/// their wake bit and enqueues them directly.
///
/// A node on this public list belongs to a task parked on this CPU, or to one
/// that was reaped from here and will never be woken again: whoever takes a
/// task out of `PARKED[cpu]` to run it calls `unlink_parked_wake` before
/// enqueueing it. That includes the owner's drain. The drain has detached the
/// node it is processing, but it releases that node's claim before it takes
/// the slot, and a wake in between links the cell here again. Otherwise the
/// node's claim would swallow the task's next wake until this CPU drained.
///
/// What a taker cannot unlink is a node sitting in the owner's detached,
/// private batch. The owner's drain is already running and releases or
/// forwards it (`activate_drained_wake`), so that state ends without anyone
/// reaching a scheduling point.
///
/// The list is singly linked and every link changes under `gate`, which is
/// what lets `unlink_parked_wake`, and an idle thief looking for candidates,
/// walk it.
#[repr(align(64))]
struct ParkedWakeHead {
    head: AtomicPtr<WakeCell>,
    len: AtomicUsize,
    /// Counts detaches of the public list. Changed only under `gate`.
    generation: AtomicU64,
    /// Leaf lock: publish/detach only, never held over a parked/run-queue lock,
    /// policy callback, allocation, or task teardown.
    gate: SharedRegistryLock<()>,
}
static PARKED_WAKE_INBOX: [ParkedWakeHead; narf_lib::percpu::MAX_CPUS] = [const {
    ParkedWakeHead {
        head: AtomicPtr::new(core::ptr::null_mut()),
        len: AtomicUsize::new(0),
        generation: AtomicU64::new(0),
        gate: SharedRegistryLock::new(()),
    }
};
    narf_lib::percpu::MAX_CPUS];

impl ParkedWakeHead {
    /// Identifies `cpu`'s public list as it stands: its CPU and how many
    /// times it has been detached, never 0. Call with the gate held. A node
    /// carries the stamp of the list it was linked on
    /// ([`WakeCell::wake_list`]); the two agree exactly while the node is
    /// still on that list.
    #[inline]
    fn stamp(&self, cpu: usize) -> u64 {
        // The low bits hold any CPU id; the generation sits above them.
        const CPU_BITS: u32 = usize::BITS - (narf_lib::percpu::MAX_CPUS - 1).leading_zeros();
        ((self.generation.load(Ordering::Relaxed) + 1) << CPU_BITS) | cpu as u64
    }
}
/// Return the CPU notified for this publication. Placement must still notify a
/// different destination, but need not kick the queued node's owner twice.
fn parked_wake_push(cell: &WakeCell) -> Option<u32> {
    'retry: loop {
        if cell.parked_location.load(Ordering::SeqCst) == NOT_PARKED
            || cell.task == TaskId::NONE.raw()
        {
            return None;
        }
        if cell.activation_queued.swap(true, Ordering::SeqCst) {
            return None;
        }
        let ptr = core::ptr::from_ref(cell).cast_mut();
        loop {
            let token = cell.parked_location.load(Ordering::SeqCst);
            if token == NOT_PARKED {
                cell.activation_queued.store(false, Ordering::SeqCst);
                // Another wake can coalesce while this producer still owns the
                // claim and the task migrates through an in-flight state. Release
                // then recheck, paired with the waker's SeqCst claim: either it
                // queues a node or this producer observes and restages its wake.
                if cell.flag.load(Ordering::SeqCst) {
                    continue 'retry;
                }
                return None;
            }
            let cpu = token % narf_lib::percpu::MAX_CPUS;
            let inbox = &PARKED_WAKE_INBOX[cpu];
            {
                let _gate = inbox.gate.lock();
                // An offlining CPU moves all parked owners before its final inbox
                // drain. Recheck under the same inbox gate so a delayed producer
                // cannot publish to that CPU after the final drain completed.
                if cell.parked_location.load(Ordering::SeqCst) != token {
                    continue;
                }
                // SAFETY: every WakeCell is Arc-allocated, and the caller's live
                // Waker, slot, or direct-transfer reference pins it. This additional
                // reference belongs to the intrusive inbox until drain.
                unsafe { WakeRef::increment_strong_count(ptr) };
                cell.wake_next
                    .store(inbox.head.load(Ordering::Relaxed), Ordering::Relaxed);
                cell.wake_list.store(inbox.stamp(cpu), Ordering::Relaxed);
                inbox.len.fetch_add(1, Ordering::Release);
                inbox.head.store(ptr, Ordering::Release);
            }
            if !cell.user_rt.load(Ordering::Relaxed) {
                deadline::fair_queued(cpu);
            }
            // Kick the CPU actually owning this queued node. Migration may change
            // cell.cpu before the raw waker issues its ordinary placement kick.
            if CURRENT_TASK[cpu].0.load(Ordering::Acquire) != cell.task {
                if !masked_wake_pulled(cpu, cell) {
                    notify_wake_cpu(cpu as u32);
                }
                return Some(cpu as u32);
            }
            return None;
        }
    }
}

/// Placement for a wake issued with interrupts masked — an interrupt
/// handler's (every device completion lands on its MSI's CPU), or a hard
/// hrtimer's — when the CPU the woken task is parked on has passed no
/// scheduling point for [`NOT_RESCHEDULING_NS`]: the interrupt may be what is
/// holding it. Linux places such a wake from interrupt context too
/// (`try_to_wake_up` → `select_idle_sibling`). Moving the slot here could
/// allocate (the destination's inbox grows) and would run policy callbacks,
/// so the move is left to an idle allowed CPU, which this IPIs
/// ([`kick_idle_puller`]); its steal pass takes the staged wake, lifting the
/// floor and the cache-hot window for the stalled victim
/// (`try_steal_staged`). The owner keeps its notification without an IPI —
/// one does nothing for a CPU that is not rescheduling — unless it went idle
/// meanwhile ([`notify_pulled_wake`]). Allocation-free: one affinity lookup
/// under its IRQ-safe shard lock. Returns whether an idle CPU was kicked.
#[inline]
fn masked_wake_pulled(cpu: usize, cell: &WakeCell) -> bool {
    if narf_arch::interrupts_enabled()
        || !STEAL_ENABLED.load(Ordering::Acquire)
        || !cpu_not_rescheduling(cpu, narf_time::now_cycles())
    {
        return false;
    }
    let allowed = task_affinity(TaskId(cell.task)).map_or(CpuMask::FULL, |set| set.mask());
    let cookie = cell.core_cookie.load(Ordering::Relaxed);
    if !kick_idle_puller(cpu, allowed.without(cpu), cookie) {
        return false;
    }
    notify_pulled_wake(cpu as u32);
    true
}

/// Linux's local ttwu_do_activate shape: an exact synchronous wake can publish
/// same-CPU runnable ownership immediately. Ordinary wakes batch activation at
/// the executor boundary instead of taking these ownership locks per waiter.
/// Every lock is non-blocking and the ready deque must
/// already have capacity, so the raw-waker path cannot allocate or wait behind
/// a queue owner. Observing policies retain executor-boundary activation so an
/// IRQ never invokes arbitrary policy callbacks.
// Out of line: moves a 688-byte `TaskSlot` through `Option` layers, and
// inlined into the raw-waker path it made every wake reserve that frame.
#[inline(never)]
fn try_activate_parked_local(cell: &WakeCell) -> bool {
    let token = cell.parked_location.load(Ordering::SeqCst);
    if token == NOT_PARKED {
        return false;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= READY.len() || token % narf_lib::percpu::MAX_CPUS != cpu {
        return false;
    }
    policy::try_with_scheduler(CpuId(cpu as u32), |scheduler| {
        if scheduler.is_some_and(policy::observes_queue_events) {
            return false;
        }
        let Some(mut ready) = READY[cpu].try_lock() else {
            return false;
        };
        let Some(queue) = ready.as_mut() else {
            return false;
        };
        if queue.len() == queue.capacity() {
            return false;
        }
        let entry = {
            let Some(mut parked) = PARKED[cpu].try_lock() else {
                return false;
            };
            let Some(slots) = parked.as_mut() else {
                return false;
            };
            let Some((index, entry)) = slots.for_cell(cpu, cell) else {
                return false;
            };
            if !cell.flag.load(Ordering::SeqCst) || cell.direct_claimed.load(Ordering::SeqCst) {
                return false;
            }
            let id = entry.slot.id;
            let entry = slots.take(index, id).expect("validated parked wake owner");
            // An earlier wake (one that arrived under a direct-handoff claim)
            // may have staged a node this activation supersedes.
            unlink_parked_wake(cpu, cell);
            entry
        };
        let mut entry = entry;
        entry.slot.place_after_sleep(cpu);
        publish_possible_class(cpu, entry.slot.spec.class.rank());
        publish_class_fifo_shape(cpu, &mut entry.slot);
        note_runnable_peer(cpu as u32, entry.slot.id.raw());
        blocking::note_queued(cpu, &entry.slot.awake);
        push_ready_no_grow(queue, entry.slot);
        true
    })
    .unwrap_or(false)
}

/// Detach and reverse a single-consumer batch into arrival order. Producers
/// can only prepend to the atomic head; activation_queued pins every detached
/// node against reuse until its next link has been consumed below.
fn take_parked_wake_batch(cpu: usize) -> *mut WakeCell {
    if PARKED_WAKE_INBOX[cpu]
        .head
        .load(Ordering::Acquire)
        .is_null()
    {
        return core::ptr::null_mut();
    }
    let mut batch = {
        let inbox = &PARKED_WAKE_INBOX[cpu];
        let _gate = inbox.gate.lock();
        // The nodes leave the public list together: one store retires the
        // stamp they all carry.
        let generation = inbox.generation.load(Ordering::Relaxed);
        inbox
            .generation
            .store(generation.wrapping_add(1), Ordering::Relaxed);
        inbox.head.swap(core::ptr::null_mut(), Ordering::Acquire)
    };
    let mut ordered = core::ptr::null_mut();
    while !batch.is_null() {
        // SAFETY: each detached node owns an Arc reference and remains claimed
        // by activation_queued, excluding a producer's next-link mutation.
        let cell = unsafe { &*batch };
        let next = cell.wake_next.load(Ordering::Relaxed);
        cell.wake_next.store(ordered, Ordering::Relaxed);
        ordered = batch;
        batch = next;
    }
    ordered
}

/// Remove `cell`'s activation node from `cpu`'s inbox if it is still linked
/// there, releasing its claim and the inbox's `Arc`.
///
/// For a caller that has just taken the woken task out of `PARKED[cpu]` and
/// has not yet enqueued it elsewhere. The owner would discard the node at its
/// next drain anyway, but until then the node's claim makes every later wake
/// of the task coalesce into it (`parked_wake_push` returns on a set
/// `activation_queued`). A task that slept again on its new CPU would then
/// wait for its old home to reach an executor boundary. With the slot in the
/// caller's hands the parked token is `NOT_PARKED`, so no producer can link
/// the node again while this runs.
///
/// A node the owner has already detached is not on the list; the owner's drain
/// releases it. Links change only under the gate, and a linked node is pinned
/// by the inbox's reference, so the walk reads live nodes. The caller's slot
/// holds its own reference: the one dropped here is never the last.
///
/// The list is walked only when the node is on it. A claim can be set while
/// the node is somewhere else — in the owner's detached batch, or claimed by
/// a producer that has not linked it yet — and callers hold `PARKED[cpu]`
/// (some also the ready queue and the policy slot) with interrupts masked, so
/// walking a long list to find nothing there is not acceptable. The node's
/// stamp settles it in one comparison under the gate. When the node is on the
/// list the walk stops at it; freshly staged nodes are at the front.
fn unlink_parked_wake(cpu: usize, cell: &WakeCell) {
    // No claim, no node: the task was asleep and unwoken, or already drained.
    if !cell.activation_queued.load(Ordering::SeqCst) {
        return;
    }
    let target = core::ptr::from_ref(cell).cast_mut();
    let inbox = &PARKED_WAKE_INBOX[cpu];
    {
        let _gate = inbox.gate.lock();
        if cell.wake_list.load(Ordering::Relaxed) != inbox.stamp(cpu) {
            return;
        }
        let mut prev: *mut WakeCell = core::ptr::null_mut();
        let mut node = inbox.head.load(Ordering::Relaxed);
        while !node.is_null() && node != target {
            prev = node;
            // SAFETY: linked under the gate, hence pinned by the inbox's Arc.
            node = unsafe { (*node).wake_next.load(Ordering::Relaxed) };
        }
        if node.is_null() {
            // The stamp said the node is here; a list that disagrees is
            // corrupt. Leave it as found rather than guess.
            debug_assert!(false, "activation node stamped for a list it is not on");
            return;
        }
        let next = cell.wake_next.load(Ordering::Relaxed);
        if prev.is_null() {
            inbox.head.store(next, Ordering::Release);
        } else {
            // SAFETY: `prev` is a linked node, pinned as above.
            unsafe { (*prev).wake_next.store(next, Ordering::Relaxed) };
        }
        cell.wake_list.store(0, Ordering::Relaxed);
        inbox.len.fetch_sub(1, Ordering::Release);
    }
    cell.activation_queued.store(false, Ordering::SeqCst);
    // SAFETY: the unlinked node carried exactly one inbox-owned reference.
    unsafe { WakeRef::decrement_strong_count(target.cast_const()) };
}

fn reset_parked_wakes(cpu: usize) {
    let mut batch = take_parked_wake_batch(cpu);
    while !batch.is_null() {
        // SAFETY: this detached node owns exactly one inbox Arc reference.
        let cell = unsafe { WakeRef::from_raw(batch) };
        batch = cell.wake_next.load(Ordering::Relaxed);
        cell.activation_queued.store(false, Ordering::Release);
        PARKED_WAKE_INBOX[cpu].len.fetch_sub(1, Ordering::Release);
    }
}

/// Push `slot` onto `cpu`'s wake inbox (Linux `ttwu_queue` staging). Returns
/// `true` when the inbox was empty before this push (mirrors `llist_add`'s
/// "first entry" signal). Holds the inbox lock only for the `push_back`.
fn wake_list_push(cpu: usize, slot: TaskSlot, reason: policy::TaskEnqueueReason) -> bool {
    // The caller made room first (`ensure_wake_capacity`), so the growth
    // path is not nested under this frame's slot.
    let mut q = WAKE_INBOX[cpu].lock();
    let was_empty = q.is_empty();
    assert!(
        q.len() < q.capacity(),
        "scheduler: WAKE_INBOX push would grow the ring under its lock (len {} cap {})",
        q.len(),
        q.capacity()
    );
    q.push_back((slot, reason));
    WAKE_INBOX_LEN[cpu].store(q.len(), Ordering::Release);
    was_empty
}

/// True when `cpu`'s wake inbox has at least one pending task. The idle-halt
/// Dekker final-scan consults this so a CPU never commits to HLT with a wake
/// already staged; a push that races *after* the commit is covered by the
/// reschedule IPI (`resched_remote`). Lockless — reads the mirrored length.
#[inline]
fn wake_list_pending(cpu: usize) -> bool {
    WAKE_INBOX_LEN[cpu].load(Ordering::Acquire) != 0
        || !PARKED_WAKE_INBOX[cpu]
            .head
            .load(Ordering::Acquire)
            .is_null()
}

/// Fold `cpu`'s wake inbox into `READY[cpu]` (Linux `sched_ttwu_pending`). MUST
/// run on `cpu` itself: each staged task is enqueued under this CPU's OWN policy
/// slot, running the `Enqueued` policy callback locally (activate on the target,
/// as in Linux). Drains front-to-back (arrival order → FIFO). `pop_front` retains
/// the ring-buffer capacity, so a steady wake stream reuses it without
/// allocating. Arrivals beyond this batch retain a notification for the next.
fn drain_wake_list(cpu: usize) {
    activate_pending_wakes(cpu);
    reap_revoked_parked(cpu);
}

fn activate_wake_list(cpu: usize) -> usize {
    let mut activated = 0;
    // Bound this batch; new arrivals retain WAKE_PENDING for the next pass.
    let count = WAKE_INBOX_LEN[cpu].load(Ordering::Acquire);
    // The whole batch lands in READY: make room before taking any
    // queue lock, so the fold never allocates under one.
    ensure_ready_capacity(cpu, count);
    for _ in 0..count {
        let item = {
            let mut q = WAKE_INBOX[cpu].lock();
            let item = q.pop_front();
            WAKE_INBOX_LEN[cpu].store(q.len(), Ordering::Release);
            item
        };
        let Some((slot, reason)) = item else {
            break;
        };
        activated += 1;
        enqueue_activated_wake(cpu, slot, reason);
    }
    activated + drain_parked_wakes(cpu)
}

/// One staged wake folded into `READY[cpu]` by [`activate_wake_list`], in
/// its own frame so the drain loop does not carry a task slot (and the
/// policy event built from it) under every other call it makes.
#[inline(never)]
fn enqueue_activated_wake(cpu: usize, mut slot: TaskSlot, reason: policy::TaskEnqueueReason) {
    // Local enqueue: `cpu` is us, so `with_scheduler` takes only our own slot
    // lock (the dispatch path already owns the round on this CPU) and
    // attributes the Enqueued event to this CPU.
    slot.awake.cpu.store(cpu as u32, Ordering::Relaxed);
    if slot.awake.executor_runnable() {
        note_runnable_peer(cpu as u32, slot.id.raw());
    }
    policy::with_scheduler(CpuId(cpu as u32), |scheduler| {
        let mut ready = READY[cpu].lock();
        fold_before_queueing(&mut slot, cpu);
        blocking::note_queued(cpu, &slot.awake);
        push_ready_no_grow(
            ready
                .as_mut()
                .expect("scheduler: wake-inbox drain before init"),
            slot,
        );
        if let Some(scheduler) = scheduler.filter(|policy| policy::observes_queue_events(*policy)) {
            let slot = ready
                .as_ref()
                .and_then(|queue| queue.back())
                .expect("wake-inbox slot was just enqueued");
            scheduler.on_task_queue_event(
                CpuId(cpu as u32),
                policy::TaskQueueEvent::Enqueued {
                    task: policy::TaskMeta::from_slot(slot),
                    reason,
                },
            );
        }
    });
}

/// Sleeping tasks still observe capability revocation at an executor boundary,
/// as they did when they lived in READY. The separate capped-slot index keeps
/// the ordinary uncapped path O(1); teardown runs after the parked lock drops.
#[inline(never)]
fn reap_revoked_parked(cpu: usize) {
    if PARKED_CAPPED_COUNT[cpu].load(Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let revoked = {
            let mut parked = PARKED[cpu].lock();
            let Some(slots) = parked.as_mut() else { return };
            let index = slots.capped.iter().copied().find(|index| {
                slots.slots[*index].task.as_ref().is_some_and(|entry| {
                    !entry.slot.awake.direct_claimed.load(Ordering::Acquire)
                        && !user_policy::authority_live(&entry.slot)
                })
            });
            index.and_then(|index| {
                let id = slots.slots[index].task.as_ref()?.slot.id;
                slots.take(index, id)
            })
        };
        let Some(entry) = revoked else { break };
        notify_slot_reaped(entry.slot.id);
        drop(entry);
    }
}

fn drain_parked_wakes(cpu: usize) -> usize {
    let mut activated = 0;
    let mut batch = take_parked_wake_batch(cpu);
    while !batch.is_null() {
        // SAFETY: the detached node owns exactly one inbox Arc reference.
        let cell = unsafe { WakeRef::from_raw(batch) };
        batch = release_drained_wake(cpu, &cell);
        activated += activate_drained_wake(cpu, &cell);
    }
    activated
}

/// First half of draining one detached node: give up its claim and return the
/// next node of the batch. From here on a wake of the task can claim the cell
/// and link it again — on this CPU's public list, if the task is still parked
/// here — so [`activate_drained_wake`] must not assume the cell is unlinked.
#[inline]
fn release_drained_wake(cpu: usize, cell: &WakeCell) -> *mut WakeCell {
    // Read next BEFORE releasing the claim: another CPU may immediately
    // requeue this node and overwrite wake_next after the release.
    let next = cell.wake_next.load(Ordering::Relaxed);
    PARKED_WAKE_INBOX[cpu].len.fetch_sub(1, Ordering::Release);
    cell.activation_queued.store(false, Ordering::SeqCst);
    next
}

/// Second half: activate the task the released node named, if it is parked on
/// `cpu` and has been woken; forward the node if the task now sleeps elsewhere.
#[inline]
fn activate_drained_wake(cpu: usize, cell: &WakeCell) -> usize {
    let token = cell.parked_location.load(Ordering::SeqCst);
    if token == NOT_PARKED {
        return 0;
    }
    let home = token % narf_lib::percpu::MAX_CPUS;
    if home != cpu {
        // A queued activation can outlive a migration and a subsequent
        // sleep. Route the pinned node to its current parked owner.
        let notified = parked_wake_push(cell);
        notify_wake_cpu_once(cell.cpu.load(Ordering::Acquire), notified);
        return 0;
    }
    let id = TaskId(cell.task);
    let index = token / narf_lib::percpu::MAX_CPUS;
    let parked = {
        let mut parked = PARKED[cpu].lock();
        parked.as_mut().and_then(|slots| {
            let task = slots.slots.get(index)?.task.as_ref()?;
            // A stale id cannot claim a reused index, and an in-flight
            // direct transfer keeps ownership until its release path
            // re-stages any wake that arrived while it was claimed.
            if task.slot.id != id
                || !task.slot.awake.flag.load(Ordering::SeqCst)
                || task.slot.awake.direct_claimed.load(Ordering::SeqCst)
            {
                return None;
            }
            slots.take(index, id)
        })
    };
    let Some(parked) = parked else {
        // A running/migrated task has already left parked ownership, or
        // a stale token names a task which has since gone back to sleep.
        return 0;
    };
    // The claim was released before the slot was taken, so a wake in between
    // may have linked this cell on the public list again. One load when it
    // did not.
    unlink_parked_wake(cpu, &parked.slot.awake);
    enqueue_on(cpu, parked.slot, parked.reason);
    1
}

/// Where a runnable slot carrying a [`wake_on`] destination goes: that CPU
/// when the task may run there (its affinity, user-task SMP, the CPU online
/// and running its executor), else `cpu`. A slot that is not runnable yet
/// keeps the request for the enqueue that follows its wake.
#[cold]
fn take_wake_cpu(slot: &TaskSlot, cpu: usize, reason: &mut policy::TaskEnqueueReason) -> usize {
    if !slot.awake.executor_runnable() {
        return cpu;
    }
    let target = slot.awake.wake_cpu.swap(NO_WAKE_CPU, Ordering::Relaxed);
    let to = CpuId(target);
    let movable = target as usize != cpu
        && (target as usize) < narf_lib::percpu::MAX_CPUS
        && narf_lib::smp::is_online(target)
        && matches!(
            policy::cpu_state(to),
            policy::CpuState::Active | policy::CpuState::Idle
        )
        && slot.spec.affinity.allowed.contains(to)
        && (!slot.awake.mm.is_user() || user_task_smp_enabled());
    if !movable {
        return cpu;
    }
    if !matches!(*reason, policy::TaskEnqueueReason::Admitted) {
        *reason = policy::TaskEnqueueReason::Migrated;
    }
    target as usize
}

/// Wake `waker`'s task and have it run on `cpu` (Linux's block layer
/// completing a request on another CPU, `blk_mq_complete_send_ipi`, whose
/// wake then finds the task there). The wake itself is an ordinary
/// `wake_by_ref`, safe from IRQ context; the move happens at the task's
/// next runnable enqueue, in executor context, and only when the task may
/// run on `cpu`. A waker that is not an executor task's is woken plainly.
pub fn wake_on(waker: &Waker, cpu: u32) {
    if core::ptr::eq(waker.vtable(), &TASK_VTABLE) && (cpu as usize) < narf_lib::percpu::MAX_CPUS {
        // SAFETY: vtable identity proves `data` is a live `WakeCell` from
        // `make_waker`; the borrowed Waker keeps its Arc alive.
        let cell = unsafe { &*waker.data().cast::<WakeCell>() };
        // Published by the wake's SeqCst flag swap below; read after the
        // enqueuer observes the flag.
        cell.wake_cpu.store(cpu, Ordering::Relaxed);
    }
    waker.wake_by_ref();
}

/// Take the [`wake_on`] destination still pending on an executor task's
/// waker (smokes). `None` for a foreign waker or when none is pending.
#[doc(hidden)]
pub fn __test_take_wake_cpu(waker: &Waker) -> Option<u32> {
    let cell = scheduler_wake_cell(waker)?;
    let cpu = cell.wake_cpu.swap(NO_WAKE_CPU, Ordering::Relaxed);
    (cpu != NO_WAKE_CPU).then_some(cpu)
}

/// Publish parked ownership, then recheck the wake after the SeqCst token
/// store. Paired with the waker's SeqCst flag swap and token load, this closes
/// the store/load race where both sides would otherwise miss one another.
fn park_slot(
    cpu: usize,
    mut slot: TaskSlot,
    reason: policy::TaskEnqueueReason,
) -> Option<ParkedSlot> {
    let id = slot.id;
    // A sleeping slot does not shape the run queue. Every path that makes it
    // runnable again publishes it first.
    retire_class_fifo_shape(&mut slot);
    // Claim insert room before taking the lock for the insert
    // itself; growth spares are allocated with no PARKED lock held
    // (see `ParkedTasks`). The claim is what makes this safe for
    // the donation caller, which parks with the READY lock held:
    // room claimed here cannot be taken by another parker, so the
    // insert below never allocates under either lock. The only
    // allocation a READY-holding caller can still make is a spare
    // pair here, outside PARKED, when the buffers are exactly full.
    let capped_task = slot.spec.budget_cap.is_some();
    loop {
        let targets = {
            let mut parked = PARKED[cpu].lock();
            let slots = parked.as_mut().expect("scheduler: park before init");
            if slots.claim(capped_task) {
                break;
            }
            slots.growth_targets()
        };
        let mut spare_slots = TcbVec::new();
        spare_slots.reserve(targets.0);
        let mut spare_capped = TcbVec::new();
        spare_capped.reserve(targets.1);
        let mut parked = PARKED[cpu].lock();
        let slots = parked.as_mut().expect("scheduler: park before init");
        slots.install_spares(spare_slots, spare_capped);
    }
    let mut parked = PARKED[cpu].lock();
    let slots = parked.as_mut().expect("scheduler: park before init");
    let index = slots.insert(cpu, ParkedSlot { slot, reason });
    let cell = &slots.slots[index]
        .task
        .as_ref()
        .expect("just parked")
        .slot
        .awake;
    if cell.flag.load(Ordering::SeqCst) && !cell.direct_claimed.load(Ordering::Acquire) {
        let entry = slots.take(index, id)?;
        // The racing waker may have seen the token and staged a node here.
        unlink_parked_wake(cpu, &entry.slot.awake);
        Some(entry)
    } else {
        cell.slept.store(true, Ordering::Relaxed);
        None
    }
}

/// Where a fair task goes instead of `cpu`, on which a wake left it although
/// tasks are placed by energy ([`WakeCell::unplaced`]). Linux asks
/// `find_energy_efficient_cpu` in every wake, one with interrupts masked as well.
// Out of line, so that its CPU masks are not in the frame of `enqueue_on`.
#[inline(never)]
fn energy_enqueue_target(cpu: usize, slot: &mut TaskSlot) -> Option<usize> {
    if !slot.awake.unplaced.swap(false, Ordering::Relaxed)
        || !energy::in_charge()
        || slot.rt_reservation.is_some()
        || !STEAL_ENABLED.load(Ordering::Acquire)
        || !slot.awake.executor_runnable()
    {
        return None;
    }
    refresh_slot_affinity(slot);
    let allowed = slot.spec.affinity.allowed;
    energy::select_cpu(&slot.awake, cpu)
        .filter(|&target| target != cpu && allowed.contains(CpuId(target as u32)))
}

/// Where `slot` goes instead of `cpu`, when placement sends it
/// elsewhere: a realtime task that cannot run here, a deadline
/// task that would wait here, or a fair task whose wake did not
/// look for the cheapest CPU. The second value is the wake cell
/// to note as an RT wake at the destination, after the enqueue
/// there. Out of line, so the placement masks and temporaries
/// are not in the frame of `enqueue_on` on the frame gate's
/// worst path; this stage is finished before the slot is queued.
#[inline(never)]
fn enqueue_retarget(
    cpu: usize,
    slot: &mut TaskSlot,
    reason: policy::TaskEnqueueReason,
    explicit_wake_cpu: bool,
) -> Option<(usize, Option<WakeRef>)> {
    // RT push at the one boundary that knows the slot (Linux
    // `select_task_rq_rt` on wake, `push_rt_tasks` thereafter): a runnable
    // RT task that cannot run on `cpu` — a stronger or equal RT task is
    // current there — goes to the lowest-priority allowed CPU it can
    // preempt, busy fair CPUs included, instead of queueing behind the
    // stronger RT task while fair work runs elsewhere. So does one on a CPU
    // that is too small for it, if a bigger one will have it. An explicit
    // `wake_on` destination wins; an admitted reservation is pinned by
    // its single-CPU affinity and never retargets. The recursive call
    // cannot bounce back: at the destination the task preempts the
    // published current, so it is not blocked there.
    if !explicit_wake_cpu
        && slot.spec.class == SchedClass::Realtime
        && slot.rt_reservation.is_none()
        && STEAL_ENABLED.load(Ordering::Acquire)
        && slot.awake.executor_runnable()
        && (!slot.awake.mm.is_user() || user_task_smp_enabled())
        && slot_is_dispatchable(slot, narf_time::now_cycles())
    {
        refresh_slot_affinity(slot);
        let allowed = slot.spec.affinity.allowed.mask();
        let needed = uclamp::realtime_capacity(&slot.awake);
        if let Some(target) = rt_wake_target(cpu, allowed, slot.spec.priority, needed) {
            if matches!(reason, policy::TaskEnqueueReason::Admitted) {
                trace_new_task(&slot.awake, cpu);
            }
            return Some((target, None));
        }
    }
    // The same for a deadline task that would wait here, or on a CPU that is too
    // small for it. It has claimed the CPU that it goes to, so it cannot bounce
    // back unless one with an earlier deadline comes there first.
    if slot.spec.class == SchedClass::Deadline {
        if !explicit_wake_cpu {
            if let Some(target) = deadline::enqueue_target(cpu, slot) {
                let cell = slot.awake.clone();
                return Some((target, Some(cell)));
            }
        }
        if slot_is_dispatchable(slot, narf_time::now_cycles()) {
            deadline::queued(cpu, slot);
        }
    }
    // And for a task whose wake did not look for the CPU that costs the least.
    if slot.awake.unplaced.load(Ordering::Relaxed) && !explicit_wake_cpu {
        if let Some(target) = energy_enqueue_target(cpu, slot) {
            return Some((target, None));
        }
    }
    None
}

/// Vruntimes, ownership and tracing for a slot about to be
/// queued on `cpu`. Out of line for the same frame reason as
/// [`enqueue_retarget`].
#[inline(never)]
fn enqueue_place(cpu: usize, slot: &mut TaskSlot, reason: policy::TaskEnqueueReason) -> usize {
    // A selection that requeues before execution has spent no CPU credit.
    // Executed picks have already consumed this marker at their charge site.
    slot.dispatch_reason = policy::DispatchReason::Policy;
    // EEVDF-lite: place a NEWLY ADMITTED task at the target CPU's virtual-time
    // floor so it neither starts with unbounded credit (vruntime 0 would look
    // infinitely starved) nor jumps ahead of resident work. Requeue/Migrate keep
    // the task's accumulated vruntime (migration renormalises it separately).
    if matches!(reason, policy::TaskEnqueueReason::Admitted) {
        slot.vruntime = vfloor(cpu, slot.spec.class);
        slot.awake.slept.store(false, Ordering::Relaxed);
    } else if matches!(reason, policy::TaskEnqueueReason::Migrated) {
        // A migrated task's vruntime originated against its SOURCE CPU's floor;
        // clamp it into one base slice of real time around the destination
        // floor (virtual width scaled by weight) so cross-CPU origin skew can
        // neither grant unbounded credit nor bury the task.
        let width = eevdf::calc_delta_fair(EEVDF_BASE_SLICE, slot.sched_weight());
        let floor = vfloor(cpu, slot.spec.class);
        let lo = floor.saturating_sub(width);
        let hi = floor.saturating_add(width);
        slot.fold_direct_runtime();
        slot.vruntime = slot.vruntime.clamp(lo, hi);
        slot.awake.count_sleep();
        slot.awake.slept.store(false, Ordering::Relaxed);
    } else if slot.awake.executor_runnable() {
        // A wake: out of PARKED, or of a task that blocked as the root of a
        // direct handoff and is back from its executor.
        slot.place_after_sleep(cpu);
    }
    // Record ownership before deciding between runnable and parked storage. A
    // racing waker's parked token names the same CPU whose storage receives
    // the slot. If the wake precedes token publication, park_slot's recheck
    // activates the task directly.
    let previous_home = slot.awake.cpu.load(Ordering::Relaxed) as usize;
    slot.awake.cpu.store(cpu as u32, Ordering::Release);
    // Before another CPU can see and run the task.
    if matches!(reason, policy::TaskEnqueueReason::Admitted) {
        trace_new_task(&slot.awake, cpu);
    } else if previous_home != cpu {
        trace_migration(&slot.awake, previous_home, cpu);
    }
    previous_home
}

/// Park a sleeping slot, requeueing it at once when a wake
/// raced the park. Out of line: the parked slot it may lift
/// back out is over a kilobyte and must not sit in the frame
/// of `enqueue_on`.
#[inline(never)]
fn park_or_requeue(cpu: usize, slot: TaskSlot, reason: policy::TaskEnqueueReason) {
    if let Some(parked) = park_slot(cpu, slot, reason) {
        enqueue_on(cpu, parked.slot, parked.reason);
    }
}

/// Publish a runnable slot's class guards and accounting
/// before it becomes visible in a queue. Out of line for the
/// same frame reason as [`enqueue_retarget`].
#[inline(never)]
fn enqueue_publish(
    cpu: usize,
    slot: &mut TaskSlot,
    reason: policy::TaskEnqueueReason,
    previous_home: usize,
) {
    if uclamp::used() {
        uclamp::note_queued(&slot.awake, cpu);
    }
    if energy::counts_tasks() {
        let new = matches!(reason, policy::TaskEnqueueReason::Admitted);
        energy::note_enqueued(&slot.awake, cpu, new);
    }

    // The slot is now entering the policy-visible runnable set. Publish every
    // conservative class shortcut guard before READY or the remote inbox can
    // expose it.
    if matches!(
        reason,
        policy::TaskEnqueueReason::Admitted | policy::TaskEnqueueReason::Migrated
    ) || previous_home != cpu
    {
        // Publish before the slot becomes visible on this CPU. The monotone
        // mask is only a strict-class fast-path guard, never dispatch authority.
        publish_possible_class(cpu, slot.spec.class.rank());
    }
    // Publish the conservative ClassScheduler shortcut guard before the slot
    // can become visible either in READY or in the remote wake inbox.
    publish_class_fifo_shape(cpu, slot);
    note_runnable_peer(cpu as u32, slot.id.raw());
}

/// Queue a placed, published slot: staged on a draining remote
/// CPU's wake inbox, or directly in the local ready queue. Out
/// of line, so its masks and queue temporaries are not in the
/// frame of `enqueue_on`; only this stage sits under the wake
/// inbox push on the frame gate's worst path.
#[inline(never)]
fn enqueue_finish(cpu: usize, mut slot: TaskSlot, reason: policy::TaskEnqueueReason) {
    let me = narf_lib::percpu::current_cpu();
    // REMOTE target off-load: stage onto the target's lock-free wake list (Linux
    // `ttwu_queue_wakelist`) and kick it, rather than reaching across to take its
    // `CPU_SCHEDULERS[target]` policy slot. The target folds the task into its
    // run queue under its own slot in `drain_wake_list`. This is the cross-core
    // contention fix: a queue-rich target's dispatch is no longer starved of its
    // slot by a herd of remote wakers.
    //
    // Gate on the target running its dispatch loop (Active/Idle). Linux refuses
    // the wakelist for a CPU that isn't ready to drain it — `ttwu_queue_cond`:
    // `if (!cpu_active(cpu)) return false` (kernel/sched/core.c) — because a
    // task staged on a Starting/Draining/Offline CPU's wake list would never be
    // folded in (that CPU parks in `park_for_cpu_lifecycle` on lifecycle state,
    // not on a work re-scan). Fall through to the direct enqueue for those; the
    // slot lock on a quiesced CPU is uncontended, so there is nothing to avoid.
    let target_drains = matches!(
        policy::cpu_state(CpuId(cpu as u32)),
        policy::CpuState::Active | policy::CpuState::Idle
    );
    let allowed = deadline::pullers_for(cpu, &slot);
    let cookie = slot.awake.core_cookie.load(Ordering::Relaxed);
    let pullable = user_task_smp_enabled() || !slot.awake.mm.is_user();
    let fair = is_fair_class(slot.spec.class);
    let kept = fair && energy::in_charge();
    if cpu != me && cpu < narf_lib::percpu::MAX_CPUS && target_drains {
        // A target that is awake but not rescheduling drains its inbox only
        // when it gets back to its executor, and an IPI does not bring that
        // closer when its interrupts are masked. Linux has the enqueuer kick
        // an idle CPU for such a backlog (`nohz_balancer_kick` → `kick_ilb`);
        // here the enqueuer does it, since the target's own tick may never
        // come. The target still gets its reschedule request (no IPI: it is
        // not halted), so this is still at most one IPI per enqueue.
        ensure_wake_capacity(cpu, 1);
        wake_list_push(cpu, slot, reason);
        if fair {
            deadline::fair_queued(cpu);
        }
        if pullable
            && cpu_not_rescheduling(cpu, narf_time::now_cycles())
            && kick_idle_puller(cpu, allowed.without(cpu), cookie)
        {
            resched_remote(cpu as u32);
            return;
        }
        notify_wake_cpu(cpu as u32);
        return;
    }

    // LOCAL target (or a non-draining remote target): enqueue directly under the
    // target's policy slot. For the local case we are executing on `cpu`, so it
    // is not halted and its slot is on the current dispatch path; for a quiesced
    // remote target the slot is uncontended. No cross-core IPI is needed for the
    // local case (`resched_remote` no-ops for the current CPU); a quiesced remote
    // target is driven by its lifecycle controller, not a wake kick.
    ensure_ready_capacity(cpu, 1);
    let qlen = policy::with_scheduler(CpuId(cpu as u32), |scheduler| {
        let mut q = READY[cpu].lock();
        let queue = q.as_mut().expect("scheduler: spawn before init");
        fold_before_queueing(&mut slot, cpu);
        blocking::note_queued(cpu, &slot.awake);
        push_ready_no_grow(queue, slot);
        let len = queue.len();
        if let Some(scheduler) = scheduler.filter(|policy| policy::observes_queue_events(*policy)) {
            let slot = queue.back().expect("scheduler slot was just enqueued");
            scheduler.on_task_queue_event(
                CpuId(cpu as u32),
                policy::TaskQueueEvent::Enqueued {
                    task: policy::TaskMeta::from_slot(slot),
                    reason,
                },
            );
        }
        len
    });
    if fair {
        deadline::fair_queued(cpu);
    }
    // A local enqueue that leaves this CPU with stealable surplus (the same
    // rule a thief applies: running task plus queued slots exceed one) wakes
    // one halted allowed peer, so its steal pass takes the backlog instead of
    // waiting for its own tick (Linux `nohz_balancer_kick` on nr_running >= 2).
    // Nobody would take a fair task while [`energy`] is in charge.
    if target_drains
        && pullable
        && !kept
        && victim_has_stealable_surplus(cpu_running_task(CpuId(cpu as u32)), qlen)
    {
        let _ = kick_idle_puller(cpu, allowed.without(cpu), cookie);
    }
}

/// Push `slot` onto `cpu`'s ready queue. Panics if `init()` hasn't run.
///
/// Out of line: the slot it carries by value is over a kilobyte, and
/// inlining this body into its callers (the steal path above all)
/// charged that slot, plus each caller's own, to one frame on the
/// frame gate's worst path.
#[inline(never)]
fn enqueue_on(cpu: usize, mut slot: TaskSlot, mut reason: policy::TaskEnqueueReason) {
    // A [`wake_on`] destination: one relaxed load unless one is pending.
    let explicit_wake_cpu = slot.awake.wake_cpu.load(Ordering::Relaxed) != NO_WAKE_CPU;
    let cpu = if explicit_wake_cpu {
        take_wake_cpu(&slot, cpu, &mut reason)
    } else {
        cpu
    };
    user_policy::refresh(&mut slot, cpu);
    refresh_slot_cgroup(&mut slot);
    if let Some((target, cell)) = enqueue_retarget(cpu, &mut slot, reason, explicit_wake_cpu) {
        enqueue_on(target, slot, policy::TaskEnqueueReason::Migrated);
        if let Some(cell) = cell {
            user_policy::note_rt_wake(&cell, target as u32);
        }
        return;
    }
    let previous_home = enqueue_place(cpu, &mut slot, reason);
    if !slot.awake.executor_runnable() {
        park_or_requeue(cpu, slot, reason);
        return;
    }
    enqueue_publish(cpu, &mut slot, reason, previous_home);
    enqueue_finish(cpu, slot, reason);
}

#[inline]
fn slot_is_dispatchable(slot: &TaskSlot, now: u64) -> bool {
    if !slot.awake.executor_runnable() {
        return false;
    }
    user_policy::budget_view(slot, now).eligibility != BudgetEligibility::Throttled
}

/// [`slot_is_dispatchable`] for a slot in `cpu`'s own queue, as the executor
/// asks before it idles: a task that the core holds back (`core_sched`) is not
/// one to run now.
#[inline]
fn slot_can_start(cpu: usize, slot: &TaskSlot, now: u64) -> bool {
    slot_is_dispatchable(slot, now) && !core_sched::holds_back(cpu, slot, now)
}

fn next_budget_replenishment(cpu: usize, now: u64) -> Option<u64> {
    READY[cpu].lock().as_ref().and_then(|ready| {
        ready
            .iter()
            .filter(|slot| slot.awake.executor_runnable())
            .filter_map(|slot| {
                let view = user_policy::budget_view(slot, now);
                (view.eligibility == BudgetEligibility::Throttled)
                    .then_some(view.replenish_at_cycles)
                    .flatten()
            })
            .min()
    })
}

fn notify_cpu_idle(cpu: usize) {
    let now = narf_time::now_cycles();
    let (queued, throttled, borrowable, next_budget_replenishment) = {
        let q = READY[cpu].lock();
        let Some(ready) = q.as_ref() else {
            return;
        };
        let mut throttled = 0usize;
        let mut borrowable = 0usize;
        let mut deadline = None;
        for slot in ready {
            if !slot.awake.executor_runnable() {
                continue;
            }
            let view = user_policy::budget_view(slot, now);
            match view.eligibility {
                BudgetEligibility::Eligible => {}
                BudgetEligibility::Borrowable => borrowable += 1,
                BudgetEligibility::Throttled => {
                    throttled += 1;
                    if let Some(next) = view.replenish_at_cycles {
                        deadline = Some(deadline.map_or(next, |current: u64| current.min(next)));
                    }
                }
            }
        }
        (ready.len(), throttled, borrowable, deadline)
    };
    let parked = PARKED[cpu]
        .lock()
        .as_ref()
        .map(ParkedTasks::len)
        .unwrap_or(0);
    let state = CpuIdleMeta {
        queued,
        parked,
        throttled,
        borrowable,
        next_budget_replenishment,
    };
    policy::notify_cpu_executor_state(CpuId(cpu as u32), CpuState::Idle, Some(state));
}

#[inline]
fn notify_cpu_active(cpu: usize) {
    narf_time::clockevent::restart_local_tick();
    policy::notify_cpu_executor_state(CpuId(cpu as u32), CpuState::Active, None);
}

/// Queue a new task, which may run on any CPU ([`TaskSpec::unthrottled`]) and,
/// after the initcalls ([`release_boot_tasks`]), can start before this returns.
/// Requires `init()` to have run.
///
/// Returns the `TaskId` stamped on the newly-created task — `donate_to`
/// and future `cancel`/`join` primitives name the task by this id.
#[track_caller]
pub fn spawn<F: Future<Output = ()> + Send + 'static>(f: F) -> TaskId {
    spawn_with_spec(f, TaskSpec::unthrottled())
}

/// [`spawn`] for a built-in service task that declares a domain
/// (#4011 S4): each poll runs inside `domain` with FRAME plus that
/// domain reachable and the other fourteen denied, entered and
/// dropped per poll, never across an await (see
/// [`domain_scope::DomainTask`] for the audit a subsystem must
/// pass before declaring one, and why stackful tasks cannot).
/// `FRAME` runs exactly as [`spawn`].
#[track_caller]
pub fn spawn_in_domain<F>(f: F, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn(domain_scope::DomainTask::new(f, domain))
}

/// [`spawn_with_spec`] with a declared domain, as
/// [`spawn_in_domain`].
#[track_caller]
pub fn spawn_with_spec_in_domain<F>(f: F, spec: TaskSpec, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec(domain_scope::DomainTask::new(f, domain), spec)
}

/// Queue a new task with a Stage-3 `TaskSpec` attached. A `None`
/// `budget_cap` makes the task always-runnable; a live cap is
/// epoch-checked on every round and the task drops when the cap is
/// revoked.
#[track_caller]
pub fn spawn_with_spec<F>(f: F, spec: TaskSpec) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec_reported_domain(f, spec, DomainId::FRAME)
}

/// [`spawn_with_spec`] for a worker or a rescuer of a workqueue, whose CPUs
/// user space cannot change even when it may run anywhere: Linux
/// `create_worker` and `init_rescuer` with `kthread_bind_mask`.
#[track_caller]
pub(crate) fn spawn_worker<F>(f: F, spec: TaskSpec) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_placed(f, spec, DomainId::FRAME, true)
}

/// [`spawn_with_spec`] with an explicit spawn-time active domain for
/// the task-owned §8 step-5 authority. Plain tasks start in
/// `FRAME`; stackful spawns pass `StackfulOptions::domain` (the
/// same value stamped into the stackful `domain_byte`) so
/// authority and `current_domain()` agree from the task's first
/// poll. This stamps the reported domain only; it enters no
/// hardware scope — a built-in task that declares a domain for
/// isolation goes through [`spawn_with_spec_in_domain`].
#[track_caller]
fn spawn_with_spec_reported_domain<F>(f: F, spec: TaskSpec, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_placed(f, spec, domain, false)
}

/// [`spawn_with_spec_reported_domain`]; `fixed` keeps user space from changing the
/// affinity of a task that may run anywhere ([`Placement::fixed`]).
#[track_caller]
fn spawn_placed<F>(f: F, spec: TaskSpec, domain: DomainId, fixed: bool) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut spec = spec;
    assert!(
        spec.budget.is_valid(),
        "scheduler: invalid periodic resource budget"
    );
    // A class label is policy metadata, not authority. The infallible legacy
    // spawn surface cannot prove admission, so an RT request through it is
    // safely demoted. `spawn_realtime*` is the sole admission path. An
    // unspecified (`Default`) spawn gets the `sched/classes` default class.
    match spec.class {
        SchedClass::Realtime | SchedClass::Deadline => spec.class = SchedClass::Default,
        SchedClass::Default => spec.class = tunables::default_class(),
        _ => {}
    }
    spec.affinity = normalize_spawn_affinity(spec.affinity);
    let id = TaskId(NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed));
    // Registration merges any pending cpuset mask; the slot carries
    // the effective affinity so its first dispatch is already inside
    // the cpuset.
    let mut placement = Placement::of_kernel_task(&spec.affinity);
    placement.fixed |= fixed;
    placement.held = spec.held_at_boot && spec.affinity == Affinity::any();
    let (affinity_generation, effective) =
        register_placed_task(id, placement, spec.affinity, false, false);
    spec.affinity = effective;
    let cpu = target_cpu(&spec);
    let awake = new_wake_cell(id, 0, false);
    #[cfg(feature = "native-ring")]
    let authority = authority::prepare(id, domain);
    #[cfg(feature = "native-ring")]
    authority.publish();
    let slot = TaskSlot {
        origin: core::any::type_name::<F>(),
        site: core::panic::Location::caller(),
        user_scheduling: None,
        dispatch_reason: policy::DispatchReason::Policy,
        // The executor polls this future from FRAME (or the task's
        // declared domain), never necessarily the spawner's domain:
        // arena-box it so a domain-spawned task is not keyed to its
        // spawner. State the future captured before spawn stays
        // caller-keyed (named remainder in the census).
        task: ArenaFuture::new(f),
        awake,
        id,
        spec,
        #[cfg(feature = "native-ring")]
        authority,
        #[cfg(not(feature = "native-ring"))]
        domain,
        affinity_generation,
        account: BudgetAccount::new(),
        donation: None,
        domain_saved: None,
        shared_depth: 0,
        rt_reservation: None,
        nproc_guard: None,
        vruntime: 0,
        class_fifo_cpu: CLASS_FIFO_UNCOUNTED,
        #[cfg(feature = "cgroup")]
        cgroup_generation: 0,
        #[cfg(feature = "cgroup")]
        quota_group: None,
    };
    // Maintained live-task count (issue #2134): balances `Drop for
    // TaskSlot`.
    TOTAL_TASKS.fetch_add(1, Ordering::Relaxed);
    enqueue_on(cpu, slot, policy::TaskEnqueueReason::Admitted);
    id
}

/// Admit and spawn a preemptible realtime kernel thread.
///
/// Realtime service requires all three of: a live CPU-budget authority, a
/// strict `PeriodBudget` with an absolute deadline, and available per-CPU,
/// system, and authority-domain bandwidth. The resulting task is pinned to
/// the CPU on which its reservation was admitted.
pub fn spawn_realtime<F>(
    f: F,
    spec: TaskSpec,
    authority: &Cap<CpuBudget, Spend>,
) -> Result<TaskId, AdmissionError>
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_realtime_with_options(f, spec, authority, StackfulOptions::default())
}

/// [`spawn_realtime`] with explicit own-stack/preemption options.
pub fn spawn_realtime_with_options<F>(
    f: F,
    mut spec: TaskSpec,
    authority: &Cap<CpuBudget, Spend>,
    opts: StackfulOptions,
) -> Result<TaskId, AdmissionError>
where
    F: Future<Output = ()> + Send + 'static,
{
    if spec.class != SchedClass::Realtime || !spec.budget.is_valid() || opts.no_preempt {
        return Err(AdmissionError::InvalidContract);
    }
    spec.affinity = normalize_spawn_affinity(spec.affinity);
    let cpu = target_cpu(&spec);
    let reservation = admission::reserve(authority, CpuId(cpu as u32), &spec.budget)?;
    spec.affinity = Affinity::pinned(reservation.cpu());
    spec.budget_cap = Some(*authority);
    spec.work_kind = WorkKind::KernelThread;
    let id = TaskId(NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed));
    let (affinity_generation, effective) = register_task_affinity(id, spec.affinity, true);
    spec.affinity = effective;
    let awake = new_wake_cell(id, cpu as u32, false);
    // What it uses is taken off the CPU's capacity (`avg_rt`).
    if let Some(cputime) = awake.cputime.as_deref() {
        cputime.set_fair(false);
        uclamp::note_realtime(&cputime.clamps);
    }
    #[cfg(feature = "native-ring")]
    let authority = authority::prepare(id, opts.declared_domain.unwrap_or(opts.domain));
    #[cfg(feature = "native-ring")]
    authority.publish();
    let slot = TaskSlot {
        origin: core::any::type_name::<F>(),
        site: core::panic::Location::caller(),
        user_scheduling: None,
        dispatch_reason: policy::DispatchReason::Policy,
        task: ArenaFuture::new(stackful::StackfulAdapter::with_options(f, opts)),
        awake,
        id,
        spec,
        #[cfg(feature = "native-ring")]
        authority,
        #[cfg(not(feature = "native-ring"))]
        domain: opts.declared_domain.unwrap_or(opts.domain),
        affinity_generation,
        account: BudgetAccount::new(),
        donation: None,
        domain_saved: None,
        shared_depth: 0,
        rt_reservation: Some(reservation),
        nproc_guard: None,
        vruntime: 0,
        class_fifo_cpu: CLASS_FIFO_UNCOUNTED,
        #[cfg(feature = "cgroup")]
        cgroup_generation: 0,
        #[cfg(feature = "cgroup")]
        quota_group: None,
    };
    // Maintained live-task count (issue #2134): balances `Drop for
    // TaskSlot`.
    TOTAL_TASKS.fetch_add(1, Ordering::Relaxed);
    enqueue_on(cpu, slot, policy::TaskEnqueueReason::Admitted);
    Ok(id)
}

/// Spawn a task that runs on its own dedicated kernel stack
/// ([`stackful::DEFAULT_KERNEL_STACK_BYTES`]) and, like [`spawn`], may
/// run on any CPU. The future's `poll` is driven via `kernel_switch` so the LAPIC timer ISR can preempt it on
/// slice expiry — see `scheduler/specification/preemption.md`.
///
/// Phase 2 lossy preemption is now active: a kernel async task
/// that busy-loops inside its `poll()` body gets preempted at
/// the per-task TSC slice (default 10 ms ≈ 33 M cycles on a
/// 3.3 GHz CPU) and the executor regains control. The future
/// re-polls from its current heap state on next dispatch — its
/// progress isn't lost, only the intermediate stack frames of
/// the abandoned poll.
///
/// Use this instead of `spawn()` for a kernel task that may loop for long, so
/// that it cannot hold its executor.
///
/// Same return + queueing semantics as `spawn()` — caller gets
/// back a TaskId. For per-task preemption tuning (slice size,
/// opt-out via `no_preempt`), use `spawn_stackful_with_options`.
pub fn spawn_stackful<F>(f: F) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec(
        stackful::StackfulAdapter::new(f),
        TaskSpec::unthrottled().with_work_kind(WorkKind::KernelThread),
    )
}

/// [`spawn_stackful`] for a built-in pump that declares a domain
/// (#4011 S4): each poll runs inside `domain` with FRAME plus that
/// domain reachable and the other fourteen denied, entered on the
/// task's own stack and dropped before the yield back — and, unlike
/// [`spawn_in_domain`], the scope may span the synchronous sleeps,
/// parks and preemptions a stackful pump exists for, because the
/// rights and reported byte are task context carried by
/// `kernel_switch` (see `domain_scope::StackfulDomainScope` for the
/// mechanism and the audit a pump must pass: no escaping
/// allocations, no foreign tagged heap, no cross-domain or
/// shutdown callbacks; registration state is built before the
/// spawn, in FRAME). The task reports `domain` between polls and
/// keeps a FRAME stack. `FRAME` runs exactly as [`spawn_stackful`].
pub fn spawn_stackful_in_domain<F>(f: F, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_stackful_with_options(
        f,
        StackfulOptions {
            declared_domain: Some(domain),
            ..Default::default()
        },
    )
}

/// [`spawn`] on the boot CPU ([`TaskSpec::boot_cpu`]).
#[track_caller]
pub fn spawn_on_boot_cpu<F: Future<Output = ()> + Send + 'static>(f: F) -> TaskId {
    spawn_with_spec(f, TaskSpec::boot_cpu())
}

/// [`spawn_stackful`] on the boot CPU ([`TaskSpec::boot_cpu`]).
#[track_caller]
pub fn spawn_stackful_on_boot_cpu<F>(f: F) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec(stackful::StackfulAdapter::new(f), TaskSpec::boot_cpu())
}

/// [`spawn_stackful_on_boot_cpu`] for a pump that declares a
/// domain, as [`spawn_stackful_in_domain`] (the SCI drain: boot
/// CPU for the SMI reason, ACPI domain for isolation).
#[track_caller]
pub fn spawn_stackful_on_boot_cpu_in_domain<F>(f: F, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_stackful_with_spec(
        f,
        TaskSpec::boot_cpu(),
        StackfulOptions {
            declared_domain: Some(domain),
            ..Default::default()
        },
    )
}

/// [`spawn_on_boot_cpu`] for a service task that declares a
/// domain, as [`spawn_in_domain`].
#[track_caller]
pub fn spawn_on_boot_cpu_in_domain<F>(f: F, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec_in_domain(f, TaskSpec::boot_cpu(), domain)
}

/// Options for tuning a stackful task's preemption behaviour.
#[derive(Copy, Clone, Debug)]
pub struct StackfulOptions {
    /// Per-task TSC slice in cycles. Default
    /// `stackful::DEFAULT_SLICE_CYCLES` (~10 ms on 3.3 GHz Zen2).
    pub slice_cycles: u64,
    /// Retired instructions allowed per continuation entry when the installed
    /// policy uses `QuantumUnit::Instructions`. `slice_cycles` remains an
    /// independent time ceiling. Ignored by the other quantum units.
    pub instruction_limit: u64,
    /// When true, the trap-handler hook skips preempting this
    /// task. Use for drivers that hold hardware locks across an
    /// `.await`-free region.
    pub no_preempt: bool,
    /// Allow timer slicing when this task is interrupted in CPL3. This is
    /// independent of `no_preempt`: user tasks keep arbitrary CPL0 kernel
    /// continuations non-preemptible until the scheduler has a preempt-disable
    /// counter, while still time-slicing syscall-free userspace.
    pub user_preempt: bool,
    /// Per-task kernel stack size. Must be ≥ 4 KiB and 16-byte
    /// aligned. Default `stackful::DEFAULT_KERNEL_STACK_BYTES`.
    pub stack_bytes: usize,
    /// Active domain the task reports (`current_domain()`) while it
    /// runs — the stackful `KernelTask::domain_byte` init. Default
    /// `DomainId::FRAME` (a fresh task has no scope open).
    /// `spawn_user` sets `USERSPACE_K`: a user task's kernel-side
    /// work runs in the per-task kernel-side user domain
    /// (security-model/ §4.1), and ABI dispatch (§8 step 5) reads the
    /// same value from the task-owned authority —
    /// the two must agree, or the two dispatch entries would enforce
    /// different domains for one task. This stamps the reported
    /// domain and keys the stack; it enters no hardware scope. A
    /// built-in pump that declares a domain for isolation sets
    /// `declared_domain` instead (which also reports that domain).
    pub domain: DomainId,
    /// Declared isolation domain (#4011 S4): each poll runs inside
    /// this domain's hardware scope, entered on the task stack
    /// (see [`spawn_stackful_in_domain`]). Default `None`. When
    /// set, it wins over `domain` for the reported byte and the
    /// authority, and the stack stays FRAME-keyed.
    pub declared_domain: Option<DomainId>,
}

impl Default for StackfulOptions {
    fn default() -> Self {
        Self {
            slice_cycles: stackful::DEFAULT_SLICE_CYCLES,
            instruction_limit: stackful::DEFAULT_SLICE_INSTRUCTIONS,
            no_preempt: false,
            user_preempt: false,
            stack_bytes: stackful::DEFAULT_KERNEL_STACK_BYTES,
            domain: DomainId::FRAME,
            declared_domain: None,
        }
    }
}

/// Spawn a stackful task with explicit preemption options.
/// Wraps `spawn_stackful` but configures the per-task slice +
/// preempt opt-out + stack size before queuing.
pub fn spawn_stackful_with_options<F>(f: F, opts: StackfulOptions) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_stackful_with_spec(
        f,
        TaskSpec::unthrottled().with_work_kind(WorkKind::KernelThread),
        opts,
    )
}

/// Spawn a preemptible stackful task with explicit scheduling metadata and
/// preemption options. This is the public bridge used by realtime/kernel
/// thread front-ends: policy can inspect the spec, while stack switching and
/// domain restoration remain private to the executor.
pub fn spawn_stackful_with_spec<F>(f: F, spec: TaskSpec, opts: StackfulOptions) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let f = domain_scope::DropInDomain::new(f, opts.declared_domain.unwrap_or(DomainId::FRAME));
    let mut adapter = stackful::StackfulAdapter::with_options(f, opts);
    adapter.apply_options();
    spawn_with_spec_reported_domain(adapter, spec, opts.declared_domain.unwrap_or(opts.domain))
}

/// [`spawn_stackful_with_spec`] for work that can do without the task: `f`
/// comes back, unpolled, when there is no memory for a kernel stack.
pub fn try_spawn_stackful_with_spec<F>(
    f: F,
    spec: TaskSpec,
    opts: StackfulOptions,
) -> Result<TaskId, F>
where
    F: Future<Output = ()> + Send + 'static,
{
    let f = domain_scope::DropInDomain::new(f, opts.declared_domain.unwrap_or(DomainId::FRAME));
    let adapter = stackful::StackfulAdapter::try_with_options(f, opts)
        .map_err(domain_scope::DropInDomain::into_inner)?;
    Ok(spawn_with_spec_reported_domain(
        adapter,
        spec,
        opts.declared_domain.unwrap_or(opts.domain),
    ))
}

/// Spawn a stackful task HARD-pinned to `cpu` (otherwise default
/// preemption options). Used by the virtio-net per-queue RX forwarders
/// to spread RX dispatch across cores instead of funneling every queue
/// through one CPU.
pub fn spawn_stackful_pinned<F>(f: F, cpu: u32) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let spec = TaskSpec {
        affinity: Affinity::pinned(crate::affinity::CpuId(cpu)),
        ..TaskSpec::kernel_any()
    };
    spawn_with_spec(stackful::StackfulAdapter::new(f), spec)
}

/// [`spawn_stackful_pinned`] for a pump that declares a domain, as
/// [`spawn_stackful_in_domain`] (the virtio-net per-queue RX
/// forwarders: pinned to the queue's CPU, declared `DRIVER_0`).
pub fn spawn_stackful_pinned_in_domain<F>(f: F, cpu: u32, domain: DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let spec = TaskSpec {
        affinity: Affinity::pinned(crate::affinity::CpuId(cpu)),
        ..TaskSpec::kernel_any()
    };
    spawn_stackful_with_spec(
        f,
        spec,
        StackfulOptions {
            declared_domain: Some(domain),
            ..Default::default()
        },
    )
}

/// Shorthand: spawn a task with a budget cap and the default affinity
/// ([`TaskSpec::budgeted`]).
pub fn spawn_budgeted<F>(f: F, budget: ResourceBudget, cap: Cap<CpuBudget, Spend>) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_with_spec(f, TaskSpec::budgeted(budget, cap))
}

/// Reserve a fresh `TaskId` without enqueuing anything. User-task
/// spawns allocate the id FIRST so the caller can register the task's
/// refcounted `Task` object (keyed by this id) BEFORE the task becomes
/// runnable — otherwise the task could run, syscall, and look itself up
/// in the registry before the spawner finished registering it.
pub fn alloc_task_id() -> TaskId {
    TaskId(NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed))
}

/// Hook invoked whenever the executor DROPS a task slot through a path
/// that is not the task's own `Poll::Ready` completion — budget-cap
/// revocation and `ChargeOutcome::Kill`. Without this, an abnormally
/// dropped USER task would bypass the entire exit teardown (task
/// registry, exit observers, fd tables, SIGCHLD), leaving its
/// refcounted `Task` stranded as RUNNING forever. Installed once at
/// boot by `narf_userspace`.
static SLOT_REAP_HOOK: AtomicUsize = AtomicUsize::new(0);

pub fn set_slot_reap_hook(f: fn(TaskId)) {
    SLOT_REAP_HOOK.store(f as usize, Ordering::Release);
}

fn notify_slot_reaped(id: TaskId) {
    let p = SLOT_REAP_HOOK.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: `p` was stored by `set_slot_reap_hook` from a real
        // `fn(TaskId)`; fn pointers are 'static.
        let f: fn(TaskId) = unsafe { core::mem::transmute::<usize, fn(TaskId)>(p) };
        f(id);
    }
}

/// Spawn a user-mode task carrying its own address space. Every
/// poll of the task's future is preceded by `addr_space.activate()`,
/// which on x86_64 issues a `MOV CR3` (with the right `compiler_fence`
/// discipline) and on aarch64 issues the architected
/// `MSR TTBR0_EL1 + DSB + TLBI VMALLE1 + DSB + ISB` sequence. Both
/// paths are live; the only `NotImplemented` returns now come from
/// arches outside the {x86_64, aarch64} matrix (they log + proceed).
///
/// `id` MUST come from [`alloc_task_id`]; the caller registers its
/// task object under that id before calling this, so the task is
/// resolvable from its very first instruction.
pub fn spawn_user<F>(id: TaskId, f: F, spec: TaskSpec, addr_space: Arc<AddressSpace>) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_user_on(id, f, spec, addr_space, None)
}

/// [`spawn_user`] on a kernel stack that is there already, as `fork` makes it before
/// anything else.
pub fn spawn_user_on<F>(
    id: TaskId,
    f: F,
    spec: TaskSpec,
    addr_space: Arc<AddressSpace>,
    stack: Option<stackful::UserStack>,
) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut spec = spec;
    assert!(
        spec.budget.is_valid(),
        "scheduler: invalid periodic resource budget"
    );
    spec.work_kind = WorkKind::UserThread;
    // RT/Deadline demote (admission-only). An unspecified user task is
    // SCHED_OTHER and stays `Default`: the `sched/classes` default class
    // is for unspecified *kernel* spawns only, and must not silently
    // reclass user tasks (a default of batch/idle/interactive would
    // change their Linux policy semantics invisibly). The user-policy
    // refresh owns the class from the task's actual policy.
    if matches!(spec.class, SchedClass::Realtime | SchedClass::Deadline) {
        spec.class = SchedClass::Default;
    }
    spec.affinity = normalize_spawn_affinity(spec.affinity);
    // Run user tasks on their OWN kernel stack via the stackful
    // adapter. The cooperative executor polls a slot ON THE EXECUTOR STACK; a
    // *plain* UserTaskFuture would therefore run `enter_user_mode_resume` —
    // whose synthetic iretq frame pushes the user CS/SS selectors — onto the
    // shared executor stack, where a stale pushed selector can survive at a
    // slot a later executor `ret` pops (→ #UD jumping to a selector value).
    // Giving the user task its own stack confines those pushes. User tasks
    // remain timer-preemptible ONLY at CPL3: the own-stack path
    // (`try_preempt_user`) preserves the complete trap continuation and FPU
    // state, so a syscall-free loop yields its CPU. Arbitrary CPL0 preemption
    // stays disabled until NARF has Linux-style preempt-disable accounting;
    // otherwise a suspended syscall can strand a lock needed by every sibling
    // in its shared address space. Both supported architectures use the same
    // executor-private continuation model.
    let user_scheduling = user_policy::attach(id, spec.budget_cap);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let task: BoxedTask = ArenaFuture::new(stackful::StackfulAdapter::with_user_scheduling(
        f,
        stack,
        user_scheduling.control.clone(),
    ));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let task: BoxedTask = {
        drop(stack);
        ArenaFuture::new(f)
    };
    // Registration merges any pending cpuset mask (fork inheritance
    // attaches before publication); the slot carries the effective
    // affinity so its first dispatch is already inside the cpuset.
    let (affinity_generation, effective) = register_task_affinity_with_inheritance(
        id,
        spec.affinity,
        false,
        user_scheduling
            .control
            .inherited_affinity
            .load(Ordering::Acquire),
    );
    spec.affinity = effective;
    let cpu = target_cpu(&spec);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let direct_eligible = spec.class == SchedClass::Default
        && spec.priority == Priority::NORMAL
        && spec.cgroup.runs_as_default()
        && spec.budget == ResourceBudget::unthrottled()
        && spec.budget_cap.is_none();
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let direct_eligible = false;
    let awake = new_wake_cell_with_cputime(
        id,
        0,
        direct_eligible,
        user_scheduling.control.cputime.clone(),
    );
    user_policy::bind(&user_scheduling, &awake);
    if boost::active(narf_lib::percpu::current_cpu()) {
        let parent = stackful::current_stackful_waker().and_then(|w| scheduler_wake_cell(&w));
        if let Some(parent) = parent {
            awake.boost.inherit(&parent.boost);
        }
    }
    // `last_run_cycles` stays 0 until the first dispatch, as Linux
    // `__sched_fork` leaves `se.exec_start`: a task that never ran has no warm
    // cache, so an idle CPU may take it at once.
    // Publish execution liveness before any registry or run-queue lookup can
    // expose the task to the OOM selector/reaper.
    addr_space.scheduler_attach_user_task();
    register_live_user_address_space(id, &addr_space);
    cache_aware::fork(&user_scheduling.control.cputime, &addr_space);
    awake.mm.put(Some(addr_space));
    #[cfg(feature = "native-ring")]
    let authority = prepare_user_authority(id);
    #[cfg(feature = "native-ring")]
    authority.publish();
    let slot = TaskSlot {
        origin: "user task",
        site: core::panic::Location::caller(),
        user_scheduling: Some(user_scheduling),
        dispatch_reason: policy::DispatchReason::Policy,
        task,
        awake,
        id,
        spec,
        #[cfg(feature = "native-ring")]
        authority,
        #[cfg(not(feature = "native-ring"))]
        domain: DomainId::USERSPACE_K,
        affinity_generation,
        account: BudgetAccount::new(),
        donation: None,
        domain_saved: None,
        shared_depth: 0,
        rt_reservation: None,
        nproc_guard: Some(NprocGuard::new()),
        vruntime: 0,
        class_fifo_cpu: CLASS_FIFO_UNCOUNTED,
        #[cfg(feature = "cgroup")]
        cgroup_generation: 0,
        #[cfg(feature = "cgroup")]
        quota_group: None,
    };
    // Maintained live-task count (issue #2134): balances `Drop for
    // TaskSlot`.
    TOTAL_TASKS.fetch_add(1, Ordering::Relaxed);
    enqueue_on(cpu, slot, policy::TaskEnqueueReason::Admitted);
    id
}

/// The address space of a slot found in a run queue or parked map. The
/// caller holds that collection's lock, which keeps the executor and a new
/// direct claim away from the slot. A slot already claimed is running on some
/// CPU: its address space is in that CPU's active publication, not here.
fn queued_address_space(slot: &TaskSlot) -> Option<Arc<AddressSpace>> {
    if slot.awake.direct_claimed.load(Ordering::Acquire) {
        return None;
    }
    slot.awake.mm.snapshot()
}

/// Look up the address space attached to `id`, if any. The returned
/// `Arc` keeps the AS alive even if the task drops immediately —
/// callers holding it observe a consistent snapshot.
///
/// Searches every per-CPU runnable queue and parked map. Each lock is held only
/// for its own scan; no two CPUs' ownership collections are held at once. A
/// task that is running, polled by the executor or switched to directly, is
/// not found here: see [`address_space_of_live`].
pub fn address_space_of(id: TaskId) -> Option<Arc<AddressSpace>> {
    for q in READY.iter() {
        let g = q.lock();
        if let Some(ref dq) = *g {
            if let Some(slot) = dq.iter().find(|s| s.id == id) {
                return queued_address_space(slot);
            }
        }
    }
    for q in PARKED.iter() {
        let g = q.lock();
        if let Some(ref parked) = *g {
            if let Some(entry) = parked.get(&id) {
                return queued_address_space(&entry.slot);
            }
        }
    }
    None
}

/// The address space of `id` while some CPU is polling it.
///
/// [`address_space_of`] cannot see such a task: the executor pops a slot off
/// its ready queue for the whole poll and publishes the slot's address space
/// in the CPU's active-AS cell instead. This reads that publication, and
/// trusts it only when the CPU's current-task id names `id` WHILE the cell's
/// lock is held. Every writer that installs a different task's address space
/// in the cell either changes the id under the same lock
/// (`activate_direct_task`) or stores the id before taking the lock and
/// publishing (top-level dispatch, whose cell is empty until then), so the
/// pair read under the lock never pairs one task's id with another task's
/// root.
pub fn address_space_of_running(id: TaskId) -> Option<Arc<AddressSpace>> {
    if id.raw() == TaskId::NONE.raw() {
        return None;
    }
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if CURRENT_TASK[cpu].load(Ordering::Acquire) != id.raw() {
            continue;
        }
        let active = ACTIVE_USER_AS[cpu].lock();
        if CURRENT_TASK[cpu].load(Ordering::Acquire) == id.raw() {
            if let Some(addr_space) = active.as_ref() {
                return Some(addr_space.clone());
            }
        }
    }
    None
}

/// Looks in the scheduler's lifetime registry, falling back to
/// [`address_space_of`] and [`address_space_of_running`] for compatibility:
/// the address space of any live task, queued, staged for a remote CPU, parked
/// or running.
pub fn address_space_of_live(id: TaskId) -> Option<Arc<AddressSpace>> {
    live_user_address_space(id)
        .or_else(|| address_space_of(id))
        .or_else(|| address_space_of_running(id))
}

/// Snapshot of every task currently owned by a per-CPU runnable queue or
/// parked map. Used by /proc to enumerate `[pid]` subdirectories and by debug
/// surfaces (`ps`-style introspection).
///
/// Intentionally returns owned Vec rather than an iterator: the
/// per-CPU lock is dropped before any caller code runs, so the
/// snapshot can become stale immediately. Stale-but-consistent is
/// the right semantic for /proc — Linux reports the same shape.
pub fn all_task_ids() -> alloc::vec::Vec<TaskId> {
    let mut out = alloc::vec::Vec::new();
    for q in READY.iter() {
        let g = lock_ready_with_room(q, &mut out);
        if let Some(ref dq) = *g {
            out.extend(dq.iter().map(|slot| slot.id));
        }
    }
    for q in PARKED.iter() {
        let g = lock_parked_with_room(q, &mut out);
        if let Some(ref parked) = *g {
            out.extend(parked.keys().copied());
        }
    }
    // Each queue is locked only for its own scan, so a task that moves while
    // the scan runs — stolen to a later CPU's queue, or parked after its
    // ready queue was read — is seen twice. Report each task once, as
    // Linux's task-list walk does (`/proc`, loadavg's total).
    out.sort_unstable();
    out.dedup();
    out
}

/// The lock over the ready queue `q`, once `out` has room for one row for each
/// of its tasks. There are as many as programs make.
fn lock_ready_with_room<'a, T>(
    q: &'a ReadyQueueCell,
    out: &mut alloc::vec::Vec<T>,
) -> IrqSafeSpinLockGuard<'a, Option<ArenaDeque<TaskSlot>>> {
    let most = |ready: &Option<ArenaDeque<TaskSlot>>| ready.as_ref().map_or(0, |q| q.len());
    narf_lib::sync::lock_with_room(|| q.lock(), out, most)
}

/// [`lock_ready_with_room`] of the parked tasks `q`.
fn lock_parked_with_room<'a, T>(
    q: &'a ParkedQueueCell,
    out: &mut alloc::vec::Vec<T>,
) -> IrqSafeSpinLockGuard<'a, Option<ParkedTasks>> {
    let most = |parked: &Option<ParkedTasks>| parked.as_ref().map_or(0, ParkedTasks::len);
    narf_lib::sync::lock_with_room(|| q.lock(), out, most)
}

/// Every queued or parked task with the type name of the future it runs,
/// for diagnostics (`/proc/narf/tasks`). Same snapshot semantics as
/// [`all_task_ids`].
pub fn task_origins() -> alloc::vec::Vec<(
    TaskId,
    &'static str,
    &'static core::panic::Location<'static>,
)> {
    let mut out = alloc::vec::Vec::new();
    for q in READY.iter() {
        let g = lock_ready_with_room(q, &mut out);
        if let Some(ref dq) = *g {
            for slot in dq.iter() {
                out.push((slot.id, slot.origin, slot.site));
            }
        }
    }
    for q in PARKED.iter() {
        let g = lock_parked_with_room(q, &mut out);
        if let Some(ref parked) = *g {
            for (id, entry) in parked.iter() {
                out.push((*id, entry.slot.origin, entry.slot.site));
            }
        }
    }
    // One entry per task; see `all_task_ids`.
    out.sort_unstable_by_key(|entry| entry.0);
    out.dedup_by_key(|entry| entry.0);
    out
}

/// Cold diagnostic of a queued or parked task. Only owned scalar values and
/// static source metadata leave the scheduler; no mutable task reference does.
#[derive(Clone, Copy, Debug)]
pub struct TaskDiagnostic {
    pub id: TaskId,
    pub origin: &'static str,
    pub site: &'static core::panic::Location<'static>,
    pub home_cpu: u32,
    pub runnable: bool,
    pub times: TaskTimes,
    /// Completed outer future polls (the existing BudgetAccount counter).
    pub polls: u64,
    /// Stackful slice starts (the existing TaskCputime counter).
    pub dispatches: u64,
}

/// Read existing task accounting without instrumenting dispatch. Like
/// `task_origins`, this is a best-effort queue/parked-map snapshot: currently
/// polled or inbox-staged tasks may be absent, and a migrating task appears
/// once. Accumulator owners are retained under the queue lock, then sampled
/// only after every queue lock has been dropped.
pub fn task_diagnostics() -> alloc::vec::Vec<TaskDiagnostic> {
    let mut pending = alloc::vec::Vec::new();
    let capture = |slot: &TaskSlot| {
        (
            TaskDiagnostic {
                id: slot.id,
                origin: slot.origin,
                site: slot.site,
                home_cpu: slot.awake.cpu.load(Ordering::Acquire),
                runnable: slot.awake.executor_runnable(),
                times: TaskTimes::default(),
                polls: slot.account.polls,
                dispatches: 0,
            },
            slot.awake.cputime.clone(),
        )
    };
    for q in READY.iter() {
        let g = lock_ready_with_room(q, &mut pending);
        if let Some(ref slots) = *g {
            for slot in slots {
                pending.push(capture(slot));
            }
        }
    }
    for q in PARKED.iter() {
        let g = lock_parked_with_room(q, &mut pending);
        if let Some(ref slots) = *g {
            for entry in slots.values() {
                pending.push(capture(&entry.slot));
            }
        }
    }
    pending.sort_unstable_by_key(|entry| entry.0.id);
    pending.dedup_by_key(|entry| entry.0.id);
    pending
        .into_iter()
        .map(|(mut diagnostic, cputime)| {
            if let Some(cputime) = cputime {
                diagnostic.times = cputime.sample();
                diagnostic.dispatches = cputime.dispatches();
            }
            diagnostic
        })
        .collect()
}

/// Snapshot every distinct live user address space, including tasks currently
/// being polled or staged for a remote CPU and therefore temporarily absent
/// from the runnable queues and parked maps.
pub fn all_address_spaces() -> alloc::vec::Vec<Arc<AddressSpace>> {
    let mut out: alloc::vec::Vec<Arc<AddressSpace>> = narf_lib::sync::snapshot_pre_reserved(
        || LIVE_USER_ADDRESS_SPACES.lock(),
        |live| live.len(),
        |live, out| out.extend(live.values().cloned()),
    );
    for q in READY.iter() {
        let g = lock_ready_with_room(q, &mut out);
        if let Some(ref dq) = *g {
            out.extend(dq.iter().filter_map(queued_address_space));
        }
    }
    for q in PARKED.iter() {
        let g = lock_parked_with_room(q, &mut out);
        if let Some(ref parked) = *g {
            let slots = parked.values().map(|entry| &entry.slot);
            out.extend(slots.filter_map(queued_address_space));
        }
    }
    for slot in ACTIVE_USER_AS.iter() {
        let active = slot.lock().clone();
        out.extend(active);
    }
    // Each once, where it was first. What goes is let go of with no lock held.
    let mut seen = alloc::collections::BTreeSet::new();
    out.retain(|address_space| seen.insert(Arc::as_ptr(address_space)));
    out
}

/// Replace the address space attached to `id`. Returns the
/// previous Arc so the caller can decide what to do with it
/// (e.g. drop immediately to free the old AS's frames + page-
/// table pages, or hold it briefly to continue running on the
/// old AS until the trap-return swap takes effect).
///
/// Used by `execve` to swap the current task's AS to the freshly-
/// loaded program AS without re-spawning the task — the task id,
/// its scheduler identity, and any in-flight syscall
/// bookkeeping (fd table, brk, sigaction handlers) all stay
/// keyed to the same id.
///
/// When the caller replaces its own address space, its CPU still runs on the
/// old root until the new one is activated. The caller must keep the returned
/// reference until then: it may be the last one (Linux `exec_mmap` switches
/// with `activate_mm` before it drops `old_mm`).
///
/// Returns None if the task had no address space, or if `id` is neither the
/// running task nor in a queue or parked map.
pub fn replace_address_space(id: TaskId, new_arc: Arc<AddressSpace>) -> Option<Arc<AddressSpace>> {
    // The normal case: execve in the running task. The task's wake cell is
    // empty while it runs; its address space is the CPU's active publication,
    // which the trap path and the syscall handlers read. Replacing that is
    // the whole exchange (Linux `exec_mmap`): when the task stops, the
    // executor or the direct-transfer return moves what the publication
    // holds back into the cell, and the next switch takes it from there.
    let id_now = current_task_slot().load(Ordering::Acquire);
    if id_now == id.raw() {
        // Transfer execution liveness before publishing the replacement in
        // either lookup path. An OOM scan which first discovers `new_arc` must
        // never observe it with a zero live-task count.
        new_arc.scheduler_attach_user_task();
        replace_live_user_address_space(id, &new_arc);
        cputime::with_running_task(|task| cache_aware::exec_mmap(task, &new_arc));
        let previous_active = {
            let mut g = active_user_as_slot().lock();
            let previous = g.take();
            *g = Some(new_arc);
            previous
        };
        // Detach the displaced publication's liveness reference — but
        // only when one was actually published. The poll prelude moves
        // the task's `TaskMm` into the cell verbatim, so a slot with no
        // address space (kernel tasks; synthetic test tasks) polls with
        // the cell empty while `current_task_slot()` names it, and a
        // task contributes a live-task count only through a user slot's
        // spawn attach. An empty cell therefore means there is no
        // displaced root and no reference to retire: the count taken on
        // `new_arc` above is owned by this publication and is retired
        // by the poll epilogue's slot reconciliation and final slot
        // Drop (or, in synthetic contexts that bypass the epilogue, by
        // `__test_clear_published_address_space`). The ready-queue path
        // below tolerates a missing previous AS the same way.
        // An exec that displaced the last user of the old space is its
        // `mmput` (Linux `exec_mmap`): the caller no longer touches the old
        // image, and the teardown's invalidation covers this CPU, which still
        // runs on the old root until the new one is activated. The detach
        // and teardown are deferred to the background reclaimer
        // (`mmput_deferred`) so the execve path does not pay the
        // per-region `exit_mmap`; the invalidation argument is unchanged —
        // `exit_mmap`'s shootdown covers this CPU's lazy root before any
        // table frame is freed, and the last-`Arc` drop still cannot run
        // while the active-mm handoff owns the installed root.
        if let Some(previous) = previous_active.as_ref() {
            mmput_deferred(previous);
        }
        return previous_active;
    }
    for q in READY.iter() {
        let replaced = {
            let g = q.lock();
            g.as_ref().and_then(|dq| {
                let slot = dq.iter().find(|s| s.id == id)?;
                replace_queued_address_space(slot, &new_arc)
            })
        };
        if let Some(prev) = replaced {
            // Wake-capable final-detach notification runs after the ready-queue
            // lock is released; the reaper waker may itself touch scheduler
            // state.
            if let Some(previous) = prev.as_ref() {
                mmput_deferred(previous);
            }
            return prev;
        }
    }
    for q in PARKED.iter() {
        let replaced = {
            let g = q.lock();
            g.as_ref()
                .and_then(|parked| replace_queued_address_space(&parked.get(&id)?.slot, &new_arc))
        };
        if let Some(prev) = replaced {
            if let Some(previous) = prev.as_ref() {
                mmput_deferred(previous);
            }
            return prev;
        }
    }
    None
}

/// [`replace_address_space`] for the running task after [`exit_mm`]. An
/// execve by another thread of its group runs the new image on the group
/// leader's task, whose own exit had already given its address space up. The
/// task takes a new user reference, and there is none to drop on the space it
/// had. Returns the CPU's lazy reference to that one, which must be held until
/// the new space is active.
pub fn adopt_address_space(id: TaskId, new_arc: Arc<AddressSpace>) -> Option<Arc<AddressSpace>> {
    assert_eq!(
        current_task_slot().load(Ordering::Acquire),
        id.raw(),
        "only the running task can adopt an address space"
    );
    new_arc.scheduler_attach_user_task();
    register_live_user_address_space(id, &new_arc);
    cputime::with_running_task(|task| cache_aware::exec_mmap(task, &new_arc));
    active_user_as_slot().lock().replace(new_arc)
}

/// [`replace_address_space`] for a task found off-CPU, under the lock of the
/// collection that holds its slot. `None` when the task is running through a
/// direct transfer: like one the executor is polling, only it can replace
/// the address space it runs on.
fn replace_queued_address_space(
    slot: &TaskSlot,
    new_arc: &Arc<AddressSpace>,
) -> Option<Option<Arc<AddressSpace>>> {
    if slot.awake.direct_claimed.load(Ordering::Acquire) {
        return None;
    }
    new_arc.scheduler_attach_user_task();
    replace_live_user_address_space(slot.id, new_arc);
    if let Some(task) = slot.awake.cputime.as_deref() {
        cache_aware::exec_mmap(task, new_arc);
    }
    Some(slot.awake.mm.replace(new_arc.clone()))
}

/// Errors `donate_to` can return.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DonateError {
    /// Caller's donation authority was revoked.
    AuthorityRevoked,
    /// No task with the named id is currently on the ready queue.
    /// Target may have completed or never existed.
    TargetNotFound,
    /// Scheduler is not initialised.
    NotReady,
    /// The installed donation policy returned
    /// `EnqueueDonee::Refuse`. The donor's budget has been
    /// restored; the donee is unchanged.
    PolicyRefused,
}

/// Pending donor-side debit table for donations whose donor is
/// off-queue (currently being polled). Each entry is `(donor,
/// cycles)`; the executor drains matching entries when the donor's
/// slot is re-enqueued and applies them via `add_debit`.
///
/// 16 slots covers the realistic in-flight donation graph; an
/// overflow panics so the misuse surfaces at the call site.
const MAX_PENDING_DONATIONS: usize = 16;
const NEW_PENDING_DONOR_SHARD: SharedRegistryLock<[(TaskId, u64); MAX_PENDING_DONATIONS]> =
    SharedRegistryLock::new([(TaskId::NONE, 0); MAX_PENDING_DONATIONS]);
static PENDING_DONOR_DEBITS: [SharedRegistryLock<[(TaskId, u64); MAX_PENDING_DONATIONS]>;
    narf_lib::percpu::MAX_CPUS] = [NEW_PENDING_DONOR_SHARD; narf_lib::percpu::MAX_CPUS];
static PENDING_DONOR_DEBIT_COUNT: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn donor_shard(donor: TaskId) -> usize {
    donor.raw() as usize % narf_lib::percpu::MAX_CPUS
}

fn stage_donor_debit(donor: TaskId, cycles: u64) {
    let shard = donor_shard(donor);
    let mut t = PENDING_DONOR_DEBITS[shard].lock();
    for slot in t.iter_mut() {
        if slot.0 == TaskId::NONE {
            *slot = (donor, cycles);
            PENDING_DONOR_DEBIT_COUNT[shard].fetch_add(1, Ordering::Release);
            return;
        }
    }
    panic!("donate_to: pending-debit table full");
}

fn drain_donor_debit(donor: TaskId) -> u64 {
    if donor == TaskId::NONE {
        return 0;
    }
    let shard = donor_shard(donor);
    if PENDING_DONOR_DEBIT_COUNT[shard].load(Ordering::Acquire) == 0 {
        return 0;
    }
    let mut t = PENDING_DONOR_DEBITS[shard].lock();
    let mut total = 0u64;
    let mut removed = 0usize;
    for slot in t.iter_mut() {
        if slot.0 == donor {
            total = total.saturating_add(slot.1);
            *slot = (TaskId::NONE, 0);
            removed += 1;
        }
    }
    if removed != 0 {
        PENDING_DONOR_DEBIT_COUNT[shard].fetch_sub(removed, Ordering::AcqRel);
    }
    total
}

fn cancel_donor_debit(donor: TaskId, cycles: u64) {
    let shard = donor_shard(donor);
    let mut t = PENDING_DONOR_DEBITS[shard].lock();
    for slot in t.iter_mut() {
        if slot.0 == donor {
            let new = slot.1.saturating_sub(cycles);
            if new == 0 {
                *slot = (TaskId::NONE, 0);
                PENDING_DONOR_DEBIT_COUNT[shard].fetch_sub(1, Ordering::AcqRel);
            } else {
                slot.1 = new;
            }
            return;
        }
    }
}

fn refund_donor(donor: TaskId, cycles: u64) {
    if cycles == 0 || donor == TaskId::NONE {
        return;
    }
    for q in READY.iter() {
        let mut g = q.lock();
        if let Some(ref mut dq) = *g {
            if let Some(s) = dq.iter_mut().find(|s| s.id == donor) {
                s.account.revert_debit(cycles);
                return;
            }
        }
    }
    for q in PARKED.iter() {
        let mut g = q.lock();
        if let Some(ref mut parked) = *g {
            if let Some(entry) = parked.get_mut(&donor) {
                entry.slot.account.revert_debit(cycles);
                return;
            }
        }
    }
    cancel_donor_debit(donor, cycles);
}

#[doc(hidden)]
pub fn __reset_donations_for_test() {
    for (index, shard) in PENDING_DONOR_DEBITS.iter().enumerate() {
        *shard.lock() = [(TaskId::NONE, 0); MAX_PENDING_DONATIONS];
        PENDING_DONOR_DEBIT_COUNT[index].store(0, Ordering::Release);
    }
}

/// Direct time-slice donation fast path (spec §3.3).
///
/// On success the scheduler:
/// 1. Deducts the donor's remaining burst quantum (capped at
///    `MAX_DONATION_CYCLES` so an unthrottled donor can't transfer
///    `u64::MAX`) from the donor's `BudgetAccount`. If the donor
///    is currently being polled (off-queue), the debit is staged
///    in `PENDING_DONOR_DEBITS` and applied at the donor's next
///    `push_back`.
/// 2. Credits the same cycle count to the target via
///    `BudgetAccount::add_credit`, extending its effective
///    quantum.
/// 3. Stamps a `Donation` claim on the target's slot.
/// 4. Forces the donee awake and moves the slot to the head of
///    its runnable queue so the next dispatch round polls it first
///    (ahead of normal FIFO order).
///
/// Revocation: if `cap.revoke()` is called before the donee
/// consumes the donation, the executor's `settle_donation` at
/// the donee's next pop calls `account.revert_credit` on the
/// donee and `refund_donor` on the donor (refunds via
/// `revert_debit` if findable, otherwise cancels the pending
/// debit). The donee continues without the boost.
pub fn donate_to(target: TaskId, cap: &Cap<Task, Invoke>) -> Result<(), DonateError> {
    cap.check_live()
        .map_err(|_| DonateError::AuthorityRevoked)?;

    let donor_id = current_task_id();
    let mut any_initialised = false;

    for (cpu, q) in READY.iter().enumerate() {
        // A parked target re-enters READY here: make room outside
        // the locks first (online CPUs only -- an offline queue was
        // never prepared, and growing every one of them for a
        // donation would allocate floors for CPUs that may never run).
        if narf_lib::smp::is_online(cpu as u32) {
            ensure_ready_capacity(cpu, 1);
        }
        let result = policy::with_scheduler(CpuId(cpu as u32), |scheduler| {
            let mut g = q.lock();
            let ready = match g.as_mut() {
                Some(r) => r,
                None => return None,
            };
            any_initialised = true;
            let mut activated_reason = None;
            let found = ready.iter().position(|s| s.id == target);
            let pos = if let Some(pos) = found {
                pos
            } else {
                let entry = PARKED[cpu]
                    .lock()
                    .as_mut()
                    .and_then(|parked| parked.remove(&target));
                let mut entry = entry?;
                unlink_parked_wake(cpu, &entry.slot.awake);
                activated_reason = Some(entry.reason);
                entry.slot.place_after_sleep(cpu);
                // The slot is queue-visible from here on, whichever way the
                // donation below ends.
                publish_class_fifo_shape(cpu, &mut entry.slot);
                // The only entry into this queue on this path: the moves
                // below take the slot out and put it back under one lock.
                blocking::note_queued(cpu, &entry.slot.awake);
                push_ready_no_grow(ready, entry.slot);
                ready.len() - 1
            };
            // Build a donor-meta snapshot. If the donor is on the
            // same queue, lift its real `TaskMeta`; if not, synthesise
            // a placeholder carrying just the donor id so the policy
            // can still log/decide. Either way `donor_meta` is what
            // the policy sees for both `cycle_ceiling` and
            // `enqueue_donee`.
            let (donor_meta, donor_on_queue) = if donor_id != TaskId::NONE {
                if let Some(d) = ready.iter().find(|s| s.id == donor_id) {
                    (
                        crate::policy::TaskMeta {
                            rt_order: user_policy::order(d),
                            wake_reason: d
                                .awake
                                .blocking_wake
                                .load(Ordering::Acquire)
                                .then_some(policy::WakeReason::BlockingIo),
                            id: d.id,
                            work_kind: d.spec.work_kind,
                            priority: d.spec.priority,
                            class: d.spec.class,
                            deadline_cycles: d.spec.budget.deadline_cycles,
                            budget: d.spec.budget,
                            account: d.account,
                            budget_state: user_policy::budget_view(d, narf_time::now_cycles()),
                            runnable: d.awake.executor_runnable(),
                            affinity: d.spec.affinity,
                            addr_space: d.awake.mm.is_user(),
                            vruntime: d.sched_vruntime(),
                            cgroup: d.spec.cgroup,
                        },
                        true,
                    )
                } else {
                    (
                        crate::policy::TaskMeta {
                            rt_order: 0,
                            wake_reason: None,
                            id: donor_id,
                            work_kind: crate::priority::WorkKind::AsyncTask,
                            priority: crate::priority::Priority::NORMAL,
                            class: crate::priority::SchedClass::Normal,
                            deadline_cycles: None,
                            budget: crate::budget::ResourceBudget::unthrottled(),
                            account: crate::budget::BudgetAccount::new(),
                            budget_state: crate::budget::BudgetAccount::new().view(
                                narf_time::now_cycles(),
                                &crate::budget::ResourceBudget::unthrottled(),
                            ),
                            runnable: false,
                            affinity: crate::affinity::Affinity::any(),
                            addr_space: false,
                            vruntime: 0,
                            cgroup: priority::CgroupCpuConfig::default(),
                        },
                        false,
                    )
                }
            } else {
                (
                    crate::policy::TaskMeta {
                        rt_order: 0,
                        wake_reason: None,
                        id: TaskId::NONE,
                        work_kind: crate::priority::WorkKind::AsyncTask,
                        priority: crate::priority::Priority::NORMAL,
                        class: crate::priority::SchedClass::Normal,
                        deadline_cycles: None,
                        budget: crate::budget::ResourceBudget::unthrottled(),
                        account: crate::budget::BudgetAccount::new(),
                        budget_state: crate::budget::BudgetAccount::new().view(
                            narf_time::now_cycles(),
                            &crate::budget::ResourceBudget::unthrottled(),
                        ),
                        runnable: false,
                        affinity: crate::affinity::Affinity::any(),
                        addr_space: false,
                        vruntime: 0,
                        cgroup: priority::CgroupCpuConfig::default(),
                    },
                    false,
                )
            };

            // Consult the donation policy for placement intent and
            // cycle ceiling. The helper acquires `DONATION`, reads,
            // and drops the lock before returning so the queue lock
            // we still hold here is never nested under it.
            let donee_handle = crate::policy::TaskHandle::from_id(target);
            let (placement, ceiling) = {
                let rq = crate::policy::RunQueue::projected(ready);
                crate::donation::placement_and_ceiling(&rq, &donor_meta, donee_handle)
            };

            // Refuse short-circuit: no budget changes, no enqueue
            // mutation; donee stays where it is.
            if matches!(placement, crate::donation::EnqueueDonee::Refuse) {
                if let Some(reason) = activated_reason {
                    let slot = ready
                        .remove(pos)
                        .expect("donation target disappeared under queue lock");
                    let activated = if slot.awake.executor_runnable() {
                        Some(ParkedSlot { slot, reason })
                    } else {
                        park_slot(cpu, slot, reason)
                    };
                    if let Some(ParkedSlot { mut slot, reason }) = activated {
                        publish_possible_class(cpu, slot.spec.class.rank());
                        publish_class_fifo_shape(cpu, &mut slot);
                        note_runnable_peer(cpu as u32, slot.id.raw());
                        push_ready_no_grow(ready, slot);
                        if let Some(scheduler) =
                            scheduler.filter(|policy| policy::observes_queue_events(*policy))
                        {
                            let slot = ready
                                .back()
                                .expect("donation wake target was just activated");
                            scheduler.on_task_queue_event(
                                CpuId(cpu as u32),
                                policy::TaskQueueEvent::Enqueued {
                                    task: policy::TaskMeta::from_slot(slot),
                                    reason,
                                },
                            );
                        }
                    }
                }
                return Some(Err(DonateError::PolicyRefused));
            }

            // Compute the actual cycles to transfer. When the donor
            // is on-queue we cap by its remaining burst quantum (the
            // pre-Wave-E behaviour); otherwise the ceiling is the
            // full policy budget (debit staged for next pop).
            let mut donor_remaining: u64 = 0;
            let mut donor_debited_inline = false;
            if donor_id != TaskId::NONE {
                if donor_on_queue {
                    if let Some(d) = ready.iter_mut().find(|s| s.id == donor_id) {
                        let rem = d
                            .spec
                            .budget
                            .burst_cycles
                            .saturating_sub(d.account.cycles_spent);
                        donor_remaining = rem.min(ceiling);
                        if donor_remaining > 0 {
                            d.account.add_debit(donor_remaining);
                            donor_debited_inline = true;
                        }
                    }
                } else {
                    donor_remaining = ceiling;
                }
            }

            let mut slot = ready.remove(pos).unwrap();
            if donor_remaining > 0 {
                slot.account.add_credit(donor_remaining);
                slot.donation = Some(DonationClaim {
                    donor: donor_id,
                    donor_meta,
                    cycles: donor_remaining,
                    cap: *cap,
                });
                if !donor_debited_inline {
                    stage_donor_debit(donor_id, donor_remaining);
                }
            }
            // A donation makes the donee runnable like a wake does.
            let was_awake = slot.awake.publish_wake(Ordering::AcqRel);
            if !was_awake {
                note_runnable_peer(cpu as u32, slot.id.raw());
            }
            if activated_reason.is_some() {
                publish_possible_class(cpu, slot.spec.class.rank());
                publish_class_fifo_shape(cpu, &mut slot);
            }
            match placement {
                crate::donation::EnqueueDonee::HeadOfQueue => push_ready_front_no_grow(ready, slot),
                crate::donation::EnqueueDonee::BackOfQueue => push_ready_no_grow(ready, slot),
                // Refuse handled above.
                crate::donation::EnqueueDonee::Refuse => unreachable!(),
            }
            if let Some(reason) = activated_reason {
                if let Some(scheduler) =
                    scheduler.filter(|policy| policy::observes_queue_events(*policy))
                {
                    let slot = ready
                        .iter()
                        .find(|slot| slot.id == target)
                        .expect("donation target was just activated");
                    scheduler.on_task_queue_event(
                        CpuId(cpu as u32),
                        policy::TaskQueueEvent::Enqueued {
                            task: policy::TaskMeta::from_slot(slot),
                            reason,
                        },
                    );
                }
            }
            Some(Ok(()))
        });
        if let Some(result) = result {
            return result;
        }
    }

    if !any_initialised {
        return Err(DonateError::NotReady);
    }
    Err(DonateError::TargetNotFound)
}

/// Settle the slot's pending donation claim before polling. Live
/// cap → consume the claim (credit was already applied at
/// `donate_to` time); revoked cap → refund both sides so the
/// donor and donee end up as they would have without the
/// donation.
fn settle_donation(slot: &mut TaskSlot) {
    if let Some(d) = slot.donation.take() {
        if d.cap.check_live().is_err() {
            slot.account.revert_credit(d.cycles);
            refund_donor(d.donor, d.cycles);
            // Inform the active donation policy that the donation
            // was revoked. The structural refund above is the
            // load-bearing side effect; this hook is informational
            // for policy-level accounting / telemetry. Done after
            // the structural work so an impl that re-enters
            // `current_donation_policy_name`-style observers sees
            // consistent state.
            crate::donation::notify_revoke(&d.donor_meta, d.cycles);
        }
    }
}

// ── Waker plumbing ──────────────────────────────────────────────────
//
// Each task owns an `Arc<AtomicBool>` awake flag. A `Waker` is just an
// `Arc<AtomicBool>` whose `wake`/`wake_by_ref` store `true` into the
// flag. The vtable's `clone`/`drop` operate the Arc refcount, so a
// future is free to stash its waker (as IRQ-driven drivers will want
// to) and have it outlive the original `TaskSlot` view.

// Waker identity is used before downcasting its data to WakeCell. A static
// provides one address; const promotion may create different vtables at each
// use and silently disable scheduler-owned wake and direct-transfer paths.
static TASK_VTABLE: RawWakerVTable =
    RawWakerVTable::new(clone_raw, wake_raw, wake_by_ref_raw, drop_raw);

unsafe fn clone_raw(data: *const ()) -> RawWaker {
    // Reconstitute, clone, restore the original — net +1 refcount.
    // SAFETY: `data` was produced by `WakeRef::into_raw` in `make_waker`
    // or a prior `clone_raw`, and the Arc is still live.
    // SAFETY: Valid memory or trusted environment
    let arc = unsafe { WakeRef::from_raw(data as *const WakeCell) };
    let cloned = arc.clone();
    let _ = WakeRef::into_raw(arc);
    RawWaker::new(WakeRef::into_raw(cloned) as *const (), &TASK_VTABLE)
}

// The cooperative executor idles a CPU exactly when no task is RUNNABLE,
// matching Linux (`schedule()` picks the idle task iff `nr_running == 0`).
// "Runnable" is encoded by a task's `awake` flag: a `wake` (self-wake
// heartbeat, or a cross-task / IRQ readiness wake) stores `true` into it.
// `run_until_empty` polls every awake slot each round and, before
// committing to `halt_until_irq`, SCANS the ready queue for any slot whose
// flag is still set — i.e. a wake that landed after the slot was polled
// this round (inbound TCP data waking the epoll-parked redis task, a
// driver completion). Any such slot is runnable, so it re-polls instead of
// halting. This is what keeps off-box request/response latency event-paced
// rather than gated at the 10 ms tick. No separate external-wake flag is
// needed: the awake bit IS the runnable bit, and the scan reads it
// directly.

/// Account one false-to-true wake transition, regardless of Waker ownership.
#[inline]
fn note_fresh_wake(cell: &WakeCell, home: u32) {
    // Linux `ttwu_stat` on the waker's run queue. A task re-arming its own
    // waker to stay runnable is not a `try_to_wake_up`.
    if cell.task != current_task_id().raw() {
        schedstat::note_ttwu(home);
    }
    note_runnable_peer(home, cell.task);
    user_policy::note_rt_wake(cell, home);
    // Placement counts fresh wakes, not repeated notifications of runnable work.
    if let Some(pressure) = WAKE_PRESSURE.get(home as usize) {
        pressure.fetch_add(1, Ordering::AcqRel);
    }
}

/// Count a woken task among the runnable ones of its CPU, before that CPU can
/// see it, run it and take it out again. One load unless tasks are placed by
/// energy or a cpufreq governor follows the load.
#[inline]
fn note_energy_wake(cell: &WakeCell) {
    if energy::counts_tasks() {
        let home = cell.cpu.load(Ordering::Acquire) as usize;
        energy::note_runnable(cell, home);
        // A wake that cannot look for a CPU now has the enqueue do it.
        let unplaced = energy::in_charge()
            && !narf_arch::current::asm::interrupts_enabled()
            && !isolation::is_isolated(home);
        cell.unplaced.store(unplaced, Ordering::Relaxed);
    }
}

/// Publish a consuming wake, leaving parked activation to the executor. An
/// exact local handoff can claim the indexed parked owner before that drain.
#[inline]
fn publish_owned_wake(cell: &WakeCell) -> (u32, Option<u32>) {
    let prev_awake = cell.publish_wake(Ordering::SeqCst);
    let notified = if prev_awake {
        None
    } else {
        note_energy_wake(cell);
        parked_wake_push(cell)
    };
    // Home publication precedes the parked token, so load home after staging
    // activation to observe any migration that changed the queued owner.
    let home = cell.cpu.load(Ordering::Acquire);
    if !prev_awake {
        note_fresh_wake(cell, home);
    }
    (home, notified)
}

unsafe fn wake_raw(data: *const ()) {
    // wake-by-value: consume the Arc.
    // SAFETY: same as clone_raw; we own the refcount handed to us.
    let arc = unsafe { WakeRef::from_raw(data as *const WakeCell) };
    let (home, notified) = publish_owned_wake(&arc);
    // Name this task its home CPU's next-buddy so the dispatch picks it ahead
    // of the tasks already queued in front of it (Linux `set_next_buddy`).
    record_wake_next(home, arc.task);
    // ttwu: the POLICY selects an idle sibling for a busy home and the CORE
    // migrates the wakee there and kicks it (or kicks `home` when idle/kept).
    wake_place_and_kick(arc.as_ptr(), home, arc.task, notified);
}

unsafe fn wake_by_ref_impl(data: *const (), urgent_task: Option<u64>) -> bool {
    let ptr = data as *const WakeCell;
    // SAFETY: caller still holds a live Waker (hence a live Arc), so
    // the WakeCell behind `data` is valid for the duration of this call.
    let cell = unsafe { &*ptr };
    let task = cell.task;
    // A provider dequeued this exact exclusive waiter, and the waker is
    // expected to sleep soon (Linux `WF_SYNC`).
    let urgent = urgent_task == Some(task);
    let prev_awake = cell.publish_wake(Ordering::SeqCst);
    let mut notified = None;
    if !prev_awake {
        note_energy_wake(cell);
        if urgent {
            wake_affine::record_wakee(task);
            // Place the wakee before anything tells its CPU of the wake (Linux
            // `select_task_rq`, then `ttwu_queue`): one that comes here costs
            // that CPU no interrupt.
            let from = cell.cpu.load(Ordering::Acquire);
            if let Some(to) = try_sync_wake_affine(from, ptr) {
                schedstat::note_ttwu(from);
                if to as usize == narf_lib::percpu::current_cpu() {
                    hint_urgent_next_on(to, task, ptr);
                    notify_wake_cpu(to);
                }
                return true;
            }
        }
        if !urgent || !try_activate_parked_local(cell) {
            notified = parked_wake_push(cell);
        }
    }
    // Load the home AFTER the parked token. Observing token publication must
    // also observe the preceding home store, so the kick cannot target an old
    // CPU while activation is staged on the new one.
    let home = cell.cpu.load(Ordering::Acquire);
    if !prev_awake {
        note_fresh_wake(cell, home);
    }
    if urgent
        && home as usize == narf_lib::percpu::current_cpu()
        && rt_wakee_blocked(cell, home as usize).is_none()
        && wakee_fits_cpu(home as usize, cell)
        && !energy::in_charge()
    {
        // A wakee of this CPU stays. Unlike the generic opt-in wake-next
        // policy, publish the one-shot hint unconditionally: direct handoff is
        // deliberately local. No idle-sibling search here: that would split
        // the producer/consumer pair.
        hint_urgent_next_on(home, task, ptr);
        notify_wake_cpu_once(home, notified);
        return !prev_awake;
    }
    // Not affine: Linux goes on with the wakee's own CPU, as for any other
    // wake. The running waker never moves. Nor does `WF_SYNC` keep a realtime
    // wakee behind a waker it cannot preempt (`select_task_rq_rt`), or any
    // wakee on a CPU that is too small for it (`asym_fits_cpu`).
    // Name this task its home CPU's next-buddy (Linux `set_next_buddy`).
    record_wake_next(home, task);
    // ttwu placement: the POLICY picks an idle sibling when `home` is busy
    // and the CORE migrates the wakee there and kicks it (a PUSH at wake).
    // Stealing is NOT used on the wake path (it stays the periodic balancer).
    wake_place_and_kick(ptr, home, task, notified);
    !prev_awake
}

unsafe fn wake_by_ref_raw(data: *const ()) {
    // SAFETY: the RawWaker vtable is invoked only with a live WakeCell Arc.
    unsafe { wake_by_ref_impl(data, None) };
}

/// Wake one scheduler-owned exclusive waiter as a synchronous handoff.
///
/// Readiness providers already know the selected waiter's task id, but only
/// the task waker knows which run queue currently owns it. Recognizing NARF's
/// own vtable lets the wake bring the waiter to this CPU, if it is not here
/// already, and publish it as the one-shot next-buddy, like Linux's synchronous
/// pipe wake. A waiter that does not come is woken like any other
/// ([`try_sync_wake_affine`]). Foreign/test wakers retain ordinary
/// `wake_by_ref` behavior.
///
/// With interrupts masked a waiter that does not come stays on its CPU
/// ([`wake_place_and_kick`]). A provider that selects the waiter under its lock
/// collects it in [`SyncWakes`] and wakes it after the lock.
pub fn wake_urgent_task(waker: &Waker, expected_task: u64) {
    if expected_task != 0 && core::ptr::eq(waker.vtable(), &TASK_VTABLE) {
        // SAFETY: vtable identity proves `data` is the live WakeCell pointer
        // created by `make_waker`; borrowing the Waker keeps its Arc alive.
        unsafe { wake_by_ref_impl(waker.data(), Some(expected_task)) };
    } else {
        waker.wake_by_ref();
    }
}

/// Wake an exact waiter and request prompt local execution without synchronous
/// wake-affinity migration. The consumed waker pins its handle through hint
/// publication. Only local, direct-eligible tasks publish an exact handle;
/// remote wakes retain ordinary placement and noneligible/foreign wakers retain
/// the existing validated task-id preemption fallback.
pub fn wake_preempt_task(waker: Waker, expected_task: u64) {
    if expected_task != 0 && core::ptr::eq(waker.vtable(), &TASK_VTABLE) {
        let ptr = waker.data().cast::<WakeCell>();
        // SAFETY: vtable identity proves the consumed Waker owns a live
        // WakeCell Arc. It remains live until this function returns.
        let cell = unsafe { &*ptr };
        if cell.task == expected_task {
            let (home, notified) = publish_owned_wake(cell);
            let cpu = narf_lib::percpu::current_cpu();
            if home as usize == cpu
                && expected_task != current_task_id().raw()
                && cell.direct_eligible.load(Ordering::Acquire)
                && !energy::in_charge()
            {
                // Keep the sleeping owner indexed in PARKED. The existing
                // claim revalidates ownership, policy, affinity and budgets;
                // its atomic claim also excludes the pending inbox activation.
                hint_urgent_next_on(home, expected_task, ptr);
                stackful::note_local_urgent_wake_preempt(expected_task);
            } else {
                record_wake_next(home, cell.task);
                wake_place_and_kick(ptr, home, cell.task, notified);
                if cell.cpu.load(Ordering::Acquire) as usize == cpu {
                    stackful::note_urgent_wake_preempt(expected_task);
                }
            }
            return;
        }
        // A mismatched id cannot nominate an unrelated handoff target.
        waker.wake();
        return;
    }
    waker.wake();
    stackful::note_urgent_wake_preempt(expected_task);
}

/// Whether the wake-time move may take `slot` to `dest`: the plain
/// direct-handoff shape, or a realtime task the RT placement chose —
/// runnable and dispatchable (not throttled), affinity-permitted, its
/// published scheduling still current, a user task only under user-task
/// SMP, and never an admitted reservation (pinned to its admission CPU).
/// A deadline task leaves only a CPU that is too small for it or that another
/// one runs on ([`wake_deadline_task`]). While tasks are placed by energy, any
/// other task on the same terms as a realtime one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wakee_migratable(slot: &TaskSlot, dest: CpuId) -> bool {
    let by_class = match slot.spec.class {
        SchedClass::Realtime => true,
        SchedClass::Deadline => {
            let home = slot.awake.cpu.load(Ordering::Acquire) as usize;
            let needed = slot.awake.dl_capacity.load(Ordering::Acquire);
            deadline::claims(home) || !topology::current().fits_deadline_task(home, needed)
        }
        // The balancer will not make up for a task that a wake could not move.
        _ => energy::in_charge() && slot.donation.is_none(),
    };
    direct_handoff_slot_eligible(slot, dest)
        || (by_class
            && slot.rt_reservation.is_none()
            && user_policy::up_to_date(slot)
            && slot.spec.affinity.allowed.contains(dest)
            && (!slot.awake.mm.is_user() || user_task_smp_enabled())
            && slot_is_dispatchable(slot, narf_time::now_cycles()))
}

/// Non-blocking core migrate: move the wakee identified by `cell` from `home`'s
/// ready queue onto `target`'s, notifying the policy of the Dequeued(Migrated)
/// transition (the paired Enqueued fires inside `enqueue_on`). Returns `true`
/// iff the slot moved — in which case `enqueue_on`'s remote path has already
/// kicked `target` (the `ttwu_queue_wakelist` IPI). The [`wakee_migratable`]
/// gate makes this conservative and proven-safe: a plain runnable task, or
/// an RT task placed by priority. Non-blocking (`try_lock`): any contention
/// returns `false` so the caller falls back to kicking `home` (and, for RT,
/// asking `target` to pull), so a wake is never lost.
/// This is the same non-blocking move as [`try_bring_wakee`], generalized
/// to a policy-selected `target` instead of the waker's CPU.
// Out of line: moves a 688-byte `TaskSlot` through `Option` layers, and
// inlined into the raw-waker path it made every wake reserve that frame.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn try_migrate_wakee_to(home: u32, target: u32, cell: *const WakeCell) -> bool {
    let source = home as usize;
    if cell.is_null()
        || source >= READY.len()
        || (target as usize) >= READY.len()
        || source == target as usize
    {
        return false;
    }
    let dest = crate::affinity::CpuId(target);
    let moved = policy::try_with_scheduler(crate::affinity::CpuId(home), |scheduler| {
        let ready_slot = {
            let mut ready = READY[source].try_lock()?;
            let queue = ready.as_mut()?;
            let position = queue.iter().position(|slot| {
                core::ptr::eq(slot.awake.as_ptr(), cell) && wakee_migratable(slot, dest)
            });
            position.and_then(|position| queue.remove(position))
        };
        if let Some(slot) = ready_slot {
            if let Some(scheduler) =
                scheduler.filter(|policy| policy::observes_queue_events(*policy))
            {
                scheduler.on_task_queue_event(
                    crate::affinity::CpuId(home),
                    policy::TaskQueueEvent::Dequeued {
                        task: policy::TaskMeta::from_slot(&slot),
                        reason: policy::TaskDequeueReason::Migrated,
                    },
                );
            }
            return Some(slot);
        }
        let mut parked = PARKED[source].try_lock()?;
        let slots = parked.as_mut()?;
        // SAFETY: the wake path's live Waker pins cell through this call.
        let (index, entry) = slots.for_cell(source, unsafe { &*cell })?;
        if !wakee_migratable(&entry.slot, dest) {
            return None;
        }
        let id = entry.slot.id;
        let slot = slots.take(index, id)?.slot;
        unlink_parked_wake(source, &slot.awake);
        Some(slot)
    });
    match moved {
        Some(Some(slot)) => {
            enqueue_on(target as usize, slot, policy::TaskEnqueueReason::Migrated);
            true
        }
        _ => false,
    }
}

/// The priority of a realtime wakee that would wait on `cpu` for the equal or
/// stronger realtime task running there; `None` for every other wakee. Reads
/// only what the cell publishes, so it takes no queue lock.
#[inline]
fn rt_wakee_blocked(cell: &WakeCell, cpu: usize) -> Option<Priority> {
    if !cell.user_rt.load(Ordering::Acquire) {
        return None;
    }
    let raw = cell.rt_priority.load(Ordering::Acquire);
    let priority = (1..=99).contains(&raw).then_some(Priority(-raw))?;
    priority_blocked_by(SchedClass::Realtime, priority, current_priority(cpu)).then_some(priority)
}

/// Deduplicate only within this wake publication. The first notification follows
/// the durable inbox node and already covers its owner's halt handshake, even
/// if that owner consumes WAKE_PENDING before placement finishes. Independent
/// wakes and a changed destination retain their own notification.
#[inline]
fn notify_wake_cpu_once(cpu: u32, notified: Option<u32>) {
    if notified != Some(cpu) {
        notify_wake_cpu(cpu);
    }
}

/// Wake-time placement + kick — NARF's `try_to_wake_up` → `select_task_rq` →
/// `ttwu_queue`, split like Linux: the POLICY decides WHERE
/// (`Scheduler::select_task_rq`, the analogue of `sched_class->select_task_rq`)
/// and the scheduler CORE performs the mechanical migrate + enqueue + IPI
/// (`set_task_cpu` + `ttwu_queue_wakelist`).
///
/// `home` is the wakee's previous CPU. What happens depends on what it is
/// doing (Linux `select_idle_sibling`: keep `prev` when it is idle, else find
/// an idle sibling):
///
/// - **Halted**: keep the task there and IPI it (`resched_remote`). Under
///   tickless idle the IPI is what wakes it; no tick is waited for.
/// - **Awake, running no task, rescheduling** (between polls, or spinning on
///   an empty queue): keep it; the executor picks the wake up at its next
///   round, cache-hot. Only a backlog of fresh wakes since its last round
///   (`WAKE_PRESSURE` ≥ 2) asks for an idle sibling.
/// - **Running another task** (Linux: `prev` is busy): ask for an idle,
///   allowed sibling and move the task there. An RT wakee blocked by a
///   stronger or equal RT current instead goes to the lowest-priority
///   allowed CPU it can preempt, busy fair CPUs included (Linux
///   `select_task_rq_rt`), or that CPU is asked to pull it.
/// - **Not rescheduling** ([`cpu_not_rescheduling`]: awake, no scheduling
///   point for `NOT_RESCHEDULING_NS`, perhaps with interrupts masked, so an
///   IPI to it does nothing): the task must not stay. Move it to an idle
///   sibling; if it cannot be moved from here (a contended queue, or a slot
///   the wake-time move does not take), IPI that idle CPU instead, and its
///   steal pass pulls the wake (Linux `kick_ilb`): the stalled CPU's own tick
///   is not relied on, since it may take none.
///
/// For a busy or stalled `home` the core falls back to `select_idle_sibling`
/// when the policy names no CPU, so a policy without a placement model cannot
/// strand a wake. A wake whose `home` is the waker's own CPU keeps today's
/// shape (the waker returns to that executor), as does a self-wake.
///
/// At most one IPI per wake: to the halted `home`, to the destination of a
/// move (`enqueue_on`'s first-entry kick), or to the idle CPU asked to pull.
/// One more goes to a `home` that went idle while that CPU was being asked
/// ([`notify_pulled_wake`]).
/// A reschedule request to an awake `home` sends none.
///
/// Runs in the raw-waker path (possibly IRQ context): allocation-free,
/// non-blocking (`try_lock`), bounded CPU scan. Any contention falls back to
/// the plain kick, so a wake is never dropped.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wake_place_and_kick(cell: *const WakeCell, home: u32, task: u64, notified: Option<u32>) {
    // A self-rearm is not newly runnable peer work. A bridge waker has no
    // task id: zero also means no task is running, so it is never a self-wake.
    if task != TaskId::NONE.raw()
        && CURRENT_TASK
            .get(home as usize)
            // `SeqCst`, after the waker's swap of the wake bit: a direct
            // handoff retargets this identity and then looks at the bit
            // again (`stackful::try_direct_handoff`).
            .is_some_and(|slot| slot.0.load(Ordering::SeqCst) == task)
    {
        return;
    }
    if topology::current().asym_capacity() && wake_by_capacity(cell, home, task, notified) {
        return;
    }
    let h = home as usize;
    if !STEAL_ENABLED.load(Ordering::Acquire)
        || h >= CPU_HALTED.len()
        || CPU_HALTED[h].load(Ordering::SeqCst)
    {
        notify_wake_cpu_once(home, notified);
        return;
    }
    // An RT wakee blocked by home's current task (a stronger or equal RT
    // task) is placed by priority, not by idle-sibling search: it may
    // preempt a busy fair CPU, so neither the backlog gate nor wake
    // affinity below may keep it queued behind the stronger RT task.
    // SAFETY: every caller pins `cell` for this call — `wake_raw` owns
    // the WakeCell Arc, `wake_by_ref_impl`'s caller holds a live Waker
    // (hence a live Arc), and `wake_preempt_task`'s consumed Waker owns
    // its Arc until it returns — the same pin `try_migrate_wakee_to`
    // already relies on.
    let wakee = unsafe { &*cell };
    let rt_blocked = rt_wakee_blocked(wakee, h);
    // `rt_priority` is 0 for a deadline task only.
    if wakee.user_rt.load(Ordering::Acquire)
        && wakee.rt_priority.load(Ordering::Acquire) == 0
        && deadline::claims(h)
        && !isolation::is_isolated(h)
        && narf_arch::current::asm::interrupts_enabled()
    {
        // Its CPU runs another one, or expects one.
        let needed = wakee.dl_capacity.load(Ordering::Acquire);
        wake_deadline_task(wakee, home, needed, notified);
        return;
    }
    let core_cookie = wakee.core_cookie.load(Ordering::Relaxed);
    let me = narf_lib::percpu::current_cpu();
    let remote = h != me;
    let not_rescheduling = remote && cpu_not_rescheduling(h, narf_time::now_cycles());
    let running_other = remote && {
        let current = CURRENT_TASK[h].0.load(Ordering::Acquire);
        current != TaskId::NONE.raw() && current != task
    };
    // Home is awake, but "not halted" is NOT the same as "busy": an executor
    // spinning on an empty queue picks a kicked wake up immediately and
    // cache-hot, while migration pays a cross-queue move plus — for a halted
    // destination — a full HLT wakeup. Without a task running there, migrate
    // only on a REAL backlog: at least one OTHER fresh wake since home's
    // executor last began a dispatch round. `WAKE_PRESSURE[home]` counts this
    // wake too, so `< 2` means "only this wake". Without that gate the
    // futexbench5 cold-wake chain regressed 3.7 -> 9.5 µs/wake.
    let backlog = WAKE_PRESSURE[h].load(Ordering::Acquire) >= 2;
    if !not_rescheduling && !running_other && !backlog && rt_blocked.is_none() {
        notify_wake_cpu_once(home, notified);
        return;
    }
    // Linux `wake_affine`: a wakee homed on the waker's own CPU is already
    // cache-local to the producer, which is about to sleep or yield between
    // polls — keep the pair together instead of paying the policy callback
    // + idle-sibling scan to split it. The fast path above already keeps a
    // local wake when there is no backlog; this covers the backlogged case
    // too, where migration would only move the consumer away from its
    // producer. Only scan for an idle CPU when the wakee's home is elsewhere.
    // A blocked RT wakee is the exception: the producer keeping the CPU is
    // exactly what blocks it.
    if h == me && rt_blocked.is_none() {
        notify_wake_cpu_once(home, notified);
        return;
    }
    // Hard hrtimer expiry invokes this waker directly, including before the
    // architecture dispatcher publishes its IRQ-depth marker. With IRQs masked,
    // retain the durable owner notification and leave activation to the executor:
    // placement can invoke policy callbacks and grow the destination's queue.
    if !narf_arch::current::asm::interrupts_enabled() {
        notify_wake_cpu_once(home, notified);
        return;
    }
    // Snapshot the registered affinity before taking the policy lock. Missing
    // registration permits any CPU here; migration validates the live slot.
    let allowed_set = task_affinity(TaskId(task));
    let allowed = |c: CpuId| allowed_set.is_none_or(|set| set.contains(c));
    // Online and taking part in scheduling. An idle CPU is one of these
    // already (`cpu_halted_and_schedulable`, `waker_cpu_idle`); the narrower
    // test makes a parked SMT sibling no sibling at all, so the thread left
    // on its core is a fully idle core (Linux takes an offlined CPU out of
    // `cpu_smt_mask`).
    let is_online = |c: crate::affinity::CpuId| cpu_schedulable(c.0 as usize);
    // Linux `available_idle_cpu(this_cpu)` from interrupt/softirq context: a
    // waker running in its executor between polls, with nothing else to run,
    // is an idle CPU. `wake_affine_idle` then keeps a wake whose previous CPU
    // is busy on the waker when they share a cache: a local enqueue, no IPI.
    let waker_idle = remote && waker_cpu_idle(me);
    let is_idle = |c: crate::affinity::CpuId| {
        if c.0 as usize == me {
            return waker_idle;
        }
        // Linux `__select_idle_cpu` asks `sched_cpu_cookie_match` as well.
        cpu_available_idle(c.0 as usize) && core_sched::accepts(c.0 as usize).admits(core_cookie)
    };
    // RT placement (Linux `select_task_rq_rt`): the lowest-priority
    // allowed CPU the wakee can preempt, busy fair CPUs included. Move
    // it there now; if the move cannot be taken from here (a contended
    // queue, a slot staged where the move does not reach), ask that CPU
    // to pull it at its next executor round instead (Linux
    // `pull_rt_task`), and kick it so a fair task there yields promptly.
    if let Some(priority) = rt_blocked {
        let allowed_mask = allowed_set.map_or(CpuMask::FULL, |set| set.mask());
        let needed = uclamp::realtime_capacity(wakee);
        if let Some(t) = lowest_priority_allowed(h, allowed_mask, priority, needed) {
            if try_migrate_wakee_to(home, t as u32, cell) {
                note_wake_placement(WakePlacement::Moved);
                schedstat::note_ttwu_move(home, t as u32, t == me);
                return;
            }
            // Masked from the request to its kick, as in `notify_wake_cpu`.
            narf_lib::sync::without_interrupts(|| {
                request_rt_pull(t, h);
                if t != me {
                    resched_remote_force(t as u32);
                }
            });
            notify_wake_cpu_once(home, notified);
            note_wake_placement(WakePlacement::PullKick);
            return;
        }
        // No allowed CPU it can preempt: it queues at home, ahead of
        // everything there but the stronger RT task.
        notify_wake_cpu_once(home, notified);
        return;
    }
    // An isolated CPU has no balancing domain: a wakee there stays, and no
    // wakee is moved onto one (Linux `select_task_rq_fair` with no domain
    // spanning the pair).
    if isolation::is_isolated(home as usize) {
        notify_wake_cpu_once(home, notified);
        return;
    }
    let home_id = crate::affinity::CpuId(home);
    let waker = crate::affinity::CpuId(me as u32);
    let target = policy::try_with_scheduler(home_id, |scheduler| {
        scheduler.and_then(|s| {
            s.select_task_rq(
                home_id,
                waker,
                &is_online,
                &is_idle,
                &allowed,
                topology::current(),
            )
        })
    })
    .flatten()
    .or_else(|| {
        (not_rescheduling || running_other)
            .then(|| {
                policy::select_idle_sibling(
                    home_id,
                    waker,
                    &is_online,
                    &is_idle,
                    &allowed,
                    topology::current(),
                )
            })
            .flatten()
    });
    let Some(t) =
        target.filter(|t| t.0 != home && allowed(*t) && !isolation::is_isolated(t.0 as usize))
    else {
        notify_wake_cpu_once(home, notified);
        return;
    };
    // CORE mechanism: move to the selected idle CPU; on success `enqueue_on`
    // kicked it.
    if try_migrate_wakee_to(home, t.0, cell) {
        note_wake_placement(WakePlacement::Moved);
        schedstat::note_ttwu_move(home, t.0, t.0 as usize == me);
        return;
    }
    // Not moved. A busy home that is rescheduling runs it at its next round.
    notify_wake_cpu_once(home, notified);
    if not_rescheduling {
        // A stalled home does not: ask the idle CPU to come and pull it. The
        // pull's own rules apply (`try_steal_staged`); a stalled victim lifts
        // its floor and its cache-hot window.
        notify_wake_cpu_once(t.0, notified);
        note_wake_placement(WakePlacement::PullKick);
    }
}

/// [`wake_place_and_kick`] on CPUs of unequal capacity, for a wakee that should
/// not stay at `home`: Linux `select_idle_sibling` with `asym_fits_cpu` and
/// `select_idle_capacity`. An idle `home` is no place for a task that is too big
/// for it, and a task that leaves a busy `home` goes to an idle CPU that it
/// fits. Returns whether the wake is dealt with. When it is not, `home` suits
/// the task, or no other CPU is better, and the placement for equal CPUs goes
/// on.
///
/// The core decides this for the policies that leave the placement to it
/// ([`policy::uses_core_placement`]): `select_task_rq` does not learn how big
/// the task is.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wake_by_capacity(cell: *const WakeCell, home: u32, task: u64, notified: Option<u32>) -> bool {
    let h = home as usize;
    // The conditions under which the placement for equal CPUs moves nothing.
    if task == TaskId::NONE.raw()
        || !STEAL_ENABLED.load(Ordering::Acquire)
        || h >= CPU_HALTED.len()
        || isolation::is_isolated(h)
    {
        return false;
    }
    // SAFETY: a wake with a task has a cell, which the caller of
    // `wake_place_and_kick` pins for that call.
    let wakee = unsafe { &*cell };
    if !narf_arch::current::asm::interrupts_enabled() {
        return false;
    }
    let topology = topology::current();
    if wakee.user_rt.load(Ordering::Acquire) {
        if fits_strict_task(topology, h, wakee) {
            return false;
        }
        return match wakee.dl_capacity.load(Ordering::Acquire) {
            0 => wake_realtime_task(wakee, home),
            needed => wake_deadline_task(wakee, home, needed, notified),
        };
    }
    // A policy with a placement of its own is asked for it, as on equal CPUs.
    // One that cannot be looked at now is taken for such.
    if policy::try_with_scheduler(CpuId(home), policy::uses_core_placement) != Some(true) {
        return false;
    }
    if energy::in_charge() && wake_by_energy(wakee, home, notified) {
        return true;
    }
    let Some(need) = wakee.cputime.as_deref().map(TaskCputime::need) else {
        return false;
    };
    let me = narf_lib::percpu::current_cpu();
    let now = narf_time::now_cycles();
    let not_rescheduling = h != me && cpu_not_rescheduling(h, now);
    // Idle but for this wake, which is staged there already.
    let home_idle = CPU_HALTED[h].load(Ordering::SeqCst)
        || (!not_rescheduling
            && CURRENT_TASK[h].0.load(Ordering::Acquire) == TaskId::NONE.raw()
            && WAKE_PRESSURE[h].load(Ordering::Acquire) < 2);
    // `asym_fits_cpu`.
    let home_fits = topology.fits(h, &need, cpu_capacity::capacity_of(h, now)) == uclamp::Fit::Yes
        && (!topology.smt_active() || topology.is_core_idle(h, &cpu_sibling_idle));
    if home_fits && (home_idle || h == me) {
        return false;
    }
    let idle = |cpu: usize| {
        if cpu == h {
            home_idle
        } else if cpu == me {
            waker_cpu_idle(me)
        } else {
            cpu_available_idle(cpu)
        }
    };
    let target = select_idle_by_capacity(h, wakee, need, &idle);
    let Some(target) = target.filter(|&target| target != h) else {
        return false;
    };
    if !move_wakee(wakee, home, target as u32) {
        // As in `wake_place_and_kick` when the move cannot be made from here.
        notify_wake_cpu_once(home, notified);
        if not_rescheduling {
            notify_wake_cpu_once(target as u32, notified);
            note_wake_placement(WakePlacement::PullKick);
        }
    }
    true
}

/// Linux `select_task_rq_fair` while no CPU is overutilized: the wakee goes to
/// the CPU that `find_energy_efficient_cpu` names, or stays at `home`, idle or
/// not. Returns whether the wake is dealt with.
///
/// A `home` that is not rescheduling ([`cpu_not_rescheduling`]) keeps nothing;
/// what is done about it does not depend on energy.
#[inline(never)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wake_by_energy(wakee: &WakeCell, home: u32, notified: Option<u32>) -> bool {
    let h = home as usize;
    wakee.unplaced.store(false, Ordering::Relaxed);
    let Some(target) = energy::select_cpu(wakee, h) else {
        return false;
    };
    if target == h {
        let stalled = h != narf_lib::percpu::current_cpu()
            && cpu_not_rescheduling(h, narf_time::now_cycles());
        if !stalled {
            notify_wake_cpu_once(home, notified);
        }
        return !stalled;
    }
    if !move_wakee(wakee, home, target as u32) {
        // Somebody else has the queue of `home` now. It looks again itself.
        wakee.unplaced.store(true, Ordering::Relaxed);
        notify_wake_cpu_once(home, notified);
    }
    true
}

/// [`try_migrate_wakee_to`], counted.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn move_wakee(wakee: &WakeCell, home: u32, target: u32) -> bool {
    let moved = try_migrate_wakee_to(home, target, wakee);
    if moved {
        note_wake_placement(WakePlacement::Moved);
        let me = narf_lib::percpu::current_cpu() as u32;
        schedstat::note_ttwu_move(home, target, target == me);
    }
    moved
}

/// Linux `select_task_rq_rt` with `rt_task_fits_capacity`: a realtime task whose
/// CPU `home` is too small for it goes to a CPU that is big enough, busy ones
/// included, and preempts what runs there. Of those it takes the one that runs
/// the weakest task. `false` when there is none, or the task cannot be moved from
/// here: then it is placed by its priority alone, and the enqueue looks again
/// ([`rt_wake_target`]).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wake_realtime_task(wakee: &WakeCell, home: u32) -> bool {
    let raw = wakee.rt_priority.load(Ordering::Acquire);
    if !(1..=99).contains(&raw) {
        return false;
    }
    let allowed = task_affinity(TaskId(wakee.task)).map_or(CpuMask::FULL, |set| set.mask());
    let needed = uclamp::realtime_capacity(wakee);
    let Some(target) = rt_wake_target(home as usize, allowed, Priority(-raw), needed) else {
        return false;
    };
    if !topology::current().fits_realtime_task(target, needed)
        || !move_wakee(wakee, home, target as u32)
    {
        return false;
    }
    user_policy::note_rt_wake(wakee, target as u32);
    true
}

/// Linux `select_task_rq_dl` with `dl_task_fits_capacity`: a deadline task whose
/// CPU `home` runs another one, or is too small for it, goes to a CPU that runs
/// none and is big enough if there is one, and preempts what runs there. Always
/// deals with the wake.
///
/// When every CPU that it may use runs a deadline task, it stays for now. Its
/// deadline is not known before it is queued there, and then `home` compares it
/// with those of the others ([`deadline::enqueue_target`]).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wake_deadline_task(wakee: &WakeCell, home: u32, needed: u32, notified: Option<u32>) -> bool {
    let allowed = task_affinity(TaskId(wakee.task)).map_or(CpuMask::FULL, |set| set.mask());
    let target = deadline::find_free_cpu(home as usize, allowed, needed)
        .filter(|&target| target != home as usize);
    match target {
        Some(target) if move_wakee(wakee, home, target as u32) => {
            user_policy::note_rt_wake(wakee, target as u32);
        }
        _ => notify_wake_cpu_once(home, notified),
    }
    true
}

/// Whether `cpu`, awake in its executor, is idle in Linux's
/// `available_idle_cpu` sense: it runs no task (a wake from there comes from
/// executor-context timer, deferred-IRQ or maintenance work), no other runnable
/// task or staged wake is waiting for it, and it schedules normally. A stale
/// `peer` reads busy, which only forgoes the wake-affine move.
#[inline]
fn waker_cpu_idle(cpu: usize) -> bool {
    cpu < CURRENT_TASK.len()
        && CURRENT_TASK[cpu].0.load(Ordering::Acquire) == TaskId::NONE.raw()
        && !RUNNABLE_STATE[cpu].peer.load(Ordering::Acquire)
        && !wake_list_pending(cpu)
        && !wake_notification_pending(cpu)
        && narf_lib::smp::is_online(cpu as u32)
        && matches!(
            policy::cpu_state(CpuId(cpu as u32)),
            CpuState::Active | CpuState::Idle
        )
}

/// Whether `cpu` is halted in the executor's idle path and will run a steal
/// pass when kicked: halted, and `Active` or `Idle` (a logically offlined CPU
/// also publishes itself halted but parks without stealing).
#[inline]
fn cpu_halted_and_schedulable(cpu: usize) -> bool {
    cpu < CPU_HALTED.len()
        && CPU_HALTED[cpu].load(Ordering::SeqCst)
        && !BRIDGE_HALTED[cpu].load(Ordering::SeqCst)
        && matches!(
            policy::cpu_state(CpuId(cpu as u32)),
            CpuState::Active | CpuState::Idle
        )
}

/// Whether `cpu` takes part in scheduling: online, and `Active` or `Idle`.
/// A logically offlined CPU stays in the online bitmap and publishes itself
/// halted, but it runs nothing and is the SMT sibling of no one.
#[inline]
fn cpu_schedulable(cpu: usize) -> bool {
    cpu < narf_lib::percpu::MAX_CPUS
        && narf_lib::smp::is_online(cpu as u32)
        && matches!(
            policy::cpu_state(CpuId(cpu as u32)),
            CpuState::Active | CpuState::Idle
        )
}

/// Linux `available_idle_cpu(cpu)` as another CPU sees it: halted in its
/// executor's idle path, schedulable, and with no wake on its way to it.
#[inline]
fn cpu_available_idle(cpu: usize) -> bool {
    cpu_halted_and_schedulable(cpu)
        && !wake_notification_pending(cpu)
        && !wake_list_pending(cpu)
        && !core_sched::forced_idle(cpu)
}

/// Whether `cpu`, as an SMT sibling, leaves its core idle: it is idle, or it
/// takes no part in scheduling.
#[inline]
fn cpu_sibling_idle(cpu: usize) -> bool {
    !cpu_schedulable(cpu) || cpu_available_idle(cpu)
}

/// Run `f` with the other CPUs as a balance decision sees them now.
#[inline]
fn with_placement_view<R>(f: impl FnOnce(&topology::CpuView<'_>) -> R) -> R {
    let idle = |cpu: usize| cpu_available_idle(cpu);
    let running = |cpu: usize| cpu_running_task(CpuId(cpu as u32));
    let present = |cpu: usize| cpu_schedulable(cpu);
    f(&topology::CpuView {
        idle: &idle,
        running: &running,
        present: &present,
    })
}

/// Linux `update_idle_core(rq)`: this CPU has committed to idle. If its SMT
/// siblings already are, its last-level cache has a fully idle core for the
/// next wake to find. One load of a read-mostly flag without SMT; with SMT,
/// one load of the LLC's hint while it is set.
///
/// Call it only once the CPU has committed to entering its idle wait — after
/// the final resched check and after the deadline check (Linux sets it in
/// `set_next_task_idle`, before `do_idle` re-checks `need_resched()`): a CPU
/// whose deadline already passed never raises the hint. A halt skipped after
/// this point (a Poll plan that spins, a stale cpuidle generation) leaves the
/// same benign, self-clearing staleness Linux has when `cpuidle_idle_call`
/// refuses entry.
#[inline]
fn note_idle_core(cpu: usize) {
    let topology = topology::current();
    if topology.smt_active() {
        topology.update_idle_core(cpu, &cpu_sibling_idle);
    }
}

/// Refresh the bound on wake-time scans of `cpu`'s last-level cache, if it is
/// due at `now`. Linux does this in periodic load balancing
/// (`update_sd_lb_stats` → `update_idle_cpu_scan`), on busy and idle CPUs
/// alike. Here the tick does it, and a CPU that enters its idle wait, which
/// has no tick. Costs a load of the LLC's cache line until a refresh is due.
#[inline]
fn refresh_idle_scan(cpu: usize, now: u64) {
    let topology = topology::current();
    if topology.idle_scan_due(cpu, now) {
        update_idle_scan(topology, cpu, now);
    }
}

/// Linux takes the LLC's utilisation from PELT. This uses the share of time the
/// CPUs were busy since the last refresh, as the cpufreq governor does, without
/// the time that a hypervisor took. The time of a CPU counts for as much as its
/// capacity, as in PELT (`cpu_util_cfs`). The interval is the LLC domain's
/// `sd->min_interval`, one millisecond per CPU.
///
/// Where there is more than one LLC, their PELT sums are noted as well: what
/// compares two caches reads them there and not CPU by CPU.
#[cold]
fn update_idle_scan(topology: &topology::SchedTopology, cpu: usize, now: u64) {
    let weight = topology.llc_span(cpu).count() as u64;
    let compared = topology.several_llcs();
    let asym = topology.asym_capacity();
    let sample = |cpu: usize| {
        cpu_schedulable(cpu).then(|| {
            let times = cputime::cpu_times(cpu);
            let accounted = times.total().saturating_sub(times.steal);
            let idle = times.idle.saturating_add(times.iowait);
            let (util, capacity) = if compared {
                let util = pelt::QUEUES[cpu].averages(now).1;
                (util, cpu_capacity::capacity_of(cpu, now))
            } else {
                (0, 0)
            };
            let mut busy = accounted.saturating_sub(idle);
            if asym {
                busy = busy / u64::from(cpu_capacity::SCHED_CAPACITY_SCALE)
                    * u64::from(topology.cpu_capacity(cpu));
            }
            topology::LlcSample {
                busy_ns: busy,
                total_ns: accounted,
                util,
                capacity,
            }
        })
    };
    topology.update_idle_scan(
        cpu,
        now,
        narf_time::ns_to_cycles(weight * 1_000_000),
        &sample,
    );
}

/// The halted CPU to kick for queued work `victim` holds, among the
/// `candidates` for which `ready` holds: one on a fully idle core before the
/// idle thread of a busy core, and under asym packing the most preferred
/// idle core ([`topology::SchedTopology::idle_pull_target`], Linux
/// `should_we_balance`). Without SMT or a ranking, the nearest
/// higher-numbered one ([`idle_balance_kick_target`]). Of CPUs of unequal
/// capacity, one that is not smaller than `victim` if there is one, so that the
/// task does not have to move again when it needs what it had.
fn idle_puller_target(
    victim: usize,
    candidates: CpuMask,
    ready: impl Fn(usize) -> bool,
) -> Option<u32> {
    let topology = topology::current();
    if topology.asym_capacity() {
        let big_enough = topology.no_smaller(&candidates, victim);
        if big_enough != candidates {
            return equal_puller_target(victim, big_enough, &ready)
                .or_else(|| equal_puller_target(victim, candidates, &ready));
        }
    }
    equal_puller_target(victim, candidates, &ready)
}

/// [`idle_puller_target`] whatever the capacity of the CPUs.
fn equal_puller_target(
    victim: usize,
    candidates: CpuMask,
    ready: &dyn Fn(usize) -> bool,
) -> Option<u32> {
    let topology = topology::current();
    if !topology.smt_active() && !topology.asym_packing() {
        return idle_balance_kick_target(victim, candidates, ready);
    }
    with_placement_view(|view| topology.idle_pull_target(victim, candidates, ready, view))
        .map(|cpu| cpu as u32)
}

/// Enqueuer-side half of the idle kick: `victim` was just given a runnable
/// task (`allowed` is its hard affinity) and is not rescheduling, so the task
/// would wait for it. IPI a halted, schedulable, allowed CPU whose last kick
/// has been consumed ([`idle_puller_target`]), so its steal pass pulls the
/// task (Linux `nohz_balancer_kick` → `kick_ilb`, issued here by the enqueuer
/// because the victim's own tick may never come). `cookie` is the task's: a CPU
/// whose core runs another one would not take it (`can_migrate_task`). Returns
/// whether a CPU was kicked.
fn kick_idle_puller(victim: usize, allowed: CpuMask, cookie: u64) -> bool {
    if !STEAL_ENABLED.load(Ordering::Acquire)
        || victim >= narf_lib::percpu::MAX_CPUS
        || isolation::is_isolated(victim)
    {
        return false;
    }
    let candidates = isolation::balanced(narf_lib::smp::online_bitmap() & allowed);
    let ready = |target: usize| {
        cpu_halted_and_schedulable(target)
            && !NEED_RESCHED[target].load(Ordering::Relaxed)
            && core_sched::accepts(target).admits(cookie)
    };
    match idle_puller_target(victim, candidates, ready) {
        Some(target) => {
            kick_idle_balance(target);
            note_wake_placement(WakePlacement::PullKick);
            true
        }
        None => false,
    }
}

/// How a wake or enqueue avoided a CPU that would have held it.
#[derive(Clone, Copy)]
enum WakePlacement {
    /// Moved at wake time to an idle CPU.
    Moved,
    /// An idle CPU was IPI'd to pull it.
    PullKick,
}

#[cfg(feature = "kernel-test")]
static WAKE_PLACEMENTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

#[inline]
fn note_wake_placement(kind: WakePlacement) {
    #[cfg(feature = "kernel-test")]
    WAKE_PLACEMENTS[kind as usize].fetch_add(1, Ordering::Relaxed);
    #[cfg(not(feature = "kernel-test"))]
    let _ = kind;
}

/// `(moved at wake time, idle CPUs kicked to pull)` since boot.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_wake_placements() -> (u64, u64) {
    (
        WAKE_PLACEMENTS[WakePlacement::Moved as usize].load(Ordering::Relaxed),
        WAKE_PLACEMENTS[WakePlacement::PullKick as usize].load(Ordering::Relaxed),
    )
}

/// Reschedule IPIs `cpu` has sent since boot.
#[doc(hidden)]
pub fn __test_resched_ipis_sent(cpu: usize) -> u64 {
    SCHEDULER_TELEMETRY.get(cpu).map_or(0, |telemetry| {
        telemetry.resched_sent.load(Ordering::Relaxed)
    })
}

unsafe fn drop_raw(data: *const ()) {
    // SAFETY: reconstructing consumes the refcount owned by this waker.
    unsafe {
        drop(WakeRef::from_raw(data as *const WakeCell));
    }
}

/// Whether `waker` is a scheduler task waker, whose `wake_by_ref` is safe in
/// hard-IRQ context: it sets the awake flag and places the wake without
/// allocating or releasing a reference.
pub fn is_scheduler_waker(waker: &Waker) -> bool {
    core::ptr::eq(waker.vtable(), &TASK_VTABLE)
}

fn make_waker(cell: WakeRef) -> Waker {
    let raw = WakeRef::into_raw(cell) as *const ();
    // SAFETY: vtable functions are matched to the `WakeRef`
    // representation encoded in `raw`.
    // SAFETY: Valid memory or trusted environment
    unsafe { Waker::from_raw(RawWaker::new(raw, &TASK_VTABLE)) }
}

/// Clone the scheduler-owned WakeCell behind one of our executor wakers.
/// StackfulAdapter uses this on its first ordinary poll to publish the stable
/// KernelTask back-pointer without changing the generic boxed-future layout.
pub(crate) fn scheduler_wake_cell(waker: &Waker) -> Option<WakeRef> {
    if !core::ptr::eq(waker.vtable(), &TASK_VTABLE) {
        return None;
    }
    let ptr = waker.data().cast::<WakeCell>();
    // SAFETY: TASK_VTABLE identity proves `data` came from WakeRef, and
    // borrowing the Waker keeps the original strong reference live.
    unsafe { WakeRef::increment_strong_count(ptr) };
    // SAFETY: the increment above created the strong reference returned here.
    Some(unsafe { WakeRef::from_raw(ptr) })
}

/// Run the ready queue until it's empty.
///
/// Drives the *current CPU's* per-CPU queue. Each round visits every
/// task currently on the queue at most once; each slot is polled iff
/// its awake flag is set. The flag is cleared (`swap(false)`) before
/// the poll so a waker that fires *during* the poll leaves the task
/// marked for re-poll on the next round.
///
/// After a local round produces no `Ready` tasks, the executor tries
/// to steal one task from another CPU's queue (round-robin starting
/// at `cpu+1`). If every queue is empty *and* nothing made progress,
/// halt the CPU via `arch::halt_until_irq`. An external interrupt
/// (timer or otherwise) will wake us, and the next round either makes
/// progress (a deadline met, waker fired) or we halt again. The halt
/// is kept even though wakers are now per-task because today's self-
/// waking futures (`SleepUntil`, `yield_now`) would otherwise spin
/// the CPU between clock ticks — they re-set their own awake flag
/// before returning Pending, so the "any awake?" check would always
/// pass.
///
/// Termination: returns when both this CPU's queue and every other
/// CPU's queue are empty. Workers (APs) call this in a loop with no
/// expectation of return; tests call it from BSP and rely on it
/// returning once their spawned tasks complete.
/// Drive one round of the local CPU's run-queue, polling **only
/// kernel-side tasks** (`addr_space.is_none()`), and return.
///
/// Designed to be called from inside a syscall trap — most
/// notably the `sys_sleep` busy-wait in
/// `narf_userspace::handlers::sleep_pumps` — to keep kernel async
/// work (FB drain, USB HID supervisor, the boot-time async demo,
/// future device pumps) advancing while a user task is parked.
///
/// User-mode (AS-bearing) tasks are intentionally skipped:
/// polling one of them inside a syscall handler would call
/// `enter_user_mode` from a trap context whose `iretq` frame is
/// still on the kernel stack, re-entering user code while another
/// trap is in flight — the kernel stack would corrupt and the
/// CR3 swap would race. User tasks resume normally on the
/// outermost `run_until_empty` after the syscall returns.
///
/// Each kernel task is visited at most once. The function never
/// `halt_until_irq`s. Returns the number of tasks that completed
/// this round (`Ready` returns), purely as a diagnostic.
/// Per-CPU depth of [`poll_one_round_nested`] frames. While non-zero, the
/// round's poll boundaries are not QSBR quiescent points.
static NESTED_ROUND_DEPTH: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

/// One executor round driven from INSIDE another kernel frame: the
/// `sleep_pumps` scheduler step that keeps tasks moving while a sync path
/// busy-waits (`responsive_spin_until`).
///
/// Unlike a top-level [`poll_one_round`], it reports **no RCU quiescent
/// state**. The interrupted frame is mid-execution and may hold driver gates,
/// locks or raw RCU pointers, so a task's poll boundary here is not a
/// quiescent point for this CPU — the same reason a preempted return is not
/// one. Reporting it also ran deferred destructors inline, inside that frame:
/// a freed VirGL buffer's `Drop` re-took the GPU request gate the interrupted
/// cursor flush held, and the CPU spun forever with interrupts masked. Linux
/// runs RCU callbacks from softirq or the rcuo kthreads, never inline in a
/// caller holding driver locks. The top-level executor round reports (and
/// drains) as before.
///
/// The round runs with the kernel's rights and allocations, whatever scope the
/// caller waits in. A caller that holds a spin lock or serves an interrupt gets
/// no round (0): a task polled here could want that lock.
pub fn poll_one_round_nested() -> usize {
    let mut polled = 0;
    domain_scope::run_kernel_work(|| {
        // Executor context (no current task): this frame cannot migrate.
        polled = nested_round(poll_one_round);
    });
    polled
}

/// Run `round` on top of the caller, a frame that stays on its CPU. The tasks that it
/// polls have memalloc scopes of their own, so those of the caller are off the CPU
/// meanwhile.
fn nested_round<R>(round: impl FnOnce() -> R) -> R {
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    let scopes = narf_memory::context::leave_scopes();
    NESTED_ROUND_DEPTH[cpu].fetch_add(1, Ordering::AcqRel);
    let result = round();
    NESTED_ROUND_DEPTH[cpu].fetch_sub(1, Ordering::AcqRel);
    narf_memory::context::return_to_scopes(scopes);
    result
}

#[inline]
fn in_nested_round(cpu: usize) -> bool {
    NESTED_ROUND_DEPTH[cpu.min(narf_lib::percpu::MAX_CPUS - 1)].load(Ordering::Acquire) != 0
}

/// This CPU's timer tick interrupted user mode: report an RCU quiescent state
/// (Linux `rcu_sched_clock_irq(user = 1)`, from `update_process_times`).
///
/// The executor's reports come at poll boundaries. A task computing in user
/// mode does not reach one, and one preempted there returns through the
/// suppressed path (`take_preempted_return`), so this tick is the only report
/// such a CPU makes. The frames below the interrupted task are its executor's,
/// which hold what they poll by ownership, never by RCU reference.
///
/// Except in a nested round ([`poll_one_round_nested`]), whose outer frame may
/// hold raw RCU pointers: nothing is reported there, as at its poll
/// boundaries.
///
/// Call it from the tick's exit path, with interrupts masked, after the
/// handlers have returned and before anything that may switch tasks.
pub fn rcu_user_tick() {
    if !in_nested_round(narf_lib::percpu::current_cpu()) {
        narf_rcu::report_quiescent_from_user_tick();
    }
}

/// Which tasks an executor round inside another kernel frame polls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Round {
    /// Kernel tasks. The frame may be a system call's.
    KernelTasks,
    /// Tasks that were switched out with a lock held, those of user programs
    /// among them. The frame is a plain kernel task's, on the executor's stack.
    LockHolders,
}

/// One step of a plain kernel task's wait for a lock whose holder may be a task
/// of this CPU that was switched out: poll such holders. False if there was
/// none, or the caller may not run others.
///
/// A plain task is polled on the executor's stack. It cannot be switched out,
/// so as long as it waits this CPU runs nothing else, and the holder least of
/// all. A holder with a stack of its own can run on top of the wait, whatever
/// the waiter holds: if it wants that, it gives way and comes back here. In
/// Linux the waiter is a thread, and `mutex_lock` switches to the holder.
///
/// The holder is polled like any other task. If it is a user program's it may
/// go on to user mode once it has let the lock go, until its slice ends.
pub(crate) fn poll_lock_holders() -> bool {
    if !device_lock::may_run_others()
        // A task that sleeps in an exception is masked, and may only be resumed
        // by an executor that is not.
        || !narf_arch::interrupts_enabled()
        || !in_poll()
        || narf_lib::sync::without_interrupts(|| stackful::current_nested_blocks().is_some())
    {
        return false;
    }
    // Due wakes first: the holder may sleep.
    let _ = narf_lib::deferred_wake::drain_and_wake();
    // A plain task stays on its CPU during its own poll.
    nested_round(|| poll_round(Round::LockHolders).1) != 0
}

pub fn poll_one_round() -> usize {
    poll_round(Round::KernelTasks).0
}

/// The round. How many tasks of it completed, and how many were polled.
fn poll_round(round: Round) -> (usize, usize) {
    let cpu = narf_lib::percpu::current_cpu();
    let cpu = if cpu < narf_lib::percpu::MAX_CPUS {
        cpu
    } else {
        0
    };
    let _executor = ExecutorScope::enter(cpu);
    let _kernel = callback_state::KernelMeanwhile::new();

    // An executor round is this CPU's softirq context: expire its due
    // hrtimers (soft ones, and hard ones whose interrupt has not been taken —
    // a caller driving rounds with interrupts masked gets no timer interrupt).
    let _ = narf_time::hrtimer::hrtimer_run_softirq();
    // Fold any cross-core wakes into READY first (Linux `sched_ttwu_pending`)
    // so a remote-pushed task is visited this round.
    drain_wake_list(cpu);
    let round_len = {
        let q = READY[cpu].lock();
        match q.as_ref() {
            Some(d) => d.len(),
            None => return (0, 0),
        }
    };
    let mut ready_this_round = 0usize;
    let mut polled_this_round = 0usize;
    // Whether a task of this round took the CPU's seat in its core.
    let mut seated = false;

    for _ in 0..round_len {
        // A wake during the preceding poll must be visible to this selection,
        // rather than hidden in parked/inbox ownership for the rest of a round.
        if wake_list_pending(cpu) {
            drain_wake_list(cpu);
        }
        // Policy publication is CPU-local on the hot path. The callback sees
        // a read-only queue projection; the core validates and detaches the
        // returned opaque handle while retaining queue ownership.
        let cpu_id = CpuId(cpu as u32);
        let Some((_handle, mut slot)) = policy::with_scheduler(cpu_id, |scheduler| {
            let mut q = READY[cpu].lock();
            q.as_mut()
                .and_then(|d| policy::pick_next_slot_in_turn(scheduler, cpu_id, d))
        }) else {
            break;
        };
        refresh_slot_affinity(&mut slot);
        refresh_slot_cgroup(&mut slot);
        if !slot.spec.affinity.allowed.contains(CpuId(cpu as u32)) {
            enqueue_after_poll(cpu, slot);
            continue;
        }
        // Skip user-mode tasks — see fn-level comment. Re-push so
        // the outer run loop still sees them when this returns.
        let user = slot.awake.mm.is_user();
        let skip = match round {
            Round::KernelTasks => user,
            Round::LockHolders => !stackful::off_cpu_lock_holder(&slot.awake),
        };
        if skip {
            enqueue_after_poll(cpu, slot);
            continue;
        }
        // Settle any pending donation claim before deciding to
        // drop. A revoked donation cap rolls back both sides; the
        // donee still polls (donation never happened semantics).
        settle_donation(&mut slot);
        if !user_policy::authority_live(&slot) {
            // Abnormal drop: retain userspace exit/observer teardown.
            notify_slot_reaped(slot.id);
            continue;
        }
        if user_policy::budget_view(&slot, narf_time::now_cycles()).eligibility
            == BudgetEligibility::Throttled
        {
            enqueue_after_poll(cpu, slot);
            continue;
        }
        // Inside a task's poll this is kernel work of that task, whose core it
        // is on. Otherwise the round needs the core's consent, and leaves no
        // claim if it does not get it: nobody may come back for it.
        // The flag is read once for both: see `run_until_empty`.
        let awake = slot.awake.flag.load(Ordering::Acquire);
        if awake
            && core_sched::enabled()
            && current_task_slot().load(Ordering::Acquire) == TaskId::NONE.raw()
        {
            slot.settle_for_dispatch(cpu);
            if core_sched::start(cpu, &slot, false).is_err() {
                enqueue_after_poll(cpu, slot);
                continue;
            }
            seated = true;
        }
        if !awake || !slot.awake.flag.swap(false, Ordering::Acquire) {
            enqueue_after_poll(cpu, slot);
            continue;
        }
        slot.awake.blocking_wake.store(false, Ordering::Release);
        slot.awake.at_user.store(false, Ordering::Release);
        notify_cpu_active(cpu);
        // Running on this CPU now — aim future wakes' reschedule IPI here
        // (the slot may have been work-stolen since it was enqueued).
        slot.awake.cpu.store(cpu as u32, Ordering::Relaxed);
        // Advance this CPU's EEVDF virtual-time floor to the dispatched task's
        // vruntime (monotone), then publish its scheduling snapshot so a later
        // wake-preemption check can read it. See VFLOOR / CURRENT_SCHED.
        slot.settle_for_dispatch(cpu);
        slot.fold_direct_runtime();
        slot.advance_vfloor(cpu);
        boost::note_dispatch(cpu, &slot);
        publish_current_sched(cpu, &slot);
        deadline::push_waiting(cpu, &slot);
        let waker = make_waker(slot.awake.clone());
        let mut ctx = Context::from_waker(&waker);
        let start = Instant::now();
        let interrupt_start = accounting::interrupt_cycles(cpu);
        let budget_dispatch = slot.spec.budget.period.map(|_| {
            let view = slot.account.prepare(start.as_cycles(), &slot.spec.budget);
            publish_budget_window(cpu, start.as_cycles(), view, &slot.spec.budget);
            view
        });
        let user_budget = deadline::begin_run(&slot, cpu, start.as_cycles());
        if let Some(view) = user_budget {
            publish_user_rt_window(cpu, start.as_cycles(), view);
        }
        // cpu.max: take a slice from every quota group above the task, and
        // arm the same hard window at its end, so that a running member
        // comes back for the next one or is throttled.
        #[cfg(feature = "cgroup")]
        let quota_slice = crate::cgroup::take_quota_slice(&slot, start.as_cycles());
        #[cfg(feature = "cgroup")]
        if let Some(slice) = &quota_slice {
            publish_user_rt_window(cpu, start.as_cycles(), slice.view());
        }
        #[cfg(feature = "cgroup")]
        if user && quota_slice.as_ref().is_some_and(|slice| slice.is_empty()) {
            stackful::stop_at_user(&slot.awake);
        }
        // Save + restore identity around the inner poll. We're
        // running INSIDE another task's poll (the user-mode
        // syscall handler that called sleep_pumps, or a plain
        // task that waits for a lock); a blunt
        // clear on exit would strip the outer task's
        // CURRENT_TASK + ACTIVE_USER_AS publication and break
        // its next syscall lookup. A kernel task has no address
        // space to publish, and leaves the outer one's in place. A
        // user task gets its own for the poll, as in
        // `run_until_empty`, and the root that was loaded before is
        // loaded again when `handoff` goes.
        let outer_task = current_task_slot().load(Ordering::Acquire);
        let outer_as = active_user_as_slot().lock().clone();
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut handoff = AddressSpaceHandoff::default();
        if user {
            let mm = slot.awake.mm.take();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            handoff.prepare(mm.as_ref(), cpu);
            let previous = core::mem::replace(&mut *active_user_as_slot().lock(), mm);
            // `outer_as` is another reference to it.
            drop(previous);
        }
        current_task_slot().store(slot.id.raw(), Ordering::Release);
        polled_this_round += 1;
        let poll_result = poll_with_domain(&mut slot, &mut ctx);
        let borrowed = budget_dispatch.is_some_and(|view| {
            clear_budget_window(cpu) || view.eligibility == BudgetEligibility::Borrowable
        });
        if user_budget.is_some() || slot.spec.cgroup.quota != 0 {
            clear_budget_window(cpu);
        }
        current_task_slot().store(outer_task, Ordering::Release);
        if user {
            // An `execve` may have changed the task's address space.
            let observed = active_user_as_slot().lock().take();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let observed = handoff.finish_poll(observed, cpu);
            slot.awake.mm.put(observed);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        drop(handoff);
        *active_user_as_slot().lock() = outer_as;
        let interrupt_elapsed = accounting::interrupt_cycles(cpu).saturating_sub(interrupt_start);
        let end = Instant::now();
        slot.awake.note_poll_end(end.as_cycles());
        if poll_result.is_ready() {
            task_trace::note_finished(cpu);
        }
        let elapsed = end
            .cycles_since(start)
            .saturating_sub(interrupt_elapsed)
            .saturating_sub(stackful::take_direct_foreign_cycles());
        if deadline::end_run(&slot, cpu, elapsed) {
            deadline::pull_tasks(cpu);
        }
        policy::account_task_runtime(cpu, slot.id, elapsed, slot.dispatch_reason);
        let burst_outcome = slot.account.charge(elapsed, &slot.spec.budget);
        // Weighted EEVDF: charge the cycles this dispatch ran to the
        // task's virtual runtime at its effective weight (nice scaled
        // by hierarchical cpu.weight; see VFLOOR / TaskSlot::vruntime).
        slot.charge_dispatch(elapsed);
        // A config write that landed mid-poll folds here, at the
        // slice-end charge boundary (the running-thread case). It comes
        // after the charge, as `reweight_entity` calls `update_curr`
        // first: the time was run at the old weight, and the lag that a
        // new weight scales is the one that includes it.
        refresh_slot_cgroup(&mut slot);
        // cpu.max: give back what the run left of its slice, or owe what it
        // ran beyond it.
        #[cfg(feature = "cgroup")]
        if let Some(slice) = quota_slice {
            slice.settle(elapsed, end.as_cycles());
        }
        let period_outcome = if budget_dispatch.is_some() {
            slot.account
                .charge_period(elapsed, &slot.spec.budget, borrowed)
        } else {
            crate::budget::ChargeOutcome::Continue
        };
        let outcome = if burst_outcome == crate::budget::ChargeOutcome::Continue {
            period_outcome
        } else {
            burst_outcome
        };
        // Apply any donor-side debit that `donate_to` staged
        // while this task was off-queue (currently polling).
        let pending = drain_donor_debit(slot.id);
        if pending > 0 {
            slot.account.add_debit(pending);
        }
        // Announce a QSBR quiescent state — UNLESS the task returned Pending
        // because it was involuntarily preempted (a preemption is an
        // arbitrary-PC context switch, not a quiescent point; its suspended
        // continuation may still hold raw RCU references). `take_preempted_return`
        // reads-and-clears the per-CPU flag `poll_to_yield` set at switch-back.
        // Nor inside a nested round (see `poll_one_round_nested`): the frame
        // that called the pump is not at a quiescent point. The preempted flag
        // is consumed either way.
        let preempted = stackful::take_preempted_return();
        if !preempted && !in_nested_round(cpu) {
            narf_rcu::report_quiescent();
        }
        match poll_result {
            Poll::Ready(()) => ready_this_round += 1,
            Poll::Pending => {
                // Stage-5 fair-share enforcement (§3.4).
                use crate::budget::ChargeOutcome;
                match outcome {
                    ChargeOutcome::Kill => {
                        notify_slot_reaped(slot.id);
                        continue;
                    }
                    ChargeOutcome::Demote => {
                        slot.set_class(cpu, SchedClass::Idle);
                    }
                    ChargeOutcome::Throttle => {
                        slot.awake.flag.store(false, Ordering::Release);
                    }
                    ChargeOutcome::Continue | ChargeOutcome::PeriodExhausted => {}
                }
                enqueue_after_poll(cpu, slot);
            }
        }
    }
    if seated {
        core_sched::release(cpu);
    }
    (ready_this_round, polled_this_round)
}

/// Accumulated idle ns for `cpu` since boot, iowait included and hard-IRQ
/// time excluded (0 for an out-of-range id). Every production halt —
/// `idle_wait`'s halt/pump slice and the idle halts in `run_until_empty`,
/// `run_forever`, `bridge_idle_wait` and `park_for_cpu_lifecycle` — is
/// bracketed by `cputime::idle_enter`/`idle_exit`, which is the source. The
/// adaptive halt-poll spin windows (bounded ~60µs, see run_until_empty) stay
/// system time: they are latency polling outside the halt bracket.
pub fn cpu_idle_ns(cpu: usize) -> u64 {
    let times = cputime::cpu_times(cpu);
    times.idle.saturating_add(times.iowait)
}

/// Per-CPU accumulated steal time (ns) — the real data behind
/// /proc/stat's per-cpu steal column on KVM guests. The host publishes
/// a *cumulative* stolen-ns counter per vCPU in the steal-time area
/// (`narf_memory::kvm_pv::steal_time_ns`); `PERCPU_STEAL_LAST_NS` holds
/// the last raw value folded into `PERCPU_STEAL_NS`.
///
/// Sampling is deliberately on-read (from [`cpu_steal_ns`], i.e. when
/// /proc/stat is generated) rather than per-tick like Linux's
/// `account_steal_time`: the KVM counter is cumulative, so no steal is
/// ever lost between samples — the sampling instant cannot change the
/// total, unlike idle time, which exists only as halt brackets and
/// must be folded at the halt. The only consumer is the stats path, so
/// a per-tick read of the versioned host struct would add preempt-path
/// work for no extra accuracy (and the scheduler's tick hook does not
/// even fire for idle CPUs, so it could never be the sole sampler).
static PERCPU_STEAL_NS: [core::sync::atomic::AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
#[cfg(target_arch = "x86_64")]
static PERCPU_STEAL_LAST_NS: [core::sync::atomic::AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Fold the steal accrued by `cpu` since the previous sample into
/// `PERCPU_STEAL_NS`. The `swap` on the last-sample slot claims the
/// interval (prev, now] for exactly one sampler even when several
/// CPUs generate stats concurrently; each interval is folded once.
fn sample_steal_ns(cpu: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        let (Some(last_slot), Some(acc_slot)) =
            (PERCPU_STEAL_LAST_NS.get(cpu), PERCPU_STEAL_NS.get(cpu))
        else {
            return;
        };
        if let Some(now) = narf_memory::kvm_pv::steal_time_ns(cpu) {
            let prev = last_slot.swap(now, Ordering::Relaxed);
            let delta = narf_memory::kvm_pv::steal_counter_delta(prev, now);
            if delta != 0 {
                acc_slot.fetch_add(delta, Ordering::Relaxed);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // aarch64 has no PV stolen-time reader yet (ARM DEN0057A
        // PV_TIME_ST is a follow-up); steal stays 0 there, as before.
        let _ = cpu;
    }
}

/// Accumulated steal ns for `cpu` since boot (0 for an out-of-range id,
/// and always 0 off KVM guests — bare metal, TCG, other hypervisors —
/// where no steal counter exists). Sampling on read; see
/// `PERCPU_STEAL_NS` for why that loses nothing.
pub fn cpu_steal_ns(cpu: usize) -> u64 {
    sample_steal_ns(cpu);
    PERCPU_STEAL_NS
        .get(cpu)
        .map(|a| a.load(Ordering::Relaxed))
        .unwrap_or(0)
}

/// Idle the current CPU until there may be new work, honouring the
/// reliability of the clock-event tick.
///
/// On a dependable tick (TSC-deadline self-rearming one-shot) we HLT and
/// trust the periodic IRQ — or any device IRQ — to wake us; `next_deadline`
/// lets us skip the halt when a wheel deadline has already passed.
///
/// On the uncalibrated InitialCount periodic fallback (CPUID reports no
/// TSC-deadline, e.g. QEMU `qemu64` under TCG) a tick can be dropped or
/// arrive late. Halting there risks stranding a CPU past a parked sleeper's
/// deadline and — worse — stops the sleep-pumps from re-running, so a parked
/// interval-timer owner's SIGALRM never fires (it's the pump, not the wheel,
/// that raises it; see `frame`'s timer trap). We instead busy-wait a short
/// bounded slice so the executor loop re-evaluates and re-pumps promptly,
/// independent of IRQ delivery. Costs 100% CPU while idle on such hosts —
/// the price of an undependable tick, paid only where TSC-deadline is
/// unavailable. `narf_time::set_tick_reliable` publishes which case we're in.
fn idle_wait(next_deadline: Option<u64>) {
    let idle = cputime::idle_enter();
    idle_wait_inner(next_deadline);
    cputime::idle_exit(idle);
}

/// The `block_on` bridge's halt: `idle_wait(None)` made race-free the way
/// the executor's idle commit is.
///
/// Three wakes used to be lost here, each costing the bridged future a wait
/// until this CPU's next unrelated interrupt (on a tickless CPU, the next
/// armed timer):
///
/// 1. Same-CPU IRQ-before-HLT: the awake check and the `hlt` ran with IRQs
///    enabled, so a device interrupt that completed the future's wait in
///    between was serviced, then the CPU halted anyway (the executor's
///    "BUG FIX (intermittent permanent SMP wedge)" race, in a second
///    place). An NVMe completion lands right after the poll that posted
///    it — inside that window often enough to stall whole boot mounts.
/// 2. Cross-CPU wake without a kick: `resched_remote` sends its IPI only
///    to a CPU published as halted, and the bridge published nothing, so a
///    wake from another CPU's interrupt or task set the awake flag and
///    left this CPU in `hlt`.
/// 3. Same-CPU timer softirq: a timer interrupt after the last
///    `bridge_pump` leaves the due timers whose waker is not hard-IRQ safe
///    to the softirq, which only the bridge's own next round runs.
///
/// Linux parity: a task blocked in `wait_for_completion` lets its CPU
/// idle through the scheduler, whose idle entry is `sti;hlt` after
/// `need_resched()` under `local_irq_disable()` and whose
/// `TIF_POLLING_NRFLAG` / `set_nr_and_not_polling` handshake makes
/// `try_to_wake_up` IPI an idle CPU. Here: IRQs masked, `CPU_HALTED` (and
/// [`BRIDGE_HALTED`], for placement) published, SeqCst fence, re-check of
/// the awake flag and the `NEED_RESCHED` request (consumed, as the
/// executor's commit consumes it), then `idle_halt_then_disable`
/// (`sti;hlt;cli`) so an IPI or device IRQ that raced into the window is
/// taken by the halt itself. The waker's side is `resched_remote`,
/// unchanged: flag, fence, load `CPU_HALTED` → IPI.
///
/// Off a reliable tick, or with IRQs already masked, the old bounded spin
/// stays (nothing to race against: no `hlt`).
// Out of line: `block_on_inner` is a generic `#[inline]` and inlines into
// every caller's frame; the halt path is cold and must not add to those
// frames (the kernel stack-frame budget caught it in six drivers).
#[inline(never)]
fn bridge_idle_wait(awake: &WakeCell) {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= BRIDGE_HALTED.len() || !narf_time::tick_reliable() || !narf_arch::interrupts_enabled()
    {
        idle_wait(None);
        return;
    }
    let idle = cputime::idle_enter();
    // SAFETY: re-enabled below on every path; masking IRQs across the
    // check and the halt is what closes race 1.
    unsafe {
        narf_arch::disable_interrupts();
    }
    // Placement flag first, so no waker ever observes "halted executor"
    // without "in a bridge" for this CPU.
    BRIDGE_HALTED[cpu].store(true, Ordering::SeqCst);
    CPU_HALTED[cpu].store(true, Ordering::SeqCst);
    core::sync::atomic::fence(Ordering::SeqCst);
    let woke = awake.flag.load(Ordering::SeqCst)
        || NEED_RESCHED[cpu].swap(false, Ordering::SeqCst)
        // A timer interrupt since the loop's last `bridge_pump` raised a
        // timer softirq. A due soft hrtimer is then no longer the
        // clockevent's next event, so with the tick stopped nothing would
        // end the halt (the timer wheel would end it a jiffy late); the
        // caller's next `bridge_pump` runs it (Linux runs it at `irq_exit`,
        // and `can_stop_idle_tick` refuses to idle over one).
        || narf_time::softirq_pending_local();
    if !woke {
        // SAFETY: IRQs are masked (above) and the final check passed;
        // returns with IRQs masked.
        unsafe {
            narf_arch::idle_halt_then_disable();
        }
    }
    CPU_HALTED[cpu].store(false, Ordering::SeqCst);
    BRIDGE_HALTED[cpu].store(false, Ordering::SeqCst);
    // SAFETY: restores the enabled state this function was entered with.
    unsafe {
        narf_arch::enable_interrupts();
    }
    cputime::idle_exit(idle);
}

#[inline]
fn idle_wait_inner(next_deadline: Option<u64>) {
    if narf_time::tick_reliable() {
        if let Some(deadline) = next_deadline {
            if narf_time::now_cycles() >= deadline {
                return;
            }
        }
        narf_arch::halt_until_irq();
        return;
    }
    // ~1 ms re-pump cadence: fast enough that interval timers / short
    // sleeps fire on time, slow enough not to pin the loop body tighter
    // than necessary. Capped at the deadline so we never overshoot a wake.
    const IDLE_POLL_SLICE_NS: u64 = 1_000_000;
    let mut slice = narf_time::ns_to_cycles(IDLE_POLL_SLICE_NS);
    if let Some(deadline) = next_deadline {
        let now = narf_time::now_cycles();
        if now >= deadline {
            return;
        }
        slice = slice.min(deadline - now);
    }
    narf_time::busy_wait_cycles(slice);
}

/// Mark a between-polls CPU inactive before the scheduler's internal
/// parked-queue halt.
///
/// `run_until_empty` may retain sleeping slots in its local queue and wait
/// here indefinitely, so it does not necessarily return to `run_forever`'s
/// outer `report_idle` call. Leaving the last active QSBR timestamp published
/// while halted makes the RCU watchdog diagnose an idle CPU as stalled.
#[inline]
fn report_parked_queue_idle() {
    narf_rcu::report_idle();
}

/// Whether an idle CPU may stop its tick: the governor allows it, and no object
/// the CPU retired waits for a grace period (Linux `tick_nohz_next_event`, which
/// asks `rcu_needs_cpu`). Each tick ends the halt, and the executor then opens
/// the epoch such objects need, reports, and hands on what is ready.
#[inline]
fn may_stop_tick(governor_allows: bool) -> bool {
    governor_allows && !narf_rcu::needs_cpu()
}

/// Scoped executor address-space handoff, mirroring Linux `active_mm` and
/// lazy TLB (`context_switch` -> `enter_lazy_tlb` and `switch_mm_irqs_off`,
/// `kernel/sched/core.c` and `arch/x86/mm/tlb.c`; `cpu_tlbstate.loaded_mm`).
///
/// `active` is the user address space whose root this CPU has loaded. It
/// stays loaded after the task that used it stops running: across the end of
/// a queue round, the executor's maintenance and idle. The next user task of
/// the same `Arc<AddressSpace>` then runs without a register access, and one
/// of a different address space switches directly to its root, so a block
/// between two threads of one process costs no root load and a block between
/// two processes costs one.
///
/// The root is given up, and the executor's incoming root restored, when a
/// kernel task is dispatched, when the held address space has lost its last
/// user (see [`Self::retain_lazy`]), and when the executor returns to its
/// caller. Kernel tasks therefore always run on the executor's root; only the
/// executor's own code and interrupt handlers run on a borrowed user root,
/// as system calls already do.
///
/// While the root is held the CPU reads as running it to
/// `narf_memory::tlb_shootdown` (`CURRENT_ROOT`), so every invalidation of
/// that address space still reaches this CPU: by IPI, or, while the CPU is
/// marked idle and no page-table page is being freed, as a flush owed before
/// its next dispatch (`mark_busy`). `active` keeps the installed page tables
/// alive until after hardware has stopped referencing them, and `Drop` is the
/// backstop for every normal early-return path.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Debug, Default)]
struct AddressSpaceHandoff {
    incoming_root: Option<IncomingRoot>,
    active: Option<Arc<AddressSpace>>,
}

/// Root loads this CPU's scheduler paths performed, for the tests that count
/// them per block.
#[cfg(any(test, feature = "kernel-test"))]
static ROOT_LOADS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn note_root_load() {
    #[cfg(any(test, feature = "kernel-test"))]
    ROOT_LOADS[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
        .fetch_add(1, Ordering::Relaxed);
}

#[doc(hidden)]
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn root_load_count(cpu: usize) -> u64 {
    ROOT_LOADS[cpu.min(narf_lib::percpu::MAX_CPUS - 1)].load(Ordering::Acquire)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl AddressSpaceHandoff {
    fn prepare(&mut self, next: Option<&Arc<AddressSpace>>, cpu: usize) {
        if self
            .active
            .as_ref()
            .zip(next)
            .is_some_and(|(current, next)| Arc::ptr_eq(current, next))
        {
            return;
        }

        let Some(next) = next else {
            self.restore(cpu);
            return;
        };

        if self.active.is_none() {
            // Preserve the complete architecture root, including PCID/ASID,
            // once for the exact restore at the end of this handoff scope.
            // SAFETY: scheduler execution is CPL0/EL1.
            self.incoming_root = Some(unsafe { save_active_address_space_root() });
        }

        if next.activate().is_ok() {
            note_root_load();
            // Replace only after activate completes, keeping the previous page
            // tables alive for the entire direct hardware-root transition.
            let previous = self.active.replace(Arc::clone(next));
            drop(previous);
        } else if self.active.is_none() {
            // A rejected first activation did not change hardware state.
            self.incoming_root = None;
        } else {
            // A rejected target must not leave the prior user root live after
            // the core has decided to dispatch a different address space.
            self.restore(cpu);
        }
    }

    fn restore(&mut self, cpu: usize) {
        let Some(active) = self.active.take() else {
            self.incoming_root = None;
            return;
        };
        let Some(incoming) = self.incoming_root.take() else {
            debug_assert!(false, "active handoff missing incoming root");
            // Keep the active root alive: dropping it while hardware still
            // references it would be worse than retaining it on this bug path.
            core::mem::forget(active);
            return;
        };
        // SAFETY: `incoming` was read from this CPU immediately before the
        // first user root was installed, and it is the root of the context
        // that entered this executor, which outlives the executor's scope.
        // `active` keeps the old root alive until this exact restore
        // completes.
        unsafe { restore_active_address_space_root(incoming, cpu) };
        note_root_load();
        drop(active);
    }

    /// End of a queue round: keep the loaded user root for the next task
    /// (Linux `enter_lazy_tlb`), unless nothing can run through it again.
    ///
    /// An address space with no user left (`mm_users` zero) has been or is
    /// being torn down by `exit_mmap`. Holding its root would only pin the
    /// root page and its context tag, so the CPU lets go at the first round
    /// end that sees it. The teardown's own invalidation interrupts every
    /// CPU that holds the root, idle or not, which brings an idle holder
    /// back here.
    fn retain_lazy(&mut self, cpu: usize) {
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.scheduler_user_tasks() == 0)
        {
            self.restore(cpu);
        }
    }

    /// Reconcile the address space published by the poll body with the root
    /// this handoff installed before the poll.
    ///
    /// `execve` may replace and activate the current task's address space from
    /// inside a stackful continuation. In that case `observed` owns the new
    /// live root while `self.active` still names the pre-exec root. Restore the
    /// executor root before either owner is dropped so a same-MM successor can
    /// never mistake the stale bookkeeping for the hardware state.
    fn finish_poll(
        &mut self,
        observed: Option<Arc<AddressSpace>>,
        cpu: usize,
    ) -> Option<Arc<AddressSpace>> {
        let unchanged = match (self.active.as_ref(), observed.as_ref()) {
            (Some(active), Some(observed)) => Arc::ptr_eq(active, observed),
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            self.restore(cpu);
        }
        observed
    }
}

/// The complete CR3 value.
#[cfg(target_arch = "x86_64")]
type IncomingRoot = u64;
/// The complete TTBR0_EL1 value, with what tells whether its ASID still belongs to
/// it by the time it is restored.
#[cfg(target_arch = "aarch64")]
type IncomingRoot = narf_memory::aarch64::context::SavedRoot;

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn read_active_address_space_root() -> u64 {
    // SAFETY: forwarded CPL0 contract.
    unsafe { narf_arch::x86_64::cr::read_cr3() }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn save_active_address_space_root() -> IncomingRoot {
    // SAFETY: forwarded CPL0 contract.
    unsafe { read_active_address_space_root() }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn restore_active_address_space_root(root: u64, cpu: usize) {
    // Preserve the incoming nonzero PCID just as Linux's switch_mm_irqs_off()
    // does when its generation is current. Process-residency bits remain set:
    // with NOFLUSH they describe conservative TLB history, not only the
    // context executing at this instant.
    // A nonzero process tag is allocated only after the all-online-CPU PCIDE
    // gate closes, so the tag itself is the hot-path capability proof.
    let value = if root & 0xFFF != 0 {
        root | (1u64 << 63)
    } else {
        root
    };
    // Load it through the shootdown residency protocol, as
    // `AddressSpace::activate` does, so this CPU stops reading as running the
    // user root it leaves (Linux `cpu_tlbstate.loaded_mm`): a later flush of
    // that address space charges this CPU a deferred flush instead of an IPI,
    // and a debt owed by the restored root's bucket is paid before the write.
    let tag = (root & 0xFFF) as u16;
    let base = root & 0x000F_FFFF_FFFF_F000;
    let cpu = cpu as u32;
    narf_lib::sync::without_interrupts(|| {
        if narf_memory::tlb_shootdown::begin_context_load(cpu, tag, base) {
            // SAFETY: CPL0; dropping every non-global entry is always a
            // correct (over-)invalidation.
            unsafe { narf_memory::x86_64::paging::flush_nonglobal_all_pcids_local() };
        }
        // SAFETY: `root` is the complete CR3 value captured on this CPU.
        unsafe { narf_arch::x86_64::cr::write_cr3(value) };
        narf_memory::tlb_shootdown::finish_context_load(cpu, tag, base);
    });
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn read_active_address_space_root() -> u64 {
    // SAFETY: forwarded EL1 contract.
    unsafe { narf_arch::aarch64::sysreg::read_ttbr0_el1() }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn save_active_address_space_root() -> IncomingRoot {
    // SAFETY: forwarded EL1 contract.
    unsafe { narf_memory::aarch64::context::save() }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn restore_active_address_space_root(root: IncomingRoot, _cpu: usize) {
    // SAFETY: `root` was saved on this CPU, and the retained Arc keeps the
    // outgoing root live until after this restore.
    unsafe { narf_memory::aarch64::context::restore(root) };
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Drop for AddressSpaceHandoff {
    fn drop(&mut self) {
        let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
        self.restore(cpu);
    }
}

/// Gives up the CPU's seat in its core (`core_sched`) when the executor returns
/// to its caller.
struct CoreSeat(usize);

impl Drop for CoreSeat {
    fn drop(&mut self) {
        core_sched::release(self.0);
    }
}

pub fn run_until_empty() {
    let cpu = narf_lib::percpu::current_cpu();
    let cpu = if cpu < narf_lib::percpu::MAX_CPUS {
        cpu
    } else {
        0
    };
    let _executor = ExecutorScope::enter(cpu);
    #[cfg(target_arch = "x86_64")]
    let _fpu_trap_scope = stackful::executor_fpu_trap_guard();

    // Forced-pump fallback: when a runnable slot lets us skip the per-round
    // sleep_pumps on the wake→repoll fast path (below), a *perpetual*
    // self-waker would otherwise starve the pumps forever. Bound that by
    // forcing a pump if one hasn't run in ~1 ms of wall time regardless of
    // how busy the queue stays. Normal request/response idles between rounds,
    // so the all-parked branch pumps every cycle and this never trips.
    let pump_interval_cycles = narf_time::ns_to_cycles(1_000_000); // ~1 ms
    let mut last_pump_cycles = narf_time::now_cycles();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let mut address_space_handoff = AddressSpaceHandoff::default();
    let _core_seat = CoreSeat(cpu);

    loop {
        // One owner-CPU store: this CPU's executor is still passing through
        // its scheduling loop.
        note_sched_pass(cpu);
        // Logical hot-unplug publishes Draining before inspecting/migrating
        // the queue. Stop dispatching new slots so the control CPU observes a
        // stable quiescent queue; an already-running slot makes the operation
        // return Busy and restores Active.
        if policy::cpu_state(CpuId(cpu as u32)) == CpuState::Draining {
            return;
        }
        // Per-round drain of IRQ-deferred wakers. Must run every
        // round (not gated on ready_this_round == 0), because a
        // perpetually self-waking task (supervisor with
        // YieldTimeout) keeps ready > 0 and would otherwise
        // starve deferred wakes forever.
        let _ = narf_lib::deferred_wake::drain_and_wake();
        // Fold any cross-core wakes (Linux `sched_ttwu_pending`) into READY
        // before snapshotting the round so a task a remote CPU pushed onto our
        // wake list dispatches THIS round rather than waiting for the next one.
        drain_wake_list(cpu);
        // Perform a load-balance migration a policy requested from `on_tick`
        // (Linux `run_rebalance_domains`). One relaxed load per round when idle;
        // dequeues + moves the named slot only when a request is pending.
        if MIGRATE_PENDING[cpu].load(Ordering::Relaxed) {
            run_pending_migration(cpu);
        }
        // An active-balance push whose task was not the slot requeued after
        // the preemption. One relaxed load of this CPU's own line otherwise.
        if ACTIVE_BALANCE[cpu].push_cpu.load(Ordering::Relaxed) != 0 {
            run_pending_active_push(cpu);
        }
        // An RT pull a wake or the balance tick asked this CPU to make:
        // one relaxed load of this CPU's own line when none is pending.
        if RT_PULL_PENDING[cpu].load(Ordering::Relaxed) != 0 {
            run_pending_rt_pull(cpu);
        }
        // Bound this round's number of polls by its initial queue length.
        // Pending wakes are activated before each selection, so policy may
        // choose newly-ready work within that bound; the remainder waits for
        // the next round.
        let round_len = {
            let q = READY[cpu].lock();
            q.as_ref()
                .expect("scheduler::run_until_empty before init")
                .len()
        };
        // A new dispatch round begins: wakes counted before this point are
        // about to be serviced, so they no longer constitute backlog for the
        // wake-time placement gate (see WAKE_PRESSURE).
        WAKE_PRESSURE[cpu].store(0, Ordering::Release);
        // Core scheduling: the cookie to pick by after the core refused a task,
        // and whether no task has it, which leaves this CPU forced idle.
        let mut matching: Option<u64> = None;
        let mut held_back = false;

        for _ in 0..round_len {
            if wake_list_pending(cpu) {
                drain_wake_list(cpu);
            }
            // The pluggable policy sees only a read-only candidate view and
            // returns an opaque handle. Policy publication is CPU-local on
            // this hot path; the core validates and removes the selected slot.
            let cpu_id = crate::affinity::CpuId(cpu as u32);
            let Some((_handle, mut slot)) = policy::with_scheduler(cpu_id, |scheduler| {
                let mut q = READY[cpu].lock();
                let dq = q.as_mut().unwrap();
                if core_sched::enabled() {
                    if let Some(cookie) = matching.take() {
                        return core_sched::pick_matching(scheduler, cpu_id, dq, cookie);
                    }
                    core_sched::mark_candidates(cpu, dq);
                }
                policy::pick_next_slot(scheduler, cpu_id, dq)
            }) else {
                break;
            };

            refresh_slot_affinity(&mut slot);
            refresh_slot_cgroup(&mut slot);
            if !slot.spec.affinity.allowed.contains(CpuId(cpu as u32)) {
                enqueue_after_poll(cpu, slot);
                continue;
            }

            // Settle any pending donation claim before deciding to
            // drop. A revoked donation cap rolls back both sides;
            // the donee still polls (donation never happened
            // semantics).
            settle_donation(&mut slot);

            // Budget cap check — a revoked Cap<CpuBudget, Spend>
            // drops the task O(1). No cap attached → skip the check.
            if !user_policy::authority_live(&slot) {
                // The native and delegated RT grants are both revocable.
                // Preserve observers/registry cleanup on abnormal exit.
                notify_slot_reaped(slot.id);
                continue;
            }

            if user_policy::budget_view(&slot, narf_time::now_cycles()).eligibility
                == BudgetEligibility::Throttled
            {
                enqueue_after_poll(cpu, slot);
                continue;
            }

            // Core scheduling (Linux `pick_next_task`): the siblings may run a
            // task only together with others of its cookie. One relaxed load
            // while no task has a cookie.
            // The flag is read once for all of this: a slot that a wake reaches
            // after the core was not asked waits for the next round.
            let awake = slot.awake.flag.load(Ordering::Acquire);
            if awake && core_sched::enabled() {
                // The task competes with the runtime it would be dispatched with.
                slot.settle_for_dispatch(cpu);
                if let Err(cookie) = core_sched::start(cpu, &slot, true) {
                    matching = core_refused(cpu, slot, cookie);
                    if matching.is_none() {
                        held_back = true;
                        break;
                    }
                    continue;
                }
            }

            // Skip if no waker has fired since the last poll. The slot
            // stays in the queue, waiting for an external signal.
            if !awake || !slot.awake.flag.swap(false, Ordering::Acquire) {
                enqueue_after_poll(cpu, slot);
                continue;
            }
            slot.awake.blocking_wake.store(false, Ordering::Release);
            slot.awake.at_user.store(false, Ordering::Release);
            // Instrument: measure this wake→run gap + whether a HLT intervened.
            wake_race_dispatch(&slot.awake, cpu);
            // This is the first point at which idle has become execution:
            // merely receiving an IRQ or running maintenance does not make a
            // CPU active from a scheduling-policy perspective.
            notify_cpu_active(cpu);
            // Running on this CPU now — aim future wakes' reschedule IPI
            // here (the slot may have been work-stolen since enqueue).
            slot.awake.cpu.store(cpu as u32, Ordering::Relaxed);
            // Advance this CPU's EEVDF virtual-time floor to the dispatched
            // task's vruntime (monotone), then publish its scheduling snapshot
            // for a later wake-preemption check. See VFLOOR / CURRENT_SCHED.
            slot.settle_for_dispatch(cpu);
            slot.fold_direct_runtime();
            slot.advance_vfloor(cpu);
            boost::note_dispatch(cpu, &slot);
            publish_current_sched(cpu, &slot);
            deadline::push_waiting(cpu, &slot);

            // Linux-style `active_mm` handoff: a task of the address space
            // this CPU already has loaded, whether from the previous dispatch
            // or held lazily since an earlier round, keeps the root; a
            // different user MM switches directly; and a kernel task restores
            // the executor root before its poll. The guard retains every
            // installed root through the hardware transition.
            //
            // The task's reference leaves its wake cell here for the whole
            // run; what the run ends on goes back below.
            let mm = slot.awake.mm.take();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            address_space_handoff.prepare(mm.as_ref(), cpu);

            let waker = make_waker(slot.awake.clone());
            let mut ctx = Context::from_waker(&waker);
            let start = Instant::now();
            let interrupt_start = accounting::interrupt_cycles(cpu);
            let budget_dispatch = slot.spec.budget.period.map(|_| {
                let view = slot.account.prepare(start.as_cycles(), &slot.spec.budget);
                publish_budget_window(cpu, start.as_cycles(), view, &slot.spec.budget);
                view
            });
            let user_budget = deadline::begin_run(&slot, cpu, start.as_cycles());
            if let Some(view) = user_budget {
                publish_user_rt_window(cpu, start.as_cycles(), view);
            }
            // cpu.max: take a slice from every quota group above the task, and
            // arm the same hard window at its end, so that a running member
            // comes back for the next one or is throttled.
            #[cfg(feature = "cgroup")]
            let quota_slice = crate::cgroup::take_quota_slice(&slot, start.as_cycles());
            #[cfg(feature = "cgroup")]
            if let Some(slice) = &quota_slice {
                publish_user_rt_window(cpu, start.as_cycles(), slice.view());
                if slice.is_empty() {
                    stackful::stop_at_user(&slot.awake);
                }
            }
            // Publish this slot's id + AS as the currently-polling
            // task so syscall handlers + introspection can identify
            // the caller and resolve its mappings. Cleared after the
            // poll so async code that defers via `.await` doesn't
            // leak identity across yield points (the next round's
            // task will re-publish). The AS publication makes
            // `current_address_space()` work during the poll body —
            // by the time we'd otherwise look the slot up via
            // `address_space_of(id)` it's already been popped from
            // the queue and thus invisible to that scan.
            current_task_slot().store(slot.id.raw(), Ordering::Release);
            {
                let mut active = active_user_as_slot().lock();
                debug_assert!(
                    active.is_none(),
                    "top-level executor entered a poll with an active AS publication"
                );
                // Move, rather than clone, the task's Arc into the active
                // publication. The slot is exclusively owned by this executor
                // frame until poll returns, and the Arc is moved back below.
                // This retains the page tables for concurrent introspection
                // without two refcount operations per dispatch.
                *active = mm;
            }
            // `affine_move_task` under the rq lock: a mask that changed since the
            // look above found this task in no queue and on no CPU. Either that
            // change sees the task named here, or this sees the change. The same
            // for a new `cpu.max`.
            core::sync::atomic::fence(Ordering::SeqCst);
            if slot.affinity_generation
                != TASK_AFFINITY_GENERATION[task_affinity_shard(slot.id)].load(Ordering::Acquire)
            {
                user_policy::request_resched(cpu);
            }
            #[cfg(feature = "cgroup")]
            if crate::cgroup::config_moved_on(&slot) {
                user_policy::request_resched(cpu);
            }
            let poll_result = poll_with_domain(&mut slot, &mut ctx);
            // The polled task returned to the executor: a scheduling point.
            note_sched_pass(cpu);
            let borrowed = budget_dispatch.is_some_and(|view| {
                clear_budget_window(cpu) || view.eligibility == BudgetEligibility::Borrowable
            });
            if user_budget.is_some() || slot.spec.cgroup.quota != 0 {
                clear_budget_window(cpu);
            }
            current_task_slot().store(0, Ordering::Release);
            // Keep the poll body's final AS alive while reconciling it with
            // the root installed by the outer handoff. An inline execve may
            // have activated a replacement root and updated ACTIVE_USER_AS;
            // clearing that Arc before restoring hardware would free live
            // page tables, while ignoring it could make an old-MM successor
            // incorrectly skip its required activation.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                let observed = active_user_as_slot().lock().take();
                slot.awake
                    .mm
                    .put(address_space_handoff.finish_poll(observed, cpu));
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                slot.awake.mm.put(active_user_as_slot().lock().take());
            }
            let interrupt_elapsed =
                accounting::interrupt_cycles(cpu).saturating_sub(interrupt_start);
            let end = Instant::now();
            slot.awake.note_poll_end(end.as_cycles());
            if poll_result.is_ready() {
                task_trace::note_finished(cpu);
            }
            let elapsed = end
                .cycles_since(start)
                .saturating_sub(interrupt_elapsed)
                .saturating_sub(stackful::take_direct_foreign_cycles());
            if deadline::end_run(&slot, cpu, elapsed) {
                deadline::pull_tasks(cpu);
            }
            policy::account_task_runtime(cpu, slot.id, elapsed, slot.dispatch_reason);
            let burst_outcome = slot.account.charge(elapsed, &slot.spec.budget);
            // Weighted EEVDF: charge the cycles this dispatch ran to the
            // task's virtual runtime at its effective weight (nice scaled
            // by hierarchical cpu.weight; see VFLOOR / TaskSlot::vruntime).
            slot.charge_dispatch(elapsed);
            // A config write that landed mid-poll folds here, at the
            // slice-end charge boundary (the running-thread case). It comes
            // after the charge, as `reweight_entity` calls `update_curr`
            // first: the time was run at the old weight, and the lag that a
            // new weight scales is the one that includes it.
            refresh_slot_cgroup(&mut slot);
            core_sched::charge(cpu, &slot);
            // cpu.max: give back what the run left of its slice, or owe what it
            // ran beyond it.
            #[cfg(feature = "cgroup")]
            if let Some(slice) = quota_slice {
                slice.settle(elapsed, end.as_cycles());
            }
            let period_outcome = if budget_dispatch.is_some() {
                slot.account
                    .charge_period(elapsed, &slot.spec.budget, borrowed)
            } else {
                crate::budget::ChargeOutcome::Continue
            };
            let outcome = if burst_outcome == crate::budget::ChargeOutcome::Continue {
                period_outcome
            } else {
                burst_outcome
            };

            // Apply any donor-side debit that `donate_to` staged
            // while this task was off-queue (currently polling).
            let pending = drain_donor_debit(slot.id);
            if pending > 0 {
                slot.account.add_debit(pending);
            }

            // Announce a QSBR quiescent state: the task has yielded
            // back to the executor and holds no RCU read-guards across
            // the poll boundary (per rcu/ §3.7, read-guards may not
            // span awaits). Every cooperative poll return is therefore
            // a grace-period tick for this CPU — but a task that
            // returned Pending because it was involuntarily PREEMPTED
            // is NOT at a quiescent point (its suspended continuation,
            // saved in task.ctx and re-polled later, may still hold raw
            // RCU references that never went through pin()). Suppress
            // the announcement on a preemption return.
            if !stackful::take_preempted_return() {
                narf_rcu::report_quiescent();
            }

            match poll_result {
                Poll::Ready(()) => {}
                Poll::Pending => {
                    // Stage-5 fair-share enforcement (§3.4): act on
                    // the `BudgetAccount::charge` outcome before
                    // re-enqueue.
                    use crate::budget::ChargeOutcome;
                    match outcome {
                        ChargeOutcome::Kill => {
                            // Drop the slot. `overruns` already
                            // ticked; no refund. Abnormal drop — run
                            // the task-lifetime exit teardown.
                            notify_slot_reaped(slot.id);
                            continue;
                        }
                        ChargeOutcome::Demote => {
                            // Hot cutover: mutate the slot's class
                            // to Idle so it only polls when no
                            // Default/Interactive/Realtime peer is runnable.
                            slot.set_class(cpu, SchedClass::Idle);
                        }
                        ChargeOutcome::Throttle => {
                            // Clear awake so the next round skips
                            // this slot; only an external wake
                            // (timer, IRQ, peer-wake) revives it.
                            slot.awake.flag.store(false, Ordering::Release);
                            enqueue_after_poll(cpu, slot);
                            continue;
                        }
                        ChargeOutcome::Continue | ChargeOutcome::PeriodExhausted => {}
                    }
                    // A self-wake during the poll (`yield_now`, the
                    // SleepUntil busy-poll fallback) leaves `slot.awake`
                    // set; the pre-halt runnable scan below sees it and
                    // re-polls, so a self-waking future keeps making
                    // progress (and an idle CPU still halts once nothing
                    // is awake) without a separate progress counter.
                    enqueue_after_poll(cpu, slot);
                }
            }
        }

        // The last user root stays loaded across RCU maintenance, stealing,
        // the sleep pumps and idle, so that the next task of that address
        // space, or of another one, pays at most one root load. None of this
        // code touches user addresses, and it is the code that already runs
        // on a user root inside a system call or an interrupt. The root is
        // dropped for a kernel task, for an address space with no user left,
        // and on return to the caller.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        address_space_handoff.retain_lazy(cpu);

        // RCU maintenance: if this CPU holds deferred reclamations (e.g. a
        // retired `Box<KernelTask>` from a completed slot's drop), publish
        // the next grace-period epoch so the per-CPU quiescent reports above
        // can actually release them. Near-free when nothing is pending.
        narf_rcu::advance_epoch_if_pending();

        // Slab maintenance: if a churny workload has parked more free frames in
        // a size class than its watermark allows, return the empties to the
        // buddy here — a sleepable, lock-free point (same place RCU frees
        // retired memory). The dealloc path only sets a flag; the buddy release
        // must not run there. Near-free (one relaxed load) when nothing is
        // flagged. Keeps the slab from hoarding enough to starve the buddy.
        narf_memory::slab::drain_over_watermark();

        // A task polled this round may just have woken a parked peer. Activate
        // it at this executor boundary before classifying this CPU as idle or
        // trying to steal elsewhere. Deferring this drain to the next round
        // would run idle maintenance and balancing with local runnable work
        // already pending, unlike the former resident READY wake-bit check.
        if wake_list_pending(cpu) {
            drain_wake_list(cpu);
        }

        // Local queue done for this round. If empty, try to steal one
        // task from another CPU's queue; if that fails, we have
        // nothing to do — return so the caller decides whether to
        // park (worker APs via `run_forever`) or proceed (BSP-side
        // test callers).
        let now = narf_time::now_cycles();
        let (ready_empty, local_dispatchable) = {
            let q = READY[cpu].lock();
            q.as_ref()
                .map(|d| {
                    (
                        d.is_empty(),
                        d.iter().any(|slot| slot_can_start(cpu, slot, now)),
                    )
                })
                .unwrap_or((true, false))
        };
        // Sleeping residents still require timer-wheel and sleep-pump service
        // below. Returning to run_forever's truly-empty halt would bypass that
        // maintenance and could strand a deadline with no runnable slot.
        // Idle workqueue workers waiting for work are not residents with
        // work to do: a CPU parking only those is empty (they are woken by a
        // queueing, which re-enters the executor like any wake).
        let local_empty = ready_empty
            && PARKED[cpu]
                .lock()
                .as_ref()
                .is_none_or(|parked| parked.busy_len() == 0);
        if !local_dispatchable {
            deadline::nothing_runs(cpu);
            if !held_back {
                core_sched::release(cpu);
            }
            if try_steal_one(cpu) {
                continue;
            }
            if local_empty {
                notify_cpu_idle(cpu);
                return;
            }
        }

        // Drain any wakers that IRQ handlers stashed for deferred
        // execution — EVERY round, not just when all tasks parked.
        // The IRQ paths (dispatch::on_irq's vector-waker chain,
        // timer_pump's pump_irq → wheel wakers) can't call
        // `Waker::wake()` directly — the drop of the inner Arc can hit
        // a Sleepable slab dealloc, which the allocator's IRQ-context
        // check refuses. They push to the per-CPU deferred queue; we
        // drain + wake here, in non-IRQ context. This is the
        // load-bearing wake path for everything that depends on IRQ
        // delivery (virtio-net RX completions, xHCI completions,
        // keyboard IRQ1, HPET-driven wheel wakes).
        //
        // This MUST run every round, not only in the `ready==0`
        // branch below: a perpetually self-waking task (the FB cursor
        // pump, the diagnostic heartbeat, any `yield_now` busy-poll)
        // keeps `ready_this_round > 0` forever, so gating the drain on
        // the all-parked branch starves it. The deferred queue is a
        // bounded 64-slot stash that silently drops on overflow; left
        // undrained it fills over a few dozen IRQs and then drops
        // load-bearing wakes permanently (the "next tick re-fires"
        // recovery the queue assumes ALSO can't be queued once full).
        // That manifested as an off-box TCP stream wedging mid-flight
        // after ~25-34 round-trips: the parked virtio-net RX pump's
        // completion wake was dropped and never re-delivered, so
        // inbound frames piled up unprocessed while the host
        // retransmitted into silence. Draining unconditionally is
        // cheap when the queue is empty (one lock + scan) and bounds
        // wake latency to a single poll-round.
        //
        // Tick the sleep pumps EVERY round for the same reason — NOT only
        // in the `ready_this_round == 0` branch below. The pumps raise the
        // POSIX interval-timer SIGALRM for a parked task, drain serial
        // input to a blocked console reader, and step kernel async work.
        // Gating them on the all-parked branch lets a perpetually
        // self-waking peer (FB cursor pump, diagnostic heartbeat) keep
        // `ready_this_round > 0` forever and starve them — which manifested
        // as `itimer_smoke` hanging (the alarm never fires) once the
        // infinite park stopped busy-spinning the pumps itself. Their wakes
        // land in the deferred queue / signal wakers and are picked up by
        // the drain immediately below.
        // Halt iff NO task is runnable — Linux idles a CPU exactly when
        // nr_running == 0. Scan the ready queue for any slot whose `awake`
        // flag is set: a wake that landed after the slot was polled this
        // round (the virtio-net RX pump making a socket readable and waking
        // the epoll-parked redis task; a driver completion; a self-wake).
        // Any such slot is runnable, so re-poll instead of sleeping out the
        // next 10 ms tick — this is what keeps off-box round-trips
        // event-paced. A wake that lands AFTER this scan but before the HLT
        // is not lost: it pushes to the deferred-wake queue (drained next
        // round) and the HLT itself wakes on the delivering IRQ.
        //
        // This scan runs BEFORE sleep_pumps so a freshly-woken task is
        // re-polled WITHOUT first paying a full sleep_pumps::run() (fb drain,
        // smoltcp timer poll, serial drain, posix timers). When the FIFO
        // order put the woken task (e.g. epoll-parked redis) ahead of its
        // waker (the virtio-net forwarder) in this round, that per-round pump
        // cost was injecting ~tens-of-µs into the wake→repoll hop on roughly
        // half of off-box round-trips — a bimodal request latency. The pumps
        // still run on the all-parked branch below (every idle cycle, i.e.
        // once per request/response since the loop idles between them), plus
        // a ~1 ms forced fallback so a perpetual self-waker can't starve them.
        let runnable_now = narf_time::now_cycles();
        let any_runnable = {
            let q = READY[cpu].lock();
            q.as_ref()
                .map(|d| d.iter().any(|s| slot_can_start(cpu, s, runnable_now)))
                .unwrap_or(false)
        };
        if any_runnable {
            let now = runnable_now;
            // Drain due timer-wheel wakers EVERY round while a task is
            // runnable — the idle-path `fire_due` below only runs when nothing
            // is runnable, and the timer ISR can't fire the wheel itself (the
            // Waker drop hits a Sleepable dealloc, illegal in IRQ context). A
            // CPU-bound task keeps the executor perpetually non-idle, so an
            // expired wheel deadline would otherwise never be serviced. That
            // matters because `apic::on_timer_tick`/`next_arm_target` floors
            // the next TSC-deadline to `now + MIN_DELTA` (~4µs) whenever the
            // wheel's earliest deadline is already past — re-arming an
            // ~250 kHz timer-IRQ storm that preempts the CPU-bound task before
            // a single user instruction retires. Observed as a `stress-ng`
            // worker frozen exactly at its `alarm()` SIGALRM-handler entry
            // (zero forward progress), so its parent's `wait4` hung forever.
            // `fire_due` is cheap when nothing is due (one wheel-lock + a
            // deadline compare), so it's safe to call unthrottled here; this
            // context already drops Wakers via `drain_and_wake` below, so the
            // alloc is permitted. Servicing the entry clears the past-due
            // deadline, so the next arm reverts to a full `now + period` slice.
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
            if now.wrapping_sub(last_pump_cycles) >= pump_interval_cycles {
                last_pump_cycles = now;
                // `run_io`, not `run`: the executor loop is running, so the
                // nested-only pumps (executor step) are redundant here and their
                // cost would land in the wake→dispatch hop (redis PING p99 tail).
                sleep_pumps::run_io();
                let _ = narf_lib::deferred_wake::drain_and_wake();
            }
            continue;
        }
        last_pump_cycles = narf_time::now_cycles();
        notify_cpu_idle(cpu);
        // hrtick: no task is running now, so drop any armed per-task slice timer
        // rather than let it fire spuriously into the idle CPU (the next dispatch
        // re-arms). Only matters on the run->idle transition; compiled out
        // without the `hrtick` feature.
        #[cfg(feature = "hrtick")]
        hrtick::disarm(cpu);

        {
            // All tasks parked this round. Tick the sleep pumps so the work
            // that USED to ride the per-task 1ms sleep busy-wait still makes
            // progress now that finite sleeps truly park on the timer wheel:
            // POSIX interval timers (raise SIGALRM for a sleeping task),
            // serial-input drain (push bytes → wake a blocked console
            // reader), and kernel async stepping. Their wakes land in the
            // deferred queue / signal wakers and are picked up by the
            // drain + the next round. `run_io` excludes the nested-only pumps
            // (executor step) — redundant here since this IS the executor loop,
            // and their per-park cost was the redis PING p99 tail.
            sleep_pumps::run_io();
            // sleep_pumps may itself have stashed wakers (signal
            // wakers, freshly-due wheel slots) — drain them before
            // committing to a halt.
            let n_drained = narf_lib::deferred_wake::drain_and_wake();
            if n_drained > 0 {
                // A drained wake may have flipped a slot's
                // awake flag — continue to the top of the outer
                // loop so we re-evaluate ready_this_round on the
                // updated state instead of falling into the
                // halt/spin idle path.
                continue;
            }
            // Service the timer wheel before committing to a halt. This is
            // the ONE place a fully-idle executor reaches, and `fire_due`
            // otherwise runs only in the `any_runnable` branch above (which
            // needs a task ALREADY awake). The LAPIC TSC-deadline ISR
            // (`apic::on_timer_tick`) re-arms the timer but deliberately
            // never drops Wakers from IRQ context, so a wheel deadline whose
            // IRQ just woke this HLT — or one that already passed — is only
            // ACTUALLY fired here. Without this, a fully-parked executor
            // halts on the armed deadline, wakes on its IRQ, finds nothing
            // awake (the sleeper was never fired), and re-halts: the timer
            // wheel stalls and every wheel-backed sleeper strands (the
            // virtio-net RX forwarder's 2 ms backstop, redis epoll timeouts,
            // nanosleep). The longjmp model masked this because its user-task
            // adapters self-wake every round, keeping `any_runnable` true;
            // the own-stack model lets a parked user task genuinely clear its
            // awake flag, so the executor actually reaches this branch.
            // Non-IRQ context here, so the expired Waker's `Sleepable`
            // dealloc on drop is legal (same as the `any_runnable` fire_due).
            if narf_time::hrtimer::hrtimer_run_softirq() > 0 {
                continue;
            }
            // Idle path. Nothing is runnable — HLT the CPU until an
            // interrupt instead of spinning a core hot. Linux does the
            // same: an idle CPU halts and the timer tick (or any device
            // IRQ) wakes it.
            //
            // Wheel deadline pending: a sleeper is parked on the timer
            // wheel. The LAPIC TSC-deadline tick is re-armed every period
            // (`apic::on_timer_tick`) and the wheel's arm callback programs
            // a timer at the earliest deadline, so a HLT is woken within
            // (at worst) one tick; `fire_due` then fires the due waker and
            // the next round runs the task. We re-check `now < deadline`
            // first so a deadline that already passed fires immediately
            // without a needless halt.
            //
            // (History: an earlier revision TSC-busy-polled here to defend
            // against a tick source that silently dropped its IRQ — observed
            // on AMD Renoir 4700U. The TSC-deadline tick now reliably drives
            // preemption + interval timers, and a HLT also wakes on ANY
            // other device IRQ, the same assumption the wheel-empty halt
            // already makes — so we trust it and let the CPU idle.)
            // When user tasks run on APs (user-task SMP), an AP that
            // reaches idle right after parking a user task inherits the
            // IF=0 left by the pre-iretq `cli` discipline. With IF=0,
            // `halt_until_irq` only `spin_loop()`s — it never enables
            // interrupts — so the AP can't wake to service a peer's TLB
            // shootdown IPI, and a BSP spinning on its shootdown ack
            // deadlocks against it. Re-enable IRQs here so the halt
            // actually halts-and-wakes on the IPI. Gated on user-task
            // SMP: feature-off / kernel-test deliberately keep the IF=0
            // spin (their executor wakes come from synchronous code, not
            // IRQs, and a hlt there would wedge with no IRQ to wake it).
            //
            if user_task_smp_enabled() {
                // SAFETY: enabling IRQs between polls is the executor's
                // natural state; nothing here holds an IRQ-unsafe lock.
                unsafe {
                    narf_arch::enable_interrupts();
                }
            }
            let now = narf_time::now_cycles();
            let wheel_deadline = narf_time::hrtimer::next_event_cycles_local();
            let budget_deadline = min_deadline(
                next_budget_replenishment(cpu, now),
                // A forced idle CPU comes back for its task's turn.
                core_sched::retry_deadline(cpu),
            );
            let next_deadline = match (wheel_deadline, budget_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let idle_plan = narf_power_core::executor::prepare_idle(narf_power_core::IdleHints {
                cpu,
                now_cycles: now,
                next_deadline_cycles: next_deadline,
            });
            // We are between task polls and hold no RCU read guard. This halt
            // can be indefinite when the queue contains only parked slots, so
            // remove this CPU from the active QSBR census before publishing
            // CPU_HALTED. The next completed poll re-adopts the live epoch via
            // report_quiescent().
            report_parked_queue_idle();
            // Publish "this CPU is about to halt" so a concurrent cross-core
            // waker sends us a reschedule IPI instead of leaving the awake
            // bit to wake us at the next timer tick. Dekker ordering: store
            // HALTED=true, full fence, then RE-SCAN the ready queue. The
            // waker does the mirror: set the awake flag, full fence, load
            // HALTED. If the waker's flag-set precedes our scan we see it
            // (and skip the halt); otherwise our HALTED store precedes the
            // waker's load and it IPIs us. Either way the wake is never both
            // un-IPI'd AND unobserved.
            //
            // ── BUG FIX (intermittent permanent SMP wedge) ──
            // The Dekker handshake only guarantees the waker SENDS the IPI;
            // it does NOT by itself guarantee we don't HALT through it. With
            // IRQs ENABLED (the user-task-SMP idle state — see the
            // enable_interrupts() above the halt-poll), a reschedule IPI that
            // arrives in the window AFTER the re-scan but BEFORE the HLT is
            // serviced immediately by the (no-op) resched handler and thereby
            // CONSUMED — then the HLT waits for the *next* IRQ. There is NO
            // periodic timer on an idle AP whose timer-wheel has no armed
            // deadline (`next_deadline == None`), so that "next IRQ" may never
            // come: the AP HLTs forever while the woken task strands in
            // READY[cpu] with awake=true, and any connection that task serves
            // stalls — the ~50%-of-200-conn-runs permanent livelock.
            //
            // Fix: run the re-scan AND the HLT with IRQs MASKED, and halt via
            // the atomic `sti;hlt;cli` (`idle_halt_then_disable`, Linux
            // `safe_halt`). A resched IPI sent during the commit-to-halt
            // window now stays PENDING in the LAPIC IRR (IF=0) and is taken
            // by the `sti;hlt` pair, which wakes the HLT — no lost wakeup.
            // Only applies on a reliable tick with IRQs currently enabled
            // (i.e. the KVM / user-task-SMP path where the race exists); the
            // InitialCount-fallback / IF=0-spin cases keep the old `idle_wait`.
            let race_free_halt = narf_time::tick_reliable() && narf_arch::interrupts_enabled();
            if race_free_halt {
                // SAFETY: re-enabled below (or by the sti;hlt;cli halt).
                // Masking IRQs across the Dekker re-scan + HLT is what closes
                // the IPI-before-HLT race described above.
                unsafe {
                    narf_arch::disable_interrupts();
                }
            }
            if race_free_halt {
                let stop_tick = may_stop_tick(idle_plan.stop_tick());
                narf_time::clockevent::set_idle_tick(stop_tick, budget_deadline);
            }
            narf_memory::tlb_shootdown::mark_idle(cpu as u32);
            // Idle word before CPU_HALTED: a waker that sees this CPU halted
            // also sees whether it polls (Linux `__current_set_polling` before
            // `need_resched()` in `do_idle`).
            let armed = idle_word_arm(cpu, race_free_halt && idle_plan.polls());
            CPU_HALTED[cpu].store(true, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            // Authoritative O(1) resched check first (Linux `need_resched()`):
            // a waker published NEED_RESCHED before its Dekker fence, so under
            // the paired store+fence here we observe it iff the wake preceded
            // our commit. `swap(false)` consumes it. The wake-list + ready-queue
            // scan remain the backstop for wake sources not routed through the
            // resched signal.
            let woke_late = WAKE_PENDING[cpu].swap(false, Ordering::SeqCst)
                | NEED_RESCHED[cpu].swap(false, Ordering::SeqCst)
                || wake_list_pending(cpu)
                // An IRQ that landed since this round's last `drain_and_wake` may
                // have stashed a waker in THIS CPU's deferred queue; without
                // re-checking it under the halted-publish fence the CPU halts
                // over its own undrained wake until an unrelated IRQ arrives.
                // Per-CPU (see `has_pending_local`): the
                // global counter here would make every CPU refuse to halt while
                // any peer has an undrained waker.
                || narf_lib::deferred_wake::has_pending_local()
                // A timer interrupt since this round's softirq run raised one
                // (`tick_nohz_stop_tick` refuses to stop the tick with a
                // softirq pending, and Linux would have run it at `irq_exit`).
                // Its due event is no longer the clockevent's next event, so
                // halting here would sleep over it until an unrelated IRQ.
                || narf_time::softirq_pending_local()
                || {
                    let now = narf_time::now_cycles();
                    let q = READY[cpu].lock();
                    q.as_ref()
                        .map(|d| d.iter().any(|s| slot_can_start(cpu, s, now)))
                        .unwrap_or(false)
                };
            if woke_late {
                CPU_HALTED[cpu].store(false, Ordering::SeqCst);
                idle_word_disarm(cpu);
                narf_memory::tlb_shootdown::mark_busy(cpu as u32);
                narf_rcu::exit_idle();
                if race_free_halt {
                    // SAFETY: restore the IRQ state we masked above; a wake is
                    // already pending so we loop straight back to polling.
                    unsafe {
                        narf_arch::enable_interrupts();
                    }
                }
                continue;
            }
            // Idle until a wake is plausible (Linux: `__schedule` picked idle).
            schedstat::note_goidle();
            if race_free_halt {
                // IRQs are masked here. Skip the HLT if the deadline already
                // passed; otherwise sti;hlt;cli — atomic enable+halt so a
                // resched/shootdown IPI (or the armed TSC-deadline timer, or
                // any device IRQ) wakes us, INCLUDING one that raced into the
                // commit-to-halt window above. Returns with IRQs masked.
                let idle_t0 = narf_time::now_cycles();
                let deadline_passed = next_deadline.is_some_and(|deadline| idle_t0 >= deadline);
                let entered = if deadline_passed {
                    false
                } else {
                    // The hint is raised here, not before the deadline check:
                    // a CPU whose deadline already passed goes straight back
                    // to polling and never idles.
                    note_idle_core(cpu);
                    refresh_idle_scan(cpu, idle_t0);
                    let idle = cputime::idle_enter();
                    note_idle_state(cpu, Some(&idle_plan));
                    // SAFETY: IRQs are masked and the final wake check passed;
                    // a polling plan waits on this CPU's idle word, which a
                    // waker changes instead of sending an IPI.
                    let entered = unsafe { enter_idle_state(cpu, idle_plan, armed) };
                    note_idle_state(cpu, None);
                    cputime::idle_exit(idle);
                    entered
                };
                let elapsed = narf_time::now_cycles().wrapping_sub(idle_t0);
                if entered && WAKE_RACE_ENABLED.load(Ordering::Relaxed) {
                    HALT_GEN[cpu].fetch_add(1, Ordering::Relaxed);
                }
                CPU_HALTED[cpu].store(false, Ordering::SeqCst);
                idle_word_disarm(cpu);
                narf_memory::tlb_shootdown::mark_busy(cpu as u32);
                narf_rcu::exit_idle();
                // SAFETY: restore the IRQ state to the idle path's natural
                // enabled state (it was enabled before we masked it).
                unsafe {
                    narf_arch::enable_interrupts();
                }
                if entered {
                    narf_power_core::executor::reflect_idle(cpu, idle_plan, elapsed);
                }
            } else {
                // Unreliable-tick (InitialCount) bounded-spin or the
                // IF=0 (no user-task-SMP) spin — both handled by `idle_wait`,
                // which doesn't HLT-through-an-IPI, so the race doesn't apply.
                // The wait itself is entered unconditionally, so the hint is
                // raised here, as above.
                note_idle_core(cpu);
                refresh_idle_scan(cpu, narf_time::now_cycles());
                idle_wait(next_deadline);
                // Instrument: count this fallback idle as a halt too, so a
                // wake→dispatch spanning it can't be misclassified non-halted.
                if WAKE_RACE_ENABLED.load(Ordering::Relaxed) {
                    HALT_GEN[cpu].fetch_add(1, Ordering::Relaxed);
                }
                CPU_HALTED[cpu].store(false, Ordering::SeqCst);
                idle_word_disarm(cpu);
                narf_memory::tlb_shootdown::mark_busy(cpu as u32);
                narf_rcu::exit_idle();
            }
            if next_deadline.is_some() {
                // After the wake (or if the deadline already passed),
                // fire any due wakers in this non-IRQ context.
                let _ = narf_time::hrtimer::hrtimer_run_softirq();
            }
        }
    }
}

/// `cpuidle_enter_state` of `plan` on this CPU, `cpu`. An event about going idle
/// can leave work for this CPU that the final check has not seen; then it does
/// not halt. `true` means a hardware idle state was entered.
///
/// # Safety
/// As for [`narf_power_core::executor::enter_idle`], with this CPU's idle word
/// armed as `armed`.
unsafe fn enter_idle_state(
    cpu: usize,
    plan: narf_power_core::executor::IdlePlan,
    armed: u32,
) -> bool {
    stackful::user_perf_idle();
    tracepoint::cpu_idle(plan.state_index(), cpu);
    let entered = !narf_lib::deferred_wake::has_pending_local()
        // SAFETY: the caller's contract.
        && unsafe { narf_power_core::executor::enter_idle(plan, &IDLE_WORD[cpu].0, armed) };
    tracepoint::cpu_idle(tracepoint::PWR_EVENT_EXIT, cpu);
    entered
}

/// Is there runnable work on this CPU OTHER than task `current`? Used by the
/// timer-preempt path to decide whether yielding a CPU-bound task to the
/// cooperative executor would accomplish anything — if nothing else needs the
/// CPU, the round-trip (yield -> executor round -> resume the same task) is
/// pure overhead, so the caller should just let the task keep running.
///
/// Ordered cheapest-first: two lock-free atomic checks (pending IRQ-deferred
/// wakes, an already-due timer-wheel deadline), then a `try_lock` scan of the
/// ready queue for another awake task. `try_lock` (never `lock`) so the IRQ
/// path can't spin; a momentarily-contended queue conservatively reports
/// "yes, preempt".
pub fn has_other_runnable_work(current: u64) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    has_other_runnable_work_on(cpu, current)
}

#[inline]
pub(crate) fn has_other_runnable_work_on(cpu: usize, current: u64) -> bool {
    debug_assert!(cpu < CURRENT_SCHED.len(), "CPU id out of scheduler range");
    let cpu = if cpu < CURRENT_SCHED.len() { cpu } else { 0 };
    let published = CURRENT_SCHED[cpu].id.load(Ordering::Acquire);
    if published == current && RUNNABLE_STATE[cpu].peer.load(Ordering::Acquire) {
        return true;
    }
    // An active-balance push names this task: the executor moves it to an
    // idle core once it has the slot back (Linux preempts the task with the
    // CPU's stopper).
    if active_push_pending(cpu, current) {
        return true;
    }
    // A device/IRQ completion is waiting to wake some task.
    if narf_lib::deferred_wake::has_pending() {
        return true;
    }
    // A parked sleeper's deadline has already passed.
    if let Some(d) = narf_time::hrtimer::next_event_cycles_local() {
        if narf_time::now_cycles() >= d {
            return true;
        }
    }
    // A timer softirq is pending (`local_softirq_pending`): a due wheel base
    // the tick raised, an idle CPU's global timers to expire as its timer
    // migrator, or the hrtimer soft queue. Linux runs it at `irq_exit` over
    // whatever task is running; here the executor round runs it, so a
    // CPU-bound task must yield. Once raised the due event is no longer
    // reported as the next event (it would re-arm the clockevent into the
    // past), so the deadline check above cannot see it.
    if narf_time::softirq_pending_local() {
        return true;
    }
    // A cross-core wake is staged for this CPU (Linux `rq->wake_list`).
    if wake_list_pending(cpu) {
        return true;
    }
    // The authoritative dispatch scan published whether a peer remained after
    // selecting `current`; every later false->true wake/enqueue raises the
    // same hint. A mismatched dispatch identity is conservatively treated as
    // runnable work while the executor is between selections.
    if published != current {
        return true;
    }
    false
}

/// Is the exact task `task_id` queued and dispatchable on the calling CPU?
///
/// Used by synchronous handoff hints after the task's waker has fired. A
/// nonblocking queue probe avoids taking a scheduler lock from the syscall
/// wake path; contention declines the optimization and leaves the ordinary
/// wake-preemption request in force. A freshly woken parked owner also counts:
/// its durable activation is pending at the next executor boundary. Otherwise
/// callers that wake before publishing an urgent hint would silently lose
/// local handoff visibility merely because activation is deferred.
pub(crate) fn task_runnable_on_current_cpu(task_id: u64) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let now = narf_time::now_cycles();
    let Some(q) = READY[cpu].try_lock() else {
        return false;
    };
    let ready = q
        .as_ref()
        .map(|d| {
            d.iter()
                .any(|s| s.id.raw() == task_id && slot_is_dispatchable(s, now))
        })
        .unwrap_or(false);
    drop(q);
    if ready {
        return true;
    }
    let Some(parked) = PARKED[cpu].try_lock() else {
        return false;
    };
    parked
        .as_ref()
        .and_then(|slots| slots.get(&TaskId(task_id)))
        .is_some_and(|entry| slot_is_dispatchable(&entry.slot, now))
}

/// Snapshot per-CPU ready-queue depths. Returns one entry per
/// online CPU as `(cpu_id, len)`. Diagnostic surface — the FB
/// status panel renders this so a wedged executor is visible
/// at a glance (`sched: c0=42 c1=0 c2=0 …` means BSP is hoarding
/// while APs idle).
pub fn cpu_queue_depths() -> alloc::vec::Vec<(u32, usize)> {
    let mut out = alloc::vec::Vec::new();
    for (cpu, ready) in READY.iter().enumerate().take(narf_lib::percpu::MAX_CPUS) {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let len = ready.lock().as_ref().map(|d| d.len()).unwrap_or(0);
        out.push((cpu as u32, len));
    }
    out
}

/// Count of RUNNABLE tasks across online CPUs — the exact dispatchable
/// scan: only READY slots whose waker flag is set and whose budget is
/// not throttled. Sleeping tasks live in the separate parked maps and
/// therefore do not inflate this value. try_lock like the stall
/// watchdog — a contended queue is skipped for one sample rather than
/// deadlocking the caller against the executor.
///
/// Retained for the stall watchdog, which needs the precise
/// "dispatchable work stranded" notion. `/proc` does NOT use this:
/// `/proc/loadavg` and `/proc/stat` read [`unparked_task_count`]
/// instead, because scanning every READY queue on each procfs read is
/// the O(tasks) cost issue #2134 removes (and a throttled-or-running
/// task is still load from a monitor's view).
pub fn runnable_task_count() -> usize {
    let mut n = 0;
    for (cpu, ready) in READY.iter().enumerate().take(narf_lib::percpu::MAX_CPUS) {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        if let Some(g) = ready.try_lock() {
            if let Some(d) = g.as_ref() {
                let now = narf_time::now_cycles();
                n += d.iter().filter(|s| slot_is_dispatchable(s, now)).count();
            }
        }
    }
    n
}

/// Stall-watchdog diagnostic for one CPU: `(ready_depth, awake_count,
/// halted, locked)`.
///
/// `halted` is the CPU's published `CPU_HALTED` flag (true ⇒ the CPU has
/// committed to / is in HLT). `locked` is true when `try_lock` on the
/// CPU's ready queue FAILED — i.e. some context holds the per-CPU queue
/// lock right now (mid-mutation, or wedged holding it). Uses `try_lock`
/// throughout so the watchdog can never itself deadlock on a wedged queue.
///
/// Decision table for a confirmed scheduler stall:
/// - `halted && awake > 0`  ⇒ LOST WAKEUP (a runnable task on a halted CPU).
/// - `!halted && awake > 0` ⇒ the CPU is spinning but not polling — a
///   data-path/lock issue keeping it off the poll, OR a busy-loop bug.
/// - `locked`               ⇒ a holder is stuck inside the queue lock.
///
/// Scheduler-side state of the slot owning `task_id`, if it is queued:
/// `(awake_flag, home_cpu, queue_len, affinity_bits, queued_cpu, allowed)`.
/// This is sampled only when the stall watchdog reports a stranded waiter;
/// collecting it requires no counters on the normal scheduling path.
pub fn dbg_slot_state(task_id: u64) -> Option<(bool, u32, usize, CpuMask, u32, bool)> {
    for (cpu, ready) in READY.iter().enumerate() {
        if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        // try_lock: this runs from a timer tick, and blocking on a queue
        // lock held by the very CPU under investigation would deadlock the
        // reporter.
        let Some(g) = ready.try_lock() else {
            continue;
        };
        let Some(d) = g.as_ref() else { continue };
        if let Some(slot) = d.iter().find(|s| s.id.raw() == task_id) {
            let home = slot.awake.cpu.load(Ordering::Relaxed);
            let allowed = slot.spec.affinity.allowed;
            // `run_until_empty` pops a slot, and BEFORE consuming its awake
            // flag re-queues it when its affinity excludes the CPU it is
            // queued on. If that holds, the slot bounces on this queue
            // forever with `awake` never cleared — so report whether this
            // queue's CPU is even permitted to run it.
            return Some((
                slot.awake.executor_runnable(),
                home,
                d.len(),
                allowed.mask(),
                cpu as u32,
                allowed.contains(CpuId(cpu as u32)),
            ));
        }
    }
    for (cpu, parked) in PARKED.iter().enumerate() {
        if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let Some(g) = parked.try_lock() else {
            continue;
        };
        let Some(slots) = g.as_ref() else { continue };
        if let Some(entry) = slots.get(&TaskId(task_id)) {
            let slot = &entry.slot;
            let home = slot.awake.cpu.load(Ordering::Relaxed);
            let allowed = slot.spec.affinity.allowed;
            return Some((
                slot.awake.executor_runnable(),
                home,
                slots.len(),
                allowed.mask(),
                cpu as u32,
                allowed.contains(CpuId(cpu as u32)),
            ));
        }
    }
    None
}

/// Per-slot snapshot of `cpu`'s ready queue, newest-first, for the stall
/// watchdog: `(tid, awake, home_cpu, affinity_bits, allowed_here)`.
///
/// [`dbg_cpu_stall`] reports that a halted CPU has runnable work, but not
/// WHICH work or why it is not running, and the stall dump's summary counts
/// are compatible with different bugs. `allowed_here == false` directly
/// identifies an affinity bounce without maintaining per-slot counters.
///
/// Capped at [`DBG_READY_SLOTS_MAX`]: this runs from a timer trap onto a
/// synchronous serial console, where dumping an unbounded queue would itself
/// become the stall. `try_lock`, for the same reason [`dbg_slot_state`] uses
/// it — blocking on the queue lock held by the CPU under investigation would
/// deadlock the reporter.
pub fn dbg_ready_slots(cpu: usize) -> alloc::vec::Vec<(u64, bool, u32, CpuMask, bool)> {
    let mut out = alloc::vec::Vec::new();
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return out;
    }
    let Some(g) = READY[cpu].try_lock() else {
        return out;
    };
    let Some(d) = g.as_ref() else { return out };
    for slot in d.iter().take(DBG_READY_SLOTS_MAX) {
        let allowed = slot.spec.affinity.allowed;
        out.push((
            slot.id.raw(),
            slot.awake.executor_runnable(),
            slot.awake.cpu.load(Ordering::Relaxed),
            allowed.mask(),
            allowed.contains(CpuId(cpu as u32)),
        ));
    }
    out
}

/// Upper bound on [`dbg_ready_slots`] output — see its note on trap context.
pub const DBG_READY_SLOTS_MAX: usize = 24;

/// Lockup-watchdog sample for one CPU: `(scheduling_points, halted)`.
///
/// `scheduling_points` is the owner-written count [`note_sched_pass`]
/// maintains (a dispatch round started, a polled task returned, a direct
/// handoff); `halted` is the CPU's published `CPU_HALTED` flag. The soft
/// lockup detector's "this CPU scheduled" proof, which Linux gets from its
/// per-CPU stopper thread. Two loads; never blocks.
pub fn dbg_cpu_sched_passes(cpu: usize) -> (u64, bool) {
    match (SCHEDULER_TELEMETRY.get(cpu), CPU_HALTED.get(cpu)) {
        (Some(telemetry), Some(halted)) => (
            telemetry.sched_passes.load(Ordering::Relaxed),
            halted.load(Ordering::SeqCst),
        ),
        _ => (0, false),
    }
}

pub fn dbg_cpu_stall(cpu: usize) -> (usize, usize, bool, bool) {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return (0, 0, false, false);
    }
    let halted = CPU_HALTED[cpu].load(Ordering::SeqCst);
    match READY[cpu].try_lock() {
        Some(g) => match g.as_ref() {
            Some(d) => {
                let awake = d.iter().filter(|s| s.awake.executor_runnable()).count();
                (d.len(), awake, halted, false)
            }
            None => (0, 0, halted, false),
        },
        None => (0, 0, halted, true),
    }
}

/// Whether `cpu`'s executor has work its idle commit would refuse to halt
/// over (the `woke_late` test, read without consuming anything): a pending
/// wake or reschedule request, an undrained wake list, a pending timer
/// softirq, or a dispatchable task. The stall watchdog reports a CPU that stays halted with this set
/// (Linux's workqueue lockup). A busy ready-queue lock reads as `false`.
pub fn dbg_cpu_runnable(cpu: usize) -> bool {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return false;
    }
    if WAKE_PENDING[cpu].load(Ordering::SeqCst)
        || NEED_RESCHED[cpu].load(Ordering::SeqCst)
        || wake_list_pending(cpu)
        || narf_time::softirq_pending_on(cpu)
    {
        return true;
    }
    let now = narf_time::now_cycles();
    READY[cpu].try_lock().is_some_and(|q| {
        q.as_ref()
            .is_some_and(|d| d.iter().any(|s| slot_is_dispatchable(s, now)))
    })
}

/// Where [`dbg_oldest_runnable`] found a runnable task waiting.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RunnableHold {
    /// The CPU's ready queue (`READY`).
    Ready,
    /// Enqueued from another CPU, not yet folded in (`WAKE_INBOX`).
    WakeInbox,
    /// Woken while parked, not yet activated (`PARKED` + its wake inbox).
    ParkedWake,
}

impl RunnableHold {
    /// Short name for a report line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::WakeInbox => "wake-inbox",
            Self::ParkedWake => "parked-wake",
        }
    }
}

/// The oldest task on one CPU that is runnable and has not been dispatched
/// ([`dbg_oldest_runnable`]).
#[derive(Copy, Clone, Debug)]
pub struct OldestRunnable {
    /// Its scheduler id.
    pub task: u64,
    /// The cycle since which it has been runnable without running: the
    /// latest of its last wake (Linux `sched_info.last_queued`), the end
    /// of its last run, and its CPU's entry into the executor.
    pub since_cycles: u64,
    /// Which of the CPU's holding places it is in.
    pub hold: RunnableHold,
    /// The future's type name (`task_origins`).
    pub origin: &'static str,
    /// Where it was spawned.
    pub site: &'static core::panic::Location<'static>,
    /// Its affinity mask, and whether that mask includes this CPU.
    pub affinity: CpuMask,
    pub allowed: bool,
}

/// When `slot` became runnable without running since, or 0 when it is not
/// waiting to be dispatched (not runnable, directly claimed, budget
/// throttled) or never stamped.
fn runnable_since(slot: &TaskSlot, now: u64) -> u64 {
    if !slot_is_dispatchable(slot, now) {
        return 0;
    }
    // A wake stamps the false→true transition; a dispatch clears the stamp
    // and the end of every run (direct handoffs included) is recorded, so
    // a stamp older than the last run is a wake that already ran.
    slot.awake
        .wake_cyc
        .load(Ordering::Relaxed)
        .max(slot.awake.last_run_cycles.load(Ordering::Acquire))
}

/// Stall-watchdog probe (Linux `wq_watchdog_timer_fn` at task granularity):
/// the task on `cpu` that has been runnable longest without being
/// dispatched, wherever the CPU holds it — its ready queue, its wake inbox,
/// or its parked set (woken, awaiting activation).
///
/// Only a CPU inside its executor ([`dbg_cpu_in_executor`]) is judged: one
/// outside it — the boot CPU running initcalls, a kernel-test harness, a CPU
/// whose executor never started — leaves its queue unserved by design, and
/// Linux's workqueue watchdog likewise judges pools only once workqueues
/// run. A stamp older than the CPU's entry into its executor counts from the
/// entry (Linux re-bases every pool when its watchdog starts,
/// `wq_watchdog_reset_touched`). A CPU stuck inside its executor — a task
/// poll that never returns — stays judged: that is the stall.
///
/// `try_lock` throughout, as [`dbg_cpu_stall`]: the CPU under investigation
/// may hold any of these locks, and a busy one is skipped, not waited on.
/// No allocation; one pass over each container.
pub fn dbg_oldest_runnable(cpu: usize) -> Option<OldestRunnable> {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return None;
    }
    let entered = dbg_cpu_in_executor(cpu)?;
    let now = narf_time::now_cycles();
    let mut best: Option<OldestRunnable> = None;
    let mut consider = |slot: &TaskSlot, hold: RunnableHold| {
        let since = match runnable_since(slot, now) {
            0 => return,
            since => since.max(entered),
        };
        if best.is_some_and(|b| b.since_cycles <= since) {
            return;
        }
        let allowed = slot.spec.affinity.allowed;
        best = Some(OldestRunnable {
            task: slot.id.raw(),
            since_cycles: since,
            hold,
            origin: slot.origin,
            site: slot.site,
            affinity: allowed.mask(),
            allowed: allowed.contains(CpuId(cpu as u32)),
        });
    };
    if let Some(g) = READY[cpu].try_lock() {
        for slot in g.iter().flatten() {
            consider(slot, RunnableHold::Ready);
        }
    }
    if let Some(inbox) = WAKE_INBOX[cpu].try_lock() {
        for (slot, _) in inbox.iter() {
            consider(slot, RunnableHold::WakeInbox);
        }
    }
    if let Some(g) = PARKED[cpu].try_lock() {
        if let Some(parked) = g.as_ref() {
            for entry in parked.values() {
                consider(&entry.slot, RunnableHold::ParkedWake);
            }
        }
    }
    best
}

/// The task executing on `cpu` right now (0: its executor, between polls).
pub fn dbg_cpu_current_task(cpu: usize) -> u64 {
    CURRENT_TASK
        .get(cpu)
        .map_or(0, |task| task.0.load(Ordering::Acquire))
}

/// A kernel task's `comm`: the function its future came from, the last named
/// path segment of its type name (`narf_x::y::pump_task::{{closure}}` or
/// `…::pump_task::{async_block#0}` → `pump_task`), as Linux names a kthread
/// after its thread function.
pub fn origin_comm(origin: &'static str) -> &'static str {
    let path = origin.split('<').next().unwrap_or(origin);
    path.rsplit("::")
        .find(|segment| !segment.is_empty() && !segment.starts_with('{'))
        .unwrap_or(origin)
}

/// The future type name and spawn site of task `task_id`, if one of the
/// CPUs' ready queues or parked sets holds it now. For the hung-task report
/// of a kernel task, which has no comm. `try_lock`; no allocation.
pub fn dbg_task_origin(
    task_id: u64,
) -> Option<(&'static str, &'static core::panic::Location<'static>)> {
    for (parked, ready) in PARKED.iter().zip(READY.iter()) {
        if let Some(g) = parked.try_lock() {
            if let Some(entry) = g.as_ref().and_then(|p| p.get(&TaskId(task_id))) {
                return Some((entry.slot.origin, entry.slot.site));
            }
        }
        if let Some(g) = ready.try_lock() {
            if let Some(slot) = g.iter().flatten().find(|s| s.id.raw() == task_id) {
                return Some((slot.origin, slot.site));
            }
        }
    }
    None
}

/// NUMA node ID of the executing CPU, or `None` when SRAT
/// topology wasn't published. Thin wrapper over
/// `narf_acpi::cpu_node(current_cpu())` so callers in this crate
/// (and downstream introspection) name the concept once. The
/// work-stealing search uses this to prefer same-node victims —
/// see `arch/specification/smp-topology.md` for the topology API.
pub fn local_node() -> Option<u32> {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return None;
    }
    narf_acpi::cpu_node(cpu as u32)
}

/// Try to steal one task from another CPU's queue. Returns `true` if
/// a slot was moved onto `cpu`'s queue.
///
/// Victim ordering and per-task eligibility are delegated to the
/// installed `steal::StealStrategy` (Wave F). The default
/// `NumaAwareSteal` reproduces the pre-Wave-F two-phase
/// same-NUMA-node-first / cross-node round-robin scan byte-for-byte;
/// alternative strategies (e.g. `RandomSteal`) can be installed under
/// a `Cap<Steal, Grant>`. A task that waits away from the cache of its process
/// comes first ([`steal_for_cache`]): there the strategy has only its
/// `allow_steal` to say.
///
/// **Lock order**: snapshot the steal strategy out of
/// `steal::STEAL` first, drop that lock, then walk victims. Calling
/// the strategy is allowed while the `READY[victim]` lock is held
/// (for the `allow_steal` check) because the strategy is a *cloned-
/// out* Arc — STEAL itself is not held during the queue walk, so
/// there is no STEAL → READY[victim] inversion.
///
/// No-op when `STEAL_ENABLED` is false (boot default). Callers in the
/// idle path treat a `false` return as "nothing to do, return".
fn try_steal_one(cpu: usize) -> bool {
    if !STEAL_ENABLED.load(Ordering::Acquire) {
        return false;
    }
    energy::balance();
    let strategy = match crate::steal::snapshot() {
        Some(s) => s,
        // No strategy installed (pre-`init` very early boot). The
        // idle path treats this as "no steal", same as STEAL_ENABLED
        // being false.
        None => return false,
    };

    // An isolated CPU neither steals nor is stolen from (a null sched
    // domain in Linux).
    if isolation::is_isolated(cpu) {
        return false;
    }
    let online = isolation::balanced(narf_lib::smp::online_bitmap().without(cpu));
    // A CPU an idle-balance kick woke balances on the busy CPU's behalf
    // (Linux `nohz_idle_balance`, `CPU_IDLE`); any other idle steal is
    // newly-idle balancing.
    let kind = match IDLE_BALANCE_KICKED.get(cpu) {
        Some(kicked) if kicked.load(Ordering::Relaxed) => {
            kicked.store(false, Ordering::Relaxed);
            IdleBalance::Idle
        }
        _ => IdleBalance::NewlyIdle,
    };
    let stole = steal_pass(cpu, &**strategy, online, narf_lib::smp::is_online, kind);
    if !stole {
        cpu_capacity::misfit::newly_idle(cpu);
    }
    stole
}

/// Linux's `enum cpu_idle_type` for an idle steal pass.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum IdleBalance {
    /// `CPU_NEWLY_IDLE`: the executor found nothing to run. Linux's
    /// `detach_tasks` stops after the first task on a preemptible kernel.
    NewlyIdle,
    /// `CPU_IDLE`: an idle-balance kick. Up to the imbalance, at most
    /// `nr_migrate` tasks.
    Idle,
}

/// Set by an idle-balance kick ([`kick_idle_puller`], the tick's staged
/// kick) for its target, consumed by the target's next steal pass.
static IDLE_BALANCE_KICKED: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// Kick `target` (halted) to run an idle-balance pass.
#[inline]
fn kick_idle_balance(target: u32) {
    if let Some(kicked) = IDLE_BALANCE_KICKED.get(target as usize) {
        kicked.store(true, Ordering::Relaxed);
    }
    resched_remote(target);
}

/// One newly-idle steal search by `cpu` under `strategy` over the victims in
/// `online`, each re-checked with `still_online` just before it is probed.
/// Separate so the strand smokes can aim a policy at a CPU index that is not
/// really online.
fn try_steal_among(
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    online: CpuMask,
    still_online: impl Fn(u32) -> bool,
) -> bool {
    steal_pass(cpu, strategy, online, still_online, IdleBalance::NewlyIdle)
}

/// The body of [`try_steal_one`]: find a victim and move tasks from it
/// ([`steal_from_victim`]). Moves nothing when `sched/nr_migrate` is 0
/// (Linux's `loop_max` of 0).
fn steal_pass(
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    online: CpuMask,
    still_online: impl Fn(u32) -> bool,
    kind: IdleBalance,
) -> bool {
    let nr_migrate = tunables::nr_migrate() as usize;
    if nr_migrate == 0 {
        return false;
    }
    if cache_aware::active()
        && !energy::in_charge()
        && steal_for_cache(cpu, strategy, &online, &still_online)
    {
        return true;
    }
    let max = narf_lib::percpu::MAX_CPUS;
    let thief = crate::affinity::CpuId(cpu as u32);
    // Wakes staged on a victim (its wake inbox and woken parked tasks) are
    // runnable work a thief may pull (`try_steal_staged`), so the policies'
    // hints count them: a CPU holding staged wakes is not an idle CPU that
    // will serve them itself — it may be stuck in executor maintenance with
    // its state still `Idle` — and its queued load includes them, as
    // `select_fork_cpu` counts them. Without this a policy that skips idle or
    // empty-queued donors would never visit a stalled CPU whose only work is
    // staged. Two gauge loads per hint; the pull itself re-checks everything.
    let staged = |cpu: usize| {
        WAKE_INBOX_LEN
            .get(cpu)
            .map_or(0, |len| len.load(Ordering::Acquire))
            .saturating_add(
                PARKED_WAKE_INBOX
                    .get(cpu)
                    .map_or(0, |inbox| inbox.len.load(Ordering::Acquire)),
            )
    };
    let idle = |id: CpuId| {
        policy::cpu_state(id) == CpuState::Idle
            && staged(id.0 as usize) == 0
            && !core_sched::forced_idle(id.0 as usize)
    };
    // The owner's dispatch scan republishes the peer hint from its ready
    // queue alone and can clear it over a wake staged just after its drain.
    let runnable = |id: CpuId| {
        RUNNABLE_STATE
            .get(id.0 as usize)
            .is_some_and(|state| state.peer.load(Ordering::Acquire))
            || staged(id.0 as usize) != 0
            || core_sched::forced_idle(id.0 as usize)
    };
    let node = |id: CpuId| narf_acpi::cpu_node(id.0);
    let queued = |id: CpuId| {
        // Two-choice policies sample only their candidates. No global scan or
        // new enqueue counter; locks are released before the policy visits.
        let ready = READY
            .get(id.0 as usize)?
            .try_lock()?
            .as_ref()
            .map(|q| q.len())?;
        Some(ready.saturating_add(staged(id.0 as usize)))
    };
    let context = steal::StealContext::new(
        online,
        &idle,
        &runnable,
        &steal::llc_id,
        &node,
        &queued,
        &narf_time::now_cycles,
    );
    let mut moved = false;
    strategy.visit_victims(thief, &context, &mut |victim| {
        if !moved && (victim.0 as usize) < max && victim != thief && still_online(victim.0) {
            moved = steal_from_victim(victim.0 as usize, cpu, strategy, kind, nr_migrate) != 0;
        }
        moved
    });
    moved
}

/// `group_llc_balance` with `migrate_llc_task`: before anything else the idle
/// `cpu` takes one waiting task whose process prefers its last-level cache, from
/// the CPU where the most of them wait.
#[inline(never)]
fn steal_for_cache(
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    online: &CpuMask,
    still_online: &dyn Fn(u32) -> bool,
) -> bool {
    let waiting = |victim: usize| {
        let ready = READY[victim].try_lock()?;
        let queue = ready.as_ref()?;
        let prefers = |slot: &&TaskSlot| {
            slot.awake.executor_runnable() && cache_aware::slot_prefers(slot, cpu)
        };
        let looked_at = queue.iter().take(BALANCE_QUEUE_SCAN);
        Some(looked_at.filter(prefers).count())
    };
    let Some(victim) = cache_aware::busiest_wanting(cpu, online, &waiting) else {
        return false;
    };
    still_online(victim as u32)
        && try_steal_counted_mode(victim, cpu, strategy, StealMode::ForCache { thief: cpu })
            .is_some()
}

/// Move tasks from `victim` to `cpu` (Linux `detach_tasks`): one for a
/// newly-idle pass; for an idle-balance pass, half the victim's runnable
/// tasks (`calculate_imbalance` for one-CPU groups: `sibling_imbalance`
/// with an idle local CPU, then `>>= 1`), at least one, at most
/// `nr_migrate`. Every move re-applies the floor and the cache-hot window.
/// Returns how many moved.
fn steal_from_victim(
    victim: usize,
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    kind: IdleBalance,
    nr_migrate: usize,
) -> usize {
    let Some(runnable) = try_steal_counted(victim, cpu, strategy) else {
        return 0;
    };
    if kind == IdleBalance::NewlyIdle {
        return 1;
    }
    let limit = (runnable / 2).clamp(1, nr_migrate.max(1));
    let mut moved = 1;
    while moved < limit && try_steal_counted(victim, cpu, strategy).is_some() {
        moved += 1;
    }
    moved
}

/// Whether an idle thief may take one dispatchable slot without emptying the
/// victim of runnable work. Linux's idle load balancer applies the same floor
/// through `rq->nr_running <= 1`; NARF's queued count excludes the task
/// currently executing, so that task must be included explicitly. A victim
/// that is not rescheduling ([`cpu_not_rescheduling`]) is busy in the same
/// sense whether or not a task is current — in a long poll, or in executor
/// maintenance — and its last queued task waits for it: Linux moves a CPU's
/// only CFS task to an idle CPU when the source's capacity is taken by
/// something else (`need_active_balance`: `h_nr_runnable == 1` and
/// `check_cpu_capacity`).
#[inline]
fn victim_has_stealable_surplus(victim_busy: bool, dispatchable: usize) -> bool {
    dispatchable + usize::from(victim_busy) > 1
}

/// Linux `task_hot`'s time test: ran within `migration_cost` cycles
/// ([`tunables::migration_cost_cycles`]; `u64::MAX`, Linux's `-1`, makes
/// every task hot).
#[inline]
fn task_is_migration_hot(last_run: u64, now: u64, migration_cost: u64) -> bool {
    migration_cost == u64::MAX || (last_run != 0 && now.saturating_sub(last_run) < migration_cost)
}

/// Inner helper: try to move one strategy-permitted slot from
/// `victim`'s queue onto `cpu`'s queue. Returns `true` on success.
/// The `strategy` reference is the snapshot-out Arc from
/// `try_steal_one`; it's safe to call `allow_steal` here because the
/// STEAL slot lock is no longer held.
fn try_steal_from(victim: usize, cpu: usize, strategy: &dyn crate::steal::StealStrategy) -> bool {
    try_steal_counted(victim, cpu, strategy).is_some()
}

/// Whether [`energy`] keeps the fair tasks of `victim` where they are: Linux
/// `sched_balance_find_src_group`, which finds the machine balanced while no CPU
/// is overutilized. A victim that runs none of its tasks is another matter, be it
/// stalled or forced idle (`sched_core_balance`), and so is one with a policy
/// that places its tasks itself.
fn keeps_fair_tasks(victim: usize) -> bool {
    energy::in_charge()
        && !cpu_not_rescheduling(victim, narf_time::now_cycles())
        && !core_sched::forced_idle(victim)
        && policy::try_with_scheduler(CpuId(victim as u32), policy::uses_core_placement)
            != Some(false)
}

/// Whether Linux has the task of this class in its fair class, or in `sched_ext`.
const fn is_fair_class(class: SchedClass) -> bool {
    !matches!(class, SchedClass::Realtime | SchedClass::Deadline)
}

/// Which tasks a steal/pull may take. `Any` is the idle thief's search. It
/// leaves a deadline task to a victim that is bigger for it than the thief and
/// gets to it soon, and takes a fair one only if `fair` says so
/// ([`keeps_fair_tasks`]). `ForCache` is `migrate_llc_task`: only tasks whose
/// process prefers the last-level cache of the thief. `RealtimePull` is a
/// busy-but-weaker CPU pulling only an RT task that would preempt its current
/// task (Linux `pull_rt_task`): taking a fair task there would just move queueing
/// from one busy CPU to another. `DeadlinePull` is a CPU whose deadline task has
/// stopped (Linux `pull_dl_task`).
#[derive(Copy, Clone)]
enum StealMode {
    Any {
        victim: usize,
        thief: usize,
        fair: bool,
    },
    ForCache {
        thief: usize,
    },
    RealtimePull(CurrentPriority),
    DeadlinePull {
        victim: usize,
        thief: usize,
    },
}

impl StealMode {
    fn admits(self, slot: &TaskSlot) -> bool {
        match self {
            StealMode::Any {
                victim,
                thief,
                fair,
            } => match slot.spec.class {
                SchedClass::Deadline => !deadline::kept_by(victim, thief, slot),
                SchedClass::Realtime => true,
                _ => fair,
            },
            StealMode::DeadlinePull { victim, thief } => {
                deadline::pull_candidate(slot, victim, thief)
            }
            StealMode::ForCache { thief } => cache_aware::slot_prefers(slot, thief),
            StealMode::RealtimePull(current) => {
                slot.spec.class == SchedClass::Realtime
                    && priority_outranks(SchedClass::Realtime, slot.spec.priority, current)
            }
        }
    }
}

/// Ordering key for choosing WHICH task a thief takes: the task that
/// would run first on the victim — eligibility tier, then class, then
/// within DL the earliest absolute deadline (EDF), within RT the
/// stronger priority (deadline, then FIFO order), within fair the
/// earliest effective virtual deadline (vruntime with the
/// sleeper-credit clamp, then nice). Stealing the first non-hot slot
/// instead left an RT99 queued behind an idle-class task an idle CPU
/// took first.
#[derive(Copy, Clone)]
struct StealKey {
    tier: u8,
    class: SchedClass,
    priority: Priority,
    vruntime: u64,
    rt_order: i64,
    deadline: Option<u64>,
}

fn steal_key(slot: &TaskSlot, eligibility: BudgetEligibility, victim: usize) -> StealKey {
    StealKey {
        tier: match eligibility {
            BudgetEligibility::Eligible => 2,
            BudgetEligibility::Borrowable => 1,
            BudgetEligibility::Throttled => 0,
        },
        class: slot.spec.class,
        priority: slot.spec.priority,
        vruntime: slot
            .sched_vruntime()
            .max(vfloor(victim, slot.spec.class).saturating_sub(EEVDF_BASE_SLICE)),
        rt_order: user_policy::order(slot),
        // Mirror `TaskMeta::from_slot_at`: a DL task's absolute CBS
        // deadline is its EDF key; native budgeted tasks keep their
        // spec deadline.
        deadline: user_policy::dl_abs_deadline(slot).or(slot.spec.budget.deadline_cycles),
    }
}

/// Is `a` a strictly better steal than `b`? See [`StealKey`]. Ties keep
/// the earlier queue position (the caller only replaces on `true`).
fn steal_better(a: StealKey, b: StealKey) -> bool {
    if a.tier != b.tier {
        return a.tier > b.tier;
    }
    if a.class.rank() != b.class.rank() {
        return a.class.rank() > b.class.rank();
    }
    if a.class == SchedClass::Deadline {
        // EDF: earliest absolute deadline first; an unarmed DL task
        // (`None`) orders after an armed one, as in the EEVDF pick.
        return match (a.deadline, b.deadline) {
            (Some(x), Some(y)) if x != y => x < y,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            _ => a.rt_order < b.rt_order,
        };
    }
    if a.class == SchedClass::Realtime {
        if a.priority != b.priority {
            return a.priority.raw() < b.priority.raw();
        }
        return match (a.deadline, b.deadline) {
            (Some(x), Some(y)) if x != y => x < y,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            _ => a.rt_order < b.rt_order,
        };
    }
    if a.vruntime != b.vruntime {
        return a.vruntime < b.vruntime;
    }
    a.priority.raw() < b.priority.raw()
}

/// [`try_steal_from`], returning on success how many tasks the victim had
/// runnable before the move (its dispatchable queued tasks, plus one when it
/// is busy); 0 when the task came from its staged wakes.
fn try_steal_counted(
    victim: usize,
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
) -> Option<usize> {
    let mode = StealMode::Any {
        victim,
        thief: cpu,
        fair: !keeps_fair_tasks(victim),
    };
    try_steal_counted_mode(victim, cpu, strategy, mode)
}

/// Scan `victim`'s ready queue for the best slot `strategy`
/// permits `cpu` to steal, lift it out and queue it on `cpu`.
/// Returns whether one moved, how many of the queue's slots
/// could be dispatched now (`None` when a lock was contended,
/// so the queue was not examined), how many tasks the victim
/// had runnable, and the cache pull the scan judged refusals
/// by, which the caller still needs for the staged wakes and
/// the hand-over. The slot is queued here rather than returned
/// so it never sits in the caller's frame beside the pull.
#[inline(never)]
fn steal_from_ready(
    victim: usize,
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    mode: StealMode,
) -> (bool, Option<usize>, usize, Option<cache_aware::Pull>) {
    let thief = crate::affinity::CpuId(cpu as u32);
    let victim_id = crate::affinity::CpuId(victim as u32);
    let mut ready_dispatchable = None;
    let mut ready_runnable = 0usize;
    // What the victim runs may belong to its cache. How busy the two caches are
    // is looked up here, before any lock of the victim is taken.
    let pull = cache_aware::Pull::between(victim, cpu);
    let stolen = policy::try_with_scheduler(victim_id, |scheduler| {
        // Non-blocking: a contended victim queue is skipped, never spun
        // on. Spinning here holds IRQs masked (SharedRegistryLock), which on
        // x86_64 stalls inbound TLB-shootdown IPIs — the sender then spins
        // to its 10M ack cap, livelocking dynamically-linked user tasks
        // under user-task-smp. Best-effort stealing makes "skip" correct:
        // the slot stays for the lock holder or another thief.
        let mut g = match READY[victim].try_lock() {
            Some(g) => g,
            None => return None,
        };
        let q = match g.as_mut() {
            Some(q) => q,
            None => return None,
        };
        // Linear scan for the BEST slot the strategy permits ([`StealKey`]:
        // an RT task ahead of fair/idle work, the earliest fair deadline
        // among peers), not the first non-hot one. The
        // default impl respects `affinity.allowed`; custom impls may
        // refuse on class/priority/id. Keep one runnable task on the victim:
        // otherwise every idle sibling can race the owner for a freshly-woken
        // singleton and migrate a synchronous endpoint on every handoff.
        // `CURRENT_TASK` accounts for the running slot that Linux includes in
        // `rq->nr_running` but NARF removes from READY while it is executing.
        let now = narf_time::now_cycles();
        let migration_cost = tunables::migration_cost_cycles();
        let victim_running = cpu_running_task(victim_id);
        // A victim past no scheduling point for `NOT_RESCHEDULING_NS` gives
        // its queue nothing back, as for staged wakes (`try_steal_staged`):
        // its last task is taken, and so is a cache-hot one (Linux migrates a
        // hot task once balancing on its behalf keeps failing,
        // `nr_balance_failed > cache_nice_tries`).
        let stalled = cpu_not_rescheduling(victim, now);
        // A victim that runs its queue may keep what belongs to its cache.
        let pull = pull.as_ref().filter(|_| !stalled);
        // A forced idle victim runs none of its tasks.
        let busy = victim_running || stalled || core_sched::forced_idle(victim);
        // Linux `can_migrate_task`: only what the thief's core lets it run.
        let core = core_sched::accepts(cpu);
        let mut dispatchable = 0usize;
        let mut pos: Option<(usize, StealKey)> = None;
        for (index, slot) in q.iter().enumerate() {
            if !slot.awake.executor_runnable() {
                continue;
            }
            let eligibility = user_policy::budget_view(slot, now).eligibility;
            if eligibility == BudgetEligibility::Throttled {
                continue;
            }
            dispatchable += 1;
            // RT tasks are exempt from the cache-hot window
            // ([`migration_hot_for`]); a stalled victim lifts it for all.
            if !mode.admits(slot)
                || !core.admits(slot.awake.core_cookie.load(Ordering::Relaxed))
                || (!stalled && migration_hot_for(slot, now, migration_cost))
            {
                continue;
            }
            let allowed = || {
                let meta = crate::policy::TaskMeta::from_slot_at(slot, now);
                strategy.allow_steal(thief, &meta)
            };
            // Only what this CPU may take can be kept from it: a refusal uses up
            // the time that the task may be held, and has an idle CPU woken.
            let left = pull.map(|pull| allowed() && !pull.refuses(slot));
            if left == Some(false) {
                continue;
            }
            let key = steal_key(slot, eligibility, victim);
            if pos.is_some_and(|(_, best)| !steal_better(key, best)) {
                continue;
            }
            if left.unwrap_or_else(allowed) {
                pos = Some((index, key));
            }
        }
        let pos = pos.map(|(index, _)| index);
        ready_dispatchable = Some(dispatchable);
        ready_runnable = dispatchable + usize::from(victim_running || stalled);
        if !victim_has_stealable_surplus(busy, dispatchable) {
            if let Some(pull) = pull {
                pull.forget_refused();
            }
            return None;
        }
        match pos {
            Some(p) => {
                let slot = q.remove(p);
                if let (Some(scheduler), Some(slot)) = (
                    scheduler.filter(|policy| policy::observes_queue_events(*policy)),
                    slot.as_ref(),
                ) {
                    scheduler.on_task_queue_event(
                        victim_id,
                        policy::TaskQueueEvent::Dequeued {
                            task: policy::TaskMeta::from_slot(slot),
                            reason: policy::TaskDequeueReason::Migrated,
                        },
                    );
                }
                slot
            }
            None => None,
        }
    });
    // ── BUG FIX (intermittent permanent SMP wedge) ──
    // Re-home the stolen slot to the THIEF before it lands on the
    // thief's queue. `awake.cpu` is the CPU a cross-core waker will
    // resched-IPI (see `resched_remote` / `enqueue_on`'s comment),
    // and it is otherwise only refreshed when the slot is POLLED. The
    // steal moved the slot from `victim`'s queue to `cpu`'s queue but
    // left `awake.cpu == victim` (stale). A waker that fires before the
    // thief first polls the slot would then read the stale victim id,
    // check `CPU_HALTED[victim]`, and IPI VICTIM — while the slot
    // actually sits in `READY[thief]` and the thief is the CPU that
    // needs waking. If the thief has halted, that wake is lost and the
    // task strands with awake=true → the connection it serves stalls
    // (the intermittent 200-conn livelock; worse under affinity
    // restriction, which forces more cross-core placement/stealing).
    // Route the steal through `enqueue_on` as well so re-homing, policy
    // lifecycle notification, and the remote reschedule handshake remain
    // one ordered operation.
    let moved = match stolen.flatten() {
        Some(slot) => {
            enqueue_on(cpu, slot, policy::TaskEnqueueReason::Migrated);
            true
        }
        None => false,
    };
    (moved, ready_dispatchable, ready_runnable, pull)
}

#[inline(never)]
fn try_steal_counted_mode(
    victim: usize,
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    mode: StealMode,
) -> Option<usize> {
    // Non-blocking on BOTH the victim's policy slot and its run queue. A
    // blocking `with_scheduler(victim, ..)` here lets idle thieves pile onto a
    // queue-rich victim's `CPU_SCHEDULERS[victim]` lock and starve its own
    // dispatch of the slot (the SPIN-NOT-POLLING stall). Best-effort stealing
    // makes "skip a contended victim" correct: the slot stays for the lock
    // holder or another thief. `None` (slot contended) => this victim yields
    // nothing, same as an empty/contended queue.
    //
    // The ready-queue scan runs out of line and queues what it
    // lifts out itself: this frame holds only the pull, never a
    // slot beside the staged scan's own.
    let (moved, ready_dispatchable, ready_runnable, pull) =
        steal_from_ready(victim, cpu, strategy, mode);
    // `try_with_scheduler` -> None means the victim's policy slot was contended
    // (skip it); the inner closure -> None means no dispatchable slot to steal.
    // Both collapse to "this victim yielded nothing".
    if moved {
        if let Some(pull) = &pull {
            pull.hand_over();
        }
        return Some(ready_runnable);
    }
    // The ready queue offered nothing. If it was actually examined (not just
    // contended, which means its owner or another thief is at it right now),
    // look at the wakes the victim has staged but not yet activated.
    let staged = ready_dispatchable.is_some_and(|dispatchable| {
        try_steal_staged(victim, cpu, strategy, dispatchable, mode, pull.as_ref())
    });
    if let Some(pull) = &pull {
        pull.hand_over();
    }
    staged.then_some(0)
}

/// Most staged entries one pull judges in each holding place. It bounds how
/// long a thief keeps a victim's inbox lock or gate, both of which wakers take
/// with interrupts masked.
///
/// The window is not fixed at the front. A pull that judges a full window and
/// takes nothing starts the next pull on that victim one window further on,
/// and wraps at the end (`StagedWatch::{inbox_skip, parked_skip}`), so entries
/// no thief may take — pinned to the victim, cache-hot, throttled, directly
/// claimed, or stale — do not hide the entries behind them however long the
/// victim stays stalled. The two holding places are ordered differently: the
/// wake inbox is a queue and is scanned oldest first; the parked-wake list is
/// a stack and is scanned newest first.
const STAGED_STEAL_SCAN: usize = 32;

/// How far down a victim's parked-wake list the window may start. The thief
/// has to walk to the window under the gate, one pointer per node, so the
/// reach is bounded: the newest `STAGED_PARKED_REACH + STAGED_STEAL_SCAN`
/// (128) nodes are reachable by successive pulls, older ones only once newer
/// ones have left. The wake inbox is indexed and has no such bound.
const STAGED_PARKED_REACH: usize = 3 * STAGED_STEAL_SCAN;

/// Where the next pull on one victim starts in each of its holding places.
/// Thieves write it, the victim never touches it, so it costs the victim's
/// scheduling paths nothing; a thief reaches it only for a victim whose ready
/// queue offered nothing. Concurrent thieves race benignly.
#[repr(align(64))]
struct StagedWatch {
    /// Where the next pull's window starts in the victim's wake inbox,
    /// counted from the oldest entry.
    inbox_skip: AtomicUsize,
    /// The same for its parked-wake list, counted from the newest node.
    parked_skip: AtomicUsize,
}

static STAGED_WATCH: [StagedWatch; narf_lib::percpu::MAX_CPUS] = [const {
    StagedWatch {
        inbox_skip: AtomicUsize::new(0),
        parked_skip: AtomicUsize::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// Where this pull's window starts in a holding place of `len` entries, given
/// where the last fruitless pull left `cursor`. A cursor past the end, or past
/// `reach`, starts over at the front.
#[inline]
fn staged_window_start(cursor: &AtomicUsize, len: usize, reach: usize) -> usize {
    let start = cursor.load(Ordering::Relaxed);
    if start >= len || start > reach {
        0
    } else {
        start
    }
}

/// Leave `cursor` for the next pull. A pull that took an entry keeps its
/// window: the entry behind the taken one has moved into it. One that took
/// nothing moves a window on, or back to the front when there is no further
/// window within `len` and `reach`.
#[inline]
fn staged_window_advance(cursor: &AtomicUsize, start: usize, len: usize, reach: usize, took: bool) {
    let moved_on = start.saturating_add(STAGED_STEAL_SCAN);
    let next = if took {
        start
    } else if moved_on < len && moved_on <= reach {
        moved_on
    } else {
        0
    };
    if cursor.load(Ordering::Relaxed) != next {
        cursor.store(next, Ordering::Relaxed);
    }
}

impl StagedWatch {
    /// Nothing is staged: the windows start over at the front.
    #[inline]
    fn forget(&self) {
        if self.inbox_skip.load(Ordering::Relaxed) != 0 {
            self.inbox_skip.store(0, Ordering::Relaxed);
        }
        if self.parked_skip.load(Ordering::Relaxed) != 0 {
            self.parked_skip.store(0, Ordering::Relaxed);
        }
    }
}

/// Judge one window of `victim`'s woken parked tasks and lift out
/// the best stealable one. `None` ends the staged attempt (a lock
/// was contended, or the floor allows no take); `Some(None)` took
/// nothing and the wake inbox may still offer a task. Out of line:
/// the pinned window and the judged slot must not sit in
/// [`try_steal_staged`]'s frame under its enqueue.
#[inline(never)]
fn take_staged_parked(
    victim: usize,
    woken: usize,
    enqueued: usize,
    ready_dispatchable: usize,
    pull: Option<&cache_aware::Pull>,
    floor_allows: &dyn Fn(usize) -> bool,
    stealable: &dyn Fn(&TaskSlot) -> Option<StealKey>,
) -> Option<Option<TaskSlot>> {
    // Woken parked tasks first, found through their activation nodes: judging
    // them is also what turns the node count into a task count, which the
    // floor needs before anything is taken from either place.
    let watch = &STAGED_WATCH[victim];
    let mut pinned = [core::ptr::null::<WakeCell>(); STAGED_STEAL_SCAN];
    let mut count = 0;
    let start = staged_window_start(&watch.parked_skip, woken, STAGED_PARKED_REACH);
    {
        let inbox = &PARKED_WAKE_INBOX[victim];
        // Like every other lock on the victim, the gate is only tried: a
        // waker or another thief is at this inbox right now, and an idle
        // CPU never spins on a victim.
        let Some(_gate) = inbox.gate.try_lock() else {
            return None;
        };
        let mut node = inbox.head.load(Ordering::Relaxed).cast_const();
        // Walk to the window. `woken` was read before the gate, so the
        // list may have become shorter; then the window is empty and the
        // cursor goes back to the front below.
        for _ in 0..start {
            if node.is_null() {
                break;
            }
            // SAFETY: linked under the gate, hence kept alive by the
            // inbox's reference; links change only under the gate.
            node = unsafe { (*node).wake_next.load(Ordering::Relaxed) };
        }
        while !node.is_null() && count < STAGED_STEAL_SCAN {
            // SAFETY: a node linked under the gate is kept alive by the
            // inbox's reference; this takes one more for the thief, so
            // the cell outlives the gate whatever the owner's drain does
            // next. Links change only under the gate.
            unsafe {
                WakeRef::increment_strong_count(node);
                pinned[count] = node;
                node = (*node).wake_next.load(Ordering::Relaxed);
            }
            count += 1;
        }
    }
    // `None`: the parked set is contended and nothing could be counted.
    // Otherwise whether the floor allows a take, and the slot taken.
    let judged = PARKED[victim].try_lock().map(|mut parked| {
        let Some(slots) = parked.as_mut() else {
            return (false, None);
        };
        let mut real = 0usize;
        let mut candidate = None;
        for node in &pinned[..count] {
            // SAFETY: pinned above until the loop after this lock scope.
            let cell = unsafe { &**node };
            // `for_cell` matches the token, the task id and the cell
            // itself, so a node whose task has left selects nothing.
            let Some((index, entry)) = slots.for_cell(victim, cell) else {
                continue;
            };
            // A node can outlive its wake: the task ran under a direct
            // handoff and sleeps again, or is being run that way now.
            if !entry.slot.awake.executor_runnable() {
                continue;
            }
            real += 1;
            if let Some(key) = stealable(&entry.slot) {
                let better = candidate
                    .as_ref()
                    .is_none_or(|(_, _, _, best)| steal_better(key, *best));
                if better {
                    candidate = Some((index, entry.slot.id, *node, key));
                }
            }
        }
        // Nodes outside this window are taken at face value.
        let runnable = ready_dispatchable
            .saturating_add(enqueued)
            .saturating_add(real)
            .saturating_add(woken.saturating_sub(count));
        if !floor_allows(runnable) {
            if let Some(pull) = pull {
                pull.forget_refused();
            }
            return (false, None);
        }
        let taken =
            candidate.and_then(|(index, id, node, _)| Some((slots.take(index, id)?.slot, node)));
        (true, taken)
    });
    // The slot is the thief's now and its parked token is clear, so
    // nothing can link the node again; take it off the victim's list
    // before the task goes anywhere. This is the one acquisition on the
    // victim that waits. By now it cannot be skipped — the task must not
    // run with its node left behind — and what it waits for is a leaf:
    // whoever holds the gate links or unlinks a node, or pins a window,
    // and lets go without taking another lock or calling out.
    // `PARKED[victim]` is no longer held while it waits.
    let judged = judged.map(|(allowed, taken)| {
        let slot = taken.map(|(slot, node)| {
            // SAFETY: still pinned; the pins are dropped just below.
            unlink_parked_wake(victim, unsafe { &*node });
            slot
        });
        (allowed, slot)
    });
    // Outside every lock: a pin can be the last reference to a cell whose
    // task exited after the gate was released.
    for node in &pinned[..count] {
        // SAFETY: each entry holds the reference taken under the gate.
        unsafe { WakeRef::decrement_strong_count(*node) };
    }
    let (allowed, taken) = judged?;
    if !allowed {
        return None;
    }
    // An empty window means the list ended before it; count it as the end.
    let seen_len = if count == 0 { 0 } else { woken };
    staged_window_advance(
        &watch.parked_skip,
        start,
        seen_len,
        STAGED_PARKED_REACH,
        taken.is_some(),
    );
    Some(taken)
}

/// Idle balance over woken tasks `victim` has not activated yet (Linux
/// `sched_balance_newidle`, extended to what Linux would already have on the
/// run queue).
///
/// A woken task is in one of three places: `READY[victim]`, `WAKE_INBOX[victim]`
/// (another CPU enqueued it) or `PARKED[victim]` with a node on
/// `PARKED_WAKE_INBOX[victim]` (it was asleep). Only the owner moves the last
/// two into `READY`, at an executor boundary. While the owner is inside a
/// non-yielding section those tasks are runnable but unreachable, so an idle
/// thief takes one directly.
///
/// The rules are the ready-queue steal's, unchanged: the task must be
/// dispatchable, permitted by the strategy (hard affinity at least), outside
/// the cache-hot window, and the victim must keep one runnable or running task
/// — with staged wakes now counted as runnable, as `select_fork_cpu` already
/// counts them. A healthy CPU that is idle with a single staged wake is
/// therefore left to take it itself; it has been kicked. A victim that is not
/// rescheduling ([`cpu_not_rescheduling`]) keeps neither its last wake nor a
/// hot one: nothing it holds runs until it comes back. The count is of
/// tasks: the parked-wake gauge counts nodes, and a node can outlive its wake,
/// so the woken sleepers are judged first and the floor is applied to what
/// they turn out to be before anything is taken from either place.
///
/// The parked case decides ownership under `PARKED[victim]`, the lock the
/// owner's drain, a direct-handoff claim and wake-time placement all take, so
/// exactly one of them gets the slot. The staged nodes only say where to look:
/// they are pinned under the inbox gate, which is released before anything is
/// evaluated, so the gate stays a leaf held for pointer work alone. Whatever
/// happened to a node in between, the parked set is the authority — a node
/// whose task has left, gone back to sleep or been claimed selects nothing.
///
/// An idle CPU never waits on a victim: the wake inbox, the gate (to pin) and
/// the parked set are all only tried, and a contended one ends the attempt.
/// The single exception comes after the decision. Once the thief has taken a
/// parked slot it must unlink that task's node before the task runs anywhere,
/// and for that it waits for the gate — a leaf whose holders link, unlink or
/// pin and release without taking another lock or calling out — holding no
/// other lock of the victim while it does.
///
/// The wake-inbox case has to judge slots in place, so the eligibility checks
/// (budget view, steal strategy) run under the inbox lock, as the ready-queue
/// steal runs them under the ready-queue lock. No scheduler ownership lock is
/// taken while it is held.
#[inline(never)]
fn try_steal_staged(
    victim: usize,
    cpu: usize,
    strategy: &dyn crate::steal::StealStrategy,
    ready_dispatchable: usize,
    mode: StealMode,
    pull: Option<&cache_aware::Pull>,
) -> bool {
    let enqueued = WAKE_INBOX_LEN[victim].load(Ordering::Acquire);
    let woken = PARKED_WAKE_INBOX[victim].len.load(Ordering::Acquire);
    let watch = &STAGED_WATCH[victim];
    if enqueued == 0 && woken == 0 {
        watch.forget();
        return false;
    }
    let victim_id = crate::affinity::CpuId(victim as u32);
    let now = narf_time::now_cycles();
    let running = cpu_running_task(victim_id);
    // Awake and past no scheduling point for `NOT_RESCHEDULING_NS`, by the
    // victim's own pass stamp: inside a long poll or kernel section, or stuck
    // in executor maintenance (deferred destructors, slab drain, sleep pumps,
    // timer wheel, where `CURRENT_TASK` is clear), possibly with interrupts
    // masked. What is staged there waits for it.
    let stalled = cpu_not_rescheduling(victim, now);
    // The floor: taking one task must leave the victim a runnable or running
    // one. With `runnable` staged-or-queued tasks that holds when there are
    // two, or one and the victim is busy — running a task, or stalled. A
    // healthy idle CPU keeps its last wake; it has been kicked and is about
    // to run it.
    let floor_allows = |runnable: usize| runnable > 1 || (runnable == 1 && (running || stalled));
    // First on the gauges, without a lock. They can only overcount — a node
    // is counted whether or not its task is still runnable — so a refusal
    // here is final, and an acceptance is checked again below against the
    // tasks themselves.
    if !floor_allows(
        ready_dispatchable
            .saturating_add(enqueued)
            .saturating_add(woken),
    ) {
        return false;
    }
    let thief = crate::affinity::CpuId(cpu as u32);
    let migration_cost = tunables::migration_cost_cycles();
    // The cache-hot window protects a warm cache the task would get back
    // shortly. A stalled victim gives it nothing back: the task waits however
    // warm its cache is (Linux likewise migrates a hot task once balancing on
    // its behalf keeps failing, `nr_balance_failed > cache_nice_tries`).
    // RT tasks are exempt either way ([`migration_hot_for`]). Returns the
    // slot's steal key when it may be taken, so each holding place yields
    // its best candidate rather than its first. The preference for a cache is
    // lifted the same way.
    let pull = pull.filter(|_| !stalled);
    let core = core_sched::accepts(cpu);
    let stealable = |slot: &TaskSlot| -> Option<StealKey> {
        if !slot.awake.executor_runnable()
            || !mode.admits(slot)
            || !core.admits(slot.awake.core_cookie.load(Ordering::Relaxed))
        {
            return None;
        }
        let eligibility = user_policy::budget_view(slot, now).eligibility;
        if eligibility == BudgetEligibility::Throttled
            || (!stalled && migration_hot_for(slot, now, migration_cost))
            || !strategy.allow_steal(thief, &crate::policy::TaskMeta::from_slot_at(slot, now))
            || pull.is_some_and(|pull| pull.refuses(slot))
        {
            return None;
        }
        Some(steal_key(slot, eligibility, victim))
    };

    // Woken parked tasks first, found through their activation nodes: judging
    // them is also what turns the node count into a task count, which the
    // floor needs before anything is taken from either place.
    if woken != 0 {
        match take_staged_parked(
            victim,
            woken,
            enqueued,
            ready_dispatchable,
            pull,
            &floor_allows,
            &stealable,
        ) {
            None => return false,
            Some(Some(slot)) => {
                note_staged_pull();
                enqueue_on(cpu, slot, policy::TaskEnqueueReason::Migrated);
                return true;
            }
            Some(None) => {}
        }
    }

    // Cross-CPU enqueues. Every entry is a runnable task, so the gauge the
    // floor was checked against is exact for this place. The victim has not
    // admitted these yet (its policy sees them at drain), so there is no
    // dequeue to report; the thief admits the task as the victim would have.
    if enqueued == 0 {
        return false;
    }
    let taken = WAKE_INBOX[victim].try_lock().and_then(|mut inbox| {
        let len = inbox.len();
        let start = staged_window_start(&watch.inbox_skip, len, usize::MAX);
        let mut best: Option<(usize, StealKey)> = None;
        for (position, (slot, _)) in inbox.iter().enumerate().skip(start).take(STAGED_STEAL_SCAN) {
            if let Some(key) = stealable(slot) {
                if best.is_none_or(|(_, best_key)| steal_better(key, best_key)) {
                    best = Some((position, key));
                }
            }
        }
        let position = best.map(|(position, _)| position);
        staged_window_advance(
            &watch.inbox_skip,
            start,
            len,
            usize::MAX,
            position.is_some(),
        );
        let taken = inbox.remove(position?);
        WAKE_INBOX_LEN[victim].store(inbox.len(), Ordering::Release);
        taken
    });
    let Some((slot, reason)) = taken else {
        return false;
    };
    let reason = match reason {
        policy::TaskEnqueueReason::Admitted => policy::TaskEnqueueReason::Admitted,
        _ => policy::TaskEnqueueReason::Migrated,
    };
    note_staged_pull();
    enqueue_on(cpu, slot, reason);
    true
}

/// A pending RT pull per CPU: victim CPU + 1, zero when none. Recorded
/// by a wake that could not move its RT wakee, or by the periodic
/// balance pass on a CPU running weaker work; carried out at that CPU's
/// next executor round, where taking the victim's queue locks and
/// enqueueing locally are legal (the tick/wake contexts that record it
/// must not). Linux runs the same deferral through `SCHED_SOFTIRQ`.
static RT_PULL_PENDING: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Ask `cpu` to pull a blocked RT task from `victim` at its next
/// executor round, and request a reschedule so a weaker task running
/// there yields to that round promptly.
pub(crate) fn request_rt_pull(cpu: usize, victim: usize) {
    if cpu >= RT_PULL_PENDING.len() || victim >= RT_PULL_PENDING.len() || cpu == victim {
        return;
    }
    RT_PULL_PENDING[cpu].store(victim as u32 + 1, Ordering::Release);
    NEED_RESCHED[cpu].store(true, Ordering::Release);
}

/// Executor-round half of [`request_rt_pull`]: take the best RT task on
/// `victim` that would preempt this CPU's current task. Revalidated
/// against the live current priority — if this CPU has since dispatched
/// stronger work, nothing is pulled.
fn run_pending_rt_pull(cpu: usize) {
    let victim = RT_PULL_PENDING[cpu].swap(0, Ordering::AcqRel);
    if victim == 0 || !STEAL_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let current = current_priority(cpu);
    if current == CurrentPriority::Unknown {
        return;
    }
    if let Some(strategy) = crate::steal::snapshot() {
        let _ = try_steal_counted_mode(
            victim as usize - 1,
            cpu,
            &**strategy,
            StealMode::RealtimePull(current),
        );
    }
}

/// The victim a periodic RT pull should take from, for a CPU running
/// (`class`, `priority`): another CPU whose current RT or DL task
/// blocks a queued RT task that would preempt this CPU and may run
/// here. The strongest such queued RT task wins. Bounded and
/// non-blocking for the tick: only CPUs publishing an RT/DL current
/// and an RT class bit are scanned, each queue under `try_lock`, at
/// most 128 entries — the push side (wake/enqueue/tick on the
/// overloaded CPU) covers anything this scan cannot see.
pub(crate) fn rt_pull_victim(cpu: usize, class: SchedClass, priority: Priority) -> Option<usize> {
    // An RT or DL current here cannot be preempted by a queued RT task.
    if matches!(class, SchedClass::Realtime | SchedClass::Deadline)
        || !STEAL_ENABLED.load(Ordering::Acquire)
        || isolation::is_isolated(cpu)
    {
        return None;
    }
    let now = narf_time::now_cycles();
    let mut best: Option<(usize, Priority)> = None;
    for victim in isolation::balanced(narf_lib::smp::online_bitmap().without(cpu)).iter() {
        let CurrentPriority::Known(victim_class, victim_priority) = current_priority(victim) else {
            continue;
        };
        if !matches!(victim_class, SchedClass::Realtime | SchedClass::Deadline)
            || RUNNABLE_STATE[victim].class_mask.load(Ordering::Acquire)
                & (1u8 << SchedClass::Realtime.rank())
                == 0
        {
            continue;
        }
        let Some(queue) = READY[victim].try_lock() else {
            continue;
        };
        let Some(queue) = queue.as_ref() else {
            continue;
        };
        for slot in queue.iter().take(128) {
            if slot.spec.class != SchedClass::Realtime
                || slot.rt_reservation.is_some()
                || !slot.spec.affinity.allowed.contains(CpuId(cpu as u32))
                || (slot.awake.mm.is_user() && !user_task_smp_enabled())
                || !priority_blocked_by(
                    SchedClass::Realtime,
                    slot.spec.priority,
                    CurrentPriority::Known(victim_class, victim_priority),
                )
                || !priority_outranks(
                    SchedClass::Realtime,
                    slot.spec.priority,
                    CurrentPriority::Known(class, priority),
                )
                || !slot_is_dispatchable(slot, now)
            {
                continue;
            }
            if best.is_none_or(|(_, best_priority)| slot.spec.priority.raw() < best_priority.raw())
            {
                best = Some((victim, slot.spec.priority));
            }
        }
    }
    best.map(|(victim, _)| victim)
}

#[inline]
fn note_staged_pull() {
    let pulls = &local_scheduler_telemetry().staged_pulls;
    pulls.store(
        pulls.load(Ordering::Relaxed).wrapping_add(1),
        Ordering::Relaxed,
    );
}

/// Staged wakes pulled by idle CPUs since boot, summed over CPUs.
#[doc(hidden)]
pub fn __test_staged_pulls() -> u64 {
    sum_scheduler_telemetry(|telemetry| &telemetry.staged_pulls)
}

/// Worker-AP entry: the per-CPU run loop that an AP enters after
/// bring-up. Equivalent to `run_until_empty` but never returns —
/// when both this CPU's queue and every steal target are empty,
/// halts until an IRQ delivers a wake.
///
/// Reports a QSBR quiescent state immediately before the halt so
/// `narf_rcu::sync` can advance even when this CPU has gone idle.
/// Without this, an AP that polled one task and then halted would
/// leave its `last_quiescent` stuck below the current epoch and
/// stall every subsequent grace period kernel-wide.
fn park_for_cpu_lifecycle(cpu: usize) -> bool {
    let cpu_id = CpuId(cpu as u32);
    let state = policy::cpu_state(cpu_id);
    if matches!(state, CpuState::Active | CpuState::Idle) {
        return false;
    }
    if cpu_hotplug::is_dying(cpu) {
        cpu_hotplug::play_dead(cpu);
    } else if user_task_smp_enabled() {
        // As before the other idle halts: a user task that parked may have left
        // interrupts off, and a parked CPU still takes them.
        // SAFETY: between polls, with no scheduler lock held.
        unsafe { narf_arch::enable_interrupts() };
    }
    // The CPU that asked goes on at the acknowledgement: it may stop this one
    // at any instruction from there on, or take over what it retired to RCU
    // (`rcutree_report_cpu_dead` comes before `rcutree_migrate_callbacks`). So
    // do what was left to this CPU, which no other does and which its executor
    // does not get to again (`smpcfd_dying_cpu`: "irq_work_run()"), and see to
    // the retired objects first. Afterwards take no lock until it is offline.
    if state == CpuState::Draining && cpu_lifecycle::drain_acknowledged(cpu) {
        narf_rcu::reenter_idle();
    } else {
        if narf_lib::deferred_wake::has_pending_local() {
            let _ = narf_lib::deferred_wake::drain_and_wake();
        }
        narf_rcu::advance_epoch_if_pending();
        narf_rcu::report_idle();
    }
    if state == CpuState::Draining {
        cpu_lifecycle::acknowledge_drain(cpu);
    }
    narf_memory::tlb_shootdown::mark_idle(cpu as u32);

    let interrupts_were_enabled = narf_arch::interrupts_enabled();
    if interrupts_were_enabled {
        // SAFETY: between polls with no scheduler lock held. The matching
        // enable below restores the executor's normal IRQ state.
        unsafe { narf_arch::disable_interrupts() };
    }
    CPU_HALTED[cpu].store(true, Ordering::SeqCst);
    core::sync::atomic::fence(Ordering::SeqCst);
    // Consume the request that brought this CPU here, before looking at the
    // state: `resched_remote` reads one still set on a halted CPU as a kick
    // under way, and the request that ends the park would send none.
    NEED_RESCHED[cpu].swap(false, Ordering::SeqCst);

    let state_after_publish = policy::cpu_state(cpu_id);
    if state_after_publish == CpuState::Draining {
        cpu_lifecycle::acknowledge_drain(cpu);
    }
    let dying = cpu_hotplug::is_dying(cpu);
    if dying || matches!(state_after_publish, CpuState::Active | CpuState::Idle) {
        CPU_HALTED[cpu].store(false, Ordering::SeqCst);
        narf_memory::tlb_shootdown::mark_busy(cpu as u32);
        narf_rcu::exit_idle();
        if interrupts_were_enabled {
            // SAFETY: restores the state masked above.
            unsafe { narf_arch::enable_interrupts() };
        }
        return dying;
    }

    if interrupts_were_enabled {
        // Fold the parked halt into idle accounting like the other
        // production halts: the CPU is genuinely halted, and if it
        // later returns to service the parked interval must not be
        // charged to busy. The spin fallback below is active
        // polling, not a halt, so it stays uncredited.
        let idle = cputime::idle_enter();
        // As in `enter_idle_state`: the switch to idle may have left work, which
        // the next round does. A draining CPU does it when it is offline, or
        // runs again.
        if (state_after_publish == CpuState::Draining
            || !narf_lib::deferred_wake::has_pending_local())
            && !cpu_lifecycle::parked_idle()
        {
            // SAFETY: IRQs were disabled above. This is the architecture's
            // atomic enable/halt/disable sequence, so a bring-up IPI cannot be
            // lost in the final state-check-to-halt window.
            unsafe { narf_arch::idle_halt_then_disable() };
        }
        cputime::idle_exit(idle);
    } else {
        core::hint::spin_loop();
    }
    CPU_HALTED[cpu].store(false, Ordering::SeqCst);
    narf_memory::tlb_shootdown::mark_busy(cpu as u32);
    narf_rcu::exit_idle();
    if interrupts_were_enabled {
        // SAFETY: restores the state masked above.
        unsafe { narf_arch::enable_interrupts() };
    }
    true
}

pub fn run_forever() -> ! {
    steal::register_current_cpu();
    #[cfg(feature = "instruction-quantum")]
    instructions::init_current_cpu();
    let cpu = narf_lib::percpu::current_cpu();
    let cpu = if cpu < narf_lib::percpu::MAX_CPUS {
        cpu
    } else {
        0
    };
    // An AP restarted after `cpu_lifecycle::stop_parked` arrives here with
    // its park's idle marks still set: clear them, or TLB shootdowns would
    // keep skipping a CPU that runs tasks again. (RCU needs nothing: the
    // executor leaves RCU idle before every poll.)
    CPU_HALTED[cpu].store(false, Ordering::SeqCst);
    narf_memory::tlb_shootdown::mark_busy(cpu as u32);
    cpu_hotplug::note_start(cpu);
    // Prepare this CPU's queues, workqueue pools and timer bases
    // before it is published Active: after that, wakes and work
    // can land here from any context, and none of them may
    // allocate under a lock. Idempotent for a restarted AP.
    prepare_cpu(cpu);
    // APs enter the scheduler here after architecture bring-up. Publish
    // execution availability even if the first queue is empty; the first
    // run_until_empty pass then emits the matching Idle edge before halt.
    policy::notify_cpu_state(CpuId(cpu as u32), CpuState::Active, None);
    // Inside the executor for good, idle halts included.
    let _executor = ExecutorScope::enter(cpu);
    loop {
        if park_for_cpu_lifecycle(cpu) {
            continue;
        }
        run_until_empty();
        if park_for_cpu_lifecycle(cpu) {
            continue;
        }
        // `run_until_empty` returns as soon as the queue is empty. A timer
        // interrupt taken during the last task has only raised its softirq,
        // and a raised timer is no longer the clockevent's next event: run it
        // now (Linux runs it at `irq_exit`), or this CPU halts over it.
        if narf_time::hrtimer::hrtimer_run_softirq() > 0 {
            continue;
        }
        // See run_until_empty's idle path: under user-task SMP an AP
        // must re-enable IRQs before halting so it can wake to service
        // a peer's TLB-shootdown IPI (a parked user task left IF=0),
        // and before the RCU drain below, which may run destructors.
        if user_task_smp_enabled() {
            // SAFETY: between-polls idle; no IRQ-unsafe lock held.
            unsafe {
                narf_arch::enable_interrupts();
            }
        }
        // RCU maintenance before idling: open the next grace-period epoch
        // if this CPU still holds deferred reclamations, so peers' reports
        // can release them while we halt.
        narf_rcu::advance_epoch_if_pending();
        // Idle path: declare ourselves out of RCU consideration so
        // `sync()` doesn't block on an asleep CPU. We re-adopt the
        // live epoch on our first `report_quiescent` after wake.
        // Safe at this point because `run_until_empty` only returns
        // between polls, and read guards may not span awaits per
        // rcu/ §3.7.
        narf_rcu::report_idle();
        // ── Dekker-participating empty-queue halt ──
        // This is the OTHER idle halt (run_until_empty's covers a CPU whose
        // queue still holds parked slots; this one covers a CPU whose queue
        // is EMPTY — exactly where a fresh spawn lands). It used to be a
        // bare `halt_until_irq()` OUTSIDE the CPU_HALTED protocol, which
        // broke the spawn kick twice over: `enqueue_on`'s `resched_remote`
        // saw halted=false and SKIPPED the IPI, and even a sent IPI could
        // be consumed in the check→HLT window (the documented
        // `halt_until_irq` race). Publish HALTED, fence, RE-CHECK the
        // queue + pending deferred wakes, and commit with the atomic
        // `sti;hlt;cli` — the same handshake as run_until_empty's idle
        // path, minus wheel/budget deadline handling (an empty CPU has no
        // queued sleepers or budget replenishments to serve).
        let next_deadline = narf_time::hrtimer::next_event_cycles_local();
        let idle_plan = narf_power_core::executor::prepare_idle(narf_power_core::IdleHints {
            cpu,
            now_cycles: narf_time::now_cycles(),
            next_deadline_cycles: next_deadline,
        });
        let race_free_halt = narf_time::tick_reliable() && narf_arch::interrupts_enabled();
        if race_free_halt {
            // SAFETY: re-enabled below (or by the sti;hlt;cli halt).
            // Masking IRQs across the halted-publish + re-scan + HLT is
            // what closes the IPI-before-HLT race.
            unsafe {
                narf_arch::disable_interrupts();
            }
        }
        if race_free_halt {
            narf_time::clockevent::set_idle_tick(may_stop_tick(idle_plan.stop_tick()), None);
        }
        narf_memory::tlb_shootdown::mark_idle(cpu as u32);
        // As in run_until_empty: idle word first, then CPU_HALTED and fence.
        let armed = idle_word_arm(cpu, race_free_halt && idle_plan.polls());
        CPU_HALTED[cpu].store(true, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let work_arrived = {
            // Authoritative O(1) resched check first (Linux `need_resched()`),
            // consumed via swap; the queue / deferred-wake / wake-list checks
            // below remain the backstop.
            let need = WAKE_PENDING[cpu].swap(false, Ordering::SeqCst)
                | NEED_RESCHED[cpu].swap(false, Ordering::SeqCst);
            let nonempty = READY[cpu]
                .lock()
                .as_ref()
                .map(|d| !d.is_empty())
                .unwrap_or(false);
            // `wake_list_pending` is load-bearing here, not just an optimization:
            // a cross-core `enqueue_on` stages the task on WAKE_LIST[cpu] (NOT
            // READY[cpu]) and its `resched_remote` kick is skipped while this CPU
            // still reads halted=false. Without re-scanning the wake list under
            // the published-HALTED fence, that wake is slept over indefinitely
            // (a tickless idle AP has no periodic IRQ to rescue it). Mirrors
            // Linux `current_clr_polling_and_test()` before HLT (idle.c).
            need || nonempty
                || narf_lib::deferred_wake::has_pending_local()
                || wake_list_pending(cpu)
                // Raised since the softirq run above, as in run_until_empty.
                || narf_time::softirq_pending_local()
        };
        if work_arrived {
            CPU_HALTED[cpu].store(false, Ordering::SeqCst);
            idle_word_disarm(cpu);
            narf_memory::tlb_shootdown::mark_busy(cpu as u32);
            narf_rcu::exit_idle();
            if race_free_halt {
                // SAFETY: restore the IRQ state we masked above; work is
                // already queued so we loop straight back to polling.
                unsafe {
                    narf_arch::enable_interrupts();
                }
            }
            continue;
        }
        schedstat::note_goidle();
        if race_free_halt {
            let idle_t0 = narf_time::now_cycles();
            let entered = if next_deadline.is_some_and(|deadline| idle_t0 >= deadline) {
                false
            } else {
                // As in `run_until_empty`: the hint is raised only once the
                // CPU is past the deadline check and about to enter the wait.
                note_idle_core(cpu);
                refresh_idle_scan(cpu, idle_t0);
                let idle = cputime::idle_enter();
                note_idle_state(cpu, Some(&idle_plan));
                // SAFETY: IRQs are masked and the final wake check passed;
                // see run_until_empty for the polling wake word.
                let entered = unsafe { enter_idle_state(cpu, idle_plan, armed) };
                note_idle_state(cpu, None);
                cputime::idle_exit(idle);
                entered
            };
            let elapsed = narf_time::now_cycles().wrapping_sub(idle_t0);
            CPU_HALTED[cpu].store(false, Ordering::SeqCst);
            idle_word_disarm(cpu);
            narf_memory::tlb_shootdown::mark_busy(cpu as u32);
            narf_rcu::exit_idle();
            // SAFETY: restore the enabled state this idle path runs with.
            unsafe {
                narf_arch::enable_interrupts();
            }
            if entered {
                narf_power_core::executor::reflect_idle(cpu, idle_plan, elapsed);
            }
            if next_deadline.is_some() {
                narf_time::hrtimer::hrtimer_run_softirq();
            }
        } else {
            // Unreliable-tick / IF=0 contexts (kernel-test, InitialCount
            // fallback): the bounded `halt_until_irq` (spin when IF=0)
            // keeps the pre-existing behaviour. Fold it into idle
            // accounting too: with IRQs enabled it is a real HLT, and
            // masked it degrades to a single spin hint whose folded
            // delta is negligible. The wait is entered unconditionally,
            // so the hint is raised here, as above.
            note_idle_core(cpu);
            refresh_idle_scan(cpu, narf_time::now_cycles());
            let idle = cputime::idle_enter();
            narf_arch::halt_until_irq();
            cputime::idle_exit(idle);
            CPU_HALTED[cpu].store(false, Ordering::SeqCst);
            idle_word_disarm(cpu);
            narf_memory::tlb_shootdown::mark_busy(cpu as u32);
            narf_rcu::exit_idle();
        }
    }
}

/// Tiny convenience: Future that returns Pending once, then Ready.
/// `block_on`-equivalent `yield` point for cooperative tasks that just
/// want to give the executor a chance to run peers.
#[derive(Debug)]
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.yielded {
            Poll::Ready(())
        } else {
            this.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

pub fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}

/// Background-pump registry — fn-pointer hooks that scheduler-blocking
/// busy-waits should tick periodically so subsystems whose forward
/// progress depends on regular polling (FB drain, cursor renderer,
/// future audio drain) don't freeze while a sync caller spins on
/// hardware.
///
/// Shape: fixed-size lock-free static array of `usize` (transmuted
/// `fn()` pointers). Registration is boot-only and NOT idempotent:
/// registering the same fn pointer twice fills two slots, so callers
/// register exactly once per subsystem (each site guards with a
/// static `AtomicBool`).
///
/// `MAX_PUMPS` must exceed every pump that can register in one boot.
/// Kernel-test boots register every fixture pump: the eight NIC
/// TX-timeout fixtures alone fill eight nested slots, and the NVMe
/// request-gate test (#2583) is the ninth — with the old bound of 8
/// it panicked with `sleep_pumps: registry full` on x86_64
/// (main oracles 46066902784 @ 5658292 and 46087799593 @ 68ed507).
/// The bound is 32 to leave headroom for future fixture pumps; the
/// cost is two 32-entry static arrays, and `run_slots` stops at the
/// first empty slot, so iteration cost is unchanged.
///
/// Used by:
/// - `userspace::handlers::sys_sleep`'s busy-wait
/// - Driver sync spin loops (NVMe, AHCI, NIC TX poll) — added so
///   a stuck device doesn't freeze the cursor / FB / serial
pub mod sleep_pumps {
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    const MAX_PUMPS: usize = 32;
    pub type Pump = fn();

    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicUsize = AtomicUsize::new(0);
    /// IO/timer pumps (serial backstop, POSIX/TCP timers, FB drain). Run from
    /// BOTH the executor's own idle/busy branches (`run_io`) and nested
    /// sync-waits (`run`).
    static SLOTS: [AtomicUsize; MAX_PUMPS] = [Z; MAX_PUMPS];
    /// Pumps that are ONLY useful from a NESTED `run()` — a boot-init / syscall
    /// sync-wait that blocks the executor loop. The executor-step pump lives
    /// here: its `poll_one_round()` is REDUNDANT inside `run_until_empty`'s own
    /// idle branch (the loop already polls) and injecting it there put its cost
    /// into the wake→dispatch hop (the redis PING p99 tail). Excluded from
    /// `run_io`, included in `run`.
    static NESTED_SLOTS: [AtomicUsize; MAX_PUMPS] = [Z; MAX_PUMPS];
    /// The device models of kernel tests ([`register_device_model`]).
    static MODEL_SLOTS: [AtomicUsize; MAX_PUMPS] = [Z; MAX_PUMPS];

    fn register_in(slots: &[AtomicUsize], p: Pump) {
        let p_addr = p as usize;
        for slot in slots.iter() {
            if slot
                .compare_exchange(0, p_addr, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
        panic!("sleep_pumps: registry full ({} slots)", MAX_PUMPS);
    }

    /// Register an IO/timer pump (runs in both the executor loop and nested waits).
    pub fn register(p: Pump) {
        register_in(&SLOTS, p);
    }

    /// Register a pump that runs ONLY from nested `run()` calls, never from the
    /// executor's own idle/busy pump path — for work that duplicates what the
    /// executor loop already does (e.g. the executor-step pump).
    pub fn register_nested_only(p: Pump) {
        register_in(&NESTED_SLOTS, p);
    }

    /// Register a kernel test's model of a device: what the hardware does by
    /// itself while a driver waits for it. It runs in every nested wait, also
    /// where the other pumps do not because the waiter holds a spin lock, as a
    /// driver may that waits for a register. So it takes no lock of a driver.
    #[doc(hidden)]
    pub fn register_device_model(p: Pump) {
        register_in(&MODEL_SLOTS, p);
    }

    /// Let the device models go on, with the kernel's rights. Only a kernel test
    /// has any.
    pub(crate) fn step_device_models() {
        if MODEL_SLOTS[0].load(Ordering::Acquire) != 0 {
            let _scope = crate::domain_scope::KernelWorkScope::enter();
            run_slots(&MODEL_SLOTS);
        }
    }

    fn run_slots(slots: &[AtomicUsize]) {
        for slot in slots.iter() {
            let p = slot.load(Ordering::Acquire);
            if p == 0 {
                return;
            }
            // SAFETY: slot was populated by `register*` with a valid `Pump`
            // (`fn()`), and the static lifetime is the kernel's.
            let f: Pump = unsafe { core::mem::transmute(p) };
            f();
        }
    }

    /// Full run: IO/timer pumps + nested-only pumps. Called from nested
    /// sync-waits (boot-init, blocking syscalls) where the executor loop is
    /// blocked and cannot advance peers itself. While the caller has a
    /// [`NestedBlock`], only the IO/timer pumps run. The wait may be for
    /// another CPU, so its flush and barrier requests are answered first.
    ///
    /// The pumps belong to other drivers: they run with the kernel's rights and
    /// allocations, not the caller's, and not at all while the caller holds a
    /// spin lock or serves an interrupt
    /// ([`run_kernel_work`](crate::domain_scope::run_kernel_work)).
    pub fn run() {
        narf_lib::sync::service_masked_spin();
        step_device_models();
        crate::domain_scope::run_kernel_work(|| {
            // As in `bridge_pump`.
            let _scope = narf_memory::context::MemallocScope::no_wait();
            run_here();
        });
    }

    /// [`run`] for a caller that is in a kernel-work scope already.
    pub(crate) fn run_here() {
        run_slots(&SLOTS);
        if !nested_blocked() {
            run_slots(&NESTED_SLOTS);
        }
    }

    #[allow(clippy::declare_interior_mutable_const)]
    const ZERO_BLOCKS: AtomicU32 = AtomicU32::new(0);
    /// Live [`NestedBlock`]s that were taken on the executor's own stack, per
    /// CPU. That stack never leaves its CPU. A task with a stack of its own has
    /// its count with it (`KernelTask::nested_blocks`).
    static NESTED_BLOCKS: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
        [ZERO_BLOCKS; narf_lib::percpu::MAX_CPUS];

    fn this_cpu() -> usize {
        narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)
    }

    /// Held by a caller that owns a lock another task may want, for as long
    /// as it owns it: a driver's request gate held across a polled command
    /// wait. Until it drops, a sync wait of the holder runs the IO/timer pumps
    /// only, never the nested-only ones, so no task is polled on top of the
    /// holder's stack.
    ///
    /// Such a task that wanted the lock could only spin: the holder resumes
    /// only when the task's poll returns. That deadlock held the NVMe gate
    /// for 60 s on hardware (boot-init's polled read; a nested task's read
    /// of the same controller failed with `GateTimeout`). Linux never
    /// schedules while a spinlock is held.
    ///
    /// Blocks nest. A block is its task's: a holder that sleeps and goes on on
    /// another CPU is as protected there, and the tasks that run where it was
    /// are not held up by it. Not `Send`, since it is counted for the stack it
    /// was taken on.
    #[must_use = "dropping the block immediately lets nested waits poll tasks again"]
    #[derive(Debug)]
    pub struct NestedBlock {
        /// `KernelTask::nested_blocks` of the task that took it, or its CPU's
        /// entry of [`NESTED_BLOCKS`].
        count: NonNull<AtomicU32>,
    }

    impl NestedBlock {
        /// A block of the caller's stack that was forgotten, to end it now.
        ///
        /// # Safety
        /// One block that the caller's stack took was forgotten, and is not
        /// ended in any other way.
        pub(crate) unsafe fn taken_here() -> Self {
            narf_lib::sync::without_interrupts(|| Self {
                count: crate::stackful::current_nested_blocks()
                    .unwrap_or_else(|| NonNull::from(&NESTED_BLOCKS[this_cpu()])),
            })
        }
    }

    impl Drop for NestedBlock {
        fn drop(&mut self) {
            // SAFETY: the entries of `NESTED_BLOCKS` are never freed. A task's
            // count is freed with its task, and the block, which is not `Send`,
            // is dropped by that task.
            let previous = unsafe { self.count.as_ref() }.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(previous != 0, "sleep_pumps: NestedBlock underflow");
        }
    }

    /// Start a [`NestedBlock`] for the caller.
    pub fn block_nested() -> NestedBlock {
        // Masked, so that the caller is still on the CPU whose current task it
        // looks up when it counts itself.
        narf_lib::sync::without_interrupts(|| {
            let count = crate::stackful::current_nested_blocks()
                .unwrap_or_else(|| NonNull::from(&NESTED_BLOCKS[this_cpu()]));
            // SAFETY: a static, or the count of the task that runs here.
            unsafe { count.as_ref() }.fetch_add(1, Ordering::AcqRel);
            NestedBlock { count }
        })
    }

    /// Whether the caller has a live [`NestedBlock`], or the executor below it
    /// does.
    pub fn nested_blocked() -> bool {
        narf_lib::sync::without_interrupts(|| {
            NESTED_BLOCKS[this_cpu()].load(Ordering::Acquire) != 0
                || crate::stackful::current_nested_blocks().is_some_and(|count| {
                    // SAFETY: the count of the task that runs here.
                    unsafe { count.as_ref() }.load(Ordering::Acquire) != 0
                })
        })
    }

    /// IO/timer pumps ONLY — excludes nested-only pumps. Called from
    /// `run_until_empty`'s own idle/busy branches, where the executor loop is
    /// already running so the nested-only pumps would be redundant and their
    /// cost would land in the wake→dispatch hop.
    pub fn run_io() {
        run_slots(&SLOTS);
    }

    #[doc(hidden)]
    pub fn __reset_for_test() {
        for slot in SLOTS.iter() {
            slot.store(0, Ordering::Release);
        }
        for slot in NESTED_SLOTS.iter() {
            slot.store(0, Ordering::Release);
        }
    }
}

/// Bounded busy-poll that ticks `sleep_pumps` periodically so the
/// FB cursor / serial drain / audio pump stay alive during driver
/// reset/init busy-waits. Returns true if `done` returned true
/// before `max_iters`, false on timeout.
///
/// The right primitive for "wait for an MMIO bit to flip" loops in
/// hardware drivers: pre-fix every NIC + USB controller hand-
/// rolled the spin loop, none ticked sleep_pumps, and a slow
/// device init froze the visible system for the duration. Default
/// every-4096-iters tick is invisible at MMIO read speeds and
/// pump cost is trivial (a few atomic loads + indirect calls).
#[inline]
pub fn responsive_spin<F: FnMut() -> bool>(mut done: F, max_iters: u32) -> bool {
    for i in 0..max_iters {
        if done() {
            note_forward_progress();
            return true;
        }
        if i & 0xFFF == 0 {
            sleep_pumps::run();
        }
        core::hint::spin_loop();
    }
    false
}

/// Arch-agnostic cooperative yield for contended in-kernel spin-waits whose
/// lock holder may be a descheduled stackful task homed on THIS CPU (see
/// [`stackful::cooperative_yield`]). Returns `true` if a yield happened,
/// `false` when there is nothing to yield to (no stackful task, or an arch
/// without the own-stack model) — the caller should then plain-spin.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
#[track_caller]
pub fn cooperative_yield() -> bool {
    stackful::cooperative_yield()
}

/// Unsupported-architecture stub: no own-stack scheduler, so the caller spins.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline]
pub fn cooperative_yield() -> bool {
    false
}

/// Deadline-driven counterpart to `responsive_spin`. Polls
/// `done()` until it returns true or the wall-clock `deadline`
/// passes; same `sleep_pumps`-tick cadence in between. Use this
/// when the wait should be bounded by real wall time rather than
/// an arbitrary iteration count that varies with CPU clock —
/// e.g. spec-defined "controller must respond within 100 ms" or
/// "hub reset takes max 50 ms".
///
/// Returns true if `done` succeeded, false on timeout. As Linux's
/// `read_poll_timeout` does, the condition is evaluated once more after
/// the deadline has passed, so one that became true between the last
/// check and the expiry is not reported as a timeout.
/// What a sync→async bridge wait does between checks: the sleep pumps, and
/// the timer softirq the executor round runs, so a waiter outside the
/// executor (polled driver paths, `block_on` callers, boot-time tests)
/// still sees timer-wheel timers — request timeouts — expire. Never
/// inlined: `responsive_spin_until` is inlined into hundreds of driver
/// waits, and this body must not land in each of their frames.
///
/// None of it is the waiter's work: see [`domain_scope::run_kernel_work`] for
/// what it runs with, and for the waiters that must not run it.
#[inline(never)]
fn bridge_pump() {
    if narf_lib::panic_cpu::on_this_cpu() {
        // The pumps and timers may want what a stopped CPU holds.
        return;
    }
    sleep_pumps::step_device_models();
    domain_scope::run_kernel_work(|| {
        // On the stack of whoever waits, which must not go to sleep in their middle.
        let _scope = narf_memory::context::MemallocScope::no_wait();
        sleep_pumps::run_here();
        let _ = narf_time::hrtimer::hrtimer_run_softirq();
    });
}

/// [`bridge_pump`], and when it is due again: a timer is served within a tick even where
/// `done` or a turn of the loop is slow, as in an emulated machine.
#[inline(never)]
fn bridge_pump_for_a_tick() -> narf_time::Deadline {
    bridge_pump();
    narf_time::Deadline::after_ms(1)
}

#[inline]
pub fn responsive_spin_until<F: FnMut() -> bool>(
    mut done: F,
    deadline: narf_time::Deadline,
) -> bool {
    let mut i: u32 = 0;
    let mut next_pump = deadline;
    loop {
        if done() {
            note_forward_progress();
            return true;
        }
        if deadline.expired() {
            let done = done();
            if done {
                note_forward_progress();
            }
            return done;
        }
        let pump = i & 0xFFF == 0 || next_pump.expired();
        if pump {
            next_pump = bridge_pump_for_a_tick();
        }
        if pump || i & 0xFF == 0 {
            narf_lib::sync::service_masked_spin();
        }
        core::hint::spin_loop();
        i = i.wrapping_add(1);
    }
}

/// Drive a future to completion synchronously from outside the
/// async executor. Polls the future; on Pending, runs the
/// registered `sleep_pumps` (so cursor/FB/serial keep moving) and
/// **idles to `halt_until_irq`** until something delivers a wake.
/// Returns the future's output.
///
/// The right primitive for **sync→async bridges in normal kernel
/// context**: any sync subsystem (BlockDeviceSync, FsOps' sync
/// wrappers, the eventual VFS sync paths) that wants to call into
/// an already-async driver path. Drivers should expose async
/// functions (e.g. NVMe's submit_io_irq_async) and let block_on
/// bridge instead of every driver hand-rolling spin loops.
///
/// **Constraints:**
/// - Caller MUST NOT hold any `SharedRegistryLock`. Those locks
///   disable IRQs while held, and `halt_until_irq` waits for an
///   IRQ — would deadlock forever. Use [`block_on_spin`] for the
///   IRQ-disabled / lock-held variant.
/// - Caller MUST NOT be inside an executor poll. block_on doesn't
///   yield to the executor; nested invocation deadlocks the
///   polling loop. (No runtime check; callers are expected to
///   know which context they're in.)
/// - The awaited future must be IRQ-driven or self-waking. A
///   future that depends on another scheduler task to make
///   progress will hang because block_on doesn't run the executor.
///
/// **A bridged wait takes interrupts.** Entered with IRQs masked from
/// process context (the kernel-test harness on the BSP), `block_on`
/// unmasks them for the wait and masks them again before it returns — see
/// [`sleeping_wait_enter`] — and says so once on the console: no
/// production path is known to do it.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    block_on_inner(fut, /* allow_halt = */ true)
}

/// Interrupt state of a [`block_on`] wait: a sleeping wait runs with
/// interrupts deliverable, as Linux's do (`schedule()` from a task that
/// sleeps in `wait_for_completion` / `wait_event` runs the CPU with IRQs
/// enabled; sleeping with them masked is a `might_sleep` bug).
///
/// The bridge's idle is "halt until an IRQ". Entered with IRQs masked it
/// could only spin — `halt_until_irq` with IF=0 is a pause — and no
/// interrupt was ever taken on this CPU for the whole wait: a device
/// interrupt targeting it stayed pending in the local APIC while its
/// waiter, bridged here, waited for exactly that interrupt. The
/// kernel-test harness runs on the BSP with IRQs masked and the BSP is
/// every NVMe queue's MSI-X target, so every command a harness test
/// awaited through `block_on` ended only at its 30 s timeout ("timeout,
/// completion polled", `irq_missed`) — the racing-writers smoke crawled
/// at one batch per 30 s. A self-waking future (a `yield_now` loop) never
/// reached the idle at all, so masking around the idle alone would not
/// do: the whole wait runs unmasked.
///
/// Not from interrupt context (a handler must not take nested IRQs, and
/// must use [`block_on_spin`] anyway): there the state is left as is.
/// The caller-holds-no-`SharedRegistryLock` rule of [`block_on`] is what
/// makes unmasking sound — a handler on this CPU cannot spin on a lock
/// the interrupted waiter holds.
///
/// The first masked entry is reported on the console and every one is
/// counted ([`masked_bridge_entries`]): the kernel-test harness does it by
/// design; anywhere else it is a caller worth knowing about, not a
/// condition to absorb silently. (No call-site capture: `#[track_caller]`
/// on `block_on` changes how it inlines into its callers, whose frames the
/// kernel's frame budget bounds.)
///
/// Returns whether it unmasked; [`sleeping_wait_exit`] masks again.
/// Out of line, and no drop guard: `block_on_inner` is inlined into every
/// caller, whose stack frames the kernel's frame budget bounds.
#[inline(never)]
fn sleeping_wait_enter() -> bool {
    // Never unmask under a held spinlock: `block_on` gates on
    // `might_sleep` before reaching here, and this is the belt to
    // that brace for any other caller.
    let unmask = !narf_arch::interrupts_enabled() && narf_lib::context::may_sleep();
    if unmask {
        note_masked_bridge();
        // SAFETY: process context (not in a handler), no IRQ-unsafe lock
        // held by the `block_on` contract; the IDT / vector table and the
        // interrupt controller are live before any bridged wait. Masked
        // again by `sleeping_wait_exit` before `block_on` returns.
        unsafe { narf_arch::enable_interrupts() };
    }
    unmask
}

static MASKED_BRIDGE_ENTRIES: AtomicU64 = AtomicU64::new(0);

/// How many `block_on` waits were entered with IRQs masked (and unmasked
/// for the wait) since boot.
pub fn masked_bridge_entries() -> u64 {
    MASKED_BRIDGE_ENTRIES.load(Ordering::Relaxed)
}

/// Count a masked entry; report the first on the console.
fn note_masked_bridge() {
    use core::fmt::Write as _;
    if MASKED_BRIDGE_ENTRIES.fetch_add(1, Ordering::Relaxed) == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "sched: block_on entered with IRQs masked on CPU {}; unmasked for the wait \
             (reported once; counted in masked_bridge_entries)",
            narf_lib::percpu::current_cpu()
        );
    }
}

/// Undo [`sleeping_wait_enter`]: mask again when it unmasked.
#[inline(never)]
fn sleeping_wait_exit(unmasked: bool) {
    if unmasked {
        // SAFETY: restores the masked state `sleeping_wait_enter` found.
        unsafe { narf_arch::disable_interrupts() };
    }
}

/// Spin-only sync→async bridge. Same shape as [`block_on`] but
/// never calls `halt_until_irq`, so safe to call with IRQs
/// disabled (any caller holding an `SharedRegistryLock`, panic
/// dump path, IRQ handler, SMP startup before the BSP timer is
/// armed). Trade-off: 100% CPU during the wait. Sleep-pumps
/// still tick so cursor/FB/serial don't freeze under the spin.
///
/// Same async-task and IRQ-driven-future constraints as
/// [`block_on`]. On a CPU that panics, [`block_on`] is this one, and neither
/// runs the pumps, timers or another task.
pub fn block_on_spin<F: Future>(fut: F) -> F::Output {
    block_on_inner(fut, /* allow_halt = */ false)
}

/// Drive a future to completion from synchronous code that may run anywhere: a
/// system call, a poll of some task, the holder of a
/// [`DeviceLock`](device_lock::DeviceLock) or of a spin lock.
///
/// A driver's synchronous callback (a transmit hook, a register accessor, a
/// block read) does not choose who calls it. [`block_on`] panics inside a poll,
/// since the executor cannot go on until it returns. This is [`block_on`] where
/// that is allowed. Everywhere else it polls the future again and again, and in
/// between gives way to the other tasks of the CPU
/// ([`give_way`](device_lock::give_way)), or, where the caller keeps the CPU or
/// has no stack to leave, runs the sleep pumps and timers as
/// [`block_on_spin`] does.
///
/// The future must not depend on another task of this CPU, since there may be
/// none that can run: it polls its device, or is completed by an interrupt or
/// a timer, and it should give up by itself after a time.
pub fn block_on_any<F: Future>(fut: F) -> F::Output {
    if !in_poll() && narf_lib::context::may_sleep() {
        return block_on(fut);
    }
    let mut fut = core::pin::pin!(fut);
    // Polled again after each step, so nothing has to wake it.
    let mut ctx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut ctx) {
            return value;
        }
        if !device_lock::give_way() {
            bridge_pump();
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }
}

/// Whether the caller is inside a task's poll.
fn in_poll() -> bool {
    // A task that the timer moves during the lookup could find the CPU it left
    // without a task, and take itself for none.
    let _stay = preempt_disable();
    current_task_slot().load(Ordering::Acquire) != TaskId::NONE.raw()
}

/// Whether a bridge may halt for an interrupt: not in a panic, which keeps
/// them masked. Out of line for [`block_on_inner`]'s callers' frames.
#[inline(never)]
fn bridge_may_halt() -> bool {
    !narf_lib::panic_cpu::on_this_cpu()
}

#[inline]
fn block_on_inner<F: Future>(mut fut: F, allow_halt: bool) -> F::Output {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    let allow_halt = allow_halt && bridge_may_halt();
    // Defensive: refuse to run the halting variant from inside an
    // executor poll. The executor publishes CURRENT_TASK before
    // polling and clears after; if it's non-zero we're inside
    // someone else's poll body, and recursing into block_on with
    // halt would deadlock the polling loop. The spinning variant
    // (block_on_spin) cannot deadlock the executor since it
    // busy-polls instead of calling halt_until_irq, and its
    // documented callers (panic dump, IRQ handlers, lock holders,
    // SMP startup, sleep_pump re-entry) may legitimately observe
    // CURRENT_TASK != 0.
    // The halting bridge is a sleeping wait, and it unmasks IRQs
    // for its duration (`sleeping_wait_enter`): entered with a
    // spinlock held, that unmask lets a handler spin on the lock
    // the waiter holds, and the wait itself deadlocks against the
    // completion that needs it. `might_sleep` names the bug at
    // entry; `block_on_spin` is the lock-held variant. (Masked
    // entry with no lock held -- the kernel-test harness -- is
    // not atomic by this measure and still unmasks as before.)
    if allow_halt {
        narf_lib::context::might_sleep("block_on");
    }
    if allow_halt && current_task_slot().load(Ordering::Acquire) != 0 {
        panic!(
            "narf_scheduler::block_on called from inside executor poll \
             (CURRENT_TASK != 0) — would deadlock the polling loop. \
             Use yield_now().await or restructure the caller as async."
        );
    }
    // Pin the future on the stack. Sound because `fut` is owned
    // by this function's stack frame and Rust prevents moving it
    // out from under our `&mut` for the function's lifetime.
    // SAFETY: `fut` is a unique mutable binding we never move
    // again until the future completes.
    // SAFETY: Valid memory or trusted environment
    let mut fut = unsafe { Pin::new_unchecked(&mut fut) };
    // The halting bridge is a sleeping wait: interrupts are taken for its
    // duration (see `sleeping_wait_enter`). The spinning one keeps the
    // caller's masked state — that is what it is for.
    let unmasked = allow_halt && sleeping_wait_enter();
    let awake = WakeRef::new(WakeCell {
        strong: core::mem::ManuallyDrop::new(AtomicUsize::new(1)),
        weak: core::mem::ManuallyDrop::new(AtomicUsize::new(1)),
        blocking_wake: AtomicBool::new(false),
        flag: AtomicBool::new(true),
        cpu: AtomicU32::new(narf_lib::percpu::current_cpu() as u32),
        parked_location: AtomicUsize::new(NOT_PARKED),
        activation_queued: AtomicBool::new(false),
        wake_next: AtomicPtr::new(core::ptr::null_mut()),
        wake_list: AtomicU64::new(0),
        // Nested block_on future: not a ready-queue slot, so no wake-next id.
        task: 0,
        wake_cyc: AtomicU64::new(0),
        wake_halt_gen: AtomicU64::new(0),
        stackful: AtomicPtr::new(core::ptr::null_mut()),
        user_rt: AtomicBool::new(false),
        rt_priority: core::sync::atomic::AtomicI8::new(0),
        dl_capacity: AtomicU32::new(0),
        unplaced: AtomicBool::new(false),
        idle_worker: AtomicBool::new(false),
        at_user: AtomicBool::new(true),
        direct_eligible: AtomicBool::new(false),
        direct_claimed: AtomicBool::new(false),
        direct_runtime_cycles: AtomicU64::new(0),
        slept: AtomicBool::new(false),
        boost: boost::TaskBoost::new(),
        mm: task_mm::TaskMm::new(),
        last_run_cycles: AtomicU64::new(0),
        cache_held: AtomicU64::new(0),
        wakee_flips: wake_affine::WakeeFlips::new(),
        exec_cpu: AtomicU32::new(NO_EXEC_CPU),
        wake_cpu: AtomicU32::new(NO_WAKE_CPU),
        core_cookie: AtomicU64::new(0),
        core_epoch: AtomicU64::new(0),
        core_forced_idle: AtomicU64::new(0),
        cputime: None,
    });
    let waker = make_waker(awake.clone());
    let mut ctx = Context::from_waker(&waker);
    loop {
        // Reset awake before polling so a wake landing during
        // the poll body is observable on the next iteration.
        awake.flag.store(false, Ordering::Release);
        match fut.as_mut().poll(&mut ctx) {
            Poll::Ready(v) => {
                sleeping_wait_exit(unmasked);
                return v;
            }
            Poll::Pending => {
                // Tick the sleep pumps so cursor/FB/serial stay
                // alive while we wait for an IRQ wake or self-
                // wake from the future's busy-poll, and expire the
                // timer wheel as the executor round would (a future
                // waiting on a timer-wheel timer is woken here, not
                // by an executor that is not running).
                bridge_pump();
                if allow_halt && !awake.flag.load(Ordering::Acquire) {
                    // Cooperative path: idle until something
                    // fires an IRQ. IRQ handler (or the future's
                    // own wake_by_ref) flips awake, then we return.
                    // `bridge_idle_wait` HLTs race-free on a reliable
                    // tick (the wake above re-checked under masked
                    // IRQs with the halt published to wakers) and
                    // bounded-spins on the InitialCount fallback, so
                    // a dropped tick can't wedge a blocked caller.
                    bridge_idle_wait(&awake);
                } else {
                    // Spin path: re-poll immediately. Cheap
                    // back-off via spin_loop hint.
                    core::hint::spin_loop();
                }
            }
        }
    }
}
