// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Live Linux-compatible user-thread scheduling controls.
//!
//! Callers retain Linux credential/rlimit validation. This module owns the
//! executor configuration; its authority is explicitly delegated by the
//! frame at boot, never minted by a scheduling syscall.
//!
//! A SCHED_DEADLINE task has its reservation in [`crate::deadline`]. A
//! SCHED_FIFO or SCHED_RR task runs until it blocks, yields or something
//! more important comes; what ordinary tasks are left with is up to the
//! deadline server ([`crate::deadline::fair_server_params`]).

use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use crate::tcb::{ArenaDeque, ArenaMap};
use core::sync::atomic::{fence, AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_capabilities::{Cap, Spend};
use narf_lib::sync::{IrqsEnabled, SharedRegistryLock, SpinLock};

use crate::core_sched::CoreCookie;
use crate::deadline::{DeadlineLoan, DlTask, Params};
use crate::uclamp::TaskClamps;
use crate::{BudgetEligibility, BudgetView, CpuBudget, Priority, SchedClass, TaskId};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum UserPolicy {
    #[default]
    Normal,
    Batch,
    Idle,
    Fifo,
    RoundRobin,
    Deadline,
}

impl UserPolicy {
    pub const fn is_realtime(self) -> bool {
        matches!(self, Self::Fifo | Self::RoundRobin)
    }

    pub const fn is_deadline(self) -> bool {
        matches!(self, Self::Deadline)
    }

    /// RT and DL service both spend an explicitly delegated CPU grant;
    /// neither may become uncapped through a policy change.
    pub const fn needs_authority(self) -> bool {
        self.is_realtime() || self.is_deadline()
    }
}

/// A SCHED_DEADLINE reservation, in TSC cycles (the syscall layer
/// converts the `sched_attr` nanosecond triple). All zero unless the
/// policy is [`UserPolicy::Deadline`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeadlineParams {
    pub runtime_cycles: u64,
    pub deadline_cycles: u64,
    pub period_cycles: u64,
    /// `SCHED_FLAG_DL_OVERRUN`: record a pending overrun (readable via
    /// [`take_dl_overrun`]) when runtime is exhausted before the
    /// absolute deadline.
    pub overrun: bool,
    /// `SCHED_FLAG_RECLAIM`: use up less of the runtime while others on the CPU
    /// do not use theirs (GRUB).
    pub reclaim: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserScheduling {
    pub policy: UserPolicy,
    pub nice: i8,
    pub rt_priority: u8,
    /// Zero retains the ordinary executor slice. RR uses its CPU-time quantum.
    pub slice_cycles: u64,
    /// The DL reservation; zero unless `policy` is `Deadline`, and also for a task
    /// that is one only because a waiter for a PI futex lends it a deadline
    /// ([`set_user_scheduling_lent`]).
    pub deadline: DeadlineParams,
}

impl UserScheduling {
    /// `lent`: with a [`DeadlineLoan`].
    fn valid(self, lent: bool) -> bool {
        if !(-20..=19).contains(&self.nice) {
            return false;
        }
        if self.policy.is_deadline() {
            let dl = self.deadline;
            let own = dl.runtime_cycles != 0
                && dl.runtime_cycles <= dl.deadline_cycles
                && dl.deadline_cycles <= dl.period_cycles;
            return self.rt_priority == 0 && (own || (lent && dl == DeadlineParams::default()));
        }
        if lent || self.deadline != DeadlineParams::default() {
            return false;
        }
        if self.policy.is_realtime() {
            (1..=99).contains(&self.rt_priority)
                && (self.policy != UserPolicy::RoundRobin || self.slice_cycles != 0)
        } else {
            self.rt_priority == 0
        }
    }

    /// A deadline task that has another policy, and runs on what it was lent.
    fn runs_on_loan(&self) -> bool {
        self.policy.is_deadline() && self.deadline.runtime_cycles == 0
    }

    /// How big a CPU a deadline task needs. Never 0, which is what others have:
    /// one that runs on a loan is content with any (`dl_density` is its own).
    fn deadline_capacity(&self) -> u32 {
        match self.policy {
            UserPolicy::Deadline => self.deadline.needed_capacity().max(1),
            _ => 0,
        }
    }

    pub(crate) const fn class(self) -> SchedClass {
        match self.policy {
            // Linux puts SCHED_BATCH and SCHED_NORMAL in fair_sched_class.
            // Native Batch is a strictly lower class; projecting Linux batch
            // workers there can starve a normal task waiting for their work.
            UserPolicy::Normal | UserPolicy::Batch => SchedClass::Default,
            UserPolicy::Idle => SchedClass::Idle,
            UserPolicy::Fifo | UserPolicy::RoundRobin => SchedClass::Realtime,
            UserPolicy::Deadline => SchedClass::Deadline,
        }
    }

    pub(crate) const fn priority(self) -> Priority {
        if self.policy.is_realtime() {
            Priority(-(self.rt_priority as i8))
        } else if self.policy.is_deadline() {
            // EDF orders DL tasks by absolute deadline, not priority.
            Priority(0)
        } else {
            Priority(self.nice)
        }
    }
}

/// An explicit set of CPU-budget grants supplied by trusted boot code.
#[derive(Debug)]
pub struct UserSchedulingAuthority {
    /// Indexed by CPU id; a CPU past the end has no grant. On the heap: a
    /// grant per `MAX_CPUS` is 16 KiB at 1024 CPUs.
    budgets: TcbVec<Cap<CpuBudget, Spend>>,
}

impl UserSchedulingAuthority {
    /// `budgets[cpu]` is the grant RT tasks on `cpu` spend.
    pub fn new(budgets: Vec<Cap<CpuBudget, Spend>>) -> Self {
        // Copied into the arena: the authority is retained by
        // controls and slots across domains, the caller's Vec is
        // transient boot-path storage.
        Self {
            budgets: budgets.into_iter().collect(),
        }
    }

    fn budget(&self, cpu: usize) -> Result<Cap<CpuBudget, Spend>, UserSchedulingError> {
        let cap = *self
            .budgets
            .get(cpu)
            .ok_or(UserSchedulingError::NoOnlineCpu)?;
        cap.check_live()
            .map_err(|_| UserSchedulingError::AuthorityRevoked)?;
        Ok(cap)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserSchedulingError {
    TaskNotFound,
    InvalidParameters,
    AuthorityRequired,
    AuthorityRevoked,
    NoOnlineCpu,
}

#[derive(Clone, Debug)]
struct Desired {
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    // A queue move is consumed once by the owning executor. Nice/authority
    // updates retain a pending move and never replay an already-applied turn.
    order: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct UserControl {
    desired: SharedRegistryLock<Desired>,
    cell: SharedRegistryLock<crate::WakeWeak>,
    /// The task's utime/stime, created with its identity so the process
    /// layer can hold it before the task is first dispatched and after its
    /// slot is gone (a zombie's times are still reported and reaped).
    pub(crate) cputime: TcbArc<crate::cputime::TaskCputime>,
    generation: AtomicU64,
    pub(crate) home: AtomicU32,
    /// Last CPU (`0..`) on which a continuation slice for this task started
    /// (`u32::MAX` before its first dispatch).
    pub(crate) last_cpu: AtomicU32,
    pub(crate) inherited_affinity: AtomicBool,
    pub(crate) policy: AtomicU8,
    pub(crate) slice: AtomicU64,
    pub(crate) rr_remaining: AtomicU64,
    pub(crate) order: AtomicI64,
    pub(crate) blocked: AtomicBool,
    yielded: AtomicBool,
    waking: AtomicBool,
    /// Charged CPU time as an RT task since the last genuine blocking operation
    /// (`rt.timeout`). A deadline task has its runtime instead.
    pub(crate) continuous_cycles: AtomicU64,
    /// The reservation, from the first time that the task is a deadline task.
    dl: SharedRegistryLock<Option<TcbArc<DlTask>>>,
    /// The task's core scheduling cookie. Its number is also in the wake cell,
    /// where the dispatch reads it; both change under this lock.
    core_cookie: SharedRegistryLock<CookieState>,
}

#[derive(Debug, Default)]
struct CookieState {
    cookie: Option<TcbArc<CoreCookie>>,
    /// `PR_SCHED_CORE` said which cookie the task has, or that it has none.
    given: bool,
}

/// Whose cookie a task gets.
#[derive(Clone, Copy, Debug)]
enum CookieSource {
    /// The one that `PR_SCHED_CORE` names.
    Prctl,
    /// Its creator's, unless `PR_SCHED_CORE` came first.
    Creator,
    /// That of the thread that goes on as this task in an exec.
    Thread,
}

impl Drop for UserControl {
    fn drop(&mut self) {
        let dl = self.dl.lock().take();
        if let Some(dl) = dl {
            crate::deadline::retire(dl);
        }
    }
}

impl UserControl {
    fn new() -> Self {
        Self {
            desired: SharedRegistryLock::new(Desired {
                config: UserScheduling::default(),
                authority: None,
                order: None,
            }),
            cell: SharedRegistryLock::new(crate::WakeWeak::new()),
            cputime: TcbArc::new(crate::cputime::TaskCputime::new_child()),
            generation: AtomicU64::new(1),
            home: AtomicU32::new(u32::MAX),
            last_cpu: AtomicU32::new(u32::MAX),
            inherited_affinity: AtomicBool::new(false),
            policy: AtomicU8::new(0),
            slice: AtomicU64::new(0),
            rr_remaining: AtomicU64::new(0),
            order: AtomicI64::new(0),
            blocked: AtomicBool::new(false),
            yielded: AtomicBool::new(false),
            waking: AtomicBool::new(false),
            continuous_cycles: AtomicU64::new(0),
            dl: SharedRegistryLock::new(None),
            core_cookie: SharedRegistryLock::new(CookieState::default()),
        }
    }

    /// Linux `rt_task(p)`, of the policy that was last published.
    fn is_realtime(&self) -> bool {
        self.desired.lock().config.policy.is_realtime()
    }

    /// The parameters of a deadline task as they were last published
    /// (`p->dl.pi_se`).
    fn deadline_params(&self) -> Option<Params> {
        let config = self.desired.lock().config;
        if !config.policy.is_deadline() {
            return None;
        }
        let loan = self.dl.lock().as_ref().and_then(|dl| dl.loan());
        Some(loan.map_or_else(|| Params::from(&config.deadline), |loan| loan.params()))
    }

    /// Linux `sched_core_clone_cookie`.
    fn core_cookie(&self) -> Option<TcbArc<CoreCookie>> {
        self.core_cookie.lock().cookie.clone()
    }

    /// The exchange of Linux `__sched_core_set`. Returns the old cookie, for the
    /// caller to drop where it holds no lock, and whether the task has a slot and
    /// another cookie than before: then the scheduler has to look at it
    /// (`core_sched::cookies_changed`).
    fn set_core_cookie(
        &self,
        cookie: Option<TcbArc<CoreCookie>>,
        source: CookieSource,
    ) -> (Option<TcbArc<CoreCookie>>, bool) {
        let id = cookie.as_ref().map_or(0, |cookie| cookie.id());
        let (old, cell) = {
            let mut current = self.core_cookie.lock();
            match source {
                CookieSource::Prctl => current.given = true,
                CookieSource::Creator if current.given => return (cookie, false),
                CookieSource::Creator | CookieSource::Thread => {}
            }
            let cell = self.cell.lock().upgrade();
            if let Some(cell) = cell.as_ref() {
                cell.core_cookie.store(id, Ordering::SeqCst);
            }
            (core::mem::replace(&mut current.cookie, cookie), cell)
        };
        let changed = cell.is_some() && old.as_ref().map_or(0, |cookie| cookie.id()) != id;
        (old, changed)
    }

    /// RT or DL: the policies whose dispatch spends a CPU grant and whose
    /// wake preempts lower classes. `Deadline` sorts after the RT
    /// policies in `UserPolicy`, so the range test covers both.
    pub(crate) fn is_rt_or_dl(&self) -> bool {
        self.policy.load(Ordering::Acquire) >= UserPolicy::Fifo as u8
    }

    pub(crate) fn is_fifo(&self) -> bool {
        self.policy.load(Ordering::Acquire) == UserPolicy::Fifo as u8
    }

    pub(crate) fn is_deadline(&self) -> bool {
        self.policy.load(Ordering::Acquire) == UserPolicy::Deadline as u8
    }

    pub(crate) fn mark_yield(&self) {
        if self.is_rt_or_dl() {
            self.yielded.store(true, Ordering::Release);
        }
    }

    pub(crate) fn rotate(&self) {
        self.order.store(next_tail(), Ordering::Release);
    }
}

#[derive(Debug)]
pub(crate) struct UserSlot {
    pub(crate) control: TcbArc<UserControl>,
    generation: u64,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    base_cap: Option<Cap<CpuBudget, Spend>>,
    /// That of the control, once this slot is one of a deadline task.
    dl: Option<TcbArc<DlTask>>,
}

static CONTROLS: SharedRegistryLock<ArenaMap<TaskId, TcbArc<UserControl>>> =
    SharedRegistryLock::new(ArenaMap::new());
static GENERATION: AtomicU64 = AtomicU64::new(1);
static SEEN: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
static NEXT_TAIL: AtomicI64 = AtomicI64::new(1);
static NEXT_HEAD: AtomicI64 = AtomicI64::new(-1);
static REQUEST: [crate::PerCpuHandoffFlag; narf_lib::percpu::MAX_CPUS] =
    [const { crate::PerCpuHandoffFlag(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

fn next_tail() -> i64 {
    NEXT_TAIL.fetch_add(1, Ordering::Relaxed)
}

/// Reserve a user-thread identity before fork/clone inheritance is published.
pub fn alloc_user_task_id() -> TaskId {
    let id = crate::alloc_task_id();
    CONTROLS.lock().insert(id, TcbArc::new(UserControl::new()));
    id
}

/// The utime/stime accumulator of user task `id`, from its identity
/// reservation ([`alloc_user_task_id`]) until its scheduling state is
/// released. Holders keep reading it after that.
pub fn user_task_cputime(id: TaskId) -> Option<TcbArc<crate::cputime::TaskCputime>> {
    CONTROLS
        .lock()
        .get(&id)
        .map(|control| control.cputime.clone())
}

/// Run `read`, which takes no lock, on what [`user_task_cputime`] returns. No
/// reference is taken, so that this is for interrupts too.
pub(crate) fn with_task_cputime<R>(
    id: TaskId,
    read: impl FnOnce(&crate::cputime::TaskCputime) -> R,
) -> Option<R> {
    let controls = CONTROLS.lock();
    let control = controls.get(&id)?;
    Some(read(&control.cputime))
}

/// Run `read` on the clamps of `id` and on whether it is realtime now, with the
/// priority that a PI futex lends it (`rt_task`). Nothing without such a task.
pub(crate) fn with_clamps(id: TaskId, read: impl FnOnce(&TaskClamps, bool)) {
    let control = CONTROLS.lock().get(&id).cloned();
    if let Some(control) = control {
        read(&control.cputime.clamps, control.is_realtime());
    }
}

/// [`with_clamps`] for two tasks, of which `realtime` is about the second.
pub(crate) fn with_two_clamps(
    first: TaskId,
    second: TaskId,
    read: impl FnOnce(&TaskClamps, &TaskClamps, bool),
) {
    let (first, second) = {
        let controls = CONTROLS.lock();
        (
            controls.get(&first).cloned(),
            controls.get(&second).cloned(),
        )
    };
    if let (Some(first), Some(second)) = (first, second) {
        let realtime = second.is_realtime();
        read(&first.cputime.clamps, &second.cputime.clamps, realtime);
    }
}

/// [`with_clamps`] for every user task there is (`for_each_process_thread`). One
/// that is made meanwhile copies the clamps of a task that is here, or starts
/// with what whoever calls this has published before.
pub(crate) fn for_each_task(mut visit: impl FnMut(TaskId, &TaskClamps, bool)) {
    let tasks: TcbVec<(TaskId, TcbArc<UserControl>)> = {
        let controls = CONTROLS.lock();
        let all = controls.iter();
        all.map(|(id, control)| (*id, control.clone())).collect()
    };
    for (id, control) in &tasks {
        visit(*id, &control.cputime.clamps, control.is_realtime());
    }
}

pub fn user_scheduling(id: TaskId) -> Option<UserScheduling> {
    let control = CONTROLS.lock().get(&id).cloned()?;
    let config = control.desired.lock().config;
    Some(config)
}

/// Publish validated policy atomically. The slot applies it at a safe executor
/// boundary; no queue lock, callback, or live continuation is acquired here.
pub fn set_user_scheduling(
    id: TaskId,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
) -> Result<(), UserSchedulingError> {
    set_user_scheduling_lent(id, config, authority, None)
}

/// `rt_mutex_setprio`: [`set_user_scheduling`] for a task that runs as `config`
/// says by itself and by what waiters for its PI futexes lend it. `loan` is what
/// a deadline task lends it. A task of another policy is a deadline task with
/// that, without a reservation of its own.
pub fn set_user_scheduling_lent(
    id: TaskId,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    loan: Option<DeadlineLoan>,
) -> Result<(), UserSchedulingError> {
    if !config.valid(loan.is_some()) {
        return Err(UserSchedulingError::InvalidParameters);
    }
    let control = CONTROLS
        .lock()
        .get(&id)
        .cloned()
        .ok_or(UserSchedulingError::TaskNotFound)?;
    publish_with_control(id, control, config, authority, loan, None)
}

/// Inherit a parent's existing authority before making a child runnable.
/// Revocation remains attached to the grant and is enforced at dispatch.
///
/// Fused (F2 follow-on): one CONTROLS acquisition fetches the parent's
/// and the child's controls together. The fork path used to take it three
/// times — `user_scheduling(child)` in `apply_user_scheduling_from`, this
/// parent fetch, and `publish`'s child fetch — for one inheritance.
/// Error behaviour is unchanged: a missing child control is `Ok(())` for
/// synthetic kernel-test identities and `TaskNotFound` (→ ESRCH in the
/// caller) otherwise, and a realtime config with no parent control is
/// `TaskNotFound`, exactly as before.
pub fn inherit_user_scheduling(
    parent: TaskId,
    child: TaskId,
    config: UserScheduling,
) -> Result<(), UserSchedulingError> {
    let (parent_control, child_control) = {
        let controls = CONTROLS.lock();
        (
            controls.get(&parent).cloned(),
            controls.get(&child).cloned(),
        )
    };
    let Some(child_control) = child_control else {
        #[cfg(feature = "kernel-test")]
        return Ok(());
        #[cfg(not(feature = "kernel-test"))]
        return Err(UserSchedulingError::TaskNotFound);
    };
    let authority = parent_control
        .as_ref()
        .and_then(|control| control.desired.lock().authority.clone());
    if config.policy.needs_authority() && parent_control.is_none() {
        return Err(UserSchedulingError::TaskNotFound);
    }
    publish_with_control(
        child,
        child_control,
        config,
        authority,
        None,
        Some(crate::inheritable_task_affinity(parent).is_some()),
    )
}

/// The body of `set_user_scheduling_lent` once the target's control is in hand.
/// Split out so `inherit_user_scheduling` can fetch the parent's and the
/// child's controls under a single CONTROLS acquisition instead of taking the
/// lock once per control. A fork, which says whether the affinity is
/// inherited, takes the grants of the parent as they are.
fn publish_with_control(
    id: TaskId,
    control: TcbArc<UserControl>,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    loan: Option<DeadlineLoan>,
    inherited_affinity: Option<bool>,
) -> Result<(), UserSchedulingError> {
    if config.policy.needs_authority() {
        let grant = authority
            .as_ref()
            .ok_or(UserSchedulingError::AuthorityRequired)?;
        let cpus = crate::task_affinity(id)
            .unwrap_or_else(crate::online_cpu_set)
            .intersection(crate::online_cpu_set());
        if cpus.is_empty() {
            return Err(UserSchedulingError::NoOnlineCpu);
        }
        if inherited_affinity.is_none() {
            for cpu in 0..narf_lib::percpu::MAX_CPUS {
                if cpus.contains(crate::CpuId(cpu as u32)) {
                    grant.budget(cpu)?;
                }
            }
        }
    }
    if config.policy.is_deadline() && control.dl.lock().is_none() {
        // Nothing can be allocated where the slot takes the policy over.
        let fresh = TcbArc::new(DlTask::new());
        let mut dl = control.dl.lock();
        if dl.is_none() {
            *dl = Some(fresh);
        }
    }
    {
        let mut desired = control.desired.lock();
        if let Some(inherited) = inherited_affinity {
            control
                .inherited_affinity
                .store(inherited, Ordering::Release);
        }
        let same_authority = match (&desired.authority, &authority) {
            (Some(old), Some(new)) => TcbArc::ptr_eq(old, new),
            (None, None) => true,
            _ => false,
        };
        let lent = {
            let dl = control.dl.lock();
            dl.as_ref()
                .is_some_and(|dl| dl.lend(loan, config.policy.is_deadline()))
        };
        if desired.config == config
            && same_authority
            && !lent
            && control.generation.load(Ordering::Relaxed) != 1
        {
            return Ok(());
        }
        // Also one that is no deadline task any more (`oldprio < prio`).
        let lowered = config.policy.is_realtime()
            && (desired.config.policy.is_deadline()
                || (desired.config.policy.is_realtime()
                    && config.rt_priority < desired.config.rt_priority));
        let same_rt_priority = desired.config.policy.is_realtime()
            && config.policy.is_realtime()
            && desired.config.rt_priority == config.rt_priority;
        let order = if same_rt_priority {
            desired.order
        } else if lowered {
            Some(NEXT_HEAD.fetch_sub(1, Ordering::Relaxed))
        } else {
            Some(next_tail())
        };
        *desired = Desired {
            config,
            authority,
            order,
        };
        control.cputime.set_fair(!config.policy.needs_authority());
        crate::uclamp::note_deadline(
            &control.cputime.clamps,
            config.policy == UserPolicy::Deadline,
        );
        control.cputime.set_weight(match config.policy {
            UserPolicy::Idle => crate::pelt::IDLE_POLICY_WEIGHT,
            _ => crate::pelt::nice_weight(config.nice),
        });
        control
            .cputime
            .set_nice(if config.policy.needs_authority() {
                0
            } else {
                config.nice
            });
        control.cputime.trace.set_prio(match config.policy {
            // `effective_prio`: MAX_DL_PRIO - 1, MAX_RT_PRIO - 1 -
            // rt_priority, and NICE_TO_PRIO(nice).
            UserPolicy::Deadline => -1,
            _ if config.policy.is_realtime() => 99 - i32::from(config.rt_priority),
            _ => 120 + i32::from(config.nice),
        });
        control.generation.fetch_add(1, Ordering::Release);
    }
    let cell = control.cell.lock().upgrade();
    if let Some(cell) = cell {
        cell.user_rt
            .store(config.policy.needs_authority(), Ordering::Release);
        cell.rt_priority.store(
            if config.policy.is_realtime() {
                config.rt_priority as i8
            } else {
                0
            },
            Ordering::Release,
        );
        cell.dl_capacity
            .store(config.deadline_capacity(), Ordering::Release);
        cell.direct_eligible.store(false, Ordering::Release);
    }
    GENERATION.fetch_add(1, Ordering::Release);
    let cpu = control.home.load(Ordering::Acquire) as usize;
    request_resched(cpu);
    Ok(())
}

/// Have `cpu` take its running task back to the executor at the next tick or
/// interrupt, also when nothing else is runnable there.
pub(crate) fn request_resched(cpu: usize) {
    if cpu < REQUEST.len() {
        REQUEST[cpu].store(true, Ordering::Release);
        if cpu == narf_lib::percpu::current_cpu() {
            crate::resched_current();
        } else {
            crate::resched_remote_force(cpu as u32);
        }
    }
}

/// Take a pending SCHED_FLAG_DL_OVERRUN notification for `id`: its
/// runtime was exhausted before its absolute deadline. The process layer
/// sends SIGXCPU for it (`check_dl_overrun`).
pub fn take_dl_overrun(id: TaskId) -> bool {
    deadline_task(id).is_some_and(|dl| dl.take_overrun())
}

/// Whether the task that runs on this CPU is a deadline task: one load for the
/// tick of every other one.
pub fn current_is_deadline() -> bool {
    let current = crate::CURRENT_SCHED.get(narf_lib::percpu::current_cpu());
    current.is_some_and(|current| {
        current.class_rank.load(Ordering::Relaxed) == SchedClass::Deadline.rank()
    })
}

/// The reservation of the task `id`, if it was ever a deadline task.
pub(crate) fn deadline_task(id: TaskId) -> Option<TcbArc<DlTask>> {
    let control = CONTROLS.lock().get(&id).cloned()?;
    let dl = control.dl.lock().clone();
    dl
}

/// The parameters with which `id` runs as a deadline task, its own or lent ones,
/// as they were last published.
pub(crate) fn deadline_params(id: TaskId) -> Option<Params> {
    CONTROLS.lock().get(&id)?.deadline_params()
}

/// See [`crate::deadline::last_deadline`].
pub(crate) fn last_deadline(id: TaskId) -> u64 {
    let controls = CONTROLS.lock();
    let Some(control) = controls.get(&id) else {
        return 0;
    };
    if !control.is_deadline() && id == crate::current_task_id() {
        if let Some(params) = control.deadline_params() {
            // It became one while it runs, and its CPU begins its first period
            // when it gets to that.
            return narf_time::now_cycles().saturating_add(params.deadline);
        }
    }
    let dl = control.dl.lock();
    dl.as_ref().map_or(0, |dl| dl.last_deadline())
}

/// See [`crate::deadline::instance`]: the runtime that is left, the absolute
/// deadline, and the time of the answer.
pub(crate) fn deadline_instance(id: TaskId) -> Option<(i64, u64, u64)> {
    let control = CONTROLS.lock().get(&id).cloned()?;
    let now = narf_time::now_cycles();
    if !control.is_deadline() && id == crate::current_task_id() {
        // As in `last_deadline`.
        let params = control.deadline_params()?;
        let runtime = i64::try_from(params.runtime).unwrap_or(i64::MAX);
        return Some((runtime, now.saturating_add(params.deadline), now));
    }
    let dl = control.dl.lock().clone()?;
    let (runtime, deadline) = dl.instance(id, now);
    Some((runtime, deadline, now))
}

pub fn yield_user_scheduling(id: TaskId) {
    if let Some(control) = CONTROLS.lock().get(&id) {
        control.mark_yield();
    }
}

pub(crate) fn request_pending(cpu: usize) -> bool {
    REQUEST
        .get(cpu)
        .is_some_and(|request| request.load(Ordering::Acquire))
}

pub(crate) fn up_to_date(slot: &crate::TaskSlot) -> bool {
    slot.user_scheduling
        .as_ref()
        .is_none_or(|u| u.generation == u.control.generation.load(Ordering::Acquire))
}

pub(crate) fn take_request(cpu: usize) -> bool {
    REQUEST.get(cpu).is_some_and(|request| {
        request.load(Ordering::Acquire) && request.swap(false, Ordering::AcqRel)
    })
}

pub(crate) fn attach(id: TaskId, base_cap: Option<Cap<CpuBudget, Spend>>) -> UserSlot {
    let control = CONTROLS
        .lock()
        .get_or_insert_with(id, || TcbArc::new(UserControl::new()))
        .clone();
    let generation = if control.generation.load(Ordering::Acquire) == 1 {
        1
    } else {
        0
    };
    UserSlot {
        control,
        generation,
        config: UserScheduling::default(),
        authority: None,
        base_cap,
        dl: None,
    }
}

pub(crate) fn bind(user: &UserSlot, cell: &crate::WakeRef) {
    let desired = user.control.desired.lock();
    cell.user_rt
        .store(desired.config.policy.needs_authority(), Ordering::Release);
    cell.rt_priority.store(
        if desired.config.policy.is_realtime() {
            desired.config.rt_priority as i8
        } else {
            0
        },
        Ordering::Release,
    );
    cell.dl_capacity
        .store(desired.config.deadline_capacity(), Ordering::Release);
    *user.control.cell.lock() = cell.downgrade();
    // Given at fork, or since: `UserControl::set_core_cookie` holds this lock
    // while it looks for the cell.
    let current = user.control.core_cookie.lock();
    cell.core_cookie.store(
        current.cookie.as_ref().map_or(0, |cookie| cookie.id()),
        Ordering::SeqCst,
    );
}

/// The core scheduling cookie of the task `id` as `PR_SCHED_CORE_GET` reports
/// it: zero for none, or a number that no other cookie has had.
pub fn core_sched_cookie(id: TaskId) -> u64 {
    let control = CONTROLS.lock().get(&id).cloned();
    control
        .and_then(|control| control.core_cookie())
        .map_or(0, |cookie| cookie.id())
}

/// Held from the listing of the tasks of a group-wide `PR_SCHED_CORE` to the
/// last of their new cookies, and while a new task takes its creator's. Linux
/// holds `tasklist_lock` for both (`sched_core_share_pid`, `copy_process`). A
/// task that is being cloned is so either in the list or copies the new cookie.
/// Taken in process context, with no other lock held.
static COOKIE_GROUPS: SpinLock<()> = SpinLock::new(());

/// Give `task` a new cookie (`PR_SCHED_CORE_CREATE`).
pub fn core_sched_create(task: TaskId) {
    set_core_cookie(task, Some(CoreCookie::alloc()));
}

/// Give `task` the cookie of `from`, or none if it has none
/// (`PR_SCHED_CORE_SHARE_TO`, `PR_SCHED_CORE_SHARE_FROM`).
pub fn core_sched_share(from: TaskId, task: TaskId) {
    let control = CONTROLS.lock().get(&from).cloned();
    set_core_cookie(task, control.and_then(|control| control.core_cookie()));
}

fn set_core_cookie(task: TaskId, cookie: Option<TcbArc<CoreCookie>>) {
    let control = CONTROLS.lock().get(&task).cloned();
    if control.is_some_and(|control| control.set_core_cookie(cookie, CookieSource::Prctl).1) {
        crate::core_sched::cookies_changed(&[task.raw()]);
    }
}

/// Give a group of tasks one cookie: a new one (`PR_SCHED_CORE_CREATE`) or, with
/// `from`, the one of that task, or none if it has none (`PR_SCHED_CORE_SHARE_TO`).
///
/// `list` fills `tasks` with the group. It runs under the lock that keeps a task
/// cloned meanwhile from escaping ([`core_sched_fork`]), so it must not allocate:
/// it answers `false` if `tasks` has no room, and so does this function then. An
/// error of `list` changes nothing.
pub fn core_sched_set_group<E>(
    from: Option<TaskId>,
    tasks: &mut Vec<u64>,
    list: impl FnOnce(&mut Vec<u64>) -> Result<bool, E>,
) -> Result<bool, E> {
    // Memory is allocated before the lock and freed after it.
    let made = from.is_none().then(CoreCookie::alloc);
    let from = from.and_then(|from| CONTROLS.lock().get(&from).cloned());
    let mut old = Vec::with_capacity(tasks.capacity());
    let mut changed = Vec::with_capacity(tasks.capacity());
    let cookie: Option<TcbArc<CoreCookie>>;
    {
        let _groups = COOKIE_GROUPS.lock(IrqsEnabled);
        if !list(tasks)? {
            return Ok(false);
        }
        cookie = from.as_ref().map_or(made, |from| from.core_cookie());
        for &task in tasks.iter() {
            let control = CONTROLS.lock().get(&TaskId(task)).cloned();
            if let Some(control) = control {
                let (was, moved) = control.set_core_cookie(cookie.clone(), CookieSource::Prctl);
                old.push(was);
                if moved {
                    changed.push(task);
                }
            }
        }
    }
    if !changed.is_empty() {
        changed.sort_unstable();
        crate::core_sched::cookies_changed(&changed);
    }
    Ok(true)
}

/// Linux `sched_core_fork`: `child` gets the cookie of `parent`, or none;
/// `SCHED_RESET_ON_FORK` has no say in it. Called when others can find the child
/// in all its groups already and it does not run yet.
///
/// Linux does this in the step that lets others find the child. Here a
/// `PR_SCHED_CORE` may have reached it before, and what that did stands.
pub fn core_sched_fork(parent: TaskId, child: TaskId) {
    copy_core_cookie(parent, child, CookieSource::Creator);
}

/// `thread`, which is not its group's leader, execs and goes on as the task
/// `leader`, which may be running: it keeps its cookie, whatever the leader had.
pub fn core_sched_exec(thread: TaskId, leader: TaskId) {
    copy_core_cookie(thread, leader, CookieSource::Thread);
}

fn copy_core_cookie(from: TaskId, to: TaskId, source: CookieSource) {
    // Pairs with `CoreCookie::alloc`: a cookie made since that is not seen here
    // was made by a caller that finds the task `to`.
    fence(Ordering::SeqCst);
    if !crate::core_sched::enabled() {
        return;
    }
    let (giver, taker) = {
        let controls = CONTROLS.lock();
        (controls.get(&from).cloned(), controls.get(&to).cloned())
    };
    let (Some(giver), Some(taker)) = (giver, taker) else {
        return;
    };
    let (_old, changed) = {
        let _groups = COOKIE_GROUPS.lock(IrqsEnabled);
        taker.set_core_cookie(giver.core_cookie(), source)
    };
    if changed {
        crate::core_sched::cookies_changed(&[to.raw()]);
    }
}

pub(crate) fn note_rt_wake(cell: &crate::WakeCell, cpu: u32) {
    if !cell.user_rt.load(Ordering::Acquire)
        || crate::current_task_id_on(cpu as usize).raw() == cell.task
    {
        return;
    }
    if let Some(request) = REQUEST.get(cpu as usize) {
        request.store(true, Ordering::Release);
        if cpu as usize == narf_lib::percpu::current_cpu() {
            crate::resched_current();
        } else {
            crate::resched_remote_force(cpu);
        }
    }
}

pub fn release_user_scheduling(id: TaskId) {
    // Dropped after the lock: with the last cookie, core scheduling goes off.
    let _control = CONTROLS.lock().remove(&id);
}

/// Last CPU (`0..`) a user task ran on, or its home CPU before its first slice.
pub(crate) fn last_cpu(id: TaskId) -> Option<u32> {
    let control = CONTROLS.lock().get(&id).cloned()?;
    let cpu = control.last_cpu.load(Ordering::Acquire);
    if cpu != u32::MAX {
        return Some(cpu);
    }
    let cell = control.cell.lock().upgrade();
    cell.map(|cell| cell.cpu.load(Ordering::Acquire))
}

pub(crate) fn refresh(slot: &mut crate::TaskSlot, cpu: usize) {
    let Some(user) = slot.user_scheduling.as_mut() else {
        return;
    };
    let previous = user.control.home.load(Ordering::Relaxed);
    if previous != cpu as u32 {
        user.control.home.store(cpu as u32, Ordering::Release);
    }
    let generation = user.control.generation.load(Ordering::Acquire);
    let refreshed = user.generation != generation;
    if refreshed {
        let (desired, generation) = {
            let mut desired = user.control.desired.lock();
            let snapshot = desired.clone();
            desired.order = None;
            (snapshot, user.control.generation.load(Ordering::Relaxed))
        };
        let slice_changed = user.config.slice_cycles != desired.config.slice_cycles;
        // What it was lent leaves the task's own policy alone, and its quantum.
        let changed = user.config.policy != desired.config.policy
            && !user.config.runs_on_loan()
            && !desired.config.runs_on_loan();
        // A nice/policy change reweights the entity preserving its lag in
        // real time (Linux `reweight_entity` + `place_entity`), against
        // this CPU's floor: the virtual lag scales by old/new weight, so
        // raising nice does not forgive service owed and lowering it does
        // not manufacture credit. Pending direct-handoff service is folded
        // at the old weight first.
        let old_weight =
            crate::eevdf::weight(slot.spec.class, slot.spec.priority, slot.spec.cgroup.weight);
        let new_weight = crate::eevdf::weight(
            desired.config.class(),
            desired.config.priority(),
            slot.spec.cgroup.weight,
        );
        let old_class = slot.spec.class;
        let new_class = desired.config.class();
        if old_weight != new_weight || old_class != new_class {
            // `fold_direct_runtime` borrows the whole slot, which conflicts
            // with the live `user` borrow; fold through the disjoint fields
            // instead, charging at the old weight exactly as it would.
            let direct = slot.awake.direct_runtime_cycles.swap(0, Ordering::AcqRel);
            slot.vruntime = slot
                .vruntime
                .wrapping_add(crate::eevdf::calc_delta_fair(direct, old_weight));
            let floor = crate::vfloor(cpu, old_class);
            slot.vruntime = if old_class == new_class {
                crate::eevdf::reweight_vruntime(slot.vruntime, floor, old_weight, new_weight)
            } else {
                crate::eevdf::rebase_vruntime(
                    slot.vruntime,
                    floor,
                    crate::vfloor(cpu, new_class),
                    old_weight,
                    new_weight,
                )
            };
        }
        if let Some(order) = desired.order {
            user.control.order.store(order, Ordering::Release);
        }
        user.config = desired.config;
        user.authority = desired.authority;
        slot.spec.class = new_class;
        slot.spec.priority = user.config.priority();
        slot.spec.budget_cap = if user.config.policy.needs_authority() {
            user.authority
                .as_ref()
                .and_then(|grant| grant.budgets.get(cpu).copied())
        } else {
            user.base_cap
        };
        // A grant revoked during publication must never become uncapped RT.
        assert!(
            !user.config.policy.needs_authority() || slot.spec.budget_cap.is_some(),
            "RT/DL without delegated CPU grant"
        );
        if user.config.policy.is_deadline() {
            if user.dl.is_none() {
                user.dl = user.control.dl.lock().clone();
            }
            if let Some(dl) = user.dl.as_ref() {
                let slept = slot.awake.slept.load(Ordering::Relaxed);
                dl.configure(&user.config.deadline, slept);
            }
        } else if let Some(dl) = user.dl.as_ref() {
            dl.leave();
        }
        user.control
            .policy
            .store(user.config.policy as u8, Ordering::Release);
        user.control
            .slice
            .store(user.config.slice_cycles, Ordering::Release);
        let round_robin = user.config.policy == UserPolicy::RoundRobin;
        // It may have become one while it ran on a loan.
        let no_quantum = round_robin && user.control.rr_remaining.load(Ordering::Relaxed) == 0;
        if changed || no_quantum {
            user.control
                .rr_remaining
                .store(user.config.slice_cycles, Ordering::Release);
        } else if slice_changed && round_robin {
            let left = user.control.rr_remaining.load(Ordering::Relaxed);
            user.control
                .rr_remaining
                .store(left.min(user.config.slice_cycles), Ordering::Release);
        }
        user.generation = generation;
        let ordinary = slot.spec.class == SchedClass::Default
            && slot.spec.priority == Priority::NORMAL
            && slot.spec.cgroup.runs_as_default()
            && slot.spec.budget == crate::ResourceBudget::unthrottled()
            && slot.spec.budget_cap.is_none();
        slot.awake
            .direct_eligible
            .store(ordinary, Ordering::Release);
    } else if user.config.policy.needs_authority() {
        // Affinity migration changes which explicit CPU grant is spent.
        slot.spec.budget_cap = user
            .authority
            .as_ref()
            .and_then(|grant| grant.budgets.get(cpu).copied());
    }
    if user.config.policy.needs_authority() && slot.awake.executor_runnable() {
        let waking = user.control.waking.swap(false, Ordering::AcqRel);
        // FIFO position rotation is RT-only; DL order is EDF.
        if user.config.policy.is_realtime()
            && ((previous != u32::MAX && previous != cpu as u32) || waking)
        {
            user.control.rotate();
        }
    }
    if user.config.policy.is_deadline() {
        if let Some(dl) = user.dl.as_ref() {
            dl.settle(cpu, slot.awake.executor_runnable());
        }
    }
    if refreshed {
        crate::publish_possible_class(cpu, slot.spec.class.rank());
        crate::publish_class_fifo_shape(cpu, slot);
    }
}

pub(crate) fn refresh_queue(cpu: usize, queue: &mut ArenaDeque<crate::TaskSlot>) {
    let _ = take_request(cpu);
    let generation = GENERATION.load(Ordering::Acquire);
    if SEEN[cpu].load(Ordering::Relaxed) != generation {
        for slot in queue {
            refresh(slot, cpu);
        }
        SEEN[cpu].store(generation, Ordering::Relaxed);
    }
}

/// The slot's EEVDF request slice in TSC cycles (Linux `se->slice`): a
/// user task's custom `sched_setattr` slice, else the fair base slice
/// (`sched/base_slice_ns`); a kernel task keeps the EEVDF base horizon,
/// as its enforced slice is the stackful quantum, not the fair base. The
/// virtual deadline and the wake-protection horizon are this slice over
/// the entity's weight.
pub(crate) fn request_slice_cycles(slot: &crate::TaskSlot) -> u64 {
    match &slot.user_scheduling {
        Some(user) if !user.config.policy.is_realtime() => {
            if user.config.slice_cycles != 0 {
                user.config.slice_cycles
            } else {
                crate::boost::slice_cycles(slot)
            }
        }
        Some(user) if user.config.slice_cycles != 0 => user.config.slice_cycles,
        _ => crate::EEVDF_BASE_SLICE,
    }
}

/// Whether `slot` is a Linux `SCHED_BATCH` user task (projected into
/// the fair `Default` class; the batch distinction is wake behaviour,
/// see `CurrentTask::batch`). Reads the refreshed config copy, the same
/// snapshot class/priority are projected from.
pub(crate) fn is_batch(slot: &crate::TaskSlot) -> bool {
    slot.user_scheduling
        .as_ref()
        .is_some_and(|u| u.config.policy == UserPolicy::Batch)
}

pub(crate) fn order(slot: &crate::TaskSlot) -> i64 {
    slot.user_scheduling
        .as_ref()
        .filter(|u| u.config.policy.is_realtime())
        .map_or(0, |u| u.control.order.load(Ordering::Acquire))
}

pub(crate) fn after_dispatch(slot: &crate::TaskSlot, cycles: u64) {
    let Some(user) = slot.user_scheduling.as_ref() else {
        return;
    };
    if !user.config.policy.needs_authority() {
        return;
    }
    let control = &user.control;
    let yielded = control.yielded.swap(false, Ordering::AcqRel);
    let blocked = control.blocked.swap(false, Ordering::AcqRel);
    if user.config.policy.is_deadline() {
        // `charge` has dealt with a yield.
        if blocked {
            control.waking.store(true, Ordering::Release);
            control.continuous_cycles.store(0, Ordering::Release);
        }
        return;
    }
    if user.config.policy.is_realtime() {
        control
            .continuous_cycles
            .fetch_add(cycles, Ordering::Relaxed);
        if user.config.policy == UserPolicy::RoundRobin {
            let remaining = control.rr_remaining.load(Ordering::Relaxed);
            if cycles >= remaining {
                control
                    .rr_remaining
                    .store(user.config.slice_cycles, Ordering::Release);
                control.rotate();
            } else {
                control
                    .rr_remaining
                    .store(remaining - cycles, Ordering::Release);
            }
        }
        if yielded {
            control.rotate();
        }
        if blocked {
            control.waking.store(true, Ordering::Release);
            control.continuous_cycles.store(0, Ordering::Release);
        }
    }
}

/// The task's absolute DL deadline in cycles, while it is queued or waits
/// for its runtime. EDF order within the deadline class; `None` for non-DL
/// tasks.
pub(crate) fn dl_abs_deadline(slot: &crate::TaskSlot) -> Option<u64> {
    reservation(slot)?.deadline()
}

/// The reservation of `slot` if that is a deadline task's.
fn reservation(slot: &crate::TaskSlot) -> Option<&DlTask> {
    let user = slot.user_scheduling.as_ref()?;
    match user.config.policy.is_deadline() {
        true => user.dl.as_deref(),
        false => None,
    }
}

/// `slot` is about to run on `cpu`. Returns for how long it may at most.
pub(crate) fn begin(slot: &crate::TaskSlot, cpu: usize, now: u64) -> Option<BudgetView> {
    let dl = reservation(slot)?;
    dl.settle(cpu, true);
    dl.begin(cpu, now);
    // The executor window ends at runtime exhaustion, so a DL
    // task is preempted into its throttle instead of overrunning
    // into lower classes' time.
    Some(dl.view(cpu, now))
}

pub(crate) fn charge(slot: &crate::TaskSlot, cpu: usize, cycles: u64) {
    if let Some(user) = slot.user_scheduling.as_ref() {
        if let Some(dl) = reservation(slot) {
            let yielded = user.control.yielded.swap(false, Ordering::AcqRel);
            dl.charge(cpu, cycles, yielded);
        }
    }
    after_dispatch(slot, cycles);
}

/// Linux policy changes cannot withdraw the native budget's revocation gate.
pub(crate) fn authority_live(slot: &crate::TaskSlot) -> bool {
    slot.spec
        .budget_cap
        .as_ref()
        .is_none_or(|cap| cap.check_live().is_ok())
        && slot
            .user_scheduling
            .as_ref()
            .and_then(|user| user.base_cap.as_ref())
            .is_none_or(|cap| cap.check_live().is_ok())
}

/// Whether `slot` has no CPU time left at `now`, as a look at another CPU's
/// queue may ask: unlike [`budget_view`] it does not wait for the lock of a
/// `cpu.max` group.
pub(crate) fn throttled_hint(slot: &crate::TaskSlot, now: u64) -> bool {
    #[cfg(feature = "cgroup")]
    if crate::cgroup::cgroup_quota_exhausted_hint(slot, now) {
        return true;
    }
    own_budget_view(slot, now).eligibility == BudgetEligibility::Throttled
}

/// [`budget_view`] without the `cpu.max` groups.
fn own_budget_view(slot: &crate::TaskSlot, now: u64) -> BudgetView {
    let native = slot.account.view(now, &slot.spec.budget);
    if let Some(dl) = reservation(slot) {
        let cpu = slot.awake.cpu.load(Ordering::Acquire) as usize;
        let own = dl.view(cpu, now);
        if own.eligibility == BudgetEligibility::Throttled
            || own.remaining_cycles < native.remaining_cycles
        {
            return own;
        }
    }
    native
}

pub(crate) fn budget_view(slot: &crate::TaskSlot, now: u64) -> BudgetView {
    let view = own_budget_view(slot, now);
    // cpu.max quota groups: the shared cgroup cap binds on top of the
    // per-task budget, whichever is tightest.
    #[cfg(feature = "cgroup")]
    if let Some(quota) = crate::cgroup::cgroup_quota_view(slot, now) {
        if quota.eligibility == BudgetEligibility::Throttled
            || quota.remaining_cycles < view.remaining_cycles
        {
            return quota;
        }
    }
    view
}

/// What [`refresh`] does with the reservation of a task that has no slot.
#[cfg(feature = "kernel-test")]
pub(crate) fn settle_for_test(id: TaskId, awake: bool) {
    let control = CONTROLS.lock().get(&id).cloned();
    let Some(control) = control else {
        return;
    };
    let config = control.desired.lock().config;
    control.policy.store(config.policy as u8, Ordering::Release);
    let dl = control.dl.lock().clone();
    let Some(dl) = dl else {
        return;
    };
    if config.policy.is_deadline() {
        dl.configure(&config.deadline, false);
        dl.settle(narf_lib::percpu::current_cpu(), awake);
    } else {
        dl.leave();
    }
}

pub(crate) fn reset_for_test() {
    crate::tunables::__reset_rt_limits();
    CONTROLS.lock().clear();
    crate::deadline::reset_for_test();
    for cpu in 0..SEEN.len() {
        SEEN[cpu].store(0, Ordering::Relaxed);
        REQUEST[cpu].store(false, Ordering::Relaxed);
    }
    GENERATION.fetch_add(1, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
pub(crate) mod tests {
    use super::*;
    use crate::{Affinity, CpuId, TaskSpec};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn authority() -> TcbArc<UserSchedulingAuthority> {
        TcbArc::new(UserSchedulingAuthority::new(
            (0..narf_lib::percpu::MAX_CPUS)
                .map(|_| {
                    Cap::bootstrap_with(&crate::creator::creator())
                        .expect("creator-gated mint (#1538)")
                })
                .collect(),
        ))
    }

    /// [`slot`] with a slice of its own, as `sched_setattr` gives it.
    pub(crate) fn slot_with_slice(cycles: u64) -> crate::TaskSlot {
        let mut slot = slot();
        if let Some(user) = slot.user_scheduling.as_mut() {
            user.config.slice_cycles = cycles;
        }
        slot
    }

    /// A runnable user task of the default class, on this CPU and in no queue.
    pub(crate) fn slot() -> crate::TaskSlot {
        let id = alloc_user_task_id();
        let cpu = narf_lib::percpu::current_cpu();
        let spec = TaskSpec {
            affinity: Affinity::pinned(CpuId(cpu as u32)),
            ..TaskSpec::default()
        };
        let (affinity_generation, _) = crate::register_task_affinity(id, spec.affinity, false);
        let slot = crate::TaskSlot {
            origin: "test",
            site: core::panic::Location::caller(),
            user_scheduling: Some(attach(id, None)),
            dispatch_reason: crate::DispatchReason::Policy,
            task: crate::tcb::ArenaFuture::new(core::future::pending()),
            awake: crate::new_wake_cell(id, cpu as u32, true),
            id,
            spec,
            // Policy-fixture slot: an unregistered table. Policy
            // tests never resolve caps; the registry path is covered
            // by the scheduler's own spawn-path fixtures.
            #[cfg(feature = "native-ring")]
            authority: TcbArc::new(crate::CallerAuthority::prepared(
                id,
                narf_lib::id::DomainId::FRAME,
            )),
            affinity_generation,
            account: crate::BudgetAccount::new(),
            donation: None,
            #[cfg(not(feature = "native-ring"))]
            domain: narf_lib::id::DomainId::FRAME,
            domain_saved: None,
            shared_depth: 0,
            rt_reservation: None,
            nproc_guard: None,
            vruntime: 0,
            class_fifo_cpu: crate::CLASS_FIFO_UNCOUNTED,
            #[cfg(feature = "cgroup")]
            cgroup_generation: 0,
            #[cfg(feature = "cgroup")]
            quota_group: None,
        };
        // Test-fixture slot: keep the maintained live-task count
        // balanced — `Drop for TaskSlot` decrements it (issue #2134).
        crate::TOTAL_TASKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        slot
    }

    fn configure(
        slot: &crate::TaskSlot,
        policy: UserPolicy,
        priority: u8,
        grant: &TcbArc<UserSchedulingAuthority>,
    ) {
        set_user_scheduling(
            slot.id,
            UserScheduling {
                policy,
                rt_priority: priority,
                slice_cycles: 1000,
                nice: 0,
                deadline: DeadlineParams::default(),
            },
            Some(grant.clone()),
        )
        .unwrap();
    }

    fn pick(queue: &mut ArenaDeque<crate::TaskSlot>) -> crate::TaskSlot {
        crate::policy::pick_next_slot(
            Some(&crate::ClassScheduler),
            CpuId(narf_lib::percpu::current_cpu() as u32),
            queue,
        )
        .unwrap()
        .1
    }

    fn smoke_user_rt_fifo_retains_position_and_yield_rotates() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let a = slot();
        let b = slot();
        let ordinary = slot();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        configure(&b, UserPolicy::Fifo, 60, &grant);
        let aid = a.id;
        let bid = b.id;
        let mut q = ArenaDeque::from([ordinary, b, a]);
        let a = pick(&mut q);
        if a.id != aid {
            return TestResult::Fail("FIFO admission order lost to physical queue order");
        }
        after_dispatch(&a, 100);
        q.push_back(a);
        let a = pick(&mut q);
        if a.id != aid {
            return TestResult::Fail("involuntary FIFO preemption rotated equal peers");
        }
        yield_user_scheduling(aid);
        after_dispatch(&a, 100);
        q.push_back(a);
        if pick(&mut q).id != bid {
            return TestResult::Fail("sched_yield did not rotate FIFO");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_fifo_retains_position_and_yield_rotates
    );

    fn smoke_user_rr_carries_quantum_across_preemption_and_block() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let a = slot();
        let b = slot();
        configure(&a, UserPolicy::RoundRobin, 50, &grant);
        configure(&b, UserPolicy::RoundRobin, 50, &grant);
        let aid = a.id;
        let bid = b.id;
        let mut q = ArenaDeque::from([a, b]);
        let mut a = pick(&mut q);
        after_dispatch(&a, 400);
        let control = a.user_scheduling.as_ref().unwrap().control.clone();
        control.blocked.store(true, Ordering::Release);
        after_dispatch(&a, 100);
        refresh(&mut a, narf_lib::percpu::current_cpu());
        if control.rr_remaining.load(Ordering::Acquire) != 500
            || control.continuous_cycles.load(Ordering::Relaxed) != 0
        {
            return TestResult::Fail("blocking refilled RR or retained RT watchdog time");
        }
        q.push_back(a);
        let b = pick(&mut q);
        if b.id != bid {
            return TestResult::Fail("woken RR did not join tail");
        }
        after_dispatch(&b, 1000);
        q.push_back(b);
        let a = pick(&mut q);
        if a.id != aid {
            return TestResult::Fail("RR expiry did not rotate");
        }
        yield_user_scheduling(aid);
        after_dispatch(&a, 50);
        if control.rr_remaining.load(Ordering::Acquire) != 450
            || control.continuous_cycles.load(Ordering::Relaxed) != 50
        {
            return TestResult::Fail("sched_yield refunded RR or RT watchdog time");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rr_carries_quantum_across_preemption_and_block
    );

    fn smoke_user_rt_priority_change_and_external_policy_guard() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let a = slot();
        let b = slot();
        let c = slot();
        configure(&a, UserPolicy::Fifo, 70, &grant);
        configure(&b, UserPolicy::Fifo, 60, &grant);
        configure(&c, UserPolicy::Fifo, 60, &grant);
        let aid = a.id;
        let mut q = ArenaDeque::from([b, c, a]);
        // Even an ordinary FIFO policy must preserve the live RT contract.
        let cpu = CpuId(narf_lib::percpu::current_cpu() as u32);
        let a = crate::policy::pick_next_slot(Some(&crate::FifoScheduler), cpu, &mut q)
            .unwrap()
            .1;
        if a.id != aid {
            return TestResult::Fail("external policy bypassed RT priority");
        }
        configure(&a, UserPolicy::Fifo, 60, &grant);
        q.push_back(a);
        if pick(&mut q).id != aid {
            return TestResult::Fail("lowered RT priority did not join head of its new queue");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_priority_change_and_external_policy_guard
    );

    /// Nothing limits a realtime task but what is more important, whatever
    /// `sched_rt_runtime_us` says: the deadline server is there for the rest.
    fn smoke_user_rt_is_never_throttled() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let mut a = slot();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        refresh(&mut a, cpu);
        let mut free = true;
        for runtime_us in [950_000, 100_000, -1] {
            free &= crate::tunables::set_rt_runtime_us(runtime_us).is_ok();
            let now = narf_time::now_cycles();
            free &= begin(&a, cpu, now).is_none();
            charge(&a, cpu, narf_time::ns_to_cycles(10_000_000_000));
            free &= budget_view(&a, now).eligibility == BudgetEligibility::Eligible;
        }
        crate::tunables::__reset_rt_limits();
        match free {
            true => TestResult::Pass,
            false => TestResult::Fail("a realtime task was throttled"),
        }
    }
    kernel_test_in!("scheduler/user_policy", smoke_user_rt_is_never_throttled);

    // A low-nice Linux batch worker must receive fair CPU service when the
    // normal thread waiting for it has already consumed more virtual time.
    fn smoke_user_batch_worker_receives_fair_cpu_service() -> TestResult {
        crate::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        let mut normal = slot();
        let mut batch = slot();
        let request = UserScheduling {
            policy: UserPolicy::Batch,
            nice: 19,
            ..Default::default()
        };
        set_user_scheduling(batch.id, request, None).unwrap();
        refresh(&mut batch, cpu);
        let floor = crate::vfloor(cpu, crate::SchedClass::Default);
        normal.vruntime = floor + 4 * crate::EEVDF_BASE_SLICE;
        batch.vruntime = floor;
        let batch_id = batch.id;
        let normal_id = normal.id;
        let mut queue = ArenaDeque::from([normal, batch]);
        let policy = crate::EevdfScheduler;
        let Some((_, mut first)) =
            crate::policy::pick_next_slot(Some(&policy), CpuId(cpu as u32), &mut queue)
        else {
            return TestResult::Fail("fair policy found no runnable worker");
        };
        if first.id != batch_id || user_scheduling(batch_id) != Some(request) {
            return TestResult::Fail("Linux batch worker was hidden below normal fair work");
        }
        first.vruntime = floor + 8 * crate::EEVDF_BASE_SLICE;
        queue.push_back(first);
        if crate::policy::pick_next_slot(Some(&policy), CpuId(cpu as u32), &mut queue)
            .is_none_or(|(_, next)| next.id != normal_id)
        {
            return TestResult::Fail("batch worker did not share fair service with normal work");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_batch_worker_receives_fair_cpu_service
    );

    // A live nice change reweights preserving lag (tracker #3711): one
    // base slice of credit at nice 0 becomes the same real credit at
    // nice 19, scaled into virtual time, instead of the placement
    // staying put while the charge rate changes under it.
    fn smoke_user_nice_change_reweights_preserving_lag() -> TestResult {
        crate::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        let mut a = slot();
        set_user_scheduling(
            a.id,
            UserScheduling {
                policy: UserPolicy::Normal,
                nice: 0,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        refresh(&mut a, cpu);
        let floor = crate::vfloor(cpu, crate::SchedClass::Default);
        a.vruntime = floor.saturating_sub(crate::EEVDF_BASE_SLICE);
        set_user_scheduling(
            a.id,
            UserScheduling {
                policy: UserPolicy::Normal,
                nice: 19,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        refresh(&mut a, cpu);
        let expected = floor.saturating_sub(crate::EEVDF_BASE_SLICE * 1024 / 15);
        if a.spec.priority != Priority(19) || a.vruntime != expected {
            return TestResult::Fail("nice change did not reweight preserving lag");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_nice_change_reweights_preserving_lag
    );

    // SCHED_BATCH wake behaviour is distinct while staying in the fair
    // class: a batch wakee does not preempt a non-batch runner even
    // past the protected slice, and a non-batch wakee preempts a batch
    // runner without waiting out the protected slice.
    fn smoke_user_batch_wake_penalty() -> TestResult {
        use crate::policy::{CpuSchedContext, CurrentTask, RunQueue, Scheduler, WakePreemption};
        crate::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        let mut batch = slot();
        set_user_scheduling(
            batch.id,
            UserScheduling {
                policy: UserPolicy::Batch,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        refresh(&mut batch, cpu);
        if batch.spec.class != SchedClass::Default || !is_batch(&batch) {
            return TestResult::Fail("batch projection lost its wake identity");
        }
        let mut ctx = CpuSchedContext {
            cpu: CpuId(cpu as u32),
            topology: crate::topology::current(),
            vfloor: 0,
            elapsed: crate::EEVDF_BASE_SLICE,
            quantum_unit: crate::policy::active_quantum_unit(),
            current: CurrentTask {
                id: crate::TaskId::NONE,
                class: SchedClass::Default,
                priority: Priority::NORMAL,
                batch: false,
                vruntime: 0,
                // The runner's published virtual deadline is its
                // request slice over its weight (nice 0 here), the
                // same horizon the wakee's deadline is judged against.
                vdeadline: crate::tunables::base_slice_cycles(),
                // Synthetic runner is in no cgroup: default weight,
                // not idle.
                cgroup: crate::priority::CgroupCpuConfig::default(),
                boost_level: 0,
            },
        };
        let queue = ArenaDeque::from([batch]);
        let policy = crate::EevdfScheduler;
        if policy.wakeup_preemption(&ctx, &RunQueue::projected(&queue))
            != WakePreemption::KeepRunning
        {
            return TestResult::Fail("batch wakee preempted a non-batch runner");
        }
        // Non-batch wakee against a batch runner: no protected slice.
        let normal = slot();
        let queue = ArenaDeque::from([normal]);
        ctx.current.batch = true;
        ctx.elapsed = 0;
        if policy.wakeup_preemption(&ctx, &RunQueue::projected(&queue)) != WakePreemption::Now {
            return TestResult::Fail("batch runner held off a non-batch wakee");
        }
        crate::__reset_queues_for_test();
        TestResult::Pass
    }
    kernel_test_in!("scheduler/user_policy", smoke_user_batch_wake_penalty);

    fn smoke_user_policy_updates_are_live_and_failed_updates_atomic() -> TestResult {
        crate::__reset_queues_for_test();
        let mut a = slot();
        let cpu = narf_lib::percpu::current_cpu();
        let ordinary = UserScheduling {
            policy: UserPolicy::Batch,
            nice: 7,
            ..Default::default()
        };
        set_user_scheduling(a.id, ordinary, None).unwrap();
        if crate::direct_handoff_slot_eligible(&a, CpuId(cpu as u32)) {
            return TestResult::Fail("pending policy update allowed direct transfer");
        }
        refresh(&mut a, cpu);
        if a.spec.class != SchedClass::Default
            || a.spec.priority != Priority(7)
            || user_scheduling(a.id) != Some(ordinary)
        {
            return TestResult::Fail("batch fair-class projection lost live policy or nice");
        }
        let rt = UserScheduling {
            policy: UserPolicy::Fifo,
            rt_priority: 50,
            ..Default::default()
        };
        if set_user_scheduling(a.id, rt, None) != Err(UserSchedulingError::AuthorityRequired)
            || user_scheduling(a.id) != Some(ordinary)
        {
            return TestResult::Fail("failed RT request changed live state");
        }
        let grant = authority();
        configure(&a, UserPolicy::Fifo, 50, &grant);
        refresh(&mut a, cpu);
        let child = slot();
        inherit_user_scheduling(a.id, child.id, user_scheduling(a.id).unwrap()).unwrap();
        let mut child = child;
        refresh(&mut child, cpu);
        if child.spec.class != SchedClass::Realtime || child.spec.budget_cap.is_none() {
            return TestResult::Fail("fork did not inherit actual RT authority");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_policy_updates_are_live_and_failed_updates_atomic
    );
    fn smoke_user_rt_revocation_never_becomes_uncapped_service() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let mut a = slot();
        let cpu = narf_lib::percpu::current_cpu();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        grant.budgets[cpu].revoke();
        refresh(&mut a, cpu);
        if a.spec.class != SchedClass::Realtime
            || a.spec.budget_cap.is_none_or(|cap| cap.check_live().is_ok())
        {
            return TestResult::Fail("revocation lost the mandatory dispatch cap check");
        }
        let child = slot();
        inherit_user_scheduling(a.id, child.id, user_scheduling(a.id).unwrap()).unwrap();
        let mut child = child;
        refresh(&mut child, cpu);
        if child
            .spec
            .budget_cap
            .is_none_or(|cap| cap.check_live().is_ok())
        {
            return TestResult::Fail("fork resurrected a revoked RT grant");
        }
        let old = user_scheduling(a.id);
        if set_user_scheduling(
            a.id,
            UserScheduling {
                policy: UserPolicy::Fifo,
                rt_priority: 70,
                ..Default::default()
            },
            Some(grant),
        ) != Err(UserSchedulingError::AuthorityRevoked)
            || user_scheduling(a.id) != old
        {
            return TestResult::Fail("revoked setter changed configuration");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_revocation_never_becomes_uncapped_service
    );
    fn smoke_user_rt_owned_wake_requests_prompt_preemption() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let mut a = slot();
        let cpu = narf_lib::percpu::current_cpu();
        bind(a.user_scheduling.as_ref().unwrap(), &a.awake);
        configure(&a, UserPolicy::Fifo, 60, &grant);
        refresh(&mut a, cpu);
        let _ = take_request(cpu);
        a.awake.flag.store(false, Ordering::Release);
        crate::make_waker(a.awake.clone()).wake();
        if !request_pending(cpu) {
            return TestResult::Fail("owned RT wake lost its reschedule request");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_owned_wake_requests_prompt_preemption
    );
    fn smoke_user_rt_nice_and_authority_updates_preserve_position() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let mut a = slot();
        let cpu = narf_lib::percpu::current_cpu();
        configure(&a, UserPolicy::RoundRobin, 60, &grant);
        set_user_scheduling(
            a.id,
            UserScheduling {
                nice: 3,
                ..user_scheduling(a.id).unwrap()
            },
            Some(grant.clone()),
        )
        .unwrap();
        refresh(&mut a, cpu);
        if order(&a) <= 0 {
            return TestResult::Fail("nice update lost a pending RT queue move");
        }
        a.user_scheduling.as_ref().unwrap().control.rotate();
        let turn = order(&a);
        let config = UserScheduling {
            nice: 5,
            ..user_scheduling(a.id).unwrap()
        };
        set_user_scheduling(a.id, config, Some(grant)).unwrap();
        refresh(&mut a, cpu);
        if order(&a) != turn {
            return TestResult::Fail("RT nice update rewound its FIFO position");
        }
        let replacement = authority();
        set_user_scheduling(a.id, config, Some(replacement.clone())).unwrap();
        refresh(&mut a, cpu);
        if order(&a) != turn
            || a.spec.budget_cap.map(|cap| cap.slot()) != Some(replacement.budgets[cpu].slot())
        {
            return TestResult::Fail("replacement authority was ignored or reordered RT");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_nice_and_authority_updates_preserve_position
    );
    fn smoke_user_policy_preserves_native_budget_authority() -> TestResult {
        crate::__reset_queues_for_test();
        let mut a = slot();
        let cpu = narf_lib::percpu::current_cpu();
        let base = Cap::<CpuBudget, Spend>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        a.spec.budget_cap = Some(base);
        a.user_scheduling.as_mut().unwrap().base_cap = Some(base);
        set_user_scheduling(
            a.id,
            UserScheduling {
                nice: 5,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        refresh(&mut a, cpu);
        if a.spec.budget_cap.map(|cap| cap.slot()) != Some(base.slot()) {
            return TestResult::Fail("nice change discarded native budget authority");
        }
        let grant = authority();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        refresh(&mut a, cpu);
        base.revoke();
        if authority_live(&a) {
            return TestResult::Fail("RT grant bypassed revoked native budget");
        }
        set_user_scheduling(a.id, UserScheduling::default(), None).unwrap();
        refresh(&mut a, cpu);
        if authority_live(&a) || a.spec.budget_cap.is_none() {
            return TestResult::Fail("demotion discarded native revocation gate");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_policy_preserves_native_budget_authority
    );
    fn smoke_user_affinity_inherits_requests_without_boot_placement_pins() -> TestResult {
        crate::__reset_queues_for_test();
        let parent = slot();
        let cpu = narf_lib::percpu::current_cpu();
        let pin = crate::CpuSet::single(crate::CpuId(cpu as u32));
        if crate::inheritable_task_affinity(parent.id).is_some() {
            return TestResult::Fail("native boot placement became a Linux family constraint");
        }
        if crate::set_task_affinity(parent.id, pin).is_err()
            || crate::inheritable_task_affinity(parent.id) != Some(pin)
        {
            return TestResult::Fail("explicit affinity was not inheritable");
        }
        let mut child = slot();
        inherit_user_scheduling(parent.id, child.id, UserScheduling::default()).unwrap();
        let inherited = child
            .user_scheduling
            .as_ref()
            .unwrap()
            .control
            .inherited_affinity
            .load(Ordering::Acquire);
        child.affinity_generation = crate::register_task_affinity_with_inheritance(
            child.id,
            child.spec.affinity,
            false,
            inherited,
        )
        .0;
        if crate::inheritable_task_affinity(child.id) != Some(pin) {
            return TestResult::Fail("inherited CPU request was lost for grandchildren");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_affinity_inherits_requests_without_boot_placement_pins
    );
    fn configure_dl(
        slot: &crate::TaskSlot,
        runtime: u64,
        deadline: u64,
        period: u64,
        grant: &TcbArc<UserSchedulingAuthority>,
    ) {
        set_user_scheduling(
            slot.id,
            UserScheduling {
                policy: UserPolicy::Deadline,
                deadline: DeadlineParams {
                    runtime_cycles: runtime,
                    deadline_cycles: deadline,
                    period_cycles: period,
                    overrun: true,
                    reclaim: false,
                },
                ..Default::default()
            },
            Some(grant.clone()),
        )
        .unwrap();
    }

    // SCHED_DEADLINE sits above SCHED_FIFO 99, orders by earliest
    // absolute deadline, throttles on CBS runtime exhaustion (with an
    // overrun record), and replenishes at the start of its next period.
    // The reservations are long: a period that begins a few million cycles after
    // the real clock's present time has begun by the time the fixture asserts the
    // throttle on a slow or emulated CPU.
    fn smoke_user_deadline_preempts_fifo99_throttles_and_replenishes() -> TestResult {
        crate::__reset_queues_for_test();
        let result = deadline_after_fifo99();
        // The timers of the tasks are seconds ahead.
        crate::__reset_queues_for_test();
        result
    }

    fn deadline_after_fifo99() -> TestResult {
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let fifo = slot();
        let late = slot();
        let early = slot();
        configure(&fifo, UserPolicy::Fifo, 99, &grant);
        // A task whose deadline comes before its period is over does not run in
        // the time between the two, as if it had run at cycle 0
        // (`dl_check_constrained_dl`). That time is over by now with this.
        let unit = (narf_time::now_cycles() / 16).min(1_000_000_000);
        configure_dl(&late, unit, 9 * unit, 10 * unit, &grant);
        configure_dl(&early, unit, 2 * unit, 10 * unit, &grant);
        let fifo_id = fifo.id;
        let late_id = late.id;
        let early_id = early.id;
        let mut q = ArenaDeque::from([fifo, late, early]);
        let early = pick(&mut q);
        if early.id != early_id || early.spec.class != SchedClass::Deadline {
            return TestResult::Fail("DL did not preempt FIFO99 in EDF order");
        }
        let abs_deadline = match dl_abs_deadline(&early) {
            Some(deadline) => deadline,
            None => return TestResult::Fail("a DL task was picked before it was enqueued"),
        };
        // The runtime, or more where the CPU gets less done.
        let whole =
            |slot: &crate::TaskSlot| budget_view(slot, narf_time::now_cycles()).remaining_cycles;
        charge(&early, cpu, whole(&early).saturating_mul(2));
        if budget_view(&early, narf_time::now_cycles()).eligibility != BudgetEligibility::Throttled
        {
            return TestResult::Fail("exhausted DL runtime did not throttle");
        }
        if !take_dl_overrun(early_id) || take_dl_overrun(early_id) {
            return TestResult::Fail("DL overrun was not recorded exactly once");
        }
        q.push_back(early);
        let late = pick(&mut q);
        if late.id != late_id {
            return TestResult::Fail("throttled DL task blocked the next DL task");
        }
        charge(&late, cpu, whole(&late).saturating_mul(2));
        q.push_back(late);
        let fifo = pick(&mut q);
        if fifo.id != fifo_id {
            return TestResult::Fail("FIFO99 did not run once every DL task throttled");
        }
        q.push_back(fifo);
        // The deadline comes before the period is over. Then there is runtime
        // again.
        let early = q.iter().find(|slot| slot.id == early_id).unwrap();
        let period_ends = abs_deadline + 8 * unit;
        let view = budget_view(early, abs_deadline);
        if view.eligibility != BudgetEligibility::Throttled
            || view.replenish_at_cycles != Some(period_ends)
        {
            return TestResult::Fail("DL runtime did replenish before the next period");
        }
        let view = budget_view(early, period_ends);
        if view.eligibility != BudgetEligibility::Eligible || view.remaining_cycles < unit / 2 {
            return TestResult::Fail("DL runtime did not replenish in the next period");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_deadline_preempts_fifo99_throttles_and_replenishes
    );

    /// Run `slot` as `config` with what the sleeping task `lender` lends it.
    fn lend(
        slot: &crate::TaskSlot,
        lender: TaskId,
        grant: &TcbArc<UserSchedulingAuthority>,
    ) -> Result<(), &'static str> {
        let loan = DeadlineLoan::from_task(lender).ok_or("a deadline task has nothing to lend")?;
        let config = UserScheduling {
            policy: UserPolicy::Deadline,
            slice_cycles: 1000,
            ..Default::default()
        };
        if set_user_scheduling(slot.id, config, Some(grant.clone()))
            != Err(UserSchedulingError::InvalidParameters)
        {
            return Err("a task is a deadline task without a reservation and without a loan");
        }
        set_user_scheduling_lent(slot.id, config, Some(grant.clone()), Some(loan))
            .map_err(|_| "a loan was refused")
    }

    /// `rt_mutex_setprio` as the queue sees it: a task on a loan runs before
    /// realtime tasks and deadline tasks with a later deadline, is not throttled,
    /// and has its old place back afterwards.
    fn smoke_user_deadline_loan_moves_a_task_up_and_back() -> TestResult {
        crate::__reset_queues_for_test();
        let result = loan_moves_a_task_up_and_back();
        // The timers of the tasks are seconds ahead.
        crate::__reset_queues_for_test();
        match result {
            Ok(()) => TestResult::Pass,
            Err(reason) => TestResult::Fail(reason),
        }
    }

    fn loan_moves_a_task_up_and_back() -> Result<(), &'static str> {
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let (owner, fifo, late) = (slot(), slot(), slot());
        configure(&fifo, UserPolicy::Fifo, 99, &grant);
        configure_dl(&late, 1_000_000_000, 9_000_000_000, 9_000_000_000, &grant);
        // It waits for the lock of the owner.
        let mut lender = slot();
        configure_dl(&lender, 1_000_000_000, 2_000_000_000, 2_000_000_000, &grant);
        refresh(&mut lender, cpu);
        lender.awake.flag.store(false, Ordering::Release);
        refresh(&mut lender, cpu);
        let (owner_id, late_id) = (owner.id, late.id);
        let mut q = ArenaDeque::from([fifo, late, owner]);
        lend(&q[2], lender.id, &grant)?;
        let owner = pick(&mut q);
        if owner.id != owner_id || owner.spec.class != SchedClass::Deadline {
            return Err("a task on a loan did not run first");
        }
        let deadline = dl_abs_deadline(&owner).ok_or("a task on a loan has no deadline")?;
        let left = budget_view(&owner, narf_time::now_cycles()).remaining_cycles;
        if left < 1_000_000_000 {
            return Err("a task on a loan does not have its runtime");
        }
        // More than that, in case the CPU gets slower meanwhile.
        charge(&owner, cpu, left.saturating_mul(4));
        if budget_view(&owner, narf_time::now_cycles()).eligibility != BudgetEligibility::Eligible
            || dl_abs_deadline(&owner) < Some(deadline)
            || take_dl_overrun(owner_id)
        {
            return Err("a task on a loan was throttled, or told of an overrun");
        }
        set_user_scheduling(owner_id, UserScheduling::default(), None)
            .map_err(|_| "the end of a loan was refused")?;
        q.push_back(owner);
        let late = pick(&mut q);
        if late.id != late_id {
            return Err("a task ran on a loan that was over");
        }
        let owner = q.iter().find(|slot| slot.id == owner_id);
        if owner.is_none_or(|owner| owner.spec.class != SchedClass::Default) {
            return Err("a task did not get its class back");
        }
        Ok(())
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_deadline_loan_moves_a_task_up_and_back
    );

    /// A loan does not touch what a `SCHED_RR` task has left of its quantum, and
    /// ends at the head of its queue (`oldprio < prio`). It needs no big CPU.
    fn smoke_user_deadline_loan_keeps_the_quantum() -> TestResult {
        crate::__reset_queues_for_test();
        let result = loan_keeps_the_quantum();
        crate::__reset_queues_for_test();
        match result {
            Ok(()) => TestResult::Pass,
            Err(reason) => TestResult::Fail(reason),
        }
    }

    fn loan_keeps_the_quantum() -> Result<(), &'static str> {
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let mut other = slot();
        configure(&other, UserPolicy::RoundRobin, 50, &grant);
        refresh(&mut other, cpu);
        let mut owner = slot();
        bind(
            owner.user_scheduling.as_ref().ok_or("no user slot")?,
            &owner.awake,
        );
        configure(&owner, UserPolicy::RoundRobin, 50, &grant);
        refresh(&mut owner, cpu);
        after_dispatch(&owner, 400);
        let mut lender = slot();
        configure_dl(&lender, 1_000_000_000, 2_000_000_000, 2_000_000_000, &grant);
        refresh(&mut lender, cpu);
        lend(&owner, lender.id, &grant)?;
        refresh(&mut owner, cpu);
        if owner.spec.class != SchedClass::Deadline
            || owner.awake.dl_capacity.load(Ordering::Acquire) != 1
        {
            return Err("a task on a loan is no deadline task to a wake");
        }
        after_dispatch(&owner, 300);
        configure(&owner, UserPolicy::RoundRobin, 50, &grant);
        refresh(&mut owner, cpu);
        let control = owner
            .user_scheduling
            .as_ref()
            .map(|user| user.control.clone());
        let control = control.ok_or("no user slot")?;
        if control.continuous_cycles.load(Ordering::Relaxed) != 400 {
            return Err("RLIMIT_RTTIME counts what a task ran on a loan");
        }
        let left = control.rr_remaining.load(Ordering::Acquire);
        if left != 600 || owner.awake.dl_capacity.load(Ordering::Acquire) != 0 {
            return Err("a loan changed the quantum of a round robin task");
        }
        if order(&owner) >= order(&other) {
            return Err("a realtime task went to the tail of its queue after a loan");
        }
        Ok(())
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_deadline_loan_keeps_the_quantum
    );
}
