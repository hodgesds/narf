// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Live Linux-compatible user-thread scheduling controls.
//!
//! Callers retain Linux credential/rlimit validation. This module owns the
//! executor configuration, the shared RT bandwidth pool (the
//! `sched_rt_period_us` / `sched_rt_runtime_us` sysctls, `-1` disabling
//! throttling) and per-task SCHED_DEADLINE CBS state; its authority is
//! explicitly delegated by the frame at boot, never minted by a
//! scheduling syscall.
//!
//! SCHED_DEADLINE here is EDF above the RT class with a constant
//! bandwidth server per task: runtime is charged as it runs, exhausting
//! it throttles the task until its absolute deadline, and crossing the
//! deadline replenishes runtime and advances the deadline by whole
//! periods. There is no GRUB reclaim of unused runtime and no
//! push/pull migration; admission bandwidth is validated by the
//! syscall layer against the same RT runtime/period ratio.

use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use crate::tcb::{ArenaDeque, ArenaMap};
use core::sync::atomic::{fence, AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_capabilities::{Cap, Spend};
use narf_lib::sync::{IrqsEnabled, SharedRegistryLock, SpinLock};

use crate::core_sched::CoreCookie;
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
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserScheduling {
    pub policy: UserPolicy,
    pub nice: i8,
    pub rt_priority: u8,
    /// Zero retains the ordinary executor slice. RR uses its CPU-time quantum.
    pub slice_cycles: u64,
    /// The DL reservation; zero unless `policy` is `Deadline`.
    pub deadline: DeadlineParams,
}

impl UserScheduling {
    fn valid(self) -> bool {
        if !(-20..=19).contains(&self.nice) {
            return false;
        }
        if self.policy.is_deadline() {
            let dl = self.deadline;
            return self.rt_priority == 0
                && dl.runtime_cycles != 0
                && dl.runtime_cycles <= dl.deadline_cycles
                && dl.deadline_cycles <= dl.period_cycles;
        }
        if self.deadline != DeadlineParams::default() {
            return false;
        }
        if self.policy.is_realtime() {
            (1..=99).contains(&self.rt_priority)
                && (self.policy != UserPolicy::RoundRobin || self.slice_cycles != 0)
        } else {
            self.rt_priority == 0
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
    /// Charged RT CPU time since the last genuine blocking operation.
    pub(crate) continuous_cycles: AtomicU64,
    /// SCHED_DEADLINE CBS state (inert for every other policy).
    dl: SharedRegistryLock<DlState>,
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

/// One task's constant-bandwidth-server state. `abs_deadline == 0`
/// means unarmed: the first budget view arms it at `now + deadline`.
#[derive(Clone, Copy, Debug, Default)]
struct DlState {
    params: DeadlineParams,
    remaining_cycles: u64,
    abs_deadline_cycles: u64,
    overrun_pending: bool,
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
            dl: SharedRegistryLock::new(DlState::default()),
            core_cookie: SharedRegistryLock::new(CookieState::default()),
        }
    }

    /// Linux `rt_task(p)`, of the policy that was last published.
    fn is_realtime(&self) -> bool {
        self.desired.lock().config.policy.is_realtime()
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

    /// RT or DL: the policies whose dispatch is budget-gated and whose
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
    publish(id, config, authority, true, None)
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
        false,
        Some(crate::inheritable_task_affinity(parent).is_some()),
    )
}

fn publish(
    id: TaskId,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    validate_grants: bool,
    inherited_affinity: Option<bool>,
) -> Result<(), UserSchedulingError> {
    if !config.valid() {
        return Err(UserSchedulingError::InvalidParameters);
    }
    let control = CONTROLS
        .lock()
        .get(&id)
        .cloned()
        .ok_or(UserSchedulingError::TaskNotFound)?;
    publish_with_control(
        id,
        control,
        config,
        authority,
        validate_grants,
        inherited_affinity,
    )
}

/// The body of `publish` once the target's control is in hand. Split out
/// so `inherit_user_scheduling` can fetch the parent's and the child's
/// controls under a single CONTROLS acquisition instead of taking the lock
/// once per control.
fn publish_with_control(
    id: TaskId,
    control: TcbArc<UserControl>,
    config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    validate_grants: bool,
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
        if validate_grants {
            for cpu in 0..narf_lib::percpu::MAX_CPUS {
                if cpus.contains(crate::CpuId(cpu as u32)) {
                    grant.budget(cpu)?;
                }
            }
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
        if desired.config == config
            && same_authority
            && control.generation.load(Ordering::Relaxed) != 1
        {
            return Ok(());
        }
        let lowered = desired.config.policy.is_realtime()
            && config.policy.is_realtime()
            && config.rt_priority < desired.config.rt_priority;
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
        crate::uclamp::note_deadline(&control.cputime.clamps, config.deadline.bandwidth());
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
    if let Some(cell) = control.cell.lock().upgrade() {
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
            .store(config.deadline.needed_capacity(), Ordering::Release);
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
/// runtime was exhausted before its absolute deadline. The scheduler
/// records the overrun; delivering SIGXCPU to the task is the process
/// layer's half and is not wired yet (Refs #3711 remainder).
pub fn take_dl_overrun(id: TaskId) -> bool {
    let Some(control) = CONTROLS.lock().get(&id).cloned() else {
        return false;
    };
    let mut dl = control.dl.lock();
    core::mem::take(&mut dl.overrun_pending)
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
        .store(desired.config.deadline.needed_capacity(), Ordering::Release);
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
        let changed = user.config.policy != desired.config.policy;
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
        // (Re)arm the CBS server on entering DL or changing the
        // reservation; an unchanged reservation keeps its remaining
        // runtime and absolute deadline across refreshes.
        {
            let mut dl = user.control.dl.lock();
            if user.config.policy.is_deadline() {
                if dl.params != user.config.deadline {
                    *dl = DlState {
                        params: user.config.deadline,
                        remaining_cycles: user.config.deadline.runtime_cycles,
                        abs_deadline_cycles: 0,
                        overrun_pending: false,
                    };
                }
            } else if dl.params != DeadlineParams::default() {
                *dl = DlState::default();
            }
        }
        user.control
            .policy
            .store(user.config.policy as u8, Ordering::Release);
        user.control
            .slice
            .store(user.config.slice_cycles, Ordering::Release);
        if changed {
            user.control
                .rr_remaining
                .store(user.config.slice_cycles, Ordering::Release);
        } else if slice_changed && user.config.policy == UserPolicy::RoundRobin {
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
        control
            .continuous_cycles
            .fetch_add(cycles, Ordering::Relaxed);
        if yielded {
            // `yield_task_dl`: give up the rest of this period's
            // runtime; the task throttles until its absolute deadline.
            control.dl.lock().remaining_cycles = 0;
        }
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

#[derive(Clone, Copy)]
struct RtAccount {
    end: u64,
    spent: u64,
}
#[repr(align(64))]
struct RtCpu(SharedRegistryLock<RtAccount>);
static RT_CPU: [RtCpu; narf_lib::percpu::MAX_CPUS] =
    [const { RtCpu(SharedRegistryLock::new(RtAccount { end: 0, spent: 0 })) };
        narf_lib::percpu::MAX_CPUS];

fn projected(account: RtAccount, cpu: usize, now: u64) -> (RtAccount, u64) {
    // `sched_rt_period_us` / `sched_rt_runtime_us`: the pool grants
    // runtime/period of each period, less native RT reservations
    // already subtracted from the same CPU. `-1` runtime disables
    // throttling (capacity = the whole period; `begin`/`budget_view`
    // short-circuit before a window is published). A period write
    // takes effect from the next window boundary: the live window
    // keeps the end it was armed with.
    let period_us = crate::tunables::rt_period_us().max(1);
    let period = narf_time::ns_to_cycles(period_us.saturating_mul(1000)).max(1);
    let runtime_us = crate::tunables::rt_runtime_us();
    let capacity = if runtime_us < 0 {
        period
    } else {
        let runtime_ppm = (runtime_us as u128 * 1_000_000) / period_us as u128;
        let available = runtime_ppm.saturating_sub(u128::from(
            crate::realtime_bandwidth(crate::CpuId(cpu as u32)).cpu_reserved_ppm,
        ));
        ((period as u128 * available) / 1_000_000) as u64
    };
    let mut account = account;
    if account.end == 0 {
        account.end = (now / period).saturating_add(1).saturating_mul(period);
    } else if now >= account.end {
        let periods = (now - account.end) / period + 1;
        account.spent = account
            .spent
            .saturating_sub(capacity.saturating_mul(periods));
        account.end = account.end.saturating_add(period.saturating_mul(periods));
    }
    (account, capacity)
}

pub(crate) fn rt_view(cpu: usize, now: u64) -> BudgetView {
    let (account, capacity) = projected(*RT_CPU[cpu].0.lock(), cpu, now);
    let remaining = capacity.saturating_sub(account.spent);
    BudgetView {
        eligibility: if remaining == 0 {
            BudgetEligibility::Throttled
        } else {
            BudgetEligibility::Eligible
        },
        remaining_cycles: remaining,
        replenish_at_cycles: Some(account.end),
        borrowed_cycles: 0,
        debt_cycles: account.spent.saturating_sub(capacity),
    }
}

/// The task's absolute DL deadline in cycles, once armed. EDF order
/// within the deadline class; `None` for non-DL tasks and for a DL
/// task no budget view has armed yet (it arms on first view, which
/// dispatch-tier evaluation performs before ordering candidates).
pub(crate) fn dl_abs_deadline(slot: &crate::TaskSlot) -> Option<u64> {
    let user = slot.user_scheduling.as_ref()?;
    if !user.config.policy.is_deadline() {
        return None;
    }
    match user.control.dl.lock().abs_deadline_cycles {
        0 => None,
        deadline => Some(deadline),
    }
}

/// CBS budget view on `cpu` at `now`, arming/replenishing the server as needed:
/// crossing the absolute deadline refills runtime and advances the
/// deadline by whole periods (no reclaim of unused runtime). What remains is in
/// cycles of `cpu`, which are more than the runtime on one that gets less done.
fn dl_view(control: &UserControl, cpu: usize, now: u64) -> BudgetView {
    let mut dl = control.dl.lock();
    let params = dl.params;
    if dl.abs_deadline_cycles == 0 {
        dl.abs_deadline_cycles = now.saturating_add(params.deadline_cycles);
        dl.remaining_cycles = params.runtime_cycles;
    } else if now >= dl.abs_deadline_cycles && params.period_cycles != 0 {
        let periods = (now - dl.abs_deadline_cycles) / params.period_cycles + 1;
        dl.abs_deadline_cycles = dl
            .abs_deadline_cycles
            .saturating_add(params.period_cycles.saturating_mul(periods));
        dl.remaining_cycles = params.runtime_cycles;
    }
    BudgetView {
        eligibility: if dl.remaining_cycles == 0 {
            BudgetEligibility::Throttled
        } else {
            BudgetEligibility::Eligible
        },
        remaining_cycles: crate::topology::current().runtime_window(
            cpu,
            dl.remaining_cycles,
            &params,
        ),
        replenish_at_cycles: Some(dl.abs_deadline_cycles),
        borrowed_cycles: 0,
        debt_cycles: 0,
    }
}

/// Charge a DL dispatch against its CBS runtime. Exhausting runtime
/// before the absolute deadline throttles the task until that
/// deadline and, with `SCHED_FLAG_DL_OVERRUN`, records the overrun.
fn dl_charge(control: &UserControl, cycles: u64) {
    if cycles == 0 {
        return;
    }
    let mut dl = control.dl.lock();
    let was = dl.remaining_cycles;
    dl.remaining_cycles = was.saturating_sub(cycles);
    if was != 0
        && dl.remaining_cycles == 0
        && dl.params.overrun
        && narf_time::now_cycles() < dl.abs_deadline_cycles
    {
        dl.overrun_pending = true;
    }
}

pub(crate) fn begin(slot: &crate::TaskSlot, cpu: usize, now: u64) -> Option<BudgetView> {
    let user = slot.user_scheduling.as_ref()?;
    if user.config.policy.is_deadline() {
        // The executor window ends at runtime exhaustion, so a DL
        // task is preempted into its throttle instead of overrunning
        // into lower classes' time.
        return Some(dl_view(&user.control, cpu, now));
    }
    if !user.config.policy.is_realtime() || crate::tunables::rt_runtime_us() < 0 {
        // No RT window when throttling is disabled (`-1`): a FIFO task
        // runs until it blocks, yields, or a DL/higher task preempts.
        return None;
    }
    let mut account = RT_CPU[cpu].0.lock();
    *account = projected(*account, cpu, now).0;
    drop(account);
    Some(rt_view(cpu, now))
}

pub(crate) fn charge(slot: &crate::TaskSlot, cpu: usize, cycles: u64) {
    if let Some(user) = slot.user_scheduling.as_ref() {
        if user.config.policy.is_deadline() {
            let task = &user.config.deadline;
            let runtime = crate::topology::current().scale_runtime(cpu, cycles, task);
            dl_charge(&user.control, runtime);
        } else if user.config.policy.is_realtime() && crate::tunables::rt_runtime_us() >= 0 {
            // While throttling is disabled the pool is not charged, so
            // re-enabling it does not inherit an unbounded debt.
            let mut account = RT_CPU[cpu].0.lock();
            account.spent = account.spent.saturating_add(cycles);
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
    let mut view = native;
    if let Some(user) = slot.user_scheduling.as_ref() {
        // DL tasks throttle on their own CBS runtime, never the RT
        // pool; RT tasks on the shared pool unless it is disabled.
        let cpu = slot.awake.cpu.load(Ordering::Acquire) as usize;
        let class_view = if user.config.policy.is_deadline() {
            Some(dl_view(&user.control, cpu, now))
        } else if user.config.policy.is_realtime() && crate::tunables::rt_runtime_us() >= 0 {
            Some(rt_view(cpu.min(RT_CPU.len() - 1), now))
        } else {
            None
        };
        if let Some(class_view) = class_view {
            if class_view.eligibility == BudgetEligibility::Throttled
                || class_view.remaining_cycles < view.remaining_cycles
            {
                view = class_view;
            }
        }
    }
    view
}

pub(crate) fn budget_view(slot: &crate::TaskSlot, now: u64) -> BudgetView {
    let view = own_budget_view(slot, now);
    // cpu.max quota groups: the shared cgroup cap binds on top of the
    // per-task budget and the RT bandwidth, whichever is tightest.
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

pub(crate) fn reset_for_test() {
    crate::tunables::__reset_rt_throttle();
    CONTROLS.lock().clear();
    for cpu in 0..RT_CPU.len() {
        *RT_CPU[cpu].0.lock() = RtAccount { end: 0, spent: 0 };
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

    fn smoke_user_rt_shared_throttle_survives_thread_churn() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let mut a = slot();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        let cpu = narf_lib::percpu::current_cpu();
        refresh(&mut a, cpu);
        let now = narf_time::now_cycles();
        let initial = begin(&a, cpu, now).unwrap();
        charge(&a, cpu, initial.remaining_cycles.saturating_add(7));
        drop(a);
        let mut b = slot();
        configure(&b, UserPolicy::Fifo, 60, &grant);
        refresh(&mut b, cpu);
        if budget_view(&b, now).eligibility != BudgetEligibility::Throttled {
            return TestResult::Fail("thread churn refilled the shared RT pool");
        }
        let next = rt_view(cpu, initial.replenish_at_cycles.unwrap());
        if next.remaining_cycles != initial.remaining_cycles.saturating_sub(7)
            || next.debt_cycles != 0
        {
            return TestResult::Fail("RT replenishment lost overshoot debt");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_shared_throttle_survives_thread_churn
    );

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
                },
                ..Default::default()
            },
            Some(grant.clone()),
        )
        .unwrap();
    }

    // SCHED_DEADLINE sits above SCHED_FIFO 99, orders by earliest
    // absolute deadline, throttles on CBS runtime exhaustion (with an
    // overrun record), and replenishes at the absolute deadline. The
    // reservations are in billions of cycles: the CBS server arms
    // against the real clock, so a deadline a few million cycles out
    // has already replenished by the time the fixture asserts the
    // throttle on a slow or emulated CPU.
    fn smoke_user_deadline_preempts_fifo99_throttles_and_replenishes() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let fifo = slot();
        let late = slot();
        let early = slot();
        configure(&fifo, UserPolicy::Fifo, 99, &grant);
        configure_dl(&late, 1_000_000_000, 9_000_000_000, 10_000_000_000, &grant);
        configure_dl(&early, 1_000_000_000, 2_000_000_000, 10_000_000_000, &grant);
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
            None => return TestResult::Fail("DL server did not arm on dispatch view"),
        };
        charge(&early, cpu, 1_000_000_000);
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
        charge(&late, cpu, 1_000_000_000);
        q.push_back(late);
        let fifo = pick(&mut q);
        if fifo.id != fifo_id {
            return TestResult::Fail("FIFO99 did not run once every DL task throttled");
        }
        q.push_back(fifo);
        // At the absolute deadline the server replenishes: full runtime,
        // deadline advanced by one period.
        let early = q.iter().find(|slot| slot.id == early_id).unwrap();
        let view = budget_view(early, abs_deadline);
        if view.eligibility != BudgetEligibility::Eligible
            || view.remaining_cycles != 1_000_000_000
            || view.replenish_at_cycles != Some(abs_deadline + 10_000_000_000)
        {
            return TestResult::Fail("DL runtime did not replenish at its deadline");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_deadline_preempts_fifo99_throttles_and_replenishes
    );

    // The RT pool follows sched_rt_period_us/sched_rt_runtime_us, and
    // runtime -1 disables throttling entirely.
    fn smoke_user_rt_throttle_follows_sysctls_and_minus_one_disables() -> TestResult {
        crate::__reset_queues_for_test();
        let grant = authority();
        let cpu = narf_lib::percpu::current_cpu();
        let mut a = slot();
        configure(&a, UserPolicy::Fifo, 60, &grant);
        refresh(&mut a, cpu);
        // 1 ms of RT runtime per 100 ms period. Runtime first: the
        // default runtime (950 ms) exceeds the new period, and the
        // period setter rightly refuses to drop below a finite
        // runtime already set (Linux `sched_rt_period_handler`).
        if !crate::tunables::set_rt_runtime_us(1_000)
            || !crate::tunables::set_rt_period_us(100_000)
            || crate::tunables::set_rt_runtime_us(100_001)
            || crate::tunables::set_rt_runtime_us(-2)
            || crate::tunables::set_rt_period_us(0)
        {
            return TestResult::Fail("RT sysctl validation accepted an invalid value");
        }
        let now = narf_time::now_cycles();
        let view = match begin(&a, cpu, now) {
            Some(view) => view,
            None => return TestResult::Fail("finite RT runtime published no window"),
        };
        let period_cycles = narf_time::ns_to_cycles(100_000_000).max(1);
        if view.remaining_cycles == 0 || view.remaining_cycles > period_cycles / 50 {
            return TestResult::Fail("RT capacity ignored sched_rt_runtime_us");
        }
        charge(&a, cpu, view.remaining_cycles.saturating_add(1));
        if budget_view(&a, now).eligibility != BudgetEligibility::Throttled {
            return TestResult::Fail("RT pool did not throttle at the sysctl runtime");
        }
        if !crate::tunables::set_rt_runtime_us(-1) {
            return TestResult::Fail("sched_rt_runtime_us=-1 was refused");
        }
        if begin(&a, cpu, now).is_some()
            || budget_view(&a, now).eligibility == BudgetEligibility::Throttled
        {
            return TestResult::Fail("sched_rt_runtime_us=-1 did not disable throttling");
        }
        crate::tunables::__reset_rt_throttle();
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/user_policy",
        smoke_user_rt_throttle_follows_sysctls_and_minus_one_disables
    );
}
