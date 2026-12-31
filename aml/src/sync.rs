// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML SharedMutex / Event runtime + Notify dispatch.
//!
//! Provides the runtime state for AML `SharedMutex` and `Event` objects,
//! plus a simple `Notify` dispatch table. All state is held in
//! `IrqSafeSpinLock<TcbVec<...>>` statics; entries are lazily created on
//! first use by looking up the corresponding namespace node.
//!
//! SharedMutex recursion belongs to one scheduler task (or one tagged boot CPU),
//! not to every firmware caller. Owner and depth change together under the
//! runtime table lock. Outer evaluation scopes release abandoned acquisitions
//! on normal/error return, as ACPICA's acquired-mutex list does.
//!
//! Waits use calibrated monotonic deadlines and existing scheduler-responsive
//! primitives. The AML 0xffff indefinite wait has a five-second resource bound;
//! reaching that bound aborts evaluation, never fabricates acquisition/signal.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/exmutex.c::{acpi_ex_acquire_mutex_object,
//! acpi_ex_release_all_mutexes} and exsystem.c::{acpi_ex_system_wait_mutex,
//! acpi_ex_system_wait_event} for owner recursion, unwind and finite timeouts.
//! Independently implemented Rust; the five-second indefinite-wait bound is
//! NARF resource policy, not an ACPICA timeout.

extern crate alloc;

use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbDeque, TcbString, TcbVec};

use narf_lib::readiness::WaitQueue;

use crate::shared::{shared_vec, SharedVec};
use crate::{AmlError, NodeKind};
use narf_lib::id::DomainId;

/// ACPICA's OS-thread identity. Boot evaluation has no scheduler TaskId, so
/// its CPU identity uses a disjoint enum tag rather than a colliding sentinel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionOwner {
    Task(u64),
    BootCpu(usize),
}

pub(crate) fn execution_owner() -> ExecutionOwner {
    // The timer may move a kernel task to another CPU between the lookup of the
    // CPU and that of its task.
    let _stay = narf_scheduler::preempt_disable();
    let task = narf_scheduler::current_task_id().raw();
    if task == 0 {
        ExecutionOwner::BootCpu(narf_lib::percpu::current_cpu())
    } else {
        ExecutionOwner::Task(task)
    }
}

/// ACPICA's predefined `\_GL_` mutex (`acpi_gbl_global_lock_mutex`), the
/// OS side of the ACPI global lock: the first acquisition by an owner also
/// takes the firmware-shared lock (`narf_acpi::global_lock`), the last
/// release gives it back (`acpi_ex_acquire_mutex_object` /
/// `acpi_ex_release_mutex_object` on the global-lock mutex).
pub const GLOBAL_LOCK: &str = "\\_GL";

/// Resource bound for AML 0xffff indefinite SharedMutex/Event waits. Expiry is an
/// evaluation error, distinct from an explicitly requested finite timeout.
pub const MAX_INDEFINITE_WAIT_MS: u64 = 5_000;

// ── MutexState ────────────────────────────────────────────────────────────────

/// Runtime state for a single AML SharedMutex object.
pub struct MutexState {
    pub path: TcbString,
    /// `SyncLevel` of the declaration.
    pub sync_level: u8,
    /// These two fields are published/released together under MUTEXES.
    owner: Option<ExecutionOwner>,
    depth: u32,
    /// `original_sync_level`: the owner's level before it took the mutex.
    outer_level: u8,
    /// Position in the owner's `acquired_mutex_list`: the highest is its head.
    /// 0 for a mutex taken outside AML (`acpi_acquire_global_lock`).
    acquired: u64,
}

impl core::fmt::Debug for MutexState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MutexState")
            .field("path", &self.path)
            .field("sync_level", &self.sync_level)
            .finish_non_exhaustive()
    }
}

// ── EventState ────────────────────────────────────────────────────────────────

/// Runtime state for a single AML Event object.
pub struct EventState {
    pub path: TcbString,
    /// Signal count: 0 = not signaled, >0 = signaled (Wait consumes one).
    pub signaled: AtomicU32,
}

impl core::fmt::Debug for EventState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EventState")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

// ── NotifyHandler ─────────────────────────────────────────────────────────────

/// Handler registered for a specific namespace target path.
pub type NotifyHandler = fn(target: &str, value: u64);

struct NotifyEntry {
    path: TcbString,
    handler: NotifyHandler,
    /// Domain the handler runs in, nested at dispatch. The
    /// registry is arena-backed, so registration from any domain
    /// is safe; the handler's own allocations are tagged with
    /// this domain and must not escape to the evaluating caller.
    domain: DomainId,
}

impl core::fmt::Debug for NotifyEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotifyEntry")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

// ── Global statics ────────────────────────────────────────────────────────────

/// Arena-backed throughout: mutexes/events/handlers/evaluations
/// are created by AML evaluation and notify registration in any
/// domain and waited on / dispatched from others, so neither
/// the tables nor their path strings may key to the creator.
static MUTEXES: IrqSafeSpinLock<TcbVec<MutexState>> = IrqSafeSpinLock::new(TcbVec::new());
static EVENTS: IrqSafeSpinLock<TcbVec<EventState>> = IrqSafeSpinLock::new(TcbVec::new());
static EVALUATIONS: IrqSafeSpinLock<Evaluations> = IrqSafeSpinLock::new(Evaluations {
    running: TcbVec::new(),
    closed: None,
});
static HANDLERS: IrqSafeSpinLock<TcbVec<NotifyEntry>> = IrqSafeSpinLock::new(TcbVec::new());

/// `struct acpi_thread_state`, one per owner that is evaluating AML.
#[derive(Debug)]
struct Evaluation {
    owner: ExecutionOwner,
    /// Live [`EvaluationScope`]s.
    depth: u32,
    /// `current_sync_level` of the innermost evaluation.
    sync_level: u8,
    budget: TcbArc<crate::budget::ExecutionBudget>,
}

#[derive(Debug)]
struct Evaluations {
    running: TcbVec<Evaluation>,
    /// Set from [`stop_evaluations`] to [`allow_evaluations`].
    closed: Option<Closed>,
}

/// Who may begin an evaluation while a system sleep has the other CPUs parked.
#[derive(Clone, Copy, Debug)]
struct Closed {
    /// The task that puts the system to sleep, and its CPU.
    owner: ExecutionOwner,
    cpu: usize,
    /// It still waits for the evaluations that run. Then no other task begins
    /// one, not even on `cpu`, which it could still leave.
    draining: bool,
}

impl Evaluations {
    /// Whether `owner`, which evaluates nothing yet, may begin now.
    /// `synchronous`: it cannot sleep, so it is done before its CPU does
    /// anything else, and the sleeping system need not wait for it.
    fn admits(&self, owner: ExecutionOwner, synchronous: bool) -> bool {
        self.closed.is_none_or(|closed| {
            closed.owner == owner
                || (closed.cpu == narf_lib::percpu::current_cpu()
                    && (synchronous || !closed.draining))
        })
    }
}

/// Tasks asleep until a SharedMutex or method mutex is free, an Event is signaled, or
/// evaluations are allowed again.
static WAITERS: WaitQueue = WaitQueue::new();
/// [`WAITERS`]' only event.
const CHANGED: u32 = 1;
/// Counts what [`WAITERS`] wait for, so that nothing is missed between a
/// failed attempt and going to sleep.
static CHANGES: AtomicU32 = AtomicU32::new(0);

/// A SharedMutex or method mutex was freed, or an Event signaled.
pub(crate) fn released() {
    CHANGES.fetch_add(1, Ordering::AcqRel);
    WAITERS.wake(CHANGED);
}

/// One evaluation: it holds the interpreter ([`crate::interpreter`]), its own
/// sync level, and, if it is the owner's outermost, everything the methods
/// acquired and did not release. Nested public evaluation reentry shares the
/// owner's depth and cannot release an outer method's locks. The guard is not
/// Send: its synchronous evaluation stays on this task.
pub(crate) struct EvaluationScope {
    owner: ExecutionOwner,
    /// The sync level of the evaluation around this one.
    outer_level: u8,
    interpreter: Option<crate::interpreter::Entered>,
    /// AML evaluates in the ACPI domain whoever called it: a
    /// driver task, syscall context, boot, or a module through
    /// the AML kabi export (which then holds ACPI+FRAME, never
    /// its own domain, and cannot be widened to FRAME by
    /// evaluating). Stored namespace objects and registries
    /// are arena-backed and results shared-seam, so they
    /// escape safely; region and Notify
    /// handlers nest their own domains from inside. Dropped
    /// after `run_notifies` in the `Drop` impl, so handlers
    /// nest from ACPI.
    domain: Option<narf_scheduler::domain_scope::NestedDomainScope>,
    _not_send: core::marker::PhantomData<*mut ()>,
}

pub(crate) fn evaluation_scope() -> Result<EvaluationScope, AmlError> {
    let mut scope = begin_evaluation()?;
    scope.domain = Some(narf_scheduler::domain_scope::NestedDomainScope::enter(
        DomainId::ACPI,
    ));
    scope.interpreter = Some(crate::interpreter::enter()?);
    Ok(scope)
}

/// Snapshot once per evaluator frame, outside the opcode loop. Public reentry
/// (including a region helper evaluating AML) shares its owner's budget.
/// Parser-only decoding outside an evaluation gets a separate bounded walk.
pub(crate) fn execution_budget() -> TcbArc<crate::budget::ExecutionBudget> {
    let owner = execution_owner();
    let budget = EVALUATIONS
        .lock()
        .running
        .iter()
        .find(|evaluation| evaluation.owner == owner)
        .map(|evaluation| evaluation.budget.clone());
    budget.unwrap_or_else(|| TcbArc::new(crate::budget::ExecutionBudget::new()))
}

/// An [`EvaluationScope`] without the interpreter. Waits while a system sleep
/// has evaluations stopped ([`stop_evaluations`]), unless the caller is in one.
pub(crate) fn begin_evaluation() -> Result<EvaluationScope, AmlError> {
    /// The queue wakes the task; this only bounds one sleep.
    const RECHECK_MS: u64 = 1_000;

    let owner = execution_owner();
    if let Some(scope) = try_begin_evaluation(owner, false) {
        return Ok(scope);
    }
    let synchronous =
        !may_leave_cpu() || narf_scheduler::stackful::current_stackful_waker().is_none();
    loop {
        if let Some(scope) = try_begin_evaluation(owner, synchronous) {
            return Ok(scope);
        }
        // No limit: the system may sleep for days.
        let soon = narf_time::Deadline::after_ms(RECHECK_MS);
        if !sleep_on(&WAITERS, CHANGED, soon, || {
            EVALUATIONS.lock().admits(owner, synchronous)
        }) {
            break;
        }
    }
    // On another CPU than the one that stays. That CPU will not park with this
    // task spinning on it, so the system sleep gives up and lets it on.
    let mut scope = None;
    let mut spins = 0u32;
    narf_scheduler::responsive_spin_until(
        || {
            // A caller with interrupts masked takes no shootdown IPI.
            if spins & 0xFF == 0 {
                narf_lib::sync::service_masked_spin();
            }
            spins = spins.wrapping_add(1);
            scope = try_begin_evaluation(owner, synchronous);
            scope.is_some()
        },
        narf_time::Deadline::after_ms(crate::interpreter::WAIT_MS),
    );
    scope.ok_or(AmlError::ExecutionLimit)
}

fn evaluation_scope_for_owner(owner: ExecutionOwner) -> EvaluationScope {
    try_begin_evaluation(owner, false).expect("evaluations are stopped")
}

fn try_begin_evaluation(owner: ExecutionOwner, synchronous: bool) -> Option<EvaluationScope> {
    let mut evaluations = EVALUATIONS.lock();
    let running = evaluations.running.iter_mut().find(|e| e.owner == owner);
    let outer_level = if let Some(entry) = running {
        // Firmware's method/nesting bounds are many orders below this limit.
        entry.depth = entry
            .depth
            .checked_add(1)
            .expect("AML evaluation scope depth overflow");
        // ACPICA creates a thread state for each evaluation from outside AML.
        core::mem::replace(&mut entry.sync_level, 0)
    } else {
        if !evaluations.admits(owner, synchronous) {
            return None;
        }
        evaluations.running.push(Evaluation {
            owner,
            depth: 1,
            sync_level: 0,
            budget: TcbArc::new(crate::budget::ExecutionBudget::new()),
        });
        0
    };
    Some(EvaluationScope {
        owner,
        outer_level,
        interpreter: None,
        domain: None,
        _not_send: core::marker::PhantomData,
    })
}

/// The caller is about to park the other CPUs for a system sleep. Wait, for at
/// most `limit_ms`, until no other task evaluates AML, and let none begin: one
/// that sleeps in a method on a parked CPU keeps the method's mutex, for which
/// `_PTS` and `_WAK` would then wait in vain. Linux needs none of this. It
/// evaluates the platform's methods while every CPU runs.
///
/// Call [`cpus_are_parked`] when they are, and [`allow_evaluations`] when they
/// run again or could not be parked. After an error, which is
/// [`AmlError::ExecutionLimit`] when the time is up, evaluations are allowed.
pub fn stop_evaluations(limit_ms: u64) -> Result<(), AmlError> {
    let owner = execution_owner();
    {
        let mut evaluations = EVALUATIONS.lock();
        if evaluations.closed.is_some() {
            return Err(AmlError::ExecutionLimit);
        }
        evaluations.closed = Some(Closed {
            owner,
            cpu: narf_lib::percpu::current_cpu(),
            draining: true,
        });
    }
    let idle = wait_until(u16::MAX, narf_time::Deadline::after_ms(limit_ms), || {
        let mut evaluations = EVALUATIONS.lock();
        // This wait may have moved the caller.
        if let Some(closed) = evaluations.closed.as_mut() {
            closed.cpu = narf_lib::percpu::current_cpu();
        }
        Ok(evaluations.running.iter().all(|e| e.owner == owner))
    });
    if let Err(error) = idle {
        allow_evaluations();
        return Err(error);
    }
    Ok(())
}

/// After [`stop_evaluations`]: only the caller's CPU still runs, so its tasks
/// may evaluate AML again. None of them can end up on a parked one.
pub fn cpus_are_parked() {
    if let Some(closed) = EVALUATIONS.lock().closed.as_mut() {
        closed.draining = false;
    }
    released();
}

/// Undo [`stop_evaluations`]; does nothing without it.
pub fn allow_evaluations() {
    let closed = EVALUATIONS.lock().closed.take();
    if closed.is_some() {
        released();
    }
}

impl Drop for EvaluationScope {
    fn drop(&mut self) {
        let stopping;
        let outermost = {
            let mut evaluations = EVALUATIONS.lock();
            stopping = evaluations.closed.is_some();
            let running = &mut evaluations.running;
            let Some(index) = running.iter().position(|e| e.owner == self.owner) else {
                return;
            };
            let entry = &mut running[index];
            entry.depth -= 1;
            entry.sync_level = self.outer_level;
            if entry.depth != 0 {
                false
            } else {
                running.swap_remove(index);
                true
            }
        };
        if !outermost {
            return;
        }
        // No evaluation-list lock is held while taking the mutex table.
        // ACPICA acpi_ex_release_all_mutexes: terminal error paths may
        // bypass AML Release, so clear every depth of this owner only.
        let mut freed = false;
        for mutex in MUTEXES.lock().iter_mut() {
            if mutex.owner == Some(self.owner) {
                mutex.depth = 0;
                mutex.owner = None;
                freed = true;
                if mutex.path == GLOBAL_LOCK {
                    narf_acpi::global_lock::release();
                }
            }
        }
        // `stopping`: a system sleep waits for this evaluation.
        if freed || stopping {
            released();
        }
        drop(self.interpreter.take());
        run_notifies(self.owner);
    }
}

/// `walk_state->thread->current_sync_level` of the caller's evaluation.
pub(crate) fn sync_level() -> u8 {
    let owner = execution_owner();
    EVALUATIONS
        .lock()
        .running
        .iter()
        .find(|e| e.owner == owner)
        .map_or(0, |e| e.sync_level)
}

pub(crate) fn set_sync_level(level: u8) {
    let owner = execution_owner();
    let mut evaluations = EVALUATIONS.lock();
    if let Some(entry) = evaluations.running.iter_mut().find(|e| e.owner == owner) {
        entry.sync_level = level;
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Ensure a `MutexState` entry exists for `path`, creating it if not.
/// Returns `AmlError::Truncated` if the namespace node exists but is
/// not a SharedMutex kind.
fn ensure_mutex(path: &str) -> Result<(), AmlError> {
    {
        let g = MUTEXES.lock();
        if g.iter().any(|m| m.path == path) {
            return Ok(());
        }
    }
    // Validate namespace kind; `\_GL` is predefined whether or not a
    // namespace was parsed.
    let sync_level = if path == GLOBAL_LOCK {
        0
    } else {
        let node = crate::find_node(path).ok_or(AmlError::Truncated)?;
        if node.kind != NodeKind::SharedMutex {
            return Err(AmlError::Truncated);
        }
        node.method_flags & 0x0F
    };
    let mut g = MUTEXES.lock();
    // Double-check (benign on single-CPU but good hygiene).
    if !g.iter().any(|m| m.path == path) {
        g.push(MutexState {
            path: TcbString::copy_from_str(path),
            sync_level,
            owner: None,
            depth: 0,
            outer_level: 0,
            acquired: 0,
        });
    }
    Ok(())
}

/// Ensure an `EventState` entry exists for `path`.
fn ensure_event(path: &str) -> Result<(), AmlError> {
    {
        let g = EVENTS.lock();
        if g.iter().any(|e| e.path == path) {
            return Ok(());
        }
    }
    let node = crate::find_node(path).ok_or(AmlError::Truncated)?;
    if node.kind != NodeKind::Event {
        return Err(AmlError::Truncated);
    }
    let mut g = EVENTS.lock();
    if !g.iter().any(|e| e.path == path) {
        g.push(EventState {
            path: TcbString::copy_from_str(path),
            signaled: AtomicU32::new(0),
        });
    }
    Ok(())
}

/// Whether the caller may give its CPU to another task: not with interrupts
/// masked (an `IrqSafeSpinLock` guard may be live), not from an interrupt, not
/// with preemption disabled.
pub(crate) fn may_leave_cpu() -> bool {
    narf_arch::interrupts_enabled()
        && !narf_lib::context::in_irq()
        && narf_scheduler::preempt_count() == 0
}

/// Drive `future` to its end with the calling task asleep in between. `None`,
/// with nothing done, if the caller cannot sleep: interrupts masked (a lock
/// may be held), an interrupt handler, preemption disabled, or no stack of its
/// own.
fn park<F: Future>(future: F) -> Option<F::Output> {
    if !may_leave_cpu() {
        return None;
    }
    let waker = narf_scheduler::stackful::current_stackful_waker()?;
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Some(output);
        }
        // SAFETY: `current_stackful_waker` returned this task's waker, so it
        // runs on its own stack under its executor; what the future waits for
        // holds that waker and makes the task runnable again.
        unsafe { narf_scheduler::stackful::yield_current_stackful() };
    }
}

/// Put the calling task to sleep until `queue` is woken with `event`, `ready`
/// holds, or `deadline` passes. False if the caller cannot sleep.
pub(crate) fn sleep_on(
    queue: &WaitQueue,
    event: u32,
    deadline: narf_time::Deadline,
    ready: impl Fn() -> bool,
) -> bool {
    let id = {
        let _stay = narf_scheduler::preempt_disable();
        narf_scheduler::current_task_id().raw()
    };
    let woken = core::future::poll_fn(|cx: &mut Context<'_>| {
        queue
            .arm(id, event, cx.waker(), || if ready() { event } else { 0 })
            .map(|_| ())
    });
    let slept = park(narf_time::timeout(deadline, woken)).is_some();
    if slept {
        queue.disarm(id);
    }
    slept
}

/// Whether `owner` holds something another AML task may wait for: a mutex
/// (the global lock among them) or the table-load serial.
fn holds_aml_lock(owner: ExecutionOwner) -> bool {
    let mutex = MUTEXES.lock().iter().any(|m| m.owner == Some(owner));
    mutex || crate::table_load::serial_held_by(owner)
}

/// Whether an AML evaluation is in progress, one that was switched out
/// included. A system sleep waits for it (`narf_power::freezer`): the platform
/// methods it then runs could not get a mutex from a task that no longer runs.
pub fn evaluating() -> bool {
    !EVALUATIONS.lock().running.is_empty()
}

/// A CPU already running its other tasks under a [`contention_yield`].
static NESTING: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// One step of a wait for something another task holds: this CPU runs its
/// other tasks, the holder perhaps among them. ACPICA sleeps in
/// `acpi_os_wait_semaphore`.
///
/// A caller on its own stack yields. A plain kernel task is polled on the
/// executor's stack and cannot be switched out, so it polls the CPU's other
/// kernel tasks itself, one level deep: a holder that was preempted here
/// would otherwise not run until the wait timed out. It does not while it
/// holds a mutex or the table-load serial itself: a task polled on top of it
/// that wants the same one could not let it go on. Boot code needs neither,
/// the sleep pumps of its wait run the tasks.
pub(crate) fn contention_yield() {
    if !may_leave_cpu()
        || narf_scheduler::cooperative_yield()
        || narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE
        || narf_scheduler::sleep_pumps::nested_blocked()
        || holds_aml_lock(execution_owner())
    {
        return;
    }
    // A plain task stays on its CPU during its own poll.
    let nesting = &NESTING[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)];
    if nesting.swap(true, Ordering::AcqRel) {
        return;
    }
    // Not the evaluation's own work: it runs as the kernel's.
    narf_scheduler::domain_scope::run_kernel_work(|| {
        let _ = narf_lib::deferred_wake::drain_and_wake();
    });
    let _ = narf_scheduler::poll_one_round_nested();
    nesting.store(false, Ordering::Release);
}

/// Wait until `done`, at most `timeout_ms`, while this CPU's other tasks go on
/// as they do in the wait for an AML mutex: for a caller that has to see AML
/// work of other tasks finished. Returns whether it is.
pub fn wait_for_tasks(timeout_ms: u64, mut done: impl FnMut() -> bool) -> bool {
    narf_scheduler::responsive_spin_until(
        || {
            done() || {
                contention_yield();
                false
            }
        },
        narf_time::Deadline::after_ms(timeout_ms),
    )
}

/// A task asleep for a SharedMutex or Event looks again this often even without a
/// wake: the firmware gives the global lock back without one here.
const LOOK_AGAIN_MS: u64 = 10;

/// `acpi_ex_system_wait_mutex` / `acpi_ex_system_wait_semaphore`: try once,
/// and only if that fails wait, with the interpreter released.
pub(crate) fn wait_until(
    timeout_ms: u16,
    deadline: narf_time::Deadline,
    mut attempt: impl FnMut() -> Result<bool, AmlError>,
) -> Result<bool, AmlError> {
    let ready = attempt()?;
    if ready || timeout_ms == 0 {
        return Ok(ready);
    }
    let outcome = crate::interpreter::unlocked(|| wait_unlocked(deadline, &mut attempt))?;
    outcome.unwrap_or(if timeout_ms == u16::MAX {
        Err(AmlError::ExecutionLimit)
    } else {
        Ok(false)
    })
}

/// The wait of [`wait_until`]. `None` when the deadline passed.
fn wait_unlocked(
    deadline: narf_time::Deadline,
    attempt: &mut impl FnMut() -> Result<bool, AmlError>,
) -> Option<Result<bool, AmlError>> {
    loop {
        let seen = CHANGES.load(Ordering::Acquire);
        match attempt() {
            Ok(false) => {}
            result => return Some(result),
        }
        if deadline.expired() {
            return None;
        }
        let soon = narf_time::Deadline::after_ms(LOOK_AGAIN_MS);
        let until = if soon.remaining_cycles() < deadline.remaining_cycles() {
            soon
        } else {
            deadline
        };
        if !sleep_on(&WAITERS, CHANGED, until, || {
            CHANGES.load(Ordering::Acquire) != seen
        }) {
            break;
        }
    }
    let mut outcome = None;
    narf_scheduler::responsive_spin_until(
        || match attempt() {
            Ok(false) => {
                if !deadline.expired() {
                    contention_yield();
                }
                false
            }
            result => {
                outcome = Some(result);
                true
            }
        },
        deadline,
    );
    outcome
}

fn wait_deadline(timeout_ms: u16) -> narf_time::Deadline {
    let ms = if timeout_ms == u16::MAX {
        MAX_INDEFINITE_WAIT_MS
    } else {
        u64::from(timeout_ms)
    };
    narf_time::Deadline::after_ms(ms)
}

fn try_acquire_owned(path: &str, owner: ExecutionOwner) -> Result<bool, AmlError> {
    let mut mutexes = MUTEXES.lock();
    let mutex = mutexes
        .iter_mut()
        .find(|m| m.path == path)
        .ok_or(AmlError::Truncated)?;
    match mutex.owner {
        // The global lock's first owner also needs the firmware's half;
        // while the firmware holds it the attempt fails, pending set.
        None if mutex.path == GLOBAL_LOCK && !narf_acpi::global_lock::try_acquire() => Ok(false),
        None => {
            mutex.owner = Some(owner);
            mutex.depth = 1;
            Ok(true)
        }
        Some(held) if held == owner => {
            mutex.depth = mutex.depth.checked_add(1).ok_or(AmlError::ExecutionLimit)?;
            Ok(true)
        }
        Some(_) => Ok(false),
    }
}

/// Acquire the named SharedMutex. Finite timeout returns Ok(false); an exhausted
/// indefinite-wait resource bound aborts evaluation with ExecutionLimit.
pub fn acquire(path: &str, timeout_ms: u16) -> Result<bool, AmlError> {
    ensure_mutex(path)?;
    let owner = execution_owner();
    wait_until(timeout_ms, wait_deadline(timeout_ms), || {
        try_acquire_owned(path, owner)
    })
}

/// `Ok(true)` if that was the last level and the mutex is free now.
fn release_owned(path: &str, owner: ExecutionOwner) -> Result<bool, AmlError> {
    let mut mutexes = MUTEXES.lock();
    let mutex = mutexes
        .iter_mut()
        .find(|m| m.path == path)
        .ok_or(AmlError::Truncated)?;
    if mutex.owner != Some(owner) || mutex.depth == 0 {
        return Err(AmlError::OperandValue);
    }
    mutex.depth -= 1;
    if mutex.depth == 0 {
        mutex.owner = None;
        if mutex.path == GLOBAL_LOCK {
            narf_acpi::global_lock::release();
        }
    }
    let free = mutex.depth == 0;
    drop(mutexes);
    if free {
        released();
    }
    Ok(free)
}

/// Only the real owner can decrement recursion or release this SharedMutex.
pub fn release(path: &str) -> Result<(), AmlError> {
    ensure_mutex(path)?;
    release_owned(path, execution_owner()).map(|_| ())
}

/// The AML `Acquire` operator (`acpi_ex_acquire_mutex`): as [`acquire`], in
/// the order the sync levels give. A mutex below the caller's current level
/// is refused with [`AmlError::MutexOrder`].
pub(crate) fn acquire_in_method(path: &str, timeout_ms: u16) -> Result<bool, AmlError> {
    static ACQUIRED: AtomicU64 = AtomicU64::new(1);
    ensure_mutex(path)?;
    let current = sync_level();
    let level = MUTEXES
        .lock()
        .iter()
        .find(|m| m.path == path)
        .map(|m| m.sync_level)
        .ok_or(AmlError::Truncated)?;
    if current > level {
        return Err(AmlError::MutexOrder);
    }
    if !acquire(path, timeout_ms)? {
        return Ok(false);
    }
    let first = {
        let mut mutexes = MUTEXES.lock();
        let mutex = mutexes
            .iter_mut()
            .find(|m| m.path == path)
            .ok_or(AmlError::Truncated)?;
        let first = mutex.depth == 1;
        if first {
            mutex.outer_level = current;
            mutex.acquired = ACQUIRED.fetch_add(1, Ordering::Relaxed);
        }
        first
    };
    if first {
        set_sync_level(level);
    }
    Ok(true)
}

/// The AML `Release` operator (`acpi_ex_release_mutex`): the mutex has to be
/// at the caller's current level, and freeing it takes the caller back to the
/// level it had before the mutex it acquired last.
pub(crate) fn release_in_method(path: &str) -> Result<(), AmlError> {
    ensure_mutex(path)?;
    let owner = execution_owner();
    let current = sync_level();
    let previous = {
        let mutexes = MUTEXES.lock();
        let mutex = mutexes
            .iter()
            .find(|m| m.path == path)
            .ok_or(AmlError::Truncated)?;
        if mutex.owner != Some(owner) {
            return Err(AmlError::OperandValue);
        }
        if mutex.sync_level != current {
            return Err(AmlError::MutexOrder);
        }
        mutexes
            .iter()
            .filter(|m| m.owner == Some(owner))
            .max_by_key(|m| m.acquired)
            .map_or(0, |m| m.outer_level)
    };
    if release_owned(path, owner)? {
        set_sync_level(previous);
    }
    Ok(())
}

/// `acpi_acquire_global_lock(timeout)`: the global lock for a non-AML
/// caller (the EC driver, `_GLK`), shared with AML `Acquire(\_GL)` and
/// recursive for the same owner. `Ok(false)` on timeout.
pub fn acquire_global_lock(timeout_ms: u16) -> Result<bool, AmlError> {
    acquire(GLOBAL_LOCK, timeout_ms)
}

/// `acpi_release_global_lock`.
pub fn release_global_lock() -> Result<(), AmlError> {
    release(GLOBAL_LOCK)
}

/// Wait for and consume one actual Event signal. The same calibrated finite
/// timeout / terminal indefinite-wait resource bound applies as to Acquire.
pub fn wait(path: &str, timeout_ms: u16) -> Result<bool, AmlError> {
    ensure_event(path)?;
    wait_until(timeout_ms, wait_deadline(timeout_ms), || {
        let events = EVENTS.lock();
        let event = events
            .iter()
            .find(|e| e.path == path)
            .ok_or(AmlError::Truncated)?;
        let signals = event.signaled.load(Ordering::Acquire);
        if signals == 0 {
            Ok(false)
        } else {
            event.signaled.store(signals - 1, Ordering::Release);
            Ok(true)
        }
    })
}

/// Signal the named Event (increment its count by one).
pub fn signal(path: &str) -> Result<(), AmlError> {
    ensure_event(path)?;
    let g = EVENTS.lock();
    if let Some(e) = g.iter().find(|e| e.path == path) {
        let signals = e.signaled.load(Ordering::Relaxed);
        e.signaled
            .store(signals.saturating_add(1), Ordering::Release);
        drop(g);
        released();
        Ok(())
    } else {
        Err(AmlError::Truncated)
    }
}

/// Reset the named Event's signal count to zero.
pub fn reset(path: &str) -> Result<(), AmlError> {
    ensure_event(path)?;
    let g = EVENTS.lock();
    if let Some(e) = g.iter().find(|e| e.path == path) {
        e.signaled.store(0, Ordering::Release);
        Ok(())
    } else {
        Err(AmlError::Truncated)
    }
}

// ── Notify dispatch ───────────────────────────────────────────────────────────

/// Register a handler for Notify events targeting `target_path`.
/// Multiple handlers for the same path are all called in order.
/// The handler runs nested in the ACPI domain; a handler owned
/// by another family registers with
/// [`register_notify_handler_in_domain`] instead.
pub fn register_notify_handler(target_path: &str, handler: NotifyHandler) {
    register_notify_handler_in_domain(target_path, handler, DomainId::ACPI);
}

/// Register a Notify handler that runs nested in `domain` at
/// dispatch: input/hotkey handlers in DRIVER_3, the module shim
/// in FRAME (it re-nests the module's own domain per call), the
/// platform/power family in ACPI. The handler reports by value,
/// queues work, or re-evaluates AML (which re-nests ACPI); its
/// domain-tagged allocations must not escape to the caller that
/// queued the Notify.
pub fn register_notify_handler_in_domain(
    target_path: &str,
    handler: NotifyHandler,
    domain: DomainId,
) {
    let mut g = HANDLERS.lock();
    g.push(NotifyEntry {
        path: TcbString::copy_from_str(target_path),
        handler,
        domain,
    });
}

/// Unregister a previously registered notify handler.
///
/// Removes the entry for (`target_path`, `handler`); other handlers
/// on the same path and the same handler on other paths are
/// untouched. Returns `true` iff an entry was removed. This is the
/// core-side primitive behind the KABI's
/// `narf_acpi_unregister_notify_handler` (tracker #2448): module
/// notify handlers are unregistered from the exit path and from the
/// loader backstop before the module's text is unmapped.
pub fn unregister_notify_handler(target_path: &str, handler: NotifyHandler) -> bool {
    let mut g = HANDLERS.lock();
    let before = g.len();
    // fn-pointer identity by address: `==` on fn pointers is
    // unpredictable across codegen units (the pinned nightly warns
    // on it), so compare addresses instead.
    g.retain(|e| !(e.path == target_path && core::ptr::fn_addr_eq(e.handler, handler)));
    g.len() != before
}

/// Dispatch a Notify event to all registered handlers for `target_path`.
pub fn dispatch_notify(target_path: &str, value: u64) {
    // Collect matching handlers without holding the lock while calling
    // them (avoids reentrancy issues with recursive AML evaluation).
    let handlers: SharedVec<(NotifyHandler, DomainId)> = {
        let g = HANDLERS.lock();
        let mut out = shared_vec();
        out.extend(
            g.iter()
                .filter(|e| e.path == target_path)
                .map(|e| (e.handler, e.domain)),
        );
        out
    };
    for (h, domain) in handlers {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(domain);
        h(target_path, value);
    }
}

/// Most notifications one evaluation can have waiting or cause in a row.
/// ACPICA queues each on `kacpi_notify_wq`; a method that notifies in a loop,
/// or a handler whose method notifies its own device, must not run for ever:
/// what is beyond this is dropped.
const MAX_NOTIFIES: usize = 256;

/// The notifications of the methods an owner is evaluating.
#[derive(Debug)]
struct Notifies {
    owner: ExecutionOwner,
    /// The owner is running them.
    running: bool,
    events: TcbDeque<(TcbString, u64)>,
}

static NOTIFIES: IrqSafeSpinLock<TcbVec<Notifies>> = IrqSafeSpinLock::new(TcbVec::new());

/// The AML `Notify` operator (`acpi_ev_queue_notify_request`). As in ACPICA
/// the handlers do not run inside the method: they run when the evaluation is
/// over, with no interpreter, SharedMutex or method mutex held, so that a handler
/// may evaluate AML or wait for a lock whose holder evaluates AML. ACPICA has
/// a work queue run them; here the evaluating task does, before its call
/// returns.
pub(crate) fn queue_notify(target_path: &str, value: u64) {
    if !HANDLERS.lock().iter().any(|e| e.path == target_path) {
        return;
    }
    let owner = execution_owner();
    let event = (TcbString::copy_from_str(target_path), value);
    let mut notifies = NOTIFIES.lock();
    let Some(index) = notifies.iter().position(|n| n.owner == owner) else {
        let mut events = TcbDeque::new();
        events.push_back(event);
        notifies.push(Notifies {
            owner,
            running: false,
            events,
        });
        return;
    };
    let events = &mut notifies[index].events;
    if events.len() < MAX_NOTIFIES {
        events.push_back(event);
    }
}

/// Run what [`queue_notify`] left for `owner`. Evaluations of the handlers
/// add to the same queue instead of running theirs inside.
fn run_notifies(owner: ExecutionOwner) {
    match NOTIFIES.lock().iter_mut().find(|n| n.owner == owner) {
        Some(waiting) if !waiting.running => waiting.running = true,
        _ => return,
    }
    for _ in 0..MAX_NOTIFIES {
        let next = NOTIFIES
            .lock()
            .iter_mut()
            .find(|n| n.owner == owner)
            .and_then(|n| n.events.pop_front());
        let Some((target, value)) = next else {
            break;
        };
        dispatch_notify(target.as_str(), value);
    }
    NOTIFIES.lock().retain(|n| n.owner != owner);
}

// ── Timing primitives ─────────────────────────────────────────────────────────

/// Maximum `Stall` operand in microseconds (SEC-F6, #1301). ACPI 6.2
/// Errata A §19.6.128: "delays longer than 100 microseconds must use
/// Sleep instead of Stall". ACPICA (`acpi_ex_system_do_stall`) allows
/// up to 255 µs for compatibility with existing BIOSes and rejects
/// anything larger with `AE_AML_OPERAND_VALUE`; we mirror that bound
/// and the rejection.
pub const MAX_STALL_US: u64 = 255;

/// Maximum `Sleep` duration in milliseconds (SEC-F6, #1301).
/// ACPICA `ACPI_MAX_SLEEP` (`acconfig.h`: "Maximum sleep allowed via
/// Sleep() operator", 2000 ms == two seconds);
/// `acpi_ex_system_do_sleep` clamps over-long sleeps to it "to
/// prevent accidental deep sleeps". We mirror the clamp.
pub const MAX_SLEEP_MS: u64 = 2000;

/// Clamp a `Sleep` operand to [`MAX_SLEEP_MS`]. Pure, so tests can
/// pin the bound without waiting out a real sleep.
pub(crate) fn clamped_sleep_ms(milliseconds: u64) -> u64 {
    milliseconds.min(MAX_SLEEP_MS)
}

/// The ACPI Stall operator: a calibrated busy delay for at most 255us.
/// Longer operands fail with ACPICA's OperandValue-shaped error.
pub fn stall(microseconds: u64) -> Result<(), AmlError> {
    if microseconds > MAX_STALL_US {
        return Err(AmlError::OperandValue);
    }
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(microseconds.saturating_mul(1_000)));
    Ok(())
}

/// The ACPI Sleep operator (`acpi_ex_system_do_sleep`), clamped to ACPICA's
/// two-second bound, with the interpreter released. A task on its own stack
/// sleeps; a plain kernel task and boot code cannot, and poll the clock.
pub fn sleep(milliseconds: u64) -> Result<(), AmlError> {
    let milliseconds = clamped_sleep_ms(milliseconds);
    crate::interpreter::unlocked(|| {
        if park(narf_time::sleep_ms(milliseconds)).is_none() {
            let deadline = narf_time::Deadline::after_ms(milliseconds);
            narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
        }
    })
}

// ── Test helper ───────────────────────────────────────────────────────────────

/// Run `f` as if an AML evaluation of this task were in progress, one that
/// waits and has given up the interpreter.
#[doc(hidden)]
pub fn __test_while_evaluating<R>(f: impl FnOnce() -> R) -> R {
    let _scope = evaluation_scope_for_owner(execution_owner());
    f()
}

/// Reset all sync state. Call from tests that need a clean slate.
#[doc(hidden)]
pub fn __reset_for_test() {
    MUTEXES.lock().clear();
    EVENTS.lock().clear();
    HANDLERS.lock().clear();
    {
        let mut evaluations = EVALUATIONS.lock();
        evaluations.running.clear();
        evaluations.closed = None;
    }
    NOTIFIES.lock().clear();
}

// ── Tests (SEC-F6, #1301) ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// `Stall` operands over the ACPICA bound are rejected, never spun:
/// `Stall(256)` and anything larger must fail without waiting.
fn sync_stall_rejects_over_cap() -> TestResult {
    if stall(256).is_ok() {
        return TestResult::Fail("stall(256) must be rejected");
    }
    if stall(0xFFFF_FFFF).is_ok() {
        return TestResult::Fail("stall(0xFFFFFFFF) must be rejected");
    }
    if stall(u64::MAX).is_ok() {
        return TestResult::Fail("stall(u64::MAX) must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_stall_rejects_over_cap);

/// `Stall` operands inside the ACPICA bound still stall: 0, the
/// 100 µs spec max, and the 255 µs compatibility allowance.
fn sync_stall_accepts_spec_range() -> TestResult {
    if stall(0).is_err() {
        return TestResult::Fail("stall(0) must succeed");
    }
    if stall(100).is_err() {
        return TestResult::Fail("stall(100) must succeed");
    }
    if stall(MAX_STALL_US).is_err() {
        return TestResult::Fail("stall(255) must succeed");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_stall_accepts_spec_range);

/// The `Sleep` clamp pins the ACPICA bound without waiting: small
/// values pass through, anything over 2000 ms clamps to 2000 ms.
fn sync_sleep_clamp_bound() -> TestResult {
    if clamped_sleep_ms(0) != 0 {
        return TestResult::Fail("clamp(0) must be 0");
    }
    if clamped_sleep_ms(1) != 1 {
        return TestResult::Fail("clamp(1) must be 1");
    }
    if clamped_sleep_ms(MAX_SLEEP_MS) != MAX_SLEEP_MS {
        return TestResult::Fail("clamp(2000) must be 2000");
    }
    if clamped_sleep_ms(2001) != MAX_SLEEP_MS {
        return TestResult::Fail("clamp(2001) must be 2000");
    }
    if clamped_sleep_ms(0xFFFF_FFFF) != MAX_SLEEP_MS {
        return TestResult::Fail("clamp(0xFFFFFFFF) must be 2000");
    }
    if clamped_sleep_ms(u64::MAX) != MAX_SLEEP_MS {
        return TestResult::Fail("clamp(u64::MAX) must be 2000");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_sleep_clamp_bound);

/// Notify unregistration removes only the matching (path, handler)
/// pair: other handlers on the same path and the same handler on
/// other paths keep firing. Core-side pin for the KABI's
/// `narf_acpi_unregister_notify_handler` (tracker #2448).
static NOTIFY_UNREG_A_COUNT: AtomicU32 = AtomicU32::new(0);
static NOTIFY_UNREG_B_COUNT: AtomicU32 = AtomicU32::new(0);

fn sync_notify_count_a(_target: &str, _value: u64) {
    NOTIFY_UNREG_A_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn sync_notify_count_b(_target: &str, _value: u64) {
    NOTIFY_UNREG_B_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn sync_notify_unregister_removes_only_matching_handler() -> TestResult {
    __reset_for_test();
    NOTIFY_UNREG_A_COUNT.store(0, Ordering::Relaxed);
    NOTIFY_UNREG_B_COUNT.store(0, Ordering::Relaxed);
    register_notify_handler("/SB.HKEY", sync_notify_count_a);
    register_notify_handler("/SB.HKEY", sync_notify_count_b);
    register_notify_handler("/SB.EC", sync_notify_count_a);
    dispatch_notify("/SB.HKEY", 0x60C0);
    if NOTIFY_UNREG_A_COUNT.load(Ordering::Relaxed) != 1
        || NOTIFY_UNREG_B_COUNT.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("dispatch must call both handlers on the path");
    }
    if !unregister_notify_handler("/SB.HKEY", sync_notify_count_a) {
        return TestResult::Fail("unregister must report a removal");
    }
    if unregister_notify_handler("/SB.HKEY", sync_notify_count_a) {
        return TestResult::Fail("second unregister of the same handler must report nothing");
    }
    dispatch_notify("/SB.HKEY", 0x60C0);
    dispatch_notify("/SB.EC", 0x60C0);
    if NOTIFY_UNREG_A_COUNT.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("A must still fire on /SB.EC after removal from /SB.HKEY");
    }
    if NOTIFY_UNREG_B_COUNT.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("B must still fire on /SB.HKEY after A is removed");
    }
    if unregister_notify_handler("/SB.NOPE", sync_notify_count_a) {
        return TestResult::Fail("unregister on an unknown path must report nothing");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "aml/sync",
    sync_notify_unregister_removes_only_matching_handler
);

/// Each fixture owns only its named runtime entries, preserving unrelated AML
/// namespace/notify state. Production ensure_* accepts an existing entry.
pub(crate) struct SyncFixture {
    path: &'static str,
}

impl SyncFixture {
    pub(crate) fn mutex(path: &'static str) -> Self {
        MUTEXES.lock().push(MutexState {
            path: TcbString::copy_from_str(path),
            sync_level: 0,
            owner: None,
            depth: 0,
            outer_level: 0,
            acquired: 0,
        });
        Self { path }
    }
    fn event(path: &'static str) -> Self {
        EVENTS.lock().push(EventState {
            path: TcbString::copy_from_str(path),
            signaled: AtomicU32::new(0),
        });
        Self { path }
    }
}

impl Drop for SyncFixture {
    fn drop(&mut self) {
        MUTEXES.lock().retain(|mutex| mutex.path != self.path);
        EVENTS.lock().retain(|event| event.path != self.path);
    }
}

fn sync_real_owner_recursion_and_foreign_release() -> TestResult {
    let fixture = SyncFixture::mutex("\\_NARF_SYNC_OWNER");
    let a = ExecutionOwner::Task(u64::MAX - 1);
    let b = ExecutionOwner::Task(u64::MAX - 2);
    if ExecutionOwner::Task(1) == ExecutionOwner::BootCpu(1) {
        return TestResult::Fail("boot owner must be tagged apart from task ids");
    }
    if try_acquire_owned(fixture.path, a) != Ok(true)
        || try_acquire_owned(fixture.path, a) != Ok(true)
        || try_acquire_owned(fixture.path, b) != Ok(false)
        || release_owned(fixture.path, b) != Err(AmlError::OperandValue)
        || release_owned(fixture.path, a).is_err()
        || try_acquire_owned(fixture.path, b) != Ok(false)
        || release_owned(fixture.path, a).is_err()
        || try_acquire_owned(fixture.path, b) != Ok(true)
        || release_owned(fixture.path, b).is_err()
        || release_owned(fixture.path, b) != Err(AmlError::OperandValue)
    {
        return TestResult::Fail(
            "only the real owner can recurse/release; depth must not underflow",
        );
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_real_owner_recursion_and_foreign_release);

fn sync_zero_timeout_and_actual_event_consumption() -> TestResult {
    let mutex = SyncFixture::mutex("\\_NARF_SYNC_ZERO_MUTEX");
    let event = SyncFixture::event("\\_NARF_SYNC_ZERO_EVENT");
    let foreign = ExecutionOwner::Task(u64::MAX - 3);
    if try_acquire_owned(mutex.path, foreign) != Ok(true)
        || acquire(mutex.path, 0) != Ok(false)
        || wait(event.path, 0) != Ok(false)
        || signal(event.path).is_err()
        || wait(event.path, 0) != Ok(true)
        || wait(event.path, 0) != Ok(false)
    {
        return TestResult::Fail(
            "zero timeout must neither fake ownership nor consume an absent signal",
        );
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_zero_timeout_and_actual_event_consumption);

fn sync_indefinite_resource_limit_is_terminal() -> TestResult {
    let expired = || narf_time::Deadline::after_ms(0);
    if wait_until(0, expired(), || Ok(false)) != Ok(false)
        || wait_until(1, expired(), || Ok(false)) != Ok(false)
        || wait_until(u16::MAX, expired(), || Ok(false)) != Err(AmlError::ExecutionLimit)
        || wait_until(u16::MAX, expired(), || Err(AmlError::TypeMismatch))
            != Err(AmlError::TypeMismatch)
    {
        return TestResult::Fail(
            "resource-bound expiry must abort, finite timeout must remain false",
        );
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_indefinite_resource_limit_is_terminal);

fn sync_outer_error_releases_all_owned_depths() -> TestResult {
    let fixture = SyncFixture::mutex("\\_NARF_SYNC_UNWIND");
    let a = ExecutionOwner::Task(u64::MAX - 4);
    let b = ExecutionOwner::Task(u64::MAX - 5);
    {
        let _outer = evaluation_scope_for_owner(a);
        if try_acquire_owned(fixture.path, a) != Ok(true) {
            return TestResult::Fail("outer scope did not acquire");
        }
        {
            let _nested = evaluation_scope_for_owner(a);
            if try_acquire_owned(fixture.path, a) != Ok(true) {
                return TestResult::Fail("nested same-thread scope did not recurse");
            }
        }
        if try_acquire_owned(fixture.path, b) != Ok(false) {
            return TestResult::Fail("nested return released an outer evaluation's mutex");
        }
    }
    let fail_after_acquire = || -> Result<(), AmlError> {
        let _scope = evaluation_scope_for_owner(a);
        if !try_acquire_owned(fixture.path, a)? {
            return Err(AmlError::OperandValue);
        }
        Err(AmlError::TypeMismatch)
    };
    if fail_after_acquire() != Err(AmlError::TypeMismatch)
        || try_acquire_owned(fixture.path, b) != Ok(true)
        || release_owned(fixture.path, b).is_err()
    {
        return TestResult::Fail("outer error unwind left the AML mutex owned");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", sync_outer_error_releases_all_owned_depths);

#[cfg(feature = "kernel-test")]
#[path = "sync_stop_tests.rs"]
mod stop_tests;
