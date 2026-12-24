// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML Mutex / Event runtime + Notify dispatch.
//!
//! Provides the runtime state for AML `Mutex` and `Event` objects,
//! plus a simple `Notify` dispatch table. All state is held in
//! `IrqSafeSpinLock<Vec<...>>` statics; entries are lazily created on
//! first use by looking up the corresponding namespace node.
//!
//! Mutex recursion belongs to one scheduler task (or one tagged boot CPU),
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

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{AmlError, NodeKind};

/// ACPICA's OS-thread identity. Boot evaluation has no scheduler TaskId, so
/// its CPU identity uses a disjoint enum tag rather than a colliding sentinel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionOwner {
    Task(u64),
    BootCpu(usize),
}

pub(crate) fn execution_owner() -> ExecutionOwner {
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

/// Resource bound for AML 0xffff indefinite Mutex/Event waits. Expiry is an
/// evaluation error, distinct from an explicitly requested finite timeout.
pub const MAX_INDEFINITE_WAIT_MS: u64 = 5_000;

// ── MutexState ────────────────────────────────────────────────────────────────

/// Runtime state for a single AML Mutex object.
pub struct MutexState {
    pub path: String,
    pub sync_level: u8,
    /// These two fields are published/released together under MUTEXES.
    owner: Option<ExecutionOwner>,
    depth: u32,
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
    pub path: String,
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
    path: String,
    handler: NotifyHandler,
}

impl core::fmt::Debug for NotifyEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotifyEntry")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

// ── Global statics ────────────────────────────────────────────────────────────

static MUTEXES: IrqSafeSpinLock<Vec<MutexState>> = IrqSafeSpinLock::new(Vec::new());
static EVENTS: IrqSafeSpinLock<Vec<EventState>> = IrqSafeSpinLock::new(Vec::new());
static EVALUATIONS: IrqSafeSpinLock<Vec<(ExecutionOwner, u32)>> = IrqSafeSpinLock::new(Vec::new());
static HANDLERS: IrqSafeSpinLock<Vec<NotifyEntry>> = IrqSafeSpinLock::new(Vec::new());

/// An interpreter thread's acquired-mutex lifetime. Nested public evaluation
/// reentry shares the owner's depth and cannot release an outer method's locks.
/// The guard is not Send: its synchronous evaluation stays on this task.
pub(crate) struct EvaluationScope {
    owner: ExecutionOwner,
    _not_send: core::marker::PhantomData<*mut ()>,
}

pub(crate) fn evaluation_scope() -> EvaluationScope {
    evaluation_scope_for_owner(execution_owner())
}

fn evaluation_scope_for_owner(owner: ExecutionOwner) -> EvaluationScope {
    let mut evaluations = EVALUATIONS.lock();
    if let Some((_, depth)) = evaluations.iter_mut().find(|(id, _)| *id == owner) {
        // Firmware's method/nesting bounds are many orders below this limit.
        *depth = depth
            .checked_add(1)
            .expect("AML evaluation scope depth overflow");
    } else {
        evaluations.push((owner, 1));
    }
    EvaluationScope {
        owner,
        _not_send: core::marker::PhantomData,
    }
}

impl Drop for EvaluationScope {
    fn drop(&mut self) {
        let outermost = {
            let mut evaluations = EVALUATIONS.lock();
            let Some(index) = evaluations.iter().position(|(id, _)| *id == self.owner) else {
                return;
            };
            let depth = &mut evaluations[index].1;
            *depth -= 1;
            if *depth != 0 {
                false
            } else {
                evaluations.swap_remove(index);
                true
            }
        };
        if outermost {
            // No evaluation-list lock is held while taking the mutex table.
            // ACPICA acpi_ex_release_all_mutexes: terminal error paths may
            // bypass AML Release, so clear every depth of this owner only.
            for mutex in MUTEXES.lock().iter_mut() {
                if mutex.owner == Some(self.owner) {
                    mutex.depth = 0;
                    mutex.owner = None;
                    if mutex.path == GLOBAL_LOCK {
                        narf_acpi::global_lock::release();
                    }
                }
            }
        }
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Ensure a `MutexState` entry exists for `path`, creating it if not.
/// Returns `AmlError::Truncated` if the namespace node exists but is
/// not a Mutex kind.
fn ensure_mutex(path: &str) -> Result<(), AmlError> {
    {
        let g = MUTEXES.lock();
        if g.iter().any(|m| m.path == path) {
            return Ok(());
        }
    }
    // Validate namespace kind; `\_GL` is predefined whether or not a
    // namespace was parsed.
    if path != GLOBAL_LOCK {
        let node = crate::find_node(path).ok_or(AmlError::Truncated)?;
        if node.kind != NodeKind::Mutex {
            return Err(AmlError::Truncated);
        }
    }
    let mut g = MUTEXES.lock();
    // Double-check (benign on single-CPU but good hygiene).
    if !g.iter().any(|m| m.path == path) {
        g.push(MutexState {
            path: String::from(path),
            sync_level: 0,
            owner: None,
            depth: 0,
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
            path: String::from(path),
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

/// Let other tasks of this CPU run when the caller has a stack of its own;
/// does nothing for a plain executor poll or boot code.
fn own_stack_yield() -> bool {
    may_leave_cpu() && narf_scheduler::cooperative_yield()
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
    !EVALUATIONS.lock().is_empty()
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
    let _ = narf_lib::deferred_wake::drain_and_wake();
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

fn wait_until(
    timeout_ms: u16,
    deadline: narf_time::Deadline,
    mut attempt: impl FnMut() -> Result<bool, AmlError>,
) -> Result<bool, AmlError> {
    let ready = attempt()?;
    if ready || timeout_ms == 0 {
        return Ok(ready);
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
    outcome.unwrap_or(if timeout_ms == u16::MAX {
        Err(AmlError::ExecutionLimit)
    } else {
        Ok(false)
    })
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

/// Acquire the named Mutex. Finite timeout returns Ok(false); an exhausted
/// indefinite-wait resource bound aborts evaluation with ExecutionLimit.
pub fn acquire(path: &str, timeout_ms: u16) -> Result<bool, AmlError> {
    ensure_mutex(path)?;
    let owner = execution_owner();
    wait_until(timeout_ms, wait_deadline(timeout_ms), || {
        try_acquire_owned(path, owner)
    })
}

fn release_owned(path: &str, owner: ExecutionOwner) -> Result<(), AmlError> {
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
    Ok(())
}

/// Only the real owner can decrement recursion or release this Mutex.
pub fn release(path: &str) -> Result<(), AmlError> {
    ensure_mutex(path)?;
    release_owned(path, execution_owner())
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
pub fn register_notify_handler(target_path: &str, handler: NotifyHandler) {
    let mut g = HANDLERS.lock();
    g.push(NotifyEntry {
        path: String::from(target_path),
        handler,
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
    let handlers: Vec<NotifyHandler> = {
        let g = HANDLERS.lock();
        g.iter()
            .filter(|e| e.path == target_path)
            .map(|e| e.handler)
            .collect()
    };
    for h in handlers {
        h(target_path, value);
    }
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

/// Sleep remains a synchronous interpreter operation, clamped to ACPICA's
/// two-second resource bound. Use a calibrated responsive deadline and yield
/// an own-stack caller when safe; never re-enter block_on from an executor
/// poll. A fully parked async interpreter remains future work.
pub fn sleep(milliseconds: u64) {
    let deadline = narf_time::Deadline::after_ms(clamped_sleep_ms(milliseconds));
    narf_scheduler::responsive_spin_until(
        || {
            if deadline.expired() {
                true
            } else {
                let _ = own_stack_yield();
                false
            }
        },
        deadline,
    );
}

// ── Test helper ───────────────────────────────────────────────────────────────

/// Run `f` as if an AML evaluation of this task were in progress.
#[doc(hidden)]
pub fn __test_while_evaluating<R>(f: impl FnOnce() -> R) -> R {
    let _scope = evaluation_scope();
    f()
}

/// Reset all sync state. Call from tests that need a clean slate.
#[doc(hidden)]
pub fn __reset_for_test() {
    MUTEXES.lock().clear();
    EVENTS.lock().clear();
    HANDLERS.lock().clear();
    EVALUATIONS.lock().clear();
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
            path: String::from(path),
            sync_level: 0,
            owner: None,
            depth: 0,
        });
        Self { path }
    }
    fn event(path: &'static str) -> Self {
        EVENTS.lock().push(EventState {
            path: String::from(path),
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
