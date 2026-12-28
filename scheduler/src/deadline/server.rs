// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux sources for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// - kernel/sched/debug.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/debug.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The server is started when a realtime or
// deadline task keeps ordinary ones waiting, not by the first ordinary task, and
// stopped when none does any more. What ordinary tasks run is counted from the
// start and the end of a run and by the timer.

//! The deadline server of the ordinary tasks (`rq->fair_server`).
//!
//! `SCHED_FIFO`, `SCHED_RR` and `SCHED_DEADLINE` tasks come before ordinary ones
//! and could keep them from running for ever. So each CPU has a reservation for
//! its ordinary tasks, 50 ms in every second. It is a deferred one: while they
//! wait it does nothing until its laxity is zero, which is 950 ms later, and if
//! they got their 50 ms by then it is not needed. Then it takes part among the
//! deadline tasks, and the ordinary tasks run until its runtime is used up.
//!
//! A CPU that runs no realtime or deadline task never starts it, and pays a
//! relaxed load of [`super::flags`] for a pick, a wake, and the start and the end
//! of a run.

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{SharedRegistryLock, SharedRegistryLockGuard};
use narf_time::hrtimer::{HrTimer, HrtimerRestart};

use super::alarm::Alarm;
use super::bandwidth::{self, Reservation};
use super::entity::{to_ratio, Entity, Params};
use super::{ACTIVE, QUEUED, REAL, RUNNING, SERVING};
use crate::accounting::interrupt_cycles;
use crate::{BudgetEligibility, BudgetView, SchedClass};

/// `sched_init_dl_servers`: 50 ms in 1000 ms.
const RUNTIME_NS: u64 = 50_000_000;
const PERIOD_NS: u64 = 1_000_000_000;
/// `dl_server_period_max` and `dl_server_period_min`.
const PERIOD_MAX_NS: u64 = (1 << 22) * 1000;
const PERIOD_MIN_NS: u64 = 100 * 1000;
/// `dl_server_min_res`: less runtime than that is not worth waiting for.
const RESOLUTION_NS: u64 = 1_000_000;

/// The parameters that debugfs shows, stored as what differs from the defaults,
/// so that they need no memory in the kernel's image.
struct Settings {
    runtime: AtomicU64,
    period: AtomicU64,
}
static SETTINGS: [Settings; MAX_CPUS] = [const {
    Settings {
        runtime: AtomicU64::new(0),
        period: AtomicU64::new(0),
    }
}; MAX_CPUS];

impl Settings {
    fn load(&self) -> (u64, u64) {
        (
            self.runtime.load(Ordering::Relaxed) ^ RUNTIME_NS,
            self.period.load(Ordering::Relaxed) ^ PERIOD_NS,
        )
    }

    fn store(&self, runtime: u64, period: u64) {
        self.runtime.store(runtime ^ RUNTIME_NS, Ordering::Relaxed);
        self.period.store(period ^ PERIOD_NS, Ordering::Relaxed);
    }
}

/// What a CPU runs at the moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Run {
    Nothing,
    /// A task that the server is for.
    Fair,
    /// A realtime or a deadline task.
    Real,
}

struct State {
    held: Reservation,
    run: Run,
    /// Runs inside of each other: a system call may poll kernel tasks.
    nested: u32,
    /// Up to when the run is counted, and the time in interrupts by then.
    seen: u64,
    seen_irq: u64,
    /// A realtime or deadline task ran since the ordinary ones last had all of
    /// a runtime.
    contended: bool,
}

struct Server {
    state: SharedRegistryLock<State>,
    timer: Alarm,
    /// `inactive_timer`.
    inactive: Alarm,
}

static SERVERS: [AtomicPtr<Server>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];

/// `init_dl_entity` and `dl_server_init` for `cpu`. In a context that may sleep,
/// before the CPU runs tasks. More than once does nothing.
pub(crate) fn prepare_cpu(cpu: usize) {
    if cpu >= MAX_CPUS || !SERVERS[cpu].load(Ordering::Acquire).is_null() {
        return;
    }
    // It is used from every domain, as the bases of the timers are.
    let layout = core::alloc::Layout::new::<Server>();
    let raw = narf_memory::alloc_shared(layout);
    assert!(!raw.is_null(), "deadline server allocation failed");
    let fresh = raw.cast::<Server>();
    let se = Entity {
        server: true,
        ..Entity::default()
    };
    let server = Server {
        state: SharedRegistryLock::new(State {
            held: Reservation::of(se, Some(cpu)),
            run: Run::Nothing,
            nested: 0,
            seen: 0,
            seen_irq: 0,
            contended: false,
        }),
        timer: Alarm::new(server_timer),
        inactive: Alarm::new(zero_lag_timer),
    };
    // SAFETY: a fresh allocation of this layout that nobody else has.
    unsafe { ptr::write(fresh, server) };
    let published =
        SERVERS[cpu].compare_exchange(ptr::null_mut(), fresh, Ordering::AcqRel, Ordering::Acquire);
    if published.is_err() {
        // SAFETY: another one was published, and this one is still ours.
        unsafe {
            ptr::drop_in_place(fresh);
            narf_memory::dealloc_shared(fresh.cast::<u8>(), layout);
        }
    }
}

fn server_of(cpu: usize) -> Option<&'static Server> {
    let server = SERVERS.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: null, or what `prepare_cpu` published, which is never freed.
    unsafe { server.as_ref() }
}

impl State {
    fn cpu(&self) -> usize {
        self.held.cpu().unwrap_or(0)
    }

    /// `dl_server_start`.
    fn start(&mut self, now: u64) {
        let (runtime, period) = SETTINGS[self.cpu()].load();
        if self.held.se.active || runtime == 0 {
            return;
        }
        // The clock may have been calibrated since the last time.
        let period = narf_time::ns_to_cycles(period);
        self.held.set_params(Params {
            runtime: narf_time::ns_to_cycles(runtime),
            deadline: period,
            period,
        });
        self.held.contend();
        self.held.se.server_start(now);
        self.count_from(now);
        self.contended = true;
    }

    /// `dl_server_stop`.
    fn stop(&mut self, now: u64) {
        if self.held.se.active {
            self.held.se.server_stop();
            self.held.rest(now);
        }
    }

    fn count_from(&mut self, now: u64) {
        self.seen = now;
        self.seen_irq = interrupt_cycles(self.cpu());
    }

    /// `dl_server_update`: what ordinary tasks have run since the last time.
    fn update(&mut self, now: u64) {
        let ran = now.saturating_sub(self.seen);
        let irq = interrupt_cycles(self.cpu()).saturating_sub(self.seen_irq);
        self.count_from(now);
        if self.run == Run::Fair && self.held.se.active {
            self.run_for(ran.saturating_sub(irq), now);
        }
    }

    /// They ran for `ran`.
    fn run_for(&mut self, ran: u64, now: u64) {
        let se = &mut self.held.se;
        let (waited, deadline) = (se.throttled, se.deadline);
        se.charge(ran, now);
        let had_all = se.throttled && (!waited || se.deadline != deadline);
        if had_all && !core::mem::replace(&mut self.contended, false) {
            // Nothing comes before them any more. When something does again they
            // have to wait no longer than from now on.
            self.stop(now);
        }
    }
}

impl Server {
    /// Bring the timers and the flags of the CPU in line with the state, before
    /// the lock is let go.
    fn unlock(&self, state: SharedRegistryLockGuard<'_, State>) {
        // SAFETY: a published server stays where it is for ever.
        unsafe {
            self.timer.follow(state.held.se.timer);
            self.inactive.follow(state.held.zero_lag);
        }
        let cpu = state.cpu();
        let se = &state.held.se;
        let mut flags = 0;
        for (flag, set) in [
            (ACTIVE, se.active),
            (QUEUED, se.queued),
            (RUNNING, state.nested != 0),
            (REAL, state.nested != 0 && state.run == Run::Real),
        ] {
            flags |= if set { flag } else { 0 };
        }
        super::change_flags(cpu, ACTIVE | QUEUED | RUNNING | REAL, flags);
        drop(state);
    }
}

/// The bandwidth that `cpu` keeps for its server.
pub(super) fn bandwidth(cpu: usize) -> u64 {
    let Some(settings) = SETTINGS.get(cpu) else {
        return 0;
    };
    let (runtime, period) = settings.load();
    to_ratio(period, runtime)
}

/// Whether tasks that the server is for wait on `cpu`.
fn fair_waits(cpu: usize) -> bool {
    if crate::wake_list_pending(cpu) {
        return true;
    }
    let ready = crate::READY[cpu].lock();
    ready.as_ref().is_some_and(|ready| {
        ready.iter().any(|slot| {
            slot.spec.class.rank() < SchedClass::Realtime.rank() && slot.awake.executor_runnable()
        })
    })
}

/// A run begins on `cpu`. `view` is for how long the task may run by itself, and
/// what is returned also by the server.
#[inline(never)]
pub(super) fn run_begins(
    cpu: usize,
    real: bool,
    now: u64,
    view: Option<BudgetView>,
) -> Option<BudgetView> {
    let Some(server) = server_of(cpu) else {
        return view;
    };
    let mut state = server.state.lock();
    state.nested += 1;
    let outermost = state.nested == 1;
    if outermost {
        state.run = if real { Run::Real } else { Run::Fair };
        state.contended |= real;
        state.count_from(now);
    }
    let se = &state.held.se;
    let active = se.active;
    let served = !real && se.queued && super::flags(cpu) & SERVING != 0;
    let left = u64::try_from(se.runtime).unwrap_or(0);
    // Before the look at the queue: a task that is queued after it finds `REAL`
    // ([`fair_queued`]).
    server.unlock(state);
    core::sync::atomic::fence(Ordering::SeqCst);
    // The server may have stopped after it was picked, with the task that it was
    // picked for held back.
    if real || (outermost && !served) {
        super::change_flags(cpu, SERVING, 0);
    }
    if real && !active && fair_waits(cpu) {
        start(cpu);
    }
    if !served {
        return view;
    }
    match view {
        Some(view) if view.remaining_cycles <= left => Some(view),
        _ => Some(BudgetView {
            eligibility: BudgetEligibility::Eligible,
            remaining_cycles: left,
            replenish_at_cycles: None,
            borrowed_cycles: 0,
            debt_cycles: 0,
        }),
    }
}

/// The run that began last on `cpu` has ended.
#[inline(never)]
pub(super) fn run_ends(cpu: usize, now: u64) {
    let Some(server) = server_of(cpu) else {
        return;
    };
    let mut state = server.state.lock();
    if state.nested == 1 {
        state.update(now);
        state.run = Run::Nothing;
        super::change_flags(cpu, SERVING, 0);
    }
    state.nested = state.nested.saturating_sub(1);
    server.unlock(state);
}

/// Linux `dl_server_start`.
#[cold]
fn start(cpu: usize) {
    let Some(server) = server_of(cpu) else {
        return;
    };
    let mut state = server.state.lock();
    state.start(narf_time::now_cycles());
    // One that need not wait for its zero-laxity time takes the CPU now
    // (`resched_curr`).
    let due = state.held.se.queued;
    server.unlock(state);
    if due {
        crate::user_policy::request_resched(cpu);
    }
}

/// An ordinary task is runnable on `cpu` now.
#[inline]
pub(crate) fn fair_queued(cpu: usize) {
    if super::flags(cpu) & (REAL | ACTIVE) == REAL {
        start(cpu);
    }
}

/// The tick of `cpu`, for a task whose waker and the start of the realtime
/// task's run have missed each other.
#[inline]
pub(crate) fn tick(cpu: usize) {
    if super::flags(cpu) & (REAL | ACTIVE) == REAL && fair_waits(cpu) {
        start(cpu);
    }
}

/// `cpu` has nothing to run, so nobody waits.
#[cold]
pub(super) fn idle(cpu: usize) {
    if let Some(server) = server_of(cpu) {
        let mut state = server.state.lock();
        state.stop(narf_time::now_cycles());
        server.unlock(state);
    }
}

/// `pick_next_task_dl` with `dl_server_pick_task`: the server's deadline if it
/// comes before the tasks that compete with it. `first` is the earliest deadline
/// among those, and `waits` whether there is an ordinary task to run.
#[inline(never)]
pub(super) fn pick(cpu: usize, first: Option<u64>, waits: bool) -> Option<u64> {
    let server = server_of(cpu)?;
    let mut state = server.state.lock();
    if !state.held.se.queued {
        return None;
    }
    let deadline = state.held.se.deadline;
    if !waits {
        // "if (!p) dl_server_stop(dl_se)".
        state.stop(narf_time::now_cycles());
        server.unlock(state);
        return None;
    }
    let serves = first.is_none_or(|first| deadline <= first);
    super::change_flags(cpu, SERVING, if serves { SERVING } else { 0 });
    serves.then_some(deadline)
}

/// The server's deadline while `cpu` runs a task on its behalf.
pub(super) fn serving(cpu: usize) -> Option<u64> {
    if super::flags(cpu) & SERVING == 0 {
        return None;
    }
    Some(server_of(cpu)?.state.lock().held.se.deadline)
}

/// The server whose field at `offset` holds the alarm of `timer`.
///
/// # Safety
/// `timer` is that of the [`Alarm`] at `offset` in a published [`Server`].
unsafe fn owner(timer: &HrTimer, offset: usize) -> &'static Server {
    let field = ptr::from_ref(timer).cast::<u8>();
    // SAFETY: the caller's contract; a published server is never freed.
    unsafe { &*field.sub(offset + Alarm::TIMER).cast::<Server>() }
}

/// `dl_server_timer`.
fn server_timer(timer: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `Server::timer` has this function.
    let server = unsafe { owner(timer, core::mem::offset_of!(Server, timer)) };
    let mut state = server.state.lock();
    server.timer.fired();
    let now = narf_time::now_cycles();
    // What runs just now may have had enough.
    state.update(now);
    if state.held.se.timer.is_some_and(|at| at <= now) {
        let resolution = narf_time::ns_to_cycles(RESOLUTION_NS);
        state.held.se.server_timer(now, resolution);
    }
    let cpu = state.held.se.queued.then(|| state.cpu());
    server.unlock(state);
    if let Some(cpu) = cpu {
        crate::user_policy::request_resched(cpu);
    }
    HrtimerRestart::NoRestart
}

/// `inactive_task_timer`.
fn zero_lag_timer(timer: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `Server::inactive` has this function.
    let server = unsafe { owner(timer, core::mem::offset_of!(Server, inactive)) };
    let mut state = server.state.lock();
    server.inactive.fired();
    state.held.pass_zero_lag(narf_time::now_cycles());
    server.unlock(state);
    HrtimerRestart::NoRestart
}

/// Why the parameters of a server, or the limits of what may be reserved, cannot
/// be set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// `-EINVAL`: no such CPU, more runtime than period, or a period that is too
    /// long or too short.
    Invalid,
    /// `-EBUSY`: the CPUs have promised too much already, or the CPU is offline.
    Busy,
}

/// The runtime and the period of the server of `cpu`, in ns
/// (`sched_server_show_common`).
pub fn fair_server_params(cpu: usize) -> Option<(u64, u64)> {
    SETTINGS.get(cpu).map(Settings::load)
}

/// `sched_server_write_common`: another runtime or period, in ns. A runtime of 0
/// switches the server off.
pub fn set_fair_server_params(
    cpu: usize,
    runtime: Option<u64>,
    period: Option<u64>,
) -> Result<(), ParamError> {
    let settings = SETTINGS.get(cpu).ok_or(ParamError::Invalid)?;
    let apply = || {
        let (had, old_period) = settings.load();
        let runtime = runtime.unwrap_or(had);
        let period = period.unwrap_or(old_period);
        if runtime > period || !(PERIOD_MIN_NS..=PERIOD_MAX_NS).contains(&period) {
            return Err(ParamError::Invalid);
        }
        if !bandwidth::has_part(cpu) {
            return Err(ParamError::Busy);
        }
        let bandwidths = (to_ratio(old_period, had), to_ratio(period, runtime));
        // `dl_server_apply_params`.
        if !bandwidth::replace_server(bandwidths, || settings.store(runtime, period)) {
            return Err(ParamError::Busy);
        }
        Ok((had, runtime))
    };
    let (had, has) = match server_of(cpu) {
        Some(server) => {
            let mut state = server.state.lock();
            let now = narf_time::now_cycles();
            let active = state.held.se.active;
            let applied = apply();
            if applied.is_ok() {
                state.stop(now);
                state.held.se.runtime = 0;
                state.held.se.deadline = 0;
                if active {
                    state.start(now);
                }
            }
            server.unlock(state);
            applied?
        }
        None => apply()?,
    };
    if (had == 0) != (has == 0) {
        let (state, warning) = match has {
            0 => ("dis", ", system may malfunction due to starvation"),
            _ => ("en", ""),
        };
        narf_console::klog!("Fair server {}abled on CPU {}{}.", state, cpu, warning);
    }
    Ok(())
}

pub(super) fn reset_for_test() {
    for (cpu, settings) in SETTINGS.iter().enumerate() {
        settings.store(RUNTIME_NS, PERIOD_NS);
        let Some(server) = server_of(cpu) else {
            continue;
        };
        let mut state = server.state.lock();
        // It takes no part in the sums any more, which start over.
        state.held.se.server_stop();
        state.held.rest(narf_time::now_cycles());
        state.held.pass_zero_lag(u64::MAX);
        state.held.se.runtime = 0;
        state.held.se.deadline = 0;
        state.nested = 0;
        state.run = Run::Nothing;
        state.contended = false;
        server.unlock(state);
    }
}

/// The server's entity as it is, for the tests.
#[cfg(feature = "kernel-test")]
pub(super) fn with_entity<R>(cpu: usize, look: impl FnOnce(&mut Entity) -> R) -> Option<R> {
    let server = server_of(cpu)?;
    let mut state = server.state.lock();
    let seen = look(&mut state.held.se);
    server.unlock(state);
    Some(seen)
}

/// As if ordinary tasks had run on `cpu` for `ran` until `now`, for the tests.
#[cfg(feature = "kernel-test")]
pub(super) fn ran_for_test(cpu: usize, ran: u64, now: u64) {
    if let Some(server) = server_of(cpu) {
        let mut state = server.state.lock();
        state.run_for(ran, now);
        server.unlock(state);
    }
}
