// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Run a function on one other CPU and wait for its result: Linux
//! `kernel/smp.c::smp_call_function_single(cpu, func, info, wait = 1)`,
//! the mechanism behind `rdmsrq_on_cpu` / `wrmsrq_on_cpu`
//! (`arch/x86/lib/msr-smp.c`) and `on_each_cpu_mask`; and on several at
//! once, `smp_call_function_many(mask, func, info, wait = 1)`
//! ([`call_on_many`]).
//!
//! Each CPU has one mailbox. A caller reserves the target's mailbox
//! (`FREE → RESERVED`), writes the function and its argument, publishes it
//! (`PENDING`) and raises the barrier IPI ([`crate::smp`]'s poke) on the
//! target. The target claims the call (`PENDING → RUNNING`) from the IPI
//! handler, which is [`crate::smp::service_pending_barriers`], or from any
//! of that function's other callers (a lock spin with interrupts masked, a
//! barrier sender's wait), runs it with interrupts masked, stores the
//! result and marks it `DONE`. The caller reads the result and frees the
//! mailbox.
//!
//! The function runs in interrupt context, possibly on top of a lock spin
//! on the target: it must be short, must not take a lock, sleep or
//! allocate, and must not call back into this module. An MSR access or a
//! counter read is the intended use.
//!
//! Waiting callers service their own mailbox, so two CPUs calling each
//! other never deadlock. A target that never takes the IPI (interrupts
//! masked for good, or wedged) would hang Linux's caller; here a call
//! still `PENDING` after [`PENDING_SPIN_LIMIT`] polls is withdrawn and
//! reported as [`CallError::Timeout`]. A call the target already claimed
//! is always waited for.

use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::cpumask::CpuMask;
use crate::percpu::MAX_CPUS;

const FREE: u8 = 0;
const RESERVED: u8 = 1;
const PENDING: u8 = 2;
const RUNNING: u8 = 3;
const DONE: u8 = 4;

/// A cross-CPU function: one word in, one word out.
pub type CallFn = fn(u64) -> u64;

/// Polls of a still-pending call before the caller withdraws it. Only a
/// target that cannot take interrupts for this long is affected; a
/// serviced call completes in microseconds.
pub const PENDING_SPIN_LIMIT: u64 = 1 << 26;

/// Why a call did not run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The target is out of range or offline (`smp_call_function_single`'s
    /// `-ENXIO`).
    Offline,
    /// No interrupt controller delivers the call IPI yet.
    Unavailable,
    /// The target did not pick the call up; it was withdrawn unrun.
    Timeout,
}

struct Mailbox {
    state: AtomicU8,
    func: AtomicUsize,
    arg: AtomicU64,
    result: AtomicU64,
}

impl Mailbox {
    /// `FREE → RESERVED` if the mailbox is free.
    fn try_reserve(&self) -> bool {
        self.state
            .compare_exchange(FREE, RESERVED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Reserve the mailbox, serving this CPU's own while another caller
    /// holds it (that caller may be waiting for this CPU).
    fn reserve(&self) {
        while !self.try_reserve() {
            service_pending_calls();
            core::hint::spin_loop();
        }
    }

    /// Publish `func(arg)` in the reserved mailbox; the target runs it once
    /// poked.
    fn publish(&self, func: CallFn, arg: u64) {
        self.func.store(func as usize, Ordering::Relaxed);
        self.arg.store(arg, Ordering::Relaxed);
        self.state.store(PENDING, Ordering::Release);
    }

    /// Wait for the published call and free the mailbox. A call still
    /// pending after [`PENDING_SPIN_LIMIT`] polls is withdrawn; one the
    /// target claimed is always waited for.
    fn wait(&self) -> Result<u64, CallError> {
        let mut polls = 0u64;
        loop {
            match self.state.load(Ordering::Acquire) {
                DONE => {
                    let r = self.result.load(Ordering::Relaxed);
                    self.state.store(FREE, Ordering::Release);
                    return Ok(r);
                }
                PENDING if polls >= PENDING_SPIN_LIMIT => {
                    if self
                        .state
                        .compare_exchange(PENDING, FREE, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return Err(CallError::Timeout);
                    }
                }
                _ => {}
            }
            polls = polls.saturating_add(1);
            // The target may be calling this CPU at the same time.
            service_pending_calls();
            core::hint::spin_loop();
        }
    }
}

static MAILBOX: [Mailbox; MAX_CPUS] = [const {
    Mailbox {
        state: AtomicU8::new(FREE),
        func: AtomicUsize::new(0),
        arg: AtomicU64::new(0),
        result: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// Calls run on this CPU's behalf by [`service_pending_calls`], for tests.
static SERVICED: AtomicU64 = AtomicU64::new(0);

/// Run `func(arg)` on `cpu` and return its result. On the calling CPU the
/// function runs inline with interrupts masked, as Linux runs a local
/// `smp_call_function_single` target.
pub fn call_on_cpu(cpu: u32, func: CallFn, arg: u64) -> Result<u64, CallError> {
    let target = cpu as usize;
    if target >= MAX_CPUS || !crate::smp::is_online(cpu) {
        return Err(CallError::Offline);
    }
    // The CPU is stable while interrupts are masked: run locally if it is
    // the target.
    if let Some(r) = crate::sync::without_interrupts(|| {
        (crate::percpu::current_cpu() == target).then(|| func(arg))
    }) {
        return Ok(r);
    }
    if !crate::smp::barrier_poke_installed() {
        return Err(CallError::Unavailable);
    }
    let mb = &MAILBOX[target];
    mb.reserve();
    mb.publish(func, arg);
    crate::smp::barrier_poke(&CpuMask::single(target));
    mb.wait()
}

/// Run `func(arg)` on every online CPU in `targets` and return once each
/// has run it: Linux `smp_call_function_many(mask, func, info, wait = 1)`,
/// except that a target that is the calling CPU runs it too, inline, as
/// [`call_on_cpu`] runs it (leave the caller out of `targets` for Linux's
/// shape). The remote calls are published together and run in parallel.
///
/// The caller never waits for a mailbox while it holds another: when a
/// target's mailbox is taken, it first completes the calls it has already
/// published. Two callers with overlapping targets therefore cannot each
/// hold what the other waits for. Every target that could run the call
/// did; the first failure is returned ([`CallError::Unavailable`] when no
/// call IPI is wired, [`CallError::Timeout`] for a withdrawn call).
pub fn call_on_many(targets: &CpuMask, func: CallFn, arg: u64) -> Result<(), CallError> {
    let mut result = Ok(());
    let mut posted = CpuMask::EMPTY;
    for target in targets.iter() {
        if target >= MAX_CPUS || !crate::smp::is_online(target as u32) {
            continue;
        }
        let local = crate::sync::without_interrupts(|| {
            (crate::percpu::current_cpu() == target).then(|| func(arg))
        });
        if local.is_some() {
            continue;
        }
        if !crate::smp::barrier_poke_installed() {
            result = result.and(Err(CallError::Unavailable));
            continue;
        }
        let mb = &MAILBOX[target];
        if !mb.try_reserve() {
            complete(&mut posted, &mut result);
            mb.reserve();
        }
        mb.publish(func, arg);
        posted.set(target);
    }
    complete(&mut posted, &mut result);
    result
}

/// Poke every CPU in `posted` and wait for each call: the second half of
/// [`call_on_many`]. Leaves `posted` empty.
fn complete(posted: &mut CpuMask, result: &mut Result<(), CallError>) {
    if posted.is_empty() {
        return;
    }
    crate::smp::barrier_poke(posted);
    for target in posted.iter() {
        if let Err(e) = MAILBOX[target].wait() {
            *result = result.and(Err(e));
        }
    }
    *posted = CpuMask::EMPTY;
}

/// Run the call waiting in this CPU's mailbox, if any. Idempotent; one
/// load when nothing is pending. Called from
/// [`crate::smp::service_pending_barriers`] (the barrier IPI handler and
/// the lock spin paths) and from [`call_on_cpu`]'s waits.
pub fn service_pending_calls() {
    // Unmasked hint first, so the lock spin paths pay one load. A
    // migration in between only skips this pass; the IPI handler, where
    // it matters, runs masked.
    let hint = crate::percpu::current_cpu();
    if hint >= MAX_CPUS || MAILBOX[hint].state.load(Ordering::Relaxed) != PENDING {
        return;
    }
    crate::sync::without_interrupts(|| {
        let cpu = crate::percpu::current_cpu();
        if cpu >= MAX_CPUS {
            return;
        }
        let mb = &MAILBOX[cpu];
        if mb.state.load(Ordering::Relaxed) != PENDING
            || mb
                .state
                .compare_exchange(PENDING, RUNNING, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let raw = mb.func.load(Ordering::Relaxed);
        // SAFETY: only `call_on_cpu` publishes a mailbox, always storing a
        // `CallFn` before the `PENDING` release this acquire pairs with.
        let func: CallFn = unsafe { core::mem::transmute::<usize, CallFn>(raw) };
        let r = func(mb.arg.load(Ordering::Relaxed));
        mb.result.store(r, Ordering::Relaxed);
        SERVICED.fetch_add(1, Ordering::Relaxed);
        mb.state.store(DONE, Ordering::Release);
    });
}

/// Calls this kernel serviced for other CPUs since boot.
pub fn serviced_count() -> u64 {
    SERVICED.load(Ordering::Relaxed)
}

#[path = "smp_call_tests.rs"]
mod tests;
