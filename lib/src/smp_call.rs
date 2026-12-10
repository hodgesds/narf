// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Run a function on one other CPU and wait for its result: Linux
//! `kernel/smp.c::smp_call_function_single(cpu, func, info, wait = 1)`,
//! the mechanism behind `rdmsrq_on_cpu` / `wrmsrq_on_cpu`
//! (`arch/x86/lib/msr-smp.c`) and `on_each_cpu_mask`.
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
    while mb
        .state
        .compare_exchange_weak(FREE, RESERVED, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        service_pending_calls();
        core::hint::spin_loop();
    }
    mb.func.store(func as usize, Ordering::Relaxed);
    mb.arg.store(arg, Ordering::Relaxed);
    mb.state.store(PENDING, Ordering::Release);
    crate::smp::barrier_poke(&crate::cpumask::CpuMask::single(target));

    let mut polls = 0u64;
    loop {
        match mb.state.load(Ordering::Acquire) {
            DONE => {
                let r = mb.result.load(Ordering::Relaxed);
                mb.state.store(FREE, Ordering::Release);
                return Ok(r);
            }
            PENDING if polls >= PENDING_SPIN_LIMIT => {
                if mb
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
