// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test support: does a path take one spinlock with another one held,
//! and what happens when another CPU gets in between?
//!
//! A path that waits for a spinlock runs the spin-wait hook. The test holds a
//! lock and lets go of it from that hook, so that the path always goes on,
//! whatever order it has.

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use narf_lib::percpu::current_cpu;
use narf_lib::sync::{contended_irq_lock, IrqSafeSpinLock};

/// The `&mut dyn FnMut()` that the running test gave to [`on_lock_wait`].
static STEP: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());
static CPU: AtomicUsize = AtomicUsize::new(0);
/// The hook that was there before, a `fn()` or 0. It serves other CPUs (TLB
/// shootdowns), so it goes on running.
static PREVIOUS: AtomicUsize = AtomicUsize::new(0);

fn hook() {
    let previous = PREVIOUS.load(Ordering::Acquire);
    if previous != 0 {
        // SAFETY: `on_lock_wait` stores only a `fn()` here, or 0.
        let previous: fn() = unsafe { core::mem::transmute::<usize, fn()>(previous) };
        previous();
    }
    if current_cpu() != CPU.load(Ordering::Acquire) {
        return;
    }
    let step = STEP.swap(ptr::null_mut(), Ordering::AcqRel);
    if step.is_null() {
        return;
    }
    // SAFETY: `on_lock_wait` published this pointer to a local that outlives
    // the path, and does not touch it while the path runs. Only this CPU gets
    // here, and the swap keeps a nested wait out.
    unsafe { (*step.cast::<&mut dyn FnMut()>())() };
    STEP.store(step, Ordering::Release);
}

/// Run `path`, and `step` from time to time while `path` waits for a spinlock.
/// `path` must not wait for another CPU in any other way.
pub(crate) fn on_lock_wait<R>(mut step: impl FnMut(), path: impl FnOnce() -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        let mut step: &mut dyn FnMut() = &mut step;
        CPU.store(current_cpu(), Ordering::Release);
        STEP.store(ptr::from_mut(&mut step).cast(), Ordering::Release);
        let previous = narf_lib::sync::__test_swap_lock_spin_hook(Some(hook));
        PREVIOUS.store(previous.map_or(0, |f| f as usize), Ordering::Release);
        // The path waits for a lock that this CPU holds until `step` lets it go.
        narf_lib::lockdep::pause();
        let result = path();
        narf_lib::lockdep::resume();
        let _ = narf_lib::sync::__test_swap_lock_spin_hook(previous);
        STEP.store(ptr::null_mut(), Ordering::Release);
        result
    })
}

/// After how many steps the test lets go of its locks in any case. A lock that
/// another CPU has is free long before. The path may also wait for one that
/// this module cannot name: `contended_irq_lock` knows 16 CPUs.
const STEPS: usize = 100_000;

/// In how many steps a lock is tried that is not free. Another CPU may have it
/// for a moment. The path, which waits on this CPU, would have it for good.
const TRIES: usize = 400;

/// `lock` as `contended_irq_lock` names it.
fn address_of<T>(lock: &IrqSafeSpinLock<T>) -> usize {
    ptr::from_ref(lock).cast::<()>() as usize
}

/// How a path takes a lock `inner` once it has taken a lock `outer`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    /// Not at all.
    Never,
    /// After it has let go of `outer`.
    Apart,
    /// With `outer` held.
    Nested,
}

/// Run `path` and see whether it takes `inner` with `outer` held.
///
/// `outer` is locked first. When `path` waits for it, `inner` is locked in its
/// place, and when `path` waits for that one, `outer` is free or it is not.
pub(crate) fn order_of<A, B, R>(
    outer: &IrqSafeSpinLock<A>,
    inner: &IrqSafeSpinLock<B>,
    path: impl FnOnce() -> R,
) -> (R, Order) {
    let (outer_at, inner_at) = (address_of(outer), address_of(inner));
    let mut order = Order::Never;
    let (mut steps, mut tries) = (0, 0);
    let result = narf_lib::sync::without_interrupts(|| {
        let mut first = Some(outer.lock());
        let mut second = None;
        let step = || {
            steps += 1;
            let waits_for = contended_irq_lock(current_cpu());
            if waits_for == outer_at && first.is_some() {
                tries += 1;
                second = inner.try_lock();
                if second.is_some() || tries == TRIES {
                    first = None;
                    tries = 0;
                }
            } else if waits_for == inner_at && second.is_some() {
                tries += 1;
                let free = outer.try_lock().is_some();
                if free || tries == TRIES {
                    order = if free { Order::Apart } else { Order::Nested };
                    second = None;
                }
            } else if steps >= STEPS {
                first = None;
                second = None;
            }
        };
        on_lock_wait(step, path)
    });
    (result, order)
}

/// Run `path` with `lock` held until `path` waits for it. Then let go of
/// `lock`, and run `other` before `path` goes on, as if on another CPU.
///
/// `other` must not take a lock that `path` may hold there: it would wait for
/// itself. `None` in place of its result means that `path` never waited.
pub(crate) fn when_waiting<T, R, O>(
    lock: &IrqSafeSpinLock<T>,
    other: impl FnOnce() -> O,
    path: impl FnOnce() -> R,
) -> (R, Option<O>) {
    let lock_at = address_of(lock);
    let mut other = Some(other);
    let mut between = None;
    let mut steps = 0;
    let result = narf_lib::sync::without_interrupts(|| {
        let mut held = Some(lock.lock());
        let step = || {
            steps += 1;
            if held.is_some() && contended_irq_lock(current_cpu()) == lock_at {
                held = None;
                between = other.take().map(|other| other());
            } else if steps >= STEPS {
                held = None;
            }
        };
        on_lock_wait(step, path)
    });
    (result, between)
}
