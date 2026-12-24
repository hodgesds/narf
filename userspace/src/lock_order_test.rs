// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test support: does a path take one spinlock with another one held?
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

fn hook() {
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
        let result = path();
        let _ = narf_lib::sync::__test_swap_lock_spin_hook(previous);
        STEP.store(ptr::null_mut(), Ordering::Release);
        result
    })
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
    // As `contended_irq_lock` names them.
    let outer_at = ptr::from_ref(outer).cast::<()>() as usize;
    let inner_at = ptr::from_ref(inner).cast::<()>() as usize;
    let mut order = Order::Never;
    let result = narf_lib::sync::without_interrupts(|| {
        let mut first = Some(outer.lock());
        let mut second = None;
        let step = || {
            let waits_for = contended_irq_lock(current_cpu());
            if waits_for == outer_at && first.is_some() {
                second = inner.try_lock();
                first = None;
            } else if waits_for == inner_at && second.is_some() {
                // Another CPU may have it for a moment. The path, which waits
                // on this CPU, would have it for good.
                let free = (0..1_000_000).any(|_| {
                    core::hint::spin_loop();
                    outer.try_lock().is_some()
                });
                order = if free { Order::Apart } else { Order::Nested };
                second = None;
            }
        };
        on_lock_wait(step, path)
    });
    (result, order)
}
