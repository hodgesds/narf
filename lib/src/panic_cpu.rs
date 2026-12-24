// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/panic.c (panic_cpu, panic_try_start,
// panic_on_this_cpu, panic_on_other_cpu, panic_smp_self_stop).

//! Which CPU the kernel panics on.
//!
//! The panic path lives in `console/`. What it runs through on its way (locks,
//! clocks, the allocator) lies below it and asks here: once the other CPUs are
//! stopped, nobody releases a lock or ends an update for the panicking CPU.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::cpumask::{AtomicCpuMask, CpuMask};
use crate::percpu::current_cpu;

/// `panic_cpu`, plus one; 0 while the kernel is not panicking.
static PANIC_CPU: AtomicUsize = AtomicUsize::new(0);

/// The panicking CPU wants the others to stop.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// The CPUs in [`self_stop`].
static SELF_STOPPED: AtomicCpuMask = AtomicCpuMask::new();

/// `fn()` called when the panicking CPU spins on a lock nobody will release;
/// 0 = none.
static LOST_LOCK_HOOK: AtomicUsize = AtomicUsize::new(0);

/// How often the panicking CPU looks at a held lock before it takes the
/// holder for stopped. Every other CPU is stopped by then, so even a short
/// wait is in vain; 2^22 pauses are a few tenths of a second at most.
pub(crate) const LOST_LOCK_SPINS: u32 = 1 << 22;

/// `panic_try_start`: `true` when the panic is this CPU's from now on.
pub fn try_start() -> bool {
    PANIC_CPU
        .compare_exchange(0, current_cpu() + 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// `panic_in_progress`.
#[inline]
pub fn in_progress() -> bool {
    PANIC_CPU.load(Ordering::Acquire) != 0
}

/// `panic_on_this_cpu`. One load while the kernel is not panicking.
#[inline]
pub fn on_this_cpu() -> bool {
    let owner = PANIC_CPU.load(Ordering::Acquire);
    owner != 0 && owner == current_cpu() + 1
}

/// `panic_on_other_cpu`.
#[inline]
pub fn on_other_cpu() -> bool {
    let owner = PANIC_CPU.load(Ordering::Acquire);
    owner != 0 && owner != current_cpu() + 1
}

/// From now on a CPU that spins on a lock with interrupts masked stops there
/// ([`self_stop`]): it cannot take the interrupt that stops the others.
pub fn begin_stop() {
    STOPPING.store(true, Ordering::Release);
}

/// The CPUs that stopped by themselves.
pub fn self_stopped() -> CpuMask {
    SELF_STOPPED.load(Ordering::Acquire)
}

/// `panic_smp_self_stop`: park this CPU for good, interrupts masked. What it
/// holds stays held, as when the panic's interrupt stops it.
#[cold]
pub fn self_stop() -> ! {
    SELF_STOPPED.set(current_cpu(), Ordering::AcqRel);
    loop {
        park_masked();
    }
}

/// Stop here if another CPU's panic wants it. Called from every spin that may
/// run with interrupts masked.
#[inline]
pub(crate) fn poll_stop() {
    if STOPPING.load(Ordering::Acquire) && on_other_cpu() {
        self_stop();
    }
}

/// Install what the panicking CPU does about a lock that nobody will release.
/// It goes on spinning if the hook returns.
pub fn set_lost_lock_hook(hook: fn()) {
    LOST_LOCK_HOOK.store(hook as usize, Ordering::Release);
}

/// A lock was found held `spins` times in a row.
#[inline]
pub(crate) fn check_lost_lock(spins: u32) {
    if spins >= LOST_LOCK_SPINS && on_this_cpu() {
        lost_lock();
    }
}

#[cold]
fn lost_lock() {
    let hook = LOST_LOCK_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_lost_lock_hook` and the test below store here,
        // each a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
}

#[cfg(all(not(test), target_os = "none", target_arch = "x86_64"))]
fn park_masked() {
    // SAFETY: masks and halts this CPU, which is stopped for good.
    unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
}

#[cfg(all(not(test), target_os = "none", target_arch = "aarch64"))]
fn park_masked() {
    // SAFETY: masks and halts this CPU, which is stopped for good.
    unsafe { core::arch::asm!("msr DAIFSet, #0xf", "wfi", options(nomem, nostack)) };
}

#[cfg(any(
    test,
    not(target_os = "none"),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn park_masked() {
    core::hint::spin_loop();
}

/// Test-only: pretend that `cpu` panics, or that nobody does any more. No CPU
/// stops for it, since [`begin_stop`] is not called.
#[doc(hidden)]
pub fn __test_set_panic_cpu(cpu: Option<usize>) {
    PANIC_CPU.store(cpu.map_or(0, |cpu| cpu + 1), Ordering::Release);
}

mod tests {
    use super::*;
    use crate::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Whose panic it is, seen from the panicking CPU and from another one.
    fn smoke_panic_cpu_owner() -> TestResult {
        crate::sync::without_interrupts(|| {
            let me = current_cpu();
            if in_progress() || on_this_cpu() || on_other_cpu() {
                return TestResult::Fail("a panic is in progress");
            }
            __test_set_panic_cpu(Some(me));
            let mine = in_progress() && on_this_cpu() && !on_other_cpu() && !try_start();
            // No CPU has this id.
            __test_set_panic_cpu(Some(crate::percpu::MAX_CPUS));
            let other = in_progress() && !on_this_cpu() && on_other_cpu() && !try_start();
            __test_set_panic_cpu(None);
            if !mine || !other {
                return TestResult::Fail("the panicking CPU was mistaken for another");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("lib/panic_cpu", smoke_panic_cpu_owner);

    static LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    /// Address of the `Option` that holds the guard of [`LOCK`].
    static HELD: AtomicUsize = AtomicUsize::new(0);

    fn release_held() {
        let held = HELD.swap(0, Ordering::AcqRel) as *mut Option<IrqSafeSpinLockGuard<'static, ()>>;
        // SAFETY: null, or the test's own `Option`, alive while the test waits
        // for the lock, on this CPU, with no reference to it in use.
        if let Some(held) = unsafe { held.as_mut() } {
            *held = None;
        }
    }

    /// The panicking CPU does not wait for good for a lock whose holder has
    /// stopped. Here the hook releases it, or the test would hang.
    fn smoke_panic_cpu_lost_lock() -> TestResult {
        crate::sync::without_interrupts(|| {
            let mut guard = Some(LOCK.lock());
            HELD.store(&raw mut guard as usize, Ordering::Release);
            let before = LOST_LOCK_HOOK.swap(release_held as fn() as usize, Ordering::AcqRel);
            __test_set_panic_cpu(Some(current_cpu()));
            drop(LOCK.lock());
            __test_set_panic_cpu(None);
            LOST_LOCK_HOOK.store(before, Ordering::Release);
            if HELD.load(Ordering::Acquire) != 0 {
                return TestResult::Fail("the lock was free, or the hook was not called");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("lib/panic_cpu", smoke_panic_cpu_lost_lock);
}
