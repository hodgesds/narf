// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Syscore suspend/resume phase (Linux `drivers/base/syscore.c`,
//! `register_syscore_ops` / `syscore_suspend` / `syscore_resume`,
//! #4086 slice 2).
//!
//! Syscore ops are the platform/system devices that must suspend
//! after every regular device and resume before any of them:
//! interrupt controllers, timekeeping, IOMMU. Both suspend cores
//! (S3 and s2idle) run [`syscore_suspend`] after the platform
//! prepare and before the platform-off step, and
//! [`syscore_resume`] on every exit from that point, before the
//! device resume fan-out. That phase is what makes the
//! `pm_test` `core` level real (Linux tests it after
//! `syscore_suspend()`); `processors` still waits on a
//! nonboot-CPU disable phase.
//!
//! Order is Linux's: suspend in registration order, resume in
//! reverse. A failing suspend callback resumes the ops already
//! suspended (reverse order) and reports the failure, so the
//! caller unwinds devices with syscore back up.
//!
//! Registrants today: the IRQ wake window
//! (`narf_interrupts::wake::set_suspend_window`, Linux
//! `suspend_device_irqs` shape), and perf on the boot CPU
//! (`narf_lib::perf::cpu_down`), registered from
//! [`register_builtin_ops`]. Timekeeping and the IRQ mask
//! snapshot stay hand-sequenced inside the platform steps for
//! the reasons recorded there (AML may sleep and needs the
//! clock; the s2idle latch clear must sit immediately before
//! the park) — migrating them is the remainder, not a silent
//! omission.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// One syscore registrant (Linux `struct syscore_ops`).
#[derive(Copy, Clone, Debug)]
pub struct SyscoreOps {
    pub name: &'static str,
    /// Suspend; `Err(errno)` aborts the transition.
    pub suspend: fn() -> Result<(), i32>,
    /// Resume; cannot fail (Linux syscore resume is void).
    pub resume: fn(),
}

/// Bounded registry: syscore is a handful of platform devices,
/// never a per-device list.
const MAX_SYSCORE_OPS: usize = 32;

static OPS: IrqSafeSpinLock<TcbVec<SyscoreOps>> = IrqSafeSpinLock::new(TcbVec::new());
static SUSPENDED: AtomicBool = AtomicBool::new(false);

/// Register syscore ops (Linux `register_syscore_ops`).
/// Re-registering the same name replaces the entry in place,
/// so initcall re-runs under the test harness stay idempotent.
/// Returns false when the registry is full.
pub fn register_syscore_ops(ops: SyscoreOps) -> bool {
    let mut registry = OPS.lock();
    if let Some(slot) = registry.iter_mut().find(|o| o.name == ops.name) {
        *slot = ops;
        return true;
    }
    if registry.len() >= MAX_SYSCORE_OPS {
        return false;
    }
    registry.push(ops);
    true
}

/// Number of registered syscore ops.
pub fn syscore_ops_count() -> usize {
    OPS.lock().len()
}

/// Whether the syscore phase is currently suspended.
pub fn syscore_suspended() -> bool {
    SUSPENDED.load(Ordering::Acquire)
}

/// `syscore_suspend`: run every suspend callback in
/// registration order. On failure, resume the ops already
/// suspended in reverse order and return the failing op's
/// name and errno. A second call while suspended is an error,
/// never a double suspend.
pub fn syscore_suspend() -> Result<(), (&'static str, i32)> {
    if SUSPENDED.swap(true, Ordering::AcqRel) {
        return Err(("syscore", -16)); // -EBUSY
    }
    let ops: Vec<SyscoreOps> = OPS.lock().iter().copied().collect();
    for (i, op) in ops.iter().enumerate() {
        if let Err(errno) = (op.suspend)() {
            for done in ops[..i].iter().rev() {
                (done.resume)();
            }
            SUSPENDED.store(false, Ordering::Release);
            return Err((op.name, errno));
        }
    }
    Ok(())
}

/// `syscore_resume`: resume in reverse registration order.
/// No-op when not suspended, so unwind paths may call it
/// unconditionally.
pub fn syscore_resume() {
    if !SUSPENDED.swap(false, Ordering::AcqRel) {
        return;
    }
    let ops: Vec<SyscoreOps> = OPS.lock().iter().copied().collect();
    for op in ops.iter().rev() {
        (op.resume)();
    }
}

fn irq_wake_window_suspend() -> Result<(), i32> {
    narf_interrupts::wake::set_suspend_window(true);
    Ok(())
}

fn irq_wake_window_resume() {
    narf_interrupts::wake::set_suspend_window(false);
}

/// The boot CPU leaves its perf counters, which a sleep state may clear, while
/// it can still fold them. Its events only wait: nothing unplugs it.
fn perf_suspend() -> Result<(), i32> {
    narf_lib::perf::cpu_down(narf_lib::percpu::current_cpu(), false);
    Ok(())
}

fn perf_resume() {
    narf_lib::perf::cpu_up(narf_lib::percpu::current_cpu());
}

/// Register the built-in syscore ops. Called from the power
/// initcalls; idempotent by name.
pub fn register_builtin_ops() {
    let _ = register_syscore_ops(SyscoreOps {
        name: "irq-wake-window",
        suspend: irq_wake_window_suspend,
        resume: irq_wake_window_resume,
    });
    let _ = register_syscore_ops(SyscoreOps {
        name: "perf",
        suspend: perf_suspend,
        resume: perf_resume,
    });
}

/// Test seam: drop every registrant and the suspended flag.
#[doc(hidden)]
pub fn __reset_for_test() {
    OPS.lock().clear();
    SUSPENDED.store(false, Ordering::Release);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;
    use narf_kernel_test::{kernel_test_in, TestResult};

    static LOG: AtomicU32 = AtomicU32::new(0);
    fn mark(bit: u32) {
        LOG.fetch_or(bit, Ordering::AcqRel);
    }
    fn suspend_a() -> Result<(), i32> {
        mark(1);
        Ok(())
    }
    fn resume_a() {
        mark(2);
    }
    fn suspend_b() -> Result<(), i32> {
        mark(4);
        Err(-5)
    }
    fn resume_b() {
        mark(8);
    }

    fn smoke_syscore_order_and_rollback() -> TestResult {
        __reset_for_test();
        LOG.store(0, Ordering::Release);
        register_syscore_ops(SyscoreOps {
            name: "a",
            suspend: suspend_a,
            resume: resume_a,
        });
        register_syscore_ops(SyscoreOps {
            name: "b",
            suspend: suspend_b,
            resume: resume_b,
        });
        // b fails: a must be resumed (rollback), b never resumed,
        // and the phase reads not-suspended afterwards.
        if syscore_suspend() != Err(("b", -5)) {
            return TestResult::Fail("syscore failure not reported");
        }
        if LOG.load(Ordering::Acquire) != 1 | 4 | 2 {
            return TestResult::Fail("syscore rollback order wrong");
        }
        if syscore_suspended() {
            return TestResult::Fail("syscore left suspended after failure");
        }
        // Replace b with a succeeding op (same name, in place):
        // full suspend, double-suspend refused, resume once.
        register_syscore_ops(SyscoreOps {
            name: "b",
            suspend: suspend_a,
            resume: resume_b,
        });
        if syscore_ops_count() != 2 || syscore_suspend().is_err() {
            return TestResult::Fail("syscore suspend failed");
        }
        if syscore_suspend().is_ok() {
            return TestResult::Fail("double syscore suspend admitted");
        }
        syscore_resume();
        syscore_resume();
        if syscore_suspended() {
            return TestResult::Fail("syscore resume did not clear");
        }
        __reset_for_test();
        register_builtin_ops();
        TestResult::Pass
    }
    kernel_test_in!("power/syscore", smoke_syscore_order_and_rollback);
}
