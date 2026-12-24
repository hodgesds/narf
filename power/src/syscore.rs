// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Syscore suspend/resume phase (Linux `drivers/base/syscore.c`,
//! `register_syscore_ops` / `syscore_suspend` / `syscore_resume`,
//! #4086 slice 2).
//!
//! Syscore ops are the platform/system devices that must suspend
//! after every regular device and resume before any of them:
//! interrupt controllers, timekeeping, IOMMU. The S3 suspend core
//! runs [`syscore_suspend`] after the platform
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
//! Registrants today: the device interrupts
//! (`narf_interrupts::wake::suspend_device_irqs`), registered from
//! [`register_builtin_ops`]. LINUX-GAP: Linux turns them off earlier, before
//! the devices' noirq suspend, as suspend-to-idle does here. Timekeeping and
//! the IRQ mask
//! snapshot stay hand-sequenced inside the platform steps for
//! the reasons recorded there (AML may sleep and needs the
//! clock) — migrating them is the remainder, not a silent
//! omission. Suspend-to-idle has no syscore phase, as in Linux.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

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

static OPS: IrqSafeSpinLock<Vec<SyscoreOps>> = IrqSafeSpinLock::new(Vec::new());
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
    let ops: Vec<SyscoreOps> = OPS.lock().clone();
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
    let ops: Vec<SyscoreOps> = OPS.lock().clone();
    for op in ops.iter().rev() {
        (op.resume)();
    }
}

/// The ACPI interrupt stays an ordinary one up to the sleep: an event that it
/// brings before that must still end the suspend.
fn keep_sci(on: bool) {
    #[cfg(target_arch = "x86_64")]
    if let Some(sci) = narf_acpi::sci_vector() {
        narf_interrupts::wake::set_no_suspend(sci, on);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = on;
}

fn device_irqs_suspend() -> Result<(), i32> {
    keep_sci(true);
    narf_interrupts::wake::suspend_device_irqs();
    Ok(())
}

fn device_irqs_resume() {
    narf_interrupts::wake::resume_device_irqs();
    keep_sci(false);
}

/// Register the built-in syscore ops. Called from the power
/// initcalls; idempotent by name.
pub fn register_builtin_ops() {
    let _ = register_syscore_ops(SyscoreOps {
        name: "device-irqs",
        suspend: device_irqs_suspend,
        resume: device_irqs_resume,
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
