// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use core::sync::atomic::AtomicU32;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A dispatch vector no in-tree owner arms during kernel tests.
const VECTOR: u8 = 0xe7;

fn smoke_irq_wake_depth_is_balanced() -> TestResult {
    // x86_64: vector 31 is a CPU exception, not an interrupt.
    #[cfg(target_arch = "x86_64")]
    if enable_irq_wake(31) != Err(WakeError::InvalidVector) {
        return TestResult::Fail("an exception vector was armed for wake");
    }
    // aarch64: slot 31 is an interrupt like any other (an ITS LPI,
    // `LPI_BASE + 31`, or an SPI whose INTID's low byte is 31), and
    // `vector::alloc` hands it out; `irq_set_irq_wake` accepts any IRQ
    // with a descriptor.
    #[cfg(target_arch = "aarch64")]
    {
        let armed = enable_irq_wake(31).is_ok() && wake_armed(31) && armed_vectors().contains(&31);
        if disable_irq_wake(31).is_err() || !armed {
            return TestResult::Fail("a low aarch64 IRQ slot could not be armed for wake");
        }
    }
    if disable_irq_wake(VECTOR) != Err(WakeError::Unbalanced) || wake_armed(VECTOR) {
        return TestResult::Fail("unbalanced disable was accepted");
    }
    if enable_irq_wake(VECTOR).is_err() || enable_irq_wake(VECTOR).is_err() {
        return TestResult::Fail("wake arming refused on a SKIP_SET_WAKE controller");
    }
    if !armed_vectors().contains(&VECTOR) {
        return TestResult::Fail("armed vector missing from the suspend allowlist");
    }
    // Depth 2: one disable keeps the line armed (Linux wake_depth).
    if disable_irq_wake(VECTOR).is_err() || !wake_armed(VECTOR) {
        return TestResult::Fail("nested wake users were not counted");
    }
    if disable_irq_wake(VECTOR).is_err() || wake_armed(VECTOR) {
        return TestResult::Fail("last wake user did not disarm");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/wake", smoke_irq_wake_depth_is_balanced);

static HANDLED: AtomicU32 = AtomicU32::new(0);
static WOKEN: AtomicU32 = AtomicU32::new(0);

/// An armed line inside the suspend window wakes the system once and keeps its
/// handlers for the resume; rearming makes it wake again, and an unarmed line
/// or one outside the window is an ordinary interrupt.
fn smoke_irq_wake_ends_the_sleep_before_the_handlers() -> TestResult {
    fn count_wake() {
        WOKEN.fetch_add(1, Ordering::SeqCst);
    }
    fn handler(_: u64) -> crate::IrqStatus {
        HANDLED.fetch_add(1, Ordering::SeqCst);
        crate::IrqStatus::Handled
    }
    let counts = || (WOKEN.load(Ordering::SeqCst), HANDLED.load(Ordering::SeqCst));
    HANDLED.store(0, Ordering::SeqCst);
    WOKEN.store(0, Ordering::SeqCst);
    let hook = WAKEUP_HOOK.swap(0, Ordering::AcqRel);
    set_wakeup_hook(count_wake);
    pm_wakeup_clear(None);
    crate::install_handler_named(VECTOR, "wake-test", 0, handler);
    let armed = enable_irq_wake(VECTOR).is_ok();

    crate::on_irq(VECTOR);
    let outside = counts();
    set_suspend_window(true);
    let ready = is_wakeup_armed(VECTOR);
    crate::on_irq(VECTOR);
    let woken = (counts(), last_wakeup(), is_wakeup_armed(VECTOR));
    // The line is off: what still arrives is part of the same event.
    crate::on_irq(VECTOR);
    let again = counts();
    // The owner found no reason to wake up. Without the handler the rearmed
    // line has no edge to send once more, and none reaches later tests.
    crate::remove_handler(VECTOR, "wake-test", 0);
    pm_wakeup_clear(Some(VECTOR));
    rearm_wake_irq(VECTOR);
    let rearmed = last_wakeup().is_none() && is_wakeup_armed(VECTOR);
    crate::on_irq(VECTOR);
    let second = (counts(), last_wakeup());
    set_suspend_window(false);
    let kept = last_wakeup() == Some(VECTOR) && !is_wakeup_armed(VECTOR);

    let _ = disable_irq_wake(VECTOR);
    pm_wakeup_clear(None);
    WAKEUP_HOOK.store(hook, Ordering::Release);
    if !armed || !ready || outside != (0, 1) {
        return TestResult::Fail("an interrupt outside the window is an ordinary one");
    }
    if woken != ((1, 1), Some(VECTOR), false) || again != (1, 1) {
        return TestResult::Fail("an armed line must wake once and leave its handlers alone");
    }
    if !rearmed || second != ((2, 1), Some(VECTOR)) {
        return TestResult::Fail("a rearmed line must wake the system again");
    }
    if !kept {
        return TestResult::Fail("the resume lost the interrupt that woke the system");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/wake",
    smoke_irq_wake_ends_the_sleep_before_the_handlers
);

/// `pm_system_irq_wakeup` keeps two interrupts, and clearing the first one
/// moves the second up (`pm_wakeup_clear`).
fn smoke_irq_wake_remembers_two_interrupts() -> TestResult {
    let hook = WAKEUP_HOOK.swap(0, Ordering::AcqRel);
    pm_wakeup_clear(None);
    pm_system_irq_wakeup(VECTOR);
    pm_system_irq_wakeup(VECTOR + 1);
    pm_system_irq_wakeup(VECTOR + 2);
    let first = last_wakeup();
    pm_wakeup_clear(first);
    let second = last_wakeup();
    pm_wakeup_clear(second);
    let none = last_wakeup();
    WAKEUP_HOOK.store(hook, Ordering::Release);
    if (first, second, none) != (Some(VECTOR), Some(VECTOR + 1), None) {
        return TestResult::Fail("wakeup interrupts not kept as pm_wakeup_irq does");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/wake", smoke_irq_wake_remembers_two_interrupts);
