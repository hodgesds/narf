// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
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

fn smoke_irq_wake_latches_only_inside_suspend_window() -> TestResult {
    if enable_irq_wake(VECTOR).is_err() {
        return TestResult::Fail("arm failed");
    }
    // Ordinary runtime delivery is not a system wakeup.
    set_suspend_window(false);
    note_delivery(VECTOR);
    let outside = wakeup_pending();
    set_suspend_window(true);
    // An unarmed vector inside the window is not a wakeup either.
    note_delivery(VECTOR.wrapping_add(1));
    let unarmed = wakeup_pending();
    note_delivery(VECTOR);
    let latched = wakeup_pending() && last_wakeup() == Some(VECTOR);
    set_suspend_window(false);
    // Resuming consumes the latch but keeps the reason.
    let consumed = !wakeup_pending() && last_wakeup() == Some(VECTOR);
    // Opening a new window clears the stale reason.
    set_suspend_window(true);
    let cleared = !wakeup_pending() && last_wakeup().is_none();
    set_suspend_window(false);
    let _ = disable_irq_wake(VECTOR);
    if outside || unarmed {
        return TestResult::Fail("delivery outside the armed window latched a wakeup");
    }
    if !latched {
        return TestResult::Fail("armed delivery inside the window did not latch");
    }
    if !consumed {
        return TestResult::Fail("resume did not consume the latch or lost the reason");
    }
    if !cleared {
        return TestResult::Fail("a new suspend window kept the stale wakeup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/wake",
    smoke_irq_wake_latches_only_inside_suspend_window
);
