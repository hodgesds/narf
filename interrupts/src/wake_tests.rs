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

/// While the devices are suspended an armed line wakes the system once and keeps
/// its handlers for the resume; rearming makes it wake again. Otherwise it is an
/// ordinary interrupt.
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
    suspend_device_irqs();
    let ready = is_wakeup_armed(VECTOR);
    crate::on_irq(VECTOR);
    let woken = (counts(), last_wakeup(), is_wakeup_armed(VECTOR));
    // The line is off: what still arrives is part of the same event.
    crate::on_irq(VECTOR);
    let again = counts();
    // The owner found no reason to wake up. The edge that is sent once more
    // waits until this CPU takes interrupts, and is part of the second event.
    crate::remove_handler(VECTOR, "wake-test", 0);
    pm_wakeup_clear(Some(VECTOR));
    let (rearmed, second) = narf_lib::sync::without_interrupts(|| {
        rearm_wake_irq(VECTOR);
        let rearmed = last_wakeup().is_none() && is_wakeup_armed(VECTOR);
        crate::on_irq(VECTOR);
        (rearmed, (counts(), last_wakeup()))
    });
    resume_device_irqs();
    let kept = last_wakeup() == Some(VECTOR) && !is_wakeup_armed(VECTOR);
    take_pending();

    let _ = disable_irq_wake(VECTOR);
    pm_wakeup_clear(None);
    WAKEUP_HOOK.store(hook, Ordering::Release);
    if !armed || !ready || outside != (0, 1) {
        return TestResult::Fail("an interrupt of an awake system is an ordinary one");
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

static MASKED: AtomicU32 = AtomicU32::new(0);
static UNMASKED: AtomicU32 = AtomicU32::new(0);

/// A line whose device is suspended keeps its handlers back and is masked at
/// the source on each delivery, also when something else turned it on again.
/// The resume unmasks it once and delivers what came. A soft mask of its driver
/// does not keep an armed line from waking the system.
fn smoke_irq_suspended_line_is_replayed() -> TestResult {
    fn handler(_: u64) -> crate::IrqStatus {
        HANDLED.fetch_add(1, Ordering::SeqCst);
        crate::IrqStatus::Handled
    }
    fn mask(_: u64, masked: bool) {
        let count = if masked { &MASKED } else { &UNMASKED };
        count.fetch_add(1, Ordering::SeqCst);
    }
    let masks = || {
        (
            MASKED.load(Ordering::SeqCst),
            UNMASKED.load(Ordering::SeqCst),
        )
    };
    for count in [&HANDLED, &MASKED, &UNMASKED] {
        count.store(0, Ordering::SeqCst);
    }
    let hook = WAKEUP_HOOK.swap(0, Ordering::AcqRel);
    pm_wakeup_clear(None);
    crate::install_handler_named(VECTOR, "wake-test", 0, handler);
    crate::dispatch::set_hw_mask(
        VECTOR,
        crate::dispatch::HwMask {
            kind: "wake-test",
            mask,
            cookie: 0,
        },
    );

    // Nothing came: the line was never masked.
    suspend_device_irqs();
    resume_device_irqs();
    let quiet = masks();
    suspend_device_irqs();
    crate::on_irq(VECTOR);
    crate::on_irq(VECTOR);
    let held = (masks(), HANDLED.load(Ordering::SeqCst), last_wakeup());
    let (at_resume, sent) = narf_lib::sync::without_interrupts(|| {
        resume_device_irqs();
        (HANDLED.load(Ordering::SeqCst), pending_here(VECTOR))
    });
    let resumed = masks();
    // The interrupt sent above comes as soon as this CPU takes interrupts.
    take_pending();
    let replayed = HANDLED.load(Ordering::SeqCst);

    // A driver that has its line disabled still wakes the system by it. Nobody
    // handles or awaits it at the resume, but it is counted then.
    let armed = enable_irq_wake(VECTOR).is_ok();
    crate::remove_handler(VECTOR, "wake-test", 0);
    crate::disable_irq(VECTOR);
    suspend_device_irqs();
    crate::on_irq(VECTOR);
    let woke = last_wakeup();
    crate::enable_irq(VECTOR);
    let before = crate::fire_count(VECTOR);
    resume_device_irqs();
    take_pending();
    let counted = crate::fire_count(VECTOR) - before;
    let _ = disable_irq_wake(VECTOR);

    // A timer's line runs on.
    crate::install_handler_named(VECTOR, "wake-test", 0, handler);
    HANDLED.store(0, Ordering::SeqCst);
    set_no_suspend(VECTOR, true);
    suspend_device_irqs();
    crate::on_irq(VECTOR);
    resume_device_irqs();
    set_no_suspend(VECTOR, false);
    let timer = HANDLED.load(Ordering::SeqCst);

    crate::remove_handler(VECTOR, "wake-test", 0);
    crate::dispatch::clear_hw_mask(VECTOR);
    pm_wakeup_clear(None);
    WAKEUP_HOOK.store(hook, Ordering::Release);
    if quiet != (0, 0) {
        return TestResult::Fail("a line without an interrupt was masked or unmasked");
    }
    if held != ((2, 0), 0, None) {
        return TestResult::Fail("a suspended line must be masked on each delivery and stay quiet");
    }
    if resumed != (2, 1) || at_resume != 0 {
        return TestResult::Fail("the resume must unmask the line once");
    }
    if cfg!(target_arch = "x86_64") && (!sent || replayed != 1) {
        return TestResult::Fail("an edge that came while its device was suspended was lost");
    }
    if !armed || woke != Some(VECTOR) {
        return TestResult::Fail("a disabled wake line did not wake the system");
    }
    if cfg!(target_arch = "x86_64") && counted != 1 {
        return TestResult::Fail("an edge that nobody waited for yet was not counted");
    }
    if timer != 1 {
        return TestResult::Fail("a line that never suspends lost an interrupt");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/wake", smoke_irq_suspended_line_is_replayed);

/// Let this CPU take the interrupt that was sent for [`VECTOR`], if any, so that
/// none reaches a later test.
fn take_pending() {
    let enabled = narf_arch::interrupts_enabled();
    // SAFETY: task context that holds no lock; the state is put back below.
    unsafe { narf_arch::enable_interrupts() };
    for _ in 0..100_000 {
        if !pending_here(VECTOR) {
            break;
        }
        core::hint::spin_loop();
    }
    if !enabled {
        // SAFETY: the caller's state.
        unsafe { narf_arch::disable_interrupts() };
    }
}

/// Calls to another CPU use an allocated vector, but it is no device line: it
/// is answered during a sleep as well. The next owner of the vector is a device
/// again.
fn smoke_irq_calls_to_cpus_are_never_held_back() -> TestResult {
    fn handler(_: u64) -> crate::IrqStatus {
        HANDLED.fetch_add(1, Ordering::SeqCst);
        crate::IrqStatus::Handled
    }
    let Ok(vector) = crate::vector::alloc_for_cpus() else {
        return TestResult::Fail("no free vector");
    };
    crate::install_handler_named(vector, "wake-test", 0, handler);
    HANDLED.store(0, Ordering::SeqCst);
    suspend_device_irqs();
    crate::on_irq(vector);
    let handled = HANDLED.load(Ordering::SeqCst);
    resume_device_irqs();
    crate::remove_handler(vector, "wake-test", 0);
    let _ = crate::vector::free(vector);
    if handled != 1 {
        return TestResult::Fail("a call to another CPU was held back during a sleep");
    }
    if crate::vector::reserve(vector).is_err() {
        return TestResult::Pass;
    }
    let device = !NO_SUSPEND[usize::from(vector)].load(Ordering::Acquire);
    let _ = crate::vector::free(vector);
    if !device {
        return TestResult::Fail("a device got a vector that never suspends");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/wake",
    smoke_irq_calls_to_cpus_are_never_held_back
);

/// Whether `vector` is pending at this CPU.
fn pending_here(vector: u8) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::x86_64::apic::pending_on_self(vector)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = vector;
        false
    }
}
