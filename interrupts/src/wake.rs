// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System-wake arming for interrupt lines: Linux `enable_irq_wake` /
//! `disable_irq_wake` (`kernel/irq/manage.c::irq_set_irq_wake`), what an armed
//! line does while the system sleeps (`kernel/irq/pm.c`), and the interrupt that
//! ended a sleep (`drivers/base/power/wakeup.c::pm_system_irq_wakeup`,
//! `pm_wakeup_irq`, `pm_wakeup_clear`).
//!
//! Both in-tree controllers are `IRQCHIP_SKIP_SET_WAKE` in Linux (x86
//! `io_apic.c` `ioapic_chip`/`ioapic_ir_chip`, `irq-gic-v3.c` `gic_chip`):
//! arming programs nothing in the controller and only records a per-line
//! wake depth. What makes an armed line a wake source is the system-PM
//! owner: while it holds the suspend window open ([`set_suspend_window`],
//! Linux `suspend_device_irqs`/`resume_device_irqs`) it leaves every
//! [`armed_vectors`] entry unmasked.
//!
//! The first delivery of an armed line inside the window runs no handler: the
//! drivers are suspended. It masks the line at its source and wakes the system
//! (`irq_pm_handle_wakeup`, through [`set_wakeup_hook`]). The line stays off
//! until the window closes, or until [`rearm_wake_irq`] when the owner found
//! that it was no reason to wake up. Then a level line still asserted is
//! delivered again by itself, and an edge, which is gone, is sent once more
//! (`check_irq_resend`). Outside the window a delivery is an ordinary
//! interrupt.
//!
//! Whether the platform then actually resumes from a given sleep state is
//! not decided here: an s2idle park keeps the CPU powered so the armed
//! vector itself ends the park (`narf-power` `s2idle`), while ACPI S3 wake
//! is firmware-owned (GPE/PME routing, `narf-power` `pci_wake`). An
//! aarch64 platform has no s2idle park yet.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeError {
    /// The interrupt controller cannot route a wake (no in-tree backend).
    Unsupported,
    /// Not an interrupt (Linux `irq_set_irq_wake`'s `-EINVAL` for an IRQ
    /// without a descriptor): on x86_64, a CPU exception vector (below 32).
    InvalidVector,
    /// Wake depth would overflow.
    Overflow,
    /// `disable_irq_wake` without a matching enable (Linux: "Unbalanced
    /// IRQ %d wake disable").
    Unbalanced,
}

const NO_DEPTH: AtomicU8 = AtomicU8::new(0);
static DEPTH: [AtomicU8; 256] = [NO_DEPTH; 256];
static WINDOW: AtomicBool = AtomicBool::new(false);
/// `IRQS_SUSPENDED | IRQS_PENDING` of an armed line that fired in the window.
static SUSPENDED: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];
/// `wakeup_irq[2]`: the interrupt that woke the system, and one more.
static WAKEUP_IRQ: IrqSafeSpinLock<[Option<u8>; 2]> = IrqSafeSpinLock::new([None; 2]);
/// The `fn()` of [`set_wakeup_hook`], or 0.
static WAKEUP_HOOK: AtomicUsize = AtomicUsize::new(0);

fn controller_supported() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
}

/// Whether `vector` names an interrupt, the `irq_desc` that Linux
/// `irq_set_irq_wake` looks up (`-EINVAL` without one). On x86_64 the
/// vector is the IDT slot, and 0-31 are CPU exceptions, never interrupts.
/// On aarch64 every slot is a logical IRQ: an ITS LPI is
/// `LPI_BASE + slot` and an SPI dispatches on its INTID's low byte, so
/// `vector::alloc` hands out 0-31 as well.
const fn is_interrupt(vector: u8) -> bool {
    !cfg!(target_arch = "x86_64") || vector >= 32
}

/// Linux `enable_irq_wake`: count one more wake user of `vector`.
pub fn enable_irq_wake(vector: u8) -> Result<(), WakeError> {
    if !is_interrupt(vector) {
        return Err(WakeError::InvalidVector);
    }
    if !controller_supported() {
        return Err(WakeError::Unsupported);
    }
    DEPTH[usize::from(vector)]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |depth| {
            depth.checked_add(1)
        })
        .map(|_| ())
        .map_err(|_| WakeError::Overflow)
}

/// Linux `disable_irq_wake`: drop one wake user of `vector`.
pub fn disable_irq_wake(vector: u8) -> Result<(), WakeError> {
    if !is_interrupt(vector) {
        return Err(WakeError::InvalidVector);
    }
    DEPTH[usize::from(vector)]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |depth| {
            depth.checked_sub(1)
        })
        .map(|_| ())
        .map_err(|_| WakeError::Unbalanced)
}

/// Whether `vector` has at least one wake user.
pub fn wake_armed(vector: u8) -> bool {
    DEPTH[usize::from(vector)].load(Ordering::Acquire) != 0
}

/// Every wake-armed vector, for the system-PM owner's suspend mask
/// allowlist. Scans the whole slot space: on aarch64 slots 0-31 are
/// interrupts like any other (see [`is_interrupt`]), and on x86_64
/// they can never be armed, so no exception vector can appear here.
pub fn armed_vectors() -> alloc::vec::Vec<u8> {
    (0u8..=255).filter(|&vector| wake_armed(vector)).collect()
}

/// `suspend_device_irqs` (`open`) and `resume_device_irqs`, for the armed
/// lines; the system-PM owner masks the others itself. Closing turns on every
/// line that fired inside the window, so its handlers run now.
pub fn set_suspend_window(open: bool) {
    WINDOW.store(open, Ordering::Release);
    if !open {
        for vector in 0u8..=255 {
            resume_line(vector);
        }
    }
}

/// `irqd_is_wakeup_armed`: the line would wake the system now. False for one
/// that already did and was not rearmed.
pub fn is_wakeup_armed(vector: u8) -> bool {
    WINDOW.load(Ordering::Acquire)
        && wake_armed(vector)
        && !SUSPENDED[usize::from(vector)].load(Ordering::Acquire)
}

/// `irq_pm_handle_wakeup`, for the hard-IRQ dispatch of `vector`: whether this
/// is an armed line inside the window, whose handlers must not run. Allocates
/// nothing.
pub(crate) fn handle_wakeup(vector: u8) -> bool {
    if !WINDOW.load(Ordering::Acquire) || !wake_armed(vector) {
        return false;
    }
    if !SUSPENDED[usize::from(vector)].swap(true, Ordering::AcqRel) {
        crate::dispatch::mask_source(vector, true);
        pm_system_irq_wakeup(vector);
    }
    true
}

/// `rearm_wake_irq`: `vector` woke the system for nothing, so let it do that
/// again.
pub fn rearm_wake_irq(vector: u8) {
    if wake_armed(vector) {
        resume_line(vector);
    }
}

/// `__enable_irq` of a line that [`handle_wakeup`] turned off.
fn resume_line(vector: u8) {
    if SUSPENDED[usize::from(vector)].swap(false, Ordering::AcqRel) {
        crate::dispatch::mask_source(vector, false);
        crate::dispatch::resend_edge(vector);
    }
}

/// What wakes the system for an armed line (`pm_system_wakeup`). It runs in
/// interrupt context.
pub fn set_wakeup_hook(wake: fn()) {
    WAKEUP_HOOK.store(wake as usize, Ordering::Release);
}

/// `pm_system_irq_wakeup`: record the interrupt and wake the system. Linux
/// keeps two and wakes for no third, which finds the system awake.
fn pm_system_irq_wakeup(vector: u8) {
    let recorded = match WAKEUP_IRQ.lock().iter_mut().find(|irq| irq.is_none()) {
        Some(free) => {
            *free = Some(vector);
            true
        }
        None => false,
    };
    let hook = WAKEUP_HOOK.load(Ordering::Acquire);
    if recorded && hook != 0 {
        // SAFETY: only `set_wakeup_hook` stores here, and it stores a `fn()`.
        let wake: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        wake();
    }
}

/// The interrupt part of `pm_wakeup_clear(irq)`: forget `vector` if it was the
/// first one recorded, or, with `None`, both.
pub fn pm_wakeup_clear(vector: Option<u8>) {
    let mut irqs = WAKEUP_IRQ.lock();
    irqs[0] = if vector.is_some() && irqs[0] == vector {
        irqs[1]
    } else {
        None
    };
    irqs[1] = None;
}

/// `pm_wakeup_irq`: the vector of the last wakeup, if an interrupt was it.
pub fn last_wakeup() -> Option<u8> {
    WAKEUP_IRQ.lock()[0]
}

#[doc(hidden)]
pub fn __reset_for_test() {
    for depth in DEPTH.iter() {
        depth.store(0, Ordering::Release);
    }
    set_suspend_window(false);
    pm_wakeup_clear(None);
}

#[path = "wake_tests.rs"]
mod tests;
