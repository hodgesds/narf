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
//! owner: from [`suspend_device_irqs`] to [`resume_device_irqs`] no device
//! line runs a handler, since the drivers are suspended, and a delivery of an
//! armed one wakes the system.
//!
//! A delivery in that time is remembered (`IRQS_PENDING`) and its line masked
//! at the source, so that a level line does not fire over and over. An armed
//! line does so once (`irq_pm_handle_wakeup`, through [`set_wakeup_hook`]) and
//! is an ordinary suspended line from then on, until [`rearm_wake_irq`] when
//! the owner found that it was no reason to wake up. A line that is turned on
//! again after a delivery is unmasked. Then a level line still asserted is
//! delivered again by itself, and an edge, which is gone, is sent once more
//! (`check_irq_resend`): a device that raises no second interrupt before its
//! first is served would otherwise stay silent for good.
//!
//! The interrupts of the CPUs themselves (the local timer, IPIs) are no device
//! lines and always run, as does a line marked with [`set_no_suspend`].
//!
//! Whether the platform then actually resumes from a given sleep state is
//! not decided here: an s2idle park keeps the CPU powered so the armed
//! vector itself ends the park (`narf-power` `s2idle`), while ACPI S3 wake
//! is firmware-owned (GPE/PME routing, `narf-power` `pci_wake`). An
//! aarch64 platform has no s2idle park yet. LINUX-GAP: no edge is sent once
//! more there.

use core::sync::atomic::{fence, AtomicBool, AtomicU8, AtomicUsize, Ordering};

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
/// Whether any [`Line`] differs from an awake system's: between
/// [`suspend_device_irqs`] and [`resume_device_irqs`].
static ASLEEP: AtomicBool = AtomicBool::new(false);
/// `irq_desc::no_suspend_depth`.
static NO_SUSPEND: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];

/// A line's state for a system sleep. Its lock is `desc->lock`: it is held over
/// the state and the mask at the source, so that the two always agree.
struct Line {
    /// `IRQD_WAKEUP_ARMED`: the next delivery wakes the system.
    armed: bool,
    /// `IRQS_SUSPENDED`: the handlers wait for the resume.
    suspended: bool,
    /// `IRQS_PENDING`: it was delivered while suspended, and is masked.
    pending: bool,
}

static LINES: [IrqSafeSpinLock<Line>; 256] = [const {
    IrqSafeSpinLock::new(Line {
        armed: false,
        suspended: false,
        pending: false,
    })
}; 256];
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

/// Every wake-armed vector, for the mask that S3 sets right before its sleep.
/// Scans the whole slot space: on aarch64 slots 0-31 are
/// interrupts like any other (see [`is_interrupt`]), and on x86_64
/// they can never be armed, so no exception vector can appear here.
pub fn armed_vectors() -> alloc::vec::Vec<u8> {
    (0u8..=255).filter(|&vector| wake_armed(vector)).collect()
}

/// `IRQF_NO_SUSPEND`: `vector`'s handlers also run while the devices sleep. For
/// a timer that other code still waits on. A new owner of the vector starts
/// without it.
pub fn set_no_suspend(vector: u8, on: bool) {
    NO_SUSPEND[usize::from(vector)].store(on, Ordering::Release);
}

/// The vectors Linux has an `irq_desc` with actions for.
fn device_lines() -> impl Iterator<Item = u8> {
    (0u8..=255).filter(|&vector| crate::vector::allocatable(vector))
}

/// `suspend_device_irqs`: from here on no device line runs a handler, and an
/// armed one wakes the system. Handlers that run already are done on return.
pub fn suspend_device_irqs() {
    ASLEEP.store(true, Ordering::SeqCst);
    for vector in device_lines() {
        if NO_SUSPEND[usize::from(vector)].load(Ordering::Acquire) {
            continue;
        }
        let mut line = LINES[usize::from(vector)].lock();
        if wake_armed(vector) {
            line.armed = true;
        } else {
            line.suspended = true;
        }
    }
    // Pairs with the count in `dispatch_irq`: a delivery there sees the state
    // above, or is seen here.
    fence(Ordering::SeqCst);
    for vector in device_lines() {
        crate::dispatch::synchronize_irq(vector);
    }
}

/// `resume_device_irqs`: every line is an ordinary one again, and what was
/// delivered meanwhile is delivered now.
pub fn resume_device_irqs() {
    for vector in device_lines() {
        enable_line(vector, false);
    }
    ASLEEP.store(false, Ordering::Release);
}

/// `irqd_is_wakeup_armed`: the line would wake the system now. False for one
/// that already did and was not rearmed.
pub fn is_wakeup_armed(vector: u8) -> bool {
    LINES[usize::from(vector)].lock().armed
}

/// `irq_can_handle_pm`, for the hard-IRQ dispatch of `vector`: whether its
/// handlers have to wait for the resume. An armed line wakes the system.
/// Allocates nothing.
pub(crate) fn hold_back(vector: u8) -> bool {
    if !ASLEEP.load(Ordering::SeqCst) {
        return false;
    }
    let mut line = LINES[usize::from(vector)].lock();
    if !line.armed && !line.suspended {
        return false;
    }
    let wakes = core::mem::take(&mut line.armed);
    line.suspended = true;
    line.pending = true;
    // On every delivery, also if it is masked already (`mask_ack_irq`): were
    // the source turned on by someone else, a level line would never stop.
    crate::dispatch::mask_source(vector, true);
    if wakes {
        // irq_pm_handle_wakeup.
        pm_system_irq_wakeup(vector);
    }
    true
}

/// `rearm_wake_irq`: `vector` woke the system for nothing, so let it do that
/// again.
pub fn rearm_wake_irq(vector: u8) {
    if wake_armed(vector) && LINES[usize::from(vector)].lock().suspended {
        enable_line(vector, true);
    }
}

/// `__enable_irq` of a line that may have been suspended, with its new
/// `IRQD_WAKEUP_ARMED`. One that nothing was delivered on was never masked.
fn enable_line(vector: u8, armed: bool) {
    let pending = {
        let mut line = LINES[usize::from(vector)].lock();
        line.armed = armed;
        line.suspended = false;
        let pending = core::mem::take(&mut line.pending);
        if pending {
            crate::dispatch::mask_source(vector, false);
        }
        pending
    };
    if pending {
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
    resume_device_irqs();
    pm_wakeup_clear(None);
}

#[path = "wake_tests.rs"]
mod tests;
