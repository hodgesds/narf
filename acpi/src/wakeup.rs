// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Checks of drivers whose device interrupts through the line of the SCI.
//! Linux `drivers/acpi/wakeup.c` (`acpi_register_wakeup_handler`,
//! `acpi_check_wakeup_handlers`), v7.4.

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// Whether the device of a driver caused a wakeup.
pub trait WakeupHandler: Sync {
    /// Called in the suspend-to-idle loop after the SCI has fired, with
    /// interrupts enabled. No interrupt handler has seen the event yet.
    fn wakeup(&self) -> bool;
}

static HANDLERS: IrqSafeSpinLock<TcbVec<&'static dyn WakeupHandler>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// `acpi_register_wakeup_handler`. A device whose interrupt `wake_irq` is not
/// the SCI needs no check, and its handler is not kept.
pub fn acpi_register_wakeup_handler(wake_irq: u8, handler: &'static dyn WakeupHandler) {
    if crate::sci_vector() == Some(wake_irq) {
        HANDLERS.lock().push(handler);
    }
}

/// `acpi_check_wakeup_handlers`: whether a device that shares the SCI's line
/// wakes the machine.
pub fn acpi_check_wakeup_handlers() -> bool {
    let mut index = 0;
    loop {
        // A handler takes locks of its driver, so it runs without this one.
        let next = HANDLERS.lock().get(index).copied();
        match next {
            Some(handler) if handler.wakeup() => return true,
            Some(_) => index += 1,
            None => return false,
        }
    }
}
