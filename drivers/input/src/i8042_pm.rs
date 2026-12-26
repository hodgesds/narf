// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PS/2 ports as wakeup devices: Linux `drivers/input/serio/i8042.c`
//! (`i8042_start`, `i8042_pm_suspend`, `i8042_pm_resume`) and the wakeup events
//! of `atkbd_receive_byte` and `psmouse_receive_byte`.
//!
//! `serio0` is the keyboard port and `serio1` the AUX port. Both can wake the
//! system, by their interrupt line. Where the default suspend is
//! suspend-to-idle the keyboard may do so from the start, as firmware lets it
//! for suspend-to-RAM; the mouse waits for `power/wakeup`.
//!
//! In suspend-to-idle the channel of a port that may wake the system stays on,
//! for how else would a key arrive. A byte that comes while the ports are
//! suspended is a wakeup event and nothing more, as the drivers behind the
//! ports are not listening (`atkbd_cleanup`, `psmouse_cleanup`). So the key
//! that wakes the machine types nothing. While the resume talks to the devices
//! it reads the answers itself, and the interrupt handlers leave the port
//! alone.

use core::sync::atomic::{AtomicU8, Ordering};

use narf_bus::wakeup::{self, WakeupDevice};

/// One port (`struct i8042_port`).
#[derive(Debug)]
pub(crate) struct Port {
    name: &'static str,
    description: &'static str,
    /// The routed interrupt vector, 0 for none.
    vector: &'static AtomicU8,
    /// The vector armed for the suspend in progress, 0 for none. It pairs the
    /// disarm with the arm, whatever `power/wakeup` says by then.
    armed: AtomicU8,
}

pub(crate) static KBD: Port = Port::new(
    "serio0",
    "i8042 KBD port",
    &narf_input::I8042_KBD_IRQ_VECTOR,
);
pub(crate) static AUX: Port = Port::new(
    "serio1",
    "i8042 AUX port",
    &narf_input::I8042_MOUSE_IRQ_VECTOR,
);

impl Port {
    pub(crate) const fn new(
        name: &'static str,
        description: &'static str,
        vector: &'static AtomicU8,
    ) -> Self {
        Self {
            name,
            description,
            vector,
            armed: AtomicU8::new(0),
        }
    }

    pub(crate) fn device(&self) -> WakeupDevice {
        WakeupDevice::Platform(self.name)
    }

    /// `i8042_start`'s `device_set_wakeup_capable`, and with `enable` its
    /// `device_set_wakeup_enable`.
    pub(crate) fn start(&self, enable: bool) {
        narf_filesystem::sysfs::add_serio_port(self.name, self.description);
        let device = wakeup::platform_device_set_wakeup_capable(self.name);
        if enable {
            let _ = wakeup::wakeup_store(device, b"enabled");
        }
    }

    /// `enable_irq_wake` of a port that may wake the system. Best effort: a
    /// line that cannot be armed does not fail the suspend.
    pub(crate) fn arm_wake(&self) {
        let vector = self.vector.load(Ordering::Acquire);
        if vector == 0 || self.wake_armed() || !wakeup::device_may_wakeup(self.device()) {
            return;
        }
        if narf_interrupts::wake::enable_irq_wake(vector).is_ok() {
            self.armed.store(vector, Ordering::Release);
        }
    }

    /// Whether the port wakes the system in the suspend in progress.
    pub(crate) fn wake_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire) != 0
    }

    /// `disable_irq_wake` of what [`Self::arm_wake`] armed.
    pub(crate) fn disarm_wake(&self) {
        let vector = self.armed.swap(0, Ordering::AcqRel);
        if vector != 0 {
            let _ = narf_interrupts::wake::disable_irq_wake(vector);
        }
    }

    /// `pm_wakeup_event(&serio->dev, 0)`, for every byte the port brings.
    pub(crate) fn wakeup_event(&self) {
        wakeup::pm_wakeup_event(self.device(), 0);
    }
}

/// `i8042_start`'s default for the keyboard: `pm_suspend_default_s2idle()`.
pub(crate) fn keyboard_wakes_by_default() -> bool {
    narf_power::mem_sleep::current() == narf_power::mem_sleep::MemSleep::S2idle
}

/// Bytes go to the drivers.
const ACTIVE: u8 = 0;
/// Bytes are wakeup events and are dropped.
const SUSPENDED: u8 = 1;
/// The resume reads the port by itself.
const RESUMING: u8 = 2;
static STATE: AtomicU8 = AtomicU8::new(ACTIVE);

pub(crate) fn set_suspended() {
    STATE.store(SUSPENDED, Ordering::Release);
}

pub(crate) fn set_resuming() {
    STATE.store(RESUMING, Ordering::Release);
}

pub(crate) fn set_active() {
    STATE.store(ACTIVE, Ordering::Release);
}

/// The start of both interrupt handlers, with [`crate::i8042::PORT_LOCK`] held:
/// whether the ports are suspended, so that there is nothing for the caller.
pub(crate) fn interrupt_locked() -> bool {
    match STATE.load(Ordering::Acquire) {
        ACTIVE => return false,
        SUSPENDED => drop_bytes_locked(),
        _ => {}
    }
    true
}

/// `i8042_handle_data` for suspended ports: every byte the controller holds is
/// a wakeup event. The lock is held.
pub(crate) fn drop_bytes_locked() {
    // An `E0` key is two bytes; the bound is for a port that never runs dry.
    for _ in 0..16 {
        let Some((status, _byte)) = crate::i8042::read_byte_locked() else {
            return;
        };
        port_of(status).wakeup_event();
    }
}

/// The port that the byte under this controller status came from.
fn port_of(status: u8) -> &'static Port {
    if status & crate::i8042::STATUS_AUX_DATA != 0 {
        &AUX
    } else {
        &KBD
    }
}

#[cfg(feature = "kernel-test")]
#[path = "i8042_pm_tests.rs"]
mod tests;
