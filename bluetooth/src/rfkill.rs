// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-controller rfkill (Linux `net/bluetooth/hci_core.c`): every HCI
//! controller is one `bluetooth` rfkill switch named `hciN`, registered
//! when the controller is published (`hci_register_dev` ->
//! `rfkill_register`) and removed with it (`hci_unregister_dev`).
//!
//! A soft block powers a powered controller off (`hci_rfkill_set_block` ->
//! `hci_dev_do_close`) and makes mgmt `SET_POWERED` / `HCIDEVUP` refuse to
//! power it on (`MGMT_STATUS_RFKILLED`, Linux `HCI_RFKILLED`) until the
//! block is cleared. Clearing the block powers nothing on: as on Linux,
//! that is left to userspace (`bluetoothd` re-powers the adapter).
//!
//! The rfkill core and `/dev/rfkill` live in another subsystem; the kernel
//! links them with [`install`]. Without a backend no controller is
//! registered and nothing is ever blocked.

use alloc::format;
use alloc::vec::Vec;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

/// The rfkill core's registration entry points.
#[derive(Clone, Copy, Debug)]
pub struct Backend {
    /// Register a `bluetooth` radio named `name`; returns its rfkill index.
    pub register: fn(name: &str) -> usize,
    /// The radio is gone (its controller unregistered).
    pub unregister: fn(handle: usize),
}

#[derive(Clone, Copy, Debug)]
struct Radio {
    /// HCI ordinal.
    index: usize,
    /// rfkill index, once registered with the core.
    handle: Option<usize>,
    /// The rfkill core's soft block.
    blocked: bool,
}

static BACKEND: IrqSafeSpinLock<Option<Backend>> = IrqSafeSpinLock::new(None);
static RADIOS: SharedRegistryLock<Vec<Radio>> = SharedRegistryLock::new(Vec::new());

/// Connect to the rfkill core and register every controller published so
/// far.
pub fn install(backend: Backend) {
    *BACKEND.lock() = Some(backend);
    let pending: Vec<usize> = RADIOS
        .lock()
        .iter()
        .filter(|radio| radio.handle.is_none())
        .map(|radio| radio.index)
        .collect();
    for index in pending {
        register_with(backend, index);
    }
}

fn register_with(backend: Backend, index: usize) {
    let handle = (backend.register)(&format!("hci{index}"));
    let stale = {
        let mut radios = RADIOS.lock();
        match radios.iter_mut().find(|radio| radio.index == index) {
            Some(radio) if radio.handle.is_none() => {
                radio.handle = Some(handle);
                false
            }
            // Removed (or registered by a racing caller) meanwhile.
            _ => true,
        }
    };
    if stale {
        (backend.unregister)(handle);
    }
}

/// A controller was published at ordinal `index` (`hci_register_dev`).
/// A new controller starts unblocked.
pub(crate) fn controller_added(index: usize) {
    {
        let mut radios = RADIOS.lock();
        if radios.iter().any(|radio| radio.index == index) {
            return;
        }
        radios.push(Radio {
            index,
            handle: None,
            blocked: false,
        });
    }
    let backend = *BACKEND.lock();
    if let Some(backend) = backend {
        register_with(backend, index);
    }
}

/// The controller at ordinal `index` was unregistered
/// (`hci_unregister_dev` -> `rfkill_unregister`). A later controller on
/// the same ordinal is a new radio.
pub(crate) fn controller_removed(index: usize) {
    let removed = {
        let mut radios = RADIOS.lock();
        let position = radios.iter().position(|radio| radio.index == index);
        position.map(|position| radios.remove(position))
    };
    let backend = *BACKEND.lock();
    if let (
        Some(Radio {
            handle: Some(handle),
            ..
        }),
        Some(backend),
    ) = (removed, backend)
    {
        (backend.unregister)(handle);
    }
}

/// Whether the controller at `index` is soft-blocked (`HCI_RFKILLED`).
pub fn is_blocked(index: usize) -> bool {
    RADIOS
        .lock()
        .iter()
        .any(|radio| radio.index == index && radio.blocked)
}

/// The rfkill core's switch for radio `handle` (`hci_rfkill_set_block`).
/// Blocking powers the controller off; unblocking only lifts the refusal
/// to power on. Returns false for an unknown radio, and for one that a socket
/// has for itself, which goes on as it is.
pub fn set_soft_blocked(handle: usize, blocked: bool) -> bool {
    let index = {
        let mut radios = RADIOS.lock();
        let Some(radio) = radios.iter_mut().find(|radio| radio.handle == Some(handle)) else {
            return false;
        };
        if crate::user_channel::holds(radio.index as u16) {
            return false;
        }
        radio.blocked = blocked;
        radio.index
    };
    if blocked && crate::controller::is_live(index) {
        // Power-off is host-side state with best-effort HCI, so it does
        // not fail; an already unpowered controller is left alone.
        let _ = crate::mgmt::set_powered(index as u16, false);
    }
    true
}

#[doc(hidden)]
/// Test-only: forget every radio (without telling the core), keeping the
/// backend. Fixtures that drain the controller registry call this.
pub fn __test_forget_radios() {
    RADIOS.lock().clear();
}

#[doc(hidden)]
/// Test-only: forget the backend and every radio.
pub fn __test_reset() {
    *BACKEND.lock() = None;
    RADIOS.lock().clear();
}
