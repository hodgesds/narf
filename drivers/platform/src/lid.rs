// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Lid Switch driver — clean-room.
//!
//! Spec: ACPI 6.5 §9.4.1 (Control-Method Lid Device, `_HID = "PNP0C0D"`).
//!   <https://uefi.org/specs/ACPI/>
//!
//! The lid is a binary "open/closed" switch. Its state is queried via
//! the device's `_LID` method (returns 0 for closed, 1 for open).
//! Lid transitions are reported as Notify(0x80) events delivered
//! through the platform's SCI/GPE path; this driver subscribes to the
//! [`PlatformEvent::EcQuery`] feed so the EC's `_Qxx` handler — which
//! the firmware writes to call `Notify(\_SB.LID, 0x80)` — wakes our
//! state cache and fires user-installed subscribers.
//!
//! Today the namespace's `Notify(...)` opcode is parsed but not yet
//! evaluated, so we close the loop by **re-evaluating `_LID`** on
//! every EC query and emitting [`LidEvent`]s when the cached value
//! changes. Once `Notify` lands, lid devices register a per-target
//! callback directly.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_aml::eval::evaluate_method;
use narf_aml::find_all_devices_by_hid;
use narf_aml::sync::register_notify_handler;
use narf_lib::sync::SharedRegistryLock;

use crate::ec::{subscribe_platform_event, PlatformEvent};

/// Lid state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LidState {
    Closed,
    Open,
    /// `_LID` is missing or returned a non-{0,1} value.
    Unknown,
}

/// Lid transition event.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LidEvent {
    Opened,
    Closed,
}

/// Bookkeeping for one lid device. Most laptops ship exactly one;
/// convertibles can ship two.
#[derive(Debug)]
pub struct LidDevice {
    pub path: String,
    /// 0 = unknown, 1 = closed, 2 = open. We use a u8 so the field
    /// is `Sync` without an extra mutex.
    state: AtomicU8,
}

impl LidDevice {
    fn new(path: String) -> Self {
        Self {
            path,
            state: AtomicU8::new(0),
        }
    }

    pub fn state(&self) -> LidState {
        match self.state.load(Ordering::Acquire) {
            1 => LidState::Closed,
            2 => LidState::Open,
            _ => LidState::Unknown,
        }
    }

    /// Re-evaluate `_LID`. Returns the new state and a `LidEvent`
    /// when the value changed.
    pub fn refresh(&self) -> (LidState, Option<LidEvent>) {
        let path = alloc::format!("{}._LID", self.path);
        let raw = match evaluate_method(&path, &[]) {
            Ok(v) => v.as_integer(),
            Err(_) => return (LidState::Unknown, None),
        };
        let new = match raw {
            0 => LidState::Closed,
            1 => LidState::Open,
            _ => LidState::Unknown,
        };
        let new_code = match new {
            LidState::Closed => 1,
            LidState::Open => 2,
            LidState::Unknown => 0,
        };
        let prev_code = self.state.swap(new_code, Ordering::AcqRel);
        let event = if prev_code != new_code {
            match new {
                LidState::Open => Some(LidEvent::Opened),
                LidState::Closed => Some(LidEvent::Closed),
                LidState::Unknown => None,
            }
        } else {
            None
        };
        (new, event)
    }
}

type LidSubscriber = Box<dyn Fn(LidEvent) + Send + Sync + 'static>;

static LIDS: SharedRegistryLock<Vec<Arc<LidDevice>>> = SharedRegistryLock::new(Vec::new());
static SUBSCRIBERS: SharedRegistryLock<Vec<LidSubscriber>> = SharedRegistryLock::new(Vec::new());
static SUBSCRIBED_TO_EC: AtomicBool = AtomicBool::new(false);

/// All discovered lid devices.
pub fn lids() -> Vec<Arc<LidDevice>> {
    LIDS.lock().clone()
}

/// Install a subscriber for lid open/close transitions.
pub fn subscribe<F: Fn(LidEvent) + Send + Sync + 'static>(cb: F) {
    SUBSCRIBERS.lock().push(Box::new(cb));
}

fn notify(event: LidEvent) {
    // Opening the lid is the wake event — latch it for a parked
    // s2idle CPU before fanning out. A close is deliberately not
    // latched: it is the event that *requests* suspend (via the
    // power service's lid policy), not a reason to end a park.
    if let LidEvent::Opened = event {
        narf_power::s2idle::note_wake_event(narf_power::s2idle::WakeSource::Lid);
    }
    let subs = SUBSCRIBERS.lock();
    for s in subs.iter() {
        s(event);
    }
}

fn refresh_all() {
    let lids = LIDS.lock().clone();
    for lid in lids {
        let (_, event) = lid.refresh();
        if let Some(e) = event {
            notify(e);
        }
    }
}

fn lid_notify(target: &str, value: u64) {
    // ACPI 6.5 §9.4.1: Notify(<lid>, 0x80) = state changed. Re-read
    // the specific lid's _LID rather than refreshing all — the
    // target tells us which device to query.
    if value != 0x80 {
        return;
    }
    let lids = LIDS.lock().clone();
    for lid in lids {
        if lid.path == target {
            let (_, event) = lid.refresh();
            if let Some(e) = event {
                notify(e);
            }
            return;
        }
    }
    // Path mismatch (rare — namespace canonicalisation drift). Fall
    // back to refreshing every registered lid.
    refresh_all();
}

/// Walk the AML namespace, register every PNP0C0D as a lid device,
/// subscribe to the EC platform event feed. Convertible laptops
/// list two lid devices (one per panel); we register all of them
/// so subscribers are notified on either transition.
pub fn init() {
    let mut count = 0u32;
    for dev in find_all_devices_by_hid("PNP0C0D") {
        let lid = Arc::new(LidDevice::new(dev.path.to_string()));
        // Prime the cache with the boot-time state.
        let _ = lid.refresh();
        register_notify_handler(&dev.path, lid_notify);
        LIDS.lock().push(lid);
        count += 1;
    }

    if count == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-lid: no PNP0C0D device discovered"
        );
        return;
    }

    let _ = writeln!(
        narf_console::Writer,
        "  acpi-lid: {} device(s) registered",
        count
    );

    if !SUBSCRIBED_TO_EC.swap(true, Ordering::AcqRel) {
        subscribe_platform_event(|event| {
            // Any EC query may have triggered Notify(LID, 0x80); the
            // cheapest correct response without a full Notify
            // evaluator is to re-read `_LID` on every EC event.
            // Power/sleep buttons don't touch lid state, so we ignore
            // them.
            if let PlatformEvent::EcQuery(_) = event {
                refresh_all();
            }
        });
    }
}

/// Test helper: drain registry + subscribers.
#[doc(hidden)]
pub fn __test_reset() {
    LIDS.lock().clear();
    SUBSCRIBERS.lock().clear();
    SUBSCRIBED_TO_EC.store(false, Ordering::Release);
}
