// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Power / Sleep button drivers — clean-room.
//!
//! Two delivery paths per ACPI 6.5 §4.8.3.1 (Fixed Hardware) and
//! §9.5 (Control-Method Power/Sleep Buttons):
//!   <https://uefi.org/specs/ACPI/>
//!
//! - **Fixed hardware** — PWRBTN_STS / SLPBTN_STS bits in the PM1
//!   status register fire on press; the SCI dispatcher in `ec.rs`
//!   forwards them as [`PlatformEvent::PowerButton`] /
//!   [`PlatformEvent::SleepButton`]. Wake handling for these buttons
//!   is mandatory on every ACPI-compliant platform.
//! - **Control-Method** — `PNP0C0C` (power) and `PNP0C0E` (sleep)
//!   AML devices. The firmware fires `Notify(<dev>, 0x80)` from a
//!   `_Qxx` or GPE method on a press, and `Notify(<dev>, 0x02)` when
//!   the button woke the system.
//!
//! Every one of these is a wakeup event, and while the buttons are
//! suspended nothing else ([`crate::button_pm`], `acpi_button_notify`).
//!
//! Subscribers can register either coarse (`subscribe_any`) for "any
//! button press, regardless of source" or per-event (`subscribe_power`,
//! `subscribe_sleep`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_aml::acpi_scan::{ACPI_BUTTON_HID_POWERF, ACPI_BUTTON_HID_SLEEPF};
use narf_aml::find_all_devices_by_hid;
use narf_aml::sync::register_notify_handler;
use narf_lib::sync::IrqSafeSpinLock;

use crate::button_pm;
use crate::ec::{subscribe_platform_event, PlatformEvent};

/// Which button the press came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Button {
    Power,
    Sleep,
}

type Subscriber = Box<dyn Fn(Button) + Send + Sync + 'static>;

static POWER_SUBS: IrqSafeSpinLock<Vec<Subscriber>> = IrqSafeSpinLock::new(Vec::new());
static SLEEP_SUBS: IrqSafeSpinLock<Vec<Subscriber>> = IrqSafeSpinLock::new(Vec::new());
static ANY_SUBS: IrqSafeSpinLock<Vec<Subscriber>> = IrqSafeSpinLock::new(Vec::new());

static POWER_PRESSES: AtomicU64 = AtomicU64::new(0);
static SLEEP_PRESSES: AtomicU64 = AtomicU64::new(0);
static SUBSCRIBED_TO_EC: AtomicBool = AtomicBool::new(false);

/// Install a callback for power-button presses.
pub fn subscribe_power<F: Fn(Button) + Send + Sync + 'static>(cb: F) {
    POWER_SUBS.lock().push(Box::new(cb));
}

/// Install a callback for sleep-button presses.
pub fn subscribe_sleep<F: Fn(Button) + Send + Sync + 'static>(cb: F) {
    SLEEP_SUBS.lock().push(Box::new(cb));
}

/// Install a callback that fires for either button.
pub fn subscribe_any<F: Fn(Button) + Send + Sync + 'static>(cb: F) {
    ANY_SUBS.lock().push(Box::new(cb));
}

/// Total power-button presses observed since boot.
pub fn power_press_count() -> u64 {
    POWER_PRESSES.load(Ordering::Acquire)
}

/// Total sleep-button presses observed since boot.
pub fn sleep_press_count() -> u64 {
    SLEEP_PRESSES.load(Ordering::Acquire)
}

fn dispatch(button: Button) {
    match button {
        Button::Power => POWER_PRESSES.fetch_add(1, Ordering::Release),
        Button::Sleep => SLEEP_PRESSES.fetch_add(1, Ordering::Release),
    };
    let any = ANY_SUBS.lock();
    for s in any.iter() {
        s(button);
    }
    let specific = match button {
        Button::Power => POWER_SUBS.lock(),
        Button::Sleep => SLEEP_SUBS.lock(),
    };
    for s in specific.iter() {
        s(button);
    }
}

/// Notify(<button>, 0x80) = press. ACPI 6.5 §9.5.
const NOTIFY_BUTTON_PRESSED: u64 = 0x80;

/// `acpi_button_notify` for a control-method button.
pub(crate) fn button_notify(button: Button, target: &str, value: u64) {
    if !matches!(value, NOTIFY_BUTTON_PRESSED | button_pm::NOTIFY_WAKE) {
        return;
    }
    button_pm::wakeup_event(target);
    if value == NOTIFY_BUTTON_PRESSED && !narf_aml::buttons::suspended() {
        dispatch(button);
    }
}

fn power_notify(target: &str, value: u64) {
    button_notify(Button::Power, target, value);
}

fn sleep_notify(target: &str, value: u64) {
    button_notify(Button::Sleep, target, value);
}

/// `acpi_button_notify` for the fixed button with the id `hid`.
fn fixed_button_event(button: Button, hid: &str) {
    button_pm::fixed_wakeup_event(hid);
    if !narf_aml::buttons::suspended() {
        dispatch(button);
    }
}

/// Discover Control-Method button devices and subscribe to the EC
/// platform-event feed for fixed-hardware button bits.
pub fn init() {
    let mut found = 0u32;
    for dev in find_all_devices_by_hid("PNP0C0C") {
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-buttons: power-button {} registered",
            dev.path
        );
        register_notify_handler(&dev.path, power_notify);
        found += 1;
    }
    for dev in find_all_devices_by_hid("PNP0C0E") {
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-buttons: sleep-button {} registered",
            dev.path
        );
        register_notify_handler(&dev.path, sleep_notify);
        found += 1;
    }
    if found == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-buttons: no control-method buttons found; relying on fixed-hardware bits"
        );
    }

    if !SUBSCRIBED_TO_EC.swap(true, Ordering::AcqRel) {
        subscribe_platform_event(|event| match event {
            PlatformEvent::PowerButton => fixed_button_event(Button::Power, ACPI_BUTTON_HID_POWERF),
            PlatformEvent::SleepButton => fixed_button_event(Button::Sleep, ACPI_BUTTON_HID_SLEEPF),
            _ => {}
        });
    }
}

/// Test-only entrypoint used by smokes and the SCI dispatcher to
/// inject a synthetic press into the subscriber chain. Kept public
/// (rather than `pub(crate)`) so kernel tests in `tests.rs` can drive
/// it from outside the module without an extra hidden surface.
#[doc(hidden)]
pub fn __test_inject(button: Button) {
    dispatch(button);
}

/// Test helper: drain registries.
#[doc(hidden)]
pub fn __test_reset() {
    POWER_SUBS.lock().clear();
    SLEEP_SUBS.lock().clear();
    ANY_SUBS.lock().clear();
    POWER_PRESSES.store(0, Ordering::Release);
    SLEEP_PRESSES.store(0, Ordering::Release);
    SUBSCRIBED_TO_EC.store(false, Ordering::Release);
}
