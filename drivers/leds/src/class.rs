// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LED class registry — `LedDevice` trait + global name-keyed registry.
//!
//! Every LED that the kernel manages registers here. Consumers (sysfs
//! adapters, power-management code, trigger engine) look up devices by
//! name or iterate the full list.
//!
//! References (GPL-2.0-or-later):
//! - `drivers/leds/led-class.c` — `led_classdev_register`,
//!   `led_classdev_unregister`, `led_update_brightness`.
//! - `include/linux/leds.h` — `struct led_classdev` field layout.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::triggers::Trigger;

// ── LedDevice trait ────────────────────────────────────────────────

/// Single LED managed by the LED class.
///
/// Implementations are `Send + Sync` so the global registry can hold
/// them behind `Arc<dyn LedDevice>` from any context.
///
/// Design matches Linux's `led_classdev` ops surface
/// (`include/linux/leds.h:led_classdev`):
/// - `brightness_set` → `set_brightness`
/// - `brightness_get` → `brightness`
/// - `max_brightness` → `max_brightness`
pub trait LedDevice: Send + Sync + core::fmt::Debug {
    /// Short name used as the sysfs directory entry under
    /// `/sys/class/leds/<name>/`, e.g. `"input0::capslock"`,
    /// `"platform::power"`.
    fn name(&self) -> &str;

    /// Maximum brightness level. Hardware-specific; 1 for simple
    /// on/off GPIO LEDs, 255 for typical PWM LEDs.
    fn max_brightness(&self) -> u32;

    /// Current brightness. Returns 0 on any hardware-read failure.
    fn brightness(&self) -> u32;

    /// Drive the LED to `level`. Implementations clamp to
    /// `[0, max_brightness()]` before touching hardware.
    fn set_brightness(&self, level: u32);

    /// Blink in hardware, `on_ms` on and `off_ms` off in turn, or at a rate
    /// of the device's choice if both are 0. Whether it does; if not, the
    /// timer trigger turns the LED on and off itself. Linux
    /// `led_classdev::blink_set` (`drivers/leds/led-core.c:led_blink_setup`).
    fn blink_set(&self, _on_ms: u32, _off_ms: u32) -> bool {
        false
    }

    /// Active trigger that drives this LED. `Trigger::None` means
    /// userspace / driver controls brightness directly.
    fn current_trigger(&self) -> Trigger;

    /// Install a new trigger. The trigger engine picks this up on
    /// its next 100 ms tick.
    fn set_trigger(&self, trigger: Trigger);
}

// ── Global registry ────────────────────────────────────────────────

static LEDS: SharedRegistryLock<Vec<Arc<dyn LedDevice>>> = SharedRegistryLock::new(Vec::new());

/// Count of currently registered LED devices. Useful for diagnostics
/// that must not contend with the LEDS lock.
pub static REGISTERED_COUNT: AtomicU32 = AtomicU32::new(0);

/// An LED under another name than its driver asked for, because that one was
/// taken.
#[derive(Debug)]
struct Renamed {
    name: String,
    dev: Arc<dyn LedDevice>,
}

impl LedDevice for Renamed {
    fn name(&self) -> &str {
        &self.name
    }
    fn max_brightness(&self) -> u32 {
        self.dev.max_brightness()
    }
    fn brightness(&self) -> u32 {
        self.dev.brightness()
    }
    fn set_brightness(&self, level: u32) {
        self.dev.set_brightness(level);
    }
    fn blink_set(&self, on_ms: u32, off_ms: u32) -> bool {
        self.dev.blink_set(on_ms, off_ms)
    }
    fn current_trigger(&self) -> Trigger {
        self.dev.current_trigger()
    }
    fn set_trigger(&self, trigger: Trigger) {
        self.dev.set_trigger(trigger);
    }
}

/// `led_classdev_next_name`: `None` if `asked` is free, else the first free one
/// of `<asked>_1`, `<asked>_2` and so on.
fn next_name(asked: &str) -> Option<String> {
    let leds = led_devices();
    let taken = |name: &str| leds.iter().any(|d| d.name() == name);
    if !taken(asked) {
        return None;
    }
    let mut i = 1u32;
    loop {
        let name = alloc::format!("{asked}_{i}");
        if !taken(&name) {
            return Some(name);
        }
        i += 1;
    }
}

/// Register an LED device and return it as the class has it.
///
/// Names are unique. If an LED of this name is there already, the new one gets
/// the next free name of `<name>_1`, `<name>_2` and so on, and the first one
/// stays as it is (`led_classdev_register_ext`, `led_classdev_next_name`,
/// `drivers/leds/led-class.c`). So [`LedDevice::name`] of what this returns,
/// and not of `dev`, is the name for [`unregister_led`] and
/// [`crate::set_led_default_trigger`].
///
/// Publication is dynamic (#956): the sysfs directory is
/// reconciled after every registration, so a device registered
/// from a probe, after all Stage::Device initcalls have run, is
/// published immediately.
///
/// sysfs, the trigger engine and other drivers call through it, each in its
/// own domain: `dev` is shared memory (`narf_lib::sync::shared_arc`), its
/// strings included.
pub fn register_led(dev: Arc<dyn LedDevice>) -> Arc<dyn LedDevice> {
    narf_memory::debug_assert_shared(&*dev);
    let asked = narf_lib::sync::with_shared_alloc(|| String::from(dev.name()));
    register_as(&asked, |renamed| {
        let class: Arc<dyn LedDevice> = match renamed {
            None => dev.clone(),
            Some(name) => Arc::new(Renamed {
                name,
                dev: dev.clone(),
            }),
        };
        (class.clone(), class)
    })
}

/// Register the LED that `make` builds, which calls itself `asked` or, if that
/// name is taken, what `make` is told. `make` runs again if another LED takes
/// the name in the meantime. Returns what comes with the LED that is in.
pub(crate) fn register_as<T>(
    asked: &str,
    mut make: impl FnMut(Option<String>) -> (Arc<dyn LedDevice>, T),
) -> T {
    let _shared = SharedAllocScope::enter();
    let (dev, made) = loop {
        let (dev, made) = make(next_name(asked));
        let mut leds = LEDS.lock();
        if !leds.iter().any(|d| d.name() == dev.name()) {
            leds.push(dev.clone());
            REGISTERED_COUNT.store(leds.len() as u32, Ordering::Release);
            break (dev, made);
        }
    };
    if dev.name() != asked {
        narf_console::klog!(
            "leds: LED {} renamed to {} due to name collision",
            asked,
            dev.name()
        );
    }
    crate::sysfs_bridge::sync_publication();
    // A default trigger recorded before this LED existed (or a
    // trigger that loaded after the default was recorded) applies
    // now that the LED is registered.
    crate::triggers::apply_pending_default(dev.name());
    made
}

/// Unregister the device that the class has as `name`. No-op if not present.
///
/// Publication follows the registry (#956): the sysfs directory
/// is removed with the device.
pub fn unregister_led(name: &str) {
    {
        let mut g = LEDS.lock();
        g.retain(|d| d.name() != name);
        REGISTERED_COUNT.store(g.len() as u32, Ordering::Release);
    }
    crate::multicolor::forget(name);
    // By name, and first: if another LED has taken the name since, the
    // directory that is there is still this one's.
    crate::sysfs_bridge::unpublish(name);
    crate::sysfs_bridge::sync_publication();
}

/// Return a snapshot of all registered devices. Allocates.
pub fn led_devices() -> Vec<Arc<dyn LedDevice>> {
    LEDS.lock().clone()
}

/// Lookup a device by name.
pub fn lookup_led_by_name(name: &str) -> Option<Arc<dyn LedDevice>> {
    LEDS.lock().iter().find(|d| d.name() == name).cloned()
}

/// Test-only: drain the registry.
#[doc(hidden)]
pub fn __reset_for_test() {
    LEDS.lock().clear();
    REGISTERED_COUNT.store(0, Ordering::Release);
    // Reconcile publication so a reset removes every published
    // directory (mirrors the backlight crate's reset path).
    crate::sysfs_bridge::sync_publication();
}

// ── SimpleLed — software-only LED ─────────────────────────────────

use alloc::string::String;

/// Simple LED device backed by an atomic brightness value and IRQ-safe trigger state
/// (no hardware GPIO/PWM).
///
/// Used for standard laptop indicator LEDs (CapsLock, NumLock,
/// ScrollLock, power) that are driven by the HID / input layer.
/// Hardware-backed LEDs use [`crate::leds_gpio::LedGpio`] or
/// [`crate::leds_pwm::LedPwm`] instead.
///
/// This matches the `SimpleLed` provided in Linux's generic LED
/// helpers — an in-kernel software LED class object.
#[derive(Debug)]
pub struct SimpleLed {
    /// sysfs name.
    pub name: String,
    max: u32,
    brightness: AtomicU32,
    trigger: IrqSafeSpinLock<Trigger>,
}

impl SimpleLed {
    /// Create a simple on/off LED (max_brightness = 1).
    pub fn onoff(name: &str) -> Self {
        Self {
            name: alloc::string::String::from(name),
            max: 1,
            brightness: AtomicU32::new(0),
            trigger: IrqSafeSpinLock::new(Trigger::None),
        }
    }

    /// Create a brightness-capable LED (max_brightness = 255).
    pub fn brightness_led(name: &str) -> Self {
        Self {
            name: alloc::string::String::from(name),
            max: 255,
            brightness: AtomicU32::new(0),
            trigger: IrqSafeSpinLock::new(Trigger::None),
        }
    }
}

impl LedDevice for SimpleLed {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_brightness(&self) -> u32 {
        self.max
    }

    fn brightness(&self) -> u32 {
        self.brightness.load(Ordering::Acquire)
    }

    fn set_brightness(&self, level: u32) {
        self.brightness
            .store(level.min(self.max), Ordering::Release);
    }

    fn current_trigger(&self) -> crate::triggers::Trigger {
        self.trigger.lock().clone()
    }

    fn set_trigger(&self, trigger: crate::triggers::Trigger) {
        *self.trigger.lock() = trigger;
    }
}
