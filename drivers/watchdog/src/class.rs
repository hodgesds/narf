// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Watchdog device class: trait + global registry.
//!
//! Mirrors the Linux watchdog class registry shape
//! (`drivers/watchdog/watchdog_dev.c`): devices register once under
//! a unique name and the subsystem dispatches operations through
//! the trait. A second registration under the same name replaces the
//! first, matching the backlight registry's idempotency assumption.
//! Every registered device is published to userspace by [`crate::dev`].

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Debug;

use crate::dev;

/// Errors a watchdog operation can return.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WatchdogError {
    /// The requested timeout is outside the device's tick range
    /// (below the minimum tick, above the maximum tick, or outside
    /// the WDDT count bounds when those bound the range).
    InvalidTimeout,
    /// The hardware or firmware keeps an expired timer from
    /// resetting the machine.
    NoReset,
    /// No watchdog device is registered under the requested name.
    NotPresent,
    /// Timeout programming needs a source-clock rate the driver
    /// has not been given (GS201 until #5677 supplies one); the
    /// request is refused rather than programmed against a
    /// guessed rate.
    ClockRateUnknown,
}

/// Live status snapshot of a watchdog device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchdogStatus {
    /// True when the timer is running (halt bit clear).
    pub armed: bool,
    /// True when the first-timeout (TIMEOUT) status bit is latched.
    pub timed_out: bool,
    /// True when the second-timeout (SECOND_TO_STS) status bit is
    /// latched: the timer expired twice without a reload in between.
    pub second_timeout: bool,
    /// Approximate seconds left on the current countdown
    /// (current count x 0.6s, truncated). Zero when disarmed.
    pub timeleft_secs: u32,
    /// True when this driver cannot control the platform's
    /// NO_REBOOT bit (see the iTCO module docs): expiry then
    /// follows firmware's reboot policy rather than the driver's.
    pub no_reboot_control: bool,
}

/// What a device is and what it can count: `struct watchdog_info` and the
/// limits of `struct watchdog_device`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchdogInfo {
    /// What `WDIOC_GETSUPPORT` calls the device; at most 32 bytes reach
    /// userspace.
    pub identity: &'static str,
    /// Shortest and longest timeout in seconds; a longest of 0 is unknown.
    pub min_timeout: u32,
    pub max_timeout: u32,
    /// The timeout in force until userspace sets one.
    pub timeout: u32,
    /// `WDIOF_*` reasons the machine last reset.
    pub bootstatus: u32,
    /// `status().timeleft_secs` is measured.
    pub timeleft: bool,
}

impl WatchdogInfo {
    /// `identity` with a 30 s default timeout and no other claims.
    pub const fn new(identity: &'static str) -> Self {
        Self {
            identity,
            min_timeout: 1,
            max_timeout: 0,
            timeout: 30,
            bootstatus: 0,
            timeleft: false,
        }
    }
}

/// Trait implemented by every watchdog device that registers with
/// the subsystem.
///
/// Implementations must be `Send + Sync` so the static registry can
/// hold them behind an `Arc`.
pub trait WatchdogDevice: Send + Sync + Debug {
    /// The driver's own name for the device, e.g. `"iTCO_wdt"`: the key of
    /// the registry, not the name of the node.
    fn name(&self) -> &str;

    /// Arm (or re-arm) the watchdog with a `secs` timeout. The
    /// timer starts counting down immediately; it must be petted
    /// before expiry or the platform takes its expiry action.
    fn set_timeout(&self, secs: u32) -> Result<(), WatchdogError>;

    /// Reload the timer to its programmed timeout ("pet" / keepalive).
    /// Harmless when disarmed.
    fn pet(&self);

    /// Halt the timer. The device stays registered; a later
    /// `set_timeout` re-arms it.
    fn stop(&self);

    /// Current status snapshot.
    fn status(&self) -> WatchdogStatus;

    /// Identity and limits, read once at registration.
    fn info(&self) -> WatchdogInfo {
        WatchdogInfo::new("Watchdog")
    }

    /// `nowayout` is set and the timer runs: refuse to stop it in hardware
    /// too, where the device can.
    fn lock(&self) {}

    /// Program again what a system sleep lost; the timer is re-armed
    /// afterwards if it ran.
    fn resume(&self) {}
}

/// Register a watchdog device and publish `/dev/watchdog<N>`. The name must
/// be unique; duplicate names silently replace the previous entry. `dev` is
/// shared memory (`narf_lib::sync::shared_arc`).
pub fn register_watchdog(dev: Arc<dyn WatchdogDevice>) {
    dev::register(dev);
}

/// Unregister a watchdog device by name (`watchdog_unregister_device`):
/// its timer is stopped if it runs, and open files fail from here on.
pub fn unregister_watchdog(name: &str) {
    dev::unregister(name);
}

/// Return a snapshot of all registered watchdog devices.
pub fn watchdog_devices() -> Vec<Arc<dyn WatchdogDevice>> {
    dev::nodes().iter().map(|n| n.device()).collect()
}

/// Find a device by name.
pub fn watchdog_device(name: &str) -> Option<Arc<dyn WatchdogDevice>> {
    watchdog_devices().into_iter().find(|d| d.name() == name)
}
