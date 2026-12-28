// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GPIO controller trait + AMD FCH / Intel PCH GPIO drivers.
//!
//! Layered design:
//! - `GpioController` trait + name-keyed registry of controllers, so
//!   a HID-over-I2C client (or any other driver decoded from
//!   `_CRS::GpioInt`) can locate the parent GPIO block by ACPI path.
//! - `amd_fch` — AMD FCH GPIO controller driver (Zen1-Zen4 laptops).
//!   Per pin: 32-bit register at `pin * 4`; interrupt status /
//!   enable / level / polarity all in that single dword. The whole
//!   block shares one GSI; the ISR scans pin status registers and
//!   dispatches.
//! - `intel_pinctrl` — Intel PCH GPIO for the SoCs Linux has pinctrl
//!   tables for (`intel_pinctrl_tables`, Sunrisepoint through Meteor
//!   Lake): one controller per ACPI device, named by its path, with
//!   pins in the ACPI GPIO number space, so `_AEI`, `GpioInt` and GPIO
//!   OpRegions reach the right pads.
//! - `intel_pch` — the older per-community Intel driver, kept for the
//!   Intel HIDs without a table (registered as `<path>.C<n>`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod acpi_events;
pub mod acpi_opregion;
pub mod amd_fch;
pub mod bcm2835;
pub mod bitbang;
pub mod chardev;
pub mod gpiochip_dev;
pub mod intel_pch;
pub mod intel_pinctrl;
pub mod intel_pinctrl_tables;
pub mod registry;

use alloc::sync::Arc;
use alloc::vec::Vec;

/// Direction of a GPIO pin.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpioDirection {
    Input,
    Output,
}

/// Pull-up / pull-down configuration. Mirrors ACPI `_CRS::GpioInt`'s
/// PinConfiguration byte: 0=default, 1=PullUp, 2=PullDown, 3=PullNone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpioPull {
    Default,
    Up,
    Down,
    None,
}

/// Trigger / polarity for an interrupt-configured pin. Mirrors the
/// `level_triggered` + `polarity` fields decoded out of
/// `ResourceItem::GpioInt`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpioIrqConfig {
    /// `true` = level-triggered, `false` = edge-triggered.
    pub level_triggered: bool,
    /// 0=ActiveHigh, 1=ActiveLow, 2=ActiveBoth.
    pub polarity: u8,
}

/// Synchronous interrupt handler invoked by the ISR when a pin
/// fires. Runs in IRQ context — must be allocator-safe and brief.
pub type GpioIrqHandler = fn(pin: u16);

/// GPIO controller error surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpioError {
    /// Pin index out of range for this controller.
    InvalidPin,
    /// Asked to set an output value on a pin currently configured as
    /// input (or vice-versa).
    WrongDirection,
    /// Interrupt handler slot already in use for this pin.
    AlreadyRegistered,
    /// Hardware register read returned an impossible value.
    BadHardware,
    /// The controller cannot do this at all (e.g. no interrupt
    /// support on the device, direction not programmable).
    Unsupported,
}

/// One GPIO controller. Methods take `&self` because each controller
/// guards its own MMIO / handler table internally with a spinlock —
/// callers don't need a mutable handle.
pub trait GpioController: Send + Sync + core::fmt::Debug {
    /// Identifier — typically the ACPI path (`\_SB.GPIO`).
    fn name(&self) -> &str;

    /// Upper bound on this controller's pin indices. Reserved register slots
    /// within `0..pin_count()` can still return `InvalidPin`.
    fn pin_count(&self) -> u16;

    /// Read the current logical state of `pin` (works in both input
    /// and output configurations — AMD FCH always reflects the pin
    /// value in the status bit).
    fn read_pin(&self, pin: u16) -> Result<bool, GpioError>;

    /// Drive `pin` to `value`. Returns `WrongDirection` if the pin
    /// is currently configured as input.
    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError>;

    /// Programme `pin`'s direction explicitly (Linux
    /// `direction_input` / `direction_output`). Controllers whose
    /// direction is fixed by firmware/ACPI keep the default refusal;
    /// virtio-gpio overrides it with the wire request.
    fn set_direction(&self, _pin: u16, _direction: GpioDirection) -> Result<(), GpioError> {
        Err(GpioError::Unsupported)
    }

    /// Configure `pin` as an interrupt input with the given pull
    /// configuration + trigger / polarity, then install `handler`.
    /// Idempotent in the sense that a duplicate registration with
    /// the same handler succeeds; a different handler returns
    /// `AlreadyRegistered`.
    fn register_irq(
        &self,
        pin: u16,
        pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError>;

    /// Rearm a registered interrupt after its consumer has drained the source.
    /// Level interrupts stay masked after dispatch until this call, preventing
    /// repeated IRQ entry while an async device read is pending. Controllers
    /// that keep delivery enabled need no explicit rearm operation.
    fn rearm_irq(&self, _pin: u16) -> Result<(), GpioError> {
        Ok(())
    }

    /// The interrupt vector this controller's pins deliver on
    /// (`None` when routing failed or the controller never routes
    /// pins through the interrupt controller). One shared vector
    /// per controller — the handler demuxes pins behind it — so it
    /// is the IRQ line Linux arms with `enable_irq_wake` for a
    /// wake-capable GPIO IRQ (`dev_pm_set_wake_irq`, issue #2823).
    /// The default is `None`: controllers that do not route pins
    /// (test fakes) report no wake vector.
    fn irq_vector(&self) -> Option<u8> {
        None
    }

    /// `irq_set_wake`, by `enable_irq_wake` and `disable_irq_wake` of the
    /// pin's interrupt: whether it may end a sleep of the system. It has one
    /// user, which turns it off as often as it turned it on. By default only
    /// the controller's vector is told, as the pins of most controllers have
    /// no wake setting. An error says that the pin cannot wake the system.
    fn set_irq_wake(&self, _pin: u16, on: bool) -> Result<(), GpioError> {
        set_vector_wake(self.irq_vector(), on)
    }

    /// Mask the pin's interrupt + drop its handler. Idempotent.
    fn unregister_irq(&self, pin: u16);
}

/// The interrupt of a pin as the wake IRQ of the device behind it
/// (`narf_bus::wakeup::dev_pm_set_wake_line`).
#[derive(Debug)]
pub struct WakePin {
    controller: Arc<dyn GpioController>,
    pin: u16,
}

impl WakePin {
    pub fn new(controller: Arc<dyn GpioController>, pin: u16) -> Self {
        Self { controller, pin }
    }
}

impl narf_bus::wakeup::WakeLine for WakePin {
    fn set_wake(&self, on: bool) -> bool {
        self.controller.set_irq_wake(self.pin, on).is_ok()
    }
    fn enable(&self) {
        let _ = self.controller.rearm_irq(self.pin);
    }
}

/// `enable_irq_wake` or `disable_irq_wake` for a controller's own interrupt.
pub fn set_vector_wake(vector: Option<u8>, on: bool) -> Result<(), GpioError> {
    use narf_interrupts::wake::{disable_irq_wake, enable_irq_wake};
    let vector = vector.ok_or(GpioError::Unsupported)?;
    let set = if on {
        enable_irq_wake
    } else {
        disable_irq_wake
    };
    set(vector).map_err(|_| GpioError::Unsupported)
}

/// Register all known GPIO controllers. Stage::Device entry — runs
/// once during boot. `NotPresent` on systems without either an AMD
/// FCH or an Intel PCH GPIO block (most QEMU TCG configs); the
/// only consumer of GPIO controllers today is the i2c-hid driver,
/// which handles the absence gracefully via the `_CRS::GpioInt::
/// resource_source` lookup returning `None`.
///
/// The two probes run as separate initcalls so a no-match in one
/// doesn't gate the other — the Stage-1 bring-up target group has
/// both AMD Zen2 / Zen4 laptops (FCH path) and Intel laptops (PCH
/// path). Either initcall registering at least one controller is
/// enough to let i2c-hid-bind resolve `GpioInt::resource_source`.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "amd-fch-gpio", || {
        let n = amd_fch::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // BCM2711/BCM2835 GPIO+pinctrl (#3572): claim the compatible
    // at Subsys; the Device walk binds enabled DT nodes.
    narf_init::register(Stage::Subsys, "bcm2835-gpio-dt", || {
        bcm2835::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "bcm2835-gpio", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Device, "intel-pch-gpio", || {
        let n = intel_pch::probe_all();
        if n == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // GeneralPurposeIo OpRegions (Linux `acpi_gpiochip_request_regions`):
    // installed once the controllers above have registered, so AML that
    // drives a GPIO line from `_PS0` / `_RST` reaches the hardware.
    narf_init::register(Stage::Device, "gpiochip-devfs", || {
        gpiochip_dev::init();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "acpi-gpio-opregion", || {
        acpi_opregion::install();
        InitResult::Ok
    });
    // ACPI GPIO-signaled events (`_AEI`): Linux requests them from a
    // late initcall once the controllers and the devices their AML
    // touches (EC, buttons) are up (`acpi_gpio_handle_deferred_request_irqs`).
    narf_init::register(Stage::Late, "acpi-gpio-events", || {
        if acpi_events::install_all() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

/// Snapshot of every registered GPIO controller.
pub fn registered_controllers() -> Vec<alloc::sync::Arc<dyn GpioController>> {
    registry::list()
}

/// Lock-free count of registered controllers — for diagnostics that
/// must not contend with driver-probe locks.
pub fn registered_controller_count() -> u32 {
    registry::REGISTERED_COUNT.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;
