// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GeneralPurposeIo OpRegion handler, Linux
//! `drivers/gpio/gpiolib-acpi-core.c` `acpi_gpio_adr_space_handler`
//! (v7.4-rc7).
//!
//! Firmware drives GPIO lines from AML through Field units of a
//! `GeneralPurposeIo` OpRegion declared in the GPIO controller's scope,
//! each behind a `Connection(GpioIo(...){pins})`. Touchpad and
//! touchscreen power and reset lines, camera privacy switches and
//! WWAN/Bluetooth enables are commonly wired this way, inside `_PS0` /
//! `_PS3` / `_RST`. The AML interpreter hands each access to
//! [`region_handler`] with the unit's connection template, its pin
//! index (the unit's position after its `Connection()`) and its bit
//! length (the number of pins).
//!
//! As in Linux, the controller is the one whose ACPI device scope holds
//! the region; a read sets bit `n` of the result from pin
//! `pins[pin_index + n]`, and a write drives each of those pins from
//! the same bit. A write to a pin the firmware left as an input is not
//! an AML error: Linux latches the output value without changing the
//! direction, and narf's controllers refuse it, so it is logged and
//! skipped. A region whose controller has no driver here (Intel SoCs
//! without a pinctrl table still register per community as
//! `<path>.C<n>`) keeps the earlier behaviour: reads return 0 and writes
//! are dropped.
//!
//! Linux takes bit `pin_index + n` of the value rather than bit `n`;
//! with the usual one-pin unit per `Connection()` the two agree, and
//! bit `n` is what ACPICA hands the handler for the unit, so narf uses
//! bit `n`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::oregion::FieldAccessError;
use narf_aml::resource::ResourceItem;

use crate::{registry, GpioController, GpioError};

static WARNED_NO_CONTROLLER: AtomicBool = AtomicBool::new(false);

/// The registered controller whose ACPI device scope holds `region_path`,
/// or else the one the connection names.
fn controller_for(region_path: &str, resource_source: &str) -> Option<Arc<dyn GpioController>> {
    let mut scope = String::from(region_path);
    while let Some(dot) = scope.rfind('.') {
        scope.truncate(dot);
        if let Some(ctrl) = registry::find(&scope) {
            return Some(ctrl);
        }
    }
    if resource_source.is_empty() {
        None
    } else {
        registry::find(resource_source)
    }
}

/// The pins and controller name of a GPIO connection template.
fn connection_pins(
    connection: &[u8],
) -> Option<(narf_aml::SharedVec<u16>, narf_aml::SharedString)> {
    let items = narf_aml::resource::decode_resource_template(connection).ok()?;
    items.into_iter().find_map(|item| match item {
        ResourceItem::GpioIo {
            pins,
            resource_source,
            ..
        }
        | ResourceItem::GpioInt {
            pins,
            resource_source,
            ..
        } => Some((pins, resource_source)),
        _ => None,
    })
}

/// [`narf_aml::oregion::GpioRegionHandler`] for every GPIO controller.
pub fn region_handler(
    region_path: &str,
    connection: &[u8],
    pin_index: u16,
    bits: u16,
    write: Option<u64>,
) -> Result<u64, FieldAccessError> {
    let (pins, resource_source) =
        connection_pins(connection).ok_or(FieldAccessError::Unsupported)?;
    // Linux: AE_BAD_PARAMETER when the index is past the pin table.
    if usize::from(pin_index) >= pins.len() || bits > 64 {
        return Err(FieldAccessError::Unsupported);
    }
    let Some(ctrl) = controller_for(region_path, &resource_source) else {
        if !WARNED_NO_CONTROLLER.swap(true, Ordering::AcqRel) {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: no GPIO controller for OpRegion {region_path}, accesses read 0"
            );
        }
        return Ok(0);
    };
    let end = pins.len().min(usize::from(pin_index) + usize::from(bits));
    let mut value = 0u64;
    for (bit, &pin) in pins[usize::from(pin_index)..end].iter().enumerate() {
        match write {
            Some(v) => match ctrl.set_pin(pin, v & (1u64 << bit) != 0) {
                Ok(()) => {}
                Err(GpioError::WrongDirection) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  acpi-gpio: {} pin {pin} is an input, OpRegion write skipped",
                        ctrl.name()
                    );
                }
                Err(_) => return Err(FieldAccessError::Unsupported),
            },
            None => {
                if ctrl
                    .read_pin(pin)
                    .map_err(|_| FieldAccessError::Unsupported)?
                {
                    value |= 1u64 << bit;
                }
            }
        }
    }
    Ok(value)
}

/// Install [`region_handler`] for GeneralPurposeIo OpRegions.
pub fn install() {
    narf_aml::oregion::register_gpio_region_handler_in_domain(
        region_handler,
        narf_lib::id::DomainId::DRIVER_3,
    );
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "acpi_opregion_tests.rs"]
mod tests;
