// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the GeneralPurposeIo OpRegion handler.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_aml::oregion::FieldAccessError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::region_handler;
use crate::{registry, GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

#[derive(Debug)]
struct FakeCtrl {
    name: String,
    /// Pin levels; pins listed in `inputs` refuse writes.
    levels: IrqSafeSpinLock<[bool; 64]>,
    inputs: Vec<u16>,
}

impl GpioController for FakeCtrl {
    fn name(&self) -> &str {
        &self.name
    }
    fn pin_count(&self) -> u16 {
        64
    }
    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        self.levels
            .lock()
            .get(usize::from(pin))
            .copied()
            .ok_or(GpioError::InvalidPin)
    }
    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        if self.inputs.contains(&pin) {
            return Err(GpioError::WrongDirection);
        }
        let mut levels = self.levels.lock();
        let slot = levels
            .get_mut(usize::from(pin))
            .ok_or(GpioError::InvalidPin)?;
        *slot = value;
        Ok(())
    }
    fn register_irq(
        &self,
        _pin: u16,
        _pull: GpioPull,
        _irq: GpioIrqConfig,
        _handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        Err(GpioError::BadHardware)
    }
    fn unregister_irq(&self, _pin: u16) {}
}

/// `GpioIo(..., "\GPI0") { pins }` resource template.
fn gpio_io(pins: &[u16]) -> Vec<u8> {
    let source = b"\\GPI0\0";
    let pin_off: u16 = 23;
    let res_off = pin_off + 2 * pins.len() as u16;
    let vendor_off = res_off + source.len() as u16;
    let mut payload = alloc::vec![1u8, 1, 0, 0];
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&pin_off.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&res_off.to_le_bytes());
    payload.extend_from_slice(&vendor_off.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    for pin in pins {
        payload.extend_from_slice(&pin.to_le_bytes());
    }
    payload.extend_from_slice(source);
    let mut v = alloc::vec![0x8C];
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(&payload);
    v.extend_from_slice(&[0x79, 0x00]);
    v
}

fn check(fake: &FakeCtrl) -> Result<(), &'static str> {
    let conn = gpio_io(&[5, 6, 7]);
    let region = "\\GPI0.GPOR";
    // One-pin unit at index 1 drives pin 6 from bit 0.
    region_handler(region, &conn, 1, 1, Some(1)).map_err(|_| "opregion: write failed")?;
    if !fake.levels.lock()[6] || fake.levels.lock()[5] {
        return Err("opregion: pin index 1 must drive pins[1] from bit 0");
    }
    // Three-pin unit: bit n drives pins[n].
    region_handler(region, &conn, 0, 3, Some(0b101)).map_err(|_| "opregion: write failed")?;
    let levels = *fake.levels.lock();
    if !levels[5] || levels[6] || !levels[7] {
        return Err("opregion: a wide unit must drive pins[n] from bit n");
    }
    if region_handler(region, &conn, 0, 3, None) != Ok(0b101) {
        return Err("opregion: read must gather pins[n] into bit n");
    }
    // Bits past the pin table are dropped, as in Linux.
    if region_handler(region, &conn, 2, 4, None) != Ok(0b1) {
        return Err("opregion: a unit past the pin table reads only the pins it has");
    }
    if region_handler(region, &conn, 3, 1, None) != Err(FieldAccessError::Unsupported) {
        return Err("opregion: a pin index past the table must fail");
    }
    // A write to an input pin is skipped, not an AML error.
    let input = gpio_io(&[9]);
    if region_handler(region, &input, 0, 1, Some(1)) != Ok(0) || fake.levels.lock()[9] {
        return Err("opregion: an input pin write must be skipped without error");
    }
    // No controller for the region and none named: earlier stub behaviour.
    if region_handler("\\OTHR.GPOR", &gpio_io(&[5]), 0, 1, None).is_err() {
        // Falls back to the connection's "\GPI0", which exists.
        return Err("opregion: the connection's controller is the fallback");
    }
    if region_handler("\\OTHR.GPOR", &conn, 0, 1, None) != Ok(1) {
        return Err("opregion: fallback controller read");
    }
    registry::__reset_for_test();
    if region_handler(region, &conn, 0, 1, None) != Ok(0)
        || region_handler(region, &conn, 0, 1, Some(0)) != Ok(0)
    {
        return Err("opregion: with no controller, reads are 0 and writes are dropped");
    }
    Ok(())
}

fn smoke_acpi_gpio_opregion_handler() -> TestResult {
    registry::__reset_for_test();
    let fake = Arc::new(FakeCtrl {
        name: String::from("\\GPI0"),
        levels: IrqSafeSpinLock::new([false; 64]),
        inputs: alloc::vec![9],
    });
    let ctrl: Arc<dyn GpioController> = fake.clone();
    registry::register_unique(ctrl);
    let result = check(&fake);
    registry::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers-gpio", smoke_acpi_gpio_opregion_handler);
