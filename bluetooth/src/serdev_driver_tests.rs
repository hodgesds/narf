// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth chips behind a UART, from firmware node to H4 transport.

use alloc::vec;

use narf_aml::serial_bus_fixture as asl;
use narf_bus::of_bus::OfNode;
use narf_bus::of_cpu::FdtBuilder;
use narf_drivers_gpio::{registry as gpio_registry, GpioIrqConfig, GpioIrqHandler, GpioPull};
use narf_drivers_serial::registry::{self, UartFamily};
use narf_drivers_serial::serdev::ControllerNode;
use narf_drivers_serial::uart_8250::UartBase;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use super::*;
use crate::transport;

type Check = Result<(), &'static str>;

fn check(ok: bool, what: &'static str) -> Check {
    ok.then_some(()).ok_or(what)
}

const BASE: UartBase = UartBase::Mmio(PhysAddr::new(0x7_f000_0000));

/// Run `f` with an empty serdev core and one UART called `name` at
/// [`BASE`], whose registers are memory. Drops the transports `f` added.
fn with_uart(name: &'static str, baud: u32, f: impl FnOnce() -> Check) -> TestResult {
    let regs: &'static mut [u32] = Vec::leak(vec![0u32; 1024]);
    let saved = serdev::__take_for_test();
    let gpios = gpio_registry::list();
    registry::register(UartInfo {
        base: BASE,
        reg_shift: 0,
        clock_hz: 48_000_000,
        irq: None,
        name,
        // Already at the wanted rate: the bind programs nothing.
        baud,
        kind: UartFamily::Pl011,
        regs: Some(narf_bus::MmioRegion::over_memory(
            regs.as_ptr() as u64,
            0x1000,
        )),
    });
    let r = f();
    for t in transport::transports().iter().filter(|t| t.name() == name) {
        transport::unregister(t);
    }
    registry::unregister(BASE, name);
    gpio_registry::__reset_for_test();
    for controller in gpios {
        gpio_registry::register_unique(controller);
    }
    serdev::__restore_for_test(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn bound(name: &str) -> bool {
    transport::transports().iter().any(|t| t.name() == name)
}

/// Records what is driven onto its pins.
#[derive(Debug)]
struct FakeGpio(IrqSafeSpinLock<Vec<(u16, bool)>>);

impl GpioController for FakeGpio {
    fn name(&self) -> &str {
        "\\_SB.GPBT"
    }
    fn pin_count(&self) -> u16 {
        64
    }
    fn read_pin(&self, _pin: u16) -> Result<bool, GpioError> {
        Ok(false)
    }
    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        self.0.lock().push((pin, value));
        Ok(())
    }
    fn register_irq(
        &self,
        _pin: u16,
        _pull: GpioPull,
        _irq: GpioIrqConfig,
        _handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        Err(GpioError::Unsupported)
    }
    fn unregister_irq(&self, _pin: u16) {}
}

/// `bcm_serdev_probe` for an ACPI chip: it waits for its GPIO controller,
/// powers on, and gets a transport at the `UartSerialBus` rate.
fn smoke_bluetooth_broadcom_from_acpi() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { narf_aml::__test_namespace_scope() };
    with_uart("bt-acpi-fixture", 3_000_000, || {
        asl::load(&[
            asl::device(b"URBT", "NRFT0500", &[]),
            asl::device(b"GPBT", "NRFT0501", &[]),
            asl::device(
                b"BTH0",
                "BCM2E7E",
                &[asl::crs(&[
                    asl::uart(3_000_000, true, "\\_SB.URBT"),
                    asl::gpio_io(7, "\\_SB.GPBT"),
                    asl::gpio_io(9, "^GPBT"),
                ])],
            ),
        ])
        .ok_or("fixture parse")?;
        serdev::controller_add(BASE, ControllerNode::Acpi(String::from("\\_SB.URBT")));
        check(
            register() == 0 && !bound("bt-acpi-fixture"),
            "bound with its GPIO controller missing",
        )?;
        let gpio = Arc::new(FakeGpio(IrqSafeSpinLock::new(Vec::new())));
        gpio_registry::register_unique(gpio.clone());
        check(serdev::probe_deferred() == 1, "not bound on the retry")?;
        check(bound("bt-acpi-fixture"), "no transport")?;
        // Shutdown is the second line, device wakeup the first.
        check(
            *gpio.0.lock() == [(9, false), (7, false), (9, true), (7, true)],
            "power-on sequence",
        )?;
        check(serdev::owns(BASE), "the port is still a tty")
    })
}
kernel_test_in!("bluetooth/serdev", smoke_bluetooth_broadcom_from_acpi);

/// A Devicetree Bluetooth child binds H4 at its `max-speed`.
fn smoke_bluetooth_h4_from_devicetree() -> TestResult {
    with_uart("bt-of-fixture", 921_600, || {
        let mut b = FdtBuilder::new();
        b.begin("soc")
            .begin("serial@7e201000")
            .begin("bluetooth")
            .string("compatible", "brcm,bcm43438-bt")
            .cells("max-speed", &[921_600])
            .end()
            .end()
            .end();
        serdev::controller_add(
            BASE,
            ControllerNode::Of(OfNode {
                blob: Vec::leak(b.finish()),
                path: String::from("/soc/serial@7e201000"),
            }),
        );
        check(register() == 1, "not bound")?;
        check(
            serdev::devices()[0].driver() == Some(H4_DRIVER.name) && bound("bt-of-fixture"),
            "driver or transport",
        )
    })
}
kernel_test_in!("bluetooth/serdev", smoke_bluetooth_h4_from_devicetree);

fn out(pin: u16) -> ResourceItem {
    ResourceItem::GpioIo {
        shared: false,
        pin_config: 0,
        drive_strength: 0,
        debounce_timeout: 0,
        pins: narf_aml::shared_vec_of([pin]),
        resource_source: narf_aml::SharedString::from("G"),
        resource_source_index: 0,
    }
}

fn int(pin: u16) -> ResourceItem {
    ResourceItem::GpioInt {
        level_triggered: false,
        polarity: 1,
        shared: false,
        wake: false,
        pin_config: 0,
        debounce_timeout: 0,
        pins: narf_aml::shared_vec_of([pin]),
        resource_source: narf_aml::SharedString::from("G"),
        resource_source_index: 0,
    }
}

/// `acpi_bcm_int_first_gpios` / `acpi_bcm_int_last_gpios`.
fn smoke_bluetooth_broadcom_gpio_order() -> TestResult {
    let wake_then_shutdown = |wake, shutdown| BcmGpios {
        device_wakeup: Some(("G", wake)),
        shutdown: Some(("G", shutdown)),
    };
    let irq = ResourceItem::ExtendedIrq {
        flags: 1,
        gsis: narf_aml::shared_vec_of([70]),
    };
    let cases = [
        (vec![out(1), out(2), int(3)], wake_then_shutdown(1, 2)),
        (vec![int(3), out(1), out(2)], wake_then_shutdown(1, 2)),
        (vec![irq, out(4), out(5)], wake_then_shutdown(4, 5)),
        (Vec::new(), BcmGpios::default()),
        // An interrupt where an output belongs is never driven.
        (
            vec![out(1), int(3), out(2)],
            BcmGpios {
                device_wakeup: Some(("G", 1)),
                shutdown: None,
            },
        ),
    ];
    for (resources, want) in &cases {
        if bcm_gpios(resources) != *want {
            return TestResult::Fail("GPIO roles");
        }
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/serdev", smoke_bluetooth_broadcom_gpio_order);
