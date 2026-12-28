// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for ACPI GPIO-signaled events (`_AEI`).
//!
//! A synthetic namespace holds a controller device `\GPI0` with an
//! `_AEI` and `_E05` / `_L12` / `_E13` / `_EVT` methods that bump root
//! counters, and a fake [`GpioController`] records the pin registrations
//! so the smokes can fire pins the way the controller ISR would.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_aml::resource::ResourceItem;
use narf_aml::Value;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    __reset_for_test, install_for_controller, installed_count, plan_events, run_pending,
    EventMethod,
};
use crate::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

type Registration = (u16, GpioPull, GpioIrqConfig, GpioIrqHandler);

#[derive(Debug)]
struct FakeCtrl {
    name: String,
    low_pins: Vec<u16>,
    regs: IrqSafeSpinLock<Vec<Registration>>,
    rearmed: IrqSafeSpinLock<Vec<u16>>,
}

impl FakeCtrl {
    fn new(name: &str, low_pins: &[u16]) -> Self {
        Self {
            name: String::from(name),
            low_pins: low_pins.to_vec(),
            regs: IrqSafeSpinLock::new(Vec::new()),
            rearmed: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn registration(&self, pin: u16) -> Option<Registration> {
        self.regs.lock().iter().find(|r| r.0 == pin).copied()
    }

    /// Fire `pin` as the controller ISR would.
    fn fire(&self, pin: u16) {
        if let Some((_, _, _, handler)) = self.registration(pin) {
            handler(pin);
        }
    }
}

impl GpioController for FakeCtrl {
    fn name(&self) -> &str {
        &self.name
    }
    fn pin_count(&self) -> u16 {
        512
    }
    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        Ok(!self.low_pins.contains(&pin))
    }
    fn set_pin(&self, _pin: u16, _value: bool) -> Result<(), GpioError> {
        Err(GpioError::WrongDirection)
    }
    fn register_irq(
        &self,
        pin: u16,
        pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        let mut regs = self.regs.lock();
        if regs.iter().any(|r| r.0 == pin) {
            return Err(GpioError::AlreadyRegistered);
        }
        regs.push((pin, pull, irq, handler));
        Ok(())
    }
    fn rearm_irq(&self, pin: u16) -> Result<(), GpioError> {
        self.rearmed.lock().push(pin);
        Ok(())
    }
    fn unregister_irq(&self, pin: u16) {
        self.regs.lock().retain(|r| r.0 != pin);
    }
}

// ── AML fixture ────────────────────────────────────────────────────

fn pkg_length(total: usize) -> Vec<u8> {
    assert!(total < 4096, "fixture exceeded the 2-byte PkgLength range");
    if total < 64 {
        alloc::vec![total as u8]
    } else {
        alloc::vec![0x40 | (total as u8 & 0x0F), (total >> 4) as u8]
    }
}

/// `prefix PkgLength head body`, with PkgLength covering itself.
fn pkg_wrap(prefix: &[u8], head: &[u8], body: &[u8]) -> Vec<u8> {
    let content = head.len() + body.len();
    let len = if content + 1 < 64 {
        content + 1
    } else {
        content + 2
    };
    let mut v = Vec::new();
    v.extend_from_slice(prefix);
    v.extend_from_slice(&pkg_length(len));
    v.extend_from_slice(head);
    v.extend_from_slice(body);
    v
}

fn device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    pkg_wrap(&[0x5B, 0x82], name, body)
}

fn method(name: &[u8; 4], argc: u8, body: &[u8]) -> Vec<u8> {
    let mut head = name.to_vec();
    head.push(argc);
    pkg_wrap(&[0x14], &head, body)
}

/// `Increment(\NAME)`.
fn increment_root(name: &[u8; 4]) -> Vec<u8> {
    let mut v = alloc::vec![0x75, 0x5C];
    v.extend_from_slice(name);
    v
}

/// `Name(NAME, Zero)` at the root.
fn root_counter(name: &[u8; 4]) -> Vec<u8> {
    let mut v = alloc::vec![0x08];
    v.extend_from_slice(name);
    v.push(0x00);
    v
}

/// GpioInt descriptor (ACPI 6.5 §6.4.3.8.1) for one pin on `\GPI0`.
fn gpio_int(pin: u16, edge: bool, polarity: u8, wake: bool, pin_config: u8) -> Vec<u8> {
    let source = b"\\GPI0\0";
    let pin_off: u16 = 23;
    let res_off = pin_off + 2;
    let vendor_off = res_off + source.len() as u16;
    let mut flags: u16 = u16::from(polarity & 3) << 1;
    if edge {
        flags |= 1;
    }
    if wake {
        flags |= 1 << 4;
    }
    let mut payload = alloc::vec![1u8, 0, 0, 0];
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.push(pin_config);
    payload.extend_from_slice(&0u16.to_le_bytes()); // drive strength
    payload.extend_from_slice(&0u16.to_le_bytes()); // debounce
    payload.extend_from_slice(&pin_off.to_le_bytes());
    payload.push(0); // resource source index
    payload.extend_from_slice(&res_off.to_le_bytes());
    payload.extend_from_slice(&vendor_off.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes()); // vendor length
    payload.extend_from_slice(&pin.to_le_bytes());
    payload.extend_from_slice(source);
    let mut v = alloc::vec![0x8C];
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(&payload);
    v
}

fn aei_template() -> Vec<u8> {
    let mut t = Vec::new();
    // Pin 5: edge, active high, wake-capable, pull-up -> _E05.
    t.extend_from_slice(&gpio_int(0x05, true, 0, true, 1));
    // Pin 0x12: level, active low -> _L12 (rearmed after each run).
    t.extend_from_slice(&gpio_int(0x12, false, 1, false, 0));
    // Pin 0x13: edge, ActiveBoth, reads low at install -> _E13 runs once.
    t.extend_from_slice(&gpio_int(0x13, true, 2, false, 0));
    // Pin 7: level, no _L07 -> _EVT(7).
    t.extend_from_slice(&gpio_int(0x07, false, 0, false, 0));
    // Pin 0x120: above 255 -> _EVT(0x120).
    t.extend_from_slice(&gpio_int(0x120, true, 0, false, 0));
    t.extend_from_slice(&[0x79, 0x00]);
    t
}

fn fixture() -> Vec<u8> {
    let template = aei_template();
    assert!(template.len() < 256);
    let mut buf_body = alloc::vec![0x0A, template.len() as u8];
    buf_body.extend_from_slice(&template);
    let mut aei = alloc::vec![0x08];
    aei.extend_from_slice(b"_AEI");
    aei.extend_from_slice(&pkg_wrap(&[0x11], &[], &buf_body));

    let mut dev = aei;
    dev.extend_from_slice(&method(b"_E05", 0, &increment_root(b"CNT5")));
    dev.extend_from_slice(&method(b"_L12", 0, &increment_root(b"CN12")));
    dev.extend_from_slice(&method(b"_E13", 0, &increment_root(b"CN13")));
    // _EVT(Arg0): Store(Arg0, \LEVT); Increment(\CEVT)
    let mut evt = alloc::vec![0x70, 0x68, 0x5C];
    evt.extend_from_slice(b"LEVT");
    evt.extend_from_slice(&increment_root(b"CEVT"));
    dev.extend_from_slice(&method(b"_EVT", 1, &evt));

    let mut body = Vec::new();
    for name in [b"CNT5", b"CN12", b"CN13", b"LEVT", b"CEVT"] {
        body.extend_from_slice(&root_counter(name));
    }
    body.extend_from_slice(&device(b"GPI0", &dev));
    body
}

fn counter(path: &str) -> u64 {
    match narf_aml::eval::evaluate_object(path, &[]) {
        Ok(Value::Integer(v)) => v,
        _ => u64::MAX,
    }
}

fn reset_all() {
    __reset_for_test();
    narf_aml::sync::__reset_for_test();
    narf_aml::__reset_for_test();
}

fn run_fixture(ctrl: &FakeCtrl) -> Result<(), &'static str> {
    if installed_count() != 5 {
        return Err("acpi-gpio: expected 5 events from _AEI");
    }
    match ctrl.registration(0x05) {
        Some((_, GpioPull::Up, irq, _)) if !irq.level_triggered && irq.polarity == 0 => {}
        _ => return Err("acpi-gpio: pin 5 must be an edge, active-high, pulled-up IRQ"),
    }
    match ctrl.registration(0x12) {
        Some((_, _, irq, _)) if irq.level_triggered && irq.polarity == 1 => {}
        _ => return Err("acpi-gpio: pin 0x12 must be a level, active-low IRQ"),
    }
    // ActiveBoth pin read low at install: its method runs once.
    if run_pending() != 1 || counter("\\CN13") != 1 {
        return Err("acpi-gpio: ActiveBoth event must run once when the line is low");
    }

    ctrl.fire(0x05);
    if run_pending() != 1 || counter("\\CNT5") != 1 {
        return Err("acpi-gpio: pin 5 must run _E05");
    }
    if !ctrl.rearmed.lock().is_empty() {
        return Err("acpi-gpio: an edge event must not be rearmed");
    }

    ctrl.fire(0x12);
    if run_pending() != 1 || counter("\\CN12") != 1 {
        return Err("acpi-gpio: pin 0x12 must run _L12");
    }
    if *ctrl.rearmed.lock() != [0x12] {
        return Err("acpi-gpio: a level event must be rearmed after its method");
    }

    ctrl.fire(0x07);
    if run_pending() != 1 || counter("\\LEVT") != 7 {
        return Err("acpi-gpio: pin 7 without _L07 must run _EVT(7)");
    }
    ctrl.fire(0x120);
    if run_pending() != 1 || counter("\\LEVT") != 0x120 || counter("\\CEVT") != 2 {
        return Err("acpi-gpio: pin 0x120 must run _EVT(0x120)");
    }

    // Two pins before one drain: both run.
    ctrl.fire(0x05);
    ctrl.fire(0x12);
    if run_pending() != 2 || counter("\\CNT5") != 2 || counter("\\CN12") != 2 {
        return Err("acpi-gpio: events pending together must all run");
    }
    if run_pending() != 0 {
        return Err("acpi-gpio: nothing may run without a new interrupt");
    }
    Ok(())
}

fn smoke_acpi_gpio_aei_events_dispatch() -> TestResult {
    // SAFETY: the kernel-test runner serializes smokes, and nothing else
    // evaluates AML while this scope holds the namespace.
    let _namespace = unsafe { narf_aml::__test_namespace_scope() };
    reset_all();
    if narf_aml::__parse_body_for_test(&fixture(), "\\").is_err() {
        reset_all();
        return TestResult::Fail("acpi-gpio: fixture namespace parse failed");
    }
    let fake = Arc::new(FakeCtrl::new("\\GPI0", &[0x13]));
    let ctrl: Arc<dyn GpioController> = fake.clone();
    let installed = install_for_controller(&ctrl);
    let result = if installed == 5 {
        run_fixture(&fake)
    } else {
        Err("acpi-gpio: install_for_controller must install 5 events")
    };
    reset_all();
    if result.is_ok() && !fake.regs.lock().is_empty() {
        return TestResult::Fail("acpi-gpio: reset must unregister every pin");
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers-gpio", smoke_acpi_gpio_aei_events_dispatch);

fn gpio_int_item(pin: u16, level: bool, polarity: u8) -> ResourceItem {
    ResourceItem::GpioInt {
        level_triggered: level,
        polarity,
        shared: false,
        wake: false,
        pin_config: 0,
        debounce_timeout: 0,
        pins: narf_aml::shared_vec_of([pin]),
        resource_source: narf_aml::SharedString::from("\\GPI0"),
        resource_source_index: 0,
    }
}

/// Method lookup follows Linux `acpi_gpiochip_alloc_event`.
fn smoke_acpi_gpio_aei_plan_matches_linux() -> TestResult {
    let resources = [
        gpio_int_item(0x0A, false, 0),  // edge -> _E0A (uppercase hex)
        gpio_int_item(0x0B, true, 0),   // level, only _E0B exists -> no event
        gpio_int_item(0x0C, true, 1),   // level -> _L0C
        gpio_int_item(0x200, false, 0), // > 255 -> _EVT, ignored here
        ResourceItem::GpioInt {
            level_triggered: false,
            polarity: 0,
            shared: false,
            wake: false,
            pin_config: 0,
            debounce_timeout: 0,
            pins: narf_aml::shared_vec(), // no pin: skipped
            resource_source: narf_aml::SharedString::from("\\GPI0"),
            resource_source_index: 0,
        },
    ];
    let have = ["\\GPI0._E0A", "\\GPI0._E0B", "\\GPI0._L0C"];
    let plans = plan_events("\\GPI0", &resources, |p| have.contains(&p));
    if plans.len() != 2 {
        return TestResult::Fail("acpi-gpio: only _E0A and _L0C have methods");
    }
    if plans[0].method != EventMethod::Named(String::from("\\GPI0._E0A")) {
        return TestResult::Fail("acpi-gpio: edge pin 0x0A must use _E0A");
    }
    if plans[1].method != EventMethod::Named(String::from("\\GPI0._L0C")) {
        return TestResult::Fail("acpi-gpio: level pin 0x0C must use _L0C");
    }
    // With _EVT present, every pin without its own method falls back.
    let with_evt = ["\\GPI0._E0A", "\\GPI0._L0C", "\\GPI0._EVT"];
    let plans = plan_events("\\GPI0", &resources, |p| with_evt.contains(&p));
    let evt = EventMethod::Evt(String::from("\\GPI0._EVT"));
    if plans.len() != 4
        || plans[1].pin != 0x0B
        || plans[1].method != evt
        || plans[3].pin != 0x200
        || plans[3].method != evt
    {
        return TestResult::Fail("acpi-gpio: pins without _Exx/_Lxx must fall back to _EVT");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-gpio", smoke_acpi_gpio_aei_plan_matches_linux);
