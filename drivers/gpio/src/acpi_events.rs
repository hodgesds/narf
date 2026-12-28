// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI GPIO-signaled events (`_AEI`), Linux
//! `drivers/gpio/gpiolib-acpi-core.c` (`acpi_gpiochip_request_interrupts`,
//! v7.4-rc7).
//!
//! On hardware-reduced and most modern laptops the platform events that
//! older machines raise through GPEs (lid, power button, dock, AC/battery
//! change, EC query, thermal) are wired to GPIO pins instead. The GPIO
//! controller's ACPI device lists those pins in `_AEI` (ACPI 6.5 §5.6.5)
//! as `GpioInt` resources. For each one the OS installs an interrupt
//! handler that runs the controller's `_Exx` (edge) or `_Lxx` (level)
//! method for pins 0-255, or `_EVT(pin)` otherwise. Without this the AML
//! behind those events never runs.
//!
//! Linux, per `GpioInt` in `_AEI`:
//! - `pin = pins[0]`; for `pin <= 255` look up `_E%02X` / `_L%02X`
//!   (by the resource's triggering) under the controller device, else
//!   fall back to `_EVT`; no method means no event.
//! - request a threaded, `IRQF_ONESHOT` IRQ with the trigger taken from
//!   the resource (level: high/low; edge: rising/falling/both).
//! - `enable_irq_wake` when the resource is wake-capable.
//! - run an `ActiveBoth` edge event once at request time if the line
//!   already reads low (Microsoft's documented ActiveBoth rule).
//!
//! narf does the same: [`install_for_controller`] registers each event's
//! pin with the controller, the pin handler only records the event in
//! an atomic pending mask and wakes one drain task, and the drain task
//! ([`run_pending`]) evaluates the AML method from task context and then
//! rearms level pins (the controller masks a level pin until
//! `rearm_irq`, the `IRQF_ONESHOT` equivalent). While a system sleep has
//! the ACPI work, the suspend path runs the methods in the task's place
//! ([`narf_power::acpi_work`]). Wake-capable events arm
//! the controller's shared interrupt vector, which is the line Linux's
//! per-pin `enable_irq_wake` ends up arming on the parent.
//!
//! Limits: controllers are matched to `_AEI` by ACPI device path, which
//! the AMD FCH driver and the table-driven Intel driver
//! ([`crate::intel_pinctrl`], Sunrisepoint through Meteor Lake) use as
//! their name, with pins in the ACPI GPIO number space. Intel SoCs
//! without a table still register per community as `<path>.C<n>`, so
//! their `_AEI` is logged and skipped. Linux's DMI ignore lists
//! (`gpiolib-acpi-quirks.c`) are not carried.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_aml::resource::ResourceItem;
use narf_aml::Value;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::acpi_work;

use crate::{registry, GpioController, GpioIrqConfig, GpioIrqHandler, GpioPull};

/// Most events tracked at once: one bit each in [`PENDING`].
pub const MAX_EVENTS: usize = 64;

/// Most controllers with `_AEI` events: one monomorphised pin handler
/// each (the controller calls a bare `fn(pin)`, so the handler itself
/// has to name the controller).
pub const MAX_CONTROLLERS: usize = 8;

/// How the event's AML is invoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventMethod {
    /// `_Exx` / `_Lxx`, called with no arguments.
    Named(String),
    /// `_EVT`, called with the pin number.
    Evt(String),
}

impl EventMethod {
    /// Full AML path of the method.
    pub fn path(&self) -> &str {
        match self {
            EventMethod::Named(p) | EventMethod::Evt(p) => p,
        }
    }
}

/// One `_AEI` event as planned from the resource list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPlan {
    pub pin: u16,
    pub method: EventMethod,
    pub irq: GpioIrqConfig,
    pub pull: GpioPull,
    pub wake: bool,
}

/// An installed event.
#[derive(Debug)]
struct Event {
    ctrl: Arc<dyn GpioController>,
    plan: EventPlan,
}

/// Controller names by handler slot.
static SLOTS: IrqSafeSpinLock<Vec<String>> = IrqSafeSpinLock::new(Vec::new());
/// Installed events by index (task side only).
static EVENTS: IrqSafeSpinLock<Vec<Event>> = IrqSafeSpinLock::new(Vec::new());
/// ISR lookup key per event index: `(slot + 1) << 16 | pin`, 0 = free.
static KEYS: [AtomicU32; MAX_EVENTS] = [const { AtomicU32::new(0) }; MAX_EVENTS];
/// Events waiting for the drain task, one bit per event index.
static PENDING: AtomicU64 = AtomicU64::new(0);
/// Events dispatched since boot (diagnostics and tests).
static DISPATCHED: AtomicU32 = AtomicU32::new(0);
static DRAIN_WAKER: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);
static DRAIN_SPAWNED: AtomicBool = AtomicBool::new(false);

const HANDLERS: [GpioIrqHandler; MAX_CONTROLLERS] = [
    on_irq::<0>,
    on_irq::<1>,
    on_irq::<2>,
    on_irq::<3>,
    on_irq::<4>,
    on_irq::<5>,
    on_irq::<6>,
    on_irq::<7>,
];

fn key(slot: usize, pin: u16) -> u32 {
    ((slot as u32 + 1) << 16) | u32::from(pin)
}

/// Pin handler for controller slot `S`. Runs in IRQ context: atomics and
/// a waker clone only.
fn on_irq<const S: usize>(pin: u16) {
    let want = key(S, pin);
    let mut hit = false;
    for (i, k) in KEYS.iter().enumerate() {
        if k.load(Ordering::Acquire) == want {
            PENDING.fetch_or(1u64 << i, Ordering::AcqRel);
            hit = true;
        }
    }
    if hit {
        wake_drain();
    }
}

fn wake_drain() {
    let w = DRAIN_WAKER.lock().clone();
    if let Some(w) = w {
        w.wake_by_ref();
    }
}

fn pull_of(pin_config: u8) -> GpioPull {
    match pin_config {
        1 => GpioPull::Up,
        2 => GpioPull::Down,
        3 => GpioPull::None,
        _ => GpioPull::Default,
    }
}

/// Plan the events of the controller at `ctrl_path` from its decoded
/// `_AEI` resources, following Linux `acpi_gpiochip_alloc_event`.
/// `has_object` answers whether a child object of the controller exists.
pub fn plan_events(
    ctrl_path: &str,
    resources: &[ResourceItem],
    has_object: impl Fn(&str) -> bool,
) -> Vec<EventPlan> {
    let mut out = Vec::new();
    for item in resources {
        let ResourceItem::GpioInt {
            level_triggered,
            polarity,
            wake,
            pin_config,
            pins,
            ..
        } = item
        else {
            continue;
        };
        let Some(&pin) = pins.first() else {
            continue;
        };
        let mut method = None;
        if pin <= 255 {
            let kind = if *level_triggered { 'L' } else { 'E' };
            let path = format!("{ctrl_path}._{kind}{pin:02X}");
            if has_object(&path) {
                method = Some(EventMethod::Named(path));
            }
        }
        if method.is_none() {
            let path = format!("{ctrl_path}._EVT");
            if has_object(&path) {
                method = Some(EventMethod::Evt(path));
            }
        }
        let Some(method) = method else {
            continue;
        };
        out.push(EventPlan {
            pin,
            method,
            irq: GpioIrqConfig {
                level_triggered: *level_triggered,
                polarity: *polarity,
            },
            pull: pull_of(*pin_config),
            wake: *wake,
        });
    }
    out
}

/// Decode `<ctrl_path>._AEI`. `None` when the controller has none.
pub fn read_aei(ctrl_path: &str) -> Option<narf_aml::SharedVec<ResourceItem>> {
    let path = format!("{ctrl_path}._AEI");
    narf_aml::find_node(&path)?;
    match narf_aml::eval::evaluate_object(&path, &[]) {
        Ok(Value::Buffer(buf)) => match narf_aml::resource::decode_resource_template(&buf) {
            Ok(items) => Some(items),
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  acpi-gpio: {path} decode failed: {error:?}"
                );
                None
            }
        },
        other => {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: {path} is not a buffer: {other:?}"
            );
            None
        }
    }
}

fn slot_for(name: &str) -> Option<usize> {
    let mut slots = SLOTS.lock();
    if let Some(i) = slots.iter().position(|s| s == name) {
        return Some(i);
    }
    if slots.len() >= MAX_CONTROLLERS {
        return None;
    }
    slots.push(String::from(name));
    Some(slots.len() - 1)
}

/// Install the `_AEI` events of `ctrl`, whose name is its ACPI device
/// path. Returns how many events were installed.
pub fn install_for_controller(ctrl: &Arc<dyn GpioController>) -> usize {
    let name = String::from(ctrl.name());
    let Some(resources) = read_aei(&name) else {
        return 0;
    };
    let plans = plan_events(&name, &resources, |p| narf_aml::find_node(p).is_some());
    if plans.is_empty() {
        return 0;
    }
    let Some(slot) = slot_for(&name) else {
        let _ = writeln!(
            narf_console::Writer,
            "  acpi-gpio: {name} skipped, more than {MAX_CONTROLLERS} controllers with _AEI"
        );
        return 0;
    };
    let mut installed = 0;
    for plan in plans {
        if install_one(ctrl, slot, plan) {
            installed += 1;
        }
    }
    installed
}

fn install_one(ctrl: &Arc<dyn GpioController>, slot: usize, plan: EventPlan) -> bool {
    let name = ctrl.name();
    let pin = plan.pin;
    let result = {
        // Installs are serialized by the init path; the lock keeps the
        // index and the ISR key in step with the event table.
        let mut events = EVENTS.lock();
        let index = events.len();
        if index >= MAX_EVENTS {
            Err(None)
        } else {
            // Publish the ISR key before the pin can fire.
            KEYS[index].store(key(slot, pin), Ordering::Release);
            match ctrl.register_irq(pin, plan.pull, plan.irq, HANDLERS[slot]) {
                Ok(()) => {
                    events.push(Event {
                        ctrl: ctrl.clone(),
                        plan: plan.clone(),
                    });
                    Ok(index)
                }
                Err(error) => {
                    KEYS[index].store(0, Ordering::Release);
                    Err(Some(error))
                }
            }
        }
    };
    let index = match result {
        Ok(index) => index,
        Err(None) => {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: {name} pin {pin} skipped, event table full"
            );
            return false;
        }
        Err(Some(error)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: {name} pin {pin} request failed: {error:?}"
            );
            return false;
        }
    };
    if plan.wake {
        // Linux arms the event's IRQ for wake for as long as it is
        // requested; the pin's parent line is the controller vector.
        if let Some(vector) = ctrl.irq_vector() {
            let _ = narf_interrupts::wake::enable_irq_wake(vector);
        }
    }
    // ActiveBoth: run once now if the line already reads low.
    if !plan.irq.level_triggered && plan.irq.polarity == 2 && ctrl.read_pin(pin) == Ok(false) {
        PENDING.fetch_or(1u64 << index, Ordering::AcqRel);
        wake_drain();
    }
    let _ = writeln!(
        narf_console::Writer,
        "  acpi-gpio: {name} pin {pin} -> {}{}",
        plan.method.path(),
        if plan.wake { " (wake)" } else { "" }
    );
    true
}

/// Run every pending event's AML method from task context, rearming
/// level pins afterwards. Returns how many events ran.
pub fn run_pending() -> usize {
    let bits = PENDING.swap(0, Ordering::AcqRel);
    if bits == 0 {
        return 0;
    }
    // Snapshot under the lock, evaluate without it: AML may take long and
    // must not hold an IRQ-safe lock.
    let work: Vec<(Arc<dyn GpioController>, EventPlan)> = {
        let events = EVENTS.lock();
        events
            .iter()
            .enumerate()
            .filter(|(i, _)| bits & (1u64 << i) != 0)
            .map(|(_, e)| (e.ctrl.clone(), e.plan.clone()))
            .collect()
    };
    for (ctrl, plan) in &work {
        let result = match &plan.method {
            EventMethod::Named(path) => narf_aml::eval::evaluate_object(path, &[]),
            EventMethod::Evt(path) => {
                narf_aml::eval::evaluate_object(path, &[Value::Integer(u64::from(plan.pin))])
            }
        };
        if let Err(error) = result {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: {} failed: {error:?}",
                plan.method.path()
            );
        }
        DISPATCHED.fetch_add(1, Ordering::AcqRel);
        if plan.irq.level_triggered {
            let _ = ctrl.rearm_irq(plan.pin);
        }
    }
    work.len()
}

async fn drain_task() {
    loop {
        poll_fn(|cx| {
            *DRAIN_WAKER.lock() = Some(cx.waker().clone());
            // The end of the hold runs what is pending then.
            if PENDING.load(Ordering::Acquire) != 0 && !acpi_work::held() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        if let Some(_guard) = acpi_work::enter() {
            run_pending();
        }
    }
}

/// Install `_AEI` events on every registered controller and start the
/// drain task. Returns the number of events installed.
pub fn install_all() -> usize {
    let mut total = 0;
    let mut matched: Vec<String> = Vec::new();
    for ctrl in registry::list() {
        if narf_aml::find_node(ctrl.name()).is_none() {
            continue;
        }
        matched.push(String::from(ctrl.name()));
        total += install_for_controller(&ctrl);
    }
    // A device with _AEI but no controller driver registered under its
    // path (untabled Intel SoCs, unsupported controllers): say so.
    for path in narf_aml::list_all_device_paths() {
        if matched.contains(&path) {
            continue;
        }
        if narf_aml::find_node(&format!("{path}._AEI")).is_some() {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-gpio: {path} has _AEI but no GPIO controller is registered under it"
            );
        }
    }
    if total > 0 && !DRAIN_SPAWNED.swap(true, Ordering::AcqRel) {
        acpi_work::register_source(|| run_pending() != 0);
        // On its own stack: an `_EVT` method sleeps, and waits for the methods
        // of other tasks (`acpi_gpio_irq_handler_threaded` is a kthread).
        narf_scheduler::spawn_stackful_in_domain(drain_task(), narf_lib::id::DomainId::ACPI);
    }
    total
}

/// Events dispatched since boot.
pub fn dispatched_count() -> u32 {
    DISPATCHED.load(Ordering::Acquire)
}

/// Number of installed events.
pub fn installed_count() -> usize {
    EVENTS.lock().len()
}

/// Test-only: drop every installed event (unregistering its pin) and
/// clear the dispatch state.
#[doc(hidden)]
pub fn __reset_for_test() {
    let events = core::mem::take(&mut *EVENTS.lock());
    for e in &events {
        e.ctrl.unregister_irq(e.plan.pin);
        if e.plan.wake {
            if let Some(vector) = e.ctrl.irq_vector() {
                let _ = narf_interrupts::wake::disable_irq_wake(vector);
            }
        }
    }
    for k in &KEYS {
        k.store(0, Ordering::Release);
    }
    SLOTS.lock().clear();
    PENDING.store(0, Ordering::Release);
    DISPATCHED.store(0, Ordering::Release);
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "acpi_events_tests.rs"]
mod tests;
