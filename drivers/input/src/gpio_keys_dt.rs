// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `gpio-keys` DT binding + wiring for panther (#5685,
//! tracker #5676).
//!
//! The consumer model lives in [`crate::gpio_keys`], the
//! DT parse in `narf_pinctrl::gs201`, and the fail-closed
//! wiring plan/sequencing in [`crate::gpio_keys_wire`].
//! Probe admits every button against its bank, then
//! attempts the whole wiring: apply the `pinctrl-0`
//! pinmux states, configure each button EINT both-edges
//! masked, read probe-time pin levels into the consumer,
//! register the evdev device, request each bank's
//! per-pin GIC line, unmask, and spawn the debounce pump.
//! On panther the wired set is the two volume keys; the
//! power key is a PMIC key (`s2mpg12-keys`) and
//! [`bound_power_key_source`] keeps reporting that rather
//! than inventing a power GPIO.
//!
//! Fail-closed: any wiring refusal (unresolvable state,
//! non-wakeup bank, interrupt list not per-pin, MMIO or
//! GIC line unavailable) leaves the buttons bound and
//! unarmed with the reason logged and recorded in
//! [`arm_refusal`]; no evdev device is registered and
//! every EINT stays masked. Bound-unarmed is the state
//! #5830 shipped, never a half-armed device.
//!
//! Named remainder: PMU wakeup-mask programming (no PMU
//! window base is described in-tree, so wake-from-suspend
//! is not armed; suspend masks the EINTs and
//! force-releases, resume re-reads levels and unmasks),
//! silicon validation (bank stride, EINT windows, DAT
//! read in EINT function, GIC line senses). Silicon
//! UNRUN: no device interaction in this lane.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::ProbeError;
use narf_input::evdev::{DeviceId, DeviceNode, ROUTER};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_pinctrl::gs201::{parse_controllers, parse_gpio_keys, Mmio};

use crate::gpio_keys::{admit, power_key_source, AdmittedKey, GpioKeysConsumer, PowerKeySource};
use crate::gpio_keys_wire::{
    ack_key, configure, evdev_caps, plan_wiring, read_levels, set_masked, WindowSet, WiringPlan,
};
use crate::i2c_hid_bind::GpioWake;

/// The `gpio-keys` compatible the DtMatch claims.
pub const COMPATIBLE: &str = "gpio-keys";

/// The bound, admitted buttons plus the power-key source
/// the description states.
#[derive(Debug)]
pub struct BoundGpioKeys {
    keys: Vec<AdmittedKey>,
    power: PowerKeySource,
    states_resolved: usize,
}

static BOUND: IrqSafeSpinLock<Option<BoundGpioKeys>> = IrqSafeSpinLock::new(None);

/// Why the last wiring attempt refused, when it did.
/// `None` before probe and after a successful arm.
static ARM_REFUSAL: IrqSafeSpinLock<Option<String>> = IrqSafeSpinLock::new(None);

/// Whether a `gpio-keys` node is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The admitted buttons in DT order, cloned.
pub fn bound_keys() -> Option<Vec<AdmittedKey>> {
    BOUND.lock().as_ref().map(|b| b.keys.clone())
}

/// Where the power key comes from on the bound
/// description (`NotGpio` on panther: PMIC-owned).
pub fn bound_power_key_source() -> Option<PowerKeySource> {
    BOUND.lock().as_ref().map(|b| b.power)
}

/// How many `pinctrl-0` states resolved at bind; equal
/// to the stated count, or probe refused.
pub fn bound_states_resolved() -> Option<usize> {
    BOUND.lock().as_ref().map(|b| b.states_resolved)
}

/// Whether the wiring armed: pinmux applied, EINTs
/// unmasked, evdev device registered, pump running.
pub fn is_armed() -> bool {
    WIRED.lock().is_some()
}

/// The recorded wiring refusal, when bound but unarmed.
pub fn arm_refusal() -> Option<String> {
    ARM_REFUSAL.lock().clone()
}

/// Whether wake-from-suspend is armed. Always `false`
/// until the PMU wakeup-mask remainder lands; reported
/// rather than implied by `wakeup-source`.
pub fn wakeup_armed() -> bool {
    false
}

/// The registered evdev device id, when armed.
pub fn evdev_device_id() -> Option<DeviceId> {
    WIRED.lock().as_ref().map(|w| w.device_id)
}

/// A mapped controller window behind the pinctrl `Mmio`
/// seam. Out-of-window accesses are dropped (reads as
/// zero): the plan already proved the window covers
/// every register it touches, so reaching here with a
/// bad offset is a bug, not a reason to touch a
/// neighbouring device.
#[derive(Debug)]
struct RegionMmio(narf_bus::MmioRegion);

impl Mmio for RegionMmio {
    fn read32(&self, offset: u32) -> u32 {
        // SAFETY: bounds-checked by try_read32; the plan
        // validated this register is inside the described
        // controller window and is a plain EINT/GPIO
        // register the device tolerates reading.
        unsafe { self.0.try_read32(u64::from(offset)) }.unwrap_or(0)
    }

    fn write32(&mut self, offset: u32, value: u32) {
        // SAFETY: bounds-checked by try_write32; shared
        // pinctrl window, and the plan touches only this
        // consumer's pins and their EINT registers.
        let _ = unsafe { self.0.try_write32(u64::from(offset), value) };
    }
}

/// The armed wiring, held for the kernel's lifetime.
struct Wired {
    plan: WiringPlan,
    windows: WindowSet,
    consumer: GpioKeysConsumer,
    node: Arc<DeviceNode>,
    device_id: DeviceId,
    /// GIC lines, kept so the actions stay installed.
    lines: Vec<narf_interrupts::shared_intx::SharedLine>,
}

impl core::fmt::Debug for Wired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wired")
            .field("keys", &self.plan.keys.len())
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

static WIRED: IrqSafeSpinLock<Option<Wired>> = IrqSafeSpinLock::new(None);

/// EINT wake for the debounce pump; the handler acks and
/// signals, the pump reads levels and debounces.
static KEY_WAKE: GpioWake = GpioWake::new();

/// Per-button EINT handler: cookie is the button index.
/// Ack the pending bit (the GIC line is level-sensed on
/// the alive banks, so an unacked EINT would re-fire
/// until the pump ran) and wake the pump. Level reading
/// and debounce stay in task context.
fn key_irq(cookie: u64) -> narf_interrupts::IrqStatus {
    let acked = {
        let mut wired = WIRED.lock();
        match wired.as_mut() {
            Some(w) => ack_key(&w.plan, &mut w.windows, cookie as usize).is_ok(),
            None => false,
        }
    };
    if acked {
        KEY_WAKE.signal();
        narf_interrupts::IrqStatus::Handled
    } else {
        narf_interrupts::IrqStatus::None
    }
}

fn now_ms() -> u64 {
    narf_time::monotonic_ns() / 1_000_000
}

/// Debounce pump: on each EINT wake (and once at spawn,
/// for a button held at probe) read every pin level,
/// feed the consumer, and dispatch stabilised
/// transitions to the evdev node. While a transition is
/// debouncing, tick at 1 ms instead of parking.
async fn pump_task() {
    loop {
        // Dispatch after dropping WIRED: dispatch wakes
        // readers and must not nest inside the lock the
        // IRQ handler takes.
        let (pending, dispatch) = {
            let mut wired = WIRED.lock();
            match wired.as_mut() {
                Some(w) => {
                    if let Ok(levels) = read_levels(&w.plan, &mut w.windows) {
                        for (index, high) in levels.iter().enumerate() {
                            w.consumer.on_raw_level(index, *high, now_ms());
                        }
                    }
                    let events = w.consumer.poll(now_ms(), narf_time::monotonic_ns());
                    (w.consumer.any_pending(), Some((w.node.clone(), events)))
                }
                None => (false, None),
            }
        };
        if let Some((node, events)) = dispatch {
            for event in events {
                node.dispatch(event);
            }
        }
        if pending {
            narf_time::sleep_ms(1).await;
        } else if !KEY_WAKE.take_pending() {
            KEY_WAKE.wait().await;
        }
    }
}

/// Suspend direction: mask every EINT and force-release
/// reported buttons. Wake-from-suspend is not armed
/// (PMU remainder), so nothing here may wake the system.
fn suspend_wired() {
    let dispatch = {
        let mut wired = WIRED.lock();
        wired.as_mut().map(|w| {
            let _ = set_masked(&w.plan, &mut w.windows, true);
            let events = w.consumer.suspend(narf_time::monotonic_ns());
            (w.node.clone(), events)
        })
    };
    if let Some((node, events)) = dispatch {
        for event in events {
            node.dispatch(event);
        }
    }
}

/// Resume direction: re-read pin levels into the
/// consumer, then unmask. A level read failure stays
/// masked and suspended rather than guessing.
fn resume_wired() {
    let resumed = {
        let mut wired = WIRED.lock();
        match wired.as_mut() {
            Some(w) => match read_levels(&w.plan, &mut w.windows) {
                Ok(levels) => {
                    if w.consumer.resume(&levels, now_ms()) {
                        set_masked(&w.plan, &mut w.windows, false).is_ok()
                    } else {
                        false
                    }
                }
                Err(_) => false,
            },
            None => false,
        }
    };
    if resumed {
        KEY_WAKE.signal();
    }
}

#[derive(Debug)]
struct GpioKeysPm;

impl narf_power::system_pm::AsyncSystemPm for GpioKeysPm {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move {
            suspend_wired();
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move {
            resume_wired();
            Ok(())
        })
    }
}

static PM_REGISTERED: AtomicBool = AtomicBool::new(false);

fn register_pm() {
    if PM_REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_power::system_pm::register_async_system_pm("gpio-keys", TcbArc::new(GpioKeysPm));
}

/// Attempt the whole wiring. On any refusal, roll back
/// to bound-unarmed: EINTs masked, GIC actions freed by
/// dropping the lines, evdev device unregistered.
fn try_arm(blob: &'static [u8]) -> Result<usize, String> {
    let described = parse_gpio_keys(blob).ok_or_else(|| String::from("node vanished"))?;
    let controllers = parse_controllers(blob);
    let plan = plan_wiring(&described, &controllers).map_err(|e| alloc::format!("{e:?}"))?;

    // Map each planned controller. Shared mapping: a
    // pinctrl controller serves many consumers, and this
    // driver touches only its buttons' pins and EINT
    // registers (Linux devm_ioremap for a shared block).
    let mut windows = WindowSet::new();
    for planned in &plan.controllers {
        // SAFETY: the DT describes this controller window
        // and the plan validated its size; other consumers
        // may map the same block, hence shared, and the
        // plan's register set is this consumer's own.
        let region = unsafe { narf_bus::map_mmio_shared(planned.desc.base, planned.size) }
            .map_err(|e| alloc::format!("mmio map {:#x}: {e:?}", planned.desc.base))?;
        windows.add(planned.desc.base, Box::new(RegionMmio(region)));
    }

    // Pinmux + EINT configure (masked) + probe levels.
    let levels = configure(&plan, &mut windows).map_err(|e| alloc::format!("configure: {e:?}"))?;
    let consumer = GpioKeysConsumer::new(plan.admitted(), &levels, now_ms())
        .ok_or_else(|| String::from("consumer level count mismatch"))?;

    // Evdev device before unmask, so a held-at-probe
    // press has somewhere to go.
    let (device_id, node) = ROUTER.register_device(evdev_caps(&plan));

    // Request each button's per-pin GIC line, still
    // masked at the GIC (no_autoen) until WIRED is
    // installed and the EINTs are unmasked.
    let mut lines = Vec::new();
    for (index, key) in plan.keys.iter().enumerate() {
        // SAFETY: GIC init precedes Device-stage DT
        // probes; the cookie is a button index into the
        // WIRED state installed below before any line is
        // enabled, and the lines are held for the
        // kernel's lifetime.
        let line = unsafe {
            narf_interrupts::of_irq::request_of_gic_spi(
                blob,
                &key.bank_path,
                key.admitted.pin as usize,
                narf_interrupts::IrqAction {
                    name: "gpio-keys",
                    cookie: index as u64,
                    handler: key_irq,
                    domain: narf_lib::id::DomainId::DRIVER_3,
                },
                true,
            )
        };
        match line {
            Ok(line) => lines.push(line),
            Err(e) => {
                let _ = set_masked(&plan, &mut windows, true);
                ROUTER.unregister_device(device_id);
                return Err(alloc::format!(
                    "gic line {} pin {}: {e:?}",
                    key.bank_path,
                    key.admitted.pin
                ));
            }
        }
    }

    let key_count = plan.keys.len();
    {
        let mut wired = WIRED.lock();
        if wired.is_some() {
            drop(wired);
            let _ = set_masked(&plan, &mut windows, true);
            ROUTER.unregister_device(device_id);
            return Err(String::from("already armed"));
        }
        *wired = Some(Wired {
            plan,
            windows,
            consumer,
            node,
            device_id,
            lines,
        });
    }

    // Unmask EINTs, then enable the GIC lines.
    let unmasked = {
        let mut wired = WIRED.lock();
        match wired.as_mut() {
            Some(w) => set_masked(&w.plan, &mut w.windows, false),
            None => Ok(()),
        }
    };
    if let Err(e) = unmasked {
        // Roll back to bound-unarmed.
        let taken = WIRED.lock().take();
        if let Some(mut w) = taken {
            let _ = set_masked(&w.plan, &mut w.windows, true);
            ROUTER.unregister_device(w.device_id);
        }
        return Err(alloc::format!("unmask: {e:?}"));
    }
    {
        let wired = WIRED.lock();
        if let Some(w) = wired.as_ref() {
            for line in &w.lines {
                line.enable();
            }
        }
    }

    register_pm();
    narf_scheduler::spawn_stackful(pump_task());
    KEY_WAKE.signal();
    Ok(key_count)
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let described = parse_gpio_keys(blob).ok_or(ProbeError::NotForThisDriver)?;
    let controllers = parse_controllers(blob);
    let keys = admit(&described, &controllers).map_err(|_| ProbeError::BadDevice)?;
    let states_resolved = described.resolve_states(&controllers).len();
    if states_resolved != described.pinctrl_0.len() {
        return Err(ProbeError::BadDevice);
    }
    let power = power_key_source(&described);
    let wakeup = keys.iter().filter(|k| k.wakeup_source).count();
    {
        let mut bound = BOUND.lock();
        if bound.is_none() {
            *bound = Some(BoundGpioKeys {
                keys,
                power,
                states_resolved,
            });
        }
    }
    match try_arm(blob) {
        Ok(armed) => {
            let _ = writeln!(
                narf_console::Writer,
                "  gpio-keys: {armed} button(s) armed ({wakeup} wakeup-source, \
                 {states_resolved} pinmux state(s) applied); evdev registered, \
                 wake-from-suspend not armed (PMU mask owed)"
            );
        }
        Err(reason) => {
            let _ = writeln!(
                narf_console::Writer,
                "  gpio-keys: bound unarmed, wiring refused: {reason}"
            );
            *ARM_REFUSAL.lock() = Some(reason);
        }
    }
    Ok(())
}

/// Register the DT match. The Stage::Device walk binds
/// the `gpio-keys` node; on a tree without one nothing
/// binds. Registration rides the input crate's existing
/// initcalls, so the composition census is unchanged.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gpio-keys",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

/// Test-only: forget the bound buttons so a fixture bind
/// does not leak into the boot's real registry state.
/// Fixture probes never arm (no GIC in the fixture tree),
/// so there is no wired state to tear down.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
    *ARM_REFUSAL.lock() = None;
}

#[cfg(feature = "kernel-test")]
#[path = "gpio_keys_dt_tests.rs"]
mod tests;
