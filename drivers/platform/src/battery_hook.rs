// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI battery hooks: how a platform driver adds its charge-control
//! attributes to each `/sys/class/power_supply/BAT<N>`.
//!
//! Port of Linux `drivers/acpi/battery.c` `battery_hook_register`,
//! `battery_hook_unregister`, `battery_hook_add_battery` and
//! `battery_hook_remove_battery`:
//!
//! - registering a hook calls its `add_battery` for every battery already
//!   published; the first failure logs "hook failed to load", removes the
//!   hook from every battery and drops it;
//! - each battery published later is offered to every hook; a hook that
//!   fails is unloaded ("error in hook, unloading");
//! - unregistering an already-unloaded hook is ignored.
//!
//! The battery list is the power crate's (`narf_power::power_supply_ext`),
//! which `register_battery_sysfs` feeds. Hooks reach firmware through
//! [`AcpiMethods`], so a smoke can stand a fake method table in for the
//! AML interpreter.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_aml::{AmlError, Value};
use narf_filesystem::sysfs::kobject_emit_uevent;
use narf_filesystem::FsError;
use narf_filesystem::UeventAction;
use narf_lib::sync::SharedRegistryLock;
pub use narf_power::power_supply_ext::PublishedBattery as Battery;
use narf_power::power_supply_ext::{self as ext, BatteryListener};

/// `struct acpi_battery_hook`.
pub trait BatteryHook: Send + Sync {
    /// `hook->name`.
    fn name(&self) -> &'static str;
    /// `hook->add_battery`.
    fn add_battery(&self, battery: &Battery) -> Result<(), FsError>;
    /// `hook->remove_battery`.
    fn remove_battery(&self, battery: &Battery) -> Result<(), FsError>;
}

/// A registered hook, for [`battery_hook_unregister`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HookId(u64);

struct Registered {
    id: u64,
    hook: Arc<dyn BatteryHook>,
}

/// `battery_hook_list`, newest first (`list_add`).
static HOOKS: SharedRegistryLock<Vec<Registered>> = SharedRegistryLock::new(Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static SUBSCRIBED: AtomicBool = AtomicBool::new(false);

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "ACPI: battery: {args}");
}

/// `power_supply_changed`: tell userspace the battery's attributes moved.
fn power_supply_changed(battery: &Battery) {
    kobject_emit_uevent(&battery.kobj, UeventAction::Change);
}

fn hook_by_id(id: u64) -> Option<Arc<dyn BatteryHook>> {
    HOOKS
        .lock()
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.hook.clone())
}

/// `battery_hook_unregister_unlocked`.
fn unregister_unlocked(id: u64, hook: &Arc<dyn BatteryHook>) {
    for battery in ext::batteries() {
        if hook.remove_battery(&battery).is_ok() {
            power_supply_changed(&battery);
        }
    }
    HOOKS.lock().retain(|r| r.id != id);
    log(format_args!("hook unregistered: {}", hook.name()));
}

/// `battery_hook_register`: add `hook`, then offer it every battery.
///
/// LINUX-GAP: `hook_mutex` is not modelled; hooks register from
/// initcalls, which run one at a time, and the callbacks evaluate AML,
/// which must not run under a spinlock.
pub fn battery_hook_register(hook: Arc<dyn BatteryHook>) -> HookId {
    narf_memory::debug_assert_shared(&*hook);
    if !SUBSCRIBED.swap(true, Ordering::AcqRel) {
        ext::subscribe_batteries(BatteryListener {
            added: battery_hook_add_battery,
            removed: battery_hook_remove_battery,
        });
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    HOOKS.lock().insert(
        0,
        Registered {
            id,
            hook: hook.clone(),
        },
    );
    for battery in ext::batteries() {
        if hook.add_battery(&battery).is_err() {
            log(format_args!("hook failed to load: {}", hook.name()));
            unregister_unlocked(id, &hook);
            return HookId(id);
        }
        power_supply_changed(&battery);
    }
    log(format_args!("new hook: {}", hook.name()));
    HookId(id)
}

/// `battery_hook_unregister`: a hook already unloaded after an error is
/// ignored.
pub fn battery_hook_unregister(id: HookId) {
    if let Some(hook) = hook_by_id(id.0) {
        unregister_unlocked(id.0, &hook);
    }
}

/// Whether `id` is still registered (it is not once a battery made it
/// fail).
pub fn battery_hook_registered(id: HookId) -> bool {
    hook_by_id(id.0).is_some()
}

/// `battery_hook_add_battery`: a new battery is offered to every hook.
fn battery_hook_add_battery(battery: &Battery) {
    let hooks: Vec<(u64, Arc<dyn BatteryHook>)> = HOOKS
        .lock()
        .iter()
        .map(|r| (r.id, r.hook.clone()))
        .collect();
    for (id, hook) in hooks {
        if hook.add_battery(battery).is_err() {
            log(format_args!("error in hook, unloading: {}", hook.name()));
            unregister_unlocked(id, &hook);
        }
    }
}

/// `battery_hook_remove_battery`.
fn battery_hook_remove_battery(battery: &Battery) {
    let hooks: Vec<Arc<dyn BatteryHook>> = HOOKS.lock().iter().map(|r| r.hook.clone()).collect();
    for hook in hooks {
        let _ = hook.remove_battery(battery);
    }
}

/// `acpi_device_bid` of the battery: its ACPI device name (`BAT0`,
/// `BATT`, ...), which is what Linux names the power supply and what the
/// vendor hooks compare against.
pub fn acpi_bid(battery: &Battery) -> &str {
    battery
        .path
        .rsplit(['.', '\\', '^'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&battery.name)
}

// ── Firmware access ───────────────────────────────────────────────────

/// The ACPI calls the hooks make (`acpi_has_method`,
/// `acpi_evaluate_object`), so tests can supply a method table.
pub trait AcpiMethods: Send + Sync {
    /// `acpi_has_method`: the object `path` exists.
    fn has_method(&self, path: &str) -> bool;
    /// `acpi_evaluate_object`: run `path` with `args`; `None` when the
    /// method returns nothing.
    fn evaluate(&self, path: &str, args: &[Value]) -> Result<Option<Value>, AmlError>;
}

impl dyn AcpiMethods {
    /// `acpi_evaluate_integer`: the result must be an Integer
    /// (`AE_BAD_DATA` otherwise).
    pub fn evaluate_integer(&self, path: &str, args: &[u64]) -> Result<u64, AmlError> {
        let args: Vec<Value> = args.iter().map(|&a| Value::Integer(a)).collect();
        match self.evaluate(path, &args)? {
            Some(Value::Integer(v)) => Ok(v),
            _ => Err(AmlError::OperandValue),
        }
    }
}

/// The AML interpreter.
#[derive(Debug)]
pub struct AmlMethods;

impl AcpiMethods for AmlMethods {
    fn has_method(&self, path: &str) -> bool {
        narf_aml::find_node(path).is_some()
    }

    fn evaluate(&self, path: &str, args: &[Value]) -> Result<Option<Value>, AmlError> {
        Ok(
            match narf_aml::eval::evaluate_method_completion(path, args)? {
                narf_aml::eval::Completion::Value(v) => Some(v),
                narf_aml::eval::Completion::Void => None,
            },
        )
    }
}

/// `<device>.<method>`.
pub fn method_path(device: &str, method: &str) -> String {
    alloc::format!("{device}.{method}")
}

#[cfg(feature = "kernel-test")]
#[path = "battery_hook_tests.rs"]
mod tests;
