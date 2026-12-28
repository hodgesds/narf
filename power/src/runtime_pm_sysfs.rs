// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A device's runtime-PM sysfs group: Linux drivers/base/power/sysfs.c
//! `pm_runtime_attr_group` merged into `power/`, plus the
//! `CONFIG_PM_ADVANCED_DEBUG` files (`runtime_usage`,
//! `runtime_active_kids`, `runtime_enabled`, `async`).
//!
//! | file | Linux | mode |
//! |---|---|---|
//! | `runtime_status` | `runtime_status_show` | 0444 |
//! | `control` | `control_show` / `control_store` | 0644 |
//! | `runtime_active_time`, `runtime_suspended_time` | `pm_runtime_{active,suspended}_time` in ms | 0444 |
//! | `autosuspend_delay_ms` | `autosuspend_delay_ms_{show,store}` (EIO without autosuspend) | 0644 |
//! | `runtime_usage`, `runtime_active_kids`, `runtime_enabled` | `CONFIG_PM_ADVANCED_DEBUG` | 0444 |
//! | `async` | `async_{show,store}` | 0644 |
//!
//! The files read whatever implements [`RuntimePmSysfs`] at each access,
//! so a group published before a driver binds follows the owner that
//! registers later. [`CoreRpm`] serves a [`RuntimePmDevice`]: `control`
//! runs `pm_runtime_allow` / `pm_runtime_forbid` and `autosuspend_delay_ms`
//! `pm_runtime_set_autosuspend_delay`, with the resumes and idle checks
//! Linux runs synchronously queued to task context (a sysfs store never
//! runs a device callback here).
//!
//! PCI functions: [`install`] hooks every function's `power/` directory.
//! [`register`] names the runtime-PM owner of a function
//! (`runtime_pm_pci::register_pci_device` and `driver_pm::register` do);
//! a function without one reads as Linux shows a device whose runtime PM
//! was never enabled — `runtime_status` "unsupported", times 0 — with
//! `control` "on" (`pci_pm_init` forbids runtime PM), until userspace
//! writes "auto": the recorded choice then carries into the owner that
//! registers later, as `dev->power.runtime_auto` survives a bind. A
//! function's
//! `async` is its `power.async_suspend` in [`crate::device_pm`]: "enabled"
//! from `pci_pm_init` unless a PCI fixup cleared it, and a store switches
//! whether the device-PM fan-out suspends the function asynchronously.
//!
//! A driver whose own group owns the policy files (the Intel GPU's
//! request mailbox, `runtime_control_status`) calls [`claim_policy`]: the
//! generic stores then refuse with `EBUSY`, and [`populate_group`] leaves
//! a `power/` directory that already carries the driver's group alone.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_bus::{BusAddr, BusDevice};
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_fallible_attr, kobject_add_writable_attr, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::runtime_pm::{RpmStatus, RuntimePmDevice};

/// The `dev->power` fields the group renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpmSysfsState {
    /// `runtime_error` is set.
    pub runtime_error: bool,
    /// `disable_depth != 0`.
    pub disabled: bool,
    pub status: RpmStatus,
    pub runtime_auto: bool,
    pub use_autosuspend: bool,
    pub autosuspend_delay_ms: i32,
    pub usage_count: i32,
    /// `child_count`, or 0 with `ignore_children` (`runtime_active_kids_show`).
    pub active_kids: u32,
    pub active_time_ns: u64,
    pub suspended_time_ns: u64,
}

impl RpmSysfsState {
    /// A device whose runtime PM was never enabled (`pm_runtime_init`
    /// left it disabled and nothing accounted time) with `runtime_auto`
    /// as given.
    pub const fn unmanaged(runtime_auto: bool) -> Self {
        Self {
            runtime_error: false,
            disabled: true,
            status: RpmStatus::Suspended,
            runtime_auto,
            use_autosuspend: false,
            autosuspend_delay_ms: 0,
            // pm_runtime_forbid's reference.
            usage_count: if runtime_auto { 0 } else { 1 },
            active_kids: 0,
            active_time_ns: 0,
            suspended_time_ns: 0,
        }
    }
}

/// The runtime-PM owner behind a device's group.
pub trait RuntimePmSysfs: Send + Sync {
    fn sysfs_state(&self) -> RpmSysfsState;
    /// `control_store`: `true` for "auto" (`pm_runtime_allow`), `false`
    /// for "on" (`pm_runtime_forbid`).
    fn set_runtime_auto(&self, auto: bool) -> Result<(), FsError>;
    /// `autosuspend_delay_ms_store` past its `use_autosuspend` check.
    fn set_autosuspend_delay_ms(&self, delay_ms: i32) -> Result<(), FsError>;
}

/// [`RuntimePmSysfs`] over the runtime-PM core.
#[derive(Debug)]
pub struct CoreRpm {
    pub device: TcbArc<RuntimePmDevice>,
    /// The driver's own group owns the policy files ([`claim_policy`]).
    pub driver_policy: bool,
}

impl RuntimePmSysfs for CoreRpm {
    fn sysfs_state(&self) -> RpmSysfsState {
        // In-memory snapshot: never resumes the device or touches hardware.
        let s = self.device.state();
        RpmSysfsState {
            runtime_error: s.runtime_error.is_some(),
            disabled: s.disable_depth != 0,
            status: s.status,
            runtime_auto: s.runtime_auto,
            use_autosuspend: s.use_autosuspend,
            autosuspend_delay_ms: s.autosuspend_delay_ms,
            usage_count: s.usage_count,
            active_kids: if self.device.ignores_children() {
                0
            } else {
                s.child_count
            },
            active_time_ns: s.active_time_ns,
            suspended_time_ns: s.suspended_time_ns,
        }
    }
    fn set_runtime_auto(&self, auto: bool) -> Result<(), FsError> {
        if self.driver_policy {
            return Err(FsError::Busy);
        }
        if auto {
            self.device.allow();
            Ok(())
        } else {
            // A queued resume may already be pending (`-EINPROGRESS` and
            // friends): the policy flipped either way, as with Linux's
            // control_store, which ignores pm_runtime_forbid's result.
            let _ = self.device.forbid_nowait();
            Ok(())
        }
    }
    fn set_autosuspend_delay_ms(&self, delay_ms: i32) -> Result<(), FsError> {
        if self.driver_policy {
            return Err(FsError::Busy);
        }
        self.device.set_autosuspend_delay_nowait(delay_ms);
        Ok(())
    }
}

/// A PCI function with no runtime-PM owner.
#[derive(Debug)]
struct Unmanaged(BusAddr);

impl RuntimePmSysfs for Unmanaged {
    fn sysfs_state(&self) -> RpmSysfsState {
        RpmSysfsState::unmanaged(UNMANAGED_AUTO.lock().contains(&self.0))
    }
    fn set_runtime_auto(&self, auto: bool) -> Result<(), FsError> {
        // Linux keeps `runtime_auto` on a device whose runtime PM is
        // disabled and acts on it once a driver enables runtime PM. No
        // owner exists yet to act on it, so the choice is recorded here
        // and carried into the owner that registers later (`register`
        // runs `pm_runtime_allow` on it); until then "auto" has no power
        // effect beyond what the files show.
        let mut list = UNMANAGED_AUTO.lock();
        list.retain(|a| *a != self.0);
        if auto {
            list.push(self.0);
        }
        Ok(())
    }
    fn set_autosuspend_delay_ms(&self, _: i32) -> Result<(), FsError> {
        // Unreachable: use_autosuspend is false, so the store is EIO.
        Err(eio())
    }
}

fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// Resolves a group's owner at each access.
pub type Resolve = Arc<dyn Fn() -> Arc<dyn RuntimePmSysfs> + Send + Sync>;

/// The attributes [`populate_group`] adds.
pub const ATTRS: [&str; 9] = [
    "runtime_status",
    "control",
    "runtime_suspended_time",
    "runtime_active_time",
    "autosuspend_delay_ms",
    "runtime_usage",
    "runtime_active_kids",
    "runtime_enabled",
    "async",
];

/// A driver-owned group marker: a `power/` directory carrying it already
/// has the driver's policy files (`intel_gpu_runtime_power`).
pub const DRIVER_GROUP_MARKER: &str = "runtime_control_status";

/// Render one of [`ATTRS`]: the `*_show` functions of
/// drivers/base/power/sysfs.c, byte for byte.
pub fn show(attr: &str, s: &RpmSysfsState) -> Result<String, FsError> {
    Ok(match attr {
        // runtime_status_show
        "runtime_status" => String::from(if s.runtime_error {
            "error\n"
        } else if s.disabled {
            "unsupported\n"
        } else {
            match s.status {
                RpmStatus::Suspended => "suspended\n",
                RpmStatus::Suspending => "suspending\n",
                RpmStatus::Resuming => "resuming\n",
                RpmStatus::Active => "active\n",
            }
        }),
        // control_show
        "control" => String::from(if s.runtime_auto { "auto\n" } else { "on\n" }),
        // runtime_{active,suspended}_time_show: do_div(ns, NSEC_PER_MSEC).
        "runtime_active_time" => format!("{}\n", s.active_time_ns / 1_000_000),
        "runtime_suspended_time" => format!("{}\n", s.suspended_time_ns / 1_000_000),
        // autosuspend_delay_ms_show
        "autosuspend_delay_ms" => {
            if !s.use_autosuspend {
                return Err(eio());
            }
            format!("{}\n", s.autosuspend_delay_ms)
        }
        "runtime_usage" => format!("{}\n", s.usage_count),
        "runtime_active_kids" => format!("{}\n", s.active_kids),
        // runtime_enabled_show
        "runtime_enabled" => String::from(match (s.disabled, s.runtime_auto) {
            (true, false) => "disabled & forbidden\n",
            (true, true) => "disabled\n",
            (false, false) => "forbidden\n",
            (false, true) => "enabled\n",
        }),
        // async_show for an owner with no bus device behind it: nothing
        // in `device_pm` acts for it, so it never runs asynchronously. A
        // PCI function's file is [`add_async_attr`]'s.
        "async" => String::from("disabled\n"),
        _ => return Err(FsError::NotFound),
    })
}

/// `lib/string.c::sysfs_streq`: equal up to one trailing newline (the
/// buffer ends at its first NUL, as sysfs hands a NUL-terminated copy).
fn sysfs_streq(buf: &[u8], s: &str) -> bool {
    let buf = buf.split(|b| *b == 0).next().unwrap_or(buf);
    buf.strip_suffix(b"\n").unwrap_or(buf) == s.as_bytes()
}

/// The `*_store` functions of drivers/base/power/sysfs.c.
pub fn store(attr: &str, owner: &dyn RuntimePmSysfs, buf: &[u8]) -> Result<(), FsError> {
    match attr {
        // control_store
        "control" => {
            if sysfs_streq(buf, "auto") {
                owner.set_runtime_auto(true)
            } else if sysfs_streq(buf, "on") {
                owner.set_runtime_auto(false)
            } else {
                Err(FsError::InvalidData)
            }
        }
        // autosuspend_delay_ms_store: EIO without autosuspend, then
        // kstrtol + `delay != (int)delay` → EINVAL.
        "autosuspend_delay_ms" => {
            if !owner.sysfs_state().use_autosuspend {
                return Err(eio());
            }
            let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
            let text = text.split('\0').next().unwrap_or(text);
            let delay = narf_filesystem::fsopts::kstrtoint(text, 10).ok_or(FsError::InvalidData)?;
            owner.set_autosuspend_delay_ms(delay)
        }
        // async_store
        "async" => {
            if sysfs_streq(buf, "disabled") {
                Ok(())
            } else if sysfs_streq(buf, "enabled") {
                // LINUX-GAP: an owner with no bus device has no
                // `device_pm` registration that could run asynchronously,
                // and no `power.async_suspend` to keep.
                Err(FsError::Unsupported)
            } else {
                Err(FsError::InvalidData)
            }
        }
        _ => Err(FsError::Unsupported),
    }
}

/// Merge the runtime-PM group into `power` (`sysfs_merge_group(...,
/// &pm_runtime_attr_group)`), each file resolving its owner through
/// `resolve` at every access. Idempotent; leaves a directory that
/// carries [`DRIVER_GROUP_MARKER`] untouched.
pub fn populate_group(power: &Kobject, resolve: Resolve) {
    if power.has_attr(DRIVER_GROUP_MARKER) {
        return;
    }
    for attr in ATTRS {
        let show_owner = resolve.clone();
        let show_fn = move || show(attr, &show_owner().sysfs_state());
        match attr {
            "control" | "autosuspend_delay_ms" | "async" => {
                let store_owner = resolve.clone();
                // Writable, then the fallible show replaces the placeholder
                // (autosuspend_delay_ms reads EIO without autosuspend).
                kobject_add_writable_attr(power, attr, String::new, move |buf| {
                    store(attr, &*store_owner(), buf)
                });
                kobject_add_fallible_attr(power, attr, show_fn);
            }
            _ => kobject_add_fallible_attr(power, attr, show_fn),
        }
    }
}

// ── Owner registry (bus devices) ─────────────────────────────────────

struct Entry {
    addr: BusAddr,
    device: TcbWeak<RuntimePmDevice>,
    driver_policy: bool,
}

static DEVICES: IrqSafeSpinLock<TcbVec<Entry>> = IrqSafeSpinLock::new(TcbVec::new());
/// Functions without an owner on which userspace wrote "auto".
static UNMANAGED_AUTO: IrqSafeSpinLock<TcbVec<BusAddr>> = IrqSafeSpinLock::new(TcbVec::new());

/// Make `rpm` the runtime-PM owner the `power/` group of the bus device at
/// `addr` shows, replacing an earlier one (a rebind).
///
/// A `power/control` write of "auto" made while the function had no owner
/// carries into `rpm`, as Linux's `dev->power.runtime_auto` survives the
/// bind: `pm_runtime_allow` drops the forbid reference a probe leaves
/// held, so the file does not flip back to "on" with no user action. A
/// driver that forbids after registering still wins.
pub fn register(addr: BusAddr, rpm: &TcbArc<RuntimePmDevice>) {
    {
        let mut devices = DEVICES.lock();
        devices.retain(|e| e.addr != addr && e.device.strong_count() > 0);
        devices.push(Entry {
            addr,
            device: TcbArc::downgrade(rpm),
            driver_policy: false,
        });
    }
    let recorded_auto = {
        let mut list = UNMANAGED_AUTO.lock();
        let recorded = list.contains(&addr);
        list.retain(|a| *a != addr);
        recorded
    };
    if recorded_auto {
        rpm.allow();
    }
}

/// The driver publishing its own policy files for `rpm` owns `control`
/// and `autosuspend_delay_ms`: the generic stores refuse with `EBUSY`.
pub fn claim_policy(rpm: &TcbArc<RuntimePmDevice>) {
    let target = TcbArc::downgrade(rpm);
    for entry in DEVICES.lock().iter_mut() {
        if entry.device.ptr_eq(&target) {
            entry.driver_policy = true;
        }
    }
}

/// The owner of `addr`'s group: its registered runtime-PM device, or
/// [`Unmanaged`].
pub fn owner_of(addr: BusAddr) -> Arc<dyn RuntimePmSysfs> {
    let found = DEVICES
        .lock()
        .iter()
        .find(|e| e.addr == addr)
        .and_then(|e| Some((e.device.upgrade()?, e.driver_policy)));
    match found {
        Some((device, driver_policy)) => Arc::new(CoreRpm {
            device,
            driver_policy,
        }),
        None => Arc::new(Unmanaged(addr)),
    }
}

/// [`narf_filesystem::sysfs::PciFunctionHook`]: the function's `power/`
/// directory gets the group (`dpm_sysfs_add`).
fn pci_function_hook(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let power = get_or_create_child(kobj, "power");
    let addr = device.addr;
    populate_group(&power, Arc::new(move || owner_of(addr)));
    add_async_attr(&power, addr);
}

/// `power/async` of a bus device (drivers/base/power/sysfs.c `async_show`
/// / `async_store`, 0644): `power.async_suspend` as
/// [`crate::device_pm::device_async_suspend_enabled`] keeps it.
pub(crate) fn add_async_attr(power: &Kobject, addr: BusAddr) {
    kobject_add_writable_attr(
        power,
        "async",
        move || {
            String::from(if crate::device_pm::device_async_suspend_enabled(addr) {
                "enabled\n"
            } else {
                "disabled\n"
            })
        },
        move |buf| {
            if sysfs_streq(buf, "disabled") {
                crate::device_pm::device_set_async_suspend(addr, false);
                Ok(())
            } else if sysfs_streq(buf, "enabled") {
                crate::device_pm::device_set_async_suspend(addr, true);
                Ok(())
            } else {
                Err(FsError::InvalidData)
            }
        },
    );
}

/// Hook the group into every PCI function's sysfs node, present and
/// future.
pub fn install() {
    narf_filesystem::sysfs::install_pci_function_hook(pci_function_hook);
}

#[doc(hidden)]
pub fn __forget_for_test(addr: BusAddr) {
    DEVICES.lock().retain(|e| e.addr != addr);
    UNMANAGED_AUTO.lock().retain(|a| *a != addr);
}

#[cfg(feature = "kernel-test")]
#[path = "runtime_pm_sysfs_tests.rs"]
mod tests;
