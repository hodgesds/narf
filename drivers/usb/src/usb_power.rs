// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `power/` of a USB device: the runtime-PM group of
//! drivers/base/power/sysfs.c (through
//! [`narf_power::runtime_pm_sysfs`]) plus drivers/usb/core/sysfs.c's
//! `power_attr_group` (`autosuspend`, `level`, `connected_duration`,
//! `active_duration`) and `persist`.
//!
//! NARF's USB runtime suspend is the supervisor's idle pass
//! ([`crate::attach::idle_suspend_pass`]), which selectively suspends the
//! hub port a device hangs from once it has been idle for its delay. The
//! files drive that pass:
//!
//! - `control` / `level` = "on" (`usb_disable_autosuspend`) keeps the
//!   port out of the pass and resumes it if it is suspended; "auto"
//!   (`usb_enable_autosuspend`) lets the pass suspend it;
//! - `autosuspend_delay_ms` / `autosuspend` set the device's idle delay; a
//!   negative delay prevents suspend like a held usage reference
//!   (`update_autosuspend`).
//!
//! Defaults: a device starts with `usbcore.autosuspend`'s delay
//! ([`AUTOSUSPEND_DELAY_S`], as `usb_alloc_dev` does) and with the policy
//! NARF applies to it: "auto" on a hub port, "on" on a root port and
//! for HID devices (Linux's usbhid default is "on" too). An explicit
//! "auto" on a root-port device is honoured by the idle pass, which
//! suspends the root port itself (PLS=U3, wake enables armed, device
//! remote wakeup requested first — #3747); the root-port *default*
//! stays "on" until Daniel calls it.
//!
//! Gaps against Linux (each `// LINUX-GAP` below): "auto" on a HID
//! device behind a hub is recorded but the pass still leaves the
//! device running; `persist` is recorded but NARF has no
//! reset-resume across system sleep, which re-enumerates every
//! device.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;
use narf_power::runtime_pm::RpmStatus;
use narf_power::runtime_pm_sysfs::{self, RpmSysfsState, RuntimePmSysfs};

use crate::usbdev::UsbDev;
use narf_lib::tcb_arena::TcbArc;

/// `usbcore.autosuspend`: the idle delay, in seconds, a newly attached
/// device starts with (`usb_autosuspend_delay`). NARF's default is its
/// idle pass's window, [`crate::attach::IDLE_SUSPEND_NS`].
pub static AUTOSUSPEND_DELAY_S: AtomicI32 =
    AtomicI32::new((crate::attach::IDLE_SUSPEND_NS / 1_000_000_000) as i32);

const DEV_CLASS_HUB: u8 = 0x09;

/// Per-device policy and accounting, keyed by `(controller, slot,
/// generation)`.
#[derive(Copy, Clone, Debug)]
struct Entry {
    key: (u8, u8, u64),
    /// Parent hub slot and port, `None` on a root port.
    hub_port: Option<(u8, u8)>,
    /// xHCI root port the device's branch hangs off.
    root_port: u8,
    /// Device slot (for remote-wakeup arming on root suspend).
    slot: u8,
    /// Config `bmAttributes` remote-wakeup bit, when known.
    remote_wakeup: bool,
    /// Explicit `control` / `level` choice; `None` keeps NARF's default.
    runtime_auto: Option<bool>,
    delay_ms: i32,
    persist: bool,
    /// `USB_QUIRK_RESET_RESUME`: the device needs a reset after resume.
    reset_resume: bool,
    connect_ns: u64,
    suspended: bool,
    since_ns: u64,
    active_ns: u64,
    suspended_ns: u64,
}

impl Entry {
    fn runtime_auto(&self, hid: &[(u8, u8)]) -> bool {
        // Explicit choice wins everywhere (root ports included,
        // #3747); the default is auto only on a non-HID hub port.
        self.runtime_auto
            .unwrap_or_else(|| self.hub_port.is_some_and(|p| !hid.contains(&p)))
    }

    /// Whether the idle pass may suspend the device (`rpm_check_suspend_allowed`).
    /// A `RESET_RESUME` device is never autosuspended: Linux refuses it
    /// unless every interface driver has `reset_resume`
    /// (`autosuspend_check`), and NARF has none.
    fn allows_suspend(&self, hid: &[(u8, u8)]) -> bool {
        self.runtime_auto(hid) && self.delay_ms >= 0 && !self.reset_resume
    }

    fn active_time_ns(&self, now: u64) -> u64 {
        let open = if self.suspended {
            0
        } else {
            now.saturating_sub(self.since_ns)
        };
        self.active_ns + open
    }

    fn suspended_time_ns(&self, now: u64) -> u64 {
        let open = if self.suspended {
            now.saturating_sub(self.since_ns)
        } else {
            0
        };
        self.suspended_ns + open
    }
}

static DEVICES: SharedRegistryLock<Vec<Entry>> = SharedRegistryLock::new(Vec::new());

fn key_of(dev: &UsbDev) -> (u8, u8, u64) {
    (dev.controller, dev.slot, dev.generation)
}

fn entry(key: (u8, u8, u64)) -> Option<Entry> {
    DEVICES.lock().iter().find(|e| e.key == key).copied()
}

fn update(key: (u8, u8, u64), f: impl FnOnce(&mut Entry)) -> Result<Entry, FsError> {
    let mut g = DEVICES.lock();
    let e = g
        .iter_mut()
        .find(|e| e.key == key)
        .ok_or(FsError::NotFound)?;
    f(e);
    Ok(*e)
}

fn kick(controller: u8) {
    if let Some(c) = crate::xhci::controller_by_id(controller) {
        c.kick_supervisor();
    }
}

/// Start tracking `dev` (`usb_alloc_dev` + `usb_new_device`'s runtime-PM
/// setup).
pub(crate) fn track(dev: &UsbDev) {
    let now = narf_time::monotonic_ns();
    let quirks = crate::usb_quirks::of_dev(dev);
    let hub_port = dev
        .parent_slot
        .map(|p| (p, crate::usb_sysfs_ext::port_on_parent(dev)));
    let e = Entry {
        key: key_of(dev),
        hub_port,
        root_port: dev.root_port,
        slot: dev.slot,
        remote_wakeup: dev
            .configs
            .first()
            .is_some_and(|c| c.get(7).is_some_and(|a| a & 0x20 != 0)),
        runtime_auto: None,
        delay_ms: AUTOSUSPEND_DELAY_S
            .load(Ordering::Relaxed)
            .saturating_mul(1000),
        // CONFIG_USB_DEFAULT_PERSIST (usb_detect_quirks): on unless the
        // device may not be reset.
        persist: quirks & crate::usb_quirks::flags::RESET == 0,
        reset_resume: quirks & crate::usb_quirks::flags::RESET_RESUME != 0,
        connect_ns: now,
        suspended: false,
        since_ns: now,
        active_ns: 0,
        suspended_ns: 0,
    };
    let mut g = DEVICES.lock();
    g.retain(|x| !(x.key.0 == e.key.0 && x.key.1 == e.key.1));
    g.push(e);
}

/// Stop tracking `dev` (disconnect).
pub(crate) fn forget(dev: &UsbDev) {
    let key = key_of(dev);
    DEVICES.lock().retain(|e| e.key != key);
}

/// What the driver of the device in slot `slot` knows of it: that it may only sleep
/// when it is told to by hand (Linux's driver leaves out `usb_enable_autosuspend`),
/// or that it needs no reset when it wakes, whatever its other ids say.
pub(crate) fn note_driver_knows(controller: u8, slot: u8, stays_on: bool, no_reset: bool) {
    let mut devices = DEVICES.lock();
    let mut own = devices.iter_mut();
    let Some(entry) = own.find(|e| (e.key.0, e.key.1) == (controller, slot)) else {
        return;
    };
    if stays_on {
        entry.runtime_auto = entry.runtime_auto.or(Some(false));
    }
    entry.reset_resume &= !no_reset;
}

/// The idle pass suspended (`true`) or resumed (`false`) port `port` of
/// hub `hub_slot`: account the time spent in the previous state.
pub(crate) fn note_port_suspend(controller: u8, hub_slot: u8, port: u8, suspended: bool) {
    let now = narf_time::monotonic_ns();
    let mut g = DEVICES.lock();
    for e in g
        .iter_mut()
        .filter(|e| e.key.0 == controller && e.hub_port == Some((hub_slot, port)))
    {
        if e.suspended == suspended {
            continue;
        }
        let spent = now.saturating_sub(e.since_ns);
        if e.suspended {
            e.suspended_ns += spent;
        } else {
            e.active_ns += spent;
        }
        e.suspended = suspended;
        e.since_ns = now;
    }
}

/// Each tracked hub-port device of `controller` and its idle delay in ns,
/// `None` where its policy forbids suspend. The idle pass
/// ([`crate::attach::idle_suspend_candidates_by`]) consults it; take it
/// before the hub registry lock.
pub(crate) fn idle_delays(controller: u8) -> Vec<((u8, u8), Option<u64>)> {
    let hid = crate::hid::hub_ports(controller);
    DEVICES
        .lock()
        .iter()
        .filter(|e| e.key.0 == controller)
        .filter_map(|e| {
            let delay = e
                .allows_suspend(&hid)
                .then(|| u64::from(e.delay_ms.unsigned_abs()) * 1_000_000);
            e.hub_port.map(|p| (p, delay))
        })
        .collect()
}

/// [`idle_delays`] lookup: a port no tracked device sits on keeps the
/// pass's default window.
pub(crate) fn delay_for(delays: &[((u8, u8), Option<u64>)], hub_slot: u8, port: u8) -> Option<u64> {
    delays
        .iter()
        .find(|(p, _)| *p == (hub_slot, port))
        .map_or(Some(crate::attach::IDLE_SUSPEND_NS), |(_, d)| *d)
}

/// Root-port devices of `controller` the idle pass may suspend
/// now: explicit "auto", delay elapsed since connect/last
/// resume, not already suspended. Returns
/// `(root_port, slot, remote_wakeup)`.
pub(crate) fn root_suspend_candidates(controller: u8) -> Vec<(u8, u8, bool)> {
    let now = narf_time::monotonic_ns();
    DEVICES
        .lock()
        .iter()
        .filter(|e| {
            e.key.0 == controller
                && e.hub_port.is_none()
                && !e.suspended
                && e.runtime_auto == Some(true)
                && e.delay_ms >= 0
                && !e.reset_resume
                && now.saturating_sub(e.since_ns)
                    >= u64::from(e.delay_ms.unsigned_abs()) * 1_000_000
        })
        .map(|e| (e.root_port, e.slot, e.remote_wakeup))
        .collect()
}

/// The idle pass suspended/resumed root port `root_port`:
/// account the time spent in the previous state.
pub(crate) fn note_root_port_suspend(controller: u8, root_port: u8, suspended: bool) {
    let now = narf_time::monotonic_ns();
    let mut g = DEVICES.lock();
    for e in g
        .iter_mut()
        .filter(|e| e.key.0 == controller && e.hub_port.is_none() && e.root_port == root_port)
    {
        if e.suspended == suspended {
            continue;
        }
        let spent = now.saturating_sub(e.since_ns);
        if e.suspended {
            e.suspended_ns += spent;
        } else {
            e.active_ns += spent;
        }
        e.suspended = suspended;
        e.since_ns = now;
    }
}

/// Resume every suspended device of `xhci` whose policy no longer allows
/// suspend (`pm_runtime_forbid` and a negative delay resume the device).
/// Run by the supervisor before it pumps the bindings.
pub(crate) async fn resume_forbidden(xhci: &crate::xhci::Xhci) {
    let hid = crate::hid::hub_ports(xhci.id());
    let targets: Vec<(u8, u8)> = DEVICES
        .lock()
        .iter()
        .filter(|e| e.key.0 == xhci.id() && e.suspended && !e.allows_suspend(&hid))
        .filter_map(|e| e.hub_port)
        .collect();
    for (hub_slot, port) in targets {
        crate::attach::resume_port(xhci, hub_slot, port).await;
    }
    let root_targets: Vec<u8> = DEVICES
        .lock()
        .iter()
        .filter(|e| {
            e.key.0 == xhci.id() && e.suspended && e.hub_port.is_none() && !e.allows_suspend(&hid)
        })
        .map(|e| e.root_port)
        .collect();
    for root_port in root_targets {
        if xhci.root_port_resume(root_port).await {
            note_root_port_suspend(xhci.id(), root_port, false);
        }
    }
}

/// The runtime-PM view of one USB device.
#[derive(Debug)]
struct UsbRpm {
    dev: Arc<UsbDev>,
}

impl RuntimePmSysfs for UsbRpm {
    fn sysfs_state(&self) -> RpmSysfsState {
        let Some(e) = entry(key_of(&self.dev)) else {
            return RpmSysfsState::unmanaged(false);
        };
        let hid = crate::hid::hub_ports(self.dev.controller);
        let now = narf_time::monotonic_ns();
        let runtime_auto = e.runtime_auto(&hid);
        RpmSysfsState {
            runtime_error: false,
            // usb_new_device: pm_runtime_enable + pm_runtime_use_autosuspend.
            disabled: false,
            status: if e.suspended {
                RpmStatus::Suspended
            } else {
                RpmStatus::Active
            },
            runtime_auto,
            use_autosuspend: true,
            autosuspend_delay_ms: e.delay_ms,
            // pm_runtime_forbid's reference.
            usage_count: i32::from(!runtime_auto),
            // The interfaces are runtime-PM children that are active
            // whenever the device is.
            active_kids: if e.suspended {
                0
            } else {
                self.dev.interfaces().len() as u32
            },
            active_time_ns: e.active_time_ns(now),
            suspended_time_ns: e.suspended_time_ns(now),
        }
    }

    fn set_runtime_auto(&self, auto: bool) -> Result<(), FsError> {
        set_runtime_auto(&self.dev, auto)
    }

    fn set_autosuspend_delay_ms(&self, delay_ms: i32) -> Result<(), FsError> {
        update(key_of(&self.dev), |e| e.delay_ms = delay_ms)?;
        kick(self.dev.controller);
        Ok(())
    }
}

/// `usb_enable_autosuspend` / `usb_disable_autosuspend`.
// LINUX-GAP: the idle pass leaves hub-port HID devices running
// whatever their policy says; root-port "auto" is honoured.
fn set_runtime_auto(dev: &UsbDev, auto: bool) -> Result<(), FsError> {
    update(key_of(dev), |e| e.runtime_auto = Some(auto))?;
    // A forbidden, suspended device is resumed by the supervisor.
    kick(dev.controller);
    Ok(())
}

/// `sscanf(buf, "%d", ...)`: optional leading whitespace and sign, then
/// at least one digit; anything after the digits is ignored.
fn sscanf_int(buf: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(buf).ok()?.trim_start();
    let (neg, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let v = rest[..digits].bytes().fold(0i64, |acc, d| {
        acc.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    });
    Some(if neg { -v } else { v })
}

/// Populate `power/` under device `dev`'s kobject `k`.
pub(crate) fn publish_device(k: &TcbArc<Kobject>, dev: &Arc<UsbDev>) {
    track(dev);
    let power = get_or_create_child(k, "power");
    {
        let dev = dev.clone();
        runtime_pm_sysfs::populate_group(
            &power,
            Arc::new(move || Arc::new(UsbRpm { dev: dev.clone() }) as Arc<dyn RuntimePmSysfs>),
        );
    }
    let key = key_of(dev);
    // autosuspend_show / autosuspend_store: the delay in whole seconds.
    {
        let dev = dev.clone();
        kobject_add_writable_attr(
            &power,
            "autosuspend",
            move || entry(key).map_or_else(String::new, |e| format!("{}\n", e.delay_ms / 1000)),
            move |buf| {
                let v = sscanf_int(buf).ok_or(FsError::InvalidData)?;
                let max = i64::from(i32::MAX / 1000);
                if v >= max || v <= -max {
                    return Err(FsError::InvalidData);
                }
                UsbRpm { dev: dev.clone() }.set_autosuspend_delay_ms(v as i32 * 1000)
            },
        );
    }
    // level_show / level_store (deprecated spelling of control).
    {
        let dev = dev.clone();
        kobject_add_writable_attr(
            &power,
            "level",
            move || {
                let Some(e) = entry(key) else {
                    return String::new();
                };
                let hid = crate::hid::hub_ports(key.0);
                if e.suspended || e.runtime_auto(&hid) {
                    String::from("auto\n")
                } else {
                    String::from("on\n")
                }
            },
            move |buf| {
                let len = buf.iter().position(|b| *b == b'\n').unwrap_or(buf.len());
                match &buf[..len] {
                    b"on" => set_runtime_auto(&dev, false),
                    b"auto" => set_runtime_auto(&dev, true),
                    _ => Err(FsError::InvalidData),
                }
            },
        );
    }
    kobject_add_attr(&power, "connected_duration", move || {
        entry(key).map_or_else(String::new, |e| {
            let ms = narf_time::monotonic_ns().saturating_sub(e.connect_ns) / 1_000_000;
            format!("{}\n", ms as u32)
        })
    });
    kobject_add_attr(&power, "active_duration", move || {
        entry(key).map_or_else(String::new, |e| {
            let ms = e.active_time_ns(narf_time::monotonic_ns()) / 1_000_000;
            format!("{}\n", ms as u32)
        })
    });
    // add_persist_attributes: hubs are always persistent and get no file.
    if dev.descriptor[4] != DEV_CLASS_HUB {
        kobject_add_writable_attr(
            &power,
            "persist",
            move || entry(key).map_or_else(String::new, |e| format!("{}\n", u32::from(e.persist))),
            move |buf| {
                // persist_store.
                // LINUX-GAP: recorded only; system resume re-enumerates
                // every device rather than reset-resuming it.
                let v = crate::usb_sysfs_ext::kstrtobool(buf)?;
                update(key, |e| e.persist = v).map(|_| ())
            },
        );
    }
}

#[doc(hidden)]
pub fn __note_port_suspend_for_test(controller: u8, hub_slot: u8, port: u8, suspended: bool) {
    note_port_suspend(controller, hub_slot, port, suspended);
}

#[doc(hidden)]
pub fn __reset_for_test() {
    DEVICES.lock().clear();
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A device whose driver knows that it does not wake well stays on until it is
    /// told otherwise, and one that wakes without a reset may sleep.
    fn smoke_usb_power_drivers_know_their_devices() -> TestResult {
        let key = (0xee, 0x77, 1);
        let new = |reset_resume: bool| Entry {
            key,
            hub_port: Some((0x76, 1)),
            root_port: 1,
            slot: key.1,
            remote_wakeup: false,
            runtime_auto: None,
            delay_ms: 2000,
            persist: true,
            reset_resume,
            connect_ns: 0,
            suspended: false,
            since_ns: 0,
            active_ns: 0,
            suspended_ns: 0,
        };
        let after = |entry: Entry, stays_on: bool, no_reset: bool| {
            DEVICES.lock().push(entry);
            note_driver_knows(key.0, key.1, stays_on, no_reset);
            let after = super::entry(key).map(|e| (e.allows_suspend(&[]), e.runtime_auto));
            DEVICES.lock().retain(|e| e.key != key);
            after
        };
        if after(new(false), false, false) != Some((true, None))
            || after(new(false), true, false) != Some((false, Some(false)))
        {
            return TestResult::Fail("only a device that does not wake stays on");
        }
        let chosen = Entry {
            runtime_auto: Some(true),
            ..new(false)
        };
        if after(chosen, true, false) != Some((true, Some(true))) {
            return TestResult::Fail("what was chosen by hand should stay");
        }
        if after(new(true), false, false) != Some((false, None))
            || after(new(true), false, true) != Some((true, None))
        {
            return TestResult::Fail("a device that needs no reset may sleep");
        }
        // Nothing happens to one that is not there.
        note_driver_knows(key.0, key.1, true, true);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/power",
        smoke_usb_power_drivers_know_their_devices
    );
}
