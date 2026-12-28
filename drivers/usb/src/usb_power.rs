// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `power/` of a USB device: the runtime-PM group of
//! drivers/base/power/sysfs.c (through
//! [`narf_power::runtime_pm_sysfs`]) plus drivers/usb/core/sysfs.c's
//! `power_attr_group` (`autosuspend`, `level`, `connected_duration`,
//! `active_duration`) and `persist`, and the wakeup group: whether the device
//! may wake the system from sleep ([`crate::system_sleep`]).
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
//! `persist` says whether a device goes on after a system sleep in which its
//! port lost its power, or its controller was reset ([`crate::reset_resume`]).
//! With `persist` off it is enumerated again as a new device.
//!
//! Gaps against Linux (each `// LINUX-GAP` below): "auto" on a HID
//! device behind a hub is recorded but the pass still leaves the
//! device running.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_bus::wakeup::{self, UsbName, WakeupDevice};
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, pm_wakeup_attr_group, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::runtime_pm::RpmStatus;
use narf_power::runtime_pm_sysfs::{self, RpmSysfsState, RuntimePmSysfs};

use crate::usbdev::UsbDev;
use crate::xhci::PortSpeed;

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
    /// The holder of the device's wakeup source.
    name: UsbName,
    /// The device can wake the host (`device_can_wakeup(&udev->dev)`): the
    /// remote-wakeup bit of its config `bmAttributes`, without
    /// `USB_QUIRK_IGNORE_REMOTE_WAKEUP`.
    remote_wakeup: bool,
    super_speed: bool,
    /// Explicit `control` / `level` choice; `None` keeps NARF's default.
    runtime_auto: Option<bool>,
    delay_ms: i32,
    persist: bool,
    /// `USB_QUIRK_RESET_RESUME`: the device needs a reset after each resume.
    /// It gets one after a system sleep (`reset_resume`).
    reset_resume: bool,
    /// `USB_QUIRK_DISCONNECT_SUSPEND`: the device ends every sleep at once
    /// unless its port is off.
    disconnect: bool,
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
    /// A `RESET_RESUME` device is never autosuspended.
    // LINUX-GAP: `autosuspend_check` allows it if every interface driver has
    // `reset_resume`; the resume of a single port resets nothing here.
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

static DEVICES: IrqSafeSpinLock<Vec<Entry>> = IrqSafeSpinLock::new(Vec::new());

fn key_of(dev: &UsbDev) -> (u8, u8, u64) {
    (dev.controller, dev.slot, dev.generation)
}

fn name_of(dev: &UsbDev) -> UsbName {
    let ports = dev.devpath.split('.').map(|port| port.parse().unwrap_or(0));
    UsbName::new(dev.busnum, ports)
}

/// `usbhid_start`: a boot keyboard may wake the system unless its
/// `power/wakeup` says otherwise.
fn is_boot_keyboard(dev: &UsbDev) -> bool {
    dev.configs.first().is_some_and(|config| {
        crate::usbdev::interfaces_of(config)
            .iter()
            .any(|i| (i.class, i.subclass, i.protocol) == (3, 1, 1))
    })
}

fn entry(key: (u8, u8, u64)) -> Option<Entry> {
    DEVICES.lock().iter().find(|e| e.key == key).copied()
}

fn matching(which: impl Fn(&Entry) -> bool) -> Vec<Entry> {
    let g = DEVICES.lock();
    g.iter().filter(|e| which(e)).copied().collect()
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
        name: name_of(dev),
        remote_wakeup: quirks & crate::usb_quirks::flags::IGNORE_REMOTE_WAKEUP == 0
            && dev
                .configs
                .first()
                .is_some_and(|c| c.get(7).is_some_and(|a| a & 0x20 != 0)),
        super_speed: matches!(dev.speed(), PortSpeed::Super | PortSpeed::SuperPlus),
        runtime_auto: None,
        delay_ms: AUTOSUSPEND_DELAY_S
            .load(Ordering::Relaxed)
            .saturating_mul(1000),
        // CONFIG_USB_DEFAULT_PERSIST (usb_detect_quirks): on unless the
        // device may not be reset.
        persist: quirks & crate::usb_quirks::flags::RESET == 0,
        reset_resume: quirks & crate::usb_quirks::flags::RESET_RESUME != 0,
        disconnect: quirks & crate::usb_quirks::flags::DISCONNECT_SUSPEND != 0,
        connect_ns: now,
        suspended: false,
        since_ns: now,
        active_ns: 0,
        suspended_ns: 0,
    };
    wakeup::usb_device_init_wakeup(e.name, e.remote_wakeup, is_boot_keyboard(dev));
    let mut g = DEVICES.lock();
    g.retain(|x| !(x.key.0 == e.key.0 && x.key.1 == e.key.1));
    g.push(e);
}

/// Stop tracking `dev` (disconnect).
pub(crate) fn forget(dev: &UsbDev) {
    let key = key_of(dev);
    let gone = {
        let mut g = DEVICES.lock();
        let at = g.iter().position(|e| e.key == key);
        at.map(|at| g.remove(at))
    };
    if let Some(gone) = gone {
        wakeup::usb_device_remove_wakeup(gone.name);
    }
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

/// One device in a system sleep.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sleeper {
    pub(crate) slot: u8,
    /// Parent hub slot and port, `None` on a root port.
    pub(crate) hub_port: Option<(u8, u8)>,
    pub(crate) root_port: u8,
    pub(crate) super_speed: bool,
    /// The device offers remote wakeup.
    pub(crate) remote_wakeup: bool,
}

impl From<&Entry> for Sleeper {
    fn from(e: &Entry) -> Self {
        Self {
            slot: e.slot,
            hub_port: e.hub_port,
            root_port: e.root_port,
            super_speed: e.super_speed,
            remote_wakeup: e.remote_wakeup,
        }
    }
}

/// The devices of `controller` that runtime PM has suspended, each hub before
/// what is behind it.
pub(crate) fn suspended_devices(controller: u8) -> Vec<Sleeper> {
    let mut devices: Vec<Sleeper> = matching(|e| e.key.0 == controller && e.suspended)
        .iter()
        .map(Sleeper::from)
        .collect();
    devices.sort_by_key(|d| {
        core::iter::successors(d.hub_port, |&(hub, _)| hub_port_of(controller, hub))
            .take(5)
            .count()
    });
    devices
}

/// The holder of the wakeup source of the device in `(controller, slot)`.
pub(crate) fn wakeup_device(controller: u8, slot: u8) -> Option<WakeupDevice> {
    let g = DEVICES.lock();
    let e = g
        .iter()
        .find(|e| (e.key.0, e.key.1) == (controller, slot))?;
    Some(WakeupDevice::Usb(e.name))
}

/// The devices of `controller` that may wake the system (`device_may_wakeup`).
pub(crate) fn wakeup_devices(controller: u8) -> Vec<Sleeper> {
    matching(|e| e.key.0 == controller)
        .iter()
        .filter(|e| wakeup::device_may_wakeup(WakeupDevice::Usb(e.name)))
        .map(Sleeper::from)
        .collect()
}

/// The devices of `controller` whose port has to be off in a sleep of the
/// system (`USB_QUIRK_DISCONNECT_SUSPEND`). A SuperSpeed port is in U3 then,
/// which is all that `hub_port_disable` does with it.
pub(crate) fn devices_to_cut_off(controller: u8) -> Vec<Sleeper> {
    matching(|e| e.key.0 == controller && e.disconnect && !e.super_speed)
        .iter()
        .map(Sleeper::from)
        .collect()
}

/// `pm_wakeup_event` of `usb_port_resume`: the device on a root port, or on a
/// hub's port, ended the sleep.
fn device_woke(at: impl Fn(&Entry) -> bool) {
    for e in matching(at) {
        wakeup::pm_wakeup_event(WakeupDevice::Usb(e.name), 0);
    }
}

pub(crate) fn root_port_woke(controller: u8, port: u8) {
    device_woke(|e| e.key.0 == controller && e.hub_port.is_none() && e.root_port == port);
}

pub(crate) fn hub_port_woke(controller: u8, hub_slot: u8, port: u8) {
    device_woke(|e| e.key.0 == controller && e.hub_port == Some((hub_slot, port)));
}

/// `udev->persist_enabled`.
pub(crate) fn persist_enabled(dev: &UsbDev) -> bool {
    entry(key_of(dev)).is_some_and(|e| e.persist)
}

/// The slots of all devices of `controller`.
pub(crate) fn slots(controller: u8) -> Vec<u8> {
    matching(|e| e.key.0 == controller)
        .iter()
        .map(|e| e.slot)
        .collect()
}

fn root_hub_device(busnum: u8) -> WakeupDevice {
    WakeupDevice::Usb(UsbName::new(busnum, []))
}

/// `power/wakeup` of root hub `hub`, whose kobject is `k`. It can wake the
/// system (`usb_add_hcd`) unless its controller has a fault there, and does so
/// for a connect or a disconnect once the file says `enabled`.
pub(crate) fn publish_root_hub(k: &Arc<Kobject>, hub: &crate::usbdev::RootHub) {
    let capable = crate::legacy::controller_by_id(hub.controller)
        .is_none_or(|controller| controller.root_hub_can_wake());
    let device = wakeup::usb_device_init_wakeup(UsbName::new(hub.busnum, []), capable, false);
    pm_wakeup_attr_group(k, device, capable);
}

/// `do_remote_wakeup` of a controller's USB 2 or USB 3 root hub.
pub(crate) fn root_hub_may_wake(controller: u8, usb3: bool) -> bool {
    wakeup::device_may_wakeup(root_hub_device(crate::usbdev::bus_number(controller, usb3)))
}

/// `pm_wakeup_event` of `usb_hcd_resume_root_hub`: a port of the root hub ended
/// the sleep.
pub(crate) fn root_hub_woke(controller: u8, usb3: bool) {
    let device = root_hub_device(crate::usbdev::bus_number(controller, usb3));
    wakeup::pm_wakeup_event(device, 0);
}

/// The hub slot and port that the device in `slot` sits on; `None` on a
/// root port.
pub(crate) fn hub_port_of(controller: u8, slot: u8) -> Option<(u8, u8)> {
    DEVICES
        .lock()
        .iter()
        .find(|e| (e.key.0, e.slot) == (controller, slot))
        .and_then(|e| e.hub_port)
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
pub(crate) fn publish_device(k: &Arc<Kobject>, dev: &Arc<UsbDev>) {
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
    // wakeup_sysfs_add: only a device that can wake has the files.
    if let Some(e) = entry(key).filter(|e| e.remote_wakeup) {
        pm_wakeup_attr_group(k, WakeupDevice::Usb(e.name), true);
    }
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
    let gone = core::mem::take(&mut *DEVICES.lock());
    for e in gone {
        wakeup::usb_device_remove_wakeup(e.name);
    }
}
