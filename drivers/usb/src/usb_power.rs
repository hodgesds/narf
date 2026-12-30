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
//! port a device hangs from once it has been idle for its delay
//! ([`crate::autosuspend`]). The files drive that pass:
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
//! for HID devices (Linux's usbhid default is "on" too). A hub is "auto"
//! anywhere, with a delay of zero, as `hub_probe` sets it. An explicit
//! "auto" on a root-port device is honoured by the idle pass, which
//! suspends the root port itself (PLS=U3, wake enables armed, device
//! remote wakeup requested first — #3747); the root-port *default*
//! stays "on" until Daniel calls it.
//!
//! `persist` says whether a device goes on after a system sleep in which its
//! port lost its power, or its controller was reset ([`crate::reset_resume`]).
//! With `persist` off it is enumerated again as a new device.
//!
//! The drivers decide too (`autosuspend_check`): a device stays awake while a
//! driver without autosuspend has it, while somebody uses it, or if a driver
//! needs a wakeup that it cannot give. A hub is in use while a device behind it
//! is awake, and a sound card while a stream is open. A device with `USB_QUIRK_RESET_RESUME`
//! suspends if all of its drivers can go on after a reset, and is reset when it
//! resumes ([`crate::reset_resume::after_port_resume`]).
//!
//! Gaps against Linux (each `// LINUX-GAP` below): "auto" on a HID
//! device behind a hub is recorded but the pass still leaves the
//! device running.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use narf_bus::wakeup::{self, UsbName, WakeupDevice};
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, pm_wakeup_attr_group, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;
use narf_power::runtime_pm::RpmStatus;
use narf_power::runtime_pm_sysfs::{self, RpmSysfsState, RuntimePmSysfs};

use crate::autosuspend::{self, Place};
use crate::usbdev::{Owner, UsbDev};
use crate::xhci::{PortSpeed, MAX_CONTROLLERS};
use narf_lib::tcb_arena::TcbArc;

/// `usbcore.autosuspend`: the idle delay, in seconds, a newly attached
/// device starts with (`usb_autosuspend_delay`). NARF's default is its
/// idle pass's window, [`crate::attach::IDLE_SUSPEND_NS`].
pub static AUTOSUSPEND_DELAY_S: AtomicI32 =
    AtomicI32::new((crate::attach::IDLE_SUSPEND_NS / 1_000_000_000) as i32);

pub(crate) const DEV_CLASS_HUB: u8 = 0x09;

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
    /// `hub_probe` lets it suspend (`usb_enable_autosuspend`).
    hub: bool,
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
    /// When a device on a root port was last used, or a time in the future
    /// until which it stays awake. A hub has this for each of its ports.
    busy_ns: u64,
    /// The device is set to wake the host.
    armed: bool,
    suspended: bool,
    since_ns: u64,
    active_ns: u64,
    suspended_ns: u64,
}

impl Entry {
    fn runtime_auto(&self, hid: &[(u8, u8)]) -> bool {
        // Explicit choice wins everywhere (root ports included,
        // #3747); the default is auto for a hub, and on a non-HID hub port.
        self.runtime_auto
            .unwrap_or_else(|| self.hub || self.hub_port.is_some_and(|p| !hid.contains(&p)))
    }

    /// When the idle time of a device on a root port ends.
    fn root_expiry_ns(&self) -> u64 {
        let delay = u64::from(self.delay_ms.unsigned_abs()) * 1_000_000;
        self.busy_ns.saturating_add(delay)
    }

    fn place(&self) -> Place {
        self.hub_port
            .map_or(Place::Root(self.root_port), |(hub, port)| {
                Place::Hub(hub, port)
            })
    }

    /// Whether the idle pass may suspend the device: its policy
    /// (`rpm_check_suspend_allowed`) and its drivers ([`autosuspend_check`]).
    /// Takes the locks of the drivers.
    fn allows_suspend(&self, hid: &[(u8, u8)]) -> bool {
        self.runtime_auto(hid) && self.delay_ms >= 0 && self.wakeup_if_idle().is_some()
    }

    /// `autosuspend_check` on this device: `None` if it has to stay awake, else
    /// whether it needs remote wakeup in its sleep.
    fn wakeup_if_idle(&self) -> Option<bool> {
        let (controller, slot, _) = self.key;
        if crate::usbfs::keeps_awake(controller, slot) {
            return None;
        }
        let dev = crate::usbdev::find(controller, slot);
        let drivers: Vec<DriverPm> = dev.map_or_else(Vec::new, |dev| {
            let claims = dev.claims();
            claims.iter().map(|(_, o)| DriverPm::of(&dev, o)).collect()
        });
        autosuspend_check(&drivers, self.reset_resume, self.remote_wakeup)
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

/// What `autosuspend_check` asks about the driver of an interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverPm {
    /// The driver has `supports_autosuspend`, and nobody uses the device
    /// through it (`usage_count`).
    pub(crate) idle: bool,
    pub(crate) needs_remote_wakeup: bool,
    pub(crate) reset_resume: bool,
}

impl DriverPm {
    /// A driver without autosuspend: its interface is always active.
    pub(crate) const ACTIVE: Self = Self {
        idle: false,
        needs_remote_wakeup: false,
        reset_resume: false,
    };

    const fn idle(needs_remote_wakeup: bool, reset_resume: bool) -> Self {
        Self {
            idle: true,
            needs_remote_wakeup,
            reset_resume,
        }
    }

    /// The driver `owner` of an interface of `dev`. One that resumes its port
    /// before it uses the device supports autosuspend here. The network, video
    /// and Bluetooth drivers have a say in the idle pass as well
    /// (`class_registry::dispatch_suspend`).
    fn of(dev: &UsbDev, owner: &Owner) -> Self {
        let (controller, slot) = (dev.controller, dev.slot);
        match *owner {
            // The file itself counts (`usbfs::keeps_awake`).
            Owner::File(_) => Self::idle(false, false),
            // `uas` has no autosuspend.
            Owner::Driver("usb-storage") if !crate::msc::uses_uas(controller, slot) => {
                Self::idle(false, true)
            }
            Owner::Driver("uvcvideo" | "cdc_acm") => Self::idle(false, true),
            Owner::Driver("usbserial_generic") => {
                Self::idle(false, crate::serial::port::reset_resumes(controller, slot))
            }
            Owner::Driver("cdc_ether" | "usbhid") => Self::idle(true, true),
            Owner::Driver("hub") => Self {
                idle: autosuspend::hub_is_idle(dev),
                ..Self::idle(true, true)
            },
            Owner::Driver("snd-usb-audio") => Self {
                idle: !crate::uac::is_used(controller, slot),
                ..Self::idle(false, true)
            },
            Owner::Driver("btusb") => Self::idle(true, false),
            Owner::Driver("narf_module") if crate::r8152::is_bound(controller, slot) => {
                Self::idle(true, true)
            }
            // A loadable module, or one of the drivers that keep their
            // device awake.
            Owner::Driver("narf_module") => crate::module_datapath::autosuspend(
                crate::class_registry::module_usb_token(controller, slot),
            ),
            Owner::Driver(_) => Self::ACTIVE,
        }
    }
}

/// `autosuspend_check`: `None` if the device has to stay awake because of
/// `drivers`, else whether it needs remote wakeup in its sleep. `resets` is
/// `USB_QUIRK_RESET_RESUME`, and `can_wake` `device_can_wakeup`.
pub(crate) fn autosuspend_check(
    drivers: &[DriverPm],
    resets: bool,
    can_wake: bool,
) -> Option<bool> {
    let wakes = drivers.iter().any(|driver| driver.needs_remote_wakeup);
    // A reset loses the wakeup, and what the driver knows of the device.
    let survive = |driver: &DriverPm| driver.reset_resume && !driver.needs_remote_wakeup;
    let ready = drivers
        .iter()
        .all(|driver| driver.idle && (!resets || survive(driver)));
    (ready && (can_wake || !wakes)).then_some(wakes)
}

static DEVICES: SharedRegistryLock<Vec<Entry>> = SharedRegistryLock::new(Vec::new());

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
    let hub = dev.descriptor[4] == DEV_CLASS_HUB
        || dev.interfaces().iter().any(|i| i.class == DEV_CLASS_HUB);
    let default_delay_ms = AUTOSUSPEND_DELAY_S
        .load(Ordering::Relaxed)
        .saturating_mul(1000);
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
        hub,
        runtime_auto: None,
        // hub_probe: a hub needs no delay, unless autosuspend is off.
        delay_ms: if hub {
            default_delay_ms.min(0)
        } else {
            default_delay_ms
        },
        // CONFIG_USB_DEFAULT_PERSIST (usb_detect_quirks): on unless the
        // device may not be reset.
        persist: quirks & crate::usb_quirks::flags::RESET == 0,
        reset_resume: quirks & crate::usb_quirks::flags::RESET_RESUME != 0,
        disconnect: quirks & crate::usb_quirks::flags::DISCONNECT_SUSPEND != 0,
        connect_ns: now,
        busy_ns: now,
        armed: false,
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
    matching(|e| e.key.0 == controller && e.hub_port.is_some())
        .iter()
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

/// The devices on root ports of `controller` that are awake and may suspend
/// after their delay: hubs, and those with an explicit "auto".
fn idle_on_root_ports(controller: u8) -> Vec<Entry> {
    let mut idle = matching(|e| {
        e.key.0 == controller && e.hub_port.is_none() && !e.suspended && e.runtime_auto(&[])
    });
    idle.retain(|e| e.allows_suspend(&[]));
    idle
}

/// The root ports of `controller` whose device the idle pass may suspend now.
pub(crate) fn root_suspend_candidates(controller: u8) -> Vec<u8> {
    let now = narf_time::monotonic_ns();
    let mut idle = idle_on_root_ports(controller);
    idle.retain(|e| now >= e.root_expiry_ns());
    idle.iter().map(|e| e.root_port).collect()
}

/// When [`root_suspend_candidates`] next has one.
pub(crate) fn next_root_suspend_ns(controller: u8) -> Option<u64> {
    let idle = idle_on_root_ports(controller);
    idle.iter().map(Entry::root_expiry_ns).min()
}

/// The root ports of `controller` whose device runtime PM has suspended.
pub(crate) fn sleeping_root_ports(controller: u8) -> Vec<u8> {
    let g = DEVICES.lock();
    g.iter()
        .filter(|e| e.key.0 == controller && e.hub_port.is_none() && e.suspended)
        .map(|e| e.root_port)
        .collect()
}

/// `autosuspend_check` for `dev`: `None` if it has to stay awake, else whether
/// it needs remote wakeup in its sleep.
pub(crate) fn wakeup_if_idle(dev: &UsbDev) -> Option<bool> {
    let hid = crate::hid::hub_ports(dev.controller);
    let e = entry(key_of(dev))?;
    if !e.runtime_auto(&hid) || e.delay_ms < 0 {
        return None;
    }
    e.wakeup_if_idle()
}

fn at(controller: u8, place: Place) -> Option<Entry> {
    let g = DEVICES.lock();
    g.iter()
        .find(|e| e.key.0 == controller && e.place() == place)
        .copied()
}

pub(crate) fn slot_at(controller: u8, place: Place) -> Option<u8> {
    at(controller, place).map(|e| e.slot)
}

pub(crate) fn sleeper_at(controller: u8, place: Place) -> Option<Sleeper> {
    at(controller, place).as_ref().map(Sleeper::from)
}

/// The port that the device in `slot` is on.
pub(crate) fn place_of(controller: u8, slot: u8) -> Option<Place> {
    let g = DEVICES.lock();
    g.iter()
        .find(|e| (e.key.0, e.slot) == (controller, slot))
        .map(Entry::place)
}

/// `usb_mark_last_busy` for the device on a root port.
pub(crate) fn mark_root_busy(controller: u8, port: u8, ns: u64) {
    let mut g = DEVICES.lock();
    let device = g
        .iter_mut()
        .find(|e| e.key.0 == controller && e.place() == Place::Root(port));
    if let Some(e) = device {
        e.busy_ns = ns;
    }
}

/// Whether the device in `slot` is set to wake the host while the system runs.
pub(crate) fn is_armed(controller: u8, slot: u8) -> bool {
    let g = DEVICES.lock();
    g.iter()
        .any(|e| (e.key.0, e.slot) == (controller, slot) && e.armed)
}

pub(crate) fn set_armed(controller: u8, slot: u8, armed: bool) {
    let mut g = DEVICES.lock();
    let device = g
        .iter_mut()
        .find(|e| (e.key.0, e.slot) == (controller, slot));
    if let Some(e) = device {
        e.armed = armed;
    }
}

/// The controllers on which somebody stopped to use a device.
static PUT: [AtomicBool; MAX_CONTROLLERS] = [const { AtomicBool::new(false) }; MAX_CONTROLLERS];

/// The end of `usb_autosuspend_device` or `usb_autopm_put_interface`: nobody
/// uses the device in `slot` any more. Its idle time starts, and the supervisor
/// learns when it ends.
pub(crate) fn put(controller: u8, slot: u8) {
    let Some(place) = place_of(controller, slot) else {
        return;
    };
    autosuspend::mark_busy(controller, place, narf_time::monotonic_ns());
    if let Some(put) = PUT.get(usize::from(controller)) {
        put.store(true, Ordering::SeqCst);
    }
    kick(controller);
}

/// Whether [`put`] ran on `controller` since the last call.
pub(crate) fn take_put(controller: u8) -> bool {
    PUT.get(usize::from(controller))
        .is_some_and(|put| put.swap(false, Ordering::SeqCst))
}

/// The device on port `port` of hub `hub_slot`.
pub(crate) fn slot_on(controller: u8, hub_slot: u8, port: u8) -> Option<u8> {
    let g = DEVICES.lock();
    g.iter()
        .find(|e| e.key.0 == controller && e.hub_port == Some((hub_slot, port)))
        .map(|e| e.slot)
}

/// The device on port `port` of hub `hub_slot`, if it needs a reset when that
/// port resumes (`USB_QUIRK_RESET_RESUME`).
pub(crate) fn resets_on_resume(controller: u8, hub_slot: u8, port: u8) -> Option<u8> {
    let g = DEVICES.lock();
    g.iter()
        .find(|e| e.key.0 == controller && e.hub_port == Some((hub_slot, port)))
        .filter(|e| e.reset_resume)
        .map(|e| e.slot)
}

/// Resume the device on root port `root_port` if runtime PM has suspended it
/// there. One with `USB_QUIRK_RESET_RESUME` is reset.
pub(crate) async fn resume_root_device(xhci: &crate::xhci::Xhci, root_port: u8) {
    if !autosuspend::wake(xhci, Place::Root(root_port)).await {
        return;
    }
    let on_port =
        |e: &Entry| e.key.0 == xhci.id() && e.hub_port.is_none() && e.root_port == root_port;
    for e in matching(on_port) {
        if e.reset_resume {
            if let Some(_turn) = crate::reset_resume::ResumeTurn::take(xhci.id(), e.slot) {
                crate::reset_resume::after_port_resume(xhci, e.slot).await;
            }
        }
        if let Some(dev) = crate::usbdev::find(xhci.id(), e.slot) {
            let _ = crate::usb2_lpm::enable(xhci, &dev).await;
        }
        crate::uac::autoresumed(xhci.id(), e.slot).await;
        crate::usbfs::notify_resume(xhci.id(), Some(e.slot));
    }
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
pub(crate) fn publish_root_hub(k: &TcbArc<Kobject>, hub: &crate::usbdev::RootHub) {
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

/// Whether runtime PM has suspended the device in `slot`.
pub(crate) fn is_suspended(controller: u8, slot: u8) -> bool {
    let g = DEVICES.lock();
    g.iter()
        .any(|e| (e.key.0, e.key.1) == (controller, slot) && e.suspended)
}

/// Whether the device in `slot` sleeps while the system runs, or is about to.
pub(crate) fn is_down(controller: u8, slot: u8) -> bool {
    place_of(controller, slot).is_some_and(|place| autosuspend::is_down(controller, place))
}

/// `usb_autoresume_device`: wake `dev` if runtime PM has suspended it, or is
/// about to. Its idle time starts anew.
pub(crate) async fn autoresume(dev: &UsbDev) {
    let place = entry(key_of(dev)).map(|e| e.place());
    let Some(place) = place.filter(|&place| autosuspend::is_down(dev.controller, place)) else {
        return;
    };
    if let Some(xhci) = crate::xhci::controller_by_id(dev.controller) {
        resume_at(&xhci, place).await;
    }
}

/// Resume the device at `place`. Its idle time starts, whether a driver uses it
/// now or not.
pub(crate) async fn resume_at(xhci: &crate::xhci::Xhci, place: Place) {
    match place {
        Place::Hub(hub_slot, port) => {
            crate::attach::resume_port(xhci, hub_slot, port).await;
            crate::attach::mark_port_activity(xhci.id(), hub_slot, port);
        }
        Place::Root(port) => resume_root_device(xhci, port).await,
    }
}

/// Resume every suspended device of `xhci` whose policy no longer allows
/// suspend (`pm_runtime_forbid` and a negative delay resume the device).
/// Run by the supervisor before it pumps the bindings.
pub(crate) async fn resume_forbidden(xhci: &crate::xhci::Xhci) {
    let hid = crate::hid::hub_ports(xhci.id());
    for e in matching(|e| e.key.0 == xhci.id() && e.suspended) {
        if !e.allows_suspend(&hid) {
            resume_at(xhci, e.place()).await;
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
            // whenever the device is. So are the devices behind a hub.
            active_kids: if e.suspended {
                0
            } else {
                let (controller, slot, _) = e.key;
                let behind = matching(|child| {
                    child.key.0 == controller
                        && child.hub_port.is_some_and(|(hub, _)| hub == slot)
                        && !child.suspended
                });
                (self.dev.interfaces().len() + behind.len()) as u32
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
    crate::usb2_lpm::publish_device(&power, dev);
    crate::usb3_lpm::publish_device(&power, dev);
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
            name: UsbName::new(0xee, [1]),
            remote_wakeup: false,
            super_speed: false,
            hub: false,
            runtime_auto: None,
            delay_ms: 2000,
            persist: true,
            reset_resume,
            disconnect: false,
            connect_ns: 0,
            busy_ns: 0,
            armed: false,
            suspended: false,
            since_ns: 0,
            active_ns: 0,
            suspended_ns: 0,
        };
        let after = |entry: Entry, stays_on: bool, no_reset: bool| {
            DEVICES.lock().push(entry);
            note_driver_knows(key.0, key.1, stays_on, no_reset);
            let after = super::entry(key);
            let after = after.map(|e| (e.allows_suspend(&[]), e.runtime_auto, e.reset_resume));
            DEVICES.lock().retain(|e| e.key != key);
            after
        };
        if after(new(false), false, false) != Some((true, None, false))
            || after(new(false), true, false) != Some((false, Some(false), false))
        {
            return TestResult::Fail("only a device that does not wake stays on");
        }
        let chosen = Entry {
            runtime_auto: Some(true),
            ..new(false)
        };
        if after(chosen, true, false) != Some((true, Some(true), false)) {
            return TestResult::Fail("what was chosen by hand should stay");
        }
        // Whether the reset keeps it awake is up to its drivers, of which it has none here
        // (`autosuspend_check`).
        if after(new(true), false, false) != Some((true, None, true))
            || after(new(true), false, true) != Some((true, None, false))
        {
            return TestResult::Fail("only a driver that says so spares its device the reset");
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
