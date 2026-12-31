// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB device and interface authorization (drivers/usb/core/sysfs.c,
//! hub.c `usb_authorize_device` / `usb_deauthorize_device`, message.c
//! `usb_authorize_interface` / `usb_deauthorize_interface`): the gates
//! USBGuard drives.
//!
//! - Each bus has a policy, `hcd->dev_policy` (`authorized_default` on its
//!   root hub), which starts as `usbcore.authorized_default`
//!   ([`AUTHORIZED_DEFAULT`]) and decides whether a newly attached device
//!   is authorized (`usb_dev_authorized`). An unauthorized device is
//!   addressed and registered, its descriptors are readable, but it stays
//!   unconfigured and no class driver binds (`usb_generic_driver_probe`).
//! - Writing a device's `authorized` changes it in place, as Linux does:
//!   0 unbinds every class driver, removes the interfaces and unconfigures
//!   the device (`usb_set_configuration(udev, -1)`), 1 chooses and sets a
//!   configuration and binds drivers again. The device keeps its slot,
//!   address and device number; only its interfaces come and go, with
//!   their remove / add uevents. A decision belongs to its device: it ends
//!   when the device is unplugged or could not be attached, and after a
//!   controller reset it holds only for a device with the same descriptors
//!   and serial number (hub.c `descriptors_changed`).
//! - Each interface has `authorized`, initialized from the bus's
//!   `interface_authorized_default` when its configuration is set. An
//!   unauthorized interface binds no driver and usbfs cannot claim it
//!   (`-ENODEV`). Writing 0 unbinds its driver (`usb_forced_unbind_intf`);
//!   writing 1 only allows binding again, which `/sys/bus/usb/drivers_probe`
//!   asks for.
//! - A root hub's `authorized` unconfigures or configures it like any
//!   device: its interface and ports go and its devices are disconnected,
//!   or they come back and its ports are enumerated again.
//!
//! The supervisor carries out each change ([`run_pending`], and
//! `legacy::run_authorization` on EHCI, OHCI and UHCI), since it owns the
//! controller's enumeration state.
//!
//! Gaps against Linux (each `// LINUX-GAP` below):
//! - a store returns before the supervisor has acted;
//! - NARF's class drivers bind whole devices, so deauthorizing one
//!   interface of such a binding unbinds the driver from all of them and
//!   binds the device again without the deauthorized interface; an
//!   interface can be probed alone only by raw HID (usbhid) or when the
//!   whole device is unbound;
//! - an endpoint a driver keeps busy cannot be dropped from the
//!   controller: deauthorizing that device falls back to re-enumerating
//!   it, which gives it the next device number;
//! - `USB_DEVICE_AUTHORIZE_INTERNAL` authorizes nothing, because no port
//!   is known to be hard-wired (NARF reads no ACPI `_UPC` / `_PLD`), as on
//!   Linux without that firmware data.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_filesystem::sysfs::{kobject_add_attr_mode, kobject_add_writable_attr, Kobject};
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

use crate::usb_intf::{key, DevKey};
use crate::usbdev::{RootHub, UsbDev};
use crate::xhci::{route_port, Route};

/// `USB_DEVICE_AUTHORIZE_NONE`.
pub const AUTHORIZE_NONE: u32 = 0;
/// `USB_DEVICE_AUTHORIZE_ALL`.
pub const AUTHORIZE_ALL: u32 = 1;
/// `USB_DEVICE_AUTHORIZE_INTERNAL`: only devices on hard-wired ports.
pub const AUTHORIZE_INTERNAL: u32 = 2;

/// `usbcore.authorized_default` (`CONFIG_USB_DEFAULT_AUTHORIZATION_MODE`
/// 1), which a bus takes as its policy when it appears ([`policy_from_param`]).
pub static AUTHORIZED_DEFAULT: AtomicI32 = AtomicI32::new(1);

/// `usb_add_hcd`'s switch from the module parameter to `dev_policy`.
pub fn policy_from_param(param: i32) -> u32 {
    match param {
        0 => AUTHORIZE_NONE,
        2 => AUTHORIZE_INTERNAL,
        _ => AUTHORIZE_ALL,
    }
}

/// `hcd->dev_policy` per bus number, set the first time the bus is seen.
static BUS_POLICY: SharedRegistryLock<Vec<(u8, u32)>> = SharedRegistryLock::new(Vec::new());

/// A bus's root hub state.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Bus {
    busnum: u8,
    controller: u8,
    /// The root hub's `authorized`.
    authorized: bool,
    /// What the root hub's configuration reflects.
    pub(crate) applied: bool,
    /// `HCD_FLAG_INTF_AUTHORIZED`, set by `usb_add_hcd`.
    intf_default: bool,
}

static BUSES: SharedRegistryLock<Vec<Bus>> = SharedRegistryLock::new(Vec::new());

pub(crate) fn with_bus<R>(busnum: u8, f: impl FnOnce(&mut Bus) -> R) -> R {
    let mut g = BUSES.lock();
    if let Some(b) = g.iter_mut().find(|b| b.busnum == busnum) {
        return f(b);
    }
    g.push(Bus {
        busnum,
        controller: u8::MAX,
        authorized: true,
        applied: true,
        intf_default: true,
    });
    let last = g.len() - 1;
    f(&mut g[last])
}

/// A device location: controller, xHCI root port, route string.
type Loc = (u8, u8, Route);

#[derive(Clone, Debug)]
struct Decision {
    loc: Loc,
    /// `udev->authorized`: changes as soon as it is written.
    authorized: bool,
    /// What the device's configuration and bindings reflect.
    applied: bool,
    /// The device it was made for, once a controller reset has every device
    /// enumerated again. Ports read empty and changed for a while after the
    /// reset, so such a decision waits for the next device there, which
    /// [`admit`] and [`confirm`] compare with this one.
    was: Option<Arc<UsbDev>>,
    /// Since when a root port (false) or a hub's port (true) has been seen
    /// empty while `was` waits.
    empty_since: Option<(bool, u64)>,
}

/// `HUB_DEBOUNCE_TIMEOUT`: a port that reads empty for longer after a
/// controller reset has lost its device.
const PORT_EMPTY_NS: u64 = 2_000_000_000;

impl Decision {
    /// Whether the decision outlives a look at its port, `by_hub` from a
    /// hub's walk.
    fn survives(&mut self, connected: bool, by_hub: bool) -> bool {
        if self.was.is_none() {
            return connected;
        }
        let now = narf_time::monotonic_ns();
        let expired = self
            .empty_since
            .is_some_and(|(hub, at)| hub == by_hub && now.saturating_sub(at) > PORT_EMPTY_NS);
        if connected {
            self.empty_since = self.empty_since.filter(|(hub, _)| *hub != by_hub);
        } else if self.empty_since.is_none_or(|(hub, _)| hub != by_hub) {
            self.empty_since = Some((by_hub, now));
        }
        !expired
    }
}

static DEVICES: SharedRegistryLock<Vec<Decision>> = SharedRegistryLock::new(Vec::new());

/// `intf->authorized` of each interface of each configured device.
static INTERFACES: SharedRegistryLock<Vec<(DevKey, u8, bool)>> =
    SharedRegistryLock::new(Vec::new());

/// Interface work for the supervisor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Job {
    /// `usb_forced_unbind_intf`: the interface was deauthorized.
    Unbind(DevKey, u8),
    /// `drivers_probe` named the interface.
    Probe(DevKey, u8),
}

static JOBS: SharedRegistryLock<Vec<Job>> = SharedRegistryLock::new(Vec::new());

fn kick(controller: u8) {
    if let Some(c) = crate::xhci::controller_by_id(controller) {
        c.kick_supervisor();
    }
}

/// Bus `busnum`'s policy.
pub fn bus_policy(busnum: u8) -> u32 {
    let mut g = BUS_POLICY.lock();
    if let Some((_, p)) = g.iter().find(|(b, _)| *b == busnum) {
        return *p;
    }
    let p = policy_from_param(AUTHORIZED_DEFAULT.load(Ordering::Relaxed));
    g.push((busnum, p));
    p
}

fn set_bus_policy(busnum: u8, policy: u32) {
    let mut g = BUS_POLICY.lock();
    match g.iter_mut().find(|(b, _)| *b == busnum) {
        Some((_, p)) => *p = policy,
        None => g.push((busnum, policy)),
    }
}

/// `usb_dev_authorized` for a new device on bus `busnum`.
fn policy_admits(busnum: u8) -> bool {
    match bus_policy(busnum) {
        AUTHORIZE_ALL => true,
        // LINUX-GAP: no port is known to be hard-wired.
        AUTHORIZE_INTERNAL => false,
        _ => false,
    }
}

/// Whether two device descriptors are the same device's. `usbdev` sets the
/// number of configurations (the last byte) of a device that claims none.
pub(crate) fn same_descriptor(was: &[u8; 18], now: &[u8; 18]) -> bool {
    was[..17] == now[..17] && (was[17] == now[17] || now[17] == 0)
}

/// `usb_dev_authorized` for a device with `descriptor` about to be
/// registered at `loc` on bus `busnum`; records the answer [`authorized`]
/// reports. A decision written for the location before (a device
/// re-enumerated in its place) still holds, but not for another device
/// found there after a controller reset. [`confirm`] looks at the rest of
/// the descriptors.
pub(crate) fn admit(busnum: u8, loc: Loc, descriptor: &[u8; 18]) -> bool {
    let policy = policy_admits(busnum);
    let mut g = DEVICES.lock();
    let old = g.iter().position(|d| d.loc == loc).map(|i| g.remove(i));
    let kept = old.filter(|d| {
        d.was
            .as_ref()
            .is_none_or(|was| same_descriptor(&was.descriptor, descriptor))
    });
    let (authorized, was) = match kept {
        Some(d) => (d.authorized, d.was),
        None => (policy, None),
    };
    g.push(Decision {
        loc,
        authorized,
        applied: authorized,
        was,
        empty_since: None,
    });
    authorized
}

/// `descriptors_changed` for `dev`, registered after [`admit`]: whether it
/// may be configured. A decision from before a controller reset ends here
/// if the device's configurations, BOS or serial number are others.
pub(crate) fn confirm(dev: &UsbDev) -> bool {
    let policy = policy_admits(dev.busnum);
    let loc = loc_of(dev);
    let mut g = DEVICES.lock();
    let Some(d) = g.iter_mut().find(|d| d.loc == loc) else {
        return policy;
    };
    if let Some(was) = d.was.take() {
        if was.configs != dev.configs || was.bos != dev.bos || was.serial != dev.serial {
            d.authorized = policy;
        }
    }
    d.applied = d.authorized;
    d.authorized
}

/// `controller` was reset and its devices are about to be enumerated
/// again: each decision goes on only for the device it was made for. Runs
/// while [`crate::usbdev`] still knows them.
pub(crate) fn controller_reset(controller: u8) {
    controller_reset_except(controller, &[]);
}

/// [`controller_reset`] where the devices in the slots `keep` stay registered.
/// Their decisions stay as they are.
pub(crate) fn controller_reset_except(controller: u8, keep: &[u8]) {
    let devices = crate::usbdev::all();
    DEVICES.lock().retain_mut(|d| {
        if d.loc.0 != controller {
            return true;
        }
        if let Some(dev) = devices.iter().find(|dev| loc_of(dev) == d.loc) {
            if keep.contains(&dev.slot) {
                return true;
            }
            d.was = Some(dev.clone());
        }
        d.empty_since = None;
        d.was.is_some()
    });
}

/// The device at `loc` could not be attached. What comes there next is a
/// new device to Linux, so an approval ends; a refusal stays until the
/// port is seen empty. After a controller reset the device is tried again
/// (`PORT_INIT_TRIES`), and compared when it answers.
pub(crate) fn attach_failed(loc: Loc) {
    DEVICES
        .lock()
        .retain(|d| d.loc != loc || !d.authorized || d.was.is_some());
}

/// `connected` are `controller`'s root ports with a device: the decisions
/// for every other port end.
pub(crate) fn root_ports_seen(controller: u8, connected: &[u8]) {
    DEVICES.lock().retain_mut(|d| {
        let there = connected.contains(&d.loc.1);
        d.loc.0 != controller || d.survives(there, false)
    });
}

/// A root port without an attached device reported a connect change
/// (`C_PORT_CONNECTION`): what is there now is a new device.
pub(crate) fn root_port_changed(controller: u8, root_port: u8) {
    DEVICES
        .lock()
        .retain(|d| d.loc.0 != controller || d.loc.1 != root_port || d.was.is_some());
}

/// The hub at `(root_port, route)`, `tier` hubs below the root port, was
/// walked: `connected` are those of its `ports` ports with a device. The
/// decisions for its empty ports end.
pub(crate) fn hub_ports_seen(
    controller: u8,
    (root_port, route, tier): (u8, Route, u32),
    ports: u8,
    connected: &[u8],
) {
    let child = |port: u8| crate::xhci::Topology::for_downstream(route, tier, port).route_string;
    let present: Vec<Route> = connected.iter().map(|&p| child(p)).collect();
    let empty: Vec<Route> = (1..=ports)
        .map(child)
        .filter(|r| !present.contains(r))
        .collect();
    DEVICES.lock().retain_mut(|d| {
        let gone = empty.iter().any(|&port| under(d.loc.2, port));
        d.loc.0 != controller
            || d.loc.1 != root_port
            || (!gone && !present.contains(&d.loc.2))
            || d.survives(!gone, true)
    });
}

/// The device at `loc`'s `authorized` (Linux changes `udev->authorized`
/// before it acts on it).
pub fn authorized(loc: Loc) -> bool {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.loc == loc)
        .is_none_or(|d| d.authorized)
}

fn loc_of(dev: &UsbDev) -> Loc {
    (dev.controller, dev.root_port, dev.route)
}

/// Whether `route` lies at or below `prefix` (both on one root port).
fn under(route: Route, prefix: Route) -> bool {
    (0..5)
        .map(|tier| (route_port(route, tier), route_port(prefix, tier)))
        .take_while(|(_, want)| *want != 0)
        .all(|(port, want)| port == want)
}

/// The device at `(root_port, route)` of `controller` was unplugged: its
/// decision, and those of everything below it, end with it.
pub(crate) fn port_disconnected(controller: u8, root_port: u8, route: Route) {
    let gone = |loc: &Loc| loc.0 == controller && loc.1 == root_port && under(loc.2, route);
    DEVICES.lock().retain(|d| !gone(&d.loc));
}

/// The devices below the hub at `(root_port, route)` were disconnected
/// (the hub was unconfigured): their decisions end.
pub(crate) fn forget_below(controller: u8, root_port: u8, route: Route) {
    let gone = |loc: &Loc| {
        loc.0 == controller && loc.1 == root_port && loc.2 != route && under(loc.2, route)
    };
    DEVICES.lock().retain(|d| !gone(&d.loc));
}

/// `authorized_store`: record the decision and have the supervisor apply
/// it if it changes anything.
// LINUX-GAP: the supervisor acts after the store returns.
fn request(loc: Loc, value: bool) {
    let changed = {
        let mut g = DEVICES.lock();
        match g.iter_mut().find(|d| d.loc == loc) {
            Some(d) => {
                d.authorized = value;
                d.authorized != d.applied
            }
            None => {
                g.push(Decision {
                    loc,
                    authorized: value,
                    applied: true,
                    was: None,
                    empty_since: None,
                });
                !value
            }
        }
    };
    if changed {
        kick(loc.0);
    }
}

/// The decisions on `controller` its devices do not reflect yet.
pub(crate) fn device_work(controller: u8) -> Vec<(Loc, bool)> {
    DEVICES
        .lock()
        .iter()
        .filter(|d| d.loc.0 == controller && d.authorized != d.applied)
        .map(|d| (d.loc, d.authorized))
        .collect()
}

pub(crate) fn mark_applied(loc: Loc, value: bool) {
    if let Some(d) = DEVICES.lock().iter_mut().find(|d| d.loc == loc) {
        d.applied = value;
    }
}

// ── Root hubs ───────────────────────────────────────────────────────

/// Root hub `busnum`'s `authorized`.
pub fn root_hub_authorized(busnum: u8) -> bool {
    with_bus(busnum, |b| b.authorized)
}

pub(crate) fn root_hub_work(controller: u8) -> Vec<(u8, bool)> {
    BUSES
        .lock()
        .iter()
        .filter(|b| b.controller == controller && b.authorized != b.applied)
        .map(|b| (b.busnum, b.authorized))
        .collect()
}

/// `interface_authorized_default` of bus `busnum`.
pub fn interface_default(busnum: u8) -> bool {
    with_bus(busnum, |b| b.intf_default)
}

// ── Interfaces ──────────────────────────────────────────────────────

/// `usb_set_configuration` created the interfaces of `dev`'s active
/// configuration: each starts as the bus's `interface_authorized_default`.
pub(crate) fn interfaces_created(dev: &UsbDev) {
    let k = key(dev);
    let default = interface_default(dev.busnum);
    let mut g = INTERFACES.lock();
    g.retain(|(d, _, _)| *d != k);
    for i in dev.interfaces() {
        g.push((k, i.number, default));
    }
}

/// `intf->authorized` of interface `iface` of `dev`. Before its
/// configuration is set (a binder probing a device being configured) an
/// interface would start with the bus default.
pub fn interface_authorized(dev: &UsbDev, iface: u8) -> bool {
    let k = key(dev);
    let flag = INTERFACES
        .lock()
        .iter()
        .find(|(d, i, _)| *d == k && *i == iface)
        .map(|(_, _, a)| *a);
    flag.unwrap_or_else(|| interface_default(dev.busnum))
}

/// `interface_authorized_store`.
// LINUX-GAP: the forced unbind runs in the supervisor after the store.
fn request_interface(k: DevKey, busnum: u8, iface: u8, value: bool) {
    let default = interface_default(busnum);
    let was = {
        let mut g = INTERFACES.lock();
        match g.iter_mut().find(|(d, i, _)| *d == k && *i == iface) {
            Some(e) => core::mem::replace(&mut e.2, value),
            None => {
                g.push((k, iface, value));
                default
            }
        }
    };
    // usb_authorize_interface only sets the flag; deauthorizing unbinds.
    if was && !value {
        queue(k.0, Job::Unbind(k, iface));
    }
}

/// `usb_rebind_intf`: have the supervisor look for a driver for interface
/// `iface` of `dev`, which lost its driver over a reset.
pub(crate) fn rebind_interface(dev: &UsbDev, iface: u8) {
    queue(dev.controller, Job::Probe(key(dev), iface));
}

/// Have the supervisor unbind `dev` from the class driver that holds interface
/// `iface`, and bind it again.
pub(crate) fn rebind_driver(dev: &UsbDev, iface: u8) {
    queue(dev.controller, Job::Unbind(key(dev), iface));
}

fn queue(controller: u8, job: Job) {
    {
        let mut g = JOBS.lock();
        if !g.contains(&job) {
            g.push(job);
        }
    }
    kick(controller);
}

/// `drivers_probe_store` (drivers/base/bus.c): `bus_find_device_by_name`
/// on the usb bus, then `device_attach` if the device has no driver. Every
/// device is bound to `usb`, so only an interface can need a probe.
fn drivers_probe(buf: &[u8]) -> Result<(), FsError> {
    let name = core::str::from_utf8(buf).map_err(|_| FsError::NoDevice)?;
    // sysfs_streq: one trailing newline matches.
    let name = name.strip_suffix('\n').unwrap_or(name);
    if let Some((k, iface)) = crate::usb_intf::interface_by_name(name) {
        queue(k.0, Job::Probe(k, iface));
        return Ok(());
    }
    let known = crate::usbdev::all().iter().any(|d| d.name() == name)
        || name
            .strip_prefix("usb")
            .and_then(|b| b.parse::<u8>().ok())
            .is_some_and(|b| crate::usb_intf::root_hub(b).is_some());
    if known {
        Ok(())
    } else {
        Err(FsError::NoDevice)
    }
}

/// The interface jobs queued for `controller`.
pub(crate) fn take_jobs(controller: u8) -> Vec<Job> {
    let mut g = JOBS.lock();
    let (mine, rest): (Vec<Job>, Vec<Job>) = g.drain(..).partition(|j| match j {
        Job::Unbind(k, _) | Job::Probe(k, _) => k.0 == controller,
    });
    *g = rest;
    mine
}

/// Whether the supervisor of `controller` has authorization work.
pub(crate) fn supervisor_work_pending(controller: u8) -> bool {
    !device_work(controller).is_empty()
        || !root_hub_work(controller).is_empty()
        || JOBS.lock().iter().any(|j| match j {
            Job::Unbind(k, _) | Job::Probe(k, _) => k.0 == controller,
        })
}

// ── The supervisor's side ───────────────────────────────────────────

/// The device of `k`: a registered device of that generation, or a root
/// hub's record.
fn device_of(k: DevKey) -> Option<Arc<UsbDev>> {
    if k.1 == 0 {
        return crate::usb_intf::root_hub(k.2 as u8)
            .map(|(r, _)| r)
            .filter(|r| r.controller == k.0);
    }
    crate::usbdev::find(k.0, k.1).filter(|d| d.generation == k.2)
}

/// Apply every authorization change waiting on `c`: root hubs, devices,
/// then interfaces. Runs after the supervisor's disconnect pass, so a
/// deauthorized bus has lost its devices before its interface goes.
/// `claimed_root` / `root_fail_count` are the supervisor's root-port
/// state, for a device that has to be re-enumerated. Returns whether the
/// supervisor should run another cycle at once (ports came or went).
pub(crate) async fn run_pending(
    c: &crate::xhci::Xhci,
    claimed_root: &mut u128,
    root_fail_count: &mut [u8; 128],
) -> bool {
    let mut rerun = false;
    for (busnum, on) in root_hub_work(c.id()) {
        crate::usb_intf::configure_root_hub(busnum, on);
        with_bus(busnum, |b| b.applied = on);
        rerun = true;
    }
    for (loc, on) in device_work(c.id()) {
        let (_, root_port, route) = loc;
        let dev = c
            .slot_for_route(root_port, route)
            .and_then(|slot| crate::usbdev::find(c.id(), slot))
            .filter(|d| loc_of(d) == loc);
        let Some(dev) = dev else {
            // Not enumerated (yet): enumeration meets the decision.
            mark_applied(loc, on);
            continue;
        };
        if on {
            // usb_authorize_device.
            let _ = crate::attach::configure_in_place(c, &dev).await;
            mark_applied(loc, true);
            continue;
        }
        // usb_deauthorize_device.
        forget_below(c.id(), root_port, route);
        if crate::attach::unconfigure_in_place(c, &dev).await.is_ok() {
            mark_applied(loc, false);
            continue;
        }
        // LINUX-GAP: an endpoint stayed busy; re-enumerate the device so
        // the gate meets the decision.
        mark_applied(loc, false);
        if route == 0 {
            crate::attach::detach_slot(c, dev.slot).await;
            *claimed_root &= !(1u128 << (root_port as u32 & 127));
            root_fail_count[usize::from(root_port) & 127] = 0;
        } else {
            reenumerate_hub_child(c, root_port, route).await;
        }
        rerun = true;
    }
    for job in take_jobs(c.id()) {
        let (Job::Unbind(k, iface) | Job::Probe(k, iface)) = job;
        let Some(dev) = device_of(k) else {
            continue;
        };
        let root_hub = k.1 == 0;
        match job {
            Job::Unbind(..) if root_hub => {
                if dev.owner(iface).is_some() {
                    crate::usb_intf::unbind_root_hub(dev.busnum);
                    rerun = true;
                }
            }
            Job::Unbind(..) => crate::attach::unbind_interface_forced(c, &dev, iface).await,
            Job::Probe(..) if root_hub => {
                rerun |= crate::usb_intf::probe_root_hub(dev.busnum);
            }
            Job::Probe(..) => crate::attach::probe_interface(c, &dev, iface).await,
        }
    }
    rerun
}

/// Re-enumerate a hub-attached device: detach it, clear its port's bound
/// bit and walk the hub again, which attaches it through the gate. Root
/// ports are handled by the supervisor, which owns their claims.
pub(crate) async fn reenumerate_hub_child(c: &crate::xhci::Xhci, root_port: u8, route: Route) {
    let parent: Option<(u8, u8)> = {
        let g = crate::attach::HUBS.of(c.id()).lock();
        g.iter()
            .filter(|h| h.root_hub_port == root_port)
            .find_map(|h| {
                (1..=h.hub.descriptor.num_ports.min(63)).find_map(|dp| {
                    let child = crate::xhci::Topology::for_downstream(h.route_string, h.tier, dp)
                        .route_string;
                    (child == route && h.bound_downstream & (1u64 << dp) != 0)
                        .then_some((h.hub.slot_id, dp))
                })
            })
    };
    let Some((hub_slot, dp)) = parent else {
        return;
    };
    if let Some(slot) = c.slot_for_route(root_port, route) {
        crate::attach::detach_slot(c, slot).await;
    }
    let mut g = crate::attach::HUBS.of(c.id()).lock();
    if let Some(h) = g.iter_mut().find(|h| h.hub.slot_id == hub_slot) {
        h.bound_downstream &= !(1u64 << dp);
        h.suspended_downstream &= !(1u64 << dp);
        h.walk_pending = true;
    }
}

// ── sysfs ───────────────────────────────────────────────────────────

/// `authorized` on device `dev`'s kobject `k`.
pub(crate) fn publish_device(k: &Kobject, dev: &UsbDev) {
    let loc = loc_of(dev);
    kobject_add_writable_attr(
        k,
        "authorized",
        move || format!("{}\n", u32::from(authorized(loc))),
        move |buf| {
            request(loc, crate::usb_sysfs_ext::kstrtobool(buf)?);
            Ok(())
        },
    );
}

/// `authorized` on interface `iface` of `dev`, on its kobject `k`
/// (`interface_authorized_show` / `_store`).
pub(crate) fn publish_interface(k: &Kobject, dev: &Arc<UsbDev>, iface: u8) {
    let (dk, busnum) = (key(dev), dev.busnum);
    let show = dev.clone();
    kobject_add_writable_attr(
        k,
        "authorized",
        move || format!("{}\n", u32::from(interface_authorized(&show, iface))),
        move |buf| {
            request_interface(dk, busnum, iface, crate::usb_sysfs_ext::kstrtobool(buf)?);
            Ok(())
        },
    );
}

/// `sscanf(buf, "%u\n", &val)`: leading whitespace, an optional sign
/// (a negative value wraps) and at least one digit.
fn sscanf_uint(buf: &[u8]) -> Option<u32> {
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
    let v = rest[..digits].bytes().fold(0u32, |acc, d| {
        acc.wrapping_mul(10).wrapping_add(u32::from(d - b'0'))
    });
    Some(if neg { v.wrapping_neg() } else { v })
}

/// `authorized_default`, `interface_authorized_default` (`usb_bus_attrs`)
/// and `authorized` on root hub `hub`'s kobject `k`, and the usb bus's
/// `drivers_probe`.
pub(crate) fn publish_root_hub(k: &Kobject, hub: &RootHub) {
    let busnum = hub.busnum;
    // usb_add_hcd: the bus takes the module parameter's policy now.
    let _ = bus_policy(busnum);
    with_bus(busnum, |b| b.controller = hub.controller);
    kobject_add_writable_attr(
        k,
        "authorized_default",
        move || format!("{}\n", bus_policy(busnum)),
        move |buf| {
            // authorized_default_store: out-of-range values mean "all".
            let v = sscanf_uint(buf).ok_or(FsError::InvalidData)?;
            set_bus_policy(
                busnum,
                if v <= AUTHORIZE_INTERNAL {
                    v
                } else {
                    AUTHORIZE_ALL
                },
            );
            Ok(())
        },
    );
    kobject_add_writable_attr(
        k,
        "interface_authorized_default",
        move || format!("{}\n", u32::from(interface_default(busnum))),
        move |buf| {
            let v = crate::usb_sysfs_ext::kstrtobool(buf)?;
            with_bus(busnum, |b| b.intf_default = v);
            Ok(())
        },
    );
    let controller = hub.controller;
    kobject_add_writable_attr(
        k,
        "authorized",
        move || format!("{}\n", u32::from(root_hub_authorized(busnum))),
        move |buf| {
            let v = crate::usb_sysfs_ext::kstrtobool(buf)?;
            if with_bus(busnum, |b| {
                b.authorized = v;
                b.authorized != b.applied
            }) {
                kick(controller);
            }
            Ok(())
        },
    );
    let bus = crate::usb_sysfs::kobj_at("bus/usb");
    kobject_add_writable_attr(&bus, "drivers_probe", String::new, drivers_probe);
    // BUS_ATTR_WO: 0200.
    kobject_add_attr_mode(&bus, "drivers_probe", 0o200, String::new);
}

#[doc(hidden)]
pub fn __reset_for_test() {
    BUS_POLICY.lock().clear();
    BUSES.lock().clear();
    DEVICES.lock().clear();
    INTERFACES.lock().clear();
    JOBS.lock().clear();
}

#[doc(hidden)]
pub fn __admit_for_test(busnum: u8, loc: (u8, u8, Route)) -> bool {
    admit(busnum, loc, &[0; 18])
}

/// The decisions on `controller` waiting for the supervisor, as
/// `(root_port, route, authorized)`.
#[doc(hidden)]
pub fn __device_work_for_test(controller: u8) -> Vec<(u8, Route, bool)> {
    device_work(controller)
        .into_iter()
        .map(|((_, port, route), on)| (port, route, on))
        .collect()
}

/// Record that the supervisor applied the decision on `loc`.
#[doc(hidden)]
pub fn __mark_applied_for_test(loc: (u8, u8, Route), value: bool) {
    mark_applied(loc, value);
}

#[doc(hidden)]
pub fn __root_hub_work_for_test(controller: u8) -> Vec<(u8, bool)> {
    root_hub_work(controller)
}

#[doc(hidden)]
pub fn __mark_root_applied_for_test(busnum: u8, value: bool) {
    with_bus(busnum, |b| b.applied = value);
}

#[doc(hidden)]
pub fn __take_jobs_for_test(controller: u8) -> Vec<Job> {
    take_jobs(controller)
}

/// Set `intf->authorized` without queueing work.
#[doc(hidden)]
pub fn __set_interface_for_test(dev: &UsbDev, iface: u8, value: bool) {
    let k = key(dev);
    let mut g = INTERFACES.lock();
    g.retain(|(d, i, _)| !(*d == k && *i == iface));
    g.push((k, iface, value));
}

/// `authorized_store` on the device at `loc`.
#[doc(hidden)]
pub fn __request_for_test(loc: (u8, u8, Route), value: bool) {
    request(loc, value);
}

#[doc(hidden)]
pub fn __port_disconnected_for_test(controller: u8, root_port: u8, route: Route) {
    port_disconnected(controller, root_port, route);
}

#[doc(hidden)]
pub fn __policy_string_for_test(busnum: u8) -> String {
    format!("{}\n", bus_policy(busnum))
}

/// `usbcore`'s built-in parameters NARF backs: `authorized_default` here
/// and `autosuspend` ([`crate::usb_power::AUTOSUSPEND_DELAY_S`]), both
/// `int` at 0644 (drivers/usb/core/hcd.c, usb.c). A new value applies to
/// buses and devices that appear afterwards, as in Linux. Registered
/// before the controllers probe, so `usbcore.<name>=` on the kernel
/// command line is in force for the first bus
/// (`narf_filesystem::sysfs::add_builtin_param_rw`).
pub fn register_module_params() {
    use narf_filesystem::sysfs::{add_builtin_param_rw, param_set_int};
    add_builtin_param_rw(
        "usbcore",
        "authorized_default",
        0o644,
        || format!("{}\n", AUTHORIZED_DEFAULT.load(Ordering::Relaxed)),
        |buf| {
            AUTHORIZED_DEFAULT.store(param_set_int(buf)?, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "usbcore",
        "autosuspend",
        0o644,
        || {
            format!(
                "{}\n",
                crate::usb_power::AUTOSUSPEND_DELAY_S.load(Ordering::Relaxed)
            )
        },
        |buf| {
            crate::usb_power::AUTOSUSPEND_DELAY_S.store(param_set_int(buf)?, Ordering::Relaxed);
            Ok(())
        },
    );
}
