// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB port devices (drivers/usb/core/port.c): one `<hub>-port<N>` per
//! downstream port of every hub, under the hub's interface kobject
//! (`usb7/7-0:1.0/usb7-port1`, `7-1/7-1:1.0/7-1-port3`).
//!
//! Each port carries port.c's attributes, backed as follows:
//!
//! - `connect_type` / `location`: what platform firmware says about the
//!   port. NARF reads no ACPI `_UPC` / `_PLD` (usb-acpi.c) nor devicetree
//!   connect type, so they are `unknown` and `0x00000000`, as on Linux
//!   without that data.
//! - `state`: the child device's state (`port_dev->state`, kept by
//!   `update_port_device_state`): `not attached`, `addressed`,
//!   `configured`, `suspended`.
//! - `over_current_count`: over-current change events the supervisor saw
//!   on the port (PORTSC.OCC on a root port, `C_PORT_OVER_CURRENT` in a
//!   hub's port status), counted as `port_event` does.
//! - `disable` (rw): the port's power. Reading reports the port power bit
//!   (PORTSC.PP, or the hub's last reported `PORT_POWER`); writing 1
//!   disconnects the child and switches the port off, 0 switches it back
//!   on (`disable_store`: `usb_hub_set_port_power`, PORTSC.PP on a root
//!   port, `SET` / `CLEAR_FEATURE(PORT_POWER)` on a hub).
//! - `early_stop` (rw): after two failed enumeration attempts the port is
//!   ignored until `early_stop` is cleared (`hub_port_stop_enumerate`).
//! - `quirks` (rw).
//! - `usb3_lpm_permit` (rw, SuperSpeed hubs only): whether the link of the
//!   child may go into U1 and U2 ([`crate::usb3_lpm`]).
//! - `peer`: the USB 2 / USB 3 port of the same connector. Without
//!   location data Linux peers by default (`find_and_link_peer`): root
//!   port N of a controller's USB 2 root hub with root port N of its USB 3
//!   root hub, and port N of a hub with port N of the hub on the peer of
//!   its upstream port (the other half of a USB 3 hub).
//! - `device`: the child device, which links back with `port`.
//!
//! Gaps against Linux (each `// LINUX-GAP` below): `disable` and the power
//! change it asks for, and `usb3_lpm_permit`, take effect when the supervisor
//! next runs, after the store returned; `quirks` is stored but NARF has
//! one enumeration scheme; ports have no `power/` group (no port runtime PM),
//! and no hub is re-powered after an over-current event.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_fallible_attr, kobject_add_writable_attr,
    kobject_emit_uevent_env, kobject_notify, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;
use narf_time::Deadline;

use crate::usb_sysfs::{kobj_lookup, up_to_root};
use crate::usb_sysfs_ext::kstrtobool;
use crate::usbdev::{RootHub, UsbDev};
use narf_lib::tcb_arena::TcbArc;

/// The hub a port belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HubId {
    /// A root hub: its controller and bus.
    Root { controller: u8, busnum: u8 },
    /// An external hub: its controller and slot.
    Hub { controller: u8, slot: u8 },
}

impl HubId {
    fn controller(self) -> u8 {
        match self {
            HubId::Root { controller, .. } | HubId::Hub { controller, .. } => controller,
        }
    }

    /// The hub device `dev` is (a root hub record is slot 0).
    pub fn of(dev: &UsbDev) -> Self {
        if dev.slot == 0 {
            HubId::Root {
                controller: dev.controller,
                busnum: dev.busnum,
            }
        } else {
            HubId::Hub {
                controller: dev.controller,
                slot: dev.slot,
            }
        }
    }
}

/// `USB_PORT_QUIRK_OLD_SCHEME` / `USB_PORT_QUIRK_FAST_ENUM`
/// (include/linux/usb.h).
pub const USB_PORT_QUIRK_OLD_SCHEME: u32 = 1 << 0;
pub const USB_PORT_QUIRK_FAST_ENUM: u32 = 1 << 1;

/// How long the ports may take to shut down. A controller or a device that does
/// not answer must not keep the system on.
const SHUTDOWN_MS: u64 = 10_000;

/// The devices of `controller` whose ports have something to do in a shutdown.
/// A port with a suspended device has nothing (`port_is_suspended`). Those far
/// from the root hub come first, as `device_shutdown` has it.
pub(crate) fn children_to_shut_down(
    mut devices: Vec<Arc<UsbDev>>,
    controller: u8,
    suspended: &[u8],
) -> Vec<Arc<UsbDev>> {
    devices.retain(|dev| {
        dev.controller == controller
            && (dev.usb2_lpm.is_some() || dev.usb3_lpm.is_some())
            && !suspended.contains(&dev.slot)
    });
    devices.sort_by_key(|dev| core::cmp::Reverse(crate::attach::route_tier(dev.route)));
    devices
}

/// `usb_port_shutdown` for every port: the links stay active for whoever uses
/// them next, the firmware or another kernel.
fn shutdown() {
    let limit = Deadline::after_ms(SHUTDOWN_MS);
    for xhci in crate::xhci::controllers() {
        let suspended: Vec<u8> = crate::usb_power::suspended_devices(xhci.id())
            .iter()
            .map(|dev| dev.slot)
            .collect();
        for dev in children_to_shut_down(crate::usbdev::all(), xhci.id(), &suspended) {
            if limit.expired() || xhci.needs_recovery() {
                break;
            }
            narf_scheduler::block_on_spin(Box::pin(async {
                crate::usb2_lpm::disable(&xhci, &dev).await;
                crate::usb3_lpm::stop(&xhci, &dev).await;
            }));
        }
    }
}

pub(crate) fn register_shutdown() {
    narf_power::system::register_shutdown_hook("usb-port", shutdown);
}

/// One port device (`struct usb_port`).
#[derive(Debug)]
struct Port {
    hub: HubId,
    port1: u8,
    path: String,
    superspeed: bool,
    /// `hub_power_on_good_delay` in ms.
    power_good_ms: u64,
    peer: Option<(HubId, u8)>,
    quirks: u32,
    early_stop: bool,
    /// `port_dev->ignore_event`: enumeration stopped early.
    ignore_event: bool,
    /// Failed enumeration attempts since the device was connected.
    failed_attempts: u8,
    over_current_count: u32,
    u1_permit: bool,
    u2_permit: bool,
    /// `usb3_lpm_permit` was written, and the supervisor has yet to carry it
    /// out for the child.
    lpm_changed: bool,
    /// An external hub's last reported `PORT_POWER` (a root port reads
    /// PORTSC instead).
    powered: bool,
    /// `disable` was written 1 (and not 0 since): the supervisor detaches
    /// the child and does not enumerate the port.
    disabled: bool,
    /// The power change `disable` asked for, until the supervisor makes it.
    power_request: Option<bool>,
    /// The child device's kobject path.
    child: Option<String>,
}

static PORTS: SharedRegistryLock<Vec<Port>> = SharedRegistryLock::new(Vec::new());

fn with_port<R>(hub: HubId, port1: u8, f: impl FnOnce(&mut Port) -> R) -> Option<R> {
    PORTS
        .lock()
        .iter_mut()
        .find(|p| p.hub == hub && p.port1 == port1)
        .map(f)
}

fn kick(controller: u8) {
    if let Some(c) = crate::xhci::controller_by_id(controller) {
        c.kick_supervisor();
    }
}

/// The port device `dev` hangs from.
pub fn port_of(dev: &UsbDev) -> (HubId, u8) {
    match dev.parent_slot {
        None => (
            HubId::Root {
                controller: dev.controller,
                busnum: dev.busnum,
            },
            dev.devpath
                .split('.')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(0),
        ),
        Some(parent) => (
            HubId::Hub {
                controller: dev.controller,
                slot: parent,
            },
            crate::usb_sysfs_ext::port_on_parent(dev),
        ),
    }
}

/// The registered device on `port1` of `hub`.
fn child_device(hub: HubId, port1: u8) -> Option<Arc<UsbDev>> {
    crate::usbdev::all()
        .into_iter()
        .find(|d| port_of(d) == (hub, port1))
}

/// `usb_state_string(port_dev->state)` for the child on `port1` of `hub`.
pub fn state_text(hub: HubId, port1: u8) -> &'static str {
    let Some(dev) = child_device(hub, port1) else {
        return "not attached";
    };
    // NARF suspends hub ports only (the idle pass); a root port's device
    // is never suspended.
    let suspended = match hub {
        HubId::Hub { controller, slot } => {
            crate::attach::hub_port_is_suspended(controller, slot, port1)
        }
        HubId::Root { .. } => false,
    };
    if suspended {
        "suspended"
    } else if dev.config_value() != 0 {
        "configured"
    } else {
        "addressed"
    }
}

/// `usb3_lpm_permit_show`.
pub fn lpm_permit_text(u1: bool, u2: bool) -> &'static str {
    match (u1, u2) {
        (true, true) => "u1_u2",
        (true, false) => "u1",
        (false, true) => "u2",
        (false, false) => "0",
    }
}

/// `kstrtou32(buf, 16, &v)`: an optional `+`, an optional `0x`, hex digits,
/// at most a trailing newline.
pub fn kstrtou32_hex(buf: &[u8]) -> Option<u32> {
    let s = buf.strip_prefix(b"+").unwrap_or(buf);
    let s = s
        .strip_prefix(b"0x")
        .or_else(|| s.strip_prefix(b"0X"))
        .unwrap_or(s);
    let s = s.strip_suffix(b"\n").unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    s.iter().try_fold(0u32, |acc, &c| {
        let d = char::from(c).to_digit(16)?;
        acc.checked_mul(16)?.checked_add(d)
    })
}

/// The xHCI port of root-hub port `port1` on bus `busnum`.
fn xhci_port(c: &crate::xhci::Xhci, busnum: u8, port1: u8) -> Option<u8> {
    (1..=c.max_ports()).find(|&p| {
        crate::usbdev::busnum_for(c, p) == Some(busnum) && crate::usbdev::rh_port(c, p) == port1
    })
}

/// `disable_show`: whether the port is powered off.
fn disabled_now(hub: HubId, port1: u8) -> Result<bool, FsError> {
    match hub {
        HubId::Root { controller, busnum } => {
            if let Some(c) = crate::legacy::controller_by_id(controller) {
                return c.port_powered(port1).map(|on| !on).ok_or(FsError::NoDevice);
            }
            let c = crate::xhci::controller_by_id(controller).ok_or(FsError::NoDevice)?;
            let p = xhci_port(&c, busnum, port1).ok_or(FsError::NoDevice)?;
            let portsc = c.portsc(p).ok_or(FsError::NoDevice)?;
            Ok(portsc & crate::xhci::op::PORTSC_PP == 0)
        }
        HubId::Hub { .. } => with_port(hub, port1, |p| !p.powered).ok_or(FsError::NoDevice),
    }
}

// ── Publishing ──────────────────────────────────────────────────────

/// Create port device `port1` of `hub` under the hub interface at
/// `intf_path` (`usb_hub_create_port_device`), then peer it.
fn create_port(
    hub: HubId,
    hub_name: &str,
    intf_path: &str,
    port1: u8,
    superspeed: bool,
    power_good_ms: u64,
) {
    let name = format!("{hub_name}-port{port1}");
    let path = format!("{intf_path}/{name}");
    let Some(parent) = kobj_lookup(intf_path) else {
        return;
    };
    let k = get_or_create_child(&parent, &name);
    {
        let mut g = PORTS.lock();
        g.retain(|p| !(p.hub == hub && p.port1 == port1));
        g.push(Port {
            hub,
            port1,
            path: path.clone(),
            superspeed,
            power_good_ms,
            peer: None,
            quirks: 0,
            early_stop: false,
            ignore_event: false,
            failed_attempts: 0,
            over_current_count: 0,
            // usb_hub_create_port_device: a SuperSpeed port permits both.
            u1_permit: superspeed,
            u2_permit: superspeed,
            lpm_changed: false,
            // hub_power_on: every port starts powered.
            powered: true,
            disabled: false,
            power_request: None,
            child: None,
        });
    }
    add_attrs(&k, hub, port1, superspeed);
    find_and_link_peer(hub, port1);
}

fn add_attrs(k: &TcbArc<Kobject>, hub: HubId, port1: u8, superspeed: bool) {
    // usb_of_get_connect_type / usb_acpi_get_connect_type: no firmware
    // data, USB_PORT_CONNECT_TYPE_UNKNOWN.
    kobject_add_attr(k, "connect_type", || String::from("unknown\n"));
    // location_show: no _PLD, location 0.
    kobject_add_attr(k, "location", || String::from("0x00000000\n"));
    kobject_add_attr(k, "state", move || format!("{}\n", state_text(hub, port1)));
    kobject_add_attr(k, "over_current_count", move || {
        format!(
            "{}\n",
            with_port(hub, port1, |p| p.over_current_count).unwrap_or(0)
        )
    });
    // LINUX-GAP: stored; NARF enumerates with one scheme only.
    kobject_add_writable_attr(
        k,
        "quirks",
        move || format!("{:08x}\n", with_port(hub, port1, |p| p.quirks).unwrap_or(0)),
        move |buf| {
            let v = kstrtou32_hex(buf).ok_or(FsError::InvalidData)?;
            with_port(hub, port1, |p| p.quirks = v).ok_or(FsError::NoDevice)
        },
    );
    kobject_add_writable_attr(
        k,
        "early_stop",
        move || {
            let on = with_port(hub, port1, |p| p.early_stop).unwrap_or(false);
            String::from(if on { "yes\n" } else { "no\n" })
        },
        move |buf| {
            let v = kstrtobool(buf)?;
            with_port(hub, port1, |p| {
                p.early_stop = v;
                // hub_port_stop_enumerate: ignore_event is only kept while
                // early_stop is set.
                if !v {
                    p.ignore_event = false;
                }
            })
            .ok_or(FsError::NoDevice)?;
            if !v {
                if let HubId::Hub { controller, slot } = hub {
                    crate::attach::set_walk_pending(controller, slot, true);
                }
                kick(hub.controller());
            }
            Ok(())
        },
    );
    kobject_add_writable_attr(k, "disable", String::new, move |buf| {
        request_disable(hub, port1, kstrtobool(buf)?)
    });
    // disable_show can fail (-ENODEV); the store above stays.
    kobject_add_fallible_attr(k, "disable", move || {
        disabled_now(hub, port1).map(|d| format!("{}\n", u32::from(d)))
    });
    if superspeed {
        // LINUX-GAP: the supervisor acts after the store returns.
        kobject_add_writable_attr(
            k,
            "usb3_lpm_permit",
            move || {
                let (u1, u2) =
                    with_port(hub, port1, |p| (p.u1_permit, p.u2_permit)).unwrap_or((false, false));
                format!("{}\n", lpm_permit_text(u1, u2))
            },
            move |buf| {
                // usb3_lpm_permit_store: strncmp prefixes, longest first.
                let (u1, u2) = if buf.starts_with(b"u1_u2") {
                    (true, true)
                } else if buf.starts_with(b"u1") {
                    (true, false)
                } else if buf.starts_with(b"u2") {
                    (false, true)
                } else if buf.starts_with(b"0") {
                    (false, false)
                } else {
                    return Err(FsError::InvalidData);
                };
                with_port(hub, port1, |p| {
                    p.u1_permit = u1;
                    p.u2_permit = u2;
                    p.lpm_changed = true;
                })
                .ok_or(FsError::NoDevice)?;
                kick(hub.controller());
                Ok(())
            },
        );
    }
    crate::usb_intf::add_filtered_uevent(k);
}

/// `disable_store`: record the decision and the power change, and have
/// the supervisor carry them out.
// LINUX-GAP: the supervisor acts after the store returns.
fn request_disable(hub: HubId, port1: u8, disabled: bool) -> Result<(), FsError> {
    with_port(hub, port1, |p| {
        p.disabled = disabled;
        p.power_request = Some(!disabled);
    })
    .ok_or(FsError::NoDevice)?;
    if let HubId::Hub { controller, slot } = hub {
        crate::attach::set_walk_pending(controller, slot, true);
    }
    kick(hub.controller());
    Ok(())
}

/// Link `left` and `right` as peers (`link_peers`): both must be free.
fn link_peers(left: (HubId, u8), right: (HubId, u8)) {
    let paths = {
        let mut g = PORTS.lock();
        let li = g.iter().position(|p| (p.hub, p.port1) == left);
        let ri = g.iter().position(|p| (p.hub, p.port1) == right);
        let (Some(li), Some(ri)) = (li, ri) else {
            return;
        };
        // link_peers: -EBUSY when either is peered already.
        if g[li].peer.is_some() || g[ri].peer.is_some() {
            return;
        }
        g[li].peer = Some(right);
        g[ri].peer = Some(left);
        (g[li].path.clone(), g[ri].path.clone())
    };
    let (lp, rp) = paths;
    for (from, to) in [(&lp, &rp), (&rp, &lp)] {
        if let Some(k) = kobj_lookup(from) {
            k.add_symlink(String::from("peer"), format!("{}{to}", up_to_root(from)));
        }
    }
}

/// `find_and_link_peer` without location data.
fn find_and_link_peer(hub: HubId, port1: u8) {
    let peer_hub = match hub {
        // A root hub's peer is the other root hub of its controller
        // (`hcd->shared_hcd`).
        HubId::Root { controller, busnum } => crate::usb_intf::root_hubs_of(controller)
            .into_iter()
            .find(|r| r.busnum != busnum)
            .map(|r| HubId::of(&r)),
        // Otherwise the hub on the peer of this hub's upstream port.
        HubId::Hub { controller, slot } => {
            let Some(hdev) = crate::usbdev::find(controller, slot) else {
                return;
            };
            let upstream = port_of(&hdev);
            let peer = PORTS
                .lock()
                .iter()
                .find(|p| (p.hub, p.port1) == upstream)
                .and_then(|p| p.peer);
            peer.and_then(|(h, p)| child_device(h, p))
                .map(|d| HubId::of(&d))
        }
    };
    let Some(peer_hub) = peer_hub else {
        return;
    };
    // port1 > peer_hdev->maxchild: the peer has no such port.
    if PORTS
        .lock()
        .iter()
        .any(|p| p.hub == peer_hub && p.port1 == port1)
    {
        link_peers((hub, port1), (peer_hub, port1));
    }
}

/// The ports of root hub `rec` (its hub interface was just bound).
pub(crate) fn publish_root_ports(rec: &Arc<UsbDev>, hub: &RootHub) {
    let Some(intf) = crate::usb_intf::interface_path(rec, 0) else {
        return;
    };
    let id = HubId::of(rec);
    let name = format!("usb{}", hub.busnum);
    for port1 in 1..=hub.ports {
        // xhci_common_hub_descriptor: bPwrOn2PwrGood 10 (20 ms), a root
        // hub's delay as is.
        create_port(id, &name, &intf, port1, hub.usb3, 20);
    }
    link_children(id, hub.ports);
}

/// Link the devices already registered below `hub`'s ports `1..=ports`
/// (ports created after their device: a hub bound again, a root hub
/// published after enumeration began).
fn link_children(hub: HubId, ports: u8) {
    for port1 in 1..=ports {
        if let Some(child) = child_device(hub, port1) {
            if let Some(path) = crate::usb_sysfs::published_path(child.controller, child.slot) {
                child_added(&child, &path);
            }
        }
    }
}

/// The ports of hub `dev` with descriptor `desc` (its hub interface was
/// just published).
pub(crate) fn publish_hub_ports(dev: &Arc<UsbDev>, desc: &crate::hub::HubDescriptor) {
    let Some(intf) = crate::usb_intf::interface_path(dev, 0).or_else(|| {
        dev.interfaces()
            .first()
            .and_then(|i| crate::usb_intf::interface_path(dev, i.number))
    }) else {
        return;
    };
    let superspeed = matches!(
        dev.speed(),
        crate::xhci::PortSpeed::Super | crate::xhci::PortSpeed::SuperPlus
    );
    // hub_power_on_good_delay: at least 100 ms below a root hub.
    let good = (u64::from(desc.poweron_time_2ms) * 2).max(100);
    let id = HubId::of(dev);
    for port1 in 1..=desc.num_ports {
        create_port(id, &dev.name(), &intf, port1, superspeed, good);
    }
    link_children(id, desc.num_ports);
}

/// Hub `dev`'s interface is going away: remove its ports
/// (`usb_hub_remove_port_device`), unlinking their peers.
pub(crate) fn remove_hub_ports(dev: &UsbDev) {
    let id = HubId::of(dev);
    let gone: Vec<Port> = {
        let mut g = PORTS.lock();
        let (gone, keep): (Vec<Port>, Vec<Port>) = core::mem::take(&mut *g)
            .into_iter()
            .partition(|p| p.hub == id);
        *g = keep;
        for p in &gone {
            if let Some(peer) = p.peer {
                if let Some(q) = g.iter_mut().find(|q| (q.hub, q.port1) == peer) {
                    q.peer = None;
                }
            }
        }
        gone
    };
    for p in gone {
        if let Some((peer_hub, peer_port)) = p.peer {
            let path = PORTS
                .lock()
                .iter()
                .find(|q| q.hub == peer_hub && q.port1 == peer_port)
                .map(|q| q.path.clone());
            if let Some(k) = path.and_then(|path| kobj_lookup(&path)) {
                k.remove_symlink("peer");
            }
        }
        if let Some((parent, name)) = p.path.rsplit_once('/') {
            if let Some(pk) = kobj_lookup(parent) {
                pk.remove_child(name);
            }
        }
    }
}

/// Device `dev` was published at `path`: link it with its port
/// (`usb_new_device`: `port` and `device`).
pub(crate) fn child_added(dev: &UsbDev, path: &str) {
    let (hub, port1) = port_of(dev);
    let Some(port_path) = with_port(hub, port1, |p| {
        p.child = Some(String::from(path));
        p.path.clone()
    }) else {
        return;
    };
    if let Some(dk) = kobj_lookup(path) {
        dk.add_symlink(
            String::from("port"),
            format!("{}{port_path}", up_to_root(path)),
        );
    }
    if let Some(pk) = kobj_lookup(&port_path) {
        pk.add_symlink(
            String::from("device"),
            format!("{}{path}", up_to_root(&port_path)),
        );
        kobject_notify(&pk, "state");
    }
}

/// Device `dev` is going away (`usb_disconnect`): unlink it from its port.
pub(crate) fn child_removed(dev: &UsbDev) {
    let (hub, port1) = port_of(dev);
    let Some(port_path) = with_port(hub, port1, |p| {
        p.child = None;
        p.path.clone()
    }) else {
        return;
    };
    if let Some(pk) = kobj_lookup(&port_path) {
        pk.remove_symlink("device");
        kobject_notify(&pk, "state");
    }
}

// ── Supervisor ──────────────────────────────────────────────────────

/// Whether a `disable` power change or a written `usb3_lpm_permit` is waiting on
/// `controller`.
pub(crate) fn has_pending(controller: u8) -> bool {
    PORTS
        .lock()
        .iter()
        .any(|p| p.hub.controller() == controller && (p.power_request.is_some() || p.lpm_changed))
}

/// Whether the port of `dev` permits U1 and U2. A port that is not published yet
/// permits both, as each does at the start.
pub(crate) fn lpm_permit(dev: &UsbDev) -> (bool, bool) {
    let (hub, port1) = port_of(dev);
    with_port(hub, port1, |p| (p.u1_permit, p.u2_permit)).unwrap_or((true, true))
}

/// The devices of `controller` on the ports whose `usb3_lpm_permit` was written
/// since the last call.
pub(crate) fn take_lpm_changes(controller: u8) -> Vec<Arc<UsbDev>> {
    let mut written = Vec::new();
    for p in PORTS.lock().iter_mut() {
        if p.hub.controller() == controller && core::mem::take(&mut p.lpm_changed) {
            written.push((p.hub, p.port1));
        }
    }
    written
        .into_iter()
        .filter_map(|(hub, port1)| child_device(hub, port1))
        .collect()
}

/// Whether root-hub port `port1` of bus `busnum` is `disable`d.
pub fn root_port_disabled(controller: u8, busnum: u8, port1: u8) -> bool {
    with_port(HubId::Root { controller, busnum }, port1, |p| p.disabled).unwrap_or(false)
}

/// Whether port `port1` of the hub in `slot` is `disable`d.
pub(crate) fn hub_port_disabled(controller: u8, slot: u8, port1: u8) -> bool {
    with_port(HubId::Hub { controller, slot }, port1, |p| p.disabled).unwrap_or(false)
}

/// Drop from `connected` the xHCI ports the supervisor must leave alone:
/// those of a root hub that is deauthorized or has no hub driver bound
/// (its devices are disconnected, `hub_disconnect`), and `disable`d ones.
/// A claimed port missing from the result is detached by the disconnect
/// pass, as `disable_store` disconnects the child first. A `disable`d
/// port seen without a device is released from the decision: Linux's
/// hub driver handles the next connect change on it as any other.
pub(crate) fn usable_root_ports(c: &crate::xhci::Xhci, connected: &mut Vec<u8>) {
    let controller = c.id();
    let inactive: Vec<u8> = crate::usb_intf::root_hubs_of(controller)
        .iter()
        .map(|r| r.busnum)
        .filter(|&b| {
            !(crate::usb_authorization::root_hub_authorized(b)
                && crate::usb_intf::root_hub_active(b))
        })
        .collect();
    let watched = root_ports_watched(controller, |p| p.disabled || p.failed_attempts != 0);
    if inactive.is_empty() && !watched {
        return;
    }
    let map = root_port_map(c);
    for &(p, busnum, port1) in &map {
        if !connected.contains(&p) {
            release_disabled(HubId::Root { controller, busnum }, port1);
        }
    }
    connected.retain(|&p| {
        let Some(&(_, busnum, port1)) = map.iter().find(|(q, _, _)| *q == p) else {
            return true;
        };
        !inactive.contains(&busnum) && !root_port_disabled(controller, busnum, port1)
    });
}

/// Every xHCI port of `c` with its bus and root-hub port number, from one
/// look at the root hubs.
fn root_port_map(c: &crate::xhci::Xhci) -> Vec<(u8, u8, u8)> {
    let hubs = crate::usbdev::root_hubs();
    let bus = |usb3: bool| {
        hubs.iter()
            .find(|h| h.controller == c.id() && h.usb3 == usb3)
            .map(|h| h.busnum)
    };
    let (usb2_bus, usb3_bus) = (bus(false), bus(true));
    let (mut usb2_next, mut usb3_next) = (1u8, 1u8);
    let mut out = Vec::new();
    for p in 1..=c.max_ports() {
        let usb3 = c.port_protocol(p) == 3;
        let (busnum, next) = if usb3 {
            (usb3_bus, &mut usb3_next)
        } else {
            (usb2_bus, &mut usb2_next)
        };
        let port1 = *next;
        *next = next.saturating_add(1);
        if let Some(busnum) = busnum {
            out.push((p, busnum, port1));
        }
    }
    out
}

/// A `disable`d port with no device and no power change outstanding goes
/// back to normal enumeration.
fn release_disabled(hub: HubId, port1: u8) {
    let _ = with_port(hub, port1, |p| {
        p.failed_attempts = 0;
        if p.power_request.is_none() {
            p.disabled = false;
        }
    });
}

/// Drop `disable`d ports of hub `slot` from `connected`.
pub(crate) fn usable_hub_ports(controller: u8, slot: u8, connected: &mut Vec<u8>) {
    let hub = HubId::Hub { controller, slot };
    let ports: Vec<u8> = PORTS
        .lock()
        .iter()
        .filter(|p| p.hub == hub)
        .map(|p| p.port1)
        .collect();
    for port1 in ports {
        if !connected.contains(&port1) {
            release_disabled(hub, port1);
        }
    }
    connected.retain(|&p| !with_port(hub, p, |q| q.disabled).unwrap_or(false));
}

/// `port_over_current_notify`: poll waiters on `over_current_count`, and
/// a change uevent on the hub interface naming the port and its count.
fn over_current_notify(hub: HubId, port1: u8) {
    let Some((path, count)) = with_port(hub, port1, |p| {
        p.over_current_count = p.over_current_count.wrapping_add(1);
        (p.path.clone(), p.over_current_count)
    }) else {
        return;
    };
    if let Some(k) = kobj_lookup(&path) {
        kobject_notify(&k, "over_current_count");
    }
    if let Some(hk) = path
        .rsplit_once('/')
        .and_then(|(parent, _)| kobj_lookup(parent))
    {
        let port_path = format!("/{path}");
        let count = format!("{count}");
        kobject_emit_uevent_env(
            &hk,
            UeventAction::Change,
            &[
                ("OVER_CURRENT_PORT", port_path.as_str()),
                ("OVER_CURRENT_COUNT", count.as_str()),
            ],
        );
    }
}

/// Record the root-port change bits the supervisor acknowledged on xHCI
/// port `p`: an over-current change counts (`port_event`).
pub(crate) fn note_root_changes(c: &crate::xhci::Xhci, p: u8, acked: u32) {
    if acked & crate::xhci::op::PORTSC_OCC == 0 {
        return;
    }
    let Some(busnum) = crate::usbdev::busnum_for(c, p) else {
        return;
    };
    let hub = HubId::Root {
        controller: c.id(),
        busnum,
    };
    // LINUX-GAP: no hub_power_on after the event.
    over_current_notify(hub, crate::usbdev::rh_port(c, p));
}

/// Record what a walk of hub `slot`'s ports saw.
pub(crate) fn note_hub_walk(controller: u8, slot: u8, walk: &crate::hub::PortWalk) {
    let hub = HubId::Hub { controller, slot };
    let over_current: Vec<u8> = {
        let mut g = PORTS.lock();
        let mut oc = Vec::new();
        for p in g.iter_mut().filter(|p| p.hub == hub) {
            let bit = 1u64 << (p.port1 & 63);
            if walk.over_current & bit != 0 {
                oc.push(p.port1);
            }
            if walk.read & bit != 0 {
                p.powered = walk.powered & bit != 0;
            }
        }
        oc
    };
    // LINUX-GAP: no hub_power_on after the event.
    for port1 in over_current {
        over_current_notify(hub, port1);
    }
}

/// `hub_power_on` after a reset of the hub in `slot`: every port got its power
/// back, so the ones that `disable` had switched off go off again.
pub(crate) fn hub_was_reset(controller: u8, slot: u8) {
    let hub = HubId::Hub { controller, slot };
    for p in PORTS.lock().iter_mut() {
        if p.hub == hub && !p.powered {
            p.disabled = true;
            p.power_request = Some(false);
        }
    }
}

/// `hub_port_stop_enumerate`: whether the supervisor may try to enumerate
/// the device on `port1` of `hub` again. With `early_stop` a port gets two
/// failed attempts, then is ignored (`ignore_event`) until `early_stop` is
/// cleared; without it the supervisor's own retry budget applies.
pub(crate) fn may_attempt(hub: HubId, port1: u8) -> bool {
    with_port(hub, port1, |p| {
        if !p.early_stop {
            p.ignore_event = false;
            return true;
        }
        if !p.ignore_event && p.failed_attempts >= 2 {
            p.ignore_event = true;
        }
        !p.ignore_event
    })
    .unwrap_or(true)
}

/// Count an enumeration attempt on `port1` of `hub` (`ok`: it attached).
pub(crate) fn note_attempt(hub: HubId, port1: u8, ok: bool) {
    let _ = with_port(hub, port1, |p| {
        p.failed_attempts = if ok {
            0
        } else {
            p.failed_attempts.saturating_add(1)
        };
    });
}

fn root_id(c: &crate::xhci::Xhci, p: u8) -> Option<(HubId, u8)> {
    let busnum = crate::usbdev::busnum_for(c, p)?;
    Some((
        HubId::Root {
            controller: c.id(),
            busnum,
        },
        crate::usbdev::rh_port(c, p),
    ))
}

/// Drop from `ports` (xHCI root ports) those [`may_attempt`] refuses.
pub(crate) fn retain_attemptable_root(c: &crate::xhci::Xhci, ports: &mut Vec<u8>) {
    if !root_ports_watched(c.id(), |p| p.early_stop) {
        return;
    }
    ports.retain(|&p| root_id(c, p).is_none_or(|(hub, port1)| may_attempt(hub, port1)));
}

/// Whether a root port of `controller` matches `pred` (the common case,
/// none, skips the port-number mapping).
fn root_ports_watched(controller: u8, pred: impl Fn(&Port) -> bool) -> bool {
    PORTS
        .lock()
        .iter()
        .any(|p| matches!(p.hub, HubId::Root { controller: cc, .. } if cc == controller) && pred(p))
}

/// [`note_attempt`] for xHCI root port `p`.
pub(crate) fn note_attempt_root(c: &crate::xhci::Xhci, p: u8, ok: bool) {
    if !ok || root_ports_watched(c.id(), |q| q.failed_attempts != 0) {
        if let Some((hub, port1)) = root_id(c, p) {
            note_attempt(hub, port1, ok);
        }
    }
}

/// A power change `disable` asked for: hub, port, on, SuperSpeed, power
/// good delay (ms).
type PowerRequest = (HubId, u8, bool, bool, u64);

/// Take the power changes waiting on `controller`'s hubs that `hub_filter`
/// selects.
fn take_requests(controller: u8, hub_filter: impl Fn(HubId) -> bool) -> Vec<PowerRequest> {
    let mut g = PORTS.lock();
    g.iter_mut()
        .filter(|p| p.hub.controller() == controller && hub_filter(p.hub))
        .filter_map(|p| {
            p.power_request
                .take()
                .map(|on| (p.hub, p.port1, on, p.superspeed, p.power_good_ms))
        })
        .collect()
}

/// Make the root-port power changes `disable` asked for
/// (`usb_hub_set_port_power` → `xhci_set_port_power`), after the
/// disconnect pass has detached the children of disabled ports, and wait
/// `2 * hub_power_on_good_delay` as `disable_store` does.
pub(crate) async fn apply_root_power(c: &crate::xhci::Xhci) {
    let work = take_requests(c.id(), |h| matches!(h, HubId::Root { .. }));
    for (hub, port1, on, _, good_ms) in work {
        let HubId::Root { busnum, .. } = hub else {
            continue;
        };
        if let Some(p) = xhci_port(c, busnum, port1) {
            let _ = c.set_port_power(p, on);
            narf_time::sleep_ms(2 * good_ms).await;
            // disable_store clears C_CONNECTION (and C_ENABLE on USB 2): the
            // supervisor acknowledges every root-port change each cycle.
            let acked = c.ack_root_port_changes(p);
            note_root_changes(c, p, acked);
        }
    }
}

/// [`apply_root_power`] for the ports of external hub `hub`, through its
/// `SET_FEATURE` / `CLEAR_FEATURE(PORT_POWER)`; switching a port off also
/// clears its `C_PORT_CONNECTION` and, below USB 3, `C_PORT_ENABLE`.
pub(crate) async fn apply_hub_power(c: &crate::xhci::Xhci, hub: &crate::hub::UsbHub) {
    use crate::hub::{
        C_PORT_CONNECTION, C_PORT_ENABLE, PORT_POWER, REQ_CLEAR_FEATURE, REQ_SET_FEATURE,
        RT_HOST_TO_DEV_CLASS_OTHER,
    };
    let id = HubId::Hub {
        controller: c.id(),
        slot: hub.slot_id,
    };
    let work = take_requests(c.id(), |h| h == id);
    for (_, port1, on, superspeed, good_ms) in work {
        let req = if on {
            REQ_SET_FEATURE
        } else {
            REQ_CLEAR_FEATURE
        };
        let ok = c
            .control_out(
                hub.slot_id,
                RT_HOST_TO_DEV_CLASS_OTHER,
                req,
                PORT_POWER,
                u16::from(port1),
                &[],
            )
            .await
            .is_ok();
        narf_time::sleep_ms(2 * good_ms).await;
        if !on {
            let mut clear = alloc::vec![C_PORT_CONNECTION];
            if !superspeed {
                clear.push(C_PORT_ENABLE);
            }
            for feature in clear {
                let _ = c
                    .control_out(
                        hub.slot_id,
                        RT_HOST_TO_DEV_CLASS_OTHER,
                        REQ_CLEAR_FEATURE,
                        feature,
                        u16::from(port1),
                        &[],
                    )
                    .await;
            }
        }
        if ok {
            let _ = with_port(id, port1, |p| p.powered = on);
        }
    }
}

/// [`apply_root_power`] for an EHCI, OHCI or UHCI controller on bus
/// `busnum`. Of its ports `empty` have no device: a disabled one goes back to
/// normal enumeration.
pub(crate) async fn apply_legacy_root_power(
    c: &crate::legacy::LegacyController,
    busnum: u8,
    empty: &[u8],
) {
    let id = HubId::Root {
        controller: c.id(),
        busnum,
    };
    for (_, port1, on, _, good_ms) in take_requests(c.id(), |h| h == id) {
        c.set_port_power(port1, on);
        narf_time::sleep_ms(2 * good_ms).await;
    }
    for &port1 in empty {
        release_disabled(id, port1);
    }
}

/// [`apply_hub_power`] for the hub `usb` on an EHCI, OHCI or UHCI
/// controller. An empty port goes back to normal enumeration.
pub(crate) async fn apply_legacy_hub_power(usb: &crate::device::USBDevice, empty: &[u8]) {
    use crate::hub::{
        C_PORT_CONNECTION, C_PORT_ENABLE, PORT_POWER, REQ_CLEAR_FEATURE, REQ_SET_FEATURE,
        RT_HOST_TO_DEV_CLASS_OTHER,
    };
    let id = HubId::Hub {
        controller: usb.controller_id(),
        slot: usb.slot_id(),
    };
    for (_, port1, on, _, good_ms) in take_requests(usb.controller_id(), |h| h == id) {
        let port = u16::from(port1);
        let req = if on {
            REQ_SET_FEATURE
        } else {
            REQ_CLEAR_FEATURE
        };
        let ok = usb
            .control_out(RT_HOST_TO_DEV_CLASS_OTHER, req, PORT_POWER, port, &[])
            .await
            .is_ok();
        narf_time::sleep_ms(2 * good_ms).await;
        if !on {
            for feature in [C_PORT_CONNECTION, C_PORT_ENABLE] {
                let _ = usb
                    .control_out(
                        RT_HOST_TO_DEV_CLASS_OTHER,
                        REQ_CLEAR_FEATURE,
                        feature,
                        port,
                        &[],
                    )
                    .await;
            }
        }
        if ok {
            let _ = with_port(id, port1, |p| p.powered = on);
        }
    }
    for &port1 in empty {
        release_disabled(id, port1);
    }
}

// ── Test hooks ──────────────────────────────────────────────────────

#[doc(hidden)]
pub fn __reset_for_test() {
    PORTS.lock().clear();
}

#[doc(hidden)]
pub fn __power_request_for_test(hub: HubId, port1: u8) -> Option<bool> {
    with_port(hub, port1, |p| p.power_request).flatten()
}

#[doc(hidden)]
pub fn __take_power_requests_for_test(controller: u8) -> Vec<(HubId, u8, bool)> {
    take_requests(controller, |_| true)
        .into_iter()
        .map(|(h, p, on, _, _)| (h, p, on))
        .collect()
}

#[doc(hidden)]
pub fn __note_hub_walk_for_test(controller: u8, slot: u8, walk: &crate::hub::PortWalk) {
    note_hub_walk(controller, slot, walk);
}

#[doc(hidden)]
pub fn __may_attempt_for_test(hub: HubId, port1: u8) -> bool {
    may_attempt(hub, port1)
}

#[doc(hidden)]
pub fn __note_attempt_for_test(hub: HubId, port1: u8, ok: bool) {
    note_attempt(hub, port1, ok);
}

#[doc(hidden)]
pub fn __publish_hub_ports_for_test(dev: &Arc<UsbDev>, desc: &crate::hub::HubDescriptor) {
    publish_hub_ports(dev, desc);
}
