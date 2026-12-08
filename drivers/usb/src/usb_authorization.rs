// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB device authorization: `authorized` on devices and
//! `authorized_default` on root hubs (drivers/usb/core/sysfs.c), the
//! gate USBGuard drives.
//!
//! Each root hub (bus) has a policy, `hcd->dev_policy`, which starts as
//! `usbcore.authorized_default` ([`AUTHORIZED_DEFAULT`]) and decides whether a
//! newly attached device is authorized (`usb_dev_authorized`). An
//! unauthorized device is addressed and registered, its descriptors are
//! readable, but enumeration stops there: no configuration is set and no
//! class driver binds (`usb_generic_driver_probe`).
//!
//! Writing `authorized` applies a decision to the device at that
//! location. The supervisor carries it out by detaching the device and
//! enumerating the port again, so the gate meets the new decision: with
//! 1 the device configures and binds, with 0 every class binding is
//! dropped and the device comes back unconfigured. A decision holds until
//! the device is unplugged.
//!
//! Gaps against Linux (each `// LINUX-GAP` below):
//! - authorizing or deauthorizing re-enumerates the device instead of
//!   configuring it in place (`usb_authorize_device`) or unconfiguring it
//!   (`usb_deauthorize_device`), so the device gets new remove/add
//!   uevents and the next device number, and the store returns before the
//!   supervisor has acted;
//! - `USB_DEVICE_AUTHORIZE_INTERNAL` authorizes nothing, because no port
//!   is known to be hard-wired (NARF reads no ACPI `_UPC` / `_PLD`), as on
//!   Linux without that firmware data;
//! - interfaces have no `authorized`, and root hubs neither `authorized`
//!   nor `interface_authorized_default`: class drivers bind whole devices,
//!   and nothing can unconfigure a root hub.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_filesystem::sysfs::{kobject_add_writable_attr, Kobject};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::usbdev::{RootHub, UsbDev};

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
static BUS_POLICY: IrqSafeSpinLock<Vec<(u8, u32)>> = IrqSafeSpinLock::new(Vec::new());

/// A device location: controller, xHCI root port, route string.
type Loc = (u8, u8, u32);

#[derive(Copy, Clone, Debug)]
struct Decision {
    loc: Loc,
    /// What the gate decided at the last enumeration.
    authorized: bool,
    /// A written `authorized`, applied by the next enumeration.
    wanted: Option<bool>,
}

static DEVICES: IrqSafeSpinLock<Vec<Decision>> = IrqSafeSpinLock::new(Vec::new());
/// Locations the supervisor must re-enumerate.
static PENDING: IrqSafeSpinLock<Vec<Loc>> = IrqSafeSpinLock::new(Vec::new());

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

/// `usb_dev_authorized` for a device about to be configured at `loc` on
/// bus `busnum`; records the answer [`authorized`] reports.
pub(crate) fn admit(busnum: u8, loc: Loc) -> bool {
    let mut g = DEVICES.lock();
    let wanted = g.iter().find(|d| d.loc == loc).and_then(|d| d.wanted);
    let authorized = wanted.unwrap_or_else(|| match bus_policy(busnum) {
        AUTHORIZE_ALL => true,
        // LINUX-GAP: no port is known to be hard-wired.
        AUTHORIZE_INTERNAL => false,
        _ => false,
    });
    g.retain(|d| d.loc != loc);
    g.push(Decision {
        loc,
        authorized,
        wanted,
    });
    authorized
}

/// The device at `loc`: authorized, counting a decision not yet applied
/// (Linux changes `udev->authorized` before it acts on it).
pub fn authorized(loc: Loc) -> bool {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.loc == loc)
        .is_none_or(|d| d.wanted.unwrap_or(d.authorized))
}

fn loc_of(dev: &UsbDev) -> Loc {
    (dev.controller, dev.root_port, dev.route)
}

/// Whether `route` lies at or below `prefix` (both on one root port).
fn under(route: u32, prefix: u32) -> bool {
    let tiers = (0..5)
        .take_while(|t| (prefix >> (4 * t)) & 0xf != 0)
        .count();
    let mask = if tiers == 5 {
        0xf_ffff
    } else {
        (1u32 << (4 * tiers)) - 1
    };
    route & mask == prefix
}

/// The device at `(root_port, route)` of `controller` was unplugged: its
/// decision, and those of everything below it, end with it.
pub(crate) fn port_disconnected(controller: u8, root_port: u8, route: u32) {
    let gone = |loc: &Loc| loc.0 == controller && loc.1 == root_port && under(loc.2, route);
    DEVICES.lock().retain(|d| !gone(&d.loc));
    PENDING.lock().retain(|l| !gone(l));
}

/// `authorized_store`: record the decision and have the supervisor
/// re-enumerate the device if it changes anything.
// LINUX-GAP: asynchronous re-enumeration, see the module docs.
fn request(loc: Loc, value: bool) {
    {
        let mut g = DEVICES.lock();
        match g.iter_mut().find(|d| d.loc == loc) {
            Some(d) => {
                if d.wanted.unwrap_or(d.authorized) == value {
                    return;
                }
                d.wanted = Some(value);
                if d.authorized == value {
                    // Withdrawn before the supervisor acted.
                    drop(g);
                    PENDING.lock().retain(|l| *l != loc);
                    return;
                }
            }
            None if value => return,
            None => g.push(Decision {
                loc,
                authorized: true,
                wanted: Some(false),
            }),
        }
    }
    let mut p = PENDING.lock();
    if !p.contains(&loc) {
        p.push(loc);
    }
    drop(p);
    if let Some(c) = crate::xhci::controller_by_id(loc.0) {
        c.kick_supervisor();
    }
}

/// Take `controller`'s pending re-enumerations as `(root_port, route)`.
pub(crate) fn take_pending(controller: u8) -> Vec<(u8, u32)> {
    let mut p = PENDING.lock();
    let (mine, rest): (Vec<Loc>, Vec<Loc>) = p.drain(..).partition(|l| l.0 == controller);
    *p = rest;
    mine.into_iter()
        .map(|(_, port, route)| (port, route))
        .collect()
}

/// Re-enumerate a hub-attached device: detach it, clear its port's bound
/// bit and walk the hub again, which attaches it through the gate. Root
/// ports are handled by the supervisor, which owns their claims.
pub(crate) async fn reenumerate_hub_child(c: &crate::xhci::Xhci, root_port: u8, route: u32) {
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

/// `authorized_default` on root hub `hub`'s kobject `k`.
pub(crate) fn publish_root_hub(k: &Kobject, hub: &RootHub) {
    let busnum = hub.busnum;
    // usb_add_hcd: the bus takes the module parameter's policy now.
    let _ = bus_policy(busnum);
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
}

#[doc(hidden)]
pub fn __reset_for_test() {
    BUS_POLICY.lock().clear();
    DEVICES.lock().clear();
    PENDING.lock().clear();
}

#[doc(hidden)]
pub fn __admit_for_test(busnum: u8, loc: (u8, u8, u32)) -> bool {
    admit(busnum, loc)
}

#[doc(hidden)]
pub fn __take_pending_for_test(controller: u8) -> Vec<(u8, u32)> {
    take_pending(controller)
}

#[doc(hidden)]
pub fn __port_disconnected_for_test(controller: u8, root_port: u8, route: u32) {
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
