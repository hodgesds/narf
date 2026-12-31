// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Interface and endpoint devices, and driver links, in sysfs: what
//! drivers/usb/core/sysfs.c (`intf_attrs`, `intf_assoc_attrs`,
//! `usb_create_sysfs_intf_files`), endpoint.c (`usb_create_ep_devs`) and
//! the driver core's `driver` links (drivers/base/bus.c
//! `driver_sysfs_add`) add to [`crate::usb_sysfs`]'s descriptor fields.
//!
//! - Each interface (`7-1:1.0`) gets the fields of its *current* setting
//!   (`bAlternateSetting`, `bNumEndpoints`, the class triple, `modalias`),
//!   `supports_autosuspend`, `authorized` ([`crate::usb_authorization`]),
//!   `interface` when that setting has a string, the `iad_*` fields when
//!   an Interface Association covers it, one `ep_XX` endpoint device per
//!   endpoint of the setting, and a `driver` link to whoever holds it (a
//!   class driver, or `usbfs` for a claiming file).
//! - Each device and root hub gets `ep_00` and a `driver` link to `usb`,
//!   the generic device driver every `usb_device` binds
//!   (`usb_generic_driver`).
//! - `/sys/bus/usb/drivers/<name>/` holds a link back to every device or
//!   interface bound to `<name>`.
//! - A root hub gets its hub interface `<bus>-0:1.0`, held by `hub`, under
//!   which [`crate::usb_port`] hangs the port devices.
//!
//! Gaps against Linux (each `// LINUX-GAP` below): endpoint devices carry
//! no `power/` group, binding and unbinding a driver emits no `bind` /
//! `unbind` uevent, and a driver's directory appears with its first
//! binding rather than at driver registration.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, kobject_remove_attr, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};

use crate::usb_sysfs::{kobj_at, kobj_lookup, link_into, up_to_root};
use crate::usbdev::{Interface, Owner, RootHub, UsbDev};
use crate::xhci::PortSpeed;
use narf_lib::tcb_arena::TcbArc;

/// `(controller, slot, generation)`; a root hub is `(controller, 0, bus)`.
pub(crate) type DevKey = (u8, u8, u64);

pub(crate) fn key(dev: &UsbDev) -> DevKey {
    (dev.controller, dev.slot, dev.generation)
}

/// One published interface.
#[derive(Debug)]
struct Published {
    dev: DevKey,
    iface: u8,
    name: String,
    path: String,
    /// The driver its `driver` link names.
    driver: Option<&'static str>,
    /// Its endpoint devices (`ep_81`), for the current setting.
    eps: Vec<String>,
}

static INTFS: SharedRegistryLock<Vec<Published>> = SharedRegistryLock::new(Vec::new());

/// The driver name an interface owner binds as: a class driver's own,
/// `usbfs` for a file that claimed it (`usbfs_driver`).
pub fn driver_name(owner: &Owner) -> &'static str {
    match owner {
        Owner::Driver(name) => name,
        Owner::File(_) => "usbfs",
    }
}

/// `to_usb_driver(dev->driver)->supports_autosuspend`. Every Linux driver
/// NARF names a binding after sets it (`hub`, `usbhid`, `usb-storage`,
/// `cdc_acm`, the usb-serial drivers, `cdc_ether`, `btusb`, `uvcvideo`,
/// `snd-usb-audio`, `usbfs`); NARF's own bindings (`narf_*`) sit on ports
/// the idle pass suspends like any other non-HID binding.
pub fn supports_autosuspend(driver: &str) -> bool {
    matches!(
        driver,
        "hub"
            | "usbhid"
            | "usb-storage"
            | "cdc_acm"
            | "usbserial_generic"
            | "cdc_ether"
            | "btusb"
            | "uvcvideo"
            | "snd-usb-audio"
            | "usbfs"
            | "narf_fingerprint"
            | "narf_ccid"
            | "narf_module"
    )
}

// ── Descriptor walks ────────────────────────────────────────────────

/// Calls `f(offset, len)` for every descriptor of `config`.
fn walk(config: &[u8], mut f: impl FnMut(usize, usize)) {
    let mut at = 0usize;
    while at + 2 <= config.len() {
        let len = usize::from(config[at]);
        if len < 2 || at + len > config.len() {
            break;
        }
        f(at, len);
        at += len;
    }
}

/// The interface descriptor of `iface` at alternate setting `alt`.
pub fn alt_descriptor(config: &[u8], iface: u8, alt: u8) -> Option<[u8; 9]> {
    let mut out = None;
    walk(config, |at, len| {
        if out.is_none()
            && config[at + 1] == 0x04
            && len >= 9
            && config[at + 2] == iface
            && config[at + 3] == alt
        {
            let mut d = [0u8; 9];
            d.copy_from_slice(&config[at..at + 9]);
            out = Some(d);
        }
    });
    out
}

/// The endpoint descriptors (their first seven bytes) of `iface` at
/// alternate setting `alt`.
pub fn alt_endpoints(config: &[u8], iface: u8, alt: u8) -> Vec<[u8; 7]> {
    let mut out = Vec::new();
    let mut inside = false;
    walk(config, |at, len| match config[at + 1] {
        0x04 if len >= 9 => inside = config[at + 2] == iface && config[at + 3] == alt,
        0x05 if len >= 7 && inside => {
            let mut d = [0u8; 7];
            d.copy_from_slice(&config[at..at + 7]);
            out.push(d);
        }
        _ => {}
    });
    out
}

/// `find_iad` (drivers/usb/core/message.c): the first Interface
/// Association whose range covers `iface`, as `(bFirstInterface,
/// bInterfaceCount, bFunctionClass, bFunctionSubClass, bFunctionProtocol)`.
pub fn find_iad(config: &[u8], iface: u8) -> Option<[u8; 5]> {
    let mut out = None;
    let mut seen = 0usize;
    walk(config, |at, len| {
        // USB_MAXIADS: config->intf_assoc[] holds 16.
        if config[at + 1] != 0x0b || len < 8 || seen >= 16 {
            return;
        }
        seen += 1;
        let (first, count) = (config[at + 2], config[at + 3]);
        if count == 0 || out.is_some() {
            return;
        }
        if iface >= first && u16::from(iface) < u16::from(first) + u16::from(count) {
            out = Some([first, count, config[at + 4], config[at + 5], config[at + 6]]);
        }
    });
    out
}

/// `config` without the interfaces `keep` refuses: their interface
/// descriptors (every setting) and the descriptors that follow each up to
/// the next interface or association, with `wTotalLength` and
/// `bNumInterfaces` to match. What a class binder probing the
/// configuration may see (`usb_probe_interface` skips an unauthorized
/// interface).
pub fn strip_interfaces(config: &[u8], keep: impl Fn(u8) -> bool) -> Vec<u8> {
    if config.len() < 9 {
        return config.to_vec();
    }
    let mut out = config[..9].to_vec();
    let mut kept: Vec<u8> = Vec::new();
    let mut skipping = false;
    let mut stripped = false;
    let mut first = true;
    walk(config, |at, len| {
        if core::mem::take(&mut first) {
            return;
        }
        match config[at + 1] {
            0x04 if len >= 9 => {
                let number = config[at + 2];
                skipping = !keep(number);
                if !skipping && !kept.contains(&number) {
                    kept.push(number);
                }
            }
            0x0b => skipping = false,
            _ => {}
        }
        if skipping {
            stripped = true;
        } else {
            out.extend_from_slice(&config[at..at + len]);
        }
    });
    if !stripped {
        return config.to_vec();
    }
    let total = u16::try_from(out.len()).unwrap_or(u16::MAX);
    out[2..4].copy_from_slice(&total.to_le_bytes());
    out[4] = kept.len() as u8;
    out
}

/// `config` without the endpoints that `keep`, given their interface and
/// address, refuses: their descriptors and those that follow each up to the
/// next endpoint or interface, with `wTotalLength` and `bNumEndpoints` to
/// match. `None` if it refuses none.
pub fn strip_endpoints(config: &[u8], keep: impl Fn(u8, u8) -> bool) -> Option<Vec<u8>> {
    if config.len() < 9 {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(config.len());
    // The interface being copied: its number, and where it is in `out`.
    let mut iface: Option<(u8, usize)> = None;
    let mut skipping = false;
    let mut stripped = false;
    walk(config, |at, len| {
        match config[at + 1] {
            0x04 | 0x0b => {
                skipping = false;
                iface = (config[at + 1] == 0x04 && len >= 9).then(|| (config[at + 2], out.len()));
            }
            0x05 if len >= 7 => {
                let refused = iface.filter(|&(number, _)| !keep(number, config[at + 2]));
                skipping = refused.is_some();
                if let Some((_, descriptor)) = refused {
                    stripped = true;
                    out[descriptor + 4] = out[descriptor + 4].saturating_sub(1);
                }
            }
            _ => {}
        }
        if !skipping {
            out.extend_from_slice(&config[at..at + len]);
        }
    });
    if !stripped {
        return None;
    }
    let total = u16::try_from(out.len()).unwrap_or(u16::MAX);
    out[2..4].copy_from_slice(&total.to_le_bytes());
    Some(out)
}

/// The interface record of `iface`'s current setting (`cur_altsetting`),
/// falling back to setting 0.
pub fn current_setting(dev: &UsbDev, iface: u8) -> Option<Interface> {
    let config = dev.active_config()?;
    let d = alt_descriptor(config, iface, dev.alt_setting(iface))
        .or_else(|| alt_descriptor(config, iface, 0))?;
    Some(Interface {
        number: d[2],
        class: d[5],
        subclass: d[6],
        protocol: d[7],
        num_endpoints: d[4],
    })
}

fn current_alt(dev: &UsbDev, iface: u8) -> u8 {
    let alt = dev.alt_setting(iface);
    match dev.active_config() {
        Some(c) if alt_descriptor(c, iface, alt).is_some() => alt,
        _ => 0,
    }
}

// ── Endpoint devices ────────────────────────────────────────────────

/// `usb_decode_interval` (drivers/usb/common/common.c): the endpoint's
/// service interval in microseconds.
pub fn decode_interval(desc: &[u8; 7], speed: PortSpeed) -> u32 {
    let b = u32::from(desc[6]);
    let high = !matches!(speed, PortSpeed::Low | PortSpeed::Full);
    let exp = |b: u32| 1u32 << b.saturating_sub(1).min(31);
    let interval = match desc[3] & 0x3 {
        // Control: uframes per NAK.
        0 if speed == PortSpeed::High => b,
        1 => exp(b),
        // Bulk OUT: uframes per NAK.
        2 if speed == PortSpeed::High && desc[2] & 0x80 == 0 => b,
        3 if high => exp(b),
        3 => b,
        _ => 0,
    };
    interval.saturating_mul(if high { 125 } else { 1000 })
}

/// `interval_show`: whole milliseconds as `"%dms"`, otherwise `"%dus"`.
pub fn interval_text(us: u32) -> String {
    if us % 1000 != 0 {
        format!("{us}us\n")
    } else {
        format!("{}ms\n", us / 1000)
    }
}

/// An attribute-less `uevent` file: endpoint and port devices belong to
/// no bus or class, so the driver core filters their uevents
/// (`dev_uevent_filter`) and `uevent_show` prints nothing.
pub(crate) fn add_filtered_uevent(k: &Kobject) {
    kobject_add_writable_attr(k, "uevent", String::new, |_| Ok(()));
}

/// `usb_create_ep_devs(parent, endpoint, udev)`: `ep_XX` with the
/// endpoint.c attributes. Returns its name.
// LINUX-GAP: no power/ group under endpoint devices.
pub(crate) fn publish_endpoint(
    parent: &TcbArc<Kobject>,
    desc: [u8; 7],
    speed: PortSpeed,
) -> String {
    let name = format!("ep_{:02x}", desc[2]);
    let k = get_or_create_child(parent, &name);
    let fields = [
        ("bLength", desc[0]),
        ("bEndpointAddress", desc[2]),
        ("bmAttributes", desc[3]),
        ("bInterval", desc[6]),
    ];
    for (attr, v) in fields {
        kobject_add_attr(&k, attr, move || format!("{v:02x}\n"));
    }
    // usb_endpoint_maxp: wMaxPacketSize & USB_ENDPOINT_MAXP_MASK.
    let maxp = u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff;
    kobject_add_attr(&k, "wMaxPacketSize", move || format!("{maxp:04x}\n"));
    let interval = interval_text(decode_interval(&desc, speed));
    kobject_add_attr(&k, "interval", move || interval.clone());
    let kind = match desc[3] & 0x3 {
        0 => "Control",
        1 => "Isoc",
        2 => "Bulk",
        _ => "Interrupt",
    };
    kobject_add_attr(&k, "type", move || format!("{kind}\n"));
    let direction = if desc[3] & 0x3 == 0 {
        "both"
    } else if desc[2] & 0x80 != 0 {
        "in"
    } else {
        "out"
    };
    kobject_add_attr(&k, "direction", move || format!("{direction}\n"));
    add_filtered_uevent(&k);
    name
}

/// `udev->ep0.desc` as hub_port_init leaves it: a SuperSpeed device's
/// `bMaxPacketSize0` is an exponent; a root hub's is 64
/// (`register_root_hub`).
pub fn ep0_descriptor(dev: &UsbDev) -> [u8; 7] {
    let maxp0 = u16::from(dev.descriptor[7]);
    let maxp = if dev.slot == 0 {
        64
    } else if matches!(dev.speed(), PortSpeed::Super | PortSpeed::SuperPlus) {
        if maxp0 <= 16 {
            1u16 << maxp0
        } else {
            0
        }
    } else {
        maxp0
    };
    let [lo, hi] = maxp.to_le_bytes();
    [7, 5, 0, 0, lo, hi, 0]
}

// ── Devices ─────────────────────────────────────────────────────────

/// `ep_00` and the `driver` link of device (or root hub) `dev` at `path`
/// named `name`, bound to `usb` (`usb_generic_driver_probe` binds every
/// device, authorized or not).
pub(crate) fn publish_device(k: &TcbArc<Kobject>, path: &str, name: &str, dev: &UsbDev) {
    publish_endpoint(k, ep0_descriptor(dev), dev.speed());
    k.add_symlink(
        String::from("driver"),
        format!("{}bus/usb/drivers/usb", up_to_root(path)),
    );
    link_into("bus/usb/drivers/usb", name, path);
}

/// Undo [`publish_device`]'s link from the driver's directory, and every
/// interface of the device.
pub(crate) fn unpublish_device(dev: &UsbDev, name: &str) {
    unpublish_interfaces(dev);
    kobj_at("bus/usb/drivers/usb").remove_symlink(name);
}

// ── Interfaces ──────────────────────────────────────────────────────

/// What the interface `iface` of `dev` adds beyond its descriptor fields,
/// on its kobject `k` at `path` named `name` (called once per interface,
/// before its add uevent).
pub(crate) fn publish_interface(
    dev: &Arc<UsbDev>,
    k: &TcbArc<Kobject>,
    path: &str,
    name: &str,
    iface: u8,
) {
    {
        let dev = dev.clone();
        // supports_autosuspend_show: an unbound interface does.
        kobject_add_attr(k, "supports_autosuspend", move || {
            let s = dev
                .owner(iface)
                .is_none_or(|o| supports_autosuspend(driver_name(&o)));
            format!("{}\n", u32::from(s))
        });
    }
    crate::usb_authorization::publish_interface(k, dev, iface);
    if let Some([first, count, class, sub, proto]) =
        dev.active_config().and_then(|c| find_iad(c, iface))
    {
        kobject_add_attr(k, "iad_bFirstInterface", move || format!("{first:02x}\n"));
        kobject_add_attr(k, "iad_bInterfaceCount", move || format!("{count:02}\n"));
        kobject_add_attr(k, "iad_bFunctionClass", move || format!("{class:02x}\n"));
        kobject_add_attr(k, "iad_bFunctionSubClass", move || format!("{sub:02x}\n"));
        kobject_add_attr(k, "iad_bFunctionProtocol", move || format!("{proto:02x}\n"));
    }
    let eps = publish_setting(dev, k, iface);
    let driver = dev.owner(iface).map(|o| driver_name(&o));
    if let Some(d) = driver {
        relink(name, path, None, Some(d));
    }
    let mut g = INTFS.lock();
    g.retain(|p| !(p.dev == key(dev) && p.iface == iface));
    g.push(Published {
        dev: key(dev),
        iface,
        name: String::from(name),
        path: String::from(path),
        driver,
        // Copied under the lock, whose table is shared memory.
        eps: eps.as_slice().to_vec(),
    });
}

/// The `interface` string and endpoint devices of `iface`'s current
/// setting (`usb_create_sysfs_intf_files`, `create_intf_ep_devs`).
fn publish_setting(dev: &UsbDev, k: &TcbArc<Kobject>, iface: u8) -> Vec<String> {
    let Some(config) = dev.active_config() else {
        return Vec::new();
    };
    let alt = current_alt(dev, iface);
    let string =
        alt_descriptor(config, iface, alt).and_then(|d| dev.string(d[8]).map(String::from));
    match string {
        // interface_show.
        Some(s) => kobject_add_attr(k, "interface", move || format!("{s}\n")),
        None => kobject_remove_attr(k, "interface"),
    }
    alt_endpoints(config, iface, alt)
        .into_iter()
        .map(|d| publish_endpoint(k, d, dev.speed()))
        .collect()
}

/// The device's interface `iface` changed setting (`usb_set_interface`):
/// its endpoint devices and `interface` string follow.
pub(crate) fn alt_changed(dev: &UsbDev, iface: u8) {
    let path = {
        let g = INTFS.lock();
        g.iter()
            .find(|p| p.dev == key(dev) && p.iface == iface)
            .map(|p| (p.path.clone(), p.eps.clone()))
    };
    let Some((path, old)) = path else {
        return;
    };
    let Some(k) = kobj_lookup(&path) else {
        return;
    };
    for ep in &old {
        k.remove_child(ep);
    }
    let eps = publish_setting(dev, &k, iface);
    if let Some(p) = INTFS
        .lock()
        .iter_mut()
        .find(|p| p.dev == key(dev) && p.iface == iface)
    {
        p.eps = eps.as_slice().to_vec();
    }
}

/// Move interface `name`'s `driver` link from `old` to `new`, with the
/// back-links in `/sys/bus/usb/drivers/`.
// LINUX-GAP: no KOBJ_BIND / KOBJ_UNBIND uevent; a driver's directory is
// created with its first binding.
fn relink(name: &str, path: &str, old: Option<&'static str>, new: Option<&'static str>) {
    if let Some(k) = kobj_lookup(path) {
        k.remove_symlink("driver");
        if let Some(n) = new {
            k.add_symlink(
                String::from("driver"),
                format!("{}bus/usb/drivers/{n}", up_to_root(path)),
            );
        }
    }
    if let Some(o) = old {
        kobj_at(&format!("bus/usb/drivers/{o}")).remove_symlink(name);
    }
    if let Some(n) = new {
        link_into(&format!("bus/usb/drivers/{n}"), name, path);
    }
}

/// The device's claims changed: point each published interface's
/// `driver` link at its holder.
pub(crate) fn claims_changed(dev: &UsbDev) {
    let claims = dev.claims();
    let moves: Vec<(String, String, Option<&'static str>, Option<&'static str>)> = {
        let mut g = INTFS.lock();
        g.iter_mut()
            .filter(|p| p.dev == key(dev))
            .filter_map(|p| {
                let now = claims
                    .iter()
                    .find(|(i, _)| *i == p.iface)
                    .map(|(_, o)| driver_name(o));
                (now != p.driver).then(|| {
                    let old = core::mem::replace(&mut p.driver, now);
                    (p.name.clone(), p.path.clone(), old, now)
                })
            })
            .collect()
    };
    for (name, path, old, new) in moves {
        relink(&name, &path, old, new);
    }
}

/// Remove the device's interfaces (`usb_disable_device` → `device_del`
/// per interface): their remove uevents, links and kobjects. The port
/// devices of a hub interface go first.
pub(crate) fn unpublish_interfaces(dev: &UsbDev) {
    crate::usb_port::remove_hub_ports(dev);
    let gone: Vec<Published> = {
        let mut g = INTFS.lock();
        let (gone, keep) = core::mem::take(&mut *g)
            .into_iter()
            .partition(|p| p.dev == key(dev));
        *g = keep;
        gone
    };
    for p in gone {
        if let Some(d) = p.driver {
            kobj_at(&format!("bus/usb/drivers/{d}")).remove_symlink(&p.name);
        }
        if let Some(k) = kobj_lookup(&p.path) {
            narf_filesystem::sysfs::kobject_emit_uevent(&k, UeventAction::Remove);
        }
        kobj_at("bus/usb/devices").remove_symlink(&p.name);
        if let Some((parent, name)) = p.path.rsplit_once('/') {
            if let Some(pk) = kobj_lookup(parent) {
                pk.remove_child(name);
            }
        }
    }
}

/// The sysfs path of the published interface `iface` of `dev`.
pub(crate) fn interface_path(dev: &UsbDev, iface: u8) -> Option<String> {
    INTFS
        .lock()
        .iter()
        .find(|p| p.dev == key(dev) && p.iface == iface)
        .map(|p| p.path.clone())
}

/// The published interface named `name` (`7-1:1.0`), as its device key and
/// interface number.
pub(crate) fn interface_by_name(name: &str) -> Option<(DevKey, u8)> {
    INTFS
        .lock()
        .iter()
        .find(|p| p.name == name)
        .map(|p| (p.dev, p.iface))
}

// ── Root hubs ───────────────────────────────────────────────────────

/// A root hub's record ([`crate::usbdev::root_hub_record`]), sysfs path
/// and bus.
type RootEntry = (Arc<UsbDev>, String, RootHub);

static ROOT_HUBS: SharedRegistryLock<Vec<RootEntry>> = SharedRegistryLock::new(Vec::new());

/// Publish root hub `hub`'s `ep_00`, `driver` link and, while the bus is
/// authorized, its hub interface and ports, under its kobject `k` at
/// `path`.
pub(crate) fn publish_root_hub(k: &TcbArc<Kobject>, path: &str, hub: &RootHub) {
    let rec = with_shared_alloc(|| Arc::new(crate::usbdev::root_hub_record(hub)));
    {
        let mut g = ROOT_HUBS.lock();
        g.retain(|(r, _, _)| r.busnum != hub.busnum);
        g.push((rec.clone(), String::from(path), *hub));
    }
    publish_device(k, path, &format!("usb{}", hub.busnum), &rec);
    // register_root_hub → usb_new_device: configuration 1, unless the
    // bus was deauthorized before it appeared.
    configure_root_hub(
        hub.busnum,
        crate::usb_authorization::root_hub_authorized(hub.busnum),
    );
}

/// The root hub record of bus `busnum`, with its sysfs path.
pub(crate) fn root_hub(busnum: u8) -> Option<(Arc<UsbDev>, String)> {
    ROOT_HUBS
        .lock()
        .iter()
        .find(|(r, _, _)| r.busnum == busnum)
        .map(|(r, p, _)| (r.clone(), p.clone()))
}

/// Every root hub record of `controller`.
pub(crate) fn root_hubs_of(controller: u8) -> Vec<Arc<UsbDev>> {
    ROOT_HUBS
        .lock()
        .iter()
        .filter(|(r, _, _)| r.controller == controller)
        .map(|(r, _, _)| r.clone())
        .collect()
}

/// Whether root hub `busnum` is configured with `hub` bound to its
/// interface, so its ports exist and its devices may enumerate. A bus
/// without a published record (sysfs not up yet) is.
pub fn root_hub_active(busnum: u8) -> bool {
    root_hub(busnum)
        .is_none_or(|(r, _)| r.config_value() != 0 && r.owner(0) == Some(Owner::Driver("hub")))
}

/// Root hub `busnum` configured (`usb_set_configuration(rh, 1)`: its hub
/// interface appears and, if that interface is authorized, `hub_probe`
/// creates its ports) or unconfigured (`usb_set_configuration(rh, -1)`:
/// the ports and the interface go). Idempotent.
pub(crate) fn configure_root_hub(busnum: u8, on: bool) {
    let Some((rec, path, hub)) = ROOT_HUBS
        .lock()
        .iter()
        .find(|(r, _, _)| r.busnum == busnum)
        .cloned()
    else {
        return;
    };
    if on && rec.config_value() == 0 {
        rec.set_config_value(1);
        crate::usb_sysfs::publish_interfaces_at(&rec, &path);
        bind_root_hub(&rec, &hub);
    } else if !on && rec.config_value() != 0 {
        rec.set_config_value(0);
    }
}

/// `hub_probe` on root hub `busnum`'s interface, if it is authorized and
/// unbound (`drivers_probe`). Returns whether `hub` holds it now.
pub(crate) fn probe_root_hub(busnum: u8) -> bool {
    let Some((rec, _, hub)) = ROOT_HUBS
        .lock()
        .iter()
        .find(|(r, _, _)| r.busnum == busnum)
        .cloned()
    else {
        return false;
    };
    if rec.config_value() != 0 && rec.owner(0).is_none() {
        bind_root_hub(&rec, &hub);
    }
    rec.owner(0) == Some(Owner::Driver("hub"))
}

fn bind_root_hub(rec: &Arc<UsbDev>, hub: &RootHub) {
    // usb_probe_interface: an unauthorized interface binds nothing.
    if !crate::usb_authorization::interface_authorized(rec, 0) {
        return;
    }
    if rec.claim(0, Owner::Driver("hub")).is_ok() {
        crate::usb_port::publish_root_ports(rec, hub);
    }
}

/// `usb_forced_unbind_intf` of root hub `busnum`'s interface: its ports
/// go, and the supervisor disconnects its devices.
pub(crate) fn unbind_root_hub(busnum: u8) {
    if let Some((rec, _)) = root_hub(busnum) {
        crate::usb_port::remove_hub_ports(&rec);
        rec.release(0, &Owner::Driver("hub"));
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    INTFS.lock().clear();
    ROOT_HUBS.lock().clear();
}
