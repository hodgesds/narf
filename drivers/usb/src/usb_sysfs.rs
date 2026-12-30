// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! sysfs for USB devices: what udev and libusb read.
//!
//! The layout follows Linux. Under the xHCI's PCI kobject sit:
//!
//! - one `usbN` per root hub;
//! - each device nested under the hub it hangs from (`usb7/7-1/7-1.2`);
//! - each interface of the active configuration under its device
//!   (`7-1:1.0`).
//!
//! Each kobject carries the attributes and uevent of
//! drivers/usb/core/sysfs.c and usb_dev_uevent / usb_if_uevent:
//!
//! - `busnum`, `devnum`, `devpath` and the binary `descriptors`
//!   (device descriptor followed by every configuration's raw
//!   descriptors);
//! - the `id*` / `b*` fields, `speed`, `version`, the strings;
//! - `PRODUCT`, `TYPE`, `BUSNUM`, `DEVNUM`, `DEVTYPE` in the uevent, and
//!   for interfaces `INTERFACE` and `MODALIAS`.
//!
//! Devices and root hubs are also linked from `/sys/bus/usb/devices`
//! and `/sys/dev/char/189:M` (usbfs's `usb_device` major). Interfaces
//! appear in `/sys/bus/usb/devices` only.
//!
//! [`crate::usb_intf`] adds the endpoint devices, the driver links and
//! the rest of each interface's attributes, [`crate::usb_port`] the port
//! devices of every hub.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_bin_attr, kobject_add_uevent_attr,
    kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::sync::SharedRegistryLock;

use crate::usbdev::{RootHub, UsbDev};
use crate::xhci::PortSpeed;
use narf_lib::tcb_arena::TcbArc;

/// `USB_DEVICE_MAJOR`: usbfs's character major.
pub const USB_DEVICE_MAJOR: u32 = 189;

/// The kernel release root hubs name themselves after. It mirrors the
/// release `uname(2)` reports (`userspace::handlers::sys_uname::UTS_RELEASE`).
pub const KERNEL_RELEASE: &str = "7.0.0-narf";
/// `bcdDevice` of a root hub: `LINUX_VERSION_CODE`'s version and
/// patch level.
pub const ROOT_HUB_BCD_DEVICE: u16 = 0x0601;

/// usbfs minor of `busnum`/`devnum` (`usbdev_minor`).
pub fn minor(busnum: u8, devnum: u8) -> u32 {
    (u32::from(busnum) - 1) * 128 + u32::from(devnum) - 1
}

/// Linux's `speed` attribute text.
pub fn speed_text(speed: PortSpeed) -> &'static str {
    match speed {
        PortSpeed::Low => "1.5",
        PortSpeed::Full => "12",
        PortSpeed::High => "480",
        PortSpeed::Super => "5000",
        PortSpeed::SuperPlus => "10000",
    }
}

/// Linux's `version` attribute: `bcdUSB` as `"%2x.%02x"`.
pub fn version_text(bcd_usb: u16) -> String {
    format!("{:2x}.{:02x}", bcd_usb >> 8, bcd_usb & 0xff)
}

/// `usb_dev_uevent`'s `PRODUCT`/`TYPE`/`BUSNUM`/`DEVNUM`, after the
/// device core's `MAJOR`/`MINOR`/`DEVNAME`/`DEVTYPE`.
pub fn device_uevent(
    busnum: u8,
    devnum: u8,
    vendor: u16,
    product: u16,
    bcd: u16,
    class: (u8, u8, u8),
) -> String {
    format!(
        "MAJOR={}\nMINOR={}\nDEVNAME=bus/usb/{:03}/{:03}\nDEVTYPE=usb_device\nDRIVER=usb\n\
         PRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\nBUSNUM={:03}\nDEVNUM={:03}\n",
        USB_DEVICE_MAJOR,
        minor(busnum, devnum),
        busnum,
        devnum,
        vendor,
        product,
        bcd,
        class.0,
        class.1,
        class.2,
        busnum,
        devnum
    )
}

/// An interface's `modalias` (`usb_if_uevent` / `modalias_show`).
pub fn interface_modalias(dev: &UsbDev, iface: &crate::usbdev::Interface) -> String {
    let (dc, dsc, dp) = dev.class_triple();
    format!(
        "usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}",
        dev.vendor(),
        dev.product_id(),
        dev.bcd_device(),
        dc,
        dsc,
        dp,
        iface.class,
        iface.subclass,
        iface.protocol,
        iface.number
    )
}

/// How a host controller's driver describes it and its USB 2 or USB 1.1
/// root hub.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Hcd {
    /// `hcd->driver->description`.
    pub name: &'static str,
    /// `hcd->product_desc`.
    pub product: &'static str,
    /// The root hub is a USB 1.1 one (`usb11_rh_dev_descriptor`).
    pub usb11: bool,
    /// The root hub has a transaction translator (`hcd->has_tt`).
    pub has_tt: bool,
}

impl Hcd {
    pub const XHCI: Self = Self {
        name: "xhci-hcd",
        product: "xHCI Host Controller",
        usb11: false,
        has_tt: true,
    };
    pub const EHCI: Self = Self {
        name: "ehci_hcd",
        product: "EHCI Host Controller",
        usb11: false,
        has_tt: false,
    };
    pub const OHCI: Self = Self {
        name: "ohci_hcd",
        product: "OHCI PCI host controller",
        usb11: true,
        has_tt: false,
    };
    pub const UHCI: Self = Self {
        name: "uhci_hcd",
        product: "UHCI Host Controller",
        usb11: true,
        has_tt: false,
    };

    /// The speed of the root hub (`rhdev->speed`), `usb3` naming the USB 3
    /// one.
    pub fn root_hub_speed(self, usb3: bool) -> PortSpeed {
        match (usb3, self.usb11) {
            (true, _) => PortSpeed::Super,
            (false, true) => PortSpeed::Full,
            (false, false) => PortSpeed::High,
        }
    }
}

/// The description of controller `controller` (unified id space).
pub fn hcd_of(controller: u8) -> Hcd {
    use crate::legacy::Kind;
    match crate::legacy::controller_by_id(controller).map(|c| c.kind()) {
        None => Hcd::XHCI,
        Some(Kind::Ehci) => Hcd::EHCI,
        Some(Kind::Ohci) => Hcd::OHCI,
        Some(Kind::Uhci) => Hcd::UHCI,
    }
}

/// Where controller `controller` (unified id space) sits.
pub(crate) fn bus_addr_of(controller: u8) -> Option<narf_bus::BusAddr> {
    crate::xhci::controller_by_id(controller)
        .map(|c| c.bus_addr())
        .or_else(|| crate::legacy::controller_by_id(controller).map(|c| c.bus_addr()))
}

/// `usb_bus::bus_name` of controller `controller`: what the device that it is
/// is called.
pub(crate) fn bus_name_of(controller: u8) -> Option<String> {
    let path = controller_path(bus_addr_of(controller)?);
    path.rsplit('/').next().map(String::from)
}

/// The PCI kobject path below `/sys` of the host controller at `addr`, as
/// `filesystem::sysfs` names PCI functions.
fn controller_path(addr: narf_bus::BusAddr) -> String {
    match addr {
        narf_bus::BusAddr::Pcie(a) => format!(
            "devices/pci{:04x}:{:02x}/{:04x}:{:02x}:{:02x}.{}",
            a.segment, a.bus, a.segment, a.bus, a.device, a.function
        ),
        _ => String::from("devices/platform/narf-usb"),
    }
}

/// `(controller, slot)` → the sysfs path its device kobject was
/// published at, so removal does not depend on its hub still being
/// registered.
static PUBLISHED: SharedRegistryLock<Vec<(u8, u8, String)>> = SharedRegistryLock::new(Vec::new());

/// The kobject at `path` below `/sys`, if it exists.
pub(crate) fn kobj_lookup(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = get_root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        k = k.get_child(part)?;
    }
    Some(k)
}

/// The kobject at `path` below `/sys`, created as needed.
pub(crate) fn kobj_at(path: &str) -> TcbArc<Kobject> {
    let mut k = get_root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        k = get_or_create_child(&k, part);
    }
    k
}

/// `../` repeated once per component of `path`, to reach `/sys`.
pub(crate) fn up_to_root(path: &str) -> String {
    "../".repeat(path.split('/').filter(|p| !p.is_empty()).count())
}

/// A symlink `dir/name` to `target_path` (both below `/sys`).
pub(crate) fn link_into(dir: &str, name: &str, target_path: &str) {
    let d = kobj_at(dir);
    d.add_symlink(
        String::from(name),
        format!("{}{}", up_to_root(dir), target_path),
    );
}

fn static_attr(k: &Kobject, name: &'static str, value: String) {
    kobject_add_attr(k, name, move || value.clone());
}

/// The sysfs path of a device's kobject: under its hub's kobject, or
/// under its root hub.
pub fn device_path(controller_path: &str, dev: &UsbDev) -> String {
    let parent = dev
        .parent_slot
        .and_then(|p| published_path(dev.controller, p))
        .unwrap_or_else(|| format!("{controller_path}/usb{}", dev.busnum));
    format!("{parent}/{}", dev.name())
}

/// Where `(controller, slot)`'s kobject was published.
pub fn published_path(controller: u8, slot: u8) -> Option<String> {
    PUBLISHED
        .lock()
        .iter()
        .find(|(c, s, _)| *c == controller && *s == slot)
        .map(|(_, _, p)| p.clone())
}

/// Publish root hub `hub` of the controller at `addr` as `usbN`
/// (idempotent).
pub(crate) fn publish_root_hub(addr: narf_bus::BusAddr, hub: &RootHub) {
    publish_root_hub_at(
        &controller_path(addr),
        &crate::hid::raw::slot_name(addr),
        hub,
    );
}

/// [`publish_root_hub`] under an explicit controller path and PCI slot
/// name (the HCD's `bus_name`, the root hub's serial).
pub fn publish_root_hub_at(controller_path: &str, slot: &str, hub: &RootHub) {
    let path = format!("{controller_path}/usb{}", hub.busnum);
    let k = kobj_at(&path);
    if k.attr_show("busnum").is_some() {
        return;
    }
    let hcd = hcd_of(hub.controller);
    let descriptors = crate::usbdev::root_hub_descriptors(hub);
    let word = |at: usize| u16::from_le_bytes([descriptors[at], descriptors[at + 1]]);
    let (bcd_usb, product, protocol) = (word(2), word(10), descriptors[6]);
    let speed = speed_text(hcd.root_hub_speed(hub.usb3));
    static_attr(&k, "busnum", format!("{}\n", hub.busnum));
    crate::usb_sysfs_ext::publish_root_hub(&k, hub);
    static_attr(&k, "devnum", String::from("1\n"));
    static_attr(&k, "devpath", String::from("0\n"));
    static_attr(&k, "idVendor", String::from("1d6b\n"));
    static_attr(&k, "idProduct", format!("{product:04x}\n"));
    static_attr(&k, "bcdDevice", format!("{ROOT_HUB_BCD_DEVICE:04x}\n"));
    static_attr(&k, "bDeviceClass", String::from("09\n"));
    static_attr(&k, "bDeviceSubClass", String::from("00\n"));
    static_attr(&k, "bDeviceProtocol", format!("{protocol:02x}\n"));
    static_attr(&k, "bNumConfigurations", String::from("1\n"));
    // The active configuration's fields read nothing while the root hub
    // is unconfigured (its `authorized` written 0).
    let busnum = hub.busnum;
    let rh_config = move || {
        crate::usb_intf::root_hub(busnum)
            .and_then(|(r, _)| r.active_config().map(|c| (c[4], c[6], c[8])))
    };
    kobject_add_attr(&k, "bConfigurationValue", move || {
        rh_config().map(|_| String::from("1\n")).unwrap_or_default()
    });
    kobject_add_attr(&k, "bNumInterfaces", move || {
        rh_config()
            .map(|(n, _, _)| format!("{n:2}\n"))
            .unwrap_or_default()
    });
    // A root hub draws no bus power (bMaxPower 0), in 8 mA units on
    // USB 3.
    let unit = if hub.usb3 { 8 } else { 2 };
    kobject_add_attr(&k, "bMaxPower", move || {
        rh_config()
            .map(|(_, _, p)| format!("{}mA\n", u32::from(p) * unit))
            .unwrap_or_default()
    });
    // The root hub's configuration has no string (iConfiguration 0).
    kobject_add_attr(&k, "configuration", String::new);
    static_attr(&k, "speed", format!("{speed}\n"));
    static_attr(&k, "version", format!("{}\n", version_text(bcd_usb)));
    static_attr(&k, "maxchild", format!("{}\n", hub.ports));
    static_attr(
        &k,
        "manufacturer",
        format!("Linux {KERNEL_RELEASE} {}\n", hcd.name),
    );
    static_attr(&k, "product", format!("{}\n", hcd.product));
    static_attr(&k, "serial", format!("{slot}\n"));
    kobject_add_bin_attr(
        &k,
        "descriptors",
        Arc::new(move |off: usize, buf: &mut [u8]| copy_from(&descriptors, off, buf)),
    );
    k.add_symlink(
        String::from("subsystem"),
        format!("{}bus/usb", up_to_root(&path)),
    );
    kobject_add_uevent_attr(
        &k,
        device_uevent(
            hub.busnum,
            1,
            0x1d6b,
            product,
            ROOT_HUB_BCD_DEVICE,
            (9, 0, protocol),
        ),
    );
    link_into("bus/usb/devices", &format!("usb{}", hub.busnum), &path);
    link_into(
        "dev/char",
        &format!("{}:{}", USB_DEVICE_MAJOR, minor(hub.busnum, 1)),
        &path,
    );
    kobject_emit_uevent(&k, UeventAction::Add);
    crate::usb_intf::publish_root_hub(&k, &path, hub);
}

fn copy_from(src: &[u8], off: usize, buf: &mut [u8]) -> usize {
    if off >= src.len() {
        return 0;
    }
    let n = buf.len().min(src.len() - off);
    buf[..n].copy_from_slice(&src[off..off + n]);
    n
}

/// Publish a registered device (`usb_new_device` → `device_add`).
pub(crate) fn publish_device(addr: narf_bus::BusAddr, dev: &Arc<UsbDev>) {
    for hub in crate::usbdev::root_hubs()
        .iter()
        .filter(|h| h.controller == dev.controller)
    {
        publish_root_hub(addr, hub);
    }
    publish_device_at(&controller_path(addr), dev);
}

/// [`publish_device`] under an explicit controller path.
pub fn publish_device_at(controller_path: &str, dev: &Arc<UsbDev>) {
    let path = device_path(controller_path, dev);
    {
        let mut g = PUBLISHED.lock();
        g.retain(|(c, s, _)| !(*c == dev.controller && *s == dev.slot));
        g.push((dev.controller, dev.slot, path.clone()));
    }
    let k = kobj_at(&path);
    let d = dev.descriptor;
    crate::usb_sysfs_ext::publish_device(&k, dev);
    static_attr(&k, "busnum", format!("{}\n", dev.busnum));
    static_attr(&k, "devnum", format!("{}\n", dev.devnum));
    static_attr(&k, "devpath", format!("{}\n", dev.devpath));
    static_attr(&k, "idVendor", format!("{:04x}\n", dev.vendor()));
    static_attr(&k, "idProduct", format!("{:04x}\n", dev.product_id()));
    static_attr(&k, "bcdDevice", format!("{:04x}\n", dev.bcd_device()));
    static_attr(&k, "bDeviceClass", format!("{:02x}\n", d[4]));
    static_attr(&k, "bDeviceSubClass", format!("{:02x}\n", d[5]));
    static_attr(&k, "bDeviceProtocol", format!("{:02x}\n", d[6]));
    static_attr(&k, "bMaxPacketSize0", format!("{}\n", d[7]));
    static_attr(&k, "bNumConfigurations", format!("{}\n", d[17]));
    {
        let dev = dev.clone();
        kobject_add_attr(&k, "speed", move || {
            format!("{}\n", speed_text(dev.speed()))
        });
    }
    static_attr(&k, "version", format!("{}\n", version_text(dev.bcd_usb())));
    for (name, value) in [
        ("manufacturer", &dev.manufacturer),
        ("product", &dev.product),
        ("serial", &dev.serial),
    ] {
        if let Some(v) = value {
            static_attr(&k, name, format!("{v}\n"));
        }
    }
    {
        let dev = dev.clone();
        kobject_add_attr(&k, "bConfigurationValue", move || {
            match dev.config_value() {
                0 => String::new(),
                v => format!("{v}\n"),
            }
        });
    }
    {
        let dev = dev.clone();
        // configuration_show: the active configuration's string.
        kobject_add_attr(&k, "configuration", move || {
            dev.active_config()
                .and_then(|c| dev.string(c[6]))
                .map(|s| format!("{s}\n"))
                .unwrap_or_default()
        });
    }
    {
        let dev = dev.clone();
        kobject_add_attr(&k, "bNumInterfaces", move || {
            dev.active_config()
                .map(|c| format!("{:2}\n", c[4]))
                .unwrap_or_default()
        });
    }
    {
        let dev = dev.clone();
        kobject_add_attr(&k, "bMaxPower", move || {
            dev.active_config()
                .map(|c| {
                    // SuperSpeed counts bMaxPower in 8 mA units, others 2 mA.
                    let unit = if matches!(dev.speed(), PortSpeed::Super | PortSpeed::SuperPlus) {
                        8
                    } else {
                        2
                    };
                    format!("{}mA\n", u32::from(c[8]) * unit)
                })
                .unwrap_or_default()
        });
    }
    let mut raw = Vec::from(dev.descriptor);
    for c in &dev.configs {
        raw.extend_from_slice(c);
    }
    kobject_add_bin_attr(
        &k,
        "descriptors",
        Arc::new(move |off: usize, buf: &mut [u8]| copy_from(&raw, off, buf)),
    );
    k.add_symlink(
        String::from("subsystem"),
        format!("{}bus/usb", up_to_root(&path)),
    );
    kobject_add_uevent_attr(
        &k,
        device_uevent(
            dev.busnum,
            dev.devnum,
            dev.vendor(),
            dev.product_id(),
            dev.bcd_device(),
            dev.class_triple(),
        ),
    );
    link_into("bus/usb/devices", &dev.name(), &path);
    link_into(
        "dev/char",
        &format!("{}:{}", USB_DEVICE_MAJOR, minor(dev.busnum, dev.devnum)),
        &path,
    );
    kobject_emit_uevent(&k, UeventAction::Add);
    crate::usb_intf::publish_device(&k, &path, &dev.name(), dev);
    crate::usb_port::child_added(dev, &path);
}

/// Publish the interfaces of the device's active configuration
/// (`usb_set_configuration` → `device_add` per interface).
pub fn publish_interfaces(dev: &Arc<UsbDev>) {
    let Some(dev_path) = published_path(dev.controller, dev.slot) else {
        return;
    };
    publish_interfaces_at(dev, &dev_path);
}

/// [`publish_interfaces`] for a device published at `dev_path` (a root
/// hub's interface hangs below `usbN`, which [`PUBLISHED`] does not list).
pub fn publish_interfaces_at(dev: &Arc<UsbDev>, dev_path: &str) {
    let config = dev.config_value();
    if config == 0 {
        return;
    }
    for iface in dev.interfaces() {
        let number = iface.number;
        let name = format!("{}:{}.{}", dev.name(), config, number);
        let path = format!("{dev_path}/{name}");
        let k = kobj_at(&path);
        if k.attr_show("bInterfaceNumber").is_some() {
            continue;
        }
        static_attr(&k, "bInterfaceNumber", format!("{number:02x}\n"));
        // The current setting's fields (`intf->cur_altsetting`).
        let field = |dev: &Arc<UsbDev>, f: fn(&crate::usbdev::Interface) -> String| {
            let dev = dev.clone();
            move || {
                crate::usb_intf::current_setting(&dev, number)
                    .map(|i| f(&i))
                    .unwrap_or_default()
            }
        };
        {
            let dev = dev.clone();
            kobject_add_attr(&k, "bAlternateSetting", move || {
                format!("{:2}\n", dev.alt_setting(number))
            });
        }
        kobject_add_attr(
            &k,
            "bNumEndpoints",
            field(dev, |i| format!("{:02x}\n", i.num_endpoints)),
        );
        kobject_add_attr(
            &k,
            "bInterfaceClass",
            field(dev, |i| format!("{:02x}\n", i.class)),
        );
        kobject_add_attr(
            &k,
            "bInterfaceSubClass",
            field(dev, |i| format!("{:02x}\n", i.subclass)),
        );
        kobject_add_attr(
            &k,
            "bInterfaceProtocol",
            field(dev, |i| format!("{:02x}\n", i.protocol)),
        );
        {
            let dev = dev.clone();
            kobject_add_attr(&k, "modalias", move || {
                crate::usb_intf::current_setting(&dev, number)
                    .map(|i| format!("{}\n", interface_modalias(&dev, &i)))
                    .unwrap_or_default()
            });
        }
        let modalias = interface_modalias(dev, &iface);
        k.add_symlink(
            String::from("subsystem"),
            format!("{}bus/usb", up_to_root(&path)),
        );
        kobject_add_uevent_attr(
            &k,
            format!(
                "DEVTYPE=usb_interface\nPRODUCT={:x}/{:x}/{:x}\nTYPE={}/{}/{}\n\
                 INTERFACE={}/{}/{}\nMODALIAS={}\n",
                dev.vendor(),
                dev.product_id(),
                dev.bcd_device(),
                dev.class_triple().0,
                dev.class_triple().1,
                dev.class_triple().2,
                iface.class,
                iface.subclass,
                iface.protocol,
                modalias
            ),
        );
        crate::usb_intf::publish_interface(dev, &k, &path, &name, number);
        link_into("bus/usb/devices", &name, &path);
        kobject_emit_uevent(&k, UeventAction::Add);
    }
}

/// Remove a device's kobjects and links (`usb_disconnect` →
/// `device_del`), children first.
pub fn unpublish_device(dev: &UsbDev) {
    let path = {
        let mut g = PUBLISHED.lock();
        let Some(i) = g
            .iter()
            .position(|(c, s, _)| *c == dev.controller && *s == dev.slot)
        else {
            return;
        };
        g.remove(i).2
    };
    crate::usb_sysfs_ext::unpublish_device(dev);
    crate::usb_intf::unpublish_device(dev, &dev.name());
    crate::usb_port::child_removed(dev);
    let Some(k) = kobj_lookup(&path) else {
        return;
    };
    kobject_emit_uevent(&k, UeventAction::Remove);
    kobj_at("bus/usb/devices").remove_symlink(&dev.name());
    kobj_at("dev/char").remove_symlink(&format!(
        "{}:{}",
        USB_DEVICE_MAJOR,
        minor(dev.busnum, dev.devnum)
    ));
    if let Some((parent, name)) = path.rsplit_once('/') {
        if let Some(p) = kobj_lookup(parent) {
            p.remove_child(name);
        }
    }
}

/// Publish every root hub of every controller (boot: before any
/// device attaches, so `lsusb` lists empty buses too).
pub fn publish_all_root_hubs() -> usize {
    let hubs = crate::usbdev::root_hubs();
    for hub in &hubs {
        if let Some(addr) = bus_addr_of(hub.controller) {
            publish_root_hub(addr, hub);
        }
    }
    hubs.len()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    PUBLISHED.lock().clear();
    crate::usb_intf::__reset_for_test();
    crate::usb_port::__reset_for_test();
}
