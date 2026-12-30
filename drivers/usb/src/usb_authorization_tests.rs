// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for interface and root hub authorization and the bookkeeping of
//! deauthorizing a device in place (`drivers/usb/authorization`:
//! drivers/usb/core/sysfs.c, hub.c, message.c).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::usb_authorization::{self, Job};
use crate::usb_intf;
use crate::usb_sysfs::{self, publish_device_at, publish_interfaces, publish_root_hub_at};
use crate::usbdev::{self, Owner, RootHub, UsbDev, UsbDevSpec};
use crate::xhci::{PortSpeed, Topology};
use crate::{usb_power, usb_sysfs_ext};
use narf_lib::tcb_arena::TcbArc;

const PCI: &str = "devices/pci0000:c6/0000:c6:00.4";
const CONTROLLER: u8 = 6;

fn lookup(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = narf_filesystem::sysfs::sysfs_root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        k = k.get_child(part)?;
    }
    Some(k)
}

fn show(path: &str, attr: &str) -> String {
    lookup(path)
        .and_then(|k| k.attr_show(attr))
        .unwrap_or_else(|| String::from("<none>"))
}

fn store(path: &str, attr: &str, value: &str) -> Result<(), FsError> {
    lookup(path)
        .and_then(|k| k.attr_store(attr, value.as_bytes()))
        .unwrap_or(Err(FsError::NotFound))
}

fn link(path: &str, name: &str) -> Option<String> {
    lookup(path)?.get_symlink(name)
}

fn reset() {
    narf_filesystem::sysfs::__reset_for_test();
    usbdev::__reset_for_test();
    usb_sysfs::__reset_for_test();
    usb_sysfs_ext::__reset_for_test();
    usb_power::__reset_for_test();
    usb_authorization::__reset_for_test();
}

fn verdict(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn root_hub() {
    publish_root_hub_at(
        PCI,
        "0000:c6:00.4",
        &RootHub {
            controller: CONTROLLER,
            busnum: 7,
            usb3: false,
            ports: 2,
        },
    );
}

/// A high-speed two-interface HID device on root port 1 of bus 7, in
/// configuration `config`.
fn device(devnum: u8, config: u8) -> Arc<UsbDev> {
    let mut d = [0u8; 18];
    d[0] = 18;
    d[1] = 1;
    d[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
    d[7] = 64;
    d[8..10].copy_from_slice(&0x1050u16.to_le_bytes());
    d[10..12].copy_from_slice(&0x0407u16.to_le_bytes());
    d[17] = 1;
    let mut cfg = alloc::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
    cfg.extend_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0]);
    cfg.extend_from_slice(&[7, 5, 0x81, 3, 8, 0, 4]);
    cfg.extend_from_slice(&[9, 4, 1, 0, 1, 3, 0, 0, 0]);
    cfg.extend_from_slice(&[7, 5, 0x82, 3, 64, 0, 1]);
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    usbdev::__insert_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot: 2,
        busnum: 7,
        devnum,
        root_port: 1,
        route: 0,
        devpath: String::from("1"),
        speed: PortSpeed::High,
        descriptor: d,
        configs: alloc::vec![cfg],
        config,
    })
}

/// Interfaces start with the bus's `interface_authorized_default`; an
/// unauthorized one is hidden from class binders, authorizing only sets
/// the flag, deauthorizing queues the forced unbind, and
/// `/sys/bus/usb/drivers_probe` queues a probe. The root hub's own
/// interface follows the same rule when the bus is reconfigured.
fn smoke_usb_authorization_interface_default() -> TestResult {
    reset();
    root_hub();
    let rh = alloc::format!("{PCI}/usb7");
    let r = (|| {
        if show(&rh, "interface_authorized_default") != "1\n" || show(&rh, "authorized") != "1\n" {
            return Err("a bus starts with interfaces and its root hub authorized");
        }
        if store(&rh, "interface_authorized_default", "x") != Err(FsError::InvalidData) {
            return Err("interface_authorized_default takes a boolean");
        }
        store(&rh, "interface_authorized_default", "0").map_err(|_| "default=0 refused")?;
        if show(&rh, "interface_authorized_default") != "0\n" {
            return Err("interface_authorized_default reads back");
        }
        // usb_set_configuration creates the interfaces unauthorized.
        let dev = device(3, 0);
        publish_device_at(PCI, &dev);
        dev.set_config_value(1);
        publish_interfaces(&dev);
        let i0 = alloc::format!("{rh}/7-1/7-1:1.0");
        let i1 = alloc::format!("{rh}/7-1/7-1:1.1");
        if show(&i0, "authorized") != "0\n" || show(&i1, "authorized") != "0\n" {
            return Err("new interfaces take interface_authorized_default");
        }
        let view = usb_intf::strip_interfaces(&dev.configs[0], |i| {
            usb_authorization::interface_authorized(&dev, i)
        });
        if view.len() != 9 || view[4] != 0 {
            return Err("binders see no unauthorized interface");
        }
        // usb_authorize_interface: the flag only.
        store(&i1, "authorized", "1").map_err(|_| "authorize refused")?;
        if show(&i1, "authorized") != "1\n"
            || !usb_authorization::__take_jobs_for_test(CONTROLLER).is_empty()
        {
            return Err("authorizing an interface binds nothing by itself");
        }
        let view = usb_intf::strip_interfaces(&dev.configs[0], |i| {
            usb_authorization::interface_authorized(&dev, i)
        });
        if view[4] != 1 || view.len() != 9 + 9 + 7 || view[9 + 2] != 1 {
            return Err("an authorized interface is visible again, with its endpoint");
        }
        let k = (CONTROLLER, 2, dev.generation);
        store(&i1, "authorized", "0").map_err(|_| "deauthorize refused")?;
        if usb_authorization::__take_jobs_for_test(CONTROLLER) != [Job::Unbind(k, 1)] {
            return Err("deauthorizing an interface queues its forced unbind");
        }
        store(&i1, "authorized", "0").map_err(|_| "deauthorize refused")?;
        if !usb_authorization::__take_jobs_for_test(CONTROLLER).is_empty() {
            return Err("deauthorizing twice unbinds once");
        }
        store("bus/usb", "drivers_probe", "7-1:1.1\n").map_err(|_| "drivers_probe refused")?;
        if usb_authorization::__take_jobs_for_test(CONTROLLER) != [Job::Probe(k, 1)] {
            return Err("drivers_probe names an interface to probe");
        }
        store("bus/usb", "drivers_probe", "7-1").map_err(|_| "a device is a known name")?;
        store("bus/usb", "drivers_probe", "usb7").map_err(|_| "a root hub is a known name")?;
        if !usb_authorization::__take_jobs_for_test(CONTROLLER).is_empty() {
            return Err("a device is always bound to usb: nothing to probe");
        }
        if store("bus/usb", "drivers_probe", "9-9") != Err(FsError::NoDevice) {
            return Err("drivers_probe of an unknown device is ENODEV");
        }
        // The root hub reconfigured with the default at 0: its interface
        // stays unbound, so it has no ports, until authorized and probed.
        store(&rh, "authorized", "0").map_err(|_| "root hub authorized=0 refused")?;
        if show(&rh, "authorized") != "0\n"
            || usb_authorization::__root_hub_work_for_test(CONTROLLER) != [(7, false)]
        {
            return Err("deauthorizing a root hub queues its unconfiguration");
        }
        usb_intf::configure_root_hub(7, false);
        usb_authorization::__mark_root_applied_for_test(7, false);
        if lookup(&alloc::format!("{rh}/7-0:1.0")).is_some()
            || !show(&rh, "bConfigurationValue").is_empty()
            || link("bus/usb/devices", "7-0:1.0").is_some()
            || usb_intf::root_hub_active(7)
        {
            return Err("an unconfigured root hub has no interface");
        }
        store(&rh, "authorized", "1").map_err(|_| "root hub authorized=1 refused")?;
        if usb_authorization::__root_hub_work_for_test(CONTROLLER) != [(7, true)] {
            return Err("authorizing a root hub queues its configuration");
        }
        usb_intf::configure_root_hub(7, true);
        usb_authorization::__mark_root_applied_for_test(7, true);
        let rhi = alloc::format!("{rh}/7-0:1.0");
        if show(&rhi, "authorized") != "0\n"
            || lookup(&alloc::format!("{rhi}/usb7-port1")).is_some()
            || link(&rhi, "driver").is_some()
            || usb_intf::root_hub_active(7)
        {
            return Err("an unauthorized root hub interface binds no hub driver");
        }
        store(&rhi, "authorized", "1").map_err(|_| "authorize refused")?;
        store("bus/usb", "drivers_probe", "7-0:1.0").map_err(|_| "probe refused")?;
        if usb_authorization::__take_jobs_for_test(CONTROLLER)
            != [Job::Probe((CONTROLLER, 0, 7), 0)]
        {
            return Err("drivers_probe of the root hub interface");
        }
        if !usb_intf::probe_root_hub(7)
            || lookup(&alloc::format!("{rhi}/usb7-port1")).is_none()
            || !usb_intf::root_hub_active(7)
        {
            return Err("hub_probe on the authorized interface creates the ports");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!(
    "drivers/usb/authorization",
    smoke_usb_authorization_interface_default
);

/// Deauthorizing a device unconfigures it in place: it keeps its
/// directory, device number and links, only its interfaces go, with
/// their remove uevents; authorizing brings back only the interfaces.
/// The hardware half (`attach::unconfigure_in_place`) ends in the
/// `set_config_value(0)` this drives.
fn smoke_usb_authorization_deauthorize_keeps_devnum() -> TestResult {
    reset();
    root_hub();
    let dev = device(5, 1);
    let _ = dev.claim(0, Owner::Driver("usbhid"));
    publish_device_at(PCI, &dev);
    publish_interfaces(&dev);
    let path = alloc::format!("{PCI}/usb7/7-1");
    let port = alloc::format!("{PCI}/usb7/7-0:1.0/usb7-port1");
    let ours = |events: &mut UeventReader| -> Vec<(UeventAction, String)> {
        events
            .drain(32)
            .into_iter()
            .filter(|e| e.devpath.contains("/usb7/"))
            .map(|e| (e.action, String::from(e.devpath)))
            .collect()
    };
    let r = (|| {
        if link("bus/usb/drivers/usbhid", "7-1:1.0").is_none() {
            return Err("the claimed interface links to usbhid");
        }
        store(&path, "authorized", "0").map_err(|_| "authorized=0 refused")?;
        if show(&path, "authorized") != "0\n"
            || usb_authorization::__device_work_for_test(CONTROLLER) != [(1, 0, false)]
        {
            return Err("authorized=0 reads 0 and queues an in-place deauthorization");
        }
        let mut events = UeventReader::new();
        // usb_set_configuration(udev, -1).
        dev.set_config_value(0);
        usb_authorization::__mark_applied_for_test((CONTROLLER, 1, 0), false);
        let gone = ours(&mut events);
        let want_end = |e: &(UeventAction, String), end: &str| {
            e.0 == UeventAction::Remove && e.1.ends_with(end)
        };
        if gone.len() != 2 || !want_end(&gone[0], "/7-1:1.0") || !want_end(&gone[1], "/7-1:1.1") {
            return Err("deauthorizing emits the interfaces' remove uevents and nothing else");
        }
        if lookup(&path).is_none()
            || show(&path, "devnum") != "5\n"
            || !show(&path, "bConfigurationValue").is_empty()
            || link("bus/usb/devices", "7-1").is_none()
            || link("dev/char", "189:772").is_none()
        {
            return Err("the device stays, with its device number and links");
        }
        if lookup(&alloc::format!("{path}/7-1:1.0")).is_some()
            || link("bus/usb/devices", "7-1:1.0").is_some()
            || link("bus/usb/drivers/usbhid", "7-1:1.0").is_some()
            || dev.owner(0).is_some()
        {
            return Err("the interfaces, their links and claims go");
        }
        if show(&port, "state") != "addressed\n" || link(&port, "device").is_none() {
            return Err("the port keeps its device, now addressed");
        }
        // usb_authorize_device: configuration chosen and set again.
        store(&path, "authorized", "1").map_err(|_| "authorized=1 refused")?;
        if usb_authorization::__device_work_for_test(CONTROLLER) != [(1, 0, true)] {
            return Err("authorized=1 queues an in-place authorization");
        }
        dev.set_config_value(1);
        publish_interfaces(&dev);
        usb_authorization::__mark_applied_for_test((CONTROLLER, 1, 0), true);
        let back = ours(&mut events);
        if back.len() != 2
            || back
                .iter()
                .any(|e| e.0 != UeventAction::Add || !e.1.contains("/7-1:1."))
        {
            return Err("authorizing emits only the interfaces' add uevents");
        }
        if show(&path, "devnum") != "5\n" || show(&port, "state") != "configured\n" {
            return Err("the device number survives authorization");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!(
    "drivers/usb/authorization",
    smoke_usb_authorization_deauthorize_keeps_devnum
);

/// Bus 7 with the policy "no new device", after a device was approved at
/// root port 1.
fn approved_then_closed() -> Result<Arc<UsbDev>, &'static str> {
    reset();
    root_hub();
    let dev = device(5, 0);
    if !usb_authorization::admit(7, (CONTROLLER, 1, 0), &dev.descriptor)
        || !usb_authorization::confirm(&dev)
    {
        return Err("an open bus approves a device");
    }
    let rh = alloc::format!("{PCI}/usb7");
    store(&rh, "authorized_default", "0").map_err(|_| "authorized_default=0 refused")?;
    Ok(dev)
}

/// An approval ends with its device: when the port is seen empty, reports a
/// connect change, or the attach failed. Until then a device enumerated
/// again in its place keeps it.
fn an_approval_ends_with_its_device() -> TestResult {
    let loc = (CONTROLLER, 1, 0);
    let ends: [(fn(), &'static str); 4] = [
        (
            || usb_authorization::root_ports_seen(CONTROLLER, &[2]),
            "an empty root port kept an approval",
        ),
        (
            || usb_authorization::root_port_changed(CONTROLLER, 1),
            "a connect change kept an approval",
        ),
        (
            || usb_authorization::attach_failed((CONTROLLER, 1, 0)),
            "a failed attach kept an approval",
        ),
        (
            || usb_authorization::__port_disconnected_for_test(CONTROLLER, 1, 0),
            "an unplug kept an approval",
        ),
    ];
    for (end, why) in ends {
        let dev = match approved_then_closed() {
            Ok(dev) => dev,
            Err(e) => return verdict(Err(e)),
        };
        usb_authorization::root_ports_seen(CONTROLLER, &[1]);
        if !usb_authorization::admit(7, loc, &dev.descriptor) {
            return verdict(Err("a device enumerated again in place lost its approval"));
        }
        end();
        if usb_authorization::admit(7, loc, &dev.descriptor) {
            return verdict(Err(why));
        }
    }
    verdict(Ok(()))
}
kernel_test_in!(
    "drivers/usb/authorization",
    an_approval_ends_with_its_device
);

/// A refusal survives a failed attach, so a retry is refused too.
fn a_refusal_survives_a_failed_attach() -> TestResult {
    reset();
    root_hub();
    let loc = (CONTROLLER, 1, 0);
    let dev = device(5, 0);
    let _ = usb_authorization::admit(7, loc, &dev.descriptor);
    usb_authorization::__request_for_test(loc, false);
    usb_authorization::attach_failed(loc);
    let refused = !usb_authorization::admit(7, loc, &dev.descriptor);
    verdict(if refused {
        Ok(())
    } else {
        Err("a refused device was admitted at the next attempt")
    })
}
kernel_test_in!(
    "drivers/usb/authorization",
    a_refusal_survives_a_failed_attach
);

/// `descriptors_changed`: after a controller reset an approval holds for
/// the device it was given to and for no other.
fn a_controller_reset_keeps_approvals_by_device() -> TestResult {
    let loc = (CONTROLLER, 1, 0);
    // Same device; another product; another serial number.
    for (product, serial, expected) in [
        (0x0407u16, None, true),
        (0x0408, None, false),
        (0x0407, Some("2"), false),
    ] {
        let dev = match approved_then_closed() {
            Ok(dev) => dev,
            Err(e) => return verdict(Err(e)),
        };
        usb_authorization::controller_reset(CONTROLLER);
        // Ports read empty and changed for a while after a reset, and the
        // first attempt at the device may fail.
        usb_authorization::root_ports_seen(CONTROLLER, &[]);
        usb_authorization::root_port_changed(CONTROLLER, 1);
        usb_authorization::attach_failed(loc);
        let configs = dev.configs.clone();
        let mut descriptor = dev.descriptor;
        descriptor[10..12].copy_from_slice(&product.to_le_bytes());
        usbdev::__reset_for_test();
        let mut now = usbdev::__spec_for_test(UsbDevSpec {
            controller: CONTROLLER,
            slot: 3,
            busnum: 7,
            devnum: 6,
            root_port: 1,
            route: 0,
            devpath: String::from("1"),
            speed: PortSpeed::High,
            descriptor,
            configs,
            config: 0,
        });
        now.serial = serial.map(String::from);
        let _ = usb_authorization::admit(7, loc, &descriptor);
        let now = usbdev::__insert_dev_for_test(now);
        if usb_authorization::confirm(&now) != expected
            || usb_authorization::authorized(loc) != expected
        {
            return verdict(Err("wrong answer for a device found after a reset"));
        }
    }
    verdict(Ok(()))
}
kernel_test_in!(
    "drivers/usb/authorization",
    a_controller_reset_keeps_approvals_by_device
);

/// An empty hub port keeps no decision; its neighbours keep theirs, also
/// where the controller's route string has one digit for several ports.
fn hub_port_decisions_end_with_their_devices() -> TestResult {
    reset();
    root_hub();
    let none = [0u8; 18];
    let far = |port| Topology::for_downstream(0, 0, port).route_string;
    for route in [0x1, 0x2, 0x12, far(15), far(16)] {
        let _ = usb_authorization::admit(7, (CONTROLLER, 1, route), &none);
    }
    let rh = alloc::format!("{PCI}/usb7");
    if store(&rh, "authorized_default", "0").is_err() {
        return verdict(Err("authorized_default=0 refused"));
    }
    // A hub on root port 1 with 16 ports; ports 1 and 15 are in use.
    usb_authorization::hub_ports_seen(CONTROLLER, (1, 0, 0), 16, &[1, 15]);
    let ask = |route| usb_authorization::admit(7, (CONTROLLER, 1, route), &none);
    let r = if !ask(0x1) || !ask(far(15)) {
        Err("a port in use lost its decision")
    } else if ask(0x2) || ask(0x12) || ask(far(16)) {
        Err("an empty port, or what was below it, kept a decision")
    } else {
        Ok(())
    };
    verdict(r)
}
kernel_test_in!(
    "drivers/usb/authorization",
    hub_port_decisions_end_with_their_devices
);
