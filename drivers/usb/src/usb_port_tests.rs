// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the port devices (`drivers/usb/ports`: drivers/usb/core/
//! port.c) and the interface and endpoint devices with their driver links
//! (`drivers/usb/sysfs`: sysfs.c `intf_attrs`, endpoint.c).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hub::{HubDescriptor, PortWalk};
use crate::usb_port::{self, HubId};
use crate::usb_sysfs::{self, publish_device_at, publish_interfaces, publish_root_hub_at};
use crate::usbdev::{self, Owner, RootHub, UsbDev, UsbDevSpec};
use crate::xhci::PortSpeed;
use crate::{usb_authorization, usb_power, usb_sysfs_ext};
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

/// Bus 7 (USB 2) and bus 8 (USB 3) of controller 6, two ports each.
fn root_hubs() {
    for (busnum, usb3) in [(7, false), (8, true)] {
        publish_root_hub_at(
            PCI,
            "0000:c6:00.4",
            &RootHub {
                controller: CONTROLLER,
                busnum,
                usb3,
                ports: 2,
            },
        );
    }
}

fn descriptor(class: u8, protocol: u8, maxp0: u8) -> [u8; 18] {
    let mut d = [0u8; 18];
    d[0] = 18;
    d[1] = 1;
    d[2..4].copy_from_slice(&0x0210u16.to_le_bytes());
    d[4] = class;
    d[6] = protocol;
    d[7] = maxp0;
    d[8..10].copy_from_slice(&0x05e3u16.to_le_bytes());
    d[10..12].copy_from_slice(&0x0610u16.to_le_bytes());
    d[17] = 1;
    d
}

fn with_total(mut cfg: Vec<u8>) -> Vec<u8> {
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    cfg
}

/// A hub half on root port 1 of `busnum`, in slot `slot`, configured.
fn hub(slot: u8, busnum: u8, speed: PortSpeed) -> Arc<UsbDev> {
    let ss = speed == PortSpeed::Super;
    let mut cfg = alloc::vec![9, 2, 0, 0, 1, 1, 0, 0xe0, 0];
    cfg.extend_from_slice(&[9, 4, 0, 0, 1, 9, 0, 0, 0]);
    cfg.extend_from_slice(&[7, 5, 0x81, 3, 2, 0, if ss { 8 } else { 12 }]);
    if ss {
        cfg.extend_from_slice(&[6, 0x30, 0, 0, 2, 0]);
    }
    let dev = usbdev::__insert_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot,
        busnum,
        devnum: 2,
        root_port: slot,
        route: 0,
        devpath: String::from("1"),
        speed,
        descriptor: descriptor(9, if ss { 3 } else { 1 }, if ss { 9 } else { 64 }),
        configs: alloc::vec![with_total(cfg)],
        config: 1,
    });
    publish_device_at(PCI, &dev);
    let _ = dev.claim(0, Owner::Driver("hub"));
    publish_interfaces(&dev);
    dev
}

fn hub_descriptor(ports: u8) -> HubDescriptor {
    HubDescriptor {
        num_ports: ports,
        characteristics: 0,
        poweron_time_2ms: 50,
        controller_current: 0,
        device_removable: 0,
        wakeup_delay_ns: 0,
    }
}

/// Root hubs publish their hub interface, its endpoint, and one port
/// device per root port with port.c's attributes; the USB 2 and USB 3
/// root ports of one controller peer by number.
fn smoke_usb_ports_root_hub_ports() -> TestResult {
    reset();
    root_hubs();
    let rh = alloc::format!("{PCI}/usb7");
    let intf = alloc::format!("{rh}/7-0:1.0");
    let p1 = alloc::format!("{intf}/usb7-port1");
    let ss1 = alloc::format!("{PCI}/usb8/8-0:1.0/usb8-port1");
    let r = (|| {
        let fields = [
            ("bInterfaceNumber", "00\n"),
            ("bAlternateSetting", " 0\n"),
            ("bNumEndpoints", "01\n"),
            ("bInterfaceClass", "09\n"),
            ("bInterfaceSubClass", "00\n"),
            ("bInterfaceProtocol", "00\n"),
            ("supports_autosuspend", "1\n"),
            ("authorized", "1\n"),
        ];
        for (attr, want) in fields {
            if show(&intf, attr) != want {
                return Err("root hub interface attributes differ from sysfs.c");
            }
        }
        let modalias = show(&intf, "modalias");
        if !modalias.starts_with("usb:v1D6Bp0002d")
            || !modalias.ends_with("dc09dsc00dp01ic09isc00ip00in00\n")
        {
            return Err("root hub interface modalias");
        }
        if show(&rh, "bConfigurationValue") != "1\n" || show(&rh, "bNumInterfaces") != " 1\n" {
            return Err("a configured root hub reads configuration 1");
        }
        if !link(&intf, "driver").is_some_and(|t| t.ends_with("bus/usb/drivers/hub"))
            || link("bus/usb/drivers/hub", "7-0:1.0").is_none()
            || !link(&rh, "driver").is_some_and(|t| t.ends_with("bus/usb/drivers/usb"))
            || link("bus/usb/drivers/usb", "usb7").is_none()
            || link("bus/usb/devices", "7-0:1.0").is_none()
        {
            return Err("hub binds the interface, usb the root hub");
        }
        let ep = alloc::format!("{intf}/ep_81");
        let ep_fields = [
            ("bLength", "07\n"),
            ("bEndpointAddress", "81\n"),
            ("bmAttributes", "03\n"),
            ("bInterval", "0c\n"),
            ("wMaxPacketSize", "0004\n"),
            ("interval", "256ms\n"),
            ("type", "Interrupt\n"),
            ("direction", "in\n"),
            ("uevent", ""),
        ];
        for (attr, want) in ep_fields {
            if show(&ep, attr) != want {
                return Err("status endpoint attributes differ from endpoint.c");
            }
        }
        let ep0 = alloc::format!("{rh}/ep_00");
        if show(&ep0, "wMaxPacketSize") != "0040\n"
            || show(&ep0, "type") != "Control\n"
            || show(&ep0, "direction") != "both\n"
            || show(&ep0, "interval") != "0ms\n"
        {
            return Err("a root hub's ep_00 is a 64-byte control endpoint");
        }
        let port_fields = [
            ("connect_type", "unknown\n"),
            ("location", "0x00000000\n"),
            ("state", "not attached\n"),
            ("over_current_count", "0\n"),
            ("quirks", "00000000\n"),
            ("early_stop", "no\n"),
            ("uevent", ""),
        ];
        for (attr, want) in port_fields {
            if show(&p1, attr) != want {
                return Err("port attributes differ from port.c");
            }
        }
        if lookup(&alloc::format!("{intf}/usb7-port2")).is_none()
            || lookup(&alloc::format!("{intf}/usb7-port3")).is_some()
        {
            return Err("one port device per root hub port");
        }
        if show(&p1, "usb3_lpm_permit") != "<none>" || show(&ss1, "usb3_lpm_permit") != "u1_u2\n" {
            return Err("usb3_lpm_permit is on SuperSpeed ports only, both states permitted");
        }
        if !link(&p1, "peer").is_some_and(|t| t.starts_with("../") && t.ends_with(&ss1))
            || !link(&ss1, "peer").is_some_and(|t| t.ends_with(&p1))
        {
            return Err("root port N of the USB 2 and USB 3 root hubs are peers");
        }
        // disable_show reads the port's power: no controller, -ENODEV.
        let k = lookup(&p1).ok_or("usb7-port1 missing")?;
        if k.attr_show_result("disable") != Err(FsError::NoDevice) {
            return Err("disable without its controller is ENODEV");
        }
        store(&p1, "disable", "1").map_err(|_| "disable=1 refused")?;
        if usb_port::__power_request_for_test(
            HubId::Root {
                controller: CONTROLLER,
                busnum: 7,
            },
            1,
        ) != Some(false)
            || !usb_port::root_port_disabled(CONTROLLER, 7, 1)
        {
            return Err("disable=1 must queue a power-off and hold the port");
        }
        store(&p1, "disable", "0").map_err(|_| "disable=0 refused")?;
        if usb_port::root_port_disabled(CONTROLLER, 7, 1) {
            return Err("disable=0 must release the port");
        }
        if store(&p1, "disable", "2") != Err(FsError::InvalidData) {
            return Err("disable takes a boolean");
        }
        store(&p1, "quirks", "0x3\n").map_err(|_| "quirks refused")?;
        if show(&p1, "quirks") != "00000003\n"
            || store(&p1, "quirks", "zz") != Err(FsError::InvalidData)
        {
            return Err("quirks is kstrtou32(buf, 16) shown as %08x");
        }
        store(&ss1, "usb3_lpm_permit", "u2").map_err(|_| "lpm refused")?;
        if show(&ss1, "usb3_lpm_permit") != "u2\n"
            || store(&ss1, "usb3_lpm_permit", "x") != Err(FsError::InvalidData)
        {
            return Err("usb3_lpm_permit store");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/ports", smoke_usb_ports_root_hub_ports);

/// A device on a root port links to its port and back; the port's state
/// follows it.
fn smoke_usb_ports_device_link() -> TestResult {
    reset();
    root_hubs();
    let p1 = alloc::format!("{PCI}/usb7/7-0:1.0/usb7-port1");
    let mut cfg = alloc::vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50];
    cfg.extend_from_slice(&[9, 4, 0, 0, 0, 0xff, 0, 0, 0]);
    let dev = usbdev::__insert_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot: 2,
        busnum: 7,
        devnum: 3,
        root_port: 1,
        route: 0,
        devpath: String::from("1"),
        speed: PortSpeed::High,
        descriptor: descriptor(0, 0, 64),
        configs: alloc::vec![with_total(cfg)],
        config: 1,
    });
    publish_device_at(PCI, &dev);
    let path = alloc::format!("{PCI}/usb7/7-1");
    let r = (|| {
        if !link(&p1, "device").is_some_and(|t| t.ends_with(&path))
            || !link(&path, "port").is_some_and(|t| t.ends_with(&p1))
        {
            return Err("usb_new_device links the device and its port");
        }
        if show(&p1, "state") != "configured\n" {
            return Err("the port's state is its child's");
        }
        dev.set_config_value(0);
        if show(&p1, "state") != "addressed\n" {
            return Err("an unconfigured child is addressed");
        }
        usb_sysfs::unpublish_device(&dev);
        usbdev::__reset_for_test();
        if link(&p1, "device").is_some() || show(&p1, "state") != "not attached\n" {
            return Err("unplug unlinks the port");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/ports", smoke_usb_ports_device_link);

/// A USB 3 hub's two halves: their ports peer by number through the peered
/// root ports they hang from (`find_and_link_peer` without location
/// data), SuperSpeed ports carry usb3_lpm_permit, and removing one half
/// unlinks its peers.
fn smoke_usb_ports_usb3_hub_peers() -> TestResult {
    reset();
    root_hubs();
    let hs = hub(3, 7, PortSpeed::High);
    let ss = hub(4, 8, PortSpeed::Super);
    usb_port::__publish_hub_ports_for_test(&hs, &hub_descriptor(4));
    usb_port::__publish_hub_ports_for_test(&ss, &hub_descriptor(4));
    let hs3 = alloc::format!("{PCI}/usb7/7-1/7-1:1.0/7-1-port3");
    let ss3 = alloc::format!("{PCI}/usb8/8-1/8-1:1.0/8-1-port3");
    let r = (|| {
        if lookup(&alloc::format!("{PCI}/usb7/7-1/7-1:1.0/7-1-port4")).is_none()
            || lookup(&alloc::format!("{PCI}/usb7/7-1/7-1:1.0/7-1-port5")).is_some()
        {
            return Err("one port device per downstream port");
        }
        if !link(&hs3, "peer").is_some_and(|t| t.ends_with(&ss3))
            || !link(&ss3, "peer").is_some_and(|t| t.ends_with(&hs3))
        {
            return Err("the two halves' port 3 are peers");
        }
        if show(&hs3, "usb3_lpm_permit") != "<none>" || show(&ss3, "usb3_lpm_permit") != "u1_u2\n" {
            return Err("only the SuperSpeed half's ports have usb3_lpm_permit");
        }
        if !link(&alloc::format!("{PCI}/usb7/7-1/7-1:1.0"), "driver")
            .is_some_and(|t| t.ends_with("bus/usb/drivers/hub"))
        {
            return Err("the hub interface links to hub");
        }
        // The USB 2 half goes: its ports and their peer links go too.
        usb_sysfs::unpublish_device(&hs);
        if lookup(&hs3).is_some() || link(&ss3, "peer").is_some() {
            return Err("removing a hub removes its ports and unlinks their peers");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/ports", smoke_usb_ports_usb3_hub_peers);

/// A hub port's `disable` follows the hub's PORT_POWER bit and queues
/// the power change; over-current changes count and notify; early_stop
/// stops enumeration after two failures.
fn smoke_usb_ports_disable_and_walk() -> TestResult {
    reset();
    root_hubs();
    let hs = hub(3, 7, PortSpeed::High);
    usb_port::__publish_hub_ports_for_test(&hs, &hub_descriptor(4));
    let intf = alloc::format!("{PCI}/usb7/7-1/7-1:1.0");
    let port = |n: u8| alloc::format!("{intf}/7-1-port{n}");
    let id = HubId::Hub {
        controller: CONTROLLER,
        slot: 3,
    };
    let r = (|| {
        if show(&port(1), "disable") != "0\n" {
            return Err("a hub port starts powered (hub_power_on)");
        }
        let mut events = UeventReader::new();
        usb_port::__note_hub_walk_for_test(
            CONTROLLER,
            3,
            &PortWalk {
                connected: Vec::new(),
                read: 0b1110,
                powered: 0b0110,
                over_current: 0b0100,
                ..PortWalk::default()
            },
        );
        if show(&port(3), "disable") != "1\n" || show(&port(2), "disable") != "0\n" {
            return Err("disable reports the hub's PORT_POWER bit");
        }
        if show(&port(2), "over_current_count") != "1\n"
            || show(&port(1), "over_current_count") != "0\n"
        {
            return Err("C_PORT_OVER_CURRENT counts on its port");
        }
        let oc: Vec<_> = events
            .drain(16)
            .into_iter()
            .filter(|e| e.devpath.contains("/usb7/"))
            .collect();
        let port2 = alloc::format!("/{}", port(2));
        let want_path = alloc::format!("/{intf}");
        if oc.len() != 1
            || oc[0].action != UeventAction::Change
            || oc[0].devpath != want_path
            || !oc[0]
                .extras
                .iter()
                .any(|(k, v)| k == "OVER_CURRENT_PORT" && *v == port2)
            || !oc[0]
                .extras
                .iter()
                .any(|(k, v)| k == "OVER_CURRENT_COUNT" && v == "1")
        {
            return Err("port_over_current_notify: a change uevent on the hub interface");
        }
        // disable=1: the port is left out of enumeration and powered off
        // once the supervisor gets to it.
        store(&port(2), "disable", "1").map_err(|_| "disable refused")?;
        let mut connected = alloc::vec![1u8, 2];
        usb_port::usable_hub_ports(CONTROLLER, 3, &mut connected);
        if connected != [1] {
            return Err("a disabled port is not enumerated");
        }
        if usb_port::__take_power_requests_for_test(CONTROLLER) != [(id, 2, false)] {
            return Err("disable=1 queues PORT_POWER off");
        }
        // Its device went with the power; the port is then a free port.
        let mut connected = alloc::vec![1u8];
        usb_port::usable_hub_ports(CONTROLLER, 3, &mut connected);
        let mut connected = alloc::vec![1u8, 2];
        usb_port::usable_hub_ports(CONTROLLER, 3, &mut connected);
        if connected != [1, 2] {
            return Err("a disabled port seen empty enumerates its next device");
        }
        store(&port(2), "disable", "0").map_err(|_| "enable refused")?;
        if usb_port::__power_request_for_test(id, 2) != Some(true) {
            return Err("disable=0 queues PORT_POWER on");
        }
        // early_stop: two failed attempts, then the port is ignored.
        store(&port(4), "early_stop", "1").map_err(|_| "early_stop refused")?;
        if show(&port(4), "early_stop") != "yes\n" {
            return Err("early_stop reads yes");
        }
        usb_port::__note_attempt_for_test(id, 4, false);
        if !usb_port::__may_attempt_for_test(id, 4) {
            return Err("one failure leaves a second try");
        }
        usb_port::__note_attempt_for_test(id, 4, false);
        if usb_port::__may_attempt_for_test(id, 4) {
            return Err("early_stop gives up after two failures");
        }
        store(&port(4), "early_stop", "no").map_err(|_| "early_stop=no refused")?;
        if !usb_port::__may_attempt_for_test(id, 4)
            || store(&port(4), "early_stop", "maybe") != Err(FsError::InvalidData)
        {
            return Err("clearing early_stop lets the port enumerate again");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!("drivers/usb/ports", smoke_usb_ports_disable_and_walk);

/// Interface devices carry the current setting's fields, the IAD fields,
/// the `interface` string and one endpoint device per endpoint; driver
/// links follow the claims.
fn smoke_usb_sysfs_interfaces_endpoints_drivers() -> TestResult {
    reset();
    root_hubs();
    let mut cfg = alloc::vec![9, 2, 0, 0, 3, 1, 0, 0x80, 250];
    cfg.extend_from_slice(&[8, 0x0b, 0, 2, 0x0e, 3, 0, 0]);
    cfg.extend_from_slice(&[9, 4, 0, 0, 1, 0x0e, 1, 0, 5]);
    cfg.extend_from_slice(&[7, 5, 0x83, 3, 16, 0, 6]);
    cfg.extend_from_slice(&[9, 4, 1, 0, 0, 0x0e, 2, 0, 0]);
    cfg.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 2, 0, 0]);
    cfg.extend_from_slice(&[7, 5, 0x81, 5, 0x00, 0x14, 1]);
    cfg.extend_from_slice(&[9, 4, 2, 0, 2, 0x08, 6, 0x50, 0]);
    cfg.extend_from_slice(&[7, 5, 0x02, 2, 0, 2, 0]);
    cfg.extend_from_slice(&[7, 5, 0x82, 2, 0, 2, 0]);
    let mut spec = usbdev::__spec_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot: 2,
        busnum: 7,
        devnum: 3,
        root_port: 1,
        route: 0,
        devpath: String::from("1"),
        speed: PortSpeed::High,
        descriptor: descriptor(0xef, 1, 64),
        configs: alloc::vec![with_total(cfg)],
        config: 1,
    });
    spec.strings = alloc::vec![(5, String::from("Camera Control"))];
    let dev = usbdev::__insert_dev_for_test(spec);
    publish_device_at(PCI, &dev);
    publish_interfaces(&dev);
    let path = alloc::format!("{PCI}/usb7/7-1");
    let i0 = alloc::format!("{path}/7-1:1.0");
    let i1 = alloc::format!("{path}/7-1:1.1");
    let i2 = alloc::format!("{path}/7-1:1.2");
    let r = (|| {
        if show(&i0, "iad_bFirstInterface") != "00\n"
            || show(&i0, "iad_bInterfaceCount") != "02\n"
            || show(&i0, "iad_bFunctionClass") != "0e\n"
            || show(&i0, "iad_bFunctionSubClass") != "03\n"
            || show(&i0, "iad_bFunctionProtocol") != "00\n"
            || show(&i2, "iad_bFirstInterface") != "<none>"
        {
            return Err("iad_* only on interfaces an association covers");
        }
        if show(&i0, "interface") != "Camera Control\n" || show(&i2, "interface") != "<none>" {
            return Err("interface is the setting's string, absent without one");
        }
        let ep = alloc::format!("{i0}/ep_83");
        if show(&ep, "wMaxPacketSize") != "0010\n"
            || show(&ep, "interval") != "4ms\n"
            || show(&ep, "bInterval") != "06\n"
        {
            return Err("a high-speed interrupt endpoint's interval is 2^(b-1) uframes");
        }
        let out = alloc::format!("{i2}/ep_02");
        if show(&out, "type") != "Bulk\n"
            || show(&out, "direction") != "out\n"
            || show(&out, "wMaxPacketSize") != "0200\n"
            || show(&out, "interval") != "0ms\n"
        {
            return Err("bulk OUT endpoint attributes");
        }
        if show(&i1, "bAlternateSetting") != " 0\n"
            || show(&i1, "bNumEndpoints") != "00\n"
            || lookup(&alloc::format!("{i1}/ep_81")).is_some()
        {
            return Err("an interface shows setting 0 until it changes");
        }
        dev.set_alt_setting(1, 1);
        let iso = alloc::format!("{i1}/ep_81");
        if show(&i1, "bAlternateSetting") != " 1\n"
            || show(&i1, "bNumEndpoints") != "01\n"
            || show(&iso, "type") != "Isoc\n"
            || show(&iso, "wMaxPacketSize") != "0400\n"
            || show(&iso, "interval") != "125us\n"
        {
            return Err("usb_set_interface: the new setting's fields and endpoints");
        }
        dev.set_alt_setting(1, 0);
        if lookup(&iso).is_some() {
            return Err("back at setting 0 the isochronous endpoint goes");
        }
        let ep0 = alloc::format!("{path}/ep_00");
        if show(&ep0, "wMaxPacketSize") != "0040\n" || show(&ep0, "bLength") != "07\n" {
            return Err("the device's ep_00");
        }
        if !link(&path, "driver").is_some_and(|t| t.ends_with("bus/usb/drivers/usb"))
            || link("bus/usb/drivers/usb", "7-1").is_none()
            || link(&i2, "driver").is_some()
        {
            return Err("the device binds usb; an unclaimed interface has no driver");
        }
        let _ = dev.claim(2, Owner::Driver("usb-storage"));
        if !link(&i2, "driver").is_some_and(|t| t.ends_with("bus/usb/drivers/usb-storage"))
            || link("bus/usb/drivers/usb-storage", "7-1:1.2").is_none()
            || show(&i2, "supports_autosuspend") != "1\n"
        {
            return Err("a claim links the interface and its driver");
        }
        let _ = dev.claim(0, Owner::File(7));
        if !link(&i0, "driver").is_some_and(|t| t.ends_with("bus/usb/drivers/usbfs")) {
            return Err("a usbfs claim binds usbfs");
        }
        dev.release(2, &Owner::Driver("usb-storage"));
        if link(&i2, "driver").is_some() || link("bus/usb/drivers/usb-storage", "7-1:1.2").is_some()
        {
            return Err("a release unlinks the interface");
        }
        Ok(())
    })();
    verdict(r)
}
kernel_test_in!(
    "drivers/usb/sysfs",
    smoke_usb_sysfs_interfaces_endpoints_drivers
);
