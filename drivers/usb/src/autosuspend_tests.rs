// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When a hub may sleep, with devices that are only in the registries. No
//! hardware is used, and nothing waits.
use super::*;
use crate::hub::{HubDescriptor, HubStatusEndpoint};
use crate::usbdev::{Owner, UsbDevSpec};
use crate::xhci::{EndpointConfig, EndpointKind, PortSpeed};
use alloc::string::String;
use alloc::sync::Arc;
use narf_kernel_test::{kernel_test_in, TestResult};

/// No controller has this number.
const CONTROLLER: u8 = 6;
const HUB: u8 = 1;
const CHILD: Place = Place::Hub(HUB, 2);
const ROOT_PORT: u8 = 3;
/// `bmAttributes`: bus powered, with remote wakeup.
const WAKES: u8 = 0xa0;

fn reset() {
    HUBS.of(CONTROLLER).lock().clear();
    usbdev::__reset_for_test();
    usb_power::__reset_for_test();
}

/// A hub on the root port `root_port`, or a device on port 2 of [`HUB`].
fn device(slot: u8, root_port: u8, hub: bool, ids: (u16, u16), attributes: u8) -> Arc<UsbDev> {
    let mut descriptor = [18u8, 1, 0, 2, 0, 0, 0, 64, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
    descriptor[8..10].copy_from_slice(&ids.0.to_le_bytes());
    descriptor[10..12].copy_from_slice(&ids.1.to_le_bytes());
    let mut config = alloc::vec![9u8, 2, 9, 0, 0, 1, 0, attributes, 50];
    if hub {
        descriptor[4] = 9;
        config[2] = 25;
        config[4] = 1;
        config.extend([9, 4, 0, 0, 1, 9, 0, 0, 0]);
        config.extend([7, 5, 0x81, 3, 1, 0, 12]);
    }
    let mut dev = usbdev::__spec_for_test(UsbDevSpec {
        controller: CONTROLLER,
        slot,
        busnum: 7,
        devnum: slot,
        root_port,
        route: if hub { 0 } else { 2 },
        devpath: String::from(if hub { "3" } else { "3.2" }),
        speed: PortSpeed::High,
        descriptor,
        configs: alloc::vec![config],
        config: 1,
    });
    dev.parent_slot = (!hub).then_some(HUB);
    let dev = usbdev::__insert_dev_for_test(dev);
    usb_power::track(&dev);
    if hub {
        let _ = dev.claim(0, Owner::Driver("hub"));
    }
    dev
}

/// [`HUB`] with a device on port 2.
fn binding(reports: bool) -> HubBinding {
    let endpoint = EndpointConfig {
        ep_addr: 0x81,
        max_packet: 1,
        kind: EndpointKind::InterruptIn,
        interval: 12,
        companion: None,
    };
    HubBinding {
        hub: UsbHub {
            slot_id: HUB,
            iface_num: 0,
            descriptor: HubDescriptor {
                num_ports: 4,
                characteristics: 0,
                poweron_time_2ms: 50,
                device_removable: 0,
                controller_current: 0,
                wakeup_delay_ns: 0,
            },
            speed: PortSpeed::High,
            device_protocol: 1,
            interface_alt: 0,
            interface_protocol: 0,
            status: reports.then_some(HubStatusEndpoint {
                endpoint,
                dci: 3,
                len: 1,
            }),
        },
        route_string: 0,
        tier: 0,
        root_hub_port: ROOT_PORT,
        bound_downstream: bit(2),
        suspended_downstream: 0,
        last_activity_tick: [0; 64],
        walk_pending: false,
    }
}

/// The root ports that the idle pass would suspend now.
fn ready() -> Vec<u8> {
    usb_power::root_suspend_candidates(CONTROLLER)
}

fn sleeps_after_its_devices() -> Result<(), &'static str> {
    let hub = device(HUB, ROOT_PORT, true, (0x1111, 0x2222), WAKES);
    let _child = device(2, ROOT_PORT, false, (0x1111, 0x3333), WAKES);
    HUBS.of(CONTROLLER).lock().push(binding(true));
    if usb_power::place_of(CONTROLLER, 2) != Some(CHILD)
        || usb_power::place_of(CONTROLLER, HUB) != Some(Place::Root(ROOT_PORT))
    {
        return Err("a device is on the wrong port");
    }
    if !ready().is_empty() || usb_power::next_root_suspend_ns(CONTROLLER).is_some() {
        return Err("a hub may sleep before the device behind it");
    }
    note(CONTROLLER, CHILD, true, 0);
    // At once, and able to wake the host.
    if ready() != [ROOT_PORT] || usb_power::wakeup_if_idle(&hub) != Some(true) {
        return Err("a hub does not follow the device behind it");
    }
    attach::set_walk_pending(CONTROLLER, HUB, true);
    if !ready().is_empty() {
        return Err("a hub may sleep before the supervisor has looked at it");
    }
    attach::set_walk_pending(CONTROLLER, HUB, false);
    let turn = Turn::try_take(CONTROLLER, CHILD);
    if turn.is_none() || Turn::try_take(CONTROLLER, CHILD).is_some() {
        return Err("two tasks change one port");
    }
    if !ready().is_empty() {
        return Err("a hub may sleep while the device behind it wakes up");
    }
    drop(turn);
    if ready() != [ROOT_PORT] {
        return Err("a turn does not end");
    }
    let later = monotonic_ns() + 3_600 * 1_000_000_000;
    mark_busy(CONTROLLER, Place::Root(ROOT_PORT), later);
    if !ready().is_empty() || usb_power::next_root_suspend_ns(CONTROLLER) != Some(later) {
        return Err("a hub that shall stay awake for a while does not");
    }
    note(CONTROLLER, Place::Root(ROOT_PORT), true, 0);
    if usb_power::sleeping_root_ports(CONTROLLER) != [ROOT_PORT]
        || !is_down(CONTROLLER, Place::Root(ROOT_PORT))
        || !ready().is_empty()
    {
        return Err("a hub that sleeps is not known to");
    }
    Ok(())
}

/// A hub follows the devices behind it at once, and not before them. It stays
/// awake while a port of it changes or has yet to be looked at.
fn smoke_usb_autosuspend_hub() -> TestResult {
    reset();
    let result = sleeps_after_its_devices();
    reset();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/usb/autosuspend", smoke_usb_autosuspend_hub);

/// The hubs that stay awake: one that cannot wake the host, one that does not
/// report changes, and those of `hub_id_table`.
fn smoke_usb_autosuspend_hub_stays_awake() -> TestResult {
    let sleeps = |ids, attributes, reports| {
        reset();
        let _hub = device(HUB, ROOT_PORT, true, ids, attributes);
        let mut hub = binding(reports);
        hub.bound_downstream = 0;
        HUBS.of(CONTROLLER).lock().push(hub);
        ready() == [ROOT_PORT]
    };
    let plain = (0x1111, 0x2222);
    let right = sleeps(plain, WAKES, true)
        && !sleeps(plain, 0x80, true)
        && !sleeps(plain, WAKES, false)
        && STAYS_AWAKE.iter().all(|&ids| !sleeps(ids, WAKES, true));
    reset();
    if right {
        TestResult::Pass
    } else {
        TestResult::Fail("other hubs than in Linux may sleep")
    }
}
kernel_test_in!(
    "drivers/usb/autosuspend",
    smoke_usb_autosuspend_hub_stays_awake
);

/// The idle time of a device on a hub may start in the future.
fn smoke_usb_autosuspend_idle_time() -> TestResult {
    if attach::port_idle_expired(1_000, 999, 0)
        || !attach::port_idle_expired(1_000, 1_000, 0)
        || attach::port_idle_expired(1_000, 1_499, 500)
        || !attach::port_idle_expired(1_000, 1_500, 500)
        || attach::port_idle_expired(u64::MAX, u64::MAX, 0)
    {
        return TestResult::Fail("a port is idle too early or too late");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/autosuspend", smoke_usb_autosuspend_idle_time);
