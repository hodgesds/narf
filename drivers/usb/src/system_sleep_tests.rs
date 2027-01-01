// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The order in which hub ports suspend for a wakeup, and the place of the bus
//! among the drivers. No hardware is used.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Hub 2 sits on port 3 of hub 1, which is on a root port. Keyboard 5 is on
/// port 4 of hub 2 and keyboard 6 on port 1 of hub 1. Mouse 7 is not asked
/// for. A port may only suspend once nothing behind it needs the bus.
fn smoke_usb_wake_ports_suspend_from_the_device_up() -> TestResult {
    let port_of = |slot: u8| match slot {
        2 => Some((1, 3)),
        5 => Some((2, 4)),
        6 => Some((1, 1)),
        7 => Some((2, 2)),
        _ => None,
    };
    if ports_above(&[6, 5], port_of) != [(2, 4), (1, 3), (1, 1)] {
        return TestResult::Fail("a hub port suspended before the ports behind it");
    }
    if ports_above(&[5, 5], port_of) != [(2, 4), (1, 3)] {
        return TestResult::Fail("a port shared by two devices was listed twice");
    }
    if !ports_above(&[1], port_of).is_empty() {
        return TestResult::Fail("a device on a root port has no hub port to suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/system-sleep",
    smoke_usb_wake_ports_suspend_from_the_device_up
);

/// The hooks prepare in reverse order of registration. The drivers of USB
/// devices register theirs from Subsys on, so the bus must have done it by then:
/// a driver that prepared after it could not reach its device any more.
fn smoke_usb_bus_sleeps_after_its_drivers() -> TestResult {
    use narf_init::{registered_names, Stage};
    let earlier = [Stage::Early, Stage::Core, Stage::PostCore, Stage::Arch];
    if !earlier
        .into_iter()
        .any(|stage| registered_names(stage).contains(&"usb-bus-pm"))
    {
        return TestResult::Fail("the USB bus registers among or after its drivers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/system-sleep",
    smoke_usb_bus_sleeps_after_its_drivers
);

/// What a bus armed stays with its controller until the bus wakes, and says
/// which root ports keep their link over a power-off. No controller has these
/// numbers.
fn smoke_usb_armed_devices_stay_with_their_bus() -> TestResult {
    let armed = |root_ports: &[u8]| Armed {
        devices: root_ports
            .iter()
            .map(|&root_port| Sleeper {
                slot: 1,
                hub_port: None,
                root_port,
                super_speed: false,
                remote_wakeup: true,
            })
            .collect(),
        ..Armed::default()
    };
    keep_armed(0xFD, armed(&[2, 5]));
    keep_armed(0xFE, armed(&[7]));
    let ports = (armed_root_ports(0xFD), armed_root_ports(0xFE));
    let taken = (take_armed(0xFD), take_armed(0xFE));
    if ports.0 != [2, 5] || ports.1 != [7] {
        return TestResult::Fail("the wrong ports wake the system");
    }
    if taken.0.devices.len() != 2 || taken.1.devices.len() != 1 {
        return TestResult::Fail("a bus got what another one armed");
    }
    if !armed_root_ports(0xFD).is_empty() || !take_armed(0xFE).devices.is_empty() {
        return TestResult::Fail("a bus that is awake still has armed devices");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/system-sleep",
    smoke_usb_armed_devices_stay_with_their_bus
);
