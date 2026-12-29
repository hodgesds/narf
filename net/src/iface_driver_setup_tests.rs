// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Test for what is told of a device that a driver registers.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::netlink_route::link_event_tests::heard;
use crate::netlink_route::{find_attr, IFLA_MTU, RTM_NEWLINK};

const DEV: &str = "drvsetup0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x44, 0x53];

/// The events that sysfs gets of the device.
static SYSFS: IrqSafeSpinLock<Vec<&'static str>> = IrqSafeSpinLock::new(Vec::new());

fn record(event: NetSysfsEvent<'_>) {
    let what = match event {
        NetSysfsEvent::Added(DEV) => "added",
        NetSysfsEvent::Updated(DEV) => "updated",
        NetSysfsEvent::Removed(DEV) => "removed",
        _ => return,
    };
    SYSFS.lock().push(what);
}

fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// What a driver does in its probe.
fn probe() {
    let _probe = DriverSetup::begin();
    {
        // A helper of the driver with one of its own.
        let _setup = DriverSetup::begin();
        register(DEV, MAC, discard);
    }
    set_driver_info(DEV, "testnic", None, String::from("0000:7e:00.0"));
    set_hw_features(DEV, 1 << 39, 1 << 39);
    set_mtu(DEV, 1400);
    netdev_state_change(DEV);
}

/// Linux: a driver calls `register_netdev` when its device is set up, so there is one
/// uevent and one RTM_NEWLINK, which has all of it. Afterwards each change is told of.
fn smoke_driver_setup_is_one_message() -> TestResult {
    let hook = swap_net_sysfs_hook(record as NetSysfsFn as usize);
    SYSFS.lock().clear();
    let ((), messages) = heard(DEV, probe);
    let events = core::mem::take(&mut *SYSFS.lock());
    let ((), later) = heard(DEV, || {
        set_mtu(DEV, 1300);
    });
    unregister(DEV);
    SYSFS.lock().clear();
    // A driver that gives up: nobody hears of the device.
    let ((), given_up) = heard(DEV, || {
        let _probe = DriverSetup::begin();
        register(DEV, MAC, discard);
        unregister(DEV);
    });
    let gone = core::mem::take(&mut *SYSFS.lock());
    swap_net_sysfs_hook(hook);
    let [message] = messages.as_slice() else {
        return TestResult::Fail("not one RTM_NEWLINK for the device of a driver");
    };
    if message[4..6] != RTM_NEWLINK.to_ne_bytes()
        || message[28..32] != u32::MAX.to_ne_bytes()
        || find_attr(message, 16, IFLA_MTU) != Some(&1400u32.to_ne_bytes()[..])
    {
        return TestResult::Fail("the message is not that of a new device that is set up");
    }
    if events != ["added"] {
        return TestResult::Fail("not one event for sysfs, when the device is set up");
    }
    if later.len() != 1 {
        return TestResult::Fail("a change after the registration is not told of");
    }
    if !given_up.is_empty() || gone.contains(&"added") {
        return TestResult::Fail("a device that its driver gave up was told of");
    }
    TestResult::Pass
}
kernel_test_in!("net/iface", smoke_driver_setup_is_one_message);
