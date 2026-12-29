// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net-sysfs.c (register_queue_kobjects,
// remove_queue_kobjects).
// Linux kernel credits: see LICENSES.md.

//! Test for the uevents of the queues of a network device.

use core::sync::atomic::{AtomicU16, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::sysfs::{self, NetIfaceInfo, NetRxQueueHooks, NetTxQueueHooks};
use crate::uevent::UeventAction::{Add, Change, Remove};
use crate::uevent::{UeventReader, UeventScope};

static RX: AtomicU16 = AtomicU16::new(0);
const NET_NS: u64 = 7;

fn devices() -> Vec<NetIfaceInfo> {
    alloc::vec![NetIfaceInfo {
        key: "queues0".to_string(),
        name: "queues0".to_string(),
        net_ns: NET_NS,
        ifindex: 9,
        ..NetIfaceInfo::default()
    }]
}

/// The hooks of the network stack, for as long as this lives those of the test.
struct Hooks(Option<NetRxQueueHooks>, Option<NetTxQueueHooks>);

impl Hooks {
    fn of_test() -> Self {
        let rx = NetRxQueueHooks {
            count: |_| RX.load(Ordering::Relaxed),
            show: |_, _, _| String::new(),
            store: |_, _, _, _| Ok(()),
            added: |_, _| {},
        };
        let tx = NetTxQueueHooks {
            count: |_| 1,
            show: |_, _, _| String::new(),
            store: |_, _, _, _| Ok(()),
        };
        Self(
            sysfs::NET_RX_QUEUE_HOOKS.lock().replace(rx),
            sysfs::NET_TX_QUEUE_HOOKS.lock().replace(tx),
        )
    }
}

impl Drop for Hooks {
    fn drop(&mut self) {
        *sysfs::NET_RX_QUEUE_HOOKS.lock() = self.0;
        *sysfs::NET_TX_QUEUE_HOOKS.lock() = self.1;
    }
}

/// Linux: `register_queue_kobjects` sends an event for each queue of a new device before
/// `netdev_uevent_add` sends that of the device, a change of the number of queues sends
/// one for each that comes or goes, and `remove_queue_kobjects` one for each before the
/// device goes, the last queue first. They go to the network namespace of the device.
fn smoke_sysfs_net_queue_uevents() -> TestResult {
    let hooks = Hooks::of_test();
    sysfs::__reset_for_test();
    uevent::__reset_for_test();
    sysfs::install_net_snapshot_hook(Vec::new);
    sysfs::populate_net_class();
    sysfs::install_net_snapshot_hook(devices);
    let other = UeventReader::new();
    let mut own = UeventReader::new();
    own.set_scope(UeventScope::Namespace(NET_NS));
    let mut heard = |what: &[(UeventAction, &str)]| {
        let events = own.drain(64);
        let is_it = |event: &uevent::UeventEnv, (action, path): &(UeventAction, &str)| {
            let (dev, subsystem) = match *path {
                "" => ("/devices/virtual/net/queues0".to_string(), "net"),
                queue => (
                    alloc::format!("/devices/virtual/net/queues0/queues/{queue}"),
                    "queues",
                ),
            };
            event.action == *action
                && event.devpath.as_str() == dev.as_str()
                && event.subsystem.as_str() == subsystem
        };
        events.len() == what.len()
            && events
                .iter()
                .zip(what)
                .all(|(event, what)| is_it(event, what))
    };
    let steps: [(u16, &[(UeventAction, &str)]); 3] = [
        (2, &[(Add, "rx-0"), (Add, "rx-1"), (Add, "tx-0"), (Add, "")]),
        (3, &[(Add, "rx-2"), (Change, "")]),
        (1, &[(Remove, "rx-2"), (Remove, "rx-1"), (Change, "")]),
    ];
    let mut verdict = TestResult::Pass;
    for (count, events) in steps {
        RX.store(count, Ordering::Relaxed);
        sysfs::sync_net_iface("queues0", true);
        if !heard(events) {
            verdict = TestResult::Fail("not one event for each queue that comes or goes");
        }
    }
    sysfs::unpublish_net_iface("queues0");
    if !heard(&[(Remove, "rx-0"), (Remove, "tx-0"), (Remove, "")]) {
        verdict = TestResult::Fail("the queues do not go before the device");
    }
    if other.has_pending() {
        verdict = TestResult::Fail("another network namespace hears of the queues");
    }
    sysfs::install_net_snapshot_hook(Vec::new);
    sysfs::__reset_for_test();
    uevent::__reset_for_test();
    drop(hooks);
    verdict
}
kernel_test_in!("filesystem", smoke_sysfs_net_queue_uevents);
