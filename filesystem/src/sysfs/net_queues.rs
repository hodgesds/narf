// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net-sysfs.c (rx_queue_add_kobject,
// netdev_queue_add_kobject, net_rx_queue_update_kobjects,
// netdev_queue_update_kobjects), lib/kobject_uevent.c, lib/kobject.c.
// Linux kernel credits: see LICENSES.md.

//! The uevents of the directories `queues/rx-<n>` and `queues/tx-<n>` of a network
//! device: one when a queue comes and one when it goes, with the subsystem `queues`.
//! They have no `uevent` file, so no program can ask for one.

use alloc::string::{String, ToString};
use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::Kobject;
use crate::uevent::{self, UeventAction};

#[cfg(any(test, feature = "kernel-test"))]
#[path = "net_queues_tests.rs"]
mod tests;

/// `kobject_uevent(queue, action)`: the listeners of the network namespace of the
/// device `dev` hear of its queue (`rx_queue_namespace`, `netdev_queue_namespace`).
pub(super) fn uevent(dev: &Kobject, queue: &Kobject, action: UeventAction) {
    let path = queue.path();
    let devpath = path.strip_prefix("/sys").unwrap_or(&path).to_string();
    uevent::emit_if_read(
        dev.net_ns.unwrap_or(0),
        action,
        devpath,
        String::from("queues"),
    );
}

/// The queues of `dev` with the `prefix` whose number is at least `from`, the last one
/// first.
fn queues_from(dev: &Kobject, prefix: &str, from: u16) -> Vec<TcbArc<Kobject>> {
    let Some(queues) = dev.get_child("queues") else {
        return Vec::new();
    };
    let number = |name: &str| name.strip_prefix(prefix)?.parse::<u16>().ok();
    let names = queues.child_names().into_iter();
    let mut numbers: Vec<u16> = names
        .filter_map(|name| number(&name))
        .filter(|n| *n >= from)
        .collect();
    numbers.sort_unstable_by(|a, b| b.cmp(a));
    let queue = |n| queues.get_child(&alloc::format!("{prefix}{n}"));
    numbers.into_iter().filter_map(queue).collect()
}

/// The second loop of `net_rx_queue_update_kobjects` and `netdev_queue_update_kobjects`:
/// the directories from number `from` on go.
pub(super) fn remove_from(dev: &Kobject, prefix: &str, from: u16, emit: bool) {
    for queue in queues_from(dev, prefix, from) {
        if emit {
            uevent(dev, &queue, UeventAction::Remove);
        }
        if let Some(queues) = dev.get_child("queues") {
            queues.remove_child(queue.name.as_str());
        }
    }
}

/// `remove_queue_kobjects`: tell that the queues of `dev` go, before `dev` itself does
/// and takes them along.
pub(super) fn remove(dev: &Kobject) {
    for prefix in ["rx-", "tx-"] {
        for queue in queues_from(dev, prefix, 0) {
            uevent(dev, &queue, UeventAction::Remove);
        }
    }
}
