// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/dev.c (register_netdevice, register_netdev).
// Linux kernel credits: see LICENSES.md.

//! The registration of a driver's device as one event.
//!
//! In Linux a driver sets up its `struct net_device` first and registers it then, so
//! that the device has its features, its MTU and its queues when `register_netdevice`
//! tells of it. Here a driver registers a name and sets up what is behind it by further
//! calls. While a [`DriverSetup`] is held, nobody is told of the devices that its owner
//! registers: the one uevent and the one `RTM_NEWLINK` of each go out when it is
//! dropped. The bus holds one while a driver probes a device.

use super::*;
use crate::rtnl::current_owner;
use narf_lib::tcb_arena::TcbString;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "iface_driver_setup_tests.rs"]
mod tests;

/// The devices of one owner that nobody is told of yet.
#[derive(Debug)]
struct Pending {
    owner: u64,
    /// How many [`DriverSetup`]s the owner has.
    depth: u32,
    devices: TcbVec<PendingDevice>,
}

#[derive(Debug)]
struct PendingDevice {
    name: TcbString,
    /// It was not registered before, as one that a driver takes over again is.
    is_new: bool,
}

static PENDING: IrqSafeSpinLock<TcbVec<Pending>> = IrqSafeSpinLock::new(TcbVec::new());

/// A driver sets up the devices that it registers: the calling task, or in a context
/// outside any task the CPU. Drop it once they are as they should be, with no lock held.
#[must_use = "the devices are told of when it is dropped"]
#[derive(Debug)]
pub struct DriverSetup {
    owner: u64,
}

impl DriverSetup {
    pub fn begin() -> Self {
        let owner = current_owner();
        let mut pending = PENDING.lock();
        match pending.iter_mut().find(|own| own.owner == owner) {
            Some(own) => own.depth += 1,
            None => pending.push(Pending {
                owner,
                depth: 1,
                devices: TcbVec::new(),
            }),
        }
        Self { owner }
    }
}

impl Drop for DriverSetup {
    fn drop(&mut self) {
        let done = {
            let mut pending = PENDING.lock();
            let Some(at) = pending.iter().position(|own| own.owner == self.owner) else {
                return;
            };
            pending[at].depth -= 1;
            (pending[at].depth == 0).then(|| pending.remove(at))
        };
        for device in done.iter().flat_map(|own| own.devices.iter()) {
            tell(&device.name, device.is_new);
        }
    }
}

/// The end of `register_netdevice` for the device `name`: `netdev_register_kobject`'s
/// uevent, and the link message.
fn tell(name: &str, is_new: bool) {
    use crate::netlink_route::{rtmsg_ifinfo, rtmsg_ifinfo_change, RTM_NEWLINK};
    flags::told(name);
    net_sysfs_notify(NetSysfsEvent::Added(name));
    let Some(net_ns_id) = net_ns_of(name) else {
        return;
    };
    if is_new {
        rtmsg_ifinfo(net_ns_id, name, RTM_NEWLINK);
    } else {
        rtmsg_ifinfo_change(net_ns_id, name, 0);
    }
}

/// The device `name` is registered: whether its driver is still at it, so that others
/// hear of it later.
pub(super) fn holds_back(name: &str, is_new: bool) {
    let owner = current_owner();
    let held = {
        let mut pending = PENDING.lock();
        let own = pending.iter_mut().find(|own| own.owner == owner);
        own.is_some_and(|own| {
            if !own.devices.iter().any(|device| &*device.name == name) {
                own.devices.push(PendingDevice {
                    name: TcbString::copy_from_str(name),
                    is_new,
                });
            }
            true
        })
    };
    if held {
        flags::hush(name);
    }
}

/// Whether sysfs is not to have the device `name` yet.
pub(super) fn is_pending(name: &str) -> bool {
    let pending = PENDING.lock();
    let mut devices = pending.iter().flat_map(|own| own.devices.iter());
    devices.any(|device| &*device.name == name)
}

/// The device `name` is gone before it was told of.
pub(super) fn forget(name: &str) {
    for own in PENDING.lock().iter_mut() {
        own.devices.retain(|device| &*device.name != name);
    }
}
