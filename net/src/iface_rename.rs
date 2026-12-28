// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `dev_change_name` (`net/core/dev.c`): another name for a device that is
//! registered. The device's key ([`super::NetIfaceEntry::name`]) stays, so
//! nothing in the kernel has to follow; programs see the new name at once, in
//! every place that they see one.

use super::{lookup_in, names, net_sysfs_notify, sysfs_key, NetSysfsEvent};
use crate::netdev_notifier as nn;
use crate::netdev_printk::{netdev_printk_in, Level};

const ENODEV: i32 = 19;

/// `NET_NAME_USER`: the name was given by user space.
pub(crate) const NET_NAME_USER: u8 = 3;
/// `NET_NAME_RENAMED`: user space renamed the device.
pub(super) const NET_NAME_RENAMED: u8 = 4;

/// `dev_change_name(dev, newname)`: the device `key` of network namespace
/// `net_ns_id` gets the name `want`, or the one that its `%d` template gives.
/// -EINVAL for a name that no device may have, -EEXIST for one that another
/// device of the namespace has, -ENFILE for a template without a free name that
/// fits. A device may be up (`IFF_LIVE_RENAME_OK` is no more). The errno of a
/// `NETDEV_CHANGENAME` notifier gives the device its old name back.
#[inline(never)]
pub fn dev_change_name(net_ns_id: u64, key: &str, want: &str) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let dev = lookup_in(net_ns_id, key).ok_or(ENODEV)?;
    if *dev.ifname == *want {
        return Ok(());
    }
    // The old name is nobody else's until the notifiers have agreed.
    let _old = names::rename(net_ns_id, key, want)?;
    let up = if dev.link_up { " (while UP)" } else { "" };
    netdev_printk_in(
        net_ns_id,
        Level::Info,
        key,
        format_args!("renamed from {}{}", dev.ifname, up),
    );
    let renamed = announce(net_ns_id, key);
    if renamed.is_err() {
        names::write(net_ns_id, key, &dev.ifname, dev.name_assign_type)?;
        if let Err(errno) = announce(net_ns_id, key) {
            netdev_printk_in(
                net_ns_id,
                Level::Err,
                key,
                format_args!("name change rollback failed: {}", -errno),
            );
        }
    }
    renamed
}

/// `device_rename` (the uevent `move`), then `NETDEV_CHANGENAME`, for which
/// `rtnetlink_event` sends an `RTM_NEWLINK`.
fn announce(net_ns_id: u64, key: &str) -> Result<(), i32> {
    net_sysfs_notify(NetSysfsEvent::Updated(&sysfs_key(net_ns_id, key)));
    let dev = lookup_in(net_ns_id, key).ok_or(ENODEV)?;
    crate::netdev_adj::sysfs_resync(&dev);
    crate::bridge::sysfs_renamed(key);
    crate::netlink_route::rtnetlink_event(nn::NETDEV_CHANGENAME, &dev);
    let ret = nn::call_netdevice_notifiers(nn::NETDEV_CHANGENAME, &dev);
    match nn::notifier_to_errno(ret) {
        0 => Ok(()),
        errno => Err(-errno),
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::iface;
    use alloc::string::String;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::SharedRegistryLock;

    /// A namespace of these tests alone.
    const NET: u64 = 0x7265_6e6d;
    const DEV: &str = "renamedev0";
    const OTHER: &str = "renamedev1";
    const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x72, 0x6e];
    const EEXIST: i32 = 17;
    const EINVAL: i32 = 22;

    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    /// The names that `NETDEV_CHANGENAME` told of, for the devices here.
    static TOLD: SharedRegistryLock<Vec<String>> = SharedRegistryLock::new(Vec::new());

    /// Refuses the name `renameveto`.
    fn watch(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
        if event != nn::NETDEV_CHANGENAME || info.dev.mac != MAC {
            return nn::NOTIFY_DONE;
        }
        TOLD.lock().push(String::from(&*info.dev.ifname));
        if *info.dev.ifname == *"renameveto" {
            nn::notifier_from_errno(-16)
        } else {
            nn::NOTIFY_OK
        }
    }
    static WATCH: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: watch,
        priority: 0,
    };

    /// `dev_change_name`: the device stays the same one under another name, which
    /// no other device of its namespace has; a notifier can refuse the name.
    fn smoke_device_gets_another_name() -> TestResult {
        let named = |name| iface::dev_get_by_name(0, name).map(|dev| dev.name);
        TOLD.lock().clear();
        let registered = nn::register_netdevice_notifier(&WATCH);
        iface::register_loopback_iface();
        iface::register(DEV, MAC, discard);
        iface::register(OTHER, MAC, discard);
        iface::set_link_state(DEV, true);
        let result = (|| -> Result<(), &'static str> {
            registered.map_err(|_| "no notifier")?;
            let before = iface::lookup(DEV).ok_or("no device")?;
            if dev_change_name(0, DEV, DEV) != Ok(()) || !TOLD.lock().is_empty() {
                return Err("the name that a device has is a change");
            }
            for (name, errno) in [
                (OTHER, EEXIST),
                ("lo", EEXIST),
                ("", EINVAL),
                ("a/b", EINVAL),
                ("a%db%d", EINVAL),
                ("all", EINVAL),
                ("sixteen-bytes-xx", EINVAL),
            ] {
                if dev_change_name(0, DEV, name) != Err(errno) {
                    return Err("a name that a device cannot get was not refused");
                }
            }
            if dev_change_name(0, "renamenone0", "renamed0") != Err(ENODEV)
                || dev_change_name(NET, DEV, "renamed0") != Err(ENODEV)
            {
                return Err("a device that the namespace has not was found");
            }
            // The device is up all the time.
            dev_change_name(0, DEV, "renamed%d").map_err(|_| "a template refused")?;
            let after = iface::lookup(DEV).ok_or("the kernel lost the device")?;
            if *after.ifname != *"renamed0"
                || after.stats.name != "renamed0"
                || after.ifindex != before.ifindex
                || after.name_assign_type != NET_NAME_RENAMED
                || !after.link_up
            {
                return Err("the renamed device is not the same one");
            }
            if named(DEV).is_some() || named("renamed0").as_deref() != Some(DEV) {
                return Err("the device is not found by its new name alone");
            }
            // The old name is free, and what has it now is another device.
            dev_change_name(0, OTHER, DEV).map_err(|_| "the old name is not free")?;
            if named(DEV).as_deref() != Some(OTHER) || named("renamed0").as_deref() != Some(DEV) {
                return Err("two devices are mixed up after a swap of names");
            }
            TOLD.lock().clear();
            if dev_change_name(0, DEV, "renameveto") != Err(16) {
                return Err("a notifier's errno is not the caller's");
            }
            let now = iface::lookup(DEV).ok_or("the kernel lost the device")?;
            let told = core::mem::take(&mut *TOLD.lock());
            if *now.ifname != *"renamed0"
                || now.name_assign_type != NET_NAME_RENAMED
                || told != ["renameveto", "renamed0"]
            {
                return Err("a refused name was not taken back");
            }
            if named("renameveto").is_some() {
                return Err("a refused name is not free");
            }
            Ok(())
        })();
        let _ = nn::unregister_netdevice_notifier(&WATCH);
        iface::unregister(DEV);
        iface::unregister(OTHER);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/iface", smoke_device_gets_another_name);

    /// A namespace's own `lo` can be renamed like any other device, and the `lo`
    /// of another namespace is not touched. Names of other namespaces are free.
    fn smoke_names_change_within_their_namespace() -> TestResult {
        crate::create_network_namespace(NET);
        iface::register_loopback_iface();
        iface::register(DEV, MAC, discard);
        let index = |net, name| iface::dev_get_by_name(net, name).map(|dev| dev.ifindex);
        let result = (|| -> Result<(), &'static str> {
            let host = index(0, "lo");
            dev_change_name(NET, "lo", DEV).map_err(|_| "a name free there refused")?;
            if index(NET, DEV) != Some(iface::LOOPBACK_IFINDEX) || index(NET, "lo").is_some() {
                return Err("the namespace's lo is not found by its new name");
            }
            if index(0, "lo") != host || index(0, DEV) == Some(iface::LOOPBACK_IFINDEX) {
                return Err("a rename changed another namespace");
            }
            iface::dev_change_net_namespace(DEV, NET)
                .map_or(Ok(()), |()| Err("a move to a name that lo has"))?;
            dev_change_name(NET, "lo", "lo").map_err(|_| "lo did not get its name back")?;
            if index(NET, "lo") != Some(iface::LOOPBACK_IFINDEX) {
                return Err("the namespace has no lo");
            }
            Ok(())
        })();
        iface::unregister(DEV);
        crate::release_network_namespace(NET);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/iface", smoke_names_change_within_their_namespace);
}
