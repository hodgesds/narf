// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net-sysfs.c (net_class_attrs).
// Linux kernel credits: see LICENSES.md.

//! The files of `/sys/class/net/<dev>/` that every network device has. Who may write
//! one, and what that does, the network stack says ([`install_store`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::{
    bonding_attr_hooks, kobject_add_attr, kobject_add_bytes_attr, kobject_add_fallible_attr,
    kobject_add_writable_attr, net_rx_queue_errno, net_snapshot, Kobject, NetDuplex, NetIfaceInfo,
    NET_IFLINK_HOOK, NET_LINK_SYNC_HOOK,
};
use crate::FsError;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "net_attrs_tests.rs"]
mod tests;

/// The hook for writes: the device by its [`NetIfaceInfo::key`], the file and the bytes.
/// The error is a positive errno.
type StoreFn = fn(&str, &str, &[u8]) -> Result<(), i32>;

static STORE: IrqSafeSpinLock<Option<StoreFn>> = IrqSafeSpinLock::new(None);

/// Install what writes to a network device's files do (`netdev_store`). Without it
/// they are EINVAL.
pub fn install_store(store: StoreFn) {
    *STORE.lock() = Some(store);
}

/// `netif_get_link_ksettings` of the device by its [`NetIfaceInfo::key`]: its speed in
/// Mbit/s and its duplex, each `None` where it is unknown. `None` for a device whose
/// driver has no such settings.
pub type LinkSettingsFn = fn(&str) -> Option<(Option<u32>, Option<NetDuplex>)>;

static LINK_SETTINGS: IrqSafeSpinLock<Option<LinkSettingsFn>> = IrqSafeSpinLock::new(None);

/// Install the hook for `speed` and `duplex`. Without it no device has any.
pub fn install_link_settings(settings: LinkSettingsFn) {
    *LINK_SETTINGS.lock() = Some(settings);
}

/// Put `settings` in place of the hook that is there, which it returns.
pub(crate) fn swap_link_settings(settings: Option<LinkSettingsFn>) -> Option<LinkSettingsFn> {
    core::mem::replace(&mut *LINK_SETTINGS.lock(), settings)
}

/// `sysfs_get_link_ksettings`: nothing of a device that is down (`netif_running`).
fn link_settings(dev: &NetIfaceInfo) -> Option<(Option<u32>, Option<NetDuplex>)> {
    let settings = *LINK_SETTINGS.lock();
    settings.filter(|_| dev.link_up)?(&dev.key)
}

/// Put `store` in place of the hook that is there, which it returns.
#[cfg(any(test, feature = "kernel-test"))]
fn swap_store(store: Option<StoreFn>) -> Option<StoreFn> {
    core::mem::replace(&mut *STORE.lock(), store)
}

fn errno(errno: i32) -> FsError {
    match errno {
        // Of a notifier or a driver.
        5 => FsError::Io(narf_block::BlockError::IOError),
        16 => FsError::Busy,
        95 => FsError::OperationNotSupported,
        _ => net_rx_queue_errno(errno),
    }
}

/// `NET_NAME_UNKNOWN`.
const NAME_UNKNOWN: u8 = 0;

const ARPHRD_LOOPBACK: u16 = 772;

/// `NETDEVICE_SHOW_RO` and its like: what `text` says of the device as it is now.
/// EINVAL for one that is gone.
fn read_only(
    kobj: &Kobject,
    key: &str,
    name: &'static str,
    text: impl Fn(&NetIfaceInfo) -> String + Send + Sync + 'static,
) {
    show(kobj, key, name, move |dev| Some(text(dev)));
}

/// [`read_only`] for a file that some devices say EINVAL for.
fn show(
    kobj: &Kobject,
    key: &str,
    name: &'static str,
    text: impl Fn(&NetIfaceInfo) -> Option<String> + Send + Sync + 'static,
) {
    let key = String::from(key);
    kobject_add_fallible_attr(kobj, name, move || {
        let dev = net_snapshot(&key).ok_or(FsError::InvalidData)?;
        text(&dev).ok_or(FsError::InvalidData)
    });
}

/// `NETDEVICE_SHOW_RW` and its like.
fn read_write(
    kobj: &Kobject,
    key: &str,
    name: &'static str,
    text: impl Fn(&NetIfaceInfo) -> Option<String> + Send + Sync + 'static,
) {
    // The store first, and then the text that can fail in place of the one here.
    add_store(kobj, key, name);
    show(kobj, key, name, text);
}

/// The file `name`, which gives what is written to the network stack and shows
/// nothing yet.
fn add_store(kobj: &Kobject, key: &str, name: &'static str) {
    let of = String::from(key);
    kobject_add_writable_attr(kobj, name, String::new, move |data: &[u8]| {
        let store = *STORE.lock();
        store.ok_or(FsError::InvalidData)?(&of, name, data).map_err(errno)
    });
}

fn line(value: impl core::fmt::Display) -> String {
    format!("{value}\n")
}

/// `sysfs_format_mac` of an address with the length `len`.
fn address(bytes: [u8; 6], len: u8) -> String {
    let mut text = String::new();
    for at in 0..usize::from(len) {
        let colon = if at == 0 { "" } else { ":" };
        text.push_str(&format!("{colon}{:02x}", bytes.get(at).unwrap_or(&0)));
    }
    line(text)
}

/// `net_class_attrs` for the device `info` with the directory `kobj`.
pub(super) fn publish(kobj: &TcbArc<Kobject>, info: &NetIfaceInfo) {
    let key = info.key.as_str();
    // udev keys the device on `ifindex` (its database file is `n<ifindex>`), so it
    // must be the number that rtnetlink reports; `type` is the ARPHRD_* that
    // NetworkManager and udev's net_id builtin classify the link by.
    let ifindex = info.ifindex;
    kobject_add_attr(kobj, "ifindex", move || line(ifindex));
    let live = info.key.clone();
    kobject_add_attr(kobj, "iflink", move || {
        let hook = *NET_IFLINK_HOOK.lock();
        let iflink = hook.and_then(|hook| hook(&live));
        line(iflink.unwrap_or(ifindex))
    });
    read_only(kobj, key, "type", |dev| line(dev.arphrd));
    show(kobj, key, "name_assign_type", |dev| {
        (dev.name_assign_type != NAME_UNKNOWN).then(|| line(dev.name_assign_type))
    });
    read_only(kobj, key, "addr_assign_type", |dev| {
        line(dev.addr_assign_type)
    });
    read_only(kobj, key, "addr_len", |dev| line(dev.addr_len));
    read_only(kobj, key, "dev_id", |dev| format!("{:#x}\n", dev.dev_id));
    read_only(kobj, key, "dev_port", |dev| line(dev.dev_port));
    read_only(kobj, key, "link_mode", |dev| line(dev.link_mode));
    read_only(kobj, key, "address", |dev| address(dev.mac, dev.addr_len));
    read_only(kobj, key, "broadcast", |dev| {
        address(dev.broadcast, dev.addr_len)
    });
    read_only(kobj, key, "operstate", |dev| {
        let state = match dev {
            NetIfaceInfo { link_up: false, .. } => "down",
            NetIfaceInfo {
                arphrd: ARPHRD_LOOPBACK,
                ..
            } => "unknown",
            NetIfaceInfo { carrier: true, .. } => "up",
            _ => "down",
        };
        line(state)
    });
    show(kobj, key, "speed", |dev| {
        let (speed, _) = link_settings(dev)?;
        Some(line(speed.map_or(-1, i64::from)))
    });
    show(kobj, key, "duplex", |dev| {
        let (_, duplex) = link_settings(dev)?;
        Some(line(match duplex {
            Some(NetDuplex::Half) => "half",
            Some(NetDuplex::Full) => "full",
            None => "unknown",
        }))
    });
    // These say nothing of a device that is down (`netif_running`).
    show(kobj, key, "dormant", |dev| {
        dev.link_up.then(|| line(u8::from(dev.dormant)))
    });
    show(kobj, key, "testing", |dev| {
        dev.link_up.then(|| line(u8::from(dev.testing)))
    });
    read_only(kobj, key, "carrier_changes", |dev| {
        line(dev.carrier_changes)
    });
    read_only(kobj, key, "carrier_up_count", |dev| {
        line(dev.carrier_up_count)
    });
    read_only(kobj, key, "carrier_down_count", |dev| {
        line(dev.carrier_down_count)
    });

    read_write(kobj, key, "carrier", |dev| {
        if !dev.link_up {
            return None;
        }
        let sync = *NET_LINK_SYNC_HOOK.lock();
        if let Some(sync) = sync {
            sync(&dev.key);
        }
        Some(line(u8::from(dev.carrier)))
    });
    read_write(kobj, key, "mtu", |dev| Some(line(dev.mtu)));
    read_write(kobj, key, "netdev_group", |dev| {
        // `(int)`.
        Some(line(dev.netdev_group as i32))
    });
    // `ifalias_show`: the bytes as they were written.
    add_store(kobj, key, "ifalias");
    let live = info.key.clone();
    kobject_add_bytes_attr(kobj, "ifalias", move || -> Result<Vec<u8>, FsError> {
        let mut alias = net_snapshot(&live).ok_or(FsError::InvalidData)?.ifalias;
        if !alias.is_empty() {
            alias.push(b'\n');
        }
        Ok(alias)
    });
    read_write(kobj, key, "tx_queue_len", |dev| {
        Some(line(dev.tx_queue_len))
    });
    read_write(kobj, key, "gro_flush_timeout", |dev| {
        Some(line(dev.gro_flush_timeout_ns))
    });
    read_write(kobj, key, "napi_defer_hard_irqs", |dev| {
        Some(line(dev.napi_defer_hard_irqs))
    });
    read_write(kobj, key, "proto_down", |dev| {
        Some(line(u8::from(dev.proto_down)))
    });
    read_write(kobj, key, "threaded", |dev| {
        Some(line(u8::from(dev.threaded)))
    });
    let live = info.key.clone();
    read_write(kobj, key, "flags", move |dev| {
        // `dev->flags`, with IFF_PROMISC and IFF_ALLMULTI while anyone has the
        // device receive so. IFF_RUNNING and IFF_LOWER_UP are never stored
        // there: only `netif_get_flags` (rtnetlink, SIOCGIFFLAGS) adds them.
        let bond = bonding_attr_hooks().map_or(0, |hooks| (hooks.flags)(&live));
        Some(format!("{:#x}\n", dev.flags | bond))
    });
}
