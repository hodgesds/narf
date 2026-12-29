// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net-sysfs.c, net/core/dev.c (netif_set_alias,
// netif_change_carrier, netif_change_proto_down, netif_set_threaded).
// Linux kernel credits: see LICENSES.md.

//! The attributes of a device that programs write in `/sys/class/net/<dev>/`, and
//! what `RTM_SETLINK` has of them.

use super::*;
use crate::iface::flags::LinkFlags;
use crate::netlink_route::link_ops;
use crate::rtnl::rtnl_lock;
use crate::stack::AdminError;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "iface_attrs_tests.rs"]
mod tests;

const EPERM: i32 = 1;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;

/// `IFALIASZ`, with the NUL.
const IFALIASZ: usize = 256;

/// `kstrtoul(text, 0, ..)`: a number in the base that its beginning says, with a `+`
/// before it and one newline after it if there are any. What follows a NUL is not
/// part of it.
pub fn kstrtoul(text: &[u8]) -> Result<u64, i32> {
    let text = text.split(|byte| *byte == 0).next().unwrap_or_default();
    let text = text.strip_prefix(b"+").unwrap_or(text);
    let (digits, base) = match text {
        [b'0', b'x' | b'X', rest @ ..] if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (rest, 16)
        }
        [b'0', ..] => (text, 8),
        _ => (text, 10),
    };
    let mut value = Some(0u64);
    let mut len = 0;
    for digit in digits.iter().map_while(|b| char::from(*b).to_digit(base)) {
        value = value
            .and_then(|value| value.checked_mul(u64::from(base)))
            .and_then(|value| value.checked_add(u64::from(digit)));
        len += 1;
    }
    let value = value.ok_or(ERANGE)?;
    if len == 0 || !matches!(&digits[len..], [] | [b'\n']) {
        return Err(EINVAL);
    }
    Ok(value)
}

/// Whose CAP_NET_ADMIN a write is asked for: that over the host with `None`, or over a
/// network namespace.
pub type Asks<'a> = &'a dyn Fn(Option<u64>) -> bool;

/// A device by the name that sysfs has for it.
#[derive(Debug)]
struct Place {
    name: String,
    net_ns_id: u64,
}

impl Place {
    #[inline(never)]
    fn of(key: &str) -> Result<Self, i32> {
        let dev = snapshot_by_sysfs_key(key).ok_or(ENODEV)?;
        Ok(Self {
            name: dev.name,
            net_ns_id: dev.net_ns_id,
        })
    }

    /// Whether it is the `lo` that a namespace has for itself.
    fn is_own_loopback(&self) -> bool {
        self.net_ns_id != 0 && self.name == "lo"
    }

    fn with<T>(&self, f: impl FnOnce(&mut NetIfaceEntry) -> T) -> Result<T, i32> {
        if self.is_own_loopback() {
            flags::with_loopback(self.net_ns_id, f)
        } else {
            with_features(&self.name, f)
        }
    }

    /// `netdev_state_change`.
    fn changed(&self) {
        if !self.is_own_loopback() {
            netdev_state_change(&self.name);
        } else if self.with(|entry| entry.link_up) == Ok(true) {
            crate::netlink_route::rtmsg_ifinfo_change(self.net_ns_id, "lo", 0);
        }
    }
}

/// `netdev_store`, `netdev_lock_store` and `ifalias_store`: write `data` to the file
/// `attr` of the device that sysfs calls `key`. The error is a positive errno.
#[inline(never)]
pub fn store(key: &str, attr: &str, data: &[u8], asks: Asks<'_>) -> Result<(), i32> {
    let dev = Place::of(key)?;
    let of_host = matches!(
        attr,
        "tx_queue_len" | "gro_flush_timeout" | "napi_defer_hard_irqs"
    );
    if attr == "carrier" && !can_change_carrier(&dev.name) {
        return Err(EOPNOTSUPP);
    }
    if (of_host && !asks(None)) || !asks(Some(dev.net_ns_id)) {
        return Err(EPERM);
    }
    if attr == "ifalias" {
        let _rtnl = rtnl_lock();
        let dev = Place::of(key)?;
        set_alias(&dev, data.strip_suffix(b"\n").unwrap_or(data))?;
        dev.changed();
        return Ok(());
    }
    let value = kstrtoul(data)?;
    let _rtnl = rtnl_lock();
    // `netif_is_alive`: it may have gone while the lock was waited for.
    let dev = Place::of(key)?;
    match attr {
        // `(int)new_mtu`.
        "mtu" => set_mtu_of(&dev, value as u32),
        "flags" => set_flags(&dev, value as u32),
        "tx_queue_len" => set_tx_queue_len(&dev, value),
        "netdev_group" => dev.with(|entry| entry.netdev_group = value as u32),
        "carrier" => {
            if dev.with(|entry| entry.link_up)? {
                change_carrier(&dev.name, value != 0)
            } else {
                Err(EINVAL)
            }
        }
        "proto_down" => change_proto_down(&dev.name, value != 0),
        "gro_flush_timeout" => {
            dev.with(|entry| entry.gro_flush_timeout_ns = value)?;
            crate::netdev_genl::set_napis_of(&dev.name, |napi| napi.gro_flush_timeout = value);
            Ok(())
        }
        "napi_defer_hard_irqs" => {
            let value = i32::try_from(value).map_err(|_| ERANGE)? as u32;
            dev.with(|entry| entry.napi_defer_hard_irqs = value)?;
            crate::netdev_genl::set_napis_of(&dev.name, |napi| napi.defer_hard_irqs = value);
            Ok(())
        }
        "threaded" => {
            // `modify_napi_threaded`: a device without an instance has no threads.
            let on = value == 1;
            let has = value <= 1
                && !dev.is_own_loopback()
                && crate::netdev_genl::set_napis_of(&dev.name, |napi| napi.threaded = on.into());
            if !has {
                return Err(EOPNOTSUPP);
            }
            dev.with(|entry| entry.threaded = on)
        }
        _ => Err(EINVAL),
    }
}

fn admin_errno(error: AdminError) -> i32 {
    match error {
        AdminError::DeviceError(errno) => errno,
        AdminError::AuthorityRevoked => EPERM,
        AdminError::NoIface => ENODEV,
        _ => EINVAL,
    }
}

fn set_mtu_of(dev: &Place, mtu: u32) -> Result<(), i32> {
    if dev.is_own_loopback() {
        // `dev_validate_mtu`: `gen_lo_setup` sets no bounds.
        i32::try_from(mtu).map_err(|_| EINVAL)?;
        return change_namespace_loopback(dev.net_ns_id, LoopbackChange::Mtu(mtu)).map(|_| ());
    }
    if with_features(&dev.name, |entry| entry.mtu)? == mtu {
        return Ok(());
    }
    let admin = crate::stack::kernel_admin(&dev.name).ok_or(ENODEV)?;
    admin.set_mtu(mtu).map_err(admin_errno)
}

/// `dev_change_flags`: these flags and no others, with the message of
/// `__dev_notify_flags`.
fn set_flags(dev: &Place, new: u32) -> Result<(), i32> {
    let asked = LinkFlags::exactly(new);
    let changed = if dev.is_own_loopback() {
        flags::change_loopback(dev.net_ns_id, asked)?
    } else {
        let admin = crate::stack::kernel_admin(&dev.name).ok_or(ENODEV)?;
        flags::change(&admin, asked).map_err(admin_errno)?
    };
    if changed != 0 {
        crate::netlink_route::rtmsg_ifinfo_change(dev.net_ns_id, &dev.name, changed);
    }
    Ok(())
}

fn set_tx_queue_len(dev: &Place, len: u64) -> Result<(), i32> {
    let len = u32::try_from(len).map_err(|_| ERANGE)?;
    if !dev.is_own_loopback() {
        return change_tx_queue_len(&dev.name, len);
    }
    if len > i16::MAX as u32 {
        return Err(ERANGE);
    }
    if dev.with(|entry| core::mem::replace(&mut entry.tx_queue_len, len))? != len {
        // `rtnetlink_event` of the NETDEV_CHANGE_TX_QUEUE_LEN.
        crate::netlink_route::rtmsg_ifinfo_change(dev.net_ns_id, "lo", 0);
    }
    Ok(())
}

/// `netif_set_alias`: fewer than `IFALIASZ` bytes, of which those before a NUL count.
/// EINVAL also for what is no UTF-8.
fn set_alias(dev: &Place, alias: &[u8]) -> Result<(), i32> {
    if alias.len() >= IFALIASZ {
        return Err(EINVAL);
    }
    let alias = alias.split(|byte| *byte == 0).next().unwrap_or_default();
    let alias = core::str::from_utf8(alias).map_err(|_| EINVAL)?;
    dev.with(|entry| {
        entry.ifalias.clear();
        entry.ifalias.push_str(alias);
    })
}

/// [`set_alias`] of `IFLA_IFALIAS` for the device `name`, not of a namespace's `lo`.
pub(crate) fn set_link_alias(name: &str, alias: &[u8]) -> Result<(), i32> {
    let dev = Place {
        name: String::from(name),
        net_ns_id: 0,
    };
    set_alias(&dev, alias)
}

/// `dev_get_alias` of the device `name` in namespace `net_ns_id`.
pub(crate) fn alias_of(net_ns_id: u64, name: &str) -> Option<String> {
    let dev = Place {
        name: String::from(name),
        net_ns_id,
    };
    let alias = dev.with(|entry| entry.ifalias.clone()).ok()?;
    Some(alias).filter(|alias| !alias.is_empty())
}

/// `netdev_ops->ndo_change_carrier`: dummy, tun and tap devices have it.
fn can_change_carrier(name: &str) -> bool {
    crate::dummy::is_dummy(name) || crate::tun_pi::queues_of(name).is_some()
}

/// `netif_change_carrier`. A tun device without a file has no carrier to give
/// (`tun_net_change_carrier`).
pub(crate) fn change_carrier(name: &str, carrier: bool) -> Result<(), i32> {
    if !can_change_carrier(name) {
        return Err(EOPNOTSUPP);
    }
    if !netif_device_present(name) {
        return Err(ENODEV);
    }
    if carrier && crate::tun_pi::queues_of(name) == Some(0) {
        return Err(EPERM);
    }
    set_carrier(name, carrier)
}

fn set_carrier(name: &str, carrier: bool) -> Result<(), i32> {
    let (speed, duplex) = with_features(name, |entry| (entry.speed_mbps, entry.duplex))?;
    if set_link_metadata(name, carrier, speed, duplex) {
        Ok(())
    } else {
        Err(ENODEV)
    }
}

/// `netif_change_proto_down`: a macvlan or VXLAN device loses its carrier, and has it
/// back with `false` if the device below a macvlan device has it.
pub(crate) fn change_proto_down(name: &str, proto_down: bool) -> Result<(), i32> {
    let is_macvlan = crate::macvlan::is_macvlan(name);
    if !is_macvlan && !crate::vxlan::is_vxlan(name) {
        return Err(EOPNOTSUPP);
    }
    if !netif_device_present(name) {
        return Err(ENODEV);
    }
    // `dev_get_iflink_dev`: a VXLAN device has no `ndo_get_iflink`.
    let carrier = !is_macvlan || {
        let ops = link_ops::ops_of(name).ok_or(ENODEV)?;
        let net = (ops.get_link_net)(name).ok_or(ENODEV)?;
        let below = (ops.get_iflink)(name).and_then(|index| by_index_in(net, index));
        !below.ok_or(ENODEV)?.no_carrier()
    };
    with_features(name, |entry| entry.proto_down = proto_down)?;
    if proto_down {
        set_carrier(name, false)
    } else if carrier {
        set_carrier(name, true)
    } else {
        Ok(())
    }
}
