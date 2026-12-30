// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/linux/netdevice.h (struct net_device),
// net/ethernet/eth.c (ether_setup), net/core/dev.c (netif_change_carrier),
// drivers/net/tun.c (tun_net_initialize, TUNSETLINK) (v7.4).
// Linux kernel credits: see LICENSES.md.

//! What kind of link a device says it is, and the carrier that a program may
//! set. A device is an Ethernet one unless its driver calls [`set_dev_type`].

use super::*;
use crate::netdev_notifier as nn;
use crate::raw_sock::ARPHRD_ETHER;

const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `ARPHRD_NONE`: no link header and no address.
pub const ARPHRD_NONE: u16 = 0xfffe;

/// `IFF_POINTOPOINT` and `IFF_NOARP`.
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_NOARP: u32 = 0x80;

/// The fields of `struct net_device` that `ether_setup` sets for an Ethernet
/// device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevType {
    /// `dev->type`, one of `ARPHRD_*`.
    pub arphrd: u16,
    /// `dev->addr_len`.
    pub addr_len: u8,
    /// `dev->flags` from the start.
    pub flags: u32,
    /// `dev_has_header`. Without one a program sees a packet from its network
    /// header on; the Ethernet header that the stack has before it is made up.
    pub has_header: bool,
}

impl DevType {
    /// `ether_setup`.
    pub const ETHERNET: Self = Self {
        arphrd: ARPHRD_ETHER,
        addr_len: 6,
        flags: crate::netlink_route::IFF_BROADCAST | crate::netlink_route::IFF_MULTICAST,
        has_header: true,
    };
    /// `tun_net_initialize` for a device of IP packets.
    pub const POINT_TO_POINT: Self = Self {
        arphrd: ARPHRD_NONE,
        addr_len: 0,
        flags: IFF_POINTOPOINT | IFF_NOARP | crate::netlink_route::IFF_MULTICAST,
        has_header: false,
    };
}

/// `ndo_change_carrier`, with the value that the driver gave.
pub type ChangeCarrierFn = fn(u64, bool) -> Result<(), i32>;

fn entry_of<'a>(
    ifaces: &'a mut Option<TcbVec<NetIfaceEntry>>,
    name: &str,
) -> Option<&'a mut NetIfaceEntry> {
    ifaces.as_mut()?.iter_mut().find(|entry| entry.name == name)
}

/// Say what kind of link the device `name` is from now on, with the flags that such a
/// device has from the start.
pub fn set_dev_type(name: &str, dev_type: DevType) {
    if let Some(entry) = entry_of(&mut IFACES.lock(), name) {
        entry.dev_type = dev_type;
    }
    flags::setup_as(name, dev_type.flags);
    flags::retyped(name);
}

/// `TUNSETLINK`'s change of `dev->type` and `dev->addr_len`: the listeners can
/// refuse it, and the filter addresses go if their length changes.
pub fn change_dev_type(name: &str, arphrd: u16, addr_len: u8) -> Result<(), i32> {
    let dev = lookup(name).ok_or(ENODEV)?;
    let refused = nn::call_netdevice_notifiers(nn::NETDEV_PRE_TYPE_CHANGE, &dev);
    let errno = nn::notifier_to_errno(refused);
    if errno != 0 {
        return Err(-errno);
    }
    if let Some(entry) = entry_of(&mut IFACES.lock(), name) {
        if entry.dev_type.addr_len != addr_len {
            entry.hw_addrs.clear();
        }
        entry.dev_type.arphrd = arphrd;
        entry.dev_type.addr_len = addr_len;
    }
    flags::retyped(name);
    if let Some(dev) = lookup(name) {
        nn::call_netdevice_notifiers(nn::NETDEV_POST_TYPE_CHANGE, &dev);
    }
    Ok(())
}

/// Install the device's `ndo_change_carrier`, which gets `cookie`.
pub fn set_change_carrier(name: &str, cookie: u64, hook: ChangeCarrierFn) {
    if let Some(entry) = entry_of(&mut IFACES.lock(), name) {
        entry.change_carrier = Some((cookie, hook));
    }
}

/// `dev_change_carrier`: -EOPNOTSUPP for a device whose carrier is not a
/// program's to set.
pub fn dev_change_carrier(name: &str, carrier: bool) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let hook = match entry_of(&mut IFACES.lock(), name) {
        Some(entry) => entry.change_carrier,
        None => return Err(ENODEV),
    };
    let (cookie, hook) = hook.ok_or(EOPNOTSUPP)?;
    if !netif_device_present(name) {
        return Err(ENODEV);
    }
    hook(cookie, carrier)
}

/// `netdev_ops->ndo_change_carrier`: whether the device `name` has it.
pub(super) fn can_change_carrier(name: &str) -> bool {
    entry_of(&mut IFACES.lock(), name).is_some_and(|entry| entry.change_carrier.is_some())
}

/// `dev_set_mac_address_user` on `dev`, which `admin` is for: the address is in
/// a `struct sockaddr` of the device's type.
pub fn set_mac_address(
    admin: &crate::AdminHandle,
    dev: &NetIfaceSnapshot,
    sa: &[u8; 16],
) -> Result<(), crate::AdminError> {
    // `struct sockaddr` has room for 14 bytes.
    if dev.addr_len() > 16 {
        return Err(crate::AdminError::DeviceError(EINVAL));
    }
    // A device without a link header has no `ndo_set_mac_address`.
    if !dev.dev_type.has_header {
        return Err(crate::AdminError::DeviceError(EOPNOTSUPP));
    }
    if u16::from_ne_bytes([sa[0], sa[1]]) != dev.hatype() {
        return Err(crate::AdminError::DeviceError(EINVAL));
    }
    admin.set_mac([sa[2], sa[3], sa[4], sa[5], sa[6], sa[7]])
}

impl NetIfaceSnapshot {
    /// `dev->addr_len`.
    #[must_use]
    pub fn addr_len(&self) -> u8 {
        self.dev_type.addr_len
    }

    /// `dev->dev_addr`, of the device's own length.
    #[must_use]
    pub fn dev_addr(&self) -> Vec<u8> {
        self.padded(self.mac)
    }

    /// `netif_get_mac_address`: the `struct sockaddr` with the device's type and
    /// as much of its address as there is room for.
    #[must_use]
    pub fn mac_address(&self) -> [u8; 16] {
        let mut sa = [0u8; 16];
        sa[..2].copy_from_slice(&self.hatype().to_ne_bytes());
        let addr = self.dev_addr();
        let len = addr.len().min(sa.len() - 2);
        sa[2..2 + len].copy_from_slice(&addr[..len]);
        sa
    }

    /// `dev->broadcast`.
    #[must_use]
    pub fn broadcast_addr(&self) -> Vec<u8> {
        self.padded(self.broadcast())
    }

    /// As much of `dev->broadcast` as an Ethernet device has.
    #[must_use]
    pub fn broadcast(&self) -> [u8; 6] {
        // Only `ether_setup` sets one.
        let ethernet = self.dev_type.flags & crate::netlink_route::IFF_BROADCAST != 0;
        if ethernet && self.hatype() != crate::raw_sock::ARPHRD_LOOPBACK {
            [0xff; 6]
        } else {
            [0; 6]
        }
    }

    fn padded(&self, addr: [u8; 6]) -> Vec<u8> {
        let mut addr = Vec::from(addr);
        addr.resize(usize::from(self.dev_type.addr_len), 0);
        addr
    }
}
