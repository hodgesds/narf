// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The flags of a device, `dev->flags` and `dev->gflags`: what programs read
//! (`netif_get_flags`) and what they change (`netif_change_flags`).
//!
//! `IFF_UP`, `IFF_PROMISC` and `IFF_ALLMULTI` follow from the state of the
//! device, and `IFF_MASTER` and `IFF_SLAVE` from the bonds
//! ([`crate::bonding::dev_flags`]); an entry holds the rest ([`DevFlags`]).

use super::*;
use crate::netdev_notifier as nn;
use crate::netlink_route::{
    IFF_BROADCAST, IFF_LOOPBACK, IFF_LOWER_UP, IFF_MULTICAST, IFF_NOARP, IFF_RUNNING, IFF_UP,
};
use crate::rtnl::{rtnl_is_held, rtnl_lock, RtnlGuard};
use crate::stack::{AdminError, AdminHandle};

#[cfg(any(test, feature = "kernel-test"))]
#[path = "iface_flags_tests.rs"]
mod tests;

const ENODEV: i32 = 19;

pub const IFF_POINTOPOINT: u32 = 0x10;
pub const IFF_PROMISC: u32 = 0x100;
pub const IFF_ALLMULTI: u32 = 0x200;

/// What `__dev_change_flags` takes over as it is: `IFF_DEBUG`,
/// `IFF_NOTRAILERS`, `IFF_NOARP`, `IFF_MULTICAST`, `IFF_PORTSEL`,
/// `IFF_AUTOMEDIA` and `IFF_DYNAMIC`. A program changes no others but `IFF_UP`,
/// `IFF_PROMISC` and `IFF_ALLMULTI`.
const SETTABLE: u32 = 0x4 | 0x20 | IFF_NOARP | IFF_MULTICAST | 0x2000 | 0x4000 | 0x8000;

/// The flags that a device has from its setup on.
const FIXED: u32 = IFF_BROADCAST | IFF_LOOPBACK | IFF_POINTOPOINT;

/// `dev->gflags`: whether programs have set `IFF_PROMISC` and `IFF_ALLMULTI`. Each is one
/// of the references that the device counts.
const ASKED: u32 = IFF_PROMISC | IFF_ALLMULTI;

/// The flags of a device that nothing else of it tells. Small, as every copy of a device
/// ([`NetIfaceSnapshot`]) has them, and the way of a packet holds several on the stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DevFlags {
    /// The parts of `dev->flags` that are [`FIXED`] and [`SETTABLE`], and [`ASKED`].
    bits: u16,
    /// `dev->rtnl_link_initializing`: nobody is told of the device yet.
    quiet: bool,
    /// `dev->type` is `ARPHRD_NONE`: its packets have no header of the link, and it has
    /// no address. The Ethernet header and the address that the stack sees are its own.
    headerless: bool,
}

// The three parts share the bits.
const _: () = assert!(
    FIXED & SETTABLE == 0
        && (FIXED | SETTABLE) & ASKED == 0
        && FIXED | SETTABLE | ASKED <= u16::MAX as u32
);

/// Whether the holder of the RTNL is making a device that it will tell of itself.
static SETUP: AtomicBool = AtomicBool::new(false);

/// `rtnl_create_link` to `rtnl_configure_link`, under the RTNL: of the devices that
/// register meanwhile the listeners of `RTNLGRP_LINK` hear nothing before the
/// [`rtmsg_ifinfo`](crate::netlink_route::rtmsg_ifinfo) that shows them set up.
#[derive(Debug)]
pub(crate) struct Setup {
    outer: bool,
    _rtnl: RtnlGuard,
}

impl Setup {
    pub(crate) fn begin() -> Self {
        let rtnl = rtnl_lock();
        Self {
            outer: SETUP.swap(true, Ordering::AcqRel),
            _rtnl: rtnl,
        }
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        SETUP.store(self.outer, Ordering::Release);
    }
}

/// `dev->rtnl_link_initializing` of the device `name`.
pub(crate) fn is_quiet(name: &str) -> bool {
    with_features(name, |entry| entry.dev_flags.quiet) == Ok(true)
}

/// Nobody is told of the device `name` before it is [`told`].
pub(super) fn hush(name: &str) {
    let _ = with_features(name, |entry| entry.dev_flags.quiet = true);
}

/// The device `name` is set up: its changes are told of from now on.
pub(crate) fn told(name: &str) {
    let _ = with_features(name, |entry| entry.dev_flags.quiet = false);
}

impl DevFlags {
    /// A device as it registers: `ether_setup`, and `gen_lo_setup` for `lo`.
    pub(super) fn new(name: &str) -> Self {
        let flags = if name == "lo" {
            IFF_LOOPBACK
        } else {
            IFF_BROADCAST | IFF_MULTICAST
        };
        Self {
            bits: flags as u16,
            quiet: SETUP.load(Ordering::Acquire) && rtnl_is_held(),
            headerless: false,
        }
    }

    /// Those of `dev->flags` that are [`FIXED`].
    fn fixed(self) -> u32 {
        u32::from(self.bits) & FIXED
    }

    /// Those of `dev->flags` that are [`SETTABLE`].
    fn own(self) -> u32 {
        u32::from(self.bits) & SETTABLE
    }

    /// `dev->gflags`.
    fn asked(self) -> u32 {
        u32::from(self.bits) & ASKED
    }

    /// The flags of `part`, one of the three, are those of `flags` from now on.
    fn set(&mut self, part: u32, flags: u32) {
        self.bits = ((u32::from(self.bits) & !part) | (flags & part)) as u16;
    }
}

/// `dev->flags`, without those that are [`FIXED`].
fn changeable(own: u32, up: bool, promisc: bool, allmulti: bool) -> u32 {
    let mut flags = own;
    for (set, flag) in [
        (up, IFF_UP),
        (promisc, IFF_PROMISC),
        (allmulti, IFF_ALLMULTI),
    ] {
        if set {
            flags |= flag;
        }
    }
    flags
}

impl NetIfaceSnapshot {
    /// Whether [`Self::hatype`] is `ARPHRD_NONE`.
    #[must_use]
    pub fn is_headerless(&self) -> bool {
        self.dev_flags.headerless
    }

    /// `dev->dev_addr`, of `dev->addr_len` bytes.
    #[must_use]
    pub fn address(&self) -> &[u8] {
        if self.is_headerless() {
            &[]
        } else {
            &self.mac
        }
    }

    /// `dev->flags`, which sysfs shows, but for `IFF_MASTER` and `IFF_SLAVE`.
    #[must_use]
    pub fn flags(&self) -> u32 {
        let own = self.dev_flags.own();
        self.dev_flags.fixed() | changeable(own, self.link_up, self.promisc, self.allmulti)
    }

    /// `netif_get_flags`, which rtnetlink and `SIOCGIFFLAGS` report:
    /// `IFF_PROMISC` and `IFF_ALLMULTI` as programs set them, whoever else has the
    /// device receive so, and whether it runs and has carrier. Without
    /// `IFF_MASTER` and `IFF_SLAVE`, as [`Self::flags`].
    #[must_use]
    pub fn get_flags(&self) -> u32 {
        let flags = (self.flags() & !(IFF_PROMISC | IFF_ALLMULTI)) | self.dev_flags.asked();
        if self.link_up && !self.no_carrier() {
            flags | IFF_RUNNING | IFF_LOWER_UP
        } else {
            flags
        }
    }
}

/// Whether a device has had `IFF_NOARP` since boot.
static ANY_NOARP: AtomicBool = AtomicBool::new(false);

/// `IFF_NOARP`: the device `name` asks for no neighbours.
pub fn is_noarp(name: &str) -> bool {
    noarp_ha(name).is_some()
}

/// The address that a neighbour of the device `name` has if the device asks for
/// none (`arp_constructor`, `ndisc_constructor`): the device's own. A device without
/// `dev->header_ops` asks for none either.
pub(crate) fn noarp_ha(name: &str) -> Option<[u8; 6]> {
    if !ANY_NOARP.load(Ordering::Acquire) {
        return None;
    }
    let held = |dev: &mut NetIfaceEntry| {
        let flags = dev.dev_flags;
        (flags.headerless || flags.own() & IFF_NOARP != 0).then_some(dev.mac)
    };
    with_features(name, held).ok().flatten()
}

fn set_own(entry: &mut NetIfaceEntry, flags: u32) {
    if flags & IFF_NOARP != 0 {
        ANY_NOARP.store(true, Ordering::Release);
    }
    entry.dev_flags.set(SETTABLE, flags);
}

/// The setup of a device that starts with other flags than an Ethernet device.
pub(crate) fn setup(name: &str, set: u32, clear: u32) {
    let _ = with_features(name, |entry| {
        set_own(entry, (entry.dev_flags.own() | set) & !clear);
    });
}

/// The setup of a device that is none of `ether_setup`: it has these flags and no
/// others.
pub(crate) fn setup_as(name: &str, flags: u32) {
    let _ = with_features(name, |entry| {
        entry.dev_flags.set(FIXED, flags);
        set_own(entry, flags);
    });
}

/// Whether the device `name` is of the type `ARPHRD_NONE`.
pub(crate) fn is_headerless(name: &str) -> bool {
    with_features(name, |entry| entry.dev_flags.headerless) == Ok(true)
}

/// [`setup_as`] for a device of the type `ARPHRD_NONE`.
pub(crate) fn setup_headerless(name: &str, flags: u32) {
    setup_as(name, flags);
    let _ = with_features(name, |entry| entry.dev_flags.headerless = true);
    retyped(name);
}

/// The device `name` is of another type than before, and so are the hardware addresses
/// of its multicast groups.
fn retyped(name: &str) {
    if let Some(net_ns_id) = net_ns_of(name) {
        crate::igmp::retyped(net_ns_id, name);
        crate::ipv6::mcast::retyped(net_ns_id, name);
    }
}

/// `bond_setup_by_slave`: the device `name` becomes one of the type `ARPHRD_NONE`, and
/// a point-to-point device if the device `below` is one.
pub(crate) fn become_headerless(name: &str, below: &NetIfaceSnapshot) {
    let _ = with_features(name, |entry| {
        entry.dev_flags.headerless = true;
        ANY_NOARP.store(true, Ordering::Release);
        if below.dev_flags.fixed() & IFF_POINTOPOINT != 0 {
            entry.dev_flags.set(FIXED, IFF_POINTOPOINT);
            set_own(entry, (entry.dev_flags.own() & !IFF_MULTICAST) | IFF_NOARP);
        }
    });
    retyped(name);
}

/// `ether_setup` of a device that was of the type `ARPHRD_NONE`.
pub(crate) fn become_ethernet(name: &str) {
    setup_as(name, IFF_BROADCAST | IFF_MULTICAST);
    let _ = with_features(name, |entry| {
        entry.dev_flags.headerless = false;
        entry.mtu = 1500;
    });
    retyped(name);
}

/// The setup of a device that has the flags of the device `below`, but for those
/// that follow from its own state.
pub(crate) fn inherit(name: &str, below: &NetIfaceSnapshot) {
    setup_as(name, below.dev_flags.fixed() | below.dev_flags.own());
}

/// `neigh_changeaddr`, which `arp_netdev_event` and `ndisc_netdev_event` call where
/// `IFF_NOARP` changed: the device `name` has no neighbours any more, and what
/// waited for one is dropped.
fn forget_neighbours(net_ns_id: u64, name: &str) {
    crate::arp_cache::flush(name, false);
    crate::ipv6::ndp::forget_neighbours(net_ns_id, name, true);
}

/// What a request asks of the flags of a device.
#[derive(Clone, Copy, Debug)]
pub struct LinkFlags {
    flags: u32,
    /// The flags it is about; 0 is all, or none if `flags` is 0 as well.
    change: u32,
}

impl LinkFlags {
    /// `ifi_flags` and `ifi_change` of a `struct ifinfomsg`.
    pub(crate) fn of(ifinfomsg: &[u8]) -> Self {
        let word = |at: usize| {
            let raw = ifinfomsg
                .get(at..at + 4)
                .and_then(|raw| raw.try_into().ok());
            raw.map_or(0, u32::from_ne_bytes)
        };
        Self {
            flags: word(8),
            change: word(12),
        }
    }

    /// `ifr_flags` of `SIOCSIFFLAGS`: these flags and no others.
    #[must_use]
    pub fn of_ifreq(flags: i16) -> Self {
        Self {
            flags: flags as u32,
            change: u32::MAX,
        }
    }

    /// The flags of `dev_change_flags`: these and no others.
    pub(crate) fn exactly(flags: u32) -> Self {
        Self {
            flags,
            change: u32::MAX,
        }
    }

    /// Only `flag`.
    pub(crate) fn one(flag: u32, on: bool) -> Self {
        Self {
            flags: if on { flag } else { 0 },
            change: flag,
        }
    }

    /// `rtnl_dev_combine_flags`: the flags of a device that has `now`
    /// (`rtnl_dev_get_flags`). `None` if the request asks for nothing, which
    /// `do_setlink` and `rtnl_configure_link` look at first.
    fn combine(self, now: u32) -> Option<u32> {
        match (self.flags, self.change) {
            (0, 0) => None,
            (flags, 0) => Some(flags),
            (flags, change) => Some((flags & change) | (now & !change)),
        }
    }
}

/// The flags of a device at one moment.
#[derive(Clone, Copy)]
struct Held {
    /// `dev->flags`, without those that never change.
    flags: u32,
    /// `dev->gflags`.
    asked: u32,
    net_ns_id: u64,
    ifindex: u32,
}

impl Held {
    fn of(entry: &NetIfaceEntry) -> Self {
        let (own, asked) = (entry.dev_flags.own(), entry.dev_flags.asked());
        let (promisc, allmulti) = (entry.promiscuity != 0, entry.allmulti != 0);
        Self {
            flags: changeable(own, entry.link_up, promisc, allmulti),
            asked,
            net_ns_id: entry.net_ns_id,
            ifindex: entry.ifindex,
        }
    }

    /// `rtnl_dev_get_flags`.
    fn seen(&self) -> u32 {
        (self.flags & !(IFF_PROMISC | IFF_ALLMULTI)) | self.asked
    }

    /// The flags that are others than in `old`.
    fn changes(&self, old: &Self) -> u32 {
        (self.flags ^ old.flags) | (self.asked ^ old.asked)
    }
}

/// `netif_change_flags`: do what `asked` asks of the device of `admin`, in the
/// order of `__dev_change_flags`: the flags that are only noted, then
/// `IFF_UP`, then the receive mode. Then `__dev_notify_flags`: one link message
/// of the flags that changed, which it returns, and the notifiers. A device that
/// does not open keeps the other flags, and nobody is told.
pub fn change(admin: &AdminHandle, asked: LinkFlags) -> Result<u32, AdminError> {
    change_and_tell(admin, asked, false)
}

/// `rtnl_configure_link`: [`change`] of a device that is new and set up. The link
/// message is there whatever the flags are, and is that of a new device.
pub(crate) fn configure(admin: &AdminHandle, asked: LinkFlags) -> Result<(), AdminError> {
    change_and_tell(admin, asked, true).map(|_| ())
}

/// The link message of `__dev_notify_flags`.
fn tell_flags(net_ns_id: u64, name: &str, changes: u32, is_new: bool) {
    use crate::netlink_route::{rtmsg_ifinfo, rtmsg_ifinfo_change, RTM_NEWLINK};
    if is_new {
        rtmsg_ifinfo(net_ns_id, name, RTM_NEWLINK);
    } else if changes != 0 {
        rtmsg_ifinfo_change(net_ns_id, name, changes);
    }
}

#[inline(never)]
fn change_and_tell(admin: &AdminHandle, asked: LinkFlags, is_new: bool) -> Result<u32, AdminError> {
    let _rtnl = rtnl_lock();
    let name = admin.iface_name();
    let held = || with_features(name, |entry| Held::of(entry));
    let Ok(old) = held() else {
        // A device of the frame-ring registry alone has no flag but IFF_UP.
        let up = asked
            .combine(0)
            .filter(|_| asked.change == 0 || asked.change & IFF_UP != 0);
        return up.map_or(Ok(0), |flags| {
            admin.set_link(flags & IFF_UP != 0).map(|()| IFF_UP)
        });
    };
    let Some(flags) = asked.combine(old.seen()) else {
        tell_flags(old.net_ns_id, name, 0, is_new);
        return Ok(0);
    };
    admin.authorize_interface(name, admin.net_ns_id()?)?;
    let _ = with_features(name, |entry| set_own(entry, flags));
    let opened = if (old.flags ^ flags) & IFF_UP != 0 {
        admin.switch_link(flags & IFF_UP != 0)
    } else {
        Ok(None)
    };
    for (flag, allmulti) in [(IFF_PROMISC, false), (IFF_ALLMULTI, true)] {
        if (old.asked ^ flags) & flag != 0 {
            let _ = with_features(name, |entry| {
                entry.dev_flags.set(flag, flags);
            });
            let inc = if flags & flag != 0 { 1 } else { -1 };
            // `__dev_change_flags` does not return what this does.
            let _ = dev_rx_mode_ref(old.net_ns_id, old.ifindex, allmulti, inc);
        }
    }
    let notice = opened?;
    let new = held().map_err(|_| AdminError::NoIface)?;
    let changes = new.changes(&old);
    tell_flags(new.net_ns_id, name, changes, is_new);
    if let Some(notice) = notice {
        notice.call_notifiers();
    }
    if changes & IFF_NOARP != 0 {
        forget_neighbours(new.net_ns_id, name);
    }
    if new.flags & IFF_UP != 0 && changes & SETTABLE != 0 {
        if let Some(dev) = lookup(name) {
            nn::call_netdevice_notifiers(nn::NETDEV_CHANGE, &dev);
        }
    }
    Ok(changes)
}

/// [`change`] for the `lo` that the namespace `net_ns_id` has for itself, with the link
/// message.
pub fn change_loopback(net_ns_id: u64, asked: LinkFlags) -> Result<u32, i32> {
    let _rtnl = rtnl_lock();
    let old = with_loopback(net_ns_id, |entry| Held::of(entry))?;
    let Some(flags) = asked.combine(old.seen()) else {
        return Ok(0);
    };
    with_loopback(net_ns_id, |entry| set_own(entry, flags))?;
    let up = flags & IFF_UP != 0;
    let switched = (old.flags ^ flags) & IFF_UP != 0
        && change_loopback_entry(net_ns_id, LoopbackChange::Link(up))?;
    let changes = with_loopback(net_ns_id, |entry| {
        for (flag, count) in [
            (IFF_PROMISC, &mut entry.promiscuity),
            (IFF_ALLMULTI, &mut entry.allmulti),
        ] {
            if (old.asked ^ flags) & flag != 0 {
                entry.dev_flags.set(flag, flags);
                *count = count.wrapping_add_signed(if flags & flag != 0 { 1 } else { -1 });
            }
        }
        Held::of(entry).changes(&old)
    })?;
    tell_flags(net_ns_id, "lo", changes, false);
    if switched {
        loopback_link_event(net_ns_id, up, true);
    }
    Ok(changes)
}

pub(super) fn with_loopback<T>(
    net_ns_id: u64,
    f: impl FnOnce(&mut NetIfaceEntry) -> T,
) -> Result<T, i32> {
    let mut loopbacks = NAMESPACE_LOOPBACKS.lock();
    let lo = loopbacks.get_mut(&net_ns_id).ok_or(ENODEV)?;
    Ok(f(&mut lo.entry))
}
