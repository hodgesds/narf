// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The numbers of network devices: `dev_index_reserve` and `struct net`'s
//! `ifindex` and `dev_by_index` (`net/core/dev.c`).
//!
//! A device has two numbers. The ifindex belongs to its network namespace, is
//! what programs see and give, and can change when the device moves
//! ([`NetIfaceEntry::ifindex`]). It means nothing without the namespace:
//! [`super::by_index_in`]. The other one, [`DevUid`], is the kernel's own, as the
//! key is for names ([`super::names`]): what is kept for a device or about one
//! has it, where Linux has a `struct net_device *`.

use crate::tcb_map::TcbMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbSet;

use super::{
    snapshot, NetIfaceEntry, NetIfaceSnapshot, Reserved, IFACES, LOOPBACK_IFINDEX,
    NAMESPACE_LOOPBACKS, RESERVED, RETIRED,
};

const EBUSY: i32 = 16;
const EINVAL: i32 = 22;

/// Tells a [`DevUid`] from an ifindex, which is at most `INT_MAX`, in
/// [`lookup_port`].
const PORT_UID: u32 = 1 << 31;

/// The kernel's own number of a device: unique in the machine over all network
/// namespaces, and the same for as long as the device exists, wherever it moves.
/// No program ever sees it or gives it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevUid(u32);

impl DevUid {
    /// No device.
    pub const NONE: Self = Self(0);

    /// The number itself, for a place that carries one as an integer.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// What [`Self::raw`] gave.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The device as a redirect target ([`lookup_port`]).
    #[must_use]
    pub const fn port(self) -> u32 {
        self.0 | PORT_UID
    }

    /// The number of a new device.
    pub(super) fn new(entries: &[NetIfaceEntry]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        loop {
            let uid = Self(NEXT.fetch_add(1, Ordering::Relaxed) & !PORT_UID);
            // After two billion devices the numbers start again.
            let taken = uid == Self::NONE
                || entries.iter().any(|entry| entry.uid == uid)
                || RETIRED.lock().iter().any(|entry| entry.uid == uid)
                || NAMESPACE_LOOPBACKS
                    .lock()
                    .values()
                    .any(|lo| lo.entry.uid == uid);
            if !taken {
                return uid;
            }
        }
    }
}

/// The device `uid`, in whatever namespace it is.
#[must_use]
pub fn lookup_uid(uid: DevUid) -> Option<NetIfaceSnapshot> {
    let entry = {
        let g = IFACES.lock();
        let entries = g.as_deref().unwrap_or(&[]);
        entries.iter().find(|entry| entry.uid == uid).map(snapshot)
    };
    entry.or_else(|| {
        let loopbacks = NAMESPACE_LOOPBACKS.lock();
        let lo = loopbacks.values().find(|lo| lo.entry.uid == uid)?;
        Some(snapshot(&lo.entry))
    })
}

/// The [`DevUid`] of the device `key`; not of a namespace's own `lo`.
#[must_use]
pub fn uid_of(key: &str) -> Option<DevUid> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let entry = entries.iter().find(|entry| entry.name == key)?;
    Some(entry.uid)
}

/// The target of an XDP redirect as the 32 bits that carry it from the program to
/// the device's transmit: what [`DevUid::port`] gives, or a plain ifindex, which is
/// one of the initial namespace. A number from a program goes through
/// [`redirect_port`] first.
#[must_use]
pub fn lookup_port(port: u32) -> Option<NetIfaceSnapshot> {
    if port & PORT_UID != 0 {
        lookup_uid(DevUid(port & !PORT_UID))
    } else {
        super::by_index_in(0, port)
    }
}

/// The device `key` for [`lookup_port`]; not a namespace's own `lo`.
#[must_use]
pub fn port_of(key: &str) -> Option<u32> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let entry = entries.iter().find(|entry| entry.name == key)?;
    Some(match entry.net_ns_id {
        0 => entry.ifindex,
        _ => entry.uid.port(),
    })
}

/// What a program that runs on a frame of the device `key` means with `ifindex`
/// (`dev_get_by_index_rcu(dev_net(dev), ifindex)`), for [`lookup_port`]: a device of
/// that device's namespace, or 0, which is none.
#[must_use]
pub fn redirect_port(key: &str, ifindex: u32) -> u32 {
    if ifindex > i32::MAX as u32 {
        return 0;
    }
    let net_ns_id = {
        let g = IFACES.lock();
        let entries = g.as_deref().unwrap_or(&[]);
        let net_ns_id = match entries.iter().find(|entry| entry.name == key) {
            Some(entry) => entry.net_ns_id,
            None => 0,
        };
        if net_ns_id == 0 {
            return ifindex;
        }
        let named =
            |entry: &&NetIfaceEntry| entry.net_ns_id == net_ns_id && entry.ifindex == ifindex;
        if let Some(entry) = entries.iter().find(named) {
            return entry.uid.port();
        }
        net_ns_id
    };
    let loopbacks = NAMESPACE_LOOPBACKS.lock();
    match loopbacks.get(&net_ns_id) {
        Some(lo) if ifindex == LOOPBACK_IFINDEX => lo.entry.uid.port(),
        _ => 0,
    }
}

/// `net->ifindex` of every namespace: the search for the number of its next device
/// starts here. A namespace that is not in it starts after its `lo`.
static NEXT_IFINDEX: IrqSafeSpinLock<TcbMap<u64, u32>> = IrqSafeSpinLock::new(TcbMap::new());

/// Ifindexes of devices that exist only in the frame-ring registry (they
/// never call [`super::register`]), given on first sight. They are in the initial
/// namespace.
static REGISTRY_IFINDEX: IrqSafeSpinLock<TcbMap<String, u32>> = IrqSafeSpinLock::new(TcbMap::new());

/// `net->dev_by_index` of namespace `net_ns_id`: the numbers that are in use there,
/// those that are kept for a device on its way among them. A tree, as Linux has an
/// xarray: the locks of the device table are held, and a namespace has as many
/// devices as programs make.
fn numbers_in(entries: &[NetIfaceEntry], reserved: &[Reserved], net_ns_id: u64) -> TcbSet<u32> {
    let of_entry = |entry: &NetIfaceEntry| (entry.net_ns_id == net_ns_id).then_some(entry.ifindex);
    let mut numbers = TcbSet::from_iter([LOOPBACK_IFINDEX]);
    numbers.extend(entries.iter().filter_map(of_entry));
    numbers.extend(RETIRED.lock().iter().filter_map(of_entry));
    let kept = |held: &&Reserved| held.net_ns_id == net_ns_id;
    numbers.extend(reserved.iter().filter(kept).filter_map(|held| held.ifindex));
    if net_ns_id == 0 {
        numbers.extend(REGISTRY_IFINDEX.lock().values().copied());
    }
    numbers
}

/// `xa_alloc_cyclic` with `xa_limit_31b`: the lowest number from `next` on that is
/// not in `used`, else the lowest one after that of `lo`.
fn next_free(used: &TcbSet<u32>, next: u32) -> u32 {
    let free_from = |from: u32| {
        let mut free = from;
        for number in used.range(from..) {
            if *number > free {
                break;
            }
            // At most `INT_MAX`, so this ends below `u32::MAX`.
            free = *number + 1;
        }
        free
    };
    match free_from(next) {
        free if free <= i32::MAX as u32 => free,
        _ => free_from(LOOPBACK_IFINDEX + 1),
    }
}

/// `dev_index_reserve(net, ifindex)` for a device that the caller is about to put
/// into namespace `net_ns_id` under these locks: the number `want`, or with 0 the
/// next free one. -EINVAL above `INT_MAX`, -EBUSY for one that is in use there.
#[inline(never)]
pub(super) fn dev_index_reserve(
    entries: &[NetIfaceEntry],
    reserved: &[Reserved],
    net_ns_id: u64,
    want: u32,
) -> Result<u32, i32> {
    if want > i32::MAX as u32 {
        return Err(EINVAL);
    }
    let used = numbers_in(entries, reserved, net_ns_id);
    if want != 0 {
        return if used.contains(&want) {
            Err(EBUSY)
        } else {
            Ok(want)
        };
    }
    let mut namespaces = NEXT_IFINDEX.lock();
    let next = namespaces.entry(net_ns_id).or_insert(LOOPBACK_IFINDEX + 1);
    let ifindex = next_free(&used, *next);
    *next = ifindex + 1;
    Ok(ifindex)
}

/// The number that a device with `ifindex` has after a move to namespace
/// `net_ns_id` (`__dev_change_net_namespace`): the one that the request names
/// (-EBUSY if it is in use there), else its own, else a new one.
pub(super) fn reserve_for_move(
    entries: &[NetIfaceEntry],
    reserved: &[Reserved],
    net_ns_id: u64,
    ifindex: u32,
    new_ifindex: Option<u32>,
) -> Result<u32, i32> {
    if let Some(new) = new_ifindex {
        return dev_index_reserve(entries, reserved, net_ns_id, new);
    }
    match dev_index_reserve(entries, reserved, net_ns_id, ifindex) {
        // "If there is an ifindex conflict assign a new one".
        Err(EBUSY) => dev_index_reserve(entries, reserved, net_ns_id, 0),
        kept => kept,
    }
}

/// Namespace `net_ns_id` ended.
pub(super) fn forget_namespace(net_ns_id: u64) {
    NEXT_IFINDEX.lock().remove(&net_ns_id);
}

/// The ifindex of a device known only by name to the frame-ring registry:
/// its registered ifindex if it has one, else one allocated once and kept.
pub fn stable_ifindex(name: &str) -> u32 {
    if let Some(ifindex) = super::ifindex_of(name) {
        return ifindex;
    }
    if let Some(ifindex) = REGISTRY_IFINDEX.lock().get(name) {
        return *ifindex;
    }
    // Under the locks that add a device, so that none gets the same number.
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let reserved = RESERVED.lock();
    // The next free number: no error.
    let candidate = dev_index_reserve(entries, &reserved, 0, 0).unwrap_or(0);
    *REGISTRY_IFINDEX
        .lock()
        .entry(String::from(name))
        .or_insert(candidate)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::iface::{self, by_index_in, dev_change_net_namespace_as, dev_get_by_name};
    use crate::netlink_route::link_ops::{self, LinkReq};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Namespaces of these tests alone.
    const NET: u64 = 0x6964_7800;
    const OTHER: u64 = NET + 1;
    const CARD: &str = "idxcard0";
    const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0x64];
    /// `IFLA_VLAN_ID` 97.
    const VLAN: &[u8] = &[6, 0, 1, 0, 97, 0, 0, 0];

    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    fn with_namespaces(run: fn() -> Result<(), &'static str>) -> TestResult {
        crate::create_network_namespace(NET);
        crate::create_network_namespace(OTHER);
        let result = run();
        crate::release_network_namespace(NET);
        crate::release_network_namespace(OTHER);
        iface::unregister(CARD);
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }

    /// A new `dummy` in `net_ns_id` with the number `want` (0: any).
    fn dummy(net_ns_id: u64, name: &str, want: u32) -> Result<NetIfaceSnapshot, i32> {
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or(95)?;
        let req = LinkReq {
            ifname: Some(name),
            net_ns_id,
            ifindex: want,
            ..LinkReq::default()
        };
        (ops.newlink)(&req, None)?;
        dev_get_by_name(net_ns_id, name).ok_or(19)
    }

    fn remove(dev: &NetIfaceSnapshot) -> Result<(), &'static str> {
        let ops = link_ops::ops_of(&dev.name).ok_or("no kind")?;
        ops.dellink.ok_or("no dellink")?(&dev.name).map_err(|_| "dellink refused")
    }

    /// `dev_index_reserve`: every namespace counts its devices from the `lo` that is
    /// number 1 on, a request gets its number unless a device there has it, and a
    /// number that was free once is not the next one.
    fn smoke_namespaces_count_their_own_devices() -> TestResult {
        with_namespaces(|| {
            let make = |net, name, want| dummy(net, name, want).map_err(|_| "a dummy refused");
            for net in [NET, OTHER] {
                let lo = by_index_in(net, LOOPBACK_IFINDEX).ok_or("no lo")?;
                if *lo.ifname != *"lo" || lo.net_ns_id != net {
                    return Err("number 1 is not the namespace's lo");
                }
            }
            let first = make(NET, "idxa", 0)?;
            let second = make(NET, "idxb", 0)?;
            let far = make(OTHER, "idxa", 0)?;
            if (first.ifindex, second.ifindex, far.ifindex) != (2, 3, 2) {
                return Err("a namespace's devices do not count from 2");
            }
            let at = |net, number| by_index_in(net, number).map(|dev| dev.uid);
            if first.uid == far.uid
                || at(NET, 2) != Some(first.uid)
                || at(OTHER, 2) != Some(far.uid)
                || at(OTHER, 3).is_some()
            {
                return Err("a number was looked up in another namespace");
            }
            if dummy(NET, "idxc", 2).err() != Some(EBUSY)
                || dummy(NET, "idxc", LOOPBACK_IFINDEX).err() != Some(EBUSY)
            {
                return Err("a number that is in use not -EBUSY");
            }
            let third = make(OTHER, "idxc", 3)?;
            if third.ifindex != 3 {
                return Err("a number that is free in the namespace not given");
            }
            remove(&second)?;
            if make(NET, "idxd", 0)?.ifindex != 4 {
                return Err("the next number is not the one after the last");
            }
            crate::release_network_namespace(NET);
            crate::create_network_namespace(NET);
            if make(NET, "idxe", 0)?.ifindex != 2 {
                return Err("a new namespace does not count from 2");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/iface", smoke_namespaces_count_their_own_devices);

    /// `__dev_change_net_namespace`: a device keeps its number where that is free,
    /// gets a new one where it is not, or the one that the request names.
    fn smoke_moved_device_keeps_a_free_number() -> TestResult {
        with_namespaces(|| {
            let make = |net, name| dummy(net, name, 0).map_err(|_| "a dummy refused");
            let (near, far) = (make(NET, "idxa")?, make(OTHER, "idxb")?);
            let move_to = |net, want| dev_change_net_namespace_as(&near.name, net, None, want);
            let place = || lookup_uid(near.uid).map(|dev| (dev.net_ns_id, dev.ifindex));
            if move_to(OTHER, Some(far.ifindex)) != Err(EBUSY)
                || move_to(OTHER, Some(LOOPBACK_IFINDEX)) != Err(EBUSY)
                || place() != Some((NET, 2))
            {
                return Err("a move to a number in use not -EBUSY");
            }
            move_to(OTHER, None).map_err(|_| "a move refused")?;
            if place() != Some((OTHER, 3)) || by_index_in(NET, 2).is_some() {
                return Err("a device whose number is taken did not get the next one");
            }
            if by_index_in(OTHER, 2).map(|dev| dev.uid) != Some(far.uid) {
                return Err("the move changed another device");
            }
            move_to(NET, None).map_err(|_| "a move back refused")?;
            if place() != Some((NET, 3)) {
                return Err("a device lost a number that is free");
            }
            move_to(OTHER, Some(77)).map_err(|_| "a move to a free number refused")?;
            if place() != Some((OTHER, 77)) {
                return Err("a device did not get the number of the request");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/iface", smoke_moved_device_keeps_a_free_number);

    /// `dev_get_iflink` and `get_link_net` of a device on another one: both follow
    /// that one when it moves and gets another number.
    fn smoke_link_number_is_one_of_the_links_namespace() -> TestResult {
        with_namespaces(|| {
            iface::register(CARD, MAC, discard);
            let card = iface::lookup(CARD).ok_or("no card")?;
            let ops = link_ops::rtnl_link_ops_get("vlan").ok_or("no vlan kind")?;
            let req = LinkReq {
                ifname: Some("idxvlan0"),
                link: Some(card.ifindex),
                ..LinkReq::default()
            };
            let name = (ops.newlink)(&req, Some(VLAN)).map_err(|_| "no vlan")?;
            let link = || (ops.get_link_net)(&name).zip((ops.get_iflink)(&name));
            let before = link();
            // The number that the link gets is that of the VLAN device itself here.
            let own = iface::ifindex_of(&name).ok_or("the vlan is gone")?;
            let moved = dev_change_net_namespace_as(CARD, NET, None, Some(own));
            let after = link();
            let on_card = crate::vlan::vlan_dev_info(&name).map(|info| info.0) == Some(card.uid);
            let _ = ops.dellink.ok_or("no dellink")?(&name);
            if before != Some((0, card.ifindex)) || moved != Ok(()) {
                return Err("a vlan's link is not the card");
            }
            if after != Some((NET, own)) || !on_card {
                return Err("a vlan's link did not follow the card");
            }
            Ok(())
        })
    }
    kernel_test_in!("net/iface", smoke_link_number_is_one_of_the_links_namespace);

    /// An XDP redirect names a device of the namespace of the frame's device
    /// (`dev_get_by_index_rcu(dev_net(dev), ifindex)`), and keeps to it.
    fn smoke_redirect_target_is_one_of_the_frames_namespace() -> TestResult {
        with_namespaces(|| {
            iface::register(CARD, MAC, discard);
            let card = iface::lookup(CARD).ok_or("no card")?;
            let make = |net, name| dummy(net, name, 0).map_err(|_| "a dummy refused");
            let (near, far) = (make(NET, "idxa")?, make(OTHER, "idxb")?);
            let target = |key: &str, number| {
                let port = redirect_port(key, number);
                lookup_port(port).map(|dev| dev.uid)
            };
            if target(CARD, card.ifindex) != Some(card.uid)
                || target(&near.name, 2) != Some(near.uid)
                || target(&far.name, 2) != Some(far.uid)
            {
                return Err("a number names a device of another namespace");
            }
            let lo = by_index_in(NET, LOOPBACK_IFINDEX).ok_or("no lo")?;
            if target(&near.name, LOOPBACK_IFINDEX) != Some(lo.uid)
                || target(&near.name, 3).is_some()
                || target(&near.name, near.uid.port()).is_some()
                || target(CARD, 0).is_some()
            {
                return Err("a number that no device has names one");
            }
            // The port of a device stays its own.
            let port = port_of(&near.name).ok_or("no port")?;
            dev_change_net_namespace_as(&near.name, OTHER, None, None).map_err(|_| "no move")?;
            if lookup_port(port).map(|dev| dev.uid) != Some(near.uid)
                || lookup_port(near.uid.port()).map(|dev| dev.net_ns_id) != Some(OTHER)
            {
                return Err("a target changed with the number of its device");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "net/iface",
        smoke_redirect_target_is_one_of_the_frames_namespace
    );

    /// `xa_alloc_cyclic`: the search goes on from the last number, and after
    /// `INT_MAX` from 2.
    fn smoke_numbers_go_round() -> TestResult {
        let last = i32::MAX as u32;
        let cases: [(&[u32], u32, u32); 6] = [
            (&[1], 2, 2),
            (&[1, 3, 2, 5], 2, 4),
            (&[1, 2], 9, 9),
            (&[1, last], last, 2),
            (&[1, 2, 3], last + 1, 4),
            (&[1], last, last),
        ];
        for (used, next, want) in cases {
            if next_free(&used.iter().copied().collect(), next) != want {
                return TestResult::Fail("a wrong number for the next device");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_numbers_go_round);
}
