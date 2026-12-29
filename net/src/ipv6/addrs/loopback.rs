// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `::1` of `lo` (`init_loopback`, net/ipv6/addrconf.c of v7.4). The table of addresses
//! does not have it until somebody changes it or takes it away. From then on it is there
//! as any other, or not at all, until `lo` is set up again.

use alloc::collections::BTreeSet;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::SharedRegistryLock;

use super::*;
use crate::ipv6::conf;
use crate::netlink_route::RTM_DELADDR;

/// The namespaces whose `::1` is as the table says.
static CHANGED: SharedRegistryLock<BTreeSet<u64>> = SharedRegistryLock::new(BTreeSet::new());
/// Whether there was ever one.
static ANY_CHANGED: AtomicBool = AtomicBool::new(false);

fn is_changed(net_ns_id: u64) -> bool {
    ANY_CHANGED.load(Ordering::Acquire) && CHANGED.lock().contains(&net_ns_id)
}

/// Whether `lo` of the namespace is up, as that of the initial namespace always is, and has
/// IPv6.
fn is_up(net_ns_id: u64) -> bool {
    let up = net_ns_id == 0 || crate::iface::namespace_loopback(net_ns_id).is_none_or(|lo| lo.up);
    up && !conf::is_disabled(net_ns_id, "lo")
}

/// Whether the namespace has a `::1` that the table of addresses does not have.
pub(crate) fn is_built_in(net_ns_id: u64) -> bool {
    !is_changed(net_ns_id) && is_up(net_ns_id)
}

/// Whether the `lo` of the namespace has `::1` (`init_loopback` on NETDEV_UP,
/// `addrconf_ifdown` on NETDEV_DOWN): it is up, as that of the initial namespace always
/// is, IPv6 is not disabled on it, and nobody took the address away.
pub fn has_loopback(net_ns_id: u64) -> bool {
    is_up(net_ns_id) && (!is_changed(net_ns_id) || has_in_use(net_ns_id, "lo", &LOOPBACK))
}

/// Whether `addr` is `::1` and that is an address in the namespace: IPv6 is not disabled
/// on its `lo`, and nobody took it away.
pub fn is_loopback_in(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    *addr == LOOPBACK
        && !conf::is_disabled(net_ns_id, "lo")
        && (!is_changed(net_ns_id) || has_in_use(net_ns_id, "lo", &LOOPBACK))
}

/// Somebody changes the `::1` of the namespace or takes it away: the table has it from now
/// on.
pub(super) fn enter_in_table(net_ns_id: u64) {
    if !is_built_in(net_ns_id) {
        return;
    }
    let new = NamespacedAddr {
        announce: false,
        proto: IFAPROT_KERNEL_LO,
        ..NamespacedAddr::new(net_ns_id, loopback_ifaddr(), None, monotonic_ns())
    };
    let first = CHANGED.lock().insert(net_ns_id);
    ANY_CHANGED.store(true, Ordering::Release);
    if first {
        enter(&mut ADDRS.of_mut(net_ns_id).lock(), new);
    }
}

/// `init_loopback`: `lo` is set up, and has `::1` as it was at first.
pub(super) fn set_up(net_ns_id: u64) {
    if !is_changed(net_ns_id) {
        return;
    }
    let its = |e: &NamespacedAddr| e.addr.iface == "lo" && e.addr.addr == LOOPBACK;
    ADDRS.of(net_ns_id).lock().retain(|e| !its(e));
    CHANGED.lock().remove(&net_ns_id);
}

/// `lo` of a namespace of its own was set up or down, or IPv6 enabled or disabled on it:
/// the listeners are told of its `::1`. The table of addresses tells of one that it has.
pub(crate) fn came_or_went(net_ns_id: u64, came: bool) {
    if is_changed(net_ns_id) {
        return;
    }
    changed(net_ns_id, Counted::Ipv6);
    let kind = if came { RTM_NEWADDR } else { RTM_DELADDR };
    events::tell(net_ns_id, kind, &loopback_ifaddr().into());
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    if is_changed(net_ns_id) {
        CHANGED.lock().remove(&net_ns_id);
    }
}
