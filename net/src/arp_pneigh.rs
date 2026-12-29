// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Proxy neighbours of IPv4 (`struct pneigh_entry` of `arp_tbl`, net/core/neighbour.c and
//! net/ipv4/arp.c of Linux v7.4): a device that forwards answers ARP requests for an
//! address that a program has entered (`ip neigh add proxy <address> dev <device>`), if it
//! would send packets for it out of another device. An entry without a device is for all.

use alloc::vec::Vec;

use narf_lib::errno::{ENOBUFS, ENODEV};
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::per_net::PerNet;

/// The most that a namespace other than the initial one has. Linux has no number, and
/// charges their memory to nobody.
const MOST: usize = 4096;

/// An address that this host answers for.
#[derive(Clone, Debug)]
pub(crate) struct Proxy4 {
    /// The device, or `None` for every one.
    pub(crate) iface: Option<TcbString>,
    pub(crate) ip: [u8; 4],
    /// `NTF_*`.
    pub(crate) flags: u8,
    /// Who entered it (`NDA_PROTOCOL`), 0 for one that did not say.
    pub(crate) protocol: u8,
    /// It outlasts the carrier of its device.
    pub(crate) permanent: bool,
}

impl Proxy4 {
    /// `pneigh_lookup`: whether it is for `ip` on `iface`.
    fn covers(&self, iface: Option<&str>, ip: [u8; 4]) -> bool {
        self.ip == ip && (self.iface.is_none() || self.is_on(iface))
    }

    fn is_on(&self, iface: Option<&str>) -> bool {
        self.iface.as_deref() == iface
    }
}

static PROXIES: PerNet<TcbVec<Proxy4>> = PerNet::new(TcbVec::new());

/// `pneigh_create`: `proxy` is answered for from now on. An entry that covers it already
/// takes its flags, and the protocol if there is one.
pub(crate) fn enter(net_ns_id: u64, proxy: Proxy4) -> Result<(), i32> {
    let (iface, ip) = (proxy.iface.clone(), proxy.ip);
    let iface = iface.as_deref();
    {
        let table = PROXIES.of_mut(net_ns_id);
        let mut table = table.lock();
        if let Some(known) = table.iter_mut().find(|known| known.covers(iface, ip)) {
            (known.flags, known.permanent) = (proxy.flags, proxy.permanent);
            if proxy.protocol != 0 {
                known.protocol = proxy.protocol;
            }
            return Ok(());
        }
        if net_ns_id != 0 && table.len() >= MOST {
            return Err(ENOBUFS as i32);
        }
        table.push(proxy);
    }
    // NETDEV_UNREGISTER, which takes the entry away, may have come before it.
    if iface.is_some_and(|iface| crate::iface::lookup_in(net_ns_id, iface).is_none()) {
        remove(net_ns_id, iface, ip);
        return Err(ENODEV as i32);
    }
    Ok(())
}

/// `pneigh_delete`: returns whether there was an entry for `ip` on just `iface`.
pub(crate) fn remove(net_ns_id: u64, iface: Option<&str>, ip: [u8; 4]) -> bool {
    let table = PROXIES.of(net_ns_id);
    let mut table = table.lock();
    let before = table.len();
    table.retain(|proxy| proxy.ip != ip || !proxy.is_on(iface));
    table.len() != before
}

/// `pneigh_lookup`: whether `ip` is answered for on `iface`.
pub(crate) fn is_entered(net_ns_id: u64, iface: &str, ip: [u8; 4]) -> bool {
    let table = PROXIES.of(net_ns_id);
    let table = table.lock();
    table.iter().any(|proxy| proxy.covers(Some(iface), ip))
}

/// `pneigh_ifdown`: the entries of the device go, but for the permanent ones where
/// `spare_permanent`.
pub(crate) fn device_down(net_ns_id: u64, iface: &str, spare_permanent: bool) {
    let table = PROXIES.of(net_ns_id);
    let stays = |p: &Proxy4| !p.is_on(Some(iface)) || (spare_permanent && p.permanent);
    table.lock().retain(stays);
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    PROXIES.remove(net_ns_id);
}

/// The next few entries behind the first `from`, in the order in which they came.
pub(crate) fn list_from(net_ns_id: u64, from: usize) -> Vec<Proxy4> {
    const TAKEN: usize = 32;
    let table = PROXIES.of(net_ns_id);
    let table = table.lock();
    table.iter().skip(from).take(TAKEN).cloned().collect()
}
