// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Proxy neighbours (`struct pneigh_entry`, net/core/neighbour.c, and what net/ipv6/ndisc.c
//! does with them, of v7.4): this host answers for an address that a node on another link
//! has. A program enters them (`ip -6 neigh add proxy <address> dev <device>`), and they
//! are answered for on a device that forwards, where `net.ipv6.conf.{all,<dev>}.proxy_ndp`
//! says so. The addresses that this host shares with others ([`anycast`]) are answered for
//! in the same way.

use alloc::vec::Vec;

use narf_lib::errno::{ENOBUFS, ENODEV};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_scheduler::narf_time::monotonic_ns;

use super::ndp::{self, NdRxResult};
use super::{addrs, anycast, conf, mcast};
use crate::iface;
use crate::per_net::PerNet;
use crate::pkt_ipv6::{NA_FLAG_ROUTER, NA_FLAG_SOLICITED};

/// `NTF_ROUTER`: the node is a router.
const NTF_ROUTER: u8 = 0x80;

/// The most that a namespace other than the initial one has. Linux has no number, and
/// charges their memory to nobody.
const MOST: usize = 4096;

/// An address that this host answers for on `iface`.
#[derive(Clone, Debug)]
pub(crate) struct Proxy {
    pub(crate) iface: TcbString,
    pub(crate) ip: [u8; 16],
    /// `NTF_*`.
    pub(crate) flags: u8,
    /// Who entered it (`NDA_PROTOCOL`), 0 for one that did not say.
    pub(crate) protocol: u8,
}

impl Proxy {
    fn is(&self, iface: &str, ip: &[u8; 16]) -> bool {
        self.iface.as_str() == iface && self.ip == *ip
    }
}

static PROXIES: PerNet<TcbVec<Proxy>> = PerNet::new(TcbVec::new());

/// `pneigh_create`: `proxy` is answered for from now on. One that is there takes the flags,
/// and the protocol if there is one. The device joins the group that is asked for the
/// address (`pndisc_constructor`).
pub(crate) fn enter(net_ns_id: u64, proxy: Proxy) -> Result<(), i32> {
    if !conf::is_there(net_ns_id, &proxy.iface) {
        return Err(ENOBUFS as i32);
    }
    let (iface, ip) = (proxy.iface.clone(), proxy.ip);
    {
        let table = PROXIES.of_mut(net_ns_id);
        let mut table = table.lock();
        if let Some(known) = table.iter_mut().find(|known| known.is(&iface, &ip)) {
            known.flags = proxy.flags;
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
    mcast::solicited(net_ns_id, &iface, &ip, true);
    // NETDEV_UNREGISTER, which takes the entry away, may have come before it.
    if !conf::is_registered(net_ns_id, &iface) {
        remove(net_ns_id, &iface, &ip);
        return Err(ENODEV as i32);
    }
    Ok(())
}

/// `pneigh_delete`: returns whether `ip` was answered for on `iface`.
pub(crate) fn remove(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> bool {
    let removed = {
        let table = PROXIES.of(net_ns_id);
        let mut table = table.lock();
        let before = table.len();
        table.retain(|proxy| !proxy.is(iface, ip));
        table.len() != before
    };
    if removed {
        mcast::solicited(net_ns_id, iface, ip, false);
    }
    removed
}

/// `pneigh_ifdown`: the device goes down, and its proxy neighbours go.
pub(super) fn device_down(net_ns_id: u64, iface: &str) {
    let mut gone = Vec::new();
    PROXIES.of(net_ns_id).lock().retain(|proxy| {
        let stays = proxy.iface.as_str() != iface;
        if !stays {
            gone.push(proxy.ip);
        }
        stays
    });
    for ip in &gone {
        mcast::solicited(net_ns_id, iface, ip, false);
    }
    WAITING
        .lock()
        .retain(|w| w.net_ns_id != net_ns_id || w.iface.as_str() != iface);
}

/// Forget those of a device that is unregistered, whose groups went with it.
pub(super) fn remove_interface(iface: &str) {
    PROXIES.for_each(|table| table.retain(|proxy| proxy.iface.as_str() != iface));
    WAITING.lock().retain(|w| w.iface.as_str() != iface);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    PROXIES.remove(net_ns_id);
    WAITING.lock().retain(|w| w.net_ns_id != net_ns_id);
}

/// `pneigh_lookup`: the flags of the entry for `ip` on `iface`.
pub(crate) fn find(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> Option<u8> {
    let table = PROXIES.of(net_ns_id);
    let table = table.lock();
    let known = table.iter().find(|proxy| proxy.is(iface, ip));
    known.map(|proxy| proxy.flags)
}

/// The next few entries behind the first `from`, in the order in which they came.
pub(crate) fn list_from(net_ns_id: u64, from: usize) -> Vec<Proxy> {
    const TAKEN: usize = 32;
    let table = PROXIES.of(net_ns_id);
    let table = table.lock();
    table.iter().skip(from).take(TAKEN).cloned().collect()
}

/// `ndisc_recv_na`, `ip6_forward`: whether what is answered for on `iface` is, with
/// `conf.all` as Linux asks it there.
pub(crate) fn is_proxied(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> bool {
    sysctl::all(net_ns_id, Key::ProxyNdp) != 0 && find(net_ns_id, iface, ip).is_some()
}

/// A solicitation for an address that is none of the device.
#[derive(Clone, Copy, Debug)]
pub(super) struct Asked {
    /// Who asks, `::` for one that wants the address for itself.
    pub(super) source: [u8; 16],
    pub(super) target: [u8; 16],
    /// Its hardware address, if it has given it.
    pub(super) lladdr: Option<[u8; 6]>,
    /// It has asked a group.
    pub(super) to_group: bool,
}

/// `tbl->proxy_queue`: a solicitation that is answered later, so that the node itself, or
/// another that answers for it, comes first.
#[derive(Clone, Debug)]
struct Waiting {
    due_ns: u64,
    net_ns_id: u64,
    iface: TcbString,
    asked: Asked,
}

static WAITING: IrqSafeSpinLock<TcbVec<Waiting>> = IrqSafeSpinLock::new(TcbVec::new());

/// `tbl->proxy_queue.qlen` of a namespace.
pub(crate) fn waiting_in(net_ns_id: u64) -> usize {
    let waiting = WAITING.lock();
    let ours = waiting.iter().filter(|w| w.net_ns_id == net_ns_id);
    ours.count()
}

/// `ndisc_recv_ns` for an address that is none of the device alone: whether it is answered
/// for there, as an anycast address of the device or as a proxy neighbour, and whether the
/// node that has it is a router.
fn answered_for(net_ns_id: u64, iface: &str, target: &[u8; 16]) -> Option<bool> {
    let forwards = sysctl::device_in(net_ns_id, iface, Key::Forwarding) != 0;
    if anycast::is_held(net_ns_id, Some(iface), target) {
        return Some(forwards);
    }
    if !forwards || !sysctl::is_on(net_ns_id, iface, Key::ProxyNdp) {
        return None;
    }
    find(net_ns_id, iface, target).map(|flags| flags & NTF_ROUTER != 0)
}

/// `ndisc_recv_ns`: somebody on the link of `iface` asks for an address that is none of
/// the device alone. Whoever asked a group waits for a random time below `proxy_delay`, and not
/// more than `proxy_qlen` wait.
pub(super) fn asked(net_ns_id: u64, iface: &str, asked: Asked) -> NdRxResult {
    let Some(router) = answered_for(net_ns_id, iface, &asked.target) else {
        return NdRxResult::Ignored;
    };
    let delay_ms = neigh6::count(net_ns_id, iface, Var::ProxyDelay);
    if !asked.to_group || delay_ms == 0 {
        return answer(net_ns_id, iface, &asked, router);
    }
    let wait_ms = addrs::random_below(u64::from(delay_ms));
    let due_ns = monotonic_ns().saturating_add(wait_ms * 1_000_000);
    {
        let mut waiting = WAITING.lock();
        let of_device = |w: &&Waiting| w.net_ns_id == net_ns_id && w.iface.as_str() == iface;
        let others = waiting.iter().filter(of_device).count();
        if others > neigh6::count(net_ns_id, iface, Var::ProxyQlen) as usize {
            return NdRxResult::Ignored;
        }
        waiting.push(Waiting {
            due_ns,
            net_ns_id,
            iface: TcbString::from(iface),
            asked,
        });
    }
    super::timer::arm_at(due_ns);
    NdRxResult::Updated
}

/// `ndisc_send_na` for an address that a `router` has, or some other node: from an address
/// of this host alone, and one that overrides nothing, as others may answer too.
fn answer(net_ns_id: u64, iface: &str, asked: &Asked, router: bool) -> NdRxResult {
    let wants_it = asked.source == [0; 16];
    let to = if wants_it {
        addrs::ALL_NODES_MULTICAST
    } else {
        asked.source
    };
    let mut says = if router { NA_FLAG_ROUTER } else { 0 };
    if !wants_it {
        says |= NA_FLAG_SOLICITED;
        ndp::count_question(net_ns_id, asked.to_group);
        if asked.lladdr.is_some() {
            ndp::heard_solicitation(net_ns_id, iface, asked.source, asked.lladdr);
        } else if asked.to_group && !ndp::is_known(net_ns_id, iface, &asked.source) {
            return NdRxResult::Ignored;
        }
    }
    let Some(own) = addrs::source_for(net_ns_id, iface, &to) else {
        return NdRxResult::Ignored;
    };
    let mac = iface::mac_in(net_ns_id, iface).filter(|_| asked.to_group);
    NdRxResult::SendBody {
        body: ndp::advertisement(says, asked.target, mac),
        src_ip: own,
        dst_ip: to,
        dst_mac: asked.lladdr,
    }
}

/// `neigh_proxy_process`: send the answers that are due at `now_ns`. Returns when the
/// next one is.
pub(crate) fn timer_pass(now_ns: u64) -> Option<u64> {
    let mut due = Vec::new();
    let mut next: Option<u64> = None;
    WAITING.lock().retain(|w| {
        if w.due_ns <= now_ns {
            due.push(w.clone());
            return false;
        }
        next = Some(next.map_or(w.due_ns, |at| at.min(w.due_ns)));
        true
    });
    for w in &due {
        // It may not be answered for any more.
        if let Some(router) = answered_for(w.net_ns_id, &w.iface, &w.asked.target) {
            let answer = answer(w.net_ns_id, &w.iface, &w.asked, router);
            crate::ipv6_stack::send_neighbour_answer(w.net_ns_id, &w.iface, answer);
        }
    }
    next
}
