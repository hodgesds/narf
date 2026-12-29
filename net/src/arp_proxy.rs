// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The requests that a device answers for another host, and that wait before they are
//! (`tbl->proxy_queue` of `arp_tbl`; `pneigh_enqueue`, `neigh_proxy_process`,
//! net/core/neighbour.c of Linux v7.4), and what the events of a device mean for its
//! neighbours and for theirs (`arp_netdev_event`, net/ipv4/arp.c, and `inetdev_event`,
//! net/ipv4/devinet.c).

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_conf::{self as conf, Key};
use narf_lib::sysctl::neigh4::{Var, ARP};
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface::NetIfaceSnapshot;
use crate::netdev_notifier as nn;
use crate::pkt::{self, ArpPacket, ARP_PAYLOAD_LEN};

#[derive(Clone, Debug)]
struct Waiting {
    due_ns: u64,
    net_ns_id: u64,
    iface: TcbString,
    request: [u8; ARP_PAYLOAD_LEN],
}

static WAITING: IrqSafeSpinLock<TcbVec<Waiting>> = IrqSafeSpinLock::new(TcbVec::new());

/// Whether `dev` lets others answer first (`proxy_delay`).
pub(crate) fn waits(dev: &NetIfaceSnapshot) -> bool {
    ARP.count(dev.net_ns_id, &dev.name, Var::ProxyDelay) != 0
}

/// `pneigh_enqueue`: `dev` answers `request` after a random part of `proxy_delay`, if no
/// more than `proxy_qlen` wait there.
pub(crate) fn answer_later(dev: &NetIfaceSnapshot, request: &ArpPacket) {
    let mut body = [0; ARP_PAYLOAD_LEN];
    if pkt::write_arp(&mut body, request).is_none() {
        return;
    }
    let below = ARP.count(dev.net_ns_id, &dev.name, Var::ProxyDelay).max(1);
    let most = ARP.count(dev.net_ns_id, &dev.name, Var::ProxyQlen) as usize;
    let wait_ms = crate::ipv6::addrs::random_below(u64::from(below));
    let due_ns = monotonic_ns().saturating_add(wait_ms * 1_000_000);
    {
        let mut waiting = WAITING.lock();
        let of_device = |w: &&Waiting| w.iface.as_str() == dev.name;
        if waiting.iter().filter(of_device).count() > most {
            return;
        }
        waiting.push(Waiting {
            due_ns,
            net_ns_id: dev.net_ns_id,
            iface: TcbString::from(dev.name.as_str()),
            request: body,
        });
    }
    crate::ipv6::timer::arm_at(due_ns);
}

/// `neigh_proxy_process`: answer what is due at `now_ns`. Returns when the next one is.
pub(crate) fn timer_pass(now_ns: u64) -> Option<u64> {
    let mut due = alloc::vec::Vec::new();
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
        // `netif_running`. What the request meets now decides.
        let dev = crate::iface::lookup_in(w.net_ns_id, &w.iface);
        if dev.is_some_and(|dev| dev.link_up) {
            crate::tcp_stack::answer_now(w.net_ns_id, &w.iface, &w.request);
        }
    }
    next
}

/// `tbl->proxy_queue.qlen` of a namespace.
pub(crate) fn waiting_in(net_ns_id: u64) -> usize {
    let waiting = WAITING.lock();
    let ours = waiting.iter().filter(|w| w.net_ns_id == net_ns_id);
    ours.count()
}

/// `pneigh_queue_purge`.
fn forget_waiting(iface: &str) {
    WAITING.lock().retain(|w| w.iface.as_str() != iface);
}

/// The neighbours of a device with another hardware address, one that is down and, by
/// `arp_evict_nocarrier`, one without carrier are not the ones that it knew. With
/// `arp_notify` a device that comes up, or has another hardware address, tells the link of
/// its addresses.
fn netdevice_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    match event {
        nn::NETDEV_CHANGEADDR => {
            crate::arp_cache::flush(&dev.name, false);
            crate::route::cache_flush(dev.net_ns_id);
            // The address of the sender goes with the way here.
            crate::ipv6::route::cache_flush(dev.net_ns_id);
        }
        // `fib_netdev_event`. IPv6 looks itself.
        nn::NETDEV_CHANGEMTU => {
            let old = info.old_mtu.unwrap_or(dev.mtu);
            crate::ip_pmtu::device_mtu_changed(&dev.name, dev.mtu, old);
            crate::route::cache_flush(dev.net_ns_id);
        }
        nn::NETDEV_CHANGENAME => {
            crate::route::cache_flush(dev.net_ns_id);
            crate::ipv6::route::cache_flush(dev.net_ns_id);
        }
        nn::NETDEV_CHANGE => {
            if dev.no_carrier() && conf::everywhere(&dev.name, Key::ArpEvictNocarrier) {
                crate::arp_cache::flush(&dev.name, true);
                crate::arp_pneigh::device_down(dev.net_ns_id, &dev.name, true);
                forget_waiting(&dev.name);
            }
        }
        // `arp_ifdown`.
        nn::NETDEV_DOWN | nn::NETDEV_UNREGISTER => {
            crate::arp_cache::flush(&dev.name, false);
            crate::arp_pneigh::device_down(dev.net_ns_id, &dev.name, false);
            forget_waiting(&dev.name);
        }
        _ => {}
    }
    let tells = matches!(event, nn::NETDEV_UP | nn::NETDEV_CHANGEADDR);
    if tells && dev.link_up && dev.name != "lo" && conf::larger(&dev.name, Key::ArpNotify) != 0 {
        for held in crate::ifaddr::iface_addrs(&dev.name) {
            crate::arp_cache::send_gratuitous_arp(&dev.name, held.addr.0);
        }
    }
    nn::NOTIFY_DONE
}

static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: netdevice_event,
    priority: 0,
};

/// `arp_init`.
pub(crate) fn init() {
    let _ = nn::register_netdevice_notifier(&NOTIFIER);
}
