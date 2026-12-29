// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ipvlan devices of one lower device (`struct ipvl_port`) and the packets
//! that go between them, it and the wire (`drivers/net/ipvlan/ipvlan_core.c`,
//! `ipvlan_l3s.c`).
//!
//! The address tables of the IP stacks say which device has an address; there is
//! no second table (`port->hlhead`) to keep equal to them.

use crate::tcb_map::TcbMap;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::{TcbDeque, TcbVec};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use super::{
    by_id, Dev, IPVLAN_F_PRIVATE, IPVLAN_F_VEPA, IPVLAN_MODE_L2, IPVLAN_MODE_L3, IPVLAN_MODE_L3S,
};
use crate::iface::{self, DevUid, NetIfaceSnapshot, RxHandlerResult, TxSkbInfo};
use crate::ipv4::Ipv4Addr;
use crate::ipv6::addrs;
use crate::ipv6::route::{find_preferring_in, Flow6, NextHop};
use crate::macvlan::filter::{McFilter, RxMode};
use crate::macvlan::port::{completed, count_rx, dev_forward_skb, mac_at, xmit_lower, Skb, Target};
use crate::netfilter::{ipv6_passes, Verdict, HOOKS_OUT};
use crate::pkt::{ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN};
use crate::rx_core::eth_proto;
use crate::softnet;

/// `IPVLAN_QBACKLOG_LIMIT`.
const IPVLAN_QBACKLOG_LIMIT: usize = 1000;

/// `struct ipvl_dev`.
#[derive(Debug)]
pub(super) struct Slave {
    /// The cookie of the device's transmit hook.
    pub(super) id: u64,
    pub(super) uid: DevUid,
    pub(super) name: Arc<str>,
    /// `dev->dev_id`: tells devices with one address apart.
    pub(super) dev_id: u32,
    /// `IFF_UP`: the device's addresses count.
    pub(super) up: bool,
    /// `dev_net(dev)` since the device was opened; one that moves is closed.
    pub(super) net_ns_id: u64,
    /// The groups the device receives.
    pub(super) mc_filter: McFilter,
    /// What the lower device has from this one.
    pub(super) held: RxMode,
}

/// What changes in a [`Port`].
#[derive(Debug)]
pub(super) struct PortState {
    pub(super) mode: u16,
    pub(super) flags: u16,
    dev_id_start: u32,
    /// `ipvlans`, in the order of their creation.
    pub(super) slaves: TcbVec<Slave>,
}

impl PortState {
    pub(super) fn slave_mut(&mut self, id: u64) -> Option<&mut Slave> {
        self.slaves.iter_mut().find(|slave| slave.id == id)
    }

    /// `ida_alloc_range` from `dev_id_start`, which goes round.
    pub(super) fn next_dev_id(&mut self) -> Option<u32> {
        const END: u32 = 0xfffe;
        let start = self.dev_id_start;
        let used = |id: &u32| self.slaves.iter().any(|slave| slave.dev_id == *id);
        let id = (start..END).chain(1..start).find(|id| !used(id))?;
        self.dev_id_start = if id + 1 == END { 1 } else { id + 1 };
        Some(id)
    }
}

/// `struct ipvl_port`: a lower device with ipvlan devices.
#[derive(Debug)]
pub(super) struct Port {
    pub(super) dev: DevUid,
    /// The kernel's own name of the lower device.
    pub(super) dev_name: String,
    pub(super) state: IrqSafeSpinLock<PortState>,
    /// `backlog`: groups and broadcasts, of either direction.
    backlog: IrqSafeSpinLock<TcbDeque<Queued>>,
}

static PORTS: IrqSafeSpinLock<TcbMap<DevUid, TcbArc<Port>>> = IrqSafeSpinLock::new(TcbMap::new());
static NR_PORTS: AtomicUsize = AtomicUsize::new(0);

/// `ipvlan_port_get_rcu`.
pub(super) fn port_of(dev: DevUid) -> Option<TcbArc<Port>> {
    if NR_PORTS.load(Ordering::Acquire) == 0 {
        return None;
    }
    PORTS.lock().get(&dev).cloned()
}

/// `ipvlan_port_create`: `EINVAL` for a device that is not an Ethernet one,
/// `EBUSY` for one with another `rx_handler`.
pub(super) fn port_create(lower: &NetIfaceSnapshot) -> Result<TcbArc<Port>, i32> {
    if lower.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(super::EINVAL);
    }
    iface::netdev_rx_handler_register(&lower.name, ipvlan_handle_frame)?;
    let port = TcbArc::new(Port {
        dev: lower.uid,
        dev_name: lower.name.clone(),
        state: IrqSafeSpinLock::new(PortState {
            mode: IPVLAN_MODE_L3,
            flags: 0,
            dev_id_start: 1,
            slaves: TcbVec::new(),
        }),
        backlog: IrqSafeSpinLock::new(TcbDeque::new()),
    });
    let mut ports = PORTS.lock();
    ports.insert(lower.uid, port.clone());
    NR_PORTS.store(ports.len(), Ordering::Release);
    Ok(port)
}

/// `ipvlan_port_destroy`, once the last ipvlan device of `port` is gone.
pub(super) fn port_destroy(port: &Port) {
    {
        let mut ports = PORTS.lock();
        if ports.remove(&port.dev).is_none() {
            return;
        }
        NR_PORTS.store(ports.len(), Ordering::Release);
    }
    iface::netdev_rx_handler_unregister(&port.dev_name);
    let waiting = core::mem::take(&mut *port.backlog.lock());
    drop(waiting);
}

/// An address that an ipvlan device can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Addr {
    /// The devices that have it, by the kernel's own names.
    fn holders(&self) -> Vec<String> {
        match self {
            Self::V4(addr) => crate::ifaddr::holders(Ipv4Addr(*addr)),
            Self::V6(addr) => addrs::holders(addr),
        }
    }
}

/// `ipvlan_get_L3_hdr` and the address that `ipvlan_addr_lookup` compares: the
/// receiver's (`dest`) or the sender's in a packet of protocol `proto`. For a
/// Neighbor Solicitation it is the target.
fn l3_addr(proto: u16, body: &[u8], dest: bool) -> Option<Addr> {
    const NEXTHDR_ICMP: u8 = 58;
    const NDISC_NEIGHBOUR_SOLICITATION: u8 = 135;
    let v4 = |at: usize| Some(Addr::V4(body.get(at..at + 4)?.try_into().ok()?));
    let v6 = |at: usize| Some(Addr::V6(body.get(at..at + 16)?.try_into().ok()?));
    let len = |at: usize| usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    match proto {
        ETHERTYPE_ARP if body.len() >= 28 => v4(if dest { 24 } else { 14 }),
        ETHERTYPE_IPV4 if body.len() >= 20 => {
            let ihl = usize::from(body[0] & 0xf) * 4;
            let whole = ihl >= 20 && len(2) >= ihl && body.len() >= len(2);
            if body[0] >> 4 != 4 || !whole {
                return None;
            }
            v4(if dest { 16 } else { 12 })
        }
        ETHERTYPE_IPV6 if body.len() >= 40 => {
            if body[0] >> 4 != 6 || body.len() < 40 + len(4) {
                return None;
            }
            let asks = body[6] == NEXTHDR_ICMP
                && body.len() >= 64
                && body[40] == NDISC_NEIGHBOUR_SOLICITATION;
            v6(match (asks, dest) {
                (true, _) => 48,
                (false, true) => 24,
                (false, false) => 8,
            })
        }
        _ => None,
    }
}

/// [`l3_addr`] of an Ethernet frame.
fn frame_addr(frame: &[u8], dest: bool) -> Option<Addr> {
    l3_addr(eth_proto(frame, 12), frame.get(ETH_HDR_LEN..)?, dest)
}

impl Port {
    pub(super) fn mode(&self) -> (u16, u16) {
        let state = self.state.lock();
        (state.mode, state.flags)
    }

    /// The kernel's own names of the devices.
    pub(super) fn names(&self) -> Vec<Arc<str>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.state.lock(),
            |state| state.slaves.len(),
            |state, names| names.extend(state.slaves.iter().map(|s| s.name.clone())),
        )
    }

    /// `ipvlan_addr_busy`.
    pub(super) fn has(&self, addr: &Addr) -> bool {
        let holders = addr.holders();
        let state = self.state.lock();
        let mut names = state.slaves.iter().map(|slave| &*slave.name);
        names.any(|name| holders.iter().any(|holder| holder == name))
    }

    /// `ipvlan_ht_addr_lookup`: the running device that has `addr`. What is
    /// configured on other devices, and in namespaces without a device of this
    /// port, costs no time here.
    fn lookup(&self, addr: Option<Addr>) -> Option<Target> {
        let addr = addr?;
        // The locks of the address tables are not taken with this one held.
        let mut running: Vec<(u64, Target)> = narf_lib::sync::snapshot_pre_reserved(
            || self.state.lock(),
            |state| state.slaves.iter().filter(|slave| slave.up).count(),
            |state, running| {
                let up = state.slaves.iter().filter(|slave| slave.up);
                running.extend(up.map(|s| (s.net_ns_id, (s.uid, s.name.clone()))));
            },
        );
        let at = match &addr {
            Addr::V4(addr) => {
                let names = running.iter().map(|(_, (_, name))| &**name);
                crate::ifaddr::position_of(Ipv4Addr(*addr), names)?
            }
            Addr::V6(addr) => {
                let mut holders: BTreeMap<u64, Vec<String>> = BTreeMap::new();
                running.iter().position(|(ns, (_, name))| {
                    let holders = holders
                        .entry(*ns)
                        .or_insert_with(|| addrs::holders_in(*ns, addr));
                    holders.iter().any(|holder| **holder == **name)
                })?
            }
        };
        Some(running.swap_remove(at).1)
    }

    /// `ipvlan_rcv_frame` of a frame from this machine.
    fn deliver(&self, (uid, name): &Target, frame: &[u8], meta: &crate::TxMeta) -> Result<(), ()> {
        if self.mode().1 & IPVLAN_F_PRIVATE != 0 {
            return Err(());
        }
        let dev = iface::lookup_uid(*uid).ok_or(())?;
        for frame in completed(frame, meta) {
            if dev_forward_skb(&dev, &Skb::looped(&frame, meta.vlan_tag)) {
                count_rx(name, frame.len(), true, false);
            }
        }
        Ok(())
    }

    /// `ipvlan_queue_xmit` for the device `dev`.
    fn queue_xmit(
        &self,
        dev: &Dev,
        frame: &[u8],
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), ()> {
        let lower = iface::lookup_uid(self.dev).ok_or(())?;
        if frame.len() < ETH_HDR_LEN {
            return Err(());
        }
        let (mode, flags) = self.mode();
        let near = flags & IPVLAN_F_VEPA == 0;
        if mode != IPVLAN_MODE_L2 {
            return match self.lookup(frame_addr(frame, true)).filter(|_| near) {
                Some(target) => self.deliver(&target, frame, &meta),
                None => ipvlan_process_outbound(&lower, frame, &meta, info),
            };
        }
        if near && frame[..6] == frame[6..12] {
            if let Some(target) = self.lookup(frame_addr(frame, true)) {
                return self.deliver(&target, frame, &meta);
            }
            // "Packet definitely does not belong to any of the virtual devices,
            // but the dest is local. So forward the skb for the main-dev."
            for frame in completed(frame, &meta) {
                dev_forward_skb(&lower, &Skb::looped(&frame, meta.vlan_tag));
            }
            return Ok(());
        }
        if frame[0] & 1 != 0 {
            self.multicast_enqueue(Queued {
                frame: frame.to_vec(),
                rx: crate::RxMeta::default(),
                queue: None,
                sent: Some(Sent {
                    dev: (dev.uid, dev.name.clone()),
                    meta,
                    info,
                }),
            });
            return Ok(());
        }
        xmit_lower(&lower, frame, meta, info)
    }
}

/// `ipvlan_start_xmit` of the device with the cookie `id`.
pub(super) fn ipvlan_start_xmit(
    id: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: TxSkbInfo,
) -> Result<(), ()> {
    let dev = by_id(id).ok_or(())?;
    let sent = dev.port.queue_xmit(&dev, frame, meta, info);
    match sent {
        Ok(()) => iface::dev_sw_netstats_tx_add(&dev.name, 1, frame.len()),
        Err(()) => iface::note_tx_dropped(&dev.name, 1),
    }
    sent
}

/// `ipvlan_handle_frame`: the lower device's `rx_handler`.
fn ipvlan_handle_frame(
    lower: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> RxHandlerResult {
    let Some(port) = port_of(lower.uid).filter(|_| frame.len() >= ETH_HDR_LEN) else {
        return RxHandlerResult::Pass(None);
    };
    let (mode, _) = port.mode();
    if mode == IPVLAN_MODE_L3S {
        return RxHandlerResult::Pass(None);
    }
    if mode == IPVLAN_MODE_L2 && frame[0] & 1 != 0 {
        // `ipvlan_external_frame`: one that a device here sent and a switch sends
        // back was copied to the others when it left.
        let own = mac_at(frame, 6) == lower.mac && port.lookup(frame_addr(frame, false)).is_some();
        if !own {
            port.multicast_enqueue(Queued {
                frame: frame.to_vec(),
                rx: *meta,
                queue,
                sent: None,
            });
        }
        return RxHandlerResult::Pass(None);
    }
    match port.lookup(frame_addr(frame, true)) {
        None => RxHandlerResult::Pass(None),
        Some((uid, name)) => {
            count_rx(&name, frame.len(), true, false);
            // One for another station (`PACKET_OTHERHOST`) stays that.
            RxHandlerResult::Another(uid, None)
        }
    }
}

// ── Groups and broadcasts ───────────────────────────────────────────

/// The device that sent a queued frame, and how. It holds no port: the frame
/// waits in one.
#[derive(Debug)]
struct Sent {
    dev: Target,
    meta: crate::TxMeta,
    info: TxSkbInfo,
}

/// A frame in the backlog (`IPVL_SKB_CB`).
#[derive(Debug)]
struct Queued {
    frame: Vec<u8>,
    rx: crate::RxMeta,
    queue: Option<u16>,
    /// `tx_pkt`.
    sent: Option<Sent>,
}

/// `port->wq`, one for every port.
static WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(ipvlan_process_multicast));

impl Port {
    /// `ipvlan_multicast_enqueue`: a frame that finds the backlog full is
    /// dropped.
    fn multicast_enqueue(&self, queued: Queued) {
        let mut backlog = self.backlog.lock();
        if backlog.len() < IPVLAN_QBACKLOG_LIMIT {
            backlog.push_back(queued);
            drop(backlog);
            // SAFETY: a static work stays in place for ever.
            let _ = unsafe { workqueue::queue_work(workqueue::system_unbound_wq(), &WORK) };
        } else {
            drop(backlog);
            let sender = queued.sent.as_ref();
            let dev = sender.map_or(self.dev_name.as_str(), |sent| &*sent.dev.1);
            iface::note_rx_drop(dev, 1);
        }
    }

    /// `ipvlan_process_multicast` for one frame: every other device that
    /// receives the group gets it, and what a device sent goes out.
    fn process(&self, queued: &Queued) {
        let dst = mac_at(&queued.frame, 0);
        let sender = queued.sent.as_ref().map(|sent| sent.dev.0);
        let targets: Vec<Target> = narf_lib::sync::snapshot_pre_reserved(
            || self.state.lock(),
            |state| state.slaves.len(),
            |state, targets| {
                let running = state.slaves.iter().filter(|slave| slave.up);
                let receivers = running
                    .filter(|slave| Some(slave.uid) != sender && slave.mc_filter.contains(&dst));
                targets.extend(receivers.map(|slave| (slave.uid, slave.name.clone())));
            },
        );
        let copy = |skb: &Skb<'_>| {
            for target in &targets {
                let success = skb.broadcast_one(target, sender.is_some());
                count_rx(&target.1, skb.frame.len(), success, true);
            }
        };
        let Some(sent) = &queued.sent else {
            copy(&Skb {
                frame: &queued.frame,
                meta: queued.rx,
                queue: queued.queue,
            });
            return;
        };
        for frame in completed(&queued.frame, &sent.meta) {
            copy(&Skb::looped(&frame, sent.meta.vlan_tag));
        }
        // "If the packet originated here, send it out."
        if let Some(lower) = iface::lookup_uid(self.dev) {
            let _ = xmit_lower(&lower, &queued.frame, sent.meta, sent.info);
        }
    }
}

fn ipvlan_process_multicast(_: WorkRef) {
    #[cfg(any(test, feature = "kernel-test"))]
    if crate::macvlan::queue::held() {
        return;
    }
    process_backlogs();
}

fn process_backlogs() {
    let ports: Vec<TcbArc<Port>> = narf_lib::sync::snapshot_pre_reserved(
        || PORTS.lock(),
        |ports| ports.len(),
        |ports, all| all.extend(ports.values().cloned()),
    );
    for port in ports {
        let list = core::mem::take(&mut *port.backlog.lock());
        for queued in list.iter() {
            port.process(queued);
        }
    }
}

/// Deliver what waits now, not from the work (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub(crate) fn __process_for_test() {
    process_backlogs();
}

// ── The routed modes ────────────────────────────────────────────────

/// `ipvlan_process_outbound`: the namespace of the lower device routes what the
/// frame carries, out of that device. "In this mode we dont care about multicast
/// and broadcast traffic".
fn ipvlan_process_outbound(
    lower: &NetIfaceSnapshot,
    frame: &[u8],
    meta: &crate::TxMeta,
    info: TxSkbInfo,
) -> Result<(), ()> {
    if frame[0] & 1 != 0 {
        return Err(());
    }
    for frame in completed(frame, meta) {
        match frame_addr(&frame, true) {
            Some(Addr::V4(dst)) if eth_proto(&frame, 12) == ETHERTYPE_IPV4 => {
                ipvlan_process_v4_outbound(lower, dst, &frame[ETH_HDR_LEN..], info)?;
            }
            Some(Addr::V6(_)) => {
                ipvlan_process_v6_outbound(lower, &frame[ETH_HDR_LEN..], info)?;
            }
            _ => return Err(()),
        }
    }
    Ok(())
}

/// `ipvlan_process_v4_outbound`, with `ip_local_out` and `ip_output`.
#[inline(never)]
fn ipvlan_process_v4_outbound(
    lower: &NetIfaceSnapshot,
    dst: [u8; 4],
    packet: &[u8],
    info: TxSkbInfo,
) -> Result<(), ()> {
    let ns = lower.net_ns_id;
    // Only RTN_UNICAST and RTN_LOCAL go on.
    if crate::ip_local::is_broadcast_or_multicast_on(&lower.name, dst) {
        return Err(());
    }
    let local = crate::ifaddr::iface_addrs(&lower.name)
        .iter()
        .any(|a| a.addr.0 == dst);
    let (dev, nexthop) = if local {
        let own = crate::route::Gateway::from(dst);
        (iface::lookup_in(ns, "lo").ok_or(())?, own)
    } else {
        let flow = crate::route::Flow4 {
            src: Ipv4Addr([packet[12], packet[13], packet[14], packet[15]]),
            tos: packet[1],
            ..crate::route::Flow4::to(ns, Ipv4Addr(dst))
        };
        let route = iface::ethernet_route_for(flow, lower.ifindex).map_err(drop)?;
        (route.dev, route.nexthop)
    };
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN];
    frame[6..12].copy_from_slice(&dev.mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    frame.extend_from_slice(&packet[..len]);
    match crate::tcp_stack::nf_tx_filter_in(ns, &dev.name, &mut frame[ETH_HDR_LEN..]) {
        Verdict::Accept => {}
        // IPsec sent it.
        Verdict::Stolen => return Ok(()),
        _ => return Err(()),
    }
    if local {
        softnet::netif_rx(&dev, frame, softnet::Entry::Loopback);
        return Ok(());
    }
    let (name, len, mtu) = (dev.name.clone(), frame.len(), dev.mtu);
    let source = crate::pkt::source_of(&frame);
    let send = move |mac: Option<[u8; 6]>| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let output = |f: &[u8]| dev.xmit_meta_info(f, crate::TxMeta::plain(), info);
            let _ = crate::ip_output::ip_finish_output(ns, &frame, ETH_HDR_LEN, mtu, false, output);
        }
    };
    let send = alloc::boxed::Box::new(send);
    crate::tcp_stack::neigh_output_for(ns, &name, nexthop, source, (len, send));
    Ok(())
}

/// `ipvlan_process_v6_outbound`, with `ip6_local_out` and `ip6_output`.
#[inline(never)]
fn ipvlan_process_v6_outbound(
    lower: &NetIfaceSnapshot,
    packet: &[u8],
    info: TxSkbInfo,
) -> Result<(), ()> {
    let ns = lower.net_ns_id;
    let packet = &packet[..40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))];
    let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
    src.copy_from_slice(&packet[8..24]);
    dst.copy_from_slice(&packet[24..40]);
    let passes = |out: &str| ipv6_passes(ns, &HOOKS_OUT, "", out, packet);
    // An address of any device there; a link-local one counts on its link alone.
    let local = match addrs::scope_of(&dst) {
        addrs::AddrScope::LinkLocal => addrs::is_local_on_in(ns, &lower.name, &dst),
        _ => addrs::is_local_in(ns, &dst),
    };
    if local {
        let lo = iface::lookup_in(ns, "lo").ok_or(())?;
        if !passes("lo") {
            return Err(());
        }
        softnet::netif_rx(&lo, packet.to_vec(), softnet::Entry::Ipv6);
        return Ok(());
    }
    let word = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let flow = Flow6 {
        by: crate::route::RouteBy {
            tos: (word >> 20) as u8,
            ..Default::default()
        },
        src,
        label: word & 0xf_ffff,
        proto: packet[6],
        ..Flow6::default()
    };
    // `ip6_route_output` with a source: of equally good routes one out of the
    // lower device, else the best.
    let (out, nexthop) = match find_preferring_in(ns, &dst, &lower.name, &flow) {
        Ok(NextHop::Direct(name)) => (name, dst),
        Ok(NextHop::Gateway { iface, gateway }) => (iface, gateway),
        _ => return Err(()),
    };
    let dev = iface::lookup_in(ns, &out).ok_or(())?;
    if !passes(&dev.name) {
        return Err(());
    }
    if crate::xfrm::active()
        && crate::xfrm::output::local_out(ns, packet, dev.mtu) == crate::xfrm::output::Out::Consumed
    {
        return Ok(());
    }
    if packet.len() > dev.mtu as usize {
        return Err(());
    }
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN];
    frame[6..12].copy_from_slice(&dev.mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
    frame.extend_from_slice(packet);
    // `ndisc_solicit` asks from an address of the device.
    let asker = addrs::pick_source_in(ns, &dev.name, &nexthop).unwrap_or(src);
    let (name, len) = (dev.name.clone(), frame.len());
    let send = move |mac: Option<[u8; 6]>| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let _ = dev.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
        }
    };
    let send = alloc::boxed::Box::new(send);
    crate::ipv6_stack::neigh_output6(ns, &name, asker, nexthop, len, send);
    Ok(())
}

/// The ipvlan device that a packet is for in mode `l3s`: its namespace and the
/// kernel's own name of it.
pub(crate) type L3s = (u64, Arc<str>);

/// `ipvlan_l3_rcv`, once a packet that the device `iface_in` received has passed
/// PRE_ROUTING there: the ipvlan device in whose namespace it is routed.
pub(crate) fn l3_rcv(iface_in: &str, proto: u16, packet: &[u8]) -> Option<L3s> {
    if NR_PORTS.load(Ordering::Acquire) == 0 {
        return None;
    }
    l3s_target(iface_in, proto, packet)
}

#[inline(never)]
fn l3s_target(iface_in: &str, proto: u16, packet: &[u8]) -> Option<L3s> {
    let port = port_of(iface::uid_of(iface_in)?)?;
    if port.mode().0 != IPVLAN_MODE_L3S {
        return None;
    }
    let (_, name) = port.lookup(l3_addr(proto, packet, true))?;
    Some((iface::net_ns_of(&name)?, name))
}

/// `ipvlan_nf_input`: a packet of `len` bytes for the ipvlan device `name` has
/// passed LOCAL_IN of the lower device's namespace too, and that one receives it.
pub(crate) fn nf_input(name: &str, len: usize) {
    count_rx(name, len + ETH_HDR_LEN, true, false);
}
