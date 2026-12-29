// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The packet side of `drivers/net/bonding/bond_main.c`: `bond_start_xmit`
//! with each mode's choice of a slave, and `bond_handle_frame`.
//!
//! The state lock covers the choice only; the slave's device is looked up
//! and used after it is dropped.

use alloc::vec::Vec;

use narf_lib::tcb_map::TcbChunks;

use super::main::slave_dev_is_up;
use super::{
    ad, alb, arp, bond_by_id, bond_of_uid, hash, BondDev, BondState, BOND_LINK_UP,
    BOND_MODE_8023AD, BOND_MODE_ACTIVEBACKUP, BOND_MODE_ALB, BOND_MODE_BROADCAST, BOND_MODE_TLB,
    BOND_MODE_XOR, BOND_TX_QUEUES,
};
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::pkt::ETH_HDR_LEN;

/// Software fallback for an offload the chosen slave lacks (the features
/// changed after the stack built the frame): `skb_gso_segment` /
/// `skb_checksum_help`, as the VLAN device does.
fn sw_fallback(
    frame: &[u8],
    meta: &crate::TxMeta,
    allowed: &crate::OffloadCapabilities,
) -> Option<Result<Vec<Vec<u8>>, ()>> {
    if let Some(mss) = meta.tso_mss {
        if allowed.max_tso_bytes == 0 {
            let segs = match frame.get(12..14) {
                Some([0x86, 0xdd]) => crate::gso::segment_ipv6_tcp(frame, usize::from(mss)),
                _ => crate::gso::segment_ipv4_tcp(frame, usize::from(mss)),
            };
            return Some(match segs {
                Some(v) if v.len() == 1 && v[0].as_slice() == frame => {
                    checksum_help(frame, crate::L4CsumKind::Tcp).map(|f| alloc::vec![f])
                }
                Some(v) => Ok(v),
                None => Err(()),
            });
        }
        return None;
    }
    let kind = meta.csum_l4?;
    if allowed.tx_checksum {
        return None;
    }
    Some(checksum_help(frame, kind).map(|f| alloc::vec![f]))
}

fn checksum_help(frame: &[u8], kind: crate::L4CsumKind) -> Result<Vec<u8>, ()> {
    let eth = ETH_HDR_LEN;
    let (l4, proto) = match frame.get(12..14).ok_or(())? {
        [0x08, 0x00] => {
            let ihl = usize::from(frame.get(eth).ok_or(())? & 0x0f) * 4;
            (eth + ihl, *frame.get(eth + 9).ok_or(())?)
        }
        [0x86, 0xdd] => (eth + 40, *frame.get(eth + 6).ok_or(())?),
        _ => return Err(()),
    };
    let field = match (kind, proto) {
        (crate::L4CsumKind::Tcp, crate::pkt::IP_PROTO_TCP) => l4 + 16,
        (crate::L4CsumKind::Udp, crate::pkt::IP_PROTO_UDP) => l4 + 6,
        _ => return Err(()),
    };
    if frame.len() < field + 2 {
        return Err(());
    }
    let mut out = frame.to_vec();
    let mut csum = crate::pkt::ip_checksum(&out[l4..]);
    if proto == crate::pkt::IP_PROTO_UDP && csum == 0 {
        csum = 0xffff;
    }
    out[field..field + 2].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

/// `bond_dev_queue_xmit`: send `frame` on one slave, with the software
/// offload fallback.
fn bond_dev_queue_xmit(
    slave: &NetIfaceSnapshot,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    match sw_fallback(frame, &meta, &slave.offloads) {
        None => slave.xmit_meta_info(frame, meta, info),
        Some(resolved) => {
            let plain = crate::TxMeta {
                vlan_tag: meta.vlan_tag,
                more: meta.more,
                ..crate::TxMeta::plain()
            };
            let mut result = Ok(());
            for f in resolved? {
                result = result.and(slave.xmit_meta_info(&f, plain, info));
            }
            result
        }
    }
}

/// The device of a chosen slave, if it can send now. Linux hands the frame
/// to a slave that is down too, where its `noop_qdisc` drops it.
fn live(uid: DevUid) -> Option<NetIfaceSnapshot> {
    iface::lookup_uid(uid).filter(slave_dev_is_up)
}

/// `bond_slave_override`: the slave whose `queue_id` is the transmit queue
/// the frame was steered to (`bond_select_queue`), if its link is up.
fn slave_override(s: &BondState, info: &iface::TxSkbInfo) -> Option<DevUid> {
    let queue = info.rx_queue? % BOND_TX_QUEUES;
    // `skb_rx_queue_recorded`: a mapping of 0 is none.
    if queue == 0 {
        return None;
    }
    s.slaves
        .iter()
        .find(|sl| sl.queue_id == queue)
        .filter(|sl| sl.link == BOND_LINK_UP)
        .map(|sl| sl.uid)
}

/// `bond_rr_gen_slave_id`.
fn rr_gen_slave_id(s: &mut BondState) -> u32 {
    match s.params.packets_per_slave {
        0 => {
            let mut raw = [0u8; 4];
            crate::ip_output::get_random_bytes(&mut raw);
            u32::from_ne_bytes(raw)
        }
        packets => {
            s.rr_tx_counter = s.rr_tx_counter.wrapping_add(1);
            s.rr_tx_counter / packets
        }
    }
}

/// An IPv4 IGMP message, behind whatever tags are in the bytes.
fn is_igmp(frame: &[u8]) -> bool {
    let ty = |at: usize| {
        frame
            .get(at..at + 2)
            .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]))
    };
    let mut at = 12;
    while crate::raw_sock::eth_type_vlan(ty(at)) {
        at += crate::rx_core::VLAN_HLEN;
    }
    // ETH_P_IP, IPPROTO_IGMP.
    ty(at) == 0x0800 && frame.get(at + 2 + 9) == Some(&2)
}

/// `bond_xmit_roundrobin_slave_get`: IGMP goes through the active slave, the
/// rest to the next slave that can transmit (`bond_get_slave_by_id`).
fn roundrobin_slave_get(bond: &BondDev, frame: &[u8]) -> Option<NetIfaceSnapshot> {
    let igmp = is_igmp(frame);
    let (start, count) = {
        let mut s = bond.state.lock();
        let count = s.slaves.len();
        if count == 0 {
            return None;
        }
        if igmp {
            if s.curr_active != DevUid::NONE {
                let active = s.curr_active;
                drop(s);
                return live(active);
            }
            (0, count)
        } else {
            (rr_gen_slave_id(&mut s) as usize % count, count)
        }
    };
    for i in 0..count {
        let candidate = {
            let s = bond.state.lock();
            s.slaves
                .get((start + i) % count)
                .filter(|sl| sl.link == BOND_LINK_UP && !sl.backup)
                .map(|sl| sl.uid)
        };
        if let Some(dev) = candidate.and_then(live) {
            return Some(dev);
        }
    }
    None
}

/// `bond_should_broadcast_neighbor`: with `broadcast_neighbor` an 802.3ad
/// bond sends ARP and IPv6 neighbour solicitations and advertisements on
/// every port of the active aggregator.
fn should_broadcast_neighbor(bond: &BondDev, frame: &[u8]) -> bool {
    if bond.state.lock().params.broadcast_neighbor == 0 {
        return false;
    }
    match frame[12..14] {
        [0x08, 0x06] => true,
        // IPPROTO_ICMPV6 with NDISC_NEIGHBOUR_SOLICITATION or
        // NDISC_NEIGHBOUR_ADVERTISEMENT right behind the IPv6 header.
        [0x86, 0xdd] => {
            frame.get(ETH_HDR_LEN + 6) == Some(&58)
                && matches!(frame.get(ETH_HDR_LEN + 40), Some(135 | 136))
        }
        _ => false,
    }
}

/// `bond_xmit_broadcast`: a copy on every slave whose link is up
/// (`usable_only`: of the usable ones); one that took it is enough.
fn xmit_broadcast(
    bond: &BondDev,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
    usable_only: bool,
) -> Result<(), ()> {
    let slaves: TcbChunks<DevUid> = {
        let s = bond.state.lock();
        s.slaves
            .iter()
            .filter(|sl| sl.link == BOND_LINK_UP)
            .filter(|sl| !usable_only || s.usable.contains(&sl.uid))
            .map(|sl| sl.uid)
            .collect()
    };
    let mut sent = false;
    for dev in slaves.into_iter().filter_map(live) {
        sent |= bond_dev_queue_xmit(&dev, frame, meta, info).is_ok();
    }
    if sent {
        Ok(())
    } else {
        tx_drop(bond)
    }
}

/// `bond_tx_drop`.
fn tx_drop(bond: &BondDev) -> Result<(), ()> {
    iface::note_tx_dropped(&bond.name, 1);
    Err(())
}

/// The registration-time context hook: a send that carries no skb fields
/// ([`bond_hard_start_xmit`] replaces it at once).
pub(super) fn bond_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    bond_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `bond_start_xmit` → `__bond_start_xmit`.
pub(super) fn bond_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    let Some(bond) = bond_by_id(cookie) else {
        return Err(());
    };
    if frame.len() < ETH_HDR_LEN {
        return tx_drop(&bond);
    }
    let mode = bond.state.lock().params.mode;
    let slave = match mode {
        BOND_MODE_BROADCAST => return xmit_broadcast(&bond, frame, meta, info, false),
        BOND_MODE_8023AD if should_broadcast_neighbor(&bond, frame) => {
            return xmit_broadcast(&bond, frame, meta, info, true);
        }
        BOND_MODE_ACTIVEBACKUP => {
            let chosen = {
                let s = bond.state.lock();
                slave_override(&s, &info).unwrap_or(s.curr_active)
            };
            live(chosen)
        }
        BOND_MODE_XOR | BOND_MODE_8023AD => hashed_slave(&bond, frame, &meta),
        BOND_MODE_TLB | BOND_MODE_ALB => {
            let Some((slave, changed)) = alb::choose(&bond, frame, &meta) else {
                return tx_drop(&bond);
            };
            let frame = changed.as_deref().unwrap_or(frame);
            return bond_dev_queue_xmit(&slave, frame, meta, info);
        }
        _ => {
            let by_queue = slave_override(&bond.state.lock(), &info);
            by_queue
                .and_then(live)
                .or_else(|| roundrobin_slave_get(&bond, frame))
        }
    };
    let Some(slave) = slave else {
        return tx_drop(&bond);
    };
    bond_dev_queue_xmit(&slave, frame, meta, info)
}

/// `bond_xmit_3ad_xor_slave_get`: the slave the frame's hash picks among the
/// usable ones.
fn hashed_slave(bond: &BondDev, frame: &[u8], meta: &crate::TxMeta) -> Option<NetIfaceSnapshot> {
    let policy = bond.state.lock().params.xmit_policy;
    let hash = hash::bond_xmit_hash(frame, meta.vlan_tag, policy) as usize;
    let chosen = {
        let s = bond.state.lock();
        let count = s.usable.len().max(1);
        s.usable.get(hash % count).copied()
    };
    chosen.and_then(live)
}

/// `is_link_local_ether_addr`: 01:80:c2:00:00:0X.
fn is_link_local_ether_addr(addr: &[u8]) -> bool {
    addr[..5] == [0x01, 0x80, 0xc2, 0x00, 0x00] && addr[5] & 0xf0 == 0
}

/// `bond_handle_frame`: a frame a slave received goes on as the bond's. One
/// on an inactive slave (`bond_should_deliver_exact_match`) stays there: a
/// link-local one, such as LLDP, for the slave's own stack, the rest only
/// for sockets bound to the slave.
pub(super) fn bond_handle_frame(
    slave: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> iface::RxHandlerResult {
    use iface::RxHandlerResult::{Consumed, Exact, Pass};
    let Some(bond) = bond_of_uid(slave.uid) else {
        return Pass(None);
    };
    if frame.len() < ETH_HDR_LEN {
        return Consumed;
    }
    let (mode, inactive, probe) = {
        let s = bond.state.lock();
        let Some(sl) = s.slave(slave.uid) else {
            return Pass(None);
        };
        let mode = s.params.mode;
        let probes = matches!(mode, BOND_MODE_8023AD | BOND_MODE_ALB) || s.params.arp_interval != 0;
        (mode, sl.inactive, s.open && probes)
    };
    // `bond->recv_probe`, set while the bond is up.
    if probe {
        match mode {
            BOND_MODE_ALB => alb::rlb_arp_recv(&bond, frame),
            BOND_MODE_8023AD => {
                if ad::bond_3ad_lacpdu_recv(&bond, slave.uid, frame) {
                    return Consumed;
                }
            }
            _ => arp::rcv_validate(&bond, slave, frame),
        }
    }
    let multicast = frame[0] & 1 != 0;
    // balance-alb takes unicast on every slave.
    if inactive && (mode != BOND_MODE_ALB || multicast) {
        return if is_link_local_ether_addr(&frame[..6]) {
            Pass(None)
        } else {
            Exact
        };
    }
    let Some(dev) = bond.dev() else {
        return Consumed;
    };
    if !dev.link_up {
        iface::note_rx_drop(&bond.name, 1);
        return Consumed;
    }
    if mode == BOND_MODE_ALB && frame[..6] == slave.mac && slave.mac != dev.mac {
        // The clients of a balance-alb bond send to its slaves' addresses.
        // Linux keeps `skb->pkt_type` from the slave and gives a bridge above
        // the bond the bond's address; here the receive core looks at the
        // address again, so every such frame gets it.
        frame[..6].copy_from_slice(&dev.mac);
    }
    let bytes = (frame.len() - ETH_HDR_LEN) as u64;
    crate::tcp_stack::rx_handler_meta(Some(&dev), &bond.name, frame, meta, queue, false);
    iface::note_rx_frame(&bond.name, bytes, multicast);
    Consumed
}
