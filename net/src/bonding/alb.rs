// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `balance-tlb` and `balance-alb` (`drivers/net/bonding/bond_alb.c`).
//!
//! `tlb` spreads what the bond sends: a hash gives each peer one of 256
//! entries, an entry stays on the slave that had the most room when it was
//! first used, and every 10 s all entries choose again. `rlb`, balance-alb
//! only, spreads what the bond receives: the bond's ARP replies name the
//! address of the slave chosen for the client, not the bond's, and the
//! clients are told again when that changes.
//!
//! Each slave has an address of its own; the active one has the bond's. In
//! balance-tlb only `dev->dev_addr` says so and the hardware takes the bond's
//! address on every slave.
//!
//! The tables live in [`Alb`], under `BondDev::state`; frames are collected
//! there and sent once it is dropped.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::timer::msecs_to_jiffies;

use super::main::{bond_sync_rx_mode, bond_update_slave_arr, set_dev_mac, slave_dev_is_up};
use super::{
    ad, arp, hash, valid_ether_addr, BondDev, BondParams, BondState, Slave, BOND_LINK_UP,
    BOND_MODE_ALB, BOND_MODE_TLB, EADDRNOTAVAIL, EOPNOTSUPP, NET_ADDR_STOLEN,
};
use crate::iface::{self, DevUid};
use crate::netdev_adj;
use crate::pkt::{self, ArpPacket, ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PAYLOAD_LEN, ETH_HDR_LEN};
use crate::rtnl::rtnl_trylock;

/// `HZ / ALB_TIMER_TICKS_PER_SEC`, ms; the counters below count such ticks.
const ALB_TICK_MS: u64 = 100;
const ALB_TIMER_TICKS_PER_SEC: u32 = 10;
/// `BOND_TLB_REBALANCE_INTERVAL`, s, and `BOND_TLB_REBALANCE_TICKS`.
const REBALANCE_INTERVAL: u64 = 10;
const REBALANCE_TICKS: u32 = 10 * ALB_TIMER_TICKS_PER_SEC;
/// `TLB_HASH_TABLE_SIZE` and `RLB_HASH_TABLE_SIZE`: one entry per value of a
/// byte.
const HASH_TABLE_SIZE: usize = 256;
const RLB_UPDATE_DELAY: u32 = 2 * ALB_TIMER_TICKS_PER_SEC;
const RLB_ARP_BURST_SIZE: usize = 2;
const RLB_UPDATE_RETRY: u32 = 3;
const RLB_PROMISC_TIMEOUT: u32 = 10 * ALB_TIMER_TICKS_PER_SEC;

const EFAULT: i32 = 14;
const BROADCAST: [u8; 6] = [0xff; 6];
/// `mac_v6_allmcast`.
const MAC_V6_ALLMCAST: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];

/// `struct tlb_client_info`. An entry names its slave; Linux also links the
/// entries of a slave.
#[derive(Clone, Copy, Debug, Default)]
struct TlbClient {
    tx_slave: DevUid,
    tx_bytes: u64,
    /// Bytes per second in the last balance interval.
    load_history: u64,
}

/// `struct rlb_client_info`: who talks to which of our addresses, and the
/// slave whose address it was told.
#[derive(Clone, Copy, Debug, Default)]
struct RlbClient {
    ip_src: [u8; 4],
    ip_dst: [u8; 4],
    mac_src: [u8; 6],
    mac_dst: [u8; 6],
    assigned: bool,
    /// Need to tell the client.
    ntt: bool,
    slave: DevUid,
    vlan_tci: u16,
}

/// `struct alb_bond_info`. The tables are there while the bond is up.
#[derive(Debug, Default)]
pub(super) struct Alb {
    tx: Vec<TlbClient>,
    /// Bytes sent on the active slave without an entry
    /// (`unbalanced_load`) since the last balancing.
    unbalanced: u64,
    tx_rebalance_counter: u32,
    lp_counter: u32,
    rlb_enabled: bool,
    rx: Vec<RlbClient>,
    /// The numbers of the assigned entries of `rx`, the head of Linux's list
    /// last.
    used: Vec<u8>,
    rx_ntt: bool,
    rx_slave: DevUid,
    /// The active slave takes the frames for a disabled one's address.
    pub(super) primary_is_promisc: bool,
    promisc_timeout: u32,
    update_delay: u32,
    update_retry: u32,
    rebalance: bool,
}

/// What the tables need to know of a slave's device, looked up before the
/// state lock is taken.
struct SlaveDev {
    uid: DevUid,
    mac: [u8; 6],
    up: bool,
}

/// The slaves' devices, in the order of the bond's list.
struct SlaveDevs {
    devs: Vec<SlaveDev>,
    /// Where each is in `devs`, in the order of the uids.
    numbers: Vec<(DevUid, usize)>,
}

impl SlaveDevs {
    fn get(&self, uid: DevUid) -> Option<&SlaveDev> {
        let at = self.numbers.binary_search_by_key(&uid, |(i, _)| *i);
        Some(&self.devs[self.numbers[at.ok()?].1])
    }

    fn mac_of(&self, uid: DevUid) -> Option<[u8; 6]> {
        self.get(uid).map(|d| d.mac)
    }

    /// `bond_slave_has_mac`: the slave whose device has address `mac`.
    fn with_mac(&self, mac: [u8; 6]) -> Option<DevUid> {
        self.devs.iter().find(|d| d.mac == mac).map(|d| d.uid)
    }
}

fn slave_devs(bond: &BondDev) -> SlaveDevs {
    let all: TcbChunks<DevUid> = bond.state.lock().slaves.iter().map(|sl| sl.uid).collect();
    let devs: Vec<SlaveDev> = all
        .into_iter()
        .filter_map(iface::lookup_uid)
        .map(|dev| SlaveDev {
            uid: dev.uid,
            mac: dev.mac,
            up: slave_dev_is_up(&dev),
        })
        .collect();
    let mut numbers: Vec<(DevUid, usize)> = devs
        .iter()
        .enumerate()
        .map(|(at, dev)| (dev.uid, at))
        .collect();
    numbers.sort_unstable();
    SlaveDevs { devs, numbers }
}

/// `bond_slave_can_tx`.
fn can_tx(slave: &Slave, devs: &SlaveDevs) -> bool {
    !slave.backup && slave.link == BOND_LINK_UP && devs.get(slave.uid).is_some_and(|dev| dev.up)
}

fn slave_can_tx(bond: &BondDev, uid: DevUid) -> bool {
    let devs = slave_devs(bond);
    let s = bond.state.lock();
    s.slave(uid).is_some_and(|sl| can_tx(sl, &devs))
}

/// `_simple_hash`.
fn simple_hash(bytes: &[u8]) -> usize {
    usize::from(bytes.iter().fold(0u8, |hash, b| hash ^ b))
}

/// Frames to send, each on its slave.
type Frames = Vec<(DevUid, Vec<u8>)>;

fn send_all(frames: &Frames) {
    for (uid, frame) in frames {
        ad::send(*uid, frame);
    }
}

// ── tlb ─────────────────────────────────────────────────────────────────

impl TlbClient {
    /// `tlb_init_table_entry`: the entry is free again, with `save_load`
    /// remembering what it carried since the last balancing.
    fn free(&mut self, save_load: bool) {
        if save_load {
            self.load_history = 1 + self.tx_bytes / REBALANCE_INTERVAL;
            self.tx_bytes = 0;
        }
        self.tx_slave = DevUid::NONE;
    }
}

/// `tlb_clear_slave`: the slave's entries are free again.
fn tlb_clear_slave(s: &mut BondState, uid: DevUid, save_load: bool) {
    for entry in s.alb.tx.iter_mut().filter(|e| e.tx_slave == uid) {
        entry.free(save_load);
    }
    if let Some(sl) = s.slave_mut(uid) {
        sl.tlb_load = 0;
    }
}

/// `tlb_get_least_loaded_slave`: the slave with the largest gap between its
/// speed and its load (`compute_gap`). An unknown speed counts as the
/// highest, `SPEED_UNKNOWN` read as unsigned.
fn least_loaded_slave(s: &BondState, devs: &SlaveDevs) -> DevUid {
    let mut best: Option<(i64, DevUid)> = None;
    for sl in s.slaves.iter().filter(|sl| can_tx(sl, devs)) {
        let speed = i64::from(sl.speed.unwrap_or(u32::MAX));
        let gap = (speed << 20).wrapping_sub((sl.tlb_load as i64).wrapping_shl(3));
        if best.is_none_or(|(max_gap, _)| max_gap < gap) {
            best = Some((gap, sl.uid));
        }
    }
    best.map_or(DevUid::NONE, |(_, uid)| uid)
}

/// `tlb_choose_channel`: the slave of entry `index`, chosen now if it has
/// none; [`DevUid::NONE`] when no slave can send.
fn tlb_choose_channel(bond: &BondDev, index: usize, len: usize) -> DevUid {
    let count = |entry: &mut TlbClient| {
        entry.tx_bytes = entry.tx_bytes.saturating_add(len as u64);
        entry.tx_slave
    };
    {
        let mut s = bond.state.lock();
        match s.alb.tx.get_mut(index) {
            Some(entry) if entry.tx_slave != DevUid::NONE => return count(entry),
            Some(_) => {}
            None => return DevUid::NONE,
        }
    }
    let devs = slave_devs(bond);
    let mut guard = bond.state.lock();
    let s = &mut *guard;
    let chosen = least_loaded_slave(s, &devs);
    let Some(entry) = s.alb.tx.get_mut(index) else {
        return DevUid::NONE;
    };
    if entry.tx_slave == DevUid::NONE {
        if chosen == DevUid::NONE {
            return DevUid::NONE;
        }
        entry.tx_slave = chosen;
        let load = entry.load_history;
        if let Some(sl) = s.slaves.iter_mut().find(|sl| sl.uid == chosen) {
            sl.tlb_load = sl.tlb_load.saturating_add(load);
        }
    }
    count(entry)
}

/// The slave for a frame that may be balanced: by entry `index`, or by the
/// transmit hash over the usable slaves with `tlb_dynamic_lb` 0.
fn balanced(bond: &BondDev, frame: &[u8], meta: &crate::TxMeta, index: Option<usize>) -> DevUid {
    let (dynamic, policy) = {
        let s = bond.state.lock();
        (s.params.tlb_dynamic_lb != 0, s.params.xmit_policy)
    };
    if let (true, Some(index)) = (dynamic, index) {
        return tlb_choose_channel(bond, index, frame.len());
    }
    let hash = hash::bond_xmit_hash(frame, meta.vlan_tag, policy) as usize;
    if dynamic {
        return tlb_choose_channel(bond, hash & 0xff, frame.len());
    }
    let s = bond.state.lock();
    let count = s.usable.len().max(1);
    s.usable.get(hash % count).copied().unwrap_or(DevUid::NONE)
}

/// `alb_determine_nd`: a neighbour solicitation or advertisement, or a
/// packet too short to tell.
fn determine_nd(packet: &[u8]) -> bool {
    match packet.get(6) {
        Some(58) => packet.len() < 48 || matches!(packet[40], 135 | 136),
        Some(_) => packet.len() < 40,
        None => true,
    }
}

/// A slave for a frame, [`DevUid::NONE`] for the active one, and the sender's hardware
/// address an ARP message must name instead of its own.
#[derive(Clone, Copy, Default)]
struct Channel {
    slave: DevUid,
    arp_source: Option<[u8; 6]>,
}

/// `bond_xmit_tlb_slave_get`: IP to one station is balanced, by the transmit
/// hash; the rest goes through the active slave.
fn tlb_slave_get(bond: &BondDev, frame: &[u8], meta: &crate::TxMeta) -> Channel {
    let ip = match frame[12..14] {
        [0x08, 0x00] => true,
        [0x86, 0xdd] => !determine_nd(&frame[ETH_HDR_LEN..]),
        _ => false,
    };
    let slave = if ip && frame[0] & 1 == 0 {
        balanced(bond, frame, meta, None)
    } else {
        DevUid::NONE
    };
    Channel {
        slave,
        arp_source: None,
    }
}

/// `bond_xmit_alb_slave_get`: IP is balanced by the destination address, ARP
/// goes the way `rlb` decides.
fn alb_slave_get(bond: &BondDev, frame: &[u8], meta: &crate::TxMeta) -> Channel {
    let packet = &frame[ETH_HDR_LEN..];
    let index = match frame[12..14] {
        [0x08, 0x00] => {
            // Not to the limited broadcast address, not IGMP.
            let balance = frame[..6] != BROADCAST
                && packet.len() >= 20
                && packet[16..20] != [0xff; 4]
                && packet[9] != 2;
            balance.then(|| simple_hash(&packet[16..20]))
        }
        [0x86, 0xdd] => {
            // Not to all nodes, not neighbour discovery, not a DAD probe.
            let balance = frame[..6] != BROADCAST
                && frame[..6] != MAC_V6_ALLMCAST
                && !determine_nd(packet)
                && packet[8..24] != [0; 16];
            balance.then(|| simple_hash(&packet[24..40]))
        }
        [0x08, 0x06] => return rlb_arp_xmit(bond, frame, meta),
        _ => None,
    };
    Channel {
        slave: index.map_or(DevUid::NONE, |index| {
            balanced(bond, frame, meta, Some(index))
        }),
        arp_source: None,
    }
}

/// `bond_tlb_xmit` / `bond_alb_xmit` with `bond_do_alb_xmit`: the slave to
/// send on, and the frame to send instead where addresses change: a frame on
/// another slave than the active one comes from that slave's address. `None`:
/// no slave can send it.
pub(super) fn choose(
    bond: &BondDev,
    frame: &[u8],
    meta: &crate::TxMeta,
) -> Option<(iface::NetIfaceSnapshot, Option<Vec<u8>>)> {
    let alb = bond.state.lock().params.mode == BOND_MODE_ALB;
    let channel = if alb {
        alb_slave_get(bond, frame, meta)
    } else {
        tlb_slave_get(bond, frame, meta)
    };
    let (slave, active, usable) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let mut slave = channel.slave;
        if slave == DevUid::NONE {
            // "unbalanced or unassigned, send through primary"
            slave = s.curr_active;
            if s.params.tlb_dynamic_lb != 0 {
                s.alb.unbalanced = s.alb.unbalanced.saturating_add(frame.len() as u64);
            }
        }
        let usable = |sl: &Slave| !sl.backup && sl.link == BOND_LINK_UP;
        (slave, s.curr_active, s.slave(slave).is_some_and(usable))
    };
    let dev = iface::lookup_uid(slave).filter(|dev| usable && slave_dev_is_up(dev));
    let Some(dev) = dev else {
        let mut s = bond.state.lock();
        if slave != DevUid::NONE && s.params.tlb_dynamic_lb != 0 {
            tlb_clear_slave(&mut s, slave, false);
        }
        return None;
    };
    if slave == active && channel.arp_source.is_none() {
        return Some((dev, None));
    }
    let mut frame = frame.to_vec();
    if slave != active {
        frame[6..12].copy_from_slice(&dev.mac);
    }
    if let Some(mac) = channel.arp_source {
        // `arp->mac_src`.
        frame[ETH_HDR_LEN + 8..ETH_HDR_LEN + 14].copy_from_slice(&mac);
    }
    Some((dev, Some(frame)))
}

// ── rlb ─────────────────────────────────────────────────────────────────

/// The slaves [`next_rx_slave`] chooses from, those that can send, in the
/// bond's order and with their speeds.
fn rx_slaves(s: &BondState, devs: &SlaveDevs) -> TcbChunks<(DevUid, u32)> {
    s.slaves
        .iter()
        .filter(|sl| can_tx(sl, devs))
        .map(|sl| (sl.uid, sl.speed.unwrap_or(u32::MAX)))
        .collect()
}

/// `rlb_next_rx_slave`: the next slave in turn behind `rx_slave`, a faster one
/// first. [`DevUid::NONE`] for none.
fn next_rx_slave(slaves: &TcbChunks<(DevUid, u32)>, rx_slave: &mut DevUid) -> DevUid {
    let mut before: Option<(DevUid, u32)> = None;
    let mut next: Option<(DevUid, u32)> = None;
    let mut found = false;
    for (uid, speed) in slaves {
        let best = if found { &mut next } else { &mut before };
        if best.is_none_or(|(_, most)| most < *speed) {
            *best = Some((*uid, *speed));
        }
        found |= *uid == *rx_slave;
    }
    // "we didn't find anything after the current or we have something better
    // before and up to the current slave"
    let chosen = match (next, before) {
        (Some(next), Some(before)) if next.1 < before.1 => Some(before),
        (Some(next), _) => Some(next),
        (None, before) => before,
    };
    let chosen = chosen.map_or(DevUid::NONE, |(uid, _)| uid);
    if chosen != DevUid::NONE {
        *rx_slave = chosen;
    }
    chosen
}

/// `rlb_update_client`: tell a client the address of its slave, twice.
fn update_client(frames: &mut Frames, client: &RlbClient, devs: &SlaveDevs) {
    let Some(mac) = devs
        .mac_of(client.slave)
        .filter(|_| valid_ether_addr(&client.mac_dst))
    else {
        return;
    };
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN + ARP_PAYLOAD_LEN];
    let request = ArpPacket {
        op: ARP_OP_REQUEST,
        sha: client.mac_dst,
        spa: client.ip_dst,
        tha: [0; 6],
        tpa: client.ip_src,
    };
    if pkt::build_arp_reply(&mut frame, mac, client.ip_src, &request).is_none() {
        return;
    }
    if client.vlan_tci != 0 {
        frame = crate::vlan_reinsert(&frame, client.vlan_tci);
    }
    for _ in 0..RLB_ARP_BURST_SIZE {
        frames.push((client.slave, frame.clone()));
    }
}

/// `rlb_choose_channel`: the slave that `arp`, sent by the bond, names to the
/// client.
fn rlb_choose_channel(
    s: &mut BondState,
    devs: &SlaveDevs,
    arp: &ArpPacket,
    vlan_tag: Option<u16>,
    frames: &mut Frames,
) -> DevUid {
    let index = simple_hash(&arp.tpa);
    let active = s.curr_active;
    let Some(client) = s.alb.rx.get_mut(index) else {
        return DevUid::NONE;
    };
    // A reply names the client; a request leaves its address open until the
    // answer comes.
    let mac_dst = arp.tha;
    if client.assigned {
        if client.ip_src == arp.spa && client.ip_dst == arp.tpa {
            // "the entry is already assigned to this client"
            if mac_dst != BROADCAST {
                client.mac_dst = mac_dst;
            }
            client.mac_src = arp.sha;
            if client.slave != DevUid::NONE {
                return client.slave;
            }
        } else if active != DevUid::NONE && client.slave != active {
            // "move the old client to primary (curr_active_slave) so that the
            // new client can be assigned to this entry"
            client.slave = active;
            update_client(frames, client, devs);
        }
    }
    let slaves = rx_slaves(s, devs);
    let assigned = next_rx_slave(&slaves, &mut s.alb.rx_slave);
    if assigned == DevUid::NONE {
        return DevUid::NONE;
    }
    let ntt = valid_ether_addr(&mac_dst);
    let client = &mut s.alb.rx[index];
    let known = client.assigned;
    *client = RlbClient {
        ip_src: arp.spa,
        ip_dst: arp.tpa,
        mac_src: arp.sha,
        mac_dst,
        assigned: true,
        ntt,
        slave: assigned,
        vlan_tci: vlan_tag.unwrap_or(0),
    };
    s.alb.rx_ntt |= ntt;
    if !known {
        s.alb.used.push(index as u8);
    }
    assigned
}

/// `rlb_arp_xmit`: an ARP reply goes out on, and names, the slave chosen for
/// the client. A request makes an entry the reply will fill in; as every
/// station on the subnet learns the bond's address from it, the clients are
/// told theirs again.
fn rlb_arp_xmit(bond: &BondDev, frame: &[u8], meta: &crate::TxMeta) -> Channel {
    let Some(arp) = pkt::parse_arp(&frame[ETH_HDR_LEN..]) else {
        return Channel::default();
    };
    let Some(bond_dev) = bond.dev() else {
        return Channel::default();
    };
    let devs = slave_devs(bond);
    // "Don't modify or load balance ARPs that do not originate from the bond
    // itself or a VLAN directly above the bond."
    if devs.with_mac(arp.sha).is_none() || crate::bridge::has_ip(bond_dev.net_ns_id, arp.spa) {
        return Channel::default();
    }
    let bond_mac = bond_dev.mac;
    let mut frames = Frames::new();
    let mut channel = Channel::default();
    {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        if !s.alb.rlb_enabled || !matches!(arp.op, ARP_OP_REPLY | ARP_OP_REQUEST) {
            return channel;
        }
        channel.slave = rlb_choose_channel(s, &devs, &arp, meta.vlan_tag, &mut frames);
        if arp.op == ARP_OP_REPLY {
            channel.arp_source = devs.mac_of(channel.slave).filter(|mac| *mac != arp.sha);
        } else {
            // "The ARP reply packets must be delayed so that they can cancel
            // out the influence of the ARP request."
            s.alb.update_delay = RLB_UPDATE_DELAY;
            // `rlb_req_update_subnet_clients`.
            for index in &s.alb.used {
                let client = &mut s.alb.rx[usize::from(*index)];
                if client.ip_src == arp.spa
                    && devs.mac_of(client.slave).is_some_and(|mac| mac != bond_mac)
                    && valid_ether_addr(&client.mac_dst)
                {
                    client.ntt = true;
                    s.alb.rx_ntt = true;
                }
            }
        }
    }
    send_all(&frames);
    channel
}

/// `rlb_arp_recv`, for every frame a slave of an open balance-alb bond
/// receives: an ARP message whose sender uses an address the table has under
/// another hardware address ends those entries (`rlb_purge_src_ip`), and a
/// reply gives the client's hardware address (`rlb_update_entry_from_arp`).
pub(super) fn rlb_arp_recv(bond: &BondDev, frame: &[u8]) {
    if frame[12..14] != [0x08, 0x06] {
        return;
    }
    let Some(arp) = pkt::parse_arp(&frame[ETH_HDR_LEN..]) else {
        return;
    };
    let mut guard = bond.state.lock();
    let alb = &mut guard.alb;
    if !alb.rlb_enabled || alb.rx.is_empty() {
        return;
    }
    let Alb { rx, used, .. } = alb;
    used.retain(|index| {
        let client = &mut rx[usize::from(*index)];
        let gone = client.ip_src == arp.spa && client.mac_src != arp.sha;
        if gone {
            rlb_free(client);
        }
        !gone
    });
    if arp.op != ARP_OP_REPLY {
        return;
    }
    let client = &mut alb.rx[simple_hash(&arp.spa)];
    if client.assigned
        && client.ip_src == arp.tpa
        && client.ip_dst == arp.spa
        && client.mac_dst != arp.sha
    {
        client.mac_dst = arp.sha;
        client.ntt = true;
        alb.rx_ntt = true;
    }
}

/// `rlb_init_table_entry_dst`.
fn rlb_free(client: &mut RlbClient) {
    client.assigned = false;
    client.slave = DevUid::NONE;
    client.vlan_tci = 0;
}

/// `bond_alb_clear_vlan`: the clients in VLAN `vid`, which the bond leaves,
/// are forgotten (`rlb_clear_vlan`) and not told anything there any more.
pub(super) fn clear_vlan(bond: &BondDev, vid: u16) {
    let mut guard = bond.state.lock();
    let alb = &mut guard.alb;
    if !alb.rlb_enabled {
        return;
    }
    let Alb { rx, used, .. } = alb;
    used.retain(|index| {
        let client = &mut rx[usize::from(*index)];
        let gone = client.vlan_tci & 0x0fff == vid;
        if gone {
            rlb_free(client);
        }
        !gone
    });
}

/// `rlb_clear_slave`: the clients of a slave that goes, or lost its link, get
/// another one, and the switch learns that slave's address on the active one.
fn rlb_clear_slave(bond: &BondDev, uid: DevUid) {
    let devs = slave_devs(bond);
    let is_active = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let slaves = rx_slaves(s, &devs);
        for at in (0..s.alb.used.len()).rev() {
            let index = usize::from(s.alb.used[at]);
            if s.alb.rx[index].slave != uid {
                continue;
            }
            let assigned = next_rx_slave(&slaves, &mut s.alb.rx_slave);
            let client = &mut s.alb.rx[index];
            client.slave = assigned;
            if assigned != DevUid::NONE && valid_ether_addr(&client.mac_dst) {
                client.ntt = true;
                s.alb.rx_ntt = true;
                s.alb.update_retry = RLB_UPDATE_RETRY;
            }
        }
        s.curr_active == uid
    };
    if !is_active {
        if let Some(dev) = iface::lookup_uid(uid) {
            rlb_teach_disabled_mac_on_primary(bond, dev.mac);
        }
    }
}

/// `rlb_teach_disabled_mac_on_primary`: for 10 s the active slave takes the
/// frames for an address of a slave that cannot, until the clients know.
fn rlb_teach_disabled_mac_on_primary(bond: &BondDev, mac: [u8; 6]) {
    let active = {
        let mut s = bond.state.lock();
        if s.curr_active == DevUid::NONE {
            return;
        }
        s.alb.primary_is_promisc = true;
        s.alb.promisc_timeout = 0;
        s.curr_active
    };
    bond_sync_rx_mode(bond);
    send_learning_packets(bond, active, mac, true);
}

/// `rlb_req_update_slave_clients`: "The slave was assigned a new mac address
/// - update the clients".
fn rlb_req_update_slave_clients(bond: &BondDev, uid: DevUid) {
    let mut guard = bond.state.lock();
    let alb = &mut guard.alb;
    let mut ntt = false;
    for index in &alb.used {
        let client = &mut alb.rx[usize::from(*index)];
        if client.slave == uid && valid_ether_addr(&client.mac_dst) {
            client.ntt = true;
            ntt = true;
        }
    }
    if ntt {
        alb.rx_ntt = true;
        // "fasten the change"
        alb.update_retry = RLB_UPDATE_RETRY;
    }
}

/// The `rlb` part of `bond_alb_monitor`: give the clients slaves again after
/// one came up (`rlb_rebalance`), and tell those that need to know
/// (`rlb_update_rx_clients`).
fn rlb_tick(s: &mut BondState, devs: &SlaveDevs, frames: &mut Frames) {
    if core::mem::take(&mut s.alb.rebalance) {
        let slaves = rx_slaves(s, devs);
        for at in (0..s.alb.used.len()).rev() {
            let index = usize::from(s.alb.used[at]);
            let assigned = next_rx_slave(&slaves, &mut s.alb.rx_slave);
            let client = &mut s.alb.rx[index];
            if assigned != DevUid::NONE && client.slave != assigned {
                client.slave = assigned;
                if client.mac_dst != [0; 6] {
                    client.ntt = true;
                    s.alb.rx_ntt = true;
                }
            }
        }
    }
    let alb = &mut s.alb;
    if !alb.rx_ntt {
        return;
    }
    if alb.update_delay != 0 {
        alb.update_delay -= 1;
        return;
    }
    for index in alb.used.iter().rev() {
        let client = &mut alb.rx[usize::from(*index)];
        if client.ntt {
            update_client(frames, client, devs);
            if alb.update_retry == 0 {
                client.ntt = false;
            }
        }
    }
    // "do not update the entries again until this counter is zero so that not
    // to confuse the clients."
    alb.update_delay = RLB_UPDATE_DELAY;
    if alb.update_retry != 0 {
        alb.update_retry -= 1;
    } else {
        alb.rx_ntt = false;
    }
}

// ── Addresses ───────────────────────────────────────────────────────────

/// `alb_send_learning_packets`: frames from and to `mac` on a slave, by which
/// the switch learns where it is; one more in each VLAN right above the bond,
/// from that device's own address if it has one, and, unless `strict_match`,
/// one from each MACVLAN device.
fn send_learning_packets(bond: &BondDev, uid: DevUid, mac: [u8; 6], strict_match: bool) {
    let mut frames = Frames::new();
    // `alb_send_lp_vid`: ETH_P_LOOPBACK, ETH_ZLEN bytes.
    let mut push = |mac: [u8; 6], tag: Option<(u16, u16)>| {
        let mut frame = Vec::with_capacity(64);
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&mac);
        if let Some((proto, vid)) = tag.filter(|(_, vid)| *vid != 0) {
            frame.extend_from_slice(&proto.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&[0x90, 0x00]);
        frame.resize(frame.len() + 46, 0);
        frames.push((uid, frame));
    };
    push(mac, None);
    for upper in netdev_adj::netdev_upper_devs(bond.uid) {
        let Some(dev) = iface::lookup_uid(upper) else {
            continue;
        };
        if let Some((_, vid, proto, _)) = crate::vlan::vlan_dev_info(&dev.name) {
            let own = if dev.addr_assign_type == NET_ADDR_STOLEN {
                mac
            } else {
                dev.mac
            };
            push(own, Some((proto, vid)));
        }
    }
    if !strict_match {
        let mut macvlans: Vec<iface::NetIfaceSnapshot> = Vec::new();
        let mut visit = |upper: DevUid| {
            let dev = iface::lookup_uid(upper);
            if let Some(dev) = dev.filter(|d| crate::macvlan::is_macvlan(&d.name)) {
                macvlans.push(dev);
            }
            0
        };
        netdev_adj::netdev_walk_all_upper_dev(bond.uid, &mut visit);
        for dev in macvlans {
            if let Some(tags) = arp::device_path(bond.uid, dev.uid, 0) {
                push(dev.mac, tags.first().copied());
            }
        }
    }
    send_all(&frames);
}

/// `dev_addr_set`: the device's address in software only.
fn dev_addr_set(name: &str, mac: [u8; 6]) {
    let _ = iface::with_features(name, |e| e.mac = mac);
}

/// In balance-tlb the hardware of every slave has the bond's address `mac`,
/// whatever `dev->dev_addr` says. It has to say so before the device gets
/// another address, or setting the one it already shows would be no change,
/// and the hardware would keep the bond's.
pub(super) fn hardware_has(name: &str, mac: [u8; 6]) {
    dev_addr_set(name, mac);
}

/// `alb_set_slave_mac_addr`: "for rlb each slave must have a unique hw mac
/// addresses so that each slave will receive packets destined to a different
/// mac".
fn set_slave_mac(mode: u8, name: &str, mac: [u8; 6]) -> Result<(), i32> {
    if mode == BOND_MODE_TLB {
        dev_addr_set(name, mac);
        return Ok(());
    }
    set_dev_mac(name, mac).map_err(|_| EOPNOTSUPP)
}

/// `alb_swap_mac_addr` and `alb_fasten_mac_swap`: two devices exchange their
/// addresses, and the switch and the clients are told. `detached` is the
/// first one when it just left the bond: its link's state then.
fn swap_macs(bond: &BondDev, first: DevUid, second: DevUid, detached: Option<bool>) {
    let mode = bond.state.lock().params.mode;
    let (Some(a), Some(b)) = (iface::lookup_uid(first), iface::lookup_uid(second)) else {
        return;
    };
    let _ = set_slave_mac(mode, &a.name, b.mac);
    let _ = set_slave_mac(mode, &b.name, a.mac);
    let first_can_tx = match detached {
        Some(link_up) => link_up && slave_dev_is_up(&a),
        None => slave_can_tx(bond, first),
    };
    let second_can_tx = slave_can_tx(bond, second);
    let rlb = bond.state.lock().alb.rlb_enabled;
    let mut disabled = None;
    for (dev, can_tx) in [(&a, first_can_tx), (&b, second_can_tx)] {
        let mac = iface::lookup_uid(dev.uid).map_or(dev.mac, |d| d.mac);
        if can_tx {
            send_learning_packets(bond, dev.uid, mac, false);
            if rlb {
                rlb_req_update_slave_clients(bond, dev.uid);
            }
        } else {
            disabled = Some(mac);
        }
    }
    if let (true, Some(mac)) = (rlb && first_can_tx != second_can_tx, disabled) {
        // "A disabled slave was assigned an active mac addr"
        rlb_teach_disabled_mac_on_primary(bond, mac);
    }
}

/// `alb_handle_addr_collision_on_attach`: a new slave whose address another
/// slave uses, or the bond, gets the permanent address of a slave that does
/// not use it.
fn addr_collision_on_attach(
    bond: &BondDev,
    mode: u8,
    name: &str,
    perm: [u8; 6],
) -> Result<(), i32> {
    let devs = slave_devs(bond);
    if devs.devs.is_empty() {
        return Ok(());
    }
    let bond_mac = bond.dev().map(|d| d.mac).unwrap_or_default();
    if perm != bond_mac {
        if devs.with_mac(perm).is_none() {
            return Ok(());
        }
        let _ = set_slave_mac(mode, name, bond_mac);
    }
    let (perms, active) = {
        let s = bond.state.lock();
        let perms: TcbChunks<[u8; 6]> = s.slaves.iter().map(|sl| sl.perm_hwaddr).collect();
        (perms, s.curr_active)
    };
    let free = perms.into_iter().find(|p| devs.with_mac(*p).is_none());
    match free {
        Some(mac) => {
            let _ = set_slave_mac(mode, name, mac);
            Ok(())
        }
        None if active != DevUid::NONE || devs.with_mac(bond_mac).is_some() => Err(EFAULT),
        None => Ok(()),
    }
}

// ── What the rest of the driver calls ───────────────────────────────────

/// `bond_alb_init_slave`, before device `name` joins the bond: its own
/// address again, if no other slave has it.
pub(super) fn init_slave(bond: &BondDev, name: &str, perm: [u8; 6]) -> Result<(), i32> {
    let mode = bond.state.lock().params.mode;
    set_slave_mac(mode, name, perm)?;
    addr_collision_on_attach(bond, mode, name, perm)?;
    order_rebalance(&mut bond.state.lock());
    Ok(())
}

/// "order a rebalance ASAP".
fn order_rebalance(s: &mut BondState) {
    s.alb.tx_rebalance_counter = REBALANCE_TICKS;
    if s.alb.rlb_enabled {
        s.alb.rebalance = true;
    }
}

/// `bond_alb_deinit_slave`, once `slave` left the list: the slave that has its
/// permanent address gives it back (`alb_change_hw_addr_on_detach`), and its
/// peers go to the others.
pub(super) fn deinit_slave(bond: &BondDev, slave: &Slave) {
    let devs = slave_devs(bond);
    let bond_mac = bond.dev().map(|d| d.mac);
    let own = iface::lookup_uid(slave.uid).map(|d| d.mac);
    if own != Some(slave.perm_hwaddr) && bond_mac != Some(slave.perm_hwaddr) {
        if let Some(other) = devs.with_mac(slave.perm_hwaddr) {
            let link_up = slave.link == BOND_LINK_UP;
            swap_macs(bond, slave.uid, other, Some(link_up));
        }
    }
    let rlb = {
        let mut s = bond.state.lock();
        tlb_clear_slave(&mut s, slave.uid, false);
        s.alb.rx_slave = DevUid::NONE;
        s.alb.rlb_enabled
    };
    if rlb {
        rlb_clear_slave(bond, slave.uid);
    }
}

/// `bond_alb_handle_link_change`.
pub(super) fn handle_link_change(bond: &BondDev, uid: DevUid, link_up: bool) {
    let (rlb, nondyn) = {
        let mut s = bond.state.lock();
        if link_up {
            order_rebalance(&mut s);
        } else {
            tlb_clear_slave(&mut s, uid, false);
        }
        (s.alb.rlb_enabled, s.params.tlb_dynamic_lb == 0)
    };
    if rlb && !link_up {
        rlb_clear_slave(bond, uid);
    }
    if nondyn {
        bond_update_slave_arr(bond);
    }
}

/// `bond_alb_handle_active_change` once `new_active` is the active slave: it
/// gets the bond's address, in exchange for its own.
pub(super) fn handle_active_change(bond: &BondDev, new_active: DevUid, old_active: DevUid) {
    if new_active == DevUid::NONE {
        return;
    }
    let Some(bond_mac) = bond.dev().map(|d| d.mac) else {
        return;
    };
    let swap = if old_active != DevUid::NONE {
        Some(old_active)
    } else {
        slave_devs(bond).with_mac(bond_mac)
    };
    let mode = {
        let mut s = bond.state.lock();
        if let Some(swap) = swap {
            tlb_clear_slave(&mut s, swap, true);
        }
        tlb_clear_slave(&mut s, new_active, true);
        s.params.mode
    };
    let Some(dev) = iface::lookup_uid(new_active) else {
        return;
    };
    if mode == BOND_MODE_TLB {
        // "in TLB mode, the slave might flip down/up with the old dev_addr,
        // and thus filter bond->dev_addr's packets, so force bond's mac"
        let _ = set_dev_mac(&dev.name, bond_mac);
        dev_addr_set(&dev.name, dev.mac);
    }
    match swap {
        Some(swap) if swap != new_active => swap_macs(bond, swap, new_active, None),
        _ => {
            let _ = set_slave_mac(mode, &dev.name, bond_mac);
            send_learning_packets(bond, new_active, bond_mac, false);
        }
    }
}

/// `bond_alb_set_mac_address`: the bond's address changes to `new` (the caller
/// sets it afterwards); the active slave gets it.
pub(super) fn set_mac_address(bond: &BondDev, new: [u8; 6], old: [u8; 6]) -> Result<(), i32> {
    if !valid_ether_addr(&new) {
        return Err(EADDRNOTAVAIL);
    }
    let (mode, active) = {
        let s = bond.state.lock();
        (s.params.mode, s.curr_active)
    };
    if mode == BOND_MODE_TLB {
        // `alb_set_mac_address`: the hardware of every slave takes it.
        let devs = slave_devs(bond).devs;
        let set = |dev: &SlaveDev, mac: [u8; 6]| {
            let Some(name) = iface::lookup_uid(dev.uid).map(|d| d.name) else {
                return Ok(());
            };
            let result = set_dev_mac(&name, mac);
            dev_addr_set(&name, dev.mac);
            result
        };
        for (at, dev) in devs.iter().enumerate() {
            if let Err(e) = set(dev, new) {
                for done in &devs[..at] {
                    let _ = set(done, old);
                }
                return Err(e);
            }
        }
    }
    let Some(dev) = iface::lookup_uid(active) else {
        return Ok(());
    };
    match slave_devs(bond).with_mac(new) {
        Some(swap) if swap == active => {}
        Some(swap) => swap_macs(bond, swap, active, None),
        None => {
            let _ = set_slave_mac(mode, &dev.name, new);
            send_learning_packets(bond, active, new, false);
            if bond.state.lock().alb.rlb_enabled {
                rlb_req_update_slave_clients(bond, active);
            }
        }
    }
    Ok(())
}

/// The tables of a bond with parameters `p`, to be made with no lock held.
pub(super) struct Tables {
    tx: Vec<TlbClient>,
    rx: Vec<RlbClient>,
}

pub(super) fn tables(p: &BondParams) -> Tables {
    let size = |wanted: bool| if wanted { HASH_TABLE_SIZE } else { 0 };
    Tables {
        tx: alloc::vec![TlbClient::default(); size(p.is_lb())],
        rx: alloc::vec![RlbClient::default(); size(p.mode == BOND_MODE_ALB)],
    }
}

/// `bond_alb_initialize` with new tables, and `bond_alb_deinitialize` with
/// none: returns the old ones.
pub(super) fn set_tables(s: &mut BondState, new: Tables) -> Tables {
    s.alb.used.clear();
    if !new.tx.is_empty() {
        s.alb.rlb_enabled = !new.rx.is_empty();
        s.alb.unbalanced = 0;
    }
    Tables {
        tx: core::mem::replace(&mut s.alb.tx, new.tx),
        rx: core::mem::replace(&mut s.alb.rx, new.rx),
    }
}

/// No tables (`bond_alb_deinitialize`).
pub(super) fn no_tables() -> Tables {
    Tables {
        tx: Vec::new(),
        rx: Vec::new(),
    }
}

/// `bond_alb_monitor`: one tick. The next one is due after the returned
/// jiffies; `None` when the bond is closed or balances nothing.
pub(super) fn bond_alb_monitor(bond: &TcbArc<BondDev>) -> Option<u64> {
    let next = Some(msecs_to_jiffies(ALB_TICK_MS).max(1));
    let mut learn: TcbChunks<(DevUid, bool)> = TcbChunks::new();
    let promisc_over = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        if !s.open || !s.params.is_lb() {
            return None;
        }
        if s.slaves.is_empty() {
            s.alb.tx_rebalance_counter = 0;
            s.alb.lp_counter = 0;
            return next;
        }
        s.alb.tx_rebalance_counter = s.alb.tx_rebalance_counter.saturating_add(1);
        s.alb.lp_counter = s.alb.lp_counter.saturating_add(1);
        let lp_ticks = s.params.lp_interval.saturating_mul(ALB_TIMER_TICKS_PER_SEC);
        if s.alb.lp_counter >= lp_ticks {
            // "If updating current_active, use all currently user mac
            // addresses (!strict_match). [...] In RLB mode, we always use
            // strict matches."
            let strict = |sl: &Slave| sl.uid != s.curr_active || s.alb.rlb_enabled;
            learn = s.slaves.iter().map(|sl| (sl.uid, strict(sl))).collect();
            s.alb.lp_counter = 0;
        }
        if s.alb.tx_rebalance_counter >= REBALANCE_TICKS {
            // `tlb_clear_slave` of every slave, in one pass.
            for entry in s.alb.tx.iter_mut().filter(|e| e.tx_slave != DevUid::NONE) {
                entry.free(true);
            }
            for sl in &mut s.slaves {
                sl.tlb_load = 0;
                if sl.uid == s.curr_active {
                    // `reset_unbalanced_load`.
                    let load = core::mem::take(&mut s.alb.unbalanced);
                    sl.tlb_load = load / REBALANCE_INTERVAL;
                }
            }
            s.alb.tx_rebalance_counter = 0;
        }
        s.alb.rlb_enabled && s.alb.primary_is_promisc && {
            s.alb.promisc_timeout += 1;
            s.alb.promisc_timeout >= RLB_PROMISC_TIMEOUT
        }
    };
    for (uid, strict) in learn {
        if let Some(dev) = iface::lookup_uid(uid) {
            send_learning_packets(bond, uid, dev.mac, strict);
        }
    }
    if promisc_over {
        // "dev_set_promiscuity requires rtnl and nothing else. Avoid race
        // with bond_close."
        let Some(_rtnl) = rtnl_trylock() else {
            return next;
        };
        {
            let mut s = bond.state.lock();
            s.alb.promisc_timeout = 0;
            if s.curr_active != DevUid::NONE {
                s.alb.primary_is_promisc = false;
            }
        }
        bond_sync_rx_mode(bond);
    }
    let devs = slave_devs(bond);
    let mut frames = Frames::new();
    {
        let mut s = bond.state.lock();
        if s.alb.rlb_enabled {
            rlb_tick(&mut s, &devs, &mut frames);
        }
    }
    send_all(&frames);
    next
}
