// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ARP and NS link monitor (`drivers/net/bonding/bond_main.c`,
//! `bond_arp_monitor`): every `arp_interval` ms ARP requests and IPv6
//! neighbour solicitations go to the targets, and a slave's link is up while
//! frames come in on it. `arp_validate` says which frames count
//! (`bond_rcv_validate`).
//!
//! It takes the place of the MII monitor in the modes that have one path to
//! the target per slave: balance-rr, active-backup, balance-xor, broadcast.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::timer::{jiffies, msecs_to_jiffies};

use super::ad::notify_later;
use super::main::{
    bond_peer_notify_may_events, bond_select_active_slave, bond_set_carrier, bond_update_slave_arr,
    lower_state_changed, set_slave_active_flags, set_slave_inactive_flags, slave_state_notify,
    slaves_up, UpSet,
};
use super::{
    BondDev, BondParams, BondState, Slave, BOND_LINK_BACK, BOND_LINK_DOWN, BOND_LINK_FAIL,
    BOND_LINK_UP, BOND_MAX_ARP_TARGETS, BOND_MODE_ACTIVEBACKUP, BOND_MODE_XOR,
};
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::ipv4::Ipv4Addr;
use crate::netdev_adj;
use crate::pkt::{self, ARP_OP_REPLY, ARP_PAYLOAD_LEN, ETH_HDR_LEN};
use crate::rtnl::rtnl_trylock;

/// `BOND_ARP_TARGETS_ALL`.
const BOND_ARP_TARGETS_ALL: u32 = 1;
/// `BOND_ARP_FILTER`: only ARP and IPv6 frames count, validated or not.
const BOND_ARP_FILTER: u32 = 4;
/// `MAX_NEST_DEV`.
const MAX_NEST_DEV: usize = 8;

/// The timestamps of `struct slave`, in jiffies.
#[derive(Clone, Debug, Default)]
pub(super) struct Times {
    pub(super) last_link_up: u64,
    last_tx: u64,
    last_rx: u64,
    target_last_rx: [u64; BOND_MAX_ARP_TARGETS],
}

#[cfg(any(test, feature = "kernel-test"))]
static SKEW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `jiffies`; a test can set the clock on.
pub(super) fn now() -> u64 {
    #[cfg(any(test, feature = "kernel-test"))]
    let skew = SKEW.load(core::sync::atomic::Ordering::Acquire);
    #[cfg(not(any(test, feature = "kernel-test")))]
    let skew = 0;
    jiffies().wrapping_add(skew)
}

/// `time_after(a, b)`.
fn time_after(a: u64, b: u64) -> bool {
    (b.wrapping_sub(a) as i64) < 0
}

fn delta(p: &BondParams) -> u64 {
    msecs_to_jiffies(u64::from(p.arp_interval))
}

/// `bond_time_in_interval`: whether `last_act` is at most `intervals` and a
/// half monitor intervals ago.
fn time_in_interval(p: &BondParams, last_act: u64, intervals: u64) -> bool {
    let (now, delta) = (now(), delta(p));
    let from = last_act.wrapping_sub(delta);
    let to = last_act.wrapping_add(intervals * delta + delta / 2);
    !time_after(from, now) && !time_after(now, to)
}

/// `slave_last_rx`: with `arp_all_targets` all, when the target that is
/// silent for longest was heard.
fn last_rx(p: &BondParams, slave: &Slave) -> u64 {
    if p.arp_all_targets != BOND_ARP_TARGETS_ALL {
        return slave.arp.last_rx;
    }
    let heard = &slave.arp.target_last_rx;
    let mut oldest = heard[0];
    for at in heard.iter().take(p.arp_targets.len()).skip(1) {
        if time_after(oldest, *at) {
            oldest = *at;
        }
    }
    oldest
}

/// `bond_arp_down_seed`: "Too old for the up test in the ARP monitors."
fn down_seed(p: &BondParams) -> u64 {
    now().wrapping_sub(2 * delta(p) + 1)
}

/// `bond_arp_seed_slave`: "Keep a slave that is not UP down until it receives
/// traffic. Give a slave that is UP a full arp_missed_max window."
pub(super) fn seed_slave(p: &BondParams, slave: &mut Slave) {
    let seed = if slave.link == BOND_LINK_UP {
        slave.arp.last_link_up = now();
        slave.arp.last_link_up
    } else {
        down_seed(p)
    };
    slave.arp.last_rx = seed;
    slave.arp.target_last_rx = [seed; BOND_MAX_ARP_TARGETS];
    slave.arp.last_tx = seed;
}

/// `bond_arp_reseed_slaves`: the monitor starts. The timestamps of a slave
/// that is not up and running (`up`) only move back.
pub(super) fn reseed_slaves(s: &mut BondState, up: &UpSet) {
    let seed = down_seed(&s.params);
    let age = |at: &mut u64| {
        if time_after(*at, seed) {
            *at = seed;
        }
    };
    for sl in &mut s.slaves {
        if sl.link == BOND_LINK_UP && up.has(sl.uid) {
            seed_slave(&s.params, sl);
            continue;
        }
        age(&mut sl.arp.last_rx);
        sl.arp.target_last_rx.iter_mut().for_each(age);
        age(&mut sl.arp.last_tx);
    }
}

// ── Targets ─────────────────────────────────────────────────────────────

/// `slave->target_last_arp_rx[slot] = last_rx` for every slave, as target
/// number `slot` of either family is set.
pub(super) fn target_set(s: &mut BondState, slot: usize) {
    let now = now();
    for sl in &mut s.slaves {
        sl.arp.target_last_rx[slot] = now;
    }
}

/// `bond_option_arp_ip_target_rem`: target number `slot` goes, the ones
/// behind it move up with their timestamps.
pub(super) fn arp_target_remove(s: &mut BondState, slot: usize) {
    let last = s.params.arp_targets.len() - 1;
    s.params.arp_targets.remove(slot);
    for sl in &mut s.slaves {
        sl.arp.target_last_rx.copy_within(slot + 1..=last, slot);
        sl.arp.target_last_rx[last] = 0;
    }
}

/// `bond_option_arp_ip_targets_clear` and `bond_option_ns_ip6_targets_clear`:
/// both forget when a target was heard.
pub(super) fn targets_forget(s: &mut BondState) {
    for sl in &mut s.slaves {
        sl.arp.target_last_rx = [0; BOND_MAX_ARP_TARGETS];
    }
}

/// `slave_set_ns_maddrs`: the solicited-node groups of the NS targets, which
/// a backup slave of an active-backup bond listens to while frames are
/// validated: it hears the solicitations the active slave sends.
pub(super) fn ns_maddrs(p: &BondParams) -> Vec<([u8; 6], bool)> {
    let mut maddrs = Vec::new();
    if p.arp_validate == 0 || p.mode != BOND_MODE_ACTIVEBACKUP {
        return maddrs;
    }
    for target in &p.ns_targets {
        let group = crate::ipv6::addrs::solicited_node_multicast(target);
        let maddr = (crate::ipv6::addrs::multicast_mac(&group), false);
        if !maddrs.contains(&maddr) {
            maddrs.push(maddr);
        }
    }
    maddrs
}

// ── Probes ──────────────────────────────────────────────────────────────

/// `bond_verify_device_path`: the VLAN tags, outermost first, of the devices
/// between `start` and `end` above it; `None` when `end` is not there.
pub(super) fn device_path(start: DevUid, end: DevUid, level: usize) -> Option<Vec<(u16, u16)>> {
    if start == end {
        return Some(Vec::new());
    }
    if level > MAX_NEST_DEV {
        return None;
    }
    for upper in netdev_adj::netdev_upper_devs(start) {
        let Some(mut tags) = device_path(upper, end, level + 1) else {
            continue;
        };
        let vlan = iface::lookup_uid(upper).and_then(|d| crate::vlan::vlan_dev_info(&d.name));
        if let Some((_, vid, proto, _)) = vlan.filter(|(_, vid, ..)| *vid != 0) {
            tags.insert(0, (proto, vid));
        }
        return Some(tags);
    }
    None
}

/// The tags of a probe that leaves through device `name`, the bond or one
/// above it. `None`: "Not our device - skip".
fn path_tags(bond: &BondDev, name: &str) -> Option<Vec<(u16, u16)>> {
    device_path(bond.uid, iface::uid_of(name)?, 0)
}

/// `bond_confirm_addr(dev, dst, 0)`: the device's address in the subnet of
/// `dst`, 0.0.0.0 for none.
fn confirm_addr(name: &str, dst: [u8; 4]) -> [u8; 4] {
    iface::get_addrs(name)
        .into_iter()
        .find(|(addr, prefix_len)| {
            let net = crate::route::Ipv4Net {
                addr: *addr,
                prefix_len: *prefix_len,
            };
            net.contains(Ipv4Addr(dst))
        })
        .map_or([0; 4], |(addr, _)| addr.0)
}

/// `bond_handle_vlan` and `arp_xmit` / `ndisc_send_skb`: the switch may take
/// only tagged frames, so a probe has the tags its answer will have.
fn send_probe(bond: &BondDev, dev: &NetIfaceSnapshot, mut frame: Vec<u8>, tags: &[(u16, u16)]) {
    for (proto, vid) in tags.iter().rev() {
        let [p0, p1] = proto.to_be_bytes();
        let [v0, v1] = vid.to_be_bytes();
        // Behind the addresses.
        drop(frame.splice(12..12, [p0, p1, v0, v1]));
    }
    if let Some(sl) = bond.state.lock().slave_mut(dev.uid) {
        sl.arp.last_tx = now();
    }
    let _ = dev.xmit(&frame);
}

/// `bond_send_validate`: a request to every target on slave `uid`, with
/// the source the route to it gives, or none without a route.
fn send_validate(bond: &BondDev, uid: DevUid) {
    let Some(dev) = iface::lookup_uid(uid) else {
        return;
    };
    let (arp_targets, ns_targets) = {
        let s = bond.state.lock();
        (s.params.arp_targets.clone(), s.params.ns_targets.clone())
    };
    // `bond_arp_send_all`.
    for target in arp_targets {
        let route = crate::route::route_lookup_in(dev.net_ns_id, Ipv4Addr(target));
        let (source, tags) = match route {
            None => ([0; 4], Vec::new()),
            Some(route) => {
                let Some(tags) = path_tags(bond, &route.iface) else {
                    continue;
                };
                (confirm_addr(&route.iface, target), tags)
            }
        };
        let mut frame = alloc::vec![0u8; ETH_HDR_LEN + ARP_PAYLOAD_LEN];
        if pkt::build_arp_request(&mut frame, dev.mac, source, target).is_some() {
            send_probe(bond, &dev, frame, &tags);
        }
    }
    // `bond_ns_send_all`.
    for target in ns_targets {
        use crate::ipv6::addrs;
        use crate::ipv6::route::NextHop;
        // A link-local target has a route on every device: the bond's.
        let route = crate::ipv6::route::lookup_in(dev.net_ns_id, &target, Some(bond.name.as_str()));
        let (source, tags) = match route {
            NextHop::Unreachable => (None, Vec::new()),
            NextHop::Direct(name) | NextHop::Gateway { iface: name, .. } => {
                let Some(tags) = path_tags(bond, &name) else {
                    continue;
                };
                let source = addrs::pick_source_in(dev.net_ns_id, &name, &target);
                (source, tags)
            }
        };
        // `ndisc_ns_create`: the link-layer address only with a source.
        let group = addrs::solicited_node_multicast(&target);
        let body = match source {
            Some(source) => crate::ipv6_stack::build_ns_packet(source, group, target, dev.mac),
            None => crate::ipv6_stack::build_dad_ns_packet(target),
        };
        let mut frame = Vec::new();
        crate::ipv6_stack::build_frame(
            &mut frame,
            crate::ipv6_stack::Ipv6FrameSpec {
                src_mac: dev.mac,
                dst_mac: addrs::multicast_mac(&group),
                src_ip: source.unwrap_or_default(),
                dst_ip: group,
                next_header: IPPROTO_ICMPV6,
                hop_limit: 255,
                body: &body,
            },
        );
        send_probe(bond, &dev, frame, &tags);
    }
}

// ── Receive ─────────────────────────────────────────────────────────────

const IPPROTO_ICMPV6: u8 = 58;
/// `NDISC_NEIGHBOUR_SOLICITATION`, `NDISC_NEIGHBOUR_ADVERTISEMENT`.
const NDISC_NS: u8 = 135;
const NDISC_NA: u8 = 136;
/// `in6addr_linklocal_allnodes`.
const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Whether the bond or a device above it is one that `f` looks for.
fn any_device(bond: &BondDev, f: impl Fn(&NetIfaceSnapshot) -> bool) -> bool {
    let mut seen = BTreeSet::from([bond.uid]);
    let mut todo = alloc::vec![bond.uid];
    while let Some(uid) = todo.pop() {
        if iface::lookup_uid(uid).is_some_and(|dev| f(&dev)) {
            return true;
        }
        let uppers = netdev_adj::netdev_upper_devs(uid);
        todo.extend(uppers.into_iter().filter(|upper| seen.insert(*upper)));
    }
    false
}

/// `bond_has_this_ip`. 0.0.0.0 is the address of a device without one: the
/// probes of a bond that has no address yet carry it.
fn has_this_ip(bond: &BondDev, ip: [u8; 4]) -> bool {
    any_device(bond, |dev| {
        let addrs = iface::get_addrs(&dev.name);
        addrs.iter().any(|(addr, _)| addr.0 == ip) || (ip == [0; 4] && addrs.is_empty())
    })
}

/// `bond_has_this_ip6`.
fn has_this_ip6(bond: &BondDev, ip: &[u8; 16]) -> bool {
    any_device(bond, |dev| {
        crate::ipv6::addrs::is_local_on_in(dev.net_ns_id, &dev.name, ip)
    })
}

/// How far a frame on a slave is trusted (`bond_arp_rcv`).
enum Trust {
    /// As an answer to a probe.
    Answer,
    /// As a probe the active slave sent: sender and target change places.
    Probe,
    No,
}

/// "We 'trust' the received ARP enough to validate it if: (a) the slave
/// receiving the ARP is active, or (b) the receiving slave isn't active, but
/// there is a currently active slave and it received valid arp reply(s) after
/// it became the currently active slave, or (c) there is an ARP slave that
/// sent an ARP during the prior ARP interval, and we receive an ARP reply on
/// any slave."
fn trust(s: &BondState, backup: bool, reply: bool) -> Trust {
    if !backup {
        return Trust::Answer;
    }
    let p = &s.params;
    if let Some(active) = s.slave(s.curr_active) {
        if time_after(last_rx(p, active), active.arp.last_link_up) {
            return Trust::Probe;
        }
    }
    match s.slave(s.curr_arp_slave) {
        Some(prober) if reply && time_in_interval(p, prober.arp.last_tx, 1) => Trust::Answer,
        _ => Trust::No,
    }
}

/// `bond_rcv_validate`, for every frame a slave of an ARP monitored bond
/// receives: note when it came in, if it counts.
pub(super) fn rcv_validate(bond: &BondDev, slave: &NetIfaceSnapshot, frame: &[u8]) {
    let is_arp = frame[12..14] == [0x08, 0x06];
    let is_ipv6 = frame[12..14] == [0x86, 0xdd];
    let mut s = bond.state.lock();
    let validate = s.params.arp_validate;
    let Some(sl) = s.slave_mut(slave.uid) else {
        return;
    };
    let backup = sl.backup;
    // `slave_do_arp_validate`, `slave_do_arp_validate_only`.
    if validate & (1 << u32::from(backup)) == 0 {
        if validate & BOND_ARP_FILTER == 0 || is_arp || is_ipv6 {
            sl.arp.last_rx = now();
        }
        return;
    }
    // PACKET_OTHERHOST.
    if frame[0] & 1 == 0 && frame[..6] != slave.mac {
        return;
    }
    let payload = &frame[ETH_HDR_LEN..];
    let slot = if is_arp {
        let Some(arp) = pkt::parse_arp(payload) else {
            return;
        };
        let (sender, target) = match trust(&s, backup, arp.op == ARP_OP_REPLY) {
            Trust::Answer => (arp.spa, arp.tpa),
            Trust::Probe => (arp.tpa, arp.spa),
            Trust::No => return,
        };
        drop(s);
        validate_arp(bond, sender, target)
    } else if is_ipv6 {
        let Some((source, dest)) = neighbour_discovery(payload) else {
            return;
        };
        let (source, dest) = match trust(&s, backup, true) {
            Trust::Answer => (source, dest),
            Trust::Probe => (dest, source),
            Trust::No => return,
        };
        drop(s);
        validate_na(bond, &source, &dest)
    } else {
        return;
    };
    if let Some(slot) = slot {
        let now = now();
        if let Some(sl) = bond.state.lock().slave_mut(slave.uid) {
            sl.arp.last_rx = now;
            sl.arp.target_last_rx[slot] = now;
        }
    }
}

/// `bond_validate_arp`: the number of the target that `sender` is, if the
/// frame is meant for this bond. The targets come first: most frames are from
/// none, and need no walk over the devices above the bond.
fn validate_arp(bond: &BondDev, sender: [u8; 4], target: [u8; 4]) -> Option<usize> {
    if sender == [0; 4] {
        return None;
    }
    let slot = {
        let s = bond.state.lock();
        s.params.arp_targets.iter().position(|t| *t == sender)
    }?;
    has_this_ip(bond, target).then_some(slot)
}

/// `bond_validate_na`.
fn validate_na(bond: &BondDev, source: &[u8; 16], dest: &[u8; 16]) -> Option<usize> {
    if *source == [0; 16] {
        return None;
    }
    let slot = {
        let s = bond.state.lock();
        s.params.ns_targets.iter().position(|t| t == source)
    }?;
    (*dest == ALL_NODES || has_this_ip6(bond, dest)).then_some(slot)
}

/// The source and destination of a neighbour solicitation or advertisement
/// (`bond_na_rcv`).
fn neighbour_discovery(packet: &[u8]) -> Option<([u8; 16], [u8; 16])> {
    if packet.get(6) != Some(&IPPROTO_ICMPV6)
        || !matches!(packet.get(40), Some(&NDISC_NS | &NDISC_NA))
    {
        return None;
    }
    let addr = |at: usize| -> Option<[u8; 16]> { packet.get(at..at + 16)?.try_into().ok() };
    Some((addr(8)?, addr(24)?))
}

// ── The monitors ────────────────────────────────────────────────────────

/// `bond_arp_monitor`: one round. The next one is due after the returned
/// jiffies; `None` when the bond is closed or `arp_interval` is 0.
pub(super) fn bond_arp_monitor(bond: &TcbArc<BondDev>) -> Option<u64> {
    let up = slaves_up(bond);
    let (interval, active_backup) = {
        let s = bond.state.lock();
        if !s.open || s.params.arp_interval == 0 {
            return None;
        }
        let interval = delta(&s.params).max(1);
        if s.slaves.is_empty() {
            return Some(interval);
        }
        (interval, s.params.mode == BOND_MODE_ACTIVEBACKUP)
    };
    if active_backup {
        if !activebackup_arp_mon(bond, &up) {
            return Some(1);
        }
    } else {
        loadbalance_arp_mon(bond, &up);
    }
    Some(interval)
}

/// `bond_loadbalance_arp_mon`: a slave is up while it both sent and received
/// something within the last intervals; each one sends its own probes.
fn loadbalance_arp_mon(bond: &TcbArc<BondDev>, up: &UpSet) {
    let mut do_failover = false;
    let mut state_changed = false;
    let probers: TcbChunks<DevUid> = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let p = &s.params;
        let missed_max = u64::from(p.missed_max);
        for sl in &mut s.slaves {
            sl.link_new_state = None;
            let heard = |intervals: u64| {
                time_in_interval(p, sl.arp.last_tx, intervals)
                    && time_in_interval(p, sl.arp.last_rx, intervals)
            };
            if sl.link != BOND_LINK_UP {
                if heard(1) {
                    sl.link_new_state = Some(BOND_LINK_UP);
                    state_changed = true;
                    do_failover |= s.curr_active == DevUid::NONE;
                }
            } else if !heard(missed_max) {
                sl.link_new_state = Some(BOND_LINK_DOWN);
                state_changed = true;
                sl.link_failure_count = sl.link_failure_count.saturating_add(1);
                do_failover |= sl.uid == s.curr_active;
            }
        }
        let slaves = s.slaves.iter().map(|sl| sl.uid);
        slaves.filter(|i| up.has(*i)).collect()
    };
    for uid in probers {
        send_validate(bond, uid);
    }
    if !state_changed {
        return;
    }
    // Left for the next round when rtnl is taken.
    let Some(_rtnl) = rtnl_trylock() else {
        return;
    };
    let (changed, xor) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        if !s.open {
            return;
        }
        let mut changed: TcbChunks<String> = TcbChunks::new();
        for sl in &mut s.slaves {
            if let Some(new) = sl.link_new_state.take() {
                sl.link = new;
            }
            // `bond_slave_state_change`.
            let backup = match sl.link {
                BOND_LINK_UP => false,
                BOND_LINK_DOWN => true,
                _ => continue,
            };
            if core::mem::replace(&mut sl.backup, backup) != backup {
                changed.push(sl.name.clone());
            }
        }
        (changed, s.params.mode == BOND_MODE_XOR)
    };
    lower_state_changed(&changed);
    if xor {
        bond_update_slave_arr(bond);
    }
    if do_failover {
        bond_select_active_slave(bond);
    }
}

/// `bond_activebackup_arp_mon`. `false`: rtnl is taken, come back at once.
fn activebackup_arp_mon(bond: &TcbArc<BondDev>, up: &UpSet) -> bool {
    let commit = ab_arp_inspect(&mut bond.state.lock());
    if commit {
        let Some(_rtnl) = rtnl_trylock() else {
            return false;
        };
        if !bond.state.lock().open {
            return true;
        }
        ab_arp_commit(bond);
    }
    let notify = ab_arp_probe(bond, up);
    let peers = bond.state.lock().send_peer_notif != 0;
    if peers || notify {
        let Some(_rtnl) = rtnl_trylock() else {
            return false;
        };
        if peers {
            bond_peer_notify_may_events(bond, true);
        }
        if notify {
            slave_state_notify(bond);
        }
    }
    true
}

/// `bond_ab_arp_inspect`: propose link states by when each slave received
/// something, and the active one sent. Returns whether there is something to
/// commit.
fn ab_arp_inspect(s: &mut BondState) -> bool {
    let p = &s.params;
    let missed_max = u64::from(p.missed_max);
    let mut commit = false;
    for sl in &mut s.slaves {
        let heard = last_rx(p, sl);
        sl.link_new_state = if sl.link != BOND_LINK_UP {
            if time_in_interval(p, heard, 1) {
                Some(BOND_LINK_UP)
            } else if sl.link == BOND_LINK_BACK {
                Some(BOND_LINK_FAIL)
            } else {
                None
            }
        } else if time_in_interval(p, sl.arp.last_link_up, 2) {
            // "Give slaves 2*delta after being enslaved or made active."
            None
        } else if sl.backup {
            // While a new active slave is searched for, a backup is not taken
            // down before it had its turn.
            let silent = !time_in_interval(p, heard, missed_max + 1);
            (s.curr_arp_slave == DevUid::NONE && silent).then_some(BOND_LINK_DOWN)
        } else {
            let silent = !time_in_interval(p, sl.arp.last_tx, missed_max)
                || !time_in_interval(p, heard, missed_max);
            silent.then_some(BOND_LINK_DOWN)
        };
        commit |= sl.link_new_state.is_some();
    }
    commit
}

/// `bond_ab_arp_commit`. rtnl held.
fn ab_arp_commit(bond: &TcbArc<BondDev>) {
    let mut do_failover = false;
    let changed = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let mut changed: TcbChunks<String> = TcbChunks::new();
        for at in 0..s.slaves.len() {
            let sl = &mut s.slaves[at];
            let Some(new) = sl.link_new_state.take() else {
                continue;
            };
            let uid = sl.uid;
            match new {
                BOND_LINK_UP => {
                    if s.curr_active == uid {
                        continue;
                    }
                    sl.link = BOND_LINK_UP;
                    let prio = sl.prio;
                    let prober = core::mem::take(&mut s.curr_arp_slave);
                    if let Some(prober) = s.slaves.iter_mut().find(|sl| sl.uid == prober) {
                        set_slave_inactive_flags(&s.params, prober);
                    }
                    let active_prio = s.slave(s.curr_active).map(|active| active.prio);
                    if active_prio.is_none_or(|active| prio > active) || uid == s.primary {
                        do_failover = true;
                    }
                }
                BOND_LINK_DOWN => {
                    sl.link_failure_count = sl.link_failure_count.saturating_add(1);
                    sl.link = BOND_LINK_DOWN;
                    set_slave_inactive_flags(&s.params, sl);
                    if s.curr_active == uid {
                        s.curr_arp_slave = DevUid::NONE;
                        do_failover = true;
                    }
                }
                // BOND_LINK_FAIL: the slave that probed and got no answer.
                _ => {
                    sl.link = BOND_LINK_FAIL;
                    set_slave_inactive_flags(&s.params, sl);
                    if s.curr_active != DevUid::NONE {
                        s.curr_arp_slave = DevUid::NONE;
                    }
                }
            }
            changed.push(s.slaves[at].name.clone());
        }
        changed
    };
    lower_state_changed(&changed);
    if do_failover {
        bond_select_active_slave(bond);
    }
    bond_set_carrier(bond);
}

/// `bond_ab_arp_probe`: the active slave sends probes; without one, the
/// slaves that have a link take turns. Returns whether listeners must be
/// told of a slave's new state.
fn ab_arp_probe(bond: &BondDev, up: &UpSet) -> bool {
    let (prober, notify) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        if s.curr_active != DevUid::NONE {
            (s.curr_active, false)
        } else {
            let Some(first) = s.slaves.first().map(|sl| sl.uid) else {
                return false;
            };
            let current = if s.curr_arp_slave != DevUid::NONE {
                s.curr_arp_slave
            } else {
                first
            };
            // The next one behind the current one, else the first.
            let (mut found, mut before, mut next) = (false, None, None);
            for (at, sl) in s.slaves.iter_mut().enumerate() {
                let running = up.has(sl.uid);
                if running && !found {
                    before = before.or(Some(at));
                }
                if running && found {
                    next = next.or(Some(at));
                }
                if !running && sl.link == BOND_LINK_UP {
                    // "this can happen if we have simultaneous link failures"
                    sl.link = BOND_LINK_DOWN;
                    sl.should_notify_link = !sl.should_notify_link;
                    sl.link_failure_count = sl.link_failure_count.saturating_add(1);
                    let params = &s.params;
                    notify_later(sl, |sl| set_slave_inactive_flags(params, sl));
                }
                found |= sl.uid == current;
            }
            let prober = next.or(before).map_or(DevUid::NONE, |at| {
                let sl = &mut s.slaves[at];
                sl.link = BOND_LINK_BACK;
                sl.should_notify_link = !sl.should_notify_link;
                notify_later(sl, set_slave_active_flags);
                sl.arp.last_link_up = now();
                sl.uid
            });
            if prober != DevUid::NONE {
                s.curr_arp_slave = prober;
            }
            let notify = |sl: &Slave| sl.should_notify || sl.should_notify_link;
            (prober, s.slaves.iter().any(notify))
        }
    };
    if prober != DevUid::NONE {
        send_validate(bond, prober);
    }
    notify
}

/// Set the monitor's clock `ms` on (tests).
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __advance_arp_clock_for_test(ms: u64) {
    SKEW.fetch_add(msecs_to_jiffies(ms), core::sync::atomic::Ordering::AcqRel);
}
