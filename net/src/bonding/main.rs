// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The control side of `drivers/net/bonding/bond_main.c`: enslaving and
//! releasing, the choice of the active slave, carrier, receive filters, and
//! the bond device's own `ndo_*` operations.
//!
//! Everything here runs with rtnl held unless it says otherwise, and holds
//! `BondDev::state` only while it reads or writes it.

use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use super::{ad, alb, arp, monitor, sysfs, xmit};
use super::{
    bond_by_id, bond_by_name, bond_of_uid, eth_random_addr, netdev_event, valid_ether_addr,
    BondDev, BondParams, BondState, RxMode, Slave, BOND_FOM_ACTIVE, BOND_FOM_FOLLOW, BOND_FOM_NONE,
    BOND_LINK_BACK, BOND_LINK_DOWN, BOND_LINK_FAIL, BOND_LINK_UP, BOND_MODE_8023AD,
    BOND_MODE_ACTIVEBACKUP, BOND_MODE_ALB, BOND_MODE_BROADCAST, BOND_MODE_ROUNDROBIN,
    BOND_MODE_TLB, BOND_PRI_RESELECT_BETTER, BOND_PRI_RESELECT_FAILURE, EADDRNOTAVAIL, EBUSY,
    EINVAL, ENODEV, EOPNOTSUPP, EPERM, NET_ADDR_RANDOM, NET_ADDR_STOLEN, SLAVES,
};
use narf_lib::sync::lock_with_spare_in;
use narf_lib::tcb_map::TcbChunks;

use crate::iface::{self, DevUid, LinkDuplex, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops;
use crate::rtnl::{rtnl_is_held, rtnl_lock, rtnl_trylock};
use crate::rx_mode::{self, note_result, retry_busy};

/// `bond_slave_is_up`: `netif_running && netif_carrier_ok`. A device that
/// never reported carrier counts as having it.
pub(super) fn slave_dev_is_up(dev: &NetIfaceSnapshot) -> bool {
    dev.link_up && (!dev.carrier_known || dev.carrier)
}

/// The slaves whose device is up, in ascending order.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct UpSet(Vec<DevUid>);

impl UpSet {
    pub(super) fn has(&self, uid: DevUid) -> bool {
        self.0.binary_search(&uid).is_ok()
    }
}

/// The slaves whose device is up, looked up with no lock held.
pub(super) fn slaves_up(bond: &BondDev) -> UpSet {
    let slaves: TcbChunks<DevUid> = bond.state.lock().slaves.iter().map(|s| s.uid).collect();
    let is_up = |uid: &DevUid| iface::lookup_uid(*uid).is_some_and(|d| slave_dev_is_up(&d));
    let mut up: Vec<DevUid> = slaves.into_iter().filter(is_up).collect();
    up.sort_unstable();
    UpSet(up)
}

// ── Slave state ─────────────────────────────────────────────────────────

/// `bond_set_slave_inactive_flags`.
pub(super) fn set_slave_inactive_flags(p: &BondParams, slave: &mut Slave) {
    if !p.is_lb() {
        slave.backup = true;
    }
    if !p.all_slaves_active {
        slave.inactive = true;
    }
    if p.mode == BOND_MODE_8023AD {
        slave.rx_disabled = true;
    }
}

/// `bond_set_slave_active_flags`.
pub(super) fn set_slave_active_flags(slave: &mut Slave) {
    slave.backup = false;
    slave.inactive = false;
    slave.rx_disabled = false;
}

/// `bond_slave_state_notify` and `bond_slave_link_notify`: tell listeners of
/// the roles and links that changed under the state lock
/// (`BOND_SLAVE_NOTIFY_LATER`). rtnl held.
pub(super) fn slave_state_notify(bond: &BondDev) {
    let changed: TcbChunks<String> = {
        let mut s = bond.state.lock();
        s.slaves
            .iter_mut()
            .filter(|sl| sl.should_notify || sl.should_notify_rx || sl.should_notify_link)
            .map(|sl| {
                sl.should_notify = false;
                sl.should_notify_rx = false;
                sl.should_notify_link = false;
                sl.name.clone()
            })
            .collect()
    };
    lower_state_changed(&changed);
}

/// `bond_lower_state_changed`: `NETDEV_CHANGELOWERSTATE` for slaves whose
/// link or role changed, which rtnetlink listeners see as `RTM_NEWLINK`.
pub(super) fn lower_state_changed(names: &TcbChunks<String>) {
    for name in names {
        netdev_event(name, nn::NETDEV_CHANGELOWERSTATE);
    }
}

/// `bond_update_speed_duplex`: the device's speed and duplex, both unknown
/// when either is. `false` when they are.
pub(super) fn update_speed_duplex(slave: &mut Slave, dev: Option<&NetIfaceSnapshot>) -> bool {
    let known = dev.and_then(|d| Some((d.speed_mbps.filter(|s| *s != 0)?, d.duplex?)));
    slave.speed = known.map(|(speed, _)| speed);
    slave.duplex = known.map(|(_, duplex)| duplex);
    known.is_some()
}

/// `bond_update_slave_arr`: what the hashing modes choose from — the slaves
/// that can transmit (`bond_slave_can_tx`), in 802.3ad mode the ports of the
/// active aggregator among them.
///
/// The devices are looked up with no lock held, so this ends only once they
/// are as the array has them: of two callers the later one may have looked
/// earlier.
pub(super) fn bond_update_slave_arr(bond: &BondDev) {
    let mut up = slaves_up(bond);
    loop {
        set_slave_arr(bond, &up);
        let now = slaves_up(bond);
        if now == up {
            return;
        }
        up = now;
    }
}

fn set_slave_arr(bond: &BondDev, up: &UpSet) {
    let mut guard = bond.state.lock();
    let s = &mut *guard;
    let ad = s.params.mode == BOND_MODE_8023AD;
    let active = ad::active_aggregator(&s.slaves).map(|at| s.slaves[at].uid);
    s.usable = s
        .slaves
        .iter()
        .filter(|sl| !ad || active.is_some_and(|owner| ad::is_port_of(sl, owner)))
        .filter(|sl| !sl.backup && sl.link == BOND_LINK_UP && up.has(sl.uid))
        .map(|sl| sl.uid)
        .collect();
}

/// The speed and duplex `bond_ethtool_get_link_ksettings` reports: the sum
/// over the slaves that can transmit, or the slowest one's in broadcast mode.
fn bond_speed(s: &BondState) -> (Option<u32>, Option<LinkDuplex>) {
    let mut speed: Option<u32> = None;
    let mut duplex = None;
    for sl in &s.slaves {
        if sl.backup || sl.link != BOND_LINK_UP {
            continue;
        }
        if let Some(own) = sl.speed {
            speed = Some(match speed {
                None => own,
                Some(sum) if s.params.mode == BOND_MODE_BROADCAST => sum.min(own),
                Some(sum) => sum.saturating_add(own),
            });
        }
        duplex = duplex.or(sl.duplex);
    }
    (speed, duplex)
}

/// The carrier, speed and duplex the bond should have.
type Link = (bool, Option<u32>, Option<LinkDuplex>);

fn bond_link(bond: &BondDev) -> Link {
    let s = bond.state.lock();
    let carrier = if s.params.mode == BOND_MODE_8023AD {
        ad::has_carrier(&s)
    } else {
        s.slaves.iter().any(|sl| sl.link == BOND_LINK_UP)
    };
    if carrier {
        let (speed, duplex) = bond_speed(&s);
        (true, speed, duplex)
    } else {
        (false, None, None)
    }
}

/// `bond_set_carrier`: the bond has carrier while a slave's link is up; an
/// 802.3ad bond needs an active aggregator with `min_links` ports
/// (`bond_3ad_set_carrier`).
///
/// The 802.3ad machines call it without rtnl, and it is set with no lock
/// held: this ends only once what was set is still right.
pub(super) fn bond_set_carrier(bond: &BondDev) {
    let mut link = bond_link(bond);
    loop {
        let Some(dev) = bond.dev() else {
            return;
        };
        let (carrier, speed, duplex) = link;
        if (dev.carrier, dev.speed_mbps, dev.duplex) != link {
            iface::set_link_metadata(&bond.name, carrier, speed, duplex);
        }
        let now = bond_link(bond);
        if now == link {
            return;
        }
        link = now;
    }
}

/// `NETDEV_UP` / `NETDEV_CHANGE` / `NETDEV_DOWN` of a slave
/// (`bond_slave_netdev_event`): its speed is read again and the hashing modes
/// get a new array. Called from drivers: takes no rtnl.
pub(super) fn bond_slave_link_event(bond: &BondDev, uid: DevUid, event: u32) {
    let dev = iface::lookup_uid(uid);
    let hashes = {
        let mut s = bond.state.lock();
        let ad = s.params.mode == BOND_MODE_8023AD;
        let hashes = s.params.can_use_xmit_hash();
        if event != nn::NETDEV_DOWN {
            if let Some(slave) = s.slave_mut(uid) {
                // "Mark an up slave as link-fail and let miimon set it right
                // when correct speed/duplex are available."
                if !update_speed_duplex(slave, dev.as_ref()) && ad && slave.link == BOND_LINK_UP {
                    slave.link = BOND_LINK_FAIL;
                }
                if ad {
                    ad::adapter_speed_duplex_changed(slave);
                }
            }
        }
        hashes
    };
    if hashes {
        bond_update_slave_arr(bond);
    }
    let mut link = bond_speed(&bond.state.lock());
    loop {
        let (speed, duplex) = link;
        let _ = iface::with_features(&bond.name, |e| {
            if e.carrier {
                e.speed_mbps = speed;
                e.duplex = duplex;
            }
        });
        // As in `bond_set_carrier`.
        let now = bond_speed(&bond.state.lock());
        if now == link {
            return;
        }
        link = now;
    }
}

/// `netdev_compute_master_upper_features`: an offload is the bond's while
/// every slave has it.
pub(super) fn bond_compute_features(bond: &BondDev) {
    let slaves: TcbChunks<DevUid> = bond.state.lock().slaves.iter().map(|s| s.uid).collect();
    let mut offloads = crate::OffloadCapabilities::default();
    if !slaves.is_empty() {
        offloads = crate::OffloadCapabilities {
            tx_checksum: true,
            tx_udp_checksum: true,
            rx_checksum: true,
            max_tso_bytes: u32::MAX,
            max_tso6_bytes: u32::MAX,
            tso6_apart: true,
            max_uso_bytes: u32::MAX,
            tunnel_gso: true,
            tunnel_gso_csum: true,
            vlan_insert: true,
        };
        for uid in slaves {
            let own = iface::lookup_uid(uid)
                .map(|d| d.offloads)
                .unwrap_or_default();
            offloads.tx_checksum &= own.tx_checksum;
            offloads.tx_udp_checksum &= own.tx_udp_checksum;
            offloads.rx_checksum &= own.rx_checksum;
            offloads.vlan_insert &= own.vlan_insert;
            offloads.max_tso_bytes = offloads.max_tso_bytes.min(own.max_tso_bytes);
            offloads.max_tso6_bytes = offloads.max_tso6_bytes.min(own.max_tso6_bytes);
            offloads.tso6_apart &= own.tso6_apart;
            offloads.max_uso_bytes = offloads.max_uso_bytes.min(own.max_uso_bytes);
            offloads.tunnel_gso &= own.tunnel_gso;
            offloads.tunnel_gso_csum &= own.tunnel_gso_csum;
        }
        if !offloads.tx_checksum {
            offloads.max_tso_bytes = 0;
            offloads.max_tso6_bytes = 0;
            offloads.max_uso_bytes = 0;
        }
    }
    iface::set_offloads(&bond.name, offloads);
}

// ── Receive filters ─────────────────────────────────────────────────────

/// Bring a slave's receive filter from what the bond holds on it (`have`) to
/// `want`. `have` follows every step that worked, so that a reference is
/// taken once and given back once. Returns -EBUSY when the slave is in the
/// middle of another change, else the first error.
fn push_rx_mode(uid: DevUid, have: &mut RxMode, want: &RxMode) -> Result<(), i32> {
    if have == want {
        return Ok(());
    }
    let Some(dev) = iface::lookup_uid(uid) else {
        // The device is gone, and its lists with it.
        *have = RxMode::default();
        return Ok(());
    };
    let ns = dev.net_ns_id;
    let mut result = Ok(());
    if have.promisc != want.promisc {
        let r = iface::dev_set_promiscuity(ns, dev.ifindex, if want.promisc { 1 } else { -1 });
        if r.is_ok() {
            have.promisc = want.promisc;
        }
        note_result(&mut result, r);
    }
    if have.allmulti != want.allmulti {
        let r = iface::dev_set_allmulti(ns, dev.ifindex, if want.allmulti { 1 } else { -1 });
        if r.is_ok() {
            have.allmulti = want.allmulti;
        }
        note_result(&mut result, r);
    }
    let addrs = rx_mode::push_addrs(ns, dev.ifindex, &mut have.addrs, &want.addrs);
    note_result(&mut result, addrs);
    result
}

/// `bond_change_rx_flags`, `bond_set_rx_mode` and `bond_hw_addr_swap` in one:
/// the bond's promiscuity and allmulti go to the active slave of a mode that
/// has one, else to every slave; its address lists go there too while the
/// bond is up (`bond_hw_addr_flush` in `bond_close`). A slave that is not the
/// active one may listen for the ARP monitor's solicitations
/// (`bond_slave_ns_maddrs_add`).
///
/// Like those it returns nothing. A slave in the middle of another change is
/// told later.
pub(super) fn bond_sync_rx_mode(bond: &BondDev) {
    if bond_try_sync_rx_mode(bond) == Err(EBUSY) {
        rx_mode::defer_busy(bond.uid);
    }
}

/// [`bond_sync_rx_mode`] with its result.
///
/// A driver that waits may run a poll pass on top of this one, with the same
/// rtnl owner. A mode changed there is left to the call below it.
fn bond_try_sync_rx_mode(bond: &BondDev) -> Result<(), i32> {
    {
        let mut s = bond.state.lock();
        if s.rx_syncing {
            s.rx_changed = true;
            return Ok(());
        }
        s.rx_syncing = true;
    }
    loop {
        let result = bond_sync_rx_mode_once(bond);
        let mut s = bond.state.lock();
        if !core::mem::take(&mut s.rx_changed) {
            s.rx_syncing = false;
            return result;
        }
    }
}

fn bond_sync_rx_mode_once(bond: &BondDev) -> Result<(), i32> {
    // `(slave, gets the bond's mode, held now, wanted)`.
    let plan: TcbChunks<(DevUid, bool, RxMode, RxMode)> = {
        let s = bond.state.lock();
        let mut want = s.rx_mode.clone();
        // `alb_info.primary_is_promisc`: the active slave, the only one that
        // gets this in balance-alb.
        want.promisc |= s.alb.primary_is_promisc;
        let lacpdu = (ad::LACPDU_MCAST_ADDR, false);
        if !s.open {
            want.addrs.clear();
        } else if s.params.mode == BOND_MODE_8023AD && !want.addrs.contains(&lacpdu) {
            // `dev_mc_add(slave->dev, lacpdu_mcast_addr)`.
            want.addrs.insert(lacpdu);
        }
        let backup = RxMode {
            addrs: arp::ns_maddrs(&s.params).into_iter().collect(),
            ..RxMode::default()
        };
        s.slaves
            .iter()
            .map(|sl| {
                let gets = !s.params.uses_primary() || sl.uid == s.curr_active;
                let want = if gets { &want } else { &backup };
                (sl.uid, gets, sl.rx.clone(), want.clone())
            })
            .filter(|(_, _, have, want)| have != want)
            .collect()
    };
    let mut result = Ok(());
    // The old active slave gives its references back before the new one takes
    // them, as `bond_hw_addr_swap` orders it.
    let (on, off): (Vec<_>, Vec<_>) = plan.into_iter().partition(|(_, gets, ..)| *gets);
    for (uid, _, mut have, want) in off.into_iter().chain(on) {
        note_result(&mut result, push_rx_mode(uid, &mut have, &want));
        if let Some(sl) = bond.state.lock().slave_mut(uid) {
            sl.rx = have;
        }
    }
    result
}

/// `dev_set_mac_address` of a slave. One whose receive mode is being set just
/// now is waited for: Linux takes the lock of its address lists.
pub(super) fn set_dev_mac(name: &str, mac: [u8; 6]) -> Result<(), i32> {
    if iface::flags::is_headerless(name) {
        return Err(EOPNOTSUPP);
    }
    retry_busy(|| iface::try_set_mac(name, mac))
}

/// `dev_set_mtu` of a slave, see [`set_dev_mac`].
fn set_dev_mtu(name: &str, mtu: u32) -> Result<(), i32> {
    retry_busy(|| iface::try_set_mtu(name, mtu))
}

// ── Active slave ────────────────────────────────────────────────────────

/// `bond_set_dev_addr`: the bond takes a slave's address.
pub(super) fn bond_set_dev_addr(bond: &BondDev, mac: [u8; 6]) -> Result<(), i32> {
    let dev = bond.dev().ok_or(ENODEV)?;
    iface::netif_pre_changeaddr(&dev, mac)?;
    let _ = iface::with_features(&bond.name, |e| {
        e.mac = mac;
        e.addr_assign_type = NET_ADDR_STOLEN;
    });
    netdev_event(&bond.name, nn::NETDEV_CHANGEADDR);
    Ok(())
}

/// `eth_hw_addr_random(bond_dev)`.
fn bond_random_addr(bond: &BondDev) {
    let mac = eth_random_addr();
    let _ = iface::with_features(&bond.name, |e| {
        e.mac = mac;
        e.addr_assign_type = NET_ADDR_RANDOM;
    });
}

/// `bond_do_fail_over_mac`: with `fail_over_mac` "active" the bond takes the
/// new active slave's address; with "follow" the new active slave takes the
/// bond's, and the old one the new one's in exchange.
fn bond_do_fail_over_mac(bond: &BondDev, policy: u8, new_active: DevUid, old_active: DevUid) {
    let Some(new_dev) = iface::lookup_uid(new_active) else {
        return;
    };
    match policy {
        BOND_FOM_ACTIVE => {
            let _ = bond_set_dev_addr(bond, new_dev.mac);
        }
        BOND_FOM_FOLLOW => {
            let Some(bond_dev) = bond.dev() else {
                return;
            };
            let old_dev = if old_active != DevUid::NONE {
                iface::lookup_uid(old_active)
            } else {
                // `bond_get_old_active`: the slave that still carries the
                // bond's address.
                let others: TcbChunks<DevUid> = {
                    let s = bond.state.lock();
                    s.slaves
                        .iter()
                        .map(|sl| sl.uid)
                        .filter(|i| *i != new_active)
                        .collect()
                };
                others
                    .into_iter()
                    .filter_map(iface::lookup_uid)
                    .find(|d| d.mac == bond_dev.mac)
            };
            let mac = old_dev.as_ref().map_or(bond_dev.mac, |d| d.mac);
            if set_dev_mac(&new_dev.name, mac).is_err() {
                return;
            }
            if let Some(old_dev) = old_dev {
                let _ = set_dev_mac(&old_dev.name, new_dev.mac);
            }
        }
        _ => {}
    }
}

/// `bond_choose_primary_or_current`.
fn choose_primary_or_current(s: &mut BondState) -> Option<DevUid> {
    let up = |s: &BondState, i: DevUid| s.slave(i).is_some_and(|sl| sl.link == BOND_LINK_UP);
    let mut prim = s.primary;
    let curr = s.curr_active;
    if !up(s, prim) {
        // The highest priority among the slaves that are up, the first of
        // equals.
        let mut hprio: Option<&Slave> = None;
        for sl in s.slaves.iter().filter(|sl| sl.link == BOND_LINK_UP) {
            if hprio.is_none_or(|h| sl.prio > h.prio) {
                hprio = Some(sl);
            }
        }
        match hprio {
            Some(h) if h.uid != curr => prim = h.uid,
            _ => return up(s, curr).then_some(curr),
        }
    } else if core::mem::take(&mut s.force_primary) {
        return Some(prim);
    }
    // link_reselect:
    if !up(s, curr) {
        return Some(prim);
    }
    let (Some(p), Some(c)) = (s.slave(prim), s.slave(curr)) else {
        return Some(prim);
    };
    // SPEED_UNKNOWN is -1 in an unsigned field, DUPLEX_UNKNOWN 0xff.
    let speed = |sl: &Slave| sl.speed.unwrap_or(u32::MAX);
    let duplex = |sl: &Slave| match sl.duplex {
        Some(LinkDuplex::Half) => 0u8,
        Some(LinkDuplex::Full) => 1,
        None => 0xff,
    };
    match s.params.primary_reselect {
        BOND_PRI_RESELECT_BETTER => {
            let worse = speed(p) < speed(c) || (speed(p) == speed(c) && duplex(p) <= duplex(c));
            Some(if worse { curr } else { prim })
        }
        BOND_PRI_RESELECT_FAILURE => Some(curr),
        // BOND_PRI_RESELECT_ALWAYS.
        _ => Some(prim),
    }
}

/// `bond_slave_netdev_event(NETDEV_CHANGENAME)`: the primary slave is the one
/// with the name that was set, so a renamed slave stops or starts to be it.
#[inline(never)]
pub(super) fn bond_slave_renamed(bond: &TcbArc<BondDev>, dev: &NetIfaceSnapshot) {
    let primary = {
        let mut s = bond.state.lock();
        if !s.params.uses_primary() || s.params.primary.is_empty() {
            return;
        }
        if s.primary == dev.uid {
            s.primary = DevUid::NONE;
            "none"
        } else if *s.params.primary == *dev.ifname {
            s.primary = dev.uid;
            &*dev.ifname
        } else {
            return;
        }
    };
    if let Some(master) = bond.dev() {
        crate::netdev_info!(
            &master.name,
            "Primary slave changed to {}, reselecting active slave",
            primary
        );
    }
    bond_select_active_slave(bond);
}

/// `bond_find_best_slave`: else the slave whose up delay ends first. `up`
/// are the slaves whose device is up. [`DevUid::NONE`] for none.
fn find_best_slave(s: &mut BondState, up: &UpSet) -> DevUid {
    if let Some(best) = choose_primary_or_current(s) {
        return best;
    }
    let mut mintime = s.params.updelay;
    let mut best = DevUid::NONE;
    for sl in &s.slaves {
        if sl.link == BOND_LINK_UP {
            return sl.uid;
        }
        if sl.link == BOND_LINK_BACK && up.has(sl.uid) && sl.delay < mintime {
            mintime = sl.delay;
            best = sl.uid;
        }
    }
    best
}

/// `bond_peer_notify_reset`: tell the peers `num_peer_notif` times,
/// `peer_notif_delay` monitor rounds apart.
pub(super) fn bond_peer_notify_reset(bond: &BondDev) {
    let mut s = bond.state.lock();
    let delay = s.params.peer_notif_delay.max(1);
    s.send_peer_notif = u32::from(s.params.num_peer_notif).saturating_mul(delay);
}

/// `bond_should_notify_peers`: a round that sends, on a bond with carrier and
/// a slave to send on.
fn bond_should_notify_peers(s: &BondState, carrier: bool) -> bool {
    let delay = s.params.peer_notif_delay.max(1);
    if s.send_peer_notif == 0 || s.send_peer_notif % delay != 0 || !carrier {
        return false;
    }
    if s.params.mode == BOND_MODE_8023AD {
        !s.usable.is_empty()
    } else {
        s.slave(s.curr_active).is_some()
    }
}

/// `bond_peer_notify_may_events`: `NETDEV_NOTIFY_PEERS` when this round
/// sends. The round counts when it did, or with `force` (the monitor's).
pub(super) fn bond_peer_notify_may_events(bond: &BondDev, force: bool) {
    let carrier = bond.dev().is_some_and(|d| d.carrier);
    let notify = bond_should_notify_peers(&bond.state.lock(), carrier);
    if notify {
        netdev_event(&bond.name, nn::NETDEV_NOTIFY_PEERS);
    }
    if notify || force {
        let mut s = bond.state.lock();
        s.send_peer_notif = s.send_peer_notif.saturating_sub(1);
    }
}

/// `bond_change_active_slave`: make `new_active` the active slave
/// ([`DevUid::NONE`]: none).
pub(super) fn bond_change_active_slave(bond: &TcbArc<BondDev>, new_active: DevUid) {
    let up = slaves_up(bond);
    let mut actions = ad::Actions::default();
    let (old_active, mode, policy, primary_mode, came_up, changed) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let old_active = s.curr_active;
        if old_active == new_active {
            return;
        }
        let mut changed: TcbChunks<String> = TcbChunks::new();
        s.curr_active = new_active;
        let flags = s.params.is_lb() || s.params.mode == BOND_MODE_ACTIVEBACKUP;
        let mut came_up = None;
        for (at, sl) in s.slaves.iter_mut().enumerate() {
            let before = (sl.link, sl.backup);
            if sl.uid == new_active {
                sl.arp.last_link_up = arp::now();
                // "It is apparently the best available slave we have, even
                // though its updelay hasn't timed out yet."
                if sl.link == BOND_LINK_BACK {
                    sl.delay = 0;
                    sl.link = BOND_LINK_UP;
                    came_up = Some(at);
                }
                if flags {
                    set_slave_active_flags(sl);
                }
            } else if sl.uid == old_active && flags {
                set_slave_inactive_flags(&s.params, sl);
            }
            if before != (sl.link, sl.backup) {
                changed.push(sl.name.clone());
            }
        }
        if let (Some(at), BOND_MODE_8023AD) = (came_up, s.params.mode) {
            let change = [(at, true)].into_iter().collect();
            ad::handle_link_changes(s, &change, &up, &mut actions);
        }
        if s.params.is_lb() && old_active != DevUid::NONE {
            s.alb.primary_is_promisc = false;
        }
        (
            old_active,
            s.params.mode,
            s.params.fail_over_mac,
            s.params.uses_primary(),
            came_up.is_some(),
            changed,
        )
    };
    actions.run(bond);
    let lb = matches!(mode, BOND_MODE_TLB | BOND_MODE_ALB);
    if lb && came_up {
        alb::handle_link_change(bond, new_active, true);
    }
    if primary_mode {
        bond_sync_rx_mode(bond);
    }
    if lb {
        alb::handle_active_change(bond, new_active, old_active);
    }
    lower_state_changed(&changed);
    if mode == BOND_MODE_ACTIVEBACKUP && new_active != DevUid::NONE {
        if policy != BOND_FOM_NONE {
            bond_do_fail_over_mac(bond, policy, new_active, old_active);
        }
        netdev_event(&bond.name, nn::NETDEV_BONDING_FAILOVER);
        let open = bond.state.lock().open;
        if open {
            bond_peer_notify_reset(bond);
            bond_peer_notify_may_events(bond, false);
        }
    }
    // "resend IGMP joins since active slave has changed or all were sent on
    // curr_active_slave."
    let resend = {
        let mut s = bond.state.lock();
        let resend = s.open
            && s.params.resend_igmp > 0
            && ((primary_mode && new_active != DevUid::NONE) || mode == BOND_MODE_ROUNDROBIN);
        if resend {
            s.igmp_retrans = s.params.resend_igmp;
        }
        resend
    };
    if resend {
        monitor::queue_mcast_work(bond, 1);
    }
}

/// `bond_select_active_slave`: called when the active slave was released or
/// lost its link, the primary came back, or a slave came up while there was
/// no active one.
pub(super) fn bond_select_active_slave(bond: &TcbArc<BondDev>) {
    let up = slaves_up(bond);
    let (best, curr) = {
        let mut s = bond.state.lock();
        (find_best_slave(&mut s, &up), s.curr_active)
    };
    if best != curr {
        bond_change_active_slave(bond, best);
        // One whose up delay was cut short can be chosen by hash now.
        if bond.state.lock().params.can_use_xmit_hash() {
            bond_update_slave_arr(bond);
        }
        bond_set_carrier(bond);
    }
}

// ── Enslave and release ─────────────────────────────────────────────────

/// `ip link set <slave> master <bond>`: `bond_enslave` by name.
pub fn enslave(bond_name: &str, slave_name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    iface::lookup(bond_name).ok_or(ENODEV)?;
    let bond = bond_by_name(bond_name).ok_or(EOPNOTSUPP)?;
    bond_enslave(&bond, slave_name)
}

/// The part of `bond_enslave` that gives a bond without slaves the type of its first
/// one. All slaves of a bond are of one type.
fn bond_take_type(
    bond: &BondDev,
    bond_dev: &NetIfaceSnapshot,
    slave: &NetIfaceSnapshot,
) -> Result<(), i32> {
    let kind = |dev: &NetIfaceSnapshot| (dev.is_headerless(), dev.hatype());
    if kind(bond_dev) == kind(slave) {
        return Ok(());
    }
    let (empty, mode) = {
        let s = bond.state.lock();
        (s.slaves.is_empty(), s.params.mode)
    };
    if !empty {
        link_ops::set_extack("Device type is different from other slaves");
        return Err(EINVAL);
    }
    if slave.is_headerless() && mode == BOND_MODE_8023AD {
        link_ops::set_extack("8023AD mode requires Ethernet devices");
        return Err(EINVAL);
    }
    let answer = nn::call_netdevice_notifiers(nn::NETDEV_PRE_TYPE_CHANGE, bond_dev);
    if nn::notifier_to_errno(answer) != 0 {
        return Err(EBUSY);
    }
    // "Flush unicast and multicast addresses": they are of the old type.
    iface::flush_hw_addrs(&bond.name);
    if slave.is_headerless() {
        // `bond_setup_by_slave`.
        if bond_dev.link_up {
            iface::set_link_state(&bond.name, false);
        }
        iface::flags::become_headerless(&bond.name, slave);
        if bond_dev.link_up {
            iface::set_link_state(&bond.name, true);
        }
    } else {
        // `bond_ether_setup`.
        iface::flags::become_ethernet(&bond.name);
    }
    netdev_event(&bond.name, nn::NETDEV_POST_TYPE_CHANGE);
    Ok(())
}

/// The part of `bond_enslave` for a slave without `ndo_set_mac_address`: "Setting
/// fail_over_mac to active for active-backup mode" with the first one.
fn bond_slave_keeps_address(bond: &BondDev, slave: &NetIfaceSnapshot) -> Result<(), i32> {
    let mut s = bond.state.lock();
    if !slave.is_headerless()
        || s.params.mode != BOND_MODE_ACTIVEBACKUP
        || s.params.fail_over_mac == BOND_FOM_ACTIVE
    {
        return Ok(());
    }
    if s.slaves.is_empty() {
        s.params.fail_over_mac = BOND_FOM_ACTIVE;
        return Ok(());
    }
    drop(s);
    link_ops::set_extack(NO_SET_MAC);
    Err(EOPNOTSUPP)
}

const NO_SET_MAC: &str =
    "Slave device does not support setting the MAC address, but fail_over_mac is not set to active";

/// `bond_enslave`: the checks, in Linux's order, then the steps with their
/// undoing.
pub(super) fn bond_enslave(bond: &TcbArc<BondDev>, slave_name: &str) -> Result<(), i32> {
    let bond_dev = bond.dev().ok_or(ENODEV)?;
    let slave = iface::lookup(slave_name).ok_or(ENODEV)?;
    if slave.hatype() == crate::raw_sock::ARPHRD_CAN {
        link_ops::set_extack("CAN, IEEE 802.15.4 and 6LoWPAN devices cannot be enslaved");
        return Err(EPERM);
    }
    // `netdev_is_rx_handler_busy`: another master, MACsec or MACVLAN.
    if iface::netdev_rx_handler(slave_name).is_some()
        || crate::macvlan::is_macvlan_port(slave.uid)
        || crate::netdev_adj::netdev_master_upper_dev_get(slave.uid).is_some()
    {
        link_ops::set_extack("Device is in use and cannot be enslaved");
        return Err(EBUSY);
    }
    if slave.uid == bond.uid {
        link_ops::set_extack("Cannot enslave bond to itself.");
        return Err(EPERM);
    }
    if slave.link_up {
        link_ops::set_extack("Device can not be enslaved while up");
        return Err(EPERM);
    }
    if slave.net_ns_id != bond_dev.net_ns_id {
        return Err(EINVAL);
    }
    if slave.hatype() != crate::raw_sock::ARPHRD_ETHER && !slave.is_headerless() {
        if bond.state.lock().params.mode == BOND_MODE_8023AD {
            link_ops::set_extack("8023AD mode requires Ethernet devices");
            return Err(EINVAL);
        }
        // A NARF bond has no other types.
        link_ops::set_extack("Devices of this type cannot be enslaved");
        return Err(EOPNOTSUPP);
    }
    bond_take_type(bond, &bond_dev, &slave)?;
    let bond_dev = bond.dev().ok_or(ENODEV)?;
    let policy = bond.state.lock().params.fail_over_mac;
    let result = bond_slave_keeps_address(bond, &slave).and_then(|()| {
        netdev_event(slave_name, nn::NETDEV_JOIN);
        bond_enslave_dev(bond, &slave, &bond_dev)
    });
    if result.is_err() {
        bond_enslave_undo(bond, &slave, policy);
    }
    result
}

/// `err_undo_flags`: out of line, so its snapshots are not in
/// `bond_enslave`'s frame on the frame gate's worst path; it runs
/// after the enslave attempt, not under it.
#[inline(never)]
fn bond_enslave_undo(bond: &TcbArc<BondDev>, slave: &NetIfaceSnapshot, policy: u8) {
    let empty = {
        let mut s = bond.state.lock();
        s.params.fail_over_mac = policy;
        s.slaves.is_empty()
    };
    // "Enslave of first slave has failed and we need to fix master's mac"
    if empty && bond.dev().is_some_and(|d| d.mac == slave.mac) {
        bond_random_addr(bond);
    }
    if let Some(dev) = bond.dev().filter(|d| empty && d.is_headerless()) {
        if dev.link_up {
            iface::set_link_state(&bond.name, false);
        }
        iface::flags::become_ethernet(&bond.name);
    }
}

/// The part of `bond_enslave` that changes the slave.
fn bond_enslave_dev(
    bond: &TcbArc<BondDev>,
    slave: &NetIfaceSnapshot,
    bond_dev: &NetIfaceSnapshot,
) -> Result<(), i32> {
    let name = slave.name.as_str();
    let (first, active_backup, lb) = {
        let s = bond.state.lock();
        let active_backup = s.params.mode == BOND_MODE_ACTIVEBACKUP;
        (s.slaves.is_empty(), active_backup, s.params.is_lb())
    };
    // "If this is the first slave, then we need to set the master's hardware
    // address to be the same as the slave's."
    if first && bond_dev.addr_assign_type == NET_ADDR_RANDOM {
        bond_set_dev_addr(bond, slave.mac)?;
    }
    let bond_mac = bond.dev().ok_or(ENODEV)?.mac;
    set_dev_mtu(name, bond_dev.mtu)?;
    let restore_mtu = || {
        let _ = set_dev_mtu(name, slave.mtu);
    };
    let policy = bond.state.lock().params.fail_over_mac;
    let set = if policy == BOND_FOM_NONE || !active_backup {
        // "Set slave to master's mac address."
        Some(bond_mac)
    } else if policy == BOND_FOM_FOLLOW && !first && slave.mac == bond_mac {
        // "Set slave to random address to avoid duplicate mac address in
        // later fail over."
        Some(eth_random_addr())
    } else {
        None
    };
    if let Some(mac) = set {
        match set_dev_mac(name, mac) {
            Ok(()) => {}
            // No `ndo_set_mac_address`: "Setting fail_over_mac to active for
            // active-backup mode" when nothing is enslaved yet.
            Err(EOPNOTSUPP) if active_backup && first => {
                bond.state.lock().params.fail_over_mac = BOND_FOM_ACTIVE;
                if let Err(e) = bond_set_dev_addr(bond, slave.mac) {
                    restore_mtu();
                    return Err(e);
                }
            }
            Err(e) => {
                if e == EOPNOTSUPP && active_backup {
                    link_ops::set_extack(NO_SET_MAC);
                }
                restore_mtu();
                return Err(e);
            }
        }
    }
    let restore_mac = || {
        let s = bond.state.lock();
        let restore =
            s.params.fail_over_mac == BOND_FOM_NONE || s.params.mode != BOND_MODE_ACTIVEBACKUP;
        let tlb = s.params.mode == BOND_MODE_TLB;
        drop(s);
        if restore {
            if tlb {
                alb::hardware_has(name, bond_mac);
            }
            let _ = set_dev_mac(name, slave.mac);
        }
        restore_mtu();
    };
    // "open the slave since the application closed it"
    if let Err(e) = iface::try_set_link_state(name, true) {
        restore_mac();
        return Err(e);
    }
    let close = || {
        iface::set_link_state(name, false);
        restore_mac();
    };
    if lb {
        if let Err(e) = alb::init_slave(bond, name, slave.mac) {
            close();
            return Err(e);
        }
    }
    let vids = match vlan_vids_add_by_dev(name, &bond.name) {
        Ok(vids) => vids,
        Err(e) => {
            close();
            return Err(e);
        }
    };
    let detach = || {
        vlan_vids_del(name, &vids);
        close();
    };
    if let Err(e) = iface::netdev_rx_handler_register(name, xmit::bond_handle_frame) {
        detach();
        return Err(e);
    }
    SLAVES.lock().insert(slave.uid, bond.clone());
    // `bond_master_upper_dev_link`.
    let linked = match (iface::lookup_uid(slave.uid), bond.dev()) {
        (Some(s), Some(b)) => crate::netdev_adj::netdev_master_upper_dev_link(&s, &b),
        _ => Err(ENODEV),
    };
    if let Err(e) = linked {
        SLAVES.lock().remove(&slave.uid);
        iface::netdev_rx_handler_unregister(name);
        detach();
        return Err(e);
    }
    add_slave(bond, slave, vids);
    // From here on the slave is one like the others: a failure releases it.
    if let Err(e) = bond_try_sync_rx_mode(bond) {
        let _ = bond_release_one(bond, slave.uid, None, None, false);
        return Err(e);
    }
    bond_compute_features(bond);
    let (primary_mode, hashes) = {
        let s = bond.state.lock();
        (s.params.uses_primary(), s.params.can_use_xmit_hash())
    };
    if hashes {
        bond_update_slave_arr(bond);
    }
    bond_set_carrier(bond);
    if primary_mode {
        bond_select_active_slave(bond);
    }
    sysfs::slave_sync(name);
    netdev_event(name, nn::NETDEV_CHANGELOWERSTATE);
    Ok(())
}

/// Put the opened device on the bond's list with its initial link state and
/// role. `vids` are the VLAN ids registered on it for the bond.
fn add_slave(bond: &BondDev, slave: &NetIfaceSnapshot, vids: Vec<(u16, u16)>) {
    let dev = iface::lookup_uid(slave.uid);
    let up = dev.as_ref().is_some_and(slave_dev_is_up);
    let bond_mac = bond.dev().map(|d| d.mac).unwrap_or_default();
    let mut guard = lock_with_spare_in(|| bond.state.lock(), |s| &mut s.slaves, 1);
    let s = &mut *guard;
    let mut new = Slave {
        uid: slave.uid,
        name: slave.name.clone(),
        perm_hwaddr: slave.mac,
        original_mtu: slave.mtu,
        link: BOND_LINK_UP,
        link_new_state: None,
        delay: 0,
        backup: false,
        inactive: false,
        rx_disabled: false,
        should_notify: false,
        should_notify_rx: false,
        should_notify_link: false,
        speed: None,
        duplex: None,
        link_failure_count: 0,
        prio: 0,
        queue_id: 0,
        rx: RxMode::default(),
        vids: vids.into_iter().collect(),
        tlb_load: 0,
        ad: ad::AdSlave::default(),
        arp: arp::Times::default(),
    };
    update_speed_duplex(&mut new, dev.as_ref());
    // "check for initial state": without a link monitor a slave counts as up.
    if s.params.miimon != 0 {
        new.link = if !up {
            BOND_LINK_DOWN
        } else if s.params.updelay != 0 {
            new.delay = s.params.updelay;
            BOND_LINK_BACK
        } else {
            BOND_LINK_UP
        };
    } else if s.params.arp_interval != 0 && !up {
        new.link = BOND_LINK_DOWN;
    }
    arp::seed_slave(&s.params, &mut new);
    if s.params.uses_primary() && *s.params.primary == *new.ifname() {
        s.primary = new.uid;
        s.force_primary = true;
    }
    if s.params.uses_primary() {
        // The active slave is chosen next; until then nothing is received.
        set_slave_inactive_flags(&s.params, &mut new);
    } else if s.params.mode == BOND_MODE_8023AD {
        // "the internal mechanism will activate the slaves in the selected
        // aggregator"
        set_slave_inactive_flags(&s.params, &mut new);
        ad::bind_slave(s, &mut new, bond_mac);
    } else if s.curr_active == DevUid::NONE && new.link == BOND_LINK_UP {
        // "In trunking mode there is little meaning to curr_active_slave":
        // balance-rr sends IGMP there.
        s.curr_active = new.uid;
    }
    s.slaves.push(new);
}

/// `NETIF_F_HW_VLAN_CTAG_FILTER | NETIF_F_HW_VLAN_STAG_FILTER`.
pub(super) const BOND_VLAN_FILTER: u64 = (1 << 9) | (1 << 47);

/// `vlan_vids_add_by_dev(dev, by_dev)`: the VLAN ids of the bond go into the
/// new slave's filter, those of a protocol the bond filters
/// (`vlan_hw_filter_capable`). Returns them; the first failure takes them out
/// again.
fn vlan_vids_add_by_dev(name: &str, by: &str) -> Result<Vec<(u16, u16)>, i32> {
    let active = iface::active_features(by).unwrap_or(0);
    let mut vids = iface::vlan_vids(by);
    vids.retain(|(proto, _)| iface::vlan_filter_active(active, *proto));
    for (i, (proto, vid)) in vids.iter().enumerate() {
        if let Err(e) = iface::vlan_vid_add(name, *proto, *vid) {
            vlan_vids_del(name, &vids[..i]);
            return Err(e);
        }
    }
    Ok(vids)
}

/// `vlan_vids_del_by_dev`: what the slave was given for the bond, no other
/// reference on the same id.
fn vlan_vids_del(name: &str, vids: &[(u16, u16)]) {
    for (proto, vid) in vids.iter().rev() {
        let _ = iface::vlan_vid_del(name, *proto, *vid);
    }
}

/// `bond_vlan_rx_add_vid`: a VLAN id registered on the bond goes to every
/// slave; the first that refuses it takes it from the others again.
fn bond_vlan_rx_add_vid(bond: &BondDev, proto: u16, vid: u16) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    for name in slave_names(bond) {
        match iface::vlan_vid_add(&name, proto, vid) {
            Ok(()) => {
                let mut s = bond.state.lock();
                if let Some(sl) = s.slaves.iter_mut().find(|sl| sl.name == name) {
                    sl.vids.push((proto, vid));
                }
            }
            // The device left the registry and is about to be released.
            Err(_) if iface::lookup(&name).is_none() => {}
            Err(e) => {
                bond_vlan_rx_kill_vid(bond, proto, vid);
                return Err(e);
            }
        }
    }
    Ok(())
}

/// `bond_vlan_rx_kill_vid`: the slaves that were given the id lose it.
fn bond_vlan_rx_kill_vid(bond: &BondDev, proto: u16, vid: u16) {
    let _rtnl = rtnl_lock();
    let names: TcbChunks<String> = {
        let mut s = bond.state.lock();
        let held = s.slaves.iter_mut().filter_map(|sl| {
            let at = sl.vids.iter().position(|have| *have == (proto, vid))?;
            sl.vids.remove(at);
            Some(sl.name.clone())
        });
        held.collect()
    };
    for name in names {
        let _ = iface::vlan_vid_del(&name, proto, vid);
    }
}

/// `ip link set <slave> nomaster`: `bond_release` by name. -EINVAL for a
/// device that is not this bond's slave.
pub fn release_slave(bond_name: &str, slave_name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(bond_name).ok_or(ENODEV)?;
    let uid = iface::uid_of(slave_name).ok_or(ENODEV)?;
    bond_release_one(&bond, uid, None, None, false)
}

/// `__bond_release_one`. `slave_gone` / `bond_gone` are the devices as they
/// were when one of them already left the registry; `all` is set while the
/// bond is destroyed (no new active slave is chosen).
pub(super) fn bond_release_one(
    bond: &TcbArc<BondDev>,
    uid: DevUid,
    slave_gone: Option<&NetIfaceSnapshot>,
    bond_gone: Option<&NetIfaceSnapshot>,
    all: bool,
) -> Result<(), i32> {
    if bond_of_uid(uid).is_none_or(|b| !TcbArc::ptr_eq(&b, bond)) {
        return Err(EINVAL);
    }
    let slave_dev = iface::lookup_uid(uid).or_else(|| slave_gone.cloned());
    // Before a bond without slaves gets another one.
    let bond_mac = bond.dev().or_else(|| bond_gone.cloned()).map(|dev| dev.mac);
    let up = slaves_up(bond);
    let mut actions = ad::Actions::default();
    // "unregister rx_handler early so bond_handle_frame wouldn't be called
    // for this slave anymore."
    let (mut slave, was_active, keep_mac, lb, tlb) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        let Some(at) = s.slaves.iter().position(|sl| sl.uid == uid) else {
            return Err(EINVAL);
        };
        if s.params.mode == BOND_MODE_8023AD {
            ad::unbind_slave(s, at, &up, &mut actions);
        }
        let slave = s.slaves.remove(at);
        s.usable.retain(|i| *i != uid);
        s.curr_arp_slave = DevUid::NONE;
        if s.primary == uid {
            s.primary = DevUid::NONE;
        }
        (
            slave,
            s.curr_active == uid,
            s.params.fail_over_mac == BOND_FOM_ACTIVE && s.params.mode == BOND_MODE_ACTIVEBACKUP,
            s.params.is_lb(),
            s.params.mode == BOND_MODE_TLB,
        )
    };
    iface::netdev_rx_handler_unregister(&slave.name);
    SLAVES.lock().remove(&uid);
    sysfs::slave_sync(&slave.name);
    // The last LACPDU, while the device is still open.
    actions.run(bond);
    // `bond_upper_dev_unlink`.
    if let (Some(s), Some(b)) = (
        slave_dev.as_ref(),
        bond.dev().or_else(|| bond_gone.cloned()).as_ref(),
    ) {
        crate::netdev_adj::netdev_upper_dev_unlink(s, b);
    }
    if was_active {
        bond_change_active_slave(bond, DevUid::NONE);
    }
    if lb {
        // "Must be called only after the slave has been detached from the
        // list and the curr_active_slave has been cleared [...], but before a
        // new active slave is selected."
        alb::deinit_slave(bond, &slave);
    }
    if was_active && !all {
        bond_select_active_slave(bond);
    }
    let (empty, hashes) = {
        let s = bond.state.lock();
        (s.slaves.is_empty(), s.params.can_use_xmit_hash())
    };
    if hashes {
        bond_update_slave_arr(bond);
    }
    bond_set_carrier(bond);
    if empty && bond.dev().is_some() {
        bond_random_addr(bond);
        netdev_event(&bond.name, nn::NETDEV_CHANGEADDR);
        netdev_event(&bond.name, nn::NETDEV_RELEASE);
    }
    bond_compute_features(bond);
    vlan_vids_del(&slave.name, &slave.vids);
    // The bond forgets the slave here, so nothing can be left for later.
    let _ = retry_busy(|| push_rx_mode(uid, &mut slave.rx, &RxMode::default()));
    // "close slave before restoring its mac address"
    if iface::lookup_uid(uid).is_some_and(|d| d.link_up) {
        iface::set_link_state(&slave.name, false);
    }
    if !keep_mac {
        // A device that shows another address than its own is given that one
        // by its driver in any case.
        let shown = iface::lookup_uid(uid).map(|dev| dev.mac);
        if let Some(mac) = bond_mac.filter(|_| tlb && shown == Some(slave.perm_hwaddr)) {
            alb::hardware_has(&slave.name, mac);
        }
        let _ = set_dev_mac(&slave.name, slave.perm_hwaddr);
    }
    let _ = set_dev_mtu(&slave.name, slave.original_mtu);
    Ok(())
}

// ── The bond device's own operations ────────────────────────────────────

/// `ndo_open` / `ndo_stop`.
pub(super) fn bond_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let Some(bond) = bond_by_name(name) else {
        return Ok(());
    };
    if up {
        bond_open(&bond);
    } else {
        bond_close(&bond);
    }
    Ok(())
}

/// `bond_open`.
fn bond_open(bond: &TcbArc<BondDev>) {
    let up = slaves_up(bond);
    let params = bond.state.lock().params.clone();
    // `bond_alb_initialize`, for a mode that has tables.
    let tables = alb::tables(&params);
    let (miimon, arp_interval, mode, hashes) = {
        let mut guard = bond.state.lock();
        let s = &mut *guard;
        alb::set_tables(s, tables);
        // "reset slave->backup and slave->inactive"; the ports of an 802.3ad
        // bond keep theirs.
        for sl in &mut s.slaves {
            if s.params.uses_primary() && sl.uid != s.curr_active {
                set_slave_inactive_flags(&s.params, sl);
            } else if s.params.mode != BOND_MODE_8023AD {
                set_slave_active_flags(sl);
            }
        }
        if s.params.mode == BOND_MODE_8023AD {
            ad::open(s);
        }
        if s.params.arp_interval != 0 {
            arp::reseed_slaves(s, &up);
        }
        s.open = true;
        let p = &s.params;
        (p.miimon, p.arp_interval, p.mode, p.can_use_xmit_hash())
    };
    // `dev_set_rx_mode` of `__dev_open`: the address lists go down.
    bond_sync_rx_mode(bond);
    if params.is_lb() && (params.tlb_dynamic_lb != 0 || mode == BOND_MODE_ALB) {
        monitor::queue_alb_work(bond, 0);
    }
    if miimon != 0 {
        monitor::queue_mii_work(bond, 0);
    }
    if arp_interval != 0 {
        monitor::queue_arp_work(bond, 0);
    }
    if mode == BOND_MODE_8023AD {
        monitor::queue_ad_work(bond, 0);
    }
    if hashes {
        bond_update_slave_arr(bond);
    }
}

/// `bond_close`. Works that run already find the bond closed and end; this
/// does not wait for them, because they may be waiting for this CPU.
pub(super) fn bond_close(bond: &TcbArc<BondDev>) {
    {
        let mut s = bond.state.lock();
        s.open = false;
        s.igmp_retrans = 0;
        s.send_peer_notif = 0;
    }
    monitor::bond_work_cancel_all(bond);
    // `bond_alb_deinitialize`; the memory goes with no lock held.
    let tables = alb::set_tables(&mut bond.state.lock(), alb::no_tables());
    drop(tables);
    bond_sync_rx_mode(bond);
}

/// The bond's `ndo_change_mtu`, `ndo_set_mac_address`, `ndo_change_rx_flags`
/// and `ndo_set_rx_mode`.
#[derive(Debug)]
pub(super) struct BondControl {
    pub(super) id: u64,
}

impl iface::DeviceControl for BondControl {
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }

    fn configures_under_rtnl(&self) -> bool {
        true
    }

    fn unicast_filter(&self) -> bool {
        true
    }

    /// Nothing waits here: a receive mode comes from the receive path too,
    /// which an rtnl holder may be waiting for (`crate::rx_mode`).
    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        let bond = bond_by_id(self.id).ok_or(ENODEV)?;
        // The MTU and the address change with rtnl held since before `config`
        // was made. Without it only the receive mode is new, and the address
        // in `config` may be an old one by now.
        if rtnl_is_held() {
            let dev = bond.dev().ok_or(ENODEV)?;
            if config.mtu != dev.mtu {
                bond_change_mtu(&bond, config.mtu, dev.mtu)?;
            }
            if config.mac != dev.mac {
                bond_set_mac_address(&bond, config.mac, dev.mac)?;
            }
        }
        let mode = RxMode {
            promisc: config.promiscuous,
            allmulti: config.all_multicast,
            addrs: config
                .addresses
                .iter()
                .map(|a| (a.addr, a.unicast))
                .collect(),
        };
        bond.state.lock().rx_mode = mode;
        let Some(_rtnl) = rtnl_trylock() else {
            rx_mode::defer(bond.uid, 1);
            return Ok(());
        };
        bond_sync_rx_mode(&bond);
        Ok(())
    }

    /// `bond_set_mac_address`: "If fail_over_mac is enabled, do nothing and
    /// return success." The bond keeps its address, the active slave's.
    fn committed_mac(&self, requested: [u8; 6]) -> [u8; 6] {
        let Some(bond) = bond_by_id(self.id) else {
            return requested;
        };
        if !keeps_own_mac(&bond) {
            return requested;
        }
        bond.dev().map_or(requested, |d| d.mac)
    }
}

/// The VLAN filter operations of `bond_netdev_ops`; the core calls them for
/// the first and the last user of an id.
impl crate::nic::NicControl for BondControl {
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> crate::nic::Result<()> {
        let bond = bond_by_id(self.id).ok_or(ENODEV)?;
        bond_vlan_rx_add_vid(&bond, proto, vid)
    }
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> crate::nic::Result<()> {
        if let Some(bond) = bond_by_id(self.id) {
            bond_vlan_rx_kill_vid(&bond, proto, vid);
            alb::clear_vlan(&bond, vid);
        }
        Ok(())
    }
}

/// `fail_over_mac && BOND_MODE(bond) == BOND_MODE_ACTIVEBACKUP`.
fn keeps_own_mac(bond: &BondDev) -> bool {
    let s = bond.state.lock();
    s.params.fail_over_mac != BOND_FOM_NONE && s.params.mode == BOND_MODE_ACTIVEBACKUP
}

fn slave_names(bond: &BondDev) -> Vec<String> {
    narf_lib::sync::snapshot_pre_reserved(
        || bond.state.lock(),
        |s| s.slaves.len(),
        |s, names| names.extend(s.slaves.iter().map(|sl| sl.name.clone())),
    )
}

/// Apply `set` to each slave; on a failure put the ones already changed back
/// with `undo` ("unwind from head to the slave that failed").
fn for_each_slave_or_undo(
    bond: &BondDev,
    set: impl Fn(&str) -> Result<(), i32>,
    undo: impl Fn(&str) -> Result<(), i32>,
) -> Result<(), i32> {
    let names = slave_names(bond);
    for (i, name) in names.iter().enumerate() {
        if let Err(e) = set(name) {
            for done in &names[..i] {
                let _ = undo(done);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// `bond_change_mtu`.
fn bond_change_mtu(bond: &BondDev, new: u32, old: u32) -> Result<(), i32> {
    for_each_slave_or_undo(
        bond,
        |name| set_dev_mtu(name, new),
        |name| set_dev_mtu(name, old),
    )
}

/// `bond_set_mac_address`.
fn bond_set_mac_address(bond: &BondDev, new: [u8; 6], old: [u8; 6]) -> Result<(), i32> {
    if bond.state.lock().params.is_lb() {
        return alb::set_mac_address(bond, new, old);
    }
    if keeps_own_mac(bond) {
        return Ok(());
    }
    if !valid_ether_addr(&new) {
        return Err(EADDRNOTAVAIL);
    }
    for_each_slave_or_undo(
        bond,
        |name| set_dev_mac(name, new),
        |name| set_dev_mac(name, old),
    )
}
