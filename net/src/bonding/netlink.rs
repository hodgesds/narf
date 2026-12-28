// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `bond` link kind's netlink side (`drivers/net/bonding/bond_netlink.c`):
//! the `IFLA_BOND_*` policy, `bond_validate`, `bond_changelink` over the
//! option table, and `bond_fill_info`.

use alloc::collections::BTreeMap;
use narf_lib::tcb_arena::{TcbArc};
use alloc::vec::Vec;

use super::main::bond_sync_rx_mode;
use super::options::{bond_opt_set, Input, Opt};
use super::{
    ad, arp, bond_by_name, bond_of_uid, valid_ether_addr, BondDev, BOND_MODE_8023AD, EADDRNOTAVAIL,
    EINVAL, ENODEV, ERANGE,
};
use crate::iface;
use crate::netlink_route::link_ops::{self, LinkReq};
use crate::rtnl::rtnl_lock;

/// `IFLA_BOND_*` (include/uapi/linux/if_link.h).
pub const IFLA_BOND_MODE: u16 = 1;
pub const IFLA_BOND_ACTIVE_SLAVE: u16 = 2;
pub const IFLA_BOND_MIIMON: u16 = 3;
pub const IFLA_BOND_UPDELAY: u16 = 4;
pub const IFLA_BOND_DOWNDELAY: u16 = 5;
pub const IFLA_BOND_USE_CARRIER: u16 = 6;
pub const IFLA_BOND_ARP_INTERVAL: u16 = 7;
pub const IFLA_BOND_ARP_IP_TARGET: u16 = 8;
pub const IFLA_BOND_ARP_VALIDATE: u16 = 9;
pub const IFLA_BOND_ARP_ALL_TARGETS: u16 = 10;
pub const IFLA_BOND_PRIMARY: u16 = 11;
pub const IFLA_BOND_PRIMARY_RESELECT: u16 = 12;
pub const IFLA_BOND_FAIL_OVER_MAC: u16 = 13;
pub const IFLA_BOND_XMIT_HASH_POLICY: u16 = 14;
pub const IFLA_BOND_RESEND_IGMP: u16 = 15;
pub const IFLA_BOND_NUM_PEER_NOTIF: u16 = 16;
pub const IFLA_BOND_ALL_SLAVES_ACTIVE: u16 = 17;
pub const IFLA_BOND_MIN_LINKS: u16 = 18;
pub const IFLA_BOND_LP_INTERVAL: u16 = 19;
pub const IFLA_BOND_PACKETS_PER_SLAVE: u16 = 20;
pub const IFLA_BOND_AD_LACP_RATE: u16 = 21;
pub const IFLA_BOND_AD_SELECT: u16 = 22;
pub const IFLA_BOND_AD_INFO: u16 = 23;
pub const IFLA_BOND_AD_ACTOR_SYS_PRIO: u16 = 24;
pub const IFLA_BOND_AD_USER_PORT_KEY: u16 = 25;
pub const IFLA_BOND_AD_ACTOR_SYSTEM: u16 = 26;
pub const IFLA_BOND_TLB_DYNAMIC_LB: u16 = 27;
pub const IFLA_BOND_PEER_NOTIF_DELAY: u16 = 28;
pub const IFLA_BOND_AD_LACP_ACTIVE: u16 = 29;
pub const IFLA_BOND_MISSED_MAX: u16 = 30;
pub const IFLA_BOND_NS_IP6_TARGET: u16 = 31;
pub const IFLA_BOND_COUPLED_CONTROL: u16 = 32;
pub const IFLA_BOND_BROADCAST_NEIGH: u16 = 33;
pub const IFLA_BOND_LACP_STRICT: u16 = 34;

/// `IFLA_BOND_SLAVE_*`.
pub const IFLA_BOND_SLAVE_STATE: u16 = 1;
pub const IFLA_BOND_SLAVE_MII_STATUS: u16 = 2;
pub const IFLA_BOND_SLAVE_LINK_FAILURE_COUNT: u16 = 3;
pub const IFLA_BOND_SLAVE_PERM_HWADDR: u16 = 4;
pub const IFLA_BOND_SLAVE_QUEUE_ID: u16 = 5;
pub const IFLA_BOND_SLAVE_AD_AGGREGATOR_ID: u16 = 6;
pub const IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE: u16 = 7;
pub const IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE: u16 = 8;
pub const IFLA_BOND_SLAVE_PRIO: u16 = 9;
pub const IFLA_BOND_SLAVE_ACTOR_PORT_PRIO: u16 = 10;
pub const IFLA_BOND_SLAVE_AD_CHURN_ACTOR_STATE: u16 = 11;
pub const IFLA_BOND_SLAVE_AD_CHURN_PARTNER_STATE: u16 = 12;

/// The attributes of one nest, the last of a kind winning as in `nla_parse`.
type Tb<'a> = BTreeMap<u16, &'a [u8]>;

fn for_each_attr<'a>(
    raw: &'a [u8],
    mut f: impl FnMut(u16, &'a [u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            break;
        }
        f(kind, &raw[off + 4..off + len])?;
        off += (len + 3) & !3;
    }
    Ok(())
}

/// `nla_parse_nested_deprecated(..., bond_policy)`: -ERANGE for an attribute
/// shorter than its type, an actor system longer than an address, or a peer
/// notification delay over 300 s. Attributes Linux does not know are ignored,
/// as it ignores them.
fn parse_policy(raw: &[u8]) -> Result<Tb<'_>, i32> {
    let mut tb = Tb::new();
    for_each_attr(raw, |kind, value| {
        let min = match kind {
            IFLA_BOND_MODE
            | IFLA_BOND_USE_CARRIER
            | IFLA_BOND_PRIMARY_RESELECT
            | IFLA_BOND_FAIL_OVER_MAC
            | IFLA_BOND_XMIT_HASH_POLICY
            | IFLA_BOND_NUM_PEER_NOTIF
            | IFLA_BOND_ALL_SLAVES_ACTIVE
            | IFLA_BOND_AD_LACP_RATE
            | IFLA_BOND_AD_SELECT
            | IFLA_BOND_TLB_DYNAMIC_LB
            | IFLA_BOND_AD_LACP_ACTIVE
            | IFLA_BOND_MISSED_MAX
            | IFLA_BOND_COUPLED_CONTROL
            | IFLA_BOND_BROADCAST_NEIGH
            | IFLA_BOND_LACP_STRICT => 1,
            IFLA_BOND_AD_ACTOR_SYS_PRIO | IFLA_BOND_AD_USER_PORT_KEY => 2,
            // Nests may be empty.
            IFLA_BOND_ARP_IP_TARGET | IFLA_BOND_NS_IP6_TARGET | IFLA_BOND_AD_INFO => 0,
            IFLA_BOND_AD_ACTOR_SYSTEM => 0,
            IFLA_BOND_ACTIVE_SLAVE..=IFLA_BOND_LACP_STRICT => 4,
            _ => return Ok(()),
        };
        if value.len() < min
            || (kind == IFLA_BOND_AD_ACTOR_SYSTEM && value.len() > 6)
            || (kind == IFLA_BOND_PEER_NOTIF_DELAY && number(value) > 300_000)
        {
            return Err(ERANGE);
        }
        tb.insert(kind, value);
        Ok(())
    })?;
    Ok(tb)
}

/// `nla_get_u8` / `nla_get_u16` / `nla_get_u32` by the attribute's policy:
/// the caller passes as many bytes as the type has.
fn number(value: &[u8]) -> u64 {
    match *value {
        [] => 0,
        [a] => u64::from(a),
        [a, b] | [a, b, _] => u64::from(u16::from_ne_bytes([a, b])),
        [a, b, c, d, ..] => u64::from(u32::from_ne_bytes([a, b, c, d])),
    }
}

/// `bond_validate`, after the policy parse `rtnl_newlink` runs before it.
pub(super) fn bond_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(raw) = data {
        parse_policy(raw)?;
    }
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            return Err(EADDRNOTAVAIL);
        }
    }
    Ok(())
}

/// `bond_changelink`: each attribute through the option table, in Linux's
/// order; the first that fails ends it, the earlier ones stay.
pub(super) fn bond_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(name).ok_or(ENODEV)?;
    let Some(raw) = data else {
        return Ok(());
    };
    changelink(&bond, &parse_policy(raw)?)
}

fn changelink(bond: &TcbArc<BondDev>, tb: &Tb<'_>) -> Result<(), i32> {
    let u8_of = |kind: u16| tb.get(&kind).map(|v| number(&v[..1]));
    let u16_of = |kind: u16| tb.get(&kind).map(|v| number(&v[..2]));
    let u32_of = |kind: u16| tb.get(&kind).map(|v| number(&v[..4]));
    let set = |opt: Opt, val: Option<u64>| match val {
        Some(val) => bond_opt_set(bond, opt, Input::Val(val)),
        None => Ok(()),
    };
    // `__dev_get_by_index(dev_net(bond_dev), ifindex)->name`.
    let ns = bond.dev().map_or(0, |d| d.net_ns_id);
    let name_of = |ifindex: u64| iface::by_index_in(ns, ifindex as u32).map(|d| d.ifname);

    set(Opt::Mode, u8_of(IFLA_BOND_MODE))?;
    if let Some(ifindex) = u32_of(IFLA_BOND_ACTIVE_SLAVE) {
        let name = if ifindex == 0 {
            None
        } else {
            Some(name_of(ifindex).ok_or(ENODEV)?)
        };
        let name = name.as_deref().unwrap_or("");
        bond_opt_set(bond, Opt::ActiveSlave, Input::Str(name))?;
    }
    let miimon = u32_of(IFLA_BOND_MIIMON);
    set(Opt::Miimon, miimon)?;
    set(Opt::Updelay, u32_of(IFLA_BOND_UPDELAY))?;
    set(Opt::Downdelay, u32_of(IFLA_BOND_DOWNDELAY))?;
    set(Opt::PeerNotifDelay, u32_of(IFLA_BOND_PEER_NOTIF_DELAY))?;
    if u8_of(IFLA_BOND_USE_CARRIER).is_some_and(|v| v != 1) {
        link_ops::set_extack("option obsolete, use_carrier cannot be disabled");
        return Err(EINVAL);
    }
    let monitors = miimon.is_some_and(|v| v != 0);
    let arp_interval = u32_of(IFLA_BOND_ARP_INTERVAL);
    if monitors && arp_interval.is_some_and(|v| v != 0) {
        link_ops::set_extack("ARP monitoring cannot be used with MII monitoring");
        return Err(EINVAL);
    }
    set(Opt::ArpInterval, arp_interval)?;
    if let Some(nest) = tb.get(&IFLA_BOND_ARP_IP_TARGET) {
        // `bond_option_arp_ip_targets_clear`, then each address.
        {
            let mut s = bond.state.lock();
            s.params.arp_targets.clear();
            arp::targets_forget(&mut s);
        }
        for_each_attr(nest, |_, v| {
            let target = number(v.get(..4).ok_or(EINVAL)?);
            bond_opt_set(bond, Opt::ArpTargets, Input::Val(target))
        })?;
    }
    if let Some(nest) = tb.get(&IFLA_BOND_NS_IP6_TARGET) {
        // `bond_option_ns_ip6_targets_clear`.
        {
            let mut s = bond.state.lock();
            s.params.ns_targets.clear();
            arp::targets_forget(&mut s);
        }
        bond_sync_rx_mode(bond);
        for_each_attr(nest, |_, v| {
            let addr = v.get(..16).and_then(|v| <[u8; 16]>::try_from(v).ok());
            let Some(addr) = addr else {
                link_ops::set_extack("Invalid IPv6 address");
                return Err(EINVAL);
            };
            bond_opt_set(bond, Opt::NsTargets, Input::Addr6(addr))
        })?;
    }
    let arp_validate = u32_of(IFLA_BOND_ARP_VALIDATE);
    if monitors && arp_validate.is_some_and(|v| v != 0) {
        link_ops::set_extack("ARP validating cannot be used with MII monitoring");
        return Err(EINVAL);
    }
    set(Opt::ArpValidate, arp_validate)?;
    set(Opt::ArpAllTargets, u32_of(IFLA_BOND_ARP_ALL_TARGETS))?;
    if let Some(ifindex) = u32_of(IFLA_BOND_PRIMARY) {
        let name = name_of(ifindex);
        let name = name.as_deref().unwrap_or("");
        bond_opt_set(bond, Opt::Primary, Input::Str(name))?;
    }
    set(Opt::PrimaryReselect, u8_of(IFLA_BOND_PRIMARY_RESELECT))?;
    set(Opt::FailOverMac, u8_of(IFLA_BOND_FAIL_OVER_MAC))?;
    set(Opt::XmitHash, u8_of(IFLA_BOND_XMIT_HASH_POLICY))?;
    set(Opt::ResendIgmp, u32_of(IFLA_BOND_RESEND_IGMP))?;
    set(Opt::NumPeerNotif, u8_of(IFLA_BOND_NUM_PEER_NOTIF))?;
    set(Opt::AllSlavesActive, u8_of(IFLA_BOND_ALL_SLAVES_ACTIVE))?;
    set(Opt::MinLinks, u32_of(IFLA_BOND_MIN_LINKS))?;
    set(Opt::LpInterval, u32_of(IFLA_BOND_LP_INTERVAL))?;
    set(Opt::PacketsPerSlave, u32_of(IFLA_BOND_PACKETS_PER_SLAVE))?;
    set(Opt::LacpActive, u8_of(IFLA_BOND_AD_LACP_ACTIVE))?;
    set(Opt::LacpRate, u8_of(IFLA_BOND_AD_LACP_RATE))?;
    set(Opt::AdSelect, u8_of(IFLA_BOND_AD_SELECT))?;
    set(Opt::AdActorSysPrio, u16_of(IFLA_BOND_AD_ACTOR_SYS_PRIO))?;
    set(Opt::AdUserPortKey, u16_of(IFLA_BOND_AD_USER_PORT_KEY))?;
    if let Some(mac) = tb.get(&IFLA_BOND_AD_ACTOR_SYSTEM) {
        if mac.len() != 6 {
            return Err(EINVAL);
        }
        let mut raw = [0u8; 8];
        raw[..6].copy_from_slice(mac);
        set(Opt::AdActorSystem, Some(u64::from_ne_bytes(raw)))?;
    }
    set(Opt::TlbDynamicLb, u8_of(IFLA_BOND_TLB_DYNAMIC_LB))?;
    set(Opt::MissedMax, u8_of(IFLA_BOND_MISSED_MAX))?;
    set(Opt::CoupledControl, u8_of(IFLA_BOND_COUPLED_CONTROL))?;
    set(Opt::BroadcastNeigh, u8_of(IFLA_BOND_BROADCAST_NEIGH))?;
    set(Opt::LacpStrict, u8_of(IFLA_BOND_LACP_STRICT))
}

/// `bond_slave_changelink` after the `bond_slave_policy` parse (-ERANGE for
/// an attribute shorter than its type).
pub(super) fn bond_slave_changelink(bond: &str, slave: &str, raw: &[u8]) -> Result<(), i32> {
    let mut tb = Tb::new();
    for_each_attr(raw, |kind, value| {
        let len = match kind {
            IFLA_BOND_SLAVE_QUEUE_ID | IFLA_BOND_SLAVE_ACTOR_PORT_PRIO => 2,
            IFLA_BOND_SLAVE_PRIO => 4,
            // Those that are only reported.
            _ => return Ok(()),
        };
        tb.insert(kind, value.get(..len).ok_or(ERANGE)?);
        Ok(())
    })?;
    let _rtnl = rtnl_lock();
    let bond = bond_by_name(bond).ok_or(ENODEV)?;
    let uid = iface::uid_of(slave).ok_or(ENODEV)?;
    if let Some(queue) = tb.get(&IFLA_BOND_SLAVE_QUEUE_ID) {
        // "queue_id option setting expects slave_name:queue_id".
        let text = alloc::format!("{slave}:{}\n", number(queue));
        bond_opt_set(&bond, Opt::QueueId, Input::Str(&text))?;
    }
    for (kind, opt) in [
        (IFLA_BOND_SLAVE_PRIO, Opt::Prio),
        (IFLA_BOND_SLAVE_ACTOR_PORT_PRIO, Opt::ActorPortPrio),
    ] {
        if let Some(value) = tb.get(&kind) {
            bond_opt_set(&bond, opt, Input::Slave(uid, number(value) as u32))?;
        }
    }
    Ok(())
}

fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

fn put_u8(out: &mut Vec<u8>, kind: u16, val: u8) {
    put_attr(out, kind, &[val]);
}

fn put_u16(out: &mut Vec<u8>, kind: u16, val: u16) {
    put_attr(out, kind, &val.to_ne_bytes());
}

fn put_u32(out: &mut Vec<u8>, kind: u16, val: u32) {
    put_attr(out, kind, &val.to_ne_bytes());
}

/// A nest of the monitor's targets, each under its number; none without one.
fn put_targets<const N: usize>(out: &mut Vec<u8>, kind: u16, targets: &[[u8; N]]) {
    if targets.is_empty() {
        return;
    }
    let mut nest = Vec::new();
    for (slot, target) in targets.iter().enumerate() {
        put_attr(&mut nest, slot as u16, target);
    }
    put_attr(out, kind, &nest);
}

/// `bond_fill_info`: the `IFLA_INFO_DATA` attributes.
pub(super) fn bond_fill_info(name: &str) -> Option<Vec<u8>> {
    let bond = bond_by_name(name)?;
    let (p, active, primary, aggregator) = {
        let s = bond.state.lock();
        let aggregator = ad::active_agg_info(&s.slaves);
        (s.params.clone(), s.curr_active, s.primary, aggregator)
    };
    let active = link_ops::iflink_of(Some(active));
    let primary = link_ops::iflink_of(Some(primary));
    let mut out = Vec::new();
    put_u8(&mut out, IFLA_BOND_MODE, p.mode);
    if let Some(active) = active.filter(|_| p.uses_primary()) {
        put_u32(&mut out, IFLA_BOND_ACTIVE_SLAVE, active);
    }
    for (kind, val) in [
        (IFLA_BOND_MIIMON, p.miimon),
        (IFLA_BOND_UPDELAY, p.delay_ms(p.updelay)),
        (IFLA_BOND_DOWNDELAY, p.delay_ms(p.downdelay)),
        (IFLA_BOND_PEER_NOTIF_DELAY, p.delay_ms(p.peer_notif_delay)),
    ] {
        put_u32(&mut out, kind, val);
    }
    put_u8(&mut out, IFLA_BOND_USE_CARRIER, 1);
    put_u32(&mut out, IFLA_BOND_ARP_INTERVAL, p.arp_interval);
    put_targets(&mut out, IFLA_BOND_ARP_IP_TARGET, &p.arp_targets);
    put_u32(&mut out, IFLA_BOND_ARP_VALIDATE, p.arp_validate);
    put_u32(&mut out, IFLA_BOND_ARP_ALL_TARGETS, p.arp_all_targets);
    put_targets(&mut out, IFLA_BOND_NS_IP6_TARGET, &p.ns_targets);
    if let Some(primary) = primary {
        put_u32(&mut out, IFLA_BOND_PRIMARY, primary);
    }
    put_u8(&mut out, IFLA_BOND_PRIMARY_RESELECT, p.primary_reselect);
    put_u8(&mut out, IFLA_BOND_FAIL_OVER_MAC, p.fail_over_mac);
    put_u8(&mut out, IFLA_BOND_XMIT_HASH_POLICY, p.xmit_policy);
    put_u32(&mut out, IFLA_BOND_RESEND_IGMP, p.resend_igmp);
    put_u8(&mut out, IFLA_BOND_NUM_PEER_NOTIF, p.num_peer_notif);
    let all_active = u8::from(p.all_slaves_active);
    put_u8(&mut out, IFLA_BOND_ALL_SLAVES_ACTIVE, all_active);
    put_u32(&mut out, IFLA_BOND_MIN_LINKS, p.min_links);
    put_u32(&mut out, IFLA_BOND_LP_INTERVAL, p.lp_interval);
    put_u32(&mut out, IFLA_BOND_PACKETS_PER_SLAVE, p.packets_per_slave);
    for (kind, val) in [
        (IFLA_BOND_AD_LACP_ACTIVE, p.lacp_active),
        (IFLA_BOND_AD_LACP_RATE, p.lacp_fast),
        (IFLA_BOND_AD_SELECT, p.ad_select),
        (IFLA_BOND_TLB_DYNAMIC_LB, p.tlb_dynamic_lb),
        (IFLA_BOND_MISSED_MAX, p.missed_max),
        (IFLA_BOND_COUPLED_CONTROL, p.coupled_control),
        (IFLA_BOND_BROADCAST_NEIGH, p.broadcast_neighbor),
        (IFLA_BOND_LACP_STRICT, p.lacp_strict),
    ] {
        put_u8(&mut out, kind, val);
    }
    if p.mode == BOND_MODE_8023AD {
        let prio = p.ad_actor_sys_prio.to_ne_bytes();
        put_attr(&mut out, IFLA_BOND_AD_ACTOR_SYS_PRIO, &prio);
        let key = p.ad_user_port_key.to_ne_bytes();
        put_attr(&mut out, IFLA_BOND_AD_USER_PORT_KEY, &key);
        put_attr(&mut out, IFLA_BOND_AD_ACTOR_SYSTEM, &p.ad_actor_system);
        if let Some(info) = aggregator {
            // IFLA_BOND_AD_INFO_AGGREGATOR, _NUM_PORTS, _ACTOR_KEY,
            // _PARTNER_KEY, _PARTNER_MAC.
            let mut nest = Vec::new();
            for (kind, val) in [
                (1, info.aggregator_id),
                (2, info.ports),
                (3, info.actor_key),
                (4, info.partner_key),
            ] {
                put_attr(&mut nest, kind, &val.to_ne_bytes());
            }
            put_attr(&mut nest, 5, &info.partner_system);
            put_attr(&mut out, IFLA_BOND_AD_INFO, &nest);
        }
    }
    Some(out)
}

/// `bond_fill_slave_info`: the `IFLA_INFO_SLAVE_DATA` attributes.
pub(super) fn bond_fill_slave_info(bond: &str, slave: &str) -> Option<Vec<u8>> {
    let bond = bond_by_name(bond)?;
    let uid = iface::uid_of(slave)?;
    let (sl, ad, aggregator) = {
        let s = bond.state.lock();
        let sl = s.slave(uid)?;
        let ad = s.params.mode == BOND_MODE_8023AD;
        (sl.clone(), ad, ad::aggregator_id(&s.slaves, sl))
    };
    let mut out = Vec::new();
    put_u8(&mut out, IFLA_BOND_SLAVE_STATE, u8::from(sl.backup));
    put_u8(&mut out, IFLA_BOND_SLAVE_MII_STATUS, sl.link);
    let failures = sl.link_failure_count;
    put_u32(&mut out, IFLA_BOND_SLAVE_LINK_FAILURE_COUNT, failures);
    put_attr(&mut out, IFLA_BOND_SLAVE_PERM_HWADDR, &sl.perm_hwaddr);
    put_u16(&mut out, IFLA_BOND_SLAVE_QUEUE_ID, sl.queue_id);
    put_attr(&mut out, IFLA_BOND_SLAVE_PRIO, &sl.prio.to_ne_bytes());
    if !ad {
        return Some(out);
    }
    if let Some(id) = aggregator {
        let port = &sl.ad.port;
        put_u16(&mut out, IFLA_BOND_SLAVE_AD_AGGREGATOR_ID, id);
        let actor = port.actor.state;
        put_u8(&mut out, IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE, actor);
        let partner = u16::from(port.partner.state);
        put_u16(
            &mut out,
            IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE,
            partner,
        );
        // `churn_state_t` in Linux's order.
        let churn = port.churn_actor_state as u8;
        put_u8(&mut out, IFLA_BOND_SLAVE_AD_CHURN_ACTOR_STATE, churn);
        let churn = port.churn_partner_state as u8;
        put_u8(&mut out, IFLA_BOND_SLAVE_AD_CHURN_PARTNER_STATE, churn);
    }
    let prio = sl.ad.port_priority;
    put_u16(&mut out, IFLA_BOND_SLAVE_ACTOR_PORT_PRIO, prio);
    Some(out)
}

/// `bond_fill_linkxstats` and `bond_3ad_stats_fill`: what the state machines
/// of bond `dev`, or of the slave `dev`, sent and received. The nest is empty
/// in the other modes.
pub(super) fn bond_fill_linkxstats(dev: &str, slave: bool) -> Option<Vec<u8>> {
    const LINK_XSTATS_TYPE_BOND: u16 = 2;
    const BOND_XSTATS_3AD: u16 = 1;
    let bond = if slave {
        bond_of_uid(iface::uid_of(dev)?)?
    } else {
        bond_by_name(dev)?
    };
    let (ad, stats) = {
        let s = bond.state.lock();
        let stats = if slave {
            s.slaves.iter().find(|sl| sl.name == dev)?.ad.stats
        } else {
            s.ad.stats
        };
        (s.params.mode == BOND_MODE_8023AD, stats)
    };
    let mut nest = Vec::new();
    if ad {
        let mut counters = Vec::new();
        // BOND_3AD_STAT_*, from 0 on. The bond never sends a marker of its
        // own (`marker_tx`).
        for (kind, count) in (0u16..).zip([
            stats.lacpdu_rx,
            stats.lacpdu_tx,
            stats.lacpdu_unknown_rx,
            stats.lacpdu_illegal_rx,
            stats.marker_rx,
            0,
            stats.marker_resp_rx,
            stats.marker_resp_tx,
            stats.marker_unknown_rx,
        ]) {
            put_attr(&mut counters, kind, &count.to_ne_bytes());
        }
        put_attr(&mut nest, BOND_XSTATS_3AD, &counters);
    }
    let mut out = Vec::new();
    put_attr(&mut out, LINK_XSTATS_TYPE_BOND, &nest);
    Some(out)
}
