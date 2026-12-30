// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The options of a bridge port, `ip link set <port> type bridge_slave ...`:
//! `br_port_slave_changelink` and `br_port_fill_slave_info`
//! (`net/bridge/br_netlink.c`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::stp::{self, Stp};
use super::{
    active, bridge_by_name, is_bridge_master, link_ops, port_usable, put_attr, recalculate_address,
    Bridge, Port, BRIDGES, BR_STATE_DISABLED, EINVAL, ENODEV, EOPNOTSUPP, NET_ADDR_SET,
};
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::netdev_notifier as nn;

const ERANGE: i32 = 34;
const EXFULL: i32 = 54;

/// `IFLA_BRPORT_*` (include/uapi/linux/if_link.h).
pub const IFLA_BRPORT_STATE: u16 = 1;
pub const IFLA_BRPORT_PRIORITY: u16 = 2;
pub const IFLA_BRPORT_COST: u16 = 3;
pub const IFLA_BRPORT_MODE: u16 = 4;
pub const IFLA_BRPORT_GUARD: u16 = 5;
pub const IFLA_BRPORT_PROTECT: u16 = 6;
pub const IFLA_BRPORT_FAST_LEAVE: u16 = 7;
pub const IFLA_BRPORT_LEARNING: u16 = 8;
pub const IFLA_BRPORT_UNICAST_FLOOD: u16 = 9;
pub const IFLA_BRPORT_PROXYARP: u16 = 10;
pub const IFLA_BRPORT_PROXYARP_WIFI: u16 = 12;
pub const IFLA_BRPORT_ROOT_ID: u16 = 13;
pub const IFLA_BRPORT_BRIDGE_ID: u16 = 14;
pub const IFLA_BRPORT_DESIGNATED_PORT: u16 = 15;
pub const IFLA_BRPORT_DESIGNATED_COST: u16 = 16;
pub const IFLA_BRPORT_ID: u16 = 17;
pub const IFLA_BRPORT_NO: u16 = 18;
pub const IFLA_BRPORT_TOPOLOGY_CHANGE_ACK: u16 = 19;
pub const IFLA_BRPORT_CONFIG_PENDING: u16 = 20;
pub const IFLA_BRPORT_MESSAGE_AGE_TIMER: u16 = 21;
pub const IFLA_BRPORT_FORWARD_DELAY_TIMER: u16 = 22;
pub const IFLA_BRPORT_HOLD_TIMER: u16 = 23;
pub const IFLA_BRPORT_FLUSH: u16 = 24;
pub const IFLA_BRPORT_MULTICAST_ROUTER: u16 = 25;
pub const IFLA_BRPORT_MCAST_FLOOD: u16 = 27;
pub const IFLA_BRPORT_MCAST_TO_UCAST: u16 = 28;
pub const IFLA_BRPORT_VLAN_TUNNEL: u16 = 29;
pub const IFLA_BRPORT_BCAST_FLOOD: u16 = 30;
pub const IFLA_BRPORT_GROUP_FWD_MASK: u16 = 31;
pub const IFLA_BRPORT_NEIGH_SUPPRESS: u16 = 32;
pub const IFLA_BRPORT_ISOLATED: u16 = 33;
pub const IFLA_BRPORT_BACKUP_PORT: u16 = 34;
pub const IFLA_BRPORT_MRP_RING_OPEN: u16 = 35;
pub const IFLA_BRPORT_MRP_IN_OPEN: u16 = 36;
pub const IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT: u16 = 37;
pub const IFLA_BRPORT_MCAST_EHT_HOSTS_CNT: u16 = 38;
pub const IFLA_BRPORT_LOCKED: u16 = 39;
pub const IFLA_BRPORT_MAB: u16 = 40;
pub const IFLA_BRPORT_MCAST_N_GROUPS: u16 = 41;
pub const IFLA_BRPORT_MCAST_MAX_GROUPS: u16 = 42;
pub const IFLA_BRPORT_NEIGH_VLAN_SUPPRESS: u16 = 43;
pub const IFLA_BRPORT_BACKUP_NHID: u16 = 44;
pub const IFLA_BRPORT_NEIGH_FORWARD_GRAT: u16 = 45;

/// `p->flags` (include/linux/if_bridge.h).
pub(super) const BR_HAIRPIN_MODE: u32 = 1 << 0;
pub(super) const BR_BPDU_GUARD: u32 = 1 << 1;
pub(super) const BR_ROOT_BLOCK: u32 = 1 << 2;
pub(super) const BR_MULTICAST_FAST_LEAVE: u32 = 1 << 3;
pub(super) const BR_LEARNING: u32 = 1 << 5;
pub(super) const BR_FLOOD: u32 = 1 << 6;
pub(super) const BR_MCAST_FLOOD: u32 = 1 << 11;
pub(super) const BR_MULTICAST_TO_UNICAST: u32 = 1 << 12;
pub(super) const BR_BCAST_FLOOD: u32 = 1 << 14;
pub(super) const BR_ISOLATED: u32 = 1 << 16;

/// The flags `br_setport` changes.
const FLAGS: &[(u16, u32)] = &[
    (IFLA_BRPORT_MODE, BR_HAIRPIN_MODE),
    (IFLA_BRPORT_GUARD, BR_BPDU_GUARD),
    (IFLA_BRPORT_PROTECT, BR_ROOT_BLOCK),
    (IFLA_BRPORT_FAST_LEAVE, BR_MULTICAST_FAST_LEAVE),
    (IFLA_BRPORT_LEARNING, BR_LEARNING),
    (IFLA_BRPORT_UNICAST_FLOOD, BR_FLOOD),
    (IFLA_BRPORT_MCAST_FLOOD, BR_MCAST_FLOOD),
    (IFLA_BRPORT_MCAST_TO_UCAST, BR_MULTICAST_TO_UNICAST),
    (IFLA_BRPORT_BCAST_FLOOD, BR_BCAST_FLOOD),
    (IFLA_BRPORT_ISOLATED, BR_ISOLATED),
];

/// What `br_setport` changes of the port's `multicast_ctx`, in its order.
const MULTICAST: [u16; 3] = [
    IFLA_BRPORT_MULTICAST_ROUTER,
    IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT,
    IFLA_BRPORT_MCAST_MAX_GROUPS,
];

/// The options NARF's bridge does not have, each with Linux's default: that
/// one can be set, another value is refused.
const FIXED: &[(u16, u32)] = &[
    (IFLA_BRPORT_PROXYARP, 0),
    (IFLA_BRPORT_PROXYARP_WIFI, 0),
    (IFLA_BRPORT_VLAN_TUNNEL, 0),
    (IFLA_BRPORT_GROUP_FWD_MASK, 0),
    (IFLA_BRPORT_NEIGH_SUPPRESS, 0),
    (IFLA_BRPORT_BACKUP_PORT, 0),
    (IFLA_BRPORT_LOCKED, 0),
    (IFLA_BRPORT_MAB, 0),
    (IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, 0),
    (IFLA_BRPORT_BACKUP_NHID, 0),
    (IFLA_BRPORT_NEIGH_FORWARD_GRAT, 0),
];

/// `BR_PORT_BITS`: a port identifier is the priority above the port number.
pub(super) const BR_PORT_BITS: u32 = 10;
const BR_MAX_PORTS: usize = 1 << BR_PORT_BITS;
/// `port_cost`: by the speed of the link.
fn port_cost(dev: &NetIfaceSnapshot) -> u32 {
    match dev.speed_mbps {
        Some(10_000) => 2,
        Some(5000) => 3,
        Some(2500) => 4,
        Some(1000) => 5,
        Some(100) => 19,
        Some(speed) if speed > 10_000 => 1,
        _ => 100,
    }
}

impl Port {
    /// `new_nbp` for a device that joins `bridge`: `-EXFULL` when all port
    /// numbers are taken.
    pub(super) fn new(bridge: &Bridge, dev: &NetIfaceSnapshot) -> Result<Self, i32> {
        // `find_portno`: "zero is reserved".
        let mut used = [false; BR_MAX_PORTS];
        used[0] = true;
        for port in bridge.ports.iter() {
            used[usize::from(port.port_no)] = true;
        }
        let port_no = used.iter().position(|used| !used).ok_or(EXFULL)?;
        Ok(Self {
            uid: dev.uid,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&dev.name),
            port_no: port_no as u16,
            state: BR_STATE_DISABLED,
            flags: BR_LEARNING | BR_FLOOD | BR_MCAST_FLOOD | BR_BCAST_FLOOD,
            pvid: bridge.vlan_default_pvid,
            path_cost: port_cost(dev),
            admin_cost: false,
            priority: 0x8000 >> BR_PORT_BITS,
            // `br_init_port` follows, in `Stp::add_port`.
            designated_root: [0; 8],
            designated_cost: 0,
            designated_bridge: [0; 8],
            designated_port: 0,
            designated_age: 0,
            topology_change_ack: false,
            config_pending: false,
            message_age_timer: None,
            forward_delay_timer: None,
            hold_timer: None,
            rx: super::RxRefs::default(),
        })
    }

    pub(super) fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// `br_make_port_id`.
    pub(super) fn port_id(&self) -> u16 {
        (self.priority << BR_PORT_BITS) | self.port_no
    }
}

/// `br_port_policy`: the values a request sets, by attribute. -ERANGE for one
/// shorter than its type; the later attributes must have their exact length
/// (`strict_start_type`).
fn parse(raw: &[u8]) -> Result<BTreeMap<u16, u32>, i32> {
    let mut tb = BTreeMap::new();
    let mut rest = raw;
    while rest.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & 0x3fff;
        if len < 4 || len > rest.len() {
            break;
        }
        let value = &rest[4..len];
        rest = &rest[((len + 3) & !3).min(rest.len())..];
        let size = match kind {
            IFLA_BRPORT_STATE
            | IFLA_BRPORT_MODE
            | IFLA_BRPORT_GUARD
            | IFLA_BRPORT_PROTECT
            | IFLA_BRPORT_FAST_LEAVE
            | IFLA_BRPORT_LEARNING
            | IFLA_BRPORT_UNICAST_FLOOD
            | IFLA_BRPORT_PROXYARP
            | IFLA_BRPORT_PROXYARP_WIFI
            | IFLA_BRPORT_MULTICAST_ROUTER
            | IFLA_BRPORT_MCAST_FLOOD
            | IFLA_BRPORT_MCAST_TO_UCAST
            | IFLA_BRPORT_VLAN_TUNNEL
            | IFLA_BRPORT_BCAST_FLOOD
            | IFLA_BRPORT_NEIGH_SUPPRESS
            | IFLA_BRPORT_ISOLATED
            | IFLA_BRPORT_LOCKED
            | IFLA_BRPORT_MAB
            | IFLA_BRPORT_NEIGH_VLAN_SUPPRESS
            | IFLA_BRPORT_NEIGH_FORWARD_GRAT => 1,
            IFLA_BRPORT_PRIORITY | IFLA_BRPORT_GROUP_FWD_MASK => 2,
            IFLA_BRPORT_COST
            | IFLA_BRPORT_BACKUP_PORT
            | IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT
            | IFLA_BRPORT_MCAST_MAX_GROUPS
            | IFLA_BRPORT_BACKUP_NHID => 4,
            // No policy: that it is there is all.
            IFLA_BRPORT_FLUSH => 0,
            // One without a policy behind the strict start, and NLA_REJECT.
            IFLA_BRPORT_MCAST_EHT_HOSTS_CNT | IFLA_BRPORT_MCAST_N_GROUPS => return Err(EINVAL),
            // Those that are only reported.
            _ => continue,
        };
        if kind > IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT && value.len() != size {
            return Err(EINVAL);
        }
        if value.len() < size {
            return Err(ERANGE);
        }
        let value = match size {
            1 => u32::from(value[0]),
            2 => u32::from(u16::from_ne_bytes([value[0], value[1]])),
            4 => u32::from_ne_bytes([value[0], value[1], value[2], value[3]]),
            _ => 0,
        };
        // NLA_POLICY_MAX(NLA_U8, 1).
        let boolean = matches!(
            kind,
            IFLA_BRPORT_NEIGH_VLAN_SUPPRESS | IFLA_BRPORT_NEIGH_FORWARD_GRAT
        );
        if boolean && value > 1 {
            return Err(ERANGE);
        }
        tb.insert(kind, value);
    }
    Ok(tb)
}

/// `br_setport`, in its order: what stands before a refused value is set.
fn set_port(stp: &mut Stp<'_>, dev: &NetIfaceSnapshot, tb: &BTreeMap<u16, u32>) -> Result<(), i32> {
    let at = stp.port_of(dev.uid).ok_or(ENODEV)?;
    let port = &mut stp.br.ports[at];
    for (kind, flag) in FLAGS {
        match tb.get(kind).copied() {
            Some(0) => port.flags &= !*flag,
            Some(_) => port.flags |= *flag,
            None => {}
        }
    }
    if let Some(cost) = tb.get(&IFLA_BRPORT_COST).copied() {
        stp.set_path_cost(at, cost)?;
    }
    if let Some(priority) = tb.get(&IFLA_BRPORT_PRIORITY).copied() {
        stp.set_port_priority(at, priority)?;
    }
    if let Some(state) = tb.get(&IFLA_BRPORT_STATE).copied() {
        stp.set_port_state(at, state, dev.link_up, port_usable(dev))?;
    }
    Ok(())
}

/// `br_port_carrier_check`: bring the port that is device `uid`, if it is
/// one, in line with its link. The link is read under the lock, so that of two
/// changes at once the later one counts.
pub(super) fn carrier_check(uid: DevUid) {
    let check = |stp: &mut Stp<'_>| {
        let dev = iface::lookup_uid(uid).filter(port_usable);
        if let Some(at) = stp.port_of(uid) {
            stp.carrier_check(at, dev.as_ref().map(port_cost));
        }
    };
    stp::with(|b| b.ports.iter().any(|p| p.uid == uid), check);
}

/// `br_stp_rcv` for a frame a port of `bridge` received.
pub(super) fn receive_bpdu(bridge: &str, port: DevUid, frame: &[u8]) {
    let receive = |stp: &mut Stp<'_>| {
        if let Some(at) = stp.port_of(port) {
            stp.receive(at, frame);
        }
    };
    stp::with(|b| b.name == bridge, receive);
}

/// `br_device_event`. Drivers report a link from anywhere: no rtnl here.
fn br_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let dev = info.dev;
    match event {
        nn::NETDEV_UP | nn::NETDEV_CHANGE | nn::NETDEV_DOWN => carrier_check(dev.uid),
        // "Forbid underlying device to change its type."
        nn::NETDEV_PRE_TYPE_CHANGE if port_names(dev.uid).is_some() => return nn::NOTIFY_BAD,
        nn::NETDEV_PRE_CHANGEADDR => {
            let bridge = port_names(dev.uid).and_then(|(bridge, ..)| iface::lookup(&bridge));
            let bridge = bridge.filter(|b| b.addr_assign_type != NET_ADDR_SET);
            if let (Some(bridge), Some(addr)) = (bridge, info.new_addr) {
                if let Err(e) = iface::netif_pre_changeaddr(&bridge, addr) {
                    return nn::notifier_from_errno(-e);
                }
            }
        }
        nn::NETDEV_FEAT_CHANGE => {
            if let Some((bridge, ..)) = port_names(dev.uid) {
                super::recompute_features(&bridge);
            }
        }
        nn::NETDEV_CHANGEADDR if is_bridge_master(&dev.name) => {
            // `br_set_mac_address`.
            let change = |stp: &mut Stp<'_>| {
                if stp.br.bridge_id[2..] != dev.mac {
                    stp.change_bridge_id(dev.mac);
                }
            };
            stp::with(|b| b.name == dev.name, change);
        }
        nn::NETDEV_CHANGEADDR => {
            if let Some((bridge, ..)) = port_names(dev.uid) {
                recalculate_address(&bridge);
            }
        }
        _ => {}
    }
    nn::NOTIFY_DONE
}

static BR_DEVICE_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: br_device_event,
    priority: 0,
};

/// `register_netdevice_notifier(&br_device_notifier)`, when the first bridge
/// is made.
pub(super) fn ensure_notifier() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&BR_DEVICE_NOTIFIER);
    }
}

/// `br_port_slave_changelink`.
pub(super) fn slave_changelink(bridge: &str, port: &str, raw: &[u8]) -> Result<(), i32> {
    let tb = parse(raw)?;
    for (kind, value) in FIXED {
        if tb.get(kind).is_some_and(|v| v != value) {
            link_ops::set_extack("bridge: port option not supported");
            return Err(EOPNOTSUPP);
        }
    }
    set(bridge, port, &tb)?;
    Ok(())
}

/// `br_setport` for device `port`, a port of `bridge`, which it returns.
pub(super) fn set(bridge: &str, port: &str, tb: &BTreeMap<u16, u32>) -> Result<DevUid, i32> {
    let dev = iface::lookup(port).ok_or(ENODEV)?;
    let (fdb, mdb) = stp::with(
        |b| b.name == bridge,
        |stp| set_port(stp, &dev, tb).map(|()| (stp.br.fdb.clone(), stp.br.mdb.clone())),
    )
    .ok_or(ENODEV)??;
    if tb.contains_key(&IFLA_BRPORT_FLUSH) {
        // `br_fdb_cleanup_by_dst`.
        let gone = super::gone_from(bridge);
        fdb.retain(|e| e.is_static || e.dst != dev.uid, gone);
    }
    let settings = MULTICAST
        .iter()
        .filter_map(|kind| Some((*kind, *tb.get(kind)?)));
    for (kind, value) in settings {
        let done = mdb.configure_port(dev.uid, kind, value);
        mdb.settle();
        done?;
    }
    Ok(dev.uid)
}

/// `br_port_fill_slave_info`: the attributes of `br_port_fill_attrs`.
pub(super) fn fill_slave_info(bridge: &str, port: &str) -> Option<Vec<u8>> {
    let dev = iface::lookup(port)?;
    let bridge = bridge_by_name(bridge)?;
    let port = bridge.ports.iter().find(|p| p.uid == dev.uid)?;
    let multicast = bridge.mdb.port_settings(dev.uid)?;
    let now = stp::now_ms();
    let mut out = Vec::new();
    let put_u8 = |out: &mut Vec<u8>, kind: u16, val: u8| put_attr(out, kind, &[val]);
    let put_u16 = |out: &mut Vec<u8>, kind: u16, val: u16| put_attr(out, kind, &val.to_ne_bytes());
    let put_u32 = |out: &mut Vec<u8>, kind: u16, val: u32| put_attr(out, kind, &val.to_ne_bytes());
    put_u8(&mut out, IFLA_BRPORT_STATE, port.state);
    put_u16(&mut out, IFLA_BRPORT_PRIORITY, port.priority);
    put_u32(&mut out, IFLA_BRPORT_COST, port.path_cost);
    for (kind, flag) in FLAGS {
        put_u8(&mut out, *kind, u8::from(port.has(*flag)));
    }
    put_attr(&mut out, IFLA_BRPORT_ROOT_ID, &port.designated_root);
    put_attr(&mut out, IFLA_BRPORT_BRIDGE_ID, &port.designated_bridge);
    for (kind, val) in [
        (IFLA_BRPORT_DESIGNATED_PORT, port.designated_port),
        (IFLA_BRPORT_DESIGNATED_COST, port.designated_cost as u16),
        (IFLA_BRPORT_ID, port.port_id()),
        (IFLA_BRPORT_NO, port.port_no),
        (IFLA_BRPORT_GROUP_FWD_MASK, 0),
    ] {
        put_u16(&mut out, kind, val);
    }
    for (kind, val) in [
        (IFLA_BRPORT_PROXYARP, 0),
        (IFLA_BRPORT_PROXYARP_WIFI, 0),
        (
            IFLA_BRPORT_TOPOLOGY_CHANGE_ACK,
            u8::from(port.topology_change_ack),
        ),
        (IFLA_BRPORT_CONFIG_PENDING, u8::from(port.config_pending)),
        (IFLA_BRPORT_VLAN_TUNNEL, 0),
        (IFLA_BRPORT_NEIGH_SUPPRESS, 0),
        (IFLA_BRPORT_MRP_RING_OPEN, 0),
        (IFLA_BRPORT_MRP_IN_OPEN, 0),
        (IFLA_BRPORT_LOCKED, 0),
        (IFLA_BRPORT_MAB, 0),
        (IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, 0),
        (IFLA_BRPORT_NEIGH_FORWARD_GRAT, 0),
        (IFLA_BRPORT_MULTICAST_ROUTER, multicast.router),
    ] {
        put_u8(&mut out, kind, val);
    }
    for (kind, timer) in [
        (IFLA_BRPORT_MESSAGE_AGE_TIMER, port.message_age_timer),
        (IFLA_BRPORT_FORWARD_DELAY_TIMER, port.forward_delay_timer),
        (IFLA_BRPORT_HOLD_TIMER, port.hold_timer),
    ] {
        put_attr(&mut out, kind, &stp::timer_value(timer, now).to_ne_bytes());
    }
    for (kind, val) in [
        (IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT, multicast.hosts_max),
        (IFLA_BRPORT_MCAST_EHT_HOSTS_CNT, multicast.hosts),
        (IFLA_BRPORT_MCAST_N_GROUPS, multicast.groups),
        (IFLA_BRPORT_MCAST_MAX_GROUPS, multicast.groups_max),
    ] {
        put_u32(&mut out, kind, val);
    }
    Some(out)
}

/// What messages of the bridge family tell of a port.
#[derive(Debug)]
pub(crate) struct PortInfo {
    /// The interface index of its bridge.
    pub(crate) bridge: u32,
    pub(crate) pvid: u16,
    /// `br_port_fill_attrs`.
    pub(crate) attrs: Vec<u8>,
}

/// The bridge and the port that device `uid` is.
fn port_names(uid: DevUid) -> Option<(String, String, u16)> {
    if !active() {
        return None;
    }
    BRIDGES.lock().iter().find_map(|b| {
        let port = b.ports.iter().find(|p| p.uid == uid)?;
        Some((
            String::from(b.name.as_str()),
            String::from(port.name.as_str()),
            port.pvid,
        ))
    })
}

/// `br_port_get_rtnl(dev)`, for messages about the port.
pub(crate) fn port_info(uid: DevUid) -> Option<PortInfo> {
    let (bridge, port, pvid) = port_names(uid)?;
    Some(PortInfo {
        bridge: iface::ifindex_of(&bridge)?,
        pvid,
        attrs: fill_slave_info(&bridge, &port)?,
    })
}

/// `br->default_pvid` of a bridge.
pub(crate) fn default_pvid(name: &str) -> Option<u16> {
    bridge_by_name(name).map(|b| b.vlan_default_pvid)
}

/// `br_setport` with the `IFLA_BRPORT_*` attributes `raw`.
pub(crate) fn set_port_attrs(uid: DevUid, raw: &[u8]) -> Result<(), i32> {
    let (bridge, port, _) = port_names(uid).ok_or(EINVAL)?;
    slave_changelink(&bridge, &port, raw)
}

/// `br_set_port_state` for a request that has nothing but a state.
pub(crate) fn set_port_state(uid: DevUid, state: u8) -> Result<(), i32> {
    let mut attrs = Vec::new();
    put_attr(&mut attrs, IFLA_BRPORT_STATE, &[state]);
    set_port_attrs(uid, &attrs)
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use super::super::{
        add_port, adopt_address, br_handle_frame, bridge_changelink, bridge_dellink, fdb_dump,
        forward, BRIDGE_LINK_OPS, BR_STATE_BLOCKING, BR_STATE_FORWARDING, BR_STATE_LEARNING,
        BR_STATE_LISTENING, EBUSY, IFLA_BR_FORWARD_DELAY, IFLA_BR_GC_TIMER, IFLA_BR_GROUP_ADDR,
        IFLA_BR_GROUP_FWD_MASK, IFLA_BR_HELLO_TIME, IFLA_BR_MAX_AGE, IFLA_BR_MULTI_BOOLOPT,
        IFLA_BR_ROOT_ID, IFLA_BR_ROOT_PORT, IFLA_BR_STP_STATE,
    };
    use super::*;
    use crate::netlink_route as rt;

    const BRIDGE: &str = "brportt0";
    const P0: &str = "brportt1";
    const P1: &str = "brportt2";
    const STATION: [u8; 6] = [0x02, 0, 0, 0xfe, 1, 1];
    const GROUP: [u8; 6] = [0x01, 0, 0x5e, 1, 2, 3];
    const ALL: [u8; 6] = [0xff; 6];
    const ENETDOWN: i32 = 100;
    /// A bridge with a better priority than the one tested.
    const ROOT: [u8; 8] = [0x10, 0, 0x02, 0, 0, 0xfe, 3, 1];

    static TX0: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);
    static TX1: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);

    /// The bridge-family link messages that were multicast.
    static NOTES: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

    fn note(_net_ns_id: u64, group_mask: u32, message: &[u8]) {
        if group_mask == 1 && message.get(16) == Some(&7) {
            NOTES.lock().push(message.to_vec());
        }
    }

    /// Run `f`; the bridge-family link messages it caused are in [`NOTES`].
    fn noted<R>(f: impl FnOnce() -> R) -> R {
        NOTES.lock().clear();
        let old = rt::install_event_sink(note);
        let result = f();
        match old {
            Some(old) => {
                let _ = rt::install_event_sink(old);
            }
            None => rt::clear_event_sink(),
        }
        result
    }

    fn send0(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        *TX0.lock() += 1;
        Ok(())
    }

    fn send1(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        *TX1.lock() += 1;
        Ok(())
    }

    fn clean() {
        let _ = bridge_dellink(BRIDGE);
        iface::unregister(P0);
        iface::unregister(P1);
    }

    fn create(address: Option<[u8; 6]>) -> Result<(), &'static str> {
        let req = link_ops::LinkReq {
            ifname: Some(BRIDGE),
            address,
            ..link_ops::LinkReq::default()
        };
        let made = (BRIDGE_LINK_OPS.newlink)(&req, None);
        made.map(drop).map_err(|_| "no bridge")
    }

    /// A bridge that is up, with two ports that are.
    fn setup() -> Result<(), &'static str> {
        clean();
        create(None)?;
        iface::register(P0, [0x02, 0, 0, 0xfe, 0, 1], send0);
        iface::register(P1, [0x02, 0, 0, 0xfe, 0, 2], send1);
        for name in [P0, P1] {
            iface::set_link_state(name, true);
            add_port(BRIDGE, name).map_err(|_| "not a port")?;
        }
        iface::set_link_state(BRIDGE, true);
        Ok(())
    }

    fn result(run: Result<(), &'static str>) -> TestResult {
        clean();
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    fn find(raw: &[u8], kind: u16) -> Option<Vec<u8>> {
        let mut rest = raw;
        while rest.len() >= 4 {
            let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]])).max(4);
            if u16::from_ne_bytes([rest[2], rest[3]]) & 0x3fff == kind {
                return rest.get(4..len).map(<[u8]>::to_vec);
            }
            rest = rest.get((len + 3) & !3..).unwrap_or_default();
        }
        None
    }

    /// An attribute of the port's `IFLA_INFO_SLAVE_DATA` in a link message.
    fn get(port: &str, kind: u16) -> Result<Vec<u8>, &'static str> {
        let ifindex = iface::ifindex_of(port).ok_or("the port is gone")?;
        let message = link_ops::fill_link(port, ifindex, (0, 0), false);
        let info = find(&message, link_ops::IFLA_LINKINFO).ok_or("no IFLA_LINKINFO")?;
        let data = find(&info, link_ops::IFLA_INFO_SLAVE_DATA).ok_or("no slave data")?;
        find(&data, kind).ok_or("the attribute is missing")
    }

    /// `ip link set <port> type bridge_slave ...`.
    fn set(port: &str, kind: u16, value: &[u8]) -> Result<(), i32> {
        let mut data = Vec::new();
        put_attr(&mut data, kind, value);
        link_ops::slave_changelink(port, &data)
    }

    /// `ip link set <bridge> type bridge ...`: the errno, 0 for none.
    fn set_bridge(kind: u16, value: u32) -> i32 {
        let mut data = Vec::new();
        put_attr(&mut data, kind, &value.to_ne_bytes());
        let changelink = BRIDGE_LINK_OPS.changelink;
        let result = changelink.map_or(Err(-1), |change| change(BRIDGE, Some(&data)));
        result.err().unwrap_or(0)
    }

    fn set_stp(on: u32) -> Result<(), &'static str> {
        if set_bridge(IFLA_BR_STP_STATE, on) != 0 {
            return Err("stp_state");
        }
        Ok(())
    }

    /// An attribute of the bridge.
    fn get_bridge(kind: u16) -> Result<Vec<u8>, &'static str> {
        let info = (BRIDGE_LINK_OPS.fill_info)(BRIDGE).ok_or("no link info")?;
        find(&info, kind).ok_or("the attribute is missing")
    }

    fn carrier() -> bool {
        iface::lookup(BRIDGE).is_some_and(|dev| dev.carrier)
    }

    /// `port` receives a BPDU that names [`ROOT`] as root and sender, by its
    /// port `from`: one second old, with the default times.
    fn hear(port: &str, from: u8) -> Result<(), &'static str> {
        hear_at(&stp::GROUP_ADDR, port, from)
    }

    /// [`hear`], with the address `group` as its destination.
    fn hear_at(group: &[u8; 6], port: &str, from: u8) -> Result<(), &'static str> {
        let mut bpdu = [0u8; 60];
        bpdu[..6].copy_from_slice(group);
        bpdu[6..12].copy_from_slice(&ROOT[2..]);
        bpdu[13] = 38;
        bpdu[14..17].copy_from_slice(&[0x42, 0x42, 0x03]);
        bpdu[22..30].copy_from_slice(&ROOT);
        bpdu[34..42].copy_from_slice(&ROOT);
        bpdu[42..44].copy_from_slice(&[0x80, from]);
        bpdu[44..52].copy_from_slice(&[1, 0, 20, 0, 2, 0, 15, 0]);
        receive(port, &mut bpdu)
    }

    /// A bridge-family request for a device, answered with its errno, and the
    /// notifications of the bridge family it caused.
    fn request(msg_type: u16, ifindex: u32, attrs: &[u8]) -> Result<i32, &'static str> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&((32 + attrs.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        // NLM_F_REQUEST | NLM_F_ACK.
        msg.extend_from_slice(&5u16.to_ne_bytes());
        msg.extend_from_slice(&[0; 8]);
        msg.extend_from_slice(&[7, 0, 0, 0]);
        msg.extend_from_slice(&ifindex.to_ne_bytes());
        msg.extend_from_slice(&[0; 8]);
        msg.extend_from_slice(attrs);
        let options = rt::ReplyOptions {
            net_admin: true,
            ..rt::ReplyOptions::default()
        };
        let replies = noted(|| rt::build_replies_with_options(&msg, None, options));
        let replies = replies.map_err(|_| "no reply")?;
        let errno = replies
            .first()
            .and_then(|r| r.get(16..20))
            .ok_or("no ack")?;
        let errno: [u8; 4] = errno.try_into().map_err(|_| "no ack")?;
        Ok(-i32::from_ne_bytes(errno))
    }

    /// How often each port sent a frame to `dst` that came in on the first.
    fn sent(dst: [u8; 6]) -> Result<(usize, usize), &'static str> {
        let bridge = bridge_by_name(BRIDGE).ok_or("no bridge")?;
        let ingress = iface::uid_of(P0).ok_or("the port is gone")?;
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&dst);
        frame[12..14].copy_from_slice(&[0x88, 0xb5]);
        *TX0.lock() = 0;
        *TX1.lock() = 0;
        let _ = forward(&bridge, &frame, ingress, crate::TxMeta::plain(), None);
        let first = *TX0.lock();
        Ok((first, *TX1.lock()))
    }

    /// Receive `frame` on `port`.
    fn receive(port: &str, frame: &mut [u8]) -> Result<(), &'static str> {
        let port = iface::lookup(port).ok_or("the port is gone")?;
        let _ = br_handle_frame(&port, frame, &crate::RxMeta::default(), None);
        Ok(())
    }

    /// The reserved group addresses of 802.1D stay on the link, and the port's
    /// own stack has them, but for BPDUs without STP and the ones that
    /// `group_fwd_mask` names.
    fn smoke_bridge_link_local_frames() -> TestResult {
        use iface::RxHandlerResult::{Consumed, Pass};
        result((|| {
            setup()?;
            // What became of a frame to the address, and whether the other port
            // sent it.
            let get = |address: u8| -> Result<_, &'static str> {
                let port = iface::lookup(P0).ok_or("the port is gone")?;
                let mut frame = [0u8; 60];
                frame[..6].copy_from_slice(&[0x01, 0x80, 0xc2, 0, 0, address]);
                frame[6..12].copy_from_slice(&STATION);
                frame[12..14].copy_from_slice(&[0x88, 0xb5]);
                *TX1.lock() = 0;
                let result = br_handle_frame(&port, &mut frame, &crate::RxMeta::default(), None);
                Ok((result, *TX1.lock()))
            };
            for (address, want) in [
                (0x00, (Consumed, 1)),
                (0x01, (Consumed, 0)),
                (0x02, (Pass(None), 0)),
                (0x0e, (Pass(None), 0)),
                (0x10, (Consumed, 1)),
            ] {
                if get(address)? != want {
                    return Err("a reserved address is not treated as in Linux");
                }
            }
            if set_group_fwd_mask(0x4) != EINVAL || set_group_fwd_mask(0x4000) != 0 {
                return Err("wrong limits of group_fwd_mask");
            }
            set_stp(1)?;
            if get(0x0e)? != (Consumed, 1) || get(0x00)? != (Pass(None), 0) {
                return Err("group_fwd_mask or STP does nothing");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_link_local_frames);

    fn set_group_fwd_mask(mask: u16) -> i32 {
        let mut data = Vec::new();
        put_attr(&mut data, IFLA_BR_GROUP_FWD_MASK, &mask.to_ne_bytes());
        let changelink = BRIDGE_LINK_OPS.changelink;
        let result = changelink.map_or(Err(-1), |change| change(BRIDGE, Some(&data)));
        result.err().unwrap_or(0)
    }

    /// `group_addr_store`, `br_stp_rcv`: the address of BPDUs can be another link-local one,
    /// in sysfs and by netlink.
    fn a_bridge_has_another_group_address() -> TestResult {
        use crate::bridge::{bridge_sysfs_show as show, bridge_sysfs_store as store};
        const OTHER: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x0d];
        result((|| {
            setup()?;
            set_stp(1)?;
            for refused in [
                &b"01:80:c2:00:00:02"[..],
                b"01:80:c2:00:00:10",
                b"01:80:c2:00:00:0",
                b"01-80-c2-00-00-0d",
            ] {
                if store(BRIDGE, "group_addr", refused) != Err(EINVAL) {
                    return Err("an address that BPDUs cannot have is taken");
                }
            }
            if store(BRIDGE, "group_addr", b"01:80:c2:00:00:0d\n") != Ok(())
                || show(BRIDGE, "group_addr").as_deref() != Some("01:80:c2:00:00:0d\n")
                || get_bridge(IFLA_BR_GROUP_ADDR)? != OTHER
            {
                return Err("group_addr is not set");
            }
            hear(P0, 5)?;
            let own = get_bridge(IFLA_BR_ROOT_ID)?;
            hear_at(&OTHER, P0, 5)?;
            if own == ROOT || get_bridge(IFLA_BR_ROOT_ID)? != ROOT {
                return Err("BPDUs do not go by group_addr");
            }
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_BR_GROUP_ADDR, &stp::GROUP_ADDR);
            bridge_changelink(BRIDGE, Some(&data)).map_err(|_| "IFLA_BR_GROUP_ADDR")?;
            if get_bridge(IFLA_BR_GROUP_ADDR)? != stp::GROUP_ADDR {
                return Err("IFLA_BR_GROUP_ADDR does nothing");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", a_bridge_has_another_group_address);

    /// `br_boolopt_multi_toggle`, `__br_handle_local_finish`: with `no_linklocal_learn` the
    /// senders of link-local frames are not learned. Options that no bridge has are refused.
    fn link_local_senders_are_not_learned() -> TestResult {
        use crate::bridge::{bridge_sysfs_show as show, bridge_sysfs_store as store};
        result((|| {
            setup()?;
            let is_learned = |station: u8| -> Result<bool, &'static str> {
                let mut frame = [0u8; 60];
                frame[..6].copy_from_slice(&[0x01, 0x80, 0xc2, 0, 0, 0x0e]);
                frame[6..12].copy_from_slice(&[0x02, 0, 0, 0xfe, 4, station]);
                receive(P0, &mut frame)?;
                let table = fdb_dump(BRIDGE);
                Ok(table.iter().any(|(mac, ..)| mac[..] == frame[6..12]))
            };
            let by_default = is_learned(1)?;
            if store(BRIDGE, "no_linklocal_learn", b"1\n") != Ok(()) || is_learned(2)? {
                return Err("no_linklocal_learn does nothing");
            }
            // The value of the first option, and which options there are.
            let shown = show(BRIDGE, "no_linklocal_learn");
            if shown.as_deref() != Some("1\n")
                || get_bridge(IFLA_BR_MULTI_BOOLOPT)?[..4] != 1u32.to_ne_bytes()
                || get_bridge(IFLA_BR_MULTI_BOOLOPT)?[4..] != 0x1fu32.to_ne_bytes()
            {
                return Err("no_linklocal_learn is not told of");
            }
            let set = |values: u32, mask: u32| {
                let mut options = Vec::from(values.to_ne_bytes());
                options.extend_from_slice(&mask.to_ne_bytes());
                let mut data = Vec::new();
                put_attr(&mut data, IFLA_BR_MULTI_BOOLOPT, &options);
                bridge_changelink(BRIDGE, Some(&data))
            };
            if set(0, 1 << 5) != Err(EINVAL) || set(2, 2) != Err(EOPNOTSUPP) || set(0, 3) != Ok(())
            {
                return Err("wrong options are taken, or right ones are not");
            }
            if !by_default || !is_learned(3)? {
                return Err("the sender of a link-local frame is not learned");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", link_local_senders_are_not_learned);

    /// `br_fdb_fillbuf`, `gc_timer_show`: the forwarding table in whole entries of 16 bytes,
    /// first the addresses of the ports, and the time until the next look at old ones.
    fn a_bridge_shows_its_forwarding_table() -> TestResult {
        use crate::bridge::{bridge_sysfs_forward as forward, bridge_sysfs_show as show};
        result((|| {
            setup()?;
            if !learns(9)? {
                return Err("the port does not learn");
            }
            let mut table = [0xffu8; 72];
            if forward(BRIDGE, 0, &mut table) != Ok(48) {
                return Err("the table has not the two ports and the station");
            }
            let entry = |n: usize| (&table[n * 16..][..8], &table[n * 16 + 12..][..4]);
            for (n, start) in [
                [0x02, 0, 0, 0xfe, 0, 1, 1, 1],
                [0x02, 0, 0, 0xfe, 0, 2, 2, 1],
                [0x02, 0, 0, 0xfe, 2, 9, 1, 0],
            ]
            .iter()
            .enumerate()
            {
                if entry(n) != (&start[..], &[0; 4][..]) {
                    return Err("an entry has not the layout of struct __fdb_entry");
                }
            }
            let mut rest = [0; 40];
            if forward(BRIDGE, 32, &mut rest) != Ok(16)
                || rest[..8] != table[32..40]
                || forward(BRIDGE, 48, &mut rest) != Ok(0)
                || forward(BRIDGE, 8, &mut rest) != Err(EINVAL)
            {
                return Err("the table is not read on in whole entries");
            }
            // At most the ageing time, 300 seconds, in USER_HZ.
            let timer = show(BRIDGE, "gc_timer");
            let left = timer.and_then(|text| text.trim_end().parse::<u64>().ok());
            if left.is_none_or(|left| left > 30_000) || get_bridge(IFLA_BR_GC_TIMER)?.len() != 8 {
                return Err("gc_timer does not say when addresses leave");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", a_bridge_shows_its_forwarding_table);

    /// `fdb_notify`: listeners hear of a station that the bridge learns, that moves to another
    /// port, and that is gone, as it was not seen for long or by a flush.
    fn changes_of_the_forwarding_table_are_told() -> TestResult {
        use crate::ipv6_conf_tests::{attr, told};
        /// `RTNLGRP_NEIGH`.
        const GROUP: u32 = 1 << 2;
        const SOURCE: [u8; 6] = [0x02, 0, 0, 0xfe, 2, 11];
        result((|| {
            setup()?;
            let number = |name: &str| iface::ifindex_of(name).ok_or("a device is gone");
            let (first, second) = (number(P0)?, number(P1)?);
            let master = number(BRIDGE)?.to_ne_bytes();
            // The type, the state and the port of each message about the station.
            let hear = |happens: &dyn Fn()| -> Vec<(u8, u8, u32)> {
                let messages = told(0, GROUP, happens);
                let of_it = messages.iter().filter(|m| {
                    attr(m, 12, 2) == Some(&SOURCE[..]) && attr(m, 12, 9) == Some(&master[..])
                });
                of_it
                    .map(|m| {
                        let port = u32::from_ne_bytes([m[20], m[21], m[22], m[23]]);
                        (m[4], m[24], port)
                    })
                    .collect()
            };
            let comes = |port: &str| {
                let mut frame = [0u8; 60];
                frame[..6].copy_from_slice(&STATION);
                frame[6..12].copy_from_slice(&SOURCE);
                frame[12..14].copy_from_slice(&[0x88, 0xb5]);
                let _ = receive(port, &mut frame);
            };
            // Seen again on the same port, it is no news.
            if hear(&|| comes(P0)) != [(28, 2, first)] || !hear(&|| comes(P0)).is_empty() {
                return Err("listeners do not hear once of a station that is learned");
            }
            if hear(&|| comes(P1)) != [(28, 2, second)] {
                return Err("listeners do not hear of a station that has moved");
            }
            let later = narf_scheduler::narf_time::monotonic_ns() + 1_000_000_000_000;
            let looks = || {
                let _ = crate::bridge::gc_pass(later);
            };
            if hear(&looks) != [(29, 4, second)] {
                return Err("listeners do not hear of a station that was not seen for long");
            }
            comes(P0);
            let flushes = || {
                let _ = crate::bridge::bridge_sysfs_store(BRIDGE, "flush", b"1\n");
            };
            if hear(&flushes) != [(29, 2, first)] {
                return Err("listeners do not hear of a flush");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", changes_of_the_forwarding_table_are_told);

    /// Whether the bridge learns a station the first port hears.
    fn learns(station: u8) -> Result<bool, &'static str> {
        let source = [0x02, 0, 0, 0xfe, 2, station];
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&STATION);
        frame[6..12].copy_from_slice(&source);
        frame[12..14].copy_from_slice(&[0x88, 0xb5]);
        receive(P0, &mut frame)?;
        Ok(fdb_dump(BRIDGE).iter().any(|(mac, ..)| *mac == source))
    }

    /// Each option of a port is reported, and does what it says.
    fn smoke_bridge_port_options() -> TestResult {
        result((|| {
            setup()?;
            for (kind, default) in [
                (IFLA_BRPORT_STATE, BR_STATE_FORWARDING),
                (IFLA_BRPORT_MODE, 0),
                (IFLA_BRPORT_GUARD, 0),
                (IFLA_BRPORT_LEARNING, 1),
                (IFLA_BRPORT_UNICAST_FLOOD, 1),
                (IFLA_BRPORT_MCAST_FLOOD, 1),
                (IFLA_BRPORT_BCAST_FLOOD, 1),
                (IFLA_BRPORT_ISOLATED, 0),
            ] {
                if get(P0, kind)? != [default] {
                    return Err("a new port has other defaults");
                }
            }
            // `br_make_port_id`: priority 32, ports numbered from 1.
            if get(P0, IFLA_BRPORT_ID)? != 0x8001u16.to_ne_bytes()
                || get(P1, IFLA_BRPORT_NO)? != 2u16.to_ne_bytes()
                || get(P1, IFLA_BRPORT_PRIORITY)? != 32u16.to_ne_bytes()
                || get(P1, IFLA_BRPORT_COST)? != 100u32.to_ne_bytes()
            {
                return Err("wrong port numbers");
            }
            let option = |port, kind, on: u8| set(port, kind, &[on]).map_err(|_| "refused");
            if sent(STATION)? != (0, 1) {
                return Err("a frame went back to its port");
            }
            option(P0, IFLA_BRPORT_MODE, 1)?;
            if get(P0, IFLA_BRPORT_MODE)? != [1] || sent(STATION)? != (1, 1) {
                return Err("hairpin on does nothing");
            }
            option(P0, IFLA_BRPORT_MODE, 0)?;
            for (kind, dst) in [
                (IFLA_BRPORT_UNICAST_FLOOD, STATION),
                (IFLA_BRPORT_MCAST_FLOOD, GROUP),
                (IFLA_BRPORT_BCAST_FLOOD, ALL),
            ] {
                option(P1, kind, 0)?;
                let off = sent(dst)?;
                option(P1, kind, 1)?;
                if off != (0, 0) || sent(dst)? != (0, 1) {
                    return Err("a flood option does nothing");
                }
            }
            option(P0, IFLA_BRPORT_ISOLATED, 1)?;
            option(P1, IFLA_BRPORT_ISOLATED, 1)?;
            if sent(ALL)? != (0, 0) {
                return Err("isolated ports reach each other");
            }
            option(P0, IFLA_BRPORT_ISOLATED, 0)?;
            if !learns(1)? {
                return Err("a port does not learn");
            }
            option(P0, IFLA_BRPORT_LEARNING, 0)?;
            if learns(2)? {
                return Err("a port learns with learning off");
            }
            option(P0, IFLA_BRPORT_LEARNING, 1)?;
            set(P0, IFLA_BRPORT_FLUSH, &[]).map_err(|_| "flush")?;
            if !fdb_dump(BRIDGE).is_empty() {
                return Err("a flush left learned addresses");
            }
            // Learning, not forwarding; then neither.
            option(P0, IFLA_BRPORT_STATE, BR_STATE_LEARNING)?;
            *TX1.lock() = 0;
            if !learns(3)? || *TX1.lock() != 0 {
                return Err("wrong learning state");
            }
            option(P0, IFLA_BRPORT_STATE, BR_STATE_DISABLED)?;
            if learns(4)? || get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_DISABLED] {
                return Err("wrong disabled state");
            }
            // Until its link comes back.
            for name in [P0, P1] {
                if !carrier() || !iface::set_link_state(name, false) {
                    return Err("no carrier with one port up");
                }
            }
            if carrier() {
                return Err("carrier without a port");
            }
            iface::set_link_state(P0, true);
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_FORWARDING] || !carrier() {
                return Err("a port whose link came back does not forward");
            }
            iface::set_link_state(P1, true);
            // Without STP nothing keeps a port blocking.
            option(P0, IFLA_BRPORT_STATE, BR_STATE_BLOCKING)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_FORWARDING] {
                return Err("a port blocks without STP");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_options);

    /// What `br_setport` and the policy refuse, and with which errno.
    fn smoke_bridge_port_option_errnos() -> TestResult {
        result((|| {
            setup()?;
            let cases: &[(u16, &[u8], i32)] = &[
                (IFLA_BRPORT_STATE, &[5], EINVAL),
                (IFLA_BRPORT_PRIORITY, &64u16.to_ne_bytes(), ERANGE),
                (IFLA_BRPORT_COST, &0u32.to_ne_bytes(), ERANGE),
                (IFLA_BRPORT_COST, &65536u32.to_ne_bytes(), ERANGE),
                (IFLA_BRPORT_COST, &[1], ERANGE),
                (IFLA_BRPORT_MODE, &[], ERANGE),
                (IFLA_BRPORT_MCAST_N_GROUPS, &[0; 4], EINVAL),
                (IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, &[2], ERANGE),
                (IFLA_BRPORT_LOCKED, &[1], EOPNOTSUPP),
            ];
            for (kind, value, errno) in cases {
                if set(P0, *kind, value) != Err(*errno) {
                    return Err("a wrong value has another errno");
                }
            }
            if set(P0, IFLA_BRPORT_LOCKED, &[0]).is_err() {
                return Err("an option's default was refused");
            }
            if set(BRIDGE, IFLA_BRPORT_MODE, &[1]) != Err(EOPNOTSUPP) {
                return Err("a device that is no port took a port option");
            }
            if !iface::set_link_state(P0, false) {
                return Err("could not close a port");
            }
            if set(P0, IFLA_BRPORT_STATE, &[BR_STATE_FORWARDING]) != Err(ENETDOWN) {
                return Err("the state of a closed port was set");
            }
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_DISABLED] {
                return Err("a closed port is not disabled");
            }
            set_stp(1)?;
            if set(P1, IFLA_BRPORT_STATE, &[BR_STATE_FORWARDING]) != Err(EBUSY) {
                return Err("the state was set over STP");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_option_errnos);

    /// `bridge link set`, `bridge link show` and `bridge vlan`.
    fn smoke_bridge_link_requests() -> TestResult {
        const IFLA_AF_SPEC: u16 = 26;
        const PROTINFO: u16 = rt::IFLA_PROTINFO | (1 << 15);
        fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            put_attr(&mut out, kind, payload);
            out
        }
        result((|| {
            setup()?;
            let port = iface::ifindex_of(P0).ok_or("the port is gone")?;
            let bridge = iface::ifindex_of(BRIDGE).ok_or("no bridge")?;
            let set = |attrs: &[u8]| request(rt::RTM_SETLINK, port, attrs);
            // `bridge link set dev <port> hairpin on cost 7`.
            let mut options = attr(IFLA_BRPORT_MODE, &[1]);
            options.extend(attr(IFLA_BRPORT_COST, &7u32.to_ne_bytes()));
            if set(&attr(PROTINFO, &options))? != 0 {
                return Err("bridge link set failed");
            }
            let shows = |message: &[u8]| {
                let attrs = message.get(32..).unwrap_or_default();
                let info = find(attrs, rt::IFLA_PROTINFO).unwrap_or_default();
                find(attrs, rt::IFLA_MASTER).as_deref() == Some(&bridge.to_ne_bytes()[..])
                    && find(&info, IFLA_BRPORT_MODE).as_deref() == Some(&[1][..])
                    && find(&info, IFLA_BRPORT_COST).as_deref() == Some(&7u32.to_ne_bytes()[..])
            };
            if !NOTES.lock().last().is_some_and(|message| shows(message)) {
                return Err("the change was not told");
            }
            // `bridge link show`: a dump of the bridge family.
            let mut dump = alloc::vec![0u8; 32];
            dump[0] = 32;
            dump[4..6].copy_from_slice(&rt::RTM_GETLINK.to_ne_bytes());
            dump[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
            dump[16] = 7;
            let links = rt::build_replies(&dump).map_err(|()| "no dump")?;
            let of = |link: &&Vec<u8>| link.get(20..24) == Some(&port.to_ne_bytes()[..]);
            let shown: Vec<_> = links.iter().filter(of).collect();
            if shown.len() != 1 || !shows(shown[0]) {
                return Err("bridge link show does not show the port");
            }
            // The refusals of `br_setport` come through, without a change told.
            if set(&attr(PROTINFO, &attr(IFLA_BRPORT_COST, &[0; 4])))? != ERANGE
                || !NOTES.lock().is_empty()
            {
                return Err("a wrong cost was taken");
            }
            // The state alone, as an old RSTP daemon sends it.
            if set(&attr(rt::IFLA_PROTINFO, &[BR_STATE_LEARNING]))? != 0
                || get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_LEARNING]
            {
                return Err("the state alone was not set");
            }
            // `bridge link set ... self`: the port has no switch of its own.
            let own = attr(0, &2u16.to_ne_bytes());
            if set(&attr(IFLA_AF_SPEC, &own))? != EOPNOTSUPP {
                return Err("a NIC without a switch took a switch's options");
            }
            // `bridge vlan add` and `bridge vlan del`.
            let vlan = attr(IFLA_AF_SPEC, &attr(2, &[0, 0, 5, 0]));
            for msg_type in [rt::RTM_SETLINK, rt::RTM_DELLINK] {
                if request(msg_type, port, &vlan)? != EOPNOTSUPP {
                    return Err("a VLAN of a port was changed");
                }
            }
            if request(rt::RTM_DELLINK, bridge, &[])? != EOPNOTSUPP {
                return Err("a request for a port deleted a bridge");
            }
            if set(&[])? != 0 || request(rt::RTM_SETLINK, 0x7fff_fff0, &[])? != ENODEV {
                return Err("wrong result without attributes or for no device");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_link_requests);

    /// `ip link set <bridge> type bridge stp_state 1` with frames that ports
    /// receive: the root port, `guard`, the carrier, a link that goes, and the
    /// end of STP.
    fn smoke_bridge_port_stp() -> TestResult {
        result((|| {
            setup()?;
            set_stp(1)?;
            hear(P1, 5)?;
            if get_bridge(IFLA_BR_ROOT_PORT)? != 2u16.to_ne_bytes()
                || get_bridge(IFLA_BR_ROOT_ID)? != ROOT
            {
                return Err("the root port is not port 2");
            }
            if get(P1, IFLA_BRPORT_ROOT_ID)? != ROOT
                || get(P1, IFLA_BRPORT_BRIDGE_ID)? != ROOT
                || get(P1, IFLA_BRPORT_DESIGNATED_PORT)? != 0x8005u16.to_ne_bytes()
            {
                return Err("the root port does not name its designated bridge");
            }
            // The other port hears the root too: a loop.
            hear(P0, 6)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_BLOCKING] || !carrier() {
                return Err("the second way to the root bridge is not blocked");
            }
            // The root port loses its link: the other one takes over, and until
            // it forwards the bridge has no carrier.
            noted(|| iface::set_link_state(P1, false));
            let p0 = iface::ifindex_of(P0).ok_or("the port is gone")?;
            let told = NOTES.lock().iter().any(|message| {
                let info = find(message.get(32..).unwrap_or_default(), rt::IFLA_PROTINFO);
                let state = info.and_then(|info| find(&info, IFLA_BRPORT_STATE));
                message.get(20..24) == Some(&p0.to_ne_bytes()[..])
                    && state.as_deref() == Some(&[BR_STATE_LISTENING][..])
            });
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_LISTENING] || carrier() || !told {
                return Err("the blocked port did not take over");
            }
            if get_bridge(IFLA_BR_ROOT_PORT)? != 1u16.to_ne_bytes() {
                return Err("the root port is not port 1");
            }
            stp::__run_for_test(15_000);
            hear(P0, 6)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_LEARNING] || carrier() {
                return Err("the port does not learn after the forward delay");
            }
            stp::__run_for_test(15_000);
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_FORWARDING] || !carrier() {
                return Err("the port does not forward after twice the forward delay");
            }
            // A guarded port that hears a BPDU is off, with what it learned,
            // and with it the carrier.
            if !learns(7)? {
                return Err("the port does not learn");
            }
            set(P0, IFLA_BRPORT_GUARD, &[1]).map_err(|_| "guard")?;
            hear(P0, 6)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_DISABLED] || carrier() {
                return Err("a guarded port took a BPDU");
            }
            if !fdb_dump(BRIDGE).is_empty() {
                return Err("a disabled port kept its addresses");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_stp);

    /// A port with `root_block on` does not become the root port, and forwards
    /// again once nobody claims a better root there. STP that is switched off
    /// leaves the ports as they are until their BPDUs are too old, as in Linux
    /// (`br_stp_stop`), and then every port forwards.
    fn smoke_bridge_port_root_block_and_stp_stop() -> TestResult {
        result((|| {
            setup()?;
            set_stp(1)?;
            set(P0, IFLA_BRPORT_PROTECT, &[1]).map_err(|_| "root_block")?;
            hear(P0, 5)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_LISTENING]
                || get_bridge(IFLA_BR_ROOT_PORT)? != 0u16.to_ne_bytes()
            {
                return Err("a port with root_block became the root port");
            }
            stp::__run_for_test(14_000);
            hear(P0, 5)?;
            stp::__run_for_test(14_000);
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_LISTENING] {
                return Err("another BPDU does not start the delay anew");
            }
            stp::__run_for_test(17_000);
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_FORWARDING] {
                return Err("a port with root_block never comes back");
            }
            set(P0, IFLA_BRPORT_PROTECT, &[0]).map_err(|_| "root_block off")?;
            hear(P0, 5)?;
            hear(P1, 6)?;
            set_stp(0)?;
            if get(P1, IFLA_BRPORT_STATE)? != [BR_STATE_BLOCKING]
                || get(P1, IFLA_BRPORT_BRIDGE_ID)? != ROOT
            {
                return Err("the end of STP changed a port at once");
            }
            // The BPDUs were a second old, and count for 20.
            stp::__run_for_test(19_100);
            for port in [P0, P1] {
                if get(port, IFLA_BRPORT_STATE)? != [BR_STATE_FORWARDING]
                    || get(port, IFLA_BRPORT_BRIDGE_ID)? == ROOT
                {
                    return Err("a port remembers its BPDU without STP");
                }
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_root_block_and_stp_stop);

    /// `br_set_forward_delay` and the like: the limits of 802.1D, and the
    /// forward delay that the start of STP puts within them.
    fn smoke_bridge_stp_times() -> TestResult {
        result((|| {
            setup()?;
            for (kind, value, errno) in [
                (IFLA_BR_HELLO_TIME, 99, ERANGE),
                (IFLA_BR_HELLO_TIME, 1001, ERANGE),
                (IFLA_BR_HELLO_TIME, 300, 0),
                (IFLA_BR_MAX_AGE, 599, ERANGE),
                (IFLA_BR_MAX_AGE, 4001, ERANGE),
                (IFLA_BR_MAX_AGE, 600, 0),
                (IFLA_BR_FORWARD_DELAY, 0, 0),
                (IFLA_BR_STP_STATE, 1, 0),
                (IFLA_BR_FORWARD_DELAY, 199, ERANGE),
                (IFLA_BR_FORWARD_DELAY, 3001, ERANGE),
            ] {
                if set_bridge(kind, value) != errno {
                    return Err("a time has other limits than in Linux");
                }
            }
            for (kind, value) in [
                (IFLA_BR_HELLO_TIME, 300u32),
                (IFLA_BR_MAX_AGE, 600),
                (IFLA_BR_FORWARD_DELAY, 200),
            ] {
                if get_bridge(kind)? != value.to_ne_bytes() {
                    return Err("a time is not reported as it was set");
                }
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_stp_times);

    /// `brport/` in sysfs.
    fn smoke_bridge_port_sysfs() -> TestResult {
        use crate::bridge::{brport_sysfs_show as show, brport_sysfs_store as store};
        result((|| {
            setup()?;
            for (file, want) in [
                ("path_cost", "100\n"),
                ("priority", "32\n"),
                ("port_id", "0x8001\n"),
                ("port_no", "0x1\n"),
                ("designated_bridge", "8000.020000fe0001\n"),
                ("designated_port", "32769\n"),
                ("state", "3\n"),
                ("hold_timer", "0\n"),
                ("learning", "1\n"),
                ("hairpin_mode", "0\n"),
            ] {
                if show(P0, file).as_deref() != Some(want) {
                    return Err("a file of brport has another value");
                }
            }
            for (file, value, result) in [
                ("hairpin_mode", "7\n", Ok(())),
                ("path_cost", "0x10\n", Ok(())),
                ("priority", "010", Ok(())),
                ("path_cost", "65536", Err(ERANGE)),
                ("path_cost", "0x100000001", Err(ERANGE)),
                ("priority", "64", Err(ERANGE)),
                ("learning", "on", Err(EINVAL)),
                ("state", "1", Err(EINVAL)),
            ] {
                if store(P0, file, value.as_bytes()) != result {
                    return Err("a store has another result");
                }
            }
            if get(P0, IFLA_BRPORT_MODE)? != [1]
                || get(P0, IFLA_BRPORT_COST)? != 16u32.to_ne_bytes()
                || show(P0, "priority").as_deref() != Some("8\n")
            {
                return Err("a store does not set the option");
            }
            if !learns(1)? || store(P0, "flush", b"1").is_err() || !fdb_dump(BRIDGE).is_empty() {
                return Err("flush left learned addresses");
            }
            if show(P0, "flush").is_some() || show(BRIDGE, "state").is_some() {
                return Err("a file reads that must not");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_sysfs);

    /// `del_nbp` for a device that goes away (NETDEV_UNREGISTER): the port is
    /// disabled and then gone, and the bridge family is told both.
    fn smoke_bridge_port_device_goes_away() -> TestResult {
        result((|| {
            setup()?;
            let port = iface::lookup(P0).ok_or("the port is gone")?;
            let bridge = iface::ifindex_of(BRIDGE).ok_or("no bridge")?;
            noted(|| iface::unregister(P0));
            let told: Vec<_> = NOTES
                .lock()
                .iter()
                .filter(|message| message.get(20..24) == Some(&port.ifindex.to_ne_bytes()[..]))
                .map(|message| {
                    let attrs = message.get(32..).unwrap_or_default();
                    let info = find(attrs, rt::IFLA_PROTINFO);
                    (
                        message.get(4..6).map(<[u8]>::to_vec),
                        info.and_then(|info| find(&info, IFLA_BRPORT_STATE)),
                        find(attrs, rt::IFLA_MASTER),
                    )
                })
                .collect();
            let kind = |kind: u16| Some(kind.to_ne_bytes().to_vec());
            let master = Some(bridge.to_ne_bytes().to_vec());
            let want = [
                (
                    kind(rt::RTM_NEWLINK),
                    Some(alloc::vec![super::super::BR_STATE_DISABLED]),
                    master.clone(),
                ),
                (kind(rt::RTM_DELLINK), None, master),
            ];
            if told != want {
                return Err("want the port disabled, then deleted");
            }
            if iface::lookup(P0).is_some()
                || port_names(port.uid).is_some()
                || crate::netdev_adj::netdev_master_upper_dev_get(port.uid).is_some()
            {
                return Err("something of the port stayed");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_device_goes_away);

    /// The same while another task holds rtnl and nothing makes it let go: the
    /// port goes without waiting for ever, and its link with it.
    fn smoke_bridge_port_goes_away_without_rtnl() -> TestResult {
        result((|| {
            setup()?;
            let port = iface::uid_of(P0).ok_or("the port is gone")?;
            let bridge = iface::uid_of(BRIDGE).ok_or("no bridge")?;
            let other = crate::rtnl::__lock_as_other_for_test().ok_or("rtnl is taken")?;
            iface::unregister(P0);
            drop(other);
            if iface::lookup(P0).is_some()
                || port_names(port).is_some()
                || crate::netdev_adj::netdev_lower_devs(bridge).contains(&port)
            {
                return Err("something of the port stayed");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_goes_away_without_rtnl);

    /// A driver that refuses any receive mode, as `ndo_set_rx_mode` cannot.
    #[derive(Debug)]
    struct Refuses;
    impl iface::DeviceControl for Refuses {
        fn configure(&self, _: &iface::DeviceConfig) -> Result<(), i32> {
            Err(EINVAL)
        }
    }

    /// `dev_set_promiscuity` counts whatever the driver does with it: a former
    /// port holds no reference on its receive mode.
    fn smoke_bridge_port_receive_mode_refused() -> TestResult {
        result((|| {
            setup()?;
            let port = iface::ifindex_of(P0).ok_or("the port is gone")?;
            iface::set_device_control(P0, narf_lib::tcb_arena::TcbArc::new(Refuses));
            crate::bridge::remove_port(BRIDGE, P0).map_err(|_| "remove a port")?;
            if iface::dev_promisc_counts(0, port) != Some((0, 0)) {
                return Err("a former port still counts as promiscuous");
            }
            add_port(BRIDGE, P0).map_err(|_| "a driver kept a device from joining")?;
            if iface::dev_promisc_counts(0, port) != Some((1, 1)) {
                return Err("the references of a port were not counted");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_receive_mode_refused);

    /// `br_add_if` and `del_nbp`: a port hears everything while it is one, and
    /// a bridge or a device without an Ethernet address is none.
    fn smoke_bridge_port_receive_mode() -> TestResult {
        result((|| {
            setup()?;
            let port = iface::ifindex_of(P0).ok_or("the port is gone")?;
            if iface::dev_promisc_counts(0, port) != Some((1, 1)) {
                return Err("a port does not hear every frame");
            }
            crate::bridge::remove_port(BRIDGE, P0).map_err(|_| "remove a port")?;
            if iface::dev_promisc_counts(0, port) != Some((0, 0)) {
                return Err("a former port still hears every frame");
            }
            if add_port(BRIDGE, BRIDGE) != Err(40) {
                return Err("want ELOOP for a bridge as a port");
            }
            iface::unregister(P0);
            iface::register(P0, [0; 6], send0);
            if add_port(BRIDGE, P0) != Err(EINVAL) {
                return Err("want EINVAL for a device without an address");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_receive_mode);

    /// `br_stp_recalculate_bridge_id`: the bridge has the lowest address of its
    /// ports, until it is given one.
    fn smoke_bridge_address_follows_ports() -> TestResult {
        result((|| {
            setup()?;
            let mac = |name| iface::lookup(name).map(|dev| dev.mac);
            let id = || get_bridge(super::super::IFLA_BR_BRIDGE_ID);
            if mac(BRIDGE) != mac(P0) || id()?[2..] != mac(P0).unwrap_or_default() {
                return Err("the bridge does not have the lowest address");
            }
            iface::try_set_mac(P0, [0x02, 0, 0, 0xfe, 0, 9]).map_err(|_| "set a port's address")?;
            if mac(BRIDGE) != mac(P1) {
                return Err("the bridge does not follow a port's new address");
            }
            iface::try_set_mac(BRIDGE, STATION).map_err(|_| "set the bridge's address")?;
            crate::bridge::remove_port(BRIDGE, P1).map_err(|_| "remove a port")?;
            if mac(BRIDGE) != Some(STATION) || id()?[2..] != STATION {
                return Err("an address that was set does not stay");
            }
            // It is set while a port joins, whose address the identifier has
            // already.
            let other = [0x02, 0, 0, 0xfe, 0, 7];
            stp::with(|b| b.name == BRIDGE, |stp| stp.change_bridge_id(other));
            adopt_address(BRIDGE, other);
            if mac(BRIDGE) != Some(STATION) || id()?[2..] != STATION {
                return Err("a port that joins takes the place of an address that was set");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_address_follows_ports);

    /// How often the bridge's address changed.
    static ADDRESSES: IrqSafeSpinLock<Vec<[u8; 6]>> = IrqSafeSpinLock::new(Vec::new());

    fn note_address(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
        if event == nn::NETDEV_CHANGEADDR && info.dev.name == BRIDGE {
            ADDRESSES.lock().push(info.dev.mac);
        }
        nn::NOTIFY_DONE
    }

    static ADDRESS_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: note_address,
        priority: 0,
    };

    /// `br_dev_setup`: the identifier of a bridge has no address before the
    /// first port joins, unless one was given (`br_dev_newlink`).
    /// `br_dev_delete`: a bridge that goes does not change its address.
    fn smoke_bridge_id_of_a_new_bridge() -> TestResult {
        result((|| {
            clean();
            let id = || get_bridge(super::super::IFLA_BR_BRIDGE_ID);
            create(None)?;
            if id()? != [0x80, 0, 0, 0, 0, 0, 0, 0] || get_bridge(IFLA_BR_ROOT_ID)? != id()? {
                return Err("a bridge without ports has an address in its identifier");
            }
            if iface::lookup(BRIDGE).is_none_or(|dev| dev.mac == [0; 6]) {
                return Err("the device has no address");
            }
            let _ = bridge_dellink(BRIDGE);
            create(Some(STATION))?;
            if id()?[2..] != STATION {
                return Err("the identifier does not have the address that was given");
            }
            setup()?;
            ADDRESSES.lock().clear();
            let registered = nn::register_netdevice_notifier(&ADDRESS_NOTIFIER);
            let _ = bridge_dellink(BRIDGE);
            let _ = nn::unregister_netdevice_notifier(&ADDRESS_NOTIFIER);
            if registered.is_err() || !ADDRESSES.lock().is_empty() {
                return Err("a bridge that goes changed its address");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_id_of_a_new_bridge);

    /// `br_port_state_selection` is the first to take the carrier that a bridge registers
    /// with, and gives it back once a port forwards. Each change counts once.
    fn a_bridge_counts_the_changes_of_its_carrier() -> TestResult {
        result((|| {
            clean();
            let counts = || {
                let dev = iface::lookup(BRIDGE)?;
                let changes = (dev.carrier_up_count, dev.carrier_down_count);
                Some((dev.carrier, dev.carrier_changes, changes))
            };
            // `br_stp_change_bridge_id`, for the address that it is given.
            create(Some(STATION))?;
            if counts() != Some((false, 1, (0, 1))) {
                return Err("a new bridge with an address has carrier");
            }
            let _ = bridge_dellink(BRIDGE);
            create(None)?;
            iface::set_link_state(BRIDGE, true);
            if counts() != Some((true, 0, (0, 0))) {
                return Err("a bridge that never had a port changed its carrier");
            }
            iface::register(P0, [0x02, 0, 0, 0xfe, 0, 1], send0);
            add_port(BRIDGE, P0).map_err(|_| "not a port")?;
            if counts() != Some((false, 1, (0, 1))) {
                return Err("a bridge has carrier with its only port down");
            }
            iface::set_link_state(P0, true);
            if counts() != Some((true, 2, (1, 1))) {
                return Err("a port that forwards gives no carrier, or not once");
            }
            iface::set_link_state(P0, false);
            if counts() != Some((false, 3, (1, 2))) {
                return Err("the carrier does not go with the port, or not once");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", a_bridge_counts_the_changes_of_its_carrier);

    /// Run executor rounds until `done` or five seconds pass.
    fn rounds_until(mut done: impl FnMut() -> bool) -> bool {
        let now = narf_scheduler::narf_time::monotonic_ns;
        let end = now() + 5_000_000_000;
        while now() < end {
            let _ = narf_scheduler::poll_one_round();
            if done() {
                return true;
            }
            core::hint::spin_loop();
        }
        done()
    }

    /// The kernel timer behind the timers of the bridges, and its work: they
    /// run without a test that calls them.
    fn smoke_bridge_timers_run() -> TestResult {
        result((|| {
            setup()?;
            // 10 ms, which only a bridge without STP takes. Its ports forward at
            // once and have the timer all the same.
            if set_bridge(IFLA_BR_FORWARD_DELAY, 1) != 0 {
                return Err("forward_delay");
            }
            let port = iface::uid_of(P0).ok_or("the port is gone")?;
            iface::set_link_state(P0, false);
            iface::set_link_state(P0, true);
            let ended = || {
                bridge_by_name(BRIDGE).is_some_and(|bridge| {
                    bridge.ports.iter().any(|p| {
                        p.uid == port
                            && p.state == BR_STATE_FORWARDING
                            && p.forward_delay_timer.is_none()
                    })
                })
            };
            if !rounds_until(ended) {
                return Err("the forward delay never ends");
            }
            // The first BPDU goes out after a hello time of one second.
            if set_bridge(IFLA_BR_HELLO_TIME, 100) != 0 {
                return Err("hello_time");
            }
            *TX0.lock() = 0;
            set_stp(1)?;
            if *TX0.lock() != 0 || !rounds_until(|| *TX0.lock() != 0) {
                return Err("the bridge does not send a BPDU after the hello time");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_timers_run);
}
