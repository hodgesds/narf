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

use super::{
    active, bridge_by_name, link_ops, port_usable, put_attr, refresh_carrier, Bridge, Port,
    BRIDGES, BR_STATE_BLOCKING, BR_STATE_DISABLED, BR_STATE_FORWARDING, EBUSY, EINVAL, ENODEV,
    EOPNOTSUPP,
};
use crate::iface::{self, NetIfaceSnapshot};
use crate::netdev_notifier as nn;

const ERANGE: i32 = 34;
const EXFULL: i32 = 54;
const ENETDOWN: i32 = 100;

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
/// Without effect here: a leave always ends the membership at once.
const BR_MULTICAST_FAST_LEAVE: u32 = 1 << 3;
pub(super) const BR_LEARNING: u32 = 1 << 5;
pub(super) const BR_FLOOD: u32 = 1 << 6;
pub(super) const BR_MCAST_FLOOD: u32 = 1 << 11;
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
    (IFLA_BRPORT_BCAST_FLOOD, BR_BCAST_FLOOD),
    (IFLA_BRPORT_ISOLATED, BR_ISOLATED),
];

/// `MDB_RTR_TYPE_TEMP_QUERY` and `BR_MCAST_DEFAULT_EHT_HOSTS_LIMIT`.
const MULTICAST_ROUTER: u8 = 1;
const EHT_HOSTS_LIMIT: u32 = 512;

/// The options NARF's bridge does not have, each with Linux's default: that
/// one can be set, another value is refused.
const FIXED: &[(u16, u32)] = &[
    (IFLA_BRPORT_PROXYARP, 0),
    (IFLA_BRPORT_PROXYARP_WIFI, 0),
    (IFLA_BRPORT_MULTICAST_ROUTER, MULTICAST_ROUTER as u32),
    (IFLA_BRPORT_MCAST_TO_UCAST, 0),
    (IFLA_BRPORT_VLAN_TUNNEL, 0),
    (IFLA_BRPORT_GROUP_FWD_MASK, 0),
    (IFLA_BRPORT_NEIGH_SUPPRESS, 0),
    (IFLA_BRPORT_BACKUP_PORT, 0),
    (IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT, EHT_HOSTS_LIMIT),
    (IFLA_BRPORT_LOCKED, 0),
    (IFLA_BRPORT_MAB, 0),
    (IFLA_BRPORT_MCAST_MAX_GROUPS, 0),
    (IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, 0),
    (IFLA_BRPORT_BACKUP_NHID, 0),
    (IFLA_BRPORT_NEIGH_FORWARD_GRAT, 0),
];

/// `BR_PORT_BITS`: a port identifier is the priority above the port number.
const BR_PORT_BITS: u32 = 10;
const BR_MAX_PORTS: usize = 1 << BR_PORT_BITS;
/// `BR_MAX_PORT_PRIORITY`.
const MAX_PORT_PRIORITY: u32 = 0xffff >> BR_PORT_BITS;
/// `BR_MIN_PATH_COST`, `BR_MAX_PATH_COST`.
const PATH_COSTS: core::ops::RangeInclusive<u32> = 1..=65535;

/// What the last BPDU a root or blocked port took said:
/// `p->designated_root`, `_cost`, `_bridge` and `_port`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Designated {
    pub(super) root: [u8; 8],
    pub(super) cost: u32,
    pub(super) bridge: [u8; 8],
    pub(super) port: u16,
}

/// `port_cost`: by the speed of the link.
pub(super) fn port_cost(dev: Option<&NetIfaceSnapshot>) -> u32 {
    match dev.and_then(|dev| dev.speed_mbps) {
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
        for port in &bridge.ports {
            used[usize::from(port.port_no)] = true;
        }
        let port_no = used.iter().position(|used| !used).ok_or(EXFULL)?;
        Ok(Self {
            ifindex: dev.ifindex,
            name: dev.name.clone(),
            port_no: port_no as u16,
            state: BR_STATE_FORWARDING,
            flags: BR_LEARNING | BR_FLOOD | BR_MCAST_FLOOD | BR_BCAST_FLOOD,
            pvid: bridge.vlan_default_pvid,
            admin_cost: None,
            priority: 0x8000 >> BR_PORT_BITS,
            designated: None,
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

/// `br_set_port_state`: -EINVAL for no state, -EBUSY while the bridge runs
/// STP, -ENETDOWN for a port that is down.
fn change_state(port: &mut Port, dev: &NetIfaceSnapshot, stp: bool, state: u32) -> Result<(), i32> {
    if state > u32::from(BR_STATE_BLOCKING) {
        return Err(EINVAL);
    }
    if stp {
        return Err(EBUSY);
    }
    let state = state as u8;
    if !dev.link_up || (!port_usable(dev) && state != BR_STATE_DISABLED) {
        return Err(ENETDOWN);
    }
    // `br_port_state_selection`: without STP every port is a designated one,
    // and `br_make_forwarding` ends its blocking at once.
    port.state = if state == BR_STATE_BLOCKING {
        BR_STATE_FORWARDING
    } else {
        state
    };
    Ok(())
}

/// `br_setport`, in its order: what stands before a refused value is set.
fn set_port(
    bridge: &mut Bridge,
    dev: &NetIfaceSnapshot,
    tb: &BTreeMap<u16, u32>,
) -> Result<(), i32> {
    let stp = bridge.stp_state != 0;
    let is_root_port = bridge.root_port == dev.ifindex;
    let mut ports = bridge.ports.iter_mut();
    let port = ports.find(|p| p.ifindex == dev.ifindex).ok_or(ENODEV)?;
    for (kind, flag) in FLAGS {
        match tb.get(kind).copied() {
            Some(0) => port.flags &= !*flag,
            Some(_) => port.flags |= *flag,
            None => {}
        }
    }
    if let Some(cost) = tb.get(&IFLA_BRPORT_COST).copied() {
        // `br_stp_set_path_cost`.
        if !PATH_COSTS.contains(&cost) {
            return Err(ERANGE);
        }
        port.admin_cost = Some(cost);
        if let Some(designated) = port.designated.filter(|_| is_root_port) {
            bridge.root_path_cost = designated.cost.saturating_add(cost);
        }
    }
    if let Some(priority) = tb.get(&IFLA_BRPORT_PRIORITY).copied() {
        // `br_stp_set_port_priority`.
        if priority > MAX_PORT_PRIORITY {
            return Err(ERANGE);
        }
        port.priority = priority as u16;
    }
    if let Some(state) = tb.get(&IFLA_BRPORT_STATE).copied() {
        change_state(port, dev, stp, state)?;
    }
    Ok(())
}

/// `br_device_event`: the link of a device that may be a port changed. A port
/// that lost it forgets what it learned (`br_stp_disable_port`), one that has
/// it leaves the disabled state (`br_stp_enable_port`). Drivers report a link
/// from anywhere: no rtnl here.
fn br_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let link = matches!(event, nn::NETDEV_UP | nn::NETDEV_CHANGE | nn::NETDEV_DOWN);
    if !link || !active() {
        return nn::NOTIFY_DONE;
    }
    let ifindex = info.dev.ifindex;
    let usable = event != nn::NETDEV_DOWN && port_usable(info.dev);
    let (name, fdb) = {
        let mut g = BRIDGES.lock();
        let is_port = |b: &&mut Bridge| b.ports.iter().any(|p| p.ifindex == ifindex);
        let Some(bridge) = g.iter_mut().find(is_port) else {
            return nn::NOTIFY_DONE;
        };
        let stp = bridge.stp_state != 0;
        for port in bridge.ports.iter_mut().filter(|p| p.ifindex == ifindex) {
            // Without a link the state is reported as disabled; what was set
            // before does not outlast that.
            if (usable && port.state == BR_STATE_DISABLED) || (!usable && !stp) {
                port.state = BR_STATE_FORWARDING;
            }
        }
        (bridge.name.clone(), bridge.fdb.clone())
    };
    if !usable {
        fdb.retain(|e| e.is_static || e.dst != ifindex);
    }
    if iface::lookup(&name).is_some_and(|dev| dev.link_up) {
        refresh_carrier(&name);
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
    let dev = iface::lookup(port).ok_or(ENODEV)?;
    let (fdb, result) = {
        let mut g = BRIDGES.lock();
        let bridge = g.iter_mut().find(|b| b.name == bridge).ok_or(ENODEV)?;
        (bridge.fdb.clone(), set_port(bridge, &dev, &tb))
    };
    refresh_carrier(bridge);
    result?;
    if tb.contains_key(&IFLA_BRPORT_FLUSH) {
        // `br_fdb_cleanup_by_dst`.
        fdb.retain(|e| e.is_static || e.dst != dev.ifindex);
    }
    Ok(())
}

/// `br_port_fill_slave_info`: the attributes of `br_port_fill_attrs`.
pub(super) fn fill_slave_info(bridge: &str, port: &str) -> Option<Vec<u8>> {
    let bridge_dev = iface::lookup(bridge)?;
    let dev = iface::lookup(port)?;
    let bridge = bridge_by_name(bridge)?;
    let port = bridge.ports.iter().find(|p| p.ifindex == dev.ifindex)?;
    let mut out = Vec::new();
    let put_u8 = |out: &mut Vec<u8>, kind: u16, val: u8| put_attr(out, kind, &[val]);
    let put_u16 = |out: &mut Vec<u8>, kind: u16, val: u16| put_attr(out, kind, &val.to_ne_bytes());
    let put_u32 = |out: &mut Vec<u8>, kind: u16, val: u32| put_attr(out, kind, &val.to_ne_bytes());
    // A port without a link, or of a bridge that is down, is disabled
    // (`br_stp_disable_port`).
    let state = if bridge_dev.link_up && port_usable(&dev) {
        port.state
    } else {
        BR_STATE_DISABLED
    };
    put_u8(&mut out, IFLA_BRPORT_STATE, state);
    put_u16(&mut out, IFLA_BRPORT_PRIORITY, port.priority);
    let cost = port.admin_cost.unwrap_or_else(|| port_cost(Some(&dev)));
    put_u32(&mut out, IFLA_BRPORT_COST, cost);
    for (kind, flag) in FLAGS {
        put_u8(&mut out, *kind, u8::from(port.has(*flag)));
    }
    // A designated port, which each is without STP, names its own bridge.
    let own_id = bridge.bridge_id(bridge_dev.mac);
    let designated = port.designated.unwrap_or(Designated {
        root: if bridge.root_id == [0; 8] {
            own_id
        } else {
            bridge.root_id
        },
        cost: bridge.root_path_cost,
        bridge: own_id,
        port: port.port_id(),
    });
    put_attr(&mut out, IFLA_BRPORT_ROOT_ID, &designated.root);
    put_attr(&mut out, IFLA_BRPORT_BRIDGE_ID, &designated.bridge);
    for (kind, val) in [
        (IFLA_BRPORT_DESIGNATED_PORT, designated.port),
        (IFLA_BRPORT_DESIGNATED_COST, designated.cost as u16),
        (IFLA_BRPORT_ID, port.port_id()),
        (IFLA_BRPORT_NO, port.port_no),
        (IFLA_BRPORT_GROUP_FWD_MASK, 0),
    ] {
        put_u16(&mut out, kind, val);
    }
    for (kind, val) in [
        (IFLA_BRPORT_PROXYARP, 0),
        (IFLA_BRPORT_PROXYARP_WIFI, 0),
        (IFLA_BRPORT_MCAST_TO_UCAST, 0),
        (IFLA_BRPORT_TOPOLOGY_CHANGE_ACK, 0),
        (IFLA_BRPORT_CONFIG_PENDING, 0),
        (IFLA_BRPORT_VLAN_TUNNEL, 0),
        (IFLA_BRPORT_NEIGH_SUPPRESS, 0),
        (IFLA_BRPORT_MRP_RING_OPEN, 0),
        (IFLA_BRPORT_MRP_IN_OPEN, 0),
        (IFLA_BRPORT_LOCKED, 0),
        (IFLA_BRPORT_MAB, 0),
        (IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, 0),
        (IFLA_BRPORT_NEIGH_FORWARD_GRAT, 0),
        (IFLA_BRPORT_MULTICAST_ROUTER, MULTICAST_ROUTER),
    ] {
        put_u8(&mut out, kind, val);
    }
    // `br_timer_value`: none runs.
    for kind in [
        IFLA_BRPORT_MESSAGE_AGE_TIMER,
        IFLA_BRPORT_FORWARD_DELAY_TIMER,
        IFLA_BRPORT_HOLD_TIMER,
    ] {
        put_attr(&mut out, kind, &0u64.to_ne_bytes());
    }
    for (kind, val) in [
        (IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT, EHT_HOSTS_LIMIT),
        (IFLA_BRPORT_MCAST_EHT_HOSTS_CNT, 0),
        (
            IFLA_BRPORT_MCAST_N_GROUPS,
            bridge.mdb.joined(port.ifindex) as u32,
        ),
        (IFLA_BRPORT_MCAST_MAX_GROUPS, 0),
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

/// The bridge and the port that device `ifindex` is.
fn port_names(ifindex: u32) -> Option<(String, String, u16)> {
    if !active() {
        return None;
    }
    BRIDGES.lock().iter().find_map(|b| {
        let port = b.ports.iter().find(|p| p.ifindex == ifindex)?;
        Some((b.name.clone(), port.name.clone(), port.pvid))
    })
}

/// `br_port_get_rtnl(dev)`, for messages about the port.
pub(crate) fn port_info(ifindex: u32) -> Option<PortInfo> {
    let (bridge, port, pvid) = port_names(ifindex)?;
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
pub(crate) fn set_port_attrs(ifindex: u32, raw: &[u8]) -> Result<(), i32> {
    let (bridge, port, _) = port_names(ifindex).ok_or(EINVAL)?;
    slave_changelink(&bridge, &port, raw)
}

/// `br_set_port_state` for a request that has nothing but a state.
pub(crate) fn set_port_state(ifindex: u32, state: u8) -> Result<(), i32> {
    let mut attrs = Vec::new();
    put_attr(&mut attrs, IFLA_BRPORT_STATE, &[state]);
    set_port_attrs(ifindex, &attrs)
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use super::super::{
        add_port, br_handle_frame, bridge_dellink, fdb_dump, forward, BRIDGE_LINK_OPS,
        BR_STATE_LEARNING, IFLA_BR_ROOT_PORT, IFLA_BR_STP_STATE,
    };
    use super::*;
    use crate::netlink_route as rt;

    const BRIDGE: &str = "brportt0";
    const P0: &str = "brportt1";
    const P1: &str = "brportt2";
    const STATION: [u8; 6] = [0x02, 0, 0, 0xfe, 1, 1];
    const GROUP: [u8; 6] = [0x01, 0, 0x5e, 1, 2, 3];
    const ALL: [u8; 6] = [0xff; 6];

    static TX0: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);
    static TX1: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);

    /// The bridge-family link messages that were multicast.
    static NOTES: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

    fn note(_net_ns_id: u64, group_mask: u32, message: &[u8]) {
        if group_mask == 1 && message.get(16) == Some(&7) {
            NOTES.lock().push(message.to_vec());
        }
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

    /// A bridge that is up, with two ports that are.
    fn setup() -> Result<(), &'static str> {
        clean();
        let req = link_ops::LinkReq {
            ifname: Some(BRIDGE),
            ..link_ops::LinkReq::default()
        };
        (BRIDGE_LINK_OPS.newlink)(&req, None).map_err(|_| "no bridge")?;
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
        let message = link_ops::fill_link(port, ifindex, false);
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

    fn set_stp(on: u32) -> Result<(), &'static str> {
        let mut data = Vec::new();
        put_attr(&mut data, IFLA_BR_STP_STATE, &on.to_ne_bytes());
        let changelink = BRIDGE_LINK_OPS.changelink.ok_or("no changelink")?;
        changelink(BRIDGE, Some(&data)).map_err(|_| "stp_state")
    }

    /// A bridge-family request for a device, answered with its errno, and the
    /// notifications of the bridge family it caused.
    fn request(msg_type: u16, ifindex: u32, attrs: &[u8]) -> Result<i32, &'static str> {
        NOTES.lock().clear();
        let old = rt::install_event_sink(note);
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
        let replies = rt::build_replies_with_options(&msg, None, options);
        match old {
            Some(old) => {
                let _ = rt::install_event_sink(old);
            }
            None => rt::clear_event_sink(),
        }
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
        let ingress = iface::ifindex_of(P0).ok_or("the port is gone")?;
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&dst);
        frame[12..14].copy_from_slice(&[0x88, 0xb5]);
        *TX0.lock() = 0;
        *TX1.lock() = 0;
        let _ = forward(&bridge, &frame, ingress, crate::TxMeta::plain());
        let first = *TX0.lock();
        Ok((first, *TX1.lock()))
    }

    /// Receive `frame` on `port`.
    fn receive(port: &str, frame: &mut [u8]) -> Result<(), &'static str> {
        let port = iface::lookup(port).ok_or("the port is gone")?;
        let _ = br_handle_frame(&port, frame, &crate::RxMeta::default(), None);
        Ok(())
    }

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
            let carrier = || iface::lookup(BRIDGE).is_some_and(|dev| dev.carrier);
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

    /// The root port names the bridge its BPDU came from, and
    /// `guard on` disables a port that hears one.
    fn smoke_bridge_port_stp() -> TestResult {
        const ROOT: [u8; 8] = [0x10, 0, 0x02, 0, 0, 0xfe, 3, 1];
        result((|| {
            setup()?;
            set_stp(1)?;
            let mut bpdu = [0u8; 52];
            bpdu[..6].copy_from_slice(&[0x01, 0x80, 0xc2, 0, 0, 0]);
            bpdu[14..17].copy_from_slice(&[0x42, 0x42, 0x03]);
            bpdu[22..30].copy_from_slice(&ROOT);
            bpdu[34..42].copy_from_slice(&ROOT);
            bpdu[42..44].copy_from_slice(&0x8005u16.to_be_bytes());
            receive(P1, &mut bpdu)?;
            let info = (BRIDGE_LINK_OPS.fill_info)(BRIDGE).ok_or("no link info")?;
            if find(&info, IFLA_BR_ROOT_PORT).as_deref() != Some(&2u16.to_ne_bytes()[..]) {
                return Err("the root port is not port 2");
            }
            if get(P1, IFLA_BRPORT_ROOT_ID)? != ROOT
                || get(P1, IFLA_BRPORT_BRIDGE_ID)? != ROOT
                || get(P1, IFLA_BRPORT_DESIGNATED_PORT)? != 0x8005u16.to_ne_bytes()
            {
                return Err("the root port does not name its designated bridge");
            }
            set(P0, IFLA_BRPORT_GUARD, &[1]).map_err(|_| "guard")?;
            receive(P0, &mut bpdu)?;
            if get(P0, IFLA_BRPORT_STATE)? != [BR_STATE_DISABLED] {
                return Err("a guarded port took a BPDU");
            }
            // The end of STP: every port is a designated one again.
            set_stp(0)?;
            if get(P1, IFLA_BRPORT_BRIDGE_ID)? == ROOT {
                return Err("a port remembers its BPDU without STP");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_port_stp);
}
