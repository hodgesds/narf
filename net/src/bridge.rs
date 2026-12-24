// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ethernet bridge: Linux `net/bridge/`, the `bridge` rtnl link kind
//! (#4078).
//!
//! `ip link add br0 type bridge` creates a bridge device; ports join
//! with `ip link set <port> master br0` (`ndo_add_slave`, claiming the
//! port's `rx_handler` as `br_handle_frame` does) and leave with
//! `nomaster`. Frames received on a port are learned into the FDB
//! (source MAC → port), forwarded to the port the destination MAC is
//! known on, flooded to every other port when unknown or
//! broadcast/multicast, and delivered locally on the bridge device
//! when addressed to the bridge itself (or flooded). A frame
//! transmitted on the bridge device takes the same FDB/flood path.
//!
//! `IFLA_BR_*` parameters stored/reported: forward delay, hello
//! time, max age, ageing time, STP state, priority, group forward
//! mask, multicast querier/snooping, VLAN filtering + default
//! PVID. With `stp_state=1`, BPDUs (01:80:c2:00:00:00) drive root
//! election: a port receiving a superior root ID becomes the root
//! port, other ports block when a superior BPDU is seen on a
//! non-root port (loop prevention); `br_stp_tick` ages the root
//! info and emits hello BPDUs. VLAN filtering drops tagged frames
//! whose VID is not the ingress port PVID / bridge default PVID
//! set. Multicast snooping learns IGMP memberships and forwards
//! group traffic only to member ports (plus local); a membership
//! leaves when no report renewed it for the membership interval, and
//! snooping turns itself off when the group table is full. Learned
//! FDB entries age out after `ageing_time` (300 s by default) and are
//! limited by `fdb_max_learned` ([`crate::l2_fdb`]);
//! `fdb_add`/`fdb_dump` back the bridge-family neighbour operations.
//! The options of a port are in [`port`].

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::{self, NetIfaceSnapshot};
use crate::l2_fdb::{self, Fdb, FdbLimits};
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps, RtnlSlaveOps};

mod port;
pub(crate) use port::{default_pvid, port_info, set_port_attrs, set_port_state};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EBUSY: i32 = 16;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

/// `IFLA_BR_*` (include/uapi/linux/if_link.h, `enum`).
pub const IFLA_BR_FORWARD_DELAY: u16 = 1;
pub const IFLA_BR_HELLO_TIME: u16 = 2;
pub const IFLA_BR_MAX_AGE: u16 = 3;
pub const IFLA_BR_AGEING_TIME: u16 = 4;
pub const IFLA_BR_STP_STATE: u16 = 5;
pub const IFLA_BR_PRIORITY: u16 = 6;
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;
pub const IFLA_BR_VLAN_PROTOCOL: u16 = 8;
pub const IFLA_BR_GROUP_FWD_MASK: u16 = 9;
pub const IFLA_BR_ROOT_ID: u16 = 10;
pub const IFLA_BR_BRIDGE_ID: u16 = 11;
pub const IFLA_BR_ROOT_PORT: u16 = 12;
pub const IFLA_BR_ROOT_PATH_COST: u16 = 13;
pub const IFLA_BR_TOPOLOGY_CHANGE: u16 = 14;
pub const IFLA_BR_TOPOLOGY_CHANGE_DETECTED: u16 = 15;
pub const IFLA_BR_HELLO_TIMER: u16 = 16;
pub const IFLA_BR_TCN_TIMER: u16 = 17;
pub const IFLA_BR_TOPOLOGY_CHANGE_TIMER: u16 = 18;
pub const IFLA_BR_GC_TIMER: u16 = 19;
pub const IFLA_BR_GROUP_ADDR: u16 = 20;
pub const IFLA_BR_FDB_FLUSH: u16 = 21;
pub const IFLA_BR_MCAST_ROUTER: u16 = 22;
pub const IFLA_BR_MCAST_SNOOPING: u16 = 23;
pub const IFLA_BR_MCAST_QUERY_USE_IFADDR: u16 = 24;
pub const IFLA_BR_MCAST_QUERIER: u16 = 25;
pub const IFLA_BR_MCAST_HASH_ELASTICITY: u16 = 26;
pub const IFLA_BR_MCAST_HASH_MAX: u16 = 27;
pub const IFLA_BR_MCAST_LAST_MEMBER_CNT: u16 = 28;
pub const IFLA_BR_MCAST_STARTUP_QUERY_CNT: u16 = 29;
pub const IFLA_BR_MCAST_LAST_MEMBER_INTVL: u16 = 30;
pub const IFLA_BR_MCAST_MEMBERSHIP_INTVL: u16 = 31;
pub const IFLA_BR_MCAST_QUERIER_INTVL: u16 = 32;
pub const IFLA_BR_MCAST_QUERY_INTVL: u16 = 33;
pub const IFLA_BR_MCAST_QUERY_RESPONSE_INTVL: u16 = 34;
pub const IFLA_BR_MCAST_STARTUP_QUERY_INTVL: u16 = 35;
pub const IFLA_BR_NF_CALL_IPTABLES: u16 = 36;
pub const IFLA_BR_NF_CALL_IP6TABLES: u16 = 37;
pub const IFLA_BR_NF_CALL_ARPTABLES: u16 = 38;
pub const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;
pub const IFLA_BR_PAD: u16 = 40;
pub const IFLA_BR_VLAN_STATS_ENABLED: u16 = 41;
pub const IFLA_BR_MCAST_STATS_ENABLED: u16 = 42;
pub const IFLA_BR_MCAST_IGMP_VERSION: u16 = 43;
pub const IFLA_BR_MCAST_MLD_VERSION: u16 = 44;
pub const IFLA_BR_VLAN_STATS_PER_PORT: u16 = 45;
pub const IFLA_BR_MULTI_BOOLOPT: u16 = 46;
pub const IFLA_BR_MCAST_QUERIER_STATE: u16 = 47;
pub const IFLA_BR_FDB_N_LEARNED: u16 = 48;
pub const IFLA_BR_FDB_MAX_LEARNED: u16 = 49;

/// Linux defaults (USER_HZ=100 ticks in the uapi: `br->forward_delay`
/// is reported in centiseconds through rtnetlink).
const DEFAULT_FORWARD_DELAY: u32 = 1500;
const DEFAULT_HELLO_TIME: u32 = 200;
const DEFAULT_MAX_AGE: u32 = 2000;
const DEFAULT_AGEING_TIME: u32 = 30000;
const DEFAULT_PRIORITY: u16 = 0x8000;
/// `BR_MULTICAST_DEFAULT_HASH_MAX`: the groups a bridge keeps.
const MCAST_HASH_MAX: usize = 4096;
/// `br->multicast_membership_interval`: 260 s.
const MCAST_MEMBERSHIP_INTERVAL_MS: u64 = 260_000;

/// STP port state (`BR_STATE_*`).
pub const BR_STATE_DISABLED: u8 = 0;
pub const BR_STATE_LISTENING: u8 = 1;
pub const BR_STATE_LEARNING: u8 = 2;
pub const BR_STATE_FORWARDING: u8 = 3;
pub const BR_STATE_BLOCKING: u8 = 4;

#[derive(Clone, Debug)]
struct Port {
    ifindex: u32,
    name: String,
    /// `p->port_no`.
    port_no: u16,
    state: u8,
    /// `p->flags`: `BR_*` of [`port`].
    flags: u32,
    pvid: u16,
    /// `p->path_cost` once it was set (`BR_ADMIN_COST`); before that it
    /// follows the link's speed.
    admin_cost: Option<u32>,
    priority: u16,
    /// What the last superior BPDU said; `None` for a designated port.
    designated: Option<port::Designated>,
}

#[derive(Clone, Debug)]
struct Bridge {
    id: u64,
    name: String,
    forward_delay: u32,
    hello_time: u32,
    max_age: u32,
    ageing_time: u32,
    stp_state: u32,
    priority: u16,
    group_fwd_mask: u16,
    mcast_snooping: u8,
    mcast_querier: u8,
    vlan_filtering: u8,
    vlan_default_pvid: u16,
    /// STP root bridge ID (priority||MAC) and root port ifindex.
    root_id: [u8; 8],
    root_port: u32,
    root_path_cost: u32,
    topology_change: bool,
    ports: Vec<Port>,
    /// `br->fdb_hash_tbl`: MAC to port ifindex. Shared with the per-frame
    /// copies of this structure.
    fdb: Arc<Fdb<u32>>,
    /// `br->fdb_max_learned`; 0 is no limit.
    fdb_max_learned: u32,
    /// `br->mdb_hash_tbl`, shared likewise.
    mdb: Arc<Mdb>,
}

impl Bridge {
    /// `br->bridge_id`: the priority and the address of the bridge.
    fn bridge_id(&self, mac: [u8; 6]) -> [u8; 8] {
        let mut id = [0u8; 8];
        id[..2].copy_from_slice(&self.priority.to_be_bytes());
        id[2..].copy_from_slice(&mac);
        id
    }
}

/// The ports a report for a group came from, with the time of the last one
/// (monotonic milliseconds).
type Members = Vec<(u32, u64)>;

/// Multicast snooping: the known groups.
#[derive(Debug)]
struct Mdb {
    groups: IrqSafeSpinLock<BTreeMap<[u8; 6], Members>>,
}

impl Mdb {
    fn new() -> Self {
        Self {
            groups: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }

    /// The member ports of a known group.
    fn members(&self, group: &[u8; 6]) -> Option<Vec<u32>> {
        let groups = self.groups.lock();
        groups
            .get(group)
            .map(|ports| ports.iter().map(|(port, _)| *port).collect())
    }

    /// `br_multicast_ngroups_get`: how many groups a port is a member of.
    fn joined(&self, port: u32) -> usize {
        let groups = self.groups.lock();
        groups
            .values()
            .filter(|ports| ports.iter().any(|(p, _)| *p == port))
            .count()
    }

    /// `br_multicast_add_group`: `false` when the group is new and the table
    /// is full.
    fn join(&self, group: [u8; 6], port: u32, now_ms: u64) -> bool {
        let mut groups = self.groups.lock();
        if let Some(ports) = groups.get_mut(&group) {
            match ports.iter().position(|(p, _)| *p == port) {
                Some(at) => ports[at].1 = now_ms,
                None => ports.push((port, now_ms)),
            }
            return true;
        }
        if groups.len() >= MCAST_HASH_MAX {
            return false;
        }
        groups.insert(group, alloc::vec![(port, now_ms)]);
        true
    }

    fn leave(&self, group: &[u8; 6], port: u32) {
        if let Some(ports) = self.groups.lock().get_mut(group) {
            ports.retain(|(p, _)| *p != port);
        }
    }

    /// `br_multicast_port_group_expired`: memberships that no report renewed
    /// leave, and so does a group without members.
    fn age(&self, now_ms: u64) {
        self.groups.lock().retain(|_, ports| {
            ports.retain(|(_, seen)| now_ms.saturating_sub(*seen) < MCAST_MEMBERSHIP_INTERVAL_MS);
            !ports.is_empty()
        });
    }
}

static BRIDGES: IrqSafeSpinLock<Vec<Bridge>> = IrqSafeSpinLock::new(Vec::new());
static NR_BRIDGES: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_BRIDGES.load(Ordering::Acquire) != 0
}

/// `netif_is_bridge_master`.
pub fn is_bridge_master(name: &str) -> bool {
    active() && BRIDGES.lock().iter().any(|b| b.name == name)
}

/// Whether IPv4 address `ip` of namespace `net_ns_id` belongs to a bridge
/// (`ip_dev_find` and `netif_is_any_bridge_master`).
pub(crate) fn has_ip(net_ns_id: u64, ip: [u8; 4]) -> bool {
    if !active() {
        return false;
    }
    let names: Vec<String> = BRIDGES.lock().iter().map(|b| b.name.clone()).collect();
    names.iter().any(|name| {
        let mut addrs = iface::get_addrs(name).into_iter();
        addrs.any(|(addr, _)| addr.0 == ip) && iface::lookup_in(net_ns_id, name).is_some()
    })
}

/// The bridge a port belongs to, if any.
pub fn bridge_of_port(name: &str) -> Option<String> {
    if !active() {
        return None;
    }
    BRIDGES
        .lock()
        .iter()
        .find(|b| b.ports.iter().any(|p| p.name == name))
        .map(|b| b.name.clone())
}

fn bridge_by_name(name: &str) -> Option<Bridge> {
    BRIDGES.lock().iter().find(|b| b.name == name).cloned()
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

fn dev_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace())
}

fn random_mac(id: u64) -> [u8; 6] {
    let mut mac = [0u8; 6];
    if narf_crypto::try_fill_random_bytes(&mut mac).is_err() {
        mac = [0x02, 0, 0, 0, (id >> 8) as u8, id as u8];
        if mac[4] == 0 && mac[5] == 0 {
            mac[5] = 1;
        }
    }
    mac[0] = (mac[0] & 0xfe) | 0x02;
    mac
}

/// Parsed `IFLA_INFO_DATA` of a `bridge` link.
#[derive(Clone, Debug, Default)]
struct BridgeData {
    forward_delay: Option<u32>,
    hello_time: Option<u32>,
    max_age: Option<u32>,
    ageing_time: Option<u32>,
    stp_state: Option<u32>,
    priority: Option<u16>,
    group_fwd_mask: Option<u16>,
    mcast_snooping: Option<u8>,
    mcast_querier: Option<u8>,
    vlan_filtering: Option<u8>,
    vlan_default_pvid: Option<u16>,
    fdb_max_learned: Option<u32>,
    fdb_flush: bool,
}

fn parse_data(raw: &[u8]) -> Result<BridgeData, i32> {
    let mut data = BridgeData::default();
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            return Err(EINVAL);
        }
        let value = &raw[off + 4..off + len];
        let u32v = |v: &[u8]| -> Result<u32, i32> {
            let a: [u8; 4] = v.get(..4).ok_or(EINVAL)?.try_into().unwrap();
            Ok(u32::from_ne_bytes(a))
        };
        let u16v = |v: &[u8]| -> Result<u16, i32> {
            let a: [u8; 2] = v.get(..2).ok_or(EINVAL)?.try_into().unwrap();
            Ok(u16::from_ne_bytes(a))
        };
        let u8v = |v: &[u8]| -> Result<u8, i32> { v.first().copied().ok_or(EINVAL) };
        match kind {
            IFLA_BR_FORWARD_DELAY => data.forward_delay = Some(u32v(value)?),
            IFLA_BR_HELLO_TIME => data.hello_time = Some(u32v(value)?),
            IFLA_BR_MAX_AGE => data.max_age = Some(u32v(value)?),
            IFLA_BR_AGEING_TIME => data.ageing_time = Some(u32v(value)?),
            IFLA_BR_STP_STATE => {
                let v = u32v(value)?;
                if v > 1 {
                    link_ops::set_extack("bridge: invalid stp_state");
                    return Err(EINVAL);
                }
                data.stp_state = Some(v);
            }
            IFLA_BR_PRIORITY => data.priority = Some(u16v(value)?),
            IFLA_BR_GROUP_FWD_MASK => data.group_fwd_mask = Some(u16v(value)?),
            IFLA_BR_MCAST_SNOOPING => data.mcast_snooping = Some(u8v(value)?),
            IFLA_BR_MCAST_QUERIER => data.mcast_querier = Some(u8v(value)?),
            IFLA_BR_FDB_FLUSH => data.fdb_flush = true,
            IFLA_BR_FDB_MAX_LEARNED => data.fdb_max_learned = Some(u32v(value)?),
            // `br_policy`: NLA_REJECT.
            IFLA_BR_FDB_N_LEARNED => return Err(EINVAL),
            IFLA_BR_VLAN_FILTERING => data.vlan_filtering = Some(u8v(value)?),
            IFLA_BR_VLAN_DEFAULT_PVID => data.vlan_default_pvid = Some(u16v(value)?),
            IFLA_BR_NF_CALL_IPTABLES | IFLA_BR_NF_CALL_IP6TABLES | IFLA_BR_NF_CALL_ARPTABLES
                if u8v(value)? == 0 => {}
            _ => {
                link_ops::set_extack("bridge: option not supported");
                return Err(EOPNOTSUPP);
            }
        }
        off += (len + 3) & !3;
    }
    Ok(data)
}

fn apply_data(bridge: &mut Bridge, data: &BridgeData) {
    if let Some(v) = data.forward_delay {
        bridge.forward_delay = v;
    }
    if let Some(v) = data.hello_time {
        bridge.hello_time = v;
    }
    if let Some(v) = data.max_age {
        bridge.max_age = v;
    }
    if let Some(v) = data.ageing_time {
        bridge.ageing_time = v;
    }
    if let Some(v) = data.stp_state {
        bridge.stp_state = v;
        if v == 0 {
            // `br_stp_stop`: once no BPDU renews what a port was told, it is
            // a designated port of a root bridge again and forwards.
            bridge.root_id = [0; 8];
            bridge.root_port = 0;
            bridge.root_path_cost = 0;
            for port in &mut bridge.ports {
                port.designated = None;
                if port.state == BR_STATE_BLOCKING || port.state == BR_STATE_LISTENING {
                    port.state = BR_STATE_FORWARDING;
                }
            }
        }
    }
    if let Some(v) = data.priority {
        bridge.priority = v;
    }
    if let Some(v) = data.group_fwd_mask {
        bridge.group_fwd_mask = v;
    }
    if let Some(v) = data.mcast_snooping {
        bridge.mcast_snooping = v;
    }
    if let Some(v) = data.mcast_querier {
        bridge.mcast_querier = v;
    }
    if let Some(v) = data.vlan_filtering {
        bridge.vlan_filtering = v;
    }
    if let Some(v) = data.vlan_default_pvid {
        bridge.vlan_default_pvid = v;
    }
    if let Some(v) = data.fdb_max_learned {
        bridge.fdb_max_learned = v;
    }
}

fn bridge_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("bridge: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("bridge: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    if let Some(raw) = data {
        parse_data(raw)?;
    }
    Ok(())
}

fn bridge_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    port::ensure_notifier();
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let pattern = match req.ifname {
        Some(name) => {
            if !dev_valid_name(name) {
                return Err(EINVAL);
            }
            String::from(name)
        }
        None => String::from("br%d"),
    };
    if !pattern.contains('%') && iface::lookup(&pattern).is_some() {
        return Err(EEXIST);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = req.address.unwrap_or_else(|| random_mac(id));
    let name = iface::try_register_with_context(&pattern, mac, id, bridge_xmit_ctx, req.ifindex)?;
    iface::set_send_info(&name, id, bridge_hard_start_xmit);
    if req.net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name, req.net_ns_id) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    if let Some(mtu) = req.mtu {
        if let Err(e) = iface::try_set_mtu(&name, mtu) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    iface::set_driver_info(&name, "bridge", None, String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    iface::set_ndo_open_stop(&name, bridge_open_stop);
    // Carrier off until a port is usable (`br_dev_open` +
    // `br_port_carrier_check` in spirit).
    iface::set_link_metadata(&name, false, None, None);
    let mut bridge = Bridge {
        id,
        name: name.clone(),
        forward_delay: DEFAULT_FORWARD_DELAY,
        hello_time: DEFAULT_HELLO_TIME,
        max_age: DEFAULT_MAX_AGE,
        ageing_time: DEFAULT_AGEING_TIME,
        stp_state: 0,
        priority: DEFAULT_PRIORITY,
        group_fwd_mask: 0,
        mcast_snooping: 1,
        mcast_querier: 0,
        vlan_filtering: 0,
        vlan_default_pvid: 1,
        root_id: [0; 8],
        root_port: 0,
        root_path_cost: 0,
        topology_change: false,
        ports: Vec::new(),
        fdb: Arc::new(Fdb::new()),
        fdb_max_learned: 0,
        mdb: Arc::new(Mdb::new()),
    };
    apply_data(&mut bridge, &data);
    {
        let mut g = BRIDGES.lock();
        g.push(bridge);
        NR_BRIDGES.store(g.len(), Ordering::Release);
    }
    Ok(name)
}

fn bridge_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let fdb = {
        let mut g = BRIDGES.lock();
        let bridge = g.iter_mut().find(|b| b.name == name).ok_or(ENODEV)?;
        apply_data(bridge, &data);
        bridge.fdb.clone()
    };
    if data.fdb_flush {
        fdb.retain(|e| e.is_static);
    }
    Ok(())
}

fn bridge_dellink(name: &str) -> Result<(), i32> {
    let bridge = bridge_by_name(name).ok_or(ENODEV)?;
    for port in &bridge.ports {
        let _ = remove_port(name, &port.name);
    }
    {
        let mut g = BRIDGES.lock();
        g.retain(|b| b.name != name);
        NR_BRIDGES.store(g.len(), Ordering::Release);
    }
    iface::unregister(name);
    Ok(())
}

fn bridge_owns(name: &str) -> bool {
    is_bridge_master(name)
}

fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `br_fill_info`.
fn bridge_fill_info(name: &str) -> Option<Vec<u8>> {
    let bridge = bridge_by_name(name)?;
    let dev = iface::lookup(name)?;
    let mut out = Vec::new();
    put_attr(
        &mut out,
        IFLA_BR_FORWARD_DELAY,
        &bridge.forward_delay.to_ne_bytes(),
    );
    put_attr(
        &mut out,
        IFLA_BR_HELLO_TIME,
        &bridge.hello_time.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BR_MAX_AGE, &bridge.max_age.to_ne_bytes());
    put_attr(
        &mut out,
        IFLA_BR_AGEING_TIME,
        &bridge.ageing_time.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BR_STP_STATE, &bridge.stp_state.to_ne_bytes());
    put_attr(&mut out, IFLA_BR_PRIORITY, &bridge.priority.to_ne_bytes());
    put_attr(&mut out, IFLA_BR_VLAN_FILTERING, &[bridge.vlan_filtering]);
    put_attr(
        &mut out,
        IFLA_BR_VLAN_DEFAULT_PVID,
        &bridge.vlan_default_pvid.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BR_VLAN_PROTOCOL, &0x8100u16.to_be_bytes());
    put_attr(
        &mut out,
        IFLA_BR_GROUP_FWD_MASK,
        &bridge.group_fwd_mask.to_ne_bytes(),
    );
    let bridge_id = bridge.bridge_id(dev.mac);
    let root_id = if bridge.root_id == [0; 8] {
        bridge_id
    } else {
        bridge.root_id
    };
    put_attr(&mut out, IFLA_BR_ROOT_ID, &root_id);
    put_attr(&mut out, IFLA_BR_BRIDGE_ID, &bridge_id);
    // `br->root_port` is a port number, 0 on the root bridge.
    let root_port = bridge.ports.iter().find(|p| p.ifindex == bridge.root_port);
    let root_port = root_port.map_or(0, |p| p.port_no);
    put_attr(&mut out, IFLA_BR_ROOT_PORT, &root_port.to_ne_bytes());
    put_attr(
        &mut out,
        IFLA_BR_ROOT_PATH_COST,
        &bridge.root_path_cost.to_ne_bytes(),
    );
    put_attr(&mut out, IFLA_BR_TOPOLOGY_CHANGE, &[0]);
    put_attr(&mut out, IFLA_BR_TOPOLOGY_CHANGE_DETECTED, &[0]);
    put_attr(&mut out, IFLA_BR_GROUP_ADDR, &[0x01, 0x80, 0xc2, 0, 0, 0]);
    put_attr(&mut out, IFLA_BR_MCAST_ROUTER, &[1]);
    put_attr(&mut out, IFLA_BR_MCAST_SNOOPING, &[bridge.mcast_snooping]);
    put_attr(&mut out, IFLA_BR_MCAST_QUERIER, &[bridge.mcast_querier]);
    put_attr(&mut out, IFLA_BR_NF_CALL_IPTABLES, &[0]);
    put_attr(&mut out, IFLA_BR_NF_CALL_IP6TABLES, &[0]);
    put_attr(&mut out, IFLA_BR_NF_CALL_ARPTABLES, &[0]);
    put_attr(
        &mut out,
        IFLA_BR_FDB_N_LEARNED,
        &(bridge.fdb.learned() as u32).to_ne_bytes(),
    );
    put_attr(
        &mut out,
        IFLA_BR_FDB_MAX_LEARNED,
        &bridge.fdb_max_learned.to_ne_bytes(),
    );
    Some(out)
}

/// The `bridge` rtnl link kind (`br_link_ops`).
pub static BRIDGE_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "bridge",
    validate: bridge_validate,
    newlink: bridge_newlink,
    changelink: Some(bridge_changelink),
    dellink: Some(bridge_dellink),
    owns: bridge_owns,
    fill_info: bridge_fill_info,
    get_iflink: |_| None,
};

/// The ports' side of `br_link_ops`.
pub static BRIDGE_SLAVE_OPS: RtnlSlaveOps = RtnlSlaveOps {
    kind: "bridge",
    slave_changelink: port::slave_changelink,
    fill_slave_info: port::fill_slave_info,
    admin_info: &[],
    fill_linkxstats: |_, _| None,
};

fn port_usable(dev: &NetIfaceSnapshot) -> bool {
    dev.link_up && (!dev.carrier_known || dev.carrier)
}

/// The bridge has carrier while a port forwards (`br_port_state_selection`).
fn refresh_carrier(bridge_name: &str) {
    let Some(bridge) = bridge_by_name(bridge_name) else {
        return;
    };
    let carrier = bridge
        .ports
        .iter()
        .filter(|p| p.state == BR_STATE_FORWARDING)
        .filter_map(|p| iface::lookup_ifindex(p.ifindex))
        .any(|d| port_usable(&d));
    if iface::lookup(bridge_name).is_some_and(|d| d.carrier != carrier) {
        iface::set_link_metadata(bridge_name, carrier, None, None);
    }
}

/// `br_add_if`: make `port_name` a port of bridge `bridge_name`
/// (`ip link set <port> master <bridge>`).
pub fn add_port(bridge_name: &str, port_name: &str) -> Result<(), i32> {
    let bridge_dev = iface::lookup(bridge_name).ok_or(ENODEV)?;
    if !is_bridge_master(bridge_name) {
        return Err(EOPNOTSUPP);
    }
    let port = iface::lookup(port_name).ok_or(ENODEV)?;
    if port.ifindex == bridge_dev.ifindex || is_bridge_master(port_name) {
        link_ops::set_extack("bridge: cannot enslave a bridge to a bridge");
        return Err(EINVAL);
    }
    if port.hatype() != crate::raw_sock::ARPHRD_ETHER {
        link_ops::set_extack("bridge: port is not an Ethernet device");
        return Err(EOPNOTSUPP);
    }
    if port.net_ns_id != bridge_dev.net_ns_id {
        return Err(EINVAL);
    }
    if bridge_of_port(port_name).is_some()
        || crate::netdev_adj::netdev_master_upper_dev_get(port.ifindex).is_some()
    {
        link_ops::set_extack("bridge: port already has a master");
        return Err(EBUSY);
    }
    iface::netdev_rx_handler_register(port_name, br_handle_frame)?;
    if let Err(e) = crate::netdev_adj::netdev_master_upper_dev_link(&port, &bridge_dev) {
        iface::netdev_rx_handler_unregister(port_name);
        return Err(e);
    }
    let joined = {
        let mut g = BRIDGES.lock();
        match g.iter_mut().find(|b| b.name == bridge_name) {
            Some(bridge) => Port::new(bridge, &port).map(|new| bridge.ports.push(new)),
            None => Err(ENODEV),
        }
    };
    if let Err(e) = joined {
        iface::netdev_rx_handler_unregister(port_name);
        crate::netdev_adj::netdev_upper_dev_unlink(&port, &bridge_dev);
        return Err(e);
    }
    refresh_carrier(bridge_name);
    Ok(())
}

/// `br_del_if`: release `port_name` from bridge `bridge_name`.
pub fn remove_port(bridge_name: &str, port_name: &str) -> Result<(), i32> {
    let (fdb, gone) = {
        let mut g = BRIDGES.lock();
        let bridge = g.iter_mut().find(|b| b.name == bridge_name).ok_or(ENODEV)?;
        let at = bridge
            .ports
            .iter()
            .position(|p| p.name == port_name)
            .ok_or(EINVAL)?;
        let port = bridge.ports.remove(at);
        (bridge.fdb.clone(), port.ifindex)
    };
    // `br_fdb_delete_by_port`.
    fdb.retain(|e| e.dst != gone);
    iface::netdev_rx_handler_unregister(port_name);
    if let (Some(port), Some(bridge_dev)) = (iface::lookup(port_name), iface::lookup(bridge_name)) {
        crate::netdev_adj::netdev_upper_dev_unlink(&port, &bridge_dev);
    }
    refresh_carrier(bridge_name);
    Ok(())
}

/// `br_fdb_update`: `mac` was seen on `port_ifindex`. A bridge with an
/// ageing time of 0 learns nothing and floods.
fn learn(bridge: &Bridge, mac: [u8; 6], port_ifindex: u32) {
    if mac[0] & 1 != 0 || bridge.ageing_time == 0 {
        return;
    }
    let limits = FdbLimits {
        learned: bridge.fdb_max_learned,
        total: 0,
    };
    bridge
        .fdb
        .learn(mac, port_ifindex, l2_fdb::now_ms(), limits);
}

/// `should_deliver`: whether a frame from port `ingress` (0 for the bridge
/// device), an isolated one with `isolated`, may leave through `port`.
fn should_deliver(port: &Port, ingress: u32, isolated: bool) -> bool {
    (port.ifindex != ingress || port.has(port::BR_HAIRPIN_MODE))
        && port.state == BR_STATE_FORWARDING
        && !(isolated && port.has(port::BR_ISOLATED))
}

/// Forward `frame` within `bridge`: to the FDB port for the
/// destination, or flood to every port except `ingress` (0 = the
/// bridge device itself). Returns true when the frame should also be
/// delivered locally on the bridge device.
fn forward(bridge: &Bridge, frame: &[u8], ingress: u32, meta: crate::TxMeta) -> bool {
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        return false;
    }
    let dst: [u8; 6] = frame[..6].try_into().unwrap();
    let bridge_mac = iface::lookup(&bridge.name).map_or([0; 6], |d| d.mac);
    if dst == bridge_mac {
        return true;
    }
    let known = if dst[0] & 1 == 0 {
        bridge.fdb.lookup(&dst)
    } else {
        None
    };
    let isolated = bridge
        .ports
        .iter()
        .any(|p| p.ifindex == ingress && p.has(port::BR_ISOLATED));
    match known {
        Some(ifindex) => {
            let to = bridge.ports.iter().find(|p| p.ifindex == ifindex);
            if to.is_some_and(|p| should_deliver(p, ingress, isolated)) {
                if let Some(dev) = iface::lookup_ifindex(ifindex).filter(port_usable) {
                    let _ = dev.xmit_meta_info(frame, meta, iface::TxSkbInfo::default());
                }
            }
            false
        }
        None => {
            // Multicast snooping: known group -> members only.
            let members: Option<Vec<u32>> = if bridge.mcast_snooping != 0 && dst[0] & 1 != 0 {
                bridge.mdb.members(&dst)
            } else {
                None
            };
            // `br_flood_port`: "Do not flood unicast traffic to ports that
            // turn it off, nor other traffic if flood off, except for
            // traffic we originate".
            let flag = match dst {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] => port::BR_BCAST_FLOOD,
                _ if dst[0] & 1 != 0 => port::BR_MCAST_FLOOD,
                _ => port::BR_FLOOD,
            };
            let always = members.is_some() || (ingress == 0 && flag != port::BR_FLOOD);
            for port in &bridge.ports {
                if !(always || port.has(flag)) || !should_deliver(port, ingress, isolated) {
                    continue;
                }
                if let Some(members) = &members {
                    if !members.contains(&port.ifindex) {
                        continue;
                    }
                }
                if let Some(dev) = iface::lookup_ifindex(port.ifindex) {
                    if port_usable(&dev) {
                        let _ = dev.xmit_meta_info(frame, meta, iface::TxSkbInfo::default());
                    }
                }
            }
            // Flooded frames are also seen locally (`br_flood` +
            // `br_pass_frame_up` for multicast/unknown unicast when
            // the bridge device is up; the caller checks that).
            true
        }
    }
}

/// `br_handle_frame`: a frame a port received.
fn br_handle_frame(
    port: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> iface::RxHandlerResult {
    use iface::RxHandlerResult::{Consumed, Pass};
    let Some(bridge_name) = bridge_of_port(&port.name) else {
        return Pass(None);
    };
    let Some(bridge) = bridge_by_name(&bridge_name) else {
        return Pass(None);
    };
    let Some(dev) = iface::lookup(&bridge_name) else {
        return Consumed;
    };
    // `skb->vlan_all`: the receive core keeps an 802.1Q tag beside the
    // bytes. The bridge forwards and delivers the frame with its tag
    // (`br_dev_queue_push_xmit` sends the skb with `vlan_tci` set), so it
    // goes back into the bytes; snooping reads the untagged frame.
    let mut tagged = meta.vlan_tag.map(|tci| crate::vlan_reinsert(frame, tci));
    let untagged: Option<Vec<u8>> = tagged.is_some().then(|| frame.to_vec());
    let meta = &crate::RxMeta {
        vlan_tag: None,
        ..*meta
    };
    let frame: &mut [u8] = match tagged.as_mut() {
        Some(tagged) => tagged,
        None => frame,
    };
    if frame.len() >= crate::pkt::ETH_HDR_LEN {
        let dst: [u8; 6] = frame[..6].try_into().unwrap();
        // STP BPDU to the bridge group address.
        if dst == [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00] {
            if bridge.stp_state != 0 {
                handle_bpdu(&bridge_name, port.ifindex, frame);
            }
            return Consumed;
        }
        // VLAN filtering: tagged frame VID must match the port
        // PVID or the bridge default PVID.
        if bridge.vlan_filtering != 0 && frame.len() >= 18 && frame[12..14] == [0x81, 0x00] {
            let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
            let pvid = bridge
                .ports
                .iter()
                .find(|p| p.ifindex == port.ifindex)
                .map_or(bridge.vlan_default_pvid, |p| p.pvid);
            if vid != 0 && vid != pvid && vid != bridge.vlan_default_pvid {
                return Consumed;
            }
        }
        // A port learns in the learning state and forwards in the
        // forwarding one; others take no data.
        let own = bridge.ports.iter().find(|p| p.ifindex == port.ifindex);
        let (state, learning) = own.map_or((BR_STATE_DISABLED, false), |p| {
            (p.state, p.has(port::BR_LEARNING))
        });
        if !matches!(state, BR_STATE_LEARNING | BR_STATE_FORWARDING) {
            return Consumed;
        }
        let src: [u8; 6] = frame[6..12].try_into().unwrap();
        // The tables are shared with `bridge`: a just-learned destination
        // forwards.
        if learning {
            learn(&bridge, src, port.ifindex);
        }
        snoop_igmp(
            &bridge,
            port.ifindex,
            untagged.as_deref().unwrap_or(&frame[..]),
        );
        if state == BR_STATE_LEARNING {
            return Consumed;
        }
    }
    let local = forward(&bridge, frame, port.ifindex, crate::TxMeta::plain());
    if local && dev.link_up {
        let multicast = frame.first().is_some_and(|b| b & 1 != 0);
        let bytes = frame.len().saturating_sub(crate::pkt::ETH_HDR_LEN) as u64;
        crate::tcp_stack::rx_handler_meta(Some(&dev), &bridge_name, frame, meta, queue, false);
        iface::note_rx_frame(&bridge_name, bytes, multicast);
    }
    Consumed
}

fn bridge_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    bridge_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `br_dev_xmit`: transmit on the bridge device through the FDB.
fn bridge_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() {
        return Err(());
    }
    let bridge = BRIDGES
        .lock()
        .iter()
        .find(|b| b.id == cookie)
        .cloned()
        .ok_or(())?;
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        iface::note_tx_dropped(&bridge.name, 1);
        return Err(());
    }
    let _local = forward(&bridge, frame, 0, meta);
    Ok(())
}

fn bridge_open_stop(name: &str, up: bool) -> Result<(), i32> {
    if !is_bridge_master(name) {
        return Ok(());
    }
    if up {
        refresh_carrier(name);
    } else {
        iface::set_link_metadata(name, false, None, None);
    }
    Ok(())
}

/// Every bridge, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = BRIDGES.lock().iter().map(|b| b.name.clone()).collect();
    for name in names {
        let _ = bridge_dellink(&name);
    }
}

/// BPDU handling (`br_stp_rcv`): parse root ID / path cost from a
/// configuration BPDU; a superior root elects this port as root
/// port and blocks other ports that hear a superior BPDU.
fn handle_bpdu(bridge_name: &str, port_ifindex: u32, frame: &[u8]) {
    // LLC header (3) + STP: protocol 2, version 1, type 1, flags 1,
    // root id 8, root path cost 4, bridge id 8, port id 2, ...
    if frame.len() < 14 + 3 + 35 {
        return;
    }
    let bpdu = &frame[14 + 3..];
    if bpdu[0..2] != [0, 0] {
        return;
    }
    let mut root_id = [0u8; 8];
    root_id.copy_from_slice(&bpdu[5..13]);
    let root_cost = u32::from_be_bytes(bpdu[13..17].try_into().unwrap());
    let designated = port::Designated {
        root: root_id,
        cost: root_cost,
        bridge: bpdu[17..25].try_into().unwrap(),
        port: u16::from_be_bytes([bpdu[25], bpdu[26]]),
    };
    let link_cost = port::port_cost(iface::lookup_ifindex(port_ifindex).as_ref());
    let mut g = BRIDGES.lock();
    let Some(bridge) = g.iter_mut().find(|b| b.name == bridge_name) else {
        return;
    };
    let own_id = bridge.bridge_id(iface::lookup(bridge_name).map_or([0; 6], |d| d.mac));
    // Root-port election (`br_stp_become_root_bridge` /
    // designated-port comparison): the candidate cost is the
    // advertised root path cost plus this port's own path cost;
    // ties on root ID and cost break on the lower port priority,
    // then the lower ifindex.
    let Some(port) = bridge.ports.iter_mut().find(|p| p.ifindex == port_ifindex) else {
        return;
    };
    if port.state == BR_STATE_DISABLED {
        return;
    }
    if port.has(port::BR_BPDU_GUARD) {
        // "BPDU received on blocked port".
        port.state = BR_STATE_DISABLED;
        return;
    }
    let port_cost = port.admin_cost.unwrap_or(link_cost);
    let port_priority = port.priority;
    let root_block = port.has(port::BR_ROOT_BLOCK);
    let candidate_cost = root_cost.saturating_add(port_cost);
    let current_root_priority = bridge
        .ports
        .iter()
        .find(|p| p.ifindex == bridge.root_port)
        .map_or(u16::MAX, |p| p.priority);
    let better_path = bridge.root_id == [0; 8]
        || root_id < bridge.root_id
        || (root_id == bridge.root_id
            && (candidate_cost < bridge.root_path_cost
                || (candidate_cost == bridge.root_path_cost
                    && (port_priority < current_root_priority
                        || (port_priority == current_root_priority
                            && port_ifindex < bridge.root_port)))));
    if root_id < own_id && better_path {
        if root_block {
            // `br_root_port_block`: "tried to become root port (blocked)".
            let port = bridge.ports.iter_mut().find(|p| p.ifindex == port_ifindex);
            if let Some(port) = port {
                port.state = BR_STATE_LISTENING;
            }
            return;
        }
        bridge.root_id = root_id;
        bridge.root_port = port_ifindex;
        bridge.root_path_cost = candidate_cost;
        bridge.topology_change = true;
        for port in bridge.ports.iter_mut() {
            if port.ifindex == port_ifindex {
                port.designated = Some(designated);
            }
            port.state = if port.ifindex == port_ifindex {
                BR_STATE_FORWARDING
            } else if port.state == BR_STATE_FORWARDING {
                // Non-root ports that also hear the superior root
                // block in handle_bpdu via the branch below; keep
                // forwarding until then (designated-port election
                // simplified to first-heard).
                BR_STATE_FORWARDING
            } else {
                port.state
            };
        }
    } else if bridge.root_id != [0; 8]
        && root_id == bridge.root_id
        && port_ifindex != bridge.root_port
    {
        // Superior/equal root heard on a non-root port: block it
        // to break the loop.
        if let Some(port) = bridge.ports.iter_mut().find(|p| p.ifindex == port_ifindex) {
            port.state = BR_STATE_BLOCKING;
            port.designated = Some(designated);
        }
    }
}

/// IGMP snooping (`br_multicast_ipv4_rcv`): membership reports
/// join the port to the group; leaves remove it.
fn snoop_igmp(bridge: &Bridge, port_ifindex: u32, frame: &[u8]) {
    if frame.len() < 14 + 20 + 8 || frame[12..14] != [0x08, 0x00] {
        return;
    }
    let ip = &frame[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ip[9] != 2 || ip.len() < ihl + 8 {
        return;
    }
    let igmp = &ip[ihl..];
    let group = [igmp[4], igmp[5], igmp[6], igmp[7]];
    if group[0] & 0xf0 != 0xe0 {
        return;
    }
    let mac = [0x01, 0x00, 0x5e, group[1] & 0x7f, group[2], group[3]];
    if bridge.mcast_snooping == 0 {
        return;
    }
    match igmp[0] {
        0x16 | 0x12 | 0x22 => {
            // Membership report: join. `br_multicast_new_group`: a full
            // table turns snooping off, and groups are flooded.
            if !bridge.mdb.join(mac, port_ifindex, l2_fdb::now_ms()) {
                if let Some(b) = BRIDGES.lock().iter_mut().find(|b| b.id == bridge.id) {
                    b.mcast_snooping = 0;
                }
            }
        }
        0x17 => bridge.mdb.leave(&mac, port_ifindex),
        _ => {}
    }
}

/// FDB add (`RTM_NEWNEIGH` bridge family / `bridge fdb add`).
pub fn fdb_add(
    bridge_name: &str,
    mac: [u8; 6],
    port_ifindex: u32,
    is_static: bool,
) -> Result<(), i32> {
    fdb_of(bridge_name)
        .ok_or(ENODEV)?
        .set(mac, port_ifindex, is_static, FdbLimits::default());
    Ok(())
}

/// The table of a bridge.
fn fdb_of(bridge_name: &str) -> Option<Arc<Fdb<u32>>> {
    BRIDGES
        .lock()
        .iter()
        .find(|b| b.name == bridge_name)
        .map(|b| b.fdb.clone())
}

/// FDB delete (`bridge fdb del`).
pub fn fdb_del(bridge_name: &str, mac: [u8; 6]) -> Result<(), i32> {
    if fdb_of(bridge_name).ok_or(ENODEV)?.remove(&mac) {
        Ok(())
    } else {
        Err(2)
    }
}

/// FDB dump (`bridge fdb show`): (mac, port ifindex, static).
pub fn fdb_dump(bridge_name: &str) -> Vec<([u8; 6], u32, bool)> {
    let Some(fdb) = fdb_of(bridge_name) else {
        return Vec::new();
    };
    fdb.dump()
        .into_iter()
        .map(|(mac, e)| (mac, e.dst, e.is_static))
        .collect()
}

/// `br_fdb_cleanup` and the group timers of every bridge
/// ([`crate::l2_fdb`]'s periodic work).
pub(crate) fn age_tables(now_ms: u64) {
    if !active() {
        return;
    }
    let tables: Vec<_> = BRIDGES
        .lock()
        .iter()
        .map(|b| (b.fdb.clone(), b.mdb.clone(), u64::from(b.ageing_time) * 10))
        .collect();
    for (fdb, mdb, ageing_ms) in tables {
        // `has_expired` with an ageing time of 0 is always true.
        fdb.age(now_ms, ageing_ms.max(1));
        mdb.age(now_ms);
    }
}

/// Periodic bridge work: table ageing + STP hello BPDU emission.
pub fn bridge_tick(now_ms: u64) {
    age_tables(now_ms);
    let mut hellos: Vec<(String, Vec<u8>)> = Vec::new();
    {
        let g = BRIDGES.lock();
        for bridge in g.iter() {
            if bridge.stp_state != 0 {
                // Hello BPDU out every forwarding port.
                let dev_mac = iface::lookup(&bridge.name).map_or([0; 6], |d| d.mac);
                for port in &bridge.ports {
                    if port.state != BR_STATE_FORWARDING {
                        continue;
                    }
                    let mut frame = alloc::vec![0u8; 14 + 3 + 35];
                    frame[..6].copy_from_slice(&[0x01, 0x80, 0xc2, 0, 0, 0]);
                    frame[6..12].copy_from_slice(&dev_mac);
                    frame[12..14].copy_from_slice(&38u16.to_be_bytes());
                    frame[14..17].copy_from_slice(&[0x42, 0x42, 0x03]);
                    let bpdu = &mut frame[17..];
                    bpdu[2] = 0; // version
                    bpdu[3] = 0; // config BPDU
                    let root = if bridge.root_id == [0; 8] {
                        bridge.bridge_id(dev_mac)
                    } else {
                        bridge.root_id
                    };
                    bpdu[5..13].copy_from_slice(&root);
                    bpdu[13..17].copy_from_slice(&bridge.root_path_cost.to_be_bytes());
                    bpdu[17..19].copy_from_slice(&bridge.priority.to_be_bytes());
                    bpdu[19..25].copy_from_slice(&dev_mac);
                    bpdu[25..27].copy_from_slice(&port.port_id().to_be_bytes());
                    hellos.push((port.name.clone(), frame));
                }
            }
        }
    }
    for (port_name, frame) in hellos {
        if let Some(dev) = iface::lookup(&port_name) {
            let _ = dev.xmit_meta_info(&frame, crate::TxMeta::plain(), iface::TxSkbInfo::default());
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_bridge() -> TestResult {
        // FDB learn/forward decision without devices: unknown floods
        // (local=true), known forwards (local=false).
        let bridge = Bridge {
            id: 0,
            name: String::from("br-smoke-nonexistent"),
            forward_delay: DEFAULT_FORWARD_DELAY,
            hello_time: DEFAULT_HELLO_TIME,
            max_age: DEFAULT_MAX_AGE,
            ageing_time: DEFAULT_AGEING_TIME,
            stp_state: 0,
            priority: DEFAULT_PRIORITY,
            group_fwd_mask: 0,
            mcast_snooping: 1,
            mcast_querier: 0,
            vlan_filtering: 0,
            vlan_default_pvid: 1,
            root_id: [0; 8],
            root_port: 0,
            root_path_cost: 0,
            topology_change: false,
            ports: Vec::new(),
            fdb: Arc::new(Fdb::new()),
            fdb_max_learned: 0,
            mdb: Arc::new(Mdb::new()),
        };
        learn(&bridge, [0x02, 0, 0, 0, 0, 9], 77);
        let mut frame = [0u8; 14];
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 9]);
        if forward(&bridge, &frame, 1, crate::TxMeta::plain()) {
            return TestResult::Fail("known dst must not deliver locally");
        }
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 8]);
        if !forward(&bridge, &frame, 1, crate::TxMeta::plain()) {
            return TestResult::Fail("unknown dst must flood");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/bridge", smoke_bridge);

    const NAME: &str = "brfdbt0";

    fn result(run: Result<(), &'static str>) -> TestResult {
        let _ = bridge_dellink(NAME);
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    fn create(data: Option<&[u8]>) -> Result<Bridge, &'static str> {
        let _ = bridge_dellink(NAME);
        let req = LinkReq {
            ifname: Some(NAME),
            ..LinkReq::default()
        };
        bridge_newlink(&req, data).map_err(|_| "could not create the bridge")?;
        bridge_by_name(NAME).ok_or("the bridge is gone")
    }

    fn mac(i: u8) -> [u8; 6] {
        [0x02, 0, 0, 0xfd, 0, i]
    }

    /// `IFLA_BR_FDB_MAX_LEARNED` limits what a bridge learns,
    /// `IFLA_BR_FDB_N_LEARNED` reports it and cannot be set, and learned
    /// addresses leave after `IFLA_BR_AGEING_TIME`.
    fn smoke_bridge_fdb_limit_and_ageing() -> TestResult {
        result((|| -> Result<(), &'static str> {
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_BR_FDB_MAX_LEARNED, &2u32.to_ne_bytes());
            let bridge = create(Some(&data))?;
            for i in 1..=5 {
                learn(&bridge, mac(i), 77);
            }
            fdb_add(NAME, mac(9), 78, true).map_err(|_| "static entry")?;
            if fdb_dump(NAME).len() != 3 {
                return Err("want two learned addresses and the static entry");
            }
            let info = bridge_fill_info(NAME).ok_or("no link info")?;
            let mut want = Vec::new();
            put_attr(&mut want, IFLA_BR_FDB_N_LEARNED, &2u32.to_ne_bytes());
            put_attr(&mut want, IFLA_BR_FDB_MAX_LEARNED, &2u32.to_ne_bytes());
            if !info.windows(want.len()).any(|w| w == want) {
                return Err("the limit and the count are not reported");
            }
            let mut set = Vec::new();
            put_attr(&mut set, IFLA_BR_FDB_N_LEARNED, &2u32.to_ne_bytes());
            if bridge_changelink(NAME, Some(&set)) != Err(EINVAL) {
                return Err("the count must not be settable");
            }
            let now = l2_fdb::now_ms();
            age_tables(now + 290_000);
            if fdb_dump(NAME).len() != 3 {
                return Err("an address left before 300 seconds");
            }
            age_tables(now + 301_000);
            if fdb_dump(NAME) != [(mac(9), 78, true)] {
                return Err("want only the static entry after 300 seconds");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_fdb_limit_and_ageing);

    /// An IGMPv2 membership report for `239.1.hi.lo`.
    fn report(i: u16) -> [u8; 14 + 20 + 8] {
        let mut frame = [0u8; 42];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[23] = 2;
        frame[34] = 0x16;
        let [hi, lo] = i.to_be_bytes();
        frame[38..42].copy_from_slice(&[239, 1, hi, lo]);
        frame
    }

    /// `br_multicast_new_group`: a bridge keeps `BR_MULTICAST_DEFAULT_HASH_MAX`
    /// groups and turns snooping off when one more is reported. A group no
    /// port reports any more leaves.
    fn smoke_bridge_multicast_groups_are_bounded() -> TestResult {
        result((|| -> Result<(), &'static str> {
            let bridge = create(None)?;
            for i in 0..MCAST_HASH_MAX as u16 {
                snoop_igmp(&bridge, 77, &report(i));
            }
            let snooping = || bridge_by_name(NAME).map(|b| b.mcast_snooping);
            let groups = || bridge.mdb.groups.lock().len();
            if groups() != MCAST_HASH_MAX || snooping() != Some(1) {
                return Err("the groups up to the limit were not kept");
            }
            snoop_igmp(&bridge, 78, &report(0));
            if bridge.mdb.members(&[0x01, 0, 0x5e, 1, 0, 0]) != Some(alloc::vec![77, 78]) {
                return Err("a port could not join a known group of a full table");
            }
            snoop_igmp(&bridge, 77, &report(MCAST_HASH_MAX as u16));
            if groups() != MCAST_HASH_MAX || snooping() != Some(0) {
                return Err("a full table must turn snooping off and take no more");
            }
            age_tables(l2_fdb::now_ms() + MCAST_MEMBERSHIP_INTERVAL_MS + 1_000);
            if groups() != 0 {
                return Err("memberships outlived the membership interval");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_multicast_groups_are_bounded);
}
