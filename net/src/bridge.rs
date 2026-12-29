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
//! PVID. The spanning tree protocol and the states of the ports are in
//! [`stp`]. VLAN filtering drops tagged frames whose VID is not the ingress port PVID / bridge default PVID
//! set. Multicast snooping learns IGMP memberships and forwards
//! group traffic only to member ports (plus local); a membership
//! leaves when no report renewed it for the membership interval, and
//! snooping turns itself off when the group table is full. Learned
//! FDB entries age out after `ageing_time` (300 s by default) and are
//! limited by `fdb_max_learned` ([`crate::l2_fdb`]);
//! `fdb_add`/`fdb_dump` back the bridge-family neighbour operations.
//! The options of a port are in [`port`].

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbArc, TcbString};
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::l2_fdb::{self, Fdb, FdbLimits};
use crate::macvlan::port::xmit_lower;
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps, RtnlSlaveOps};
use crate::rtnl::{rtnl_lock, rtnl_trylock, wait_for};

mod port;
mod stp;
mod sysfs;
pub(crate) use port::{default_pvid, port_info, set_port_attrs, set_port_state};
pub(crate) use sysfs::renamed as sysfs_renamed;
pub use sysfs::{
    brport_sysfs_show, brport_sysfs_store, install_port_sysfs_hook, BRPORT_SYSFS_ATTRS,
};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EBUSY: i32 = 16;
const ELOOP: i32 = 40;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

/// `NET_ADDR_*`.
const NET_ADDR_RANDOM: u8 = 1;
const NET_ADDR_SET: u8 = 3;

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

/// The defaults of `br_dev_setup`, in milliseconds.
const DEFAULT_TIMES: stp::Times = stp::Times {
    max_age: 20_000,
    hello_time: 2_000,
    forward_delay: 15_000,
};
const DEFAULT_AGEING_TIME: u64 = 300_000;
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
    uid: DevUid,
    name: TcbString,
    /// `p->port_no`.
    port_no: u16,
    state: u8,
    /// `p->flags`: `BR_*` of [`port`].
    flags: u32,
    pvid: u16,
    /// It follows the link's speed until it is set (`BR_ADMIN_COST`).
    path_cost: u32,
    admin_cost: bool,
    priority: u16,
    /// What the best BPDU on this link says, which may be the port's own.
    designated_root: stp::BridgeId,
    designated_cost: u32,
    designated_bridge: stp::BridgeId,
    designated_port: u16,
    /// When the root bridge sent that, in milliseconds.
    designated_age: u64,
    topology_change_ack: bool,
    config_pending: bool,
    /// The timers of [`stp`]: when they expire.
    message_age_timer: Option<u64>,
    forward_delay_timer: Option<u64>,
    hold_timer: Option<u64>,
    rx: RxRefs,
}

#[derive(Clone, Debug)]
struct Bridge {
    id: u64,
    name: TcbString,
    /// `br->dev->flags & IFF_UP`.
    up: bool,
    /// `BR_KERNEL_STP`, else `BR_NO_STP`.
    stp: bool,
    /// The priority and the address of the bridge.
    bridge_id: stp::BridgeId,
    /// The root bridge, what the way there costs, and the number of the port
    /// that leads there: 0 on the root bridge.
    designated_root: stp::BridgeId,
    root_path_cost: u32,
    root_port: u16,
    /// The times the root bridge gave, and the ones set here
    /// (`br->bridge_max_age` and so on), which count when it is the root.
    times: stp::Times,
    own_times: stp::Times,
    /// Likewise; the first is shorter while the topology changes.
    ageing_time: u64,
    own_ageing_time: u64,
    topology_change: bool,
    topology_change_detected: bool,
    /// The timers of [`stp`]: when they expire.
    hello_timer: Option<u64>,
    tcn_timer: Option<u64>,
    topology_change_timer: Option<u64>,
    /// Whether a port forwards, which is the carrier the device is to have.
    carrier: bool,
    group_fwd_mask: u16,
    mcast_snooping: u8,
    mcast_querier: u8,
    vlan_filtering: u8,
    vlan_default_pvid: u16,
    ports: TcbChunks<Port>,
    /// `br->fdb_hash_tbl`: MAC to port. Shared with the per-frame copies of this
    /// structure.
    fdb: TcbArc<Fdb<DevUid>>,
    /// `br->fdb_max_learned`; 0 is no limit.
    fdb_max_learned: u32,
    /// `br->mdb_hash_tbl`, shared likewise.
    mdb: TcbArc<Mdb>,
}

impl Bridge {
    /// `br_dev_setup`. The identifier has the address `mac`: zero until the
    /// first port joins, whatever the device has, unless one was given.
    fn new(id: u64, name: &str, mac: [u8; 6]) -> Self {
        let mut bridge_id = [0u8; 8];
        bridge_id[..2].copy_from_slice(&DEFAULT_PRIORITY.to_be_bytes());
        bridge_id[2..].copy_from_slice(&mac);
        Self {
            id,
            name: TcbString::copy_from_str(name),
            up: false,
            stp: false,
            bridge_id,
            designated_root: bridge_id,
            root_path_cost: 0,
            root_port: 0,
            times: DEFAULT_TIMES,
            own_times: DEFAULT_TIMES,
            ageing_time: DEFAULT_AGEING_TIME,
            own_ageing_time: DEFAULT_AGEING_TIME,
            topology_change: false,
            topology_change_detected: false,
            hello_timer: None,
            tcn_timer: None,
            topology_change_timer: None,
            carrier: false,
            group_fwd_mask: 0,
            mcast_snooping: 1,
            mcast_querier: 0,
            vlan_filtering: 0,
            vlan_default_pvid: 1,
            ports: TcbChunks::new(),
            fdb: TcbArc::new(Fdb::new()),
            fdb_max_learned: 0,
            mdb: TcbArc::new(Mdb::new()),
        }
    }

    /// `hold_time`: how long a learned address stays.
    fn hold_time(&self) -> u64 {
        if self.topology_change {
            self.times.forward_delay
        } else {
            self.ageing_time
        }
    }
}

/// The ports a report for a group came from, with the time of the last
/// one (monotonic milliseconds) and whether an administrator put the
/// port in the group (`MDB_PERMANENT`, which does not age).
type Members = TcbVec<(DevUid, u64, bool)>;

/// Multicast snooping: the known groups, by group address as Linux
/// keeps them (`br_mdb_entry`); a frame's group MAC finds its groups
/// by the address it was derived from.
#[derive(Debug)]
struct Mdb {
    groups: IrqSafeSpinLock<TcbMap<[u8; 4], Members>>,
}

/// The group MAC of an IPv4 multicast group.
fn group_mac(group: &[u8; 4]) -> [u8; 6] {
    [0x01, 0x00, 0x5e, group[1] & 0x7f, group[2], group[3]]
}

impl Mdb {
    fn new() -> Self {
        Self {
            groups: IrqSafeSpinLock::new(TcbMap::new()),
        }
    }

    /// The member ports of the groups a frame to `mac` is for.
    fn members(&self, mac: &[u8; 6]) -> Option<Vec<DevUid>> {
        let groups = self.groups.lock();
        let mut ports: Vec<DevUid> = Vec::new();
        for (group, members) in groups.iter() {
            if group_mac(group) == *mac {
                for (port, ..) in members {
                    if !ports.contains(port) {
                        ports.push(*port);
                    }
                }
            }
        }
        (!ports.is_empty()).then_some(ports)
    }

    /// `br_multicast_ngroups_get`: how many groups a port is a member of.
    fn joined(&self, port: DevUid) -> usize {
        let groups = self.groups.lock();
        groups
            .values()
            .filter(|ports| ports.iter().any(|(p, ..)| *p == port))
            .count()
    }

    /// `br_multicast_add_group`: `false` when the group is new and the table
    /// is full.
    fn join(&self, group: [u8; 4], port: DevUid, now_ms: u64) -> bool {
        self.add(group, port, now_ms, false)
    }

    fn add(&self, group: [u8; 4], port: DevUid, now_ms: u64, permanent: bool) -> bool {
        let mut groups = self.groups.lock();
        if let Some(ports) = groups.get_mut(&group) {
            match ports.iter().position(|(p, ..)| *p == port) {
                Some(at) => {
                    ports[at].1 = now_ms;
                    ports[at].2 |= permanent;
                }
                None => ports.push((port, now_ms, permanent)),
            }
            return true;
        }
        if groups.len() >= MCAST_HASH_MAX {
            return false;
        }
        groups.insert(group, [(port, now_ms, permanent)].into_iter().collect());
        true
    }

    /// Whether `port` was in `group`, and is no more.
    fn remove(&self, group: &[u8; 4], port: DevUid) -> bool {
        let mut groups = self.groups.lock();
        let Some(ports) = groups.get_mut(group) else {
            return false;
        };
        let had = ports.iter().any(|(p, ..)| *p == port);
        ports.retain(|(p, ..)| *p != port);
        if ports.is_empty() {
            groups.remove(group);
        }
        had
    }

    fn leave(&self, group: &[u8; 4], port: DevUid) {
        // A permanent entry is an administrator's; a leave does not
        // take it away.
        let mut groups = self.groups.lock();
        if let Some(ports) = groups.get_mut(group) {
            ports.retain(|(p, _, permanent)| *p != port || *permanent);
            if ports.is_empty() {
                groups.remove(group);
            }
        }
    }

    /// `br_multicast_disable_port`: the port is a member of no group any more.
    fn leave_all(&self, port: DevUid) {
        self.groups.lock().retain(|_, ports| {
            ports.retain(|(p, ..)| *p != port);
            !ports.is_empty()
        });
    }

    /// `br_multicast_port_group_expired`: memberships that no report renewed
    /// leave, and so does a group without members. Permanent ones stay.
    fn age(&self, now_ms: u64) {
        self.groups.lock().retain(|_, ports| {
            ports.retain(|(_, seen, permanent)| {
                *permanent || now_ms.saturating_sub(*seen) < MCAST_MEMBERSHIP_INTERVAL_MS
            });
            !ports.is_empty()
        });
    }

    /// Every group with its ports: (group, port, permanent).
    fn dump(&self) -> Vec<([u8; 4], DevUid, bool)> {
        let groups = self.groups.lock();
        let mut out = TcbChunks::new();
        for (group, ports) in groups.iter() {
            for (port, _, permanent) in ports {
                out.push((*group, *port, *permanent));
            }
        }
        drop(groups);
        out.into_iter().collect()
    }
}

static BRIDGES: IrqSafeSpinLock<TcbVec<Bridge>> = IrqSafeSpinLock::new(TcbVec::new());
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
    let names: Vec<String> = narf_lib::sync::snapshot_pre_reserved(
        || BRIDGES.lock(),
        |bridges| bridges.len(),
        |bridges, names| names.extend(bridges.iter().map(|b| String::from(b.name.as_str()))),
    );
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
        .map(|b| String::from(b.name.as_str()))
}

fn bridge_by_name(name: &str) -> Option<Bridge> {
    BRIDGES.lock().iter().find(|b| b.name == name).cloned()
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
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
            IFLA_BR_STP_STATE => data.stp_state = Some(u32v(value)?),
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

/// `br_changelink`, in its order: what stands before a refused value is set.
fn change(stp: &mut stp::Stp<'_>, data: &BridgeData) -> Result<(), i32> {
    if let Some(v) = data.forward_delay {
        stp.set_forward_delay(v)?;
    }
    if let Some(v) = data.hello_time {
        stp.set_hello_time(v)?;
    }
    if let Some(v) = data.max_age {
        stp.set_max_age(v)?;
    }
    if let Some(v) = data.ageing_time {
        stp.set_ageing_time(v);
    }
    if let Some(v) = data.stp_state {
        stp.set_enabled(v != 0);
    }
    if let Some(v) = data.priority {
        stp.set_bridge_priority(v);
    }
    let bridge = &mut *stp.br;
    if let Some(v) = data.vlan_filtering {
        bridge.vlan_filtering = v;
    }
    if let Some(v) = data.vlan_default_pvid {
        bridge.vlan_default_pvid = v;
    }
    if let Some(v) = data.group_fwd_mask {
        // `BR_GROUPFWD_RESTRICTED`: BPDUs, pause frames and LACPDUs.
        if v & 0x7 != 0 {
            return Err(EINVAL);
        }
        bridge.group_fwd_mask = v;
    }
    if let Some(v) = data.mcast_snooping {
        bridge.mcast_snooping = v;
    }
    if let Some(v) = data.mcast_querier {
        bridge.mcast_querier = v;
    }
    if let Some(v) = data.fdb_max_learned {
        bridge.fdb_max_learned = v;
    }
    Ok(())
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
    let parsed = data.map(parse_data).transpose()?.is_some();
    let pattern = req.ifname.unwrap_or("bridge%d");
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = req.address.unwrap_or_else(|| random_mac(id));
    let name = iface::try_register_with_context(
        req.dev_net(),
        pattern,
        mac,
        id,
        bridge_xmit_ctx,
        req.ifindex,
    )?;
    iface::set_send_info(&name, id, bridge_hard_start_xmit);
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
    // `eth_hw_addr_random`, or `rtnl_create_link` with an IFLA_ADDRESS.
    let _ = iface::with_features(&name, |e| {
        e.addr_assign_type = if req.address.is_some() {
            NET_ADDR_SET
        } else {
            NET_ADDR_RANDOM
        };
    });
    {
        let mut g = lock_with_spare(|| BRIDGES.lock(), 1);
        // `br_dev_newlink`: only IFLA_ADDRESS goes into the identifier.
        g.push(Bridge::new(id, &name, req.address.unwrap_or_default()));
        NR_BRIDGES.store(g.len(), Ordering::Release);
    }
    sysfs::sync(&name);
    if parsed {
        if let Err(e) = bridge_changelink(&name, data) {
            let _ = bridge_dellink(&name);
            return Err(e);
        }
    }
    Ok(name)
}

fn bridge_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let data = data.map(parse_data).transpose()?.unwrap_or_default();
    let _rtnl = rtnl_lock();
    stp::with(|b| b.name == name, |stp| change(stp, &data)).ok_or(ENODEV)??;
    if data.fdb_flush {
        fdb_of(name).ok_or(ENODEV)?.retain(|e| e.is_static);
    }
    Ok(())
}

/// `br_dev_delete`: the ports leave, and the bridge keeps its address.
fn bridge_dellink(name: &str) -> Result<(), i32> {
    let bridge = bridge_by_name(name).ok_or(ENODEV)?;
    for port in bridge.ports.iter() {
        let _ = del_nbp(name, &port.name, true);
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
    let now = stp::now_ms();
    let mut out = Vec::new();
    for (kind, timer) in [
        (IFLA_BR_HELLO_TIMER, bridge.hello_timer),
        (IFLA_BR_TCN_TIMER, bridge.tcn_timer),
        (IFLA_BR_TOPOLOGY_CHANGE_TIMER, bridge.topology_change_timer),
    ] {
        put_attr(&mut out, kind, &stp::timer_value(timer, now).to_ne_bytes());
    }
    // `jiffies_to_clock_t`: USER_HZ is 100.
    for (kind, ms) in [
        (IFLA_BR_FORWARD_DELAY, bridge.times.forward_delay),
        (IFLA_BR_HELLO_TIME, bridge.times.hello_time),
        (IFLA_BR_MAX_AGE, bridge.times.max_age),
        (IFLA_BR_AGEING_TIME, bridge.ageing_time),
    ] {
        put_attr(&mut out, kind, &((ms / 10) as u32).to_ne_bytes());
    }
    put_attr(
        &mut out,
        IFLA_BR_STP_STATE,
        &u32::from(bridge.stp).to_ne_bytes(),
    );
    let priority = u16::from_be_bytes([bridge.bridge_id[0], bridge.bridge_id[1]]);
    put_attr(&mut out, IFLA_BR_PRIORITY, &priority.to_ne_bytes());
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
    put_attr(&mut out, IFLA_BR_ROOT_ID, &bridge.designated_root);
    put_attr(&mut out, IFLA_BR_BRIDGE_ID, &bridge.bridge_id);
    put_attr(&mut out, IFLA_BR_ROOT_PORT, &bridge.root_port.to_ne_bytes());
    put_attr(
        &mut out,
        IFLA_BR_ROOT_PATH_COST,
        &bridge.root_path_cost.to_ne_bytes(),
    );
    put_attr(
        &mut out,
        IFLA_BR_TOPOLOGY_CHANGE,
        &[u8::from(bridge.topology_change)],
    );
    put_attr(
        &mut out,
        IFLA_BR_TOPOLOGY_CHANGE_DETECTED,
        &[u8::from(bridge.topology_change_detected)],
    );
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
    get_link_net: |_| None,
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

/// `br_stp_recalculate_bridge_id` and the NETDEV_CHANGEADDR its callers send:
/// a bridge that was given no address has the lowest one of its ports.
fn recalculate_address(name: &str) {
    if iface::lookup(name).is_none_or(|dev| dev.addr_assign_type == NET_ADDR_SET) {
        return;
    }
    let address = |uid| iface::lookup_uid(uid).map(|port| port.mac);
    let changed = stp::with(|b| b.name == name, |stp| stp.recalculate_bridge_id(address));
    let Some(mac) = changed.flatten() else {
        return;
    };
    adopt_address(name, mac);
}

/// Give bridge `name` the address `mac` its identifier has by now. An address
/// that was set meanwhile stays, and goes back into the identifier: `ip link
/// set <bridge> address` does not hold rtnl.
fn adopt_address(name: &str, mac: [u8; 6]) {
    let set = iface::with_features(name, |e| {
        if e.addr_assign_type == NET_ADDR_SET {
            return Some(e.mac);
        }
        e.mac = mac;
        None
    });
    match set {
        Ok(None) => {}
        Ok(Some(own)) => {
            stp::with(
                |b| b.name == name,
                |stp| {
                    if stp.br.bridge_id[2..] != own {
                        stp.change_bridge_id(own);
                    }
                },
            );
            return;
        }
        Err(_) => return,
    }
    let Some(dev) = iface::lookup(name) else {
        return;
    };
    nn::call_netdevice_notifiers(nn::NETDEV_CHANGEADDR, &dev);
    crate::netlink_route::rtnetlink_event(nn::NETDEV_CHANGEADDR, &dev);
}

/// The references on a device's receive mode that a bridge port holds.
#[derive(Clone, Copy, Debug, Default)]
struct RxRefs {
    allmulti: bool,
    promisc: bool,
}

impl RxRefs {
    /// `dev_set_allmulti` and `br_port_set_promisc`: the bridge needs the
    /// frames for all stations behind its other ports. A driver that cannot do
    /// it does not stop Linux, so it does not stop the port here either.
    fn take(port: &NetIfaceSnapshot) -> Self {
        let (ns, ifindex) = (port.net_ns_id, port.ifindex);
        Self {
            allmulti: iface::dev_rx_mode_ref(ns, ifindex, true, 1).is_ok(),
            promisc: iface::dev_rx_mode_ref(ns, ifindex, false, 1).is_ok(),
        }
    }

    /// `nbp_delete_promisc`.
    fn give_back(self, port: &NetIfaceSnapshot) {
        let (ns, ifindex) = (port.net_ns_id, port.ifindex);
        if self.allmulti {
            let _ = iface::dev_rx_mode_ref(ns, ifindex, true, -1);
        }
        if self.promisc {
            let _ = iface::dev_rx_mode_ref(ns, ifindex, false, -1);
        }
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
    // "Don't allow bridging non-ethernet like devices."
    if port.hatype() != crate::raw_sock::ARPHRD_ETHER || !valid_ether_addr(&port.mac) {
        return Err(EINVAL);
    }
    if is_bridge_master(port_name) {
        link_ops::set_extack("Can not enslave a bridge to a bridge");
        return Err(ELOOP);
    }
    if port.net_ns_id != bridge_dev.net_ns_id {
        return Err(EINVAL);
    }
    if bridge_of_port(port_name).is_some()
        || crate::netdev_adj::netdev_master_upper_dev_get(port.uid).is_some()
    {
        link_ops::set_extack("bridge: port already has a master");
        return Err(EBUSY);
    }
    iface::netdev_rx_handler_register(port_name, br_handle_frame)?;
    if let Err(e) = crate::netdev_adj::netdev_master_upper_dev_link(&port, &bridge_dev) {
        iface::netdev_rx_handler_unregister(port_name);
        return Err(e);
    }
    let rx = RxRefs::take(&port);
    let leave = || {
        iface::netdev_rx_handler_unregister(port_name);
        crate::netdev_adj::netdev_upper_dev_unlink(&port, &bridge_dev);
        rx.give_back(&port);
    };
    // "Ask for permission to use this MAC address now, even if we don't end up
    // choosing it below."
    if bridge_dev.addr_assign_type != NET_ADDR_SET {
        if let Err(e) = iface::netif_pre_changeaddr(&bridge_dev, port.mac) {
            leave();
            return Err(e);
        }
    }
    let joined = stp::with(
        |b| b.name == bridge_name,
        |stp| {
            Port::new(stp.br, &port).map(|mut new| {
                new.rx = rx;
                stp.add_port(new);
            })
        },
    )
    .unwrap_or(Err(ENODEV));
    if let Err(e) = joined {
        leave();
        return Err(e);
    }
    sysfs::sync(port_name);
    recalculate_address(bridge_name);
    port::carrier_check(port.uid);
    recompute_features(bridge_name);
    crate::netlink_route::bridge::ifinfo_notify(crate::netlink_route::RTM_NEWLINK, port.uid);
    Ok(())
}

/// `br_del_if`: release `port_name` from bridge `bridge_name`.
pub fn remove_port(bridge_name: &str, port_name: &str) -> Result<(), i32> {
    del_nbp(bridge_name, port_name, true)?;
    recalculate_address(bridge_name);
    Ok(())
}

/// `br_device_event` NETDEV_UNREGISTER for device `name`, which goes away but
/// is still registered. Not part of [`iface::unregister`], which is on the
/// kernel's deepest call path.
#[inline(never)]
pub(crate) fn port_unregister(name: &str) {
    if let Some(bridge) = bridge_of_port(name) {
        if del_nbp(&bridge, name, false).is_ok() {
            recalculate_address(&bridge);
        }
    }
}

/// `br_features_recompute`: the bridge takes the work that some port can do.
/// For a port that cannot, [`xmit_lower`] does it.
fn recompute_features(bridge_name: &str) {
    let ports: Vec<DevUid> = {
        let g = BRIDGES.lock();
        let Some(bridge) = g.iter().find(|b| b.name == bridge_name) else {
            return;
        };
        bridge.ports.iter().map(|p| p.uid).collect()
    };
    let offloads = ports
        .into_iter()
        .filter_map(iface::lookup_uid)
        .fold(crate::OffloadCapabilities::NONE, |all, port| {
            all.either(port.offloads)
        });
    iface::set_offloads(bridge_name, offloads);
}

/// `del_nbp`. A device that does not `stay` keeps its receive mode, which goes
/// with it: its driver may have let go of the hardware already.
fn del_nbp(bridge_name: &str, port_name: &str, stay: bool) -> Result<(), i32> {
    let uid = {
        let g = BRIDGES.lock();
        let bridge = g.iter().find(|b| b.name == bridge_name).ok_or(ENODEV)?;
        let port = bridge.ports.iter().find(|p| p.name == port_name);
        port.ok_or(EINVAL)?.uid
    };
    let disable = |stp: &mut stp::Stp<'_>| {
        if let Some(at) = stp.port_of(uid) {
            stp.disable_port(at);
        }
    };
    stp::with(|b| b.name == bridge_name, disable);
    crate::netlink_route::bridge::ifinfo_notify(crate::netlink_route::RTM_DELLINK, uid);
    let gone = stp::with(
        |b| b.name == bridge_name,
        |stp| {
            disable(stp);
            let rx = stp.port_of(uid).map(|at| stp.br.ports.remove(at).rx);
            (stp.br.fdb.clone(), rx.unwrap_or_default())
        },
    );
    let (fdb, rx) = gone.ok_or(ENODEV)?;
    fdb.retain(|e| e.dst != uid);
    recompute_features(bridge_name);
    sysfs::sync(port_name);
    iface::netdev_rx_handler_unregister(port_name);
    if let Some(port) = iface::lookup_uid(uid) {
        // Files closed for a task that is no more take a tap device away where
        // nothing can yield to the holder of rtnl. Without the lock the link
        // is left to `netdev_unregistered`.
        let rtnl = if stay {
            Some(rtnl_lock())
        } else {
            wait_for(100, rtnl_trylock)
        };
        if let Some(bridge_dev) = iface::lookup(bridge_name).filter(|_| rtnl.is_some()) {
            crate::netdev_adj::netdev_upper_dev_unlink(&port, &bridge_dev);
        }
        drop(rtnl);
        if stay {
            rx.give_back(&port);
        }
    }
    Ok(())
}

/// `br_fdb_update`: `mac` was seen on `port`. A bridge with an
/// ageing time of 0 learns nothing and floods.
fn learn(bridge: &Bridge, mac: [u8; 6], port: DevUid) {
    if mac[0] & 1 != 0 || bridge.hold_time() == 0 {
        return;
    }
    let limits = FdbLimits {
        learned: bridge.fdb_max_learned,
        total: 0,
    };
    bridge.fdb.learn(mac, port, l2_fdb::now_ms(), limits);
}

/// `should_deliver`: whether a frame from port `ingress` ([`DevUid::NONE`] for
/// the bridge device), an isolated one with `isolated`, may leave through `port`.
fn should_deliver(port: &Port, ingress: DevUid, isolated: bool) -> bool {
    (port.uid != ingress || port.has(port::BR_HAIRPIN_MODE))
        && port.state == BR_STATE_FORWARDING
        && !(isolated && port.has(port::BR_ISOLATED))
}

/// Forward `frame` within `bridge`: to the FDB port for the
/// destination, or flood to every port except `ingress`
/// ([`DevUid::NONE`]: the bridge device itself). Returns true when the
/// frame should also be delivered locally on the bridge device.
fn forward(bridge: &Bridge, frame: &[u8], ingress: DevUid, meta: crate::TxMeta) -> bool {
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
        .any(|p| p.uid == ingress && p.has(port::BR_ISOLATED));
    match known {
        Some(uid) => {
            let to = bridge.ports.iter().find(|p| p.uid == uid);
            if to.is_some_and(|p| should_deliver(p, ingress, isolated)) {
                if let Some(dev) = iface::lookup_uid(uid).filter(port_usable) {
                    let _ = xmit_lower(&dev, frame, meta, iface::TxSkbInfo::default());
                }
            }
            false
        }
        None => {
            // Multicast snooping: known group -> members only.
            let members: Option<Vec<DevUid>> = if bridge.mcast_snooping != 0 && dst[0] & 1 != 0 {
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
            let always = members.is_some() || (ingress == DevUid::NONE && flag != port::BR_FLOOD);
            for port in bridge.ports.iter() {
                if !(always || port.has(flag)) || !should_deliver(port, ingress, isolated) {
                    continue;
                }
                if let Some(members) = &members {
                    if !members.contains(&port.uid) {
                        continue;
                    }
                }
                if let Some(dev) = iface::lookup_uid(port.uid) {
                    if port_usable(&dev) {
                        let _ = xmit_lower(&dev, frame, meta, iface::TxSkbInfo::default());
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

/// `is_link_local_ether_addr`: the last byte of a destination among the
/// reserved addresses of IEEE 802.1D (table 7-10), 01-80-C2-00-00-0X.
fn link_local(frame: &[u8]) -> Option<u8> {
    const PREFIX: [u8; 5] = [0x01, 0x80, 0xc2, 0, 0];
    let last = frame.strip_prefix(&PREFIX)?.first()?;
    (last & 0xf0 == 0).then_some(*last)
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
        if !valid_ether_addr(&frame[6..12]) {
            return Consumed;
        }
        if let Some(address) = link_local(frame) {
            let forwards = match address {
                // "If STP is turned off, then must forward to keep loop
                // detection."
                0x00 => !bridge.stp,
                // IEEE MAC (Pause).
                0x01 => return Consumed,
                _ => bridge.group_fwd_mask & (1 << address) != 0,
            };
            if !forwards {
                // `br_handle_local_finish`: the port's own stack gets it.
                let own = bridge.ports.iter().find(|p| p.uid == port.uid);
                if own.is_some_and(|p| {
                    p.has(port::BR_LEARNING)
                        && matches!(p.state, BR_STATE_LEARNING | BR_STATE_FORWARDING)
                }) {
                    let src: [u8; 6] = frame[6..12].try_into().unwrap();
                    learn(&bridge, src, port.uid);
                }
                if address == 0x00 {
                    port::receive_bpdu(&bridge_name, port.uid, frame);
                }
                return Pass(None);
            }
        }
        // VLAN filtering: tagged frame VID must match the port
        // PVID or the bridge default PVID.
        if bridge.vlan_filtering != 0 && frame.len() >= 18 && frame[12..14] == [0x81, 0x00] {
            let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
            let pvid = bridge
                .ports
                .iter()
                .find(|p| p.uid == port.uid)
                .map_or(bridge.vlan_default_pvid, |p| p.pvid);
            if vid != 0 && vid != pvid && vid != bridge.vlan_default_pvid {
                return Consumed;
            }
        }
        // A port learns in the learning state and forwards in the
        // forwarding one; others take no data.
        let own = bridge.ports.iter().find(|p| p.uid == port.uid);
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
            learn(&bridge, src, port.uid);
        }
        snoop_igmp(&bridge, port.uid, untagged.as_deref().unwrap_or(&frame[..]));
        if state == BR_STATE_LEARNING {
            return Consumed;
        }
    }
    // A frame that GRO made of several leaves as those again, cut by the port
    // or for it.
    let long = crate::gso::Merged::of(meta).and_then(|merged| {
        let mut long = frame.to_vec();
        let protocol = crate::raw_sock::tx_protocol(&long);
        let tx = merged.tx(&mut long, crate::pkt::ETH_HDR_LEN, protocol)?;
        Some((long, tx))
    });
    let local = match long {
        Some((long, tx)) => forward(&bridge, &long, port.uid, tx),
        None => {
            let tx = crate::TxMeta {
                csum_valid: meta.csum_unnecessary(),
                ..crate::TxMeta::plain()
            };
            forward(&bridge, frame, port.uid, tx)
        }
    };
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
    let _local = forward(&bridge, frame, DevUid::NONE, meta);
    Ok(())
}

fn bridge_open_stop(name: &str, up: bool) -> Result<(), i32> {
    if !is_bridge_master(name) {
        return Ok(());
    }
    stp::with(
        |b| b.name == name,
        |stp| {
            if up {
                stp.enable_bridge(|port| {
                    iface::lookup_uid(port).is_some_and(|dev| port_usable(&dev))
                });
            } else {
                stp.disable_bridge();
            }
        },
    );
    Ok(())
}

/// Every bridge, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = BRIDGES
        .lock()
        .iter()
        .map(|b| String::from(b.name.as_str()))
        .collect();
    for name in names {
        let _ = bridge_dellink(&name);
    }
}

/// IGMP snooping (`br_multicast_ipv4_rcv`): membership reports
/// join the port to the group; leaves remove it.
fn snoop_igmp(bridge: &Bridge, port: DevUid, frame: &[u8]) {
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
    if bridge.mcast_snooping == 0 {
        return;
    }
    match igmp[0] {
        0x16 | 0x12 | 0x22 => {
            // Membership report: join. `br_multicast_new_group`: a full
            // table turns snooping off, and groups are flooded.
            if !bridge.mdb.join(group, port, l2_fdb::now_ms()) {
                if let Some(b) = BRIDGES.lock().iter_mut().find(|b| b.id == bridge.id) {
                    b.mcast_snooping = 0;
                }
            }
        }
        0x17 => bridge.mdb.leave(&group, port),
        _ => {}
    }
}

/// FDB add (`RTM_NEWNEIGH` bridge family / `bridge fdb add`).
pub fn fdb_add(bridge_name: &str, mac: [u8; 6], port: DevUid, is_static: bool) -> Result<(), i32> {
    fdb_of(bridge_name)
        .ok_or(ENODEV)?
        .set(mac, port, is_static, FdbLimits::default());
    Ok(())
}

/// The table of a bridge.
fn fdb_of(bridge_name: &str) -> Option<TcbArc<Fdb<DevUid>>> {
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

/// FDB dump (`bridge fdb show`): (mac, port, static).
pub fn fdb_dump(bridge_name: &str) -> Vec<([u8; 6], DevUid, bool)> {
    let Some(fdb) = fdb_of(bridge_name) else {
        return Vec::new();
    };
    fdb.dump()
        .into_iter()
        .map(|(mac, e)| (mac, e.dst, e.is_static))
        .collect()
}

/// The multicast table of a bridge.
fn mdb_of(bridge_name: &str) -> Option<TcbArc<Mdb>> {
    BRIDGES
        .lock()
        .iter()
        .find(|b| b.name == bridge_name)
        .map(|b| b.mdb.clone())
}

/// MDB dump (`bridge mdb show`): (group, port, permanent).
pub fn mdb_dump(bridge_name: &str) -> Vec<([u8; 4], DevUid, bool)> {
    mdb_of(bridge_name).map_or_else(Vec::new, |mdb| mdb.dump())
}

/// MDB add (`RTM_NEWMDB` / `bridge mdb add`): a permanent entry.
pub fn mdb_add(bridge_name: &str, group: [u8; 4], port: DevUid) -> Result<(), i32> {
    if mdb_of(bridge_name)
        .ok_or(ENODEV)?
        .add(group, port, l2_fdb::now_ms(), true)
    {
        Ok(())
    } else {
        Err(28) // ENOSPC: the table is full
    }
}

/// MDB delete (`RTM_DELMDB` / `bridge mdb del`).
pub fn mdb_del(bridge_name: &str, group: [u8; 4], port: DevUid) -> Result<(), i32> {
    if mdb_of(bridge_name).ok_or(ENODEV)?.remove(&group, port) {
        Ok(())
    } else {
        Err(2) // ENOENT
    }
}

/// `br_fdb_cleanup` and the group timers of every bridge
/// ([`crate::l2_fdb`]'s periodic work).
pub(crate) fn age_tables(now_ms: u64) {
    if !active() {
        return;
    }
    let tables = narf_lib::sync::snapshot_pre_reserved(
        || BRIDGES.lock(),
        |bridges| bridges.len(),
        |bridges, tables| {
            let of_each = |b: &Bridge| (b.fdb.clone(), b.mdb.clone(), b.hold_time());
            tables.extend(bridges.iter().map(of_each));
        },
    );
    for (fdb, mdb, ageing_ms) in tables {
        // `has_expired` with an ageing time of 0 is always true.
        fdb.age(now_ms, ageing_ms.max(1));
        mdb.age(now_ms);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A port that no device is.
    const fn port(n: u32) -> DevUid {
        DevUid::from_raw(i32::MAX as u32 - n)
    }

    fn smoke_bridge() -> TestResult {
        // FDB learn/forward decision without devices: unknown floods
        // (local=true), known forwards (local=false).
        let bridge = Bridge::new(0, "br-smoke-nonexistent", [0x02, 0, 0, 0, 0, 1]);
        learn(&bridge, [0x02, 0, 0, 0, 0, 9], port(77));
        let mut frame = [0u8; 14];
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 9]);
        if forward(&bridge, &frame, port(1), crate::TxMeta::plain()) {
            return TestResult::Fail("known dst must not deliver locally");
        }
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 8]);
        if !forward(&bridge, &frame, port(1), crate::TxMeta::plain()) {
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

    /// `find_portno`: a port has the lowest number that no other port of its bridge
    /// has, whatever the device's own number is.
    fn smoke_bridge_ports_have_the_lowest_numbers() -> TestResult {
        const PORTS: [&str; 3] = ["brportt0", "brportt1", "brportt2"];
        let run = (|| -> Result<(), &'static str> {
            create(None)?;
            let dummy = link_ops::rtnl_link_ops_get("dummy").ok_or("no dummy kind")?;
            for name in PORTS {
                let req = LinkReq {
                    ifname: Some(name),
                    ..LinkReq::default()
                };
                (dummy.newlink)(&req, None).map_err(|_| "no dummy")?;
            }
            let numbers = || -> Vec<(String, u16)> {
                let ports = bridge_by_name(NAME).map_or_else(TcbChunks::new, |bridge| bridge.ports);
                ports
                    .into_iter()
                    .map(|p| (String::from(p.name.as_str()), p.port_no))
                    .collect()
            };
            let named = |name: &str, number| (String::from(name), number);
            add_port(NAME, PORTS[0]).map_err(|_| "the first port refused")?;
            add_port(NAME, PORTS[1]).map_err(|_| "the second port refused")?;
            if numbers() != [named(PORTS[0], 1), named(PORTS[1], 2)] {
                return Err("the ports do not count from 1");
            }
            // The first is the root port and a member of a group.
            const GROUP: [u8; 6] = [0x01, 0x00, 0x5e, 1, 2, 3];
            if let Some(bridge) = BRIDGES.lock().iter_mut().find(|b| b.name == NAME) {
                bridge.root_port = 1;
                bridge.mdb.join([239, 1, 2, 3], bridge.ports[0].uid, 0);
            }
            remove_port(NAME, PORTS[0]).map_err(|_| "the port stayed")?;
            add_port(NAME, PORTS[2]).map_err(|_| "the third port refused")?;
            if numbers() != [named(PORTS[1], 2), named(PORTS[2], 1)] {
                return Err("a number that is free again was not given");
            }
            let bridge = bridge_by_name(NAME).ok_or("no bridge")?;
            if bridge.root_port != 0 {
                return Err("a new port took the place of the root port that left");
            }
            if bridge.mdb.members(&GROUP).is_some() {
                return Err("a port that left is still in a group");
            }
            Ok(())
        })();
        let run = result(run);
        if let Some(dellink) = link_ops::rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink) {
            for name in PORTS {
                let _ = dellink(name);
            }
        }
        run
    }
    kernel_test_in!("net/bridge", smoke_bridge_ports_have_the_lowest_numbers);

    /// `IFLA_BR_FDB_MAX_LEARNED` limits what a bridge learns,
    /// `IFLA_BR_FDB_N_LEARNED` reports it and cannot be set, and learned
    /// addresses leave after `IFLA_BR_AGEING_TIME`.
    fn smoke_bridge_fdb_limit_and_ageing() -> TestResult {
        result((|| -> Result<(), &'static str> {
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_BR_FDB_MAX_LEARNED, &2u32.to_ne_bytes());
            let bridge = create(Some(&data))?;
            for i in 1..=5 {
                learn(&bridge, mac(i), port(77));
            }
            fdb_add(NAME, mac(9), port(78), true).map_err(|_| "static entry")?;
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
            if fdb_dump(NAME) != [(mac(9), port(78), true)] {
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
                snoop_igmp(&bridge, port(77), &report(i));
            }
            let snooping = || bridge_by_name(NAME).map(|b| b.mcast_snooping);
            let groups = || bridge.mdb.groups.lock().len();
            if groups() != MCAST_HASH_MAX || snooping() != Some(1) {
                return Err("the groups up to the limit were not kept");
            }
            snoop_igmp(&bridge, port(78), &report(0));
            if bridge.mdb.members(&[0x01, 0, 0x5e, 1, 0, 0])
                != Some(alloc::vec![port(77), port(78)])
            {
                return Err("a port could not join a known group of a full table");
            }
            snoop_igmp(&bridge, port(77), &report(MCAST_HASH_MAX as u16));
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
