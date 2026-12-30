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

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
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
use crate::netlink_route::{fdb_notify, FdbChange};
use crate::rtnl::{rtnl_lock, rtnl_trylock, wait_for};
pub(crate) use multicast::{
    name_of, Address, Config, Event, Failed, Flush, Group, Mdb, Mode, RouterPort, Shown, BLOCKED,
    FAST_LEAVE, PERMANENT, SOURCES_MAX, STAR_EXCL,
};
use multicast::{Arrival, Refused, Snooped, Way, ATTRIBUTES};

mod multicast;
mod port;
mod stp;
mod sysfs;
mod sysfs_br;
pub(crate) use port::{default_pvid, port_info, set_port_attrs, set_port_state};
pub(crate) use sysfs::renamed as sysfs_renamed;
pub use sysfs::{
    brport_sysfs_show, brport_sysfs_store, install_port_sysfs_hook, BRPORT_SYSFS_ATTRS,
};
pub use sysfs_br::{
    bridge_sysfs_forward, bridge_sysfs_show, bridge_sysfs_store, BRIDGE_SYSFS_ATTRS,
};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EBUSY: i32 = 16;
const ELOOP: i32 = 40;
const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;
const ERANGE: i32 = 34;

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

/// `br_boolopt_id`: the bits of `IFLA_BR_MULTI_BOOLOPT`. The first one keeps a bridge from
/// learning the senders of link-local frames; the fourth is for switches that take groups
/// over, and no driver here does.
const NO_LL_LEARN: u32 = 1 << 0;
const MDB_OFFLOAD_FAIL_NOTIFICATION: u32 = 1 << 3;
/// All bits below `BR_BOOLOPT_MAX`.
const BOOL_OPTIONS: u32 = (1 << 5) - 1;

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
    /// The carrier the device is to have: the one it registered with, and from the first
    /// `br_port_state_selection` on whether a port forwards.
    carrier: bool,
    group_fwd_mask: u16,
    /// `br->group_addr`: where BPDUs go, and come from.
    group_addr: [u8; 6],
    /// Which of [`BOOL_OPTIONS`] are on.
    options: u32,
    vlan_filtering: u8,
    vlan_default_pvid: u16,
    ports: TcbChunks<Port>,
    /// `br->fdb_hash_tbl`: MAC to port. Shared with the per-frame copies of this
    /// structure.
    fdb: TcbArc<Fdb<DevUid>>,
    /// `br->fdb_max_learned`; 0 is no limit.
    fdb_max_learned: u32,
    /// `br->gc_work`: when the addresses that were not seen for [`Self::hold_time`] leave, in
    /// the milliseconds of [`l2_fdb::now_ms`]. A bridge that is down waits for none, unless
    /// its ageing time was set since.
    gc_due: Option<u64>,
    /// `br->multicast_ctx` and `br->mdb_hash_tbl`, shared likewise.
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
            carrier: true,
            group_fwd_mask: 0,
            group_addr: stp::GROUP_ADDR,
            options: 0,
            vlan_filtering: 0,
            vlan_default_pvid: 1,
            ports: TcbChunks::new(),
            fdb: TcbArc::new(Fdb::new()),
            fdb_max_learned: 0,
            gc_due: None,
            mdb: TcbArc::new(Mdb::new(id)),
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
    group_addr: Option<[u8; 6]>,
    /// `struct br_boolopt_multi`: the values, and which of them are meant.
    options: Option<(u32, u32)>,
    /// The settings of [`ATTRIBUTES`].
    multicast: BTreeMap<u16, u64>,
    vlan_filtering: Option<u8>,
    vlan_default_pvid: Option<u16>,
    fdb_max_learned: Option<u32>,
    fdb_flush: bool,
}

/// `validate_nla` and `nla_get_*` for a number of `size` bytes: -ERANGE for a shorter one.
fn number(value: &[u8], size: usize) -> Result<u64, i32> {
    let raw = value.get(..size).ok_or(ERANGE)?;
    Ok(match size {
        1 => raw[0].into(),
        4 => u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]).into(),
        _ => u64::from_ne_bytes(raw.try_into().map_err(|_| ERANGE)?),
    })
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
        let multicast = ATTRIBUTES.iter().find(|(attr, _)| *attr == kind);
        if let Some((_, size)) = multicast {
            data.multicast.insert(kind, number(value, *size)?);
            off += (len + 3) & !3;
            continue;
        }
        match kind {
            IFLA_BR_FORWARD_DELAY => data.forward_delay = Some(u32v(value)?),
            IFLA_BR_HELLO_TIME => data.hello_time = Some(u32v(value)?),
            IFLA_BR_MAX_AGE => data.max_age = Some(u32v(value)?),
            IFLA_BR_AGEING_TIME => data.ageing_time = Some(u32v(value)?),
            IFLA_BR_STP_STATE => data.stp_state = Some(u32v(value)?),
            IFLA_BR_PRIORITY => data.priority = Some(u16v(value)?),
            IFLA_BR_GROUP_FWD_MASK => data.group_fwd_mask = Some(u16v(value)?),
            // `br_policy`: at most an address.
            IFLA_BR_GROUP_ADDR if value.len() > 6 => return Err(ERANGE),
            IFLA_BR_GROUP_ADDR => {
                data.group_addr = Some(value.try_into().map_err(|_| EINVAL)?);
            }
            IFLA_BR_MULTI_BOOLOPT => data.options = Some(bool_options(value)?),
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

/// `br_boolopt_multi_toggle`: the values of `struct br_boolopt_multi` in `raw`, and which of
/// them are meant.
fn bool_options(raw: &[u8]) -> Result<(u32, u32), i32> {
    if raw.len() != 8 {
        return Err(ERANGE);
    }
    let (values, mask) = (number(raw, 4)? as u32, number(&raw[4..], 4)? as u32);
    if mask & !BOOL_OPTIONS != 0 {
        link_ops::set_extack("bridge: Unknown boolean option");
        return Err(EINVAL);
    }
    if values & mask & !(NO_LL_LEARN | MDB_OFFLOAD_FAIL_NOTIFICATION) != 0 {
        link_ops::set_extack("bridge: option not supported");
        return Err(EOPNOTSUPP);
    }
    Ok((values, mask))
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
    if let Some(addr) = data.group_addr {
        // Not those of pause frames, slow protocols and 802.1X.
        if link_local(&addr).is_none_or(|last| matches!(last, 1..=3)) {
            return Err(EINVAL);
        }
        bridge.group_addr = addr;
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
    // Nothing in `br_dev_setup` takes its carrier; `br_port_state_selection` is the first to.
    iface::starts_with_carrier(&name);
    iface::set_link_metadata(&name, true, None, None);
    // `eth_hw_addr_random`, or `rtnl_create_link` with an IFLA_ADDRESS.
    let _ = iface::with_features(&name, |e| {
        e.addr_assign_type = if req.address.is_some() {
            NET_ADDR_SET
        } else {
            NET_ADDR_RANDOM
        };
    });
    {
        let bridge = Bridge::new(id, &name, [0; 6]);
        let mut g = lock_with_spare(|| BRIDGES.lock(), 1);
        g.push(bridge);
        NR_BRIDGES.store(g.len(), Ordering::Release);
    }
    // `br_dev_newlink`: only IFLA_ADDRESS goes into the identifier.
    if let Some(address) = req.address {
        stp::with(|b| b.name == name, |stp| stp.change_bridge_id(address));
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
        let fdb = fdb_of(name).ok_or(ENODEV)?;
        fdb.retain(|e| e.is_static, gone_from(name));
    }
    let mdb = mdb_of(name).ok_or(ENODEV)?;
    for (kind, _) in ATTRIBUTES {
        if let Some(value) = data.multicast.get(kind) {
            mdb.configure_setting(*kind, *value)?;
        }
    }
    if let Some((values, mask)) = data.options {
        let set = |stp: &mut stp::Stp<'_>| {
            stp.br.options = stp.br.options & !mask | values & mask;
        };
        stp::with(|b| b.name == name, set);
    }
    if let Some(max) = data.fdb_max_learned {
        stp::with(|b| b.name == name, |stp| stp.br.fdb_max_learned = max);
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
        (IFLA_BR_GC_TIMER, bridge.gc_due),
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
    put_attr(&mut out, IFLA_BR_GROUP_ADDR, &bridge.group_addr);
    // `br_boolopt_multi_get`.
    let mut options = Vec::from(bridge.options.to_ne_bytes());
    options.extend_from_slice(&BOOL_OPTIONS.to_ne_bytes());
    put_attr(&mut out, IFLA_BR_MULTI_BOOLOPT, &options);
    fill_multicast(&bridge.mdb, &mut out);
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

/// The settings of [`ATTRIBUTES`], and `br_multicast_dump_querier_state`.
fn fill_multicast(mdb: &Mdb, out: &mut Vec<u8>) {
    /// `BRIDGE_QUERIER_IP_ADDRESS`, `_IP_PORT` and `_IP_OTHER_TIMER`, and those for IPv6.
    const QUERIER: [[u16; 3]; 2] = [[1, 2, 3], [5, 6, 7]];
    let settings = mdb.settings();
    for (kind, size) in ATTRIBUTES {
        let value = settings.get(*kind).unwrap_or(0);
        match *size {
            1 => put_attr(out, *kind, &[value as u8]),
            4 => put_attr(out, *kind, &(value as u32).to_ne_bytes()),
            _ => put_attr(out, *kind, &value.to_ne_bytes()),
        }
    }
    let mut state = Vec::new();
    for (querier, [address, port, timer]) in mdb.queriers().iter().zip(QUERIER) {
        let Some((addr, uid, left_ms)) = querier else {
            continue;
        };
        put_attr(&mut state, address, addr.bytes());
        if let Some(left_ms) = left_ms {
            put_attr(&mut state, timer, &(left_ms / 10).to_ne_bytes());
            if let Some(dev) = iface::lookup_uid(*uid) {
                put_attr(&mut state, port, &dev.ifindex.to_ne_bytes());
            }
        }
    }
    if !state.is_empty() {
        const NLA_F_NESTED: u16 = 1 << 15;
        put_attr(out, IFLA_BR_MCAST_QUERIER_STATE | NLA_F_NESTED, &state);
    }
}

/// `br_fill_linkxstats` for the bridge `name`, or with `port` for the one of its ports that
/// has this name: `BRIDGE_XSTATS_MCAST`.
fn fill_linkxstats(name: &str, port: bool) -> Option<Vec<u8>> {
    const LINK_XSTATS_TYPE_BRIDGE: u16 = 1;
    const BRIDGE_XSTATS_MCAST: u16 = 2;
    let bridge = if port {
        bridge_of_port(name)?
    } else {
        String::from(name)
    };
    let uid = if port {
        iface::uid_of(name)?
    } else {
        DevUid::NONE
    };
    let (mut stats, mut out) = (Vec::new(), Vec::new());
    let counts = mdb_of(&bridge)?.stats(uid);
    put_attr(&mut stats, BRIDGE_XSTATS_MCAST, &counts);
    put_attr(&mut out, LINK_XSTATS_TYPE_BRIDGE, &stats);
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
    fill_linkxstats,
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
    fdb.retain(|e| e.dst != uid, gone_from(bridge_name));
    recompute_features(bridge_name);
    sysfs::sync(port_name);
    iface::netdev_rx_handler_unregister(port_name);
    // Boxed snapshots: by value they are KiB of this frame,
    // on the frame gate's worst path.
    if let Some(port) = iface::lookup_uid(uid).map(Box::new) {
        // Files closed for a task that is no more take a tap device away where
        // nothing can yield to the holder of rtnl. Without the lock the link
        // is left to `netdev_unregistered`.
        let rtnl = if stay {
            Some(rtnl_lock())
        } else {
            wait_for(100, rtnl_trylock)
        };
        if let Some(bridge_dev) = iface::lookup(bridge_name)
            .map(Box::new)
            .filter(|_| rtnl.is_some())
        {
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
    if bridge.fdb.learn(mac, port, l2_fdb::now_ms(), limits) {
        fdb_notify(&bridge.name, mac, port, FdbChange::Learned);
    }
}

/// `fdb_delete`: tells listeners of the entries that are gone from the table of `bridge`.
fn gone_from(bridge: &str) -> impl FnMut([u8; 6], &l2_fdb::FdbEntry<DevUid>) + '_ {
    move |mac, entry| {
        let is_static = entry.is_static;
        fdb_notify(bridge, mac, entry.dst, FdbChange::Gone { is_static });
    }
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
/// ([`DevUid::NONE`]: the bridge device itself), or to those that want the
/// group that it is for, which `snooped` has. Returns true when the
/// frame should also be delivered locally on the bridge device.
fn forward(
    bridge: &Bridge,
    frame: &[u8],
    ingress: DevUid,
    meta: crate::TxMeta,
    snooped: Option<&Snooped>,
) -> bool {
    let to = snooped.and_then(|snooped| snooped.targets.as_ref());
    let message = snooped.and_then(|snooped| snooped.message);
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        return false;
    }
    let dst: [u8; 6] = frame[..6].try_into().unwrap();
    let (bridge_mac, promisc) =
        iface::lookup(&bridge.name).map_or(([0; 6], false), |d| (d.mac, d.promisc));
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
            // `br_flood_port`: "Do not flood unicast traffic to ports that
            // turn it off, nor other traffic if flood off, except for
            // traffic we originate".
            let flag = match dst {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] => port::BR_BCAST_FLOOD,
                _ if dst[0] & 1 != 0 => port::BR_MCAST_FLOOD,
                _ => port::BR_FLOOD,
            };
            // `br_multicast_flood` asks for no flag.
            let always = to.is_some() || (ingress == DevUid::NONE && flag != port::BR_FLOOD);
            for port in bridge.ports.iter() {
                if !(always || port.has(flag)) || !should_deliver(port, ingress, isolated) {
                    continue;
                }
                if to.is_some_and(|to| !to.ports.contains(&port.uid)) {
                    continue;
                }
                if let Some(dev) = iface::lookup_uid(port.uid).filter(port_usable) {
                    if let Some(kind) = message {
                        bridge.mdb.count(port.uid, kind, Way::Sent);
                    }
                    let _ = xmit_lower(&dev, frame, meta, iface::TxSkbInfo::default());
                }
            }
            // `maybe_deliver_addr`: a frame of its own for each host, which gets none back
            // that it sent.
            for (uid, mac) in to.iter().flat_map(|to| to.hosts.iter()) {
                let port = bridge.ports.iter().find(|p| p.uid == *uid);
                let Some(port) = port.filter(|p| should_deliver(p, ingress, isolated)) else {
                    continue;
                };
                if port.uid == ingress && frame[6..12] == *mac {
                    continue;
                }
                if let Some(dev) = iface::lookup_uid(*uid).filter(port_usable) {
                    let mut own = frame.to_vec();
                    own[..6].copy_from_slice(mac);
                    let _ = xmit_lower(&dev, &own, meta, iface::TxSkbInfo::default());
                }
            }
            // Flooded frames are also seen locally (`br_flood` +
            // `br_pass_frame_up` for multicast/unknown unicast when
            // the bridge device is up; the caller checks that).
            to.is_none_or(|to| to.local || promisc)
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
    let tag = meta.vlan_tag;
    let mut snooped = None;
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
                    bridge.options & NO_LL_LEARN == 0
                        && p.has(port::BR_LEARNING)
                        && matches!(p.state, BR_STATE_LEARNING | BR_STATE_FORWARDING)
                }) {
                    let src: [u8; 6] = frame[6..12].try_into().unwrap();
                    learn(&bridge, src, port.uid);
                }
                // `br_stp_rcv`.
                if frame.starts_with(&bridge.group_addr) {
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
        let known = snoop(
            &bridge,
            port.uid,
            (tag, dev.allmulti),
            untagged.as_deref().unwrap_or(&frame[..]),
        );
        let Ok(known) = known else {
            return Consumed;
        };
        if state == BR_STATE_LEARNING {
            return Consumed;
        }
        snooped = Some(known);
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
        Some((long, tx)) => forward(&bridge, &long, port.uid, tx, snooped.as_ref()),
        None => {
            let tx = crate::TxMeta {
                csum_valid: meta.csum_unnecessary(),
                ..crate::TxMeta::plain()
            };
            forward(&bridge, frame, port.uid, tx, snooped.as_ref())
        }
    };
    if local && dev.link_up {
        if let Some(kind) = snooped.and_then(|snooped| snooped.message) {
            bridge.mdb.count(DevUid::NONE, kind, Way::Sent);
        }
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
    // What is not sound is gone, which is no failure of the device.
    if let Ok(snooped) = snoop(&bridge, DevUid::NONE, (None, false), frame) {
        let _local = forward(&bridge, frame, DevUid::NONE, meta, Some(&snooped));
    }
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

/// `br_multicast_rcv` for a frame for a group, which has no VLAN tag but `tag`: what it says
/// of groups is kept, and `Ok` has where it goes. A message that is not sound goes nowhere,
/// nor does one for a group that finds the table full: that turns snooping off, and groups
/// are flooded. With `allmulti` the bridge device gets every group.
fn snoop(
    bridge: &Bridge,
    port: DevUid,
    (tag, allmulti): (Option<u16>, bool),
    frame: &[u8],
) -> Result<Snooped, Refused> {
    let is_group = frame.first().is_some_and(|b| b & 1 != 0) && !frame.starts_with(&[0xff; 6]);
    if !is_group {
        return Ok(Snooped::default());
    }
    let own = bridge.ports.iter().find(|p| p.uid == port);
    let pvid = own.map_or(bridge.vlan_default_pvid, |p| p.pvid);
    let from = Arrival {
        port,
        vid: match (bridge.vlan_filtering, tag.map(|tci| tci & 0x0fff)) {
            (0, _) => 0,
            (_, None | Some(0)) => pvid,
            (_, Some(vid)) => vid,
        },
        allmulti,
    };
    bridge.mdb.snoop(&from, frame, stp::now_ms())
}

/// FDB add (`RTM_NEWNEIGH` bridge family / `bridge fdb add`).
pub fn fdb_add(bridge_name: &str, mac: [u8; 6], port: DevUid, is_static: bool) -> Result<(), i32> {
    let fdb = fdb_of(bridge_name).ok_or(ENODEV)?;
    let old = fdb.entry(&mac).map(|old| (old.dst, old.is_static));
    fdb.set(mac, port, is_static, FdbLimits::default());
    // `fdb_add_entry`.
    if old != Some((port, is_static)) {
        fdb_notify(bridge_name, mac, port, FdbChange::Set { is_static });
    }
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
    let entry = fdb_of(bridge_name).ok_or(ENODEV)?.remove(&mac).ok_or(2)?;
    gone_from(bridge_name)(mac, &entry);
    Ok(())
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

/// The multicast groups of a bridge.
pub(crate) fn mdb_of(bridge_name: &str) -> Option<TcbArc<Mdb>> {
    if !active() {
        return None;
    }
    BRIDGES
        .lock()
        .iter()
        .find(|b| b.name == bridge_name)
        .map(|b| b.mdb.clone())
}

/// What a configured group needs to know of the port that is device `uid` of the bridge, or
/// of the bridge itself for [`DevUid::NONE`] (`br_mdb_add`): whether the port is disabled,
/// and with `vlan_filtering` the VLAN that it has. `None` for no port of the bridge.
pub(crate) fn mdb_port(bridge_name: &str, uid: DevUid) -> Option<(bool, Option<u16>)> {
    let bridges = BRIDGES.lock();
    let bridge = bridges.iter().find(|b| b.name == bridge_name)?;
    let filters = bridge.vlan_filtering != 0;
    if uid == DevUid::NONE {
        let pvid = bridge.vlan_default_pvid;
        return Some((false, Some(pvid).filter(|_| filters)));
    }
    let port = bridge.ports.iter().find(|p| p.uid == uid)?;
    let is_disabled = port.state == BR_STATE_DISABLED;
    Some((is_disabled, Some(port.pvid).filter(|_| filters)))
}

/// `br_fdb_cleanup` of each bridge whose time has come: the addresses that were not seen for
/// its [`Bridge::hold_time`] leave, and it waits for the next one, 10 ms or more. One work does
/// it for all bridges ([`crate::ipv6::timer`]). Returns when the next bridge is due (monotonic
/// ns).
pub(crate) fn gc_pass(now_ns: u64) -> Option<u64> {
    const LEAST_MS: u64 = 10;
    if !active() {
        return None;
    }
    let now = now_ns / 1_000_000;
    let is_due = |bridge: &&Bridge| bridge.gc_due.is_some_and(|due| due <= now);
    let due = narf_lib::sync::snapshot_pre_reserved(
        || BRIDGES.lock(),
        |bridges| bridges.iter().filter(is_due).count(),
        |bridges, due| {
            let of_each = |b: &Bridge| (b.id, b.name.clone(), b.fdb.clone(), b.hold_time());
            due.extend(bridges.iter().filter(is_due).map(of_each));
        },
    );
    for (id, name, fdb, hold_ms) in due {
        let aged = |mac, entry: &l2_fdb::FdbEntry<DevUid>| {
            fdb_notify(&name, mac, entry.dst, FdbChange::Aged);
        };
        if hold_ms == 0 {
            fdb.retain(|e| e.is_static, aged);
        }
        let wait = fdb.age(now, hold_ms, aged).max(LEAST_MS);
        let mut bridges = BRIDGES.lock();
        // One that went down meanwhile waits no more, and one that has another ageing time by
        // now looks again at once.
        let bridge = bridges
            .iter_mut()
            .find(|b| b.id == id && b.hold_time() == hold_ms);
        if let Some(due) = bridge.and_then(|b| b.gc_due.as_mut()) {
            *due = now + wait;
        }
    }
    let next = BRIDGES.lock().iter().filter_map(|b| b.gc_due).min();
    next.map(|due| due.saturating_mul(1_000_000))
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
        if forward(&bridge, &frame, port(1), crate::TxMeta::plain(), None) {
            return TestResult::Fail("known dst must not deliver locally");
        }
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 8]);
        if !forward(&bridge, &frame, port(1), crate::TxMeta::plain(), None) {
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
            // The first is the root port and a member of a group for good.
            if let Some(bridge) = BRIDGES.lock().iter_mut().find(|b| b.name == NAME) {
                bridge.root_port = 1;
            }
            let bridge = bridge_by_name(NAME).ok_or("no bridge")?;
            let config = Config {
                group: Group {
                    vid: 0,
                    addr: Address::V4([239, 1, 2, 3]),
                    source: None,
                },
                port: bridge.ports[0].uid,
                permanent: true,
                replace: false,
                mode: Mode::Exclude,
                protocol: 4,
                sources: &[],
            };
            let done = bridge.mdb.configure(&config);
            if done.is_err() || bridge.mdb.len() != 1 {
                return Err("a port could not be put into a group");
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
            if bridge.mdb.len() != 0 {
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
    /// addresses leave after `IFLA_BR_AGEING_TIME`, at the time that the bridge
    /// itself waits for (`br_fdb_cleanup`).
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
            let due = || bridge_by_name(NAME).and_then(|b| b.gc_due);
            if due().is_some() {
                return Err("a bridge that never was up looks for old addresses");
            }
            let now = l2_fdb::now_ms();
            // 300 seconds, as before. It looks at the addresses at once.
            stp::with(|b| b.name == NAME, |stp| stp.set_ageing_time(30_000));
            let _ = gc_pass((now + 1_000) * 1_000_000);
            let ends = due().ok_or("a bridge with addresses does not wait for their end")?;
            if !(now + 290_000..now + 302_000).contains(&ends) {
                return Err("a bridge does not wait until its first address is old");
            }
            let _ = gc_pass((ends - 1_000) * 1_000_000);
            if fdb_dump(NAME).len() != 3 {
                return Err("an address left before 300 seconds");
            }
            // The two were learned a moment after each other, maybe.
            for _ in 0..3 {
                let at = due().unwrap_or(ends);
                let _ = gc_pass(at.min(ends + 1_000) * 1_000_000);
            }
            if fdb_dump(NAME) != [(mac(9), port(78), true)] {
                return Err("want only the static entry after 300 seconds");
            }
            Ok(())
        })())
    }
    kernel_test_in!("net/bridge", smoke_bridge_fdb_limit_and_ageing);
}
