// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Macvlan devices: Linux `drivers/net/macvlan.c`, the `macvlan`
//! rtnl link kind (#4078).
//!
//! `ip link add link <lower> name macvlan0 type macvlan mode bridge` makes an
//! Ethernet device with an address of its own on a lower device. The lower
//! device's `rx_handler` hands the frames for that address, and the groups the
//! device joined, over to it (`macvlan/port.rs`). Its address and receive mode
//! go to the lower device while it is up (`macvlan/filter.rs`).
//!
//! The modes (`enum macvlan_mode`, `IFLA_MACVLAN_MODE`) say what goes between
//! the macvlan devices of one lower device: nothing (`private`), what a switch
//! outside sends back (`vepa`), everything, directly (`bridge`). A `passthru`
//! device is the only one of its lower device, shares its address and takes all
//! its frames. A `source` device gets what the senders on its list send
//! (`macvlan/source.rs`).
//!
//! Broadcasts, and frames for groups that many devices joined, wait in a queue
//! for a work that copies them (`macvlan/queue.rs`).
//!
//! A macvlan device takes over the carrier of its lower device, has at most its
//! MTU, and goes with it.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::{lock_with_spare_in, IrqSafeSpinLock};

use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::netlink_route::{rtmsg_ifinfo, RTM_DELLINK};
use crate::rtnl::rtnl_lock;

pub(crate) mod filter;
pub(crate) mod port;
pub(crate) mod queue;
mod source;

pub(crate) use port::defrag_multicast;
use port::{port_of, Port, Vlan};
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use queue::{
    __hold_for_test as __hold_broadcasts_for_test,
    __process_for_test as __process_broadcasts_for_test,
};
pub use source::{
    MACVLAN_MACADDR_ADD, MACVLAN_MACADDR_DEL, MACVLAN_MACADDR_FLUSH, MACVLAN_MACADDR_SET,
};

const ENODEV: i32 = 19;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EADDRINUSE: i32 = 98;
const EADDRNOTAVAIL: i32 = 99;

/// `IFLA_MACVLAN_*` (include/uapi/linux/if_link.h).
pub const IFLA_MACVLAN_MODE: u16 = 1;
pub const IFLA_MACVLAN_FLAGS: u16 = 2;
pub const IFLA_MACVLAN_MACADDR_MODE: u16 = 3;
pub const IFLA_MACVLAN_MACADDR: u16 = 4;
pub const IFLA_MACVLAN_MACADDR_DATA: u16 = 5;
pub const IFLA_MACVLAN_MACADDR_COUNT: u16 = 6;
pub const IFLA_MACVLAN_BC_QUEUE_LEN: u16 = 7;
pub const IFLA_MACVLAN_BC_QUEUE_LEN_USED: u16 = 8;
pub const IFLA_MACVLAN_BC_CUTOFF: u16 = 9;

/// `enum macvlan_mode`.
pub const MACVLAN_MODE_PRIVATE: u32 = 1;
pub const MACVLAN_MODE_VEPA: u32 = 2;
pub const MACVLAN_MODE_BRIDGE: u32 = 4;
pub const MACVLAN_MODE_PASSTHRU: u32 = 8;
pub const MACVLAN_MODE_SOURCE: u32 = 16;

/// `MACVLAN_FLAG_*`: a passthru device leaves the lower device's promiscuous
/// mode alone; frames from a source device's senders go to it only.
pub const MACVLAN_FLAG_NOPROMISC: u16 = 1;
pub const MACVLAN_FLAG_NODST: u16 = 2;

/// `MACVLAN_DEFAULT_BC_QUEUE_LEN`.
const MACVLAN_DEFAULT_BC_QUEUE_LEN: u32 = 1000;
/// The `bc_cutoff` of a new port, which no dump shows.
const MACVLAN_DEFAULT_BC_CUTOFF: i32 = 1;

/// A macvlan device, by the cookie of its transmit hook.
#[derive(Clone, Debug)]
struct Dev {
    uid: DevUid,
    /// The kernel's own name of the device.
    name: Arc<str>,
    port: TcbArc<Port>,
}

static DEVS: IrqSafeSpinLock<TcbMap<u64, Dev>> = IrqSafeSpinLock::new(TcbMap::new());
static NR_DEVS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_DEVS.load(Ordering::Acquire) != 0
}

/// The cookie, number and port of the macvlan device `name`.
fn by_name(name: &str) -> Option<(u64, DevUid, TcbArc<Port>)> {
    if !active() {
        return None;
    }
    let devs = DEVS.lock();
    let (id, dev) = devs.iter().find(|(_, dev)| *dev.name == *name)?;
    Some((*id, dev.uid, dev.port.clone()))
}

fn port_of_id(id: u64) -> Option<TcbArc<Port>> {
    DEVS.lock().get(&id).map(|dev| dev.port.clone())
}

/// Whether `name` is a macvlan device.
pub fn is_macvlan(name: &str) -> bool {
    by_name(name).is_some()
}

/// The lower device of macvlan `name` (`macvlan_dev_real_dev`).
pub fn lower_uid(name: &str) -> Option<DevUid> {
    by_name(name).map(|(_, _, port)| port.dev)
}

/// `netif_is_macvlan_port`: whether a macvlan is on the device `uid`.
pub(crate) fn is_macvlan_port(uid: DevUid) -> bool {
    port_of(uid).is_some()
}

/// Attribute `kind` of a policy that wants `N` bytes.
pub(crate) fn attr<const N: usize>(data: Option<&[u8]>, kind: u16) -> Result<Option<[u8; N]>, i32> {
    let Some(raw) = data.and_then(|data| link_ops::find(data, kind)) else {
        return Ok(None);
    };
    let raw = raw.get(..N).ok_or(ERANGE)?;
    raw.try_into().map(Some).map_err(|_| ERANGE)
}

/// `IFLA_INFO_DATA` by `macvlan_policy`, with the checks of `macvlan_validate`.
#[derive(Debug, Default)]
struct Data {
    mode: Option<u32>,
    flags: Option<u16>,
    macaddr_mode: Option<u32>,
    macaddr: Option<[u8; 6]>,
    macaddr_data: Vec<[u8; 6]>,
    bc_queue_len: Option<u32>,
    bc_cutoff: Option<i32>,
}

/// An `IFLA_MACVLAN_MACADDR`: `EINVAL` for another length than an Ethernet
/// address's, `EADDRNOTAVAIL` for one that no device can have.
fn source_address(raw: &[u8]) -> Result<[u8; 6], i32> {
    let addr: [u8; 6] = raw.try_into().map_err(|_| EINVAL)?;
    if valid_ether_addr(&addr) {
        Ok(addr)
    } else {
        Err(EADDRNOTAVAIL)
    }
}

fn parse(data: Option<&[u8]>) -> Result<Data, i32> {
    let find = |kind| data.and_then(|data| link_ops::find(data, kind));
    let mut parsed = Data {
        mode: attr(data, IFLA_MACVLAN_MODE)?.map(u32::from_ne_bytes),
        flags: attr(data, IFLA_MACVLAN_FLAGS)?.map(u16::from_ne_bytes),
        macaddr_mode: attr(data, IFLA_MACVLAN_MACADDR_MODE)?.map(u32::from_ne_bytes),
        bc_queue_len: attr(data, IFLA_MACVLAN_BC_QUEUE_LEN)?.map(u32::from_ne_bytes),
        bc_cutoff: attr(data, IFLA_MACVLAN_BC_CUTOFF)?.map(i32::from_ne_bytes),
        ..Data::default()
    };
    // `NLA_REJECT`.
    if find(IFLA_MACVLAN_BC_QUEUE_LEN_USED).is_some() {
        return Err(EINVAL);
    }
    if parsed
        .flags
        .is_some_and(|flags| flags & !(MACVLAN_FLAG_NOPROMISC | MACVLAN_FLAG_NODST) != 0)
    {
        return Err(EINVAL);
    }
    let known = MACVLAN_MODE_PRIVATE
        | MACVLAN_MODE_VEPA
        | MACVLAN_MODE_BRIDGE
        | MACVLAN_MODE_PASSTHRU
        | MACVLAN_MODE_SOURCE;
    if parsed
        .mode
        .is_some_and(|mode| !mode.is_power_of_two() || mode & known == 0)
        || parsed
            .macaddr_mode
            .is_some_and(|mode| mode > MACVLAN_MACADDR_SET)
    {
        return Err(EINVAL);
    }
    parsed.macaddr = find(IFLA_MACVLAN_MACADDR).map(source_address).transpose()?;
    if let Some(list) = find(IFLA_MACVLAN_MACADDR_DATA) {
        crate::vlan::for_each_attr(list, |kind, addr| {
            if kind != IFLA_MACVLAN_MACADDR {
                return Err(EINVAL);
            }
            parsed.macaddr_data.push(source_address(addr)?);
            Ok(())
        })?;
    }
    // The number is for the dump only.
    match find(IFLA_MACVLAN_MACADDR_COUNT) {
        Some(_) => Err(EINVAL),
        None => Ok(parsed),
    }
}

/// `macvlan_validate`.
fn macvlan_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        source_address(addr)?;
    }
    parse(data).map(drop)
}

/// `is_valid_ether_addr`.
fn valid_ether_addr(addr: &[u8; 6]) -> bool {
    addr[0] & 1 == 0 && *addr != [0; 6]
}

/// `eth_hw_addr_random`.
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

/// `dev_validate_mtu` for a device with the bounds `ETH_MIN_MTU` and
/// `ETH_MAX_MTU`.
pub(crate) fn validate_mtu(mtu: u32) -> Result<(), i32> {
    if (68..=0xffff).contains(&mtu) {
        Ok(())
    } else {
        Err(EINVAL)
    }
}

/// `macvlan_common_newlink`: the lower device is one of the namespace that the
/// request names for it, and an Ethernet one without another `rx_handler`
/// (`macvlan_port_create`).
fn macvlan_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let _rtnl = rtnl_lock();
    let data = parse(data)?;
    req.mtu.map_or(Ok(()), validate_mtu)?;
    let mut lower = iface::by_index_in(req.net_ns_id, req.link.ok_or(EINVAL)?).ok_or(ENODEV)?;
    // "When creating macvlans or macvtaps on top of other macvlans - use the
    // real device as the lowerdev."
    if let Some(real) = lower_uid(&lower.name) {
        lower = iface::lookup_uid(real).ok_or(ENODEV)?;
    }
    if req.mtu.is_some_and(|mtu| mtu > lower.mtu) {
        return Err(EINVAL);
    }
    ensure_notifier();
    let port = match port_of(lower.uid) {
        Some(port) => port,
        None => port::port_create(&lower)?,
    };
    register(req, &data, &lower, &port).inspect_err(|_| {
        if port.state.lock().vlans.is_empty() {
            port::port_destroy(&port);
        }
    })
}

/// The part of `macvlan_common_newlink` that has a port, which the caller
/// destroys if this fails and it is empty.
fn register(
    req: &LinkReq<'_>,
    data: &Data,
    lower: &NetIfaceSnapshot,
    port: &TcbArc<Port>,
) -> Result<String, i32> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mode = data.mode.unwrap_or(MACVLAN_MODE_VEPA);
    let passthru = mode == MACVLAN_MODE_PASSTHRU;
    {
        // "Only 1 macvlan device can be created in passthru mode", and it is
        // the only one of its lower device.
        let mut state = port.state.lock();
        if state.passthru || (passthru && !state.vlans.is_empty()) {
            return Err(EINVAL);
        }
        if let Some(macaddr_mode) = data.macaddr_mode {
            if mode != MACVLAN_MODE_SOURCE {
                return Err(EINVAL);
            }
            state.change_sources(id, macaddr_mode, data)?;
        }
    }
    if let Some(cutoff) = data.bc_cutoff {
        port.set_bc_cutoff(cutoff);
    }
    // NET_ADDR_SET, NET_ADDR_RANDOM, or what the lower device has.
    let (mac, assign_type) = match req.address {
        _ if passthru => (lower.mac, lower.addr_assign_type),
        Some(addr) => (addr, 3),
        None => (random_mac(id), 1),
    };
    let name = iface::try_register_with_context(
        req.dev_net(),
        req.ifname.unwrap_or("macvlan%d"),
        mac,
        id,
        macvlan_xmit_ctx,
        req.ifindex,
    )
    .inspect_err(|_| port.state.lock().flush_sources(id))?;
    let uid = iface::uid_of(&name).ok_or(ENODEV)?;
    let key: Arc<str> = Arc::from(name.as_str());
    {
        let mut state = lock_with_spare_in(|| port.state.lock(), |state| &mut state.vlans, 1);
        state.passthru = passthru;
        state.vlans.push(Vlan {
            id,
            uid,
            name: key.clone(),
            mode,
            flags: data.flags.unwrap_or(0),
            bc_queue_len_req: data.bc_queue_len.unwrap_or(MACVLAN_DEFAULT_BC_QUEUE_LEN),
            up: false,
            mac,
            mc_filter: Default::default(),
            held: Default::default(),
        });
        state.update_bc_queue_len();
        let mut devs = DEVS.lock();
        devs.insert(
            id,
            Dev {
                uid,
                name: key,
                port: port.clone(),
            },
        );
        NR_DEVS.store(devs.len(), Ordering::Release);
    }
    let _ = iface::with_features(&name, |dev| dev.addr_assign_type = assign_type);
    // `macvlan_ethtool_get_drvinfo`.
    iface::set_driver_info(&name, "macvlan", Some("0.1"), String::new());
    iface::set_send_info(&name, id, port::macvlan_start_xmit);
    // `macvlan_dev_get_stats64`: the device counts its own packets.
    iface::set_sw_netstats(&name, true);
    let linked = iface::try_set_mtu(&name, req.mtu.unwrap_or(lower.mtu))
        .and_then(|()| iface::lookup(&name).ok_or(ENODEV))
        .and_then(|dev| crate::netdev_adj::netdev_upper_dev_link(lower, &dev))
        // The lower device may have left before the port was there.
        .and_then(|()| iface::lookup_uid(lower.uid).ok_or(ENODEV));
    match linked {
        Ok(lower) => {
            let control = TcbArc::new(filter::MacvlanControl { id, uid });
            iface::set_device_control(&name, control);
            iface::set_ndo_open_stop(&name, filter::macvlan_open_stop);
            transfer_features(&name, &lower);
            transfer_operstate(&name, &lower);
            Ok(name)
        }
        Err(errno) => {
            let _ = macvlan_dellink(&name);
            Err(errno)
        }
    }
}

/// The registration-time hook; [`port::macvlan_start_xmit`] replaces it at once.
fn macvlan_xmit_ctx(id: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    port::macvlan_start_xmit(id, frame, meta, iface::TxSkbInfo::default())
}

/// `macvlan_changelink`.
fn macvlan_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let data = parse(data)?;
    let (id, _, port) = by_name(name).ok_or(ENODEV)?;
    let (old, passthru) = {
        let state = port.state.lock();
        let vlan = state.vlan(id).ok_or(ENODEV)?;
        ((vlan.flags, vlan.up), state.passthru)
    };
    // "Passthrough mode can't be set or cleared dynamically".
    if data
        .mode
        .is_some_and(|mode| (mode == MACVLAN_MODE_PASSTHRU) != passthru)
    {
        return Err(EINVAL);
    }
    if let Some(flags) = data.flags {
        let changed = (flags ^ old.0) & MACVLAN_FLAG_NOPROMISC != 0;
        if passthru && changed && old.1 {
            let promisc = flags & MACVLAN_FLAG_NOPROMISC == 0;
            filter::passthru_promisc_changed(&port, id, promisc)?;
        }
    }
    if let Some(cutoff) = data.bc_cutoff {
        port.set_bc_cutoff(cutoff);
    }
    let mut state = port.state.lock();
    let vlan = state.vlan_mut(id).ok_or(ENODEV)?;
    vlan.flags = data.flags.unwrap_or(vlan.flags);
    vlan.mode = data.mode.unwrap_or(vlan.mode);
    vlan.bc_queue_len_req = data.bc_queue_len.unwrap_or(vlan.bc_queue_len_req);
    let source = vlan.mode == MACVLAN_MODE_SOURCE;
    state.update_bc_queue_len();
    if !source {
        // Only a source device has a list.
        state.flush_sources(id);
    }
    match data.macaddr_mode {
        Some(_) if !source => Err(EINVAL),
        Some(macaddr_mode) => state.change_sources(id, macaddr_mode, &data),
        None => Ok(()),
    }
}

/// `macvlan_dellink`, with the port if this was its last device.
fn macvlan_dellink(name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let (id, uid, port) = by_name(name).ok_or(ENODEV)?;
    // `unregister_netdevice` closes it first.
    filter::macvlan_stop(&port, id);
    release_vids(name, &port);
    unlink(&port, uid);
    forget(&port, id);
    iface::unregister(name);
    Ok(())
}

/// `macvlan_vlan_rx_kill_vid` for each VLAN id of the device `name`. The VLAN
/// devices on it go once it is not registered any more, when nothing knows its
/// lower device.
fn release_vids(name: &str, port: &Port) {
    let active = iface::active_features(name).unwrap_or(0);
    for (proto, vid) in iface::vlan_vids(name) {
        if iface::vlan_filter_active(active, proto) {
            let _ = iface::vlan_vid_del(&port.dev_name, proto, vid);
        }
    }
}

/// `netdev_upper_dev_unlink(vlan->lowerdev, dev)`. Out of line: a snapshot is
/// large.
#[inline(never)]
fn unlink(port: &Port, uid: DevUid) {
    if let (Some(lower), Some(dev)) = (iface::lookup_uid(port.dev), iface::lookup_uid(uid)) {
        crate::netdev_adj::netdev_upper_dev_unlink(&lower, &dev);
    }
}

/// `macvlan_uninit` for device `id`, which is closed.
fn forget(port: &Port, id: u64) {
    let last = {
        let mut state = port.state.lock();
        state.vlans.retain(|vlan| vlan.id != id);
        state.flush_sources(id);
        state.update_bc_queue_len();
        let mut devs = DEVS.lock();
        devs.remove(&id);
        NR_DEVS.store(devs.len(), Ordering::Release);
        state.vlans.is_empty()
    };
    if last {
        port::port_destroy(port);
    }
}

/// `netif_stacked_transfer_operstate(lower, dev)`.
pub(crate) fn transfer_operstate(name: &str, lower: &NetIfaceSnapshot) {
    let _ = iface::with_features(name, |dev| {
        dev.dormant = lower.dormant;
        dev.testing = lower.testing;
    });
    // One that never told its carrier has it, and so has this device.
    if lower.carrier_known {
        iface::set_link_metadata(name, lower.carrier, lower.speed_mbps, lower.duplex);
    }
}

/// `NETIF_F_HW_VLAN_CTAG_FILTER`, `NETIF_F_HW_VLAN_STAG_FILTER` and the tags
/// they are about.
const VLAN_FILTERS: [(u64, u16); 2] =
    [(1 << 9, iface::ETH_P_8021Q), (1 << 47, iface::ETH_P_8021AD)];

/// `macvlan_init` and `macvlan_fix_features`: the lower device's checksum and
/// segmentation offloads (`MACVLAN_FEATURES` has no tag insertion), those for a
/// tagged frame if its driver told them, and its VLAN filter.
pub(crate) fn transfer_features(name: &str, lower: &NetIfaceSnapshot) {
    iface::set_offloads(
        name,
        crate::OffloadCapabilities {
            vlan_insert: false,
            ..lower.offloads
        },
    );
    if let Some(features) = crate::vlan::vlan_features(lower.uid) {
        crate::vlan::set_vlan_features(name, features);
    }
    let filters = VLAN_FILTERS.iter().fold(0, |all, (bit, _)| all | bit);
    let before = iface::active_features(name).unwrap_or(0);
    iface::set_hw_features(
        name,
        lower.driver_hw_features & filters,
        lower.driver_features & filters,
    );
    // `__netdev_update_features`: the VLAN ids registered here go to a filter
    // that is new, and leave one that is gone.
    let now = iface::active_features(name).unwrap_or(0);
    for (bit, proto) in VLAN_FILTERS {
        if (before ^ now) & bit != 0 {
            let _ = iface::vlan_filter_sync(name, proto, now & bit != 0);
        }
    }
}

/// The kernel's own names of the devices of `port`.
fn names_on(port: &Port) -> Vec<Arc<str>> {
    narf_lib::sync::snapshot_pre_reserved(
        || port.state.lock(),
        |state| state.vlans.len(),
        |state, names| names.extend(state.vlans.iter().map(|vlan| vlan.name.clone())),
    )
}

/// `macvlan_device_event`.
fn macvlan_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let dev = info.dev;
    // "twiddle thumbs on netns device moves": the device is registered still.
    if event == nn::NETDEV_UNREGISTER && iface::uid_of(&dev.name) != Some(dev.uid) {
        unregistered(dev);
        return nn::NOTIFY_DONE;
    }
    let Some(port) = port_of(dev.uid) else {
        return nn::NOTIFY_DONE;
    };
    match event {
        nn::NETDEV_UP | nn::NETDEV_DOWN | nn::NETDEV_CHANGE => {
            for name in names_on(&port) {
                transfer_operstate(&name, dev);
            }
        }
        nn::NETDEV_FEAT_CHANGE => {
            for name in names_on(&port) {
                transfer_features(&name, dev);
            }
        }
        nn::NETDEV_CHANGEMTU => {
            for name in names_on(&port) {
                if iface::lookup(&name).is_some_and(|vlan| vlan.mtu > dev.mtu) {
                    let _ = iface::try_set_mtu(&name, dev.mtu);
                }
            }
        }
        nn::NETDEV_CHANGEADDR => {
            if filter::lower_address_changed(&port, dev.mac).is_err() {
                return nn::NOTIFY_BAD;
            }
        }
        // "Forbid underlying device to change its type."
        nn::NETDEV_PRE_TYPE_CHANGE => return nn::NOTIFY_BAD,
        // "Propagate to all vlans".
        nn::NETDEV_NOTIFY_PEERS | nn::NETDEV_BONDING_FAILOVER | nn::NETDEV_RESEND_IGMP => {
            for name in names_on(&port) {
                if let Some(vlan) = iface::lookup(&name) {
                    nn::call_netdevice_notifiers(event, &vlan);
                    crate::netlink_route::rtnetlink_event(event, &vlan);
                }
            }
        }
        _ => {}
    }
    nn::NOTIFY_DONE
}

/// NETDEV_UNREGISTER of `dev`, which is no longer registered: the macvlan
/// devices on it go too. A macvlan device that went by another path than
/// `dellink` is forgotten.
#[inline(never)]
fn unregistered(dev: &NetIfaceSnapshot) {
    let own = by_name(&dev.name).filter(|(_, uid, _)| *uid == dev.uid);
    let port = port_of(dev.uid);
    if own.is_none() && port.is_none() {
        return;
    }
    let _rtnl = rtnl_lock();
    if let Some((id, _, port)) = own {
        filter::macvlan_stop(&port, id);
        forget(&port, id);
    }
    let Some(port) = port else {
        return;
    };
    for name in names_on(&port) {
        if let Some(net_ns_id) = iface::net_ns_of(&name) {
            rtmsg_ifinfo(net_ns_id, &name, RTM_DELLINK);
        }
        let _ = macvlan_dellink(&name);
    }
}

static MACVLAN_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: macvlan_device_event,
    priority: 0,
};

/// `register_netdevice_notifier(&macvlan_notifier_block)`, done when the
/// first macvlan device is created.
fn ensure_notifier() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&MACVLAN_NOTIFIER);
    }
}

/// `nla_put`.
pub(crate) fn put(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize((out.len() + 3) & !3, 0);
}

/// `macvlan_fill_info`.
fn macvlan_fill_info(name: &str) -> Option<Vec<u8>> {
    let (id, _, port) = by_name(name)?;
    let sources: Vec<_> = narf_lib::sync::snapshot_pre_reserved(
        || port.state.lock(),
        |state| state.sources_of(id).count(),
        |state, sources| sources.extend(state.sources_of(id)),
    );
    let mut data = Vec::new();
    for addr in &sources {
        put(&mut data, IFLA_MACVLAN_MACADDR, addr);
    }
    let count = sources.len() as u32;
    let mut out = Vec::with_capacity(data.len() + 128);
    let state = port.state.lock();
    let vlan = state.vlan(id)?;
    put(&mut out, IFLA_MACVLAN_MODE, &vlan.mode.to_ne_bytes());
    put(&mut out, IFLA_MACVLAN_FLAGS, &vlan.flags.to_ne_bytes());
    put(&mut out, IFLA_MACVLAN_MACADDR_COUNT, &count.to_ne_bytes());
    if count > 0 {
        put(&mut out, IFLA_MACVLAN_MACADDR_DATA, &data);
    }
    let (wanted, used) = (vlan.bc_queue_len_req, state.bc_queue_len_used);
    put(&mut out, IFLA_MACVLAN_BC_QUEUE_LEN, &wanted.to_ne_bytes());
    put(
        &mut out,
        IFLA_MACVLAN_BC_QUEUE_LEN_USED,
        &used.to_ne_bytes(),
    );
    if state.bc_cutoff != MACVLAN_DEFAULT_BC_CUTOFF {
        let cutoff = state.bc_cutoff.to_ne_bytes();
        put(&mut out, IFLA_MACVLAN_BC_CUTOFF, &cutoff);
    }
    Some(out)
}

/// The `macvlan` rtnl link kind (`macvlan_link_ops`).
pub static MACVLAN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "macvlan",
    validate: macvlan_validate,
    newlink: macvlan_newlink,
    changelink: Some(macvlan_changelink),
    dellink: Some(macvlan_dellink),
    owns: is_macvlan,
    fill_info: macvlan_fill_info,
    get_iflink: |name| link_ops::iflink_of(lower_uid(name)),
    get_link_net: |name| link_ops::net_of_link(lower_uid(name)),
};

/// Every macvlan device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<Arc<str>> = DEVS.lock().values().map(|dev| dev.name.clone()).collect();
    for name in names {
        let _ = macvlan_dellink(&name);
    }
}
