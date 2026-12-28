// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ipvlan devices: Linux `drivers/net/ipvlan/ipvlan_main.c`, the `ipvlan` rtnl
//! link kind (#4078).
//!
//! `ip link add link <lower> name ipvl0 type ipvlan mode l2` makes a device that
//! shares the address of its lower device: what arrives is told apart by the IP
//! address it is for (`ipvlan/data.rs`). The mode and the flags belong to the
//! lower device, so every ipvlan device on it has the same.
//!
//! * `l2`: the device's own stack resolves neighbours, and its frames go out as
//!   they are; groups and broadcasts are copied to every device by a work.
//! * `l3`: the device's packets are routed by the lower device's namespace. It
//!   asks for no neighbours and receives no broadcasts.
//! * `l3s`: as `l3`, and what arrives passes the netfilter hooks of the lower
//!   device's namespace first.
//!
//! In `bridge` mode, which has no flag, the devices reach each other directly;
//! with `private` they do not, and with `vepa` through a switch outside.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

pub use crate::iface::flags::is_noarp;
use crate::iface::flags::LinkFlags;
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::macvlan::filter::{OwnMode, RxMode};
use crate::macvlan::{attr, put, transfer_features, transfer_operstate, validate_mtu};
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkNets, LinkReq, NetNsRef, RtnlLinkOps};
use crate::netlink_route::{
    rtmsg_ifinfo, rtmsg_ifinfo_change, rtnetlink_event, IFF_NOARP, RTM_DELLINK,
};
use crate::rtnl::{rtnl_is_held, rtnl_lock, rtnl_trylock};
use crate::rx_mode;

mod data;

#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use data::__process_for_test;
pub(crate) use data::{l3_rcv, nf_input, L3s};
use data::{port_of, Port, Slave};

const EPERM: i32 = 1;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;

/// `IFLA_IPVLAN_*` (include/uapi/linux/if_link.h).
pub const IFLA_IPVLAN_MODE: u16 = 1;
pub const IFLA_IPVLAN_FLAGS: u16 = 2;

/// `enum ipvlan_mode`.
pub const IPVLAN_MODE_L2: u16 = 0;
pub const IPVLAN_MODE_L3: u16 = 1;
pub const IPVLAN_MODE_L3S: u16 = 2;

pub const IPVLAN_F_PRIVATE: u16 = 1;
pub const IPVLAN_F_VEPA: u16 = 2;

/// An ipvlan device, by the cookie of its transmit hook.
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

/// The cookie of the ipvlan device `name`, and the device.
fn by_name(name: &str) -> Option<(u64, Dev)> {
    if !active() {
        return None;
    }
    let devs = DEVS.lock();
    let (id, dev) = devs.iter().find(|(_, dev)| *dev.name == *name)?;
    Some((*id, dev.clone()))
}

fn by_id(id: u64) -> Option<Dev> {
    DEVS.lock().get(&id).cloned()
}

/// `netif_is_ipvlan`.
pub fn is_ipvlan(name: &str) -> bool {
    by_name(name).is_some()
}

/// `ipvlan->phy_dev`.
fn lower_uid(name: &str) -> Option<DevUid> {
    by_name(name).map(|(_, dev)| dev.port.dev)
}

/// `ipvlan_addr4_validator_event`: whether an ipvlan device on the lower device
/// of the ipvlan device `name` has `addr`. A device of another kind may have any.
pub(crate) fn addr4_busy(name: &str, addr: [u8; 4]) -> bool {
    by_name(name).is_some_and(|(_, dev)| dev.port.has(&data::Addr::V4(addr)))
}

/// `ipvlan_addr6_validator_event`.
pub(crate) fn addr6_busy(name: &str, addr: [u8; 16]) -> bool {
    by_name(name).is_some_and(|(_, dev)| dev.port.has(&data::Addr::V6(addr)))
}

/// `ns_capable(dev_net(phy_dev)->user_ns, CAP_NET_ADMIN)` of a sender in
/// `sender` that may administer that namespace.
fn may_administer(nets: Option<&dyn LinkNets>, sender: u64, phy_dev: DevUid) -> Result<(), i32> {
    let net_ns_id = iface::lookup_uid(phy_dev).ok_or(ENODEV)?.net_ns_id;
    let capable = || {
        let net = nets?.link_net(NetNsRef::Net(net_ns_id)).ok()?;
        Some(net.net_admin)
    };
    if net_ns_id == sender || capable() == Some(true) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// The part of `ipvlan_nl_changelink` that needs the sender, for a device `name`
/// of any kind: a change is one for every ipvlan device on the lower device.
pub(crate) fn may_change(name: &str, nets: Option<&dyn LinkNets>, sender: u64) -> Result<(), i32> {
    lower_uid(name).map_or(Ok(()), |lower| may_administer(nets, sender, lower))
}

/// `IFLA_INFO_DATA` by `ipvlan_nl_policy`, with the checks of
/// `ipvlan_nl_validate`.
#[derive(Debug, Default)]
struct Data {
    mode: Option<u16>,
    flags: Option<u16>,
}

fn parse(data: Option<&[u8]>) -> Result<Data, i32> {
    let parsed = Data {
        mode: attr(data, IFLA_IPVLAN_MODE)?.map(u16::from_ne_bytes),
        flags: attr(data, IFLA_IPVLAN_FLAGS)?.map(u16::from_ne_bytes),
    };
    let both = IPVLAN_F_PRIVATE | IPVLAN_F_VEPA;
    if parsed.mode.is_some_and(|mode| mode > IPVLAN_MODE_L3S)
        || parsed
            .flags
            .is_some_and(|flags| flags & !both != 0 || flags == both)
    {
        return Err(EINVAL);
    }
    Ok(parsed)
}

/// `ipvlan_link_new`: on an ipvlan device it means that one's lower device.
fn ipvlan_link_new(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let _rtnl = rtnl_lock();
    let data = parse(data)?;
    req.mtu.map_or(Ok(()), validate_mtu)?;
    let mut lower = iface::by_index_in(req.net_ns_id, req.link.ok_or(EINVAL)?).ok_or(ENODEV)?;
    if let Some(phy_dev) = lower_uid(&lower.name) {
        may_administer(req.nets, req.net_ns_id, phy_dev)?;
        lower = iface::lookup_uid(phy_dev).ok_or(ENODEV)?;
    }
    ensure_notifier();
    let port = match port_of(lower.uid) {
        Some(port) => port,
        None => data::port_create(&lower)?,
    };
    register(req, &data, &lower, &port).inspect_err(|_| {
        if port.state.lock().slaves.is_empty() {
            data::port_destroy(&port);
        }
    })
}

/// The part of `ipvlan_link_new` that has a port, which the caller destroys if
/// this fails and it is empty.
fn register(
    req: &LinkReq<'_>,
    data: &Data,
    lower: &NetIfaceSnapshot,
    port: &TcbArc<Port>,
) -> Result<String, i32> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dev_id = port.state.lock().next_dev_id().ok_or(ENOSPC)?;
    let name = iface::try_register_with_context(
        req.dev_net(),
        req.ifname.unwrap_or("ipvlan%d"),
        lower.mac,
        id,
        ipvlan_xmit_ctx,
        req.ifindex,
    )?;
    let uid = iface::uid_of(&name).ok_or(ENODEV)?;
    let key: Arc<str> = Arc::from(name.as_str());
    port.state.lock().slaves.push(Slave {
        id,
        uid,
        name: key.clone(),
        dev_id,
        up: false,
        net_ns_id: lower.net_ns_id,
        mc_filter: Default::default(),
        held: RxMode::default(),
    });
    let dev = Dev {
        uid,
        name: key,
        port: port.clone(),
    };
    {
        let mut devs = DEVS.lock();
        devs.insert(id, dev);
        NR_DEVS.store(devs.len(), Ordering::Release);
    }
    let _ = iface::with_features(&name, |dev| dev.dev_id = dev_id);
    // `ipvlan_ethtool_get_drvinfo`.
    iface::set_driver_info(&name, "ipvlan", Some("0.1"), String::new());
    iface::set_send_info(&name, id, data::ipvlan_start_xmit);
    // `ipvlan_get_stats64`: the device counts its own packets.
    iface::set_sw_netstats(&name, true);
    let linked = iface::try_set_mtu(&name, req.mtu.unwrap_or(lower.mtu))
        .and_then(|()| iface::lookup(&name).ok_or(ENODEV))
        .and_then(|dev| crate::netdev_adj::netdev_upper_dev_link(lower, &dev))
        // The lower device may have left before the port was there.
        .and_then(|()| iface::lookup_uid(lower.uid).ok_or(ENODEV));
    match linked {
        Ok(lower) => {
            iface::set_device_control(&name, Arc::new(IpvlanControl { id, uid }));
            iface::set_ndo_open_stop(&name, ipvlan_open_stop);
            if let Some(flags) = data.flags {
                port.state.lock().flags = flags;
            }
            ipvlan_set_port_mode(port, data.mode.unwrap_or(IPVLAN_MODE_L3));
            transfer_features(&name, &lower);
            transfer_operstate(&name, &lower);
            Ok(name)
        }
        Err(errno) => {
            let _ = ipvlan_link_delete(&name);
            Err(errno)
        }
    }
}

/// The registration-time hook; [`data::ipvlan_start_xmit`] replaces it at once.
fn ipvlan_xmit_ctx(id: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    data::ipvlan_start_xmit(id, frame, meta, iface::TxSkbInfo::default())
}

/// `ipvlan_set_port_mode`: with the mode, `IFF_NOARP` changes on every device.
fn ipvlan_set_port_mode(port: &Port, mode: u16) {
    let old = core::mem::replace(&mut port.state.lock().mode, mode);
    if old == mode {
        return;
    }
    for name in port.names() {
        let noarp = LinkFlags::one(IFF_NOARP, mode != IPVLAN_MODE_L2);
        let changed = crate::stack::kernel_admin(&name)
            .and_then(|admin| iface::flags::change(&admin, noarp).ok())
            .unwrap_or(0);
        if let Some(net_ns_id) = iface::net_ns_of(&name).filter(|_| changed != 0) {
            rtmsg_ifinfo_change(net_ns_id, &name, changed);
        }
    }
}

/// `ipvlan_open`: whatever a program made of `IFF_NOARP`, it is as the mode of
/// the device `name` has it.
fn noarp_by_mode(name: &str, port: &Port) {
    let (set, clear) = match port.mode().0 {
        IPVLAN_MODE_L2 => (0, IFF_NOARP),
        _ => (IFF_NOARP, 0),
    };
    iface::flags::setup(name, set, clear);
}

/// `ipvlan_nl_changelink`, after [`may_change`].
fn ipvlan_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let data = parse(data)?;
    let (_, dev) = by_name(name).ok_or(ENODEV)?;
    if let Some(mode) = data.mode {
        ipvlan_set_port_mode(&dev.port, mode);
    }
    if let Some(flags) = data.flags {
        dev.port.state.lock().flags = flags;
    }
    Ok(())
}

/// `ipvlan_link_delete`, with the port if this was its last device.
fn ipvlan_link_delete(name: &str) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let (id, dev) = by_name(name).ok_or(ENODEV)?;
    // `unregister_netdevice` closes it first.
    ipvlan_stop(&dev.port, id);
    unlink(&dev);
    forget(&dev.port, id);
    iface::unregister(name);
    Ok(())
}

/// `netdev_upper_dev_unlink(ipvlan->phy_dev, dev)`. Out of line: a snapshot is
/// large.
#[inline(never)]
fn unlink(dev: &Dev) {
    if let (Some(lower), Some(dev)) = (iface::lookup_uid(dev.port.dev), iface::lookup_uid(dev.uid))
    {
        crate::netdev_adj::netdev_upper_dev_unlink(&lower, &dev);
    }
}

/// `ipvlan_uninit` for device `id`, which is closed.
fn forget(port: &Port, id: u64) {
    let last = {
        let mut state = port.state.lock();
        state.slaves.retain(|slave| slave.id != id);
        state.slaves.is_empty()
    };
    {
        let mut devs = DEVS.lock();
        devs.remove(&id);
        NR_DEVS.store(devs.len(), Ordering::Release);
    }
    if last {
        data::port_destroy(port);
    }
}

/// `ndo_open` / `ndo_stop` of an ipvlan device.
fn ipvlan_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let _rtnl = rtnl_lock();
    let Some((id, dev)) = by_name(name) else {
        return Ok(());
    };
    if !up {
        ipvlan_stop(&dev.port, id);
        return Ok(());
    }
    let (own, net_ns_id) = {
        let now = iface::lookup_uid(dev.uid).ok_or(ENODEV)?;
        (OwnMode::of(&now), now.net_ns_id)
    };
    if let Some(slave) = dev.port.state.lock().slave_mut(id) {
        slave.up = true;
        slave.net_ns_id = net_ns_id;
    }
    noarp_by_mode(name, &dev.port);
    set_rx_mode(&dev, id, &own);
    Ok(())
}

/// `ipvlan_stop`.
fn ipvlan_stop(port: &Port, id: u64) {
    let held = port.state.lock().slave_mut(id).map(|slave| {
        slave.up = false;
        core::mem::take(&mut slave.held)
    });
    if let Some(mut held) = held {
        // Nothing remembers these references after this.
        let _ = held.become_mode(port.dev, &RxMode::default(), true);
    }
}

/// `ipvlan_change_rx_flags` and `ipvlan_set_multicast_mac_filter` of device `id`,
/// whose mode is now `own`; again later if the lower device is busy.
fn set_rx_mode(dev: &Dev, id: u64, own: &OwnMode) {
    let running = |port: &Port| {
        let state = port.state.lock();
        let slave = state.slaves.iter().find(|slave| slave.id == id)?;
        slave.up.then(|| slave.held.clone())
    };
    let Some(mut held) = running(&dev.port) else {
        return;
    };
    let result = held.become_mode(dev.port.dev, &RxMode::lists(own), false);
    let filter = own.filter();
    if let Some(slave) = dev.port.state.lock().slave_mut(id) {
        slave.held = held;
        slave.mc_filter = filter;
    }
    if result == Err(EBUSY) {
        rx_mode::defer_busy(dev.uid);
    }
}

/// The device-control hook of an ipvlan device (`ipvlan_netdev_ops`), and what
/// `ipvlan_ethtool_ops` ask the lower device.
#[derive(Debug)]
struct IpvlanControl {
    id: u64,
    uid: DevUid,
}

impl iface::DeviceControl for IpvlanControl {
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }

    fn configures_under_rtnl(&self) -> bool {
        true
    }

    fn unicast_filter(&self) -> bool {
        true
    }

    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        // The address changes with rtnl held since before `config` was made;
        // without it this is a receive mode, which does not wait here.
        let setter = rtnl_is_held();
        let Some(_rtnl) = rtnl_trylock() else {
            rx_mode::defer(self.uid, 1);
            return Ok(());
        };
        if setter {
            let dev = iface::lookup_uid(self.uid).ok_or(ENODEV)?;
            // There is no `ndo_set_mac_address`.
            if dev.mac != config.mac {
                return Err(EOPNOTSUPP);
            }
            if dev.mtu != config.mtu {
                validate_mtu(config.mtu)?;
            }
        }
        let dev = by_id(self.id).ok_or(ENODEV)?;
        set_rx_mode(&dev, self.id, &OwnMode::configured(config));
        Ok(())
    }
}

impl crate::nic::NicControl for IpvlanControl {
    /// `ipvlan_ethtool_get_link_ksettings`.
    fn link_ksettings(&self) -> crate::nic::Result<crate::nic::LinkKsettings> {
        let dev = by_id(self.id).ok_or(ENODEV)?;
        crate::nic::with_control(&dev.port.dev_name, |lower| lower.link_ksettings())
    }
}

/// `ipvlan_device_event`.
fn ipvlan_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    if !active() {
        return nn::NOTIFY_DONE;
    }
    let dev = info.dev;
    // A device that moves to another namespace is registered still.
    if event == nn::NETDEV_UNREGISTER && iface::uid_of(&dev.name) != Some(dev.uid) {
        unregistered(dev);
        return nn::NOTIFY_DONE;
    }
    let Some(port) = port_of(dev.uid) else {
        return nn::NOTIFY_DONE;
    };
    if event == nn::NETDEV_PRE_TYPE_CHANGE {
        // "Forbid underlying device to change its type."
        return nn::NOTIFY_BAD;
    }
    for name in port.names() {
        match event {
            nn::NETDEV_UP | nn::NETDEV_DOWN | nn::NETDEV_CHANGE => transfer_operstate(&name, dev),
            nn::NETDEV_FEAT_CHANGE => transfer_features(&name, dev),
            // `ipvlan_adjust_mtu`.
            nn::NETDEV_CHANGEMTU => {
                let _ = iface::try_set_mtu(&name, dev.mtu);
            }
            nn::NETDEV_CHANGEADDR => address_changed(&name, dev.mac),
            _ => {}
        }
    }
    nn::NOTIFY_DONE
}

/// The ipvlan device `name` has the address of its lower device, `mac` now.
#[inline(never)]
fn address_changed(name: &str, mac: [u8; 6]) {
    let _ = iface::with_features(name, |entry| entry.mac = mac);
    if let Some(dev) = iface::lookup(name) {
        nn::call_netdevice_notifiers(nn::NETDEV_CHANGEADDR, &dev);
        rtnetlink_event(nn::NETDEV_CHANGEADDR, &dev);
    }
}

/// NETDEV_UNREGISTER of `dev`, which is no longer registered: the ipvlan devices
/// on it go too. An ipvlan device that went by another path than `dellink` is
/// forgotten.
#[inline(never)]
fn unregistered(dev: &NetIfaceSnapshot) {
    let own = by_name(&dev.name).filter(|(_, own)| own.uid == dev.uid);
    let port = port_of(dev.uid);
    if own.is_none() && port.is_none() {
        return;
    }
    let _rtnl = rtnl_lock();
    if let Some((id, own)) = own {
        ipvlan_stop(&own.port, id);
        forget(&own.port, id);
    }
    let Some(port) = port else {
        return;
    };
    for name in port.names() {
        if let Some(net_ns_id) = iface::net_ns_of(&name) {
            rtmsg_ifinfo(net_ns_id, &name, RTM_DELLINK);
        }
        let _ = ipvlan_link_delete(&name);
    }
}

static IPVLAN_NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: ipvlan_device_event,
    priority: 0,
};

/// `register_netdevice_notifier(&ipvlan_notifier_block)`, done when the first
/// ipvlan device is created.
fn ensure_notifier() {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&IPVLAN_NOTIFIER);
    }
}

/// `ipvlan_nl_fillinfo`.
fn ipvlan_nl_fillinfo(name: &str) -> Option<Vec<u8>> {
    let (_, dev) = by_name(name)?;
    let (mode, flags) = dev.port.mode();
    let mut out = Vec::new();
    put(&mut out, IFLA_IPVLAN_MODE, &mode.to_ne_bytes());
    put(&mut out, IFLA_IPVLAN_FLAGS, &flags.to_ne_bytes());
    Some(out)
}

/// The `ipvlan` rtnl link kind (`ipvlan_link_ops`).
pub static IPVLAN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "ipvlan",
    validate: |_, data| parse(data).map(drop),
    newlink: ipvlan_link_new,
    changelink: Some(ipvlan_changelink),
    dellink: Some(ipvlan_link_delete),
    owns: is_ipvlan,
    fill_info: ipvlan_nl_fillinfo,
    get_iflink: |name| link_ops::iflink_of(lower_uid(name)),
    get_link_net: |name| link_ops::net_of_link(lower_uid(name)),
};

/// Every ipvlan device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<Arc<str>> = DEVS.lock().values().map(|dev| dev.name.clone()).collect();
    for name in names {
        let _ = ipvlan_link_delete(&name);
    }
}
