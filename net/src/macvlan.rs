// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Macvlan devices: Linux `drivers/net/macvlan.c`, the `macvlan`
//! rtnl link kind (#4078).
//!
//! `ip link add link <lower> name macvlan0 type macvlan mode
//! bridge` creates an Ethernet device with its own MAC over a
//! lower device; transmit forwards to the lower unchanged (the
//! frame already carries the macvlan source address). Modes are
//! the `enum macvlan_mode` values from
//! `include/uapi/linux/if_link.h`, carried in `IFLA_MACVLAN_MODE`.
//!
//! Not here (remainder on #4078): RX demultiplexing by destination
//! MAC from the lower device (frames arriving on the lower are not
//! yet steered to the macvlan that owns their dst address), the
//! mode-specific inter-macvlan forwarding rules (bridge/vepa/
//! private), `IFLA_MACVLAN_FLAGS`, and source-mode MAC lists.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::netdev_notifier as nn;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::netlink_route::{rtmsg_ifinfo, RTM_DELLINK};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EADDRNOTAVAIL: i32 = 99;

/// `IFLA_MACVLAN_MODE` (`enum macvlan_mode`).
pub const IFLA_MACVLAN_MODE: u16 = 1;
pub const MACVLAN_MODE_PRIVATE: u32 = 1;
pub const MACVLAN_MODE_VEPA: u32 = 2;
pub const MACVLAN_MODE_BRIDGE: u32 = 4;
pub const MACVLAN_MODE_PASSTHRU: u32 = 8;
pub const MACVLAN_MODE_SOURCE: u32 = 16;

#[derive(Clone, Debug)]
struct Macvlan {
    id: u64,
    name: String,
    lower_ifindex: u32,
    mode: u32,
}

static MACVLANS: IrqSafeSpinLock<Vec<Macvlan>> = IrqSafeSpinLock::new(Vec::new());
static NR_MACVLANS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_MACVLANS.load(Ordering::Acquire) != 0
}

/// Whether `name` is a macvlan device.
pub fn is_macvlan(name: &str) -> bool {
    active() && MACVLANS.lock().iter().any(|m| m.name == name)
}

/// The lower ifindex of macvlan `name` (`dev_get_iflink`).
pub fn lower_ifindex(name: &str) -> Option<u32> {
    if !active() {
        return None;
    }
    MACVLANS
        .lock()
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.lower_ifindex)
}

/// `netif_is_macvlan_port`: whether a macvlan is on the device `ifindex`.
/// Its `rx_handler` is taken on Linux; here the macvlan registers none.
pub(crate) fn is_macvlan_port(ifindex: u32) -> bool {
    active() && MACVLANS.lock().iter().any(|m| m.lower_ifindex == ifindex)
}

fn valid_mode(mode: u32) -> bool {
    matches!(
        mode,
        MACVLAN_MODE_PRIVATE
            | MACVLAN_MODE_VEPA
            | MACVLAN_MODE_BRIDGE
            | MACVLAN_MODE_PASSTHRU
            | MACVLAN_MODE_SOURCE
    )
}

/// Parse `IFLA_MACVLAN_MODE` from `IFLA_INFO_DATA`; absent is the
/// Linux default, private.
fn parse_mode(data: Option<&[u8]>) -> Result<u32, i32> {
    let Some(data) = data else {
        return Ok(MACVLAN_MODE_PRIVATE);
    };
    let mut off = 0;
    while off + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([data[off + 2], data[off + 3]]);
        if len < 4 || off + len > data.len() {
            return Err(EINVAL);
        }
        if ty == IFLA_MACVLAN_MODE {
            if len < 8 {
                return Err(EINVAL);
            }
            let mode =
                u32::from_ne_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
            return if valid_mode(mode) {
                Ok(mode)
            } else {
                Err(EINVAL)
            };
        }
        off += (len + 3) & !3;
    }
    Ok(MACVLAN_MODE_PRIVATE)
}

fn macvlan_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    // `macvlan_validate`: a lower device is required.
    if req.link.is_none() {
        link_ops::set_extack("macvlan: lower device required");
        return Err(EINVAL);
    }
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("macvlan: Invalid link address");
            return Err(EINVAL);
        }
        if addr[0] & 1 != 0 || addr.iter().all(|b| *b == 0) {
            link_ops::set_extack("macvlan: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    parse_mode(data)?;
    Ok(())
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

/// `macvlan_common_newlink`: the lower device is one of the request's own
/// network namespace, and an Ethernet one (`macvlan_port_create`).
fn macvlan_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let mut lower = iface::by_index_in(req.net_ns_id, req.link.ok_or(EINVAL)?).ok_or(ENODEV)?;
    // "When creating macvlans or macvtaps on top of other macvlans - use the
    // real device as the lowerdev."
    if let Some(real) = lower_ifindex(&lower.name) {
        lower = iface::lookup_ifindex(real).ok_or(ENODEV)?;
    }
    if lower.hatype() != crate::raw_sock::ARPHRD_ETHER {
        return Err(EINVAL);
    }
    let mtu = req.mtu.unwrap_or(lower.mtu);
    if mtu > lower.mtu {
        return Err(EINVAL);
    }
    // `netdev_is_rx_handler_busy`: a port of a bridge or bond, or below MACsec.
    if iface::netdev_rx_handler(&lower.name).is_some() {
        return Err(EBUSY);
    }
    let mode = parse_mode(data)?;
    let pattern = match req.ifname {
        Some(name) if crate::veth::dev_valid_name(name) => String::from(name),
        Some(_) => return Err(EINVAL),
        None => String::from("macvlan%d"),
    };
    if !pattern.contains('%') && iface::lookup(&pattern).is_some() {
        return Err(EEXIST);
    }
    ensure_notifier();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = req.address.unwrap_or_else(|| random_mac(id));
    let name = iface::try_register_with_context(&pattern, mac, id, macvlan_xmit_ctx, req.ifindex)?;
    iface::set_send_info(&name, id, macvlan_hard_start_xmit);
    if req.net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name, req.net_ns_id) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    if let Err(e) = iface::try_set_mtu(&name, mtu) {
        iface::unregister(&name);
        return Err(e);
    }
    iface::set_driver_info(&name, "macvlan", None, String::new());
    {
        let mut g = MACVLANS.lock();
        g.push(Macvlan {
            id,
            name: name.clone(),
            lower_ifindex: lower.ifindex,
            mode,
        });
        NR_MACVLANS.store(g.len(), Ordering::Release);
    }
    let linked = iface::lookup(&name)
        .ok_or(ENODEV)
        .and_then(|dev| crate::netdev_adj::netdev_upper_dev_link(&lower, &dev))
        // The lower device may have left before the notifier knew this one.
        .and_then(|()| iface::lookup_ifindex(lower.ifindex).ok_or(ENODEV));
    if let Err(e) = linked {
        let _ = macvlan_dellink(&name);
        return Err(e);
    }
    iface::set_link_metadata(&name, lower.carrier, None, None);
    Ok(name)
}

/// `macvlan_device_event`: a macvlan device goes with its lower device
/// (NETDEV_UNREGISTER), so its frames never leave through another device
/// that gets the same ifindex later. One unregistered by another path than
/// `dellink` is forgotten.
fn macvlan_device_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    // "twiddle thumbs on netns device moves": the device is registered still.
    if event != nn::NETDEV_UNREGISTER
        || !active()
        || iface::lookup_ifindex(info.dev.ifindex).is_some()
    {
        return nn::NOTIFY_DONE;
    }
    let above: Vec<String> = {
        let mut g = MACVLANS.lock();
        g.retain(|m| m.name != info.dev.name);
        NR_MACVLANS.store(g.len(), Ordering::Release);
        g.iter()
            .filter(|m| m.lower_ifindex == info.dev.ifindex)
            .map(|m| m.name.clone())
            .collect()
    };
    for name in above {
        if let Some(dev) = iface::lookup(&name) {
            rtmsg_ifinfo(dev.net_ns_id, &name, RTM_DELLINK);
        }
        let _ = macvlan_dellink(&name);
    }
    nn::NOTIFY_DONE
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

fn macvlan_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    macvlan_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `macvlan_start_xmit`: forward to the lower device unchanged.
fn macvlan_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() {
        return Err(());
    }
    let lower_ifindex = MACVLANS
        .lock()
        .iter()
        .find(|m| m.id == cookie)
        .map(|m| m.lower_ifindex)
        .ok_or(())?;
    let lower = iface::lookup_ifindex(lower_ifindex).ok_or(())?;
    lower.xmit_meta_info(frame, meta, info)
}

fn macvlan_dellink(name: &str) -> Result<(), i32> {
    {
        let mut g = MACVLANS.lock();
        let at = g.iter().position(|m| m.name == name).ok_or(ENODEV)?;
        g.remove(at);
        NR_MACVLANS.store(g.len(), Ordering::Release);
    }
    // Drops the link to the lower device too (`netdev_unregistered`).
    iface::unregister(name);
    Ok(())
}

fn macvlan_fill_info(name: &str) -> Option<Vec<u8>> {
    if !active() {
        return None;
    }
    let mode = MACVLANS
        .lock()
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.mode)?;
    let mut out = Vec::new();
    out.extend_from_slice(&8u16.to_ne_bytes());
    out.extend_from_slice(&IFLA_MACVLAN_MODE.to_ne_bytes());
    out.extend_from_slice(&mode.to_ne_bytes());
    Some(out)
}

/// The `macvlan` rtnl link kind (`macvlan_link_ops`).
pub static MACVLAN_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "macvlan",
    validate: macvlan_validate,
    newlink: macvlan_newlink,
    changelink: None,
    dellink: Some(macvlan_dellink),
    owns: is_macvlan,
    fill_info: macvlan_fill_info,
    get_iflink: lower_ifindex,
};

/// Every macvlan device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = MACVLANS.lock().iter().map(|m| m.name.clone()).collect();
    for name in names {
        let _ = macvlan_dellink(&name);
    }
}
