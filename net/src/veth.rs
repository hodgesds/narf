// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Virtual Ethernet pairs: Linux `drivers/net/veth.c`, the `veth`
//! rtnl link kind (#4078, ranked next after dummy).
//!
//! `ip link add veth0 type veth peer name veth1` creates two
//! Ethernet devices wired back to back: a frame transmitted on one
//! is received on the other (`veth_xmit` → `netif_rx` on the peer).
//! Deleting either end deletes both (`veth_dellink`). The peer is
//! named by the `VETH_INFO_PEER` nested attribute in
//! `IFLA_INFO_DATA` (an `ifinfomsg` followed by link attributes);
//! without it both ends take `veth%d` names. Of the peer's attributes
//! its name, address, MTU and network namespace count, and of its
//! `ifinfomsg` the index and `IFF_UP`.
//!
//! Not here: XDP/gro offload flags, and per-peer queue counts.
//! Carrier follows the peer's administrative state at transmit
//! time: a frame for a down peer is dropped, as `veth_xmit` drops
//! when the peer is not up.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};
use crate::netlink_route::{rtmsg_ifinfo, RTM_DELLINK, RTM_NEWLINK};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EADDRNOTAVAIL: i32 = 99;

/// `VETH_INFO_PEER` (include/uapi/linux/veth.h).
const VETH_INFO_PEER: u16 = 1;
/// `sizeof(struct ifinfomsg)`.
const IFINFOMSG_LEN: usize = 16;
/// The peer's attributes that count, besides its namespace.
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFF_UP: u32 = 1;

#[derive(Clone, Debug)]
struct VethEnd {
    id: u64,
    name: String,
    peer: String,
}

static ENDS: IrqSafeSpinLock<Vec<VethEnd>> = IrqSafeSpinLock::new(Vec::new());
static NR_ENDS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_ENDS.load(Ordering::Acquire) != 0
}

/// Whether `name` is one end of a veth pair.
pub fn is_veth(name: &str) -> bool {
    active() && ENDS.lock().iter().any(|e| e.name == name)
}

/// The peer device name of a veth end.
pub fn peer_of(name: &str) -> Option<String> {
    if !active() {
        return None;
    }
    ENDS.lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.peer.clone())
}

fn valid_ether_addr(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

pub(crate) fn dev_valid_name(name: &str) -> bool {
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

/// What `VETH_INFO_PEER` asks of the peer.
#[derive(Debug)]
struct PeerReq<'a> {
    name: Option<String>,
    address: Option<[u8; 6]>,
    mtu: Option<u32>,
    ifindex: u32,
    up: bool,
    /// Its link attributes, for the namespace they name.
    attrs: &'a [u8],
}

/// Parse `IFLA_INFO_DATA`'s `VETH_INFO_PEER`, an `ifinfomsg` followed by link
/// attributes, and check them as `veth_validate(peer_tb)` does. `Ok(None)`
/// without one: the peer is a default `veth%d`.
fn parse_peer(data: Option<&[u8]>) -> Result<Option<PeerReq<'_>>, i32> {
    let Some(peer) = data.and_then(|data| link_ops::find(data, VETH_INFO_PEER)) else {
        return Ok(None);
    };
    if peer.len() < IFINFOMSG_LEN {
        return Err(EINVAL);
    }
    let (header, attrs) = peer.split_at(IFINFOMSG_LEN);
    let word = |at: usize| {
        u32::from_ne_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let (ifindex, flags) = (word(4), word(8));
    // `rtnl_dev_combine_flags`: an `ifi_change` of 0 is ~0.
    let change = if word(12) == 0 { u32::MAX } else { word(12) };
    if ifindex > i32::MAX as u32 {
        return Err(EINVAL);
    }
    let name = match link_ops::find(attrs, IFLA_IFNAME) {
        Some(raw) => {
            let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
            let name = core::str::from_utf8(raw).map_err(|_| EINVAL)?;
            if !dev_valid_name(name) {
                return Err(EINVAL);
            }
            Some(String::from(name))
        }
        None => None,
    };
    let address = link_ops::find(attrs, IFLA_ADDRESS);
    check_address(address)?;
    Ok(Some(PeerReq {
        name,
        address: address.and_then(|raw| raw.try_into().ok()),
        mtu: link_ops::find_u32(attrs, IFLA_MTU),
        ifindex,
        up: flags & change & IFF_UP != 0,
        attrs,
    }))
}

fn check_address(address: Option<&[u8]>) -> Result<(), i32> {
    let Some(addr) = address else {
        return Ok(());
    };
    if !valid_ether_addr(addr) {
        link_ops::set_extack("veth: Invalid link address");
        return Err(if addr.len() == 6 {
            EADDRNOTAVAIL
        } else {
            EINVAL
        });
    }
    Ok(())
}

fn veth_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    check_address(req.address_raw)?;
    parse_peer(data)?;
    Ok(())
}

fn register_end(
    pattern: &str,
    mac: [u8; 6],
    id: u64,
    ifindex: u32,
    mtu: Option<u32>,
    net_ns_id: u64,
) -> Result<String, i32> {
    let name = iface::try_register_with_context(pattern, mac, id, veth_xmit_ctx, ifindex)?;
    iface::set_send_info(&name, id, veth_hard_start_xmit);
    let configured = mtu
        .map_or(Ok(()), |mtu| iface::try_set_mtu(&name, mtu))
        .and_then(|()| iface::dev_change_net_namespace(&name, net_ns_id));
    if let Err(e) = configured {
        iface::unregister(&name);
        return Err(e);
    }
    iface::set_driver_info(&name, "veth", None, String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    // Carrier on from creation; the peer-state drop is at xmit.
    iface::set_link_metadata(&name, true, None, None);
    Ok(name)
}

/// `veth_newlink`: create both ends or neither. The peer is in the namespace
/// its own attributes name, else in that of the request; one without
/// attributes is where the device goes.
fn veth_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let peer = parse_peer(data)?;
    let named_net = match &peer {
        Some(peer) => link_ops::requested_net(req.nets, peer.attrs)?,
        None => None,
    };
    let peer_ns = match (&named_net, &peer) {
        (Some(net), _) => net.net_ns_id,
        (None, Some(_)) => req.net_ns_id,
        (None, None) => req.target_ns.unwrap_or(req.net_ns_id),
    };
    let peer = peer.unwrap_or(PeerReq {
        name: None,
        address: None,
        mtu: req.mtu,
        ifindex: 0,
        up: false,
        attrs: &[],
    });
    let peer_pattern = peer.name.unwrap_or_else(|| String::from("veth%d"));
    let pattern = match req.ifname {
        Some(name) => {
            if !dev_valid_name(name) {
                return Err(EINVAL);
            }
            String::from(name)
        }
        None => String::from("veth%d"),
    };
    if pattern == peer_pattern && !pattern.contains('%') {
        return Err(EEXIST);
    }
    for pat in [&pattern, &peer_pattern] {
        if !pat.contains('%') && iface::lookup(pat).is_some() {
            return Err(EEXIST);
        }
    }
    let id_a = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let id_b = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac_a = req.address.unwrap_or_else(|| random_mac(id_a));
    let mac_b = peer.address.unwrap_or_else(|| random_mac(id_b));
    // "if (ifmp && (dev->ifindex != 0)) peer->ifindex = ifmp->ifi_index;"
    let index_b = if req.ifindex != 0 { peer.ifindex } else { 0 };
    let name_b = register_end(&peer_pattern, mac_b, id_b, index_b, peer.mtu, peer_ns)?;
    let name_a = match register_end(&pattern, mac_a, id_a, req.ifindex, req.mtu, req.net_ns_id) {
        Ok(name) => name,
        Err(e) => {
            iface::unregister(&name_b);
            return Err(e);
        }
    };
    {
        let mut g = ENDS.lock();
        g.push(VethEnd {
            id: id_a,
            name: name_a.clone(),
            peer: name_b.clone(),
        });
        g.push(VethEnd {
            id: id_b,
            name: name_b.clone(),
            peer: name_a.clone(),
        });
        NR_ENDS.store(g.len(), Ordering::Release);
    }
    if peer.up {
        if let Err(e) = crate::netlink_route::configure_link_up(&name_b) {
            let _ = veth_dellink(&name_a);
            return Err(e);
        }
    }
    // The request's own notification is about the device.
    rtmsg_ifinfo(peer_ns, &name_b, RTM_NEWLINK);
    Ok(name_a)
}

fn veth_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    veth_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `veth_xmit`: deliver the frame on the peer device. A peer that
/// is administratively down drops it (transmit still succeeds,
/// counted as a drop by the registry accounting). The peer receives through
/// `netif_rx`, so a frame that is sent on, back and forth, does not nest.
fn veth_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    _meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() {
        return Err(());
    }
    let peer = ENDS
        .lock()
        .iter()
        .find(|e| e.id == cookie)
        .map(|e| e.peer.clone())
        .ok_or(())?;
    let Some(dev) = iface::lookup(&peer) else {
        return Ok(());
    };
    if !dev.link_up {
        return Ok(());
    }
    crate::softnet::netif_rx(&dev, frame.to_vec(), crate::softnet::Entry::Frame);
    Ok(())
}

/// `veth_dellink`: deleting either end deletes the pair.
fn veth_dellink(name: &str) -> Result<(), i32> {
    let peer = {
        let mut g = ENDS.lock();
        let at = g.iter().position(|e| e.name == name).ok_or(ENODEV)?;
        let peer = g[at].peer.clone();
        g.retain(|e| e.name != name && e.name != peer);
        NR_ENDS.store(g.len(), Ordering::Release);
        peer
    };
    if let Some(dev) = iface::lookup(&peer) {
        rtmsg_ifinfo(dev.net_ns_id, &peer, RTM_DELLINK);
    }
    iface::unregister(name);
    iface::unregister(&peer);
    Ok(())
}

fn veth_owns(name: &str) -> bool {
    is_veth(name)
}

fn veth_get_iflink(name: &str) -> Option<u32> {
    peer_of(name).and_then(|peer| iface::ifindex_of(&peer))
}

/// The `veth` rtnl link kind (`veth_link_ops`).
pub static VETH_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: "veth",
    validate: veth_validate,
    newlink: veth_newlink,
    changelink: None,
    dellink: Some(veth_dellink),
    owns: veth_owns,
    fill_info: |_| None,
    get_iflink: veth_get_iflink,
};

/// Every veth pair, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = ENDS.lock().iter().map(|e| e.name.clone()).collect();
    for name in names {
        let _ = veth_dellink(&name);
    }
}
