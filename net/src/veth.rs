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
//! `ifinfomsg` the index and the flags. The peer is there first, and is set
//! up before it has the other end, so it can not be asked to be up at once.
//!
//! Not here: XDP/gro offload flags, and per-peer queue counts.
//! Both ends have carrier while both are up ([`OpenStop`]), and a
//! frame for a peer that is down is dropped.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, shared_arc, IrqSafeSpinLock};

use crate::iface::{self, flags::LinkFlags};
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EADDRNOTAVAIL: i32 = 99;
const ENOTCONN: i32 = 107;

/// `VETH_INFO_PEER` (include/uapi/linux/veth.h).
const VETH_INFO_PEER: u16 = 1;
/// `sizeof(struct ifinfomsg)`.
const IFINFOMSG_LEN: usize = 16;
/// The peer's attributes that count, besides its namespace.
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;

#[derive(Clone, Debug)]
struct VethEnd {
    id: u64,
    name: narf_lib::tcb_arena::TcbString,
    /// `priv->peer`, which the first end of a new pair does not have yet.
    peer: Option<narf_lib::tcb_arena::TcbString>,
}

impl VethEnd {
    fn peer(&self) -> Option<String> {
        self.peer.as_ref().map(|peer| String::from(peer.as_str()))
    }
}

static ENDS: IrqSafeSpinLock<TcbVec<VethEnd>> = IrqSafeSpinLock::new(TcbVec::new());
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
        .and_then(VethEnd::peer)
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

/// What `VETH_INFO_PEER` asks of the peer.
#[derive(Debug)]
struct PeerReq<'a> {
    name: Option<&'a str>,
    address: Option<[u8; 6]>,
    mtu: Option<u32>,
    ifindex: u32,
    flags: LinkFlags,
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
    let ifindex = word(4);
    if ifindex > i32::MAX as u32 {
        return Err(EINVAL);
    }
    let name = link_ops::find(attrs, IFLA_IFNAME)
        .map(iface::ifname_attr)
        .transpose()?;
    let address = link_ops::find(attrs, IFLA_ADDRESS);
    check_address(address)?;
    Ok(Some(PeerReq {
        name,
        address: address.and_then(|raw| raw.try_into().ok()),
        mtu: link_ops::find_u32(attrs, IFLA_MTU),
        ifindex,
        flags: LinkFlags::of(header),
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

/// Register the end `id`, which has no peer yet.
fn register_end(
    pattern: &str,
    mac: [u8; 6],
    id: u64,
    ifindex: u32,
    mtu: Option<u32>,
    net_ns_id: u64,
) -> Result<String, i32> {
    let name =
        iface::try_register_with_context(net_ns_id, pattern, mac, id, veth_xmit_ctx, ifindex)?;
    iface::set_send_info(&name, id, veth_hard_start_xmit);
    if let Err(e) = mtu.map_or(Ok(()), |mtu| iface::try_set_mtu(&name, mtu)) {
        iface::unregister(&name);
        return Err(e);
    }
    iface::set_driver_info(&name, "veth", None, String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    // "netif_carrier_off(dev)" for either end.
    iface::starts_with_carrier(&name);
    iface::set_link_metadata(&name, false, None, None);
    if let Some(dev) = iface::lookup(&name) {
        iface::set_open_stop_target(&dev, shared_arc(OpenStop { id }));
    }
    let end = VethEnd {
        id,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        peer: None,
    };
    let mut ends = lock_with_spare(|| ENDS.lock(), 1);
    ends.push(end);
    NR_ENDS.store(ends.len(), Ordering::Release);
    drop(ends);
    Ok(name)
}

/// `rcu_assign_pointer(priv->peer, ..)` of both ends.
fn tie(a: (u64, &str), b: (u64, &str)) {
    let (name_a, name_b) = (
        narf_lib::tcb_arena::TcbString::copy_from_str(a.1),
        narf_lib::tcb_arena::TcbString::copy_from_str(b.1),
    );
    let mut ends = ENDS.lock();
    for (id, peer) in [(a.0, name_b), (b.0, name_a)] {
        if let Some(end) = ends.iter_mut().find(|end| end.id == id) {
            end.peer = Some(peer);
        }
    }
}

/// `veth_open` and `veth_close` of the end `id`: both ends have carrier while both are up.
#[derive(Debug)]
struct OpenStop {
    id: u64,
}

impl OpenStop {
    /// This end and its peer, while they are a pair.
    fn names(&self) -> Option<(String, String)> {
        let ends = ENDS.lock();
        let end = ends.iter().find(|end| end.id == self.id)?;
        Some((String::from(end.name.as_str()), end.peer()?))
    }
}

fn is_up(name: &str) -> bool {
    iface::with_features(name, |dev| dev.link_up).unwrap_or(false)
}

impl iface::OpenStopTarget for OpenStop {
    /// Before the device is up, so that nobody is told of the carrier it comes up with.
    fn open(&self, dev: &iface::NetIfaceSnapshot) -> Result<(), i32> {
        let (_, peer) = self.names().ok_or(ENOTCONN)?;
        if is_up(&peer) {
            iface::set_link_metadata(&dev.name, true, None, None);
        }
        Ok(())
    }

    /// The peer hears of its carrier once this end is up and what it sends arrives. It is
    /// set without a lock over both ends: this returns only once what it set is still right.
    fn transition(&self, _event: iface::OpenStopEvent) {
        let mut set = None;
        while let Some((name, peer)) = self.names() {
            let carrier = is_up(&name) && is_up(&peer);
            if set == Some(carrier) {
                return;
            }
            iface::set_link_metadata(&name, carrier, None, None);
            iface::set_link_metadata(&peer, carrier, None, None);
            set = Some(carrier);
        }
    }
}

/// `veth_newlink`: create both ends or neither. The peer is in the namespace
/// its own attributes name, else as [`LinkReq::peer_net`] says.
fn veth_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let peer = parse_peer(data)?;
    let named_net = match &peer {
        Some(peer) => link_ops::peer_net(req.nets, peer.attrs)?,
        None => None,
    };
    let peer_ns = named_net
        .as_ref()
        .map_or_else(|| req.peer_net(peer.is_some()), |net| net.net_ns_id);
    let peer = peer.unwrap_or(PeerReq {
        name: None,
        address: None,
        mtu: req.mtu,
        ifindex: 0,
        flags: LinkFlags::of(&[]),
        attrs: &[],
    });
    let peer_pattern = peer.name.unwrap_or("veth%d");
    let pattern = req.ifname.unwrap_or("veth%d");
    let id_a = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let id_b = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac_a = req.address.unwrap_or_else(|| random_mac(id_a));
    let mac_b = peer.address.unwrap_or_else(|| random_mac(id_b));
    // "if (ifmp && (dev->ifindex != 0)) peer->ifindex = ifmp->ifi_index;"
    let index_b = if req.ifindex != 0 { peer.ifindex } else { 0 };
    let name_b = register_end(peer_pattern, mac_b, id_b, index_b, peer.mtu, peer_ns)?;
    if peer.name.is_some() {
        let _ = iface::with_features(&name_b, |dev| {
            dev.name_assign_type = iface::NET_NAME_USER;
        });
    }
    if let Err(e) = crate::netlink_route::rtnl_configure_link(&name_b, peer.flags) {
        let _ = veth_dellink(&name_b);
        return Err(e);
    }
    let name_a = match register_end(pattern, mac_a, id_a, req.ifindex, req.mtu, req.dev_net()) {
        Ok(name) => name,
        Err(e) => {
            let _ = veth_dellink(&name_b);
            return Err(e);
        }
    };
    tie((id_a, &name_a), (id_b, &name_b));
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
        .and_then(VethEnd::peer)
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
        let peer = g[at].peer();
        g.retain(|e| e.name != name && peer.as_deref().is_none_or(|peer| e.name != peer));
        NR_ENDS.store(g.len(), Ordering::Release);
        peer
    };
    iface::unregister(name);
    if let Some(peer) = peer {
        iface::unregister(&peer);
    }
    Ok(())
}

fn veth_owns(name: &str) -> bool {
    is_veth(name)
}

fn veth_link(name: &str) -> Option<iface::DevUid> {
    peer_of(name).and_then(|peer| iface::uid_of(&peer))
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
    // `veth_get_iflink`: 0 for the end of a new pair that has no peer yet.
    get_iflink: |name| Some(link_ops::iflink_of(veth_link(name)).unwrap_or(0)),
    get_link_net: |name| link_ops::net_of_link(veth_link(name)),
};

/// Every veth pair, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = ENDS
        .lock()
        .iter()
        .map(|e| String::from(e.name.as_str()))
        .collect();
    for name in names {
        let _ = veth_dellink(&name);
    }
}
