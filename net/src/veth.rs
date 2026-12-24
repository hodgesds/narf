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
//! without it both ends take `veth%d` names.
//!
//! Not here: `VETH_INFO_PEER`'s full peer attribute set (only
//! `IFLA_IFNAME` is honoured; peer MTU/address/netns are the
//! remainder), XDP/gro offload flags, and per-peer queue counts.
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

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EADDRNOTAVAIL: i32 = 99;

/// `VETH_INFO_PEER` (include/uapi/linux/veth.h).
const VETH_INFO_PEER: u16 = 1;
/// `IFLA_IFNAME` inside the peer's attribute set.
const IFLA_IFNAME: u16 = 3;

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

/// Parse `IFLA_INFO_DATA` for the peer name: a `VETH_INFO_PEER`
/// nested attribute holding an `ifinfomsg` (16 bytes) followed by
/// link attributes, of which `IFLA_IFNAME` names the peer.
/// `Ok(None)` = no peer attribute (default `veth%d` peer).
fn parse_peer_name(data: Option<&[u8]>) -> Result<Option<String>, i32> {
    let Some(data) = data else {
        return Ok(None);
    };
    let mut off = 0;
    while off + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        let kind = u16::from_ne_bytes([data[off + 2], data[off + 3]]) & 0x3fff;
        if len < 4 || off + len > data.len() {
            return Err(EINVAL);
        }
        if kind == VETH_INFO_PEER {
            // ifinfomsg (16 bytes) then nested link attributes.
            let peer = &data[off + 4..off + len];
            if peer.len() < 16 {
                return Err(EINVAL);
            }
            let mut poff = 16;
            while poff + 4 <= peer.len() {
                let plen = u16::from_ne_bytes([peer[poff], peer[poff + 1]]) as usize;
                let pkind = u16::from_ne_bytes([peer[poff + 2], peer[poff + 3]]) & 0x3fff;
                if plen < 4 || poff + plen > peer.len() {
                    return Err(EINVAL);
                }
                if pkind == IFLA_IFNAME {
                    let raw = &peer[poff + 4..poff + plen];
                    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
                    let name = core::str::from_utf8(raw).map_err(|_| EINVAL)?;
                    if !dev_valid_name(name) {
                        return Err(EINVAL);
                    }
                    return Ok(Some(String::from(name)));
                }
                poff += (plen + 3) & !3;
            }
            return Ok(None);
        }
        off += (len + 3) & !3;
    }
    Ok(None)
}

fn veth_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    if let Some(addr) = req.address_raw {
        if addr.len() != 6 {
            link_ops::set_extack("veth: Invalid link address");
            return Err(EINVAL);
        }
        if !valid_ether_addr(addr) {
            link_ops::set_extack("veth: Invalid link address");
            return Err(EADDRNOTAVAIL);
        }
    }
    parse_peer_name(data)?;
    Ok(())
}

fn register_end(
    pattern: &str,
    mac: [u8; 6],
    id: u64,
    ifindex: u32,
    mtu: Option<u32>,
) -> Result<String, i32> {
    let name = iface::try_register_with_context(pattern, mac, id, veth_xmit_ctx, ifindex)?;
    iface::set_send_info(&name, id, veth_hard_start_xmit);
    if let Some(mtu) = mtu {
        if let Err(e) = iface::try_set_mtu(&name, mtu) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    iface::set_driver_info(&name, "veth", None, String::new());
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    // Carrier on from creation; the peer-state drop is at xmit.
    iface::set_link_metadata(&name, true, None, None);
    Ok(name)
}

/// `veth_newlink`: create both ends or neither.
fn veth_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let peer_pattern = parse_peer_name(data)?.unwrap_or_else(|| String::from("veth%d"));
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
    let name_a = register_end(&pattern, mac_a, id_a, req.ifindex, req.mtu)?;
    let name_b = match register_end(&peer_pattern, random_mac(id_b), id_b, 0, req.mtu) {
        Ok(name) => name,
        Err(e) => {
            iface::unregister(&name_a);
            return Err(e);
        }
    };
    if req.net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name_a, req.net_ns_id) {
            iface::unregister(&name_a);
            iface::unregister(&name_b);
            return Err(e);
        }
    }
    {
        let mut g = ENDS.lock();
        g.push(VethEnd {
            id: id_a,
            name: name_a.clone(),
            peer: name_b.clone(),
        });
        g.push(VethEnd {
            id: id_b,
            name: name_b,
            peer: name_a.clone(),
        });
        NR_ENDS.store(g.len(), Ordering::Release);
    }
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
