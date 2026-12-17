// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/xfrm/xfrm_interface_core.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_interface_core.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// - net/xfrm/xfrm_state.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_state.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// Copyright (C) 2018 secunet Security Networks AG
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! xfrm interfaces: the rtnetlink link kind `xfrm`
//! (`ip link add ipsec0 type xfrm if_id 7`).
//!
//! An xfrm interface is a route target for IPsec: what is routed to it is
//! looked up against the policies and SAs carrying its interface ID
//! (`XFRMA_IF_ID`) in the namespace it was created in, transformed and
//! sent from there; what an SA with that interface ID decapsulates is
//! received on the interface. As Linux's `xfrm_interface_core.c`:
//!
//! - `IFLA_XFRM_LINK`, `IFLA_XFRM_IF_ID` and `IFLA_XFRM_COLLECT_METADATA`
//!   with Linux's checks and errnos on create and change; one interface
//!   per interface ID, one collect-metadata interface per namespace.
//! - Transmit: the policy lookup with the interface ID (and `link` as the
//!   flow's output interface and the outer IPv4 route's device); no
//!   policy or a bundle of another interface ID counts `tx_carrier_errors`
//!   and answers the sender with "host unreachable"; a bundle routed back
//!   into the interface counts `collisions`; a packet over the bundle's
//!   MTU answers with "fragmentation needed" / "packet too big".
//! - Receive: a packet decapsulated by an SA whose interface ID matches an
//!   interface that is up (else the collect-metadata interface) is
//!   received on it, and the inbound policy check uses that interface ID.
//!   An interface moved to another namespace keeps its SAs and policies
//!   in the one it was created in: received packets are checked there,
//!   then cross with their security path dropped.
//! - Per-interface RX/TX packet and byte counters (`NETDEV_PCPU_STAT_TSTATS`)
//!   and Linux's error counters.
//!
//! NARF's stack is Ethernet-framed: the interface is registered as an
//! Ethernet device whose neighbours resolve to itself (`IFF_NOARP`),
//! like a `wireguard` device. Not done: metadata dsts, so a
//! collect-metadata interface receives but cannot transmit (Linux too
//! refuses a packet without `xfrm_md_info`); the BPF kfuncs
//! (`xfrm_interface_bpf.c`), which need SCHED_CLS programs NARF does not
//! run; the IPIP/IPv6 tunnel handlers for IPComp's uncompressed packets;
//! ICMP errors about the outer packets (`xfrmi4_err` / `xfrmi6_err`);
//! `IFLA_LINK_NETNSID`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::selector::{v4, Flow};
use super::state::XfrmState;
use super::uapi::*;
use crate::netlink_route::link_ops::{self, LinkReq, RtnlLinkOps};

/// `IFLA_XFRM_*` (`include/uapi/linux/if_link.h`).
pub const IFLA_XFRM_UNSPEC: u16 = 0;
pub const IFLA_XFRM_LINK: u16 = 1;
pub const IFLA_XFRM_IF_ID: u16 = 2;
pub const IFLA_XFRM_COLLECT_METADATA: u16 = 3;

/// The link kind.
pub const KIND: &str = "xfrm";

/// `ETH_DATA_LEN`, `ETH_MIN_MTU` and `IP_MAX_MTU` (`xfrmi_dev_setup`).
pub const DEFAULT_MTU: u32 = 1500;
pub const MIN_MTU: u32 = 68;
pub const MAX_MTU: u32 = 65535;

const IPV6_MIN_MTU: u32 = 1280;

const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;

/// `struct xfrm_if_parms`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XfrmIfParms {
    /// `IFLA_XFRM_LINK`: the underlying device's ifindex (0: none).
    pub link: u32,
    /// `IFLA_XFRM_IF_ID`.
    pub if_id: u32,
    /// `IFLA_XFRM_COLLECT_METADATA`.
    pub collect_md: bool,
}

/// `struct xfrm_if`.
#[derive(Copy, Clone, Debug)]
struct XfrmIf {
    /// The device (NARF ifindexes are unique across namespaces).
    ifindex: u32,
    /// The transmit hook's cookie.
    token: u64,
    mac: [u8; 6],
    /// `xi->net`: the namespace of the SAs and policies.
    net: u64,
    p: XfrmIfParms,
}

static DEVS: IrqSafeSpinLock<Vec<XfrmIf>> = IrqSafeSpinLock::new(Vec::new());
/// `DEVS.len()`, read without the lock on the packet paths.
static COUNT: AtomicUsize = AtomicUsize::new(0);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

fn by_ifindex(ifindex: u32) -> Option<XfrmIf> {
    DEVS.lock().iter().find(|d| d.ifindex == ifindex).copied()
}

fn by_token(token: u64) -> Option<XfrmIf> {
    DEVS.lock().iter().find(|d| d.token == token).copied()
}

fn by_name(name: &str) -> Option<XfrmIf> {
    if COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    by_ifindex(crate::iface::lookup(name)?.ifindex)
}

/// `dev->rtnl_link_ops == &xfrmi_link_ops`.
pub fn is_xfrmi(name: &str) -> bool {
    by_name(name).is_some()
}

/// The interface's `(link, if_id, collect_md)`.
pub fn parms(name: &str) -> Option<XfrmIfParms> {
    by_name(name).map(|d| d.p)
}

/// `IFF_NOARP` for the neighbour layers: an xfrm interface's neighbours
/// resolve at once, to the interface's own address.
pub fn noarp_ha(iface_name: &str) -> Option<[u8; 6]> {
    by_name(iface_name).map(|d| d.mac)
}

/// `xfrmi_locate`: the interface of `if_id` in `net`.
fn locate(devs: &[XfrmIf], net: u64, if_id: u32) -> Option<XfrmIf> {
    devs.iter()
        .find(|d| d.net == net && !d.p.collect_md && d.p.if_id == if_id)
        .copied()
}

// ── link kind ───────────────────────────────────────────────────────────

/// `xfrmi_link_ops`.
pub static XFRMI_LINK_OPS: RtnlLinkOps = RtnlLinkOps {
    kind: KIND,
    validate: xfrmi_validate,
    newlink: xfrmi_newlink,
    changelink: Some(xfrmi_changelink),
    dellink: Some(xfrmi_dellink),
    owns: is_xfrmi,
    fill_info: xfrmi_fill_info,
    get_iflink: xfrmi_get_iflink,
};

/// `IFLA_INFO_DATA` through `xfrmi_policy` (the deprecated nested parse:
/// a short `u32` or a flag with a payload is `-ERANGE`, unknown types are
/// skipped) and `xfrmi_netlink_parms`.
pub fn parse_parms(data: Option<&[u8]>) -> Result<XfrmIfParms, i32> {
    let mut p = XfrmIfParms::default();
    let Some(raw) = data else {
        return Ok(p);
    };
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        let ty = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            break;
        }
        let v = &raw[off + 4..off + len];
        match ty {
            IFLA_XFRM_LINK | IFLA_XFRM_IF_ID => {
                let b: [u8; 4] = v.get(..4).ok_or(ERANGE)?.try_into().map_err(|_| ERANGE)?;
                if ty == IFLA_XFRM_LINK {
                    p.link = u32::from_ne_bytes(b);
                } else {
                    p.if_id = u32::from_ne_bytes(b);
                }
            }
            IFLA_XFRM_COLLECT_METADATA => {
                if !v.is_empty() {
                    return Err(ERANGE);
                }
                p.collect_md = true;
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(p)
}

/// The attribute parse and `dev_validate_mtu` (`xfrmi_validate` itself
/// accepts everything).
fn xfrmi_validate(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<(), i32> {
    parse_parms(data)?;
    if let Some(mtu) = req.mtu {
        if mtu < MIN_MTU {
            link_ops::set_extack("mtu less than device minimum");
            return Err(EINVAL);
        }
        if mtu > MAX_MTU {
            link_ops::set_extack("mtu greater than device maximum");
            return Err(EINVAL);
        }
    }
    Ok(())
}

static NOTIFIER: crate::netdev_notifier::NotifierBlock = crate::netdev_notifier::NotifierBlock {
    notifier_call: xfrmi_netdev_event,
    priority: 0,
};

fn ensure_notifier() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::AcqRel) {
        let _ = crate::netdev_notifier::register_netdevice_notifier(&NOTIFIER);
    }
}

/// `xfrmi_dev_uninit`: an interface unregistered by whatever path
/// (`ip link del`, a namespace going away) leaves the table. A namespace
/// move also sends NETDEV_UNREGISTER, while the device stays registered.
fn xfrmi_netdev_event(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if event == crate::netdev_notifier::NETDEV_UNREGISTER
        && COUNT.load(Ordering::Acquire) != 0
        && crate::iface::lookup_ifindex(info.dev.ifindex).is_none()
    {
        let mut devs = DEVS.lock();
        if let Some(pos) = devs.iter().position(|d| d.ifindex == info.dev.ifindex) {
            devs.remove(pos);
            COUNT.store(devs.len(), Ordering::Release);
        }
    }
    crate::netdev_notifier::NOTIFY_DONE
}

/// `xfrmi_newlink` + `xfrmi_create` + `xfrmi_dev_init`. The SAs and
/// policies are those of the namespace the request came from.
fn xfrmi_newlink(req: &LinkReq<'_>, data: Option<&[u8]>) -> Result<String, i32> {
    let p = parse_parms(data)?;
    let net = req.net_ns_id;
    check_new(net, &p)?;
    let pattern = req.ifname.unwrap_or("xfrm%d");
    if !pattern.contains("%d") && crate::iface::lookup_in(net, pattern).is_some() {
        return Err(EEXIST);
    }
    ensure_notifier();
    // The underlying device's address, else a random one (it never leaves
    // the host: the interface has no link-layer header on Linux).
    let mac =
        match crate::iface::lookup_ifindex(p.link).filter(|d| p.link != 0 && d.net_ns_id == net) {
            Some(d) => d.mac,
            None => {
                let mut m = [0u8; 6];
                crate::ip_output::get_random_bytes(&mut m);
                m[0] = (m[0] & 0xfe) | 0x02;
                m
            }
        };
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    let name =
        crate::iface::try_register_with_context(pattern, mac, token, xfrmi_xmit, req.ifindex)?;
    if net != 0 {
        if let Err(e) = crate::iface::dev_change_net_namespace(&name, net) {
            crate::iface::unregister(&name);
            return Err(e);
        }
    }
    let Some(ifindex) = crate::iface::lookup_in(net, &name).map(|d| d.ifindex) else {
        crate::iface::unregister(&name);
        return Err(ENOMEM);
    };
    // Requests are not serialized against each other: check again under
    // the table lock and give the device back if another one won.
    {
        let mut devs = DEVS.lock();
        let clash = if p.collect_md {
            devs.iter().any(|d| d.net == net && d.p.collect_md)
        } else {
            locate(&devs, net, p.if_id).is_some()
        };
        if !clash {
            devs.push(XfrmIf {
                ifindex,
                token,
                mac,
                net,
                p,
            });
            COUNT.store(devs.len(), Ordering::Release);
        }
        if clash {
            drop(devs);
            crate::iface::unregister(&name);
            return Err(EEXIST);
        }
    }
    crate::iface::set_sw_netstats(&name, true);
    crate::iface::set_mtu(&name, req.mtu.unwrap_or(DEFAULT_MTU));
    // A software tunnel has carrier whenever it is up.
    crate::iface::set_link_metadata(&name, true, None, None);
    Ok(name)
}

/// `xfrmi_newlink`'s checks.
fn check_new(net: u64, p: &XfrmIfParms) -> Result<(), i32> {
    let devs = DEVS.lock();
    if p.collect_md {
        if p.link != 0 || p.if_id != 0 {
            link_ops::set_extack("link and if_id must be zero");
            return Err(EINVAL);
        }
        if devs.iter().any(|d| d.net == net && d.p.collect_md) {
            return Err(EEXIST);
        }
    } else {
        if p.if_id == 0 {
            link_ops::set_extack("if_id must be non zero");
            return Err(EINVAL);
        }
        if locate(&devs, net, p.if_id).is_some() {
            return Err(EEXIST);
        }
    }
    Ok(())
}

/// `xfrmi_changelink` + `xfrmi_update` + `xfrmi_change`: a new interface
/// ID; `link` and collect-metadata cannot change.
fn xfrmi_changelink(name: &str, data: Option<&[u8]>) -> Result<(), i32> {
    let me = by_name(name).ok_or(ENODEV)?;
    let p = parse_parms(data)?;
    if p.if_id == 0 {
        link_ops::set_extack("if_id must be non zero");
        return Err(EINVAL);
    }
    if p.collect_md || me.p.collect_md {
        link_ops::set_extack("collect_md can't be changed");
        return Err(EINVAL);
    }
    let mut devs = DEVS.lock();
    if let Some(other) = locate(&devs, me.net, p.if_id) {
        if other.ifindex != me.ifindex {
            return Err(EEXIST);
        }
    }
    let d = devs
        .iter_mut()
        .find(|d| d.ifindex == me.ifindex)
        .ok_or(ENODEV)?;
    if d.p.link != p.link {
        return Err(EINVAL);
    }
    d.p.if_id = p.if_id;
    Ok(())
}

/// `xfrmi_dellink` (`unregister_netdevice`; the notifier drops the entry).
fn xfrmi_dellink(name: &str) -> Result<(), i32> {
    if !is_xfrmi(name) {
        return Err(EOPNOTSUPP);
    }
    crate::iface::unregister(name);
    Ok(())
}

fn push_attr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize((out.len() + 3) & !3, 0);
}

/// `xfrmi_fill_info`.
fn xfrmi_fill_info(name: &str) -> Option<Vec<u8>> {
    let p = by_name(name)?.p;
    let mut out = Vec::new();
    push_attr(&mut out, IFLA_XFRM_LINK, &p.link.to_ne_bytes());
    push_attr(&mut out, IFLA_XFRM_IF_ID, &p.if_id.to_ne_bytes());
    if p.collect_md {
        push_attr(&mut out, IFLA_XFRM_COLLECT_METADATA, &[]);
    }
    Some(out)
}

/// `xfrmi_get_iflink`: `link` (so a dump carries `IFLA_LINK` 0 for an
/// interface without one, as Linux's does).
fn xfrmi_get_iflink(name: &str) -> Option<u32> {
    by_name(name).map(|d| d.p.link)
}

/// `xfrmi_exit_rtnl`: namespace `net_ns_id` is going away. The interfaces
/// whose SAs and policies lived there go, wherever they are now, and so
/// do the interfaces in it (`default_device_exit_net` deletes a device of
/// an rtnl link kind).
pub fn netns_exit(net_ns_id: u64) {
    if COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let devs: Vec<XfrmIf> = DEVS.lock().clone();
    for d in devs {
        let Some(dev) = crate::iface::lookup_ifindex(d.ifindex) else {
            continue;
        };
        if d.net == net_ns_id || dev.net_ns_id == net_ns_id {
            crate::iface::unregister(&dev.name);
        }
    }
}

// ── receive ─────────────────────────────────────────────────────────────

/// The interface `xfrmi_rcv_cb` hands a decapsulated packet to.
#[derive(Clone, Debug)]
pub(crate) struct RxDev {
    pub name: String,
    /// The namespace the interface is in now.
    pub ns: u64,
    pub mac: [u8; 6],
    /// The interface ID the inbound policy check uses: the interface's,
    /// or the SA's on a collect-metadata interface.
    pub if_id: u32,
    /// The interface left the namespace of its SAs (`xnet`).
    pub xnet: bool,
}

/// `xfrmi_lookup`: the interface that is up with the SA's interface ID,
/// else the collect-metadata interface if it is up, in the SA's
/// namespace `net`.
pub(crate) fn rcv_lookup(net: u64, sa_if_id: u32) -> Option<RxDev> {
    if COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let (named, md) = {
        let devs = DEVS.lock();
        let named = devs
            .iter()
            .filter(|d| d.net == net && !d.p.collect_md && d.p.if_id == sa_if_id)
            .copied()
            .collect::<Vec<_>>();
        let md = devs
            .iter()
            .find(|d| d.net == net && d.p.collect_md)
            .copied();
        (named, md)
    };
    let up = |d: &XfrmIf| {
        crate::iface::lookup_ifindex(d.ifindex)
            .filter(|s| s.link_up)
            .map(|s| (*d, s))
    };
    let (d, s) = named
        .iter()
        .find_map(up)
        .or_else(|| md.as_ref().and_then(up))?;
    Some(RxDev {
        name: s.name,
        ns: s.net_ns_id,
        mac: d.mac,
        if_id: if d.p.collect_md { sa_if_id } else { d.p.if_id },
        xnet: s.net_ns_id != d.net,
    })
}

/// `xfrmi_rcv_cb` with an error: a packet its SA dropped counts as an
/// `rx_errors` and `rx_dropped` of the interface that would have had it.
pub(crate) fn rcv_err(net: u64, sa_if_id: u32) {
    if let Some(d) = rcv_lookup(net, sa_if_id) {
        rx_dropped(&d);
    }
}

pub(crate) fn rx_dropped(d: &RxDev) {
    crate::iface::note_rx_errors(&d.name, 1);
    crate::iface::note_rx_drop(&d.name, 1);
}

/// `xfrmi_decode_session` for a packet with a security path whose last SA
/// has `sa_if_id`, received on `iface`: the interface ID of the policy
/// check when `iface` is an xfrm interface that is up.
pub(crate) fn decode_session(iface: &str, sa_if_id: u32) -> Option<u32> {
    let d = by_name(iface)?;
    crate::iface::lookup_ifindex(d.ifindex).filter(|s| s.link_up)?;
    Some(if d.p.collect_md { sa_if_id } else { d.p.if_id })
}

// ── transmit ────────────────────────────────────────────────────────────

const ETH_HLEN: usize = 14;

/// `ndo_start_xmit` (`xfrmi_xmit`): `Ok` always, the counters say what
/// happened.
fn xfrmi_xmit(token: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    let Some(xi) = by_token(token) else {
        return Err(());
    };
    let Some(dev) = crate::iface::lookup_ifindex(xi.ifindex) else {
        return Err(());
    };
    if xmit(&xi, &dev, frame).is_err() {
        crate::iface::note_tx_errors(&dev.name, 1);
        crate::iface::note_tx_dropped(&dev.name, 1);
    }
    Ok(())
}

/// `xfrmi_xmit` + `xfrmi_xmit2`; `Err` is its `tx_err`.
fn xmit(xi: &XfrmIf, dev: &crate::iface::NetIfaceSnapshot, frame: &[u8]) -> Result<(), ()> {
    if frame.len() <= ETH_HLEN {
        return Err(());
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let ip = &frame[ETH_HLEN..];
    let len = match (ethertype, ip[0] >> 4) {
        (0x0800, 4) if ip.len() >= 20 => usize::from(u16::from_be_bytes([ip[2], ip[3]])),
        (0x86dd, 6) if ip.len() >= 40 => 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]])),
        _ => return Err(()),
    };
    if len > ip.len() {
        return Err(());
    }
    let pkt = &ip[..len];
    let mut fl = super::selector::flow_of(pkt).ok_or(())?;
    fl.oif = xi.p.link as i32;
    if xi.p.collect_md {
        // No `xfrm_md_info`: NARF has no metadata dsts.
        return Err(());
    }
    let if_id = xi.p.if_id;
    let xs = super::net_if_exists(xi.net)
        .and_then(|n| super::output::bundle(&n, &fl, if_id).ok().map(|xs| (n, xs)));
    let Some((n, xs)) = xs.filter(|(_, xs)| xs.first().is_some_and(|x| x.if_id() == if_id)) else {
        link_failure(dev, pkt);
        return Err(());
    };
    let (daddr, family) = outer_daddr(&fl, &xs);
    let Some(tdev) = outer_dev(xi.net, &daddr, family, xi.p.link) else {
        link_failure(dev, pkt);
        return Err(());
    };
    if tdev.ifindex == xi.ifindex {
        // "Local routing loop detected!"
        crate::iface::note_collisions(&dev.name, 1);
        return Err(());
    }
    let mut mtu = xs.iter().rev().fold(tdev.mtu, |m, x| state_mtu(x, m));
    mtu = mtu.min(dev.mtu);
    if len > mtu as usize {
        if pkt[0] >> 4 == 6 {
            mtu = mtu.max(IPV6_MIN_MTU);
            if len > IPV6_MIN_MTU as usize {
                icmp6_error(dev, pkt, 2, 0, mtu);
                return Err(());
            }
        } else if pkt[6] & 0x40 != 0 {
            icmp4_error(dev, pkt, 4, mtu);
            return Err(());
        }
    }
    if super::output::send_bundle(&n, &xs, pkt.to_vec(), xi.p.link) {
        crate::iface::dev_sw_netstats_tx_add(&dev.name, 1, len);
    } else {
        crate::iface::note_tx_errors(&dev.name, 1);
        crate::iface::note_tx_aborted_errors(&dev.name, 1);
    }
    Ok(())
}

/// The destination of the outermost header the bundle `xs` puts on `fl`.
fn outer_daddr(fl: &Flow, xs: &[Arc<XfrmState>]) -> (XAddr, u16) {
    let (mut daddr, mut family) = (fl.daddr, fl.family);
    for x in xs {
        if matches!(x.mode, XFRM_MODE_TUNNEL | XFRM_MODE_BEET) {
            daddr = x.daddr;
            family = x.family;
        }
    }
    (daddr, family)
}

/// The device the outer packet leaves by in `ns` (`dst->dev` of the
/// bundle), the IPv4 route bound to `oif` when it is nonzero.
fn outer_dev(
    ns: u64,
    daddr: &XAddr,
    family: u16,
    oif: u32,
) -> Option<crate::iface::NetIfaceSnapshot> {
    if family == AF_INET {
        let d = v4(daddr);
        if crate::iface::is_local_addr_in(ns, d) {
            return crate::iface::lookup_in(ns, "lo");
        }
        return crate::iface::ethernet_route_in(ns, d, oif).map(|r| r.dev);
    }
    if crate::ipv6::addrs::is_local_in(ns, daddr) {
        return crate::iface::lookup_in(ns, "lo");
    }
    match crate::ipv6::route::lookup_in(ns, daddr, None) {
        crate::ipv6::route::NextHop::Direct(i)
        | crate::ipv6::route::NextHop::Gateway { iface: i, .. } => crate::iface::lookup_in(ns, &i),
        crate::ipv6::route::NextHop::Unreachable => None,
    }
}

/// `x->props.header_len` as `esp_init_state` / `ah_init_state` /
/// `ipcomp_init_state` set it.
fn header_len(x: &XfrmState) -> u32 {
    let outer_ip: u32 = if x.family == AF_INET6 { 40 } else { 20 };
    let tunnel = if x.mode == XFRM_MODE_TUNNEL {
        outer_ip
    } else {
        0
    };
    match (x.proto, &x.esp) {
        (IPPROTO_ESP, Some(e)) => {
            let (sel_family, encap) = {
                let d = x.dynm.lock();
                (d.sel.family, d.encap.map_or(0, |e| e.encap_type))
            };
            let mut l = (super::esp::ESP_HDR_LEN + e.iv_len) as u32 + tunnel;
            if x.mode == XFRM_MODE_BEET && sel_family != AF_INET6 {
                // IPV4_BEET_PHMAXLEN, and on IPv6 the larger header.
                l += 8 + if x.family == AF_INET6 { 20 } else { 0 };
            }
            l + match encap {
                UDP_ENCAP_ESPINUDP => 8,
                TCP_ENCAP_ESPINTCP => 2,
                _ => 0,
            }
        }
        (IPPROTO_AH, _) => super::ah::hdr_len(x, x.family) as u32 + tunnel,
        _ => tunnel,
    }
}

/// `xfrm_state_mtu`: the largest packet `x` turns into one of at most
/// `mtu` bytes.
pub(crate) fn state_mtu(x: &XfrmState, mtu: u32) -> u32 {
    let hl = header_len(x);
    let esp = match (&x.esp, x.proto) {
        (Some(e), IPPROTO_ESP) if x.is_valid() => e,
        _ => return if mtu <= hl { 1 } else { mtu - hl },
    };
    // ALIGN(crypto_aead_blocksize(aead), 4).
    let blksize = ((esp.block as u32) + 3) & !3;
    let net_adj = match x.mode {
        XFRM_MODE_TRANSPORT | XFRM_MODE_BEET => match x.family {
            AF_INET => 20,
            AF_INET6 => 40,
            _ => 0,
        },
        _ => 0,
    };
    let overhead = hl + esp.icv_len as u32 + net_adj;
    if mtu <= overhead {
        return 1;
    }
    let payload = (mtu - overhead) & !(blksize.max(1) - 1);
    if payload <= 2 {
        return 1;
    }
    payload + net_adj - 2
}

/// `dst_link_failure` on the route to the interface: "host unreachable"
/// (`ipv4_link_failure`) / "address unreachable" (`ip6_link_failure`) to
/// the sender, and `tx_carrier_errors`.
fn link_failure(dev: &crate::iface::NetIfaceSnapshot, pkt: &[u8]) {
    crate::iface::note_tx_carrier_errors(&dev.name, 1);
    if pkt[0] >> 4 == 4 {
        icmp4_error(dev, pkt, 1, 0);
    } else {
        icmp6_error(dev, pkt, 1, 3, 0);
    }
}

/// Whether an ICMP error may answer the IPv4 packet `pkt` (RFC 1122
/// 3.2.2: not about an ICMP error, a non-first fragment or a
/// broadcast / multicast destination).
fn icmp4_allowed(pkt: &[u8]) -> bool {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff != 0
        || pkt[16] >= 224
        || pkt[16..20] == [0xff; 4]
    {
        return false;
    }
    !(pkt[9] == 1
        && pkt
            .get(ihl)
            .is_some_and(|t| matches!(t, 3 | 4 | 5 | 11 | 12)))
}

/// `icmp_ndo_send(skb, ICMP_DEST_UNREACH, code, info)` in the interface's
/// namespace. A sender on this host gets it through `lo`.
fn icmp4_error(dev: &crate::iface::NetIfaceSnapshot, pkt: &[u8], code: u8, info: u32) {
    if !icmp4_allowed(pkt) {
        return;
    }
    let ns = dev.net_ns_id;
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let body = crate::pkt_icmp_extra::build_error(3, code, info, pkt);
    if !crate::iface::is_local_addr_in(ns, src) {
        crate::ip_forward::send_icmp_error_nonblocking(ns, crate::ipv4::Ipv4Addr(src), None, body);
        return;
    }
    let total = 20 + body.len();
    let mut frame = alloc::vec![0u8; ETH_HLEN + total];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    if crate::pkt::write_ipv4_header(&mut frame[ETH_HLEN..], total as u16, 1, src, src).is_none() {
        return;
    }
    crate::pkt::set_ipv4_checksum(&mut frame[ETH_HLEN..ETH_HLEN + 20]);
    frame[ETH_HLEN + 20..].copy_from_slice(&body);
    if let Some(lo) = crate::iface::lookup_in(ns, "lo") {
        let _ = lo.xmit(&frame);
    }
}

/// `icmpv6_ndo_send(skb, type, code, info)`. NARF does not forward IPv6,
/// so the sender is on this host: the error goes to it through `lo` (not
/// about an ICMPv6 error).
fn icmp6_error(dev: &crate::iface::NetIfaceSnapshot, pkt: &[u8], typ: u8, code: u8, info: u32) {
    let ns = dev.net_ns_id;
    let mut src = [0u8; 16];
    src.copy_from_slice(&pkt[8..24]);
    if pkt[6] == 58 && pkt.get(40).is_some_and(|t| *t < 128) {
        return;
    }
    if !crate::ipv6::addrs::is_local_in(ns, &src) {
        return;
    }
    let mut body = crate::pkt_ipv6::icmp6_error_body(typ, code, info, pkt);
    let c = crate::pkt_ipv6::pseudo_checksum(src, src, 58, &body);
    body[2..4].copy_from_slice(&c.to_be_bytes());
    let mut frame = alloc::vec![0u8; ETH_HLEN + 40];
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let h = &mut frame[ETH_HLEN..];
    h[0] = 0x60;
    h[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
    h[6] = 58;
    h[7] = 64;
    h[8..24].copy_from_slice(&src);
    h[24..40].copy_from_slice(&src);
    frame.extend_from_slice(&body);
    if let Some(lo) = crate::iface::lookup_in(ns, "lo") {
        let _ = lo.xmit(&frame);
    }
}
