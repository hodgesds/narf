// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2007 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2003 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2003-2025 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_output.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_output.c
//   Original authors: Herbert Xu
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/ipv4/esp4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/esp4.c
// - net/xfrm/xfrm_ipcomp.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_ipcomp.c
//   Original authors: James Morris, Herbert Xu
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! IPsec transmit: the outbound policy lookup (`xfrm_lookup`), template
//! resolution with ACQUIRE for missing SAs (`xfrm_tmpl_resolve`), the
//! transforms in template order, innermost first (`xfrm_output_resume`),
//! and the transmission of the result.
//!
//! The IPv4 hook sits at the end of `nf_tx_filter_in`, so the plaintext
//! packet has passed LOCAL_OUT and POST_ROUTING; the transformed packet
//! passes them again on its way out, as in Linux. A per-CPU guard around
//! that second pass keeps it from being transformed again.
//!
//! Differences from Linux: there is no bundle cache (each packet looks
//! the policy and SAs up), TCP's MSS is not reduced by the ESP overhead
//! (a locally generated transport-mode packet that outgrows the MTU is
//! fragmented after ESP instead), and an IPv6 outer packet over the MTU
//! is dropped rather than fragmented.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use super::device::{DevOffload, XfrmTxOffload, XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET};
use super::input::{fix_v4, fix_v6};
use super::policy::XfrmPolicy;
use super::selector::{a4, addr_any, flow_of, v4, Flow};
use super::state::{Found, XfrmState};
use super::uapi::*;
use super::{Mib, NetXfrm};

/// What the transmit path does with the packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// No policy applies (or a bypass one): send it as it is.
    Pass,
    /// IPsec took it: sent transformed, or dropped.
    Consumed,
}

static GUARD: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

struct Guard(usize);

impl Guard {
    fn enter() -> Option<Self> {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        if GUARD[cpu].swap(true, Ordering::Acquire) {
            return None;
        }
        Some(Self(cpu))
    }
}

fn in_guard() -> bool {
    GUARD[current_cpu().min(MAX_CPUS - 1)].load(Ordering::Relaxed)
}

impl Drop for Guard {
    fn drop(&mut self) {
        GUARD[self.0].store(false, Ordering::Release);
    }
}

/// Local output of the IP packet `pkt` (`ip_local_out` / `ip6_local_out`
/// after the route's xfrm lookup). `mtu` is the egress device's MTU,
/// for segmenting a TCP super-frame before ESP.
pub(crate) fn local_out(net_ns_id: u64, pkt: &[u8], mtu: u32) -> Out {
    if in_guard() {
        return Out::Pass;
    }
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return Out::Pass;
    };
    let Some(fl) = flow_of(pkt) else {
        return Out::Pass;
    };
    let pol = super::sock::sock_policy(net_ns_id, XFRM_POLICY_OUT, &fl, 0)
        .or_else(|| n.policy_lookup(XFRM_POLICY_OUT, &fl, fl.family, 0));
    match resolve(&n, pol, &fl, XFRM_POLICY_OUT) {
        Resolved::Pass => Out::Pass,
        Resolved::Drop => Out::Consumed,
        Resolved::States(xs) => {
            for seg in segments(pkt, mtu) {
                send_through(&n, &xs, &fl, seg, true);
            }
            Out::Consumed
        }
    }
}

/// `DST_NOXFRM`: what becomes of an IPv4 packet that leaves by `iface_out` if that has
/// `disable_xfrm`, as `lo` has from the start: no policy is looked for, and what counts is
/// whether the namespace lets out what has none. `None` where policies are looked for.
fn exempt(net_ns_id: u64, iface_out: &str) -> Option<Out> {
    use narf_lib::sysctl::ipv4_conf::{either_in, Key};
    if !either_in(net_ns_id, iface_out, Key::NoXfrm) {
        return None;
    }
    let blocked = iface_out != "lo"
        && super::net_if_exists(net_ns_id)
            .is_some_and(|n| n.spd.lock().default_for(XFRM_POLICY_OUT) == XFRM_USERPOLICY_BLOCK);
    Some(if blocked { Out::Consumed } else { Out::Pass })
}

/// [`local_out`] for an IPv4 packet that leaves by `iface_out`. The policy of its socket
/// comes first.
pub(crate) fn local_out4(net_ns_id: u64, iface_out: &str, pkt: &[u8], mtu: u32) -> Out {
    if !in_guard() {
        if let Some(out) = exempt(net_ns_id, iface_out) {
            let fl = flow_of(pkt);
            let own =
                fl.and_then(|fl| super::sock::sock_policy(net_ns_id, XFRM_POLICY_OUT, &fl, 0));
            if own.is_none() {
                return out;
            }
        }
    }
    local_out(net_ns_id, pkt, mtu)
}

/// [`forward`] for an IPv4 packet that leaves by `iface_out`.
pub(crate) fn forward4(net_ns_id: u64, iface_out: &str, pkt: &[u8]) -> Out {
    match exempt(net_ns_id, iface_out) {
        Some(out) if !in_guard() => out,
        _ => forward(net_ns_id, pkt),
    }
}

/// The forwarding hook (`xfrm_lookup` on a forwarded packet's route,
/// after the FORWARD hook): the FWD policy check is [`super::input`]'s.
pub(crate) fn forward(net_ns_id: u64, pkt: &[u8]) -> Out {
    if in_guard() {
        return Out::Pass;
    }
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return Out::Pass;
    };
    let Some(fl) = flow_of(pkt) else {
        return Out::Pass;
    };
    let pol = n.policy_lookup(XFRM_POLICY_OUT, &fl, fl.family, 0);
    match resolve(&n, pol, &fl, XFRM_POLICY_OUT) {
        Resolved::Pass => Out::Pass,
        Resolved::Drop => Out::Consumed,
        Resolved::States(xs) => {
            send_through(&n, &xs, &fl, pkt.to_vec(), false);
            Out::Consumed
        }
    }
}

enum Resolved {
    Pass,
    Drop,
    States(Vec<Arc<XfrmState>>),
}

/// `xfrm_lookup` + `xfrm_expand_policies` + `xfrm_tmpl_resolve`: with a
/// sub policy, the main policy for the flow is applied as well and the
/// SAs of both are put in processing order.
fn resolve(n: &NetXfrm, pol: Option<Arc<XfrmPolicy>>, fl: &Flow, dir: u8) -> Resolved {
    let Some(pol) = pol else {
        if n.spd.lock().default_for(dir) == XFRM_USERPOLICY_BLOCK {
            n.inc(Mib::OutPolBlock);
            return Resolved::Drop;
        }
        return Resolved::Pass;
    };
    let mut pols = alloc::vec![pol];
    if pols[0].action == XFRM_POLICY_ALLOW && pols[0].ptype != XFRM_POLICY_TYPE_MAIN {
        let main = n.policy_lookup_bytype(
            XFRM_POLICY_TYPE_MAIN,
            XFRM_POLICY_OUT,
            fl,
            fl.family,
            pols[0].if_id,
        );
        pols.extend(main);
    }
    for p in &pols {
        p.touch();
    }
    if pols.iter().any(|p| p.action != XFRM_POLICY_ALLOW) {
        n.inc(Mib::OutPolBlock);
        return Resolved::Drop;
    }
    if pols.iter().all(|p| p.tmpls.is_empty()) {
        return Resolved::Pass;
    }
    let mut xs = Vec::with_capacity(XFRM_MAX_DEPTH);
    for p in &pols {
        if xs.len() + p.tmpls.len() >= XFRM_MAX_DEPTH {
            n.inc(Mib::OutPolError);
            return Resolved::Drop;
        }
        if resolve_one(n, p, fl, &mut xs).is_err() {
            n.inc(Mib::OutNoStates);
            return Resolved::Drop;
        }
    }
    if xs.is_empty() {
        return Resolved::Pass;
    }
    if pols.len() > 1 {
        xs = super::policy::sort6(xs, fl.family, |x| {
            super::policy::state_class6(x.mode, x.proto)
        });
    }
    Resolved::States(xs)
}

/// `xfrm_lookup_with_ifid` for the flow `fl` and interface ID `if_id`:
/// the SAs to apply in order (empty when the flow passes in the clear),
/// `Err` when it is dropped (blocked, or SAs missing).
pub(crate) fn bundle(n: &NetXfrm, fl: &Flow, if_id: u32) -> Result<Vec<Arc<XfrmState>>, ()> {
    let pol = n.policy_lookup(XFRM_POLICY_OUT, fl, fl.family, if_id);
    match resolve(n, pol, fl, XFRM_POLICY_OUT) {
        Resolved::Pass => Ok(Vec::new()),
        Resolved::Drop => Err(()),
        Resolved::States(xs) => Ok(xs),
    }
}

/// Kernel tests: the SAs `local_out` would apply to `fl` (in order;
/// empty when the packet passes in the clear), `Err` when it is dropped.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn resolve_for_test(n: &NetXfrm, fl: &Flow) -> Result<Vec<Arc<XfrmState>>, ()> {
    bundle(n, fl, 0)
}

/// What the packets of an SA are routed by, besides where they go
/// (`struct xfrm_dst_lookup_params`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Way {
    /// All 0 where it is not known.
    pub(super) src: XAddr,
    /// 0 is any device.
    pub(super) oif: u32,
    pub(super) mark: u32,
    pub(super) tos: u8,
    pub(super) proto: u8,
    pub(super) sport: u16,
    pub(super) dport: u16,
}

impl Way {
    /// `xfrm_bundle_create`: the packet `pkt` of `fl` keeps its route in transport
    /// mode. Each SA of `xs` in another mode looks one up for its own packets, and
    /// they leave by that of the last.
    pub(super) fn of(fl: &Flow, pkt: &[u8], xs: &[Arc<XfrmState>]) -> Self {
        let has_ports = matches!(fl.proto, IPPROTO_TCP | IPPROTO_UDP | 33 | 132 | 136);
        let (sport, dport) = if has_ports {
            (fl.sport, fl.dport)
        } else {
            (0, 0)
        };
        let own = Self {
            src: fl.saddr,
            oif: u32::try_from(fl.oif).unwrap_or(0),
            mark: fl.mark,
            tos: if pkt[0] >> 4 == 4 {
                pkt[1]
            } else {
                (pkt[0] << 4) | (pkt[1] >> 4)
            },
            proto: fl.proto,
            sport,
            dport,
        };
        let last = xs.iter().rev().find(|x| x.mode != XFRM_MODE_TRANSPORT);
        last.map_or(own, |x| own.through(x))
    }

    /// `xfrm_dst_lookup`: that of the packets that `x` makes. They have the mark
    /// that XFRMA_SET_MARK gives them (`xfrm_smark_get`), else none.
    pub(super) fn through(self, x: &XfrmState) -> Self {
        let (encap, smark) = {
            let d = x.dynm.lock();
            (d.encap, d.smark)
        };
        let (proto, sport, dport) = match encap {
            Some(e) if e.encap_type == TCP_ENCAP_ESPINTCP => (IPPROTO_TCP, e.sport, e.dport),
            Some(e) => (IPPROTO_UDP, e.sport, e.dport),
            None => (x.proto, 0, 0),
        };
        let mark = if (smark.v | smark.m) == 0 {
            0
        } else {
            (smark.v & smark.m) | (self.mark & !smark.m)
        };
        // XFRM_TYPE_LOCAL_COADDR, XFRM_TYPE_REMOTE_COADDR.
        let src = match x.proto {
            IPPROTO_DSTOPTS => x.dynm.lock().coaddr.unwrap_or(x.saddr),
            IPPROTO_ROUTING => self.src,
            _ => x.saddr,
        };
        Self {
            src,
            mark,
            proto,
            sport,
            dport,
            ..self
        }
    }

    fn by(&self) -> crate::route::RouteBy {
        crate::route::RouteBy {
            mark: self.mark,
            uid: 0,
            tos: self.tos,
        }
    }

    /// `xfrm4_dst_lookup`, but for the device.
    pub(super) fn flow4(&self, ns: u64, dst: [u8; 4]) -> crate::route::Flow4<'static> {
        let sent = crate::route::SocketFlow {
            by: self.by(),
            src: v4(&self.src),
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
        };
        crate::route::Flow4::sent(ns, dst, &sent)
    }

    fn egress4(&self, ns: u64, dst: [u8; 4]) -> Option<crate::iface::Ipv4Egress> {
        crate::iface::ethernet_route_for(self.flow4(ns, dst), self.oif).ok()
    }

    /// `xfrm6_dst_lookup`: the device and the neighbour that packets to `dst` go
    /// to.
    #[inline(never)]
    pub(super) fn egress6(
        &self,
        ns: u64,
        dst: &XAddr,
    ) -> Option<(crate::iface::NetIfaceSnapshot, XAddr)> {
        use crate::ipv6::route::{lookup_flow_in, Flow6, NextHop};
        let flow = Flow6 {
            by: self.by(),
            src: self.src,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
            ..Flow6::default()
        };
        let bound = match self.oif {
            0 => None,
            oif => Some(crate::iface::by_index_in(ns, oif)?.name),
        };
        let (name, nexthop) = match lookup_flow_in(ns, dst, bound.as_deref(), &flow) {
            NextHop::Direct(name) => (name, *dst),
            NextHop::Gateway { iface, gateway } => (iface, gateway),
            NextHop::Unreachable => return None,
        };
        // RT6_LOOKUP_F_IFACE (`ip6_route_output_flags`).
        if self.src == [0; 16] && bound.is_some_and(|bound| bound != name) {
            return None;
        }
        Some((crate::iface::lookup_in(ns, &name)?, nexthop))
    }

    /// The device that packets to `daddr` leave by (`dst->dev` of the bundle).
    #[inline(never)]
    pub(super) fn dev(
        &self,
        ns: u64,
        daddr: &XAddr,
        family: u16,
    ) -> Option<crate::iface::NetIfaceSnapshot> {
        if family == AF_INET {
            let dst = v4(daddr);
            if crate::iface::is_local_addr_in(ns, dst) {
                return crate::iface::lookup_in(ns, "lo");
            }
            return self.egress4(ns, dst).map(|route| route.dev);
        }
        if crate::ipv6::addrs::is_local_in(ns, daddr) {
            return crate::iface::lookup_in(ns, "lo");
        }
        self.egress6(ns, daddr).map(|(dev, _)| dev)
    }
}

/// `xfrm_get_saddr`: the address that packets to `daddr` leave from, out of the
/// device `oif` unless that is 0.
fn get_saddr(net_ns_id: u64, oif: u32, daddr: &XAddr, family: u16) -> Option<XAddr> {
    let way = Way {
        oif,
        ..Way::default()
    };
    if family == AF_INET {
        let dst = v4(daddr);
        if crate::iface::is_local_addr_in(net_ns_id, dst) {
            return Some(*daddr);
        }
        let src = if oif == 0 {
            let route = crate::route::route_lookup_in(net_ns_id, crate::ipv4::Ipv4Addr(dst))?;
            route.src.0
        } else {
            way.egress4(net_ns_id, dst)?.src
        };
        return Some(a4(src)).filter(|src| !addr_any(src, AF_INET));
    }
    if crate::ipv6::addrs::is_local_in(net_ns_id, daddr) {
        return Some(*daddr);
    }
    let (dev, _) = way.egress6(net_ns_id, daddr)?;
    crate::ipv6::addrs::pick_source_in(net_ns_id, &dev.name, daddr)
}

/// `xfrm_tmpl_resolve_one`: the SAs for `pol`'s templates, appended to
/// `xs`; `Err` when a required one is missing (an ACQUIRE went out).
fn resolve_one(
    n: &NetXfrm,
    pol: &Arc<XfrmPolicy>,
    fl: &Flow,
    xs: &mut Vec<Arc<XfrmState>>,
) -> Result<(), ()> {
    let (mut daddr, mut saddr) = (fl.daddr, fl.saddr);
    for t in &pol.tmpls {
        let (mut remote, mut local) = (daddr, saddr);
        if matches!(t.mode, XFRM_MODE_TUNNEL | XFRM_MODE_BEET) {
            remote = t.id.daddr;
            local = t.saddr;
            if addr_any(&local, t.encap_family) {
                let oif = u32::try_from(fl.oif).unwrap_or(0);
                local = get_saddr(n.net_ns_id, oif, &remote, t.encap_family).ok_or(())?;
            }
        }
        match n.state_find(&remote, &local, fl, t, pol, fl.family, pol.if_id) {
            Found::Valid(x) => {
                if matches!(t.mode, XFRM_MODE_TUNNEL | XFRM_MODE_BEET) {
                    daddr = x.daddr;
                    saddr = local;
                }
                xs.push(x);
            }
            Found::Pending | Found::None(_) if t.optional != 0 => {}
            Found::Pending | Found::None(_) => return Err(()),
        }
    }
    Ok(())
}

/// Split a TCP super-frame longer than `mtu` into segments
/// (`skb_gso_segment` before `xfrm_output`).
fn segments(pkt: &[u8], mtu: u32) -> Vec<Vec<u8>> {
    let v = pkt[0] >> 4;
    if pkt.len() <= mtu as usize || mtu == 0 {
        return alloc::vec![pkt.to_vec()];
    }
    let (proto, l4) = match v {
        4 => (pkt[9], usize::from(pkt[0] & 0x0f) * 4),
        _ => (pkt[6], 40),
    };
    if proto != IPPROTO_TCP || pkt.len() < l4 + 20 {
        return alloc::vec![pkt.to_vec()];
    }
    let thl = usize::from(pkt[l4 + 12] >> 4) * 4;
    let mss = (mtu as usize).saturating_sub(l4 + thl);
    let mut frame = alloc::vec![0u8; 14];
    frame[12..14].copy_from_slice(&if v == 4 { 0x0800u16 } else { 0x86ddu16 }.to_be_bytes());
    frame.extend_from_slice(pkt);
    let segs = if v == 4 {
        crate::gso::segment_ipv4_tcp(&frame, mss)
    } else {
        crate::gso::segment_ipv6_tcp(&frame, mss)
    };
    match segs {
        Some(s) => s.into_iter().map(|f| f[14..].to_vec()).collect(),
        None => alloc::vec![pkt.to_vec()],
    }
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn sum(b: &[u8]) -> u32 {
    b.chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum()
}

/// The UDP / TCP checksum of `l4` (checksum field zeroed by the
/// caller) under the pseudo-header of `pkt`'s addresses.
fn l4_csum(pkt: &[u8], proto: u8, l4: &[u8]) -> u16 {
    let addrs = if pkt[0] >> 4 == 4 {
        &pkt[12..20]
    } else {
        &pkt[8..40]
    };
    let s = sum(addrs) + u32::from(proto) + l4.len() as u32 + sum(l4);
    !fold(s)
}

/// Recompute the transport checksum of an unfragmented TCP or UDP
/// packet: the sender may have left a `CHECKSUM_PARTIAL` seed for the
/// NIC, which the encryption would freeze into the payload.
fn fix_l4_csum(pkt: &mut [u8]) {
    let (proto, off, frag) = if pkt[0] >> 4 == 4 {
        let fo = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff;
        (pkt[9], usize::from(pkt[0] & 0x0f) * 4, fo != 0)
    } else {
        match super::selector::ipv6_upper(pkt) {
            Some((p, o, f)) => (p, o, f),
            None => return,
        }
    };
    let at = match proto {
        IPPROTO_TCP => 16,
        IPPROTO_UDP => 6,
        _ => return,
    };
    if frag || pkt.len() < off + at + 2 {
        return;
    }
    if proto == IPPROTO_UDP && pkt[0] >> 4 == 4 && pkt[off + 6..off + 8] == [0, 0] {
        return;
    }
    pkt[off + at] = 0;
    pkt[off + at + 1] = 0;
    let mut c = l4_csum(pkt, proto, &pkt[off..]);
    if proto == IPPROTO_UDP && c == 0 {
        c = 0xffff;
    }
    pkt[off + at..off + at + 2].copy_from_slice(&c.to_be_bytes());
}

/// Transmit the packet `pkt` of `fl` an xfrm interface routed (`dst_output` of
/// [`bundle`]'s result, the outer route bound to `fl.oif` when it is nonzero):
/// `false` when it was not sent.
pub(crate) fn send_bundle(n: &NetXfrm, xs: &[Arc<XfrmState>], fl: &Flow, pkt: Vec<u8>) -> bool {
    send_through(n, xs, fl, pkt, false)
}

/// Apply `xs` in order to `pkt`, which is of `fl`, and transmit the result:
/// `false` when it was dropped.
fn send_through(
    n: &NetXfrm,
    xs: &[Arc<XfrmState>],
    fl: &Flow,
    mut pkt: Vec<u8>,
    local: bool,
) -> bool {
    let way = Way::of(fl, &pkt, xs);
    fix_l4_csum(&mut pkt);
    let inner_df = pkt[0] >> 4 == 4 && pkt[6] & 0x40 != 0;
    let inner_len = pkt.len();
    let inner = if local { None } else { Some(pkt.clone()) };
    // IPsec device offload: an SA alone in its bundle, bound to the
    // device the packet leaves through (`xfrm_dev_offload_ok`).
    if let [x] = xs {
        if let Some(xso) = x.offload().filter(|o| o.dir == XFRM_DEV_OFFLOAD_OUT) {
            let ok = way
                .dev(n.net_ns_id, &x.daddr, x.family)
                .is_some_and(|d| super::device::offload_ok(x, &xso, &pkt, &d, d.mtu));
            if xso.is_packet() {
                // LINUX-GAP: the clear packet is routed in its own family,
                // so a tunnel to a peer of the other family is refused.
                let same_family = (pkt[0] >> 4 == 4) == (x.family == AF_INET);
                if !ok || !same_family {
                    n.inc(Mib::OutError);
                    return false;
                }
                // The device does the whole transform: the packet goes to
                // it as it is, toward the SA's peer.
                let hw = HwTx {
                    meta: tx_offload(&xso, None),
                    peer: x.daddr,
                };
                return xmit(
                    n,
                    pkt,
                    local,
                    inner_df,
                    inner_len,
                    inner.as_deref(),
                    &way,
                    Some(&hw),
                );
            }
            if ok {
                let (out, esp) = match output_x(x, pkt.clone(), true) {
                    Ok(r) => r,
                    Err(m) => {
                        n.inc(m);
                        return false;
                    }
                };
                if let Some(esp) = esp {
                    let hw = HwTx {
                        meta: tx_offload(&xso, Some(&esp)),
                        peer: x.daddr,
                    };
                    return xmit(
                        n,
                        out,
                        local,
                        inner_df,
                        inner_len,
                        inner.as_deref(),
                        &way,
                        Some(&hw),
                    );
                }
            }
        }
    }
    // A packet-offload SA cannot be applied in software.
    if xs.iter().any(|x| x.packet_offload()) {
        n.inc(Mib::OutError);
        return false;
    }
    for x in xs {
        match output_one(x, pkt) {
            // Gone to an ESP-in-TCP connection.
            Ok(p) if p.is_empty() => return true,
            Ok(p) => pkt = p,
            Err(m) => {
                n.inc(m);
                return false;
            }
        }
    }
    xmit(
        n,
        pkt,
        local,
        inner_df,
        inner_len,
        inner.as_deref(),
        &way,
        None,
    )
}

/// An offloaded packet's transmit parameters.
struct HwTx {
    /// For [`crate::TxMeta::xfrm`].
    meta: XfrmTxOffload,
    /// The SA's peer: a packet-offload packet is routed toward it, not
    /// to its own (inner) destination.
    peer: XAddr,
}

/// The `xfrm_offload` of a packet for the SA bound as `xso`.
fn tx_offload(xso: &DevOffload, esp: Option<&HwEsp>) -> XfrmTxOffload {
    XfrmTxOffload {
        // A bound device is never 0; `MAX` would name none (the packet is then
        // encrypted in software or dropped).
        dev: NonZeroU32::new(xso.dev.raw()).unwrap_or(NonZeroU32::MAX),
        handle: xso.handle,
        esp_offset: esp.map_or(0, |e| e.esp_offset as u16),
        proto: esp.map_or(0, |e| e.proto),
        ty: xso.ty,
    }
}

/// The transport-mode split of `pkt`: the IP headers that stay in front
/// of the transform, and the protocol after them.
fn transport_split(pkt: &[u8]) -> Option<(usize, u8)> {
    if pkt[0] >> 4 == 4 {
        return Some((usize::from(pkt[0] & 0x0f) * 4, pkt[9]));
    }
    // `ip6_find_1stfragopt`: ESP and AH follow hop-by-hop and routing
    // headers and the destination options in front of a routing header;
    // destination options after one go inside, unless they carry a Home
    // Address option.
    let mut nh = pkt[6];
    let mut off = 40;
    let mut found_rhdr = false;
    loop {
        match nh {
            IPPROTO_HOPOPTS => {}
            IPPROTO_ROUTING => found_rhdr = true,
            IPPROTO_DSTOPTS if has_hao(pkt, off) => {}
            IPPROTO_DSTOPTS if found_rhdr => break,
            IPPROTO_DSTOPTS => {}
            _ => break,
        }
        let l = (usize::from(*pkt.get(off + 1)?) + 1) * 8;
        nh = pkt[off];
        off += l;
    }
    (off <= pkt.len()).then_some((off, nh))
}

/// `ipv6_find_tlv(skb, off, IPV6_TLV_HAO) >= 0` for the options header at
/// `off` (a malformed header has none).
pub(super) fn has_hao(pkt: &[u8], off: usize) -> bool {
    let Some(&hl) = pkt.get(off + 1) else {
        return false;
    };
    let Some(opts) = pkt.get(off..off + (usize::from(hl) + 1) * 8) else {
        return false;
    };
    let mut i = 2;
    while i < opts.len() {
        if opts[i] == 0xc9 {
            return true;
        }
        let l = match opts[i] {
            0 => 1,
            _ => match opts.get(i + 1) {
                Some(&l) => usize::from(l) + 2,
                None => return false,
            },
        };
        i += l;
    }
    false
}

/// `INET_ECN_encapsulate`.
fn ecn_encap(outer_ds: u8, inner_ds: u8) -> u8 {
    let inner = inner_ds & 3;
    (outer_ds & !3) | if inner == 3 { 2 } else { inner }
}

/// The outer header of a tunnel-mode packet (`xfrm4_tunnel_encap_add` /
/// `xfrm6_tunnel_encap_add`), lengths left for the caller.
fn tunnel_header(x: &XfrmState, inner: &[u8]) -> Vec<u8> {
    let inner_ds = if inner[0] >> 4 == 4 {
        inner[1]
    } else {
        ((inner[0] & 0x0f) << 4) | (inner[1] >> 4)
    };
    let mut ds = if x.extra_flags & XFRM_SA_XFLAG_DONT_ENCAP_DSCP != 0 {
        0
    } else {
        inner_ds & 0xfc
    };
    ds = if x.flags & XFRM_STATE_NOECN != 0 {
        ds
    } else {
        ecn_encap(ds, inner_ds)
    };
    if x.family == AF_INET {
        let mut h = alloc::vec![0u8; 20];
        h[0] = 0x45;
        h[1] = ds;
        let df =
            x.flags & XFRM_STATE_NOPMTUDISC == 0 && (inner[0] >> 4 == 6 || inner[6] & 0x40 != 0);
        if df {
            h[6] = 0x40;
        }
        h[8] = 64;
        h[12..16].copy_from_slice(&x.saddr[..4]);
        h[16..20].copy_from_slice(&x.daddr[..4]);
        crate::ip_output::select_ident(x.net_ns_id, &mut h, None, false);
        h
    } else {
        let mut h = alloc::vec![0u8; 40];
        let flow = if inner[0] >> 4 == 6 {
            [inner[1] & 0x0f, inner[2], inner[3]]
        } else {
            [0; 3]
        };
        h[0] = 0x60 | (ds >> 4);
        h[1] = (ds << 4) | flow[0];
        h[2] = flow[1];
        h[3] = flow[2];
        h[7] = 64;
        h[8..24].copy_from_slice(&x.saddr);
        h[24..40].copy_from_slice(&x.daddr);
        h
    }
}

/// `xfrm_output_one` for one SA. An empty packet: an ESP-in-TCP SA sent
/// it over its connection.
pub fn output_one(x: &XfrmState, pkt: Vec<u8>) -> Result<Vec<u8>, Mib> {
    output_x(x, pkt, false).map(|(p, _)| p)
}

/// Where a crypto-offload packet's ESP header is and the protocol its
/// trailer names (`xo->proto`).
struct HwEsp {
    esp_offset: usize,
    proto: u8,
}

/// [`output_one`]; `hw`: build the packet for the SA's device to encrypt
/// ([`super::esp::output_hw`]) instead of encrypting it.
fn output_x(x: &XfrmState, pkt: Vec<u8>, hw: bool) -> Result<(Vec<u8>, Option<HwEsp>), Mib> {
    if !x.is_valid() {
        return Err(Mib::OutStateInvalid);
    }
    if x.check_expire().is_err() {
        return Err(Mib::OutStateExpired);
    }
    if super::mobility::is_mobile(x) {
        let len = pkt.len();
        let out = super::mobility::output(x, pkt)?;
        x.account(len);
        return Ok((out, None));
    }
    let inner_v6 = pkt[0] >> 4 == 6;
    let outer_v6 = x.family == AF_INET6;
    let (hdr, payload, nexthdr): (Vec<u8>, &[u8], u8) = match x.mode {
        XFRM_MODE_TRANSPORT | XFRM_MODE_BEET => {
            if inner_v6 != outer_v6 {
                return Err(Mib::OutStateModeError);
            }
            let (h, nh) = transport_split(&pkt).ok_or(Mib::OutStateModeError)?;
            let mut hdr = pkt[..h].to_vec();
            if x.mode == XFRM_MODE_BEET {
                if !outer_v6 && h != 20 {
                    return Err(Mib::OutStateModeError);
                }
                if outer_v6 {
                    hdr[8..24].copy_from_slice(&x.saddr);
                    hdr[24..40].copy_from_slice(&x.daddr);
                } else {
                    hdr[12..16].copy_from_slice(&x.saddr[..4]);
                    hdr[16..20].copy_from_slice(&x.daddr[..4]);
                }
            }
            (hdr, &pkt[h..], nh)
        }
        XFRM_MODE_TUNNEL => {
            let nh = if inner_v6 { IPPROTO_IPV6 } else { IPPROTO_IPIP };
            (tunnel_header(x, &pkt), &pkt[..], nh)
        }
        _ => return Err(Mib::OutStateModeError),
    };
    let encap = x.dynm.lock().encap;
    let mut out;
    let mut hw_esp = None;
    match x.proto {
        IPPROTO_ESP => {
            let tcp = encap.filter(|e| e.encap_type == TCP_ENCAP_ESPINTCP);
            // `esp_output_tcp_encap`: no attached connection, no packet.
            if tcp.is_some_and(|e| !super::espintcp::has_sock(x, &e)) {
                return Err(Mib::OutStateProtoError);
            }
            let tfclen = if x.tfcpad != 0 && x.mode == XFRM_MODE_TUNNEL {
                let way = Way::default().through(x);
                let dev = way.dev(x.net_ns_id, &x.daddr, x.family);
                let mtu = dev.map_or(1500, |dev| dev.mtu) as usize;
                let encap_len = match encap {
                    Some(e) if e.encap_type == TCP_ENCAP_ESPINTCP => 2,
                    Some(_) => 8,
                    None => 0,
                };
                let room = mtu
                    .saturating_sub(hdr.len() + super::esp::overhead(x, payload.len()))
                    .saturating_sub(encap_len);
                room.saturating_sub(payload.len()).min(x.tfcpad as usize)
            } else {
                0
            };
            let body = if hw {
                super::esp::output_hw(x, nexthdr, payload)?
            } else {
                super::esp::output(x, nexthdr, payload, tfclen)?
            };
            if let Some(e) = tcp {
                // `esp_output_tail_tcp`: the length field and the ESP
                // packet go to the connection, which consumes it; only a
                // packet too long for the length field is an error.
                return match super::espintcp::output(x, &e, &body) {
                    Err(super::state::EMSGSIZE) => Err(Mib::OutStateProtoError),
                    _ => Ok((Vec::new(), None)),
                };
            }
            out = Vec::with_capacity(hdr.len() + 8 + body.len());
            out.extend_from_slice(&hdr);
            let hl = hdr.len();
            let proto = match encap {
                Some(e) if e.encap_type == UDP_ENCAP_ESPINUDP => {
                    let ulen = 8 + body.len();
                    out.extend_from_slice(&e.sport.to_be_bytes());
                    out.extend_from_slice(&e.dport.to_be_bytes());
                    out.extend_from_slice(&(ulen as u16).to_be_bytes());
                    out.extend_from_slice(&[0, 0]);
                    IPPROTO_UDP
                }
                Some(_) => return Err(Mib::OutStateProtoError),
                None => IPPROTO_ESP,
            };
            if hw {
                hw_esp = Some(HwEsp {
                    esp_offset: out.len(),
                    proto: nexthdr,
                });
            }
            out.extend_from_slice(&body);
            if outer_v6 {
                let plen = out.len() - hl;
                fix_v6(&mut out[..hl], plen, proto).ok_or(Mib::OutStateModeError)?;
                if proto == IPPROTO_UDP {
                    let c = l4_csum(&out, IPPROTO_UDP, &out[hl..]);
                    let c = if c == 0 { 0xffff } else { c };
                    out[hl + 6..hl + 8].copy_from_slice(&c.to_be_bytes());
                }
            } else {
                let total = out.len();
                fix_v4(&mut out[..hl], total, proto);
            }
        }
        IPPROTO_AH => {
            let alen = super::ah::hdr_len(x, x.family);
            out = Vec::with_capacity(hdr.len() + alen + payload.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(payload);
            let hl = hdr.len();
            if outer_v6 {
                let plen = out.len() - hl + alen;
                fix_v6(&mut out[..hl], plen, IPPROTO_AH).ok_or(Mib::OutStateModeError)?;
            } else {
                let total = out.len() + alen;
                fix_v4(&mut out[..hl], total, IPPROTO_AH);
            }
            super::ah::output(x, &mut out, hl, nexthdr, x.family)?;
        }
        IPPROTO_COMP => {
            // `ipcomp_output`: compressed behind an IPComp header, or the
            // payload unchanged (a tunnel-mode packet then goes out as
            // IPIP / IPv6-in-IPv6, which the peer's tunnel SA takes).
            x.account(payload.len());
            let comp = super::ipcomp::output(x, nexthdr, payload);
            let (proto, body) = match &comp {
                Some(c) => (IPPROTO_COMP, &c[..]),
                None => (nexthdr, payload),
            };
            out = Vec::with_capacity(hdr.len() + body.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(body);
            let hl = hdr.len();
            if outer_v6 {
                let plen = out.len() - hl;
                fix_v6(&mut out[..hl], plen, proto).ok_or(Mib::OutStateModeError)?;
            } else {
                let total = out.len();
                fix_v4(&mut out[..hl], total, proto);
            }
        }
        _ => return Err(Mib::OutStateProtoError),
    }
    Ok((out, hw_esp))
}

/// Transmit a transformed packet (`xfrm_output_resume` → `dst_output`).
/// `local`: generated here, so an IPv4 packet over the MTU is fragmented
/// even with DF set; a forwarded tunnel-mode packet with DF answers with
/// "fragmentation needed" (`xfrm4_tunnel_check_size`). `way` is what the
/// outer route is looked up by. Returns `false` when the packet was dropped.
/// `hw`: the packet is for the device of an offloaded SA (it carries
/// [`crate::TxMeta::xfrm`]; a fragment of it is never sent).
#[allow(clippy::too_many_arguments)]
fn xmit(
    n: &NetXfrm,
    mut pkt: Vec<u8>,
    local: bool,
    inner_df: bool,
    inner_len: usize,
    inner: Option<&[u8]>,
    way: &Way,
    hw: Option<&HwTx>,
) -> bool {
    let ns = n.net_ns_id;
    let meta = crate::TxMeta {
        xfrm: hw.map(|h| h.meta),
        ..crate::TxMeta::plain()
    };
    let packet = hw.is_some_and(|h| h.meta.ty == XFRM_DEV_OFFLOAD_PACKET);
    if pkt[0] >> 4 == 4 {
        let dst = match hw {
            Some(h) if packet => [h.peer[0], h.peer[1], h.peer[2], h.peer[3]],
            _ => [pkt[16], pkt[17], pkt[18], pkt[19]],
        };
        let route = if crate::iface::is_local_addr_in(ns, dst) {
            crate::iface::lookup_in(ns, "lo").map(|dev| crate::iface::Ipv4Egress {
                dev,
                nexthop: dst.into(),
                src: dst,
                metrics: Default::default(),
            })
        } else {
            way.egress4(ns, dst)
        };
        let Some(route) = route else {
            n.inc(Mib::OutError);
            return false;
        };
        let mtu = route.dev.mtu;
        if !local && inner_df && pkt.len() > mtu as usize {
            if let Some(inner) = inner {
                let overhead = pkt.len() - inner_len;
                let src = [inner[12], inner[13], inner[14], inner[15]];
                let body = crate::pkt_icmp_extra::build_fragmentation_needed(
                    (mtu as usize).saturating_sub(overhead) as u16,
                    inner,
                );
                let tell = crate::ip_forward::Tell::to_sender(ns, src);
                crate::ip_forward::send_icmp_error(&tell, body);
            }
            n.inc(Mib::OutError);
            return false;
        }
        // The transformed packet's own LOCAL_OUT / POST_ROUTING pass,
        // which must not be transformed again.
        let verdict = {
            let _g = Guard::enter();
            crate::tcp_stack::nf_tx_filter_in(ns, &route.dev.name, &mut pkt)
        };
        if verdict != crate::netfilter::Verdict::Accept {
            return false;
        }
        let mut frame = alloc::vec![0u8; 14];
        frame[6..12].copy_from_slice(&route.dev.mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&pkt);
        if route.dev.name == "lo" {
            // `loopback_xmit`: an answer to this packet is received after it.
            crate::softnet::netif_rx(&route.dev, frame, crate::softnet::Entry::Loopback);
            return true;
        }
        to_next_hop(ns, route, frame, meta, local);
        return true;
    }
    let mut dst = [0u8; 16];
    match hw {
        Some(h) if packet => dst = h.peer,
        _ => dst.copy_from_slice(&pkt[24..40]),
    }
    // The transformed packet's own LOCAL_OUT / POST_ROUTING pass.
    let passes = |name: &str, pkt: &[u8]| {
        crate::netfilter::ipv6_passes(ns, &crate::netfilter::HOOKS_OUT, "", name, pkt)
    };
    if crate::ipv6::addrs::is_local_in(ns, &dst) {
        if !passes("lo", &pkt) {
            return false;
        }
        if let Some(lo) = crate::iface::lookup_in(ns, "lo") {
            crate::softnet::netif_rx(&lo, pkt, crate::softnet::Entry::Ipv6);
        }
        return true;
    }
    let Some((dev, nexthop)) = way.egress6(ns, &dst) else {
        n.inc(Mib::OutError);
        return false;
    };
    if !passes(&dev.name, &pkt) {
        return false;
    }
    if pkt.len() > dev.mtu as usize {
        n.inc(Mib::OutError);
        return false;
    }
    let Some(mac) = crate::ipv6::ndp::neigh_lookup_in(ns, &dev.name, &nexthop) else {
        // Resolve for the next packet; this one is lost, as with an
        // unresolved neighbour on Linux's full arp_queue.
        let mut src = [0u8; 16];
        src.copy_from_slice(&pkt[8..24]);
        crate::ipv6_stack::start_neighbor_resolution(ns, &dev.name, src, nexthop);
        n.inc(Mib::OutError);
        return false;
    };
    let mut frame = Vec::with_capacity(14 + pkt.len());
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);
    let info = crate::iface::TxSkbInfo {
        priority: 0,
        rx_queue: None,
        edt_ns: 0,
        ..Default::default()
    };
    if dev.xmit_meta_info(&frame, meta, info).is_err() {
        n.inc(Mib::OutError);
        return false;
    }
    true
}

/// Send `frame`, whose Ethernet header lacks only the address of the next hop of
/// `route`, once that is known. Out of line: a packet to an own address is received
/// below [`xmit`], where what this holds is no use.
#[inline(never)]
fn to_next_hop(
    ns: u64,
    route: crate::iface::Ipv4Egress,
    mut frame: Vec<u8>,
    meta: crate::TxMeta,
    local: bool,
) {
    let dev = route.dev;
    let mtu = dev.mtu;
    let name = dev.name.clone();
    let len = frame.len();
    let source = crate::pkt::source_of(&frame);
    let send = move |mac: Option<[u8; 6]>| {
        let Some(mac) = mac else {
            return;
        };
        frame[..6].copy_from_slice(&mac);
        let info = crate::iface::TxSkbInfo {
            priority: 0,
            rx_queue: None,
            edt_ns: 0,
            ..Default::default()
        };
        let _ = crate::ip_output::ip_finish_output(ns, &frame, 14, mtu, local, |f| {
            if meta.xfrm.is_some() && f.len() != frame.len() {
                // A fragment of a packet the device was to transform.
                return Err(());
            }
            dev.xmit_meta_info(f, meta, info)
        });
    };
    let packet: (usize, crate::arp_cache::NeighCont) = (len, alloc::boxed::Box::new(send));
    crate::tcp_stack::neigh_output_for(ns, &name, route.nexthop, source, packet);
}

/// NAT keepalives (RFC 3948 §2.3, `XFRMA_NAT_KEEPALIVE_INTERVAL`): one
/// `0xff` byte from the SA's encapsulation ports, every interval.
pub(crate) fn nat_keepalive(n: &NetXfrm, x: &XfrmState, now: u64) {
    if x.nat_keepalive_interval == 0 || x.proto != IPPROTO_ESP {
        return;
    }
    let encap = {
        let mut d = x.dynm.lock();
        let Some(e) = d.encap else {
            return;
        };
        if now < d.next_keepalive {
            return;
        }
        d.next_keepalive = now + u64::from(x.nat_keepalive_interval);
        e
    };
    let mut pkt = if x.family == AF_INET {
        let mut h = alloc::vec![0u8; 20];
        h[0] = 0x45;
        h[8] = 64;
        h[12..16].copy_from_slice(&x.saddr[..4]);
        h[16..20].copy_from_slice(&x.daddr[..4]);
        h
    } else {
        let mut h = alloc::vec![0u8; 40];
        h[0] = 0x60;
        h[7] = 64;
        h[8..24].copy_from_slice(&x.saddr);
        h[24..40].copy_from_slice(&x.daddr);
        h
    };
    let hl = pkt.len();
    pkt.extend_from_slice(&encap.sport.to_be_bytes());
    pkt.extend_from_slice(&encap.dport.to_be_bytes());
    pkt.extend_from_slice(&9u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0xff]);
    if x.family == AF_INET {
        let total = pkt.len();
        crate::ip_output::select_ident(x.net_ns_id, &mut pkt, None, false);
        fix_v4(&mut pkt[..hl], total, IPPROTO_UDP);
    } else {
        let _ = fix_v6(&mut pkt[..hl], 9, IPPROTO_UDP);
        let c = l4_csum(&pkt, IPPROTO_UDP, &pkt[hl..]);
        pkt[hl + 6..hl + 8].copy_from_slice(&c.to_be_bytes());
    }
    let way = Way::default().through(x);
    xmit(n, pkt, true, false, 0, None, &way, None);
}

/// [`local_out`] for an IPv6 packet the transmit path holds as parts
/// (`ip6_xmit` before `dst_output`): `true` when IPsec took it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn local_out6(
    net_ns_id: u64,
    src: &[u8; 16],
    dst: &[u8; 16],
    next_header: u8,
    hop_limit: u8,
    flowinfo: u32,
    body: &[u8],
    mtu: u32,
) -> bool {
    if in_guard() {
        return false;
    }
    let mut pkt = Vec::with_capacity(40 + body.len());
    pkt.extend_from_slice(&((6 << 28) | flowinfo).to_be_bytes());
    pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
    pkt.push(next_header);
    pkt.push(hop_limit);
    pkt.extend_from_slice(src);
    pkt.extend_from_slice(dst);
    pkt.extend_from_slice(body);
    local_out(net_ns_id, &pkt, mtu) == Out::Consumed
}
