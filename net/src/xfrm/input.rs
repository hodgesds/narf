// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2003 David S. Miller (davem@redhat.com)
// Copyright (C)2003,2004 USAGI/WIDE Project
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_input.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_input.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/xfrm/xfrm_input.c
// - net/ipv4/xfrm4_input.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/xfrm4_input.c
//   Original authors: Derek Atkins
// - net/ipv4/esp4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/esp4.c
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/xfrm/xfrm_interface_core.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_interface_core.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Copyright (C) 2018 secunet Security Networks AG
// - net/ipv4/xfrm4_tunnel.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/xfrm4_tunnel.c
//   Original authors: David S. Miller
// - net/ipv6/xfrm6_tunnel.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv6/xfrm6_tunnel.c
//   Original authors: Mitsuru KANDA, YOSHIFUJI Hideaki (USAGI/WIDE Project)
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! IPsec receive: ESP, AH, IPComp (RFC 3173) and its IPIP / IPv6 tunnel
//! SAs, ESP-in-UDP (RFC 3948) and ESP-in-TCP (RFC 8229) for IPv4 and
//! IPv6, and the inbound policy check every locally delivered packet
//! passes.
//!
//! A decapsulated packet re-enters the IP receive path, as Linux's
//! `xfrm_input` hands it back (`xfrm4_transport_finish`, `netif_rx`), so
//! netfilter, forwarding and a nested SA all see it. Its security path —
//! the SAs it came through — travels with that synchronous call in a
//! per-CPU slot ([`SecPathScope`]) and is what [`policy_check4`] /
//! the IPv6 equivalent compare with the policy's templates.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use super::policy::{policy_check, SpEntry};
use super::selector::{a4, addr_equal, flow4, flow6, Flow};
use super::state::XfrmState;
use super::uapi::*;
use super::{Mib, NetXfrm};

/// A packet's security path (`struct sec_path`).
#[derive(Copy, Clone, Debug, Default)]
pub struct SecPath {
    pub xvec: [SpEntry; XFRM_MAX_DEPTH],
    pub len: usize,
    /// Entries a policy check already accepted (`verified_cnt`).
    pub verified: usize,
}

impl SecPath {
    pub fn entries(&self) -> &[SpEntry] {
        &self.xvec[..self.len]
    }
}

static CURRENT: [AtomicPtr<SecPath>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];

/// While alive, packets this CPU receives carry the security path.
struct SecPathScope {
    cpu: usize,
    prev: *mut SecPath,
}

impl SecPathScope {
    fn enter(sp: &mut SecPath) -> Self {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        let prev = CURRENT[cpu].swap(sp, Ordering::Relaxed);
        Self { cpu, prev }
    }
}

impl Drop for SecPathScope {
    fn drop(&mut self) {
        CURRENT[self.cpu].store(self.prev, Ordering::Relaxed);
    }
}

/// Run `receive` for a packet with no security path of its own, whatever
/// this CPU is in the middle of receiving (`skb_scrub_packet` →
/// `skb_ext_reset`).
pub(crate) fn without_sec_path<R>(receive: impl FnOnce() -> R) -> R {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let prev = CURRENT[cpu].swap(ptr::null_mut(), Ordering::Relaxed);
    let _scope = SecPathScope { cpu, prev };
    receive()
}

/// Run `receive` for a packet with the security path `sp`.
pub(crate) fn with_sec_path<R>(mut sp: Box<SecPath>, receive: impl FnOnce() -> R) -> R {
    let _scope = SecPathScope::enter(&mut sp);
    receive()
}

/// [`current`], copied straight into its heap box: a `SecPath` is six
/// `SpEntry`s, and holding it by value in `rcv` put most of a KiB under
/// the whole reinjected receive chain on the frame gate's worst
/// direct-call path (x86_64, ci 52894117421).
fn current_boxed() -> Box<SecPath> {
    let mut sp = Box::new(SecPath::default());
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let p = CURRENT[cpu].load(Ordering::Relaxed);
    if !p.is_null() {
        // SAFETY: as in `current`.
        *sp = unsafe { *p };
    }
    sp
}

/// The security path of the packet being received on this CPU.
pub fn current() -> SecPath {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let p = CURRENT[cpu].load(Ordering::Relaxed);
    if p.is_null() {
        return SecPath::default();
    }
    // SAFETY: the pointer is set only by a live `SecPathScope` on this CPU,
    // whose `SecPath` outlives the scope; the receive path is synchronous.
    unsafe { *p }
}

/// The SAs of a security path, by [`XfrmState::serial`]: what `secpath_equal`
/// compares.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SecPathSas {
    serials: [u64; XFRM_MAX_DEPTH],
    len: usize,
}

/// The SAs that the packet being received on this CPU came through.
pub(crate) fn current_sas() -> SecPathSas {
    let mut sas = SecPathSas::default();
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let p = CURRENT[cpu].load(Ordering::Relaxed);
    if !p.is_null() {
        // SAFETY: as in `current`.
        let entries = unsafe { &*p }.entries();
        for (serial, entry) in sas.serials.iter_mut().zip(entries) {
            *serial = entry.serial;
        }
        sas.len = entries.len();
    }
    sas
}

/// Run `receive` for a packet that came through the SAs `serials`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn with_sas<R>(serials: &[u64], receive: impl FnOnce() -> R) -> R {
    let mut sp = SecPath::default();
    for (entry, serial) in sp.xvec.iter_mut().zip(serials) {
        entry.serial = *serial;
        sp.len += 1;
    }
    let _scope = SecPathScope::enter(&mut sp);
    receive()
}

pub(super) fn set_verified(n: usize) {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let p = CURRENT[cpu].load(Ordering::Relaxed);
    if !p.is_null() {
        // SAFETY: as in `current`.
        unsafe { (*p).verified = n };
    }
}

/// How the packet reached the SA: UDP-encapsulated (`encap_type`, the
/// peer's address and source port) or not.
#[derive(Copy, Clone, Debug)]
struct Encap {
    ty: u16,
    peer: XAddr,
    sport: u16,
}

/// The IPv4 local-delivery hook (`ip_local_deliver_finish` dispatch +
/// the transports' `xfrm4_policy_check`): `true` when the packet was
/// consumed — ESP / AH / ESP-in-UDP handled, a NAT keepalive eaten, or
/// the inbound policy refused it.
pub(crate) fn local_deliver4(
    net_ns_id: u64,
    iface_in: &str,
    eth: &crate::pkt::EthHeader,
    pkt: &[u8],
) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff != 0;
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return false;
    };
    match pkt[9] {
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP => {
            rcv(&n, iface_in, Some(eth), pkt, AF_INET, ihl, pkt[9], None);
            return true;
        }
        // `xfrm_tunnel_rcv` (IPv4 and IPv6 over IPv4) once IPComp made a
        // tunnel SA.
        IPPROTO_IPIP | IPPROTO_IPV6 if n.has_tunnel(IPPROTO_IPIP) => {
            rcv(&n, iface_in, Some(eth), pkt, AF_INET, ihl, pkt[9], None);
            return true;
        }
        IPPROTO_UDP if !frag && pkt.len() >= ihl + 8 => {
            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let dst = a4([pkt[16], pkt[17], pkt[18], pkt[19]]);
            if let Some(ty) = super::sock::encap_for(net_ns_id, AF_INET, &dst, dport) {
                if let Some(done) = udp_encap_rcv(&n, iface_in, Some(eth), pkt, AF_INET, ihl, ty) {
                    return done;
                }
            }
        }
        _ => {}
    }
    // `IPSKB_NOPOLICY`: only the policy of the socket counts.
    let of_its_socket = || {
        let fl = flow4(pkt)?;
        super::sock::sock_policy(net_ns_id, XFRM_POLICY_IN, &fl, decode_if_id(iface_in))
    };
    if disables_policy4(net_ns_id, iface_in) && of_its_socket().is_none() {
        return false;
    }
    !policy_check_pkt(&n, XFRM_POLICY_IN, pkt, AF_INET, iface_in)
}

/// `net.ipv4.conf.{all,<dev>}.disable_policy`: packets that `iface` gets meet no policy.
/// `lo` has it from the start.
pub(super) fn disables_policy4(net_ns_id: u64, iface: &str) -> bool {
    use narf_lib::sysctl::ipv4_conf::{either_in, Key};
    either_in(net_ns_id, iface, Key::NoPolicy)
}

/// The IPv6 hook in `dispatch_l4`: `Some(true)` when consumed, `None` to
/// continue delivery. `pkt` is the whole packet, the upper-layer header
/// `proto` at `pkt.len() - l4_len`.
pub(crate) fn dispatch6(
    net_ns_id: u64,
    iface: &str,
    proto: u8,
    l4_len: usize,
    pkt: &[u8],
) -> Option<bool> {
    let n = super::net_if_exists(net_ns_id)?;
    let off = pkt.len().checked_sub(l4_len)?;
    match proto {
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP => {
            rcv(&n, iface, None, pkt, AF_INET6, off, proto, None);
            return Some(true);
        }
        // `xfrm6_tunnel_rcv` (IPv6 and IPv4 over IPv6).
        IPPROTO_IPV6 | IPPROTO_IPIP if n.has_tunnel(IPPROTO_IPV6) => {
            rcv(&n, iface, None, pkt, AF_INET6, off, proto, None);
            return Some(true);
        }
        IPPROTO_UDP if pkt.len() >= off + 8 => {
            let dport = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&pkt[24..40]);
            if let Some(ty) = super::sock::encap_for(net_ns_id, AF_INET6, &dst, dport) {
                if let Some(done) = udp_encap_rcv(&n, iface, None, pkt, AF_INET6, off, ty) {
                    return Some(done);
                }
            }
        }
        _ => {}
    }
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&pkt[24..40]);
    if crate::ipv6::addrs::has_no_policy(net_ns_id, &dst) {
        return None;
    }
    (!policy_check_pkt(&n, XFRM_POLICY_IN, pkt, AF_INET6, iface)).then_some(true)
}

/// `xfrm4_udp_encap_rcv` / `xfrm6_udp_encap_rcv` for a datagram to a
/// `UDP_ENCAP` socket, the UDP header at `uoff`: `None` passes an IKE
/// message (non-ESP marker) on to the socket.
fn udp_encap_rcv(
    n: &NetXfrm,
    iface: &str,
    eth: Option<&crate::pkt::EthHeader>,
    pkt: &[u8],
    family: u16,
    uoff: usize,
    ty: u16,
) -> Option<bool> {
    let data = &pkt[uoff + 8..];
    // UDP itself drops one that is shorter than it says.
    crate::udp_rx::length_of(&pkt[uoff..])?;
    // `udp_queue_rcv_one_skb`: "Verify checksum before giving to encap".
    if !crate::udp_rx::encap_is_right(pkt, uoff) {
        crate::udp_rx::checksum_is_wrong(n.net_ns_id, family == AF_INET6);
        return Some(true);
    }
    if data.len() == 1 && data[0] == 0xff {
        // NAT keepalive (RFC 3948 §2.3): eaten.
        return Some(true);
    }
    if data.len() > 8 && data[..4] != [0, 0, 0, 0] {
        let sport = u16::from_be_bytes([pkt[uoff], pkt[uoff + 1]]);
        let peer = src_addr(pkt, family);
        rcv(
            n,
            iface,
            eth,
            pkt,
            family,
            uoff + 8,
            IPPROTO_ESP,
            Some(Encap {
                ty: if ty == 0 { UDP_ENCAP_ESPINUDP } else { ty },
                peer,
                sport,
            }),
        );
        return Some(true);
    }
    None
}

/// `xfrm4_rcv_encap` / `xfrm6_rcv_encap` with `TCP_ENCAP_ESPINTCP` for
/// an ESP message from an ESP-in-TCP connection ([`super::espintcp`]):
/// `pkt` is an IP header from the peer to the local address with the ESP
/// packet at `off`; `sport` is the peer's TCP port.
pub(crate) fn tcp_encap_rcv(
    n: &NetXfrm,
    iface: &str,
    pkt: &[u8],
    family: u16,
    off: usize,
    peer: XAddr,
    sport: u16,
) {
    let encap = Encap {
        ty: TCP_ENCAP_ESPINTCP,
        peer,
        sport,
    };
    rcv(n, iface, None, pkt, family, off, IPPROTO_ESP, Some(encap));
}

fn src_addr(pkt: &[u8], family: u16) -> XAddr {
    let mut a = [0u8; 16];
    if family == AF_INET {
        a[..4].copy_from_slice(&pkt[12..16]);
    } else {
        a.copy_from_slice(&pkt[8..24]);
    }
    a
}

fn dst_addr(pkt: &[u8], family: u16) -> XAddr {
    let mut a = [0u8; 16];
    if family == AF_INET {
        a[..4].copy_from_slice(&pkt[16..20]);
    } else {
        a.copy_from_slice(&pkt[24..40]);
    }
    a
}

/// `xfrm_input` for the ESP, AH or IPComp header, or the tunnelled
/// packet, at `off` of `pkt`; `proto` is the packet's protocol.
#[allow(clippy::too_many_arguments)]
fn rcv(
    n: &NetXfrm,
    iface: &str,
    eth: Option<&crate::pkt::EthHeader>,
    pkt: &[u8],
    family: u16,
    off: usize,
    proto: u8,
    encap: Option<Encap>,
) {
    let hdr = &pkt[off..];
    // `xfrm_parse_spi`; a tunnel SA is found by the peer's address
    // (`xfrm4_rcv_spi(skb, IPPROTO_IPIP, saddr)`, IPv6 by the SPI
    // `xfrm6_tunnel_spi_lookup` gave it).
    let (sa_proto, spi) = match proto {
        IPPROTO_ESP => (proto, super::esp::spi_seq(hdr).map(|s| s.0)),
        IPPROTO_AH => (proto, super::ah::spi_seq(hdr).map(|s| s.0)),
        IPPROTO_COMP => (proto, super::ipcomp::cpi_spi(hdr)),
        _ if family == AF_INET => (
            IPPROTO_IPIP,
            Some(u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]])),
        ),
        _ => {
            let spi = super::ipcomp::spi6_lookup(n.net_ns_id, &src_addr(pkt, family));
            (IPPROTO_IPV6, (spi != 0).then_some(spi))
        }
    };
    let Some(spi) = spi else {
        n.inc(Mib::InHdrError);
        return;
    };
    let daddr = dst_addr(pkt, family);
    // A packet the device already decrypted (`CRYPTO_DONE`): its SA comes
    // with it (`xfrm_input_state`) and its verdict is checked first.
    let hw = match (sa_proto, encap) {
        (IPPROTO_ESP, None) => super::device::rx_take_crypto(n, iface, &daddr, spi, family),
        (IPPROTO_ESP, Some(e)) if e.ty == UDP_ENCAP_ESPINUDP => {
            super::device::rx_take_crypto(n, iface, &daddr, spi, family)
        }
        _ => None,
    };
    let x = match &hw {
        Some(m) => {
            if let Err(mib) = super::device::rx_status(m) {
                n.inc(mib);
                super::dev::rcv_err(n.net_ns_id, m.state.if_id());
                return;
            }
            m.state.clone()
        }
        None => {
            let Some(x) = n.state_lookup(&daddr, spi, sa_proto, family, 0) else {
                n.inc(Mib::InNoStates);
                return;
            };
            if x.dir() != 0 && x.dir() != XFRM_SA_DIR_IN {
                n.inc(Mib::InStateDirError);
                return;
            }
            x
        }
    };
    let crypto_done = hw.is_some();
    drop(hw);
    let checked = (|| {
        if !x.is_valid() {
            return Err(Mib::InStateInvalid);
        }
        let sa_encap = x.dynm.lock().encap.map_or(0, |e| e.encap_type);
        if sa_encap != encap.map_or(0, |e| e.ty) {
            return Err(Mib::InStateMismatch);
        }
        if x.check_expire().is_err() {
            return Err(Mib::InStateExpired);
        }
        // Only ESP-in-UDP has a header between IP and ESP.
        let udp = encap.is_some_and(|e| e.ty != TCP_ENCAP_ESPINTCP);
        let tcp = encap.is_some() && !udp && x.mode == XFRM_MODE_TRANSPORT;
        decap(&x, pkt, family, off, proto, udp, crypto_done).map(|(p, c)| (p, c || tcp))
    })();
    let (inner, csum_unnecessary) = match checked {
        Ok(r) => r,
        Err(m) => {
            n.inc(m);
            // `xfrm_rcv_cb(…, -1)`: the SA is on the security path.
            super::dev::rcv_err(n.net_ns_id, x.if_id());
            return;
        }
    };
    if let Some(e) = encap {
        mapping_check(n, &x, &e);
    }
    let mut sp = current_boxed();
    if sp.len >= XFRM_MAX_DEPTH {
        n.inc(Mib::InBufferError);
        return;
    }
    sp.xvec[sp.len] = SpEntry::of(&x);
    sp.len += 1;
    // `xfrm_rcv_cb` → `xfrmi_rcv_cb`: an xfrm interface takes the packet.
    let xfrmi = super::dev::rcv_lookup(n.net_ns_id, x.if_id());
    drop(x);
    if let Some(d) = xfrmi {
        rcv_xfrmi(n, &d, sp, inner, csum_unnecessary);
        return;
    }
    let _scope = SecPathScope::enter(&mut sp);
    reinject(n.net_ns_id, iface, eth, &inner, csum_unnecessary);
}

/// The rest of `xfrmi_rcv_cb`: the packet is received on the xfrm
/// interface `d`. When the interface is in another namespace than the
/// SA (`xnet`), the inbound policy is checked here, in the SA's
/// namespace with the interface ID, and the packet crosses without its
/// security path (`xfrmi_scrub_packet`). The other namespace starts a new
/// path, so that packet waits its turn (`gro_cells_receive`) and does not
/// add its receive to this one's stack; within one namespace
/// `XFRM_MAX_DEPTH` bounds the nesting.
fn rcv_xfrmi(
    n: &NetXfrm,
    d: &super::dev::RxDev,
    mut sp: Box<SecPath>,
    inner: Vec<u8>,
    csum_unnecessary: bool,
) {
    let family = match inner.first().map(|b| b >> 4) {
        Some(4) => AF_INET,
        Some(6) => AF_INET6,
        _ => {
            n.inc(Mib::InStateModeError);
            super::dev::rx_dropped(d);
            return;
        }
    };
    if d.xnet {
        let fl = match family {
            AF_INET => flow4(&inner),
            _ => flow6(&inner),
        };
        let ok = fl.is_some_and(|fl| {
            policy_check(
                n,
                XFRM_POLICY_IN,
                &fl,
                sp.entries(),
                sp.verified,
                None,
                d.if_id,
            )
            .is_some()
        });
        if !ok {
            super::dev::rx_dropped(d);
            return;
        }
        let Some(dev) = crate::iface::lookup_in(d.ns, &d.name) else {
            super::dev::rx_dropped(d);
            return;
        };
        crate::iface::dev_sw_netstats_rx_add(&d.name, inner.len());
        let entry = crate::softnet::Entry::Decapsulated { csum_unnecessary };
        crate::softnet::netif_rx(&dev, inner, entry);
        return;
    }
    crate::iface::dev_sw_netstats_rx_add(&d.name, inner.len());
    let eth = xfrmi_eth(d.mac, family);
    let _scope = SecPathScope::enter(&mut sp);
    reinject(d.ns, &d.name, Some(&eth), &inner, csum_unnecessary);
}

/// The link header an xfrm interface's packets are received with.
fn xfrmi_eth(mac: [u8; 6], family: u16) -> crate::pkt::EthHeader {
    crate::pkt::EthHeader {
        dst: mac,
        src: mac,
        ethertype: if family == AF_INET { 0x0800 } else { 0x86dd },
    }
}

/// Receive the decapsulated packet `inner` on the xfrm interface `dev`, for
/// a packet that waited in [`crate::softnet`].
pub(crate) fn rcv_decapsulated(
    dev: &crate::iface::NetIfaceSnapshot,
    inner: &[u8],
    csum_unnecessary: bool,
) {
    let family = match inner.first().map(|b| b >> 4) {
        Some(4) => AF_INET,
        _ => AF_INET6,
    };
    let eth = xfrmi_eth(dev.mac, family);
    reinject(
        dev.net_ns_id,
        &dev.name,
        Some(&eth),
        inner,
        csum_unnecessary,
    );
}

/// The protocol and mode part of `xfrm_input` for an SA already found:
/// verify and strip ESP or AH, or decompress IPComp, at `off` of `pkt`
/// (behind a UDP header when `encapsulated`), or take what follows the
/// outer header of a tunnel SA's packet (`proto`, the packet's protocol,
/// says what it is), and undo the mode. Returns the inner packet and
/// whether its transport checksum needs no check (transport mode behind
/// NAT-T, whose addresses the NAT rewrote).
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn decap_one(
    x: &XfrmState,
    pkt: &[u8],
    family: u16,
    off: usize,
    proto: u8,
    encapsulated: bool,
) -> Result<(Vec<u8>, bool), Mib> {
    decap(x, pkt, family, off, proto, encapsulated, false)
}

/// [`decap_one`]; `crypto_done`: the device already verified and
/// decrypted the ESP packet.
fn decap(
    x: &XfrmState,
    pkt: &[u8],
    family: u16,
    off: usize,
    proto: u8,
    encapsulated: bool,
    crypto_done: bool,
) -> Result<(Vec<u8>, bool), Mib> {
    let decoded = match x.proto {
        IPPROTO_ESP if crypto_done => super::esp::input_hw(x, &pkt[off..]),
        IPPROTO_ESP => super::esp::input(x, &pkt[off..]),
        IPPROTO_COMP => super::ipcomp::input(x, &pkt[off..]),
        // `ipip_xfrm_rcv` / `xfrm6_tunnel_input`: the packet's protocol.
        IPPROTO_IPIP | IPPROTO_IPV6 => {
            x.account(pkt.len() - off);
            Ok((proto, pkt[off..].to_vec()))
        }
        _ => {
            super::ah::input(x, pkt, off, family).map(|(nh, alen)| (nh, pkt[off + alen..].to_vec()))
        }
    };
    let (nexthdr, payload) = decoded?;
    let hlen = if encapsulated { off - 8 } else { off };
    let inner = match x.mode {
        XFRM_MODE_TRANSPORT => transport_decap(&pkt[..hlen], family, nexthdr, &payload),
        XFRM_MODE_TUNNEL => tunnel_decap(x, pkt, family, nexthdr, payload),
        XFRM_MODE_BEET => beet_decap(x, &pkt[..hlen], family, nexthdr, &payload),
        _ => None,
    };
    let inner = inner.ok_or(Mib::InStateModeError)?;
    Ok((inner, encapsulated && x.mode == XFRM_MODE_TRANSPORT))
}

/// Feed a decapsulated packet back to the receive path of its family.
fn reinject(
    net_ns_id: u64,
    iface: &str,
    eth: Option<&crate::pkt::EthHeader>,
    inner: &[u8],
    csum_unnecessary: bool,
) {
    match inner.first().map(|b| b >> 4) {
        Some(4) => {
            let eth = eth.copied().unwrap_or(crate::pkt::EthHeader {
                dst: [0; 6],
                src: [0; 6],
                ethertype: 0x0800,
            });
            let eth = crate::pkt::EthHeader {
                ethertype: 0x0800,
                ..eth
            };
            crate::tcp_stack::xfrm_rcv_ipv4(inner, net_ns_id, iface, &eth, csum_unnecessary);
        }
        Some(6) => {
            crate::ipv6_stack::rx_frame_csum(net_ns_id, iface, inner, csum_unnecessary);
        }
        _ => {}
    }
}

/// `km_new_mapping` for an ESP-in-UDP SA whose peer moved, throttled by
/// `XFRMA_MTIMER_THRESH` (`mapping_maxage`).
fn mapping_check(n: &NetXfrm, x: &XfrmState, e: &Encap) {
    let (sport, moved) = {
        let d = x.dynm.lock();
        let sport = d.encap.map_or(0, |e| e.sport);
        (
            sport,
            !addr_equal(&e.peer, &x.saddr, x.family) || e.sport != sport,
        )
    };
    let _ = sport;
    if !moved || x.proto != IPPROTO_ESP {
        return;
    }
    if x.mapping_maxage != 0 {
        let now = super::now_secs();
        let mut d = x.dynm.lock();
        if now.saturating_sub(d.new_mapping) <= u64::from(x.mapping_maxage) && d.new_mapping != 0 {
            return;
        }
        d.new_mapping = now;
    }
    super::netlink::notify_mapping(n.net_ns_id, x, &e.peer, e.sport);
}

/// IPv4 header checksum over `h`.
pub(crate) fn ip_csum(h: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in h.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Rewrite the IPv4 header's length and protocol and its checksum.
pub(crate) fn fix_v4(h: &mut [u8], total: usize, proto: u8) {
    let ihl = usize::from(h[0] & 0x0f) * 4;
    h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    h[9] = proto;
    h[10] = 0;
    h[11] = 0;
    let c = ip_csum(&h[..ihl]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
}

/// Point the header chain of the IPv6 headers `h` (40-byte header plus
/// any extension headers) at `proto` and set the payload length.
pub(crate) fn fix_v6(h: &mut [u8], payload_len: usize, proto: u8) -> Option<()> {
    let plen = h.len() - 40 + payload_len;
    h[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    let mut at = 6;
    let mut off = 40;
    while off < h.len() {
        let l = (usize::from(*h.get(off + 1)?) + 1) * 8;
        at = off;
        off += l;
    }
    if off != h.len() {
        return None;
    }
    h[at] = proto;
    Some(())
}

/// `xfrm4_transport_input` / `xfrm6_transport_input`.
fn transport_decap(h: &[u8], family: u16, nexthdr: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::with_capacity(h.len() + payload.len());
    v.extend_from_slice(h);
    if family == AF_INET {
        let ihl = usize::from(v[0] & 0x0f) * 4;
        v.truncate(ihl);
        let total = ihl + payload.len();
        fix_v4(&mut v, total, nexthdr);
    } else {
        fix_v6(&mut v, payload.len(), nexthdr)?;
    }
    v.extend_from_slice(payload);
    Some(v)
}

/// `xfrm4_remove_tunnel_encap` / `xfrm6_remove_tunnel_encap`, with
/// `ipip_ecn_decapsulate` and `XFRM_STATE_DECAP_DSCP`.
fn tunnel_decap(
    x: &XfrmState,
    outer: &[u8],
    family: u16,
    nexthdr: u8,
    mut inner: Vec<u8>,
) -> Option<Vec<u8>> {
    let outer_ds = if family == AF_INET {
        outer[1]
    } else {
        ((outer[0] & 0x0f) << 4) | (outer[1] >> 4)
    };
    match (nexthdr, inner.first().map(|b| b >> 4)) {
        (IPPROTO_IPIP, Some(4)) if inner.len() >= 20 => {
            // The inner header has to be there before it is changed
            // (`pskb_inet_may_pull`).
            let ihl = usize::from(inner[0] & 0x0f) * 4;
            if ihl < 20 || ihl > inner.len() {
                return None;
            }
            let mut ds = inner[1];
            if outer_ds & 3 == 3 && ds & 3 != 0 {
                ds |= 3;
            }
            if x.flags & XFRM_STATE_DECAP_DSCP != 0 {
                ds = (outer_ds & 0xfc) | (ds & 3);
            }
            if ds != inner[1] {
                inner[1] = ds;
                let total = u16::from_be_bytes([inner[2], inner[3]]) as usize;
                let proto = inner[9];
                fix_v4(&mut inner[..ihl], total, proto);
            }
            Some(inner)
        }
        (IPPROTO_IPV6, Some(6)) if inner.len() >= 40 => {
            let mut ds = ((inner[0] & 0x0f) << 4) | (inner[1] >> 4);
            if outer_ds & 3 == 3 && ds & 3 != 0 {
                ds |= 3;
            }
            if x.flags & XFRM_STATE_DECAP_DSCP != 0 {
                ds = (outer_ds & 0xfc) | (ds & 3);
            }
            inner[0] = 0x60 | (ds >> 4);
            inner[1] = (ds << 4) | (inner[1] & 0x0f);
            Some(inner)
        }
        _ => None,
    }
}

/// `xfrm4_beet_input` / `xfrm6_beet_input` (no options pseudo-header):
/// the inner addresses are the SA selector's.
fn beet_decap(
    x: &XfrmState,
    h: &[u8],
    family: u16,
    nexthdr: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let sel = x.dynm.lock().sel;
    if nexthdr == IPPROTO_BEETPH {
        return None;
    }
    let mut v = transport_decap(h, family, nexthdr, payload)?;
    if family == AF_INET {
        v[12..16].copy_from_slice(&sel.saddr[..4]);
        v[16..20].copy_from_slice(&sel.daddr[..4]);
        let total = v.len();
        fix_v4(&mut v, total, nexthdr);
    } else {
        v.truncate(40);
        v.extend_from_slice(payload);
        v[6] = nexthdr;
        v[8..24].copy_from_slice(&sel.saddr);
        v[24..40].copy_from_slice(&sel.daddr);
    }
    Some(v)
}

/// `__xfrm_policy_check` for the packet `pkt`, received on `iface`, in
/// direction `dir` with this CPU's security path: `false` to drop.
pub(crate) fn policy_check_pkt(n: &NetXfrm, dir: u8, pkt: &[u8], family: u16, iface: &str) -> bool {
    let fl = match family {
        AF_INET => flow4(pkt),
        _ => flow6(pkt),
    };
    let Some(fl) = fl else {
        n.inc(Mib::InHdrError);
        return false;
    };
    // `__xfrm_policy_check2`: after a socket's own inbound policy, a
    // packet the device handled for a packet-offload SA is accepted (or
    // refused) on the device's word.
    let if_id = decode_if_id(iface);
    if super::device::rx_pending()
        && (dir != XFRM_POLICY_IN
            || super::sock::sock_policy(n.net_ns_id, dir, &fl, if_id).is_none())
    {
        if let Some(ok) = super::device::rx_take_packet(n.net_ns_id, iface) {
            return ok;
        }
    }
    policy_check_flow(n, dir, &fl, if_id)
}

/// The interface ID of the inbound check (`xfrm_if_cb->decode_session`):
/// an xfrm interface's for a packet with a security path received on it,
/// else 0.
pub(super) fn decode_if_id(iface: &str) -> u32 {
    let sp = current();
    sp.entries()
        .last()
        .and_then(|e| super::dev::decode_session(iface, e.if_id))
        .unwrap_or(0)
}

/// [`policy_check_pkt`] for a decoded flow and interface ID.
pub(crate) fn policy_check_flow(n: &NetXfrm, dir: u8, fl: &Flow, if_id: u32) -> bool {
    let sp = current();
    let sock_pol = if dir == XFRM_POLICY_IN {
        super::sock::sock_policy(n.net_ns_id, dir, fl, if_id)
    } else {
        None
    };
    match policy_check(n, dir, fl, sp.entries(), sp.verified, sock_pol, if_id) {
        Some(k) => {
            set_verified(k);
            true
        }
        None => false,
    }
}

/// `skb_sec_path`: whether the packet that this CPU handles came out of IPsec.
pub(crate) fn has_sec_path() -> bool {
    !current().entries().is_empty()
}

/// The forwarding check (`xfrm4_route_forward`'s `__xfrm_policy_check(…,
/// XFRM_POLICY_FWD, …)`) for an IPv4 packet received on `iface_in`, unless
/// `disable_policy` is set: `false` to drop.
pub(crate) fn forward_check4(net_ns_id: u64, iface_in: &str, pkt: &[u8]) -> bool {
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return true;
    };
    disables_policy4(net_ns_id, iface_in)
        || policy_check_pkt(&n, XFRM_POLICY_FWD, pkt, AF_INET, iface_in)
}

/// The same of `ip6_forward` for an IPv6 packet, unless `disable_policy` is set for all
/// devices or for `iface_in`.
pub(crate) fn forward_check6(net_ns_id: u64, iface_in: &str, pkt: &[u8]) -> bool {
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return true;
    };
    narf_lib::sysctl::ipv6::disables_policy(net_ns_id, iface_in)
        || policy_check_pkt(&n, XFRM_POLICY_FWD, pkt, AF_INET6, iface_in)
}
