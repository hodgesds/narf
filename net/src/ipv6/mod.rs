// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 connection layer: NDP, SLAAC, DHCPv6 client, routing, ICMPv6
//! socket, multicast groups, anycast.
//!
//! This module groups the protocol-level state machines for IPv6. The
//! wire-format codecs live in `crate::pkt_ipv6` and `crate::pkt_dhcpv6`;
//! the top-level RX/TX dispatch sits in `crate::ipv6_stack`.
//!
//! Stage-1 scope (RFC references on each submodule):
//! - `anycast` — addresses that several hosts share (RFC 4291 §2.6).
//! - `addrs`  — per-iface address registry + lifetimes (RFC 4862 §5.5).
//! - `conf`   — IPv6 on a device, and what a write to `net.ipv6.conf.*` does.
//! - `ifid`   — interface identifiers (RFC 4291, RFC 7217).
//! - `route`  — longest-prefix-match table over IPv6 prefixes.
//! - `ndp`    — Neighbor Discovery state machine (RFC 4861).
//! - `slaac`  — Stateless Address Autoconfig + RFC 8981 privacy.
//! - `dhcpv6` — DHCPv6 client state machine (RFC 8415).
//! - `icmp6_sock` — Echo (Ping6) + raw type-filtered receive.
//! - `echo`   — ping sockets, and ICMPv6 messages within the host.
//! - `mcast`  — the groups of a device, and what routers are told of them.
//! - `mld`    — the messages of Multicast Listener Discovery (RFC 2710, RFC 3810).
//! - `exception` — per-destination path MTUs and redirects, bounded.
//! - `forward` — packets for other hosts, and Redirects.
//! - `exthdrs` — extension headers.
//! - `flowlabel` — flow labels, those of packets and those that programs hold.
//! - `seg6` — segment routing.
//! - `rpl` — the source routes of low-power networks.
//! - `ioam6` — what nodes say of themselves in the packets that pass them.
//! - `pneigh` — the addresses that this host answers for (`proxy_ndp`).
//! - `dst_gc` — when the latter are looked over (`net.ipv6.route.gc_*`).
//! - `icmp_limit` — how many ICMPv6 messages a destination gets, and which echo requests
//!   are answered (`net.ipv6.icmp.*`).
//! - `timer`  — what retransmits, expires and collects the state above.
//! - `tx_headers` — the flow label and the extension headers of a send.

pub mod addrs;
pub mod anycast;
pub mod conf;
pub mod dhcpv6;
pub(crate) mod dst_gc;
pub mod echo;
pub(crate) mod exception;
pub(crate) mod exthdrs;
pub mod flowlabel;
pub(crate) mod forward;
pub mod icmp6_sock;
pub(crate) mod icmp_ext;
pub(crate) mod icmp_limit;
mod ifid;
pub(crate) mod ioam6;
pub mod mcast;
pub mod mib;
pub mod mld;
pub mod ndp;
pub(crate) mod pneigh;
mod ra;
pub mod raw;
pub mod route;
mod rpl;
pub(crate) mod seg6;
pub mod slaac;
mod tempaddr;
pub(crate) mod timer;
pub mod tx_headers;
