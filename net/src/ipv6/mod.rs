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
//! - `mcast`  — the groups of a device, and what routers are told of them.
//! - `mld`    — the messages of Multicast Listener Discovery (RFC 2710, RFC 3810).
//! - `exception` — per-destination path MTUs and redirects, bounded.
//! - `timer`  — what retransmits, expires and collects the state above.

pub mod addrs;
pub mod anycast;
pub mod conf;
pub mod dhcpv6;
pub(crate) mod exception;
pub mod icmp6_sock;
mod ifid;
pub mod mcast;
pub mod mib;
pub mod mld;
pub mod ndp;
mod ra;
pub mod route;
pub mod slaac;
mod tempaddr;
pub(crate) mod timer;
