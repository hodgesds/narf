// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Production-grade TCP — modular layout.
//!
//! Sub-modules:
//!
//! - [`state_machine`] — the 11-state RFC 9293 FSM enum plus
//!   `Shutdown` / `DropCause` value spaces.
//! - [`retransmit`] — RFC 6298 RTO computation + Karn's algorithm.
//! - [`comp_sack`] — one ACK for several segments past a gap.
//! - [`congestion`] — NewReno (RFC 5681) + BBR v1 (Linux tcp_bbr).
//! - [`cubic`] — CUBIC (RFC 9438).
//! - [`sack`] — RFC 2018 selective ACK book-keeping.
//! - [`rack`] — RFC 8985 RACK loss detection + Tail Loss Probe, wired into `core`.
//! - [`recovery`] — the transmit timer, giving up, loss probes, undo.
//! - [`options`] — TCP option parsing/emit (MSS, WS, TS, SACK).
//! - [`flow_label`] — the flow labels of IPv6 segments.
//! - [`ip_fields`] — what the socket says for the IP headers of its segments.
//! - [`ext_headers`] — the IPv6 extension headers of its segments.
//! - [`dst`] — what a connection takes from the metrics of its route.
//! - [`mem`] — what the buffers of a connection may take.
//! - `metrics` — what connections found out about the path, for the next ones.
//! - [`metrics_genl`] — `ip tcp_metrics`.
//! - [`rate`] — how fast a connection sends, and how much at a time.
//! - [`backlog`] — how many connections wait at a listener.
//! - [`migrate`] — who takes over the connections of a listener that stops.
//! - [`mtu_probe`] — what size of segment the path takes.
//! - [`port_users`] — the connections that have each local port.
//! - [`socket_buf`] — send queue + receive reassembly buffer.
//! - [`mib`] — the `TcpExt` counters of `/proc/net/netstat`.
//! - [`defer`] — `TCP_DEFER_ACCEPT`.
//! - [`delack`] — when what arrived is acknowledged.
//! - [`keepalive`] — `SO_KEEPALIVE`.
//! - [`listeners`] — which listener takes a segment of no connection.
//! - [`listing`] — what `/proc/net/tcp` and `sock_diag` say of a connection.
//! - `window` — the window offered to the peer, and what it lets in.
//! - `fin_wait` — what follows our FIN, with a socket or without.
//! - `peer_fin` — the peer's FIN, in its turn or before some of the data.
//! - [`tw`] — connections in TIME-WAIT, and in FIN-WAIT-2 without a socket.
//! - `snmp` — where the counters of the `Tcp` line of `/proc/net/snmp` count.
//! - `ts_offset` — what each pair of ends adds to the timestamp clock.
//! - `syncookies` — stateless answers of a listener whose SYN queue is full.
//! - `tunables` — what a connection takes from the sysctls of its namespace.
//! - [`within_host`] — what a connection between two sockets of this host counts.
//! - [`core`] — TCB struct, the per-segment arrival processor, the
//!   `tcp_listen` / `tcp_connect` / `tcp_send` / etc. public API.
//!
//! The crate-root re-exports the public API from `core` so call
//! sites use `narf_net::tcp_stack::send` etc. unchanged.

pub mod autotune;
pub mod backlog;
pub mod comp_sack;
pub mod congestion;
pub mod core;
pub mod cubic;
pub mod defer;
pub mod delack;
pub mod delivery;
pub mod dst;
pub mod ext_headers;
mod fin_wait;
pub mod flow_label;
pub(crate) mod icmp_error;
pub mod ip_fields;
pub mod keepalive;
pub mod listeners;
pub mod listing;
pub mod mem;
pub(crate) mod metrics;
pub mod metrics_genl;
pub mod mib;
pub mod migrate;
pub mod mtu_probe;
mod neigh;
pub mod options;
mod peer_fin;
pub mod pkt_options;
pub mod pmtu;
pub mod port_users;
pub mod rack;
pub mod rate;
pub mod recovery;
pub mod retransmit;
pub mod sack;
pub(crate) mod snmp;
pub mod socket_buf;
pub mod state_machine;
mod syncookies;
pub mod traffic;
mod ts_offset;
pub mod tstamp;
mod tunables;
pub mod tw;
pub mod txhash;
mod way;
pub(crate) mod window;
pub mod within_host;
