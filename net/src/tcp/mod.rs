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
//! - [`congestion`] — CUBIC (RFC 9438) + NewReno (RFC 5681) + BBR v1 (Linux tcp_bbr).
//! - [`sack`] — RFC 2018 selective ACK book-keeping.
//! - [`rack`] — RFC 8985 RACK loss detection + Tail Loss Probe, wired into `core`.
//! - [`recovery`] — the transmit timer, giving up, loss probes, undo.
//! - [`options`] — TCP option parsing/emit (MSS, WS, TS, SACK).
//! - [`dst`] — what a connection takes from the metrics of its route.
//! - [`mem`] — what the buffers of a connection may take.
//! - `metrics` — what connections found out about the path, for the next ones.
//! - [`metrics_genl`] — `ip tcp_metrics`.
//! - [`rate`] — how fast a connection sends, and how much at a time.
//! - [`migrate`] — who takes over the connections of a listener that stops.
//! - [`mtu_probe`] — what size of segment the path takes.
//! - [`port_users`] — the connections that have each local port.
//! - [`socket_buf`] — send queue + receive reassembly buffer.
//! - [`mib`] — the `TcpExt` counters of `/proc/net/netstat`.
//! - `syncookies` — stateless answers of a listener whose SYN queue is full.
//! - [`time_wait`] — how many connections are kept after their end.
//! - `tunables` — what a connection takes from the sysctls of its namespace.
//! - [`core`] — TCB struct, the per-segment arrival processor, the
//!   `tcp_listen` / `tcp_connect` / `tcp_send` / etc. public API.
//!
//! The crate-root re-exports the public API from `core` so call
//! sites use `narf_net::tcp_stack::send` etc. unchanged.

pub mod autotune;
pub mod congestion;
pub mod core;
pub mod dst;
pub mod mem;
pub(crate) mod metrics;
pub mod metrics_genl;
pub mod mib;
pub mod migrate;
pub mod mtu_probe;
pub mod options;
pub mod port_users;
pub mod rack;
pub mod rate;
pub mod recovery;
pub mod retransmit;
pub mod sack;
pub mod socket_buf;
pub mod state_machine;
mod syncookies;
pub mod time_wait;
pub mod tstamp;
mod tunables;
