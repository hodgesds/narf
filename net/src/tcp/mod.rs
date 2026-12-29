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
//! - [`mem`] — what the buffers of a connection may take.
//! - [`port_users`] — the connections that have each local port.
//! - [`socket_buf`] — send queue + receive reassembly buffer.
//! - [`mib`] — the `TcpExt` counters of `/proc/net/netstat`.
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
pub mod congestion;
pub mod core;
pub mod mem;
pub mod mib;
pub mod options;
pub mod port_users;
pub mod rack;
pub mod recovery;
pub mod retransmit;
pub mod sack;
pub(crate) mod snmp;
pub mod socket_buf;
pub mod state_machine;
mod syncookies;
mod ts_offset;
pub mod tstamp;
mod tunables;
pub mod within_host;
