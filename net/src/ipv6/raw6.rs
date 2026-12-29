// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What raw IPv6 sockets get of the packets for this host (`raw6_local_deliver`,
//! net/ipv6/raw.c of v7.4), but for ICMPv6 messages, which are [`super::icmp6_sock`]'s.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::OnceLock;

/// The payload of a packet behind all its headers, and what these say.
#[derive(Clone, Copy, Debug)]
pub struct Arrived<'a> {
    pub net_ns_id: u64,
    pub ifindex: u32,
    pub protocol: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload: &'a [u8],
}

/// `ipv6_raw_deliver`: whether a socket wants the packet.
type RxHook = fn(&Arrived<'_>) -> bool;
static RX: OnceLock<RxHook> = OnceLock::new();
/// A bit for each protocol that there was a raw socket of.
static SOCKETS_OF: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// There is a raw socket of `protocol`: `hook` gets the packets of it.
pub fn install_rx_hook(protocol: u8, hook: RxHook) {
    let _ = RX.set(hook);
    let bit = 1 << (protocol % 64);
    SOCKETS_OF[usize::from(protocol / 64)].fetch_or(bit, Ordering::Release);
}

/// Whether there was a raw socket of `protocol`: packets of the others cost nothing more.
pub(crate) fn may_have_sockets(protocol: u8) -> bool {
    let sockets = SOCKETS_OF[usize::from(protocol / 64)].load(Ordering::Acquire);
    sockets & (1 << (protocol % 64)) != 0
}

/// The packet goes to the raw sockets that it is for. Returns whether there is one.
pub(crate) fn deliver(packet: &Arrived<'_>) -> bool {
    RX.get().is_some_and(|hook| hook(packet))
}
