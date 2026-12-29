// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/raw.c (raw6_local_deliver, ipv6_raw_deliver) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Packets for AF_INET6 raw sockets of other protocols than ICMPv6, whose sockets are in
//! [`super::icmp6_sock`]. The sockets are with the socket layer.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::OnceLock;

/// A packet for this host, without its headers.
#[derive(Clone, Copy, Debug)]
pub struct Received<'a> {
    pub net_ns_id: u64,
    pub iface: &'a str,
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub protocol: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub body: &'a [u8],
}

/// Gives the packet to the sockets that match it. Whether there was one.
type Hook = fn(&Received<'_>) -> bool;
static HOOK: OnceLock<Hook> = OnceLock::new();

/// A bit for each protocol that a socket was opened for since the boot.
static OPENED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// There is a raw socket for `protocol`, and `hook` hands packets to the sockets.
pub fn opened(protocol: u8, hook: Hook) {
    let _ = HOOK.set(hook);
    OPENED[usize::from(protocol / 64)].fetch_or(1 << (protocol % 64), Ordering::Release);
}

/// `raw6_local_deliver`.
pub(crate) fn deliver(packet: &Received<'_>) -> bool {
    let word = OPENED[usize::from(packet.protocol / 64)].load(Ordering::Acquire);
    if word & (1 << (packet.protocol % 64)) == 0 {
        return false;
    }
    HOOK.get().is_some_and(|hook| hook(packet))
}
