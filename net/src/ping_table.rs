// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ping.c (ping_table, ping_get_port, ping_unhash,
// ping_lookup).
// Linux kernel credits: see LICENSES.md.

//! The identifiers of ping sockets, which AF_INET and AF_INET6 ones share.

extern crate alloc;

use alloc::sync::Arc;
use core::ops::RangeInclusive;
use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::icmp_sock::IcmpEchoSocket;
use crate::tcb_map::TcbMap;

/// Where a socket hears of what comes to its identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingPlace {
    /// `inet_rcv_saddr` in the first four bytes, or `sk_v6_rcv_saddr`; zeros for any
    /// address.
    pub addr: [u8; 16],
    /// `sk_bound_dev_if`, 0 for any device.
    pub ifindex: u32,
    /// `sk_reuse`: it shares its identifier with others that do.
    pub reuse: bool,
}

struct Entry {
    socket: Arc<IcmpEchoSocket>,
    place: PingPlace,
}

/// A namespace, an identifier, and a number that is less for a socket that came later:
/// of those that share an identifier the last one comes first.
type Key = (u64, u16, u32);
type Sockets = TcbMap<Key, Entry>;

// Echo Replies are looked up on every ICMP packet that comes, on whichever CPU that is.
// One of these shards, each with a cache line of its own, has all sockets with an
// identifier of a namespace, so that unrelated pings do not wait for each other.
const SHARDS: usize = 64;

#[repr(align(64))]
struct Shard(IrqSafeSpinLock<Sockets>);

static TABLE: [Shard; SHARDS] = [const { Shard(IrqSafeSpinLock::new(TcbMap::new())) }; SHARDS];

/// `ping_port_rover`: the identifier behind the last one that was given.
static ROVER: AtomicU16 = AtomicU16::new(1);

/// The number of the next [`Key`].
static NEXT: AtomicU32 = AtomicU32::new(u32::MAX);

pub(crate) fn shard(net_ns_id: u64, identifier: u16) -> usize {
    // Both parts of the key count, so that namespaces with the same identifiers do not
    // all share one lock.
    let mixed = net_ns_id
        ^ net_ns_id.rotate_right(29)
        ^ u64::from(identifier).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed as usize & (SHARDS - 1)
}

fn all_with(net_ns_id: u64, identifier: u16) -> RangeInclusive<Key> {
    (net_ns_id, identifier, 0)..=(net_ns_id, identifier, u32::MAX)
}

/// `ping_get_port`: give `socket` the identifier `wanted`, or with 0 one that no socket of
/// its namespace has. Whether it has one now. A socket that is given another one than it
/// had loses that first.
pub fn get_port(socket: &Arc<IcmpEchoSocket>, wanted: u16, place: PingPlace) -> bool {
    let take = |identifier: u16, shares: bool| {
        let ns = socket.net_ns_id;
        let mut table = TABLE[shard(ns, identifier)].0.lock();
        let shared = |other: &Entry| shares && other.place.reuse && place.reuse;
        let mut others = table.range(all_with(ns, identifier));
        if !others.all(|(_, other)| shared(other)) {
            return false;
        }
        let entry = Entry {
            socket: socket.clone(),
            place,
        };
        let number = NEXT.fetch_sub(1, Ordering::Relaxed);
        table.insert((ns, identifier, number), entry);
        socket.set_identifier(identifier);
        true
    };
    unhash(socket);
    if wanted != 0 {
        return take(wanted, true);
    }
    (0..=u16::MAX).any(|_| {
        let identifier = ROVER.fetch_add(1, Ordering::Relaxed);
        // "avoid zero": 0 is a socket without an identifier.
        identifier != 0 && take(identifier, false)
    })
}

/// `ping_unhash`: the socket has no identifier any more.
pub fn unhash(socket: &Arc<IcmpEchoSocket>) {
    let identifier = socket.identifier();
    if identifier == 0 {
        return;
    }
    let mut table = TABLE[shard(socket.net_ns_id, identifier)].0.lock();
    let its = key_of(&table, socket, identifier);
    if let Some(key) = its {
        table.remove(&key);
    }
    socket.set_identifier(0);
}

fn key_of(table: &Sockets, socket: &Arc<IcmpEchoSocket>, identifier: u16) -> Option<Key> {
    table
        .range(all_with(socket.net_ns_id, identifier))
        .find(|(_, entry)| Arc::ptr_eq(&entry.socket, socket))
        .map(|(key, _)| *key)
}

/// The socket hears of its identifier at `place` from now on.
pub fn set_place(socket: &Arc<IcmpEchoSocket>, place: PingPlace) {
    let identifier = socket.identifier();
    let mut table = TABLE[shard(socket.net_ns_id, identifier)].0.lock();
    let its = key_of(&table, socket, identifier);
    if let Some(entry) = its.and_then(|key| table.get_mut(&key)) {
        entry.place = place;
    }
}

/// `ping_lookup`: the socket that a packet of its family to `daddr`, which came by the
/// device `dif`, 0 if that is not known, is for.
pub fn lookup(
    net_ns_id: u64,
    inet6: bool,
    identifier: u16,
    daddr: [u8; 16],
    dif: u32,
) -> Option<Arc<IcmpEchoSocket>> {
    let table = TABLE[shard(net_ns_id, identifier)].0.lock();
    let hears = |Entry { socket, place }: &Entry| {
        socket.inet6 == inet6
            && (place.addr == [0; 16] || place.addr == daddr)
            && (place.ifindex == 0 || dif == 0 || place.ifindex == dif)
    };
    table
        .range(all_with(net_ns_id, identifier))
        .find(|(_, entry)| hears(entry))
        .map(|(_, entry)| entry.socket.clone())
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    for shard in &TABLE {
        shard.0.lock().retain(|(ns, ..), _| *ns != net_ns_id);
    }
}
