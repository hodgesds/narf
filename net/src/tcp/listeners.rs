// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_hashtables.c (compute_score,
// __inet_lookup_listener, inet_reuseport_add_sock), net/ipv6/inet6_hashtables.c
// (compute_score, inet6_lookup_listener).
// Linux kernel credits: see LICENSES.md.

//! Which listener takes a segment of no connection, and which listeners are a
//! `SO_REUSEPORT` group.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::{listen_index6_group, listen_index_group, lookup_tcb, Tcb};
use super::ip_fields::Arrived;
use crate::pkt_tcp::TcpHeader;
use crate::reuseport::{self, Candidate, Group, Packet};

type Shared = TcbArc<IrqSafeSpinLock<Tcb>>;

/// What a listener is chosen by among others, besides what it is bound to.
#[derive(Clone, Debug)]
pub struct Choice {
    /// [`reuseport::next_place`].
    pub place: i64,
    /// `sk->sk_incoming_cpu`, -1 for any.
    pub incoming_cpu: i32,
    /// `sk->sk_reuseport_cb`, and what the listener is called in it.
    pub group: Option<Arc<Group>>,
    pub key: u64,
}

impl Default for Choice {
    /// Of a new listener that no socket has said more about.
    fn default() -> Self {
        Self {
            place: reuseport::next_place(false),
            incoming_cpu: -1,
            group: None,
            key: 0,
        }
    }
}

/// The socket layer says by what the listener `id` is chosen.
pub fn set_choice(id: u32, choice: Choice) {
    if let Some(listener) = lookup_tcb(id) {
        let choice = Some(Box::new(choice));
        // The old one is dropped with the lock released.
        let _old = core::mem::replace(&mut listener.lock().choice, choice);
    }
}

/// The family, address and device a listener is bound to. Those of one port
/// that have all of it in common are a `SO_REUSEPORT` group, so none has
/// AF_INET and AF_INET6 sockets in it (`inet_reuseport_add_sock`).
#[derive(Clone, PartialEq, Eq)]
struct BoundTo {
    is_ipv6: bool,
    v4_mapped: bool,
    v6only: bool,
    /// The address of the other family is all zeroes.
    addr: [u8; 4],
    addr6: [u8; 16],
    oif: u32,
    /// Where the group is, if the socket layer has named one.
    group: Option<usize>,
}

fn bound_to(listener: &Shared) -> BoundTo {
    let l = listener.lock();
    let group = l.choice.as_ref().and_then(|choice| choice.group.as_ref());
    BoundTo {
        is_ipv6: l.is_ipv6,
        v4_mapped: l.v4_mapped,
        v6only: l.v6only,
        addr: l.local_addr,
        addr6: l.local_addr6,
        oif: l.oif,
        group: group.map(|group| Arc::as_ptr(group) as usize),
    }
}

/// The other listeners of the `SO_REUSEPORT` group of `listener`.
pub(super) fn others_of_group(listener: &Shared) -> Vec<Shared> {
    let place = bound_to(listener);
    let (net_ns_id, port) = {
        let l = listener.lock();
        (l.net_ns_id, l.local_port)
    };
    let mut group = match place.is_ipv6 {
        true => listen_index6_group(net_ns_id, place.addr6, port),
        false => listen_index_group(net_ns_id, place.addr, port),
    };
    group.retain(|other| !TcbArc::ptr_eq(other, listener) && bound_to(other) == place);
    group
}

/// `compute_score`: a listener bound to the device of arrival, an AF_INET one
/// and one whose `SO_INCOMING_CPU` is `cpu` have a point each. One bound to
/// another device takes nothing. `dif` 0 is a caller that does not know the
/// arrival device, and matches any listener.
fn candidate(listener: Shared, dif: u32, cpu: i32) -> Option<Candidate<Shared>> {
    let l = listener.lock();
    if dif != 0 && l.oif != 0 && l.oif != dif {
        return None;
    }
    let inet = !(l.is_ipv6 || l.v4_mapped);
    let exact = l.local_addr != [0; 4] || l.local_addr6 != [0; 16];
    let (place, incoming_cpu, group, key) = match l.choice.as_deref() {
        Some(choice) => (
            choice.place,
            choice.incoming_cpu,
            choice.group.clone(),
            choice.key,
        ),
        None => (0, -1, None, 0),
    };
    let score = 1 + u32::from(l.oif != 0) + u32::from(inet) + u32::from(incoming_cpu == cpu);
    drop(l);
    Some(Candidate {
        exact,
        score,
        place,
        connected: false,
        group,
        key,
        socket: listener,
    })
}

/// `__inet_lookup_listener`, `inet6_lookup_listener`: the listener that takes a
/// segment of no connection from `src` to `dst`. Out of line, so that a segment
/// of a connection pays nothing for it on the stack.
#[inline(never)]
pub(super) fn listener_for(
    net_ns_id: u64,
    src: IpAddr,
    dst: IpAddr,
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
) -> Option<Shared> {
    let listeners = match dst {
        IpAddr::V4(ip) => listen_index_group(net_ns_id, ip.octets(), hdr.dst_port),
        IpAddr::V6(ip) => listen_index6_group(net_ns_id, ip.octets(), hdr.dst_port),
    };
    let cpu = narf_lib::percpu::current_cpu() as i32;
    let candidates: Vec<_> = listeners
        .into_iter()
        .filter_map(|listener| candidate(listener, rx.dif, cpu))
        .collect();
    let (header, payload) = segment.split_at(usize::from(hdr.header_len).min(segment.len()));
    let packet = Packet {
        src,
        dst,
        protocol: 6,
        ttl: rx.ttl,
        tos: rx.tos,
        ifindex: rx.dif,
        header,
        payload,
    };
    let hash = reuseport::flow_hash(net_ns_id, (src, hdr.src_port), (dst, hdr.dst_port));
    reuseport::lookup(candidates, hash, Some(&packet))
}
