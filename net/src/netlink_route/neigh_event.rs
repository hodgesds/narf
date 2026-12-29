// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/neighbour.c (__neigh_notify, neigh_cleanup_and_release) of
// v7.4.
// Linux kernel credits: see LICENSES.md.

//! What listeners are told of the neighbours that the kernel changes itself: `RTM_NEWNEIGH`
//! for one with another state or address, `RTM_DELNEIGH` for one that is gone. What a
//! program changes is told of with the answer to its request.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use super::{
    build_newneigh, clear_multipart, ifindex_for_name_in, multicast, NeighInfo, AF_INET, AF_INET6,
    NTF_ROUTER, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE,
    NUD_STALE, RTM_DELNEIGH,
};
use crate::arp_cache::{ArpEntry, ArpState};
use crate::ipv6::ndp::{Neigh, NeighState};

#[derive(Clone, Copy, Debug)]
enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// A neighbour as listeners are told of it. In shared memory: the one who sees that it is
/// gone may be another than who tells of it.
#[derive(Clone, Debug)]
pub(crate) struct Event {
    net_ns_id: u64,
    iface: TcbString,
    address: Address,
    mac: Option<[u8; 6]>,
    state: u16,
    is_router: bool,
    is_gone: bool,
}

impl Event {
    /// The IPv4 neighbour `ip` on `iface` is `entry` now.
    pub(crate) fn of_ipv4(net_ns_id: u64, iface: &str, ip: [u8; 4], entry: &ArpEntry) -> Self {
        let (state, is_valid) = match entry.state {
            ArpState::Incomplete => (NUD_INCOMPLETE, false),
            ArpState::Reachable if entry.is_permanent() => (NUD_PERMANENT, true),
            ArpState::Reachable => (NUD_REACHABLE, true),
            ArpState::Stale => (NUD_STALE, true),
            ArpState::Delay => (NUD_DELAY, true),
            ArpState::Probe => (NUD_PROBE, true),
            ArpState::Failed => (NUD_FAILED, false),
        };
        Self {
            net_ns_id,
            iface: TcbString::copy_from_str(iface),
            address: Address::V4(ip),
            mac: is_valid.then_some(entry.mac),
            state,
            is_router: false,
            is_gone: false,
        }
    }

    /// The IPv6 neighbour of namespace `net_ns_id` is `neigh` now.
    pub(crate) fn of_ipv6(net_ns_id: u64, neigh: &Neigh) -> Self {
        let state = match neigh.state {
            NeighState::Incomplete => NUD_INCOMPLETE,
            NeighState::Reachable if neigh.deadline_ns == 0 => NUD_PERMANENT,
            NeighState::Reachable => NUD_REACHABLE,
            NeighState::Stale => NUD_STALE,
            NeighState::Delay => NUD_DELAY,
            NeighState::Probe => NUD_PROBE,
            NeighState::Failed => NUD_FAILED,
        };
        Self {
            net_ns_id,
            iface: TcbString::copy_from_str(&neigh.iface),
            address: Address::V6(neigh.ip),
            mac: neigh.mac,
            state,
            is_router: neigh.is_router,
            is_gone: false,
        }
    }

    /// It is not in the table any more.
    pub(crate) fn gone(self) -> Self {
        Self {
            is_gone: true,
            ..self
        }
    }
}

/// `__neigh_notify`. Call without a lock on a table of neighbours. A device that is gone has
/// no number to name it by, and nobody is told.
#[inline(never)]
pub(crate) fn tell(event: &Event) {
    let Some(ifindex) = ifindex_for_name_in(event.net_ns_id, &event.iface) else {
        return;
    };
    let (family, dst): (u8, &[u8]) = match &event.address {
        Address::V4(ip) => (AF_INET, ip),
        Address::V6(ip) => (AF_INET6, ip),
    };
    let neigh = NeighInfo {
        family,
        dst,
        mac: event.mac,
        ifindex,
        state: event.state,
        flags: if event.is_router { NTF_ROUTER } else { 0 },
    };
    let mut message = build_newneigh(&neigh, 0, 0);
    clear_multipart(&mut message);
    if event.is_gone {
        message[4..6].copy_from_slice(&RTM_DELNEIGH.to_ne_bytes());
    }
    // `RTNLGRP_NEIGH`.
    multicast(event.net_ns_id, 1 << (3 - 1), &message);
}

pub(crate) fn tell_all(events: &[Event]) {
    for event in events {
        tell(event);
    }
}

/// Those that wait for [`tell_waiting`].
static WAITING: IrqSafeSpinLock<TcbVec<Event>> = IrqSafeSpinLock::new(TcbVec::new());

/// The collecting of idle neighbours sends nothing itself: the work of the deadlines tells of
/// `events` at once.
pub(crate) fn tell_soon(events: Vec<Event>) {
    if events.is_empty() {
        return;
    }
    WAITING.lock().extend(events);
    crate::ipv6::timer::arm_at(narf_scheduler::narf_time::monotonic_ns());
}

pub(crate) fn tell_waiting() {
    let events = core::mem::take(&mut *WAITING.lock());
    tell_all(&events);
}
