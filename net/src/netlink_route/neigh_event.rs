// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/neighbour.c (__neigh_notify, neigh_cleanup_and_release) of
// v7.4.
// Linux kernel credits: see LICENSES.md.

//! What listeners are told of the neighbours that the kernel changes itself: `RTM_NEWNEIGH`
//! for one with another state or address, `RTM_DELNEIGH` for one that is gone. What a
//! program changes is told of with the answer to its request. [`Usage`] is what each message
//! says of the use of a neighbour.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbString;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::monotonic_ns;

use super::{
    build_newneigh, clear_multipart, ifindex_for_name_in, multicast, push_rtattr, NeighInfo,
    AF_INET, AF_INET6, NTF_ROUTER, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_PERMANENT, NUD_PROBE,
    NUD_REACHABLE, NUD_STALE, RTM_DELNEIGH,
};
use crate::arp_cache::{ArpEntry, ArpState};
use crate::ipv6::ndp::{Neigh, NeighState};

/// What a message says of the use of a neighbour: `struct nda_cacheinfo` and NDA_PROBES.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    /// Since when nobody has confirmed that it is there, in nanoseconds, and the same for
    /// the last packet that was sent to it and for the last change of its state or address.
    pub(crate) confirmed_ns: u64,
    pub(crate) used_ns: u64,
    pub(crate) updated_ns: u64,
    /// Who holds it, the table not counted: a timer that runs for it, and who tells of it.
    pub(crate) references: u32,
    /// How often it was asked, or what counts for that.
    pub(crate) probes: u32,
}

impl Usage {
    /// `__neigh_fill_info`: put the two attributes behind the addresses in `body`.
    pub(super) fn push(&self, body: &mut Vec<u8>) {
        const NDA_CACHEINFO: u16 = 3;
        const NDA_PROBES: u16 = 4;
        /// `jiffies_to_clock_t`: a hundred in a second.
        const TICK_NS: u64 = 10_000_000;
        push_rtattr(body, NDA_PROBES, &self.probes.to_ne_bytes());
        let mut info = [0u8; 16];
        let ages = [self.confirmed_ns, self.used_ns, self.updated_ns];
        let words = ages.map(|age| (age / TICK_NS) as u32);
        let words = words.into_iter().chain([self.references]);
        for (place, word) in info.chunks_exact_mut(4).zip(words) {
            place.copy_from_slice(&word.to_ne_bytes());
        }
        push_rtattr(body, NDA_CACHEINFO, &info);
    }
}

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
    usage: Usage,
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
            usage: entry.usage(monotonic_ns()),
            is_router: false,
            is_gone: false,
        }
    }

    /// The IPv6 neighbour of namespace `net_ns_id` is `neigh` now.
    pub(crate) fn of_ipv6(net_ns_id: u64, neigh: &Neigh, usage: Usage) -> Self {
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
            usage,
            is_router: neigh.is_router,
            is_gone: false,
        }
    }

    /// Whoever tells of it holds it, besides the timer that runs for it if one does.
    pub(crate) fn held(mut self) -> Self {
        self.usage.references += 1;
        self
    }

    /// It is not in the table any more.
    pub(crate) fn gone(mut self) -> Self {
        self.is_gone = true;
        self.usage.references = 0;
        self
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
        usage: event.usage,
    };
    let mut message = build_newneigh(&neigh, 0, 0);
    clear_multipart(&mut message);
    if event.is_gone {
        message[4..6].copy_from_slice(&RTM_DELNEIGH.to_ne_bytes());
    }
    // `RTNLGRP_NEIGH`.
    multicast(event.net_ns_id, 1 << (3 - 1), &message);
}

pub(crate) fn tell_all<'a>(events: impl IntoIterator<Item = &'a Event>) {
    for event in events {
        tell(event);
    }
}

/// Those that wait for [`tell_waiting`].
static WAITING: IrqSafeSpinLock<TcbChunks<Event>> = IrqSafeSpinLock::new(TcbChunks::new());

/// The collecting of idle neighbours sends nothing itself: the work of the deadlines tells of
/// `events` at once.
pub(crate) fn tell_soon(events: TcbChunks<Event>) {
    if events.is_empty() {
        return;
    }
    WAITING.lock().extend(events);
    crate::ipv6::timer::arm_at(monotonic_ns());
}

pub(crate) fn tell_waiting() {
    let events = core::mem::take(&mut *WAITING.lock());
    tell_all(&events);
}
