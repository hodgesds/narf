// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-interface ARP cache with state machine and LRU eviction.
//!
//! ## State machine
//!
//! Entries transition through states modelled after Linux's neighbour
//! state machine (`include/net/neighbour.h` NUD_* flags) and RFC 4861
//! (used for IPv6 but the state names are canonical for IPv4 too):
//!
//! ```text
//! (miss) → Incomplete → Reachable → Stale → Delay → Probe → Reachable
//!                                         ↘ (no reply) → Failed
//! ```
//!
//! - **Incomplete**: ARP request has been sent; MAC not yet known.
//! - **Reachable**: MAC is confirmed valid. Expires after a random time between a half
//!   of the device's `base_reachable_time` and one and a half of it.
//! - **Stale**: reachable timer expired; the entry is still usable but
//!   its next use starts delayed revalidation.
//! - **Delay**: the last known MAC can be used while the probe timer runs.
//! - **Probe**: a re-validation ARP request is in flight.
//!
//! ## Eviction policy
//!
//! The caches of a network namespace hold `gc_thresh3` entries together, those that an
//! administrator entered to stay not counted. Above `gc_thresh2` those go that did not
//! answer and those that have not changed for some seconds (`neigh_forced_gc()` in
//! `net/core/neighbour.c`). If there is still no room for a new one, it is refused.
//!
//! How long and how often everything is done is what `net.ipv4.neigh.<dev>` of the device
//! says ([`narf_lib::sysctl::neigh4`]).
//!
//! ## Gratuitous ARP
//!
//! `send_gratuitous_arp(iface_name, addr)` broadcasts an ARP "reply"
//! with sender == target == our own address. Used when an interface
//! comes up to flush stale caches on neighbours. Ref: RFC 5227 §2.4(e);
//! Linux `arp_send_dst()` in `net/ipv4/arp.c`.
//!
//! ## Per-interface separation
//!
//! Each interface has its own `BTreeMap<[u8;4], ArpEntry>`. An IP address
//! seen on iface0 is stored only in iface0's map, so a multi-homed host
//! with the same peer on two segments doesn't conflate their MAC
//! addresses.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use narf_lib::tcb_arena::{TcbDeque, TcbString};
use narf_lib::tcb_map::TcbChunks;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::neigh4::{Gc, Stat, Var, ARP};
use narf_scheduler::narf_time;

use crate::iface;
use crate::ipv6::timer;
use crate::netlink_route::neigh_event::{self, Event, Usage};
use crate::nexthop::Gateway;
use crate::pkt;
use crate::raw_sock::SKB_TRUESIZE_OVERHEAD;

// ── Settings (`net.ipv4.neigh`) ─────────────────────────────────────────

/// `gc_thresh3` at the start: the entries that the caches of a namespace hold.
pub const MAX_ENTRIES: usize = 1024;

/// `NEIGH_VAR(n->parms, …)`: what the device has of `var`, a number or milliseconds. The
/// kernel's own names of devices are one for the machine.
fn setting(iface_name: &str, var: Var) -> u32 {
    ARP.count(0, iface_name, var)
}

fn time_ns(iface_name: &str, var: Var) -> u64 {
    u64::from(setting(iface_name, var)) * 1_000_000
}

/// How long an answer may take: RETRANS_TIME, and HZ/100 or more.
fn retrans_ns(iface_name: &str) -> u64 {
    time_ns(iface_name, Var::RetransTime).max(10_000_000)
}

/// `parms->reachable_time`, in milliseconds: of a device, or with `None` of
/// `neigh.default` of the namespace.
pub(crate) fn reachable_ms(net_ns_id: u64, iface_name: Option<&str>) -> u32 {
    ARP.reachable_ms(net_ns_id, iface_name).unwrap_or_else(|| {
        let random = crate::ipv6::addrs::random_below(1 << 32) as u32;
        ARP.draw_reachable_ms(net_ns_id, iface_name, random)
    })
}

fn reachable_ns(iface_name: &str) -> u64 {
    u64::from(reachable_ms(0, Some(iface_name))) * 1_000_000
}

/// `neigh_max_probes()` for an entry in `state`.
fn max_probes(iface_name: &str, state: ArpState) -> u32 {
    let last = if state == ArpState::Probe {
        Var::McastResolicit
    } else {
        Var::McastSolicit
    };
    setting(iface_name, Var::UcastSolicit)
        .saturating_add(setting(iface_name, Var::AppSolicit))
        .saturating_add(setting(iface_name, last))
}

// ── Entry types ────────────────────────────────────────────────────────

/// ARP entry state. Mirrors Linux `NUD_*` flags (neighbour.h).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArpState {
    /// ARP request sent, reply not yet received.
    Incomplete,
    /// MAC confirmed valid; entry expires at `expires_at`.
    Reachable,
    /// Reachable timer expired; entry will be re-probed on next use.
    Stale,
    /// First use of a stale entry has armed delayed revalidation.
    Delay,
    /// Re-validation probe in flight.
    Probe,
    /// Resolution gave up: the probe budget was exhausted with no reply.
    ///
    /// Linux `NUD_FAILED`, set by `neigh_timer_handler`
    /// (`net/core/neighbour.c:1172`) once `probes >= neigh_max_probes()`.
    /// A subsequent send restarts resolution in `__neigh_event_send`.
    Failed,
}

/// One entry in the per-interface ARP cache.
#[derive(Copy, Clone, Debug)]
pub struct ArpEntry {
    pub mac: [u8; 6],
    pub state: ArpState,
    /// Last state or address change, distinct from data use or confirmation.
    updated_at: u64,
    /// Monotonic nanosecond timestamp when the entry becomes Stale
    /// (only meaningful in Reachable state).
    pub expires_at: u64,
    /// When a packet was last sent to it (`neigh->used`), or when it was entered.
    pub last_used_ns: u64,
    /// When it was last known to be there (`neigh->confirmed`): it said so itself, or
    /// [`confirm`] was called. Before the start of the clock for one that has never been.
    confirmed_at: i64,
    /// How far the questions of the last resolution have come (`neigh->probes`):
    /// UCAST_PROBES of them go to the known address, which a resolution has none for,
    /// then APP_PROBES to programs, and the others to the link. Compared against
    /// [`max_probes`] to decide when to give up. An answer leaves the count as it is.
    pub requests_outstanding: u32,
    /// Monotonic deadline for the next retransmit while Incomplete or
    /// Probe: the expiry of the neighbour's resolution timer
    /// (`tcp_stack`'s per-neighbour `timer_list`, Linux `neigh->timer`).
    pub retrans_at: u64,
    /// The source of the last packet that waits for the first answer, which
    /// `arp_solicit` may ask with (`arp_announce`); all zero for none.
    pub(crate) asked_for: [u8; 4],
}

impl ArpEntry {
    /// `NUD_PERMANENT`: an administrator entered it to stay. No message on the link
    /// changes it.
    pub(crate) fn is_permanent(&self) -> bool {
        self.state == ArpState::Reachable && self.expires_at == u64::MAX
    }

    /// NUD_IN_TIMER: something happens to it by itself.
    fn in_timer(&self) -> bool {
        !self.is_permanent() && !matches!(self.state, ArpState::Stale | ArpState::Failed)
    }

    /// For how long nobody has confirmed it.
    fn unconfirmed_ns(&self, now: u64) -> u64 {
        u64::try_from(now as i64 - self.confirmed_at).unwrap_or(0)
    }

    /// For how long it has not been used, or confirmed if that was later
    /// (`neigh_periodic_work`).
    fn idle_ns(&self, now: u64) -> u64 {
        let unused = now.saturating_sub(self.last_used_ns);
        unused.min(self.unconfirmed_ns(now))
    }

    /// What messages tell of it at `now`.
    pub(crate) fn usage(&self, now: u64) -> Usage {
        Usage {
            confirmed_ns: self.unconfirmed_ns(now),
            used_ns: now.saturating_sub(self.last_used_ns),
            updated_ns: now.saturating_sub(self.updated_at),
            references: u32::from(self.in_timer() && self.state_at(now) == self.state),
            probes: self.requests_outstanding,
        }
    }

    /// The state at `now`: an entry that was not confirmed in time is stale.
    fn state_at(&self, now: u64) -> ArpState {
        if self.state == ArpState::Reachable && now >= self.expires_at {
            ArpState::Stale
        } else {
            self.state
        }
    }
}

// ── Per-interface cache ─────────────────────────────────────────────────

struct IfaceArpCache {
    name: TcbString,
    entries: TcbMap<[u8; 4], ArpEntry>,
}

static CACHES: IrqSafeSpinLock<TcbChunks<IfaceArpCache>> = IrqSafeSpinLock::new(TcbChunks::new());

// ── Internal helpers ───────────────────────────────────────────────────

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

/// `neigh_alloc`: the time of the last confirmation of one that was never confirmed. It is
/// long over.
fn never_confirmed(iface_name: &str, now: u64) -> i64 {
    now as i64 - 2 * time_ns(iface_name, Var::BaseReachableTime) as i64
}

/// How often `neigh_forced_gc` runs above `gc_thresh2`, and how long an entry is safe from
/// it.
const FLUSH_NS: u64 = 5_000_000_000;

/// `neigh_alloc`: whether there is room for one more entry of `iface_name`, among those of
/// its namespace that nobody entered to stay (`exempt_from_gc`). At `gc_thresh3` entries, and
/// above `gc_thresh2` now and then, those go that did not answer, and those that have not
/// changed for some seconds and wait for nothing (`neigh_forced_gc`), into `gone`, for the
/// caller to tell of once the caches are unlocked. If none can go, the new one is refused.
#[must_use]
fn make_room(
    caches: &mut TcbChunks<IfaceArpCache>,
    iface_name: &str,
    now: u64,
    gone: &mut TcbChunks<Event>,
) -> bool {
    let net_ns_id = ARP.namespace_of(iface_name);
    let is_ours = |cache: &IfaceArpCache| ARP.namespace_of(&cache.name) == net_ns_id;
    let ours: Vec<usize> = caches
        .iter()
        .enumerate()
        .filter(|(_, cache)| is_ours(cache))
        .map(|(at, _)| at)
        .collect();
    let learned = |cache: &IfaceArpCache| {
        let entries = cache.entries.iter();
        entries.filter(|(_, e)| !e.is_permanent()).count()
    };
    let held: usize = ours.iter().map(|at| learned(&caches[*at])).sum();
    let (second, third) = (
        ARP.threshold(net_ns_id, Gc::Thresh2),
        ARP.threshold(net_ns_id, Gc::Thresh3),
    );
    let since = now.saturating_sub(ARP.flushed_ns(net_ns_id));
    if held < third && (held < second || since <= FLUSH_NS) {
        ARP.add_stat(net_ns_id, Stat::Allocs, 1);
        return true;
    }
    ARP.flushes(net_ns_id, now);
    // The new one counts already.
    let surplus = (held + 1).saturating_sub(second).max(1);
    for at in &ours {
        let IfaceArpCache { name, entries } = &mut caches[*at];
        entries.retain(|ip, e| {
            let idle = match e.state_at(now) {
                ArpState::Failed => true,
                ArpState::Stale => now.saturating_sub(e.updated_at) > FLUSH_NS,
                _ => false,
            };
            let goes = idle && gone.len() < surplus;
            if goes {
                gone.push(Event::of_ipv4(net_ns_id, name, *ip, e).gone());
            }
            !goes
        });
    }
    let has_room = !gone.is_empty() || held < third;
    let stat = if has_room {
        Stat::Allocs
    } else {
        Stat::TableFulls
    };
    ARP.add_stat(net_ns_id, stat, 1);
    has_room
}

fn get_or_create_cache<'g>(
    g: &'g mut TcbChunks<IfaceArpCache>,
    iface_name: &str,
) -> &'g mut TcbMap<[u8; 4], ArpEntry> {
    if let Some(pos) = g.iter().position(|c| c.name == iface_name) {
        return &mut g[pos].entries;
    }
    g.push(IfaceArpCache {
        name: TcbString::copy_from_str(iface_name),
        entries: TcbMap::new(),
    });
    let last = g.len() - 1;
    &mut g[last].entries
}

// ── Public API ─────────────────────────────────────────────────────────

/// Look up the next hop of an IPv4 packet in the named interface's ARP cache, or among
/// its IPv6 neighbours where it is a router with an IPv6 address (`ip_neigh_for_gw`).
///
/// A usable mapping is returned immediately. Its first use after expiry arms
/// DELAY_PROBE_TIME, after which the timer sends unicast probes to its MAC.
pub fn lookup(iface_name: &str, next_hop: impl Into<Gateway>) -> Option<[u8; 6]> {
    match next_hop.into() {
        Gateway::V4(ip) => lookup4(iface_name, ip.0),
        Gateway::V6(router) => {
            let net_ns_id = iface::net_ns_of(iface_name)?;
            crate::ipv6::ndp::neigh_lookup_in(net_ns_id, iface_name, &router)
        }
    }
}

fn lookup4(iface_name: &str, ip: [u8; 4]) -> Option<[u8; 6]> {
    // `IFF_NOARP` (`arp_constructor`: NUD_NOARP with the device address).
    if let Some(ha) = crate::wireguard::device::noarp_ha(iface_name)
        .or_else(|| crate::xfrm::dev::noarp_ha(iface_name))
        .or_else(|| crate::tun_pi::noarp_ha(iface_name))
    {
        return Some(ha);
    }
    let noarp = iface::flags::noarp_ha(iface_name);
    let now = now_ns();
    let mut g = CACHES.lock();
    let Some(entry) = get_or_create_cache(&mut g, iface_name).get_mut(&ip) else {
        return noarp;
    };
    if matches!(entry.state, ArpState::Incomplete | ArpState::Failed) {
        return noarp;
    }
    if noarp.is_some() {
        // A known neighbour keeps its address, and is not asked again.
        entry.last_used_ns = now;
        return Some(entry.mac);
    }
    let stale = entry.state == ArpState::Stale
        || (entry.state == ArpState::Reachable && now >= entry.expires_at);
    if stale {
        entry.state = ArpState::Delay;
        entry.updated_at = now;
        entry.retrans_at = now + time_ns(iface_name, Var::DelayFirstProbeTime);
    }
    entry.last_used_ns = now;
    let mac = entry.mac;
    drop(g);
    if stale {
        if let Some(dev) = iface::lookup(iface_name) {
            crate::tcp_stack::neigh_add_timer(dev.net_ns_id, iface_name, ip);
        }
    }
    Some(mac)
}

/// `neigh_confirm`: somebody who sends to the neighbour `next_hop` knows that it is there. One
/// that is reachable is so for another reachable time from now on, and one that waits to be
/// asked is not asked ([`poll_resolution`]). One with an IPv6 address is among those of IPv6
/// (`ipv4_confirm_neigh`).
pub fn confirm(iface_name: &str, next_hop: impl Into<Gateway>) {
    match next_hop.into() {
        Gateway::V4(ip) => confirm4(iface_name, ip.0),
        Gateway::V6(router) => {
            if let Some(net_ns_id) = iface::net_ns_of(iface_name) {
                crate::ipv6::ndp::neigh_confirm(net_ns_id, iface_name, &router);
            }
        }
    }
}

fn confirm4(iface_name: &str, ip: [u8; 4]) {
    let now = now_ns();
    let mut g = CACHES.lock();
    let cache = g.iter_mut().find(|cache| cache.name == iface_name);
    let Some(entry) = cache.and_then(|cache| cache.entries.get_mut(&ip)) else {
        return;
    };
    entry.confirmed_at = now as i64;
    if entry.state_at(now) == ArpState::Reachable && !entry.is_permanent() {
        // The timer looks again when the old time is over.
        entry.expires_at = now.saturating_add(reachable_ns(iface_name));
    }
}

/// `dst_confirm_neigh`: the way of what a socket sends to `to` as `sent` says, out of the
/// device `oif` if that is not 0, and only to a neighbour with `onlink`. If the socket
/// `confirms` that the way works, the neighbour on it is there. The error is that of the
/// route.
pub fn confirm_way(
    net_ns_id: u64,
    to: [u8; 4],
    (oif, onlink): (u32, bool),
    sent: &crate::route::SocketFlow,
    confirms: bool,
) -> Result<(), i32> {
    // RTCF_LOCAL, RTCF_MULTICAST and RTCF_BROADCAST.
    if to[0] == 127
        || crate::ip_local::is_multicast(to)
        || iface::is_local_addr_in(net_ns_id, to)
        || iface::is_broadcast_in(net_ns_id, to)
    {
        return Ok(());
    }
    let flow = crate::route::Flow4 {
        onlink,
        ..crate::route::Flow4::sent(net_ns_id, to, sent)
    };
    let way = iface::ethernet_route_for(flow, oif)?;
    if confirms {
        confirm(&way.dev.name, way.nexthop);
    }
    Ok(())
}

/// Insert or refresh an `(ip, mac)` mapping. On a new entry the state
/// is set to `Reachable` for the reachable time of the device.
/// On an existing entry the MAC is updated and the state is reset to
/// `Reachable` (this is what happens when an ARP reply arrives).
///
/// A new one for which there is no room is not entered ([`enter`]).
pub fn insert(iface_name: &str, ip: [u8; 4], mac: [u8; 6]) {
    let _ = enter(iface_name, ip, mac);
}

/// `neigh_add` with NUD_REACHABLE. Whether there was room for it. Whoever asks tells the
/// listeners.
#[must_use]
pub(crate) fn enter(iface_name: &str, ip: [u8; 4], mac: [u8; 6]) -> bool {
    let mode = MappingUpdate::CreateOrReplace;
    write_mapping(iface_name, ip, mac, ArpState::Reachable, mode).0
}

/// Address-replacement rules for arp_process / neigh_update.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum MappingUpdate {
    /// A request for a local address (neigh_event_ns) or administrator.
    CreateOrReplace,
    /// A gratuitous announcement can override an existing address at once.
    AnnounceExisting,
    /// Other input can replace an existing address only after LOCKTIME.
    RefreshExisting,
}

/// Under arp_accept=0 only a request for a local address creates a neighbour.
/// Other input can update an existing entry. Only a reply addressed to the
/// receiving device's MAC confirms reachability (Linux arp_process).
pub(super) fn update_mapping(
    iface_name: &str,
    ip: [u8; 4],
    mac: [u8; 6],
    state: ArpState,
    mode: MappingUpdate,
) -> bool {
    let (is_done, event) = write_mapping(iface_name, ip, mac, state, mode);
    if let Some(event) = event {
        neigh_event::tell(&event);
    }
    is_done
}

/// [`update_mapping`]. What listeners are to be told is returned: that the state or the
/// address is another one.
fn write_mapping(
    iface_name: &str,
    ip: [u8; 4],
    mac: [u8; 6],
    state: ArpState,
    mode: MappingUpdate,
) -> (bool, Option<Event>) {
    let now = now_ns();
    let net_ns_id = ARP.namespace_of(iface_name);
    ARP.add_stat(net_ns_id, Stat::Lookups, 1);
    let mut g = CACHES.lock();
    let known = get_or_create_cache(&mut g, iface_name).get(&ip).copied();
    let mut updated_at = now;
    let mut confirmed_at = never_confirmed(iface_name, now);
    let mut usable = false;
    let mut gone = TcbChunks::new();
    if let Some(entry) = known {
        ARP.add_stat(net_ns_id, Stat::Hits, 1);
        // `__neigh_update`: without NEIGH_UPDATE_F_ADMIN a permanent entry stays as it is.
        if entry.is_permanent() {
            return (false, None);
        }
        if entry.mac == mac {
            confirmed_at = entry.confirmed_at;
        }
        let valid = !matches!(entry.state, ArpState::Incomplete | ArpState::Failed);
        if valid
            && entry.mac != mac
            && mode == MappingUpdate::RefreshExisting
            && now.saturating_sub(entry.updated_at) <= time_ns(iface_name, Var::Locktime)
        {
            // "Update confirmed timestamp for neighbour entry after we received ARP packet
            // even if it doesn't change IP to MAC binding."
            let entry = get_or_create_cache(&mut g, iface_name).get_mut(&ip);
            if let Some(entry) = entry.filter(|_| state == ArpState::Reachable) {
                entry.confirmed_at = now as i64;
            }
            return (false, None);
        }
        // neigh_update preserves a valid entry's state and timer when an
        // unconfirmed observation repeats the same hardware address.
        if state == ArpState::Stale && entry.mac == mac && valid {
            return (false, None);
        }
        if entry.mac == mac && entry.state == state {
            updated_at = entry.updated_at;
        }
        usable = valid;
    } else if mode != MappingUpdate::CreateOrReplace
        || !make_room(&mut g, iface_name, now, &mut gone)
    {
        return (false, None);
    }
    if state == ArpState::Reachable {
        confirmed_at = now as i64;
    }
    let entry = ArpEntry {
        mac,
        state,
        updated_at,
        expires_at: now.saturating_add(reachable_ns(iface_name)),
        last_used_ns: known.map_or(now, |known| known.last_used_ns),
        confirmed_at,
        requests_outstanding: known.map_or(0, |known| known.requests_outstanding),
        retrans_at: 0,
        asked_for: [0; 4],
    };
    get_or_create_cache(&mut g, iface_name).insert(ip, entry);
    drop(g);
    neigh_event::tell_all(&gone);
    if state == ArpState::Reachable {
        timer::arm_at(entry.expires_at);
    }
    if !usable {
        crate::route::gateway_changed(iface_name, ip.into());
    }
    let is_new = known.is_none_or(|known| known.state != state || known.mac != mac);
    let event = is_new.then(|| Event::of_ipv4(net_ns_id, iface_name, ip, &entry).held());
    (true, event)
}

/// Mark an entry as Incomplete (ARP request sent, no reply yet).
/// Creates the entry if it doesn't exist. Used by the ARP resolver
/// before sending the request.
pub fn mark_incomplete(iface_name: &str, ip: [u8; 4]) {
    let now = now_ns();
    let mut gone = TcbChunks::new();
    start_probes(&mut CACHES.lock(), iface_name, ip, now, &mut gone);
    neigh_event::tell_all(&gone);
}

/// What [`begin_resolution`] found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The caller asks the first question ([`question`]); the timer repeats it.
    Started,
    /// Somebody is being asked already, or the address is known.
    UnderWay,
    /// Nobody is to be asked, neither programs nor the link, or there is no room for it.
    Refused,
}

/// Only the first sender after a miss or NUD_FAILED starts probing.
/// Concurrent senders share that solicitation and its retry budget.
pub(crate) fn begin_resolution(iface_name: &str, ip: [u8; 4]) -> Resolution {
    let now = now_ns();
    let mut caches = CACHES.lock();
    if get_or_create_cache(&mut caches, iface_name)
        .get(&ip)
        .is_some_and(|entry| entry.state != ArpState::Failed)
    {
        return Resolution::UnderWay;
    }
    let mut gone = TcbChunks::new();
    let starts = start_probes(&mut caches, iface_name, ip, now, &mut gone);
    drop(caches);
    neigh_event::tell_all(&gone);
    if starts {
        Resolution::Started
    } else {
        Resolution::Refused
    }
}

/// `__neigh_event_send`: returns whether somebody is asked. An existing entry starts a
/// FRESH resolution: a Stale/Reachable entry being re-probed keeps its MAC and becomes
/// Probe; anything else restarts as Incomplete. `gone` is as for [`make_room`].
fn start_probes(
    caches: &mut TcbChunks<IfaceArpCache>,
    iface_name: &str,
    ip: [u8; 4],
    now: u64,
    gone: &mut TcbChunks<Event>,
) -> bool {
    let known = get_or_create_cache(caches, iface_name).get(&ip).copied();
    if known.is_none() && !make_room(caches, iface_name, now, gone) {
        return false;
    }
    let is_valid =
        known.is_some_and(|entry| !matches!(entry.state, ArpState::Incomplete | ArpState::Failed));
    let mut entry = ArpEntry {
        mac: known.filter(|_| is_valid).map_or([0; 6], |entry| entry.mac),
        state: ArpState::Probe,
        updated_at: now,
        expires_at: known.map_or(0, |entry| entry.expires_at),
        last_used_ns: now,
        confirmed_at: known.map_or_else(
            || never_confirmed(iface_name, now),
            |entry| entry.confirmed_at,
        ),
        // The first question is the caller's.
        requests_outstanding: 1,
        retrans_at: now + retrans_ns(iface_name),
        asked_for: [0; 4],
    };
    let mut asks = true;
    if !is_valid {
        asks = setting(iface_name, Var::McastSolicit) != 0
            || setting(iface_name, Var::AppSolicit) != 0;
        entry.state = ArpState::Incomplete;
        entry.requests_outstanding = setting(iface_name, Var::UcastSolicit).saturating_add(1);
    }
    if !asks {
        entry.state = ArpState::Failed;
        entry.requests_outstanding = known.map_or(0, |entry| entry.requests_outstanding);
        entry.retrans_at = 0;
    }
    get_or_create_cache(caches, iface_name).insert(ip, entry);
    asks
}

/// Whom a question goes to (`arp_solicit`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Question {
    /// The neighbour, whose known address is to be confirmed.
    Known([u8; 6]),
    /// The programs that enter neighbours.
    Programs,
    Link,
}

/// Whom the question for `ip` that is due goes to.
pub(crate) fn question(iface_name: &str, ip: [u8; 4]) -> Question {
    let Some(entry) = get_entry(iface_name, ip) else {
        return Question::Link;
    };
    // It has been counted already.
    let asked = entry.requests_outstanding.saturating_sub(1);
    match asked.checked_sub(setting(iface_name, Var::UcastSolicit)) {
        None if entry.state == ArpState::Probe => Question::Known(entry.mac),
        Some(asked) if asked < setting(iface_name, Var::AppSolicit) => Question::Programs,
        _ => Question::Link,
    }
}

/// A packet from `source` waits for the first answer of `ip`.
pub(crate) fn note_source(iface_name: &str, ip: [u8; 4], source: [u8; 4]) {
    let mut caches = CACHES.lock();
    let entry = get_or_create_cache(&mut caches, iface_name).get_mut(&ip);
    if let Some(entry) = entry.filter(|entry| entry.state == ArpState::Incomplete) {
        entry.asked_for = source;
    }
}

/// `neigh_add` with NUD_PERMANENT, or with NUD_NOARP: `ip` is `mac` until somebody takes
/// the entry away.
pub(crate) fn insert_permanent(iface_name: &str, ip: [u8; 4], mac: [u8; 6]) {
    let now = now_ns();
    let mut g = CACHES.lock();
    let map = get_or_create_cache(&mut g, iface_name);
    let known = map.get(&ip).copied();
    if known.is_none() {
        ARP.add_stat(ARP.namespace_of(iface_name), Stat::Allocs, 1);
    }
    let same = known.filter(|known| known.is_permanent() && known.mac == mac);
    let entry = ArpEntry {
        mac,
        state: ArpState::Reachable,
        updated_at: same.map_or(now, |known| known.updated_at),
        expires_at: u64::MAX,
        last_used_ns: known.map_or(now, |known| known.last_used_ns),
        confirmed_at: now as i64,
        requests_outstanding: known.map_or(0, |known| known.requests_outstanding),
        retrans_at: 0,
        asked_for: [0; 4],
    };
    map.insert(ip, entry);
    drop(g);
    crate::route::gateway_changed(iface_name, ip.into());
}

/// `neigh_flush_dev`: the device forgets its neighbours and the packets that wait for
/// them, but for the permanent ones where `spare_permanent`.
#[inline(never)]
pub(crate) fn flush(iface_name: &str, spare_permanent: bool) {
    let net_ns_id = ARP.namespace_of(iface_name);
    let mut gone = TcbChunks::new();
    {
        let mut g = CACHES.lock();
        let Some(cache) = g.iter_mut().find(|cache| cache.name == iface_name) else {
            return;
        };
        cache.entries.retain(|ip, entry| {
            let stays = spare_permanent && entry.is_permanent();
            if !stays {
                gone.push(Event::of_ipv4(net_ns_id, iface_name, *ip, entry).gone());
            }
            stays
        });
    }
    if !gone.is_empty() {
        neigh_event::tell_all(&gone);
        remove_interface_pending(iface_name);
        crate::tcp_stack::neigh_del_timers_on(iface_name);
        crate::route::gateways_forgotten();
    }
}

/// What the resolver should do next for an in-flight resolution.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStep {
    /// The retransmit timer has not fired; keep waiting.
    Wait,
    /// Send another request for this address.
    Retransmit,
    /// The probe budget is exhausted; the entry is now `Failed`.
    GaveUp,
}

/// Advance an in-flight resolution's retransmit timer.
///
/// This is `neigh_timer_handler`'s NUD_INCOMPLETE/NUD_PROBE arm
/// (`net/core/neighbour.c:1160-1177`):
///
/// ```c
/// /* NUD_PROBE|NUD_INCOMPLETE */
/// next = now + max(NEIGH_VAR(neigh->parms, RETRANS_TIME), HZ/100);
/// ...
/// if ((neigh->nud_state & (NUD_INCOMPLETE | NUD_PROBE)) &&
///     atomic_read(&neigh->probes) >= neigh_max_probes(neigh)) {
///         WRITE_ONCE(neigh->nud_state, NUD_FAILED);
///         neigh_invalidate(neigh);
/// }
/// ```
///
/// The neighbour's resolution timer (`tcp_stack`, one `timer_list` per
/// resolving neighbour, armed for `retrans_at`) calls this. The budget
/// is checked BEFORE sending, so `max_probes` requests go out in total
/// rather than one more than that.
pub fn poll_resolution(iface_name: &str, ip: [u8; 4]) -> ResolutionStep {
    poll_resolution_with_failure(iface_name, ip, || {})
}

/// Detach the failed attempt's queues before another sender can observe
/// NUD_FAILED and start a new attempt. Run socket callbacks after unlocking.
pub(crate) fn poll_resolution_with_failure(
    iface_name: &str,
    ip: [u8; 4],
    detach_failed: impl FnOnce(),
) -> ResolutionStep {
    let now = now_ns();
    let mut g = CACHES.lock();
    let map = get_or_create_cache(&mut g, iface_name);
    let Some(entry) = map.get_mut(&ip) else {
        detach_failed();
        return ResolutionStep::Wait;
    };
    if entry.state == ArpState::Failed {
        detach_failed();
        return ResolutionStep::Wait;
    }
    if !matches!(
        entry.state,
        ArpState::Incomplete | ArpState::Delay | ArpState::Probe
    ) {
        return ResolutionStep::Wait;
    }
    if now < entry.retrans_at {
        return ResolutionStep::Wait;
    }
    let net_ns_id = ARP.namespace_of(iface_name);
    let is_suspected = entry.state == ArpState::Delay;
    if is_suspected && entry.unconfirmed_ns(now) <= time_ns(iface_name, Var::DelayFirstProbeTime) {
        // It is there, as whoever sends to it says.
        entry.state = ArpState::Reachable;
        entry.updated_at = now;
        entry.retrans_at = 0;
        let left = reachable_ns(iface_name).saturating_sub(entry.unconfirmed_ns(now));
        entry.expires_at = now.saturating_add(left);
        let (event, ends) = (
            Event::of_ipv4(net_ns_id, iface_name, ip, entry),
            entry.expires_at,
        );
        drop(g);
        neigh_event::tell(&event);
        timer::arm_at(ends);
        return ResolutionStep::Wait;
    }
    if is_suspected {
        entry.state = ArpState::Probe;
        entry.requests_outstanding = 0;
        entry.updated_at = now;
    }
    if entry.requests_outstanding >= max_probes(iface_name, entry.state) {
        entry.state = ArpState::Failed;
        entry.updated_at = now;
        // `neigh_invalidate` drops the hardware address: a Failed entry
        // must not keep a MAC that a later lookup could hand out.
        entry.mac = [0u8; 6];
        entry.retrans_at = 0;
        let event = Event::of_ipv4(net_ns_id, iface_name, ip, entry).held();
        detach_failed();
        drop(g);
        neigh_event::tell(&event);
        ARP.add_stat(net_ns_id, Stat::ResFailed, 1);
        crate::route::gateway_changed(iface_name, ip.into());
        return ResolutionStep::GaveUp;
    }
    let event = is_suspected.then(|| Event::of_ipv4(net_ns_id, iface_name, ip, entry));
    entry.requests_outstanding = entry.requests_outstanding.saturating_add(1);
    entry.retrans_at = now + retrans_ns(iface_name);
    drop(g);
    if let Some(event) = event {
        neigh_event::tell(&event);
    }
    ResolutionStep::Retransmit
}

/// `neigh_timer_handler` for the neighbours whose reachable time has ended at `now`: one that
/// has been used in the last `delay_first_probe_time` is to be asked soon, another is stale,
/// and listeners are told of that. Returns when the next one ends.
pub(crate) fn timer_pass(now: u64) -> Option<u64> {
    let (mut stale, mut delayed) = (Vec::new(), Vec::new());
    let mut next: Option<u64> = None;
    for cache in CACHES.lock().iter_mut() {
        let IfaceArpCache { name, entries } = cache;
        let mut wait_ns = None;
        for (ip, entry) in entries.iter_mut() {
            if entry.state != ArpState::Reachable || entry.is_permanent() {
                continue;
            }
            if now < entry.expires_at {
                next = Some(next.map_or(entry.expires_at, |at| at.min(entry.expires_at)));
                continue;
            }
            let wait_ns = *wait_ns.get_or_insert_with(|| time_ns(name, Var::DelayFirstProbeTime));
            entry.updated_at = now;
            if now <= entry.last_used_ns.saturating_add(wait_ns) {
                entry.state = ArpState::Delay;
                entry.retrans_at = now + wait_ns;
                delayed.push((String::from(name.as_str()), *ip));
            } else {
                entry.state = ArpState::Stale;
                let net_ns_id = ARP.namespace_of(name);
                stale.push(Event::of_ipv4(net_ns_id, name, *ip, entry).held());
            }
        }
    }
    for (name, ip) in delayed {
        crate::tcp_stack::neigh_add_timer(ARP.namespace_of(&name), &name, ip);
    }
    neigh_event::tell_all(&stale);
    next
}

/// The retransmit deadline (monotonic ns) of a resolution in flight —
/// `neigh->timer`'s expiry while NUD_INCOMPLETE / NUD_PROBE — or `None` when
/// `ip` is not resolving.
pub fn retrans_deadline(iface_name: &str, ip: [u8; 4]) -> Option<u64> {
    let g = CACHES.lock();
    let entry = g.iter().find(|c| c.name == iface_name)?.entries.get(&ip)?;
    (matches!(
        entry.state,
        ArpState::Incomplete | ArpState::Delay | ArpState::Probe
    ) && entry.retrans_at != 0)
        .then_some(entry.retrans_at)
}

// ── Garbage collection (`neigh_periodic_work`) ─────────────────────────

/// When `neigh_periodic_work` last drew the reachable times (`tbl->last_rand`), and how
/// often it does.
static LAST_DRAWN_NS: AtomicU64 = AtomicU64::new(0);
const DRAW_NS: u64 = 300 * 1_000_000_000;

/// `tbl->last_rand`.
pub(crate) fn drawn_ns() -> u64 {
    LAST_DRAWN_NS.load(Ordering::Relaxed)
}

/// One `neigh_periodic_work` pass at `now`: once the caches of a namespace hold
/// `gc_thresh1` entries or more, drop every FAILED entry and every entry outside a
/// timer state (not resolving, not reachable) unused for the `gc_stale_time` of its device.
/// Returns the entries dropped.
pub fn neigh_periodic_gc(now: u64) -> usize {
    if now.saturating_sub(drawn_ns()) > DRAW_NS {
        LAST_DRAWN_NS.store(now, Ordering::Relaxed);
        ARP.redraw_reachable_times();
    }
    ARP.count_periodic_run();
    let mut g = CACHES.lock();
    let mut held: BTreeMap<u64, usize> = BTreeMap::new();
    for cache in g.iter() {
        *held.entry(ARP.namespace_of(&cache.name)).or_insert(0) += cache.entries.len();
    }
    held.retain(|net_ns_id, n| *n >= ARP.threshold(*net_ns_id, Gc::Thresh1));
    let mut gone = TcbChunks::new();
    for cache in g.iter_mut() {
        let net_ns_id = ARP.namespace_of(&cache.name);
        if !held.contains_key(&net_ns_id) {
            continue;
        }
        let stale_ns = time_ns(&cache.name, Var::GcStaleTime);
        let IfaceArpCache { name, entries } = cache;
        // NUD_IN_TIMER: resolving or reachable entries are not collected.
        entries.retain(|ip, e| {
            let stays = match e.state_at(now) {
                ArpState::Failed => false,
                ArpState::Stale => e.idle_ns(now) < stale_ns,
                _ => true,
            };
            if !stays {
                gone.push(Event::of_ipv4(net_ns_id, name, *ip, e).gone());
            }
            stays
        });
    }
    drop(g);
    let dropped = gone.len();
    neigh_event::tell_soon(gone);
    // Those that `make_room` took since the last pass count too.
    crate::route::gateways_forgotten();
    dropped
}

/// The entries of namespace `net_ns_id`.
pub(crate) fn entries_in(net_ns_id: u64) -> usize {
    let g = CACHES.lock();
    let ours = g.iter().filter(|c| ARP.namespace_of(&c.name) == net_ns_id);
    ours.map(|cache| cache.entries.len()).sum()
}

/// `tbl->gc_work`: deferrable delayed work (its timer never wakes an idle
/// CPU) on `system_power_efficient_wq`, re-queued each pass, as Linux's
/// `neigh_periodic_work`.
// Built-in domain scoping (#4011 S4, census in
// `docs/BUILTIN_DOMAIN_SCOPING.md`): neighbour GC runs in DRIVER_0
// ("net") with the rest of the net family. Audit: the pass only
// retains/drops entries in the FRAME-heap caches and re-arms itself;
// no driver, module or BPF callback, no foreign tagged heap or
// private slot, and it does not sleep.
static NEIGH_GC_WORK: narf_scheduler::workqueue::DelayedWork =
    narf_scheduler::workqueue::DelayedWork::new_in_domain(
        narf_scheduler::workqueue::WorkFn::Sync(neigh_gc_fn),
        true,
        narf_lib::id::DomainId::DRIVER_0,
    );

fn neigh_gc_fn(_: narf_scheduler::workqueue::WorkRef) {
    let _stack = crate::crossing::into_stack();
    let _ = neigh_periodic_gc(now_ns());
    arm_gc();
}

fn arm_gc() {
    // `max(HZ, BASE_REACHABLE_TIME / 2)`, of the namespace that has the least.
    let half_ms = ARP.least_default(Var::BaseReachableTime).max(2000) / 2;
    let delay = narf_time::timer::ns_to_jiffies(half_ms as u64 * 1_000_000);
    // SAFETY: the delayed work is a static.
    unsafe {
        narf_scheduler::workqueue::queue_delayed_work(
            narf_scheduler::workqueue::system_power_efficient_wq(),
            &NEIGH_GC_WORK,
            delay,
        )
    };
}

/// Start the periodic neighbour GC (boot, once).
pub fn start_periodic_gc() {
    arm_gc();
}

/// Whether resolution for `ip` has already been given up on.
///
/// A new send may transition the entry back to Incomplete.
pub fn resolution_failed(iface_name: &str, ip: [u8; 4]) -> bool {
    let g = CACHES.lock();
    g.iter()
        .find(|c| c.name == iface_name)
        .and_then(|c| c.entries.get(&ip))
        .map(|e| e.state == ArpState::Failed)
        .unwrap_or(false)
}

/// Return the state of an entry, or `None` if not in the cache.
pub fn entry_state(iface_name: &str, ip: [u8; 4]) -> Option<ArpState> {
    let now = now_ns();
    let entry = get_entry(iface_name, ip)?;
    Some(entry.state_at(now))
}

/// Remove `ip` from `iface_name`'s table (`neigh_delete` → `neigh_remove_one`).
/// Returns whether an entry was there.
pub fn remove(iface_name: &str, ip: [u8; 4]) -> bool {
    let mut g = CACHES.lock();
    let removed = g
        .iter_mut()
        .find(|c| c.name == iface_name)
        .is_some_and(|c| c.entries.remove(&ip).is_some());
    drop(g);
    if removed {
        crate::route::gateway_changed(iface_name, ip.into());
    }
    removed
}

/// Directly read an entry (for tests that inspect state without side-effects).
pub fn get_entry(iface_name: &str, ip: [u8; 4]) -> Option<ArpEntry> {
    let g = CACHES.lock();
    g.iter()
        .find(|c| c.name == iface_name)
        .and_then(|c| c.entries.get(&ip).copied())
}

/// Count of entries in the named interface's cache.
pub fn entry_count(iface_name: &str) -> usize {
    let g = CACHES.lock();
    g.iter()
        .find(|c| c.name == iface_name)
        .map(|c| c.entries.len())
        .unwrap_or(0)
}

/// Send a gratuitous ARP for `addr` on `iface_name`. A GARP is an ARP
/// reply with sender == target == the host's own address. Neighbours
/// that receive it update their caches to the new MAC.
///
/// Called when a NIC comes up (RFC 5227 §2.4(e)).
/// Ref: Linux `arp_send_dst()` in `net/ipv4/arp.c`.
pub fn send_gratuitous_arp(iface_name: &str, addr: [u8; 4]) {
    let snap = match iface::lookup(iface_name) {
        // "No arp on this interface."
        Some(s) if !iface::flags::is_noarp(iface_name) => s,
        _ => return,
    };
    // A GARP is an ARP request with TPA == SPA (sender answers for itself).
    let _ = crate::tcp_stack::arp_xmit(&snap, |frame| {
        pkt::build_arp_request(frame, snap.mac, addr, addr)
    });
}

/// Record the mapping on the interface that received the reply.
pub fn arp_insert_from_rx(iface_name: &str, ip: [u8; 4], mac: [u8; 6]) {
    insert(iface_name, ip, mac);
}

/// Test helper: make the retransmit timer fire immediately, so a test can
/// walk the probe budget without waiting `retrans_time_ms` per step.
#[doc(hidden)]
pub fn __force_retrans_due(iface_name: &str, ip: [u8; 4]) {
    let mut g = CACHES.lock();
    if let Some(cache) = g.iter_mut().find(|c| c.name == iface_name) {
        if let Some(entry) = cache.entries.get_mut(&ip) {
            entry.retrans_at = 0;
        }
    }
}

// ── Transmits waiting on resolution (`neigh->arp_queue`) ────────────────

/// A transmit waiting for its next hop's MAC — Linux queues the skb on the
/// neighbour (`__neigh_event_send`). Called once: with the MAC when an ARP
/// reply resolves the neighbour, or with `None` when resolution gives up
/// (`neigh_invalidate` → `arp_error_report`). A continuation dropped from a
/// full queue is never called, as Linux frees the oldest skb.
pub type NeighCont = Box<dyn FnOnce(Option<[u8; 6]>) + Send>;

/// A neighbour with transmits queued: network namespace, interface, address.
pub(crate) type NeighKey<A> = (u64, String, A);

/// One neighbour's queue (`neigh->arp_queue`), oldest frame first.
pub(crate) struct NeighQueue<T> {
    /// Each frame's charge and its transmit.
    frames: TcbDeque<(usize, T)>,
    /// Sum of the charges (`neigh->arp_queue_len_bytes`).
    bytes: usize,
}

impl<T> NeighQueue<T> {
    /// The queued transmits, oldest first.
    pub(crate) fn into_frames(self) -> impl Iterator<Item = T> {
        let mut frames = self.frames;
        core::iter::from_fn(move || frames.pop_front().map(|(_, frame)| frame))
    }
}

/// Every neighbour's queue: `arp_tbl`'s here, `nd_tbl`'s in [`crate::ipv6_stack`].
pub(crate) struct PendingTable<A, T> {
    queues: TcbMap<NeighKey<A>, NeighQueue<T>>,
}

impl<A: Copy + Ord, T> PendingTable<A, T> {
    pub(crate) const fn new() -> Self {
        PendingTable {
            queues: TcbMap::new(),
        }
    }

    /// Queue `frame`, of `len` bytes, on the neighbour `key`. Past `most.0`
    /// bytes the neighbour's oldest frames make room, and are returned for the
    /// caller to free outside the table's lock. Where `most.1` neighbours of the
    /// namespace have a queue there is none for another: it gets its frame back
    /// (`neigh_alloc` refuses the neighbour).
    pub(crate) fn push_within(
        &mut self,
        most: (usize, usize),
        key: NeighKey<A>,
        len: usize,
        frame: T,
    ) -> Result<TcbDeque<(usize, T)>, T> {
        let charge = len.saturating_add(SKB_TRUESIZE_OVERHEAD);
        let mut dropped = TcbDeque::new();
        if !self.queues.contains_key(&key) {
            let ours = self.queues.keys().filter(|other| other.0 == key.0);
            if ours.count() >= most.1 {
                return Err(frame);
            }
            self.queues.insert(
                key.clone(),
                NeighQueue {
                    frames: TcbDeque::new(),
                    bytes: 0,
                },
            );
        }
        if let Some(queue) = self.queues.get_mut(&key) {
            while queue.bytes.saturating_add(charge) > most.0 {
                let Some(old) = queue.frames.pop_front() else {
                    break;
                };
                queue.bytes -= old.0;
                dropped.push_back(old);
            }
            queue.bytes = queue.bytes.saturating_add(charge);
            queue.frames.push_back((charge, frame));
        }
        Ok(dropped)
    }

    pub(crate) fn remove(&mut self, key: &NeighKey<A>) -> Option<NeighQueue<T>> {
        self.queues.remove(key)
    }

    /// Detach the queues of every neighbour `gone` picks.
    pub(crate) fn remove_where(
        &mut self,
        gone: impl Fn(&NeighKey<A>) -> bool,
    ) -> TcbChunks<NeighQueue<T>> {
        let keys: TcbChunks<NeighKey<A>> =
            self.queues.keys().filter(|k| gone(k)).cloned().collect();
        keys.iter().filter_map(|k| self.remove(k)).collect()
    }

    /// Every queued frame with its neighbour.
    pub(crate) fn frames(&self) -> impl Iterator<Item = (&NeighKey<A>, &T)> {
        self.queues
            .iter()
            .flat_map(|(key, queue)| queue.frames.iter().map(move |(_, frame)| (key, frame)))
    }
}

/// `unres_qlen_bytes` at the start (`SK_WMEM_DEFAULT`): the bytes one neighbour may hold queued,
/// each frame charged with [`SKB_TRUESIZE_OVERHEAD`] on top of its length as
/// Linux charges `skb->truesize`.
pub const UNRES_QLEN_BYTES: usize = 212_992;

/// `gc_thresh3` at the start: how many neighbours of a namespace may hold a queue at once.
pub const GC_THRESH3: usize = MAX_ENTRIES;

// Lock order: `CACHES`, then `PENDING`. Queued transmits are never run or
// freed under either: what a continuation captured may take other locks.
static PENDING: IrqSafeSpinLock<PendingTable<[u8; 4], NeighCont>> =
    IrqSafeSpinLock::new(PendingTable::new());

/// Queue `cont` (a frame of `len` bytes) on the neighbour `(iface, ip)`. Past
/// `unres_qlen_bytes` the neighbour's oldest transmits are dropped first. Where `gc_thresh3`
/// neighbours of the namespace have a queue, `cont` is dropped if this is not one of them.
pub fn queue_pending(net_ns_id: u64, iface_name: &str, ip: [u8; 4], len: usize, cont: NeighCont) {
    let key = (net_ns_id, String::from(iface_name), ip);
    let most = (
        setting(iface_name, Var::UnresQlenBytes) as usize,
        ARP.threshold(net_ns_id, Gc::Thresh3),
    );
    // What leaves is freed once the lock is.
    let queued = PENDING.lock().push_within(most, key, len, cont);
    let discarded = queued.as_ref().map_or(0, TcbDeque::len);
    if discarded != 0 {
        ARP.add_stat(net_ns_id, Stat::UnresDiscards, discarded);
    }
}

/// Take every transmit queued on `(iface, ip)`, oldest first.
pub fn take_pending(net_ns_id: u64, iface_name: &str, ip: [u8; 4]) -> Vec<NeighCont> {
    let key = (net_ns_id, String::from(iface_name), ip);
    let queue = PENDING.lock().remove(&key);
    queue.map(|q| q.into_frames().collect()).unwrap_or_default()
}

/// The neighbours with transmits queued, once each.
pub fn pending_neighbours() -> Vec<(u64, String, [u8; 4])> {
    narf_lib::sync::snapshot_pre_reserved(
        || PENDING.lock(),
        |pending| pending.queues.len(),
        |pending, listed| listed.extend(pending.queues.keys().cloned()),
    )
}

/// Drop every transmit queued on `iface_name` (the interface is going away).
pub fn remove_interface_pending(iface_name: &str) {
    let gone = PENDING
        .lock()
        .remove_where(|(_, name, _)| name == iface_name);
    drop(gone);
}

/// Drop every transmit queued in `net_ns_id` (the namespace is going away).
pub(crate) fn remove_namespace_pending(net_ns_id: u64) {
    let gone = PENDING.lock().remove_where(|(ns, _, _)| *ns == net_ns_id);
    drop(gone);
}

/// Forget the retiring device's mappings as well as frames waiting for them.
/// Out of line: the callers are on deep device teardown paths.
#[inline(never)]
pub(crate) fn remove_interface(iface_name: &str) {
    CACHES.lock().retain(|cache| cache.name != iface_name);
    remove_interface_pending(iface_name);
}

/// Test helper: transmits queued on `(iface, ip)`.
#[doc(hidden)]
pub fn __pending_count(iface_name: &str, ip: [u8; 4]) -> usize {
    PENDING
        .lock()
        .frames()
        .filter(|((_, name, addr), _)| name == iface_name && *addr == ip)
        .count()
}

/// Test helper: transmits queued on any neighbour of `net_ns_id`.
#[doc(hidden)]
pub fn __pending_count_in(net_ns_id: u64) -> usize {
    PENDING
        .lock()
        .frames()
        .filter(|((ns, _, _), _)| *ns == net_ns_id)
        .count()
}

/// Test helper: flush all ARP caches.
#[doc(hidden)]
pub fn __reset_for_test() {
    CACHES.lock().clear();
    let gone = PENDING.lock().remove_where(|_| true);
    drop(gone);
}

/// Snapshot of one ARP cache entry. Used by `/proc/net/arp` to
/// produce the per-row text. Mirrors what Linux's `arp_seq_show`
/// extracts.
#[derive(Clone, Debug)]
pub struct ArpSnapshot {
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub iface: String,
    /// Linux flag bits from `arp_seq_show`. 0=Incomplete, 2=Complete,
    /// 4=Permanent, 6=Pub.
    pub flags: u8,
    /// The entry's neighbour state, for rtnetlink's `ndm_state`.
    pub state: ArpState,
}

/// Snapshot every entry across all per-iface caches.
pub fn snapshot() -> Vec<ArpSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> Vec<ArpSnapshot> {
    let interface_names: Vec<String> = crate::iface::snapshot_all_in(net_ns_id)
        .into_iter()
        .map(|interface| interface.name)
        .collect();
    let g = CACHES.lock();
    // In pieces: every device has up to `MAX_ENTRIES`.
    let mut out = TcbChunks::new();
    let now = now_ns();
    for cache in g.iter().filter(|cache| {
        interface_names
            .iter()
            .any(|name| name.as_str() == cache.name.as_str())
    }) {
        for (ip, e) in cache.entries.iter() {
            // `ATF_COM` (0x02) means the hardware address is known.
            // `arp_seq_show` derives it from the entry being complete, so
            // Failed reports 0 alongside Incomplete: giving up on a
            // resolution does not produce a usable MAC.
            let flags = match e.state {
                _ if e.is_permanent() => 0x06,
                ArpState::Reachable | ArpState::Stale | ArpState::Delay | ArpState::Probe => 0x02,
                ArpState::Incomplete | ArpState::Failed => 0x00,
            };
            out.push(ArpSnapshot {
                ip: *ip,
                mac: e.mac,
                iface: String::from(cache.name.as_str()),
                flags,
                state: e.state_at(now),
            });
        }
    }
    drop(g);
    let mut out: Vec<_> = out.into_iter().collect();
    let neighbours = out.len();
    // `arp_format_pneigh_entry`: ATF_PUBL and ATF_PERM.
    loop {
        let proxies = crate::arp_pneigh::list_from(net_ns_id, out.len() - neighbours);
        if proxies.is_empty() {
            return out;
        }
        out.extend(proxies.into_iter().map(|proxy| ArpSnapshot {
            ip: proxy.ip,
            mac: [0; 6],
            iface: String::from(proxy.iface.as_deref().unwrap_or("*")),
            flags: 0x0c,
            state: ArpState::Failed,
        }));
    }
}

/// A neighbour for a listing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Listed {
    pub(crate) ip: [u8; 4],
    /// Its state now.
    pub(crate) state: ArpState,
    pub(crate) mac: [u8; 6],
    pub(crate) lasts: bool,
    pub(crate) usage: Usage,
}

/// The next few neighbours for a dump in namespace `net_ns_id` (`neigh_dump_table`):
/// of the interface `device`, which had the number `index`, those behind `last`;
/// when there are none, the first ones of the next interface that has any. They
/// come with the interface and its number, which may be of another namespace.
pub(crate) fn entries_from(
    net_ns_id: u64,
    index: usize,
    device: Option<&str>,
    last: Option<[u8; 4]>,
) -> Option<(usize, String, Vec<Listed>)> {
    const TAKEN: usize = 32;
    let now = now_ns();
    let g = CACHES.lock();
    let is_it = |cache: &IfaceArpCache| device == Some(&*cache.name);
    let at = if g.get(index).is_some_and(is_it) {
        Some(index)
    } else {
        g.iter().position(is_it)
    };
    let mut last = last.filter(|_| at.is_some());
    for (at, cache) in g.iter().enumerate().skip(at.unwrap_or(index)) {
        let from = last.take().map_or(Bound::Unbounded, Bound::Excluded);
        // All namespaces have a `lo`, and only that of the initial one is here.
        if net_ns_id != 0 && cache.name == "lo" {
            continue;
        }
        let entries = cache.entries.range((from, Bound::Unbounded)).take(TAKEN);
        let listed: Vec<Listed> = entries
            .map(|(ip, e)| Listed {
                ip: *ip,
                state: e.state_at(now),
                mac: e.mac,
                lasts: e.is_permanent(),
                usage: e.usage(now),
            })
            .collect();
        if !listed.is_empty() {
            return Some((at, String::from(cache.name.as_str()), listed));
        }
    }
    None
}

// ── Fake-time test hook ────────────────────────────────────────────────

/// Insert an entry and set its `expires_at` to the given value. Test-only.
#[doc(hidden)]
pub fn __insert_with_expiry(iface_name: &str, ip: [u8; 4], mac: [u8; 6], expires_at: u64) {
    let now = now_ns();
    let mut g = CACHES.lock();
    let _ = make_room(&mut g, iface_name, now, &mut TcbChunks::new());
    get_or_create_cache(&mut g, iface_name).insert(
        ip,
        ArpEntry {
            mac,
            state: ArpState::Reachable,
            updated_at: now,
            expires_at,
            last_used_ns: now,
            confirmed_at: never_confirmed(iface_name, now),
            requests_outstanding: 0,
            retrans_at: 0,
            asked_for: [0; 4],
        },
    );
}

// ── Tests ──────────────────────────────────────────────────────────────

/// An unanswered resolution retransmits on a budget and then FAILS.
///
/// `neigh_timer_handler` (`net/core/neighbour.c:1165`) gives up once
/// `probes >= neigh_max_probes()`, which for a fresh ARP resolution is
/// UCAST(3) + APP(0) + MCAST(3) = 6. `__neigh_event_send` starts to count at
/// UCAST(3), so that the link is asked three times. Before this, `requests_outstanding`
/// was only ever reset to zero — never incremented, never read — so an
/// entry that got no reply sat Incomplete forever and the `→ Failed`
/// transition this module's own diagram documents did not exist.
fn smoke_arp_incomplete_exhausts_probe_budget() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const IFACE: &str = "arptest0";
    const IP: [u8; 4] = [10, 9, 9, 1];
    __reset_for_test();

    mark_incomplete(IFACE, IP);
    match entry_state(IFACE, IP) {
        Some(ArpState::Incomplete) => {}
        _ => return TestResult::Fail("mark_incomplete did not create an Incomplete entry"),
    }
    // Before the timer fires there is nothing to do.
    if poll_resolution(IFACE, IP) != ResolutionStep::Wait {
        return TestResult::Fail("a resolution must not retransmit before RETRANS_TIME");
    }

    // The first probe was the request that created the entry, so two more
    // retransmits are allowed before `mcast_solicit` is spent.
    for _ in 0..2 {
        __force_retrans_due(IFACE, IP);
        if poll_resolution(IFACE, IP) != ResolutionStep::Retransmit {
            return TestResult::Fail("resolution gave up before the probe budget was spent");
        }
    }
    __force_retrans_due(IFACE, IP);
    if poll_resolution(IFACE, IP) != ResolutionStep::GaveUp {
        return TestResult::Fail("resolution did not fail once the probe budget was spent");
    }
    if entry_state(IFACE, IP) != Some(ArpState::Failed) {
        return TestResult::Fail("an exhausted resolution must leave the entry Failed");
    }
    // A Failed entry is a negative cache: no MAC, and it says so.
    if lookup(IFACE, IP).is_some() {
        return TestResult::Fail("a Failed entry must not hand out a MAC");
    }
    if !resolution_failed(IFACE, IP) {
        return TestResult::Fail("resolution_failed must report the give-up");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/arp", smoke_arp_incomplete_exhausts_probe_budget);

/// Re-probing a known entry has a budget of its own.
///
/// `neigh_max_probes` uses MCAST_REPROBES for NUD_PROBE and MCAST_PROBES
/// otherwise, and `arp_tbl` leaves MCAST_REPROBES unset (0) while setting
/// MCAST_PROBES to 3. So an address that already answered once is asked
/// `ucast_solicit` times where it is known, and nobody else is.
fn smoke_arp_probe_budget_smaller_than_incomplete() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const IFACE: &str = "arptest1";
    const IP: [u8; 4] = [10, 9, 9, 2];
    __reset_for_test();

    // A known entry re-probed becomes Probe, keeping its MAC.
    insert(IFACE, IP, [1, 2, 3, 4, 5, 6]);
    mark_incomplete(IFACE, IP);
    if entry_state(IFACE, IP) != Some(ArpState::Probe) {
        return TestResult::Fail("re-probing a known entry must enter Probe, not Incomplete");
    }
    // Budget 3: two more retransmits after the initial request.
    for _ in 0..2 {
        __force_retrans_due(IFACE, IP);
        if poll_resolution(IFACE, IP) != ResolutionStep::Retransmit {
            return TestResult::Fail("Probe gave up before its 3-probe budget was spent");
        }
    }
    __force_retrans_due(IFACE, IP);
    if poll_resolution(IFACE, IP) != ResolutionStep::GaveUp {
        return TestResult::Fail("Probe must give up after 3 probes, not 6");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/arp", smoke_arp_probe_budget_smaller_than_incomplete);

/// A reply revives a Failed entry.
///
/// `neigh_update` clears the probe state on confirmation, so a host that
/// was merely switched off is not condemned permanently — the negative
/// cache has to be undone by the first reply that arrives, or the entry
/// would outlive the outage.
fn smoke_arp_failed_entry_revives_on_reply() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const IFACE: &str = "arptest2";
    const DEAD: [u8; 4] = [10, 9, 9, 3];
    __reset_for_test();

    // Drive one address to Failed.
    mark_incomplete(IFACE, DEAD);
    for _ in 0..6 {
        __force_retrans_due(IFACE, DEAD);
        poll_resolution(IFACE, DEAD);
    }
    if entry_state(IFACE, DEAD) != Some(ArpState::Failed) {
        return TestResult::Fail("setup: entry should be Failed");
    }
    // A reply arriving later revives it — a host that was switched off is
    // not condemned permanently.
    insert(IFACE, DEAD, [9, 9, 9, 9, 9, 9]);
    if entry_state(IFACE, DEAD) != Some(ArpState::Reachable) {
        return TestResult::Fail("an ARP reply must revive a Failed entry");
    }
    if lookup(IFACE, DEAD) != Some([9, 9, 9, 9, 9, 9]) {
        return TestResult::Fail("a revived entry must resolve again");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/arp", smoke_arp_failed_entry_revives_on_reply);

/// `neigh_periodic_work`: below `gc_thresh1` the table is left alone; at or
/// above it, FAILED entries and entries unused for `gc_stale_time` go, while
/// a resolving entry stays.
fn smoke_arp_periodic_gc_drops_stale_and_failed() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const IFACE: &str = "arp-gc";
    __reset_for_test();
    let now = now_ns();
    for i in 0..(128u8 - 10) {
        insert(IFACE, [10, 9, 1, i], [2, 0, 0, 0, 1, i]);
    }
    if neigh_periodic_gc(now + 120_000_000_000) != 0 {
        __reset_for_test();
        return TestResult::Fail("GC ran below gc_thresh1");
    }
    for i in 0..10u8 {
        insert(IFACE, [10, 9, 2, i], [2, 0, 0, 0, 2, i]);
    }
    mark_incomplete(IFACE, [10, 9, 3, 1]);
    // Fresh entries: nothing is old, nothing failed.
    if neigh_periodic_gc(now) != 0 {
        __reset_for_test();
        return TestResult::Fail("GC dropped fresh entries");
    }
    let total = entry_count(IFACE);
    let dropped = neigh_periodic_gc(now + 120_000_000_000);
    let left = entry_state(IFACE, [10, 9, 3, 1]);
    __reset_for_test();
    if dropped != total - 1 {
        return TestResult::Fail("GC did not drop every unused entry past gc_stale_time");
    }
    if left != Some(ArpState::Incomplete) {
        return TestResult::Fail("GC dropped a resolving entry");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/arp", smoke_arp_periodic_gc_drops_stale_and_failed);
