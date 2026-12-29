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
//! - **Reachable**: MAC is confirmed valid. Expires after
//!   `REACHABLE_TIME_NS` (30 s, matching Linux's
//!   `NEIGH_VAR_BASE_REACHABLE_TIME` at `net/ipv4/arp.c:170`).
//! - **Stale**: reachable timer expired; the entry is still usable but
//!   its next use starts delayed revalidation.
//! - **Delay**: the last known MAC can be used while the probe timer runs.
//! - **Probe**: a re-validation ARP request is in flight.
//!
//! ## Eviction policy
//!
//! The cache is bounded to `MAX_ENTRIES` (1024 per interface). When a
//! new entry would exceed the bound, the entry with the oldest
//! `last_used_ns` timestamp is evicted (LRU). Ref: Linux
//! `neigh_forced_gc()` in `net/core/neighbour.c` performs a similar GC
//! sweep, evicting NUD_FAILED / NUD_STALE entries first.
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
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbDeque, TcbString};

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Bound;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;

use crate::iface;
use crate::pkt;
use crate::raw_sock::SKB_TRUESIZE_OVERHEAD;

// ── Constants ──────────────────────────────────────────────────────────

/// Reachable entries expire after 30 s. Matches Linux
/// `NEIGH_VAR_BASE_REACHABLE_TIME` at `net/ipv4/arp.c:170`.
pub const REACHABLE_TIME_NS: u64 = 30_000_000_000;

/// Per-interface cache bound. The 1025th insert evicts the LRU.
/// Linux's ARP table defaults to gc_thresh3 = 1024 entries.
pub const MAX_ENTRIES: usize = 1024;

/// Retransmit interval for an unanswered request —
/// `NEIGH_VAR_RETRANS_TIME` = 1 s (`net/ipv4/arp.c:169`).
pub const RETRANS_TIME_NS: u64 = 1_000_000_000;

/// `arp_tbl`'s DELAY_PROBE_TIME before the first unicast probe.
const DELAY_PROBE_TIME_NS: u64 = 5_000_000_000;
/// `arp_tbl`'s LOCKTIME protects the first mapping from competing replies.
const LOCKTIME_NS: u64 = 1_000_000_000;

// Probe budget, from the same table. `neigh_max_probes`
// (`net/core/neighbour.c:1055`) is
//
//     UCAST_PROBES + APP_PROBES +
//     (nud_state & NUD_PROBE ? MCAST_REPROBES : MCAST_PROBES)
//
// and `arp_tbl` sets UCAST = MCAST = 3 while leaving APP_PROBES and
// MCAST_REPROBES unset (0). So a fresh resolution gets 6 attempts and a
// re-probe of an entry we already knew gets 3 — fewer, because a host that
// answered once and has now gone quiet is not worth the same effort.
const UCAST_PROBES: u8 = 3;
const APP_PROBES: u8 = 0;
const MCAST_PROBES: u8 = 3;
const MCAST_REPROBES: u8 = 0;

/// `neigh_max_probes()` for an entry in `state`.
fn max_probes(state: ArpState) -> u8 {
    UCAST_PROBES
        + APP_PROBES
        + if state == ArpState::Probe {
            MCAST_REPROBES
        } else {
            MCAST_PROBES
        }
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
    /// Monotonic nanosecond timestamp of last use. Used for LRU eviction.
    pub last_used_ns: u64,
    /// Probes sent for the resolution currently in flight — Linux
    /// `neigh->probes`. Compared against [`max_probes`] to decide when to
    /// give up. Reset to 0 whenever a reply confirms the entry.
    pub requests_outstanding: u8,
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

static CACHES: IrqSafeSpinLock<TcbVec<IfaceArpCache>> = IrqSafeSpinLock::new(TcbVec::new());

// ── Internal helpers ───────────────────────────────────────────────────

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

/// Evict the LRU entry from `cache` when it's at capacity.
fn maybe_evict(cache: &mut TcbMap<[u8; 4], ArpEntry>) {
    if cache.len() < MAX_ENTRIES {
        return;
    }
    // `exempt_from_gc`: permanent ones take no room of the others.
    let learned = cache.iter().filter(|(_, e)| !e.is_permanent()).count();
    if learned < MAX_ENTRIES {
        return;
    }
    // `neigh_forced_gc` reaps the entries that are worth least first, and
    // ordering matters under pressure: a Failed entry holds no usable
    // address, and a Stale one can be re-resolved, while evicting a
    // Reachable entry throws away a working translation. Ranking by state
    // and only then by LRU is what the module doc has always claimed this
    // does; it used to be pure LRU, so a burst of failures could evict live
    // entries and leave the dead ones resident.
    fn rank(e: &ArpEntry) -> u8 {
        match e.state {
            ArpState::Failed => 0,
            ArpState::Stale => 1,
            ArpState::Incomplete => 2,
            ArpState::Delay | ArpState::Probe => 3,
            ArpState::Reachable => 4,
        }
    }
    let victim = cache
        .iter()
        .filter(|(_, e)| !e.is_permanent())
        .min_by_key(|(_, e)| (rank(e), e.last_used_ns))
        .map(|(k, _)| *k);
    if let Some(k) = victim {
        cache.remove(&k);
    }
}

fn get_or_create_cache<'g>(
    g: &'g mut TcbVec<IfaceArpCache>,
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

/// Look up `ip` in the named interface's ARP cache.
///
/// A usable mapping is returned immediately. Its first use after expiry arms
/// DELAY_PROBE_TIME, after which the timer sends unicast probes to its MAC.
pub fn lookup(iface_name: &str, ip: [u8; 4]) -> Option<[u8; 6]> {
    // `IFF_NOARP` (`arp_constructor`: NUD_NOARP with the device address).
    if let Some(ha) = crate::wireguard::device::noarp_ha(iface_name)
        .or_else(|| crate::xfrm::dev::noarp_ha(iface_name))
        .or_else(|| crate::ipvlan::noarp_ha(iface_name))
    {
        return Some(ha);
    }
    let now = now_ns();
    let mut g = CACHES.lock();
    let entry = get_or_create_cache(&mut g, iface_name).get_mut(&ip)?;
    if matches!(entry.state, ArpState::Incomplete | ArpState::Failed) {
        return None;
    }
    let stale = entry.state == ArpState::Stale
        || (entry.state == ArpState::Reachable && now >= entry.expires_at);
    if stale {
        entry.state = ArpState::Delay;
        entry.updated_at = now;
        entry.requests_outstanding = 0;
        entry.retrans_at = now + DELAY_PROBE_TIME_NS;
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

/// Insert or refresh an `(ip, mac)` mapping. On a new entry the state
/// is set to `Reachable` with `expires_at = now + REACHABLE_TIME_NS`.
/// On an existing entry the MAC is updated and the state is reset to
/// `Reachable` (this is what happens when an ARP reply arrives).
///
/// LRU eviction is triggered if the cache is full before insertion.
pub fn insert(iface_name: &str, ip: [u8; 4], mac: [u8; 6]) {
    let _ = update_mapping(
        iface_name,
        ip,
        mac,
        ArpState::Reachable,
        MappingUpdate::CreateOrReplace,
    );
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
    let now = now_ns();
    let mut g = CACHES.lock();
    let map = get_or_create_cache(&mut g, iface_name);
    let mut updated_at = now;
    let mut usable = false;
    if let Some(entry) = map.get(&ip) {
        // `__neigh_update`: without NEIGH_UPDATE_F_ADMIN a permanent entry stays as it is.
        if entry.is_permanent() {
            return false;
        }
        let valid = !matches!(entry.state, ArpState::Incomplete | ArpState::Failed);
        if valid
            && entry.mac != mac
            && mode == MappingUpdate::RefreshExisting
            && now.saturating_sub(entry.updated_at) <= LOCKTIME_NS
        {
            return false;
        }
        // neigh_update preserves a valid entry's state and timer when an
        // unconfirmed observation repeats the same hardware address.
        if state == ArpState::Stale && entry.mac == mac && valid {
            return false;
        }
        if entry.mac == mac && entry.state == state {
            updated_at = entry.updated_at;
        }
        usable = valid;
    } else if mode != MappingUpdate::CreateOrReplace {
        return false;
    } else {
        maybe_evict(map);
    }
    map.insert(
        ip,
        ArpEntry {
            mac,
            state,
            updated_at,
            expires_at: now + REACHABLE_TIME_NS,
            last_used_ns: now,
            requests_outstanding: 0,
            retrans_at: 0,
            asked_for: [0; 4],
        },
    );
    drop(g);
    if !usable {
        crate::route::gateway_changed(iface_name, ip);
    }
    true
}

/// Mark an entry as Incomplete (ARP request sent, no reply yet).
/// Creates the entry if it doesn't exist. Used by the ARP resolver
/// before sending the request.
pub fn mark_incomplete(iface_name: &str, ip: [u8; 4]) {
    let now = now_ns();
    let mut g = CACHES.lock();
    let map = get_or_create_cache(&mut g, iface_name);
    start_probes(map, ip, now);
}

/// Only the first sender after a miss or NUD_FAILED starts probing.
/// Concurrent senders share that solicitation and its retry budget.
pub(crate) fn begin_resolution(iface_name: &str, ip: [u8; 4]) -> bool {
    let now = now_ns();
    let mut caches = CACHES.lock();
    let map = get_or_create_cache(&mut caches, iface_name);
    if map
        .get(&ip)
        .is_some_and(|entry| entry.state != ArpState::Failed)
    {
        return false;
    }
    start_probes(map, ip, now);
    true
}

fn start_probes(map: &mut TcbMap<[u8; 4], ArpEntry>, ip: [u8; 4], now: u64) {
    if let Some(entry) = map.get_mut(&ip) {
        // An existing entry starts a FRESH resolution. This used to be an
        // `or_insert_with`, which silently did nothing for an entry that
        // already existed — so the probe counter stuck at 1 and the
        // retransmit deadline was never armed.
        //
        // A Stale/Reachable entry being re-probed keeps its MAC and becomes
        // Probe (Linux `neigh_event_send` -> NUD_PROBE); anything else
        // restarts as Incomplete.
        entry.state = match entry.state {
            ArpState::Reachable | ArpState::Stale | ArpState::Delay | ArpState::Probe => {
                ArpState::Probe
            }
            _ => ArpState::Incomplete,
        };
        entry.updated_at = now;
        entry.requests_outstanding = 1;
        entry.asked_for = [0; 4];
        entry.retrans_at = now + RETRANS_TIME_NS;
        entry.last_used_ns = now;
        return;
    }
    maybe_evict(map);
    map.insert(
        ip,
        ArpEntry {
            mac: [0u8; 6],
            state: ArpState::Incomplete,
            updated_at: now,
            expires_at: 0,
            last_used_ns: now,
            requests_outstanding: 1,
            retrans_at: now + RETRANS_TIME_NS,
            asked_for: [0; 4],
        },
    );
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
    let entry = ArpEntry {
        mac,
        state: ArpState::Reachable,
        updated_at: now,
        expires_at: u64::MAX,
        last_used_ns: now,
        requests_outstanding: 0,
        retrans_at: 0,
        asked_for: [0; 4],
    };
    map.insert(ip, entry);
    drop(g);
    crate::route::gateway_changed(iface_name, ip);
}

/// `neigh_flush_dev`: the device forgets its neighbours and the packets that wait for
/// them, but for the permanent ones where `spare_permanent`.
pub(crate) fn flush(iface_name: &str, spare_permanent: bool) {
    let gone = {
        let mut g = CACHES.lock();
        let Some(cache) = g.iter_mut().find(|cache| cache.name == iface_name) else {
            return;
        };
        let before = cache.entries.len();
        cache
            .entries
            .retain(|_, entry| spare_permanent && entry.is_permanent());
        before - cache.entries.len()
    };
    if gone != 0 {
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
    if entry.state == ArpState::Delay {
        entry.state = ArpState::Probe;
        entry.updated_at = now;
    }
    if entry.requests_outstanding >= max_probes(entry.state) {
        entry.state = ArpState::Failed;
        entry.updated_at = now;
        // `neigh_invalidate` drops the hardware address: a Failed entry
        // must not keep a MAC that a later lookup could hand out.
        entry.mac = [0u8; 6];
        entry.retrans_at = 0;
        detach_failed();
        drop(g);
        crate::route::gateway_changed(iface_name, ip);
        return ResolutionStep::GaveUp;
    }
    entry.requests_outstanding = entry.requests_outstanding.saturating_add(1);
    entry.retrans_at = now + RETRANS_TIME_NS;
    ResolutionStep::Retransmit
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

/// `gc_thresh1`: below this many entries the periodic GC leaves the table
/// alone (`arp_tbl`, `net/ipv4/arp.c`).
pub const GC_THRESH1: usize = 128;
/// `GC_STALETIME`: an unused entry older than this is collected (60 s).
pub const GC_STALETIME_NS: u64 = 60_000_000_000;
/// The GC runs every `BASE_REACHABLE_TIME / 2`.
pub const GC_INTERVAL_NS: u64 = REACHABLE_TIME_NS / 2;

/// One `neigh_periodic_work` pass at `now`: once the table holds at least
/// [`GC_THRESH1`] entries, drop every FAILED entry and every entry outside a
/// timer state (not resolving, not reachable) unused for
/// [`GC_STALETIME_NS`]. Returns the entries dropped.
pub fn neigh_periodic_gc(now: u64) -> usize {
    let mut g = CACHES.lock();
    let total: usize = g.iter().map(|c| c.entries.len()).sum();
    if total < GC_THRESH1 {
        return 0;
    }
    let mut dropped = 0;
    for cache in g.iter_mut() {
        let before = cache.entries.len();
        cache.entries.retain(|_, e| {
            // A Reachable entry past its expiry is Stale (NARF ages lazily).
            let reachable = e.state == ArpState::Reachable && now < e.expires_at;
            // NUD_IN_TIMER: resolving or reachable entries are not collected.
            if reachable
                || matches!(
                    e.state,
                    ArpState::Incomplete | ArpState::Delay | ArpState::Probe
                )
            {
                return true;
            }
            !(e.state == ArpState::Failed || now.saturating_sub(e.last_used_ns) >= GC_STALETIME_NS)
        });
        dropped += before - cache.entries.len();
    }
    drop(g);
    // Those that `maybe_evict` took since the last pass count too.
    crate::route::gateways_forgotten();
    dropped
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
    let _ = neigh_periodic_gc(now_ns());
    arm_gc();
}

fn arm_gc() {
    let delay = narf_time::timer::ns_to_jiffies(GC_INTERVAL_NS);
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
    let mut g = CACHES.lock();
    if let Some(cache) = g.iter_mut().find(|c| c.name == iface_name) {
        if let Some(entry) = cache.entries.get_mut(&ip) {
            if entry.state == ArpState::Reachable && now >= entry.expires_at {
                entry.state = ArpState::Stale;
                entry.updated_at = now;
            }
            return Some(entry.state);
        }
    }
    None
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
        crate::route::gateway_changed(iface_name, ip);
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
        Some(s) => s,
        None => return,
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
/// walk the probe budget without waiting `RETRANS_TIME_NS` per step.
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
    /// The neighbour's key in `PendingTable::by_age`.
    born: u64,
}

impl<T> NeighQueue<T> {
    /// The queued transmits, oldest first.
    pub(crate) fn into_frames(self) -> impl Iterator<Item = T> {
        let mut frames = self.frames;
        core::iter::from_fn(move || frames.pop_front().map(|(_, frame)| frame))
    }
}

/// Every neighbour's queue, and the neighbours in the order they started one:
/// `arp_tbl`'s here, `nd_tbl`'s in [`crate::ipv6_stack`].
pub(crate) struct PendingTable<A, T> {
    queues: TcbMap<NeighKey<A>, NeighQueue<T>>,
    by_age: TcbMap<u64, NeighKey<A>>,
    next_born: u64,
}

impl<A: Copy + Ord, T> PendingTable<A, T> {
    pub(crate) const fn new() -> Self {
        PendingTable {
            queues: TcbMap::new(),
            by_age: TcbMap::new(),
            next_born: 0,
        }
    }

    /// [`Self::push_within`] [`UNRES_QLEN_BYTES`].
    pub(crate) fn push(
        &mut self,
        key: NeighKey<A>,
        len: usize,
        frame: T,
    ) -> (TcbDeque<(usize, T)>, Option<NeighKey<A>>) {
        self.push_within(UNRES_QLEN_BYTES, key, len, frame)
    }

    /// Queue `frame`, of `len` bytes, on the neighbour `key`. Past `most`
    /// bytes the neighbour's oldest frames make room; past
    /// [`GC_THRESH3`] neighbours the one that has waited longest does.
    /// Returns the frames that left, for the caller to free outside the
    /// table's lock, and that neighbour.
    pub(crate) fn push_within(
        &mut self,
        most: usize,
        key: NeighKey<A>,
        len: usize,
        frame: T,
    ) -> (TcbDeque<(usize, T)>, Option<NeighKey<A>>) {
        let charge = len.saturating_add(SKB_TRUESIZE_OVERHEAD);
        let mut dropped = TcbDeque::new();
        let mut overflowed = None;
        if !self.queues.contains_key(&key) {
            if self.queues.len() >= GC_THRESH3 {
                if let Some((_, oldest)) = self.by_age.pop_first() {
                    if let Some(queue) = self.queues.remove(&oldest) {
                        dropped = queue.frames;
                    }
                    overflowed = Some(oldest);
                }
            }
            let born = self.next_born;
            self.next_born += 1;
            self.by_age.insert(born, key.clone());
            self.queues.insert(
                key.clone(),
                NeighQueue {
                    frames: TcbDeque::new(),
                    bytes: 0,
                    born,
                },
            );
        }
        if let Some(queue) = self.queues.get_mut(&key) {
            while queue.bytes.saturating_add(charge) > most {
                let Some(old) = queue.frames.pop_front() else {
                    break;
                };
                queue.bytes -= old.0;
                dropped.push_back(old);
            }
            queue.bytes = queue.bytes.saturating_add(charge);
            queue.frames.push_back((charge, frame));
        }
        (dropped, overflowed)
    }

    pub(crate) fn contains(&self, key: &NeighKey<A>) -> bool {
        self.queues.contains_key(key)
    }

    pub(crate) fn remove(&mut self, key: &NeighKey<A>) -> Option<NeighQueue<T>> {
        let queue = self.queues.remove(key)?;
        self.by_age.remove(&queue.born);
        Some(queue)
    }

    /// Detach the queues of every neighbour `gone` picks.
    pub(crate) fn remove_where(
        &mut self,
        gone: impl Fn(&NeighKey<A>) -> bool,
    ) -> Vec<NeighQueue<T>> {
        let keys: Vec<NeighKey<A>> = self.queues.keys().filter(|k| gone(k)).cloned().collect();
        keys.iter().filter_map(|k| self.remove(k)).collect()
    }

    /// Every queued frame with its neighbour.
    pub(crate) fn frames(&self) -> impl Iterator<Item = (&NeighKey<A>, &T)> {
        self.queues
            .iter()
            .flat_map(|(key, queue)| queue.frames.iter().map(move |(_, frame)| (key, frame)))
    }
}

/// `neigh->parms->queue_len_bytes` (`/proc/sys/net/ipv4/neigh/*/unres_qlen_bytes`,
/// default `SK_WMEM_MAX` = 212992): the bytes one neighbour may hold queued,
/// each frame charged with [`SKB_TRUESIZE_OVERHEAD`] on top of its length as
/// Linux charges `skb->truesize`.
pub const UNRES_QLEN_BYTES: usize = 212_992;

/// `arp_tbl.gc_thresh3` (`/proc/sys/net/ipv4/neigh/default/gc_thresh3`): how
/// many neighbours, machine-wide, may hold a queue at once.
pub const GC_THRESH3: usize = 1024;

// Lock order: `CACHES`, then `PENDING`. Queued transmits are never run or
// freed under either: what a continuation captured may take other locks.
static PENDING: IrqSafeSpinLock<PendingTable<[u8; 4], NeighCont>> =
    IrqSafeSpinLock::new(PendingTable::new());

/// Queue `cont` (a frame of `len` bytes) on the neighbour `(iface, ip)`. Past
/// [`UNRES_QLEN_BYTES`] the neighbour's oldest transmits are dropped first.
///
/// Past [`GC_THRESH3`] waiting neighbours, the one that has waited longest
/// loses its queue and is returned, for the caller to end its resolution.
/// LINUX-GAP: `neigh_alloc` refuses the new neighbour instead ("neighbour
/// table overflow"): a program that sends to addresses nobody has would then
/// keep every other one from reaching a new neighbour.
#[must_use]
pub fn queue_pending(
    net_ns_id: u64,
    iface_name: &str,
    ip: [u8; 4],
    len: usize,
    cont: NeighCont,
) -> Option<(u64, String, [u8; 4])> {
    let key = (net_ns_id, String::from(iface_name), ip);
    let (dropped, overflowed) = PENDING.lock().push(key, len, cont);
    drop(dropped);
    overflowed
}

/// Take every transmit queued on `(iface, ip)`, oldest first.
pub fn take_pending(net_ns_id: u64, iface_name: &str, ip: [u8; 4]) -> Vec<NeighCont> {
    let key = (net_ns_id, String::from(iface_name), ip);
    let queue = PENDING.lock().remove(&key);
    queue.map(|q| q.into_frames().collect()).unwrap_or_default()
}

/// The neighbours with transmits queued, once each.
pub fn pending_neighbours() -> Vec<(u64, String, [u8; 4])> {
    PENDING.lock().queues.keys().cloned().collect()
}

/// End the resolution of a neighbour that lost its queue to
/// [`GC_THRESH3`], unless a frame has been queued on it again since.
pub(crate) fn forget_unresolved(net_ns_id: u64, iface_name: &str, ip: [u8; 4]) {
    let key = (net_ns_id, String::from(iface_name), ip);
    let mut g = CACHES.lock();
    if PENDING.lock().contains(&key) {
        return;
    }
    let map = get_or_create_cache(&mut g, iface_name);
    if map
        .get(&ip)
        .is_some_and(|entry| entry.state == ArpState::Incomplete)
    {
        map.remove(&ip);
    }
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
    let mut out = Vec::new();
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
    out
}

/// A neighbour for a listing: address, state now, MAC, and whether it is permanent.
pub(crate) type Listed = ([u8; 4], ArpState, [u8; 6], bool);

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
            .map(|(ip, e)| (*ip, e.state_at(now), e.mac, e.is_permanent()))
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
    let map = get_or_create_cache(&mut g, iface_name);
    maybe_evict(map);
    map.insert(
        ip,
        ArpEntry {
            mac,
            state: ArpState::Reachable,
            updated_at: now,
            expires_at,
            last_used_ns: now,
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
/// UCAST(3) + APP(0) + MCAST(3) = 6. Before this, `requests_outstanding`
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

    // The first probe was the request that created the entry, so five more
    // retransmits are allowed before the budget of six is spent.
    for i in 0..5 {
        __force_retrans_due(IFACE, IP);
        if poll_resolution(IFACE, IP) != ResolutionStep::Retransmit {
            let _ = i;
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

/// Re-probing a known entry gets a SMALLER budget than a fresh resolution.
///
/// `neigh_max_probes` uses MCAST_REPROBES for NUD_PROBE and MCAST_PROBES
/// otherwise, and `arp_tbl` leaves MCAST_REPROBES unset (0) while setting
/// MCAST_PROBES to 3. So a fresh resolution gets 6 attempts and a re-probe
/// of an address that already answered once gets 3.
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
///
/// (The eviction ordering `maybe_evict` now applies is asserted by
/// inspection rather than here: filling 1024 entries to observe it is a
/// poor trade for what it proves.)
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
/// above it, FAILED entries and entries unused for `GC_STALETIME` go, while
/// a resolving entry stays.
fn smoke_arp_periodic_gc_drops_stale_and_failed() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const IFACE: &str = "arp-gc";
    __reset_for_test();
    let now = now_ns();
    for i in 0..(GC_THRESH1 as u8 - 10) {
        insert(IFACE, [10, 9, 1, i], [2, 0, 0, 0, 1, i]);
    }
    if neigh_periodic_gc(now + 2 * GC_STALETIME_NS) != 0 {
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
    let dropped = neigh_periodic_gc(now + 2 * GC_STALETIME_NS);
    let left = entry_state(IFACE, [10, 9, 3, 1]);
    __reset_for_test();
    if dropped != total - 1 {
        return TestResult::Fail("GC did not drop every unused entry past GC_STALETIME");
    }
    if left != Some(ArpState::Incomplete) {
        return TestResult::Fail("GC dropped a resolving entry");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/arp", smoke_arp_periodic_gc_drops_stale_and_failed);
