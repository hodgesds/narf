// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Neighbor Discovery Protocol — RFC 4861.
//!
//! References (public-only):
//! - RFC 4861 — Neighbor Discovery for IP version 6 (T. Narten, E.
//!   Nordmark, W. Simpson, H. Soliman, Sep 2007). §4 (message formats),
//!   §6 (router behaviour & RA processing), §7 (neighbor cache &
//!   resolution), §7.2 (Address Resolution: NS multicast,
//!   NA reply), §7.3 (Neighbor Unreachability Detection — Incomplete,
//!   Reachable, Stale, Delay, Probe).
//!   <https://datatracker.ietf.org/doc/html/rfc4861>
//! - RFC 4862 — IPv6 Stateless Address Autoconfiguration. §5.4
//!   (Duplicate Address Detection).
//!   <https://datatracker.ietf.org/doc/html/rfc4862>
//! - RFC 8106 — IPv6 Router Advertisement Options for DNS Configuration
//!   (J. Jeong, S. Park, L. Beloeil, S. Madanapalli, Mar 2017).
//!   <https://datatracker.ietf.org/doc/html/rfc8106>
//!
//! The codec lives in `crate::pkt_ipv6` (NS / NA / RA / RS builders and
//! the ND-option iterator); this module owns the *state machine*: the
//! neighbor cache, default-router list, prefix list, and DAD timers.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_lib::sysctl::ipv6::{all, device, device_in, Key};
use narf_lib::sysctl::neigh6::{self, Gc, Stat, Var, ND};

use crate::netlink_dump::behind;
use crate::netlink_route::neigh_event::{self, Event, Usage};
use crate::pkt_ipv6::{
    self, append_nd_option, iter_nd_options, neighbor_advertisement, neighbor_solicitation,
    router_solicitation, ICMPV6_NEIGHBOR_ADVERTISEMENT, ICMPV6_NEIGHBOR_SOLICITATION,
    ICMPV6_REDIRECT, NA_FLAG_OVERRIDE, NA_FLAG_SOLICITED, ND_OPT_SOURCE_LINK_LAYER_ADDR,
    ND_OPT_TARGET_LINK_LAYER_ADDR,
};

use super::addrs::{self, solicited_node_multicast};
pub(crate) use super::ra::take as take_ra;
pub use super::ra::{on_ra, on_ra_in, RaInfo, RaPrefix};
use super::route;
use super::timer;

// ── `nd_tbl` (`net/ipv6/ndisc.c`) ───────────────────────────────────
//
// Its settings are `net.ipv6.neigh.*` ([`neigh6`]).

/// `gc_thresh3` at the start: the neighbours the table of a namespace holds.
pub const GC_THRESH3: usize = 1024;

/// A time of the device.
fn time_ns(net_ns_id: u64, iface: &str, var: Var) -> u64 {
    u64::from(neigh6::count(net_ns_id, iface, var)) * 1_000_000
}

/// How long an answer may take: RETRANS_TIME of the device, which a router may have
/// set, and HZ/100 or more.
pub(super) fn retrans_ns(net_ns_id: u64, iface: &str) -> u64 {
    time_ns(net_ns_id, iface, Var::RetransTime).max(10_000_000)
}

/// `parms->reachable_time` of the device: between a half of BASE_REACHABLE_TIME and one
/// and a half of it.
pub(crate) fn reachable_ms(net_ns_id: u64, iface: &str) -> u32 {
    table_reachable_ms(net_ns_id, Some(iface))
}

/// [`reachable_ms`], or with `None` that of `neigh.default` of the namespace.
pub(crate) fn table_reachable_ms(net_ns_id: u64, iface: Option<&str>) -> u32 {
    ND.reachable_ms(net_ns_id, iface).unwrap_or_else(|| {
        let random = addrs::random_below(1 << 32) as u32;
        ND.draw_reachable_ms(net_ns_id, iface, random)
    })
}

/// Neighbor cache state (RFC 4861 §7.3.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NeighState {
    /// Address resolution in progress — no LL address yet.
    Incomplete,
    /// LL address known and confirmed bidirectionally recently.
    Reachable,
    /// LL address known but reachability not confirmed recently.
    Stale,
    /// Stale; sending data, deferring NUD probe to allow upper-layer
    /// hint.
    Delay,
    /// Probing: NS sent, waiting for NA.
    Probe,
    /// The solicitations went unanswered (`NUD_FAILED`): no LL address, and
    /// the next packet asks for one anew.
    Failed,
}

/// Neighbor cache entry.
#[derive(Clone, Debug)]
pub struct Neigh {
    pub iface: String,
    pub ip: [u8; 16],
    pub mac: Option<[u8; 6]>,
    pub state: NeighState,
    pub is_router: bool,
    /// Deadline (monotonic-ns) past which the state ages.
    pub deadline_ns: u64,
}

#[derive(Clone, Debug)]
struct NamespacedNeigh {
    net_ns_id: u64,
    neigh: Neigh,
    /// How far the questions of the resolution or probe under way have come
    /// (`neigh->probes`): it asks the known address UCAST_PROBES times, which a
    /// resolution has none for, then programs APP_PROBES times, then the group.
    probes: u32,
    /// When a packet was last sent to it (`neigh->used`), or when it was entered.
    used_ns: u64,
    /// When it was last known to be there (`neigh->confirmed`): it said so itself, or
    /// [`neigh_confirm`] was called. Before the start of the clock for one that has never been.
    confirmed_ns: i64,
    /// The last change of its state or its address (`neigh->updated`).
    updated_ns: u64,
}

impl NamespacedNeigh {
    /// The neighbour with the state that it has now.
    fn shown(&self, now_ns: u64) -> Neigh {
        let mut neigh = self.neigh.clone();
        if neigh.state == NeighState::Reachable && !self.connected(now_ns) {
            neigh.state = NeighState::Stale;
        }
        neigh
    }

    fn new(net_ns_id: u64, neigh: Neigh, now_ns: u64) -> Self {
        let mut own = Self {
            net_ns_id,
            neigh,
            probes: 0,
            used_ns: now_ns,
            confirmed_ns: now_ns as i64,
            updated_ns: now_ns,
        };
        if !own.connected(now_ns) {
            own.never_confirmed(now_ns);
        }
        own
    }

    /// `neigh_alloc`: the last confirmation is long over.
    fn never_confirmed(&mut self, now_ns: u64) {
        let reachable = time_ns(self.net_ns_id, &self.neigh.iface, Var::BaseReachableTime);
        self.confirmed_ns = now_ns as i64 - 2 * reachable as i64;
    }

    /// For how long nobody has confirmed it.
    fn unconfirmed_ns(&self, now_ns: u64) -> u64 {
        u64::try_from(now_ns as i64 - self.confirmed_ns).unwrap_or(0)
    }

    /// For how long it has not been used, or confirmed if that was later
    /// (`neigh_periodic_work`).
    fn idle_ns(&self, now_ns: u64) -> u64 {
        let unused = now_ns.saturating_sub(self.used_ns);
        unused.min(self.unconfirmed_ns(now_ns))
    }

    /// NUD_IN_TIMER: something happens to it by itself.
    fn in_timer(&self, now_ns: u64) -> bool {
        match self.neigh.state {
            NeighState::Reachable => self.connected(now_ns) && !self.is_permanent(),
            NeighState::Stale | NeighState::Failed => false,
            NeighState::Incomplete | NeighState::Delay | NeighState::Probe => true,
        }
    }

    /// What messages tell of it at `now_ns`.
    fn usage(&self, now_ns: u64) -> Usage {
        Usage {
            confirmed_ns: self.unconfirmed_ns(now_ns),
            used_ns: now_ns.saturating_sub(self.used_ns),
            updated_ns: now_ns.saturating_sub(self.updated_ns),
            references: u32::from(self.in_timer(now_ns)),
            probes: self.probes,
        }
    }

    fn is(&self, net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> bool {
        self.net_ns_id == net_ns_id && self.neigh.iface == iface && &self.neigh.ip == ip
    }

    /// Confirmed within its reachable time (`NUD_CONNECTED`).
    fn connected(&self, now_ns: u64) -> bool {
        let n = &self.neigh;
        n.state == NeighState::Reachable && (n.deadline_ns == 0 || now_ns < n.deadline_ns)
    }

    /// What listeners are told of it.
    fn event(&self) -> Event {
        Event::of_ipv6(self.net_ns_id, &self.neigh, self.usage(now_ns()))
    }

    /// Whoever entered it wants it to stay (`NUD_PERMANENT`, `NUD_NOARP`).
    fn is_permanent(&self) -> bool {
        self.neigh.state == NeighState::Reachable && self.neigh.deadline_ns == 0
    }

    fn setting(&self, var: Var) -> u32 {
        neigh6::count(self.net_ns_id, &self.neigh.iface, var)
    }

    /// How long it is reachable from its last confirmation on.
    fn reachable_ns(&self) -> u64 {
        u64::from(reachable_ms(self.net_ns_id, &self.neigh.iface)) * 1_000_000
    }

    /// The state is `state` from now on, until something happens at `deadline_ns`.
    fn enter(&mut self, state: NeighState, deadline_ns: u64, now_ns: u64) {
        self.neigh.state = state;
        self.neigh.deadline_ns = deadline_ns;
        self.updated_ns = now_ns;
    }

    /// The address is to be verified after DELAY_PROBE_TIME. Returns when.
    fn delay(&mut self, now_ns: u64) -> u64 {
        let wait = time_ns(self.net_ns_id, &self.neigh.iface, Var::DelayFirstProbeTime);
        let deadline_ns = now_ns.saturating_add(wait);
        self.enter(NeighState::Delay, deadline_ns, now_ns);
        deadline_ns
    }

    /// `neigh_invalidate`: nobody answered.
    fn fail(&mut self, now_ns: u64) {
        self.enter(NeighState::Failed, 0, now_ns);
        self.neigh.mac = None;
    }

    /// `neigh_max_probes`.
    fn max_probes(&self) -> u32 {
        let last = if self.neigh.state == NeighState::Probe {
            Var::McastResolicit
        } else {
            Var::McastSolicit
        };
        self.setting(Var::UcastSolicit)
            .saturating_add(self.setting(Var::AppSolicit))
            .saturating_add(self.setting(last))
    }

    /// `ndisc_solicit`: whom the next question goes to.
    fn ask(&mut self) -> NeighProbe {
        let asked = self.probes;
        self.probes = asked.saturating_add(1);
        let known = self.setting(Var::UcastSolicit);
        let programs = self.setting(Var::AppSolicit);
        NeighProbe {
            net_ns_id: self.net_ns_id,
            iface: self.neigh.iface.clone(),
            target: self.neigh.ip,
            mac: self.neigh.mac.filter(|_| asked < known),
            programs: asked
                .checked_sub(known)
                .is_some_and(|asked| asked < programs),
        }
    }

    /// `__neigh_event_send`: ask for the address, unless nobody is to be asked.
    fn start_resolution(&mut self, now_ns: u64) -> Resolution {
        self.used_ns = now_ns;
        let programs = self.setting(Var::AppSolicit) != 0;
        if !programs && self.setting(Var::McastSolicit) == 0 {
            self.fail(now_ns);
            return Resolution::Refused;
        }
        let wait = retrans_ns(self.net_ns_id, &self.neigh.iface);
        self.enter(NeighState::Incomplete, now_ns.saturating_add(wait), now_ns);
        // The first question is the caller's.
        self.probes = self.setting(Var::UcastSolicit).saturating_add(1);
        if programs {
            Resolution::AskPrograms
        } else {
            Resolution::Started
        }
    }

    /// `__neigh_update` for what a message on the link said. Returns the
    /// address if the entry had none before.
    fn update(&mut self, up: &NeighUpdate, now_ns: u64) -> Option<[u8; 6]> {
        let said = if up.confirmed {
            NeighState::Reachable
        } else {
            NeighState::Stale
        };
        let known = self.neigh.mac;
        let mut router = up.router;
        if up.confirmed && known.or(up.lladdr).is_some() {
            // Also if it keeps another address than the one that was said.
            self.confirmed_ns = now_ns as i64;
        }
        let (mac, state) = match (known, up.lladdr) {
            // Nothing known and nothing said.
            (None, None) => return None,
            (None, Some(new)) => (new, said),
            (Some(known), Some(new)) if new != known => {
                if up.replace {
                    (new, said)
                } else if self.connected(now_ns) {
                    // Another address without the Override flag: keep the
                    // known one, but verify it.
                    router = None;
                    (known, NeighState::Stale)
                } else {
                    return None;
                }
            }
            (Some(known), _) if up.confirmed => (known, NeighState::Reachable),
            // The same address, unconfirmed, changes nothing.
            (Some(known), _) => (known, self.neigh.state),
        };
        if state != self.neigh.state || known != Some(mac) {
            self.updated_ns = now_ns;
        }
        if known != Some(mac) && state != NeighState::Reachable {
            self.never_confirmed(now_ns);
        }
        if state == NeighState::Reachable && up.confirmed {
            self.neigh.deadline_ns = now_ns.saturating_add(self.reachable_ns());
        } else if state != self.neigh.state || known != Some(mac) {
            self.neigh.deadline_ns = 0;
        }
        self.neigh.mac = Some(mac);
        self.neigh.state = state;
        if let Some(is_router) = router {
            self.neigh.is_router = is_router;
        }
        known.is_none().then_some(mac)
    }
}

/// What a message on the link says about a neighbour (`ndisc_update`'s
/// `NEIGH_UPDATE_F_*` flags and new state).
#[derive(Copy, Clone, Debug)]
struct NeighUpdate {
    lladdr: Option<[u8; 6]>,
    /// NUD_REACHABLE (a solicited advertisement) instead of NUD_STALE.
    confirmed: bool,
    /// `NEIGH_UPDATE_F_OVERRIDE`: `lladdr` may replace another address.
    replace: bool,
    /// Whether the neighbour is a router, if the message says
    /// (`NEIGH_UPDATE_F_OVERRIDE_ISROUTER`).
    router: Option<bool>,
    /// Enter a neighbour that is not in the table.
    create: bool,
}

static NEIGH: IrqSafeSpinLock<TcbChunks<NamespacedNeigh>> = IrqSafeSpinLock::new(TcbChunks::new());

fn now_ns() -> u64 {
    narf_scheduler::narf_time::monotonic_ns()
}

fn iface_namespace(iface: &str) -> u64 {
    crate::iface::lookup(iface)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0)
}

/// How often `neigh_forced_gc` runs above `gc_thresh2`, and how long a neighbour is safe from it.
const FLUSH_NS: u64 = 5_000_000_000;

/// `neigh_alloc`: make room for one more neighbour of namespace `net_ns_id`, among those that
/// nobody entered to stay (`exempt_from_gc`). Above its `gc_thresh2` now and then, and at
/// `gc_thresh3` always, those go that did not answer, and those that have not changed for some
/// seconds and wait for nothing (`neigh_forced_gc`). Returns those that went, for the caller to
/// pass to [`lost`] once the table is unlocked, or `None` if there is no room: none could go
/// or there is no memory, and the new one is refused.
#[must_use]
fn make_room(
    table: &mut TcbChunks<NamespacedNeigh>,
    net_ns_id: u64,
    now_ns: u64,
) -> Option<TcbChunks<NamespacedNeigh>> {
    let mut gone = TcbChunks::new();
    if table.try_reserve_one().is_err() {
        return None;
    }
    let (second, third) = (
        ND.threshold(net_ns_id, Gc::Thresh2),
        ND.threshold(net_ns_id, Gc::Thresh3),
    );
    let ours = table
        .iter()
        .filter(|e| e.net_ns_id == net_ns_id && !e.is_permanent());
    let held = ours.count();
    let since = now_ns.saturating_sub(ND.flushed_ns(net_ns_id));
    if held < third && (held < second || since <= FLUSH_NS) {
        ND.add_stat(net_ns_id, Stat::Allocs, 1);
        return Some(gone);
    }
    // The new one counts already.
    let surplus = (held + 1).saturating_sub(second).max(1);
    table.retain(|e| {
        if e.net_ns_id != net_ns_id {
            return true;
        }
        let idle = match e.neigh.state {
            NeighState::Failed => true,
            NeighState::Reachable | NeighState::Stale => {
                !e.connected(now_ns) && now_ns.saturating_sub(e.updated_ns) > FLUSH_NS
            }
            NeighState::Incomplete | NeighState::Delay | NeighState::Probe => false,
        };
        if !idle || gone.len() >= surplus {
            return true;
        }
        gone.push(e.clone());
        false
    });
    ND.flushes(net_ns_id, now_ns);
    if gone.is_empty() && held >= third {
        ND.add_stat(net_ns_id, Stat::TableFulls, 1);
        return None;
    }
    ND.add_stat(net_ns_id, Stat::Allocs, 1);
    Some(gone)
}

/// `neigh_destroy`: neighbours left the table for another, and the packets
/// that wait for them leave with them. Their senders are not told: this runs in the middle
/// of somebody else's packet.
fn lost(gone: TcbChunks<NamespacedNeigh>) {
    tell_gone(&gone);
    for e in gone {
        crate::ipv6_stack::drop_pending6(e.net_ns_id, e.neigh.iface, e.neigh.ip);
    }
}

/// `neigh_cleanup_and_release`: listeners are told of those that went.
fn tell_gone(gone: &TcbChunks<NamespacedNeigh>) {
    for e in gone {
        neigh_event::tell(&e.event().gone());
    }
}

/// Take the neighbours that `goes` picks out of the table, and tell of them.
#[inline(never)]
fn forget_where(goes: impl Fn(&NamespacedNeigh) -> bool) {
    let mut gone = TcbChunks::new();
    NEIGH.lock().retain(|e| {
        let stays = !goes(e);
        if !stays {
            gone.push(e.clone());
        }
        stays
    });
    tell_gone(&gone);
}

/// Insert / update a neighbor entry (`neigh_add`). What waits for the
/// neighbour leaves with the address it is given.
pub fn neigh_upsert(entry: Neigh) {
    neigh_upsert_in(iface_namespace(&entry.iface), entry);
}

/// `neigh_add`: `entry` as a program enters it. One that `lasts` (`NUD_PERMANENT`,
/// `NUD_NOARP`) is valid for ever, others are asked again as if they had been heard of.
/// Whether there was room for it.
#[must_use]
pub(crate) fn enter_in(net_ns_id: u64, mut entry: Neigh, lasts: bool) -> bool {
    let now = now_ns();
    let wait_ns = match entry.state {
        NeighState::Reachable if !lasts => {
            u64::from(reachable_ms(net_ns_id, &entry.iface)) * 1_000_000
        }
        NeighState::Delay => time_ns(net_ns_id, &entry.iface, Var::DelayFirstProbeTime),
        NeighState::Probe => retrans_ns(net_ns_id, &entry.iface),
        _ => {
            entry.deadline_ns = 0;
            return enter(net_ns_id, entry);
        }
    };
    entry.deadline_ns = now.saturating_add(wait_ns).max(1);
    let due_ns = entry.deadline_ns;
    let entered = enter(net_ns_id, entry);
    timer::arm_at(due_ns);
    entered
}

/// [`neigh_upsert`] in namespace `net_ns_id`. A new one for which there is no room is not
/// entered.
pub fn neigh_upsert_in(net_ns_id: u64, entry: Neigh) {
    let _ = enter(net_ns_id, entry);
}

/// Whether there was room for `entry`.
fn enter(net_ns_id: u64, entry: Neigh) -> bool {
    let now = now_ns();
    let mut gone = TcbChunks::new();
    let (iface, ip, mac) = (entry.iface.clone(), entry.ip, entry.mac);
    {
        let mut g = NEIGH.lock();
        if let Some(e) = g
            .iter_mut()
            .find(|e| e.is(net_ns_id, &entry.iface, &entry.ip))
        {
            let mut new = NamespacedNeigh::new(net_ns_id, entry, now);
            (new.used_ns, new.probes) = (e.used_ns, e.probes);
            if new.neigh.mac == e.neigh.mac {
                if new.neigh.state != NeighState::Reachable {
                    new.confirmed_ns = e.confirmed_ns;
                }
                if new.neigh.state == e.neigh.state {
                    new.updated_ns = e.updated_ns;
                }
            }
            *e = new;
        } else {
            let entry = NamespacedNeigh::new(net_ns_id, entry, now);
            if entry.is_permanent() {
                ND.add_stat(net_ns_id, Stat::Allocs, 1);
            } else {
                let Some(went) = make_room(&mut g, net_ns_id, now) else {
                    return false;
                };
                gone = went;
            }
            g.push(entry);
        }
    }
    lost(gone);
    match mac {
        Some(mac) => crate::ipv6_stack::neighbor_resolved(net_ns_id, &iface, ip, mac),
        None => crate::ipv6_stack::neighbor_failed(net_ns_id, &iface, ip),
    }
    timer::arm_gc();
    true
}

/// `ndisc_update`: apply what a message on the link said about `(iface, ip)`,
/// then send what waited for its address. Returns whether the neighbour is in
/// the table.
fn neigh_update_in(net_ns_id: u64, iface: &str, ip: [u8; 16], up: NeighUpdate) -> bool {
    let now = now_ns();
    ND.add_stat(net_ns_id, Stat::Lookups, 1);
    let mut gone = TcbChunks::new();
    let mut ends = 0;
    let (resolved, event) = {
        let mut g = NEIGH.lock();
        let known = g.iter().position(|e| e.is(net_ns_id, iface, &ip));
        ND.add_stat(net_ns_id, Stat::Hits, usize::from(known.is_some()));
        let at = match known {
            // `ndisc_recv_na`: too late an answer is none.
            Some(at) if !up.create && g[at].neigh.state == NeighState::Failed => return false,
            Some(at) => at,
            None if up.create => {
                let Some(went) = make_room(&mut g, net_ns_id, now) else {
                    return false;
                };
                gone = went;
                g.push(NamespacedNeigh::new(
                    net_ns_id,
                    Neigh {
                        iface: String::from(iface),
                        ip,
                        mac: None,
                        state: NeighState::Incomplete,
                        is_router: false,
                        deadline_ns: 0,
                    },
                    now,
                ));
                g.len() - 1
            }
            None => return false,
        };
        let e = &mut g[at];
        let shown = |e: &NamespacedNeigh| (e.neigh.state, e.neigh.mac, e.neigh.is_router);
        let before = shown(e);
        let resolved = e.update(&up, now);
        if e.connected(now) {
            ends = e.neigh.deadline_ns;
        }
        (resolved, (shown(e) != before).then(|| e.event().held()))
    };
    lost(gone);
    if let Some(event) = event {
        neigh_event::tell(&event);
    }
    if ends != 0 {
        timer::arm_at(ends);
    }
    timer::arm_gc();
    if let Some(mac) = resolved {
        crate::ipv6_stack::neighbor_resolved(net_ns_id, iface, ip, mac);
    }
    true
}

/// What [`begin_resolution`] found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The address is known.
    Known([u8; 6]),
    /// The caller sends the first solicitation; the timer repeats it.
    Started,
    /// The caller asks the programs that enter neighbours, as `app_solicit` says.
    AskPrograms,
    /// Nobody is to be asked, neither programs nor the link, or there is no room for it.
    Refused,
    /// Solicitations are being sent already.
    UnderWay,
}

/// `__neigh_event_send` for a neighbour without an address: enter it as
/// `Incomplete` unless it is being asked for already.
pub(crate) fn begin_resolution(net_ns_id: u64, iface: &str, ip: [u8; 16]) -> Resolution {
    let now = now_ns();
    let mut gone = TcbChunks::new();
    let begun = {
        let mut g = NEIGH.lock();
        if let Some(e) = g.iter_mut().find(|e| e.is(net_ns_id, iface, &ip)) {
            if let Some(mac) = e.neigh.mac {
                return Resolution::Known(mac);
            }
            if e.neigh.state == NeighState::Incomplete && e.neigh.deadline_ns != 0 {
                return Resolution::UnderWay;
            }
            e.start_resolution(now)
        } else {
            let Some(went) = make_room(&mut g, net_ns_id, now) else {
                return Resolution::Refused;
            };
            gone = went;
            let mut e = NamespacedNeigh::new(
                net_ns_id,
                Neigh {
                    iface: String::from(iface),
                    ip,
                    mac: None,
                    state: NeighState::Incomplete,
                    is_router: false,
                    deadline_ns: 0,
                },
                now,
            );
            let begun = e.start_resolution(now);
            g.push(e);
            begun
        }
    };
    lost(gone);
    timer::arm_at(now.saturating_add(retrans_ns(net_ns_id, iface)));
    timer::arm_gc();
    begun
}

/// Look up the MAC for `(iface, ip)`. Returns `None` if no entry or
/// the entry is still `Incomplete`.
pub fn neigh_lookup(iface: &str, ip: &[u8; 16]) -> Option<[u8; 6]> {
    neigh_lookup_in(iface_namespace(iface), iface, ip)
}

/// The first use of an address that has not been confirmed within its
/// reachable time arms DELAY_PROBE_TIME, after which the neighbour is asked
/// whether it still has it (`neigh_event_send`, RFC 4861 §7.3.3).
pub fn neigh_lookup_in(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> Option<[u8; 6]> {
    // `IFF_NOARP` (`ndisc_constructor`: NUD_NOARP).
    if let Some(ha) = crate::wireguard::device::noarp_ha(iface)
        .or_else(|| crate::xfrm::dev::noarp_ha(iface))
        .or_else(|| crate::tun_pi::noarp_ha(iface))
    {
        return Some(ha);
    }
    let noarp = crate::iface::flags::noarp_ha(iface);
    let now = now_ns();
    let (mac, due) = {
        let mut g = NEIGH.lock();
        let e = g.iter_mut().find(|e| e.is(net_ns_id, iface, ip));
        let Some((e, mac)) = e.and_then(|e| e.neigh.mac.map(|mac| (e, mac))) else {
            return noarp;
        };
        e.used_ns = now;
        if noarp.is_some() {
            // A known neighbour keeps its address, and is not asked again.
            return Some(mac);
        }
        let stale =
            matches!(e.neigh.state, NeighState::Reachable | NeighState::Stale) && !e.connected(now);
        (mac, stale.then(|| e.delay(now)))
    };
    if let Some(due) = due {
        timer::arm_at(due);
    }
    Some(mac)
}

/// The state of the neighbour `ip`, `None` if it is not known.
pub(crate) fn state_in(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> Option<NeighState> {
    let held = NEIGH.lock();
    let known = held.iter().find(|e| e.is(net_ns_id, iface, ip));
    known.map(|e| e.neigh.state)
}

/// The neighbours whose state `of` picks, in their order.
pub(crate) fn in_state(of: impl Fn(NeighState) -> bool) -> Vec<FailedNeigh> {
    picked(|e| of(e.neigh.state))
}

/// The neighbours that left all questions unanswered longer ago than the
/// `router_probe_interval` of their device, in their order (`rt6_probe`).
pub(super) fn to_ask_again() -> Vec<FailedNeigh> {
    let now = now_ns();
    picked(|e| {
        e.neigh.state == NeighState::Failed
            && now.saturating_sub(e.updated_ns)
                > route::router_probe_ns(e.net_ns_id, &e.neigh.iface)
    })
}

fn picked(of: impl Fn(&NamespacedNeigh) -> bool) -> Vec<FailedNeigh> {
    let mut picked: Vec<FailedNeigh> = narf_lib::sync::snapshot_pre_reserved(
        || NEIGH.lock(),
        |held| held.iter().filter(|e| of(e)).count(),
        |held, picked| {
            let those = held.iter().filter(|e| of(e));
            picked.extend(those.map(|e| (e.net_ns_id, e.neigh.iface.clone(), e.neigh.ip)));
        },
    );
    picked.sort_unstable();
    picked
}

/// `neigh_confirm`: somebody who sends to the neighbour `ip` knows that it is there. One that
/// is reachable is so for another reachable time from now on, and one that waits to be asked
/// is not asked ([`timer_pass`]).
pub fn neigh_confirm(net_ns_id: u64, iface: &str, ip: &[u8; 16]) {
    let now = now_ns();
    let mut table = NEIGH.lock();
    let Some(e) = table.iter_mut().find(|e| e.is(net_ns_id, iface, ip)) else {
        return;
    };
    e.confirmed_ns = now as i64;
    if e.connected(now) && !e.is_permanent() {
        // The timer looks again when the old time is over.
        e.neigh.deadline_ns = now.saturating_add(e.reachable_ns());
    }
}

/// Snapshot the cache.
pub fn neigh_list() -> Vec<Neigh> {
    neigh_list_in(0)
}

/// A neighbour is `Reachable` for its reachable time only, whether or not
/// somebody has looked since.
pub fn neigh_list_in(net_ns_id: u64) -> Vec<Neigh> {
    let now = now_ns();
    narf_lib::sync::snapshot_pre_reserved(
        || NEIGH.lock(),
        |neighs| neighs.len(),
        |neighs, listed| {
            let here = neighs.iter().filter(|e| e.net_ns_id == net_ns_id);
            listed.extend(here.map(|e| e.shown(now)));
        },
    )
}

/// The neighbours of namespace `net_ns_id`.
pub(crate) fn entries_in(net_ns_id: u64) -> usize {
    let table = NEIGH.lock();
    let ours = table.iter().filter(|e| e.net_ns_id == net_ns_id);
    ours.count()
}

/// Those of one device.
pub(crate) fn count_on(net_ns_id: u64, iface: &str) -> usize {
    let table = NEIGH.lock();
    let on = |e: &&NamespacedNeigh| e.net_ns_id == net_ns_id && e.neigh.iface == iface;
    table.iter().filter(on).count()
}

/// The next few of [`neigh_list_in`], each with its number and its use: behind the one with
/// the address `last`, which had the number `index`, or the first ones.
pub(crate) fn neigh_list_from(
    net_ns_id: u64,
    index: usize,
    last: Option<[u8; 16]>,
) -> Vec<(usize, Neigh, Usage)> {
    const TAKEN: usize = 32;
    let now = now_ns();
    let neighs = NEIGH.lock();
    let from = last.map_or(0, |last| {
        behind(neighs.iter(), index, |e| {
            e.net_ns_id == net_ns_id && e.neigh.ip == last
        })
    });
    neighs
        .iter()
        .enumerate()
        .skip(from)
        .filter(|(_, e)| e.net_ns_id == net_ns_id)
        .take(TAKEN)
        .map(|(at, e)| (at, e.shown(now), e.usage(now)))
        .collect()
}

/// Remove an entry by `(iface, ip)`.
pub fn neigh_remove(iface: &str, ip: &[u8; 16]) -> bool {
    neigh_remove_in(iface_namespace(iface), iface, ip)
}

pub fn neigh_remove_in(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> bool {
    let removed = {
        let mut g = NEIGH.lock();
        let before = g.len();
        g.retain(|e| !e.is(net_ns_id, iface, ip));
        g.len() != before
    };
    if removed {
        crate::ipv6_stack::neighbor_failed(net_ns_id, iface, *ip);
    }
    removed
}

/// Mark an entry `Stale` if it was `Reachable` for longer than its
/// deadline (RFC 4861 §7.3.3 reachable-timer expiry).
pub fn age_tick(now_ns: u64) {
    let _ = timer_pass(now_ns);
}

/// A solicitation a neighbour is due.
#[derive(Clone, Debug)]
pub(crate) struct NeighProbe {
    pub(crate) net_ns_id: u64,
    pub(crate) iface: String,
    pub(crate) target: [u8; 16],
    /// Ask this address whether it still is the neighbour's; `None` asks the
    /// target's solicited-node group for one.
    pub(crate) mac: Option<[u8; 6]>,
    /// Ask the programs that listen instead (`neigh_app_ns`).
    pub(crate) programs: bool,
}

/// A neighbour that did not answer: its namespace, interface and address.
pub(crate) type FailedNeigh = (u64, String, [u8; 16]);

/// `neigh_timer_handler` for every neighbour whose deadline has passed: ask
/// again, or give up after as many solicitations without an answer as `*_solicit` say.
/// Listeners are told of those that are stale, asked again or given up.
/// Returns the solicitations to send, the neighbours given up and the next
/// deadline of one that waits for an answer.
pub(crate) fn timer_pass(now_ns: u64) -> (Vec<NeighProbe>, Vec<FailedNeigh>, Option<u64>) {
    let mut probes = Vec::new();
    let mut failed = Vec::new();
    let mut events = Vec::new();
    let mut next: Option<u64> = None;
    let mut wait = |deadline_ns: u64| {
        next = Some(next.map_or(deadline_ns, |at| at.min(deadline_ns)));
    };
    for e in NEIGH.lock().iter_mut() {
        let n = &mut e.neigh;
        if n.deadline_ns == 0 || matches!(n.state, NeighState::Stale | NeighState::Failed) {
            continue;
        }
        if now_ns < n.deadline_ns {
            wait(n.deadline_ns);
            continue;
        }
        if n.state == NeighState::Reachable {
            // One that has just been used is verified, another is when it is used.
            let lately = time_ns(e.net_ns_id, &n.iface, Var::DelayFirstProbeTime);
            if now_ns <= e.used_ns.saturating_add(lately) {
                wait(e.delay(now_ns));
            } else {
                e.enter(NeighState::Stale, 0, now_ns);
                events.push(e.event().held());
            }
            continue;
        }
        let is_suspected = n.state == NeighState::Delay;
        if is_suspected {
            let lately = time_ns(e.net_ns_id, &e.neigh.iface, Var::DelayFirstProbeTime);
            let since = e.unconfirmed_ns(now_ns);
            if since <= lately {
                // It is there, as whoever sends to it says.
                let ends = now_ns.saturating_add(e.reachable_ns().saturating_sub(since));
                e.enter(NeighState::Reachable, ends.max(1), now_ns);
                events.push(e.event());
                wait(ends);
                continue;
            }
            e.enter(NeighState::Probe, 0, now_ns);
            e.probes = 0;
        }
        if e.probes >= e.max_probes() {
            failed.push((e.net_ns_id, e.neigh.iface.clone(), e.neigh.ip));
            e.fail(now_ns);
            events.push(e.event().held());
            ND.add_stat(e.net_ns_id, Stat::ResFailed, 1);
            continue;
        }
        if is_suspected {
            events.push(e.event());
        }
        let next_ns = now_ns.saturating_add(retrans_ns(e.net_ns_id, &e.neigh.iface));
        e.neigh.deadline_ns = next_ns;
        probes.push(e.ask());
        wait(next_ns);
    }
    neigh_event::tell_all(&events);
    (probes, failed, next)
}

/// When `neigh_periodic_work` last drew the reachable times (`tbl->last_rand`), and how
/// often it does.
static LAST_DRAWN_NS: AtomicU64 = AtomicU64::new(0);
const DRAW_NS: u64 = 300 * 1_000_000_000;

/// `tbl->last_rand`.
pub(crate) fn drawn_ns() -> u64 {
    LAST_DRAWN_NS.load(Ordering::Relaxed)
}

/// `neigh_periodic_work`: with `gc_thresh1` neighbours or more, remove those
/// that did not answer, and those that are neither confirmed nor being asked
/// for, are no default router and have not been used for `gc_stale_time`. Removes the
/// default routers whose lifetime has ended too. Returns whether any of either is left.
pub(crate) fn gc_pass(now_ns: u64) -> bool {
    if now_ns.saturating_sub(drawn_ns()) > DRAW_NS {
        LAST_DRAWN_NS.store(now_ns, Ordering::Relaxed);
        ND.redraw_reachable_times();
    }
    ND.count_periodic_run();
    // Lock order: `ROUTERS` before `NEIGH`. Nothing else holds both.
    let mut routers = ROUTERS.lock();
    routers.retain(|e| now_ns < e.router.deadline_ns);
    let mut g = NEIGH.lock();
    // Each namespace whose table has `gc_thresh1` or more.
    let mut held: BTreeMap<u64, usize> = BTreeMap::new();
    for e in g.iter() {
        *held.entry(e.net_ns_id).or_insert(0) += 1;
    }
    held.retain(|net_ns_id, n| *n >= ND.threshold(*net_ns_id, Gc::Thresh1));
    let mut gone = TcbChunks::new();
    if !held.is_empty() {
        g.retain(|e| {
            let stays = match e.neigh.state {
                _ if !held.contains_key(&e.net_ns_id) => true,
                NeighState::Failed => false,
                NeighState::Incomplete | NeighState::Delay | NeighState::Probe => true,
                NeighState::Reachable | NeighState::Stale => {
                    e.connected(now_ns)
                        || e.idle_ns(now_ns)
                            < time_ns(e.net_ns_id, &e.neigh.iface, Var::GcStaleTime)
                        || routers
                            .iter()
                            .any(|r| e.is(r.net_ns_id, &r.router.iface, &r.router.addr))
                }
            };
            if !stays {
                gone.push(e.event().gone());
            }
            stays
        });
    }
    let is_left = !g.is_empty() || !routers.is_empty();
    drop(g);
    drop(routers);
    neigh_event::tell_soon(gone);
    is_left
}

// ── Default router list (RFC 4861 §6.3.4) ───────────────────────────

#[derive(Clone, Debug)]
pub struct DefaultRouter {
    pub iface: String,
    pub addr: [u8; 16],
    pub deadline_ns: u64,
}

#[derive(Clone, Debug)]
struct NamespacedRouter {
    net_ns_id: u64,
    router: DefaultRouter,
}

static ROUTERS: IrqSafeSpinLock<TcbVec<NamespacedRouter>> = IrqSafeSpinLock::new(TcbVec::new());

pub fn routers() -> Vec<DefaultRouter> {
    routers_in(0)
}

pub fn routers_in(net_ns_id: u64) -> Vec<DefaultRouter> {
    narf_lib::sync::snapshot_pre_reserved(
        || ROUTERS.lock(),
        |routers| routers.len(),
        |routers, listed| {
            let here = routers.iter().filter(|e| e.net_ns_id == net_ns_id);
            listed.extend(here.map(|e| e.router.clone()));
        },
    )
}

pub(super) fn router_upsert_in(net_ns_id: u64, r: DefaultRouter) {
    let mut g = lock_with_spare(|| ROUTERS.lock(), 1);
    if let Some(e) = g
        .iter_mut()
        .find(|e| e.net_ns_id == net_ns_id && e.router.iface == r.iface && e.router.addr == r.addr)
    {
        e.router.deadline_ns = r.deadline_ns;
    } else if g.try_reserve(1).is_ok() {
        // Without memory for it the next advertisement brings it again.
        g.push(NamespacedRouter {
            net_ns_id,
            router: r,
        });
    }
}

pub(super) fn router_remove_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) {
    ROUTERS.lock().retain(|e| {
        !(e.net_ns_id == net_ns_id && e.router.iface == iface && &e.router.addr == addr)
    });
}

/// `rt6_purge_dflt_routers`: the namespace has become a router. The routes that others
/// advertised go, but for those out of a device that listens to them whether or not it is a
/// router itself (`accept_ra` 2).
pub(super) fn purge_default_routers(net_ns_id: u64) {
    let listens = |iface: &str| device(iface, Key::AcceptRa) == 2;
    for r in routers_in(net_ns_id) {
        if !listens(&r.iface) {
            router_remove_in(net_ns_id, &r.iface, &r.addr);
        }
    }
    route::purge_learned_in(net_ns_id, listens);
}

// ── Outbound message builders ───────────────────────────────────────

/// Build a Router Solicitation body with a Source LL Address option.
pub fn build_rs(src_mac: [u8; 6]) -> Vec<u8> {
    let mut opts = Vec::new();
    // Source LL Address option: 1 byte type + 1 byte length (1 = 8
    // bytes) + 6-byte MAC. Total = 8 bytes — meets the "length in
    // 8-byte units" invariant.
    let mut data = Vec::with_capacity(6);
    data.extend_from_slice(&src_mac);
    let _ = append_nd_option(&mut opts, ND_OPT_SOURCE_LINK_LAYER_ADDR, &data);
    router_solicitation(&opts)
}

/// Build a Neighbor Solicitation body targeting `target`, including a
/// Source LL Address option.
pub fn build_ns(target: [u8; 16], src_mac: [u8; 6]) -> Vec<u8> {
    let mut opts = Vec::new();
    let mut data = Vec::with_capacity(6);
    data.extend_from_slice(&src_mac);
    let _ = append_nd_option(&mut opts, ND_OPT_SOURCE_LINK_LAYER_ADDR, &data);
    neighbor_solicitation(target, &opts)
}

/// Build a DAD-style Neighbor Solicitation. The source LL Address
/// option is omitted (RFC 4862 §5.4.2) so a receiver knows the sender
/// has no assigned address yet.
pub fn build_dad_ns(target: [u8; 16]) -> Vec<u8> {
    neighbor_solicitation(target, &[])
}

/// [`build_dad_ns`] with a Nonce option (RFC 7527), by which the sender knows
/// its probe again.
pub(crate) fn build_dad_ns_nonce(target: [u8; 16], nonce: [u8; 6]) -> Vec<u8> {
    let mut opts = Vec::new();
    let _ = append_nd_option(&mut opts, pkt_ipv6::ND_OPT_NONCE, &nonce);
    neighbor_solicitation(target, &opts)
}

/// Build an unsolicited Neighbor Advertisement body (RFC 4861
/// §7.2.6): Solicited clear, Override set, Router clear (host),
/// Target LL Address option = our MAC. The caller multicasts it to
/// ff02::1 with hop limit 255 and source = `target`.
pub fn build_unsolicited_na(target: [u8; 16], src_mac: [u8; 6]) -> Vec<u8> {
    advertisement(NA_FLAG_OVERRIDE, target, Some(src_mac))
}

/// `ndisc_send_na`: an advertisement of `target` with `flags`, and with the hardware
/// address `lladdr`.
pub(super) fn advertisement(flags: u32, target: [u8; 16], lladdr: Option<[u8; 6]>) -> Vec<u8> {
    let mut opts = Vec::new();
    if let Some(lladdr) = lladdr {
        let _ = append_nd_option(&mut opts, ND_OPT_TARGET_LINK_LAYER_ADDR, &lladdr);
    }
    neighbor_advertisement(flags, target, &opts)
}

/// `ndisc_send_unsol_na`: the unsolicited advertisement of an address of `iface`. An
/// optimistic one (RFC 4429) overrides nothing.
pub(crate) fn own_unsolicited_na(
    net_ns_id: u64,
    iface: &str,
    target: [u8; 16],
    src_mac: [u8; 6],
) -> Vec<u8> {
    let mut flags = router_flag(iface);
    if !addrs::is_optimistic(net_ns_id, iface, &target) {
        flags |= NA_FLAG_OVERRIDE;
    }
    advertisement(flags, target, Some(src_mac))
}

fn router_flag(iface: &str) -> u32 {
    if narf_lib::sysctl::ipv6::device_forwarding(iface) {
        pkt_ipv6::NA_FLAG_ROUTER
    } else {
        0
    }
}

/// Build a Neighbor Advertisement body for `target` with the S/O
/// flags set (Solicited + Override). Includes a Target LL Address
/// option.
pub fn build_na(target: [u8; 16], src_mac: [u8; 6], router: bool) -> Vec<u8> {
    let mut flags = NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE;
    if router {
        flags |= pkt_ipv6::NA_FLAG_ROUTER;
    }
    advertisement(flags, target, Some(src_mac))
}

// ── Inbound dispatch ────────────────────────────────────────────────

/// Result of dispatching an inbound ICMPv6 ND message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NdRxResult {
    /// Caller should emit this ICMPv6 body in reply, addressed as
    /// carried: `src_ip` is the advertisement's IPv6 source (the
    /// target address), `dst_ip` its IPv6 destination (the
    /// solicitation's source, or ff02::1 for a DAD probe from `::`),
    /// and `dst_mac` the link-layer destination when the solicitation
    /// supplied it (Source LL Address option). `dst_mac: None` means
    /// the transmit path resolves the MAC via the neighbor cache, or
    /// maps it for a multicast `dst_ip`.
    SendBody {
        body: Vec<u8>,
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        dst_mac: Option<[u8; 6]>,
    },
    /// State updated; no reply needed.
    Updated,
    /// Message ignored.
    Ignored,
    /// DAD-relevant: the address we were tentatively claiming was
    /// already in use. Caller drops the address.
    DadConflict([u8; 16]),
}

/// Process an inbound Neighbor Solicitation. If the `target` matches
/// one of *our* iface addresses, emit a Neighbor Advertisement.
/// `src_ip` is the solicitation's IPv6 source: `::` marks a DAD probe
/// (RFC 4861 §7.2.4 — the reply is then Solicited-clear, multicast to
/// ff02::1); anything else gets a solicited unicast NA.
pub fn on_ns(
    iface: &str,
    src_ip: [u8; 16],
    src_mac_opt: Option<[u8; 6]>,
    body: &[u8],
) -> NdRxResult {
    let net_ns_id = iface_namespace(iface);
    on_ns_in(net_ns_id, iface, src_ip, src_mac_opt, true, body)
}

/// [`on_ns`] on a device of namespace `net_ns_id` (`ndisc_recv_ns`). `to_group` is
/// whether the solicitation came to a multicast address: whoever sent it to our own knows
/// our hardware address.
pub(crate) fn on_ns_in(
    net_ns_id: u64,
    iface: &str,
    src_ip: [u8; 16],
    src_mac_opt: Option<[u8; 6]>,
    to_group: bool,
    body: &[u8],
) -> NdRxResult {
    // RFC 4861 §7.1.1: ICMP Code must be 0 and the Target Address must not
    // be multicast; nor is a source ever (RFC 4291 §2.7).
    if body.len() < 24
        || body[0] != ICMPV6_NEIGHBOR_SOLICITATION
        || body[1] != 0
        || src_ip[0] == 0xFF
    {
        return NdRxResult::Ignored;
    }
    let mut target = [0u8; 16];
    target.copy_from_slice(&body[8..24]);
    if target[0] == 0xFF {
        return NdRxResult::Ignored;
    }
    let Ok(sll) = lladdr_option(&body[24..], ND_OPT_SOURCE_LINK_LAYER_ADDR) else {
        return NdRxResult::Ignored;
    };
    let dad = src_ip == [0; 16];
    // RFC 4861 §7.1.1: a solicitation from `::` carries no Source LL
    // Address option.
    if dad && sll.is_some() {
        return NdRxResult::Ignored;
    }
    let addrs = addrs::list_iface_in(net_ns_id, iface);
    if let Some(local) = addrs.iter().find(|a| a.addr == target) {
        use super::addrs::AddrState;
        if local.state == AddrState::Duplicate {
            // It is the other node's to answer for.
            return NdRxResult::Ignored;
        }
        let optimistic = addrs::is_optimistic(net_ns_id, iface, &target);
        if local.state == AddrState::Tentative && (dad || !optimistic) {
            // A peer's DAD probe for the same address is a conflict; our own
            // that the link returned is not, and any other solicitation is
            // not answered while our own DAD runs (RFC 4862 §5.4.3), but for an
            // optimistic address (RFC 4429).
            let returned = iter_nd_options(&body[24..])
                .find(|opt| opt.typ == pkt_ipv6::ND_OPT_NONCE)
                .is_some_and(|opt| addrs::is_own_probe(net_ns_id, iface, &target, opt.data));
            return if dad && !returned {
                NdRxResult::DadConflict(target)
            } else {
                NdRxResult::Ignored
            };
        }
        // It's our final address; reply with an NA. The body carries
        // our real MAC in the Target LL Address option (an unregistered
        // iface keeps the old [0; 6] placeholder — only test fixtures
        // hit that path).
        let mac = crate::iface::lookup_in(net_ns_id, iface)
            .map(|snap| snap.mac)
            .unwrap_or([0; 6]);
        if dad {
            // DAD probe from a peer claiming our address (RFC 4861
            // §7.2.4): Solicited clear, multicast to the all-nodes
            // address. The peer's DAD fails on receipt.
            return NdRxResult::SendBody {
                body: own_unsolicited_na(net_ns_id, iface, target, mac),
                src_ip: target,
                dst_ip: super::addrs::ALL_NODES_MULTICAST,
                dst_mac: None,
            };
        }
        // RFC 4861 §7.2.3: remember who asks, the packets they are about to
        // send have to be answered.
        count_question(net_ns_id, to_group);
        if sll.is_some() {
            heard_solicitation(net_ns_id, iface, src_ip, sll);
        }
        // Solicited NA (RFC 4861 §7.2.4), unicast to the solicitation's
        // source: with our hardware address, which overrides another, where
        // the solicitation was sent to a group (`inc`), and with the address
        // always where `force_tllao` asks for that. The link-layer
        // destination is the Source LL Address option when present;
        // otherwise the transmit path resolves it via the neighbor
        // cache (queueing + soliciting when it is not there yet).
        let mut flags = NA_FLAG_SOLICITED | router_flag(iface);
        if to_group && !optimistic {
            flags |= NA_FLAG_OVERRIDE;
        }
        let tllao = to_group || device_in(net_ns_id, iface, Key::ForceTllao) != 0;
        return NdRxResult::SendBody {
            body: advertisement(flags, target, tllao.then_some(mac)),
            src_ip: target,
            dst_ip: src_ip,
            dst_mac: sll.or(src_mac_opt),
        };
    }
    let asked = super::pneigh::Asked {
        source: src_ip,
        target,
        lladdr: sll.or(src_mac_opt),
        to_group,
    };
    super::pneigh::asked(net_ns_id, iface, asked)
}

/// Somebody asks for an address of this host, `to_group` or where it knows it.
pub(super) fn count_question(net_ns_id: u64, to_group: bool) {
    let stat = if to_group {
        Stat::RcvProbesMcast
    } else {
        Stat::RcvProbesUcast
    };
    ND.add_stat(net_ns_id, stat, 1);
}

/// `ndisc_update` with what a solicitation said of `source`, who sent it.
pub(super) fn heard_solicitation(
    net_ns_id: u64,
    iface: &str,
    source: [u8; 16],
    lladdr: Option<[u8; 6]>,
) {
    neigh_update_in(
        net_ns_id,
        iface,
        source,
        NeighUpdate {
            lladdr,
            confirmed: false,
            replace: true,
            router: None,
            create: true,
        },
    );
}

/// Process an inbound Neighbor Advertisement (`ndisc_recv_na`): update the
/// neighbor cache entry of its target, which is the sender itself. A target that is not
/// in the cache is not added; if it was tentative-DAD, signal `DadConflict`.
pub fn on_na(iface: &str, body: &[u8]) -> NdRxResult {
    let sender: Option<[u8; 16]> = body.get(8..24).and_then(|target| target.try_into().ok());
    on_na_in(
        iface_namespace(iface),
        iface,
        sender.unwrap_or_default(),
        body,
    )
}

/// [`on_na`] on a device of namespace `net_ns_id`, from `src_ip`.
pub(crate) fn on_na_in(net_ns_id: u64, iface: &str, src_ip: [u8; 16], body: &[u8]) -> NdRxResult {
    // RFC 4861 §7.1.2: ICMP Code must be 0 and the Target Address must not
    // be multicast.
    if body.len() < 24 || body[0] != ICMPV6_NEIGHBOR_ADVERTISEMENT || body[1] != 0 {
        return NdRxResult::Ignored;
    }
    let mut target = [0u8; 16];
    target.copy_from_slice(&body[8..24]);
    if target[0] == 0xFF {
        return NdRxResult::Ignored;
    }
    let flags = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    // 802.11 without trust among its stations: nobody but who is asked may say
    // where an address is.
    if flags & NA_FLAG_SOLICITED == 0 && device_in(net_ns_id, iface, Key::DropUnsolicitedNa) != 0 {
        return NdRxResult::Ignored;
    }
    let Ok(tll) = lladdr_option(&body[24..], ND_OPT_TARGET_LINK_LAYER_ADDR) else {
        return NdRxResult::Ignored;
    };
    // DAD: if target is one of our Tentative addresses, the peer
    // already owns it — drop our claim.
    let addrs = addrs::list_iface_in(net_ns_id, iface);
    if let Some(local) = addrs.iter().find(|a| a.addr == target) {
        use super::addrs::AddrState;
        if local.state == AddrState::Tentative {
            return NdRxResult::DadConflict(target);
        }
        // Our own address is no neighbour of ours.
        return NdRxResult::Ignored;
    }
    // Our own answer for a proxy neighbour of this device says nothing of the node, which
    // may be there and have answered itself.
    let own = tll.is_some() && tll == crate::iface::mac_in(net_ns_id, iface);
    if own
        && all(net_ns_id, Key::Forwarding) != 0
        && super::pneigh::is_proxied(net_ns_id, iface, &target)
    {
        return NdRxResult::Ignored;
    }
    let known = neigh_update_in(
        net_ns_id,
        iface,
        target,
        NeighUpdate {
            lladdr: tll,
            confirmed: flags & NA_FLAG_SOLICITED != 0,
            replace: flags & NA_FLAG_OVERRIDE != 0,
            router: Some(flags & pkt_ipv6::NA_FLAG_ROUTER != 0),
            create: false,
        },
    ) || (tll.is_some()
        && takes_untracked(net_ns_id, iface, &src_ip)
        && !is_known(net_ns_id, iface, &target)
        // RFC 9131: a router enters a neighbour that says who it is unasked, to be
        // able to reach it with the first packet.
        && neigh_update_in(
            net_ns_id,
            iface,
            target,
            NeighUpdate {
                lladdr: tll,
                confirmed: false,
                replace: true,
                router: Some(flags & pkt_ipv6::NA_FLAG_ROUTER != 0),
                create: true,
            },
        ));
    // RFC 4861 §7.2.5: a router that says that it is none any more, at the
    // address we know or from now on know for it, is no default router.
    if known && flags & pkt_ipv6::NA_FLAG_ROUTER == 0 && has_address(net_ns_id, iface, &target, tll)
    {
        router_remove_in(net_ns_id, iface, &src_ip);
        route::clean_tohost_in(net_ns_id, iface, &src_ip);
    }
    if known {
        NdRxResult::Updated
    } else {
        NdRxResult::Ignored
    }
}

/// `accept_untracked_na`: whether `iface`, a router, enters neighbours that it has not
/// asked for: 1 for all, 2 for those that send from a prefix of the device.
fn takes_untracked(net_ns_id: u64, iface: &str, src_ip: &[u8; 16]) -> bool {
    if device_in(net_ns_id, iface, Key::Forwarding) == 0 {
        return false;
    }
    match device_in(net_ns_id, iface, Key::AcceptUntrackedNa) {
        1 => true,
        // `ipv6_chk_prefix`.
        2 => addrs::list_iface_in(net_ns_id, iface)
            .iter()
            .any(|a| a.prefix_len != 0 && route::match_prefix(&a.addr, src_ip, a.prefix_len)),
        _ => false,
    }
}

pub(super) fn is_known(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> bool {
    NEIGH.lock().iter().any(|e| e.is(net_ns_id, iface, ip))
}

/// `ndisc_recv_rs`: a router remembers the host that asks for its advertisement.
pub(crate) fn on_rs_in(net_ns_id: u64, iface: &str, src_ip: [u8; 16], body: &[u8]) {
    if body.len() < 8 || body[1] != 0 || src_ip == [0; 16] {
        return;
    }
    if device_in(net_ns_id, iface, Key::Forwarding) == 0 {
        return;
    }
    if let Ok(Some(lladdr)) = lladdr_option(&body[8..], ND_OPT_SOURCE_LINK_LAYER_ADDR) {
        neigh_update_in(
            net_ns_id,
            iface,
            src_ip,
            NeighUpdate {
                lladdr: Some(lladdr),
                confirmed: false,
                replace: true,
                router: Some(false),
                create: true,
            },
        );
    }
}

/// The link-layer address of a neighbour that has a valid one (`NUD_VALID`).
pub(super) fn known_address(net_ns_id: u64, iface: &str, ip: &[u8; 16]) -> Option<[u8; 6]> {
    let neighbours = NEIGH.lock();
    let neighbour = neighbours.iter().find(|e| e.is(net_ns_id, iface, ip))?;
    neighbour.neigh.mac
}

/// Whether the link-layer address of a neighbour is known, and is `mac` if one
/// is given.
fn has_address(net_ns_id: u64, iface: &str, ip: &[u8; 16], mac: Option<[u8; 6]>) -> bool {
    NEIGH
        .lock()
        .iter()
        .find(|e| e.is(net_ns_id, iface, ip))
        .and_then(|e| e.neigh.mac)
        .is_some_and(|known| mac.is_none_or(|mac| mac == known))
}

/// `ndisc_opt_addr_data`: the Ethernet address in the first option of type
/// `typ`, if there is one. An option of another length makes the message
/// invalid.
pub(super) fn lladdr_option(options: &[u8], typ: u8) -> Result<Option<[u8; 6]>, ()> {
    match iter_nd_options(options).find(|opt| opt.typ == typ) {
        Some(opt) => opt.data.try_into().map(Some).map_err(|_| ()),
        None => Ok(None),
    }
}

pub(super) fn is_link_local(addr: &[u8; 16]) -> bool {
    addr[0] == 0xFE && addr[1] & 0xC0 == 0x80
}

/// `ndisc_router_discovery`: the router `router` is on the link of `iface`, with the
/// hardware address `lladdr`.
pub(super) fn heard_router(net_ns_id: u64, iface: &str, router: [u8; 16], lladdr: [u8; 6]) {
    neigh_update_in(
        net_ns_id,
        iface,
        router,
        NeighUpdate {
            lladdr: Some(lladdr),
            confirmed: false,
            replace: true,
            router: Some(true),
            create: true,
        },
    );
}

/// Process an inbound Redirect from `src_ip` (RFC 4861 §8, Linux
/// `ndisc_redirect_rcv` and `rt6_do_redirect`). The body layout is:
/// 4 bytes reserved + 16 bytes target + 16 bytes destination.
pub fn on_redirect(iface: &str, src_ip: [u8; 16], body: &[u8]) -> NdRxResult {
    on_redirect_in(iface_namespace(iface), iface, src_ip, body)
}

pub fn on_redirect_in(net_ns_id: u64, iface: &str, src_ip: [u8; 16], body: &[u8]) -> NdRxResult {
    // RFC 4861 §8.1: ICMP Code must be 0, and routers send from their
    // link-local address.
    if body.len() < 40 || body[0] != ICMPV6_REDIRECT || body[1] != 0 || !is_link_local(&src_ip) {
        return NdRxResult::Ignored;
    }
    let mut target = [0u8; 16];
    let mut dest = [0u8; 16];
    target.copy_from_slice(&body[8..24]);
    dest.copy_from_slice(&body[24..40]);
    // The target is another router, by its link-local address, or the
    // destination itself.
    let on_link = target == dest;
    if dest[0] == 0xFF || (!on_link && !is_link_local(&target)) {
        return NdRxResult::Ignored;
    }
    // Routers do not take redirects (RFC 4861 §8.3).
    if narf_lib::sysctl::ipv6::device_forwarding(iface)
        || !narf_lib::sysctl::ipv6::accept_redirects(iface)
    {
        return NdRxResult::Ignored;
    }
    let Ok(tll) = lladdr_option(&body[40..], ND_OPT_TARGET_LINK_LAYER_ADDR) else {
        return NdRxResult::Ignored;
    };
    if !route::redirect_in(net_ns_id, iface, src_ip, dest, target) {
        return NdRxResult::Ignored;
    }
    // "Redirect received -> path was valid."
    neigh_confirm(net_ns_id, iface, &src_ip);
    if tll.is_some() {
        neigh_update_in(
            net_ns_id,
            iface,
            target,
            NeighUpdate {
                lladdr: tll,
                confirmed: false,
                replace: true,
                router: (!on_link).then_some(true),
                create: true,
            },
        );
    }
    NdRxResult::Updated
}

/// Compute the solicited-node multicast for `target` (re-export for
/// the caller's convenience).
pub fn snm(target: &[u8; 16]) -> [u8; 16] {
    solicited_node_multicast(target)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    NEIGH.lock().clear();
    ROUTERS.lock().clear();
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    NEIGH.lock().retain(|entry| entry.net_ns_id != net_ns_id);
    ROUTERS.lock().retain(|entry| entry.net_ns_id != net_ns_id);
    super::pneigh::remove_namespace(net_ns_id);
}

/// `neigh_ifdown`: forget the neighbours and routers of `iface`, which was set
/// down, and what waited for an answer.
pub(crate) fn device_down(net_ns_id: u64, iface: &str) {
    let of_device = |ns: u64, name: &str| ns == net_ns_id && name == iface;
    forget_where(|entry| of_device(entry.net_ns_id, &entry.neigh.iface));
    ROUTERS
        .lock()
        .retain(|entry| !of_device(entry.net_ns_id, &entry.router.iface));
    super::pneigh::device_down(net_ns_id, iface);
    if iface != "lo" {
        crate::ipv6_stack::remove_interface(iface);
    }
}

/// `neigh_changeaddr`, `neigh_carrier_down`: forget the neighbours of `iface`, those that
/// were entered for ever too with `permanent`, and what waited for their answer.
pub(crate) fn forget_neighbours(net_ns_id: u64, iface: &str, permanent: bool) {
    forget_where(|e| {
        let is_here = e.net_ns_id == net_ns_id && e.neigh.iface == iface;
        is_here && (permanent || !e.is_permanent())
    });
    if iface != "lo" {
        crate::ipv6_stack::remove_interface(iface);
    }
}

/// Forget the neighbours and routers of an interface that is unregistered.
pub(crate) fn remove_interface(iface: &str) {
    forget_where(|entry| entry.neigh.iface == iface);
    ROUTERS.lock().retain(|entry| entry.router.iface != iface);
    super::pneigh::remove_interface(iface);
}
