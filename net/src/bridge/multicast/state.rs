// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a bridge knows of multicast groups, and the timers of it: `struct net_bridge_mcast`,
//! `struct net_bridge_mdb_entry`, `struct net_bridge_port_group` and
//! `struct net_bridge_group_src` of v7.4. The functions run with the lock of [`super::Mdb`]
//! held and touch no device: who is to be told of a change, and which queries go out, is
//! noted for [`super::Mdb`].
//!
//! A timer is the time at which it is over, `None` while it does not run.

use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbVec;
use narf_memory::{SockMemcg, PAGE_SIZE};

use super::hosts::Hosts;
use super::settings::Settings;
use super::{Address, Event, Group, Refused, Shown, ALL_HOSTS, ALL_NODES};
use crate::bridge::{port, Port, BR_STATE_BLOCKING, BR_STATE_DISABLED};
use crate::iface::DevUid;
use crate::tcb_map::TcbMap;

/// Timers are over together, this long after their time at most, as those of the timer wheel
/// are: however many there are, it is looked for them that seldom.
const TICK_MS: u64 = 64;
/// No timer runs longer, whatever an administrator sets.
const LONGEST_MS: u64 = 1 << 48;
const NEVER: u64 = u64::MAX;
/// So many groups end while the lock is held once; the others follow at once.
const BATCH: usize = 256;
/// `BR_MULTICAST_QUERY_QUEUE_LEN_MAX`.
const QUEUE_MAX: u32 = 1000;
/// `PG_SRC_ENT_LIMIT`.
pub(crate) const SOURCES_MAX: usize = 32;

/// `MDB_PG_FLAGS_*`.
pub(crate) const PERMANENT: u8 = 1 << 0;
pub(crate) const FAST_LEAVE: u8 = 1 << 2;
pub(crate) const STAR_EXCL: u8 = 1 << 3;
pub(crate) const BLOCKED: u8 = 1 << 4;
/// `BR_SGRP_F_*`.
const SRC_DELETE: u8 = 1 << 0;
const SRC_SEND: u8 = 1 << 1;
const SRC_INSTALLED: u8 = 1 << 2;
const SRC_USER_ADDED: u8 = 1 << 3;
const SRC_NEW: u8 = 1 << 4;
/// `RTPROT_KERNEL`.
pub(crate) const RTPROT_KERNEL: u8 = 2;

/// `MDB_RTR_TYPE_*`.
pub(super) const ROUTER_DISABLED: u8 = 0;
pub(super) const ROUTER_TEMP_QUERY: u8 = 1;
pub(super) const ROUTER_PERM: u8 = 2;
pub(super) const ROUTER_TEMP: u8 = 3;

/// The records of a report (`IGMPV3_MODE_IS_INCLUDE` and on, which are those of MLD too).
const IS_INCLUDE: u8 = 1;
const IS_EXCLUDE: u8 = 2;
const TO_INCLUDE: u8 = 3;
pub(super) const TO_EXCLUDE: u8 = 4;
const ALLOW_NEW: u8 = 5;
const BLOCK_OLD: u8 = 6;

/// `eth_broadcast_addr(p->eth_addr)`: no host in particular.
pub(super) const NO_HOST: [u8; 6] = [0xff; 6];

/// `MCAST_EXCLUDE`, `MCAST_INCLUDE`: every source but those of a list, or those alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Exclude,
    Include,
}

#[derive(Debug)]
pub(super) struct Clock {
    pub(super) now: u64,
    /// No timer is over before.
    next: u64,
}

impl Clock {
    /// When a timer that runs for `delay_ms` from now is over.
    pub(super) fn due(&self, delay_ms: u64) -> u64 {
        (self.now + delay_ms.clamp(1, LONGEST_MS)).next_multiple_of(TICK_MS)
    }

    /// `mod_timer(timer, jiffies + delay)`.
    pub(super) fn after(&mut self, delay_ms: u64) -> Option<u64> {
        let due = self.due(delay_ms);
        self.next = self.next.min(due);
        Some(due)
    }

    /// `mod_timer(timer, expires)`, which is at once for what has passed.
    fn at(&mut self, until: Option<u64>) -> Option<u64> {
        match until {
            Some(until) => {
                self.next = self.next.min(until);
                Some(until)
            }
            None => self.after(0),
        }
    }

    pub(super) fn left(&self, until: Option<u64>) -> u64 {
        until.map_or(0, |until| until.saturating_sub(self.now))
    }
}

/// `struct net_bridge_group_src`.
#[derive(Clone, Debug)]
struct Source {
    addr: Address,
    /// It is wanted until then. `None` in a group that everything but its sources is wanted
    /// of: this one is not.
    until: Option<u64>,
    flags: u8,
    /// `src_query_rexmit_cnt`.
    asks: u32,
}

/// `struct net_bridge_port_group`: a port that wants a group.
#[derive(Debug)]
struct Member {
    port: DevUid,
    /// The host that wants it, which counts where the port has `mcast_to_unicast`.
    mac: [u8; 6],
    flags: u8,
    mode: Mode,
    protocol: u8,
    until: Option<u64>,
    /// `rexmit_timer`, `grp_query_rexmit_cnt`.
    again: Option<u64>,
    asks: u32,
    sources: TcbVec<Source>,
    hosts: Hosts,
}

impl Member {
    fn next(&self) -> u64 {
        let sources = self.sources.iter().filter_map(|s| s.until);
        let own = [self.until, self.again].into_iter().flatten();
        sources
            .chain(own)
            .min()
            .unwrap_or(NEVER)
            .min(self.hosts.next())
    }
}

/// `struct net_bridge_mdb_entry`.
#[derive(Debug, Default)]
struct Entry {
    host_joined: bool,
    host_until: Option<u64>,
    members: TcbVec<Member>,
}

impl Entry {
    fn next(&self) -> u64 {
        let members = self.members.iter().map(Member::next).min();
        let host = self.host_until.unwrap_or(NEVER);
        members.unwrap_or(NEVER).min(host)
    }

    fn is_empty(&self) -> bool {
        !self.host_joined && self.members.is_empty()
    }
}

/// `struct bridge_mcast_own_query`.
#[derive(Clone, Copy, Debug, Default)]
struct Asking {
    /// `startup_sent`.
    sent: u32,
    at: Option<u64>,
}

/// `struct bridge_mcast_querier`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Querier {
    pub(super) addr: Address,
    /// [`DevUid::NONE`] for the bridge itself.
    pub(super) port: DevUid,
}

/// `struct net_bridge_mcast_port`, with what the port has of `struct net_bridge_port`.
#[derive(Debug)]
pub(super) struct Context {
    uid: DevUid,
    state: u8,
    fast_leave: bool,
    to_unicast: bool,
    /// `multicast_router`.
    pub(super) router: u8,
    /// It is in `ip4_mc_router_list`, `ip6_mc_router_list`.
    is_router: [bool; 2],
    router_until: [Option<u64>; 2],
    own: [Asking; 2],
    /// `mdb_n_entries`, `mdb_max_entries`.
    pub(super) groups: u32,
    pub(super) groups_max: u32,
    /// `multicast_eht_hosts_cnt`, `multicast_eht_hosts_limit`.
    pub(super) hosts: u32,
    pub(super) hosts_max: u32,
    pub(super) counts: super::stats::Counts,
    /// Queries that wait to go out.
    waiting: u32,
}

/// A port in a group, which the host counts for where the port has `mcast_to_unicast`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Key {
    pub(super) group: Group,
    pub(super) port: DevUid,
    pub(super) mac: [u8; 6],
}

impl Key {
    fn of_source(&self, source: Address) -> Self {
        Self {
            group: Group {
                source: Some(source),
                ..self.group
            },
            ..*self
        }
    }
}

/// A query that is to go out of a port, or up to the bridge device for [`DevUid::NONE`].
#[derive(Debug)]
pub(super) struct Query {
    pub(super) port: DevUid,
    pub(super) to: Address,
    /// The one that it is about, or any.
    pub(super) group: Address,
    pub(super) sources: TcbVec<Address>,
    pub(super) suppress: bool,
    /// It has the layout for sources: version 3 of IGMP, 2 of MLD.
    pub(super) by_source: bool,
    pub(super) delay_ms: u64,
    pub(super) interval_ms: u64,
}

/// What an administrator wants a port, or the host, to be in (`struct br_mdb_config`).
#[derive(Debug)]
pub(crate) struct Config<'a> {
    pub(crate) group: Group,
    pub(crate) port: DevUid,
    pub(crate) permanent: bool,
    pub(crate) replace: bool,
    pub(crate) mode: Mode,
    pub(crate) protocol: u8,
    pub(crate) sources: &'a [Address],
}

/// An errno, and what is said of it.
pub(crate) type Failed = (i32, &'static str);

/// What `RTM_DELMDB` with `NLM_F_BULK` ends (`struct br_mdb_flush_desc`): 0 is any.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Flush {
    /// `None` for a port that the bridge does not have.
    pub(crate) port: Option<DevUid>,
    pub(crate) of_port: bool,
    pub(crate) vid: u16,
    pub(crate) protocol: u8,
    pub(crate) permanent: bool,
    pub(crate) by_state: bool,
}

/// What the groups of a bridge take: whole pages, charged to the memory cgroup of who made the
/// bridge, whatever hosts report the groups. `mcast_hash_max` is the limit of each bridge
/// alone, and `memory.max` that of all that somebody makes.
#[derive(Debug)]
struct Memory {
    payer: SockMemcg,
    pages: u32,
}

impl Default for Memory {
    fn default() -> Self {
        Self {
            payer: SockMemcg::current(),
            pages: 0,
        }
    }
}

impl Memory {
    /// The pages of `groups` groups, each with a member.
    fn pages_of(groups: usize) -> u32 {
        const GROUP: usize = size_of::<Group>() + size_of::<Entry>() + size_of::<Member>();
        (groups * GROUP).div_ceil(PAGE_SIZE as usize) as u32
    }

    /// Whether there is room for `groups` groups.
    fn take(&mut self, groups: usize) -> bool {
        let more = Self::pages_of(groups).saturating_sub(self.pages);
        let has_room = self.payer.charge(more, false);
        if has_room {
            self.pages += more;
        }
        has_room
    }

    /// `groups` groups are left.
    fn keep(&mut self, groups: usize) {
        let less = self.pages.saturating_sub(Self::pages_of(groups));
        self.payer.uncharge(less);
        self.pages -= less;
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        self.payer.uncharge(self.pages);
    }
}

#[derive(Debug)]
pub(super) struct State {
    pub(super) clock: Clock,
    pub(super) set: Settings,
    /// `netif_running(br->dev)`.
    pub(super) running: bool,
    /// `BROPT_HAS_IPV6_ADDR`: queries for IPv6 have an address to come from.
    pub(super) has_ipv6: bool,
    groups: TcbMap<Group, Entry>,
    /// There may be groups that nobody is in.
    emptied: bool,
    ports: TcbVec<Context>,
    /// The bridge device's own, for IPv4 and IPv6: `ip4_own_query`, `ip4_other_query.timer`
    /// and its `delay_timer`, `ip4_querier`, `ip4_mc_router_timer`.
    own: [Asking; 2],
    pub(super) other: [Option<u64>; 2],
    delay: [Option<u64>; 2],
    pub(super) queriers: [Querier; 2],
    router_until: [Option<u64>; 2],
    pub(super) counts: super::stats::Counts,
    pub(super) events: TcbVec<Event>,
    queries: TcbVec<Query>,
    waiting: u32,
    /// The time that the kernel's timer runs until, as far as it is known here.
    armed: u64,
    memory: Memory,
}

const NOBODY: [Querier; 2] = [
    Querier {
        addr: Address::V4([0; 4]),
        port: DevUid::NONE,
    },
    Querier {
        addr: Address::V6([0; 16]),
        port: DevUid::NONE,
    },
];

impl State {
    pub(super) fn new() -> Self {
        Self {
            clock: Clock {
                now: 0,
                next: NEVER,
            },
            set: Settings::default(),
            running: false,
            has_ipv6: true,
            groups: TcbMap::new(),
            emptied: false,
            ports: TcbVec::new(),
            own: [Asking::default(); 2],
            other: [None; 2],
            delay: [None; 2],
            queriers: NOBODY,
            router_until: [None; 2],
            counts: Default::default(),
            events: TcbVec::new(),
            queries: TcbVec::new(),
            waiting: 0,
            armed: NEVER,
            memory: Memory::default(),
        }
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn charged(&self) -> u32 {
        self.memory.pages
    }

    /// It is `now`: what was over before has happened.
    pub(super) fn begin(&mut self, now: u64) {
        self.clock.now = self.clock.now.max(now);
        if self.clock.next <= self.clock.now {
            self.run();
        }
    }

    /// The end of what [`Self::begin`] began: a time that the kernel's timer is to run until,
    /// where it does not yet.
    pub(super) fn end(&mut self) -> Option<u64> {
        if core::mem::take(&mut self.emptied) {
            self.groups.retain(|_, entry| !entry.is_empty());
        }
        self.memory.keep(self.groups.len());
        if self.armed <= self.clock.now {
            self.armed = NEVER;
        }
        let next = self.clock.next;
        (next < self.armed).then(|| {
            self.armed = next;
            next
        })
    }

    pub(super) fn has_queries(&self) -> bool {
        !self.queries.is_empty()
    }

    pub(super) fn take_queries(&mut self) -> TcbVec<Query> {
        self.waiting = 0;
        for context in self.ports.iter_mut() {
            context.waiting = 0;
        }
        core::mem::take(&mut self.queries)
    }

    /// The next time that a timer is over.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn next(&self) -> Option<u64> {
        Some(self.clock.next).filter(|next| *next != NEVER)
    }

    // ── Ports ───────────────────────────────────────────────────────────

    pub(super) fn context(&self, port: DevUid) -> Option<&Context> {
        self.ports.iter().find(|p| p.uid == port)
    }

    pub(super) fn context_mut(&mut self, port: DevUid) -> Option<&mut Context> {
        self.ports.iter_mut().find(|p| p.uid == port)
    }

    /// `br_multicast_ctx_should_use`: what comes from there counts. A port that has left the
    /// bridge is not known any more.
    fn is_usable(&self, port: DevUid) -> bool {
        let enabled = |p: &Context| p.state != BR_STATE_DISABLED;
        self.running && (port == DevUid::NONE || self.context(port).is_some_and(enabled))
    }

    /// The bridge is up or not, and has `ports`: `br_multicast_add_port`,
    /// `br_multicast_del_port`, `br_multicast_open`, `br_multicast_stop`, and for the ports
    /// of `disabled` `br_multicast_disable_port`. With `selected` the states of the ports were
    /// decided anew, and `br_multicast_enable_port` follows for each that is not blocked.
    pub(super) fn sync<'a>(
        &mut self,
        up: bool,
        ports: impl Iterator<Item = &'a Port> + Clone,
        disabled: &[DevUid],
        selected: bool,
    ) {
        let gone = |p: &Context| ports.clone().all(|port| port.uid != p.uid);
        let gone: Vec<DevUid> = self
            .ports
            .iter()
            .filter(|p| gone(p))
            .map(|p| p.uid)
            .collect();
        for uid in gone {
            self.disable_port(uid, true);
            self.ports.retain(|p| p.uid != uid);
        }
        for uid in disabled {
            self.disable_port(*uid, false);
        }
        let opens = up && !self.running;
        if opens {
            self.running = true;
            // Those of the groups that stood still while the bridge was down.
            self.clock.next = self.clock.now;
        }
        for port in ports {
            if self.context(port.uid).is_none() {
                self.ports.push(Context {
                    uid: port.uid,
                    state: BR_STATE_DISABLED,
                    fast_leave: false,
                    to_unicast: false,
                    router: ROUTER_TEMP_QUERY,
                    is_router: [false; 2],
                    router_until: [None; 2],
                    own: [Asking::default(); 2],
                    groups: 0,
                    groups_max: 0,
                    hosts: 0,
                    hosts_max: super::settings::HOSTS_DEFAULT,
                    counts: Default::default(),
                    waiting: 0,
                });
            }
            if let Some(context) = self.context_mut(port.uid) {
                context.state = port.state;
                context.fast_leave = port.has(port::BR_MULTICAST_FAST_LEAVE);
                context.to_unicast = port.has(port::BR_MULTICAST_TO_UNICAST);
            }
        }
        if selected {
            self.enable_ports();
        }
        if opens {
            self.open();
        }
        if !up && self.running {
            self.running = false;
            (self.own, self.other, self.delay) = Default::default();
            self.router_until = [None; 2];
        }
    }

    /// `__br_multicast_open`.
    fn open(&mut self) {
        for family in 0..2 {
            self.open_query(family);
        }
    }

    /// `__br_multicast_open_query`.
    fn open_query(&mut self, family: usize) {
        self.own[family].sent = 0;
        if self.set.snooping {
            self.own[family].at = self.clock.after(0);
        }
    }

    /// `br_multicast_enable_port` for every port that takes data, or is about to.
    fn enable_ports(&mut self) {
        if !self.set.snooping || !self.running {
            return;
        }
        for at in 0..self.ports.len() {
            if matches!(self.ports[at].state, BR_STATE_DISABLED | BR_STATE_BLOCKING) {
                continue;
            }
            self.enable_queries(at, &[0, 1]);
            if self.ports[at].router == ROUTER_PERM {
                self.add_router(at, 0);
                self.add_router(at, 1);
            }
        }
    }

    /// `br_multicast_enable`.
    fn enable_queries(&mut self, at: usize, families: &[usize]) {
        let soon = self.clock.after(0);
        for family in families {
            self.ports[at].own[*family] = Asking { sent: 0, at: soon };
        }
    }

    /// `__br_multicast_disable_port_ctx`: the port is a member of no group any more but of
    /// those that an administrator put it in, and with `for_good` of none
    /// (`br_multicast_del_port`), and no router is behind it.
    fn disable_port(&mut self, uid: DevUid, for_good: bool) {
        let ends = |m: &&Member| m.port == uid && (for_good || m.flags & PERMANENT == 0);
        let mut keys = Vec::new();
        for (group, entry) in self.groups.iter() {
            keys.extend(entry.members.iter().filter(ends).map(|m| Key {
                group: *group,
                port: uid,
                mac: m.mac,
            }));
        }
        for key in &keys {
            self.del_member(key, true);
        }
        let Some(at) = self.ports.iter().position(|p| p.uid == uid) else {
            return;
        };
        let context = &mut self.ports[at];
        let had = core::mem::take(&mut context.is_router) != [false; 2];
        context.router_until = [None; 2];
        context.own = [Asking::default(); 2];
        self.router_gone(at, had);
    }

    // ── Settings (br_multicast_toggle and on) ───────────────────────────

    /// `br_multicast_toggle`.
    pub(super) fn set_snooping(&mut self, on: bool) {
        if self.set.snooping == on {
            return;
        }
        self.set.snooping = on;
        if !on {
            let ports: Vec<DevUid> = self.ports.iter().map(|p| p.uid).collect();
            for port in ports {
                self.disable_port(port, false);
            }
        } else if self.running {
            self.open();
            self.enable_ports();
        }
    }

    /// `br_multicast_set_querier`.
    pub(super) fn set_querier(&mut self, on: bool) {
        if self.set.querier == on {
            return;
        }
        self.set.querier = on;
        if !on {
            return;
        }
        for family in 0..2 {
            if self.other[family].is_none() {
                self.delay[family] = self.clock.after(self.set.query_response_ms);
            }
            self.start_querier(family);
        }
    }

    /// `br_multicast_set_router`.
    pub(super) fn set_router(&mut self, kind: u8) -> bool {
        match kind {
            ROUTER_DISABLED | ROUTER_PERM => self.router_until = [None; 2],
            ROUTER_TEMP_QUERY => {}
            _ => return false,
        }
        self.set.router = kind;
        true
    }

    /// `br_multicast_set_port_router`: `None` where the bridge does not have the port.
    pub(super) fn set_port_router(&mut self, port: DevUid, kind: u8) -> Option<bool> {
        let at = self.ports.iter().position(|p| p.uid == port)?;
        if kind > ROUTER_TEMP {
            return Some(false);
        }
        let until = self.clock.due(self.set.querier_ms);
        let context = &mut self.ports[at];
        if context.router == kind {
            if kind == ROUTER_TEMP {
                context.router_until = [Some(until); 2];
                self.clock.at(Some(until));
            }
            return Some(true);
        }
        context.router = kind;
        match kind {
            ROUTER_DISABLED | ROUTER_TEMP_QUERY => {
                if kind == ROUTER_DISABLED {
                    context.router_until = [None; 2];
                }
                let had = core::mem::take(&mut context.is_router) != [false; 2];
                self.router_gone(at, had);
            }
            ROUTER_PERM => {
                context.router_until = [None; 2];
                self.add_router(at, 0);
                self.add_router(at, 1);
            }
            _ => {
                self.mark_router(port, 0);
                self.mark_router(port, 1);
            }
        }
        Some(true)
    }

    // ── Routers ─────────────────────────────────────────────────────────

    /// `br_multicast_add_router`: only the first family is told of.
    fn add_router(&mut self, at: usize, family: usize) {
        let context = &mut self.ports[at];
        let had = context.is_router;
        context.is_router[family] = true;
        if had == [false; 2] {
            let port = context.uid;
            self.events.push(Event::Router { gone: false, port });
        }
    }

    /// `br_multicast_rport_del_notify`.
    fn router_gone(&mut self, at: usize, had: bool) {
        let context = &mut self.ports[at];
        if !had || context.is_router != [false; 2] {
            return;
        }
        if context.router == ROUTER_TEMP {
            context.router = ROUTER_TEMP_QUERY;
        }
        let port = context.uid;
        self.events.push(Event::Router { gone: true, port });
    }

    /// `br_ip4_multicast_mark_router`, `br_ip6_multicast_mark_router`.
    pub(super) fn mark_router(&mut self, port: DevUid, family: usize) {
        if !self.is_usable(port) {
            return;
        }
        let interval_ms = self.set.querier_ms;
        let Some(at) = self.ports.iter().position(|p| p.uid == port) else {
            if self.set.router == ROUTER_TEMP_QUERY {
                self.router_until[family] = self.clock.after(interval_ms);
            }
            return;
        };
        if matches!(self.ports[at].router, ROUTER_DISABLED | ROUTER_PERM) {
            return;
        }
        self.add_router(at, family);
        self.ports[at].router_until[family] = self.clock.after(interval_ms);
    }

    /// `br_multicast_is_router` for a packet of `family`, `None` for neither.
    pub(super) fn is_router(&self, family: Option<usize>) -> bool {
        match self.set.router {
            ROUTER_PERM => true,
            ROUTER_TEMP_QUERY => family.is_some_and(|at| self.router_until[at].is_some()),
            _ => false,
        }
    }

    /// The ports of `ip4_mc_router_list`, or of `ip6_mc_router_list`.
    pub(super) fn router_ports(&self, family: usize) -> impl Iterator<Item = DevUid> + '_ {
        let ports = self.ports.iter();
        ports.filter(move |p| p.is_router[family]).map(|p| p.uid)
    }

    /// `br_rports_fill_info`: the ports with a router, their type, and for each family that
    /// there is one of how long it still counts.
    pub(super) fn routers(&self) -> Vec<super::RouterPort> {
        if self.set.router == ROUTER_DISABLED {
            return Vec::new();
        }
        let ports = self.ports.iter().filter(|p| p.is_router != [false; 2]);
        let shown = ports.map(|p| {
            let left = p.router_until.map(|until| self.clock.left(until));
            super::RouterPort {
                port: p.uid,
                kind: p.router,
                left_ms: [0, 1].map(|at| p.is_router[at].then_some(left[at])),
                most_ms: left[0].max(left[1]),
            }
        });
        shown.collect()
    }

    // ── Groups ──────────────────────────────────────────────────────────

    /// `br_multicast_should_handle_mode`: sources count for this family.
    pub(super) fn by_source(&self, group: &Address) -> bool {
        match group {
            Address::V4(_) => self.set.igmp_version == 3,
            Address::V6(_) => self.set.mld_version == 2,
            Address::Mac(_) => false,
        }
    }

    fn locate(&self, key: &Key) -> Option<usize> {
        // `br_port_group_equal`.
        let by_host = self.context(key.port).is_some_and(|p| p.to_unicast);
        let is_it = |m: &Member| m.port == key.port && (!by_host || m.mac == key.mac);
        self.groups.get(&key.group)?.members.iter().position(is_it)
    }

    fn member(&self, key: &Key) -> Option<&Member> {
        let at = self.locate(key)?;
        self.groups.get(&key.group)?.members.get(at)
    }

    fn member_mut(&mut self, key: &Key) -> Option<&mut Member> {
        let at = self.locate(key)?;
        self.groups.get_mut(&key.group)?.members.get_mut(at)
    }

    /// `br_sg_port_find`: the member that is `port`, whatever host it is for.
    fn on_port(&self, group: &Group, port: DevUid) -> Option<Key> {
        let members = &self.groups.get(group)?.members;
        let member = members.iter().find(|m| m.port == port)?;
        Some(Key {
            group: *group,
            port,
            mac: member.mac,
        })
    }

    fn source_mut(&mut self, key: &Key, source: &Address) -> Option<&mut Source> {
        let member = self.member_mut(key)?;
        member.sources.iter_mut().find(|s| s.addr == *source)
    }

    /// `__mdb_fill_info` for a member, or for the bridge device.
    fn shown(&self, group: &Group, member: Option<&Member>, host_until: Option<u64>) -> Shown {
        let mut shown = Shown {
            group: *group,
            port: DevUid::NONE,
            flags: 0,
            left_ms: self.clock.left(host_until),
            protocol: 0,
            mode: None,
            sources: TcbVec::new(),
        };
        if let Some(member) = member {
            shown.port = member.port;
            shown.flags = member.flags;
            shown.left_ms = self.clock.left(member.until);
            shown.protocol = member.protocol;
            if self.by_source(&group.addr) {
                shown.mode = Some(member.mode);
                let sources = member.sources.iter();
                shown.sources = sources
                    .map(|s| (s.addr, self.clock.left(s.until)))
                    .collect();
            }
        }
        shown
    }

    /// `br_mdb_notify` for a member.
    fn tell(&mut self, key: &Key, gone: bool) {
        let shown = self
            .member(key)
            .map(|m| self.shown(&key.group, Some(m), None));
        if let Some(shown) = shown {
            self.events.push(Event::Group { gone, shown });
        }
    }

    /// `br_mdb_notify` for the bridge device.
    fn tell_host(&mut self, group: &Group, gone: bool) {
        let until = self.groups.get(group).and_then(|entry| entry.host_until);
        let shown = self.shown(group, None, until);
        self.events.push(Event::Group { gone, shown });
    }

    /// `br_multicast_new_group`.
    fn new_group(&mut self, group: &Group) -> Result<(), Refused> {
        if self.groups.contains_key(group) {
            return Ok(());
        }
        let held = self.groups.len();
        if held >= self.set.hash_max as usize {
            self.set.snooping = false;
            return Err(Refused::Full);
        }
        if !self.memory.take(held + 1) {
            return Err(Refused::NoMemory);
        }
        self.groups.insert(*group, Entry::default());
        self.emptied = true;
        Ok(())
    }

    /// `br_multicast_new_port_group`.
    fn new_member(
        &mut self,
        key: &Key,
        mode: Mode,
        flags: u8,
        protocol: u8,
    ) -> Result<&mut Member, Refused> {
        // A source has one entry of a port, whatever hosts want it.
        if key.group.source.is_some() && self.on_port(&key.group, key.port).is_some() {
            return Err(Refused::NoMemory);
        }
        let context = self.context_mut(key.port).ok_or(Refused::NoMemory)?;
        if context.groups_max != 0 && context.groups >= context.groups_max {
            return Err(Refused::NoMemory);
        }
        context.groups += 1;
        let entry = self.groups.entry(key.group).or_default();
        entry.members.push(Member {
            port: key.port,
            mac: key.mac,
            flags,
            mode,
            protocol,
            until: None,
            again: None,
            asks: 0,
            sources: TcbVec::new(),
            hosts: Hosts::default(),
        });
        entry.members.last_mut().ok_or(Refused::NoMemory)
    }

    /// `__br_multicast_add_group`: whether the port is a member now, which it is not where
    /// nothing is learned from it, or where it is the bridge device.
    fn add(&mut self, key: &Key, mode: Mode, old: bool, blocked: bool) -> Result<bool, Refused> {
        if !self.is_usable(key.port) {
            return Ok(false);
        }
        self.new_group(&key.group)?;
        if key.port == DevUid::NONE {
            self.host_join(&key.group, true);
            return Ok(false);
        }
        if self.locate(key).is_none() {
            let flags = if blocked { BLOCKED } else { 0 };
            self.new_member(key, mode, flags, RTPROT_KERNEL)?;
            self.tell(key, false);
        }
        if old {
            let until = self.clock.after(self.set.membership_ms);
            if let Some(member) = self.member_mut(key) {
                member.until = until;
            }
        }
        Ok(true)
    }

    /// `br_ip4_multicast_add_group`, `br_ip6_multicast_add_group` for a report of a version
    /// without sources.
    pub(super) fn join(&mut self, key: &Key) -> Result<(), Refused> {
        if key.group.addr.is_for_all() {
            return Ok(());
        }
        self.add(key, Mode::Exclude, true, false).map(drop)
    }

    /// `br_multicast_host_join`.
    fn host_join(&mut self, group: &Group, tells: bool) {
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        let is_first = !entry.host_joined;
        entry.host_joined = true;
        if !matches!(group.addr, Address::Mac(_)) {
            entry.host_until = self.clock.after(self.set.membership_ms);
        }
        if is_first {
            self.host_changed(group, true);
        }
        if is_first && tells {
            self.tell_host(group, false);
        }
    }

    /// `br_multicast_host_leave`.
    fn host_leave(&mut self, group: &Group, tells: bool) {
        let entry = self.groups.get_mut(group);
        let Some(entry) = entry.filter(|entry| entry.host_joined) else {
            return;
        };
        entry.host_joined = false;
        self.emptied = true;
        self.host_changed(group, false);
        if tells {
            self.tell_host(group, true);
        }
        if let Some(entry) = self.groups.get_mut(group) {
            entry.host_until = None;
        }
    }

    /// `br_multicast_star_g_host_state`: the host wants the sources of the group too, or not.
    fn host_changed(&mut self, star: &Group, joined: bool) {
        for source in self.installed(star, None) {
            let group = Group {
                source: Some(source),
                ..*star
            };
            if let Some(entry) = self.groups.get_mut(&group) {
                entry.host_joined = joined;
                self.emptied = true;
            }
        }
    }

    /// The sources that members of `star`, but for `but`, have entries of their own for.
    fn installed(&self, star: &Group, but: Option<&Key>) -> Vec<Address> {
        let Some(entry) = self.groups.get(star).filter(|_| star.is_star()) else {
            return Vec::new();
        };
        let is_it = |m: &Member| but.is_some_and(|key| m.port == key.port && m.mac == key.mac);
        let members = entry.members.iter().filter(|m| !is_it(m));
        let sources = members.flat_map(|m| m.sources.iter());
        let installed = sources.filter(|s| s.flags & SRC_INSTALLED != 0);
        installed.map(|s| s.addr).collect()
    }

    /// `__br_multicast_del_pg`; with `others`, those that are in the entry of a source only
    /// because they want the whole group go with the last that is not
    /// (`br_multicast_sg_del_exclude_ports`).
    fn del_member(&mut self, key: &Key, others: bool) {
        let Some(at) = self.locate(key) else {
            return;
        };
        let Some(entry) = self.groups.get_mut(&key.group) else {
            return;
        };
        let mut member = entry.members.remove(at);
        self.emptied = true;
        let hosts = member.hosts.len();
        for source in core::mem::take(&mut member.sources) {
            self.unforward(key, &source, false);
        }
        let shown = self.shown(&key.group, Some(&member), None);
        self.events.push(Event::Group { gone: true, shown });
        if key.group.source.is_none() {
            self.mode_changed(key, Mode::Include);
        } else if others {
            self.end_followers(&key.group);
        }
        if let Some(context) = self.context_mut(key.port) {
            context.groups = context.groups.saturating_sub(1);
            context.hosts = context.hosts.saturating_sub(hosts);
        }
    }

    /// `br_multicast_sg_del_exclude_ports`.
    fn end_followers(&mut self, group: &Group) {
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        let stays = |m: &Member| m.flags & (STAR_EXCL | PERMANENT) == 0;
        if entry.members.iter().any(stays) {
            return;
        }
        entry.host_joined = false;
        let followers = entry.members.iter().filter(|m| m.flags & PERMANENT == 0);
        let keys: Vec<Key> = followers
            .map(|m| Key {
                group: *group,
                port: m.port,
                mac: m.mac,
            })
            .collect();
        for key in &keys {
            self.del_member(key, false);
        }
    }

    /// `br_multicast_star_g_handle_mode`: a port that wants everything of a group but some
    /// sources is in the entries that the others have for a source of it; one that does not
    /// any more is not.
    fn mode_changed(&mut self, key: &Key, mode: Mode) {
        for source in self.installed(&key.group, Some(key)) {
            let of_source = key.of_source(source);
            match mode {
                Mode::Exclude => self.follow(&of_source),
                Mode::Include => {
                    // `__fwd_del_star_excl`.
                    let found = self.on_port(&of_source.group, key.port);
                    let follows = |key: &Key| {
                        self.member(key).is_some_and(|m| {
                            m.flags & STAR_EXCL != 0 && m.protocol == RTPROT_KERNEL
                        })
                    };
                    if let Some(found) = found.filter(follows) {
                        self.del_member(&found, true);
                    }
                }
            }
        }
    }

    /// `__fwd_add_star_excl`.
    fn follow(&mut self, key: &Key) {
        if self.on_port(&key.group, key.port).is_some() {
            return;
        }
        if self.add(key, Mode::Include, false, false) != Ok(true) {
            return;
        }
        if let Some(member) = self.member_mut(key) {
            if member.protocol == RTPROT_KERNEL {
                member.flags |= STAR_EXCL;
            }
        }
    }

    /// `br_multicast_sg_add_exclude_ports`: the ports that want everything of the group get
    /// what comes from the source of `key` too.
    fn add_followers(&mut self, key: &Key) {
        let star = Group {
            source: None,
            ..key.group
        };
        let Some(entry) = self.groups.get(&star) else {
            return;
        };
        let host_joined = entry.host_joined;
        let wants_all = entry.members.iter().filter(|m| m.mode == Mode::Exclude);
        let ports: Vec<DevUid> = wants_all.map(|m| m.port).collect();
        // `br_multicast_sg_host_state`.
        if let Some(entry) = self.groups.get_mut(&key.group).filter(|_| host_joined) {
            entry.host_joined = true;
        }
        for port in ports {
            self.follow(&Key { port, ..*key });
        }
    }

    /// `br_multicast_fwd_src_add`.
    fn install(&mut self, key: &Key, source: &Address) {
        let found = self.source_mut(key, source);
        let Some(found) = found.filter(|s| s.flags & SRC_INSTALLED == 0) else {
            return;
        };
        let is_wanted = found.until.is_some();
        let of_source = key.of_source(*source);
        if self.add(&of_source, Mode::Include, false, !is_wanted) != Ok(true) {
            return;
        }
        if let Some(found) = self.source_mut(key, source) {
            found.flags |= SRC_INSTALLED;
        }
        let Some(member) = self.member_mut(&of_source) else {
            return;
        };
        member.flags &= !STAR_EXCL;
        if member.protocol != RTPROT_KERNEL && member.flags & PERMANENT != 0 {
            return;
        }
        member.until = None;
        self.add_followers(&of_source);
    }

    /// `br_multicast_fwd_src_handle`: the entry of a source is there, and lets it through or
    /// not.
    fn forward(&mut self, key: &Key, source: &Address) {
        self.install(key, source);
        let Some(found) = self.source_mut(key, source) else {
            return;
        };
        let is_wanted = found.until.is_some();
        let Some(of_source) = self.on_port(&key.of_source(*source).group, key.port) else {
            return;
        };
        let member = self.member_mut(&of_source);
        let Some(member) = member.filter(|m| m.flags & PERMANENT == 0) else {
            return;
        };
        let old = member.flags;
        if is_wanted {
            member.flags &= !BLOCKED;
        } else {
            member.flags |= BLOCKED;
        }
        if member.flags != old {
            self.tell(&of_source, false);
        }
    }

    /// `br_multicast_fwd_src_remove`.
    fn unforward(&mut self, key: &Key, source: &Source, fast: bool) {
        let of_source = key.of_source(source.addr);
        let Some(member) = self.member_mut(&of_source) else {
            return;
        };
        if member.protocol != RTPROT_KERNEL
            && member.flags & PERMANENT != 0
            && source.flags & SRC_USER_ADDED == 0
        {
            return;
        }
        if fast {
            member.flags |= FAST_LEAVE;
        }
        self.del_member(&of_source, true);
    }

    /// `br_multicast_del_group_src`.
    fn del_source(&mut self, key: &Key, source: &Address, fast: bool) {
        let Some(member) = self.member_mut(key) else {
            return;
        };
        let Some(at) = member.sources.iter().position(|s| s.addr == *source) else {
            return;
        };
        let source = member.sources.remove(at);
        self.unforward(key, &source, fast);
    }

    /// `br_multicast_find_group_src` and else `br_multicast_new_group_src`: whether the source
    /// is there, and whether it is new.
    fn source(&mut self, key: &Key, source: &Address) -> (bool, bool) {
        let Some(member) = self.member_mut(key) else {
            return (false, false);
        };
        if member.sources.iter().any(|s| s.addr == *source) {
            return (true, false);
        }
        if member.sources.len() >= SOURCES_MAX || !source.may_send() {
            return (false, false);
        }
        member.sources.push(Source {
            addr: *source,
            until: None,
            flags: 0,
            asks: 0,
        });
        (true, true)
    }

    /// `__grp_src_mod_timer`.
    fn refresh(&mut self, key: &Key, source: &Address, until: Option<u64>) {
        let until = self.clock.at(until);
        if let Some(found) = self.source_mut(key, source) {
            found.until = until;
        }
        self.forward(key, source);
    }

    // ── Reports of versions with sources ────────────────────────────────

    /// A record of a report: `br_ip4_multicast_igmp3_report`, `br_ip6_multicast_mld2_report`.
    /// `host` has sent it.
    pub(super) fn record(
        &mut self,
        key: &Key,
        kind: u8,
        sources: &[Address],
        host: &Address,
    ) -> Result<(), Refused> {
        let for_all = key.group.addr.is_for_all();
        let old = !self.by_source(&key.group.addr);
        let plain = old || key.port == DevUid::NONE;
        if sources.is_empty() && matches!(kind, IS_INCLUDE | TO_INCLUDE) {
            if plain {
                self.leave(key);
                return Ok(());
            }
        } else if !for_all {
            let mode = if old { Mode::Exclude } else { Mode::Include };
            self.add(key, mode, old, false)?;
        }
        if plain || !self.is_usable(key.port) {
            return Ok(());
        }
        let member = self.member(key);
        if member.is_none_or(|m| m.flags & PERMANENT != 0) {
            return Ok(());
        }
        let changed = match kind {
            IS_INCLUDE | ALLOW_NEW => self.allow(key, kind, sources, host),
            IS_EXCLUDE | TO_EXCLUDE => self.exclude(key, kind, sources, host),
            TO_INCLUDE => self.include(key, kind, sources, host),
            BLOCK_OLD => self.block(key, kind, sources, host),
            _ => false,
        };
        if changed {
            self.tell(key, false);
        }
        Ok(())
    }

    /// `br_multicast_gmi`.
    fn membership(&self) -> Option<u64> {
        Some(self.clock.due(self.set.membership_ms))
    }

    fn mark_sources(&mut self, key: &Key, f: impl Fn(&mut Source)) {
        if let Some(member) = self.member_mut(key) {
            member.sources.iter_mut().for_each(f);
        }
    }

    /// Whether the port has a source with one of `flags`.
    fn has_marked(&self, key: &Key, flags: u8) -> bool {
        let member = self.member(key);
        member.is_some_and(|m| m.sources.iter().any(|s| s.flags & flags != 0))
    }

    /// `__grp_src_delete_marked`.
    fn del_marked(&mut self, key: &Key, flags: u8) -> bool {
        let Some(member) = self.member(key) else {
            return false;
        };
        let marked = member.sources.iter().filter(|s| s.flags & flags != 0);
        let marked: Vec<Address> = marked.map(|s| s.addr).collect();
        for source in &marked {
            self.del_source(key, source, false);
        }
        !marked.is_empty()
    }

    /// `br_multicast_eht_handle`: which hosts want what, where a port is to leave at once.
    /// Whether a source is gone with the last that wanted it.
    fn track(&mut self, key: &Key, kind: u8, sources: &[Address], host: &Address) -> bool {
        let until = self.clock.due(self.set.membership_ms);
        let soon = self.clock.due(self.set.last_member_total_ms());
        let context = self.context(key.port).filter(|p| p.fast_leave);
        let Some(room) = context.map(|p| p.hosts_max.saturating_sub(p.hosts)) else {
            return false;
        };
        let Some(member) = self.member_mut(key) else {
            return false;
        };
        let asked = member.sources.iter();
        let asked = asked.map(|s| (s.addr, s.flags & SRC_SEND != 0));
        let asked: Vec<(Address, bool)> = asked.collect();
        let had = member.hosts.len();
        let report = super::hosts::Report {
            kind,
            host: *host,
            sources,
            asked: &asked,
            until,
            soon,
            most: had + room,
        };
        let (gone, changed) = member.hosts.heard(&report);
        let has = member.hosts.len();
        if let Some(context) = self.context_mut(key.port) {
            context.hosts = context.hosts.saturating_sub(had) + has;
        }
        self.clock.at(Some(until.min(soon)));
        let mut had_one = false;
        for source in &gone {
            had_one |= self.source_mut(key, source).is_some();
            self.del_source(key, source, true);
        }
        changed && had_one
    }

    /// `br_multicast_eht_should_del_pg`.
    fn is_wanted_by_none(&self, key: &Key) -> bool {
        self.context(key.port).is_some_and(|p| p.fast_leave)
            && self.member(key).is_some_and(|m| m.hosts.len() == 0)
    }

    /// The end of a member that no host behind its port wants to be one.
    fn del_at_once(&mut self, key: &Key, fast: bool) {
        if let Some(member) = self.member_mut(key).filter(|_| fast) {
            member.flags |= FAST_LEAVE;
        }
        self.del_member(key, true);
    }

    /// `br_multicast_isinc_allow`: IS_IN and ALLOW.
    fn allow(&mut self, key: &Key, kind: u8, sources: &[Address], host: &Address) -> bool {
        let until = self.membership();
        let mut changed = false;
        for source in sources {
            let (there, new) = self.source(key, source);
            changed |= new;
            if there {
                self.refresh(key, source, until);
            }
        }
        self.track(key, kind, sources, host) || changed
    }

    /// `br_multicast_isexc`, `br_multicast_toex`: IS_EX and TO_EX.
    fn exclude(&mut self, key: &Key, kind: u8, sources: &[Address], host: &Address) -> bool {
        let asks = kind == TO_EXCLUDE;
        let Some(member) = self.member(key) else {
            return false;
        };
        let (was, group_until) = (member.mode, member.until);
        self.mark_sources(key, |s| {
            s.flags |= SRC_DELETE;
            if asks {
                s.flags &= !SRC_SEND;
            }
        });
        let mut changed = was == Mode::Include;
        for source in sources {
            let (there, new) = self.source(key, source);
            if !there {
                continue;
            }
            if was == Mode::Include {
                if let Some(found) = self.source_mut(key, source).filter(|_| !new) {
                    found.flags &= !SRC_DELETE;
                    if asks {
                        found.flags |= SRC_SEND;
                    }
                }
                self.forward(key, source);
                continue;
            }
            if new {
                changed = true;
                let until = if asks { group_until } else { self.membership() };
                self.refresh(key, source, until);
            }
            if let Some(found) = self.source_mut(key, source) {
                found.flags &= !SRC_DELETE;
                if asks && found.until.is_some() {
                    found.flags |= SRC_SEND;
                }
            }
        }
        changed |= self.track(key, kind, sources, host);
        changed |= self.del_marked(key, SRC_DELETE);
        if asks && self.has_marked(key, SRC_SEND) {
            self.ask_marked(key);
        }
        if was == Mode::Include {
            self.mode_changed(key, Mode::Exclude);
        }
        let until = self.clock.after(self.set.membership_ms);
        if let Some(member) = self.member_mut(key) {
            member.mode = Mode::Exclude;
            member.until = until;
        }
        changed
    }

    /// `br_multicast_toin`: TO_IN.
    fn include(&mut self, key: &Key, kind: u8, sources: &[Address], host: &Address) -> bool {
        let Some(was) = self.member(key).map(|m| m.mode) else {
            return false;
        };
        self.mark_sources(key, |s| {
            if was == Mode::Include || s.until.is_some() {
                s.flags |= SRC_SEND;
            }
        });
        let until = self.membership();
        let mut changed = false;
        for source in sources {
            let (there, new) = self.source(key, source);
            changed |= new;
            if !there {
                continue;
            }
            if let Some(found) = self.source_mut(key, source) {
                found.flags &= !SRC_SEND;
            }
            self.refresh(key, source, until);
        }
        changed |= self.track(key, kind, sources, host);
        if self.has_marked(key, SRC_SEND) {
            self.ask_marked(key);
        }
        if was == Mode::Exclude {
            self.ask_group(key);
        }
        if self.is_wanted_by_none(key) {
            self.del_at_once(key, true);
            return false;
        }
        changed
    }

    /// `br_multicast_block`: BLOCK.
    fn block(&mut self, key: &Key, kind: u8, sources: &[Address], host: &Address) -> bool {
        let Some(member) = self.member(key) else {
            return false;
        };
        let (was, group_until) = (member.mode, member.until);
        self.mark_sources(key, |s| s.flags &= !SRC_SEND);
        let mut changed = false;
        for source in sources {
            if was == Mode::Exclude {
                let (_, new) = self.source(key, source);
                if new {
                    changed = true;
                    self.refresh(key, source, group_until);
                }
            }
            if let Some(found) = self.source_mut(key, source) {
                if was == Mode::Include || found.until.is_some() {
                    found.flags |= SRC_SEND;
                }
            }
        }
        changed |= self.track(key, kind, sources, host);
        if self.has_marked(key, SRC_SEND) {
            self.ask_marked(key);
        }
        let by_none = self.is_wanted_by_none(key);
        let is_empty = |m: &Member| m.mode == Mode::Include && m.sources.is_empty();
        if by_none || self.member(key).is_some_and(is_empty) {
            self.del_at_once(key, by_none);
            return false;
        }
        changed
    }

    /// `br_multicast_leave_group`.
    pub(super) fn leave(&mut self, key: &Key) {
        let group = &key.group;
        if group.addr.is_for_all() || !self.is_usable(key.port) || !self.groups.contains_key(group)
        {
            return;
        }
        let port = self.ports.iter().position(|p| p.uid == key.port);
        if port.is_some_and(|at| self.ports[at].fast_leave) {
            let member = self.member(key);
            if member.is_some_and(|m| m.flags & PERMANENT == 0) {
                self.del_at_once(key, true);
            }
            return;
        }
        let family = group.addr.family();
        if self.other[family].is_some() {
            return;
        }
        let until = self.clock.due(self.set.last_member_total_ms());
        self.clock.at(Some(until));
        let is_later = |old: Option<u64>| old.is_none_or(|old| old > until);
        if self.set.querier {
            self.ask(key.port, None, None, group.addr, false);
            let own = port.map_or(&mut self.own, |at| &mut self.ports[at].own);
            own[family].at = Some(until);
            if let Some(member) = self.member_mut(key).filter(|m| is_later(m.until)) {
                member.until = Some(until);
            }
        }
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        if port.is_none() {
            if entry.host_joined && is_later(entry.host_until) {
                entry.host_until = Some(until);
            }
            return;
        }
        let member = entry.members.iter_mut().find(|m| m.port == key.port);
        if let Some(member) = member.filter(|m| is_later(m.until)) {
            member.until = Some(until);
        }
    }

    // ── Queries of others ───────────────────────────────────────────────

    /// `br_ip4_multicast_query_received`, `br_multicast_select_querier`: of several queriers
    /// the one with the lowest address counts.
    pub(super) fn heard_querier(&mut self, port: DevUid, source: Address, delay_ms: u64) {
        if !self.is_usable(port) {
            return;
        }
        let family = source.family();
        let querier = &mut self.queriers[family];
        let is_first = family == 0 && querier.addr.is_any();
        if !is_first
            && source > querier.addr
            && (self.own[family].at.is_some() || self.other[family].is_some())
        {
            return;
        }
        (querier.addr, querier.port) = (source, port);
        // `br_multicast_update_query_timer`.
        if self.other[family].is_none() {
            self.delay[family] = self.clock.after(delay_ms);
        }
        self.other[family] = self.clock.after(self.set.querier_ms);
        self.mark_router(port, family);
    }

    /// `br_ip4_multicast_query`, `br_ip6_multicast_query` for one group: who does not answer
    /// within the delay is gone.
    pub(super) fn heard_query(&mut self, port: DevUid, group: &Group, delay_ms: u64) {
        let by_source = self.by_source(&group.addr);
        let count = u64::from(self.set.last_member_count);
        let until = self.clock.due(delay_ms.saturating_mul(count));
        let entry = self.groups.get(group).filter(|_| self.is_usable(port));
        if entry.is_none() {
            return;
        }
        self.clock.at(Some(until));
        let is_later = |old: Option<u64>| old.is_none_or(|old| old > until);
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        if entry.host_joined && is_later(entry.host_until) {
            entry.host_until = Some(until);
        }
        for member in entry.members.iter_mut() {
            let runs = member.until.is_some() || !by_source || member.mode == Mode::Exclude;
            if runs && is_later(member.until) {
                member.until = Some(until);
            }
        }
    }

    /// `__br_multicast_querier_exists`.
    pub(super) fn has_querier(&self, family: usize) -> bool {
        let own = self.set.querier && (family == 0 || self.has_ipv6);
        self.delay[family].is_none() && (own || self.other[family].is_some())
    }

    // ── Queries of the bridge ───────────────────────────────────────────

    /// `br_multicast_start_querier`.
    fn start_querier(&mut self, family: usize) {
        self.open_query(family);
        for at in 0..self.ports.len() {
            if !matches!(self.ports[at].state, BR_STATE_DISABLED | BR_STATE_BLOCKING) {
                self.enable_queries(at, &[family]);
            }
        }
    }

    /// `br_multicast_send_query` for every group, out of a port or for the bridge device.
    fn ask_all(&mut self, at: Option<usize>, family: usize) {
        let port = at.map_or(DevUid::NONE, |at| self.ports[at].uid);
        if !self.is_usable(port)
            || !self.set.snooping
            || !self.set.querier
            || self.other[family].is_some()
        {
            return;
        }
        if at.is_none() && self.queriers[family].port != DevUid::NONE {
            self.queriers[family] = NOBODY[family];
        }
        self.ask(port, None, None, NOBODY[family].addr, false);
        let own = at.map_or(&mut self.own, |at| &mut self.ports[at].own);
        let wait_ms = if own[family].sent < self.set.startup_query_count {
            self.set.startup_query_ms
        } else {
            self.set.query_ms
        };
        own[family].at = self.clock.after(wait_ms);
    }

    /// `br_multicast_port_query_expired`, `br_multicast_query_expired`.
    fn query_over(&mut self, at: Option<usize>, family: usize) {
        let state = at.map(|at| self.ports[at].state);
        if matches!(state, Some(BR_STATE_DISABLED | BR_STATE_BLOCKING)) {
            return;
        }
        let own = at.map_or(&mut self.own, |at| &mut self.ports[at].own);
        if own[family].sent < self.set.startup_query_count {
            own[family].sent += 1;
        }
        self.ask_all(at, family);
    }

    /// `__br_multicast_send_query`: ask those behind `port` for `group`, or for all of them.
    /// `about` is the member that it is about, and whether the query names its sources. The
    /// query goes to `to`, or to all hosts. Whether some are to be asked for again.
    fn ask(
        &mut self,
        port: DevUid,
        about: Option<(&Key, bool)>,
        to: Option<Address>,
        group: Address,
        suppress: bool,
    ) -> bool {
        let mut again = false;
        if !self.is_usable(port) {
            return again;
        }
        let mut over = suppress;
        loop {
            let waiting = match self.context(port) {
                Some(context) => context.waiting,
                None => self.waiting,
            };
            if waiting >= QUEUE_MAX {
                return again;
            }
            let Some(query) = self.query(port, about, to, group, (suppress, over), &mut again)
            else {
                return again;
            };
            self.queries.push(query);
            match self.context_mut(port) {
                Some(context) => context.waiting += 1,
                None => self.waiting += 1,
            }
            let names = about.is_some_and(|(_, names)| names);
            if port == DevUid::NONE || !(over && names && suppress) {
                return again;
            }
            over = false;
        }
    }

    /// `br_multicast_alloc_query`. Of the sources, those that are wanted for longer than the
    /// last members are waited for are in a query of their own (`over`).
    fn query(
        &mut self,
        port: DevUid,
        about: Option<(&Key, bool)>,
        to: Option<Address>,
        group: Address,
        (suppress, over): (bool, bool),
        again: &mut bool,
    ) -> Option<Query> {
        let by_source = self.by_source(&group);
        let mut sources = TcbVec::new();
        if let Some((key, true)) = about.filter(|_| by_source) {
            let soon = self.clock.due(self.set.last_member_total_ms());
            let member = self.member_mut(key)?;
            for source in member.sources.iter_mut() {
                let is_over = source.until.is_some_and(|until| until > soon);
                if is_over == over && source.asks > 0 {
                    sources.push(source.addr);
                    source.asks -= 1;
                    *again |= source.asks != 0;
                }
            }
            if sources.is_empty() {
                return None;
            }
        }
        let all = match group {
            Address::V6(_) => ALL_NODES,
            _ => ALL_HOSTS,
        };
        Some(Query {
            port,
            to: to.unwrap_or(all),
            group,
            sources,
            suppress,
            by_source,
            delay_ms: if group.is_any() {
                self.set.query_response_ms
            } else {
                self.set.last_member_ms
            },
            interval_ms: self.set.query_ms,
        })
    }

    /// The bridge asks for members itself.
    fn is_asking(&self, group: &Address) -> bool {
        self.set.querier && self.other[group.family()].is_none()
    }

    /// Let `rexmit_timer` of a member run for one interval at most.
    fn ask_again_soon(&mut self, key: &Key) {
        let again = self.clock.due(self.set.last_member_ms);
        self.clock.at(Some(again));
        if let Some(member) = self.member_mut(key) {
            member.again = Some(member.again.map_or(again, |old| old.min(again)));
        }
    }

    /// `__grp_src_query_marked_and_rexmit`: whether somebody wants the marked sources still.
    fn ask_marked(&mut self, key: &Key) {
        if !self.running || !self.set.snooping {
            return;
        }
        let asks = self.is_asking(&key.group.addr);
        let count = self.set.last_member_count;
        let soon = self.clock.due(self.set.last_member_total_ms());
        let mut sooner = Vec::new();
        if let Some(member) = self.member_mut(key) {
            for source in member.sources.iter_mut() {
                if source.flags & SRC_SEND == 0 {
                    continue;
                }
                source.flags &= !SRC_SEND;
                if source.until.is_some_and(|until| until > soon) {
                    if asks {
                        source.asks = count;
                    }
                    sooner.push(source.addr);
                }
            }
        }
        for source in &sooner {
            self.refresh(key, source, Some(soon));
        }
        if asks {
            let group = key.group.addr;
            self.ask(key.port, Some((key, true)), Some(group), group, true);
            self.ask_again_soon(key);
        }
    }

    /// `__grp_send_query_and_rexmit`: whether somebody wants the group still.
    fn ask_group(&mut self, key: &Key) {
        if !self.running || !self.set.snooping {
            return;
        }
        let group = key.group.addr;
        if self.is_asking(&group) {
            let asks = self.set.last_member_count.saturating_sub(1);
            if let Some(member) = self.member_mut(key) {
                member.asks = asks;
            }
            self.ask(key.port, Some((key, false)), Some(group), group, false);
            self.ask_again_soon(key);
        }
        let soon = self.clock.due(self.set.last_member_total_ms());
        let member = self.member_mut(key);
        let is_later =
            |m: &&mut Member| m.mode == Mode::Exclude && m.until.is_none_or(|until| until > soon);
        if let Some(member) = member.filter(is_later) {
            member.until = Some(soon);
            self.clock.at(Some(soon));
        }
    }

    /// `br_multicast_port_group_rexmit`.
    fn ask_again(&mut self, key: &Key) {
        let group = key.group.addr;
        if !self.set.snooping || !self.is_asking(&group) {
            return;
        }
        let Some(member) = self.member_mut(key) else {
            return;
        };
        let asks = member.asks != 0;
        member.asks = member.asks.saturating_sub(1);
        let mut again = member.asks != 0;
        if asks {
            self.ask(key.port, Some((key, false)), Some(group), group, true);
        }
        again |= self.ask(key.port, Some((key, true)), Some(group), group, false);
        if again {
            let until = self.clock.after(self.set.last_member_ms);
            if let Some(member) = self.member_mut(key) {
                member.again = until;
            }
        }
    }

    // ── Timers ──────────────────────────────────────────────────────────

    /// Everything happens whose time is over.
    fn run(&mut self) {
        let now = self.clock.now;
        self.clock.next = NEVER;
        if !self.running {
            return;
        }
        let is_due = |timer: &mut Option<u64>| timer.take_if(|at| *at <= now).is_some();
        for at in 0..self.ports.len() {
            for family in 0..2 {
                if is_due(&mut self.ports[at].own[family].at) {
                    self.query_over(Some(at), family);
                }
                if is_due(&mut self.ports[at].router_until[family]) {
                    // `br_multicast_router_expired`.
                    let context = &mut self.ports[at];
                    if !matches!(context.router, ROUTER_DISABLED | ROUTER_PERM) {
                        let had = core::mem::take(&mut context.is_router[family]);
                        self.router_gone(at, had);
                    }
                }
            }
        }
        for family in 0..2 {
            is_due(&mut self.router_until[family]);
            is_due(&mut self.delay[family]);
            // `br_multicast_querier_expired`.
            if is_due(&mut self.other[family]) && self.set.snooping {
                self.start_querier(family);
            }
            if is_due(&mut self.own[family].at) {
                self.query_over(None, family);
            }
        }
        let mut due = Vec::new();
        let mut next = NEVER;
        for (group, entry) in self.groups.iter() {
            let at = entry.next();
            if at <= now && due.len() < BATCH {
                due.push(*group);
            } else {
                next = next.min(at);
            }
        }
        for group in &due {
            self.run_group(group);
        }
        let entries = due.iter().filter_map(|group| self.groups.get(group));
        next = entries.map(Entry::next).fold(next, u64::min);
        for context in self.ports.iter() {
            let own = context.own.iter().filter_map(|own| own.at);
            let router = context.router_until.iter().flatten().copied();
            next = own.chain(router).fold(next, u64::min);
        }
        let own = self.own.iter().filter_map(|own| own.at);
        let others = [self.other, self.delay, self.router_until];
        let others = others.into_iter().flatten().flatten();
        next = own.chain(others).fold(next, u64::min);
        self.clock.next = self.clock.next.min(next);
    }

    /// The timers of a group that are over.
    fn run_group(&mut self, group: &Group) {
        let now = self.clock.now;
        let is_due = |timer: Option<u64>| timer.is_some_and(|at| at <= now);
        let Some(entry) = self.groups.get_mut(group) else {
            return;
        };
        // `br_multicast_group_expired`.
        if is_due(entry.host_until) {
            entry.host_until = None;
            self.host_leave(group, true);
        }
        let Some(entry) = self.groups.get(group) else {
            return;
        };
        let due = entry.members.iter().filter(|m| m.next() <= now);
        let keys: Vec<Key> = due
            .map(|m| Key {
                group: *group,
                port: m.port,
                mac: m.mac,
            })
            .collect();
        for key in &keys {
            self.run_member(key);
        }
    }

    fn run_member(&mut self, key: &Key) {
        let now = self.clock.now;
        let is_due = |timer: &mut Option<u64>| timer.take_if(|at| *at <= now).is_some();
        let Some(member) = self.member_mut(key) else {
            return;
        };
        let had = member.hosts.len();
        member.hosts.run(now);
        let left = had.saturating_sub(member.hosts.len());
        let is_over = is_due(&mut member.until) && member.flags & PERMANENT == 0;
        let asks_again = is_due(&mut member.again);
        let mut over = Vec::new();
        for source in member.sources.iter_mut() {
            if is_due(&mut source.until) {
                over.push(source.addr);
            }
        }
        if let Some(context) = self.context_mut(key.port) {
            context.hosts = context.hosts.saturating_sub(left);
        }
        // `br_multicast_group_src_expired`.
        for source in &over {
            match self.member(key).map(|m| m.mode) {
                Some(Mode::Include) => self.del_source(key, source, false),
                Some(Mode::Exclude) => self.forward(key, source),
                None => return,
            }
        }
        let is_empty = |m: &Member| m.mode == Mode::Include && m.sources.is_empty();
        if !over.is_empty() && self.member(key).is_some_and(is_empty) {
            self.del_member(key, true);
            return;
        }
        if is_over {
            self.member_over(key);
        }
        if asks_again {
            self.ask_again(key);
        }
    }

    /// `br_multicast_port_group_expired`: nobody wants everything of the group any more.
    fn member_over(&mut self, key: &Key) {
        let Some(member) = self.member_mut(key) else {
            return;
        };
        let mut changed = member.mode == Mode::Exclude;
        member.mode = Mode::Include;
        for source in member.sources.iter_mut() {
            if source.until.is_none() {
                source.flags |= SRC_DELETE;
            } else {
                source.flags &= !SRC_DELETE;
            }
        }
        changed |= self.del_marked(key, SRC_DELETE);
        if self.member(key).is_some_and(|m| m.sources.is_empty()) {
            self.del_member(key, true);
        } else if changed {
            if key.group.source.is_none() {
                self.mode_changed(key, Mode::Include);
            }
            self.tell(key, false);
        }
    }

    // ── An administrator (br_mdb.c) ─────────────────────────────────────

    /// `br_mdb_add_group`.
    pub(super) fn configure(&mut self, config: &Config<'_>) -> Result<(), Failed> {
        self.new_group(&config.group).map_err(refused)?;
        if config.port == DevUid::NONE {
            let entry = self.groups.get(&config.group);
            if !config.replace && entry.is_some_and(|entry| entry.host_joined) {
                return Err((EEXIST, "bridge: Group is already joined by host"));
            }
            self.host_join(&config.group, false);
            self.tell_host(&config.group, false);
            return Ok(());
        }
        let flags = if config.permanent { PERMANENT } else { 0 };
        // `br_multicast_is_star_g`, which no group of the link layer is.
        if config.group.is_star() {
            self.configure_group(config, flags)
        } else {
            self.configure_source(config, &config.group, flags, false)
        }
    }

    /// `br_mdb_add_group_sg`, `br_mdb_replace_group_sg`; `listed` where the source is one of a
    /// group's list and has its time there.
    fn configure_source(
        &mut self,
        config: &Config<'_>,
        group: &Group,
        flags: u8,
        listed: bool,
    ) -> Result<(), Failed> {
        let until = if config.permanent || listed {
            None
        } else {
            self.clock.after(self.set.membership_ms)
        };
        let old = self.on_port(group, config.port);
        if old.is_some() && !config.replace {
            return Err((EEXIST, "bridge: (S, G) group is already joined by port"));
        }
        let key = old.unwrap_or(Key {
            group: *group,
            port: config.port,
            mac: NO_HOST,
        });
        if old.is_none() {
            self.new_group(group).map_err(refused)?;
            self.new_member(&key, Mode::Include, flags, config.protocol)
                .map_err(refused)?;
        }
        if let Some(member) = self.member_mut(&key) {
            member.flags = flags;
            member.protocol = config.protocol;
            member.until = until;
        }
        self.tell(&key, false);
        if old.is_none() && self.by_source(&group.addr) {
            self.add_followers(&key);
        }
        Ok(())
    }

    /// `br_mdb_add_group_star_g`, `br_mdb_replace_group_star_g`.
    fn configure_group(&mut self, config: &Config<'_>, flags: u8) -> Result<(), Failed> {
        let old = self.on_port(&config.group, config.port);
        if old.is_some() && !config.replace {
            return Err((EEXIST, "bridge: (*, G) group is already joined by port"));
        }
        let key = old.unwrap_or(Key {
            group: config.group,
            port: config.port,
            mac: NO_HOST,
        });
        if old.is_none() {
            self.new_member(&key, config.mode, flags, config.protocol)
                .map_err(refused)?;
        }
        self.mark_sources(&key, |s| s.flags |= SRC_DELETE);
        for source in config.sources {
            if let Err(failed) = self.configure_listed(config, &key, source) {
                self.del_marked(&key, SRC_NEW);
                self.mark_sources(&key, |s| s.flags &= !SRC_DELETE);
                if old.is_none() {
                    self.forget_member(&key);
                }
                return Err(failed);
            }
        }
        self.mark_sources(&key, |s| s.flags &= !SRC_NEW);
        self.del_marked(&key, SRC_DELETE);
        let until = if config.permanent || config.mode == Mode::Include {
            None
        } else {
            self.clock.after(self.set.membership_ms)
        };
        if let Some(member) = self.member_mut(&key) {
            member.flags = flags;
            member.mode = config.mode;
            member.protocol = config.protocol;
            member.until = until;
        }
        self.tell(&key, false);
        let by_source = self.by_source(&config.group.addr);
        if by_source && (old.is_some() || config.mode == Mode::Exclude) {
            self.mode_changed(&key, config.mode);
        }
        Ok(())
    }

    /// `br_multicast_del_port_group`: one that nobody was told of.
    fn forget_member(&mut self, key: &Key) {
        let Some(at) = self.locate(key) else {
            return;
        };
        if let Some(entry) = self.groups.get_mut(&key.group) {
            entry.members.remove(at);
        }
        self.emptied = true;
        if let Some(context) = self.context_mut(key.port) {
            context.groups = context.groups.saturating_sub(1);
        }
    }

    /// `br_mdb_add_group_src`: a source of a group's list.
    fn configure_listed(
        &mut self,
        config: &Config<'_>,
        key: &Key,
        source: &Address,
    ) -> Result<(), Failed> {
        let (there, new) = self.source(key, source);
        if !there {
            return Err((ENOSPC, "bridge: Failed to add new source entry"));
        }
        if !new && !config.replace {
            return Err((EEXIST, "bridge: Source entry already exists"));
        }
        let until = if config.mode == Mode::Include && !config.permanent {
            self.clock.after(self.set.membership_ms)
        } else {
            None
        };
        if let Some(found) = self.source_mut(key, source) {
            found.until = until;
            if new {
                found.flags |= SRC_NEW;
            }
        }
        // `br_mdb_add_group_src_fwd`.
        let mut flags = if config.permanent { PERMANENT } else { 0 };
        if config.mode == Mode::Exclude {
            flags |= BLOCKED;
        }
        self.configure_source(config, &key.of_source(*source).group, flags, true)?;
        if let Some(found) = self.source_mut(key, source) {
            found.flags = SRC_INSTALLED | SRC_USER_ADDED | (found.flags & SRC_NEW);
        }
        Ok(())
    }

    /// `__br_mdb_del`: whether `port`, or the bridge device, was in `group`.
    pub(super) fn remove(&mut self, group: &Group, port: DevUid) -> bool {
        if port == DevUid::NONE {
            let entry = self.groups.get(group);
            if entry.is_none_or(|entry| !entry.host_joined) {
                return false;
            }
            self.host_leave(group, false);
            self.tell_host(group, true);
            return true;
        }
        let Some(key) = self.on_port(group, port) else {
            return false;
        };
        self.del_member(&key, true);
        true
    }

    /// `br_mdb_flush`.
    pub(super) fn flush(&mut self, flush: &Flush) {
        let is_state = |permanent: bool| !flush.by_state || permanent == flush.permanent;
        let is_port = |port: DevUid| !flush.of_port || flush.port == Some(port);
        let mut hosts = Vec::new();
        let mut keys = Vec::new();
        for (group, entry) in self.groups.iter() {
            if flush.vid != 0 && flush.vid != group.vid {
                continue;
            }
            let is_l2 = matches!(group.addr, Address::Mac(_));
            if entry.host_joined && flush.protocol == 0 && is_port(DevUid::NONE) && is_state(is_l2)
            {
                hosts.push(*group);
            }
            let members = entry.members.iter().filter(|m| {
                is_port(m.port)
                    && (flush.protocol == 0 || flush.protocol == m.protocol)
                    && is_state(m.flags & PERMANENT != 0)
            });
            keys.extend(members.map(|m| Key {
                group: *group,
                port: m.port,
                mac: m.mac,
            }));
        }
        for group in &hosts {
            self.host_leave(group, true);
        }
        for key in &keys {
            self.del_member(key, true);
        }
    }

    // ── What there is ───────────────────────────────────────────────────

    /// The groups behind `after`, at most `most` of them, each with those that are in it.
    pub(super) fn dump(&self, after: Option<&Group>, most: usize) -> Vec<Vec<Shown>> {
        use core::ops::Bound::{Excluded, Unbounded};
        let from = after.map_or(Unbounded, |group| Excluded(*group));
        let groups = self.groups.range((from, Unbounded)).take(most);
        groups
            .map(|(group, entry)| self.shown_group(group, entry))
            .collect()
    }

    fn shown_group(&self, group: &Group, entry: &Entry) -> Vec<Shown> {
        let host = entry.host_joined;
        let host = host.then(|| self.shown(group, None, entry.host_until));
        let members = entry.members.iter();
        let members = members.map(|m| self.shown(group, Some(m), None));
        host.into_iter().chain(members).collect()
    }

    /// `br_mdb_get`.
    pub(super) fn get(&self, group: &Group) -> Option<Vec<Shown>> {
        let entry = self.groups.get(group).filter(|entry| !entry.is_empty())?;
        Some(self.shown_group(group, entry))
    }

    /// `br_mdb_entry_skb_get` and `br_multicast_flood`: the hosts and ports that want a packet
    /// for `group`. `None` where nobody has said so.
    pub(super) fn wanted(
        &self,
        group: &Group,
        routers: &[DevUid],
        targets: &mut super::Targets,
    ) -> Option<()> {
        let star = Group {
            source: None,
            ..*group
        };
        let by_source = self.by_source(&group.addr);
        let of_source = self.groups.get(group).filter(|_| by_source);
        let is_star = of_source.is_none();
        let entry = of_source.or_else(|| self.groups.get(&star));
        let entry = entry.filter(|entry| !entry.is_empty())?;
        targets.local |= entry.host_joined;
        for member in entry.members.iter() {
            let port = member.port;
            let has = targets.ports.contains(&port);
            if !has && routers.contains(&port) {
                targets.ports.push(port);
            } else if self.context(port).is_some_and(|p| p.to_unicast) {
                targets.hosts.push((port, member.mac));
            } else if !has
                && member.flags & BLOCKED == 0
                && !(by_source && is_star && member.mode == Mode::Include)
            {
                targets.ports.push(port);
            }
        }
        Some(())
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn len(&self) -> usize {
        self.groups.len()
    }
}

const E2BIG: i32 = 7;
const ENOMEM: i32 = 12;
const EEXIST: i32 = 17;
const ENOSPC: i32 = 28;

fn refused(why: Refused) -> Failed {
    match why {
        Refused::Full => (E2BIG, ""),
        _ => (ENOMEM, "bridge: Couldn't allocate new port group"),
    }
}
