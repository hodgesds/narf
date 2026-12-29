// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which ports of a bridge want which multicast groups, and behind which of them a router
//! is: what the bridge overhears of IGMP and Multicast Listener Discovery
//! (net/bridge/br_multicast.c of v7.4, in the versions that a bridge begins with, 2 of IGMP
//! and 1 of Multicast Listener Discovery, where sources do not count).
//!
//! A frame for a group goes to the ports that want it and to those with a router, but only
//! while a querier is there: nobody would tell the bridge of the groups otherwise, and it
//! sends the frame to every port. All times are in milliseconds of the monotonic clock, and
//! what has passed its time is as if it were not there.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use super::{MCAST_HASH_MAX, MCAST_MEMBERSHIP_INTERVAL_MS};
use crate::iface::DevUid;
use crate::pkt::ip_checksum;
use crate::pkt_ipv6::pseudo_checksum;
use crate::tcb_map::TcbMap;

/// `multicast_querier_interval`: how long a querier, and a router, counts.
const QUERIER_INTERVAL_MS: u64 = 255_000;
/// `multicast_last_member_count`, and that many of `multicast_last_member_interval`.
const LAST_MEMBER_COUNT: u64 = 2;
const LAST_MEMBER_MS: u64 = LAST_MEMBER_COUNT * 1000;

/// The address of a group, of either family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Address {
    /// The 4 or 16 bytes of `raw`.
    fn of(raw: &[u8]) -> Option<Self> {
        let v4 = || raw.try_into().map(Self::V4);
        raw.try_into().map(Self::V6).or_else(|_| v4()).ok()
    }

    fn is_any(&self) -> bool {
        matches!(self, Self::V4([0, 0, 0, 0])) || *self == Self::V6([0; 16])
    }

    /// Nobody is asked about it: `ipv4_is_local_multicast`, `ipv6_addr_is_ll_all_nodes`.
    fn is_for_all(&self) -> bool {
        match self {
            Self::V4(addr) => addr[..3] == [224, 0, 0],
            Self::V6(_) => *self == ALL_NODES,
        }
    }
}

const ALL_HOSTS: Address = Address::V4([224, 0, 0, 1]);
const ALL_NODES: Address = Address::V6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
/// Where all PIM routers listen, and where routers make themselves known (RFC 4286).
const PIM_ROUTERS: Address = Address::V4([224, 0, 0, 13]);
const ALL_SNOOPERS: Address = Address::V4([224, 0, 0, 106]);
const ALL_SNOOPERS6: Address = Address::V6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x6a]);

/// `struct br_ip`: a group in a VLAN, which is 0 where the bridge does not filter by them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Group {
    pub(crate) addr: Address,
    pub(crate) vid: u16,
}

/// `struct net_bridge_port_group`: a port that wants a group until `until_ms`, or for good
/// where an administrator said so (`MDB_PG_FLAGS_PERMANENT`).
#[derive(Clone, Copy, Debug)]
struct Member {
    port: DevUid,
    until_ms: Option<u64>,
}

impl Member {
    fn counts(&self, now_ms: u64) -> bool {
        self.until_ms.is_none_or(|until_ms| until_ms > now_ms)
    }
}

/// `struct net_bridge_mdb_entry`: `host_until_ms` is for the bridge device.
#[derive(Debug, Default)]
struct Entry {
    host_until_ms: u64,
    members: TcbVec<Member>,
}

impl Entry {
    fn counts(&self, now_ms: u64) -> bool {
        self.host_until_ms > now_ms || self.members.iter().any(|m| m.counts(now_ms))
    }

    /// The time of `port`, or of the bridge device for [`DevUid::NONE`], is over at
    /// `until_ms`, if not before.
    fn ends(&mut self, port: DevUid, until_ms: u64) {
        if port == DevUid::NONE {
            self.host_until_ms = self.host_until_ms.min(until_ms);
        }
        for member in self.members.iter_mut().filter(|m| m.port == port) {
            member.until_ms = member.until_ms.map(|old| old.min(until_ms));
        }
    }
}

/// `struct bridge_mcast_querier`, `struct bridge_mcast_other_query`: the querier of a
/// family. It counts once hosts have had the time to answer it.
#[derive(Clone, Copy, Debug)]
struct Querier {
    addr: Option<Address>,
    since_ms: u64,
    until_ms: u64,
}

/// A port, or the bridge device, with a router of each family behind it until then.
#[derive(Clone, Copy, Debug)]
struct Router {
    port: DevUid,
    until_ms: [u64; 2],
}

#[derive(Debug)]
struct State {
    groups: TcbMap<Group, Entry>,
    routers: TcbVec<Router>,
    /// For IPv4 and IPv6.
    queriers: [Querier; 2],
}

/// Where a frame comes from.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arrival {
    /// [`DevUid::NONE`] for the bridge device.
    pub(super) port: DevUid,
    /// `BR_MULTICAST_FAST_LEAVE`: there is one host behind the port.
    pub(super) fast_leave: bool,
    pub(super) vid: u16,
}

/// What a frame is, as far as it matters for where it goes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Found {
    /// The group that it is for, none for a message about groups.
    group: Option<Group>,
    /// 0 for IPv4, 1 for IPv6.
    family: usize,
    /// `mrouters_only`: beside those that want it, routers alone get it.
    routers_only: bool,
}

/// Why a frame goes nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// A message that is not as it has to be.
    Broken,
    /// `br_multicast_new_group`: another group is too much.
    Full,
}

/// Where a frame goes that not every port gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Targets {
    pub(super) ports: Vec<DevUid>,
    /// The bridge device gets it too.
    pub(super) local: bool,
}

/// A port in a group as a dump shows it, `port` being [`DevUid::NONE`] for the bridge
/// device, with the time that is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    pub(crate) group: Group,
    pub(crate) port: DevUid,
    pub(crate) left_ms: Option<u64>,
}

/// `br->mdb_hash_tbl` and the like.
#[derive(Debug)]
pub(super) struct Mdb {
    state: IrqSafeSpinLock<State>,
}

impl Mdb {
    pub(super) fn new() -> Self {
        let querier = Querier {
            addr: None,
            since_ms: 0,
            until_ms: 0,
        };
        Self {
            state: IrqSafeSpinLock::new(State {
                groups: TcbMap::new(),
                routers: TcbVec::new(),
                queriers: [querier; 2],
            }),
        }
    }

    /// `br_multicast_rcv`: look at `frame`, which has no VLAN tag. `None` where it is neither
    /// IPv4 nor IPv6.
    pub(super) fn receive(
        &self,
        from: &Arrival,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<Option<Found>, Refused> {
        let Some((head, packet)) = frame.split_at_checked(14) else {
            return Ok(None);
        };
        match [head[12], head[13]] {
            [0x08, 0x00] => self.receive4(from, packet, now_ms).map(Some),
            [0x86, 0xdd] => self.receive6(from, packet, now_ms).map(Some),
            _ => Ok(None),
        }
    }

    /// `br_multicast_ipv4_rcv`, `ip_mc_check_igmp`.
    fn receive4(&self, from: &Arrival, packet: &[u8], now_ms: u64) -> Result<Found, Refused> {
        let len = |at: usize| {
            packet
                .get(at..at + 2)
                .map(|n| u16::from_be_bytes([n[0], n[1]]))
        };
        let header_len = packet
            .first()
            .map_or(0, |first| usize::from(first & 0xf) * 4);
        let total = len(2).map_or(0, usize::from);
        let whole = packet.get(..total).ok_or(Refused::Broken)?;
        let (header, body) = whole.split_at_checked(header_len).ok_or(Refused::Broken)?;
        if header_len < 20 || header[0] >> 4 != 4 || ip_checksum(header) != 0 {
            return Err(Refused::Broken);
        }
        let of = |raw: &[u8]| Address::of(raw).ok_or(Refused::Broken);
        let (source, to) = (of(&header[12..16])?, of(&header[16..20])?);
        let is_igmp = header[9] == 2;
        if is_igmp && (body.len() < 8 || ip_checksum(body) != 0) {
            return Err(Refused::Broken);
        }
        let mut found = Found {
            group: None,
            family: 0,
            routers_only: false,
        };
        let kind = if is_igmp { body[0] } else { 0 };
        match kind {
            // Reports of versions 1 and 2, which other hosts are not to hear.
            0x12 | 0x16 => {
                found.routers_only = true;
                self.join(from, of(&body[4..8])?, now_ms)?;
            }
            0x17 => self.leave(from, of(&body[4..8])?, now_ms),
            0x22 => self.report(from, 4, body, now_ms)?,
            0x11 => {
                let group = of(&body[4..8])?;
                let is_old = body.len() == 8;
                if (!is_old && body.len() < 12) || (group.is_any() && to != ALL_HOSTS) {
                    return Err(Refused::Broken);
                }
                let (delay_ms, group) = match (is_old, body[1]) {
                    // Version 1 asks for every group.
                    (true, 0) => (10_000, Some(Address::V4([0; 4]))),
                    (true, code) => (u64::from(code) * 100, Some(group)),
                    (false, code) => {
                        let delay_ms = decoded(code.into(), 4) * 100;
                        (delay_ms, Some(group).filter(|_| body[10..12] == [0, 0]))
                    }
                };
                self.query(from, (source, group), delay_ms, now_ms);
            }
            _ => {
                // PIM version 2, a hello; a router that advertises itself.
                let is_hello = header[9] == 103 && to == PIM_ROUTERS && body.first() == Some(&0x20);
                if is_hello || (kind == 0x30 && to == ALL_SNOOPERS) {
                    self.state.lock().mark_router(from.port, 0, now_ms);
                }
                found.routers_only = !to.is_for_all();
                found.group = Some(Group {
                    addr: to,
                    vid: from.vid,
                });
            }
        }
        Ok(found)
    }

    /// `br_multicast_ipv6_rcv`, `ipv6_mc_check_mld`.
    fn receive6(&self, from: &Arrival, packet: &[u8], now_ms: u64) -> Result<Found, Refused> {
        let (header, rest) = packet.split_at_checked(40).ok_or(Refused::Broken)?;
        let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let payload = rest
            .get(..payload_len)
            .filter(|payload| !payload.is_empty());
        let payload = payload.ok_or(Refused::Broken)?;
        if header[0] >> 4 != 6 {
            return Err(Refused::Broken);
        }
        let (mut source, mut to) = ([0; 16], [0; 16]);
        source.copy_from_slice(&header[8..24]);
        to.copy_from_slice(&header[24..40]);
        let addr = Address::V6(to);
        let data = Found {
            group: Some(Group {
                addr,
                vid: from.vid,
            }),
            family: 1,
            routers_only: addr != ALL_NODES,
        };
        // Messages about groups have the Router Alert option.
        let body = match (header[6], payload) {
            (0, [next, len, ..]) => {
                let body = payload.get((usize::from(*len) + 1) * 8..);
                let body = body.ok_or(Refused::Broken)?;
                if *next != 58 {
                    return Ok(data);
                }
                body
            }
            (0, _) => return Err(Refused::Broken),
            _ => return Ok(data),
        };
        if body.len() < 8 || pseudo_checksum(source, to, 58, body) != 0 {
            return Err(Refused::Broken);
        }
        let message = Found {
            group: None,
            family: 1,
            routers_only: false,
        };
        let group = body.get(8..24).and_then(Address::of);
        match (body[0], group) {
            (131, Some(group)) => {
                self.join(from, group, now_ms)?;
                Ok(Found {
                    routers_only: true,
                    ..message
                })
            }
            (132, Some(group)) => {
                self.leave(from, group, now_ms);
                Ok(message)
            }
            (143, Some(_)) => {
                self.report(from, 16, body, now_ms)?;
                Ok(message)
            }
            (130, Some(group)) => {
                let is_old = body.len() == 24;
                let is_link_local = source[0] == 0xfe && source[1] & 0xc0 == 0x80;
                if !is_link_local
                    || (!is_old && body.len() < 28)
                    || (group.is_any() && addr != ALL_NODES)
                {
                    return Err(Refused::Broken);
                }
                let code = u16::from_be_bytes([body[4], body[5]]);
                let (delay_ms, asks) = if is_old {
                    (u64::from(code), code != 0)
                } else {
                    (decoded(code.into(), 12), body[26..28] == [0, 0])
                };
                let about = (Address::V6(source), Some(group).filter(|_| asks));
                self.query(from, about, delay_ms, now_ms);
                Ok(message)
            }
            _ => {
                if body[0] == 151 && addr == ALL_SNOOPERS6 {
                    self.state.lock().mark_router(from.port, 1, now_ms);
                }
                Ok(data)
            }
        }
    }

    /// `br_ip4_multicast_igmp3_report`, `br_ip6_multicast_mld2_report`: the records of a
    /// report, with addresses of `size` bytes. The sources do not matter, but for that there
    /// are some.
    fn report(&self, from: &Arrival, size: usize, body: &[u8], now_ms: u64) -> Result<(), Refused> {
        let mut rest = &body[8..];
        for _ in 0..u16::from_be_bytes([body[6], body[7]]) {
            let record = rest.split_at_checked(4 + size);
            let (head, behind) = record.ok_or(Refused::Broken)?;
            let sources = usize::from(u16::from_be_bytes([head[2], head[3]]));
            rest = behind.get(sources * size..).ok_or(Refused::Broken)?;
            let group = Address::of(&head[4..]).ok_or(Refused::Broken)?;
            match head[0] {
                // Nothing is wanted any more: IS_INCLUDE, TO_INCLUDE.
                1 | 3 if sources == 0 => self.leave(from, group, now_ms),
                1..=6 => self.join(from, group, now_ms)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// `br_ip4_multicast_add_group`, `br_ip6_multicast_add_group`.
    fn join(&self, from: &Arrival, addr: Address, now_ms: u64) -> Result<(), Refused> {
        let until_ms = now_ms + MCAST_MEMBERSHIP_INTERVAL_MS;
        let vid = from.vid;
        if addr.is_for_all() || self.add(Group { addr, vid }, from.port, Some(until_ms)) {
            return Ok(());
        }
        Err(Refused::Full)
    }

    /// `port`, or the bridge device for [`DevUid::NONE`], wants `group` until then, or for
    /// good. `false` when the group is new and the table is full.
    pub(super) fn add(&self, group: Group, port: DevUid, until_ms: Option<u64>) -> bool {
        let mut state = self.state.lock();
        let groups = &mut state.groups;
        if !groups.contains_key(&group) {
            if groups.len() >= MCAST_HASH_MAX {
                return false;
            }
            groups.insert(group, Entry::default());
        }
        let Some(entry) = groups.get_mut(&group) else {
            return false;
        };
        if port == DevUid::NONE {
            entry.host_until_ms = until_ms.unwrap_or(u64::MAX);
            return true;
        }
        match entry.members.iter_mut().find(|m| m.port == port) {
            // What is for good stays so.
            Some(member) => member.until_ms = member.until_ms.and(until_ms),
            None => entry.members.push(Member { port, until_ms }),
        }
        true
    }

    /// `br_multicast_leave_group`: one host behind the port does not want `addr` any more.
    /// Where a querier is there, it asks whether another one does.
    fn leave(&self, from: &Arrival, addr: Address, now_ms: u64) {
        let mut state = self.state.lock();
        let family = usize::from(matches!(addr, Address::V6(_)));
        let is_asked = state.queriers[family].until_ms > now_ms;
        let vid = from.vid;
        let entry = state.groups.get_mut(&Group { addr, vid });
        let Some(entry) = entry.filter(|_| !addr.is_for_all()) else {
            return;
        };
        if from.fast_leave && from.port != DevUid::NONE {
            entry.ends(from.port, now_ms);
        } else if !is_asked {
            entry.ends(from.port, now_ms + LAST_MEMBER_MS);
        }
    }

    /// `br_ip4_multicast_query`, `br_ip6_multicast_query`: `source` asks for `group`, or for
    /// all of them. Who does not answer within the delay is gone.
    fn query(
        &self,
        from: &Arrival,
        (source, group): (Address, Option<Address>),
        delay_ms: u64,
        now_ms: u64,
    ) {
        let Some(addr) = group else {
            return;
        };
        let delay_ms = delay_ms.max(1);
        let mut state = self.state.lock();
        if addr.is_any() {
            state.heard_querier(from.port, source, delay_ms, now_ms);
            return;
        }
        let vid = from.vid;
        if let Some(entry) = state.groups.get_mut(&Group { addr, vid }) {
            let until_ms = now_ms + delay_ms * LAST_MEMBER_COUNT;
            entry.host_until_ms = entry.host_until_ms.min(until_ms);
            for member in entry.members.iter_mut() {
                member.until_ms = member.until_ms.map(|old| old.min(until_ms));
            }
        }
    }

    /// `br_multicast_querier_exists`, `br_multicast_flood`: where a frame goes, `None` for
    /// every port.
    pub(super) fn targets(&self, found: &Found, now_ms: u64) -> Option<Targets> {
        let state = self.state.lock();
        let family = found.family;
        let querier = &state.queriers[family];
        if querier.since_ms > now_ms || querier.until_ms <= now_ms {
            return None;
        }
        let entry = found.group.and_then(|group| state.groups.get(&group));
        let entry = entry.filter(|entry| entry.counts(now_ms));
        if entry.is_none() && !found.routers_only {
            return None;
        }
        let mut targets = Targets {
            ports: Vec::new(),
            local: entry.is_some_and(|entry| entry.host_until_ms > now_ms),
        };
        let members = entry.iter().flat_map(|entry| entry.members.iter());
        let members = members.filter(|m| m.counts(now_ms)).map(|m| m.port);
        let routers = state.routers.iter();
        let routers = routers.filter(|r| r.until_ms[family] > now_ms);
        for port in members.chain(routers.map(|r| r.port)) {
            if port == DevUid::NONE {
                targets.local = true;
            } else if !targets.ports.contains(&port) {
                targets.ports.push(port);
            }
        }
        Some(targets)
    }

    /// `br_multicast_ngroups_get`: how many groups a port is a member of.
    pub(super) fn joined(&self, port: DevUid, now_ms: u64) -> usize {
        let state = self.state.lock();
        let is_in = |m: &Member| m.port == port && m.counts(now_ms);
        let groups = state.groups.values();
        groups.filter(|e| e.members.iter().any(is_in)).count()
    }

    /// Whether `port` was in `group`, and is no more.
    pub(super) fn remove(&self, group: &Group, port: DevUid) -> bool {
        let mut state = self.state.lock();
        let Some(entry) = state.groups.get_mut(group) else {
            return false;
        };
        let had = entry.members.iter().any(|m| m.port == port);
        entry.members.retain(|m| m.port != port);
        if entry.members.is_empty() && entry.host_until_ms == 0 {
            state.groups.remove(group);
        }
        had
    }

    /// `br_multicast_disable_port`: the port is a member of no group any more, and no router
    /// is behind it.
    pub(super) fn leave_all(&self, port: DevUid) {
        let mut state = self.state.lock();
        state.routers.retain(|router| router.port != port);
        state.groups.retain(|_, entry| {
            entry.members.retain(|m| m.port != port);
            !entry.members.is_empty() || entry.host_until_ms != 0
        });
    }

    /// What has passed its time takes no memory any more.
    pub(super) fn age(&self, now_ms: u64) {
        let mut state = self.state.lock();
        let counts = |router: &Router| router.until_ms.iter().any(|until| *until > now_ms);
        state.routers.retain(counts);
        state.groups.retain(|_, entry| {
            entry.members.retain(|m| m.counts(now_ms));
            entry.counts(now_ms)
        });
    }

    /// Every group with those in it.
    pub(super) fn dump(&self, now_ms: u64) -> Vec<Shown> {
        let state = self.state.lock();
        let mut shown = Vec::new();
        for (group, entry) in state.groups.iter() {
            let group = *group;
            if entry.host_until_ms > now_ms {
                shown.push(Shown {
                    group,
                    port: DevUid::NONE,
                    left_ms: Some(entry.host_until_ms - now_ms),
                });
            }
            let members = entry.members.iter().filter(|m| m.counts(now_ms));
            shown.extend(members.map(|m| Shown {
                group,
                port: m.port,
                left_ms: m.until_ms.map(|until_ms| until_ms - now_ms),
            }));
        }
        shown
    }

    /// The ports with a router behind them, and how long each of IPv4 and IPv6 still counts,
    /// 0 for none.
    pub(super) fn routers(&self, now_ms: u64) -> Vec<(DevUid, [u64; 2])> {
        let state = self.state.lock();
        let left = |r: &Router| (r.port, r.until_ms.map(|until| until.saturating_sub(now_ms)));
        let routers = state.routers.iter().map(left);
        let ports = routers.filter(|(port, left)| *port != DevUid::NONE && *left != [0; 2]);
        ports.collect()
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn len(&self) -> usize {
        self.state.lock().groups.len()
    }
}

impl State {
    /// `br_ip4_multicast_mark_router`, `br_ip6_multicast_mark_router`.
    fn mark_router(&mut self, port: DevUid, family: usize, now_ms: u64) {
        let until_ms = now_ms + QUERIER_INTERVAL_MS;
        match self.routers.iter_mut().find(|r| r.port == port) {
            Some(router) => router.until_ms[family] = until_ms,
            None => {
                let mut router = Router {
                    port,
                    until_ms: [0; 2],
                };
                router.until_ms[family] = until_ms;
                self.routers.push(router);
            }
        }
    }

    /// `br_ip4_multicast_query_received`, `br_multicast_select_querier`: of several queriers
    /// the one with the lowest address counts.
    fn heard_querier(&mut self, port: DevUid, source: Address, delay_ms: u64, now_ms: u64) {
        let family = usize::from(matches!(source, Address::V6(_)));
        let querier = &mut self.queriers[family];
        let is_there = querier.until_ms > now_ms;
        if is_there
            && querier
                .addr
                .is_some_and(|addr| !addr.is_any() && source > addr)
        {
            return;
        }
        querier.addr = Some(source);
        if !is_there {
            querier.since_ms = now_ms + delay_ms;
        }
        querier.until_ms = now_ms + QUERIER_INTERVAL_MS;
        self.mark_router(port, family, now_ms);
    }
}

/// `igmpv3_mrt`, `mldv2_mrc`: a number, or one with an exponent of three bits in front of the
/// lower `bits` where the highest bit is set.
fn decoded(code: u32, bits: u32) -> u64 {
    let code = u64::from(code);
    if code >> (bits + 3) == 0 {
        return code;
    }
    let mantissa = (code & ((1 << bits) - 1)) | (1 << bits);
    mantissa << (((code >> bits) & 7) + 3)
}
