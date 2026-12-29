// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which ports of a bridge want which multicast groups, and behind which of them a router
//! is: what the bridge overhears of IGMP and Multicast Listener Discovery, and what it asks
//! itself (net/bridge/br_multicast.c, br_multicast_eht.c and br_mdb.c of v7.4).
//!
//! A frame for a group goes to the ports that want it and to those with a router, but only
//! while a querier is there: nobody would tell the bridge of the groups otherwise, and it
//! sends the frame to every port. Where the bridge speaks version 3 of IGMP, or 2 of
//! Multicast Listener Discovery, the sources that a port wants of a group count too: each
//! has an entry of its own, a group with a source.
//!
//! [`Mdb`] has the lock (`br->multicast_lock`), which is taken after that of the bridges and
//! held for no device: what is to be sent, and who is to be told, waits until it is free.
//! All times are in milliseconds of the clock of the bridges' timers.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use super::{stp, Port, BRIDGES};
use crate::iface::{self, DevUid};
use crate::pkt::ip_checksum;
use crate::pkt_ipv6::pseudo_checksum;

mod hosts;
mod query;
mod settings;
mod state;
mod stats;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

pub(crate) use settings::ATTRIBUTES;
pub(crate) use state::{
    Config, Failed, Flush, Mode, BLOCKED, FAST_LEAVE, PERMANENT, SOURCES_MAX, STAR_EXCL,
};
use state::{Key, State};
pub(crate) use stats::{Kind, Way};

/// The groups that all bridges hold together, and how many at most when one of them holds
/// more than `BR_MULTICAST_DEFAULT_HASH_MAX`: its `mcast_hash_max` alone is no bound on the
/// memory, where Linux finds none any more.
static HELD: AtomicUsize = AtomicUsize::new(0);
const HELD_MAX: usize = 1 << 16;

fn may_hold(held: usize) -> bool {
    held < settings::HASH_MAX_DEFAULT as usize || HELD.load(Ordering::Relaxed) < HELD_MAX
}

/// A bridge that held `old` groups holds `new`.
fn count_held(old: usize, new: usize) {
    if new > old {
        HELD.fetch_add(new - old, Ordering::Relaxed);
    } else if old > new {
        HELD.fetch_sub(old - new, Ordering::Relaxed);
    }
}

/// The address of a group or a source, of either family or of the link layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
    Mac([u8; 6]),
}

impl Address {
    /// The 4 or 16 bytes of `raw`.
    pub(crate) fn of(raw: &[u8]) -> Option<Self> {
        let v4 = || raw.try_into().map(Self::V4);
        raw.try_into().map(Self::V6).or_else(|_| v4()).ok()
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::V4(addr) => addr,
            Self::V6(addr) => addr,
            Self::Mac(addr) => addr,
        }
    }

    pub(crate) fn is_any(&self) -> bool {
        self.bytes().iter().all(|byte| *byte == 0)
    }

    /// The address of zeros of the same family.
    fn zero(&self) -> Self {
        match self {
            Self::V4(_) => Self::V4([0; 4]),
            Self::V6(_) => Self::V6([0; 16]),
            Self::Mac(_) => Self::Mac([0; 6]),
        }
    }

    /// 0 for IPv4, 1 for IPv6.
    fn family(&self) -> usize {
        usize::from(matches!(self, Self::V6(_)))
    }

    /// Nobody is asked about it: `ipv4_is_local_multicast`, `ipv6_addr_is_ll_all_nodes`.
    pub(crate) fn is_for_all(&self) -> bool {
        match self {
            Self::V4(addr) => addr[..3] == [224, 0, 0],
            Self::V6(_) => *self == ALL_NODES,
            Self::Mac(_) => false,
        }
    }

    pub(crate) fn is_multicast(&self) -> bool {
        match self {
            Self::V4(addr) => addr[0] & 0xf0 == 224,
            Self::V6(addr) => addr[0] == 0xff,
            Self::Mac(addr) => addr[0] & 1 != 0,
        }
    }

    /// `br_multicast_new_group_src`: it may be the source of something.
    fn may_send(&self) -> bool {
        match self {
            Self::V4(addr) => addr[0] != 0 && !self.is_multicast(),
            Self::V6(_) => !self.is_any() && !self.is_multicast(),
            Self::Mac(_) => false,
        }
    }
}

const ALL_HOSTS: Address = Address::V4([224, 0, 0, 1]);
const ALL_NODES: Address = Address::V6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
/// Where all PIM routers listen, and where routers make themselves known (RFC 4286).
const PIM_ROUTERS: Address = Address::V4([224, 0, 0, 13]);
const SNOOPERS: [u8; 4] = [224, 0, 0, 106];
const SNOOPERS6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x6a];

/// `struct br_ip`: a group in a VLAN, which is 0 where the bridge does not filter by them,
/// or what one source sends to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Group {
    pub(crate) vid: u16,
    pub(crate) addr: Address,
    pub(crate) source: Option<Address>,
}

impl Group {
    /// `br_multicast_is_star_g`: whatever the source is.
    pub(crate) fn is_star(&self) -> bool {
        self.source.is_none() && !matches!(self.addr, Address::Mac(_))
    }
}

/// Where a frame comes from.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arrival {
    /// [`DevUid::NONE`] for the bridge device.
    pub(super) port: DevUid,
    pub(super) vid: u16,
    /// The bridge device has `IFF_ALLMULTI`.
    pub(super) allmulti: bool,
}

/// Why a frame goes nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// A message that is not as it has to be.
    Broken,
    /// `br_multicast_new_group`: another group is too much. Nothing is snooped any more.
    Full,
    /// The port is in as many groups as it may be, or the memory for them is used up.
    NoMemory,
}

/// Where a frame goes that not every port gets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Targets {
    pub(super) ports: Vec<DevUid>,
    /// Ports with `mcast_to_unicast`, each with a host behind it that gets a frame of its own.
    pub(super) hosts: Vec<(DevUid, [u8; 6])>,
    /// The bridge device gets it too.
    pub(super) local: bool,
}

/// What is known of a frame for a group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Snooped {
    /// The message about groups that it is, where they are counted.
    pub(super) message: Option<Kind>,
    /// `None` for every port.
    pub(super) targets: Option<Targets>,
}

/// A port in a group as others are shown it, `port` being [`DevUid::NONE`] for the bridge
/// device, with the time that is left, 0 for one that is not limited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    pub(crate) group: Group,
    pub(crate) port: DevUid,
    /// `MDB_PG_FLAGS_*`.
    pub(crate) flags: u8,
    pub(crate) left_ms: u64,
    pub(crate) protocol: u8,
    /// Where sources count, with those that it has.
    pub(crate) mode: Option<Mode>,
    pub(crate) sources: TcbVec<(Address, u64)>,
}

/// A port with a router behind it: how long that counts for each family with one, and what is
/// left of the timer that runs longest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouterPort {
    pub(crate) port: DevUid,
    pub(crate) kind: u8,
    pub(crate) left_ms: [Option<u64>; 2],
    pub(crate) most_ms: u64,
}

/// What listeners are told of.
#[derive(Debug)]
pub(crate) enum Event {
    Group { gone: bool, shown: Shown },
    Router { gone: bool, port: DevUid },
}

/// A message about groups, or what else a frame is.
#[derive(Debug)]
enum Message<'a> {
    Data,
    /// From a router: PIM version 2, a hello, or one that advertises itself.
    Router,
    Join(Address),
    Leave(Address),
    /// Records with addresses of `size` bytes, behind the first 8 of `body`.
    Report {
        size: usize,
        body: &'a [u8],
    },
    /// About one group or any, none where only sources are asked for; `suppress` in the layout
    /// for sources.
    Query {
        group: Option<Address>,
        delay_ms: u64,
        suppress: bool,
    },
}

/// A frame as far as it matters for where it goes.
#[derive(Debug)]
struct Parsed<'a> {
    /// 0 for IPv4, 1 for IPv6.
    family: Option<usize>,
    source: Address,
    to: Address,
    /// `mrouters_only`: beside those that want it, routers alone get it.
    routers_only: bool,
    kind: Option<Kind>,
    message: Message<'a>,
}

/// `br_multicast_ipv4_rcv`, `ip_mc_check_igmp`.
fn parse4(packet: &[u8]) -> Result<Parsed<'_>, Refused> {
    let word = |at: usize| {
        packet
            .get(at..at + 2)
            .map(|n| u16::from_be_bytes([n[0], n[1]]))
    };
    let first = packet.first().ok_or(Refused::Broken)?;
    let header_len = usize::from(first & 0xf) * 4;
    let total = word(2).map_or(0, usize::from);
    let whole = packet.get(..total).ok_or(Refused::Broken)?;
    let (header, body) = whole.split_at_checked(header_len).ok_or(Refused::Broken)?;
    if header_len < 20 || first >> 4 != 4 || ip_checksum(header) != 0 {
        return Err(Refused::Broken);
    }
    let of = |raw: &[u8]| Address::of(raw).ok_or(Refused::Broken);
    let (source, to) = (of(&header[12..16])?, of(&header[16..20])?);
    let is_igmp = header[9] == crate::igmp::PROTOCOL;
    if is_igmp && (body.len() < 8 || ip_checksum(body) != 0) {
        return Err(Refused::Broken);
    }
    let kind = if is_igmp { body[0] } else { 0 };
    let message = match kind {
        0x12 | 0x16 => Message::Join(of(&body[4..8])?),
        0x17 => Message::Leave(of(&body[4..8])?),
        0x22 => Message::Report { size: 4, body },
        0x11 => {
            let group = of(&body[4..8])?;
            let is_old = body.len() == 8;
            if (!is_old && body.len() < 12) || (group.is_any() && to != ALL_HOSTS) {
                return Err(Refused::Broken);
            }
            let code = body[1];
            let (delay_ms, group) = match (is_old, code) {
                // Version 1 asks for every group.
                (true, 0) => (10_000, Some(group.zero())),
                (true, _) => (u64::from(code) * 100, Some(group)),
                (false, _) => {
                    let delay_ms = decoded(code.into(), 4) * 100;
                    (delay_ms, Some(group).filter(|_| body[10..12] == [0, 0]))
                }
            };
            Message::Query {
                group,
                delay_ms,
                suppress: !is_old && body[8] & 0x08 != 0,
            }
        }
        0x30 if to == Address::V4(SNOOPERS) => Message::Router,
        _ if header[9] == 103 && to == PIM_ROUTERS && body.first() == Some(&0x20) => {
            Message::Router
        }
        _ => Message::Data,
    };
    let kind = Kind::of(false, body).filter(|_| is_igmp);
    let routers_only = match message {
        // Other hosts are not to hear reports of versions 1 and 2.
        Message::Join(_) => true,
        _ => kind.is_none() && !to.is_for_all(),
    };
    Ok(Parsed {
        family: Some(0),
        source,
        to,
        routers_only,
        kind,
        message,
    })
}

/// `ipv6_skip_exthdr` from the Hop-by-Hop header on: what follows the extension headers of
/// `payload`, and which protocol that is.
fn skip_headers(payload: &[u8]) -> Result<(u8, &[u8]), Refused> {
    const NO_NEXT: u8 = 59;
    let (mut next, mut rest) = (0, payload);
    loop {
        let len = match next {
            NO_NEXT => return Err(Refused::Broken),
            0 | 43 | 44 | 51 | 60 => {
                let head = rest.first_chunk::<4>().ok_or(Refused::Broken)?;
                let blocks = usize::from(head[1]);
                match next {
                    // Behind a fragment that is not the first there is no header.
                    44 if u16::from_be_bytes([head[2], head[3]]) & !7 != 0 => {
                        return Ok((next, rest));
                    }
                    44 => 8,
                    51 => (blocks + 2) * 4,
                    _ => (blocks + 1) * 8,
                }
            }
            _ => return Ok((next, rest)),
        };
        next = rest[0];
        rest = rest.get(len..).unwrap_or_default();
    }
}

/// `br_multicast_ipv6_rcv`, `ipv6_mc_check_mld`.
fn parse6(packet: &[u8]) -> Result<Parsed<'_>, Refused> {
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
    let mut parsed = Parsed {
        family: Some(1),
        source: Address::V6(source),
        to: Address::V6(to),
        routers_only: Address::V6(to) != ALL_NODES,
        kind: None,
        message: Message::Data,
    };
    // Messages about groups have the Router Alert option.
    if header[6] != 0 {
        return Ok(parsed);
    }
    let (next, body) = skip_headers(payload)?;
    if next != 58 {
        return Ok(parsed);
    }
    if body.len() < 8 || pseudo_checksum(source, to, 58, body) != 0 {
        return Err(Refused::Broken);
    }
    let group = body.get(8..24).and_then(Address::of);
    parsed.message = match (body[0], group) {
        (131, Some(group)) => Message::Join(group),
        (132, Some(group)) => Message::Leave(group),
        (143, Some(_)) => Message::Report { size: 16, body },
        (130, Some(group)) => {
            let is_old = body.len() == 24;
            let is_link_local = source[0] == 0xfe && source[1] & 0xc0 == 0x80;
            if !is_link_local
                || (!is_old && body.len() < 28)
                || (group.is_any() && parsed.to != ALL_NODES)
            {
                return Err(Refused::Broken);
            }
            let code = u16::from_be_bytes([body[4], body[5]]);
            let (delay_ms, asks) = if is_old {
                (u64::from(code), code != 0)
            } else {
                (decoded(code.into(), 12), body[26..28] == [0, 0])
            };
            Message::Query {
                group: Some(group).filter(|_| asks),
                delay_ms,
                suppress: !is_old && body[24] & 0x08 != 0,
            }
        }
        (151, _) if to == SNOOPERS6 => {
            parsed.message = Message::Router;
            return Ok(parsed);
        }
        _ => return Ok(parsed),
    };
    parsed.kind = Kind::of(true, body);
    parsed.routers_only = matches!(parsed.message, Message::Join(_));
    Ok(parsed)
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

/// What is left to do once the lock is free.
#[derive(Debug)]
struct After {
    events: TcbVec<Event>,
    /// A time that the kernel's timer is to run until.
    deadline: Option<u64>,
    has_queries: bool,
}

/// `br->mdb_hash_tbl` and all that belongs to it.
#[derive(Debug)]
pub(crate) struct Mdb {
    /// The number of the bridge.
    bridge: u64,
    state: IrqSafeSpinLock<State>,
    /// The bridge device is in the groups of [`SNOOPERS`].
    is_snooper: IrqSafeSpinLock<bool>,
}

impl Mdb {
    pub(super) fn new(bridge: u64) -> Self {
        Self {
            bridge,
            state: IrqSafeSpinLock::new(State::new()),
            is_snooper: IrqSafeSpinLock::new(false),
        }
    }

    /// `f` with the lock held at the time `now`. What it leaves to do is for [`Self::settle`],
    /// so that the lock of the bridges may be held.
    fn now<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let now = stp::now_ms();
        let mut state = self.state.lock();
        state.begin(now);
        f(&mut state)
    }

    /// `f` with the lock held at the time `now`, and then what it left to do.
    fn at<R>(&self, now: u64, f: impl FnOnce(&mut State) -> R) -> R {
        let (result, after) = {
            let mut state = self.state.lock();
            state.begin(now);
            let result = f(&mut state);
            let deadline = state.end();
            let after = After {
                events: core::mem::take(&mut state.events),
                deadline,
                has_queries: state.has_queries(),
            };
            (result, after)
        };
        if let Some(deadline) = after.deadline {
            stp::arm(deadline);
        }
        if after.has_queries {
            stp::kick();
        }
        if !after.events.is_empty() {
            crate::netlink_route::mdb::notify(self.bridge, &after.events);
        }
        result
    }

    /// Do what is left to do. Not with the lock of the bridges held.
    pub(super) fn settle(&self) {
        let snoops = self.at(stp::now_ms(), |state| state.running && state.set.snooping);
        let changed = core::mem::replace(&mut *self.is_snooper.lock(), snoops) != snoops;
        if changed {
            self.follow_snoopers(snoops);
        }
    }

    /// `br_multicast_join_snoopers`, `br_multicast_leave_snoopers`: routers make themselves
    /// known to those that snoop (RFC 4286).
    fn follow_snoopers(&self, joins: bool) {
        let bridge = name_of(self.bridge).and_then(|name| iface::lookup(&name));
        let Some(dev) = bridge else {
            return;
        };
        let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
        // A device without IPv4 or IPv6 has no groups of it.
        if joins {
            let everything = crate::igmp::Mode::Exclude;
            let _ = crate::igmp::join(net_ns_id, name, &SNOOPERS, everything);
            let _ = crate::ipv6::mcast::join(net_ns_id, name, &SNOOPERS6, everything);
        } else {
            let _ = crate::igmp::leave(net_ns_id, name, &SNOOPERS);
            let _ = crate::ipv6::mcast::leave(net_ns_id, name, &SNOOPERS6);
        }
    }

    /// The bridge is up or not, and has `ports`; those of `disabled` were disabled, and with
    /// `selected` the states of the others decided anew. The lock of the bridges is held.
    pub(super) fn sync(&self, up: bool, ports: &[Port], disabled: &[DevUid], selected: bool) {
        self.now(|state| state.sync(up, ports, disabled, selected));
    }

    /// Run the timers that are over, and send the queries that wait.
    pub(super) fn work(&self, name: &str) {
        self.settle();
        let queries = self.state.lock().take_queries();
        if queries.is_empty() {
            return;
        }
        if let Some(dev) = iface::lookup(name) {
            for query in queries.iter() {
                query::send(&dev, self, query);
            }
        }
    }

    /// The next time that something is to be done.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn next(&self) -> Option<u64> {
        self.state.lock().next()
    }

    /// `br_multicast_select_own_querier`.
    fn asked_from(&self, source: Address) {
        self.state.lock().queriers[source.family()].addr = source;
    }

    /// `br_opt_toggle(br, BROPT_HAS_IPV6_ADDR, has)`.
    fn has_ipv6(&self, has: bool) {
        self.state.lock().has_ipv6 = has;
    }

    /// `br_multicast_count`.
    pub(super) fn count(&self, port: DevUid, kind: Kind, way: Way) {
        self.state.lock().count(port, kind, way);
    }

    /// `br_multicast_get_stats` for a port or, for [`DevUid::NONE`], the bridge device.
    pub(super) fn stats(&self, port: DevUid) -> Vec<u8> {
        let state = self.state.lock();
        let context = state.context(port);
        context.map_or(&state.counts, |p| &p.counts).bytes()
    }

    /// `br_multicast_rcv` for a frame for a group, which has no VLAN tag: what it says of
    /// groups is kept. Then `br_mdb_entry_skb_get` and `br_multicast_querier_exists`: where it
    /// goes.
    pub(super) fn snoop(&self, from: &Arrival, frame: &[u8], now: u64) -> Result<Snooped, Refused> {
        let split = frame.split_at_checked(crate::pkt::ETH_HDR_LEN);
        let is_on = self.state.lock().set.snooping;
        let Some((head, packet)) = split.filter(|_| is_on) else {
            return Ok(Snooped::default());
        };
        let (mut to, mut mac) = ([0; 6], [0; 6]);
        to.copy_from_slice(&head[..6]);
        mac.copy_from_slice(&head[6..12]);
        let parsed = match [head[12], head[13]] {
            [0x08, 0x00] => parse4(packet),
            [0x86, 0xdd] => parse6(packet),
            _ => Ok(Parsed {
                family: None,
                source: Address::Mac(mac),
                to: Address::Mac(to),
                routers_only: false,
                kind: None,
                message: Message::Data,
            }),
        };
        let parsed = parsed.inspect_err(|_| {
            let family = usize::from(head[12] != 0x08);
            self.state.lock().count_error(from.port, family);
        })?;
        let key = |addr| Key {
            group: Group {
                vid: from.vid,
                addr,
                source: None,
            },
            port: from.port,
            mac,
        };
        let mut heard = Ok(());
        if let Message::Report { size, body } = parsed.message {
            heard = self.heard_report(&key, &parsed.source, (size, body), now);
        }
        self.at(now, |state| {
            match parsed.message {
                Message::Join(group) => heard = state.join(&key(group)),
                Message::Leave(group) => state.leave(&key(group)),
                Message::Router => state.mark_router(from.port, parsed.source.family()),
                Message::Query {
                    group: Some(group),
                    delay_ms,
                    suppress,
                } => {
                    if group.is_any() {
                        state.heard_querier(from.port, parsed.source, delay_ms);
                    } else if !(suppress && state.by_source(&group)) {
                        state.heard_query(from.port, &key(group).group, delay_ms);
                    }
                }
                _ => {}
            }
            let message = parsed.kind.filter(|_| state.set.stats);
            if let Some(kind) = message {
                state.count(from.port, kind, Way::Received);
            }
            heard?;
            Ok(Snooped {
                message,
                targets: targets(state, from, &parsed),
            })
        })
    }

    /// `br_ip4_multicast_igmp3_report`, `br_ip6_multicast_mld2_report`: each record with the
    /// lock taken anew.
    fn heard_report(
        &self,
        key: &impl Fn(Address) -> Key,
        host: &Address,
        (size, body): (usize, &[u8]),
        now: u64,
    ) -> Result<(), Refused> {
        let mut rest = &body[8..];
        for _ in 0..u16::from_be_bytes([body[6], body[7]]) {
            let record = rest.split_at_checked(4 + size);
            let (head, behind) = record.ok_or(Refused::Broken)?;
            let len = usize::from(u16::from_be_bytes([head[2], head[3]])) * size;
            let (sources, behind) = behind.split_at_checked(len).ok_or(Refused::Broken)?;
            rest = behind;
            if !matches!(head[0], 1..=6) {
                continue;
            }
            let group = Address::of(&head[4..]).ok_or(Refused::Broken)?;
            let sources = sources.chunks_exact(size).filter_map(Address::of);
            let sources: Vec<Address> = sources.collect();
            self.at(now, |state| {
                state.record(&key(group), head[0], &sources, host)
            })?;
        }
        Ok(())
    }

    // ── An administrator, and who asks ──────────────────────────────────

    /// `br_mdb_config_init`: groups are configured only while the bridge is up and snoops.
    pub(crate) fn is_ready(&self) -> Result<(), Failed> {
        let state = self.state.lock();
        if !state.running {
            return Err((super::EINVAL, "bridge: Bridge device is not running"));
        }
        if !state.set.snooping {
            let why = "bridge: Bridge's multicast processing is disabled";
            return Err((super::EINVAL, why));
        }
        Ok(())
    }

    /// `__br_mdb_add`.
    pub(crate) fn configure(&self, config: &Config<'_>) -> Result<(), Failed> {
        self.at(stp::now_ms(), |state| state.configure(config))
    }

    /// `__br_mdb_del`: whether `port`, or the bridge device for [`DevUid::NONE`], was in the
    /// group.
    pub(crate) fn remove(&self, group: &Group, port: DevUid) -> bool {
        self.at(stp::now_ms(), |state| state.remove(group, port))
    }

    /// `br_mdb_flush`.
    pub(crate) fn flush(&self, flush: &Flush) {
        self.at(stp::now_ms(), |state| state.flush(flush));
    }

    /// The next groups behind `after`, each with those in it, a few at a time. Empty at the
    /// end.
    pub(crate) fn dump(&self, after: Option<&Group>) -> Vec<Vec<Shown>> {
        const MOST: usize = 64;
        self.at(stp::now_ms(), |_| ());
        self.state.lock().dump(after, MOST)
    }

    /// `br_mdb_get`.
    pub(crate) fn get(&self, group: &Group) -> Option<Vec<Shown>> {
        self.at(stp::now_ms(), |_| ());
        self.state.lock().get(group)
    }

    /// `br_rports_fill_info`.
    pub(crate) fn routers(&self) -> Vec<RouterPort> {
        self.state.lock().routers()
    }

    /// `br_multicast_dump_querier_state`: for each family that has a querier its address, the
    /// port that it is behind, and what is left of its time.
    pub(super) fn queriers(&self) -> [Option<(Address, DevUid, Option<u64>)>; 2] {
        let state = self.state.lock();
        [0, 1].map(|family| {
            let other = state.other[family];
            let querier = &state.queriers[family];
            let left = other.map(|_| state.clock.left(other));
            let is_there = state.set.snooping && (state.set.querier || other.is_some());
            is_there.then_some((querier.addr, querier.port, left))
        })
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn len(&self) -> usize {
        self.state.lock().len()
    }

    /// The bridge of a test: up, with `ports`.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn open_for_test(&self, ports: &[Port], now: u64) {
        self.at(now, |state| state.sync(true, ports, &[], true));
    }
}

impl State {
    fn count(&mut self, port: DevUid, kind: Kind, way: Way) {
        if !self.set.stats {
            return;
        }
        match self.context_mut(port) {
            Some(context) => context.counts.add(kind, way),
            None => self.counts.add(kind, way),
        }
    }

    /// `br_multicast_err_count`.
    fn count_error(&mut self, port: DevUid, family: usize) {
        if !self.set.stats {
            return;
        }
        match self.context_mut(port) {
            Some(context) => context.counts.add_error(family),
            None => self.counts.add_error(family),
        }
    }
}

/// Where a frame goes, `None` for every port.
fn targets(state: &State, from: &Arrival, parsed: &Parsed<'_>) -> Option<Targets> {
    let family = parsed.family;
    if !state.set.snooping || family.is_some_and(|family| !state.has_querier(family)) {
        return None;
    }
    let routers: Vec<DevUid> = state.router_ports(family.unwrap_or(0)).collect();
    let mut targets = Targets::default();
    let group = Group {
        vid: from.vid,
        addr: parsed.to,
        source: Some(parsed.source).filter(|_| family.is_some()),
    };
    // Messages about groups go to nobody for being in one.
    let is_data = parsed.kind.is_none();
    let wanted = is_data.then(|| state.wanted(&group, &routers, &mut targets));
    if wanted.flatten().is_none() && !parsed.routers_only {
        return None;
    }
    for port in routers {
        if !targets.ports.contains(&port) {
            targets.ports.push(port);
        }
    }
    targets.local |= state.is_router(family) || from.allmulti;
    Some(targets)
}

/// The name of the bridge with this number.
pub(crate) fn name_of(id: u64) -> Option<String> {
    let bridges = BRIDGES.lock();
    let bridge = bridges.iter().find(|b| b.id == id)?;
    Some(String::from(bridge.name.as_str()))
}
