// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`,
// `include/net/nexthop.h`).

//! Next hop objects (`ip nexthop`): next hops, and groups of them with weights,
//! that have a number of their own. Routes name them by it, so that one request
//! changes where all of these lead.
//!
//! Each namespace has its objects by their number. A group holds what its members
//! say, and a member the numbers of its groups, so an object keeps none of the
//! others alive. A group is no member of a group.
//!
//! A route holds the object that it names, and goes with it: whoever takes an object
//! out of the table marks it first and then looks for its routes, and whoever adds a
//! route looks for the mark after that. What an object says is behind a lock of its
//! own, for as long as it takes to copy a pointer ([`Nexthop::shape`]), so that a
//! packet asks the route alone.

use alloc::vec::Vec;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::errno::{EEXIST, EINVAL, ENOENT, ENOMEM};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};
use narf_lib::tcb_map::{TcbChunks, TcbSet};

use crate::ipv4::Ipv4Addr;
use crate::ipv6::ndp::{self, FailedNeigh, NeighState};
use crate::ipv6::route::Group as Group6;
use crate::netdev_notifier as nn;
use crate::netlink_route::AF_INET;
use crate::obj_memory::ObjMemory;
use crate::per_net::PerNet;
use crate::route::Scope;
use crate::tcb_map::TcbMap;

pub(crate) mod resilient;

/// The address of a router, or of a destination on the link, with its family
/// (`nhc_gw`, `nhc_gw_family`). An IPv4 packet may go to a router with an IPv6 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    V4(Ipv4Addr),
    V6([u8; 16]),
}

impl Gateway {
    /// Its address if that is an IPv4 one.
    pub fn v4(self) -> Option<[u8; 4]> {
        match self {
            Self::V4(ip) => Some(ip.0),
            Self::V6(_) => None,
        }
    }
}

impl From<Ipv4Addr> for Gateway {
    fn from(ip: Ipv4Addr) -> Self {
        Self::V4(ip)
    }
}

impl From<[u8; 4]> for Gateway {
    fn from(ip: [u8; 4]) -> Self {
        Self::V4(Ipv4Addr(ip))
    }
}

/// What an object that is no group says (`struct nh_info`).
#[derive(Clone, Debug)]
pub(crate) struct Info {
    pub(crate) net_ns_id: u64,
    /// `AF_INET` or `AF_INET6`.
    pub(crate) family: u8,
    /// Empty for one with [`Self::fdb`], and lo for a blackhole.
    pub(crate) iface: TcbString,
    /// The number of that device, 0 without one. A device keeps it, and the object goes
    /// when the device leaves the namespace.
    pub(crate) ifindex: u32,
    pub(crate) gateway: Option<Gateway>,
    /// Its IPv4 gateway was an address of the device itself when the object was made.
    pub(crate) own_gateway: bool,
    /// RTNH_F_ONLINK.
    pub(crate) onlink: bool,
    /// `reject_nh`: packets that come here are dropped.
    pub(crate) blackhole: bool,
    /// `fdb_nh`: the address of a tunnel's other end, for no route.
    pub(crate) fdb: bool,
    /// Its UDP port, 0 for that of the tunnel's device.
    pub(crate) dst_port: u16,
}

impl Info {
    /// The state of the router as an IPv6 neighbour. Lock order: the routes, then the
    /// neighbours.
    fn state6(&self) -> Option<NeighState> {
        let router = self.gateway6()?;
        ndp::state_in(self.net_ns_id, &self.iface, &router)
    }

    /// `nexthop_is_good_nh`: the router is not one that has no answer so far.
    fn answers(&self) -> bool {
        self.answers4() && self.state6().is_none_or(|state| !is_mute(state))
    }

    fn answers4(&self) -> bool {
        use crate::arp_cache::{entry_state, ArpState};
        let Some(Gateway::V4(router)) = self.gateway else {
            return true;
        };
        let state = entry_state(&self.iface, router.0);
        !matches!(state, Some(ArpState::Incomplete | ArpState::Failed))
    }

    /// Whether the router is one of `neighbours`, which are in their order
    /// ([`ndp::in_state`]).
    pub(crate) fn is_through(&self, neighbours: &[FailedNeigh]) -> bool {
        let Some(router) = self.gateway6() else {
            return false;
        };
        let own = (self.net_ns_id, &*self.iface, &router);
        neighbours
            .binary_search_by(|(ns, iface, ip)| (*ns, iface.as_str(), ip).cmp(&own))
            .is_ok()
    }

    /// What a member of a group is looked for by.
    fn way(&self) -> (&str, Option<&[u8]>) {
        (&self.iface, self.router())
    }

    /// The address of the router as messages have it.
    pub(crate) fn router(&self) -> Option<&[u8]> {
        match &self.gateway {
            Some(Gateway::V4(ip)) => Some(&ip.0),
            Some(Gateway::V6(ip)) => Some(ip),
            None => None,
        }
    }

    /// The router of an IPv6 route through it.
    pub(crate) fn gateway6(&self) -> Option<[u8; 16]> {
        match self.gateway {
            Some(Gateway::V6(ip)) => Some(ip),
            _ => None,
        }
    }
}

/// An IPv6 neighbour has no answer so far.
fn is_mute(state: NeighState) -> bool {
    matches!(state, NeighState::Incomplete | NeighState::Failed)
}

/// One of a group (`struct nh_grp_entry`).
#[derive(Clone, Debug)]
pub(crate) struct Member {
    pub(crate) id: u32,
    /// Its share of the flows.
    pub(crate) weight: u16,
    /// It has the hashes below this one that no member before it has
    /// (`hthr.upper_bound`, less one).
    below: u32,
    pub(crate) info: TcbArc<Info>,
    /// `packets_sw`: how many packets it was chosen for.
    packets: TcbArc<AtomicU64>,
}

impl Member {
    pub(crate) fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }
}

/// `struct nh_group`.
#[derive(Debug)]
pub(crate) struct Group {
    /// At least one.
    pub(crate) members: TcbChunks<Member>,
    /// The places of the members by their devices and routers, since a packet may have
    /// many routes through large groups asked for one of these.
    by_way: TcbVec<u32>,
    pub(crate) fdb: bool,
    /// NHA_HW_STATS_ENABLE. No device here has a counter of its own.
    pub(crate) hw_stats: bool,
    /// The buckets of a group that keeps a flow where it is.
    pub(crate) table: Option<TcbArc<resilient::Table>>,
}

impl Group {
    /// `nh_hthr_group_rebalance`: each member has as many of the hashes as its
    /// weight says.
    fn new(mut members: TcbChunks<Member>, fdb: bool, hw_stats: bool) -> Self {
        let total: u64 = members.iter().map(|m| u64::from(m.weight)).sum();
        let mut sum = 0;
        for member in members.iter_mut() {
            sum += u64::from(member.weight);
            // `DIV_ROUND_CLOSEST_ULL`.
            member.below = (((sum << 31) + total / 2) / total) as u32;
        }
        let mut by_way: TcbVec<u32> = (0..members.len() as u32).collect();
        by_way.sort_unstable_by(|a, b| {
            let way = |at: &u32| members[*at as usize].info.way();
            way(a).cmp(&way(b))
        });
        Self {
            members,
            by_way,
            fdb,
            hw_stats,
            table: None,
        }
    }

    /// The same group with other members.
    fn with(&self, members: TcbChunks<Member>) -> Self {
        Self {
            table: self.table.clone(),
            ..Self::new(members, self.fdb, self.hw_stats)
        }
    }

    /// `nexthop_select_path_hthr`: the member for a flow with `hash` (31 bits). Where
    /// its neighbour does not answer it is the next one whose does, or else the first
    /// such one. Nobody asks for the neighbours of the ends of tunnels
    /// (`nexthop_select_path_fdb`).
    fn select(&self, hash: u32) -> &Member {
        let members = &self.members;
        let own = members.partition_point(|m| m.below <= hash);
        let named = members.get(own);
        if let Some(member) = named.filter(|m| self.fdb || m.info.answers()) {
            return member;
        }
        // The state of each other one would be looked for among all neighbours.
        let mute = ndp::in_state(is_mute);
        let answers = |info: &Info| info.answers4() && !info.is_through(&mute);
        let mut order = (own..members.len()).chain(0..own);
        let found = order.find(|at| answers(&members[*at].info));
        &members[found.unwrap_or(0)]
    }

    /// The first member, in the order of [`Self::by_way`], that is not before `way`.
    fn first_from(&self, way: (&str, Option<&[u8]>)) -> Option<&Info> {
        let info_at = |at: &u32| &*self.members[*at as usize].info;
        let at = self.by_way.partition_point(|at| info_at(at).way() < way);
        self.by_way.get(at).map(info_at)
    }
}

/// The next hop of a flow, and where the packets that take it are counted.
#[derive(Debug)]
pub(crate) struct Choice<'a> {
    pub(crate) info: &'a TcbArc<Info>,
    packets: Option<&'a AtomicU64>,
    bucket: Option<&'a resilient::Bucket>,
}

impl<'a> Choice<'a> {
    /// A packet takes it, and counts.
    pub(crate) fn take(self) -> &'a TcbArc<Info> {
        if let Some(packets) = self.packets {
            packets.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(bucket) = self.bucket {
            bucket.set_busy();
        }
        self.info
    }
}

/// What an object says now. A copy shares it.
#[derive(Clone, Debug)]
pub(crate) enum Shape {
    Single(TcbArc<Info>),
    Group(TcbArc<Group>),
}

impl Shape {
    /// The next hops in their order: the one, or those of the group.
    pub(crate) fn infos(&self) -> impl Iterator<Item = &TcbArc<Info>> {
        let (one, members) = match self {
            Self::Single(info) => (Some(info), None),
            Self::Group(group) => (None, Some(&group.members)),
        };
        let members = members.into_iter().flatten();
        one.into_iter().chain(members.map(|member| &member.info))
    }

    /// Call `f` with each device that packets can leave by, once.
    pub(crate) fn each_device(&self, mut f: impl FnMut(&str)) {
        let group = match self {
            Self::Single(info) => return f(&info.iface),
            Self::Group(group) => group,
        };
        let mut last: Option<&str> = None;
        for at in group.by_way.iter() {
            let iface: &str = &group.members[*at as usize].info.iface;
            if last != Some(iface) {
                f(iface);
            }
            last = Some(iface);
        }
    }

    /// The buckets of a group that has some.
    fn table(&self) -> Option<TcbArc<resilient::Table>> {
        match self {
            Self::Single(_) => None,
            Self::Group(group) => group.table.clone(),
        }
    }

    /// How many entries of the namespace's limit it takes: itself, and each member.
    fn size(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Group(group) => 1 + group.members.len(),
        }
    }

    /// `nexthop_has_v4`: a group with an IPv4 member.
    pub(crate) fn has_v4(&self) -> bool {
        matches!(self, Self::Group(_)) && self.infos().any(|info| info.family == AF_INET)
    }

    /// `nexthop_is_blackhole`.
    pub(crate) fn is_blackhole(&self) -> bool {
        let mut infos = self.infos();
        infos.next().is_some_and(|info| info.blackhole) && infos.next().is_none()
    }

    /// `nexthop_num_path(nh) == 1`.
    pub(crate) fn has_one_way(&self) -> bool {
        self.infos().nth(1).is_none()
    }

    /// Whether packets can leave by `iface` (`fib_info_nh_uses_dev`).
    pub(crate) fn leaves_by(&self, iface: &str) -> bool {
        let first = match self {
            Self::Single(info) => Some(&**info),
            Self::Group(group) => group.first_from((iface, None)),
        };
        first.is_some_and(|info| *info.iface == *iface)
    }

    /// The next hop out of `iface` through `router`, if there is one.
    pub(crate) fn through(&self, iface: &str, router: &[u8]) -> Option<&Info> {
        let way = (iface, Some(router));
        let first = match self {
            Self::Single(info) => Some(&**info),
            Self::Group(group) => group.first_from(way),
        };
        first.filter(|info| info.way() == way)
    }

    /// The next hop of a flow whose packet is on its way ([`Self::choose`]): it counts.
    pub(crate) fn select(
        &self,
        named: Option<&str>,
        only: bool,
        hash: impl FnOnce() -> u32,
    ) -> Option<&TcbArc<Info>> {
        self.choose(named, only, hash).map(Choice::take)
    }

    /// The next hop of a flow: one out of `named` before others, or that one alone if
    /// `only`, and else the one for its hash (`nexthop_select_path`). `None` where
    /// there is none, as for all packets of a blackhole.
    pub(crate) fn choose(
        &self,
        named: Option<&str>,
        only: bool,
        hash: impl FnOnce() -> u32,
    ) -> Option<Choice<'_>> {
        if self.is_blackhole() {
            return None;
        }
        let uncounted = |info| Choice {
            info,
            packets: None,
            bucket: None,
        };
        if let Some(name) = named {
            let found = self.infos().find(|info| *info.iface == *name);
            if found.is_some() || only {
                return found.map(uncounted);
            }
        }
        Some(match self {
            Self::Single(info) => uncounted(info),
            Self::Group(group) => {
                let (member, bucket) = match &group.table {
                    Some(table) => {
                        let (member, bucket) = group.select_bucket(table, hash());
                        (member, Some(bucket))
                    }
                    None => (group.select(hash()), None),
                };
                Choice {
                    info: &member.info,
                    packets: Some(&member.packets),
                    bucket,
                }
            }
        })
    }

    /// `fib_check_nexthop`: whether an IPv4 route of `scope` can lead there.
    pub(crate) fn fits4(&self, scope: Scope) -> Result<(), Refusal> {
        let Some(first) = self.infos().next() else {
            return Ok(());
        };
        if first.fdb {
            return Err(invalid("Route cannot point to a fdb nexthop"));
        }
        if scope == Scope::Host {
            if matches!(self, Self::Group(_)) {
                return Err(invalid(
                    "Route with host scope can not have multiple nexthops",
                ));
            }
            if first.gateway.is_some() {
                return Err(invalid("Route with host scope can not have a gateway"));
            }
        }
        // `nexthop_check_scope`.
        if first.onlink && scope != Scope::Universe {
            return Err(invalid("Scope mismatch with nexthop"));
        }
        Ok(())
    }

    /// `fib6_check_nexthop`: whether an IPv6 route can lead there.
    pub(crate) fn fits6(&self) -> Result<(), Refusal> {
        if self.infos().any(|info| info.family == AF_INET) {
            return Err(invalid("IPv6 routes can not use an IPv4 nexthop"));
        }
        if self.infos().any(|info| info.fdb) {
            return Err(invalid("Route cannot point to a fdb nexthop"));
        }
        Ok(())
    }
}

/// An object (`struct nexthop`). It keeps its number, and is a group for as long as
/// it is there or never.
#[derive(Debug)]
pub(crate) struct Nexthop {
    pub(crate) id: u32,
    pub(crate) net_ns_id: u64,
    shape: IrqSafeSpinLock<Shape>,
    /// Some route has named it. Set before that route is added.
    routed: AtomicBool,
    /// It is in the table no more. Set before its routes are looked for.
    dead: AtomicBool,
}

impl Nexthop {
    pub(crate) fn shape(&self) -> Shape {
        self.shape.lock().clone()
    }

    pub(crate) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    fn is_routed(&self) -> bool {
        self.routed.load(Ordering::SeqCst)
    }

    fn is_out_of(&self, iface: &str) -> bool {
        matches!(&*self.shape.lock(), Shape::Single(info) if *info.iface == *iface)
    }

    fn set(&self, shape: Shape) {
        let old = core::mem::replace(&mut *self.shape.lock(), shape);
        drop(old);
    }
}

/// An object in the table of its namespace.
#[derive(Debug)]
struct Held {
    nh: TcbArc<Nexthop>,
    /// `nh_protocol`: who made it.
    protocol: u8,
    /// `grp_list`: the numbers of the groups that it is in, the one last that had its
    /// members last.
    groups: TcbChunks<u32>,
    /// Its place among the objects of its device (`devhash`), where the one with the
    /// highest number is the first.
    made: u64,
    _memory: ObjMemory,
}

/// An object for a message.
#[derive(Clone, Debug)]
pub(crate) struct Shown {
    pub(crate) id: u32,
    pub(crate) protocol: u8,
    pub(crate) shape: Shape,
}

impl Held {
    fn shown(&self) -> Shown {
        Shown {
            id: self.nh.id,
            protocol: self.protocol,
            shape: self.nh.shape(),
        }
    }
}

/// The objects of a namespace (`struct netns_nexthop`).
#[derive(Debug)]
struct Objects {
    by_id: TcbMap<u32, Held>,
    /// `last_id_allocated`.
    last_id: u32,
    /// How often they changed; 0 while they have not.
    generation: u32,
    /// The [`Shape::size`] of all together.
    size: usize,
    /// The highest [`Held::made`].
    last_made: u64,
    /// The groups with a table whose members have not all the buckets that they should
    /// have, or whose members have changed.
    unbalanced: TcbMap<u32, ()>,
    /// All groups with a table.
    resilient: TcbMap<u32, ()>,
}

impl Default for Objects {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock order: before that of an object.
static OBJECTS: PerNet<Objects> = PerNet::new(Objects::new());

/// Why a request is refused.
pub(crate) type Refusal = (i32, &'static str);

fn invalid(text: &'static str) -> Refusal {
    (EINVAL as i32, text)
}

const NO_ID: Refusal = (EINVAL as i32, "No unused id");

/// What a new object is to say (`struct nh_config`).
#[derive(Clone, Debug)]
pub(crate) enum What {
    Single(Info),
    Group {
        /// The numbers and the weights of its members, of which there is one at
        /// least and none twice.
        members: Vec<(u32, u16)>,
        fdb: bool,
        hw_stats: bool,
        /// For NEXTHOP_GRP_TYPE_RES.
        resilient: Option<resilient::Config>,
    },
}

/// `struct nh_config`.
#[derive(Debug)]
pub(crate) struct Config {
    /// 0 for one that is free.
    pub(crate) id: u32,
    pub(crate) protocol: u8,
    /// NLM_F_REPLACE and NLM_F_CREATE.
    pub(crate) replace: bool,
    pub(crate) create: bool,
    pub(crate) what: What,
}

/// An object that is gone, or a group that has lost members.
#[derive(Debug)]
pub(crate) struct Changed {
    pub(crate) shown: Shown,
    pub(crate) gone: bool,
    /// Whether some route has named it.
    routed: bool,
    /// [`Held::made`].
    made: u64,
}

impl Changed {
    fn of(held: &Held, gone: bool) -> Self {
        let nh = &held.nh;
        if gone {
            nh.dead.store(true, Ordering::SeqCst);
        }
        Self {
            shown: held.shown(),
            gone,
            routed: nh.is_routed(),
            made: held.made,
        }
    }
}

/// Next hops that no object has any more, in the order of [`Info::way`].
#[derive(Debug)]
pub(crate) struct Gone(Vec<TcbArc<Info>>);

impl Gone {
    /// Those of the objects that said `shapes`. A group has none of its own.
    fn of<'a>(shapes: impl Iterator<Item = &'a Shape>) -> Self {
        let own = shapes.filter_map(|shape| match shape {
            Shape::Single(info) => Some(info.clone()),
            Shape::Group(_) => None,
        });
        let mut held: Vec<_> = own.collect();
        held.sort_unstable_by(|a, b| a.way().cmp(&b.way()));
        Self(held)
    }

    /// Whether one of them is out of `iface` through `router`.
    pub(crate) fn has(&self, iface: &str, router: &[u8]) -> bool {
        let way = (iface, Some(router));
        self.0.binary_search_by(|info| info.way().cmp(&way)).is_ok()
    }
}

/// The places of objects in a list by their numbers.
#[derive(Debug)]
pub(crate) struct Places(Vec<(u32, usize)>);

impl Places {
    pub(crate) fn of(changed: &[Changed]) -> Self {
        let ids = changed.iter().map(|object| object.shown.id);
        let mut places: Vec<(u32, usize)> = ids.zip(0..).collect();
        places.sort_unstable();
        Self(places)
    }

    /// The place of the object that `route` leads through, behind all others if it is
    /// not in the list.
    pub(crate) fn of_route(&self, route: &Group6) -> usize {
        let id = route.nh.as_ref().map_or(0, |nh| nh.id);
        let at = self.0.binary_search_by_key(&id, |(id, _)| *id);
        at.map_or(usize::MAX, |at| self.0[at].1)
    }
}

/// Objects whose routes lead through one object.
#[derive(Debug, Default)]
pub(crate) struct Users {
    /// By their numbers, each with its place among those whose routes are told of.
    by_id: Vec<(TcbArc<Nexthop>, usize)>,
}

impl Users {
    pub(crate) fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// The place of `nh`, if it is one of them.
    pub(crate) fn place_of(&self, nh: &TcbArc<Nexthop>) -> Option<usize> {
        let at = self.by_id.binary_search_by_key(&nh.id, |(user, _)| user.id);
        let (user, place) = &self.by_id[at.ok()?];
        TcbArc::ptr_eq(user, nh).then_some(*place)
    }

    /// All places are below this one.
    pub(crate) fn end(&self) -> usize {
        let places = self.by_id.iter().map(|(_, place)| *place + 1);
        places.max().unwrap_or(0)
    }
}

impl Objects {
    const fn new() -> Self {
        Self {
            by_id: TcbMap::new(),
            last_id: 0,
            generation: 0,
            size: 0,
            last_made: 0,
            unbalanced: TcbMap::new(),
            resilient: TcbMap::new(),
        }
    }

    /// `nh_base_seq_inc`.
    fn note_change(&mut self) {
        self.generation = self.generation.wrapping_add(1).max(1);
    }

    /// `nh_find_unused_id`: the first free number behind the last one that was given.
    /// Behind the last number of all there is none, and the next time all are free to
    /// be given again.
    fn take_id(&mut self) -> Option<u32> {
        let mut next = self.last_id.checked_add(1);
        for (id, _) in self.by_id.range(self.last_id..) {
            if *id == self.last_id {
                continue;
            }
            if Some(*id) != next {
                break;
            }
            next = id.checked_add(1);
        }
        self.last_id = next.unwrap_or(0);
        next
    }

    /// `nh_check_attr_group_rtnl` and `nexthop_create_group`.
    fn shape_of(&self, what: What) -> Result<Shape, Refusal> {
        let (members, fdb, hw_stats) = match what {
            What::Single(info) => return Ok(Shape::Single(TcbArc::new(info))),
            What::Group {
                members,
                fdb,
                hw_stats,
                ..
            } => (members, fdb, hw_stats),
        };
        let several = members.len() > 1;
        let mut held = TcbChunks::new();
        let mut family = None;
        for (id, weight) in members {
            let Some(member) = self.by_id.get(&id) else {
                return Err(invalid("Invalid nexthop id"));
            };
            // `valid_group_nh`.
            let info = match member.nh.shape() {
                Shape::Single(info) => info,
                Shape::Group(group) if group.table.is_some() => {
                    return Err(invalid(
                        "Resilient group can not be a nexthop within a group",
                    ));
                }
                Shape::Group(_) => {
                    return Err(invalid(
                        "Hash-threshold group can not be a nexthop within a group",
                    ));
                }
            };
            if info.blackhole && several {
                return Err(invalid(
                    "Blackhole nexthop can not be used in a group with more than 1 path",
                ));
            }
            // `nh_check_attr_fdb_group`.
            if fdb && !info.fdb {
                return Err(invalid("FDB nexthop group can only have fdb nexthops"));
            }
            if fdb && *family.get_or_insert(info.family) != info.family {
                return Err(invalid(
                    "FDB nexthop group cannot have mixed family nexthops",
                ));
            }
            if !fdb && info.fdb {
                return Err(invalid("Non FDB nexthop group cannot have fdb nexthops"));
            }
            held.push(Member {
                id,
                weight,
                below: 0,
                info,
                packets: TcbArc::new(AtomicU64::new(0)),
            });
        }
        Ok(Shape::Group(TcbArc::new(Group::new(held, fdb, hw_stats))))
    }

    /// Note at the members of `shape` whether they are in the group `id`.
    fn note_group(&mut self, id: u32, shape: &Shape, there: bool) {
        let Shape::Group(group) = shape else {
            return;
        };
        for member in group.members.iter() {
            if let Some(held) = self.by_id.get_mut(&member.id) {
                if there {
                    held.groups.push(id);
                } else {
                    held.groups.retain(|group| *group != id);
                }
            }
        }
    }

    /// `replace_nexthop`: the object `id` says `shape` from now on, in its groups too.
    /// `resilient` is what a group with buckets says of them.
    fn replace(
        &mut self,
        id: u32,
        protocol: u8,
        mut shape: Shape,
        resilient: Option<&resilient::Config>,
        memory: ObjMemory,
    ) -> Result<Shown, Refusal> {
        const GONE: Refusal = (ENOENT as i32, "Nexthop id does not exist");
        let held = self.by_id.get(&id).ok_or(GONE)?;
        let nh = held.nh.clone();
        let old = nh.shape();
        let groups = held.groups.iter().filter_map(|id| self.by_id.get(id));
        let groups: TcbChunks<TcbArc<Nexthop>> = groups.map(|group| group.nh.clone()).collect();
        // A group with one member takes two entries.
        if shape.is_blackhole() && groups.iter().any(|group| group.shape().size() > 2) {
            return Err(invalid(
                "Blackhole nexthop can not be a member of a group with more than one path",
            ));
        }
        match (&old, &mut shape) {
            (Shape::Group(old_group), Shape::Group(group)) => {
                let table = match (&old_group.table, resilient) {
                    (None, None) => None,
                    (Some(table), Some(config)) => {
                        if config.buckets.is_some_and(|count| count != table.count()) {
                            return Err(invalid(
                                "Can not change number of buckets of a resilient nexthop group.",
                            ));
                        }
                        table.set_timers(config);
                        table.note_change();
                        self.unbalanced.insert(id, ());
                        Some(table.clone())
                    }
                    _ => {
                        return Err(invalid(
                            "Can not replace a nexthop group with one of a different type.",
                        ));
                    }
                };
                // Nobody else has it yet.
                if let Some(group) = TcbArc::get_mut(group) {
                    group.table = table;
                }
                self.note_group(id, &old, false);
                self.note_group(id, &shape, true);
            }
            (Shape::Single(old), Shape::Single(info)) => {
                if !groups.is_empty() && old.fdb != info.fdb {
                    return Err(invalid("Cannot change nexthop FDB status while in a group"));
                }
                for nh in &groups {
                    let Shape::Group(group) = nh.shape() else {
                        continue;
                    };
                    let mut members = group.members.clone();
                    for member in members.iter_mut().filter(|m| m.id == id) {
                        member.info = info.clone();
                    }
                    nh.set(Shape::Group(TcbArc::new(group.with(members))));
                }
            }
            (Shape::Group(_), Shape::Single(_)) => {
                return Err(invalid("Can not replace a nexthop group with a nexthop."));
            }
            (Shape::Single(_), Shape::Group(_)) => {
                return Err(invalid("Can not replace a nexthop with a nexthop group."));
            }
        }
        self.size = self.size + shape.size() - old.size();
        let is_group = matches!(shape, Shape::Group(_));
        nh.set(shape);
        self.note_change();
        self.last_made += 1;
        let held = self.by_id.get_mut(&id).ok_or(GONE)?;
        held._memory = memory;
        // `replace_nexthop_grp`: a group stays that of who made it.
        if !is_group {
            held.protocol = protocol;
            held.made = self.last_made;
        }
        Ok(held.shown())
    }

    /// `remove_nexthop` for each object that `goes`. A group has the others left, and
    /// goes with the last of them (`remove_nexthop_from_groups`). It looks at each
    /// object once or twice, however many go. What it lists is in short pieces, since the
    /// caller has the objects locked.
    fn remove(&mut self, goes: impl Fn(u32, &Nexthop) -> bool) -> TcbChunks<Changed> {
        let mut changed = TcbChunks::new();
        // The groups that lose members, each with its place in their order.
        let mut places: TcbMap<u32, usize> = TcbMap::new();
        let mut next = 0;
        self.by_id.retain(|id, held| {
            let goes = goes(*id, &held.nh);
            if goes {
                for group in held.groups.iter().rev() {
                    places.get_or_insert(*group, next);
                    next += 1;
                }
                changed.push(Changed::of(held, true));
            }
            !goes
        });
        for gone in &changed {
            self.size -= gone.shown.shape.size();
            self.note_group(gone.shown.id, &gone.shown.shape, false);
        }
        // They are in the order of the numbers.
        let is_gone = |id: u32| {
            let at = changed.partition_point(|gone| gone.shown.id < id);
            changed.get(at).is_some_and(|gone| gone.shown.id == id)
        };
        let groups: TcbMap<usize, u32> = places.iter().map(|(id, at)| (*at, *id)).collect();
        let mut left_groups = TcbChunks::new();
        let mut left_members: TcbSet<u32> = TcbSet::new();
        let mut empty: TcbSet<u32> = TcbSet::new();
        for id in groups.into_values() {
            let Some(held) = self.by_id.get(&id) else {
                continue;
            };
            let Shape::Group(group) = held.nh.shape() else {
                continue;
            };
            let members = group.members.iter().filter(|m| !is_gone(m.id));
            let left: TcbChunks<Member> = members.cloned().collect();
            left_members.extend(left.iter().map(|m| m.id));
            self.size -= group.members.len() - left.len();
            let gone = left.is_empty();
            if gone {
                // It is shown with the last one that it had.
                self.size -= 1;
                empty.insert(id);
            } else {
                if let Some(table) = &group.table {
                    table.note_change();
                    self.unbalanced.insert(id, ());
                }
                held.nh.set(Shape::Group(TcbArc::new(group.with(left))));
            }
            left_groups.push(Changed::of(held, gone));
        }
        // `remove_nh_grp_entry`: the group is the last one of each member that it still
        // has.
        for id in left_members {
            let Some(held) = self.by_id.get_mut(&id) else {
                continue;
            };
            let mut last: TcbMap<usize, u32> = TcbMap::new();
            held.groups.retain(|group| {
                let place = places.get(group);
                last.extend(place.map(|at| (*at, *group)));
                place.is_none()
            });
            held.groups.extend(last.into_values());
        }
        for id in &empty {
            self.by_id.remove(id);
        }
        changed.extend(left_groups);
        if !changed.is_empty() {
            self.note_change();
        }
        let by_id = &self.by_id;
        self.unbalanced.retain(|id, ()| by_id.contains_key(id));
        self.resilient.retain(|id, ()| by_id.contains_key(id));
        changed
    }
}

/// `nexthop_add`: make an object, or have one say something else. Returns it as it is
/// then.
///
/// A number that is there already is `EEXIST` without `replace`, and one that is not
/// `ENOENT` with `replace` alone. `ENOMEM` when the memory cgroup of the task has no
/// room, or the namespace `room` for less entries than it takes more than now. The
/// caller holds the rtnl lock, and has asked [`users_accept`].
#[inline(never)]
pub(crate) fn insert(
    net_ns_id: u64,
    config: Config,
    room: usize,
    msg: &mut Option<&'static str>,
) -> Result<Shown, i32> {
    ensure_notifier();
    let mut refuse = |(errno, text): Refusal| {
        *msg = Some(text);
        errno
    };
    let (members, resilient) = match &config.what {
        What::Single(_) => (0, None),
        What::Group {
            members, resilient, ..
        } => (members.len(), *resilient),
    };
    // A group that is there has its buckets already, and a request does not change how
    // many.
    let known = find(net_ns_id, config.id).and_then(|shown| shown.shape.table());
    let buckets = match &known {
        Some(table) => Some(table.count()),
        None => resilient.and_then(|config| config.buckets),
    };
    let memory = size_of::<(u32, Held)>()
        + size_of::<Nexthop>()
        + size_of::<Info>()
        + members * (size_of::<Member>() + size_of::<AtomicU64>() + 2 * size_of::<u32>())
        + buckets.map_or(0, resilient::Table::memory);
    let memory = ObjMemory::take(memory, ENOMEM as i32)?;
    let table = match (&resilient, buckets) {
        (Some(config), Some(buckets)) if known.is_none() => {
            Some(resilient::Table::new(buckets, config)?)
        }
        _ => None,
    };
    let objects = OBJECTS.of_mut(net_ns_id);
    let mut objects = objects.lock();
    let mut shape = objects.shape_of(config.what).map_err(&mut refuse)?;
    let id = match config.id {
        0 => objects.take_id(),
        id => Some(id),
    };
    let id = id.ok_or(NO_ID).map_err(&mut refuse)?;
    let there = objects.by_id.contains_key(&id);
    if there && !config.replace {
        return Err(EEXIST as i32);
    }
    if !there && config.replace && !config.create {
        let text = "Replace specified without create and no entry exists";
        return Err(refuse((ENOENT as i32, text)));
    }
    let own = objects
        .by_id
        .get(&id)
        .map_or(0, |held| held.nh.shape().size());
    if shape.size() > room.saturating_add(own) {
        return Err(ENOMEM as i32);
    }
    if there {
        let replaced = objects.replace(id, config.protocol, shape, resilient.as_ref(), memory);
        drop(objects);
        resilient::settle(net_ns_id);
        return replaced.map_err(refuse);
    }
    if resilient.is_some() {
        if table.is_none() {
            let text = "Number of buckets not specified for nexthop group insertion";
            return Err(refuse(invalid(text)));
        }
        if let Shape::Group(group) = &mut shape {
            // Nobody else has it yet.
            if let Some(group) = TcbArc::get_mut(group) {
                group.table = table;
            }
        }
        objects.unbalanced.insert(id, ());
        objects.resilient.insert(id, ());
    }
    objects.size += shape.size();
    objects.note_group(id, &shape, true);
    objects.note_change();
    objects.last_made += 1;
    let held = Held {
        nh: TcbArc::new(Nexthop {
            id,
            net_ns_id,
            shape: IrqSafeSpinLock::new(shape),
            routed: AtomicBool::new(false),
            dead: AtomicBool::new(false),
        }),
        protocol: config.protocol,
        groups: TcbChunks::new(),
        made: objects.last_made,
        _memory: memory,
    };
    let shown = held.shown();
    objects.by_id.insert(id, held);
    drop(objects);
    resilient::settle(net_ns_id);
    Ok(shown)
}

/// The number for an object whose request has none, which is given even if the object is
/// refused then (`nexthop_add`).
pub(crate) fn take_id(net_ns_id: u64) -> Result<u32, Refusal> {
    let objects = OBJECTS.of_mut(net_ns_id);
    let id = objects.lock().take_id();
    id.ok_or(NO_ID)
}

/// The objects whose routes lead through the object `id` of namespace `net_ns_id`, in
/// the order of `nexthop_replace_notify`: itself, and its groups from the one on that got
/// its members last. Only those that some route has named.
pub(crate) fn users_of(net_ns_id: u64, id: u32) -> Users {
    let objects = OBJECTS.of(net_ns_id);
    let objects = objects.lock();
    let Some(held) = objects.by_id.get(&id) else {
        return Users::default();
    };
    let groups = held.groups.iter().rev();
    let groups = groups.filter_map(|id| objects.by_id.get(id));
    let users = core::iter::once(held).chain(groups).map(|held| &held.nh);
    let users = users.filter(|nh| nh.is_routed()).cloned();
    let users: TcbChunks<(TcbArc<Nexthop>, usize)> = users.zip(0..).collect();
    drop(objects);
    let mut by_id: Vec<_> = users.into_iter().collect();
    by_id.sort_unstable_by_key(|(nh, _)| nh.id);
    Users { by_id }
}

/// `fib_check_nh_list`, `fib6_check_nh_list`: whether the routes through `users` can
/// lead to `what`, which is to take the place of an object that they lead through.
pub(crate) fn users_accept(net_ns_id: u64, users: &Users, what: &What) -> Result<(), Refusal> {
    let what = what.clone();
    let shape = {
        let objects = OBJECTS.of(net_ns_id);
        let objects = objects.lock();
        objects.shape_of(what)?
    };
    let of_users = |nh: &TcbArc<Nexthop>| users.place_of(nh).is_some();
    for scope in crate::route::scopes_through(net_ns_id, of_users) {
        shape.fits4(scope)?;
    }
    if crate::ipv6::route::any_through(net_ns_id, of_users) {
        shape.fits6()?;
    }
    Ok(())
}

/// `nexthop_find_by_id`, for a route that is to be added.
pub(crate) fn for_route(net_ns_id: u64, id: u32) -> Option<TcbArc<Nexthop>> {
    let objects = OBJECTS.of(net_ns_id);
    let nh = objects.lock().by_id.get(&id).map(|held| held.nh.clone());
    if let Some(nh) = &nh {
        nh.routed.store(true, Ordering::SeqCst);
    }
    nh
}

/// `__remove_nexthop_fib`: the routes through those of `changed` that are gone go too,
/// and those through the others hear of it. So do the addresses behind a tunnel.
/// Returns the IPv6 routes, of which the listeners are to be told.
pub(crate) fn forget_routes(net_ns_id: u64, changed: &[Changed]) -> Vec<Group6> {
    for gone in changed.iter().filter(|nh| nh.gone) {
        if matches!(&gone.shown.shape, Shape::Group(group) if group.fdb) {
            crate::vxlan::object::forget(net_ns_id, gone.shown.id);
        }
    }
    let has = |gone: bool| changed.iter().any(|nh| nh.routed && nh.gone == gone);
    if has(true) || has(false) {
        // `fib_nh_common_release`.
        let gone = changed.iter().filter(|nh| nh.gone);
        let gone = Gone::of(gone.map(|nh| &nh.shown.shape));
        crate::route::redirect::forget_ways(net_ns_id, &gone);
    }
    let mut routes = Vec::new();
    if has(true) {
        crate::route::forget_objects(net_ns_id);
        routes = crate::ipv6::route::take_objects(net_ns_id);
    }
    if has(false) {
        let left = changed.iter().filter(|nh| !nh.gone);
        let mut left: Vec<u32> = left.map(|nh| nh.shown.id).collect();
        left.sort_unstable();
        routes_lead_elsewhere(net_ns_id, |nh| left.binary_search(&nh.id).is_ok());
    }
    routes
}

/// `nh_rt_cache_flush`: the object that said `old` says something else now, and leads the
/// routes through `users` there.
pub(crate) fn note_replaced(net_ns_id: u64, old: Option<&Shape>, users: &Users) {
    // `fib_nh_common_release`: the next hop itself was changed for another one.
    crate::route::redirect::forget_ways(net_ns_id, &Gone::of(old.into_iter()));
    routes_lead_elsewhere(net_ns_id, |nh| users.place_of(nh).is_some());
}

fn routes_lead_elsewhere(net_ns_id: u64, of: impl Fn(&TcbArc<Nexthop>) -> bool) {
    crate::route::objects_changed(net_ns_id, &of);
    crate::ipv6::route::objects_changed(net_ns_id, &of);
}

/// `rtm_del_nexthop`: remove the object `id` with all that is only there for it. What
/// changed, the object itself first; nothing when there is none. The caller goes on
/// with [`forget_routes`].
pub(crate) fn remove(net_ns_id: u64, id: u32) -> Vec<Changed> {
    let changed = OBJECTS.of(net_ns_id).lock().remove(|at, _| at == id);
    resilient::settle(net_ns_id);
    changed.into_iter().collect()
}

/// `nexthop_find_by_id`, for a message.
pub(crate) fn find(net_ns_id: u64, id: u32) -> Option<Shown> {
    let objects = OBJECTS.of(net_ns_id);
    let objects = objects.lock();
    objects.by_id.get(&id).map(Held::shown)
}

/// The next few objects of namespace `net_ns_id` with a number from `from` on, and
/// how often the objects changed. None behind the last.
pub(crate) fn list_from(net_ns_id: u64, from: usize) -> (Vec<Shown>, u32) {
    /// So many are taken with the lock held.
    const TAKEN: usize = 32;
    let objects = OBJECTS.of(net_ns_id);
    let objects = objects.lock();
    let held = match u32::try_from(from) {
        Ok(from) => objects.by_id.range(from..).take(TAKEN),
        Err(_) => return (Vec::new(), objects.generation),
    };
    let shown = held.map(|(_, held)| held.shown()).collect();
    (shown, objects.generation)
}

/// The first group with buckets that has a number from `from` on.
pub(crate) fn next_resilient(net_ns_id: u64, from: usize) -> Option<u32> {
    let from = u32::try_from(from).ok()?;
    let objects = OBJECTS.of(net_ns_id);
    let objects = objects.lock();
    let next = objects.resilient.range(from..).next();
    next.map(|(id, ())| *id)
}

/// How often the objects of namespace `net_ns_id` changed.
pub(crate) fn generation(net_ns_id: u64) -> u32 {
    OBJECTS.of(net_ns_id).lock().generation
}

/// How many entries the objects of namespace `net_ns_id` are: each is one, and so is
/// each member of a group.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    OBJECTS.of(net_ns_id).lock().size
}

/// `nexthop_flush_dev`: the objects out of `iface` go, but for blackholes where
/// `all` is not set, which have lo as their device and nothing to do with its state.
/// The listeners are told of their IPv6 routes alone.
fn flush_device(net_ns_id: u64, iface: &str, all: bool) {
    let goes = |_, nh: &Nexthop| nh.is_out_of(iface) && (all || !nh.shape().is_blackhole());
    let changed = OBJECTS.of(net_ns_id).lock().remove(goes);
    let mut changed: Vec<Changed> = changed.into_iter().collect();
    resilient::settle(net_ns_id);
    let mut routes = forget_routes(net_ns_id, &changed);
    if !routes.is_empty() {
        sort_as_of_device(&mut changed);
        let places = Places::of(&changed);
        routes.sort_by_key(|route| places.of_route(route));
        crate::ipv6::route::tell_gone(net_ns_id, &routes);
    }
}

/// Put `changed`, which the objects of one device took with them, in the order in which
/// Linux removes them: the object that was made last first, and behind each the groups
/// whose last member it was.
fn sort_as_of_device(changed: &mut [Changed]) {
    let single = |object: &&Changed| matches!(object.shown.shape, Shape::Single(_));
    let made = changed.iter().filter(single);
    let mut made: Vec<(u32, u64)> = made.map(|object| (object.shown.id, object.made)).collect();
    made.sort_unstable();
    let made_of = |member: &Member| {
        let at = made.binary_search_by_key(&member.id, |(id, _)| *id);
        at.map_or(u64::MAX, |at| made[at].1)
    };
    changed.sort_by_cached_key(|object| match &object.shown.shape {
        Shape::Single(_) => (Reverse(object.made), false),
        Shape::Group(group) => {
            let last = group.members.iter().map(made_of).min();
            (Reverse(last.unwrap_or(0)), true)
        }
    });
}

/// The device `iface` of namespace `net_ns_id` was set down, or has no carrier.
pub(crate) fn device_down(net_ns_id: u64, iface: &str) {
    flush_device(net_ns_id, iface, false);
}

/// An object out of `iface` was made, when the device was there, up and with carrier.
/// If it is not so any more, the object goes as the others did that were there when
/// that changed. On Linux nothing can change in between (rtnl).
pub(crate) fn recheck_device(net_ns_id: u64, iface: &str) {
    let dev = crate::iface::lookup_in(net_ns_id, iface);
    let is_usable = dev.is_some_and(|dev| dev.link_up && !dev.no_carrier());
    if !is_usable {
        device_down(net_ns_id, iface);
    }
}

/// `nh_netdev_event`.
fn netdevice_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    match event {
        nn::NETDEV_DOWN => device_down(dev.net_ns_id, &dev.name),
        nn::NETDEV_UNREGISTER => flush_device(dev.net_ns_id, &dev.name, true),
        nn::NETDEV_CHANGE if dev.no_carrier() => device_down(dev.net_ns_id, &dev.name),
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
}

static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: netdevice_event,
    priority: 0,
};

/// Register [`NOTIFIER`], with the first object.
fn ensure_notifier() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&NOTIFIER);
    }
}

/// `nexthop_net_exit`. Out of line: the devices of a namespace are taken down below the
/// function that calls this.
#[inline(never)]
pub(crate) fn remove_namespace(net_ns_id: u64) {
    OBJECTS.remove(net_ns_id);
}
