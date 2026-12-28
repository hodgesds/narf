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
//! What an object says is behind a lock of its own, for as long as it takes to copy a
//! pointer ([`Nexthop::shape`]).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::errno::{EEXIST, EINVAL, ENOENT, ENOMEM};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};

use crate::ipv4::Ipv4Addr;
use crate::netdev_notifier as nn;
use crate::obj_memory::ObjMemory;
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// The address of a router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gateway {
    V4(Ipv4Addr),
    V6([u8; 16]),
}

/// What an object that is no group says (`struct nh_info`).
#[derive(Debug)]
pub(crate) struct Info {
    /// `AF_INET` or `AF_INET6`.
    pub(crate) family: u8,
    /// Empty for one with [`Self::fdb`], and lo for a blackhole.
    pub(crate) iface: TcbString,
    /// The number of that device, 0 without one. A device keeps it, and the object goes
    /// when the device leaves the namespace.
    pub(crate) ifindex: u32,
    pub(crate) gateway: Option<Gateway>,
    /// RTNH_F_ONLINK.
    pub(crate) onlink: bool,
    /// `reject_nh`: packets that come here are dropped.
    pub(crate) blackhole: bool,
    /// `fdb_nh`: the address of a tunnel's other end, for no route.
    pub(crate) fdb: bool,
}

/// One of a group (`struct nh_grp_entry`).
#[derive(Clone, Debug)]
pub(crate) struct Member {
    pub(crate) id: u32,
    /// Its share of the flows.
    pub(crate) weight: u16,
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
    pub(crate) members: TcbVec<Member>,
    pub(crate) fdb: bool,
    /// NHA_HW_STATS_ENABLE. No device here has a counter of its own.
    pub(crate) hw_stats: bool,
}

impl Group {
    /// The same group with other members.
    fn with(&self, members: TcbVec<Member>) -> Self {
        Self {
            members,
            fdb: self.fdb,
            hw_stats: self.hw_stats,
        }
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
        let (one, members): (_, &[Member]) = match self {
            Self::Single(info) => (Some(info), &[]),
            Self::Group(group) => (None, &group.members),
        };
        one.into_iter().chain(members.iter().map(|m| &m.info))
    }

    /// How many entries of the namespace's limit it takes: itself, and each member.
    fn size(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Group(group) => 1 + group.members.len(),
        }
    }

    /// `nexthop_is_blackhole`.
    pub(crate) fn is_blackhole(&self) -> bool {
        let mut infos = self.infos();
        infos.next().is_some_and(|info| info.blackhole) && infos.next().is_none()
    }
}

/// An object (`struct nexthop`). It keeps its number, and is a group for as long as
/// it is there or never.
#[derive(Debug)]
pub(crate) struct Nexthop {
    pub(crate) id: u32,
    shape: IrqSafeSpinLock<Shape>,
}

impl Nexthop {
    pub(crate) fn shape(&self) -> Shape {
        self.shape.lock().clone()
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
    /// `grp_list`: the numbers of the groups that it is in.
    groups: TcbVec<u32>,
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
}

impl Default for Objects {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock order: before that of an object.
static OBJECTS: PerNet<Objects> = PerNet::new(Objects::new());

/// Why a request is refused.
type Refusal = (i32, &'static str);

fn invalid(text: &'static str) -> Refusal {
    (EINVAL as i32, text)
}

/// What a new object is to say (`struct nh_config`).
#[derive(Debug)]
pub(crate) enum What {
    Single(Info),
    Group {
        /// The numbers and the weights of its members, of which there is one at
        /// least and none twice.
        members: Vec<(u32, u16)>,
        fdb: bool,
        hw_stats: bool,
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
}

impl Objects {
    const fn new() -> Self {
        Self {
            by_id: TcbMap::new(),
            last_id: 0,
            generation: 0,
            size: 0,
        }
    }

    /// `nh_base_seq_inc`.
    fn note_change(&mut self) {
        self.generation = self.generation.wrapping_add(1).max(1);
    }

    /// `nh_find_unused_id`: the first free number behind the last one that was given,
    /// or else of all.
    fn free_id(&self) -> Option<u32> {
        let gap = |from: u32| {
            let mut next = from;
            for (id, _) in self.by_id.range(from..) {
                if *id != next {
                    break;
                }
                next = next.checked_add(1)?;
            }
            Some(next)
        };
        let behind = self.last_id.checked_add(1).and_then(gap);
        behind.or_else(|| gap(1))
    }

    /// `nh_check_attr_group_rtnl` and `nexthop_create_group`.
    fn shape_of(&self, what: What) -> Result<Shape, Refusal> {
        let (members, fdb, hw_stats) = match what {
            What::Single(info) => return Ok(Shape::Single(TcbArc::new(info))),
            What::Group {
                members,
                fdb,
                hw_stats,
            } => (members, fdb, hw_stats),
        };
        let several = members.len() > 1;
        let mut held = TcbVec::new();
        held.reserve(members.len());
        let mut family = None;
        for (id, weight) in members {
            let Some(member) = self.by_id.get(&id) else {
                return Err(invalid("Invalid nexthop id"));
            };
            // `valid_group_nh`.
            let Shape::Single(info) = member.nh.shape() else {
                return Err(invalid(
                    "Hash-threshold group can not be a nexthop within a group",
                ));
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
                info,
                packets: TcbArc::new(AtomicU64::new(0)),
            });
        }
        Ok(Shape::Group(TcbArc::new(Group {
            members: held,
            fdb,
            hw_stats,
        })))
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
    fn replace(
        &mut self,
        id: u32,
        protocol: u8,
        shape: Shape,
        memory: ObjMemory,
    ) -> Result<Shown, Refusal> {
        const GONE: Refusal = (ENOENT as i32, "Nexthop id does not exist");
        let held = self.by_id.get(&id).ok_or(GONE)?;
        let nh = held.nh.clone();
        let old = nh.shape();
        let groups = held.groups.iter().filter_map(|id| self.by_id.get(id));
        let groups: Vec<TcbArc<Nexthop>> = groups.map(|group| group.nh.clone()).collect();
        // A group with one member takes two entries.
        if shape.is_blackhole() && groups.iter().any(|group| group.shape().size() > 2) {
            return Err(invalid(
                "Blackhole nexthop can not be a member of a group with more than one path",
            ));
        }
        match (&old, &shape) {
            (Shape::Group(_), Shape::Group(_)) => {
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
        let held = self.by_id.get_mut(&id).ok_or(GONE)?;
        held._memory = memory;
        // `replace_nexthop_grp`: a group stays that of who made it.
        if !is_group {
            held.protocol = protocol;
        }
        Ok(held.shown())
    }

    /// `remove_nexthop` for each object that `goes`. A group has the others left, and
    /// goes with the last of them (`remove_nexthop_from_groups`). It looks at each
    /// object once or twice, however many go.
    fn remove(&mut self, goes: impl Fn(u32, &Nexthop) -> bool) -> Vec<Changed> {
        let mut changed = Vec::new();
        let mut groups: Vec<u32> = Vec::new();
        self.by_id.retain(|id, held| {
            let goes = goes(*id, &held.nh);
            if goes {
                groups.extend(held.groups.iter().copied());
                let shown = held.shown();
                changed.push(Changed { shown, gone: true });
            }
            !goes
        });
        for gone in &changed {
            self.size -= gone.shown.shape.size();
            self.note_group(gone.shown.id, &gone.shown.shape, false);
        }
        // They are in the order of the numbers.
        let is_gone = |id: u32| {
            changed
                .binary_search_by_key(&id, |gone| gone.shown.id)
                .is_ok()
        };
        groups.sort_unstable();
        groups.dedup();
        let mut left_groups = Vec::new();
        let mut empty: Vec<u32> = Vec::new();
        for id in groups {
            let Some(held) = self.by_id.get(&id) else {
                continue;
            };
            let Shape::Group(group) = held.nh.shape() else {
                continue;
            };
            let members = group.members.iter().filter(|m| !is_gone(m.id));
            let left: TcbVec<Member> = members.cloned().collect();
            self.size -= group.members.len() - left.len();
            let gone = left.is_empty();
            if gone {
                // It is shown with the last one that it had.
                self.size -= 1;
                empty.push(id);
            } else {
                held.nh.set(Shape::Group(TcbArc::new(group.with(left))));
            }
            let shown = held.shown();
            left_groups.push(Changed { shown, gone });
        }
        if !empty.is_empty() {
            self.by_id.retain(|id, _| empty.binary_search(id).is_err());
        }
        changed.append(&mut left_groups);
        if !changed.is_empty() {
            self.note_change();
        }
        changed
    }
}

/// `nexthop_add`: make an object, or have one say something else. Returns it as it is
/// then.
///
/// A number that is there already is `EEXIST` without `replace`, and one that is not
/// `ENOENT` with `replace` alone. `ENOMEM` when the memory cgroup of the task has no
/// room, or the namespace `room` for less entries than it takes more than now.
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
    let members = match &config.what {
        What::Single(_) => 0,
        What::Group { members, .. } => members.len(),
    };
    let memory = size_of::<(u32, Held)>()
        + size_of::<Nexthop>()
        + size_of::<Info>()
        + members * (size_of::<Member>() + size_of::<AtomicU64>() + size_of::<u32>());
    let memory = ObjMemory::take(memory, ENOMEM as i32)?;
    let objects = OBJECTS.of_mut(net_ns_id);
    let mut objects = objects.lock();
    let shape = objects.shape_of(config.what).map_err(&mut refuse)?;
    let id = match config.id {
        0 => objects.free_id(),
        id => Some(id),
    };
    let id = id.ok_or(invalid("No unused id")).map_err(&mut refuse)?;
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
        let replaced = objects.replace(id, config.protocol, shape, memory);
        return replaced.map_err(refuse);
    }
    if config.id == 0 {
        objects.last_id = id;
    }
    objects.size += shape.size();
    objects.note_group(id, &shape, true);
    objects.note_change();
    let held = Held {
        nh: TcbArc::new(Nexthop {
            id,
            shape: IrqSafeSpinLock::new(shape),
        }),
        protocol: config.protocol,
        groups: TcbVec::new(),
        _memory: memory,
    };
    let shown = held.shown();
    objects.by_id.insert(id, held);
    Ok(shown)
}

/// `rtm_del_nexthop`: remove the object `id` with all that is only there for it. What
/// changed, the object itself first; nothing when there is none.
pub(crate) fn remove(net_ns_id: u64, id: u32) -> Vec<Changed> {
    OBJECTS.of(net_ns_id).lock().remove(|at, _| at == id)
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

/// How many entries the objects of namespace `net_ns_id` are: each is one, and so is
/// each member of a group.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    OBJECTS.of(net_ns_id).lock().size
}

/// `nexthop_flush_dev`: the objects out of `iface` go, but for blackholes where
/// `all` is not set, which have lo as their device and nothing to do with its state.
/// The listeners are not told.
fn flush_device(net_ns_id: u64, iface: &str, all: bool) {
    let goes = |_, nh: &Nexthop| nh.is_out_of(iface) && (all || !nh.shape().is_blackhole());
    OBJECTS.of(net_ns_id).lock().remove(goes);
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

/// `nexthop_net_exit`.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    OBJECTS.remove(net_ns_id);
}
