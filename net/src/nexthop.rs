// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`,
// `include/net/nexthop.h`).

//! Next hop objects (`ip nexthop`): next hops that have a number of their own.
//!
//! Each namespace has its objects by their number. LINUX-GAP: groups of them, and
//! routes through them.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::errno::{EEXIST, EINVAL, ENOENT, ENOMEM};
use narf_lib::tcb_arena::{TcbArc, TcbString};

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

/// What an object says (`struct nh_info`).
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

/// An object (`struct nexthop`) in the table of its namespace.
#[derive(Debug)]
struct Held {
    info: TcbArc<Info>,
    /// `nh_protocol`: who made it.
    protocol: u8,
    _memory: ObjMemory,
}

/// An object for a message.
#[derive(Clone, Debug)]
pub(crate) struct Shown {
    pub(crate) id: u32,
    pub(crate) protocol: u8,
    pub(crate) info: TcbArc<Info>,
}

impl Held {
    fn shown(&self, id: u32) -> Shown {
        Shown {
            id,
            protocol: self.protocol,
            info: self.info.clone(),
        }
    }
}

/// The objects of a namespace (`struct netns_nexthop`).
#[derive(Debug)]
struct Objects {
    by_id: TcbMap<u32, Held>,
    /// `last_id_allocated`.
    last_id: u32,
}

impl Default for Objects {
    fn default() -> Self {
        Self::new()
    }
}

static OBJECTS: PerNet<Objects> = PerNet::new(Objects::new());

/// What a new object is to say (`struct nh_config`).
#[derive(Debug)]
pub(crate) struct Config {
    /// 0 for one that is free.
    pub(crate) id: u32,
    pub(crate) protocol: u8,
    /// NLM_F_REPLACE and NLM_F_CREATE.
    pub(crate) replace: bool,
    pub(crate) create: bool,
    pub(crate) info: Info,
}

impl Objects {
    const fn new() -> Self {
        Self {
            by_id: TcbMap::new(),
            last_id: 0,
        }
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
}

/// `nexthop_add`: make an object, or have one say something else. Returns it as it is
/// then.
///
/// A number that is there already is `EEXIST` without `replace`, and one that is not
/// `ENOENT` with `replace` alone. `ENOMEM` when the memory cgroup of the task has no
/// room, or the namespace no `room` for another entry.
#[inline(never)]
pub(crate) fn insert(
    net_ns_id: u64,
    config: Config,
    room: usize,
    msg: &mut Option<&'static str>,
) -> Result<Shown, i32> {
    ensure_notifier();
    let memory = size_of::<(u32, Held)>() + size_of::<Info>();
    let memory = ObjMemory::take(memory, ENOMEM as i32)?;
    let objects = OBJECTS.of_mut(net_ns_id);
    let mut objects = objects.lock();
    let id = match config.id {
        0 => objects.free_id(),
        id => Some(id),
    };
    let Some(id) = id else {
        *msg = Some("No unused id");
        return Err(EINVAL as i32);
    };
    let there = objects.by_id.contains_key(&id);
    if there && !config.replace {
        return Err(EEXIST as i32);
    }
    if !there && config.replace && !config.create {
        *msg = Some("Replace specified without create and no entry exists");
        return Err(ENOENT as i32);
    }
    if !there && room == 0 {
        return Err(ENOMEM as i32);
    }
    if config.id == 0 {
        objects.last_id = id;
    }
    let held = Held {
        info: TcbArc::new(config.info),
        protocol: config.protocol,
        _memory: memory,
    };
    let shown = held.shown(id);
    objects.by_id.insert(id, held);
    Ok(shown)
}

/// `rtm_del_nexthop`: remove the object `id`, and return it if there was one.
pub(crate) fn remove(net_ns_id: u64, id: u32) -> Option<Shown> {
    let gone = OBJECTS.of(net_ns_id).lock().by_id.remove(&id);
    gone.map(|held| held.shown(id))
}

/// `nexthop_find_by_id`, for a message.
pub(crate) fn find(net_ns_id: u64, id: u32) -> Option<Shown> {
    let objects = OBJECTS.of(net_ns_id);
    let objects = objects.lock();
    objects.by_id.get(&id).map(|held| held.shown(id))
}

/// How many objects namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    OBJECTS.of(net_ns_id).lock().by_id.len()
}

/// `nexthop_flush_dev`: the objects out of `iface` go, but for blackholes where
/// `all` is not set, which have lo as their device and nothing to do with its state.
/// The listeners are not told.
fn flush_device(net_ns_id: u64, iface: &str, all: bool) {
    let objects = OBJECTS.of(net_ns_id);
    let goes = |info: &Info| *info.iface == *iface && (all || !info.blackhole);
    objects.lock().by_id.retain(|_, held| !goes(&held.info));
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
