// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The IPv4 multicast groups of the devices, and the Internet Group Management Protocol, by
//! which routers and switches learn of them (net/ipv4/igmp.c of v7.4; RFC 1112, RFC 2236,
//! RFC 3376).
//!
//! A device that is up is in 224.0.0.1 (`ip_mc_up`). The sockets join the other groups, with
//! the sources that they want to hear there, or an address of the device is one
//! ([`autojoin`]). What changes is reported, a few times over, and what routers ask for is
//! answered ([`report`], [`query`]) in the version that the oldest router on the link speaks:
//! at a random time, as [`crate::ipv6::timer`] has it. What the members of a group want
//! together is worked out as for IPv6 ([`crate::ipv6::mcast::filter`]).
//!
//! The groups of a device stay while it is down, but for 224.0.0.1.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::errno::{ENODEV, ENOENT, ESRCH};
use narf_lib::sysctl::ipv4_conf::{self as conf, Key};
use narf_lib::sysctl::ipv4_net::{self as settings, NetKey};
use narf_lib::tcb_arena::{TcbBox, TcbDeque, TcbString, TcbVec};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface::{self, NetIfaceSnapshot};
use crate::ip_output::IPV4_MIN_MTU;
use crate::ipv6::addrs::random_below;
use crate::ipv6::mcast::filter::Filter;
use crate::ipv6::mcast::{self, page, Random, AT_ONCE, MS, NEVER, SECOND, SOON};
use crate::netdev_notifier as nn;
use crate::netlink_route::addr_groups::Change;
use crate::netlink_route::mcaddr4;
use crate::per_net::PerNet;
use crate::raw_sock::ARPHRD_ETHER;
use crate::tcb_map::TcbMap;
use crate::udp_sock::ip_eth_mc_map;

mod autojoin;
mod message;
mod query;
mod report;

pub(crate) use autojoin::{add_address, end_address};
pub use mcast::Mode;
pub(crate) use query::receive;
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use report::run;
pub(crate) use report::{timer_pass, PROTOCOL};

pub(crate) type Addr = [u8; 4];

/// `IGMP_ALL_HOSTS`: a device that is up is in it, and nobody is told so.
pub(crate) const ALL_HOSTS: Addr = [224, 0, 0, 1];
/// `IGMP_ALL_ROUTER`.
const ALL_ROUTERS: Addr = [224, 0, 0, 2];
/// No address: every group, or no known source.
const ANY: Addr = [0; 4];

/// `IGMP_QUERY_INTERVAL`, `IGMP_QUERY_RESPONSE_INTERVAL`: how often a router asks, and how
/// long it waits, until one says otherwise.
const QUERY_INTERVAL: u64 = 125 * SECOND;
const RESPONSE_INTERVAL: u64 = 10 * SECOND;

/// How many groups that it has left a device keeps until routers have been told. They ask
/// before they forget the others, as where Linux finds no memory (`igmpv3_add_delrec`).
pub(crate) const MOST_GONE: usize = 1024;

/// `struct ip_mc_list`: a group that a device is in.
#[derive(Debug)]
struct Group {
    /// How many are in it.
    users: u32,
    filter: Filter<Addr>,
    /// The device filters for it.
    loaded: bool,
    /// This host has sent the last report of it.
    reporter: bool,
    /// How many times it is reported without being asked for (`unsolicit_count`).
    unsolicited: u8,
    /// A higher one than that of every group that was there before.
    serial: u64,
    /// When it was joined (`mca_cstamp`).
    joined_ns: u64,
}

/// A group, and when its next report is due ([`NEVER`] for none).
#[derive(Debug)]
struct Slot {
    due_ns: u64,
    group: TcbBox<Group>,
}

/// The part of `struct in_device` that is about multicast.
#[derive(Debug)]
struct Dev {
    net_ns_id: u64,
    ifindex: u32,
    /// Its groups have addresses to filter for (`arp_mc_map`).
    maps: bool,
    up: bool,
    /// It has been down since its groups were last reported.
    was_down: bool,
    groups: TcbMap<Addr, Slot>,
    /// Those that it has left, until routers have been told (`mc_tomb`).
    gone: TcbMap<Addr, TcbBox<Filter<Addr>>>,
    serial: u64,
    random: Random,
    /// Some group has, or had, sources that somebody named.
    names_sources: bool,
    /// `mr_qrv`, `mr_qi`, `mr_qri`: what the querier said last.
    robustness: u8,
    query_interval_ns: u64,
    response_interval_ns: u64,
    /// `mr_v1_seen`, `mr_v2_seen`: a router of that version is there until then, 0 for none.
    v1_until_ns: u64,
    v2_until_ns: u64,
    /// How many times what has changed is still told of (`mr_ifc_count`), and when next.
    changes_left: u8,
    changes_ns: u64,
    /// When a general query of version 3 is answered (`mr_gq_timer`).
    answer_ns: u64,
    /// The earliest report of a single group, or an earlier time.
    group_ns: u64,
    /// Queries that nobody has looked at yet.
    queries: TcbDeque<TcbVec<u8>>,
    /// The hardware addresses that the device is still to be told of, in their order,
    /// and whether somebody is telling it.
    filters: TcbVec<([u8; 6], bool)>,
    filtering: bool,
}

/// By the kernel's own name of the device. No other lock is taken while one of these is
/// held.
static DEVICES: PerNet<TcbMap<TcbString, Dev>> = PerNet::new(TcbMap::new());

/// The earliest work of any device, or an earlier time.
static NEXT_NS: AtomicU64 = AtomicU64::new(NEVER);

/// While the kernel's own tests run, only devices whose names start so report groups (see
/// [`mcast::configure_for_tests`]).
pub(crate) const TEST_DEVICE: &str = "igmpt";

fn is_quiet(name: &str) -> bool {
    mcast::is_tested() && !name.starts_with(TEST_DEVICE)
}

/// What a device and its first group take.
pub(crate) const DEVICE_MEMORY: usize = size_of::<Dev>() + size_of::<Slot>() + size_of::<Group>();

/// The settings of a device, and the time.
#[derive(Clone, Copy, Debug)]
struct Conf {
    now_ns: u64,
    /// `force_igmp_version`, that of `conf.all` first.
    forced: [u32; 2],
    /// `igmpv2_unsolicited_report_interval` and `igmpv3_unsolicited_report_interval`.
    intervals_ns: [u64; 2],
    /// `igmp_link_local_mcast_reports`.
    tells_of_local: bool,
    /// `igmp_qrv`.
    robustness: u8,
}

impl Conf {
    fn of(net_ns_id: u64, name: &str) -> Self {
        // `msecs_to_jiffies`, at least one.
        let interval = |key| {
            let ms = conf::device_in(net_ns_id, name, key) as i32;
            u64::try_from(ms).unwrap_or(0).max(1) * MS
        };
        Self {
            now_ns: monotonic_ns(),
            forced: [
                conf::all(net_ns_id, Key::ForceIgmpVersion),
                conf::device_in(net_ns_id, name, Key::ForceIgmpVersion),
            ],
            intervals_ns: [
                interval(Key::Igmpv2UnsolicitedReportInterval),
                interval(Key::Igmpv3UnsolicitedReportInterval),
            ],
            tells_of_local: settings::is_on(net_ns_id, NetKey::IgmpLinkLocalMcastReports),
            // `in_dev->mr_qrv` is an unsigned char.
            robustness: settings::get(net_ns_id, NetKey::IgmpQrv) as u8,
        }
    }

    /// Whether nobody is told of `group`.
    fn is_silent(&self, group: &Addr) -> bool {
        *group == ALL_HOSTS || (group[..3] == [224, 0, 0] && !self.tells_of_local)
    }
}

/// What a change leaves to be done without the lock.
#[derive(Debug, Default)]
struct Then {
    /// Messages, each with where it goes.
    send: Vec<(Addr, Vec<u8>)>,
    /// A group that was joined first, or left last: the listeners are told.
    tell: Option<(Change, mcaddr4::Entry)>,
}

impl Dev {
    fn new(net_ns_id: u64, ifindex: u32, maps: bool, seed: u64) -> Self {
        Self {
            net_ns_id,
            ifindex,
            maps,
            up: false,
            was_down: false,
            groups: TcbMap::new(),
            gone: TcbMap::new(),
            serial: 0,
            random: Random(seed),
            names_sources: false,
            robustness: 2,
            query_interval_ns: QUERY_INTERVAL,
            response_interval_ns: RESPONSE_INTERVAL,
            v1_until_ns: 0,
            v2_until_ns: 0,
            changes_left: 0,
            changes_ns: NEVER,
            answer_ns: NEVER,
            group_ns: NEVER,
            queries: TcbDeque::new(),
            filters: TcbVec::new(),
            filtering: false,
        }
    }

    /// `IGMP_V1_SEEN`.
    fn is_v1(&self, conf: &Conf) -> bool {
        conf.forced.contains(&1) || conf.now_ns < self.v1_until_ns
    }

    /// `IGMP_V2_SEEN`, which counts only where [`Self::is_v1`] says no.
    fn is_v2(&self, conf: &Conf) -> bool {
        conf.forced.contains(&2) || conf.now_ns < self.v2_until_ns
    }

    /// Whether version 3 is not spoken.
    fn is_old(&self, conf: &Conf) -> bool {
        self.is_v1(conf) || self.is_v2(conf)
    }

    /// `unsolicited_report_interval`.
    fn interval_ns(&self, conf: &Conf) -> u64 {
        conf.intervals_ns[usize::from(!self.is_old(conf))]
    }

    /// When the device next has something to do.
    fn next_ns(&self) -> u64 {
        if !self.queries.is_empty() {
            return 0;
        }
        self.changes_ns.min(self.answer_ns).min(self.group_ns)
    }

    /// `igmp_ifc_event`: routers are told of what has changed, soon.
    fn changed(&mut self, conf: &Conf) {
        if self.is_old(conf) {
            return;
        }
        self.changes_left = self.robustness;
        self.changes_ns = conf.now_ns.saturating_add(SOON);
    }

    /// `____ip_mc_inc_group`: one more is in `addr`.
    fn join(&mut self, addr: &Addr, mode: Mode, conf: &Conf, then: &mut Then) {
        let robustness = self.robustness;
        if let Some(slot) = self.groups.get_mut(addr) {
            slot.group.users += 1;
            // It has no sources, so it finds memory.
            let changed = slot.group.filter.add(mode, &[], true, robustness);
            if changed == Ok(true) {
                self.changed(conf);
            }
            return;
        }
        self.serial += 1;
        let mut group = TcbBox::new(Group {
            users: 1,
            filter: Filter::new(mode),
            loaded: false,
            reporter: false,
            unsolicited: 0,
            serial: self.serial,
            joined_ns: conf.now_ns,
        });
        if let Some(before) = self.gone.remove(addr) {
            group.filter.take_back(before.into_inner(), robustness);
        }
        then.tell = Some((Change::New, self.entry(addr, &group)));
        let slot = Slot {
            due_ns: NEVER,
            group,
        };
        self.groups.insert(*addr, slot);
        self.added(addr, false, conf);
    }

    /// `igmp_group_added`: the device filters for `addr`, and routers are told.
    fn added(&mut self, addr: &Addr, was_down: bool, conf: &Conf) {
        let (old, robustness) = (self.is_old(conf), self.robustness);
        let Some(slot) = self.groups.get_mut(addr) else {
            return;
        };
        let group = &mut *slot.group;
        if !group.loaded {
            group.loaded = true;
            if self.maps {
                self.filters.push((ip_eth_mc_map(*addr), true));
            }
        }
        if conf.is_silent(addr) {
            return;
        }
        group.unsolicited = conf.robustness;
        if old {
            // `IGMP_INITIAL_REPORT_DELAY`.
            slot.due_ns = conf.now_ns.saturating_add(SOON);
            self.group_ns = self.group_ns.min(slot.due_ns);
            return;
        }
        group.filter.tell_again(robustness, was_down);
        self.changed(conf);
    }

    /// `__ip_mc_dec_group`: one fewer is in `addr`.
    fn leave(&mut self, addr: &Addr, conf: &Conf, then: &mut Then) -> Result<(), i32> {
        let slot = self.groups.get_mut(addr).ok_or(ENOENT as i32)?;
        slot.group.users = slot.group.users.saturating_sub(1);
        if slot.group.users != 0 {
            return Ok(());
        }
        let Some(slot) = self.groups.remove(addr) else {
            return Ok(());
        };
        then.tell = Some((Change::Gone, self.entry(addr, &slot.group)));
        let group = slot.group.into_inner();
        // `__igmp_group_dropped`.
        if group.loaded && self.maps {
            self.filters.push((ip_eth_mc_map(*addr), false));
        }
        if conf.is_silent(addr) || self.is_v1(conf) {
            return Ok(());
        }
        if self.is_v2(conf) {
            if group.reporter {
                let left = message::old(message::LEAVE, addr);
                then.send.push((ALL_ROUTERS, left));
            }
            return Ok(());
        }
        if self.gone.len() < MOST_GONE {
            let gone = group.filter.into_gone(self.robustness);
            self.gone.insert(*addr, TcbBox::new(gone));
        }
        self.changed(conf);
        Ok(())
    }

    fn entry(&self, addr: &Addr, group: &Group) -> mcaddr4::Entry {
        mcaddr4::Entry {
            ifindex: self.ifindex,
            addr: *addr,
            users: group.users,
            cstamp_ns: group.joined_ns,
        }
    }

    /// `igmp_stop_timer` for `addr`.
    fn stop_reports(&mut self, addr: &Addr) {
        if let Some(slot) = self.groups.get_mut(addr) {
            slot.due_ns = NEVER;
            slot.group.reporter = false;
            slot.group.unsolicited = 0;
        }
    }
}

/// Change what is kept for the device `name`, and do then what that leaves to do. `None`
/// where nothing is kept for it.
fn change<R>(
    net_ns_id: u64,
    name: &str,
    f: impl FnOnce(&mut Dev, &Conf, &mut Then) -> R,
) -> Option<R> {
    let conf = Conf::of(net_ns_id, name);
    let mut then = Then::default();
    let (result, next_ns, filters) = {
        let devices = DEVICES.of(net_ns_id);
        let mut devices = devices.lock();
        let dev = devices.get_mut(name)?;
        let result = f(dev, &conf, &mut then);
        (result, dev.next_ns(), !dev.filters.is_empty())
    };
    if filters {
        set_filters(net_ns_id, name);
    }
    if !is_quiet(name) {
        for (to, message) in &then.send {
            report::send(net_ns_id, name, *to, message);
        }
    }
    if let Some((change, entry)) = then.tell {
        mcaddr4::notify(net_ns_id, change, &entry);
    }
    if next_ns != NEVER && NEXT_NS.fetch_min(next_ns, Ordering::AcqRel) > next_ns {
        crate::ipv6::timer::arm_at(next_ns);
    }
    Some(result)
}

/// Have the device filter for its groups (`ip_mc_filter_add`, `ip_mc_filter_del`). Best
/// effort: it may have no filter.
#[inline(never)]
fn set_filters(net_ns_id: u64, name: &str) {
    let devices = DEVICES.of(net_ns_id);
    loop {
        let (ifindex, filters) = {
            let mut devices = devices.lock();
            // Whoever is at it already does the rest too.
            let dev = devices
                .get_mut(name)
                .filter(|dev| !dev.filtering && !dev.filters.is_empty());
            let Some(dev) = dev else {
                return;
            };
            dev.filtering = true;
            (dev.ifindex, core::mem::take(&mut dev.filters))
        };
        for &(mac, wanted) in filters.iter() {
            let _ = if wanted {
                iface::dev_hw_addr_add(net_ns_id, ifindex, mac, false)
            } else {
                iface::dev_hw_addr_del(net_ns_id, ifindex, mac, false)
            };
        }
        if let Some(dev) = devices.lock().get_mut(name) {
            dev.filtering = false;
        }
    }
}

/// Run `f` with every group of the device, a few at a time.
fn for_each_group(
    net_ns_id: u64,
    name: &str,
    mut f: impl FnMut(&mut Dev, &Addr, &Conf, &mut Then),
) {
    let mut last = None;
    loop {
        let next = change(net_ns_id, name, |dev, conf, then| {
            let addrs = page(&dev.groups, last);
            for addr in &addrs {
                f(dev, addr, conf, then);
            }
            addrs.last().copied()
        });
        last = next.flatten();
        if last.is_none() {
            return;
        }
    }
}

/// `inetdev_valid_mtu`: whether the device has IPv4.
fn has_room(dev: &NetIfaceSnapshot) -> bool {
    dev.name == "lo" || dev.mtu >= IPV4_MIN_MTU
}

/// What the registry says of a device that has IPv4.
#[inline(never)]
fn registered(net_ns_id: u64, name: &str) -> Option<NetIfaceSnapshot> {
    iface::lookup_in(net_ns_id, name).filter(has_room)
}

/// `arp_mc_map`: whether the groups of the device have hardware addresses.
fn maps_groups(dev: &NetIfaceSnapshot) -> bool {
    dev.name != "lo" && dev.hatype() == ARPHRD_ETHER
}

/// `ip_mc_remap`: the device is of another type. It filters for no group any more
/// (`dev_mc_flush`), and the groups have other addresses, or none.
pub(crate) fn retyped(net_ns_id: u64, name: &str) {
    let Some(maps) = registered(net_ns_id, name).map(|dev| maps_groups(&dev)) else {
        return;
    };
    change(net_ns_id, name, |dev, _, _| dev.maps = maps);
    for_each_group(net_ns_id, name, |dev, addr, conf, _| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            slot.group.loaded = false;
        }
        if dev.up {
            dev.added(addr, false, conf);
        }
    });
}

/// `inetdev_init`: the device has IPv4 from now on. Returns whether it does have it.
fn came(net_ns_id: u64, name: &str) -> bool {
    let Some(dev) = registered(net_ns_id, name) else {
        return false;
    };
    let maps = maps_groups(&dev);
    let seed = random_below(NEVER);
    {
        let devices = DEVICES.of_mut(net_ns_id);
        let mut devices = devices.lock();
        if devices.contains_key(name) {
            return true;
        }
        let new = Dev::new(net_ns_id, dev.ifindex, maps, seed);
        devices.insert(TcbString::from(name), new);
    }
    // NETDEV_UNREGISTER, which takes it away, comes after the device has left the
    // registry.
    if registered(net_ns_id, name).is_none() {
        DEVICES.of(net_ns_id).lock().remove(name);
        return false;
    }
    if dev.link_up {
        up(net_ns_id, name);
    }
    true
}

/// `__in_dev_get_rcu`: whether the device `name` has IPv4.
pub fn is_there(net_ns_id: u64, name: &str) -> bool {
    let known = DEVICES.of(net_ns_id).lock().contains_key(name);
    known || came(net_ns_id, name)
}

/// `inet_select_addr` for the link of `dev`: its address, else that of another device, or
/// none.
pub(crate) fn select_address(net_ns_id: u64, dev: &NetIfaceSnapshot) -> Addr {
    report::source_of(net_ns_id, dev, true)
}

/// `____ip_mc_inc_group`: one more in the device `name` wants `group`: from no source in
/// particular, or in [`Mode::Include`] from those of [`add_sources`]. ENODEV where the
/// device has no IPv4.
pub fn join(net_ns_id: u64, name: &str, group: &Addr, mode: Mode) -> Result<(), i32> {
    if !is_there(net_ns_id, name) {
        return Err(ENODEV as i32);
    }
    let joined = change(net_ns_id, name, |dev, conf, then| {
        dev.join(group, mode, conf, then);
    });
    joined.ok_or(ENODEV as i32)
}

/// `__ip_mc_dec_group`: one fewer does. ENOENT where the device is not in the group.
pub fn leave(net_ns_id: u64, name: &str, group: &Addr) -> Result<(), i32> {
    let left = change(net_ns_id, name, |dev, conf, then| {
        dev.leave(group, conf, then)
    });
    left.unwrap_or(Err(ENOENT as i32))
}

/// `ip_mc_add_src`: somebody in `group` wants, or does not want, to hear `sources`. With
/// `joins` it was not in the group in this mode before.
pub fn add_sources(
    net_ns_id: u64,
    name: &str,
    group: &Addr,
    mode: Mode,
    sources: &[Addr],
    joins: bool,
) -> Result<(), i32> {
    let added = change(net_ns_id, name, |dev, conf, _| -> Result<(), i32> {
        let robustness = dev.robustness;
        let slot = dev.groups.get_mut(group).ok_or(ESRCH as i32)?;
        dev.names_sources |= !sources.is_empty();
        if slot.group.filter.add(mode, sources, joins, robustness)? {
            dev.changed(conf);
        }
        Ok(())
    });
    added.unwrap_or(Err(ENODEV as i32))
}

/// `ip_mc_del_src`: the opposite of [`add_sources`]. With `leaves` it is not in the group in
/// this mode any longer.
pub fn remove_sources(
    net_ns_id: u64,
    name: &str,
    group: &Addr,
    mode: Mode,
    sources: &[Addr],
    leaves: bool,
) -> Result<(), i32> {
    let removed = change(net_ns_id, name, |dev, conf, _| -> Result<(), i32> {
        let (robustness, old) = (dev.robustness, dev.is_old(conf));
        let slot = dev.groups.get_mut(group).ok_or(ESRCH as i32)?;
        let filter = &mut slot.group.filter;
        let (told, result) = filter.remove(mode, sources, leaves, robustness, !old);
        if told {
            dev.changed(conf);
        }
        result
    });
    removed.unwrap_or(Err(ENODEV as i32))
}

/// `ip_check_mc_rcu`: whether the device is in `group`, and somebody there wants to hear
/// `source`, where that is known: a message of IGMP itself is for all of the group. `None`
/// where the device has no groups at all.
pub fn is_member(
    net_ns_id: u64,
    name: &str,
    group: &Addr,
    source: &Addr,
    is_igmp: bool,
) -> Option<bool> {
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    let slot = devices.get(name)?.groups.get(group);
    let any = is_igmp || *source == ANY;
    Some(slot.is_some_and(|slot| any || slot.group.filter.lets_through(source)))
}

/// [`is_member`] for what this host sends itself, on a device that may not have been
/// looked at yet.
pub fn hears(net_ns_id: u64, name: &str, group: &Addr, source: &Addr) -> bool {
    is_there(net_ns_id, name) && is_member(net_ns_id, name, group, source, false) == Some(true)
}

/// `ip_mc_up`: the device is up. It filters for its groups, 224.0.0.1 among them, and
/// reports them, as if it had just joined them.
#[inline(never)]
pub(crate) fn up(net_ns_id: u64, name: &str) {
    if !is_there(net_ns_id, name) {
        return;
    }
    let came_up = change(net_ns_id, name, |dev, conf, then| {
        if core::mem::replace(&mut dev.up, true) {
            return None;
        }
        // `ip_mc_reset`.
        dev.robustness = conf.robustness;
        dev.query_interval_ns = QUERY_INTERVAL;
        dev.response_interval_ns = RESPONSE_INTERVAL;
        dev.join(&ALL_HOSTS, Mode::Exclude, conf, then);
        Some(core::mem::take(&mut dev.was_down))
    });
    let Some(was_down) = came_up.flatten() else {
        return;
    };
    for_each_group(net_ns_id, name, |dev, addr, conf, _| {
        dev.added(addr, was_down, conf);
    });
}

/// `ip_mc_down`: the device is down. It is told to filter for nothing, and nobody is told
/// of its groups, which it keeps, but for 224.0.0.1.
#[inline(never)]
pub(crate) fn down(net_ns_id: u64, name: &str) {
    let was_up = change(net_ns_id, name, |dev, _, _| {
        dev.was_down |= dev.up;
        dev.changes_left = 0;
        dev.changes_ns = NEVER;
        dev.answer_ns = NEVER;
        dev.queries.clear();
        core::mem::replace(&mut dev.up, false)
    });
    if was_up != Some(true) {
        return;
    }
    for_each_group(net_ns_id, name, |dev, addr, _, _| {
        dev.stop_reports(addr);
        let Some(slot) = dev.groups.get_mut(addr) else {
            return;
        };
        if core::mem::take(&mut slot.group.loaded) && dev.maps {
            dev.filters.push((ip_eth_mc_map(*addr), false));
        }
    });
    let _ = leave(net_ns_id, name, &ALL_HOSTS);
}

/// `ip_mc_destroy_dev`: the device is gone, or has no IPv4 any more. Only of the end of
/// 224.0.0.1 the listeners are told.
fn remove_device(net_ns_id: u64, name: &str) {
    autojoin::remove_device(net_ns_id, name);
    down(net_ns_id, name);
    let gone = DEVICES.of(net_ns_id).lock().remove(name);
    // Freed without the lock.
    drop(gone);
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    DEVICES.remove(net_ns_id);
    autojoin::remove_namespace(net_ns_id);
}

/// `ip_mc_rejoin_groups`: the device sends through another one now, whose switches do not
/// know its groups.
fn resend(net_ns_id: u64, name: &str) {
    let mtu = report::mtu(net_ns_id, name).unwrap_or(0);
    for_each_group(net_ns_id, name, |dev, addr, conf, then| {
        dev.report(addr, mtu, conf, then);
    });
}

/// `ip_netdev_notifier`, `igmp_notifier`.
static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: netdevice_event,
    priority: 0,
};

/// `devinet_init`: from now on what happens to devices comes here.
pub fn init() {
    let _ = nn::register_netdevice_notifier(&NOTIFIER);
}

/// The part of `inetdev_event` that is about multicast, and `igmp_netdev_event`.
fn netdevice_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    match event {
        nn::NETDEV_REGISTER => {
            is_there(net_ns_id, name);
        }
        nn::NETDEV_UP => up(net_ns_id, name),
        nn::NETDEV_DOWN => down(net_ns_id, name),
        nn::NETDEV_RESEND_IGMP => resend(net_ns_id, name),
        nn::NETDEV_CHANGEMTU if has_room(dev) => {
            is_there(net_ns_id, name);
        }
        nn::NETDEV_CHANGEMTU | nn::NETDEV_UNREGISTER => remove_device(net_ns_id, name),
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
}

/// A group of a device as `/proc/net/igmp` and the others show it.
#[derive(Debug)]
pub(crate) struct Shown {
    pub(crate) entry: mcaddr4::Entry,
    reporter: bool,
    /// How long until the next report, if there is to be one.
    wait_ns: Option<u64>,
    serial: u64,
    /// The sources that somebody names, with how many exclude and how many include them.
    sources: Vec<(Addr, [u32; 2])>,
}

/// The groups of the device `name`, those that it joined last first (`in_dev->mc_list`).
pub(crate) fn shown(net_ns_id: u64, name: &str) -> Vec<Shown> {
    if !is_there(net_ns_id, name) {
        return Vec::new();
    }
    let now_ns = monotonic_ns();
    let mut shown = Vec::new();
    let mut last = None;
    loop {
        let devices = DEVICES.of(net_ns_id);
        let devices = devices.lock();
        let Some(dev) = devices.get(name) else {
            break;
        };
        let from = last.map_or(Bound::Unbounded, Bound::Excluded);
        let mut any = false;
        for (addr, slot) in dev.groups.range((from, Bound::Unbounded)).take(AT_ONCE) {
            any = true;
            last = Some(*addr);
            let group = &slot.group;
            let sources = group.filter.sources.iter().map(|s| (s.addr, s.counts));
            shown.push(Shown {
                entry: dev.entry(addr, group),
                reporter: group.reporter,
                wait_ns: (slot.due_ns != NEVER).then(|| slot.due_ns.saturating_sub(now_ns)),
                serial: group.serial,
                sources: sources.collect(),
            });
        }
        if !any {
            break;
        }
    }
    shown.sort_unstable_by_key(|shown| core::cmp::Reverse(shown.serial));
    shown
}

/// The version that the device speaks.
fn version(net_ns_id: u64, name: &str) -> &'static str {
    let conf = Conf::of(net_ns_id, name);
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    match devices.get(name) {
        Some(dev) if dev.is_v1(&conf) => "V1",
        Some(dev) if dev.is_v2(&conf) => "V2",
        _ => "V3",
    }
}

/// `igmp_mc_seq_show`: `/proc/net/igmp` of namespace `net_ns_id`.
pub fn render_igmp(net_ns_id: u64) -> String {
    let mut out = String::from("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n");
    for (ifindex, name, ifname) in mcast::devices(net_ns_id) {
        let groups = shown(net_ns_id, &name);
        if groups.is_empty() {
            continue;
        }
        let querier = version(net_ns_id, &name);
        let count = groups.len();
        let _ = writeln!(out, "{ifindex}\t{ifname:<10}: {count:>5} {querier:>7}");
        for group in &groups {
            let _ = writeln!(
                out,
                "\t\t\t\t{:08X} {:>5} {}:{:08X}\t\t{}",
                u32::from_ne_bytes(group.entry.addr),
                group.entry.users,
                u8::from(group.wait_ns.is_some()),
                // `jiffies_delta_to_clock_t`.
                group.wait_ns.unwrap_or(0) / (10 * MS),
                u8::from(group.reporter),
            );
        }
    }
    out
}

/// `igmp_mcf_seq_show`: `/proc/net/mcfilter` of namespace `net_ns_id`.
pub fn render_mcfilter(net_ns_id: u64) -> String {
    let mut out = String::from("Idx Device        MCA        SRC    INC    EXC\n");
    for (ifindex, name, ifname) in mcast::devices(net_ns_id) {
        for group in shown(net_ns_id, &name) {
            for (source, [excluding, including]) in &group.sources {
                let _ = writeln!(
                    out,
                    "{ifindex:>3} {ifname:>6.6} 0x{:08x} 0x{:08x} {including:>6} {excluding:>6}",
                    u32::from_be_bytes(group.entry.addr),
                    u32::from_be_bytes(*source),
                );
            }
        }
    }
    out
}

/// What a test sees of a device: the version that it speaks, the robustness, and how many
/// queries wait.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn state_for_test(name: &str) -> Option<(&'static str, u8, usize)> {
    let version = version(0, name);
    let devices = DEVICES.of(0);
    let devices = devices.lock();
    let dev = devices.get(name)?;
    Some((version, dev.robustness, dev.queries.len()))
}
