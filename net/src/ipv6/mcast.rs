// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast groups of the devices, and Multicast Listener Discovery, by which
//! routers and switches learn of them (net/ipv6/mcast.c of v6.17; RFC 2710, RFC 3810).
//!
//! A device joins some groups by itself: those of all nodes (`ipv6_add_dev`), those of
//! all routers while it forwards (`dev_forward_change`) and the solicited-node group of
//! each of its addresses (`addrconf_join_solict`). The sockets join the others, with the
//! sources that they want to hear there ([`filter`]), or an address of the device is one
//! ([`autojoin`]). What changes is reported, a few
//! times over, and what routers ask for is answered ([`report`], [`query`]): at a
//! random time, as [`super::timer`] has it.
//!
//! The groups of a device stay while it is down. Then it filters for none of them, and
//! reports them again once it is up.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::ops::Bound;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::errno::{EINVAL, ENOENT, ESRCH};
use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::sysctl::mld::QRV;
use narf_lib::tcb_arena::{TcbBox, TcbDeque, TcbString, TcbVec};
use narf_scheduler::narf_time::monotonic_ns;

use super::{addrs, conf};
use crate::iface;
use crate::netlink_route::{addr_groups, IFF_MULTICAST};
use crate::per_net::PerNet;
use crate::raw_sock::ARPHRD_ETHER;
use crate::tcb_map::TcbMap;

mod autojoin;
pub(crate) mod filter;
mod query;
mod report;

pub(crate) use autojoin::{add_address, end_address};
use filter::Filter;
pub use filter::Mode;
pub(crate) use query::{heard_query, heard_report};
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use report::run;
pub(crate) use report::timer_pass;

/// ff01::1 and ff02::1: every node has them.
static ALL_NODES: [[u8; 16]; 2] = [group(1, 1), group(2, 1)];
/// ff02::2, ff01::2 and ff05::2: a router has them.
static ALL_ROUTERS: [[u8; 16]; 3] = [group(2, 2), group(1, 2), group(5, 2)];

const fn group(scope: u8, last: u8) -> [u8; 16] {
    let mut addr = [0; 16];
    addr[0] = 0xff;
    addr[1] = scope;
    addr[15] = last;
    addr
}

/// `mca_flags`: a report is due, this host has sent the last one, the device filters for
/// the group, nobody is told of it, a query asks for some of its sources.
const MAF_TIMER_RUNNING: u32 = 1;
const MAF_LAST_REPORTER: u32 = 2;
const MAF_LOADED: u32 = 4;
const MAF_NOREPORT: u32 = 8;
const MAF_GSQUERY: u32 = 0x10;

pub(crate) const MS: u64 = 1_000_000;
pub(crate) const SECOND: u64 = 1000 * MS;
/// `MLD_QI_DEFAULT`, `MLD_QRI_DEFAULT`: how often a router asks, and how long it waits,
/// until one says otherwise.
const QUERY_INTERVAL: u64 = 125 * SECOND;
const RESPONSE_INTERVAL: u64 = 10 * SECOND;
/// Changes that come together go into one report (`mld_ifc_start_work`: 2 jiffies).
pub(crate) const SOON: u64 = 2 * MS;

/// A time that never comes.
pub(crate) const NEVER: u64 = u64::MAX;

/// How many groups are looked at before the lock is given up for a moment.
pub(crate) const AT_ONCE: usize = 32;
/// How many groups that it has left a device keeps until routers have been told. They ask
/// before they forget the others, as where Linux finds no memory (`mld_add_delrec`).
pub(crate) const MOST_GONE: usize = 1024;

/// `struct ifmcaddr6`: a group that a device is in.
#[derive(Debug)]
struct Group {
    /// How many are in it.
    users: u32,
    filter: Filter,
    /// `MAF_*`, but for the two that `filter` and the time of the next report say.
    flags: u32,
    /// The device has been asked to filter for it.
    mapped: bool,
    /// A higher one than that of every group that was there before.
    serial: u64,
    /// When it was joined (`mca_cstamp`, `mca_tstamp`).
    joined_ns: u64,
}

/// A group, and when its next report is due ([`NEVER`] for none).
#[derive(Debug)]
struct Slot {
    due_ns: u64,
    /// `MAF_NOREPORT`.
    silent: bool,
    group: TcbBox<Group>,
}

/// The part of `struct inet6_dev` that is about multicast.
#[derive(Debug)]
struct Dev {
    net_ns_id: u64,
    ifindex: u32,
    /// Its groups have addresses to filter for (`ndisc_mc_map`).
    maps: bool,
    up: bool,
    /// It has been down since its groups were last reported.
    was_down: bool,
    groups: TcbMap<[u8; 16], Slot>,
    /// Those that it has left, until routers have been told (`mc_tomb`).
    gone: TcbMap<[u8; 16], TcbBox<Filter>>,
    serial: u64,
    random: Random,
    /// Some group has, or had, sources that somebody named.
    names_sources: bool,
    /// `mc_qrv`, `mc_qi`, `mc_qri`: what the querier said last.
    robustness: u8,
    query_interval_ns: u64,
    response_interval_ns: u64,
    /// `mc_v1_seen`: a router of version 1 is there until then, 0 for none.
    v1_until_ns: u64,
    /// How many times what changed, and what there is, is still told of
    /// (`mc_ifc_count`, `mc_dad_count`), and when next.
    changes_left: u8,
    changes_ns: u64,
    first_left: u8,
    first_ns: u64,
    /// When a general query of version 2 is answered (`mc_gq_work`).
    answer_ns: u64,
    /// The earliest report of a single group, or an earlier time.
    group_ns: u64,
    /// `mc_query_queue`: queries that nobody has looked at yet.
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

/// The kernel's own tests run, see [`configure_for_tests`].
static TESTED: AtomicBool = AtomicBool::new(false);

/// What the kernel's own tests run with: they count the frames of their devices, which
/// therefore report no groups, but for those whose names start with [`TEST_DEVICE`]: they
/// do what is due when the test says so.
pub fn configure_for_tests() {
    TESTED.store(true, Ordering::Relaxed);
}

pub(crate) const TEST_DEVICE: &str = "mldt";

pub(crate) fn is_tested() -> bool {
    TESTED.load(Ordering::Relaxed)
}

fn is_quiet(name: &str) -> bool {
    is_tested() && !name.starts_with(TEST_DEVICE)
}

/// What a device and its first groups take.
pub(super) const DEVICE_MEMORY: usize =
    size_of::<Dev>() + 2 * (size_of::<Slot>() + size_of::<Group>());

/// The settings of a device, and the time.
#[derive(Clone, Copy, Debug)]
struct Conf {
    now_ns: u64,
    /// `force_mld_version`, that of `conf.all` first.
    forced: i32,
    /// `mldv1_unsolicited_report_interval` and `mldv2_unsolicited_report_interval`.
    intervals_ns: [u64; 2],
}

impl Conf {
    fn of(net_ns_id: u64, name: &str) -> Self {
        let value = |key| sysctl::device_in(net_ns_id, name, key);
        let interval = |key| u64::try_from(value(key)).unwrap_or(0).max(1) * MS;
        Self {
            now_ns: monotonic_ns(),
            forced: match sysctl::all(net_ns_id, Key::ForceMldVersion) {
                0 => value(Key::ForceMldVersion),
                forced => forced,
            },
            intervals_ns: [
                interval(Key::Mldv1UnsolicitedReportInterval),
                interval(Key::Mldv2UnsolicitedReportInterval),
            ],
        }
    }
}

/// What a change leaves to be done without the lock.
#[derive(Debug, Default)]
struct Then {
    /// Messages, each with where it goes.
    send: Vec<([u8; 16], Vec<u8>)>,
    /// A group that was joined first, or left last: the listeners are told.
    tell: Option<(addr_groups::Change, addr_groups::Entry)>,
}

/// The random times of a device: from a random start, as nothing may be asked for under
/// the lock.
#[derive(Debug)]
pub(crate) struct Random(pub(crate) u64);

impl Random {
    /// `get_random_u32_below`, 0 for a `limit` of 0.
    pub(crate) fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)).checked_rem(limit).unwrap_or(0)
    }
}

/// `net.ipv6.mld_qrv`.
fn own_robustness() -> u8 {
    // `idev->mc_qrv` is a u8.
    QRV.load(Ordering::Relaxed) as u8
}

/// Whether the group is one of more than the interface (`igmp6_group_added`).
fn leaves_host(group: &[u8; 16]) -> bool {
    group[1] & 0x0f >= 2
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
            robustness: own_robustness(),
            query_interval_ns: QUERY_INTERVAL,
            response_interval_ns: RESPONSE_INTERVAL,
            v1_until_ns: 0,
            changes_left: 0,
            changes_ns: NEVER,
            first_left: 0,
            first_ns: NEVER,
            answer_ns: NEVER,
            group_ns: NEVER,
            queries: TcbDeque::new(),
            filters: TcbVec::new(),
            filtering: false,
        }
    }

    /// `mld_in_v1_mode`.
    fn is_v1(&self, conf: &Conf) -> bool {
        match conf.forced {
            1 => true,
            2 => false,
            _ => conf.now_ns < self.v1_until_ns,
        }
    }

    /// `unsolicited_report_interval`.
    fn interval_ns(&self, conf: &Conf) -> u64 {
        conf.intervals_ns[usize::from(!self.is_v1(conf))]
    }

    /// When the device next has something to do.
    fn next_ns(&self) -> u64 {
        if !self.queries.is_empty() {
            return 0;
        }
        self.changes_ns
            .min(self.first_ns)
            .min(self.answer_ns)
            .min(self.group_ns)
    }

    /// `mld_ifc_event`: routers are told of what has changed, soon.
    fn changed(&mut self, conf: &Conf) {
        if self.is_v1(conf) {
            return;
        }
        self.changes_left = self.robustness;
        self.changes_ns = conf.now_ns.saturating_add(SOON);
    }

    /// `__ipv6_dev_mc_inc`: one more is in `addr`. With `map` the device filters for it
    /// from now on.
    fn join(&mut self, addr: &[u8; 16], mode: Mode, map: bool, conf: &Conf, then: &mut Then) {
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
        let silent = *addr == ALL_NODES[1] || !leaves_host(addr);
        self.serial += 1;
        let mut group = TcbBox::new(Group {
            users: 1,
            filter: Filter::new(mode),
            flags: if silent { MAF_NOREPORT } else { 0 },
            mapped: false,
            serial: self.serial,
            joined_ns: conf.now_ns,
        });
        if let Some(before) = self.gone.remove(addr) {
            group.filter.take_back(before.into_inner(), robustness);
        }
        then.tell = Some((addr_groups::Change::New, self.entry(addr, &group)));
        let slot = Slot {
            due_ns: NEVER,
            silent,
            group,
        };
        self.groups.insert(*addr, slot);
        self.added(addr, map, false, conf, then);
    }

    /// `igmp6_group_added`: the device filters for `addr`, and routers are told.
    fn added(&mut self, addr: &[u8; 16], map: bool, was_down: bool, conf: &Conf, then: &mut Then) {
        let (v1, robustness) = (self.is_v1(conf), self.robustness);
        let Some(slot) = self.groups.get_mut(addr).filter(|_| leaves_host(addr)) else {
            return;
        };
        let group = &mut *slot.group;
        group.flags |= MAF_LOADED;
        if map && self.maps && !group.mapped {
            group.mapped = true;
            self.filters.push((addrs::multicast_mac(addr), true));
        }
        if !self.up || slot.silent {
            return;
        }
        if v1 {
            self.report_v1(addr, conf, then);
            return;
        }
        group.filter.tell_again(robustness, was_down);
        self.changed(conf);
    }

    /// `__ipv6_dev_mc_dec`: one fewer is in `addr`.
    fn leave(&mut self, addr: &[u8; 16], conf: &Conf, then: &mut Then) -> Result<(), i32> {
        let slot = self.groups.get_mut(addr).ok_or(ENOENT as i32)?;
        slot.group.users = slot.group.users.saturating_sub(1);
        if slot.group.users != 0 {
            return Ok(());
        }
        let Some(slot) = self.groups.remove(addr) else {
            return Ok(());
        };
        then.tell = Some((addr_groups::Change::Gone, self.entry(addr, &slot.group)));
        let group = slot.group.into_inner();
        // `igmp6_group_dropped`.
        if group.mapped {
            self.filters.push((addrs::multicast_mac(addr), false));
        }
        if slot.silent {
            return Ok(());
        }
        // `igmp6_leave_group`.
        if self.is_v1(conf) {
            if self.up && group.flags & MAF_LAST_REPORTER != 0 {
                let done = super::mld::v1_message(super::mld::DONE_V1, addr);
                then.send.push((ALL_ROUTERS[0], done));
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

    fn entry(&self, addr: &[u8; 16], group: &Group) -> addr_groups::Entry {
        addr_groups::Entry {
            ifindex: self.ifindex,
            addr: *addr,
            cstamp_ns: group.joined_ns,
            tstamp_ns: group.joined_ns,
        }
    }

    /// Nothing is due any more (`mld_*_stop_work`).
    fn stop(&mut self) {
        self.changes_ns = NEVER;
        self.first_ns = NEVER;
        self.answer_ns = NEVER;
        self.group_ns = NEVER;
        self.queries.clear();
    }

    /// `ipv6_mc_reset`: as if no router had asked yet.
    fn reset(&mut self) {
        self.robustness = own_robustness();
        self.query_interval_ns = QUERY_INTERVAL;
        self.response_interval_ns = RESPONSE_INTERVAL;
        self.v1_until_ns = 0;
    }
}

/// The next few keys of `map` behind `last`.
pub(crate) fn page<A: Copy + Ord, V>(map: &TcbMap<A, V>, last: Option<A>) -> Vec<A> {
    let from = last.map_or(Bound::Unbounded, Bound::Excluded);
    let behind = map.range((from, Bound::Unbounded));
    behind.take(AT_ONCE).map(|(addr, _)| *addr).collect()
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
            crate::ipv6_stack::send_mld(net_ns_id, name, *to, message);
        }
    }
    if let Some((change, entry)) = then.tell {
        addr_groups::notify(net_ns_id, addr_groups::Kind::Multicast, change, &entry);
    }
    if next_ns != NEVER && NEXT_NS.fetch_min(next_ns, Ordering::AcqRel) > next_ns {
        super::timer::arm_at(next_ns);
    }
    Some(result)
}

/// Have the device filter for its groups (`dev_mc_add`, `dev_mc_del`). Best effort: it may
/// have no filter.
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
    mut f: impl FnMut(&mut Dev, &[u8; 16], &Conf, &mut Then),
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

/// `IFF_MULTICAST`.
#[inline(never)]
fn takes_multicast(net_ns_id: u64, name: &str) -> bool {
    iface::lookup_in(net_ns_id, name).is_some_and(|dev| dev.flags() & IFF_MULTICAST != 0)
}

/// What the registry says of a device that has IPv6: its number, whether groups have
/// hardware addresses there, and whether it is up.
#[inline(never)]
fn registered(net_ns_id: u64, name: &str) -> Option<(u32, bool, bool)> {
    let dev = iface::lookup_in(net_ns_id, name).filter(conf::has_room)?;
    let maps = name != "lo" && dev.hatype() == ARPHRD_ETHER;
    Some((dev.ifindex, maps, dev.link_up))
}

/// `ipv6_add_dev`: the device has IPv6 from now on, and joins the groups that every
/// device is in. Returns whether it does have it.
pub(super) fn came(net_ns_id: u64, name: &str) -> bool {
    let Some((ifindex, maps, up)) = registered(net_ns_id, name) else {
        return false;
    };
    let seed = addrs::random_below(NEVER);
    {
        let devices = DEVICES.of_mut(net_ns_id);
        let mut devices = devices.lock();
        if devices.contains_key(name) {
            return true;
        }
        let dev = Dev::new(net_ns_id, ifindex, maps, seed);
        devices.insert(TcbString::from(name), dev);
    }
    // NETDEV_UNREGISTER, which takes it away, comes after the device has left the
    // registry.
    if !conf::is_registered(net_ns_id, name) {
        DEVICES.of(net_ns_id).lock().remove(name);
        return false;
    }
    let forwards = sysctl::device_in(net_ns_id, name, Key::Forwarding) != 0;
    let routers = (forwards && takes_multicast(net_ns_id, name)).then_some(&ALL_ROUTERS[0]);
    for addr in ALL_NODES.iter().chain(routers) {
        // The device filters for them once it is up.
        change(net_ns_id, name, |dev, conf, then| {
            dev.join(addr, Mode::Exclude, false, conf, then);
        });
    }
    if up && !conf::is_disabled(net_ns_id, name) {
        self::up(net_ns_id, name);
    }
    true
}

/// `ipv6_mc_remap`: the device is of another type. It filters for no group any more
/// (`dev_mc_flush`), and the groups have other addresses, or none.
pub(crate) fn retyped(net_ns_id: u64, name: &str) {
    let Some((_, maps, _)) = registered(net_ns_id, name) else {
        return;
    };
    change(net_ns_id, name, |dev, _, _| dev.maps = maps);
    for_each_group(net_ns_id, name, |dev, addr, conf, then| {
        if let Some(slot) = dev.groups.get_mut(addr) {
            slot.group.mapped = false;
        }
        if dev.up {
            dev.added(addr, true, false, conf, then);
        }
    });
}

/// `__in6_dev_get`.
fn is_there(net_ns_id: u64, name: &str) -> bool {
    let known = DEVICES.of(net_ns_id).lock().contains_key(name);
    known || came(net_ns_id, name)
}

/// `__ipv6_dev_mc_inc`: one more in the device `name` wants `group`: from no source in
/// particular, or in [`Mode::Include`] from those of [`add_sources`]. EINVAL where the
/// device has no IPv6.
pub fn join(net_ns_id: u64, name: &str, group: &[u8; 16], mode: Mode) -> Result<(), i32> {
    if !is_there(net_ns_id, name) {
        return Err(EINVAL as i32);
    }
    let joined = change(net_ns_id, name, |dev, conf, then| {
        dev.join(group, mode, true, conf, then);
    });
    joined.ok_or(EINVAL as i32)
}

/// `__ipv6_dev_mc_dec`: one fewer does. ENOENT where the device is not in the group.
pub fn leave(net_ns_id: u64, name: &str, group: &[u8; 16]) -> Result<(), i32> {
    let left = change(net_ns_id, name, |dev, conf, then| {
        dev.leave(group, conf, then)
    });
    left.unwrap_or(Err(ENOENT as i32))
}

/// `ip6_mc_add_src`: somebody in `group` wants, or does not want, to hear `sources`.
/// With `joins` it was not in the group in this mode before.
pub fn add_sources(
    net_ns_id: u64,
    name: &str,
    group: &[u8; 16],
    mode: Mode,
    sources: &[[u8; 16]],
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
    added.unwrap_or(Err(ESRCH as i32))
}

/// `ip6_mc_del_src`: the opposite of [`add_sources`]. With `leaves` it is not in the
/// group in this mode any longer.
pub fn remove_sources(
    net_ns_id: u64,
    name: &str,
    group: &[u8; 16],
    mode: Mode,
    sources: &[[u8; 16]],
    leaves: bool,
) -> Result<(), i32> {
    let removed = change(net_ns_id, name, |dev, conf, _| -> Result<(), i32> {
        let (robustness, v1) = (dev.robustness, dev.is_v1(conf));
        let slot = dev.groups.get_mut(group).ok_or(ESRCH as i32)?;
        let reported = !slot.silent && !v1;
        let filter = &mut slot.group.filter;
        let (told, result) = filter.remove(mode, sources, leaves, robustness, reported);
        if told {
            dev.changed(conf);
        }
        result
    });
    removed.unwrap_or(Err(ESRCH as i32))
}

/// `ipv6_chk_mcast_addr`: whether the device is in `group`, and somebody there wants to
/// hear `source`, if one is given that is known. `None` where the device has no groups
/// at all.
pub fn is_member(
    net_ns_id: u64,
    name: &str,
    group: &[u8; 16],
    source: Option<&[u8; 16]>,
) -> Option<bool> {
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    let slot = devices.get(name)?.groups.get(group);
    let source = source.filter(|source| **source != [0; 16]);
    Some(
        slot.is_some_and(|slot| source.is_none_or(|source| slot.group.filter.lets_through(source))),
    )
}

/// [`is_member`] for what this host sends itself, on a device that may not have been
/// looked at yet.
pub fn hears(net_ns_id: u64, name: &str, group: &[u8; 16], source: Option<&[u8; 16]>) -> bool {
    is_there(net_ns_id, name) && is_member(net_ns_id, name, group, source) == Some(true)
}

/// `dev_forward_change`: the device has become a router, or is one no longer.
pub(super) fn routers_changed(net_ns_id: u64, name: &str, router: bool) {
    if !takes_multicast(net_ns_id, name) {
        return;
    }
    for group in &ALL_ROUTERS {
        let _ = if router {
            join(net_ns_id, name, group, Mode::Exclude)
        } else {
            leave(net_ns_id, name, group)
        };
    }
}

/// `addrconf_join_solict`, `addrconf_leave_solict`: the device has `addr`, or has it no
/// longer. The caller knows that the device asks its neighbours for addresses.
pub(super) fn solicited(net_ns_id: u64, name: &str, addr: &[u8; 16], joins: bool) {
    let group = addrs::solicited_node_multicast(addr);
    let _ = if joins {
        join(net_ns_id, name, &group, Mode::Exclude)
    } else {
        leave(net_ns_id, name, &group)
    };
}

/// `ipv6_mc_up`: the device is up, has carrier again, maybe on another link, or is given an
/// address. It filters for its groups and reports them, as if it had just joined them.
#[inline(never)]
pub(crate) fn up(net_ns_id: u64, name: &str) {
    if !is_there(net_ns_id, name) {
        return;
    }
    let was_down = change(net_ns_id, name, |dev, _, _| {
        dev.reset();
        dev.up = true;
        core::mem::take(&mut dev.was_down)
    });
    let was_down = was_down.unwrap_or(false);
    for_each_group(net_ns_id, name, |dev, addr, conf, then| {
        dev.added(addr, true, was_down, conf, then);
    });
}

/// `ipv6_mc_rejoin_groups`: the device sends through another one now, whose switches do
/// not know its groups.
pub(super) fn resend(net_ns_id: u64, name: &str) {
    let v1 = change(net_ns_id, name, |dev, conf, _| {
        let v1 = dev.is_v1(conf);
        if !v1 {
            dev.answer_ns = conf.now_ns;
        }
        v1
    });
    if v1 != Some(true) {
        return;
    }
    for_each_group(net_ns_id, name, |dev, addr, conf, then| {
        if dev.groups.get(addr).is_some_and(|slot| !slot.silent) {
            dev.report_v1(addr, conf, then);
        }
    });
}

/// `ipv6_mc_down`: the device is down, or IPv6 is over on it. It is told to filter for
/// nothing, and nobody is told of its groups, which it keeps.
#[inline(never)]
pub(super) fn down(net_ns_id: u64, name: &str) {
    let known = change(net_ns_id, name, |dev, _, _| {
        dev.up = false;
        dev.was_down = true;
        dev.stop();
    });
    if known.is_none() {
        return;
    }
    for_each_group(net_ns_id, name, |dev, addr, _, _| {
        let Some(slot) = dev.groups.get_mut(addr) else {
            return;
        };
        slot.due_ns = NEVER;
        slot.group.flags &= !MAF_LOADED;
        if core::mem::take(&mut slot.group.mapped) {
            dev.filters.push((addrs::multicast_mac(addr), false));
        }
    });
}

/// `ipv6_mc_destroy_dev`: the device is gone, or has no IPv6 any more. Only of the groups
/// that it leaves by itself the listeners are told.
pub(super) fn remove_device(net_ns_id: u64, name: &str) {
    autojoin::remove_device(net_ns_id, name);
    down(net_ns_id, name);
    let gone = DEVICES.of(net_ns_id).lock().remove(name);
    let Some(dev) = gone else {
        return;
    };
    let forwards = sysctl::device_in(net_ns_id, name, Key::Forwarding) != 0;
    let routers = forwards.then_some(&ALL_ROUTERS[0]);
    for addr in ALL_NODES[1..].iter().chain(routers) {
        let own = dev.groups.get(addr).filter(|slot| slot.group.users == 1);
        if let Some(slot) = own {
            let entry = dev.entry(addr, &slot.group);
            let gone = addr_groups::Change::Gone;
            addr_groups::notify(net_ns_id, addr_groups::Kind::Multicast, gone, &entry);
        }
    }
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    DEVICES.remove(net_ns_id);
    autojoin::remove_namespace(net_ns_id);
}

/// `ipv6_mc_dad_complete`: the first link-local address of the device is in use, from
/// which its groups are reported now. Before there was none that a report could come
/// from.
pub(crate) fn first_address(net_ns_id: u64, name: &str) {
    change(net_ns_id, name, |dev, conf, _| {
        dev.first_left = dev.robustness;
        dev.first_ns = conf.now_ns;
    });
}

/// A group of a device as `/proc/net/igmp6` and the others show it.
#[derive(Debug)]
pub(crate) struct Shown {
    pub(crate) entry: addr_groups::Entry,
    pub(crate) users: u32,
    /// `MAF_*`.
    pub(crate) flags: u32,
    /// How long until the next report, 0 for none.
    pub(crate) wait_ns: u64,
    serial: u64,
    /// The sources that somebody names, with how many exclude and how many include them.
    sources: Vec<([u8; 16], [u32; 2])>,
}

/// The groups of the device `name`, those that it joined last first (`idev->mc_list`).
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
            let mut flags = group.flags;
            if slot.due_ns != NEVER {
                flags |= MAF_TIMER_RUNNING;
            }
            if group.filter.asked {
                flags |= MAF_GSQUERY;
            }
            let sources = group.filter.sources.iter().map(|s| (s.addr, s.counts));
            shown.push(Shown {
                entry: dev.entry(addr, group),
                users: group.users,
                flags,
                wait_ns: if slot.due_ns == NEVER {
                    0
                } else {
                    slot.due_ns.saturating_sub(now_ns)
                },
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

/// The devices of namespace `net_ns_id` in the order of their numbers: these, the
/// kernel's names and those that programs see.
pub(crate) fn devices(net_ns_id: u64) -> Vec<(u32, String, String)> {
    let shown = |dev: iface::NetIfaceSnapshot| (dev.ifindex, dev.name, String::from(&*dev.ifname));
    let mut devices: Vec<_> = iface::snapshot_all_in(net_ns_id)
        .into_iter()
        .map(shown)
        .collect();
    if net_ns_id != 0 {
        devices.extend(iface::lookup_in(net_ns_id, "lo").map(shown));
    }
    devices.sort_unstable();
    devices.dedup_by_key(|dev| dev.0);
    devices
}

/// `%pi6`: the address without colons.
pub(super) struct Pi6<'a>(pub(super) &'a [u8; 16]);

impl core::fmt::Display for Pi6<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:032x}", u128::from_be_bytes(*self.0))
    }
}

/// `igmp6_mc_seq_show`: `/proc/net/igmp6` of namespace `net_ns_id`.
pub fn render_igmp6(net_ns_id: u64) -> String {
    let mut out = String::new();
    for (ifindex, name, ifname) in devices(net_ns_id) {
        for group in shown(net_ns_id, &name) {
            let _ = writeln!(
                out,
                "{ifindex:<4} {ifname:<15} {} {:>5} {:08X} {}",
                Pi6(&group.entry.addr),
                group.users,
                group.flags,
                // `jiffies_to_clock_t`.
                group.wait_ns / (10 * MS),
            );
        }
    }
    out
}

/// `igmp6_mcf_seq_show`: `/proc/net/mcfilter6` of namespace `net_ns_id`.
pub fn render_mcfilter6(net_ns_id: u64) -> String {
    let mut out = alloc::format!(
        "Idx Device {:>32} {:>32}    INC    EXC\n",
        "Multicast Address",
        "Source Address"
    );
    for (ifindex, name, ifname) in devices(net_ns_id) {
        for group in shown(net_ns_id, &name) {
            for (source, [excluding, including]) in &group.sources {
                let _ = writeln!(
                    out,
                    "{ifindex:>3} {ifname:>6.6} {} {} {including:>6} {excluding:>6}",
                    Pi6(&group.entry.addr),
                    Pi6(source),
                );
            }
        }
    }
    out
}

/// What a test sees of a device: whether it is in the mode of version 1, the robustness,
/// and how many queries wait.
#[doc(hidden)]
pub fn __state_for_test(net_ns_id: u64, name: &str) -> Option<(bool, u8, usize)> {
    let conf = Conf::of(net_ns_id, name);
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    let dev = devices.get(name)?;
    Some((dev.is_v1(&conf), dev.robustness, dev.queries.len()))
}
