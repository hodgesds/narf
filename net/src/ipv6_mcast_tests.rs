// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Multicast Listener Discovery and the groups of devices (net/ipv6/mcast.c): each test
//! has its own device, whose name begins with `mcast::TEST_DEVICE`, does the work of the
//! timers itself, and takes the device away at the end.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EADDRNOTAVAIL, EINVAL, ENOENT, EOPNOTSUPP};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{Key, Target};

use crate::iface;
use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::mcast::{self, Mode};
use crate::ipv6::{conf, mib};
use crate::netlink_route::{self as rt, addr_groups as ag};
use crate::pkt_ipv6::pseudo_checksum;

type Outcome = Result<(), &'static str>;
type Addr = [u8; 16];
/// A record of a report: its type, the group and the sources.
type Record = (u8, Addr, Vec<Addr>);

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x71];
/// Later than anything that is due, though not never.
const LATER: u64 = u64::MAX - 1;

/// ff02::16, ff02::2, ff02::1.
const V2_ROUTERS: Addr = group(2, 0x16);
const ALL_ROUTERS: Addr = group(2, 2);
const ALL_NODES: Addr = group(2, 1);
const ANYBODY: Addr = [0; 16];

const QUERY: u8 = 130;
const REPORT_V1: u8 = 131;
const DONE_V1: u8 = 132;
const REPORT_V2: u8 = 143;

/// The types of records.
const IS_INCLUDE: u8 = 1;
const IS_EXCLUDE: u8 = 2;
const TO_INCLUDE: u8 = 3;
const TO_EXCLUDE: u8 = 4;
const ALLOW: u8 = 5;
const BLOCK: u8 = 6;

const fn group(scope: u8, last: u8) -> Addr {
    let mut addr = [0; 16];
    addr[0] = 0xff;
    addr[1] = scope;
    addr[15] = last;
    addr
}

/// `fe80::<last>`.
fn link_local(last: u8) -> Addr {
    let mut addr = [0; 16];
    addr[..2].copy_from_slice(&[0xfe, 0x80]);
    addr[15] = last;
    addr
}

/// `2001:db8:71::<last>`.
fn source(last: u8) -> Addr {
    let mut addr = [0; 16];
    addr[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0x71]);
    addr[15] = last;
    addr
}

/// The frames that the device of the test sent.
static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// A message of Multicast Listener Discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Message {
    source: Addr,
    to: Addr,
    body: Vec<u8>,
    /// It is as every such message has to be: with a hop limit of 1, the Router Alert
    /// option, the hardware address of its group and the right checksum.
    sound: bool,
}

impl Message {
    fn of(frame: &[u8]) -> Option<Self> {
        let packet = frame.get(14..).filter(|_| frame[12..14] == [0x86, 0xdd])?;
        // The options come before the message.
        if packet.get(6) != Some(&0) {
            return None;
        }
        let source = packet.get(8..24)?.try_into().ok()?;
        let to: Addr = packet.get(24..40)?.try_into().ok()?;
        let body = packet.get(48..)?.to_vec();
        let sound = packet[7] == 1
            && packet[40..48] == [58, 0, 5, 2, 0, 0, 1, 0]
            && frame[..6] == addrs::multicast_mac(&to)
            && usize::from(u16::from_be_bytes([packet[4], packet[5]])) == body.len() + 8
            && pseudo_checksum(source, to, 58, &body) == 0;
        Some(Self {
            source,
            to,
            body,
            sound,
        })
    }

    /// The records of a report of version 2.
    fn records(&self) -> Vec<Record> {
        let mut records = Vec::new();
        let mut rest = self.body.get(8..).unwrap_or(&[]);
        while let Some((head, behind)) = rest.split_at_checked(20) {
            let n = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let Some((sources, behind)) = behind.split_at_checked(n * 16) else {
                break;
            };
            let sources = sources.chunks_exact(16);
            let sources = sources.filter_map(|s| s.try_into().ok()).collect();
            let group = head[4..].try_into().unwrap_or(ANYBODY);
            records.push((head[0], group, sources));
            rest = behind;
        }
        records
    }

    /// What a message of version 1 is about.
    fn about(&self) -> (u8, Addr, Addr) {
        let group = self.body.get(8..24).and_then(|group| group.try_into().ok());
        (self.body[0], self.to, group.unwrap_or(ANYBODY))
    }
}

/// The messages that were sent since the last look.
fn sent() -> Vec<Message> {
    let frames = core::mem::take(&mut *SENT.lock());
    frames
        .iter()
        .filter_map(|frame| Message::of(frame))
        .collect()
}

/// Do what is due on the device, and return the records about groups from `ff02::70` to
/// `ff02::7f` that it sent, or why its reports are not sound.
fn records(name: &str) -> Result<Vec<Record>, &'static str> {
    mcast::run(0, name, LATER);
    let sent = sent();
    let sound = |m: &Message| m.sound && m.body[0] == REPORT_V2 && m.to == V2_ROUTERS;
    if !sent.iter().all(sound) {
        return Err("a report of version 2 is not as it has to be");
    }
    let mut records: Vec<_> = sent.iter().flat_map(Message::records).collect();
    records.retain(|(_, group, _)| group[1] == 2 && group[14] == 0 && group[15] & 0xf0 == 0x70);
    Ok(records)
}

/// Do what is due until nothing is.
fn settle(name: &str) {
    for _ in 0..8 {
        mcast::run(0, name, LATER);
    }
    SENT.lock().clear();
}

fn result(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Run `body` with a device that is up, and has reported what it is in by itself.
fn with_device(name: &str, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, keep);
    iface::set_link_state(name, true);
    settle(name);
    let outcome = body(name);
    iface::unregister(name);
    SENT.lock().clear();
    result(outcome)
}

fn write(name: &str, key: Key, v: i32) {
    let _ = conf::write(0, Target::Device(name), key, v);
}

fn join(name: &str, group: &Addr) -> Result<(), &'static str> {
    mcast::join(0, name, group, Mode::Exclude).map_err(|_| "a group was not joined")
}

/// Have the device receive an ICMPv6 message `body` from `source` to `to`, behind the
/// Router Alert option if there is one.
fn receive(name: &str, source: Addr, to: Addr, hop_limit: u8, alert: Option<u8>, body: &[u8]) {
    let mut body = body.to_vec();
    let sum = pseudo_checksum(source, to, 58, &body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut payload = match alert {
        Some(value) => alloc::vec![58, 0, 5, 2, 0, value, 1, 0],
        None => Vec::new(),
    };
    let next = if payload.is_empty() { 58 } else { 0 };
    payload.extend_from_slice(&body);
    let mut packet = alloc::vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[next, hop_limit]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&to);
    packet.extend_from_slice(&payload);
    let _ = crate::ipv6_stack::rx_frame_csum(0, name, &packet, false);
}

/// A query of version 2 for `sources` of `group`, or for every group.
fn query(group: Addr, max_code: u16, robustness: u8, sources: &[Addr]) -> Vec<u8> {
    let mut body = alloc::vec![QUERY, 0, 0, 0];
    body.extend_from_slice(&max_code.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&group);
    body.extend_from_slice(&[robustness, 125]);
    body.extend_from_slice(&(sources.len() as u16).to_be_bytes());
    sources.iter().for_each(|s| body.extend_from_slice(s));
    body
}

/// Have a router on the link ask with `body`.
fn ask(name: &str, body: &[u8]) {
    let about: Addr = body[8..24].try_into().unwrap_or(ANYBODY);
    let to = if about == ANYBODY { ALL_NODES } else { about };
    receive(name, link_local(0xfe), to, 1, Some(0), body);
}

/// `igmp6_group_added`, `igmp6_leave_group`, `mld_send_cr`: a group that is joined or left
/// is reported as many times as the robustness says, from the link-local address of the
/// device, or from `::` while it has none.
fn joins_and_leaves_are_reported() -> TestResult {
    with_device("mldt-join", |name| {
        let first = group(2, 0x71);
        join(name, &first)?;
        mcast::run(0, name, LATER);
        let reports = sent();
        let expected = (TO_EXCLUDE, first, Vec::new());
        if reports.len() != 1 || reports[0].source != ANYBODY || !reports[0].sound {
            return Err("a group is not reported from `::` where there is no address");
        }
        if reports[0].records() != [expected.clone()] {
            return Err("a joined group is not reported as one");
        }
        if records(name)? != [expected] || !records(name)?.is_empty() {
            return Err("a join is not reported twice");
        }
        let config = Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        let _ = addrs::configure_in(0, name, link_local(5), 64, config);
        settle(name);
        // More than one is in it.
        join(name, &first)?;
        let _ = mcast::leave(0, name, &first);
        if !records(name)?.is_empty() {
            return Err("a group is reported though it only got another member");
        }
        let _ = mcast::leave(0, name, &first);
        mcast::run(0, name, LATER);
        let reports = sent();
        let expected = (TO_INCLUDE, first, Vec::new());
        let from_own = reports.iter().all(|m| m.sound && m.source == link_local(5));
        if reports.len() != 1 || !from_own || reports[0].records() != [expected.clone()] {
            return Err("the end of a group is not reported from the address of the device");
        }
        if records(name)? != [expected] || !records(name)?.is_empty() {
            return Err("the end of a group is not reported twice");
        }
        if mcast::leave(0, name, &first) != Err(ENOENT as i32) {
            return Err("a group was left twice");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", joins_and_leaves_are_reported);

/// `mld_add_delrec`: a device that leaves group after group, sooner than it can tell routers
/// so, keeps [`mcast::MOST_GONE`] of them to be told of, and still reports the next one.
fn so_many_groups_that_were_left_are_told_of() -> TestResult {
    with_device("mldt-many", |name| {
        for n in 0..mcast::MOST_GONE + 10 {
            let mut group = group(2, n as u8);
            (group[12], group[14]) = (0x6d, (n >> 8) as u8);
            join(name, &group)?;
            mcast::leave(0, name, &group).map_err(|_| "a group was not left")?;
        }
        mcast::run(0, name, LATER);
        let left: usize = sent()
            .iter()
            .flat_map(Message::records)
            .filter(|(kind, group, _)| *kind == TO_INCLUDE && group[12] == 0x6d)
            .count();
        if left != mcast::MOST_GONE {
            return Err("the groups that a device has left are too many, or none");
        }
        settle(name);
        let next = group(2, 0x72);
        join(name, &next)?;
        if records(name)? != [(TO_EXCLUDE, next, Vec::new())] {
            return Err("a device that has left many groups does not report another");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", so_many_groups_that_were_left_are_told_of);

/// `ipv6_mc_dad_complete`, `mld_send_initial_cr`: once the device has a link-local
/// address, all that it is in is reported from there, though nothing changed.
fn the_first_address_reports_all_groups() -> TestResult {
    with_device("mldt-first", |name| {
        let group = group(2, 0x72);
        join(name, &group)?;
        settle(name);
        mcast::first_address(0, name);
        let expected = [(TO_EXCLUDE, group, Vec::new())];
        if records(name)? != expected || records(name)? != expected {
            return Err("the groups are not reported with the first address, twice");
        }
        if !records(name)?.is_empty() {
            return Err("they are reported without an end");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", the_first_address_reports_all_groups);

/// `ip6_mc_add_src`, `ip6_mc_del_src`, `sf_setstate`, `is_in`: routers are told what the
/// members of a group want to hear, taken together, and the device hears that.
fn sources_are_filtered_and_reported() -> TestResult {
    with_device("mldt-src", |name| {
        let group = group(2, 0x73);
        let (one, two) = (source(1), source(2));
        let hears = |from: &Addr| mcast::is_member(0, name, &group, Some(from)) == Some(true);
        let add = |mode, sources: &[Addr], joins| {
            mcast::add_sources(0, name, &group, mode, sources, joins).map_err(|_| "no source")
        };
        let remove = |mode, sources: &[Addr], leaves| {
            mcast::remove_sources(0, name, &group, mode, sources, leaves).map_err(|_| "none left")
        };
        // The first member hears one source alone.
        let _ = mcast::join(0, name, &group, Mode::Include);
        add(Mode::Include, &[one], false)?;
        if records(name)? != [(ALLOW, group, alloc::vec![one])] {
            return Err("a new source is not reported");
        }
        settle(name);
        if !hears(&one) || hears(&two) || mcast::is_member(0, name, &group, None) != Some(true) {
            return Err("the device does not hear the source, or another one");
        }
        // The second one all but the other: only what both exclude is.
        join(name, &group)?;
        add(Mode::Exclude, &[one, two], false)?;
        if records(name)? != [(TO_EXCLUDE, group, alloc::vec![two])] {
            return Err("another mode is not reported with what is excluded");
        }
        settle(name);
        if !hears(&one) || hears(&two) || !hears(&source(3)) {
            return Err("the wishes of two members are not taken together");
        }
        // One member does not mind the source any more.
        remove(Mode::Exclude, &[two], false)?;
        if records(name)? != [(ALLOW, group, alloc::vec![two])] || !hears(&two) {
            return Err("a source that nobody excludes any more is not reported");
        }
        settle(name);
        add(Mode::Exclude, &[two], false)?;
        if records(name)? != [(BLOCK, group, alloc::vec![two])] {
            return Err("a source that is excluded again is not reported");
        }
        settle(name);
        // The second member goes, and then the first.
        remove(Mode::Exclude, &[one, two], true)?;
        let _ = mcast::leave(0, name, &group);
        if records(name)? != [(TO_INCLUDE, group, alloc::vec![one])] || hears(&two) {
            return Err("the mode is not reported when the last one that excludes goes");
        }
        settle(name);
        remove(Mode::Include, &[one], true)?;
        let _ = mcast::leave(0, name, &group);
        let expected = [(BLOCK, group, alloc::vec![one])];
        if records(name)? != expected || records(name)? != expected || !records(name)?.is_empty() {
            return Err("the end of the last source is not reported");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", sources_are_filtered_and_reported);

/// `inet6_addr_add`, `ipv6_mc_config`, `ipv6_add_addr`: a group is an address only of a
/// device that joins it for that, which is over with the address, and never a source.
fn an_address_may_be_a_group() -> TestResult {
    const JOINS: u32 = addrs::IFA_F_NODAD | addrs::IFA_F_MCAUTOJOIN;
    with_device("mldt-auto", |name| {
        let group = group(5, 0x7e);
        let admin = crate::stack::kernel_admin(name).ok_or("no device")?;
        let add = |addr: Addr, flags| {
            let config = Ifa6Config {
                flags,
                ..Ifa6Config::default()
            };
            admin.add_ipv6(addr, 64, config)
        };
        let refused = |errno: i64| Err(crate::AdminError::DeviceError(errno as i32));
        let is_member = || mcast::is_member(0, name, &group, None) == Some(true);
        if add(group, addrs::IFA_F_NODAD) != refused(EADDRNOTAVAIL)
            || add(source(1), JOINS) != refused(EINVAL)
            || is_member()
        {
            return Err("a group that is not joined is an address, or another one is joined");
        }
        if add(group, JOINS) != Ok(()) || !is_member() {
            return Err("the device has not joined the group that is its address");
        }
        if addrs::source_for(0, name, &group).is_some() {
            return Err("a group is the source of a packet");
        }
        if admin.del_ipv6(group, 64) != Ok(()) || is_member() {
            return Err("the group outlasts the address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", an_address_may_be_a_group);

/// `__mld_query_work`, `mld_process_v2`, `mld_marksources`: a query of version 2 is
/// answered for all groups, for one, or for some sources of one, and only if a router on
/// the link has sent it as it has to.
fn queries_of_version_2_are_answered() -> TestResult {
    with_device("mldt-query", |name| {
        let (any, some) = (group(2, 0x74), group(2, 0x75));
        let (one, two) = (source(1), source(2));
        join(name, &any)?;
        let _ = mcast::join(0, name, &some, Mode::Include);
        let _ = mcast::add_sources(0, name, &some, Mode::Include, &[one, two], false);
        settle(name);
        let all = [
            (IS_EXCLUDE, any, Vec::new()),
            (IS_INCLUDE, some, alloc::vec![one, two]),
        ];
        // The answer waits: the first pass only looks at the query.
        ask(name, &query(ANYBODY, 1000, 2, &[]));
        mcast::run(0, name, 0);
        if !sent().is_empty() || records(name)? != all {
            return Err("a general query is not answered with every group");
        }
        ask(name, &query(some, 1000, 2, &[]));
        if records(name)?.len() + records(name)?.len() != 1 {
            return Err("a query for a group is not answered with that group alone");
        }
        ask(name, &query(some, 1000, 2, &[two, source(9)]));
        let mut answer = records(name)?;
        answer.extend(records(name)?);
        if answer != [(IS_INCLUDE, some, alloc::vec![two])] {
            return Err("a query for sources is not answered with those alone");
        }
        ask(name, &query(some, 1000, 2, &[source(9)]));
        if !records(name)?.is_empty() || !records(name)?.is_empty() {
            return Err("a query for sources that nobody wants is answered");
        }
        // ff02::1 is never reported.
        ask(name, &query(ALL_NODES, 1000, 2, &[]));
        mcast::run(0, name, LATER);
        mcast::run(0, name, LATER);
        if !sent().is_empty() {
            return Err("the group of all nodes is reported");
        }
        // The robustness of the router counts, though not one below 2.
        let robustness = || mcast::__state_for_test(0, name).map(|state| state.1);
        ask(name, &query(ANYBODY, 1000, 5, &[]));
        settle(name);
        let heard = robustness();
        ask(name, &query(ANYBODY, 1000, 1, &[]));
        settle(name);
        if (heard, robustness()) != (Some(5), Some(2)) {
            return Err("the robustness is not that of the router, or below 2");
        }
        let general = query(ANYBODY, 1000, 2, &[]);
        let (router, all_nodes) = (link_local(0xfe), ALL_NODES);
        receive(name, router, all_nodes, 64, Some(0), &general);
        receive(name, router, all_nodes, 1, None, &general);
        receive(name, router, all_nodes, 1, Some(1), &general);
        receive(name, source(1), all_nodes, 1, Some(0), &general);
        ask(name, &general[..26]);
        ask(name, &query(ANYBODY, 1000, 2, &[one]));
        if !records(name)?.is_empty() || !records(name)?.is_empty() {
            return Err("a query that no router on the link has sent so is answered");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", queries_of_version_2_are_answered);

/// `mld_process_v1`, `mld_in_v1_mode`: while a router of version 1 is there, or where
/// `force_mld_version` says so, the device speaks that version (RFC 2710).
fn a_router_of_version_1_is_spoken_to_in_it() -> TestResult {
    with_device("mldt-v1", |name| {
        let (first, second) = (group(2, 0x76), group(2, 0x77));
        let v1 = || mcast::__state_for_test(0, name).is_some_and(|state| state.0);
        let about = || sent().iter().map(Message::about).collect::<Vec<_>>();
        let general = &query(ANYBODY, 1000, 0, &[])[..24];
        write(name, Key::ForceMldVersion, 2);
        ask(name, general);
        settle(name);
        if v1() {
            return Err("version 1 is spoken though only version 2 is to be");
        }
        write(name, Key::ForceMldVersion, 0);
        join(name, &first)?;
        settle(name);
        ask(name, general);
        mcast::run(0, name, 0);
        if !v1() || !sent().is_empty() {
            return Err("a router of version 1 is not noticed, or answered at once");
        }
        mcast::run(0, name, LATER);
        if about() != [(REPORT_V1, first, first)] {
            return Err("the query of a router of version 1 is not answered in it");
        }
        // At once, and once more.
        join(name, &second)?;
        let joined = about();
        mcast::run(0, name, LATER);
        let report = [(REPORT_V1, second, second)];
        if joined != report || about() != report {
            return Err("a join is not reported at once in version 1, or not again");
        }
        let _ = mcast::leave(0, name, &second);
        if about() != [(DONE_V1, ALL_ROUTERS, second)] {
            return Err("the end of a group is not told to the routers");
        }
        // Another host has reported the group: this one need not, and does not tell of
        // its end.
        ask(name, general);
        mcast::run(0, name, 0);
        let mut report = alloc::vec![0u8; 24];
        report[0] = REPORT_V1;
        report[8..].copy_from_slice(&first);
        receive(name, link_local(0xaa), first, 1, Some(0), &report);
        mcast::run(0, name, LATER);
        let _ = mcast::leave(0, name, &first);
        if !sent().is_empty() {
            return Err("the report of another host does not count");
        }
        // Down and up again: no router has been heard yet.
        iface::set_link_state(name, false);
        iface::set_link_state(name, true);
        if v1() {
            return Err("a router is remembered though the device was down");
        }
        write(name, Key::ForceMldVersion, 1);
        if !v1() {
            return Err("version 1 cannot be forced");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", a_router_of_version_1_is_spoken_to_in_it);

/// `MLD_MAX_SKBS`, `MLD_MAX_QUEUE`: only so many queries wait, and few are looked at in
/// one go.
fn queries_wait_in_a_short_queue() -> TestResult {
    with_device("mldt-many", |name| {
        let waiting = || mcast::__state_for_test(0, name).map(|state| state.2);
        for _ in 0..40 {
            ask(name, &query(ANYBODY, 1000, 2, &[]));
        }
        let all = waiting();
        mcast::run(0, name, 0);
        if (all, waiting()) != (Some(32), Some(24)) {
            return Err("the queue of the queries is not bounded");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", queries_wait_in_a_short_queue);

/// `ipv6_mc_down`, `ipv6_mc_up`: the groups of a device outlast its being down. It filters
/// for them while it is up, and reports them again then.
fn groups_outlast_a_device_that_is_down() -> TestResult {
    with_device("mldt-down", |name| {
        let group = group(2, 0x78);
        join(name, &group)?;
        settle(name);
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let filters = |group: &Addr| {
            let mac = addrs::multicast_mac(group);
            let list = iface::dev_hw_addrs(0, ifindex);
            list.iter().any(|entry| entry.addr == mac)
        };
        if !filters(&group) || !filters(&ALL_NODES) {
            return Err("the device does not filter for its groups");
        }
        iface::set_link_state(name, false);
        mcast::run(0, name, LATER);
        if filters(&group) || filters(&ALL_NODES) || !sent().is_empty() {
            return Err("a device that is down filters for its groups, or reports them");
        }
        if mcast::is_member(0, name, &group, None) != Some(true) {
            return Err("a device has left its groups because it is down");
        }
        iface::set_link_state(name, true);
        let expected = [(TO_EXCLUDE, group, Vec::new())];
        if !filters(&group) || records(name)? != expected || records(name)? != expected {
            return Err("the groups of a device that is up again are not reported");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", groups_outlast_a_device_that_is_down);

/// `mld_newpack`, `add_grec`: reports are as many as it takes, and none is longer than
/// the device sends. One below 1280 bytes is in no group at all.
fn reports_fit_the_device() -> TestResult {
    with_device("mldt-mtu", |name| {
        const GROUPS: u8 = 200;
        iface::set_mtu(name, 1280);
        settle(name);
        let nth = |n: u8| {
            let mut addr = group(5, n);
            addr[14] = 0x80;
            addr
        };
        for n in 0..GROUPS {
            join(name, &nth(n))?;
        }
        mcast::run(0, name, LATER);
        let sent = sent();
        let longest = sent.iter().map(|m| m.body.len() + 48).max();
        let told: Vec<_> = sent.iter().flat_map(Message::records).collect();
        let whole = (0..GROUPS).all(|n| told.contains(&(TO_EXCLUDE, nth(n), Vec::new())));
        if !whole || told.len() != usize::from(GROUPS) || !sent.iter().all(|m| m.sound) {
            return Err("a group is missing from the reports");
        }
        if sent.len() < 4 || longest.is_none_or(|longest| longest > 1280) {
            return Err("a report is longer than the device takes");
        }
        // The excluded sources end where the packet does.
        let group = group(2, 0x79);
        let sources: Vec<Addr> = (0..100).map(source).collect();
        join(name, &group)?;
        let _ = mcast::add_sources(0, name, &group, Mode::Exclude, &sources, false);
        let records = records(name)?;
        let fits = (1280 - 48 - 8 - 20) / 16;
        if records.len() != 1 || records[0].0 != TO_EXCLUDE || records[0].2.len() != fits {
            return Err("excluded sources are not cut to one packet");
        }
        iface::set_mtu(name, 1279);
        let refused = mcast::join(0, name, &group, Mode::Exclude) == Err(EINVAL as i32);
        iface::set_mtu(name, 1500);
        if !refused || mcast::is_member(0, name, &group, None) != Some(false) {
            return Err("a device without IPv6 is in a group");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", reports_fit_the_device);

/// `ip6_mc_input`, `ip6_protocol_deliver_rcu`: a packet for a group that the device is not
/// in goes no further, nor does one from a source that nobody there wants to hear.
fn packets_for_other_groups_go_nowhere() -> TestResult {
    with_device("mldt-rx", |name| {
        let group = group(2, 0x7a);
        let count = |what: &str| {
            let counters = mib::render(0, Some(name));
            let line = counters.lines().find(|line| line.starts_with(what));
            let value = line.and_then(|line| line.split_whitespace().nth(1));
            value.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
        };
        let delivered = || (count("Ip6InDelivers"), count("Ip6InDiscards"));
        // An echo reply, which nobody waits for.
        let packet = |from: Addr| receive(name, from, group, 64, None, &[129, 0, 0, 0, 0, 1, 0, 1]);
        let start = delivered();
        packet(source(1));
        if delivered() != start {
            return Err("a packet for a group that nobody is in was delivered");
        }
        let _ = mcast::join(0, name, &group, Mode::Include);
        let _ = mcast::add_sources(0, name, &group, Mode::Include, &[source(1)], false);
        packet(source(1));
        packet(source(2));
        if delivered() != (start.0 + 1, start.1 + 1) {
            return Err("the sources of a group are not told apart");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", packets_for_other_groups_go_nowhere);

/// `igmp6_mc_seq_show`, `igmp6_mcf_seq_show`: the lines of a device, the last group first.
fn the_files_show_the_groups() -> TestResult {
    with_device("mldt-proc", |name| {
        let (first, second) = (group(2, 0x7b), group(2, 0x7c));
        join(name, &first)?;
        settle(name);
        let _ = mcast::join(0, name, &second, Mode::Include);
        let _ = mcast::add_sources(0, name, &second, Mode::Include, &[source(1)], false);
        let _ = mcast::join(0, name, &first, Mode::Exclude);
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let own = |file: String| {
            let lines = file.lines().filter(|line| line.contains(name));
            lines.map(String::from).collect::<Vec<_>>()
        };
        let line = |group: &str, users: u32, flags: &str| {
            alloc::format!("{ifindex:<4} {name:<15} {group} {users:>5} {flags} 0")
        };
        let expected = [
            line("ff02000000000000000000000000007c", 1, "00000004"),
            line("ff02000000000000000000000000007b", 2, "00000004"),
            line("ff020000000000000000000000000001", 1, "0000000C"),
            line("ff010000000000000000000000000001", 1, "00000008"),
        ];
        if own(mcast::render_igmp6(0)) != expected {
            return Err("igmp6 does not show the groups of the device");
        }
        let expected = alloc::format!(
            "{ifindex:>3} {:>6.6} ff02000000000000000000000000007c \
             20010db8007100000000000000000001      1      0",
            name
        );
        let filters = mcast::render_mcfilter6(0);
        if !filters.starts_with("Idx Device ") || !filters.lines().any(|line| line == expected) {
            return Err("mcfilter6 does not show the sources of the group");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", the_files_show_the_groups);

/// The messages to groups without a bit in the legacy mask.
static TOLD: IrqSafeSpinLock<Vec<(u32, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn listen(_: u64, group: u32, message: &[u8]) {
    TOLD.lock().push((group, message.to_vec()));
}

/// The messages that `body` had sent to the listeners of `group` about `addr`: their
/// types.
pub(crate) fn told(group: u32, addr: &Addr, body: impl FnOnce()) -> Vec<u16> {
    TOLD.lock().clear();
    let prior = ag::install_group_sink(listen);
    body();
    match prior {
        Some(prior) => {
            ag::install_group_sink(prior);
        }
        None => ag::clear_group_sink(),
    }
    let told = core::mem::take(&mut *TOLD.lock());
    told.iter()
        .filter(|(to, message)| *to == group && message.get(28..44) == Some(&addr[..]))
        .map(|(_, message)| u16::from_ne_bytes([message[4], message[5]]))
        .collect()
}

/// The request `msg_type` with a `struct ifaddrmsg` for `ifindex`.
pub(crate) fn request(msg_type: u16, flags: u16, ifindex: u32) -> Vec<u8> {
    let mut request = alloc::vec![0u8; 24];
    request[0] = 24;
    request[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[8..12].copy_from_slice(&7u32.to_ne_bytes());
    request[16] = rt::AF_INET6;
    request[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    request
}

/// What a socket with `NETLINK_GET_STRICT_CHK` gets for `request`.
pub(crate) fn answer(request: &[u8]) -> Vec<Vec<u8>> {
    rt::build_get_in(0, request, true, false, None, true)
}

/// `inet6_dump_ifmcaddr`, `inet6_ifmcaddr_notify`: the groups of a device over netlink, and
/// what `RTNLGRP_IPV6_MCADDR` hears.
fn groups_are_listed_and_told_over_netlink() -> TestResult {
    with_device("mldt-nl", |name| {
        let group = group(5, 0x7d);
        let on = told(ag::RTNLGRP_IPV6_MCADDR, &group, || {
            let _ = join(name, &group);
            let _ = join(name, &group);
        });
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        // NLM_F_REQUEST | NLM_F_DUMP.
        let request = request(ag::RTM_GETMULTICAST, 0x301, ifindex);
        let dump = answer(&request);
        let ours: Vec<&Vec<u8>> = dump
            .iter()
            .filter(|m| m.get(4..6) == Some(&ag::RTM_GETMULTICAST.to_ne_bytes()[..]))
            .collect();
        // The newest first, and with the scope of the site.
        let head = ours.first().map(|m| (m[16], m[17], m[18], m[19]));
        if ours.len() != 3 || head != Some((rt::AF_INET6, 128, 0x80, 200)) {
            return Err("a dump has not the groups of the device alone");
        }
        if ours[0].get(26..44) != Some(&[&[7, 0][..], &group[..]].concat()[..]) {
            return Err("a dump does not say which group it is");
        }
        let refused = answer(&self::request(ag::RTM_GETMULTICAST, 1, ifindex));
        let errno = refused.first().and_then(|m| m.get(16..20));
        if errno != Some(&(-(EOPNOTSUPP as i32)).to_ne_bytes()[..]) {
            return Err("a request for one group is not refused");
        }
        let off = told(ag::RTNLGRP_IPV6_MCADDR, &group, || {
            let _ = mcast::leave(0, name, &group);
            let _ = mcast::leave(0, name, &group);
        });
        if on != [ag::RTM_NEWMULTICAST] || off != [ag::RTM_DELMULTICAST] {
            return Err("the listeners do not hear once of a group that comes or goes");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_mcast", groups_are_listed_and_told_over_netlink);
