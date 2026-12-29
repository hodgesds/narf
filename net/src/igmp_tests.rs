// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The IPv4 groups of devices, and the Internet Group Management Protocol
//! (net/ipv4/igmp.c): each test has its own device, whose name begins with
//! `igmp::TEST_DEVICE`, does the work of the timers itself, and takes the device away at
//! the end.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::ENOENT;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_conf::{self as conf, Key};
use narf_lib::sysctl::ipv4_net::{self as settings, NetKey};

use crate::iface;
use crate::igmp::{self, Mode, ALL_HOSTS};
use crate::ipv6::addrs::IFA_F_MCAUTOJOIN;
use crate::ipv6_addr_tests::{change, put};
use crate::ipv6_mcast_tests::{answer, request};
use crate::netlink_route::{self as rt, addr_groups as ag, mcaddr4};
use crate::pkt::ip_checksum;
use crate::udp_sock::{ip_eth_mc_map, udp_bind, udp_close, udp_recv, SocketAddrV4};

type Outcome = Result<(), &'static str>;
type Addr = [u8; 4];
/// A record of a report: its type, the group and the sources.
type Record = (u8, Addr, Vec<Addr>);

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x04];
/// Later than anything that is due, though not never.
const LATER: u64 = u64::MAX - 1;

const V3_ROUTERS: Addr = [224, 0, 0, 22];
const ALL_ROUTERS: Addr = [224, 0, 0, 2];
const ANY: Addr = [0; 4];
/// The device, once it has an address, a router and another host on its link.
const OWN: Addr = [10, 109, 0, 1];
const ROUTER: Addr = [10, 109, 0, 254];
const OTHER: Addr = [10, 109, 0, 7];

const QUERY: u8 = 0x11;
const REPORT_V1: u8 = 0x12;
const REPORT_V2: u8 = 0x16;
const LEAVE: u8 = 0x17;
const REPORT_V3: u8 = 0x22;

/// The types of records.
const IS_INCLUDE: u8 = 1;
const IS_EXCLUDE: u8 = 2;
const TO_INCLUDE: u8 = 3;
const TO_EXCLUDE: u8 = 4;
const ALLOW: u8 = 5;
const BLOCK: u8 = 6;

fn group(last: u8) -> Addr {
    [239, 1, 0, last]
}

fn source(last: u8) -> Addr {
    [198, 51, 100, last]
}

/// The frames that the device of the test sent.
static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// A message of the Internet Group Management Protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Message {
    source: Addr,
    to: Addr,
    body: Vec<u8>,
    /// It is as every such message has to be: Internetwork Control, not to be fragmented,
    /// with a TTL of 1, the Router Alert option, the hardware address of its group and the
    /// right checksums.
    sound: bool,
}

impl Message {
    fn of(frame: &[u8]) -> Option<Self> {
        let packet = frame.get(14..).filter(|_| frame[12..14] == [8, 0])?;
        if packet.get(9) != Some(&2) {
            return None;
        }
        let source = packet.get(12..16)?.try_into().ok()?;
        let to: Addr = packet.get(16..20)?.try_into().ok()?;
        let body = packet.get(24..)?.to_vec();
        let sound = packet[..2] == [0x46, 0xc0]
            && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
            && packet[6..9] == [0x40, 0, 1]
            && packet[20..24] == [148, 4, 0, 0]
            && frame[..6] == ip_eth_mc_map(to)
            && ip_checksum(&packet[..24]) == 0
            && ip_checksum(&body) == 0;
        Some(Self {
            source,
            to,
            body,
            sound,
        })
    }

    /// The records of a report of version 3.
    fn records(&self) -> Vec<Record> {
        let mut records = Vec::new();
        let mut rest = self.body.get(8..).unwrap_or(&[]);
        while let Some((head, behind)) = rest.split_at_checked(8) {
            let n = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let Some((sources, behind)) = behind.split_at_checked(n * 4) else {
                break;
            };
            let sources = sources.chunks_exact(4);
            let sources = sources.filter_map(|s| s.try_into().ok()).collect();
            records.push((head[0], [head[4], head[5], head[6], head[7]], sources));
            rest = behind;
        }
        records
    }

    /// What a message of version 1 or 2 is about.
    fn about(&self) -> (u8, Addr, Addr) {
        let group = self.body.get(4..8).and_then(|group| group.try_into().ok());
        (self.body[0], self.to, group.unwrap_or(ANY))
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

/// Do what is due on the device, and return the records that it sent, or why its reports are
/// not sound.
fn records(name: &str) -> Result<Vec<Record>, &'static str> {
    igmp::run(0, name, LATER);
    let sent = sent();
    let sound = |m: &Message| m.sound && m.body[0] == REPORT_V3 && m.to == V3_ROUTERS;
    if !sent.iter().all(sound) {
        return Err("a report of version 3 is not as it has to be");
    }
    Ok(sent.iter().flat_map(Message::records).collect())
}

/// Do what is due until nothing is.
fn settle(name: &str) {
    for _ in 0..8 {
        igmp::run(0, name, LATER);
    }
    SENT.lock().clear();
}

/// Run `body` with a device that is up. Every setting is at its default after it.
fn with_device(name: &str, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, keep);
    iface::set_link_state(name, true);
    settle(name);
    let outcome = body(name);
    conf::set_device(name, Key::ForceIgmpVersion, 0);
    settings::__reset_for_test();
    iface::unregister(name);
    SENT.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn join(name: &str, group: &Addr) -> Result<(), &'static str> {
    igmp::join(0, name, group, Mode::Exclude).map_err(|_| "a group was not joined")
}

/// Have the device receive a packet with `payload` of `protocol` from `source` to `to`.
fn receive(name: &str, source: Addr, to: Addr, protocol: u8, payload: &[u8]) {
    let mut frame = Vec::new();
    frame.extend_from_slice(&ip_eth_mc_map(to));
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0x6d, 0x05, 8, 0]);
    let total = (24 + payload.len()) as u16;
    let mut header = alloc::vec![0x46, 0xc0];
    header.extend_from_slice(&total.to_be_bytes());
    header.extend_from_slice(&[0, 0, 0, 0, 1, protocol, 0, 0]);
    header.extend_from_slice(&source);
    header.extend_from_slice(&to);
    header.extend_from_slice(&[148, 4, 0, 0]);
    let sum = ip_checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload);
    crate::tcp_stack::rx_handler(name, &mut frame);
}

/// Have the device hear the message `body` of `source`, with its checksum.
fn hear(name: &str, source: Addr, to: Addr, body: &[u8]) {
    let mut body = body.to_vec();
    let sum = ip_checksum(&body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    receive(name, source, to, 2, &body);
}

/// A query of version 3 for `sources` of `group`, or for every group, which is to be
/// answered within a second.
fn query(group: Addr, robustness: u8, sources: &[Addr]) -> Vec<u8> {
    let mut body = alloc::vec![QUERY, 10, 0, 0];
    body.extend_from_slice(&group);
    body.extend_from_slice(&[robustness, 125]);
    body.extend_from_slice(&(sources.len() as u16).to_be_bytes());
    sources.iter().for_each(|s| body.extend_from_slice(s));
    body
}

/// Have a router on the link ask with `body`.
fn ask(name: &str, body: &[u8]) {
    let about = [body[4], body[5], body[6], body[7]];
    hear(
        name,
        ROUTER,
        if about == ANY { ALL_HOSTS } else { about },
        body,
    );
}

fn version(name: &str) -> &'static str {
    igmp::state_for_test(name).map_or("none", |state| state.0)
}

/// `igmp_group_added`, `igmpv3_add_delrec`, `igmpv3_send_cr`: a group that is joined or left
/// is reported as many times as the robustness says, from the address of the device, or from
/// 0.0.0.0 while it has none.
fn joins_and_leaves_are_reported() -> TestResult {
    with_device("igmpt-join", |name| {
        let first = group(1);
        join(name, &first)?;
        igmp::run(0, name, LATER);
        let reports = sent();
        let expected = (TO_EXCLUDE, first, Vec::new());
        if reports.len() != 1 || reports[0].source != ANY || !reports[0].sound {
            return Err("a group is not reported from 0.0.0.0 where there is no address");
        }
        if reports[0].records() != [expected.clone()] {
            return Err("a joined group is not reported as one");
        }
        if records(name)? != [expected] || !records(name)?.is_empty() {
            return Err("a join is not reported twice");
        }
        iface::add_addr(name, OWN, 24);
        // More than one is in it.
        join(name, &first)?;
        let _ = igmp::leave(0, name, &first);
        if !records(name)?.is_empty() {
            return Err("a group is reported though it only got another member");
        }
        let _ = igmp::leave(0, name, &first);
        igmp::run(0, name, LATER);
        let reports = sent();
        let expected = (TO_INCLUDE, first, Vec::new());
        let from_own = reports.iter().all(|m| m.sound && m.source == OWN);
        if reports.len() != 1 || !from_own || reports[0].records() != [expected.clone()] {
            return Err("the end of a group is not reported from the address of the device");
        }
        if records(name)? != [expected] || !records(name)?.is_empty() {
            return Err("the end of a group is not reported twice");
        }
        if igmp::leave(0, name, &first) != Err(ENOENT as i32) {
            return Err("a group was left twice");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", joins_and_leaves_are_reported);

/// `igmpv3_add_delrec`: a device that leaves group after group, sooner than it can tell
/// routers so, keeps [`igmp::MOST_GONE`] of them to be told of, and still reports the next.
fn so_many_groups_that_were_left_are_told_of() -> TestResult {
    with_device("igmpt-many", |name| {
        for n in 0..igmp::MOST_GONE + 10 {
            let group = [239, 2, (n >> 8) as u8, n as u8];
            join(name, &group)?;
            igmp::leave(0, name, &group).map_err(|_| "a group was not left")?;
        }
        let left = records(name)?;
        if left.len() != igmp::MOST_GONE || left.iter().any(|(kind, ..)| *kind != TO_INCLUDE) {
            return Err("the groups that a device has left are too many, or none");
        }
        settle(name);
        let next = group(2);
        join(name, &next)?;
        if records(name)? != [(TO_EXCLUDE, next, Vec::new())] {
            return Err("a device that has left many groups does not report another");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", so_many_groups_that_were_left_are_told_of);

/// `ip_mc_add_src`, `ip_mc_del_src`, `sf_setstate`, `is_in`: routers are told what the
/// members of a group want to hear, taken together, and the device hears that.
fn sources_are_filtered_and_reported() -> TestResult {
    with_device("igmpt-src", |name| {
        let group = group(3);
        let (one, two) = (source(1), source(2));
        let hears = |from: &Addr| igmp::is_member(0, name, &group, from, false) == Some(true);
        let add = |mode, sources: &[Addr], joins| {
            igmp::add_sources(0, name, &group, mode, sources, joins).map_err(|_| "no source")
        };
        let remove = |mode, sources: &[Addr], leaves| {
            igmp::remove_sources(0, name, &group, mode, sources, leaves).map_err(|_| "none left")
        };
        // The first member hears one source alone.
        let _ = igmp::join(0, name, &group, Mode::Include);
        add(Mode::Include, &[one], false)?;
        if records(name)? != [(ALLOW, group, alloc::vec![one])] {
            return Err("a new source is not reported");
        }
        settle(name);
        let igmp_itself = igmp::is_member(0, name, &group, &two, true) == Some(true);
        if !hears(&one) || hears(&two) || !hears(&ANY) || !igmp_itself {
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
        let _ = igmp::leave(0, name, &group);
        if records(name)? != [(TO_INCLUDE, group, alloc::vec![one])] || hears(&two) {
            return Err("the mode is not reported when the last one that excludes goes");
        }
        settle(name);
        remove(Mode::Include, &[one], true)?;
        let _ = igmp::leave(0, name, &group);
        let expected = [(BLOCK, group, alloc::vec![one])];
        if records(name)? != expected || records(name)? != expected || !records(name)?.is_empty() {
            return Err("the end of the last source is not reported");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", sources_are_filtered_and_reported);

/// `igmp_heard_query`, `igmp_marksources`: a query of version 3 is answered for all groups,
/// for one, or for some sources of one.
fn queries_of_version_3_are_answered() -> TestResult {
    with_device("igmpt-query", |name| {
        let (any, some) = (group(4), group(5));
        let (one, two) = (source(1), source(2));
        join(name, &any)?;
        let _ = igmp::join(0, name, &some, Mode::Include);
        let _ = igmp::add_sources(0, name, &some, Mode::Include, &[one, two], false);
        settle(name);
        let all = [
            (IS_EXCLUDE, any, Vec::new()),
            (IS_INCLUDE, some, alloc::vec![one, two]),
        ];
        // The answer waits: the first pass only looks at the query.
        ask(name, &query(ANY, 2, &[]));
        igmp::run(0, name, 0);
        if !sent().is_empty() || records(name)? != all {
            return Err("a general query is not answered with every group");
        }
        ask(name, &query(some, 2, &[]));
        let mut answer = records(name)?;
        answer.extend(records(name)?);
        if answer != all[1..] {
            return Err("a query for a group is not answered with that group alone");
        }
        ask(name, &query(some, 2, &[two, source(9)]));
        let mut answer = records(name)?;
        answer.extend(records(name)?);
        if answer != [(IS_INCLUDE, some, alloc::vec![two])] {
            return Err("a query for sources is not answered with those alone");
        }
        ask(name, &query(some, 2, &[source(9)]));
        // 224.0.0.1 is never reported.
        ask(name, &query(ALL_HOSTS, 2, &[]));
        if !records(name)?.is_empty() || !records(name)?.is_empty() {
            return Err("a query for what nobody wants is answered");
        }
        // The robustness of the router counts, or `igmp_qrv` where it says none.
        let robustness = |said| {
            ask(name, &query(ANY, said, &[]));
            settle(name);
            igmp::state_for_test(name).map(|state| state.1)
        };
        if [robustness(5), robustness(1), robustness(0)] != [Some(5), Some(1), Some(2)] {
            return Err("the robustness is not that of the router");
        }
        let general = query(ANY, 2, &[]);
        // A wrong checksum, neither version, sources of no group, and one that is missing.
        receive(name, ROUTER, ALL_HOSTS, 2, &general);
        ask(name, &general[..11]);
        ask(name, &query(ANY, 2, &[one]));
        ask(name, &query(some, 2, &[one, two])[..16]);
        if !records(name)?.is_empty() || !records(name)?.is_empty() {
            return Err("a query that is not sound is answered");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", queries_of_version_3_are_answered);

/// `igmp_send_report`, `igmp_heard_report`, `igmp_group_dropped`: while a router of version 1
/// or 2 is there, or where `force_igmp_version` says so, the device speaks that version.
fn older_routers_are_spoken_to_in_their_version() -> TestResult {
    with_device("igmpt-old", |name| {
        let (first, second) = (group(6), group(7));
        let about = || sent().iter().map(Message::about).collect::<Vec<_>>();
        let sound = || sent().iter().all(|m| m.sound);
        let general_v2 = [QUERY, 100, 0, 0, 0, 0, 0, 0];
        let general_v1 = [QUERY, 0, 0, 0, 0, 0, 0, 0];
        join(name, &first)?;
        settle(name);
        ask(name, &general_v2);
        igmp::run(0, name, 0);
        if version(name) != "V2" || !sent().is_empty() {
            return Err("a router of version 2 is not noticed, or answered at once");
        }
        igmp::run(0, name, LATER);
        let answered = about();
        igmp::run(0, name, LATER);
        if answered != [(REPORT_V2, first, first)] || !sent().is_empty() {
            return Err("the query of a router of version 2 is not answered in it, once");
        }
        join(name, &second)?;
        let report = [(REPORT_V2, second, second)];
        for _ in 0..2 {
            igmp::run(0, name, LATER);
            if about() != report {
                return Err("a join is not reported twice in version 2");
            }
        }
        igmp::run(0, name, LATER);
        let _ = igmp::leave(0, name, &second);
        if about() != [(LEAVE, ALL_ROUTERS, second)] {
            return Err("the end of a group is not told to the routers");
        }
        // Another host has reported the group: this one need not, and does not tell of
        // its end.
        ask(name, &general_v2);
        igmp::run(0, name, 0);
        let mut report = alloc::vec![REPORT_V2, 0, 0, 0];
        report.extend_from_slice(&first);
        hear(name, OTHER, first, &report);
        igmp::run(0, name, LATER);
        let _ = igmp::leave(0, name, &first);
        if !sent().is_empty() {
            return Err("the report of another host does not count");
        }
        // Version 1 has no message for the end of a group.
        ask(name, &general_v1);
        igmp::run(0, name, LATER);
        join(name, &second)?;
        igmp::run(0, name, LATER);
        if version(name) != "V1" || about() != [(REPORT_V1, second, second)] {
            return Err("a router of version 1 is not spoken to in it");
        }
        igmp::run(0, name, LATER);
        if !sound() {
            return Err("a report of version 1 is not as it has to be");
        }
        let _ = igmp::leave(0, name, &second);
        if !sent().is_empty() {
            return Err("the end of a group is told in version 1");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", older_routers_are_spoken_to_in_their_version);

/// `force_igmp_version`, `igmp_qrv`, `igmp_link_local_mcast_reports`.
fn the_settings_of_reports_count() -> TestResult {
    const LOCAL: Addr = [224, 0, 0, 251];
    with_device("igmpt-conf", |name| {
        let forced = |v| {
            conf::set_device(name, Key::ForceIgmpVersion, v);
            version(name)
        };
        if [forced(1), forced(2), forced(0)] != ["V1", "V2", "V3"] {
            return Err("the version cannot be forced");
        }
        settings::set(0, NetKey::IgmpQrv, 3);
        iface::set_link_state(name, false);
        iface::set_link_state(name, true);
        settle(name);
        join(name, &group(8))?;
        let mut times = 0;
        while !records(name)?.is_empty() && times < 9 {
            times += 1;
        }
        if times != 3 {
            return Err("a group is not reported igmp_qrv times");
        }
        join(name, &LOCAL)?;
        if records(name)? != [(TO_EXCLUDE, LOCAL, Vec::new())] {
            return Err("a group of the link is not reported");
        }
        settle(name);
        settings::set(0, NetKey::IgmpLinkLocalMcastReports, 0);
        let _ = igmp::leave(0, name, &LOCAL);
        join(name, &LOCAL)?;
        ask(name, &query(LOCAL, 2, &[]));
        if !records(name)?.is_empty() || !records(name)?.is_empty() {
            return Err("a group of the link is reported though none is to be");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", the_settings_of_reports_count);

/// Only so many queries wait, and few are looked at in one go.
fn queries_wait_in_a_short_queue() -> TestResult {
    with_device("igmpt-wait", |name| {
        let waiting = || igmp::state_for_test(name).map(|state| state.2);
        for _ in 0..40 {
            ask(name, &query(ANY, 2, &[]));
        }
        let all = waiting();
        igmp::run(0, name, 0);
        if (all, waiting()) != (Some(32), Some(24)) {
            return Err("the queue of the queries is not bounded");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", queries_wait_in_a_short_queue);

/// `ip_mc_down`, `ip_mc_up`: the groups of a device outlast its being down. It filters for
/// them while it is up, and reports them again then.
fn groups_outlast_a_device_that_is_down() -> TestResult {
    with_device("igmpt-down", |name| {
        let group = group(9);
        join(name, &group)?;
        settle(name);
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let filters = |group: Addr| {
            let list = iface::dev_hw_addrs(0, ifindex);
            list.iter().any(|entry| entry.addr == ip_eth_mc_map(group))
        };
        let is_in = |group: &Addr| igmp::is_member(0, name, group, &ANY, false) == Some(true);
        if !filters(group) || !filters(ALL_HOSTS) || !is_in(&ALL_HOSTS) {
            return Err("the device does not filter for its groups");
        }
        iface::set_link_state(name, false);
        igmp::run(0, name, LATER);
        if filters(group) || filters(ALL_HOSTS) || !sent().is_empty() {
            return Err("a device that is down filters for its groups, or reports them");
        }
        if !is_in(&group) || is_in(&ALL_HOSTS) {
            return Err("a device has left its groups because it is down");
        }
        iface::set_link_state(name, true);
        let expected = [(TO_EXCLUDE, group, Vec::new())];
        if !filters(group) || records(name)? != expected || records(name)? != expected {
            return Err("the groups of a device that is up again are not reported");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", groups_outlast_a_device_that_is_down);

/// `igmpv3_newpack`, `add_grec`: reports are as many as it takes, and none is longer than
/// the device sends.
fn reports_fit_the_device() -> TestResult {
    with_device("igmpt-mtu", |name| {
        const GROUPS: u8 = 200;
        const MTU: usize = 576;
        iface::set_mtu(name, MTU as u32);
        settle(name);
        let nth = |n: u8| [239, 3, 0, n];
        for n in 0..GROUPS {
            join(name, &nth(n))?;
        }
        igmp::run(0, name, LATER);
        let sent = sent();
        let longest = sent.iter().map(|m| m.body.len() + 24).max();
        let told: Vec<_> = sent.iter().flat_map(Message::records).collect();
        let whole = (0..GROUPS).all(|n| told.contains(&(TO_EXCLUDE, nth(n), Vec::new())));
        if !whole || told.len() != usize::from(GROUPS) || !sent.iter().all(|m| m.sound) {
            return Err("a group is missing from the reports");
        }
        if sent.len() < 3 || longest.is_none_or(|longest| longest > MTU) {
            return Err("a report is longer than the device takes");
        }
        settle(name);
        // The excluded sources end where the packet does.
        let group = group(10);
        let sources: Vec<Addr> = (0..200).map(source).collect();
        join(name, &group)?;
        let _ = igmp::add_sources(0, name, &group, Mode::Exclude, &sources, false);
        let records = records(name)?;
        let fits = (MTU - 24 - 8 - 8) / 4;
        if records.len() != 1 || records[0].0 != TO_EXCLUDE || records[0].2.len() != fits {
            return Err("excluded sources are not cut to one packet");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", reports_fit_the_device);

/// `ip_check_mc_rcu`: a packet for a group that the device is not in goes no further, nor
/// does one from a source that nobody there wants to hear.
fn packets_for_other_groups_go_nowhere() -> TestResult {
    const PORT: u16 = 30_309;
    with_device("igmpt-rx", |name| {
        let group = group(11);
        iface::add_addr(name, OWN, 24);
        let bound = udp_bind(SocketAddrV4::new(ANY, PORT), Default::default());
        let socket = bound.map_err(|_| "no socket")?;
        let arrives = |from: Addr| {
            // Port 9 to `PORT`, without a checksum.
            let mut datagram = alloc::vec![0, 9];
            datagram.extend_from_slice(&PORT.to_be_bytes());
            datagram.extend_from_slice(&[0, 12, 0, 0]);
            datagram.extend_from_slice(b"igmp");
            receive(name, from, group, 17, &datagram);
            udp_recv(&socket, &mut [0; 8]).is_ok()
        };
        let before = arrives(OTHER);
        let _ = igmp::join(0, name, &group, Mode::Include);
        let _ = igmp::add_sources(0, name, &group, Mode::Include, &[OTHER], false);
        let after = (arrives(OTHER), arrives(ROUTER));
        udp_close(&socket);
        if before {
            return Err("a packet for a group that nobody is in was delivered");
        }
        if after != (true, false) {
            return Err("the sources of a group are not told apart");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", packets_for_other_groups_go_nowhere);

/// `igmp_mc_seq_show`, `igmp_mcf_seq_show`: the lines of a device, the last group first.
fn the_files_show_the_groups() -> TestResult {
    with_device("igmpt-proc", |name| {
        let (first, second) = (group(12), group(13));
        join(name, &first)?;
        let _ = igmp::join(0, name, &second, Mode::Include);
        let _ = igmp::add_sources(0, name, &second, Mode::Include, &[source(1)], false);
        join(name, &first)?;
        settle(name);
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let line = |group: Addr, users: u32| {
            let group = u32::from_ne_bytes(group);
            alloc::format!("\t\t\t\t{group:08X} {users:>5} 0:00000000\t\t0")
        };
        let expected = [
            alloc::format!("{ifindex}\t{name:<10}:     3      V3"),
            line(second, 1),
            line(first, 2),
            line(ALL_HOSTS, 1),
        ];
        let file = igmp::render_igmp(0);
        let own = file.lines().skip_while(|line| !line.contains(name)).take(4);
        if !file.starts_with("Idx\tDevice") || !own.eq(expected.iter().map(String::as_str)) {
            return Err("igmp does not show the groups of the device");
        }
        let expected =
            alloc::format!("{ifindex:>3} {name:>6.6} 0xef01000d 0xc6336401      1      0");
        let filters = igmp::render_mcfilter(0);
        if !filters.starts_with("Idx Device ") || !filters.lines().any(|line| line == expected) {
            return Err("mcfilter does not show the sources of the group");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", the_files_show_the_groups);

/// The messages to groups without a bit in the legacy mask.
static TOLD: IrqSafeSpinLock<Vec<(u32, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn listen(_: u64, group: u32, message: &[u8]) {
    TOLD.lock().push((group, message.to_vec()));
}

/// The types of the messages that `body` had sent to the listeners of
/// `RTNLGRP_IPV4_MCADDR` about `addr`.
fn told(addr: &Addr, body: impl FnOnce()) -> Vec<u16> {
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
    let about = |message: &[u8]| message.get(28..32) == Some(&addr[..]);
    told.iter()
        .filter(|(to, message)| *to == mcaddr4::RTNLGRP_IPV4_MCADDR && about(message))
        .map(|(_, message)| u16::from_ne_bytes([message[4], message[5]]))
        .collect()
}

/// `inet_dump_ifmcaddr`, `inet_ifmcaddr_notify`: the groups of a device over netlink, and
/// what `RTNLGRP_IPV4_MCADDR` hears.
fn groups_are_listed_and_told_over_netlink() -> TestResult {
    with_device("igmpt-nl", |name| {
        let group = group(14);
        let on = told(&group, || {
            let _ = join(name, &group);
            let _ = join(name, &group);
        });
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        // NLM_F_REQUEST | NLM_F_DUMP.
        let mut request = request(ag::RTM_GETMULTICAST, 0x301, ifindex);
        request[16] = rt::AF_INET;
        let dump = answer(&request);
        let ours: Vec<&Vec<u8>> = dump
            .iter()
            .filter(|m| m.get(4..6) == Some(&ag::RTM_GETMULTICAST.to_ne_bytes()[..]))
            .collect();
        let head = ours.first().map(|m| (m[16], m[17], m[18], m[19]));
        if ours.len() != 2 || head != Some((rt::AF_INET, 32, 0x80, 0)) {
            return Err("a dump has not the groups of the device alone");
        }
        // The newest first: IFA_MULTICAST, and then IFA_MC_USERS.
        let users = [&[8, 0, 12, 0][..], &2u32.to_ne_bytes()[..]].concat();
        if ours[0].get(26..32) != Some(&[&[7, 0][..], &group[..]].concat()[..])
            || ours[0].get(32..40) != Some(&users[..])
        {
            return Err("a dump does not say which group it is, and how many are in it");
        }
        let off = told(&group, || {
            let _ = igmp::leave(0, name, &group);
            let _ = igmp::leave(0, name, &group);
        });
        if on != [ag::RTM_NEWMULTICAST] || off != [ag::RTM_DELMULTICAST] {
            return Err("the listeners do not hear once of a group that comes or goes");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", groups_are_listed_and_told_over_netlink);

/// `ip_mc_autojoin_config`: with IFA_F_MCAUTOJOIN a device joins the group that it is given
/// as an address, once, and leaves it with the address.
fn an_address_may_be_a_group() -> TestResult {
    const EINVAL: i32 = 22;
    with_device("igmpt-auto", |name| {
        let group = group(15);
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let request = |msg_type: u16, addr: Addr, flags: u32| {
            let mut body = alloc::vec![rt::AF_INET, 32, 0, 0];
            body.extend_from_slice(&ifindex.to_ne_bytes());
            put(&mut body, rt::IFA_LOCAL, &addr);
            put(&mut body, rt::IFA_ADDRESS, &addr);
            put(&mut body, rt::IFA_FLAGS, &flags.to_ne_bytes());
            change(0, msg_type, 0, &body)
        };
        let is_in = || igmp::is_member(0, name, &group, &ANY, false) == Some(true);
        if request(rt::RTM_NEWADDR, source(1), IFA_F_MCAUTOJOIN) != EINVAL {
            return Err("an address that is no group is joined");
        }
        if request(rt::RTM_NEWADDR, group, IFA_F_MCAUTOJOIN) != 0 || !is_in() {
            return Err("the device has not joined the group that is its address");
        }
        if request(rt::RTM_DELADDR, group, 0) != 0 || is_in() {
            return Err("the group outlasts the address");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", an_address_may_be_a_group);

/// `inet_rtm_to_ifa`, `__inet_insert_ifa`, `inet_fill_ifaddr`: an address has the flags that
/// it was added with, but for those of IPv6, and a request for the same one changes none.
fn an_address_keeps_its_flags() -> TestResult {
    use crate::ipv6::addrs::{IFA_F_NODAD, IFA_F_NOPREFIXROUTE, IFA_F_STABLE_PRIVACY};
    with_device("igmpt-flags", |name| {
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let addr = group(16);
        // NLM_F_CREATE | NLM_F_REPLACE.
        let add = |flags: u32| {
            let mut body = alloc::vec![rt::AF_INET, 32, 0, 0];
            body.extend_from_slice(&ifindex.to_ne_bytes());
            put(&mut body, rt::IFA_LOCAL, &addr);
            put(&mut body, rt::IFA_FLAGS, &flags.to_ne_bytes());
            change(0, rt::RTM_NEWADDR, 0x500, &body)
        };
        let mut dump = request(rt::RTM_GETADDR, 0x301, 0);
        dump[16] = rt::AF_INET;
        // `ifa_flags` of `struct ifaddrmsg`, and IFA_FLAGS, of the one address.
        let shown = || -> Option<(u8, u32)> {
            let told = answer(&dump);
            let about = |m: &&Vec<u8>| {
                m.get(4..6) == Some(&rt::RTM_NEWADDR.to_ne_bytes()[..])
                    && m.get(20..24) == Some(&ifindex.to_ne_bytes()[..])
            };
            let message = told.iter().find(about)?;
            let mut rest = message.get(24..)?;
            loop {
                let head = rest.first_chunk::<4>()?;
                let len = usize::from(u16::from_ne_bytes([head[0], head[1]])).max(4);
                if u16::from_ne_bytes([head[2], head[3]]) == rt::IFA_FLAGS {
                    let flags = rest.get(4..8)?.try_into().ok()?;
                    return Some((message[18], u32::from_ne_bytes(flags)));
                }
                rest = rest.get(len.next_multiple_of(4)..)?;
            }
        };
        let kept = IFA_F_MCAUTOJOIN | IFA_F_NOPREFIXROUTE;
        if add(kept | IFA_F_NODAD | IFA_F_STABLE_PRIVACY) != 0 {
            return Err("an address with flags is refused");
        }
        let expected = Some((0x80, kept | rt::IFA_F_PERMANENT));
        if shown() != expected {
            return Err("an address is not shown with the flags that it was given");
        }
        if add(0) != 0 || shown() != expected {
            return Err("a request for the same address changes its flags");
        }
        Ok(())
    })
}
kernel_test_in!("net/igmp", an_address_keeps_its_flags);
