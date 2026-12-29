// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! What a bridge keeps of groups, against net/bridge/br_multicast.c, br_multicast_eht.c and
//! br_mdb.c of v7.4. No device takes part: the ports are numbers, and the tests tell the
//! time, from that of the clock on because settings are made at the time of the clock.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::state::Query;
use super::*;
use crate::bridge::port::{
    BR_LEARNING, BR_MULTICAST_FAST_LEAVE, BR_MULTICAST_TO_UNICAST, IFLA_BRPORT_MCAST_MAX_GROUPS,
    IFLA_BRPORT_MULTICAST_ROUTER,
};
use crate::bridge::{
    RxRefs, BR_STATE_BLOCKING, BR_STATE_FORWARDING, EINVAL, IFLA_BR_MCAST_HASH_MAX,
    IFLA_BR_MCAST_IGMP_VERSION, IFLA_BR_MCAST_MLD_VERSION, IFLA_BR_MCAST_QUERIER,
    IFLA_BR_MCAST_ROUTER, IFLA_BR_MCAST_SNOOPING, IFLA_BR_MCAST_STATS_ENABLED,
};

type Run = Result<(), &'static str>;

const GROUP: [u8; 4] = [239, 1, 0, 9];
const GROUP6: [u8; 16] = [0xff, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
const NODES6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const HOST: [u8; 4] = [10, 0, 0, 7];
/// Those of IGMP version 3.
const REPORTS: [u8; 4] = [224, 0, 0, 22];
const S1: [u8; 4] = [10, 0, 0, 21];
const S2: [u8; 4] = [10, 0, 0, 22];
const TO_IN: u8 = 3;
const TO_EX: u8 = 4;
const ALLOW: u8 = 5;

/// A port that no device is.
const fn uid(n: u32) -> DevUid {
    DevUid::from_raw(i32::MAX as u32 - 100 - n)
}

fn port(n: u32, state: u8, flags: u32) -> Port {
    Port {
        uid: uid(n),
        name: narf_lib::tcb_arena::TcbString::copy_from_str("mcastt"),
        port_no: n as u16,
        state,
        flags: BR_LEARNING | flags,
        pvid: 1,
        path_cost: 100,
        admin_cost: false,
        priority: 32,
        designated_root: [0; 8],
        designated_cost: 0,
        designated_bridge: [0; 8],
        designated_port: 0,
        designated_age: 0,
        topology_change_ack: false,
        config_pending: false,
        message_age_timer: None,
        forward_delay_timer: None,
        hold_timer: None,
        rx: RxRefs::default(),
    }
}

/// Ports 1 to 4, of which 3 has a single host behind it.
fn four() -> Vec<Port> {
    let flags = |n| if n == 3 { BR_MULTICAST_FAST_LEAVE } else { 0 };
    let ports = [1, 2, 3, 4].map(|n| port(n, BR_STATE_FORWARDING, flags(n)));
    ports.into_iter().collect()
}

fn verdict(run: Run) -> TestResult {
    match run {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `body` from `source` to `to` over IPv4, with the protocol `protocol`.
fn over4(source: [u8; 4], to: [u8; 4], protocol: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::from([0x01, 0, 0x5e, to[1] & 0x7f, to[2], to[3]]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, source[3], 0x08, 0x00]);
    let mut header = [0u8; 20];
    (header[0], header[8], header[9]) = (0x45, 1, protocol);
    header[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
    header[12..16].copy_from_slice(&source);
    header[16..].copy_from_slice(&to);
    let sum = ip_checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(body);
    frame
}

/// The IGMP message `body`, whose checksum is put in.
fn igmp(source: [u8; 4], to: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    let sum = ip_checksum(&body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    over4(source, to, 2, &body)
}

/// The message `body` of Multicast Listener Discovery from fe80::7 to `to`, behind the
/// Router Alert option.
fn mld(to: [u8; 16], body: &[u8]) -> Vec<u8> {
    let mut source = [0u8; 16];
    (source[0], source[1], source[15]) = (0xfe, 0x80, 7);
    let mut frame = Vec::from([0x33, 0x33, to[12], to[13], to[14], to[15]]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 7, 0x86, 0xdd, 0x60, 0, 0, 0]);
    frame.extend_from_slice(&(8 + body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 1]);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&to);
    frame.extend_from_slice(&[58, 0, 5, 2, 0, 0, 1, 0]);
    let mut body = body.to_vec();
    let sum = pseudo_checksum(source, to, 58, &body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// A report of IGMP version 3 with one record about [`GROUP`].
fn record(host: [u8; 4], kind: u8, sources: &[[u8; 4]]) -> Vec<u8> {
    let count = sources.len() as u8;
    let mut body = Vec::from([0x22, 0, 0, 0, 0, 0, 0, 1, kind, 0, 0, count]);
    body.extend_from_slice(&GROUP);
    body.extend_from_slice(sources.as_flattened());
    igmp(host, REPORTS, &body)
}

fn data(source: [u8; 4]) -> Vec<u8> {
    over4(source, GROUP, 17, &[0; 8])
}

/// An IGMP version 2 report for `239.1.hi.lo`.
fn report(i: u16) -> Vec<u8> {
    let [hi, lo] = i.to_be_bytes();
    igmp(HOST, [239, 1, hi, lo], &[0x16, 0, 0, 0, 239, 1, hi, lo])
}

fn group(source: Option<[u8; 4]>) -> Group {
    Group {
        vid: 0,
        addr: Address::V4(GROUP),
        source: source.map(Address::V4),
    }
}

/// A bridge that is up, with the time from which the times of a test are counted.
struct Bed {
    mdb: Mdb,
    base: u64,
}

impl Bed {
    fn new(ports: &[Port]) -> Self {
        let bed = Self {
            mdb: Mdb::new(0),
            base: stp::now_ms(),
        };
        bed.mdb.open_for_test(ports, bed.base);
        bed
    }

    fn set(&self, kind: u16, value: u64) -> Run {
        let done = self.mdb.configure_setting(kind, value);
        done.map_err(|_| "a setting of multicast is refused")
    }

    /// Port `n`, or the bridge device for 0, gets `frame`.
    fn hear(&self, n: u32, frame: &[u8], at_ms: u64) -> Result<Snooped, Refused> {
        let from = Arrival {
            port: if n == 0 { DevUid::NONE } else { uid(n) },
            vid: 0,
            allmulti: false,
        };
        self.mdb.snoop(&from, frame, self.base + at_ms)
    }

    /// Which of the ports 1 to 4 get `frame` from port 2, and whether the host does; `None`
    /// where every port does.
    fn way(&self, n: u32, frame: &[u8], at_ms: u64) -> Option<([bool; 4], bool)> {
        let targets = self.hear(n, frame, at_ms).ok()?.targets?;
        let gets = |n| targets.ports.contains(&uid(n));
        Some(([1, 2, 3, 4].map(gets), targets.local))
    }

    /// The queries that go out until then.
    fn asked(&self, at_ms: u64) -> TcbVec<Query> {
        self.mdb.at(self.base + at_ms, |state| state.take_queries())
    }

    fn members(&self, group: &Group) -> Vec<Shown> {
        self.mdb.get(group).unwrap_or_default()
    }

    /// The flags that port `n` has in the entry of `group`.
    fn flags(&self, group: &Group, n: u32) -> Option<u8> {
        let members = self.members(group);
        members.iter().find(|m| m.port == uid(n)).map(|m| m.flags)
    }
}

const NO: bool = false;
const YES: bool = true;

/// `br_multicast_rcv`, `br_multicast_flood`: what the bridge overhears says where a frame for
/// a group goes, once a querier is there: to the ports with members, by reports of each
/// version, and to those with a router.
fn a_group_goes_to_its_members_and_routers() -> TestResult {
    let run = || -> Run {
        let bed = Bed::new(&four());
        let mut data6 = mld(GROUP6, &[0; 24]);
        data6[14 + 6] = 17;
        let join6 = [&[143, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0][..], &GROUP6].concat();
        let _ = bed.hear(1, &record(HOST, TO_EX, &[]), 1_000);
        let _ = bed.hear(1, &mld(GROUP6, &join6), 1_000);
        if bed.way(2, &data(S1), 1_000).is_some() || bed.way(2, &data6, 1_000).is_some() {
            return Err("without a querier a group does not go everywhere");
        }
        // Queries of a router behind port 4, each to be answered within a second.
        let general = [0x11, 10, 0, 0, 0, 0, 0, 0];
        let general6 = [&[130, 0, 0, 0, 3, 0xe8, 0, 0][..], &[0; 16]].concat();
        let _ = bed.hear(4, &igmp([10, 0, 0, 1], [224, 0, 0, 1], &general), 2_000);
        let _ = bed.hear(4, &mld(NODES6, &general6), 2_000);
        if bed.way(2, &data(S1), 2_500).is_some() {
            return Err("a querier counts before anybody has answered it");
        }
        let expected = Some(([YES, NO, NO, YES], NO));
        if bed.way(2, &data(S1), 3_500) != expected || bed.way(2, &data6, 3_500) != expected {
            return Err("a group does not go to its member and the router alone");
        }
        // The host itself, and one behind a port with a single host.
        let join = [&[0x16, 0, 0, 0][..], &GROUP].concat();
        let leave = [&[0x17, 0, 0, 0][..], &GROUP].concat();
        let to_router = Some(([NO, NO, NO, YES], NO));
        if bed.way(0, &igmp([10, 0, 0, 9], GROUP, &join), 4_000) != to_router {
            return Err("a report goes to others than routers");
        }
        let _ = bed.hear(3, &igmp([10, 0, 0, 3], GROUP, &join), 4_000);
        if bed.way(2, &data(S1), 4_500) != Some(([YES, NO, YES, YES], YES)) {
            return Err("another member does not get the group, or not the host");
        }
        let _ = bed.hear(3, &igmp([10, 0, 0, 3], [224, 0, 0, 2], &leave), 5_000);
        let _ = bed.hear(1, &igmp(HOST, [224, 0, 0, 2], &leave), 5_000);
        if bed.way(2, &data(S1), 5_000) != Some(([YES, NO, NO, YES], YES)) {
            return Err("fast_leave does not end a membership at once, or another does");
        }
        // The querier asks whether somebody is left: nobody but the host answers.
        let asks = [&[0x11, 10, 0, 0][..], &GROUP].concat();
        let _ = bed.hear(4, &igmp([10, 0, 0, 1], GROUP, &asks), 5_100);
        let _ = bed.hear(0, &igmp([10, 0, 0, 9], GROUP, &join), 5_200);
        if bed.way(2, &data(S1), 7_300) != Some(([NO, NO, NO, YES], YES)) {
            return Err("a port that does not answer is a member still");
        }
        let mut broken = igmp(HOST, GROUP, &join);
        broken[36] ^= 1;
        if bed.hear(2, &broken, 7_400) != Err(Refused::Broken) {
            return Err("a message with a wrong checksum goes on");
        }
        if bed.way(2, &data(S1), 2_000 + 256_000).is_some() {
            return Err("the querier counts for ever");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", a_group_goes_to_its_members_and_routers);

/// `br_multicast_new_group`: a bridge keeps `mcast_hash_max` groups and turns snooping off
/// when one more is reported. A group no port reports any more leaves, and `mcast_max_groups`
/// limits a port.
fn smoke_bridge_multicast_groups_are_bounded() -> TestResult {
    const MOST: u16 = 600;
    let run = || -> Run {
        let bed = Bed::new(&four());
        bed.set(IFLA_BR_MCAST_HASH_MAX, MOST.into())?;
        let most = bed
            .mdb
            .configure_port(uid(4), IFLA_BRPORT_MCAST_MAX_GROUPS, 1);
        let (one, two) = (bed.hear(4, &report(0), 0), bed.hear(4, &report(1), 0));
        if most.is_err() || one.is_err() || two != Err(Refused::NoMemory) {
            return Err("a port is in more groups than it may be");
        }
        for i in 0..MOST {
            let _ = bed.hear(1, &report(i), 0);
        }
        let is_on = || bed.mdb.settings().snooping;
        if bed.mdb.len() != usize::from(MOST) || !is_on() {
            return Err("the groups up to the limit were not kept");
        }
        if bed.hear(2, &report(0), 0).is_err() {
            return Err("a port could not join a known group of a full table");
        }
        let refused = bed.hear(1, &report(MOST), 0);
        if refused != Err(Refused::Full) || bed.mdb.len() != usize::from(MOST) || is_on() {
            return Err("a full table must turn snooping off and take no more");
        }
        // A part of them each time.
        for _ in 0..8 {
            bed.mdb.at(bed.base + 270_000, |_| ());
        }
        if bed.mdb.len() != 0 {
            return Err("memberships outlived the membership interval");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", smoke_bridge_multicast_groups_are_bounded);

/// `br_multicast_new_group`: `mcast_hash_max` is the limit of each bridge alone. The groups
/// are charged to who made the bridge, by the page, and given back when they end.
fn groups_are_charged_to_who_made_the_bridge() -> TestResult {
    const MOST: u16 = 300;
    let run = || -> Run {
        let beds = [Bed::new(&four()), Bed::new(&four())];
        for bed in &beds {
            bed.set(IFLA_BR_MCAST_HASH_MAX, MOST.into())?;
            if bed.mdb.charged() != 0 {
                return Err("a bridge without groups is charged for some");
            }
            for i in 0..MOST {
                let _ = bed.hear(1, &report(i), 0);
            }
            if bed.mdb.len() != usize::from(MOST) {
                return Err("a bridge does not keep as many groups as it may");
            }
        }
        let [one, two] = beds.each_ref().map(|bed| bed.mdb.charged());
        if one == 0 || one != two {
            return Err("the groups of a bridge are not charged");
        }
        for _ in 0..8 {
            beds[0].mdb.at(beds[0].base + 270_000, |_| ());
        }
        if beds.each_ref().map(|bed| bed.mdb.charged()) != [0, two] {
            return Err("groups that ended are charged on, or others are not");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", groups_are_charged_to_who_made_the_bridge);

/// `br_multicast_del_port`, `br_multicast_disable_port`, `br_multicast_toggle`: with a port
/// go its groups, and what it says later counts for nothing; a port that is only disabled
/// keeps those that an administrator gave it.
fn groups_end_with_their_port() -> TestResult {
    let run = || -> Run {
        let bed = Bed::new(&four());
        let permanent = Group {
            addr: Address::V4([239, 1, 0, 10]),
            ..group(None)
        };
        let config = Config {
            group: permanent,
            port: uid(1),
            permanent: true,
            replace: false,
            mode: Mode::Exclude,
            protocol: 4,
            sources: &[],
        };
        let again = |bed: &Bed| bed.mdb.configure(&config).map_err(|(errno, _)| errno);
        if again(&bed).is_err() || again(&bed) != Err(17) {
            return Err("a permanent group cannot be added once, or can be twice");
        }
        let _ = bed.hear(1, &report(9), 100);
        let mut ports = four();
        bed.mdb.sync(true, ports.iter(), &[uid(1)], false);
        if bed.flags(&group(None), 1).is_some() || bed.flags(&permanent, 1) != Some(PERMANENT) {
            return Err("a disabled port is in the wrong groups");
        }
        let _ = bed.hear(1, &report(9), 200);
        ports.remove(0);
        bed.mdb.sync(true, ports.iter(), &[], false);
        let late = bed.hear(1, &report(9), 300);
        if late.is_err() || !bed.members(&group(None)).is_empty() {
            return Err("a port that has left is in a group");
        }
        if !bed.members(&permanent).is_empty() {
            return Err("a permanent group outlives its port");
        }
        let _ = bed.hear(2, &report(9), 400);
        let was = bed.members(&group(None)).len();
        bed.set(IFLA_BR_MCAST_SNOOPING, 0)?;
        if was != 1 || !bed.members(&group(None)).is_empty() {
            return Err("what was overheard is there still when nothing is any more");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", groups_end_with_their_port);

/// The queries of `queries` for every group of one family, by the port that they go out of.
fn general(queries: &TcbVec<Query>, to: Address) -> Vec<u32> {
    let asks = queries.iter().filter(|q| q.to == to && q.group.is_any());
    let name = |port: DevUid| (1..5).find(|n| uid(*n) == port).unwrap_or(0);
    asks.map(|q| name(q.port)).collect()
}

/// `br_multicast_send_query`, `br_ip4_multicast_select_querier`: with `mcast_querier` the
/// bridge asks out of every port that is not blocked, twice at the beginning and then every
/// 125 s, in the layout of its version, and not while another asks.
fn a_bridge_asks_itself() -> TestResult {
    let run = || -> Run {
        let mut ports = four();
        ports[1].state = BR_STATE_BLOCKING;
        let bed = Bed::new(&ports);
        if !bed.asked(1_000).is_empty() {
            return Err("a bridge that is no querier asks");
        }
        bed.set(IFLA_BR_MCAST_QUERIER, 1)?;
        let first = bed.asked(2_000);
        for to in [ALL_HOSTS, ALL_NODES] {
            let mut from = general(&first, to);
            from.sort_unstable();
            if from != [0, 1, 3, 4] {
                return Err("not every port, and the host, is asked at first");
            }
        }
        let v6 = Address::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let is_sound = |queries: &TcbVec<Query>, len4: usize, len6: usize| {
            queries.iter().all(|query| {
                let (source, len) = match query.to {
                    Address::V6(_) => (v6, len6),
                    _ => (Address::V4([0; 4]), len4),
                };
                let made = query::frame(query, [2, 0, 0, 0, 0, 1], &source);
                let Some((frame, _)) = made.filter(|(frame, _)| frame.len() == len) else {
                    return false;
                };
                let parsed = if matches!(source, Address::V6(_)) {
                    parse6(&frame[14..])
                } else {
                    parse4(&frame[14..])
                };
                let message = parsed.map(|parsed| parsed.message);
                matches!(
                    message,
                    Ok(Message::Query { group: Some(group), delay_ms: 10_000, suppress: false })
                        if group.is_any()
                )
            })
        };
        if !is_sound(&first, 14 + 24 + 8, 14 + 48 + 24) {
            return Err("a query of the first versions is not as it has to be");
        }
        let count = |at_ms: u64| general(&bed.asked(at_ms), ALL_HOSTS).len();
        if count(30_000) != 0 || count(34_000) != 4 || count(150_000) != 0 {
            return Err("the second query is not a quarter of the interval later");
        }
        let old = bed.mdb.configure_setting(IFLA_BR_MCAST_IGMP_VERSION, 1);
        bed.set(IFLA_BR_MCAST_IGMP_VERSION, 3)?;
        bed.set(IFLA_BR_MCAST_MLD_VERSION, 2)?;
        let later = bed.asked(162_000);
        if old != Err(EINVAL) || later.len() != 8 || !is_sound(&later, 14 + 24 + 12, 14 + 48 + 28) {
            return Err("a query for sources is not as it has to be");
        }
        // Another one begins to ask, with an address that the bridge does not have.
        let general4 = [0x11, 10, 0, 0, 0, 0, 0, 0];
        let query = igmp([10, 0, 0, 1], [224, 0, 0, 1], &general4);
        let _ = bed.hear(1, &query, 163_000);
        let [querier, _] = bed.mdb.queriers();
        let is_other = |(addr, port, left): (Address, DevUid, Option<u64>)| {
            addr == Address::V4([10, 0, 0, 1]) && port == uid(1) && left.is_some()
        };
        if !querier.is_some_and(is_other) || count(400_000) != 0 {
            return Err("the bridge asks beside another querier");
        }
        // Its time is over, and the bridge begins.
        if count(419_000) + count(420_000) != 4 {
            return Err("the bridge does not ask when the other does not any more");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", a_bridge_asks_itself);

/// `br_ip4_multicast_igmp3_report`, `br_multicast_fwd_src_handle`: where version 3 is spoken a
/// port gets what comes from the sources that it wants, and is asked before it does not.
fn sources_count_with_version_3() -> TestResult {
    let run = || -> Run {
        let bed = Bed::new(&four());
        bed.set(IFLA_BR_MCAST_IGMP_VERSION, 3)?;
        bed.set(IFLA_BR_MCAST_QUERIER, 1)?;
        let _ = bed.asked(11_000);
        let _ = bed.hear(1, &record(HOST, ALLOW, &[S1]), 11_000);
        let _ = bed.hear(2, &record(HOST, TO_EX, &[]), 11_000);
        if bed.flags(&group(Some(S1)), 1) != Some(0)
            || bed.flags(&group(Some(S1)), 2) != Some(STAR_EXCL)
        {
            return Err("a source has not the port that wants it, and the one that wants all");
        }
        if bed.way(4, &data(S1), 12_000) != Some(([YES, YES, NO, NO], NO))
            || bed.way(4, &data(S2), 12_000) != Some(([NO, YES, NO, NO], NO))
        {
            return Err("a source does not go to those that want it alone");
        }
        let _ = bed.asked(12_000);
        let _ = bed.hear(2, &record(HOST, TO_EX, &[S1]), 12_000);
        // The first time with the timer that has it asked for again.
        let asked = bed.asked(13_100);
        let is_it = |query: &Query| {
            query.port == uid(2)
                && query.to == Address::V4(GROUP)
                && query.sources[..] == [Address::V4(S1)]
        };
        if !asked.iter().any(is_it) {
            return Err("nobody is asked who still wants a source");
        }
        if bed.way(4, &data(S1), 13_200) != Some(([YES, YES, NO, NO], NO)) {
            return Err("a source ends before the answers could be there");
        }
        if bed.way(4, &data(S1), 14_500) != Some(([YES, NO, NO, NO], NO))
            || bed.flags(&group(Some(S1)), 2) != Some(BLOCKED)
        {
            return Err("a port gets a source that nobody behind it wants");
        }
        let star = bed.members(&group(None));
        let list = |n: u32| star.iter().find(|m| m.port == uid(n));
        let is_listed = |shown: &Shown| shown.sources.len() == 1;
        let modes = [1, 2].map(|n| list(n).filter(|m| is_listed(m)).and_then(|m| m.mode));
        if modes != [Some(Mode::Include), Some(Mode::Exclude)] {
            return Err("the group does not say which sources its ports want");
        }
        // The time of the source is over, and with it the one that wants nothing else.
        if bed.way(4, &data(S1), 11_000 + 261_000) == Some(([YES, NO, NO, NO], NO))
            || bed.flags(&group(None), 1).is_some()
        {
            return Err("a source is wanted for ever");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", sources_count_with_version_3);

/// `br_multicast_eht_handle`: where a port is to leave at once, a group ends with the last
/// host that wants it, and not with the first that does not.
fn a_group_ends_with_its_last_host() -> TestResult {
    let run = || -> Run {
        let bed = Bed::new(&four());
        bed.set(IFLA_BR_MCAST_IGMP_VERSION, 3)?;
        let _ = bed.hear(3, &record([10, 0, 0, 31], TO_EX, &[]), 0);
        let _ = bed.hear(3, &record([10, 0, 0, 32], TO_EX, &[]), 0);
        let hosts = || bed.mdb.port_settings(uid(3)).map(|p| (p.groups, p.hosts));
        if hosts() != Some((1, 2)) {
            return Err("the hosts behind a port are not counted");
        }
        let _ = bed.hear(3, &record([10, 0, 0, 31], TO_IN, &[]), 100);
        if bed.flags(&group(None), 3).is_none() || hosts() != Some((1, 1)) {
            return Err("a group ends though a host wants it");
        }
        let _ = bed.hear(3, &record([10, 0, 0, 32], TO_IN, &[]), 200);
        if bed.flags(&group(None), 3).is_some() || hosts() != Some((0, 0)) {
            return Err("a group does not end with its last host");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", a_group_ends_with_its_last_host);

/// `br_multicast_set_port_router`, `br_multicast_set_router`, `maybe_deliver_addr`: who has a
/// router behind it is set too, and with `mcast_to_unicast` each host gets its own frame.
fn routers_are_set_and_hosts_get_their_own() -> TestResult {
    let run = || -> Run {
        let mut ports = four();
        ports[0].flags |= BR_MULTICAST_TO_UNICAST;
        let bed = Bed::new(&ports);
        let set = |n: u32, kind: u32| {
            let attr = IFLA_BRPORT_MULTICAST_ROUTER;
            bed.mdb.configure_port(uid(n), attr, kind)
        };
        if set(4, 2).is_err() || set(3, 0).is_err() || set(2, 4) != Err(EINVAL) {
            return Err("mcast_router of a port takes the wrong values");
        }
        // The querier is behind port 3, which is to be none with a router.
        let query = [0x11, 1, 0, 0, 0, 0, 0, 0];
        let _ = bed.hear(3, &igmp([10, 0, 0, 1], [224, 0, 0, 1], &query), 0);
        let routers: Vec<_> = bed.mdb.routers().iter().map(|r| (r.port, r.kind)).collect();
        if routers != [(uid(4), 2)] {
            return Err("not the port that was set alone has a router");
        }
        let join = [&[0x16, 0, 0, 0][..], &GROUP].concat();
        let _ = bed.hear(1, &igmp([10, 0, 0, 51], GROUP, &join), 0);
        let _ = bed.hear(1, &igmp([10, 0, 0, 52], GROUP, &join), 0);
        bed.set(IFLA_BR_MCAST_ROUTER, 2)?;
        let heard = bed.hear(2, &data(S1), 1_000);
        let targets = heard.ok().and_then(|snooped| snooped.targets);
        let targets = targets.ok_or("a group goes everywhere")?;
        let host = |n: u8| (uid(1), [2, 0, 0, 0, 0, n]);
        if targets.ports != [uid(4)] || targets.hosts != [host(51), host(52)] || !targets.local {
            return Err("a group does not go to each host, the router and the bridge");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", routers_are_set_and_hosts_get_their_own);

/// `br_multicast_count`: with `mcast_stats_enabled` messages are counted by their kind, for
/// the port that they came through (`struct br_mcast_stats`).
fn messages_are_counted() -> TestResult {
    let run = || -> Run {
        let bed = Bed::new(&four());
        let _ = bed.hear(1, &report(9), 0);
        bed.set(IFLA_BR_MCAST_STATS_ENABLED, 1)?;
        let _ = bed.hear(1, &report(9), 0);
        let mut broken = report(9);
        broken[36] ^= 1;
        let _ = bed.hear(1, &broken, 0);
        let counts = |n| bed.mdb.stats(uid(n));
        // Two numbers for each of the seven kinds of IGMP, `igmp_v2reports` being the sixth,
        // and `igmp_parse_errors`.
        let mut expected = [0u64; 30];
        (expected[10], expected[14]) = (1, 1);
        let expected: Vec<u8> = expected.iter().flat_map(|n| n.to_ne_bytes()).collect();
        if counts(1) != expected || counts(2).iter().any(|byte| *byte != 0) {
            return Err("the messages of a port are not counted as they are");
        }
        Ok(())
    };
    verdict(run())
}
kernel_test_in!("net/bridge", messages_are_counted);
