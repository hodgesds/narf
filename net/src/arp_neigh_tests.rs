// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv4.neigh.*` does (net/core/neighbour.c, net/ipv4/arp.c of v7.4): each test
//! has a network namespace of its own ([`with_net4`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::neigh4::{Gc, Var, ARP};
use narf_scheduler::narf_time::monotonic_ns;

use crate::arp_cache::{self, ArpState};
use crate::ipv6_conf_tests::{attr, told};
use crate::pkt::{write_arp, ArpPacket, ARP_OP_REPLY, ARP_OP_REQUEST, ETH_HDR_LEN};
use crate::{iface, tcp_stack};

pub(crate) type Outcome = Result<(), &'static str>;

pub(crate) const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x78, 0x01];
pub(crate) const PEER: [u8; 6] = [0x02, 0, 0, 0, 0x78, 0x09];
const MS: u64 = 1_000_000;

static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// Frames that were sent since the last look.
pub(crate) fn sent4() -> Vec<Vec<u8>> {
    core::mem::take(&mut *SENT.lock())
}

/// Run `body` in the namespace `net`, whose device number `n` of `names` has the address
/// `10.78.n.1/24`.
pub(crate) fn with_net4(net: u64, names: &[&str], body: impl FnOnce() -> Outcome) -> TestResult {
    crate::create_network_namespace(net);
    for (at, name) in names.iter().enumerate() {
        iface::register(name, MAC, keep);
        iface::set_net_ns(name, net);
        iface::set_link_state(name, true);
        iface::add_addr(name, [10, 78, at as u8, 1], 24);
    }
    let _ = sent4();
    let outcome = body();
    for name in names {
        iface::unregister(name);
    }
    crate::release_network_namespace(net);
    let _ = sent4();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `dev` gets an ARP message in a frame for everybody.
pub(crate) fn hears(net: u64, dev: &str, op: u16, sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) {
    let mut body = [0u8; 28];
    let tha = [0; 6];
    let message = ArpPacket {
        op,
        sha,
        spa,
        tha,
        tpa,
    };
    let _ = write_arp(&mut body, &message);
    tcp_stack::handle_arp_on_in(&body, net, Some(dev));
}

/// Where the ARP requests for `target` went that were sent since the last look.
fn requests(target: [u8; 4]) -> Vec<[u8; 6]> {
    let mut to = Vec::new();
    for frame in sent4() {
        let asks =
            frame.get(ETH_HDR_LEN + 6..ETH_HDR_LEN + 8) == Some(&ARP_OP_REQUEST.to_be_bytes()[..]);
        if asks && frame.get(ETH_HDR_LEN + 24..ETH_HDR_LEN + 28) == Some(&target[..]) {
            to.push([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        }
    }
    to
}

/// `neigh_max_probes`, `arp_solicit`: a neighbour is asked as often as `*_solicit` say,
/// `retrans_time_ms` apart, and programs are where `app_solicit` says.
fn arp_asks_as_the_keys_say() -> TestResult {
    const NET: u64 = 0x7636_00c1;
    const DEV: &str = "v4neigh-ask";
    /// `RTNLGRP_NEIGH`, `RTM_GETNEIGH`.
    const GROUP: u32 = 1 << 2;
    const GETNEIGH: [u8; 2] = 30u16.to_ne_bytes();
    with_net4(NET, &[DEV], || {
        let set = |var, v| ARP.set(NET, DEV, var, v);
        let send = |ip| {
            tcp_stack::neigh_output_on(NET, DEV, ip, 60, alloc::boxed::Box::new(|_| {}));
        };
        // Until the neighbour has failed.
        let ask_on = |ip| {
            for _ in 0..8 {
                arp_cache::__force_retrans_due(DEV, ip);
                tcp_stack::neigh_tick();
            }
        };
        let silent = [10, 78, 0, 9];
        set(Var::McastSolicit, 2);
        set(Var::RetransTime, 60_000);
        send(silent);
        let due = arp_cache::retrans_deadline(DEV, silent);
        if due.is_none_or(|at| at < monotonic_ns() + 50_000 * MS) {
            return Err("retrans_time_ms is not waited for");
        }
        ask_on(silent);
        if requests(silent) != [[0xff; 6]; 2] {
            return Err("the link is not asked mcast_solicit times");
        }
        set(Var::McastSolicit, 0);
        send(silent);
        if !requests(silent).is_empty()
            || arp_cache::entry_state(DEV, silent) != Some(ArpState::Failed)
            || arp_cache::__pending_count(DEV, silent) != 0
        {
            return Err("somebody is asked although nobody is to be");
        }
        set(Var::AppSolicit, 1);
        let asked = told(NET, GROUP, || send(silent));
        let question = asked.first();
        if asked.len() != 1
            || question.and_then(|m| m.get(4..6)) != Some(&GETNEIGH[..])
            || question.and_then(|m| m.get(16)) != Some(&2)
            || question.and_then(|m| attr(m, 12, 1)) != Some(&silent[..])
            || !requests(silent).is_empty()
        {
            return Err("programs are not asked for the neighbour");
        }
        // An address that is not confirmed in time is asked at first, then the link.
        let idle = [10, 78, 0, 8];
        set(Var::AppSolicit, 0);
        set(Var::UcastSolicit, 1);
        set(Var::McastResolicit, 1);
        arp_cache::__insert_with_expiry(DEV, idle, PEER, 1);
        send(idle);
        let _ = sent4();
        ask_on(idle);
        if requests(idle) != [PEER, [0xff; 6]] {
            return Err("a known address is not asked ucast_solicit times, and then the link");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", arp_asks_as_the_keys_say);

/// `arp_process`, `__neigh_event_send`, `neigh_periodic_work`: `locktime`,
/// `base_reachable_time_ms`, `unres_qlen_bytes`, `gc_stale_time` and `gc_thresh1` to 3 of
/// the namespace.
fn arp_neighbours_keep_to_their_keys() -> TestResult {
    const NET: u64 = 0x7636_00c2;
    const DEV: &str = "v4neigh-keys";
    with_net4(NET, &[DEV], || {
        let set = |var, v| ARP.set(NET, DEV, var, v);
        let near = [10, 78, 0, 9];
        let mut other = PEER;
        other[5] = 0x0a;
        let mac = || arp_cache::get_entry(DEV, near).map(|entry| entry.mac);
        arp_cache::insert(DEV, near, PEER);
        set(Var::Locktime, 60_000);
        hears(NET, DEV, ARP_OP_REPLY, other, near, [10, 78, 0, 1]);
        if mac() != Some(PEER) {
            return Err("another answer is taken within locktime");
        }
        set(Var::Locktime, 0);
        while arp_cache::get_entry(DEV, near).is_some_and(|e| e.last_used_ns >= monotonic_ns()) {}
        hears(NET, DEV, ARP_OP_REPLY, other, near, [10, 78, 0, 1]);
        if mac() != Some(other) {
            return Err("no other answer is taken after locktime");
        }
        set(Var::BaseReachableTime, 1000);
        let before = monotonic_ns();
        arp_cache::insert(DEV, near, PEER);
        let ends = arp_cache::get_entry(DEV, near).map_or(0, |entry| entry.expires_at);
        if ends < before + 500 * MS || ends > monotonic_ns() + 1500 * MS {
            return Err("a neighbour is not reachable for base_reachable_time_ms");
        }
        let silent = [10, 78, 0, 7];
        set(
            Var::UnresQlenBytes,
            2 * (60 + crate::raw_sock::SKB_TRUESIZE_OVERHEAD as i32),
        );
        for _ in 0..3 {
            tcp_stack::neigh_output_on(NET, DEV, silent, 60, alloc::boxed::Box::new(|_| {}));
        }
        if arp_cache::__pending_count(DEV, silent) != 2 {
            return Err("more waits than unres_qlen_bytes allows");
        }
        arp_cache::remove(DEV, silent);
        // `near` alone is left.
        set(Var::GcStaleTime, 5000);
        ARP.set_gc(NET, Gc::Thresh1, 2);
        let later = monotonic_ns() + 6000 * MS;
        arp_cache::neigh_periodic_gc(later);
        if mac().is_none() {
            return Err("a neighbour went although there are fewer than gc_thresh1");
        }
        ARP.set_gc(NET, Gc::Thresh1, 1);
        arp_cache::neigh_periodic_gc(later - 2000 * MS);
        if mac().is_none() {
            return Err("a neighbour went before gc_stale_time");
        }
        arp_cache::neigh_periodic_gc(later);
        if mac().is_some() {
            return Err("an idle neighbour outlives gc_stale_time");
        }
        ARP.set_gc(NET, Gc::Thresh2, 3);
        ARP.set_gc(NET, Gc::Thresh3, 4);
        for last in 10..20 {
            arp_cache::insert(DEV, [10, 78, 0, last], PEER);
        }
        let known = |last| arp_cache::get_entry(DEV, [10, 78, 0, last]).is_some();
        if arp_cache::entry_count(DEV) != 4 || !known(10) || known(19) {
            return Err("there are not gc_thresh3 neighbours, the first ones");
        }
        // One that did not answer makes room.
        ARP.set_gc(NET, Gc::Thresh3, 5);
        arp_cache::mark_incomplete(DEV, silent);
        for _ in 0..20 {
            arp_cache::__force_retrans_due(DEV, silent);
            let _ = arp_cache::poll_resolution(DEV, silent);
        }
        arp_cache::insert(DEV, [10, 78, 0, 19], PEER);
        if !known(19) || arp_cache::get_entry(DEV, silent).is_some() {
            return Err("a neighbour that did not answer keeps its place");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", arp_neighbours_keep_to_their_keys);

/// `pneigh_enqueue`: a request that is answered for another waits below `proxy_delay`, and
/// no more than `proxy_qlen` and one do.
fn arp_answers_for_others_wait_as_the_keys_say() -> TestResult {
    use narf_lib::sysctl::ipv4_conf::{self, Key};
    const NET: u64 = 0x7636_00c3;
    const A: &str = "v4neigh-pa";
    const B: &str = "v4neigh-pb";
    with_net4(NET, &[A, B], || {
        ipv4_conf::set_device(A, Key::ProxyArp, 1);
        ipv4_conf::set_device(A, Key::Forwarding, 1);
        let ask = || hears(NET, A, ARP_OP_REQUEST, PEER, [10, 78, 0, 9], [10, 78, 1, 9]);
        let answers = || {
            let is_answer = |f: &Vec<u8>| f.get(20..22) == Some(&ARP_OP_REPLY.to_be_bytes()[..]);
            sent4().iter().filter(|f| is_answer(f)).count()
        };
        ARP.set(NET, A, Var::ProxyDelay, 0);
        ask();
        if answers() != 1 {
            return Err("proxy_delay 0: no answer at once");
        }
        ARP.set(NET, A, Var::ProxyDelay, 60_000);
        ARP.set(NET, A, Var::ProxyQlen, 1);
        for _ in 0..4 {
            ask();
        }
        if answers() != 0 {
            return Err("an answer does not wait");
        }
        let _ = crate::arp_proxy::timer_pass(monotonic_ns() + 60_000 * MS);
        if answers() != 2 {
            return Err("more requests wait than proxy_qlen says");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", arp_answers_for_others_wait_as_the_keys_say);

/// `pneigh_create`, `arp_process`: a router answers for the address that was entered for
/// one device or for all, if it sends packets for it out of another one.
fn arp_answers_for_proxy_neighbours() -> TestResult {
    use crate::netlink_route as rt;
    use narf_lib::sysctl::ipv4_conf::{self, Key};
    const NET: u64 = 0x7636_00c5;
    const A: &str = "v4proxy-a";
    const B: &str = "v4proxy-b";
    const NTF_PROXY: u8 = 0x08;
    let ask = |kind: u16, flags: u16, ifindex: u32, ip: &[u8]| {
        let mut request = Vec::new();
        // `struct nlmsghdr`, `struct ndmsg` and NDA_DST.
        request.extend_from_slice(&((32 + ip.len()) as u32).to_ne_bytes());
        request.extend_from_slice(&kind.to_ne_bytes());
        request.extend_from_slice(&(rt::NLM_F_REQUEST | flags).to_ne_bytes());
        request.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        request.extend_from_slice(&[rt::AF_INET, 0, 0, 0]);
        request.extend_from_slice(&ifindex.to_ne_bytes());
        request.extend_from_slice(&[0, 0, NTF_PROXY, 0]);
        request.extend_from_slice(&(4 + ip.len() as u16).to_ne_bytes());
        request.extend_from_slice(&1u16.to_ne_bytes());
        request.extend_from_slice(ip);
        let options = rt::ReplyOptions {
            net_admin: true,
            ..Default::default()
        };
        rt::build_replies_with_options_in(NET, &request, None, options).unwrap_or_default()
    };
    let change = |kind: u16, ifindex: u32, ip: [u8; 4]| {
        let replies = ask(kind, rt::NLM_F_ACK | rt::NLM_F_CREATE, ifindex, &ip);
        let errno = replies.first().and_then(|reply| reply.get(16..20));
        errno.map_or(i32::MIN, |e| -i32::from_ne_bytes([e[0], e[1], e[2], e[3]]))
    };
    with_net4(NET, &[A, B], || {
        let index = |name| iface::ifindex_of_in(NET, name).ok_or("no device");
        let (a, far) = (index(A)?, [10, 78, 1, 9]);
        for name in [A, B] {
            ipv4_conf::set_device(name, Key::Forwarding, 1);
            ARP.set(NET, name, Var::ProxyDelay, 0);
        }
        let answers = |dev: &str, from: [u8; 4], target: [u8; 4]| {
            let _ = sent4();
            hears(NET, dev, ARP_OP_REQUEST, PEER, from, target);
            let is_answer = |f: &Vec<u8>| {
                f.get(20..22) == Some(&ARP_OP_REPLY.to_be_bytes()[..])
                    && f.get(22..28) == Some(&MAC[..])
                    && f.get(28..32) == Some(&target[..])
            };
            sent4().iter().any(is_answer)
        };
        let near = [10, 78, 0, 9];
        if answers(A, near, far) {
            return Err("an address is answered for that nobody entered");
        }
        if change(rt::RTM_NEWNEIGH, a, far) != 0 || !answers(A, near, far) {
            return Err("a proxy neighbour is not answered for");
        }
        if answers(A, near, [10, 78, 1, 10]) {
            return Err("another address is answered for");
        }
        if change(rt::RTM_NEWNEIGH, a, [10, 78, 0, 77]) != 0 || answers(A, near, [10, 78, 0, 77]) {
            return Err("a neighbour on the same link is answered for");
        }
        if change(rt::RTM_NEWNEIGH, 0, near) != 0 || !answers(B, far, near) {
            return Err("an entry without a device is not for every one");
        }
        let shown = ask(rt::RTM_GETNEIGH, rt::NLM_F_DUMP, 0, &[]);
        let entries: Vec<_> = shown.iter().filter(|m| m[4..6] == [28, 0]).collect();
        let first = entries.first().ok_or("no proxy neighbour is shown")?;
        if entries.len() != 3 || first[26] != NTF_PROXY || attr(first, 12, 1) != Some(&far[..]) {
            return Err("the proxy neighbours are not shown");
        }
        let listed = arp_cache::snapshot_in(NET);
        if !listed
            .iter()
            .any(|e| e.ip == near && e.iface == "*" && e.flags == 0x0c)
        {
            return Err("/proc/net/arp has no proxy neighbours");
        }
        if change(rt::RTM_DELNEIGH, a, far) != 0
            || change(rt::RTM_DELNEIGH, a, far) != rt::ENOENT
            || answers(A, near, far)
        {
            return Err("a proxy neighbour does not go");
        }
        let _ = change(rt::RTM_NEWNEIGH, a, far);
        iface::set_link_state(A, false);
        if crate::arp_pneigh::is_entered(NET, A, far) {
            return Err("a proxy neighbour outlasts its device");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", arp_answers_for_proxy_neighbours);

/// `fib_sync_down_addr`: a route goes with the address that it prefers as a source, unless
/// another device has that too, and who listens is told.
fn routes_go_with_their_preferred_source() -> TestResult {
    use crate::ipv4::Ipv4Addr;
    use crate::route::{self, Ipv4Net, Route, Scope, TABLE_MAIN};
    const NET: u64 = 0x7636_00c6;
    const A: &str = "v4src-a";
    const B: &str = "v4src-b";
    /// `RTNLGRP_IPV4_ROUTE`.
    const GROUP: u32 = 1 << 6;
    const OWN: [u8; 4] = [10, 79, 0, 1];
    with_net4(NET, &[A, B], || {
        for name in [A, B] {
            iface::add_addr(name, OWN, 32);
        }
        for (net, src_hint) in [(80, Some(Ipv4Addr(OWN))), (81, None)] {
            route::route_add(Route {
                net_ns_id: NET,
                dst: Ipv4Net {
                    addr: Ipv4Addr([10, net, 0, 0]),
                    prefix_len: 16,
                },
                gateway: Some(Ipv4Addr([10, 78, 1, 254]).into()),
                iface: B.into(),
                src_hint,
                metric: 0,
                scope: Scope::Universe,
                table: TABLE_MAIN,
                protocol: 4,
            });
        }
        let has = |net: u8| {
            let routes = route::route_list_in(NET);
            routes.iter().any(|r| r.dst.addr.0 == [10, net, 0, 0])
        };
        iface::del_addr(B, OWN, 32);
        if !has(80) {
            return Err("a route went although the address is still there");
        }
        let heard = told(NET, GROUP, || iface::del_addr(A, OWN, 32));
        if has(80) || !has(81) {
            return Err("it is not the route with the address that went");
        }
        // RTM_DELROUTE, RTA_DST, RTA_PREFSRC.
        let is_it = |m: &Vec<u8>| {
            m[4..6] == 25u16.to_ne_bytes()
                && attr(m, 12, 1) == Some(&[10, 80, 0, 0][..])
                && attr(m, 12, 7) == Some(&OWN[..])
        };
        if heard.iter().filter(|m| is_it(m)).count() != 1 {
            return Err("nobody is told that the route went");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", routes_go_with_their_preferred_source);

/// `__inet_insert_ifa`: listeners hear of the address that the kernel's DHCP client got, and
/// of the one that it takes the place of.
fn a_leased_address_is_told_of() -> TestResult {
    const NET: u64 = 0x7636_00c7;
    const DEV: &str = "v4lease";
    /// `RTNLGRP_IPV4_IFADDR`.
    const GROUP: u32 = 1 << 4;
    with_net4(NET, &[DEV], || {
        let lease = |addr: [u8; 4]| -> Result<Vec<Vec<u8>>, &'static str> {
            let dev = iface::lookup_in(NET, DEV).ok_or("no device")?;
            Ok(told(NET, GROUP, || {
                crate::dhcp::take_address(&dev, addr, [255, 255, 240, 0]);
            }))
        };
        let (first, next) = ([10, 78, 0, 1], [10, 80, 16, 7]);
        // RTM_NEWADDR and RTM_DELADDR with their prefix and IFA_LOCAL.
        let says = |heard: &[Vec<u8>], kind: u16, prefix_len: u8, addr: [u8; 4]| {
            let is_it = |m: &&Vec<u8>| {
                m[4..6] == kind.to_ne_bytes()
                    && m[17] == prefix_len
                    && attr(m, 8, 2) == Some(&addr[..])
            };
            heard.iter().filter(is_it).count() == 1
        };
        let heard = lease(next)?;
        if !says(&heard, 20, 20, next) || !says(&heard, 21, 24, first) {
            return Err("the leased address is not told of");
        }
        let has = |addr| {
            let addrs = iface::get_addrs(DEV);
            addrs.iter().any(|(held, len)| held.0 == addr && *len == 20)
        };
        if !has(next) || !lease(next)?.is_empty() {
            return Err("a renewed lease is told of as a new address");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", a_leased_address_is_told_of);

/// `rtnl_fill_ifinfo`: a link message has the limits of the device, who wants all of its
/// packets and how often its carrier changed.
fn link_messages_have_the_limits_of_the_device() -> TestResult {
    use crate::netlink_route as rt;
    const NET: u64 = 0x7636_00ca;
    const DEV: &str = "v4links";
    /// `RTNLGRP_LINK`.
    const GROUP: u32 = 1;
    with_net4(NET, &[DEV], || {
        let ifindex = iface::ifindex_of_in(NET, DEV).ok_or("no device")?;
        let message = || {
            let heard = told(NET, GROUP, || rt::rtmsg_ifinfo(NET, DEV, rt::RTM_NEWLINK));
            heard.into_iter().next().ok_or("there is no link message")
        };
        let number = |message: &[u8], kind: u16| {
            let raw = attr(message, 16, kind)?;
            Some(u32::from_ne_bytes(raw.try_into().ok()?))
        };
        // Until now the driver of this device has not said that there is carrier.
        iface::set_link_metadata(DEV, true, None, None);
        let before = message()?;
        for (kind, wanted) in [
            // IFLA_MIN_MTU, _MAX_MTU, _GSO_MAX_SEGS, _GSO_MAX_SIZE, _GRO_MAX_SIZE.
            (50, 68),
            (51, 65_535),
            (40, 65_535),
            (41, 65_536),
            (58, 65_536),
            // IFLA_TSO_MAX_SIZE, _TSO_MAX_SEGS, _GSO_IPV4_MAX_SIZE, _NUM_TX_QUEUES.
            (59, 65_536),
            (60, 65_535),
            (63, 65_536),
            (31, 1),
            // IFLA_PROMISCUITY, IFLA_ALLMULTI.
            (30, 0),
            (61, 0),
        ] {
            if number(&before, kind) != Some(wanted) {
                return Err("a limit of the device is not in the message");
            }
        }
        // IFLA_PROTO_DOWN, IFLA_HEADROOM, IFLA_MAP.
        for (kind, len) in [(39, 1), (68, 2), (14, 32)] {
            if attr(&before, 16, kind).map(<[u8]>::len) != Some(len) {
                return Err("the message lacks what every one has");
            }
        }
        let _ = iface::dev_set_promiscuity(NET, ifindex, 1);
        let _ = iface::dev_set_allmulti(NET, ifindex, 2);
        iface::set_link_metadata(DEV, false, None, None);
        iface::set_link_metadata(DEV, true, None, None);
        let after = message()?;
        let _ = iface::dev_set_promiscuity(NET, ifindex, -1);
        let _ = iface::dev_set_allmulti(NET, ifindex, -2);
        if (number(&after, 30), number(&after, 61)) != (Some(1), Some(2)) {
            return Err("the message does not say who wants all packets");
        }
        // IFLA_CARRIER_CHANGES, _UP_COUNT, _DOWN_COUNT.
        let more = |kind: u16| Some(number(&after, kind)? - number(&before, kind)?);
        if (more(35), more(47), more(48)) != (Some(2), Some(1), Some(1)) {
            return Err("the changes of the carrier are not counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", link_messages_have_the_limits_of_the_device);

/// `neigh_timer_handler`, `__neigh_notify`: at the end of its reachable time a neighbour is
/// stale, or to be asked soon if it was used lately, whether or not somebody looks. Listeners
/// hear of one that is stale, one that is asked and one that is gone.
fn the_end_of_the_reachable_time_is_told() -> TestResult {
    const NET: u64 = 0x7636_00cc;
    const DEV: &str = "v4neigh-end";
    /// `RTNLGRP_NEIGH`.
    const GROUP: u32 = 1 << 2;
    const NEWNEIGH: u16 = 28;
    const DELNEIGH: u16 = 29;
    with_net4(NET, &[DEV], || {
        // The type, the neighbour and the state of each message.
        let hear = |happens: &dyn Fn()| -> Vec<(u16, u8, u8)> {
            let messages = told(NET, GROUP, happens);
            let short = |m: &Vec<u8>| (u16::from_ne_bytes([m[4], m[5]]), m[24]);
            let last = |m: &Vec<u8>| attr(m, 12, 1).map_or(0, |ip| ip[3]);
            messages
                .iter()
                .map(|m| (short(m).0, last(m), short(m).1))
                .collect()
        };
        let (idle, busy) = ([10, 78, 0, 6], [10, 78, 0, 7]);
        arp_cache::insert(DEV, idle, PEER);
        // More than one and a half of `base_reachable_time`.
        let later = monotonic_ns() + 100_000 * MS;
        let ends = || {
            let _ = arp_cache::timer_pass(later);
        };
        if hear(&ends) != [(NEWNEIGH, 6, 4)] || !hear(&ends).is_empty() {
            return Err("listeners do not hear once of a neighbour that is stale");
        }
        if arp_cache::get_entry(DEV, idle).map(|entry| entry.state) != Some(ArpState::Stale) {
            return Err("a neighbour is reachable for ever if nobody looks");
        }
        ARP.set(NET, DEV, Var::DelayFirstProbeTime, 200_000);
        arp_cache::insert(DEV, busy, PEER);
        if !hear(&ends).is_empty()
            || arp_cache::entry_state(DEV, busy) != Some(ArpState::Delay)
            || arp_cache::retrans_deadline(DEV, busy).is_none()
        {
            return Err("a neighbour that was used lately is not to be asked soon");
        }
        let asks = || {
            arp_cache::__force_retrans_due(DEV, busy);
            tcp_stack::neigh_tick();
        };
        // It has answered so long ago that it is asked again.
        ARP.set(NET, DEV, Var::DelayFirstProbeTime, 0);
        if hear(&asks) != [(NEWNEIGH, 7, 0x10)] {
            return Err("listeners do not hear that a neighbour is asked");
        }
        let gone = hear(&|| arp_cache::flush(DEV, false));
        if gone != [(DELNEIGH, 6, 4), (DELNEIGH, 7, 0x10)] {
            return Err("listeners do not hear of neighbours that are gone");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", the_end_of_the_reachable_time_is_told);

/// `neigh_confirm`, `neigh_timer_handler`: a neighbour that somebody has heard from through
/// it is reachable for longer, and one that is to be asked is not. Messages tell when it was
/// confirmed, used and changed, and how often it was asked.
fn whoever_sends_confirms_a_neighbour() -> TestResult {
    const NET: u64 = 0x7636_00cd;
    const DEV: &str = "v4neigh-conf";
    /// `RTNLGRP_NEIGH`.
    const GROUP: u32 = 1 << 2;
    with_net4(NET, &[DEV], || {
        let near = [10, 78, 0, 6];
        ARP.set(NET, DEV, Var::BaseReachableTime, 60_000);
        arp_cache::insert(DEV, near, PEER);
        let ends = || arp_cache::get_entry(DEV, near).map_or(0, |entry| entry.expires_at);
        let first = ends();
        arp_cache::confirm(DEV, near);
        if ends() <= first {
            return Err("a confirmation does not make the reachable time longer");
        }
        // It was reachable once, and is used again.
        let becomes_old = || {
            arp_cache::__insert_with_expiry(DEV, near, PEER, 1);
            let _ = arp_cache::lookup(DEV, near);
            arp_cache::entry_state(DEV, near) == Some(ArpState::Delay)
        };
        let ask = || {
            arp_cache::__force_retrans_due(DEV, near);
            tcp_stack::neigh_tick();
        };
        if !becomes_old() {
            return Err("setup: the neighbour is not to be asked");
        }
        let _ = sent4();
        arp_cache::confirm(DEV, near);
        let messages = told(NET, GROUP, ask);
        let reachable = arp_cache::entry_state(DEV, near) == Some(ArpState::Reachable);
        if !reachable || !requests(near).is_empty() {
            return Err("a neighbour that was confirmed is asked");
        }
        let word = |bytes: &[u8], at: usize| {
            let word = bytes.get(at..at + 4).and_then(|word| word.try_into().ok());
            word.map_or(u32::MAX, u32::from_ne_bytes)
        };
        // NDA_CACHEINFO in hundredths of a second, and NDA_PROBES.
        let tells = |message: &Vec<u8>| {
            let info = attr(message, 12, 3).unwrap_or_default();
            let probes = attr(message, 12, 4).unwrap_or_default();
            let ages = [0, 4, 8].map(|at| word(info, at));
            (message[24], ages, word(info, 12), word(probes, 0))
        };
        let recent = |age: u32| age < 1000;
        let messages: Vec<_> = messages.iter().map(tells).collect();
        if !matches!(&messages[..], [(2, ages, 1, 0)] if ages.iter().all(|age| recent(*age))) {
            return Err("the message does not tell of the confirmation");
        }
        if !becomes_old() {
            return Err("setup: the neighbour is not to be asked again");
        }
        let messages: Vec<_> = told(NET, GROUP, ask).iter().map(tells).collect();
        let is_old = |ages: &[u32; 3]| ages[0] >= 12_000 && recent(ages[1]) && recent(ages[2]);
        if !matches!(&messages[..], [(0x10, ages, 1, 0)] if is_old(ages)) {
            return Err("the message does not tell that nobody has confirmed the neighbour");
        }
        if requests(near) != [PEER] {
            return Err("a neighbour that nobody has confirmed is not asked");
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", whoever_sends_confirms_a_neighbour);
