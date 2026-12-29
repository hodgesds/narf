// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv6.neigh.*` does (net/core/neighbour.c, net/ipv6/ndisc.c): each test has a
//! network namespace of its own ([`with_net`]).

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_scheduler::narf_time::monotonic_ns;

use crate::ipv6::ndp::{self, NeighState, Resolution};
use crate::ipv6_conf_tests::{attr, told};
use crate::ipv6_net_tests::{global, icmp_type, link_local, neighbour, sent, with_net, PEER_MAC};
use crate::ipv6_stack;

const MS: u64 = 1_000_000;

fn state_of(net: u64, ip: [u8; 16]) -> Option<NeighState> {
    let neighbours = ndp::neigh_list_in(net);
    let neighbour = neighbours.iter().find(|n| n.ip == ip);
    neighbour.map(|n| n.state)
}

/// `neigh_max_probes`, `ndisc_solicit`: a neighbour is asked as often as `*_solicit` say,
/// `retrans_time` apart, and programs are where `app_solicit` says.
fn neighbours_are_asked_as_the_keys_say() -> TestResult {
    const NAME: &str = "v6neigh-ask";
    /// `RTNLGRP_NEIGH`, `RTM_GETNEIGH`.
    const GROUP: u32 = 1 << 2;
    const GETNEIGH: [u8; 2] = 30u16.to_ne_bytes();
    with_net(0x7636_0040, &[NAME], |net| {
        let set = |var, v| neigh6::set(net, NAME, var, v);
        let silent = global(0, 9);
        set(Var::McastSolicit, 1);
        set(Var::RetransTime, 100);
        if ndp::begin_resolution(net, NAME, silent) != Resolution::Started {
            return Err("the resolution does not begin with a question to the group");
        }
        let start = monotonic_ns();
        let _ = ndp::timer_pass(start + 50 * MS);
        if state_of(net, silent) != Some(NeighState::Incomplete) {
            return Err("retrans_time is not waited for");
        }
        let _ = ndp::timer_pass(start + 101 * MS);
        if state_of(net, silent) != Some(NeighState::Failed) {
            return Err("a neighbour is asked more often than mcast_solicit says");
        }
        set(Var::McastSolicit, 0);
        if ndp::begin_resolution(net, NAME, silent) != Resolution::Refused {
            return Err("somebody is asked although nobody is to be");
        }
        set(Var::AppSolicit, 1);
        let asked = told(net, GROUP, || {
            let from = global(0, 1);
            ipv6_stack::start_neighbor_resolution(net, NAME, from, silent);
        });
        let question = asked.first();
        if asked.len() != 1
            || question.and_then(|m| m.get(4..6)) != Some(&GETNEIGH[..])
            || question.and_then(|m| attr(m, 12, 1)) != Some(&silent[..])
            || !sent().is_empty()
        {
            return Err("programs are not asked for the neighbour");
        }
        // An address that is not confirmed in time is asked at first, then the group.
        let idle = global(0, 8);
        for (var, v) in [
            (Var::AppSolicit, 0),
            (Var::UcastSolicit, 1),
            (Var::McastResolicit, 1),
            (Var::DelayFirstProbeTime, 200),
        ] {
            set(var, v);
        }
        ndp::neigh_upsert_in(
            net,
            ndp::Neigh {
                iface: NAME.into(),
                ip: idle,
                mac: Some(PEER_MAC),
                state: NeighState::Stale,
                is_router: false,
                deadline_ns: 0,
            },
        );
        let _ = ndp::neigh_lookup_in(net, NAME, &idle);
        let used = monotonic_ns();
        let ask = |at: u64| {
            let (probes, _, _) = ndp::timer_pass(at);
            let ours = probes.iter().find(|p| p.net_ns_id == net);
            ours.map(|p| p.mac)
        };
        if ask(used + 201 * MS) != Some(Some(PEER_MAC))
            || ask(used + 302 * MS) != Some(None)
            || ask(used + 403 * MS).is_some()
        {
            return Err("a known address is not asked ucast_solicit times, and then the group");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_neigh", neighbours_are_asked_as_the_keys_say);

/// `neigh_rand_reach_time`: a neighbour that has answered counts as reachable for a random
/// time between a half of `base_reachable_time` and one and a half of it.
fn reachable_time_is_random() -> TestResult {
    const NAME: &str = "v6neigh-rand";
    with_net(0x7636_0041, &[NAME], |net| {
        neigh6::set(net, NAME, Var::BaseReachableTime, 1000);
        let drawn = |random| neigh6::draw_reachable_ms(net, NAME, random);
        if (drawn(0), drawn(1 << 31), drawn(u32::MAX)) != (500, 1000, 1499) {
            return Err("the time is not between a half and one and a half");
        }
        if ndp::reachable_ms(net, NAME) != 1499 {
            return Err("the time that was drawn is not kept");
        }
        neigh6::ND.redraw_reachable_times();
        if neigh6::reachable_ms(net, NAME).is_some()
            || !(500..1500).contains(&ndp::reachable_ms(net, NAME))
        {
            return Err("the time is not drawn anew");
        }
        let _ = drawn(0);
        // Its answer to a solicitation.
        let answer = crate::pkt_ipv6::neighbor_advertisement(
            crate::pkt_ipv6::NA_FLAG_SOLICITED | crate::pkt_ipv6::NA_FLAG_OVERRIDE,
            link_local(5),
            &[2, 1, 2, 0, 0, 0, 0, 5],
        );
        let _ = ndp::begin_resolution(net, NAME, link_local(5));
        let _ = ndp::on_na_in(net, NAME, link_local(5), &answer);
        let start = monotonic_ns();
        if state_of(net, link_local(5)) != Some(NeighState::Reachable) {
            return Err("a neighbour that has answered is not reachable");
        }
        // It has just been used, so that it is verified when the time is over.
        let _ = ndp::timer_pass(start + 501 * MS);
        if state_of(net, link_local(5)) != Some(NeighState::Delay) {
            return Err("a neighbour is reachable for longer than the time that was drawn");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_neigh", reachable_time_is_random);

/// `__neigh_notify`: listeners hear of a neighbour that has answered, that is stale after its
/// reachable time, and that is gone.
fn changes_of_neighbours_are_told() -> TestResult {
    const NAME: &str = "v6neigh-told";
    /// `RTNLGRP_NEIGH`.
    const GROUP: u32 = 1 << 2;
    with_net(0x7636_004e, &[NAME], |net| {
        neigh6::set(net, NAME, Var::DelayFirstProbeTime, 0);
        // The type and the state of each message about the neighbour.
        let hear = |happens: &dyn Fn()| -> alloc::vec::Vec<(u8, u8)> {
            let messages = crate::ipv6_conf_tests::told(net, GROUP, happens);
            let of_it = messages
                .iter()
                .filter(|m| crate::ipv6_conf_tests::attr(m, 12, 1) == Some(&link_local(5)[..]));
            of_it.map(|m| (m[4], m[24])).collect()
        };
        let answer = crate::pkt_ipv6::neighbor_advertisement(
            crate::pkt_ipv6::NA_FLAG_SOLICITED | crate::pkt_ipv6::NA_FLAG_OVERRIDE,
            link_local(5),
            &[2, 1, 2, 0, 0, 0, 0, 5],
        );
        let _ = ndp::begin_resolution(net, NAME, link_local(5));
        let answers = || {
            let _ = ndp::on_na_in(net, NAME, link_local(5), &answer);
        };
        // The same answer again changes nothing.
        if hear(&answers) != [(28, 2)] || !hear(&answers).is_empty() {
            return Err("listeners do not hear once of a neighbour that has answered");
        }
        let later = monotonic_ns() + 100_000 * MS;
        let ends = || {
            let _ = ndp::timer_pass(later);
        };
        if hear(&ends) != [(28, 4)] {
            return Err("listeners do not hear of a neighbour that is stale");
        }
        if hear(&|| ndp::device_down(net, NAME)) != [(29, 4)] {
            return Err("listeners do not hear of a neighbour that is gone");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_neigh", changes_of_neighbours_are_told);

/// `neigh_confirm`, `neigh_timer_handler`: a neighbour that somebody has heard from through
/// it is reachable for longer, and one that is to be asked is not. Messages tell when it was
/// confirmed.
fn whoever_sends_confirms_a_neighbour() -> TestResult {
    const NAME: &str = "v6neigh-conf";
    /// `RTNLGRP_NEIGH`.
    const GROUP: u32 = 1 << 2;
    with_net(0x7636_004f, &[NAME], |net| {
        let near = link_local(6);
        let enter = |state, deadline_ns| {
            let neigh = ndp::Neigh {
                iface: NAME.into(),
                ip: near,
                mac: Some(PEER_MAC),
                state,
                is_router: false,
                deadline_ns,
            };
            ndp::neigh_upsert_in(net, neigh);
        };
        let ends = || {
            let neighbours = ndp::neigh_list_in(net);
            let neighbour = neighbours.iter().find(|n| n.ip == near);
            neighbour.map_or(0, |n| n.deadline_ns)
        };
        neigh6::set(net, NAME, Var::BaseReachableTime, 60_000);
        let soon = monotonic_ns() + 10_000 * MS;
        enter(NeighState::Reachable, soon);
        ndp::neigh_confirm(net, NAME, &near);
        if ends() <= soon {
            return Err("a confirmation does not make the reachable time longer");
        }
        // What listeners hear when its time to be asked has come: the state, and since when
        // it is not confirmed.
        let due = |confirms: bool| {
            let _ = ndp::neigh_remove_in(net, NAME, &near);
            enter(NeighState::Stale, 0);
            let _ = ndp::neigh_lookup_in(net, NAME, &near);
            let at = ends();
            if confirms {
                ndp::neigh_confirm(net, NAME, &near);
            }
            let messages = told(net, GROUP, || {
                let _ = ndp::timer_pass(at);
            });
            let word = |m: &alloc::vec::Vec<u8>| {
                let info = attr(m, 12, 3)?.first_chunk::<4>()?;
                Some((m[24], u32::from_ne_bytes(*info)))
            };
            messages.first().and_then(word).unwrap_or_default()
        };
        if !matches!(due(true), (2, since) if since < 1000)
            || state_of(net, near) != Some(NeighState::Reachable)
        {
            return Err("a neighbour that was confirmed is asked");
        }
        if !matches!(due(false), (0x10, since) if since >= 12_000) {
            return Err("a neighbour that nobody has confirmed is not asked");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_neigh", whoever_sends_confirms_a_neighbour);

/// `__neigh_event_send`: what waits for one neighbour keeps to `unres_qlen_bytes`, and the
/// oldest makes room.
fn what_waits_keeps_to_unres_qlen() -> TestResult {
    const NAME: &str = "v6neigh-qlen";
    with_net(0x7636_0042, &[NAME], |net| {
        // Room for two short messages with what the kernel needs for each.
        neigh6::set(net, NAME, Var::UnresQlenBytes, 1400);
        for number in 0..3u8 {
            let body = [128, 0, 0, 0, 0, 0, 0, number];
            let _ = ipv6_stack::send_icmp6_in(net, NAME, global(0, 1), global(0, 9), &body, 64);
        }
        if ipv6_stack::__pending_icmp6_test_count(net) != 2 {
            return Err("more waits than unres_qlen_bytes allows");
        }
        let _ = sent();
        neighbour(net, NAME, global(0, 9));
        let numbers: alloc::vec::Vec<u8> = sent()
            .iter()
            .filter(|p| icmp_type(p) == Some(128))
            .filter_map(|p| p.get(47).copied())
            .collect();
        if numbers != [1, 2] {
            return Err("it is not the oldest that makes room");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_neigh", what_waits_keeps_to_unres_qlen);

/// `neigh_periodic_work`: nothing is collected below `gc_thresh1`, and above it what was
/// not used for `gc_stale_time`.
fn idle_neighbours_go_after_gc_stale_time() -> TestResult {
    const NAME: &str = "v6neigh-gc";
    let outcome = with_net(0x7636_0043, &[NAME], |net| {
        let idle = global(0, 7);
        ndp::neigh_upsert_in(
            net,
            ndp::Neigh {
                iface: NAME.into(),
                ip: idle,
                mac: Some(PEER_MAC),
                state: NeighState::Stale,
                is_router: false,
                deadline_ns: 0,
            },
        );
        neigh6::set(net, NAME, Var::GcStaleTime, 1000);
        let later = monotonic_ns() + 1100 * MS;
        let thresh1 = |v| {
            let file = neigh6::ND.files.iter().find(|f| f.name == "gc_thresh1");
            file.and_then(|file| neigh6::ND.write(file, net, None, v))
        };
        if thresh1(1_000_000).is_none() {
            return Err("gc_thresh1 takes no value");
        }
        let _ = ndp::gc_pass(later);
        if state_of(net, idle).is_none() {
            return Err("a neighbour went although there are few");
        }
        if thresh1(0).is_none() {
            return Err("gc_thresh1 takes no 0");
        }
        let _ = ndp::gc_pass(later - 200 * MS);
        if state_of(net, idle).is_none() {
            return Err("a neighbour went before gc_stale_time");
        }
        let _ = ndp::gc_pass(later);
        if state_of(net, idle).is_some() {
            return Err("an idle neighbour outlives gc_stale_time");
        }
        Ok(())
    });
    neigh6::__reset_for_test();
    outcome
}
kernel_test_in!("net/ipv6_neigh", idle_neighbours_go_after_gc_stale_time);
