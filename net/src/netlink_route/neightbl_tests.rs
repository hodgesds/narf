// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `ip ntable` ([`super::neightbl`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::neigh::{Gc, Stat, Var, PACKET_BYTES};
use narf_lib::sysctl::{neigh4::ARP, neigh6::ND};

use super::dump::ERANGE;
use super::neightbl::*;
use super::{
    build_replies_with_options_in, frame_message, push_rtattr, ReplyOptions, AF_INET6, EINVAL,
    ENOENT, NLMSG_HDRLEN, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
};
use crate::arp_neigh_tests::with_net4;
use crate::ipv6_conf_tests::attr;

/// `ip ntable`: the tables and the values for each device are shown, and changed within
/// their bounds.
fn ntable_shows_and_sets_the_tables() -> TestResult {
    const NET: u64 = 0x7636_00c4;
    const DEV: &str = "rtnl-ntable";
    let ask = |kind: u16, flags: u16, body: &[u8], net_admin: bool| {
        let request = frame_message(kind, NLM_F_REQUEST | flags, 5, 0, body);
        let options = ReplyOptions {
            net_admin,
            strict_check: true,
            ..Default::default()
        };
        build_replies_with_options_in(NET, &request, None, options).unwrap_or_default()
    };
    let errno = |replies: Vec<Vec<u8>>| {
        let raw = replies
            .first()
            .and_then(|m| m.get(16..20).map(<[u8]>::to_vec));
        raw.map_or(1, |e| -i32::from_ne_bytes([e[0], e[1], e[2], e[3]]))
    };
    let change = |name: &[u8], family: u8, parms: &[(u16, &[u8])], more: &[(u16, &[u8])]| {
        let mut body = alloc::vec![family, 0, 0, 0];
        push_rtattr(&mut body, NDTA_NAME, name);
        let mut nest = Vec::new();
        for (kind, v) in parms {
            push_rtattr(&mut nest, *kind, v);
        }
        push_rtattr(&mut body, NDTA_PARMS, &nest);
        for (kind, v) in more {
            push_rtattr(&mut body, *kind, v);
        }
        body
    };
    with_net4(NET, &[DEV], || {
        let ifindex = crate::iface::ifindex_of_in(NET, DEV).ok_or("no device")?;
        let ifindex = ifindex.to_ne_bytes();
        let shown = ask(RTM_GETNEIGHTBL, NLM_F_DUMP, &[0; 4], false);
        // Of each family its table, `lo` and the device, and the end.
        let names: Vec<_> = shown.iter().filter_map(|m| attr(m, 4, NDTA_NAME)).collect();
        let (arp, nd) = (&b"arp_cache\0"[..], &b"ndisc_cache\0"[..]);
        if names != [arp, arp, arp, nd, nd, nd] {
            return Err("the tables and their devices are not all shown");
        }
        let first = &shown[0];
        if attr(first, 4, NDTA_THRESH3) != Some(&1024u32.to_ne_bytes()[..])
            || attr(first, 4, NDTA_GC_INTERVAL) != Some(&30_000u64.to_ne_bytes()[..])
            || attr(first, 4, NDTA_CONFIG).map(<[u8]>::len) != Some(32)
            || attr(first, 4, NDTA_STATS).map(<[u8]>::len) != Some(88)
        {
            return Err("the message of a table has not what it has on Linux");
        }
        let one = |m: &Vec<u8>, kind: u16| {
            // The nest begins with the header of an attribute, as a message does with its own.
            let nest = attr(m, 4, NDTA_PARMS)?;
            let mut framed = alloc::vec![0; NLMSG_HDRLEN];
            framed.extend_from_slice(nest);
            attr(&framed, 0, kind).map(<[u8]>::to_vec)
        };
        let of_device = |m: &&Vec<u8>| one(m, NDTPA_IFINDEX).as_deref() == Some(&ifindex[..]);
        let device = shown.iter().find(of_device).ok_or("no device is shown")?;
        if one(device, 5) != Some(1000u64.to_ne_bytes().to_vec())
            || one(device, 10) != Some(3u32.to_ne_bytes().to_vec())
            || one(device, NDTPA_QUEUE_LEN) != Some(101u32.to_ne_bytes().to_vec())
        {
            return Err("the values of a device are not those of the table");
        }
        let three = 3u32.to_ne_bytes();
        let set = |body: &[u8], admin| errno(ask(RTM_SETNEIGHTBL, NLM_F_ACK, body, admin));
        let good = change(
            arp,
            0,
            &[
                (NDTPA_IFINDEX, &ifindex),
                (NDTPA_QUEUE_LEN, &three),
                (5, &250u64.to_ne_bytes()),
            ],
            &[(NDTA_THRESH1, &three)],
        );
        if set(&good, false) != narf_lib::errno::EPERM as i32 || set(&good, true) != 0 {
            return Err("a table is not changed by who may");
        }
        if ARP.get(NET, DEV, Var::UnresQlenBytes) != 3 * PACKET_BYTES
            || ARP.get(NET, DEV, Var::RetransTime) != 250
            || ARP.gc_value(NET, Gc::Thresh1) != 3
            || ARP.gc_value(0, Gc::Thresh1) == 3
        {
            return Err("the values are not those that were set");
        }
        let _ = set(
            &change(nd, AF_INET6, &[(10, &5u32.to_ne_bytes())], &[]),
            true,
        );
        if ND.default_value(NET, Var::UcastSolicit) != 5 || ND.get(NET, DEV, Var::UcastSolicit) != 3
        {
            return Err("a value without a device is not that of the table alone");
        }
        let short = 999u64.to_ne_bytes();
        for (body, wanted) in [
            (change(b"arp", 0, &[], &[]), ENOENT),
            (change(arp, AF_INET6, &[], &[]), ENOENT),
            (
                change(arp, 0, &[(NDTPA_IFINDEX, &[0xff, 0xff, 0, 0])], &[]),
                ENOENT,
            ),
            (
                change(arp, 0, &[(NDTPA_INTERVAL_PROBE_TIME_MS, &short)], &[]),
                ERANGE,
            ),
            (alloc::vec![0; 4], EINVAL),
        ] {
            if set(&body, true) != wanted {
                return Err("a request that is wrong has not the errno of Linux");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/arp_neigh", ntable_shows_and_sets_the_tables);

/// `neigh_stat_seq_show`: `/proc/net/stat/arp_cache` and `ndisc_cache` have a column for each
/// thing that a table counts.
fn the_files_show_what_is_counted() -> TestResult {
    const NET: u64 = 0x7636_00ce;
    with_net4(NET, &["rtnl-nstat"], || {
        let shown = |family: u8| -> Option<Vec<u32>> {
            let text = proc_stat(NET, family);
            let mut lines = text.lines();
            let names = lines.next()?.split_whitespace().count();
            let counts = lines.next()?.split_whitespace();
            let counts: Vec<u32> = counts
                .filter_map(|n| u32::from_str_radix(n, 16).ok())
                .collect();
            (names == 13 && counts.len() == 13).then_some(counts)
        };
        let (arp, nd) = (shown(2), shown(AF_INET6));
        ARP.add_stat(NET, Stat::Hits, 4);
        ARP.add_stat(NET, Stat::TableFulls, 2);
        ND.add_stat(NET, Stat::UnresDiscards, 3);
        // By how much the counts in the `columns` are more now.
        let more = |before: Option<Vec<u32>>, family: u8, columns: [usize; 2]| {
            let (before, now) = (before?, shown(family)?);
            Some(columns.map(|column| now[column].wrapping_sub(before[column])))
        };
        if more(arp, 2, [5, 12]) != Some([4, 2]) || more(nd, AF_INET6, [11, 12]) != Some([3, 0]) {
            return Err("the files do not show what is counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", the_files_show_what_is_counted);
