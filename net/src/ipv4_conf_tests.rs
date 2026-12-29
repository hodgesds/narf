// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The settings of IPv4 on a device as rtnetlink shows, tells and sets them
//! (net/ipv4/devinet.c): each test has a network namespace of its own and ends it.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv4_conf::{self as conf, Key, Target};

use crate::iface;
use crate::ipv4::Ipv4Addr;
use crate::ipv6_addr_tests::{
    ask, attr, change, error_of, kind_of, put, told, with_devices, word, EINVAL, ENODEV, EOPNOTSUPP,
};
use crate::netlink_route::{self as rt, netconf, AF_INET, AF_INET6};

/// NETCONFA_IFINDEX, _FORWARDING, _RP_FILTER, _MC_FORWARDING, _BC_FORWARDING,
/// _PROXY_NEIGH and _IGNORE_ROUTES_WITH_LINKDOWN: a message about everything.
const EVERYTHING: [u16; 7] = [1, 2, 3, 4, 8, 5, 6];

/// `struct netconfmsg`, and NETCONFA_IFINDEX where there is one.
fn netconf_request(family: u8, ifindex: Option<i32>) -> Vec<u8> {
    let mut body = alloc::vec![family, 0, 0, 0];
    if let Some(ifindex) = ifindex {
        put(&mut body, 1, &ifindex.to_ne_bytes());
    }
    body
}

/// The kinds of the attributes behind the `head` bytes of the family's header.
fn attrs_of(message: &[u8], head: usize) -> Vec<u16> {
    let mut rest = message.get(rt::NLMSG_HDRLEN + head..).unwrap_or(&[]);
    let mut kinds = Vec::new();
    while let Some(header) = rest.first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        kinds.push(u16::from_ne_bytes([header[2], header[3]]));
        rest = rest.get(rt::rta_align(len.max(4))..).unwrap_or(&[]);
    }
    kinds
}

/// The type, the family and the device of each of `messages` that is about settings.
fn about(messages: &[Vec<u8>]) -> Vec<(u16, u8, i32)> {
    let kinds = [netconf::RTM_NEWNETCONF, netconf::RTM_DELNETCONF];
    let messages = messages.iter().filter(|m| kinds.contains(&kind_of(m)));
    let place = |m: &Vec<u8>| word(m, 4, 1).map_or(0, |n| n as i32);
    messages.map(|m| (kind_of(m), m[16], place(m))).collect()
}

/// `inet_netconf_get_devconf`, `inet_netconf_dump_devconf`: the settings of a device, for
/// all and for new ones, and a dump for no family has those of every one.
fn settings_of_ipv4_are_asked_for() -> TestResult {
    const NET: u64 = 0x7636_002a;
    const GET: u16 = netconf::RTM_GETNETCONF;
    const NEW: u16 = netconf::RTM_NEWNETCONF;
    with_devices(NET, ["v4conf-get"], |net, [dev]| {
        conf::set_device("v4conf-get", Key::RpFilter, 2);
        let one = |family: u8, ifindex: Option<i32>| {
            let answer = ask(net, GET, 0, true, &netconf_request(family, ifindex));
            answer.into_iter().next().unwrap_or_default()
        };
        let own = one(AF_INET, Some(dev as i32));
        if about(core::slice::from_ref(&own)) != [(NEW, AF_INET, dev as i32)]
            || attrs_of(&own, 4) != EVERYTHING
            || word(&own, 4, 3) != Some(2)
        {
            return Err("a device's settings are not shown");
        }
        let complete = |place: i32| {
            let answer = one(AF_INET, Some(place));
            attrs_of(&answer, 4) == EVERYTHING && word(&answer, 4, 1) == Some(place as u32)
        };
        if !complete(-1) || !complete(-2) {
            return Err("the settings for all, or for new devices, are not shown");
        }
        let mut more = netconf_request(AF_INET, Some(-1));
        put(&mut more, 2, &[0; 4]);
        let strange = ask(net, GET, 0, true, &more);
        if error_of(&one(AF_INET, None)) != EINVAL
            || error_of(&one(AF_INET, Some(0x7fff_fff0))) != ENODEV
            || strange.first().map(|m| error_of(m)) != Some(EINVAL)
            || error_of(&one(7, Some(-1))) != EOPNOTSUPP
        {
            return Err("a request that asks for nothing has another errno than on Linux");
        }
        let dump = |family: u8| {
            let request = netconf_request(family, None);
            about(&ask(net, GET, rt::NLM_F_DUMP, true, &request))
        };
        let listed = |family: u8| [1, dev as i32, -1, -2].map(|place| (NEW, family, place));
        let (inet, inet6) = (listed(AF_INET), listed(AF_INET6));
        if dump(AF_INET) != inet || dump(AF_INET6) != inet6 {
            return Err("a dump is not the devices, all and the default");
        }
        if dump(0) != [inet, inet6].concat() {
            return Err("a dump for no family has not IPv4 and then IPv6");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv4_conf", settings_of_ipv4_are_asked_for);

/// `inet_netconf_notify_devconf`: who listens to `RTNLGRP_IPV4_NETCONF` hears of a
/// setting that a write to a file changes, and of the settings of a device that comes, has
/// another name, is too small for IPv4, or goes.
fn listeners_hear_of_the_settings_of_ipv4() -> TestResult {
    const NET: u64 = 0x7636_002b;
    const NEW: u16 = netconf::RTM_NEWNETCONF;
    const DEL: u16 = netconf::RTM_DELNETCONF;
    const DEV: &str = "v4conf-told";
    with_devices(NET, [DEV], |net, [dev]| {
        let of_inet = |messages: &[Vec<u8>]| {
            let mut kinds = about(messages);
            kinds.retain(|(_, family, place)| (*family, *place) == (AF_INET, dev as i32));
            kinds.iter().map(|(kind, ..)| *kind).collect::<Vec<u16>>()
        };
        for (key, kind) in [
            (Key::Forwarding, 2),
            (Key::RpFilter, 3),
            (Key::ProxyArp, 5),
            (Key::IgnoreLinkdown, 6),
        ] {
            let v = 1 - conf::device(DEV, key).min(1);
            let write = || {
                let _ = conf::write(net, Target::Device(DEV), key, v);
            };
            let messages = told(net, write);
            if of_inet(&messages) != [NEW]
                || attrs_of(&messages[0], 4) != [1, kind]
                || word(&messages[0], 4, kind) != Some(v)
            {
                return Err("a change of a setting is not told");
            }
            if !told(net, write).is_empty() {
                return Err("a write that changes nothing is told");
            }
        }
        let unheard = told(net, || {
            let _ = conf::write(net, Target::Device(DEV), Key::LogMartians, 1);
        });
        if !unheard.is_empty() {
            return Err("a setting that no message has is told");
        }
        let renamed = told(net, || {
            let _ = iface::dev_change_name(net, DEV, "v4conf-new");
        });
        if of_inet(&renamed) != [DEL, NEW] {
            return Err("another name is not the end and the start of the settings");
        }
        let _ = iface::set_mtu(DEV, 1500);
        iface::add_addr(DEV, [192, 0, 2, 1], 24);
        let ask_own = || {
            let request = netconf_request(AF_INET, Some(dev as i32));
            let answer = ask(net, netconf::RTM_GETNETCONF, 0, false, &request);
            answer.first().map_or(0, |m| error_of(m))
        };
        let small = told(net, || {
            let _ = iface::set_mtu(DEV, 67);
        });
        let gone = small.iter().any(|m| kind_of(m) == rt::RTM_DELADDR);
        if of_inet(&small) != [DEL] || ask_own() != ENODEV || !gone {
            return Err("a device whose MTU is too small has IPv4");
        }
        let renamed = told(net, || {
            let _ = iface::dev_change_name(net, DEV, "v4conf-small");
        });
        if !of_inet(&renamed).is_empty() {
            return Err("a device without IPv4 has settings of it with another name");
        }
        let large = told(net, || {
            let _ = iface::set_mtu(DEV, 1500);
        });
        if of_inet(&large) != [NEW] || ask_own() != 0 {
            return Err("IPv4 did not start with an MTU that is large enough");
        }
        let left = told(net, || {
            iface::set_net_ns(DEV, 0);
        });
        let came = told(net, || {
            iface::set_net_ns(DEV, net);
        });
        let came = about(&came);
        if of_inet(&left) != [DEL] || !came.iter().any(|m| (m.0, m.1) == (NEW, AF_INET)) {
            return Err("a device that goes, or comes, is not told");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv4_conf", listeners_hear_of_the_settings_of_ipv4);

/// `inet_forward_change`: `conf.all.forwarding` of a namespace is told there, for all, for
/// new devices and for each of its devices, and no other namespace has it.
fn a_router_is_told_of_on_every_device() -> TestResult {
    const NET: u64 = 0x7636_002c;
    const DEV: &str = "v4conf-fwd";
    with_devices(NET, [DEV], |net, [dev]| {
        let v = u32::from(conf::all(net, Key::Forwarding) == 0);
        let initial = conf::all(0, Key::Forwarding);
        let messages = told(net, || {
            let _ = conf::write(net, Target::All, Key::Forwarding, v);
        });
        let mut places: Vec<i32> = about(&messages).iter().map(|m| m.2).collect();
        if !places.starts_with(&[-1, -2]) {
            return Err("that for all, and that for new devices, are not told first");
        }
        places.sort_unstable();
        if places != [-2, -1, 1, dev as i32] {
            return Err("not every device of the namespace is told of once");
        }
        if messages.iter().any(|m| word(m, 4, 2) != Some(v)) {
            return Err("a message has not the new value");
        }
        if conf::default_value(net, Key::Forwarding) != v || conf::device(DEV, Key::Forwarding) != v
        {
            return Err("a device, or new ones, did not follow the setting for all");
        }
        if conf::all(0, Key::Forwarding) != initial {
            return Err("a namespace changed the setting of another one");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv4_conf", a_router_is_told_of_on_every_device);

/// `inet_fill_link_af`, `inet_validate_link_af`, `inet_set_link_af`: the settings of a
/// device are in its link messages, and a link request sets them if all of it makes sense.
fn link_messages_have_and_set_ipv4() -> TestResult {
    const NET: u64 = 0x7636_002d;
    const DEV: &str = "v4conf-af";
    const EAFNOSUPPORT: i32 = 97;
    const ERANGE: i32 = 34;
    /// IPV4_DEVCONF_RP_FILTER and _ARP_ANNOUNCE.
    const RP_FILTER: u16 = 8;
    const ARP_ANNOUNCE: u16 = 18;
    let nest = |kind: u16, payload: &[u8]| {
        let mut out = Vec::new();
        put(&mut out, kind, payload);
        out
    };
    with_devices(NET, [DEV], |net, [dev]| {
        let link = |attrs: &[u8]| {
            let mut body = alloc::vec![0u8; 16];
            body[4..8].copy_from_slice(&dev.to_ne_bytes());
            body.extend_from_slice(attrs);
            body
        };
        let set = |families: &[u8]| {
            change(
                net,
                rt::RTM_SETLINK,
                0,
                &link(&nest(rt::IFLA_AF_SPEC, families)),
            )
        };
        let inet = |settings: &[u8]| nest(u16::from(AF_INET), &nest(1, settings));
        let shown = || {
            let answer = ask(net, rt::RTM_GETLINK, 0, false, &link(&[]));
            let spec = attr(answer.first()?, 16, rt::IFLA_AF_SPEC)?;
            // As behind a header of no bytes.
            let spec = [&[0u8; 16][..], spec].concat();
            let first = attrs_of(&spec, 0).first().copied();
            let own = [&[0u8; 16][..], attr(&spec, 0, u16::from(AF_INET))?].concat();
            let values = attr(&own, 0, 1)?;
            let values = values.chunks_exact(4).filter_map(|v| v.first_chunk::<4>());
            let values: Vec<u32> = values.map(|v| u32::from_ne_bytes(*v)).collect();
            Some((first, values))
        };
        let value = |number: u16| {
            let (_, values) = shown()?;
            values.get(usize::from(number) - 1).copied()
        };
        if shown().is_none_or(|(first, values)| first != Some(2) || values.len() != conf::MAX) {
            return Err("a link message has not the settings of IPv4 first");
        }
        let rp_filter = nest(RP_FILTER, &2u32.to_ne_bytes());
        let both = [&rp_filter[..], &nest(ARP_ANNOUNCE, &1u32.to_ne_bytes())].concat();
        if set(&inet(&both)) != 0 || value(RP_FILTER) != Some(2) || value(ARP_ANNOUNCE) != Some(1) {
            return Err("a link request did not set the settings that it has");
        }
        if narf_lib::sysctl::ipv4::device_rp_filter_value(DEV) != 2 {
            return Err("the stack does not go by what a link request has set");
        }
        // One wrong part, and nothing is done.
        let off = nest(RP_FILTER, &[0; 4]);
        let with = |more: Vec<u8>| [&inet(&off)[..], &more].concat();
        let wrong = [
            (inet(&[&off[..], &nest(34, &[0; 4])].concat()), EINVAL),
            (
                inet(&[&off[..], &nest(RP_FILTER, &[0; 2])].concat()),
                EINVAL,
            ),
            // `inet_devconf_policy`: more than rp_filter may be, and mc_forwarding.
            (
                inet(&[&off[..], &nest(RP_FILTER, &3u32.to_ne_bytes())].concat()),
                ERANGE,
            ),
            (inet(&[&off[..], &nest(2, &[0; 4])].concat()), EINVAL),
            (with(nest(u16::from(AF_INET), &nest(1, &[0; 2]))), ERANGE),
            (with(nest(99, &[])), EAFNOSUPPORT),
            (with(nest(7, &[])), EOPNOTSUPP),
        ];
        for (families, errno) in wrong {
            if set(&families) != errno || value(RP_FILTER) != Some(2) {
                return Err("a request with a wrong part has another errno, or did something");
            }
        }
        let messages = told(net, || {
            let _ = set(&inet(&off));
        });
        let own = messages
            .iter()
            .find(|m| about(core::slice::from_ref(*m)).len() == 1);
        if own.is_none_or(|m| attrs_of(m, 4) != [1, 3] || word(m, 4, 3) != Some(0)) {
            return Err("nobody hears of a setting that a link request changes");
        }
        let _ = iface::set_mtu(DEV, 67);
        if set(&inet(&off)) != EAFNOSUPPORT || shown().is_some() {
            return Err("a device whose MTU is too small has settings of IPv4");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv4_conf", link_messages_have_and_set_ipv4);

/// `devinet_copy_dflt_conf`, `ipv4_devconf_setall`: a write to `conf.default` reaches the
/// devices of the namespace whose value nobody has set and that have had no address.
fn the_default_reaches_devices_left_alone() -> TestResult {
    const NET: u64 = 0x7636_002e;
    const KEY: Key = Key::LogMartians;
    const NAMES: [&str; 3] = ["v4conf-one", "v4conf-two", "v4conf-three"];
    with_devices(NET, NAMES, |net, _| {
        let (initial, old) = (conf::default_value(0, KEY), conf::default_value(net, KEY));
        let new = u32::from(old == 0);
        let _ = conf::write(net, Target::Device(NAMES[1]), KEY, old);
        crate::ifaddr::iface_add_addr(NAMES[2], Ipv4Addr([192, 0, 2, 9]), 24);
        let _ = conf::write(net, Target::Default, KEY, new);
        if NAMES.map(|name| conf::device(name, KEY)) != [new, old, old] {
            return Err("the default did not reach the device that was left alone, or others");
        }
        if conf::default_value(net, KEY) != new || conf::default_value(0, KEY) != initial {
            return Err("the default is not that of the namespace alone");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv4_conf", the_default_reaches_devices_left_alone);

/// `devinet_init_net`: what `net.core.devconf_inherit_init_net` has a new namespace start
/// with.
fn a_namespace_starts_as_it_is_told() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::sysctl::core::DEVCONF_INHERIT_INIT_NET as INHERIT;
    const MAKER: u64 = 0x7636_0030;
    const NET: u64 = 0x7636_0032;
    /// Nothing in the stack looks at it.
    const KEY: Key = Key::Tag;
    let (inherit, initial) = (INHERIT.load(Ordering::Relaxed), conf::all(0, KEY));
    crate::create_network_namespace(MAKER);
    let _ = conf::write(0, Target::All, KEY, 5);
    let _ = conf::write(MAKER, Target::All, KEY, 7);
    let started = [0, 1, 2, 3].map(|how| {
        INHERIT.store(how, Ordering::Relaxed);
        crate::create_network_namespace_from(NET, MAKER);
        let v = conf::all(NET, KEY);
        crate::release_network_namespace(NET);
        v
    });
    INHERIT.store(inherit, Ordering::Relaxed);
    let _ = conf::write(0, Target::All, KEY, initial);
    crate::release_network_namespace(MAKER);
    if started == [5, 5, 0, 7] {
        TestResult::Pass
    } else {
        TestResult::Fail("a namespace does not start as devconf_inherit_init_net says")
    }
}
kernel_test_in!("net/ipv4_conf", a_namespace_starts_as_it_is_told);

/// `__inet_insert_ifa`, `__inet_del_ifa`: the first address of a prefix is the primary one.
/// The others go with it, or the first of them takes its place by `promote_secondaries`,
/// on a device and on the `lo` of a namespace. Who listens hears of each.
fn the_secondary_addresses_follow_the_primary_one() -> TestResult {
    const NET: u64 = 0x7636_00c1;
    const DEV: &str = "v4conf-sec";
    const NEW: u16 = rt::RTM_NEWADDR;
    const DEL: u16 = rt::RTM_DELADDR;
    const FLAG: u32 = rt::IFA_F_SECONDARY;
    let run = |net: u64, dev: u32, iface: &str| {
        let request = |host: u8, len: u8| {
            let mut body = alloc::vec![AF_INET, len, 0, 0];
            body.extend_from_slice(&dev.to_ne_bytes());
            put(&mut body, rt::IFA_LOCAL, &[10, 78, 5, host]);
            body
        };
        // The last byte of each address, and whether it is a secondary one.
        let of = |m: &Vec<u8>| {
            let local = attr(m, 8, rt::IFA_LOCAL)?;
            Some((*local.last()?, word(m, 8, rt::IFA_FLAGS)? & FLAG != 0))
        };
        let shown = || {
            let all = ask(
                net,
                rt::RTM_GETADDR,
                rt::NLM_F_DUMP,
                false,
                &[AF_INET, 0, 0, 0, 0, 0, 0, 0],
            );
            let own = all
                .iter()
                .filter(|m| kind_of(m) == NEW && m[20..24] == dev.to_ne_bytes());
            own.filter_map(of).collect::<Vec<(u8, bool)>>()
        };
        for (host, len) in [(1, 24), (2, 24), (3, 24), (4, 25)] {
            if change(net, NEW, 0x600, &request(host, len)) != 0 {
                return Err("an address was not taken");
            }
        }
        if shown() != [(1, false), (4, false), (2, true), (3, true)] {
            return Err("the primary addresses are not the first of their prefixes");
        }
        let _ = conf::write(net, Target::All, Key::PromoteSecondaries, 1);
        let _ = change(net, DEL, 0, &request(1, 24));
        let promoted = shown() == [(4, false), (2, false), (3, true)];
        let _ = conf::write(net, Target::All, Key::PromoteSecondaries, 0);
        if !promoted {
            return Err("no secondary address was promoted");
        }
        let _ = change(net, DEL, 0, &request(2, 24));
        if shown() != [(4, false)] {
            return Err("a secondary address outlived the primary one");
        }
        let _ = change(net, DEL, 0, &request(4, 25));
        let left = crate::ifaddr::iface_addrs(iface).len();
        if shown().is_empty() && (iface == "lo" || left == 0) {
            Ok(())
        } else {
            Err("an address is left")
        }
    };
    with_devices(NET, [DEV], |net, [dev]| {
        run(net, dev, DEV)?;
        run(net, iface::LOOPBACK_IFINDEX, "lo")?;
        // Of the messages of one request: the secondary ones go first.
        for host in [1, 2, 3] {
            iface::add_addr(DEV, [10, 78, 5, host], 24);
        }
        let mut body = alloc::vec![AF_INET, 24, 0, 0];
        body.extend_from_slice(&dev.to_ne_bytes());
        put(&mut body, rt::IFA_LOCAL, &[10, 78, 5, 1]);
        let mut request = Vec::new();
        request.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        request.extend_from_slice(&DEL.to_ne_bytes());
        request.extend_from_slice(&rt::NLM_F_REQUEST.to_ne_bytes());
        request.extend_from_slice(&[0; 8]);
        request.extend_from_slice(&body);
        let options = rt::ReplyOptions {
            net_admin: true,
            ..rt::ReplyOptions::default()
        };
        let result = rt::build_replies_and_notifications_in(net, &request, None, options);
        let Ok((_, messages)) = result else {
            return Err("the request is refused");
        };
        let last = |m: &(u32, Vec<u8>)| (kind_of(&m.1), attr(&m.1, 8, rt::IFA_LOCAL).map(|a| a[3]));
        let heard: Vec<_> = messages.iter().map(last).collect();
        if heard != [(DEL, Some(2)), (DEL, Some(3)), (DEL, Some(1))] {
            return Err("not every address that went is told of");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv4_conf",
    the_secondary_addresses_follow_the_primary_one
);
