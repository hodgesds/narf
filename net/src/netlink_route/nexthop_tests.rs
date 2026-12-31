// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`).

//! Next hop objects, as `ip nexthop` asks for them.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::multipath_tests::{with_devices, DEVS};
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::iface::{change_namespace_loopback, set_link_metadata, set_link_state, LoopbackChange};

pub(super) const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
pub(super) const REPLACE: u16 = NLM_F_REPLACE;
const HDR: usize = nexthop::HDR_LEN;

pub(super) const NHA_ID: u16 = 1;
pub(super) const NHA_GROUP: u16 = 2;
pub(super) const NHA_BLACKHOLE: u16 = 4;
pub(super) const NHA_OIF: u16 = 5;
pub(super) const NHA_GATEWAY: u16 = 6;
pub(super) const NHA_FDB: u16 = 11;

pub(super) const ROUTER: [u8; 4] = [192, 0, 2, 1];
pub(super) const ROUTER6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// The body of a request about the object `id`, 0 for none.
pub(super) fn body(family: u8, onlink: bool, id: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    // RTPROT_STATIC, RTNH_F_ONLINK.
    let mut body = alloc::vec![family, 0, 4, 0, if onlink { 4 } else { 0 }, 0, 0, 0];
    if id != 0 {
        push_rtattr(&mut body, NHA_ID, &id.to_ne_bytes());
    }
    for (kind, value) in attrs {
        push_rtattr(&mut body, *kind, value);
    }
    body
}

/// An object through [`ROUTER`] out of the device `oif`.
pub(super) fn via4(id: u32, oif: u32) -> Vec<u8> {
    let oif = oif.to_ne_bytes();
    let attrs = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &ROUTER[..])];
    body(AF_INET, true, id, &attrs)
}

/// An object through [`ROUTER6`] out of the device `oif`.
pub(super) fn via6(id: u32, oif: u32) -> Vec<u8> {
    let oif = oif.to_ne_bytes();
    let attrs = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &ROUTER6[..])];
    body(AF_INET6, false, id, &attrs)
}

/// `struct nexthop_grp` for each number and weight.
pub(super) fn entries(members: &[(u32, u16)]) -> Vec<u8> {
    let mut raw = Vec::new();
    for (id, weight) in members {
        raw.extend_from_slice(&id.to_ne_bytes());
        raw.extend_from_slice(&(weight - 1).to_le_bytes());
        raw.extend_from_slice(&[0; 2]);
    }
    raw
}

pub(super) fn group(id: u32, members: &[(u32, u16)]) -> Vec<u8> {
    body(0, false, id, &[(NHA_GROUP, &entries(members))])
}

pub(super) fn add(net_ns_id: u64, flags: u16, body: &[u8]) -> i32 {
    request_in(net_ns_id, RTM_NEWNEXTHOP, flags, body)
}

pub(super) fn del(net_ns_id: u64, id: u32) -> i32 {
    let mut body = body(0, false, id, &[]);
    // A delete names no protocol.
    body[2] = 0;
    request_in(net_ns_id, RTM_DELNEXTHOP, 0, &body)
}

/// The port of who asks for [`answers`].
pub(super) const PORT: u32 = 77;

/// The answers to a request.
pub(super) fn answers(net_ns_id: u64, msg_type: u16, flags: u16, body: &[u8]) -> Vec<Vec<u8>> {
    let request = frame_message(msg_type, NLM_F_REQUEST | flags, 9, 0, body);
    let options = ReplyOptions {
        net_admin: true,
        portid: PORT,
        ..ReplyOptions::default()
    };
    build_replies_with_options_in(net_ns_id, &request, None, options).unwrap_or_default()
}

/// The object `id` as RTM_GETNEXTHOP shows it.
fn get(net_ns_id: u64, id: u32) -> Option<Vec<u8>> {
    let mut body = body(0, false, id, &[]);
    body[2] = 0;
    let shown = answers(net_ns_id, RTM_GETNEXTHOP, 0, &body).pop()?;
    (shown[4..6] == RTM_NEWNEXTHOP.to_ne_bytes()).then_some(shown)
}

/// The members of the group `id`, as [`entries`] has them.
fn members(net_ns_id: u64, id: u32) -> Option<Vec<u8>> {
    find_rtattr(&get(net_ns_id, id)?, HDR, NHA_GROUP)
}

fn id_of(message: &[u8]) -> u32 {
    let raw = find_rtattr(message, HDR, NHA_ID).and_then(|raw| raw.try_into().ok());
    raw.map_or(0, u32::from_ne_bytes)
}

/// The numbers of the objects that a dump with these attributes lists.
fn listed(net_ns_id: u64, family: u8, attrs: &[(u16, &[u8])]) -> Vec<u32> {
    let mut body = body(family, false, 0, attrs);
    body[2] = 0;
    let messages = answers(net_ns_id, RTM_GETNEXTHOP, NLM_F_DUMP, &body);
    let shown = messages
        .iter()
        .filter(|message| message[4..6] == RTM_NEWNEXTHOP.to_ne_bytes());
    shown.map(|message| id_of(message)).collect()
}

/// An object is shown as it was asked for, has the number of the request or a free
/// one, and says something else only with NLM_F_REPLACE (`insert_nexthop`).
fn an_object_is_kept_by_its_number() -> TestResult {
    const NET: u64 = 0x6e73_7290;
    with_devices(NET, |oifs| {
        if [
            add(NET, CREATE, &via4(5, oifs[0])),
            add(NET, CREATE, &via6(6, oifs[1])),
        ] != [0, 0]
        {
            return Err("an object was refused");
        }
        let Some(shown) = get(NET, 5) else {
            return Err("an object is not shown");
        };
        let attr = |kind: u16| find_rtattr(&shown, HDR, kind);
        // RT_SCOPE_LINK, RTPROT_STATIC, RTNH_F_ONLINK.
        if shown[NLMSG_HDRLEN..NLMSG_HDRLEN + HDR] != [AF_INET, 253, 4, 0, 4, 0, 0, 0]
            || attr(NHA_OIF).as_deref() != Some(&oifs[0].to_ne_bytes()[..])
            || attr(NHA_GATEWAY).as_deref() != Some(&ROUTER[..])
        {
            return Err("an object is not shown as it was given");
        }
        // The numbers behind the last one that was given, which are free.
        let free = |net| {
            let told = answers(net, RTM_NEWNEXTHOP, CREATE | NLM_F_ECHO, &via4(0, oifs[0]));
            told.first().map(|message| id_of(message))
        };
        let given = [free(NET), free(NET), free(NET), free(NET), free(NET)];
        if given != [1, 2, 3, 4, 7].map(Some) {
            return Err("an object without a number did not get the next free one");
        }
        if add(NET, CREATE, &via4(5, oifs[1])) != -EEXIST
            || add(NET, REPLACE, &via4(99, oifs[1])) != -ENOENT
            || add(NET, REPLACE, &via4(0, oifs[1])) != -EINVAL
            || add(NET, REPLACE, &via4(5, oifs[1])) != 0
            || add(NET, REPLACE | NLM_F_CREATE, &via4(99, oifs[1])) != 0
        {
            return Err("NLM_F_REPLACE does not do as in Linux");
        }
        let of_second = get(NET, 5).and_then(|shown| find_rtattr(&shown, HDR, NHA_OIF));
        if of_second.as_deref() != Some(&oifs[1].to_ne_bytes()[..]) {
            return Err("a replaced object says what it said before");
        }
        let second = oifs[1].to_ne_bytes();
        if listed(NET, 0, &[]) != [1, 2, 3, 4, 5, 6, 7, 99]
            || listed(NET, AF_INET6, &[]) != [6]
            || listed(NET, 0, &[(NHA_OIF, &second)]) != [5, 6, 99]
        {
            return Err("a dump does not list the objects that it is asked for");
        }
        if [del(NET, 99), del(NET, 99)] != [0, -ENOENT] || get(NET, 99).is_some() {
            return Err("a deleted object is still there");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_object_is_kept_by_its_number);

/// A namespace that has no room for another object can still have those that it has say
/// something else.
fn an_object_needs_room_once() -> TestResult {
    use crate::nexthop::{held_in, insert, remove_namespace, Config, Info, What};
    const NET: u64 = 0x6e73_7297;
    let ask = |id: u32, replace: bool, what: What, room: usize| {
        let config = Config {
            id,
            protocol: 4,
            replace,
            create: true,
            what,
        };
        insert(NET, config, room, &mut None).err()
    };
    let end = || {
        What::Single(Info {
            net_ns_id: NET,
            family: AF_INET,
            iface: "".into(),
            ifindex: 0,
            gateway: None,
            own_gateway: false,
            onlink: false,
            blackhole: false,
            fdb: true,
            dst_port: 0,
        })
    };
    let group = |ids: &[u32]| What::Group {
        members: ids.iter().map(|id| (*id, 1)).collect(),
        fdb: true,
        hw_stats: false,
        resilient: None,
    };
    let made = [
        ask(1, false, end(), 1),
        ask(2, false, end(), 1),
        ask(3, false, end(), 0),
        ask(1, true, end(), 0),
        ask(10, false, group(&[1]), 1),
        ask(10, false, group(&[1]), 2),
        ask(10, true, group(&[2]), 0),
        ask(10, true, group(&[1, 2]), 0),
        ask(10, true, group(&[1, 2]), 1),
    ];
    let held = held_in(NET);
    remove_namespace(NET);
    const FULL: Option<i32> = Some(narf_lib::errno::ENOMEM as i32);
    if made != [None, None, FULL, None, FULL, None, None, FULL, None] || held != 5 {
        return TestResult::Fail("an object does not take the room that it needs");
    }
    TestResult::Pass
}
kernel_test_in!("net/nexthop", an_object_needs_room_once);

/// What `rtm_to_nh_config` refuses, and with which errno.
fn an_object_that_leads_nowhere_is_refused() -> TestResult {
    const NET: u64 = 0x6e73_7291;
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let blackhole = |id| body(AF_INET, false, id, &[(NHA_BLACKHOLE, &[])]);
        let refused = [
            // No device, one that is not there, a router that no route leads to.
            (body(AF_INET, false, 1, &[]), -EINVAL),
            (via4(1, 9999), -EINVAL),
            (
                body(
                    AF_INET,
                    false,
                    1,
                    &[(NHA_OIF, &oif), (NHA_GATEWAY, &ROUTER)],
                ),
                -ENETUNREACH,
            ),
            // Onlink without a router, half a router, a family without one.
            (body(AF_INET, true, 1, &[(NHA_OIF, &oif)]), -EINVAL),
            (
                body(
                    AF_INET,
                    true,
                    1,
                    &[(NHA_OIF, &oif), (NHA_GATEWAY, &ROUTER[..2])],
                ),
                -EINVAL,
            ),
            (body(0, false, 1, &[(NHA_OIF, &oif)]), -EINVAL),
            // What leads nowhere on purpose has no device; its own, lo, is down.
            (
                body(AF_INET, false, 1, &[(NHA_BLACKHOLE, &[]), (NHA_OIF, &oif)]),
                -EINVAL,
            ),
            (blackhole(1), -(narf_lib::errno::ENETDOWN as i32)),
            // An attribute that no request for one has (NHA_GROUPS).
            (body(AF_INET, false, 1, &[(9, &[])]), -EINVAL),
        ];
        for (request, errno) in &refused {
            if add(NET, CREATE, request) != *errno {
                return Err("an object that leads nowhere is not refused as in Linux");
            }
        }
        if change_namespace_loopback(NET, LoopbackChange::Link(true)) != Ok(true) {
            return Err("lo did not come up");
        }
        if add(NET, CREATE, &blackhole(1)) != 0 {
            return Err("a blackhole was refused");
        }
        // Only a unicast address is a router, one of the reserved ones too.
        let through = |id: u32, router: [u8; 4]| {
            let attrs = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &router[..])];
            add(NET, CREATE, &body(AF_INET, true, id, &attrs))
        };
        let taken = [
            through(3, [224, 0, 0, 1]),
            through(3, [255; 4]),
            through(3, [0, 0, 0, 1]),
            through(3, [240, 0, 0, 1]),
        ];
        if taken != [-EINVAL, -EINVAL, -EINVAL, 0] {
            return Err("an address that is not unicast is a router, or one that is was refused");
        }
        // One that is not of the namespace's own administrator.
        let request = frame_message(
            RTM_NEWNEXTHOP,
            NLM_F_REQUEST | CREATE,
            1,
            0,
            &via4(2, oifs[0]),
        );
        let reply = build_replies_with_options_in(NET, &request, None, ReplyOptions::default());
        let reply = reply.unwrap_or_default();
        let errno = reply
            .first()
            .and_then(|reply| reply.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4));
        if errno != Some(&(-EPERM).to_ne_bytes()[..]) {
            return Err("somebody without CAP_NET_ADMIN made an object");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_object_that_leads_nowhere_is_refused);

/// A group has members that are no groups themselves, each once and with a weight. It
/// loses those that go, and goes with the last (`remove_nh_grp_entry`).
fn a_group_goes_with_its_last_member() -> TestResult {
    const NET: u64 = 0x6e73_7292;
    with_devices(NET, |oifs| {
        for (id, oif) in [(1, oifs[0]), (2, oifs[1]), (3, oifs[1])] {
            if add(NET, CREATE, &via4(id, oif)) != 0 {
                return Err("an object was refused");
            }
        }
        // A weight of more than 256 has its upper half in a byte of its own.
        let three = [(1, 1), (2, 3), (3, 1000)];
        if add(NET, CREATE, &group(10, &three)) != 0 || members(NET, 10) != Some(entries(&three)) {
            return Err("a group is not shown as it was given");
        }
        let mut unused = entries(&[(1, 1)]);
        unused[7] = 1;
        let wide = [0xff; 2];
        let mut heavy = entries(&[(1, 1)]);
        heavy[4..6].copy_from_slice(&wide);
        let fdb = body(AF_INET, false, 4, &[(NHA_FDB, &[]), (NHA_GATEWAY, &ROUTER)]);
        if add(NET, CREATE, &fdb) != 0 {
            return Err("the other end of a tunnel was refused");
        }
        let refused = [
            group(11, &[]),
            group(11, &[(10, 1)]),
            group(11, &[(11, 1)]),
            group(11, &[(1, 1), (77, 1)]),
            group(11, &[(1, 1), (1, 1)]),
            group(11, &[(1, 1), (4, 1)]),
            body(0, false, 11, &[(NHA_GROUP, &entries(&[(1, 1)])[..4])]),
            body(0, false, 11, &[(NHA_GROUP, &unused)]),
            body(0, false, 11, &[(NHA_GROUP, &heavy)]),
            body(AF_INET, false, 11, &[(NHA_GROUP, &entries(&[(1, 1)]))]),
            body(
                0,
                false,
                11,
                &[(NHA_GROUP, &entries(&[(1, 1)])), (NHA_BLACKHOLE, &[])],
            ),
        ];
        if refused.iter().any(|body| add(NET, CREATE, body) != -EINVAL) {
            return Err("a group that makes no sense was taken");
        }
        // One kind does not take the place of the other.
        if add(NET, REPLACE, &group(1, &[(2, 1)])) != -EINVAL
            || add(NET, REPLACE, &via4(10, oifs[0])) != -EINVAL
        {
            return Err("a group and an object that is none were taken for each other");
        }
        if add(NET, REPLACE, &group(10, &[(1, 2), (2, 2)])) != 0
            || add(NET, CREATE, &group(12, &[(2, 1)])) != 0
        {
            return Err("a group was not replaced");
        }
        let mut gone = body(0, false, 2, &[]);
        gone[2] = 0;
        let told = answers(NET, RTM_DELNEXTHOP, NLM_F_ECHO, &gone);
        let told: Vec<(u16, u32)> = told
            .iter()
            .map(|m| (u16::from_ne_bytes([m[4], m[5]]), id_of(m)))
            .collect();
        let want = [
            (RTM_DELNEXTHOP, 2),
            (RTM_DELNEXTHOP, 12),
            (RTM_NEWNEXTHOP, 10),
        ];
        if told != want {
            return Err("the listeners are not told what became of the groups");
        }
        if members(NET, 10) != Some(entries(&[(1, 2)])) || get(NET, 12).is_some() {
            return Err("a group has a member that is gone");
        }
        // NHA_GROUPS.
        if listed(NET, 0, &[(9, &[])]) != [10] {
            return Err("a dump of the groups has something else");
        }
        if del(NET, 10) != 0 || get(NET, 1).is_none() || crate::nexthop::held_in(NET) != 3 {
            return Err("a group took its members with it");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_group_goes_with_its_last_member);

/// `nh_netdev_event`: an object goes when its device is set down, loses its carrier or
/// is gone, and the last ones with their namespace.
fn an_object_goes_with_its_device() -> TestResult {
    const NET: u64 = 0x6e73_7293;
    let result = with_devices(NET, |oifs| {
        let make = || {
            let made = [
                add(NET, CREATE, &via4(1, oifs[0])),
                add(NET, CREATE, &via6(2, oifs[1])),
                add(NET, CREATE, &group(3, &[(1, 1), (2, 1)])),
            ];
            made == [0; 3]
        };
        if !make() {
            return Err("objects were refused");
        }
        set_link_state(DEVS[0], false);
        if listed(NET, 0, &[]) != [2, 3] || members(NET, 3) != Some(entries(&[(2, 1)])) {
            return Err("an object outlived the state of its device");
        }
        if add(NET, CREATE, &via4(1, oifs[0])) != -(narf_lib::errno::ENETDOWN as i32) {
            return Err("an object out of a device that is down was taken");
        }
        set_link_state(DEVS[0], true);
        if del(NET, 3) != 0 || del(NET, 2) != 0 || !make() {
            return Err("the objects were not made again");
        }
        set_link_metadata(DEVS[1], false, None, None);
        crate::iface::linkwatch_run_queue();
        if listed(NET, 0, &[]) != [1, 3] {
            return Err("an object outlived the carrier of its device");
        }
        set_link_metadata(DEVS[1], true, None, None);
        let dellink = link_ops::rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink);
        dellink.ok_or("dummy dellink")?(DEVS[0]).map_err(|_| "a device was not deleted")?;
        if !listed(NET, 0, &[]).is_empty() || crate::nexthop::held_in(NET) != 0 {
            return Err("an object or a group outlived its device");
        }
        if add(NET, CREATE, &via4(1, oifs[1])) != 0 {
            return Err("an object was refused");
        }
        Ok(())
    });
    if crate::nexthop::held_in(NET) != 0 {
        return TestResult::Fail("an object outlived its namespace");
    }
    result
}
kernel_test_in!("net/nexthop", an_object_goes_with_its_device);

/// An address behind a tunnel leads to a group of ends (NDA_NH_ID), each flow to one of
/// them and to the port of that, and goes with the group (`vxlan_fdb_nh_update`,
/// `vxlan_fdb_nh_path_select`, `vxlan_nexthop_event`).
fn an_address_behind_a_tunnel_goes_with_its_group() -> TestResult {
    use crate::vxlan::{object, IFLA_VXLAN_ID, IFLA_VXLAN_PORT};
    const NET: u64 = 0x6e73_729d;
    const DEV: &str = "nhvxlan0";
    const NDA_NH_ID: u16 = 13;
    const OTHER: [u8; 4] = [192, 0, 2, 2];
    let mac = |i: u8| [0x02, 0, 0, 0xfd, 0, i];
    let run = || -> Result<(), &'static str> {
        let mut data = Vec::new();
        push_rtattr(&mut data, IFLA_VXLAN_ID, &77u32.to_ne_bytes());
        push_rtattr(&mut data, IFLA_VXLAN_PORT, &4789u16.to_be_bytes());
        let ops = link_ops::rtnl_link_ops_get("vxlan").ok_or("no vxlan kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(DEV),
            net_ns_id: NET,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, Some(&data)).map_err(|_| "no vxlan device")?;
        let ifindex = crate::iface::ifindex_of(DEV).ok_or("no vxlan device")?;
        const FLAG: &[u8] = &[];
        let port = 4790u16.to_be_bytes();
        let end = |family: u8, id: u32, router: &[u8], more: &[(u16, &[u8])]| {
            let mut attrs = alloc::vec![(NHA_FDB, FLAG), (NHA_GATEWAY, router)];
            attrs.extend_from_slice(more);
            add(NET, CREATE, &body(family, false, id, &attrs))
        };
        let group = |id: u32, members: &[(u32, u16)]| {
            let members = entries(members);
            let attrs = [(NHA_GROUP, &members[..]), (NHA_FDB, FLAG)];
            add(NET, CREATE, &body(0, false, id, &attrs))
        };
        const NHA_DST_PORT: u16 = 18;
        let made = [
            end(AF_INET, 1, &ROUTER, &[]),
            end(AF_INET, 2, &OTHER, &[(NHA_DST_PORT, &port)]),
            end(AF_INET6, 3, &ROUTER6, &[]),
            end(AF_INET, 4, &ROUTER, &[(NHA_DST_PORT, &[0; 2])]),
            group(10, &[(1, 1), (2, 1)]),
            group(11, &[(3, 1)]),
        ];
        if made != [0, 0, 0, -(narf_lib::errno::ERANGE as i32), 0, 0] {
            return Err("the ends of tunnels are not taken as in Linux");
        }
        let shown = get(NET, 2).ok_or("an object is not shown")?;
        // RT_SCOPE_LINK.
        if find_rtattr(&shown, HDR, NHA_DST_PORT).as_deref() != Some(&port[..])
            || shown[NLMSG_HDRLEN + 1] != 253
        {
            return Err("the port of an end is not shown");
        }
        let ask = |msg_type: u16, flags: u16, mac: [u8; 6], attrs: &[(u16, &[u8])]| {
            let mut body = alloc::vec![dump::AF_BRIDGE, 0, 0, 0];
            body.extend_from_slice(&ifindex.to_ne_bytes());
            // NUD_PERMANENT, NTF_SELF.
            body.extend_from_slice(&[0x80, 0, 2, 0]);
            push_rtattr(&mut body, NDA_LLADDR, &mac);
            for (kind, value) in attrs {
                push_rtattr(&mut body, *kind, value);
            }
            request_in(NET, msg_type, flags, &body)
        };
        let through = |id: u32| id.to_ne_bytes();
        let new = |flags: u16, i: u8, id: u32| {
            let id = through(id);
            ask(RTM_NEWNEIGH, flags, mac(i), &[(NDA_NH_ID, &id)])
        };
        let ten = through(10);
        let both = [(NDA_NH_ID, &ten[..]), (NDA_DST, &ROUTER[..])];
        let refused = [
            ask(RTM_NEWNEIGH, CREATE, mac(1), &both),
            new(CREATE, 1, 9),
            new(CREATE, 1, 1),
            new(CREATE, 1, 11),
            new(0, 1, 10),
        ];
        let family = -(narf_lib::errno::EAFNOSUPPORT as i32);
        if refused != [-EINVAL, -EINVAL, -EINVAL, family, -ENOENT] {
            return Err("an address leads to an object that is no group of ends");
        }
        let taken = [
            new(CREATE, 1, 10),
            new(CREATE, 1, 10),
            ask(RTM_NEWNEIGH, CREATE, mac(2), &[(NDA_DST, &ROUTER)]),
            new(NLM_F_CREATE | NLM_F_REPLACE, 2, 10),
        ];
        if taken != [0, -EEXIST, 0, -EOPNOTSUPP] {
            return Err("an address does not lead to its group");
        }
        if object::entries(DEV) != [(mac(1), 10, 0x80)] {
            return Err("the entries of a device are not as they were given");
        }
        // Each flow, here by its UDP port, has one of the two.
        let mut seen = [0u32; 2];
        for i in 0..1000u16 {
            let mut frame = [0u8; 42];
            frame[12..15].copy_from_slice(&[0x08, 0, 0x45]);
            frame[16..18].copy_from_slice(&28u16.to_be_bytes());
            frame[23] = 17;
            frame[26..34].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            frame[34..36].copy_from_slice(&(1000 + i).to_be_bytes());
            match object::select(NET, 10, &frame) {
                Some((end, None)) if end.v4() == Some(ROUTER) => seen[0] += 1,
                Some((end, Some(4790))) if end.v4() == Some(OTHER) => seen[1] += 1,
                _ => return Err("a frame goes to no end of the group"),
            }
        }
        if seen.iter().any(|count| *count < 300) {
            return Err("the ends do not share the flows");
        }
        // With NUD_REACHABLE it goes when it was not seen for long.
        let changed = object::add(DEV, mac(1), 10, NUD_REACHABLE, 0, &mut None);
        if changed != Ok(()) || object::entries(DEV) != [(mac(1), 10, NUD_REACHABLE)] {
            return Err("an entry does not take the state of a request");
        }
        crate::vxlan::vxlan_tick(crate::l2_fdb::now_ms() + 1_000_000);
        if !object::entries(DEV).is_empty() || new(CREATE, 1, 10) != 0 {
            return Err("an entry that is not permanent does not age");
        }
        if del(NET, 10) != 0 || !object::entries(DEV).is_empty() {
            return Err("an address outlived its group");
        }
        Ok(())
    };
    crate::create_network_namespace(NET);
    let result = run();
    crate::release_network_namespace(NET);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "net/nexthop",
    an_address_behind_a_tunnel_goes_with_its_group
);

/// An object through an address of this host is shown with the scope of the route to that,
/// one through another host with that of the link (`fib_check_nh_v4_gw`).
fn an_object_through_an_own_address_has_its_scope() -> TestResult {
    const NET: u64 = 0x6e73_72a0;
    const OWN: [u8; 4] = [10, 9, 8, 7];
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let mut address = alloc::vec![AF_INET, 24, 0, 0];
        address.extend_from_slice(&oif);
        push_rtattr(&mut address, IFA_LOCAL, &OWN);
        if request_in(NET, RTM_NEWADDR, CREATE, &address) != 0 {
            return Err("an address was refused");
        }
        let scope = |id: u32, gateway: &[u8; 4]| {
            let attrs = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &gateway[..])];
            let made = add(NET, CREATE, &body(AF_INET, false, id, &attrs));
            let shown = get(NET, id).map(|message| message[NLMSG_HDRLEN + 1]);
            (made, shown)
        };
        // RT_SCOPE_HOST, RT_SCOPE_LINK.
        if scope(1, &OWN) != (0, Some(254)) || scope(2, &[10, 9, 8, 1]) != (0, Some(253)) {
            return Err("an object does not have the scope of the way to its gateway");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/nexthop",
    an_object_through_an_own_address_has_its_scope
);

/// The packets of each member of a group are counted and shown to those who ask for them,
/// and with NHA_HW_STATS_ENABLE that no device counts its own (`nla_put_nh_group_stats`).
/// An object that is no group has no such setting.
fn a_group_counts_the_packets_of_its_members() -> TestResult {
    const NET: u64 = 0x6e73_72a1;
    const NHA_OP_FLAGS: u16 = 14;
    const NHA_GROUP_STATS: u16 = 15;
    const NHA_HW_STATS_ENABLE: u16 = 16;
    const NHA_HW_STATS_USED: u16 = 17;
    const NESTED: u16 = 1 << 15;
    let shown = |op_flags: u32| {
        let mut body = body(0, false, 10, &[(NHA_OP_FLAGS, &op_flags.to_ne_bytes())]);
        body[2] = 0;
        answers(NET, RTM_GETNEXTHOP, 0, &body).pop()
    };
    let word = |value: u32| Some(value.to_ne_bytes().to_vec());
    with_devices(NET, |oifs| {
        let on = 1u32.to_ne_bytes();
        let members = entries(&[(1, 1), (2, 1)]);
        let counting = [(NHA_GROUP, &members[..]), (NHA_HW_STATS_ENABLE, &on[..])];
        let oif = oifs[0].to_ne_bytes();
        let single = [(NHA_OIF, &oif[..]), (NHA_HW_STATS_ENABLE, &on[..])];
        let made = [
            add(NET, CREATE, &via4(1, oifs[0])),
            add(NET, CREATE, &via4(2, oifs[1])),
            add(NET, CREATE, &body(0, false, 10, &counting)),
            add(NET, CREATE, &body(AF_INET, false, 3, &single)),
        ];
        if made != [0, 0, 0, -EINVAL] {
            return Err("statistics of a group were refused, or taken for an object that is none");
        }
        let group = crate::nexthop::find(NET, 10).ok_or("no group")?;
        // The first member has the lower half of the hashes.
        for hash in [0, 1, 2, u32::MAX >> 1] {
            group.shape.select(None, false, || hash);
        }
        let mut counts = Vec::new();
        for (id, packets) in [(1u32, 3u32), (2, 1)] {
            let mut entry = Vec::new();
            for (kind, value) in [(1, id), (2, packets), (3, 0)] {
                push_rtattr(&mut entry, kind, &value.to_ne_bytes());
            }
            push_rtattr(&mut counts, 1 | NESTED, &entry);
        }
        let (plain, asked) = (shown(0), shown(3));
        let of = |message: &Option<Vec<u8>>, kind: u16| {
            let message = message.as_ref();
            message.and_then(|message| find_rtattr(message, HDR, kind))
        };
        if plain.is_none() || of(&plain, NHA_GROUP_STATS | NESTED).is_some() {
            return Err("statistics are shown to those who did not ask");
        }
        if of(&asked, NHA_GROUP_STATS | NESTED) != Some(counts)
            || of(&asked, NHA_HW_STATS_ENABLE) != word(1)
            || of(&asked, NHA_HW_STATS_USED) != word(0)
        {
            return Err("the packets of the members are not shown as they were counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_group_counts_the_packets_of_its_members);

/// `nla_put_nh_group_stats`: a request for the statistics of a group that has more
/// members than an attribute has room for is `EMSGSIZE`, and so ends a dump. Without the
/// statistics the group is shown.
fn statistics_that_do_not_fit_are_refused() -> TestResult {
    const NET: u64 = 0x6e73_72a5;
    const MEMBERS: u32 = 2400;
    const NHA_GROUPS: u16 = 9;
    const NHA_OP_FLAGS: u16 = 14;
    const NOTHING: &[u8] = &[];
    // NHA_OP_FLAG_DUMP_STATS and NHA_OP_FLAG_DUMP_HW_STATS.
    let both = 3u32.to_ne_bytes();
    let stats = (NHA_OP_FLAGS, &both[..]);
    let ask = |attrs: &[(u16, &[u8])], id: u32, flags: u16| {
        let mut body = body(0, false, id, attrs);
        body[2] = 0;
        answers(NET, RTM_GETNEXTHOP, flags, &body)
    };
    // The errno behind the header of an NLMSG_ERROR or an NLMSG_DONE.
    let errno_of = |message: Option<&Vec<u8>>| {
        let raw = message.and_then(|m| m.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4));
        raw.and_then(|raw| raw.try_into().ok())
            .map(i32::from_ne_bytes)
    };
    let too_long = Some(-(narf_lib::errno::EMSGSIZE as i32));
    with_devices(NET, |_| {
        let ends: Vec<(u32, u16)> = (1..=MEMBERS).map(|id| (id, 1)).collect();
        for (id, _) in &ends {
            let ip = (0x0a00_0000 | id).to_be_bytes();
            let attrs = [(NHA_FDB, NOTHING), (NHA_GATEWAY, &ip[..])];
            if add(NET, CREATE, &body(AF_INET, false, *id, &attrs)) != 0 {
                return Err("the end of a tunnel was refused");
            }
        }
        let all = entries(&ends);
        let attrs = [(NHA_GROUP, &all[..]), (NHA_FDB, NOTHING)];
        if add(NET, CREATE, &body(0, false, 9000, &attrs)) != 0 {
            return Err("a large group was refused");
        }
        let shown = ask(&[], 9000, 0);
        let shown = shown.first().and_then(|m| find_rtattr(m, HDR, NHA_GROUP));
        if shown.as_ref() != Some(&all) {
            return Err("a large group is not shown");
        }
        if errno_of(ask(&[stats], 9000, 0).first()) != too_long {
            return Err("statistics that do not fit are not refused");
        }
        if errno_of(ask(&[(NHA_GROUPS, NOTHING), stats], 0, NLM_F_DUMP).last()) != too_long {
            return Err("a dump leaves out statistics that do not fit");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", statistics_that_do_not_fit_are_refused);
