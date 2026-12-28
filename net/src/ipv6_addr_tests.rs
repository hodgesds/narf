// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 addresses as rtnetlink configures and shows them, the choice of a source among
//! them, and what routers advertise beside prefixes (net/ipv6/{addrconf,addrlabel,ndisc,
//! route}.c): each test has a network namespace of its own and ends it.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::ipv6::addrs::{self, AddrState, Ifa6Config, Ipv6IfAddr};
use crate::netlink_route::{self as rt, addrlabel, ReplyOptions, AF_INET6};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x01];

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// Run `body` with the network namespace `net_ns_id`, which has the devices `names`, and
/// their numbers.
fn with_devices<const N: usize>(
    net_ns_id: u64,
    names: [&str; N],
    body: impl FnOnce(u64, [u32; N]) -> Outcome,
) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    for name in names {
        iface::register(name, MAC, discard);
        iface::set_net_ns(name, net_ns_id);
    }
    let numbers = names.map(|name| iface::ifindex_of(name).unwrap_or(0));
    let outcome = body(net_ns_id, numbers);
    for name in names {
        iface::unregister(name);
    }
    crate::release_network_namespace(net_ns_id);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Append the attribute `kind`.
fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    body.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// The replies to a request of somebody who has CAP_NET_ADMIN over the namespace, on a
/// socket with `NETLINK_GET_STRICT_CHK` where `strict`.
fn ask(net: u64, msg_type: u16, flags: u16, strict: bool, body: &[u8]) -> Vec<Vec<u8>> {
    let mut request = Vec::new();
    request.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    request.extend_from_slice(&msg_type.to_ne_bytes());
    request.extend_from_slice(&(rt::NLM_F_REQUEST | flags).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(body);
    let options = ReplyOptions {
        net_admin: true,
        ext_ack: true,
        strict_check: strict,
        ..ReplyOptions::default()
    };
    rt::build_replies_with_options_in(net, &request, None, options).unwrap_or_default()
}

/// The errno of a request that asks for an acknowledgement, 0 for success.
fn change(net: u64, msg_type: u16, flags: u16, body: &[u8]) -> i32 {
    let replies = ask(net, msg_type, flags | rt::NLM_F_ACK, false, body);
    replies.first().map_or(i32::MIN, |reply| error_of(reply))
}

/// The errno that a reply says, 0 for an acknowledgement and for an answer.
fn error_of(reply: &[u8]) -> i32 {
    if reply.get(4..6) != Some(&rt::NLMSG_ERROR.to_ne_bytes()[..]) {
        return 0;
    }
    let raw = reply.get(16..20).and_then(|raw| raw.first_chunk::<4>());
    raw.map_or(i32::MIN, |raw| -i32::from_ne_bytes(*raw))
}

/// The payload of attribute `kind` behind the `head` bytes of the family's header.
fn attr(message: &[u8], head: usize, kind: u16) -> Option<&[u8]> {
    let mut rest = message.get(rt::NLMSG_HDRLEN + head..)?;
    loop {
        let len = usize::from(u16::from_ne_bytes([*rest.first()?, *rest.get(1)?]));
        let found = u16::from_ne_bytes([*rest.get(2)?, *rest.get(3)?]) & 0x3fff;
        let payload = rest.get(4..len)?;
        if found == kind {
            return Some(payload);
        }
        rest = rest.get(rt::rta_align(len)..)?;
    }
}

fn word(message: &[u8], head: usize, kind: u16) -> Option<u32> {
    let raw = attr(message, head, kind)?;
    Some(u32::from_ne_bytes(*raw.first_chunk::<4>()?))
}

fn address(text: &str) -> [u8; 16] {
    let addr = text.parse::<core::net::Ipv6Addr>();
    addr.map_or([0; 16], |addr| addr.octets())
}

const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ESRCH: i32 = 3;

/// `struct ifaddrlblmsg`, IFAL_ADDRESS and IFAL_LABEL.
fn label_request(prefix: &str, len: u8, ifindex: u32, label: Option<u32>) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET6, 0, len, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&[0; 4]);
    put(&mut body, 1, &address(prefix));
    if let Some(label) = label {
        put(&mut body, 2, &label.to_ne_bytes());
    }
    body
}

/// `ip6addrlbl_newdel`, `__ipv6_addr_label`: a label may be for one device alone, which
/// comes before that for every one with a prefix of the same length. One that is there is
/// replaced only on demand, and a namespace has as many as its memory allows.
fn a_label_may_be_for_one_device() -> TestResult {
    const NET: u64 = 0x7636_0020;
    const NEW: u16 = 72;
    const DEL: u16 = 73;
    with_devices(NET, ["v6lbl-a", "v6lbl-b"], |net, [first, second]| {
        let own = address("fd00:77::1");
        let labels = || [0, first, second].map(|dev| addrlabel::label_of(net, &own, dev));
        let add = |len: u8, dev: u32, label: u32, flags: u16| {
            change(
                net,
                NEW,
                flags,
                &label_request("fd00:77::", len, dev, Some(label)),
            )
        };
        if add(32, first, 99, 0) != 0 || labels() != [5, 99, 5] {
            return Err("a label for one device is not that device's alone");
        }
        if add(32, 0, 98, 0) != 0 || labels() != [98, 99, 98] {
            return Err("a label for every device hides that of one");
        }
        if add(32, first, 97, 0) != EEXIST || add(32, 0, 97, 0) != EEXIST {
            return Err("an entry was added twice");
        }
        if add(32, first, 97, rt::NLM_F_REPLACE) != 0 || labels() != [98, 97, 98] {
            return Err("NLM_F_REPLACE did not replace the entry of the device");
        }
        if add(48, 0, 96, 0) != 0 || labels() != [96; 3] {
            return Err("a longer prefix does not come first");
        }
        // No such device; the label that means none; a part of the mapped addresses.
        if add(32, 0x7fff_fff0, 1, 0) != EINVAL || add(33, 0, u32::MAX, 0) != EINVAL {
            return Err("a device that is not there, or no label, was taken");
        }
        let mapped = label_request("::ffff:10.0.0.0", 104, 0, Some(1));
        if change(net, NEW, 0, &mapped) != EINVAL {
            return Err("a prefix within the mapped addresses was taken");
        }
        if addrlabel::label_of(0, &own, 0) != 5 {
            return Err("a label reached another namespace");
        }
        let del = |len: u8, dev: u32, label: Option<u32>| {
            change(net, DEL, 0, &label_request("fd00:77::", len, dev, label))
        };
        if del(48, 0, None) != EINVAL || del(48, second, Some(0)) != ESRCH {
            return Err("a request without a label, or for another device, deleted one");
        }
        if del(48, 0, Some(0)) != 0 || labels() != [98, 97, 98] {
            return Err("an entry was not deleted");
        }
        // More than a table with a fixed size had room for.
        for n in 0..200u16 {
            let mut prefix = address("fd01::");
            prefix[4..6].copy_from_slice(&n.to_be_bytes());
            let mut body = alloc::vec![AF_INET6, 0, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            put(&mut body, 1, &prefix);
            put(&mut body, 2, &(1000 + u32::from(n)).to_ne_bytes());
            if change(net, NEW, 0, &body) != 0 {
                return Err("a namespace has no room for its labels");
            }
        }
        if addrlabel::label_of(net, &address("fd01:0:c7::9"), second) != 1199 {
            return Err("one of many labels was not found");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", a_label_may_be_for_one_device);

/// `ip6addrlbl_dump`, `ip6addrlbl_get`: the longest prefixes first, those of a device
/// before those of all, each with its device and the generation of the table.
fn labels_are_listed_in_their_order() -> TestResult {
    const NET: u64 = 0x7636_0021;
    const NEW: u16 = 72;
    const GET: u16 = 74;
    with_devices(NET, ["v6lbl-c"], |net, [dev]| {
        let one = label_request("fd00:77::", 32, dev, Some(99));
        if change(net, NEW, 0, &one) != 0 {
            return Err("setup: no label for a device");
        }
        let listed = ask(
            net,
            GET,
            rt::NLM_F_DUMP,
            true,
            &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        // The length of the prefix, the device and the label.
        let shown: Vec<(u8, u32, Option<u32>)> = listed
            .iter()
            .filter(|m| m[4..6] == NEW.to_ne_bytes())
            .map(|m| {
                let ifindex = u32::from_ne_bytes([m[20], m[21], m[22], m[23]]);
                (m[18], ifindex, word(m, 12, 2))
            })
            .collect();
        let expected = [
            (128, 0, Some(0)),
            (96, 0, Some(3)),
            (96, 0, Some(4)),
            (32, dev, Some(99)),
            (32, 0, Some(6)),
            (28, 0, Some(7)),
            (16, 0, Some(12)),
            (16, 0, Some(2)),
            (10, 0, Some(11)),
            (7, 0, Some(5)),
            (0, 0, Some(1)),
        ];
        if shown != expected {
            return Err("the labels are not listed as Linux lists them");
        }
        // `ifal_seq`: ten defaults, and the one for the device.
        if listed
            .first()
            .is_none_or(|m| m[24..28] != 11u32.to_ne_bytes())
        {
            return Err("a message has not the generation of the table");
        }
        let get = |addr: &str, len: u8, dev: u32| {
            let replies = ask(net, GET, 0, true, &label_request(addr, len, dev, None));
            let reply = replies.first().cloned().unwrap_or_default();
            (error_of(&reply), word(&reply, 12, 2))
        };
        if get("fd00:77::1", 128, dev) != (0, Some(99)) || get("fd00:77::1", 128, 0) != (0, Some(5))
        {
            return Err("a request for an address has not the label of its device");
        }
        if get("fd00:77::1", 64, 0) != (EINVAL, None) || get("::", 128, 0x7fff_fff0).0 != EINVAL {
            return Err("a prefix, or a device that is not there, was asked for");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", labels_are_listed_in_their_order);

/// Give `iface` the address `addr`/64, which is in use at once.
fn give(net: u64, iface: &str, addr: [u8; 16], temporary: bool) {
    let bound = Ipv6IfAddr {
        iface: iface.into(),
        addr,
        prefix_len: 64,
        state: AddrState::Preferred,
        scope: addrs::scope_of(&addr),
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary,
    };
    addrs::add_in(net, bound);
}

/// `ipv6_get_saddr_eval`: a socket's preferences for temporary, public and care-of
/// addresses come before `use_tempaddr` and before a home address; of equal addresses the
/// newest is taken, and `::1` where none reaches the destination.
fn a_source_is_chosen_by_the_preferences() -> TestResult {
    const NET: u64 = 0x7636_0022;
    const TMP: u32 = addrs::PREFER_SRC_TMP;
    const PUBLIC: u32 = addrs::PREFER_SRC_PUBLIC;
    const COA: u32 = addrs::PREFER_SRC_COA;
    with_devices(NET, ["v6src-a"], |net, [_]| {
        let dst = address("2001:db8::ff");
        let source = |prefs| addrs::source_preferring(net, "v6src-a", &dst, prefs);
        let _ = iface::change_namespace_loopback(net, iface::LoopbackChange::Link(true));
        if source(0) != Some(addrs::LOOPBACK) {
            return Err("without another address the source is not ::1");
        }
        let [public, temporary, home] = [1, 2, 3].map(|host| {
            let mut addr = address("2001:db8::");
            addr[15] = host;
            addr
        });
        give(net, "v6src-a", public, false);
        give(net, "v6src-a", temporary, true);
        if [0, PUBLIC, TMP].map(source) != [Some(public), Some(public), Some(temporary)] {
            return Err("the preferences do not choose between public and temporary");
        }
        let key = narf_lib::sysctl::ipv6::Key::UseTempaddr;
        narf_lib::sysctl::ipv6::set_device_in(net, "v6src-a", key, 2);
        if [0, PUBLIC, TMP].map(source) != [Some(temporary), Some(public), Some(temporary)] {
            return Err("the preferences do not come before use_tempaddr");
        }
        let config = Ifa6Config {
            flags: addrs::IFA_F_HOMEADDRESS | addrs::IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, "v6src-a", home, 64, config).is_err() {
            return Err("setup: no home address");
        }
        if [0, COA, COA | PUBLIC].map(source) != [Some(home), Some(temporary), Some(public)] {
            return Err("a care-of address is not preferred on demand alone");
        }
        let newest = address("2001:db8::4");
        give(net, "v6src-a", newest, false);
        if source(COA | PUBLIC) != Some(newest) {
            return Err("of equal addresses the newest was not taken");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", a_source_is_chosen_by_the_preferences);
