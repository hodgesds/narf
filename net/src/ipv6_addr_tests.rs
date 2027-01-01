// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 addresses as rtnetlink configures and shows them, the choice of a source among
//! them, and what routers advertise beside prefixes (net/ipv6/{addrconf,addrlabel,ndisc,
//! route}.c): each test has a network namespace of its own and ends it.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::ipv6::addrs::{self, AddrState, Ifa6Config, Ipv6IfAddr};
use crate::ipv6::{conf, ndp, route, slaac};
use crate::netlink_route::{self as rt, addrlabel, netconf, ReplyOptions, AF_INET6};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x01];

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// Run `body` with the network namespace `net_ns_id`, which has the devices `names`, and
/// their numbers.
pub(crate) fn with_devices<const N: usize>(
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
pub(crate) fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    body.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// The replies to a request of somebody who has CAP_NET_ADMIN over the namespace, on a
/// socket with `NETLINK_GET_STRICT_CHK` where `strict`.
pub(crate) fn ask(net: u64, msg_type: u16, flags: u16, strict: bool, body: &[u8]) -> Vec<Vec<u8>> {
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
pub(crate) fn change(net: u64, msg_type: u16, flags: u16, body: &[u8]) -> i32 {
    let replies = ask(net, msg_type, flags | rt::NLM_F_ACK, false, body);
    replies.first().map_or(i32::MIN, |reply| error_of(reply))
}

/// The errno that a reply says, 0 for an acknowledgement and for an answer.
pub(crate) fn error_of(reply: &[u8]) -> i32 {
    if reply.get(4..6) != Some(&rt::NLMSG_ERROR.to_ne_bytes()[..]) {
        return 0;
    }
    let raw = reply.get(16..20).and_then(|raw| raw.first_chunk::<4>());
    raw.map_or(i32::MIN, |raw| -i32::from_ne_bytes(*raw))
}

/// The payload of attribute `kind` behind the `head` bytes of the family's header.
pub(crate) fn attr(message: &[u8], head: usize, kind: u16) -> Option<&[u8]> {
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

pub(crate) fn word(message: &[u8], head: usize, kind: u16) -> Option<u32> {
    let raw = attr(message, head, kind)?;
    Some(u32::from_ne_bytes(*raw.first_chunk::<4>()?))
}

fn address(text: &str) -> [u8; 16] {
    let addr = text.parse::<core::net::Ipv6Addr>();
    addr.map_or([0; 16], |addr| addr.octets())
}

const EEXIST: i32 = 17;
pub(crate) const EINVAL: i32 = 22;
const ESRCH: i32 = 3;
pub(crate) const ENODEV: i32 = 19;
pub(crate) const EOPNOTSUPP: i32 = 95;
const EADDRNOTAVAIL: i32 = 99;

const SECOND_NS: u64 = 1_000_000_000;

/// The messages of the kernel's own while a test listens, with their namespace.
static TOLD: IrqSafeSpinLock<Vec<(u64, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn hear(net_ns_id: u64, _groups: u32, message: &[u8]) {
    TOLD.lock().push((net_ns_id, message.to_vec()));
}

/// What the listeners of the namespace are told while `body` runs.
pub(crate) fn told(net: u64, body: impl FnOnce()) -> Vec<Vec<u8>> {
    TOLD.lock().clear();
    let prior = rt::install_event_sink(hear);
    body();
    match prior {
        Some(prior) => {
            rt::install_event_sink(prior);
        }
        None => rt::clear_event_sink(),
    }
    let mut messages = core::mem::take(&mut *TOLD.lock());
    messages.retain(|(ns, _)| *ns == net);
    messages.into_iter().map(|(_, message)| message).collect()
}

/// `nlmsg_type`.
pub(crate) fn kind_of(message: &[u8]) -> u16 {
    u16::from_ne_bytes([message[4], message[5]])
}

/// The types of those of `messages` that have `part`, a prefix or an address.
fn kinds_with(messages: &[Vec<u8>], part: &[u8]) -> Vec<u16> {
    let about = messages
        .iter()
        .filter(|m| m.windows(part.len()).any(|bytes| bytes == part));
    about.map(|m| kind_of(m)).collect()
}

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
        set_conf(net, "v6src-a", Key::UseTempaddr, 2);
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

/// `struct ifaddrmsg`, and the attributes `attrs`.
fn addr_request(len: u8, ifindex: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = alloc::vec![AF_INET6, len, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    for (kind, payload) in attrs {
        put(&mut body, *kind, payload);
    }
    body
}

/// IFA_FLAGS with IFA_F_NODAD: the address is in use at once.
const NODAD: (u16, &[u8]) = (rt::IFA_FLAGS, &2u32.to_ne_bytes());

/// `extract_addr`, `__ipv6_ifa_notify`, `inet6_addr_modify`: beside another IFA_LOCAL,
/// IFA_ADDRESS is the peer, which is on the link while the address is in use, with its
/// metric.
fn a_peer_is_on_the_link_with_its_address() -> TestResult {
    const NET: u64 = 0x7636_0023;
    with_devices(NET, ["v6peer-a"], |net, [dev]| {
        iface::set_link_state("v6peer-a", true);
        let [own, first, second] = ["fd00:78::1", "fd00:78::2", "fd00:78::3"].map(address);
        let request = |peer: Option<&[u8; 16]>, metric: u32| {
            let metric = metric.to_ne_bytes();
            let mut attrs = alloc::vec![(rt::IFA_LOCAL, &own[..]), NODAD];
            attrs.extend(peer.map(|peer| (rt::IFA_ADDRESS, &peer[..])));
            if metric != [0; 4] {
                attrs.push((rt::IFA_RT_PRIORITY, &metric[..]));
            }
            addr_request(128, dev, &attrs)
        };
        // The metric of the route to each.
        let routes = || {
            [own, first, second].map(|to| {
                let routes = route::list_prefix_in(net, &to, 128);
                routes.first().map(|route| route.metric)
            })
        };
        let mut added = i32::MIN;
        let messages = told(net, || {
            added = change(net, rt::RTM_NEWADDR, 0, &request(Some(&first), 0));
        });
        let kinds_told = kinds_with(&messages, &own[..8]);
        if added != 0 || routes() != [Some(256), Some(256), None] {
            return Err("an address with a peer did not bring its two routes");
        }
        if kinds_told != [rt::RTM_NEWROUTE, rt::RTM_NEWADDR, rt::RTM_NEWROUTE] {
            return Err("the address and its routes were not told of in order");
        }
        let shown = || {
            let listed = ask(net, rt::RTM_GETADDR, rt::NLM_F_DUMP, false, &[AF_INET6]);
            let ours = |m: &&Vec<u8>| attr(m, 8, rt::IFA_LOCAL) == Some(&own[..]);
            let found = listed.iter().find(ours)?;
            let peer = attr(found, 8, rt::IFA_ADDRESS)?
                .first_chunk::<16>()
                .copied();
            Some((peer?, word(found, 8, rt::IFA_RT_PRIORITY)))
        };
        if shown() != Some((first, None)) {
            return Err("a listing has not the peer in IFA_ADDRESS");
        }
        let replace = |peer: Option<&[u8; 16]>, metric: u32| {
            let request = request(peer, metric);
            change(net, rt::RTM_NEWADDR, rt::NLM_F_REPLACE, &request)
        };
        if replace(Some(&second), 60) != 0 || routes() != [Some(60), None, Some(60)] {
            return Err("another peer and metric did not take the place of the first");
        }
        if replace(None, 0) != 0 || shown() != Some((second, Some(60))) {
            return Err("the peer or the metric went although the request does not name them");
        }
        let messages = told(net, || {
            let _ = change(net, rt::RTM_DELADDR, 0, &request(None, 0));
        });
        let peer_told = messages.first().and_then(|m| attr(m, 8, rt::IFA_ADDRESS));
        if peer_told != Some(&second[..]) {
            return Err("the end of the address was not told with its peer");
        }
        let kinds_told = kinds_with(&messages, &own[..8]);
        if kinds_told != [rt::RTM_DELADDR, rt::RTM_DELROUTE, rt::RTM_DELROUTE] {
            return Err("the end of the address and its routes were not told of in order");
        }
        if routes() != [None; 3] {
            return Err("a route outlived the address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", a_peer_is_on_the_link_with_its_address);

/// `inet6_rtm_newaddr`, `inet6_addr_add`, `ipv6_add_addr`, `inet6_addr_del`: what a device
/// may have as an address, and which of several faults is told. A group is an address only
/// with IFA_F_MCAUTOJOIN, and the device is in it then.
fn an_address_is_checked_as_linux_does() -> TestResult {
    const NET: u64 = 0x7636_0024;
    const NONE: u32 = 0x7fff_fff0;
    with_devices(NET, ["v6chk-a"], |net, [dev]| {
        let add = |addr: &str, len: u8, dev: u32, flags: u32, lft: Option<[u32; 2]>| {
            let (addr, flags) = (address(addr), flags.to_ne_bytes());
            let mut times = [0u8; 16];
            if let Some([preferred, valid]) = lft {
                times[..4].copy_from_slice(&preferred.to_ne_bytes());
                times[4..8].copy_from_slice(&valid.to_ne_bytes());
            }
            let mut attrs = alloc::vec![(rt::IFA_ADDRESS, &addr[..]), (rt::IFA_FLAGS, &flags[..])];
            if lft.is_some() {
                attrs.push((rt::IFA_CACHEINFO, &times[..]));
            }
            change(net, rt::RTM_NEWADDR, 0, &addr_request(len, dev, &attrs))
        };
        const MANAGED: u32 = addrs::IFA_F_MANAGETEMPADDR;
        const JOINS: u32 = addrs::IFA_F_MCAUTOJOIN;
        let refused = [
            // The lifetimes come before the device, and that before the prefix.
            (add("fd00:79::1", 64, NONE, 0, Some([0, 0])), EINVAL),
            (add("fd00:79::1", 200, NONE, 0, Some([10, 20])), ENODEV),
            (add("fd00:79::1", 64, dev, 0, Some([20, 10])), EINVAL),
            (add("fd00:79::1", 129, dev, 0, None), EINVAL),
            (add("fd00:79::1", 48, dev, MANAGED, None), EINVAL),
            (add("fd00:79::1", 64, dev, JOINS, None), EINVAL),
            (add("::", 64, dev, 0, None), EADDRNOTAVAIL),
            (add("ff02::79", 128, dev, 0, None), EADDRNOTAVAIL),
            (add("::1", 128, dev, 0, None), EADDRNOTAVAIL),
        ];
        if refused.iter().any(|(got, expected)| got != expected) {
            return Err("an address was not refused with Linux's errno");
        }
        let group = address("ff02::79");
        let joined = || crate::ipv6::mcast::is_member(net, "v6chk-a", &group, None) == Some(true);
        if add("ff02::79", 128, dev, JOINS, None) != 0 || !joined() {
            return Err("IFA_F_MCAUTOJOIN did not join the group");
        }
        if add("ff02::79", 128, dev, JOINS, None) != EEXIST {
            return Err("an address was added twice");
        }
        if addrs::source_for(net, "v6chk-a", &address("ff02::1")).is_some() {
            return Err("a group is the source of a packet");
        }
        let del = |len: u8, dev: u32| {
            let request = addr_request(len, dev, &[(rt::IFA_ADDRESS, &group[..])]);
            change(net, rt::RTM_DELADDR, 0, &request)
        };
        // RTM_DELADDR checks the prefix length before looking up the device.
        if [del(200, NONE), del(200, dev), del(128, NONE), del(64, dev)]
            != [EINVAL, EINVAL, ENODEV, EADDRNOTAVAIL]
        {
            return Err("RTM_DELADDR has not Linux's errnos");
        }
        if del(128, dev) != 0 || joined() {
            return Err("the group was not left with the address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", an_address_is_checked_as_linux_does);

/// `inet6_rtm_getaddr`: one address is asked for by itself, on one device or on any. There
/// is no such request for IPv4.
fn one_address_is_asked_for() -> TestResult {
    const NET: u64 = 0x7636_0025;
    with_devices(NET, ["v6get-a", "v6get-b"], |net, [first, second]| {
        let own = address("fd00:7a::1");
        give(net, "v6get-b", own, false);
        let get = |strict: bool, body: &[u8]| {
            let replies = ask(net, rt::RTM_GETADDR, 0, strict, body);
            replies.first().cloned().unwrap_or_default()
        };
        let asked: (u16, &[u8]) = (rt::IFA_ADDRESS, &own[..]);
        for ifindex in [0, second] {
            let reply = get(true, &addr_request(0, ifindex, &[asked]));
            let shown = attr(&reply, 8, rt::IFA_ADDRESS) == Some(&own[..]);
            // One answer has no NLM_F_MULTI, and names the device.
            if !shown || reply[6..8] != [0; 2] || reply[20..24] != second.to_ne_bytes() {
                return Err("an address was not told of on its own");
            }
        }
        let errno = |strict: bool, body: &[u8]| error_of(&get(strict, body));
        if errno(true, &addr_request(0, first, &[asked])) != EADDRNOTAVAIL {
            return Err("an address was found on another device");
        }
        if errno(true, &addr_request(64, 0, &[asked])) != EINVAL
            || errno(false, &addr_request(64, 0, &[asked])) != 0
        {
            return Err("a strict request alone must leave the prefix length out");
        }
        if errno(true, &addr_request(0, 0, &[asked, NODAD])) != EINVAL {
            return Err("a strict request may have an attribute that means nothing");
        }
        if errno(false, &addr_request(0, 0, &[])) != EINVAL {
            return Err("a request without an address was answered");
        }
        let mut v4 = addr_request(0, 0, &[]);
        v4[0] = rt::AF_INET;
        if errno(false, &v4) != EOPNOTSUPP {
            return Err("RTM_GETADDR without a dump was answered for IPv4");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", one_address_is_asked_for);

/// `init_loopback`: `::1` is an address as any other: it can be taken from `lo` or be
/// given an end, and is there again when `lo` is set up. The listeners hear of all of it.
fn the_address_of_lo_can_be_taken_away() -> TestResult {
    const NET: u64 = 0x7636_0026;
    with_devices(NET, [], |net, []| {
        let link = |up: bool| {
            let _ = iface::change_namespace_loopback(net, iface::LoopbackChange::Link(up));
        };
        let own: (u16, &[u8]) = (rt::IFA_ADDRESS, &addrs::LOOPBACK);
        // The messages about the address. That of the link has numbers that may look like it.
        let heard = |messages: Vec<Vec<u8>>| -> Vec<u16> {
            let of_address = messages.iter().filter(|m| {
                matches!(kind_of(m), rt::RTM_NEWADDR | rt::RTM_DELADDR)
                    && attr(m, 8, rt::IFA_ADDRESS) == Some(own.1)
            });
            of_address.map(|m| kind_of(m)).collect()
        };
        if heard(told(net, || link(true))) != [rt::RTM_NEWADDR] {
            return Err("nobody was told that lo has ::1");
        }
        let request = addr_request(128, 1, &[own]);
        let messages = told(net, || {
            let _ = change(net, rt::RTM_DELADDR, 0, &request);
        });
        if heard(messages) != [rt::RTM_DELADDR] || addrs::has_loopback(net) {
            return Err("::1 was not taken from lo");
        }
        if addrs::is_loopback_in(net, &addrs::LOOPBACK) || !addrs::snapshot_in(net).is_empty() {
            return Err("::1 is still an address of the namespace");
        }
        if change(net, rt::RTM_DELADDR, 0, &request) != EADDRNOTAVAIL {
            return Err("::1 was taken from lo twice");
        }
        link(false);
        if heard(told(net, || link(true))) != [rt::RTM_NEWADDR] || !addrs::has_loopback(net) {
            return Err("::1 did not come back with lo");
        }
        let mut times = [0u8; 16];
        times[0] = 50;
        times[4] = 100;
        let ends = addr_request(128, 1, &[own, (rt::IFA_CACHEINFO, &times)]);
        if change(net, rt::RTM_NEWADDR, 0, &ends) != EEXIST
            || change(net, rt::RTM_NEWADDR, rt::NLM_F_REPLACE, &ends) != 0
        {
            return Err("::1 could not be given an end");
        }
        let listed = ask(net, rt::RTM_GETADDR, rt::NLM_F_DUMP, false, &[AF_INET6]);
        let of_lo = |m: &&Vec<u8>| attr(m, 8, rt::IFA_ADDRESS) == Some(own.1);
        let ends_in: Vec<u8> = listed
            .iter()
            .filter(of_lo)
            .filter_map(|m| attr(m, 8, rt::IFA_CACHEINFO)?.get(4).copied())
            .collect();
        if !matches!(ends_in[..], [99 | 100]) || !addrs::has_loopback(net) {
            return Err("::1 is not listed once with its end");
        }
        let _ = addrs::age_tick(monotonic_ns() + 101 * SECOND_NS);
        if addrs::has_loopback(net) {
            return Err("::1 outlived its end");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", the_address_of_lo_can_be_taken_away);

/// `addrconf_dad_begin`, `addrconf_dad_stop`, `addrconf_ifdown`: an address with an end that
/// a device gets while it is down waits for that to be up, and goes when it is down again.
fn an_address_with_an_end_waits_for_its_device() -> TestResult {
    const NET: u64 = 0x7636_0027;
    with_devices(NET, ["v6wait-a"], |net, [dev]| {
        iface::set_link_state("v6wait-a", false);
        let own = address("fd00:7b::1");
        let mut times = [0u8; 16];
        times[..4].copy_from_slice(&1800u32.to_ne_bytes());
        times[4..8].copy_from_slice(&3600u32.to_ne_bytes());
        let attrs = [(rt::IFA_ADDRESS, &own[..]), (rt::IFA_CACHEINFO, &times[..])];
        if change(net, rt::RTM_NEWADDR, 0, &addr_request(64, dev, &attrs)) != 0 {
            return Err("a device that is down got no address");
        }
        let state = || {
            let known = addrs::find_in(net, &own, Some("v6wait-a"));
            known.map(|ifa| ifa.addr.state)
        };
        let has_route = || !route::list_prefix_in(net, &address("fd00:7b::"), 64).is_empty();
        if state() != Some(AddrState::Tentative) || has_route() {
            return Err("the address is in use although the device is down");
        }
        iface::set_link_state("v6wait-a", true);
        let now = monotonic_ns();
        for second in 0..4 {
            let _ = addrs::dad_pass(now + (10 + second) * SECOND_NS);
        }
        // As on Linux: only addresses without an end bring their prefix then.
        if state() != Some(AddrState::Preferred) || has_route() {
            return Err("the address did not come into use with the device");
        }
        iface::set_link_state("v6wait-a", false);
        if state().is_some() {
            return Err("an address with an end outlived the device being up");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", an_address_with_an_end_waits_for_its_device);

/// Run `body` with a device `name` of the namespace that is up, has the link-local address
/// fe80::1 and makes none itself.
fn with_link(
    net_ns_id: u64,
    name: &str,
    body: impl FnOnce(u64, &str, u32) -> Outcome,
) -> TestResult {
    with_devices(net_ns_id, [name], |net, [dev]| {
        set_conf(net, name, Key::AddrGenMode, sysctl::GEN_MODE_NONE);
        set_conf(net, name, Key::Autoconf, 0);
        iface::set_link_state(name, true);
        give(net, name, address("fe80::1"), false);
        body(net, name, dev)
    })
}

fn set_conf(net: u64, iface: &str, key: Key, v: i32) {
    sysctl::set_device_in(net, iface, key, v);
}

/// `addrconf_prefix_rcv_add_addr`: a router that advertises the prefix of an address without
/// an end gives it one, two hours away at the least unless `ra_honor_pio_life` is on. It stays
/// `IFA_F_PERMANENT`, and the route to its prefix goes with it.
fn an_advertisement_gives_a_permanent_address_an_end() -> TestResult {
    const NET: u64 = 0x7636_00a1;
    const NAME: &str = "v6perm-a";
    const PERMANENT: u32 = 0x80;
    with_link(NET, NAME, |net, name, _dev| {
        let prefix = address("fd00:7d::");
        let told = |valid_lifetime_s, preferred_lifetime_s| {
            let pio = ndp::RaPrefix {
                prefix,
                prefix_len: 64,
                on_link: false,
                autonomous: true,
                valid_lifetime_s,
                preferred_lifetime_s,
            };
            let cfg = slaac::SlaacConfig::default();
            slaac::process_pio(name, MAC, &pio, cfg, monotonic_ns())
        };
        let made = told(3600, 1800);
        let own = made.first().ok_or("a prefix gave no address")?.addr;
        addrs::remove_in(net, name, &own);
        let config = Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, name, own, 64, config).is_err() {
            return Err("the address cannot be configured by hand");
        }
        let known = || addrs::find_in(net, &own, Some(name));
        // The seconds that it has left, preferred and at all.
        let left = || {
            let now = monotonic_ns();
            let left = |end: u64| end.saturating_sub(now).div_ceil(SECOND_NS);
            known().map(|ifa| {
                let addr = &ifa.addr;
                (
                    left(addr.preferred_deadline_ns),
                    left(addr.valid_deadline_ns),
                    ifa.flags & PERMANENT != 0,
                )
            })
        };
        if known().is_none_or(|ifa| ifa.flags & PERMANENT == 0) {
            return Err("an address without an end is not permanent");
        }
        told(3600, 1800);
        if left() != Some((1800, 7200, true)) {
            return Err("an advertisement did not give the address its lifetimes");
        }
        set_conf(net, name, Key::RaHonorPioLife, 1);
        told(3600, 1800);
        if left() != Some((1800, 3600, true)) {
            return Err("ra_honor_pio_life did not give the address the advertised lifetime");
        }
        let has_route = || !route::list_prefix_in(net, &prefix, 64).is_empty();
        if !has_route() {
            return Err("the address has no route to its prefix");
        }
        // It is over at once; the timer may be about to see to it too.
        told(0, 0);
        let _ = addrs::age_tick(monotonic_ns());
        let until = monotonic_ns() + SECOND_NS;
        while (known().is_some() || has_route()) && monotonic_ns() < until {
            core::hint::spin_loop();
        }
        if known().is_some() || has_route() {
            return Err("the address did not end, or its route stayed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_addr",
    an_advertisement_gives_a_permanent_address_an_end
);

/// A router advertisement without a default route that has `options`.
fn advertisement(options: &[Vec<u8>]) -> Vec<u8> {
    crate::pkt_ipv6::router_advertisement(64, 0, 0, 0, 0, &options.concat())
}

/// A Route Information option (RFC 4191 §2.3) with room for `room` bytes of the prefix.
fn route_info(prefix: &str, len: u8, room: usize, pref: u8, lifetime_s: u32) -> Vec<u8> {
    let mut option = alloc::vec![24, (1 + room / 8) as u8, len, pref << 3];
    option.extend_from_slice(&lifetime_s.to_be_bytes());
    option.extend_from_slice(&address(prefix)[..room]);
    option
}

/// `ndisc_router_discovery`, `rt6_route_rcv`: a Route Information option makes, changes and
/// ends a route through the router, as far as `accept_ra_rt_info_{min,max}_plen`,
/// `accept_ra_rtr_pref` and `accept_ra_min_lft` let it. A device keeps a bounded number.
fn a_router_says_which_prefixes_are_behind_it() -> TestResult {
    const NET: u64 = 0x7636_0028;
    with_link(NET, "v6ri-a", |net, name, _| {
        let router = address("fe80::9");
        let now = monotonic_ns();
        let hear = |options: &[Vec<u8>]| {
            let body = advertisement(options);
            let _ = ndp::on_ra_in(net, name, router, &body, now);
        };
        // The preference and the end of the route to 2001:db8:80::/48, in seconds.
        let route = || {
            let routes = route::list_prefix_in(net, &address("2001:db8:80::"), 48);
            let of_router = |r: &&route::Route| r.gateway == Some(router) && r.iface == name;
            let found = routes.iter().find(of_router)?;
            let kind = (found.metric, found.protocol);
            let ends = found.valid_deadline_ns.saturating_sub(now) / SECOND_NS;
            (kind == (1024, route::RTPROT_RA)).then_some((found.pref, ends))
        };
        let info = |pref: u8, lifetime_s: u32| {
            // The bits behind the prefix do not count.
            route_info("2001:db8:80:ffff::", 48, 8, pref, lifetime_s)
        };
        hear(&[info(1, 600)]);
        if route().is_some() {
            return Err("a route was taken although accept_ra_rt_info_max_plen is 0");
        }
        set_conf(net, name, Key::AcceptRaRtInfoMaxPlen, 64);
        let messages = told(net, || hear(&[info(1, 600)]));
        if route() != Some((route::PREF_HIGH, 600)) {
            return Err("a Route Information option made no route");
        }
        let prefix = address("2001:db8:80::");
        if kinds_with(&messages, &prefix) != [rt::RTM_NEWROUTE] {
            return Err("nobody was told of the route");
        }
        let messages = told(net, || hear(&[info(3, u32::MAX)]));
        if route() != Some((route::PREF_LOW, 0)) || !kinds_with(&messages, &prefix).is_empty() {
            return Err("the route did not take another preference and end silently");
        }
        // The reserved preference, one that is too long for its option, and one that ends
        // before `accept_ra_min_lft`.
        set_conf(net, name, Key::AcceptRaMinLft, 100);
        hear(&[
            info(2, 600),
            info(1, 99),
            route_info("2001:db8:81::", 64, 0, 0, 600),
        ]);
        let other = route::list_prefix_in(net, &address("2001:db8:81::"), 64);
        if route() != Some((route::PREF_LOW, 0)) || !other.is_empty() {
            return Err("an option that says nothing changed a route");
        }
        for (key, off, on) in [
            (Key::AcceptRaRtInfoMinPlen, 49, 0),
            (Key::AcceptRaRtrPref, 0, 1),
        ] {
            set_conf(net, name, key, off);
            hear(&[info(0, 0)]);
            if route().is_none() {
                return Err("a device took an option that its settings leave out");
            }
            set_conf(net, name, key, on);
        }
        let messages = told(net, || hear(&[info(0, 0)]));
        if route().is_some() || kinds_with(&messages, &prefix) != [rt::RTM_DELROUTE] {
            return Err("the lifetime 0 did not end the route");
        }
        // RTA_DEL_REASON: RT_DEL_REASON_RA_WITHDRAWN.
        let reason = messages.first().and_then(|m| attr(m, 12, 32));
        if reason != Some(&2u32.to_ne_bytes()[..]) {
            return Err("nobody was told why the route ended");
        }
        // No prefix at all: the router is a default router, with the usual metric.
        hear(&[route_info("::", 0, 0, 1, 600)]);
        let defaults = route::list_prefix_in(net, &[0; 16], 0);
        if !matches!(&defaults[..], [r] if r.gateway == Some(router) && r.pref == 1) {
            return Err("an option without a prefix made no default route");
        }
        let many: Vec<Vec<u8>> = (0..40)
            .map(|n| route_info(&alloc::format!("2001:db8:{n:x}::"), 48, 8, 0, 600))
            .collect();
        hear(&many);
        let held = route::list_all_in(net);
        let behind = held.iter().filter(|r| r.prefix_len == 48).count();
        if behind != route::MAX_LEARNED {
            return Err("a router made as many routes as it liked");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", a_router_says_which_prefixes_are_behind_it);

/// `ndisc_ra_useropt`: programs hear of each option that is for them as it was, with the
/// device and the router, and of nothing where the device does not listen to routers.
/// `ndisc_parse_options`: a message with a broken option says nothing.
fn programs_hear_of_the_options_for_them() -> TestResult {
    const NET: u64 = 0x7636_0029;
    const RTM_NEWNDUSEROPT: u16 = 68;
    with_link(NET, "v6uo-a", |net, name, dev| {
        let router = address("fe80::9");
        let mut servers = alloc::vec![25, 3, 0, 0, 0, 0, 0x0e, 0x10];
        servers.extend_from_slice(&address("2001:db8::53"));
        let mtu = alloc::vec![5, 1, 0, 0, 0, 0, 5, 0xdc];
        let pref64 = alloc::vec![38, 2, 0, 8, 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
        let portal = alloc::vec![37, 1, b'h', b't', b't', b'p', b':', 0];
        let hear = |options: &[Vec<u8>]| {
            let body = advertisement(options);
            let messages = told(net, || {
                let _ = ndp::on_ra_in(net, name, router, &body, monotonic_ns());
            });
            let ours = |m: &Vec<u8>| kind_of(m) == RTM_NEWNDUSEROPT;
            messages.into_iter().filter(ours).collect::<Vec<_>>()
        };
        let options = [servers.clone(), mtu, pref64.clone(), portal.clone()];
        let messages = hear(&options);
        let shown: Vec<&[u8]> = messages
            .iter()
            .filter_map(|m| m.get(32..32 + usize::from(u16::from_ne_bytes([m[18], m[19]]))))
            .collect();
        if shown != [&servers[..], &pref64[..], &portal[..]] {
            return Err("programs do not hear of the options for them as they were");
        }
        // `struct nduseroptmsg`: AF_INET6, the device, and a router advertisement.
        let from_router = |m: &Vec<u8>| {
            m[16] == AF_INET6
                && m[20..24] == dev.to_ne_bytes()
                && m[24..26] == [134, 0]
                && attr(m, 16 + usize::from(m[18]), 1) == Some(&router[..])
        };
        if !messages.iter().all(from_router) {
            return Err("a message has not the device or the router");
        }
        if !hear(&[servers.clone(), alloc::vec![31, 0, 0, 0, 0, 0, 0, 0]]).is_empty() {
            return Err("a message with an option of the length 0 was taken");
        }
        set_conf(net, name, Key::AcceptRa, 0);
        if !hear(&options).is_empty() {
            return Err("programs hear of what the device does not listen to");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", programs_hear_of_the_options_for_them);

/// `addrconf_notify`, NETDEV_CHANGEMTU and NETDEV_CHANGENAME: a device whose MTU is below
/// 1280 has no IPv6. Its settings end, which is told, it is in no dump, and with an MTU
/// that is large enough it starts as a new one. Another name is told as both.
fn a_device_too_small_for_ipv6_has_no_settings() -> TestResult {
    const NET: u64 = 0x7636_002f;
    const DEV: &str = "v6small-a";
    const NEW: u16 = netconf::RTM_NEWNETCONF;
    const DEL: u16 = netconf::RTM_DELNETCONF;
    with_devices(NET, [DEV], |net, [dev]| {
        let of_ipv6 = |body: &dyn Fn()| {
            let kinds = [NEW, DEL];
            let mut messages = told(net, body);
            messages.retain(|m| kinds.contains(&kind_of(m)) && m[16] == AF_INET6);
            messages.iter().map(|m| kind_of(m)).collect::<Vec<u16>>()
        };
        let resize = |mtu: u32| {
            of_ipv6(&|| {
                let _ = iface::set_mtu(DEV, mtu);
            })
        };
        let request = || {
            let mut body = alloc::vec![AF_INET6, 0, 0, 0];
            put(&mut body, 1, &dev.to_ne_bytes());
            body
        };
        // In the dumps of links and of settings, and what a request for the settings gets.
        let shown = || {
            let mut links = alloc::vec![0u8; 16];
            links[0] = AF_INET6;
            let links = ask(net, rt::RTM_GETLINK, rt::NLM_F_DUMP, true, &links);
            let settings = [AF_INET6, 0, 0, 0];
            let settings = ask(
                net,
                netconf::RTM_GETNETCONF,
                rt::NLM_F_DUMP,
                true,
                &settings,
            );
            let one = ask(net, netconf::RTM_GETNETCONF, 0, true, &request());
            (
                links
                    .iter()
                    .any(|m| m.get(20..24) == Some(&dev.to_ne_bytes()[..])),
                settings.iter().any(|m| word(m, 4, 1) == Some(dev)),
                one.first().map_or(0, |m| error_of(m)),
            )
        };
        set_conf(net, DEV, Key::HopLimit, 9);
        if shown() != (true, true, 0) {
            return Err("a device is not in the dumps of IPv6");
        }
        if resize(1279) != [DEL] || shown() != (false, false, EINVAL) {
            return Err("a device whose MTU is too small has settings of IPv6");
        }
        if !conf::drops_all(net, DEV) {
            return Err("a device whose MTU is too small has IPv6 packets");
        }
        if sysctl::has_device(net, DEV) || !resize(1000).is_empty() {
            return Err("the settings outlived IPv6, or ended twice");
        }
        if resize(1280) != [NEW] || shown() != (true, true, 0) || conf::drops_all(net, DEV) {
            return Err("IPv6 did not start with an MTU that is large enough");
        }
        let hop_limit = sysctl::device_in(net, DEV, Key::HopLimit);
        if hop_limit != sysctl::default_value(net, Key::HopLimit) {
            return Err("IPv6 started with the settings from before");
        }
        let renamed = of_ipv6(&|| {
            let _ = iface::dev_change_name(net, DEV, "v6small-b");
        });
        if renamed != [DEL, NEW] {
            return Err("another name is not the end and the start of the settings");
        }
        let _ = iface::set_mtu(DEV, 1279);
        let moved = of_ipv6(&|| {
            iface::set_net_ns(DEV, 0);
            iface::set_net_ns(DEV, net);
        });
        if !moved.is_empty() || sysctl::has_device(net, DEV) {
            return Err("a device without IPv6 has it in another namespace");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_addr", a_device_too_small_for_ipv6_has_no_settings);
