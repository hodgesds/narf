// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv6.conf.*` does to devices (net/ipv6/addrconf.c): each test has its own
//! device or network namespace and takes it away at the end.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface::{
    self,
    walk::{base_seq, Counted},
};
use crate::ipv6::addrs::{self, AddrState, Ifa6Config};
use crate::ipv6::slaac::{self, SlaacConfig};
use crate::ipv6::{conf, ndp};
use crate::netlink_dump::TEST_KNOBS;
use crate::netlink_route::{self as rt, netconf};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x01];

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn result(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// The frames that a device of [`with_wire`] sent.
static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// The ICMPv6 messages of type `kind` that were sent since the last look.
fn sent(kind: u8) -> Vec<Vec<u8>> {
    let frames = core::mem::take(&mut *SENT.lock());
    frames
        .into_iter()
        .filter(|f| f.get(12..14) == Some(&[0x86, 0xdd][..]) && f.get(54) == Some(&kind))
        .map(|f| f[54..].to_vec())
        .collect()
}

/// [`with_iface`] for a device whose frames [`sent`] shows.
fn with_wire(name: &str, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, keep);
    SENT.lock().clear();
    let outcome = body(name);
    iface::unregister(name);
    SENT.lock().clear();
    result(outcome)
}

/// Run `body` with a device `name` of the initial namespace.
fn with_iface(name: &str, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, discard);
    let outcome = body(name);
    iface::unregister(name);
    result(outcome)
}

/// Run `body` with the network namespace `net_ns_id`.
fn with_namespace(net_ns_id: u64, body: impl FnOnce(u64) -> Outcome) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    let outcome = body(net_ns_id);
    crate::release_network_namespace(net_ns_id);
    result(outcome)
}

/// The groups and messages that the kernel's own changes sent while a test listens.
static TOLD: IrqSafeSpinLock<Vec<(u64, u32, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn listen(net_ns_id: u64, group: u32, message: &[u8]) {
    TOLD.lock().push((net_ns_id, group, message.to_vec()));
}

/// The messages to `group` that `body` made the kernel send to namespace `net_ns_id`.
pub(crate) fn told(net_ns_id: u64, group: u32, body: impl FnOnce()) -> Vec<Vec<u8>> {
    let told = told_to_any(net_ns_id, body).into_iter();
    told.filter(|(to, _)| *to == group)
        .map(|(_, message)| message)
        .collect()
}

/// [`told`] for all groups, each message with its own.
fn told_to_any(net_ns_id: u64, body: impl FnOnce()) -> Vec<(u32, Vec<u8>)> {
    TOLD.lock().clear();
    let prior = rt::install_event_sink(listen);
    body();
    match prior {
        Some(prior) => {
            rt::install_event_sink(prior);
        }
        None => rt::clear_event_sink(),
    }
    let told = core::mem::take(&mut *TOLD.lock());
    told.into_iter()
        .filter(|(net, ..)| *net == net_ns_id)
        .map(|(_, to, message)| (to, message))
        .collect()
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

fn number(message: &[u8], head: usize, kind: u16) -> Option<i32> {
    let raw = attr(message, head, kind)?;
    Some(i32::from_ne_bytes(raw.try_into().ok()?))
}

/// `2001:db8:0:6d:<net>::<last>`.
fn global(net: u8, last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0x6d, 0, net]);
    a[15] = last;
    a
}

/// The addresses of `iface` that begin like `prefix`.
fn within(iface: &str, prefix: &[u8]) -> Vec<addrs::Ifa> {
    let mut all = addrs::shown_in(0);
    all.retain(|ifa| ifa.addr.iface == iface && ifa.addr.addr.starts_with(prefix));
    all
}

const LINK_LOCAL: [u8; 2] = [0xfe, 0x80];

/// Set `key` of `iface` as a write to its file does.
fn write(iface: &str, key: Key, v: i32) -> Result<(), i32> {
    conf::write(0, Target::Device(iface), key, v)
}

/// Configure `addr` as an RTM_NEWADDR does.
fn configure(iface: &str, addr: [u8; 16], flags: u32) -> Result<(), i32> {
    let config = Ifa6Config {
        flags,
        ..Ifa6Config::default()
    };
    addrs::configure_in(0, iface, addr, 64, config)
}

/// `addrconf_init_net`: a new namespace starts with Linux's values, or with those that
/// `net.core.devconf_inherit_init_net` names, and what it sets is its own.
fn a_namespace_starts_with_what_the_host_says() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::sysctl::core::DEVCONF_INHERIT_INIT_NET;
    const FIRST: u64 = 0x7636_0010;
    const SECOND: u64 = 0x7636_0011;
    let inherit = DEVCONF_INHERIT_INIT_NET.load(Ordering::Relaxed);
    let key = Key::RtrSolicits;
    let started_with = |how: u32, creator: u64| {
        DEVCONF_INHERIT_INIT_NET.store(how, Ordering::Relaxed);
        crate::create_network_namespace_from(SECOND, creator);
        let has = sysctl::all(SECOND, key);
        crate::release_network_namespace(SECOND);
        has
    };
    let outcome = with_namespace(FIRST, |first| {
        sysctl::set_all(first, key, 7);
        if sysctl::all(0, key) == 7 {
            return Err("a namespace changed the values of another");
        }
        if started_with(0, first) != -1 || started_with(2, first) != -1 {
            return Err("a namespace does not start with Linux's values");
        }
        if started_with(3, first) != 7 {
            return Err("a namespace does not start with its creator's values");
        }
        if started_with(1, first) != sysctl::all(0, key) {
            return Err("a namespace does not start with the initial one's values");
        }
        Ok(())
    });
    DEVCONF_INHERIT_INIT_NET.store(inherit, Ordering::Relaxed);
    outcome
}
kernel_test_in!("net/ipv6_conf", a_namespace_starts_with_what_the_host_says);

/// `addrconf_fixup_forwarding`: `conf.all.forwarding` is that of every device, its
/// listeners hear of each change once, and a router has no default route from others.
/// `ip6_forward` asks the namespace, or the device's `force_forwarding`.
fn forwarding_makes_a_router_and_is_told() -> TestResult {
    const NET: u64 = 0x7636_0012;
    const NAME: &str = "v6conf-fwd";
    /// `RTNLGRP_IPV6_NETCONF`.
    const GROUP: u32 = 1 << 24;
    const ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    with_namespace(NET, |net| {
        iface::register(NAME, MAC, discard);
        iface::set_net_ns(NAME, net);
        let set = |target: Target<'_>, key: Key, v: i32| {
            let messages = told(net, GROUP, || {
                let _ = conf::write(net, target, key, v);
            });
            let about = |m: &Vec<u8>| (number(m, 4, 1), number(m, 4, 2));
            messages.iter().map(about).collect::<Vec<_>>()
        };
        let dev = iface::ifindex_of(NAME).map(|index| index as i32);
        // With a prefix that is on the link: 64 bits, the flag L, for an hour.
        let mut prefix = alloc::vec![3u8, 4, 64, 0x80];
        for lifetime in [3600u32, 3600, 0] {
            prefix.extend_from_slice(&lifetime.to_be_bytes());
        }
        prefix.extend_from_slice(&global(3, 0));
        let body = crate::pkt_ipv6::router_advertisement(64, 0, 1800, 0, 0, &prefix);
        let on_link = || !crate::ipv6::route::list_prefix_in(net, &global(3, 0), 64).is_empty();
        let listens = || {
            let _ = ndp::on_ra_in(net, NAME, ROUTER, &body, monotonic_ns());
            !ndp::routers_in(net).is_empty() && on_link()
        };
        let host = sysctl::all(0, Key::Forwarding);
        let run = || {
            if !listens() || sysctl::forwards(net, NAME) {
                return Err("a host has no default router, or forwards");
            }
            let on = set(Target::All, Key::Forwarding, 1);
            // New devices, `lo`, the device, all.
            let places = [Some(-2), Some(1), dev, Some(-1)];
            if on != places.map(|place| (place, Some(1))) {
                return Err("the listeners did not hear of each place that forwards once");
            }
            if !sysctl::device_forwarding(NAME) || !sysctl::forwards(net, NAME) {
                return Err("conf.all.forwarding did not reach the device");
            }
            if !ndp::routers_in(net).is_empty() || sysctl::accept_ra(NAME) {
                return Err("a router keeps the default routers of others");
            }
            if on_link() {
                return Err("a router keeps the prefixes that others advertised");
            }
            if sysctl::all(0, Key::Forwarding) != host {
                return Err("forwarding reached another namespace");
            }
            if !set(Target::All, Key::Forwarding, 2).is_empty() {
                return Err("the listeners heard of a change that is none");
            }
            let _ = set(Target::All, Key::Forwarding, 0);
            // A device alone that is a router towards its link forwards nothing.
            let alone = set(Target::Device(NAME), Key::Forwarding, 1);
            if alone != [(dev, Some(1))] || sysctl::forwards(net, NAME) {
                return Err("conf.<dev>.forwarding makes the namespace forward");
            }
            // A message about it says where, and not what.
            let alone = set(Target::Device(NAME), Key::ForceForwarding, 1);
            if alone != [(dev, None)] || !sysctl::forwards(net, NAME) {
                return Err("force_forwarding does not make the device forward");
            }
            // It ends with that of all, though nothing changes there.
            let told = set(Target::All, Key::Forwarding, 0);
            if told != [(dev, Some(0))] || sysctl::device(NAME, Key::ForceForwarding) != 0 {
                return Err("force_forwarding outlives forwarding");
            }
            let on = set(Target::All, Key::ForceForwarding, 1);
            if on != [Some(-1), Some(1), dev].map(|place| (place, None)) {
                return Err("the listeners do not hear of force_forwarding on each device");
            }
            if sysctl::default_value(net, Key::ForceForwarding) != 0 {
                return Err("new devices take force_forwarding from conf.all");
            }
            Ok(())
        };
        let outcome = run();
        iface::unregister(NAME);
        outcome
    })
}
kernel_test_in!("net/ipv6_conf", forwarding_makes_a_router_and_is_told);

/// `inet6_netconf_get_devconf`, `inet6_netconf_dump_devconf`: one device, all and the
/// default by their numbers, and every one of them in a dump, also in pieces.
fn netconf_requests_are_answered() -> TestResult {
    with_iface("v6conf-nc", |name| {
        let ask = |flags: u16, ifindex: Option<i32>| {
            let mut body = alloc::vec![rt::AF_INET6, 0, 0, 0];
            if let Some(ifindex) = ifindex {
                body.extend_from_slice(&[8, 0, 1, 0]);
                body.extend_from_slice(&ifindex.to_ne_bytes());
            }
            let mut request = Vec::new();
            request.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
            request.extend_from_slice(&netconf::RTM_GETNETCONF.to_ne_bytes());
            request.extend_from_slice(&(rt::NLM_F_REQUEST | flags).to_ne_bytes());
            request.extend_from_slice(&[0; 8]);
            request.extend_from_slice(&body);
            rt::build_dump_in(0, &request)
        };
        let kind = |m: &Vec<u8>| u16::from_ne_bytes([m[4], m[5]]);
        let dev = iface::ifindex_of(name).map(|index| index as i32);
        sysctl::set_device(name, Key::IgnoreRoutesWithLinkdown, 1);
        let one = ask(0, dev);
        let [one] = one.as_slice() else {
            return Err("a device's settings are not one message");
        };
        if kind(one) != netconf::RTM_NEWNETCONF || number(one, 4, 6) != Some(1) {
            return Err("the message has not the settings of the device");
        }
        // NETCONFA_FORCE_FORWARDING.
        if attr(one, 4, 9).is_some() {
            return Err("the message has a setting that Linux does not put there");
        }
        for wrong in [None, Some(0x7fff_fff0)] {
            let answer = ask(0, wrong);
            if answer.first().map(kind) != Some(rt::NLMSG_ERROR)
                || answer[0][16..20] != (-22i32).to_ne_bytes()
            {
                return Err("no device, or one that is not there, is not EINVAL");
            }
        }
        let all = ask(rt::NLM_F_DUMP, None);
        let places: Vec<Option<i32>> = all.iter().map(|m| number(m, 4, 1)).collect();
        if !places.contains(&dev) || !places.ends_with(&[Some(-1), Some(-2), None]) {
            return Err("a dump is not the devices, all and the default");
        }
        // As a socket reads it, with room for one message at a time.
        *TEST_KNOBS.lock() = (Some(100), None);
        let apart = ask(rt::NLM_F_DUMP, None);
        *TEST_KNOBS.lock() = (None, None);
        if !apart.iter().map(|m| number(m, 4, 1)).eq(places) {
            return Err("a dump in pieces has not each place once");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", netconf_requests_are_answered);

/// `addrconf_disable_ipv6`: the addresses of the device go, it takes no others and no
/// packets, and it makes its own again once IPv6 is back.
fn disabling_takes_the_addresses_away() -> TestResult {
    with_iface("v6conf-dis", |name| {
        sysctl::set_device(name, Key::AddrGenMode, sysctl::GEN_MODE_EUI64);
        iface::set_link_state(name, true);
        let addr = global(1, 1);
        if configure(name, addr, addrs::IFA_F_NODAD).is_err() || within(name, &[]).len() != 2 {
            return Err("a device that is up has not its link-local address and another");
        }
        // `RTNLGRP_IPV6_IFADDR`.
        let gone = told(0, 1 << 8, || {
            let _ = write(name, Key::DisableIpv6, 1);
        });
        let gone = gone.iter().filter(|m| m[4..6] == [21, 0]).count();
        if !within(name, &[]).is_empty() || gone != 2 {
            return Err("an address outlived IPv6 on its device, or nobody was told");
        }
        let routes = crate::ipv6::route::list_all();
        if routes.iter().any(|r| r.iface == name) {
            return Err("a route outlived IPv6 on its device");
        }
        if configure(name, addr, 0) != Err(13) {
            return Err("a new address is not refused with EACCES");
        }
        iface::set_link_state(name, false);
        iface::set_link_state(name, true);
        if !within(name, &[]).is_empty() {
            return Err("a device without IPv6 made itself an address");
        }
        let _ = write(name, Key::DisableIpv6, 0);
        if within(name, &LINK_LOCAL).len() != 1 || configure(name, addr, 0).is_err() {
            return Err("the device has no link-local address, or takes no others, again");
        }
        // Below `IPV6_MIN_MTU` it has none either.
        iface::set_mtu(name, 1279);
        if !within(name, &[]).is_empty() || configure(name, addr, 0) != Err(22) {
            return Err("a device whose MTU is too small has IPv6");
        }
        // With it, the device starts anew.
        let mode = sysctl::default_value(0, Key::AddrGenMode);
        sysctl::set_default(0, Key::AddrGenMode, sysctl::GEN_MODE_EUI64);
        iface::set_mtu(name, 1500);
        sysctl::set_default(0, Key::AddrGenMode, mode);
        if within(name, &LINK_LOCAL).len() != 1 || sysctl::device(name, Key::Mtu) != 1500 {
            return Err("IPv6 did not start with an MTU that is large enough");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", disabling_takes_the_addresses_away);

/// `addrconf_addr_gen`: the link-local address as each `addr_gen_mode` makes it, and the
/// one that RFC 7217 has next where another node has the first
/// (`addrconf_dad_failure`).
fn each_mode_makes_its_link_local_address() -> TestResult {
    const STABLE: [u8; 8] = [0xa7, 0x24, 0x51, 0xc2, 0x49, 0x91, 0x95, 0xfd];
    const SECOND: [u8; 8] = [0xc2, 0xca, 0x08, 0xe6, 0xaf, 0x43, 0xb7, 0xe7];
    let mut secret = [0u8; 16];
    secret[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    secret[15] = 1;
    with_iface("v6conf-gen", |name| {
        let again = || {
            iface::set_link_state(name, false);
            iface::set_link_state(name, true);
            within(name, &LINK_LOCAL)
        };
        let _ = write(name, Key::AddrGenMode, sysctl::GEN_MODE_NONE);
        if !again().is_empty() {
            return Err("mode 1 made an address");
        }
        let _ = write(name, Key::AddrGenMode, sysctl::GEN_MODE_EUI64);
        let own = addrs::link_local_from_mac(MAC);
        // The write alone is enough.
        if !matches!(&within(name, &LINK_LOCAL)[..], [ifa] if ifa.addr.addr == own) {
            return Err("mode 0 did not make the address from the MAC");
        }
        if write(name, Key::AddrGenMode, sysctl::GEN_MODE_STABLE_PRIVACY) != Err(22) {
            return Err("mode 2 was taken without a secret");
        }
        sysctl::set_secret(0, Some(name), secret);
        let made = again();
        let [ifa] = made.as_slice() else {
            return Err("mode 2 did not make one address");
        };
        if ifa.addr.addr[8..] != STABLE || ifa.flags & addrs::IFA_F_STABLE_PRIVACY == 0 {
            return Err("the stable identifier is not the one of RFC 7217 as Linux makes it");
        }
        slaac::dad_failed(name, &ifa.addr.addr);
        let next = within(name, &LINK_LOCAL);
        let states: Vec<_> = next
            .iter()
            .map(|a| (&a.addr.addr[8..], a.addr.state))
            .collect();
        if states
            != [
                (&SECOND[..], AddrState::Tentative),
                (&STABLE[..], AddrState::Duplicate),
            ]
        {
            return Err("the next identifier did not take the place of one that is taken");
        }
        iface::set_link_state(name, false);
        sysctl::set_device(name, Key::AddrGenMode, sysctl::GEN_MODE_EUI64);
        iface::set_link_state(name, true);
        let _ = write(name, Key::AddrGenMode, sysctl::GEN_MODE_RANDOM);
        if within(name, &LINK_LOCAL).len() != 2 {
            return Err("mode 3 did not make an address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", each_mode_makes_its_link_local_address);

/// `ipv6_add_addr`: EEXIST. While another node keeps the first stable identifier, each
/// advertisement of the prefix leads to the second one, which the device takes once.
fn the_next_identifier_is_taken_once() -> TestResult {
    with_iface("v6conf-nxt", |name| {
        sysctl::set_secret(0, Some(name), global(0, 1));
        let pio = ndp::RaPrefix {
            prefix: global(11, 0),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s: 7200,
            preferred_lifetime_s: 3600,
        };
        let mut firsts = Vec::new();
        for _ in 0..3 {
            let cfg = SlaacConfig::default();
            let made = slaac::process_pio(name, MAC, &pio, cfg, monotonic_ns());
            for first in &made {
                slaac::dad_failed(name, &first.addr);
            }
            firsts.extend(made.iter().map(|a| a.addr));
        }
        let kept: Vec<_> = within(name, &pio.prefix[..8])
            .iter()
            .map(|ifa| ifa.addr.addr)
            .collect();
        if firsts.len() != 3 || kept.len() != 1 || firsts.contains(&kept[0]) {
            return Err("the device has not the second identifier once");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", the_next_identifier_is_taken_once);

/// `inet6_set_link_af`, `inet6_fill_link_af`: the mode and the token of a device are set
/// and shown in its link messages, and its addresses in advertised prefixes end with the
/// token.
fn link_messages_have_and_set_ipv6() -> TestResult {
    const IFLA_AF_SPEC: u16 = 26;
    with_iface("v6conf-af", |name| {
        let Some(ifindex) = iface::ifindex_of(name) else {
            return Err("setup: no device");
        };
        let nest = |kind: u16, payload: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
            out.extend_from_slice(&kind.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(rt::rta_align(out.len()), 0);
            out
        };
        let request = |kind: u16, attrs: &[u8]| {
            let mut body = alloc::vec![0u8; 16];
            body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
            body.extend_from_slice(attrs);
            let mut out = Vec::new();
            out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
            out.extend_from_slice(&kind.to_ne_bytes());
            out.extend_from_slice(&(rt::NLM_F_REQUEST | rt::NLM_F_ACK).to_ne_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&body);
            out
        };
        let cap =
            narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
                &crate::creator::creator(),
            )
            .expect("creator-gated mint (#1538)");
        let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
        let set = |attrs: &[u8]| {
            let spec = nest(IFLA_AF_SPEC, &nest(u16::from(rt::AF_INET6), attrs));
            let request = request(rt::RTM_SETLINK, &spec);
            let replies = rt::build_replies_authorized(&request, Some(&admin)).unwrap_or_default();
            replies
                .first()
                .and_then(|m| m.get(16..20)?.try_into().ok())
                .map(i32::from_ne_bytes)
        };
        let mut token = [0u8; 16];
        token[8..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        if set(&[]) != Some(-22) || set(&nest(8, &[4])) != Some(-22) {
            return Err("nothing, or a mode that is none, is not EINVAL");
        }
        sysctl::set_device(name, Key::AcceptRa, 0);
        if set(&nest(7, &token)) != Some(-22) {
            return Err("a device that listens to no router took a token");
        }
        sysctl::set_device(name, Key::AcceptRa, 1);
        let attrs = [nest(7, &token), nest(8, &[1])].concat();
        if set(&attrs) != Some(0) {
            return Err("a token and a mode were refused");
        }
        let link = rt::build_dump_in(0, &request(rt::RTM_GETLINK, &[]));
        let shown = |kind: u16| {
            let spec = attr(link.first()?, 16, IFLA_AF_SPEC)?;
            // As behind a header of no bytes.
            let framed = [&[0u8; 16][..], spec].concat();
            let own = attr(&framed, 0, u16::from(rt::AF_INET6))?;
            let framed = [&[0u8; 16][..], own].concat();
            attr(&framed, 0, kind).map(<[u8]>::to_vec)
        };
        if shown(7).as_deref() != Some(&token[..]) || shown(8).as_deref() != Some(&[1][..]) {
            return Err("the link message has not what was set");
        }
        // `accept_ra` is the fourth of the values.
        let values = shown(2).unwrap_or_default();
        if values.len() != 4 * sysctl::DEVCONF_MAX || values[12..16] != 1i32.to_ne_bytes() {
            return Err("the link message has not the settings of the device");
        }
        // IFLA_EXT_MASK, RTEXT_FILTER_SKIP_STATS.
        let brief = nest(29, &8u32.to_ne_bytes());
        let brief = rt::build_dump_in(0, &request(rt::RTM_GETLINK, &brief));
        let spec = |answer: &[Vec<u8>]| attr(answer.first()?, 16, IFLA_AF_SPEC).map(<[u8]>::len);
        let stats = |answer: &[Vec<u8>]| {
            let link = answer.first();
            link.is_some_and(|link| attr(link, 16, rt::IFLA_STATS64).is_some())
        };
        if !stats(&link) || shown(3).is_none() || shown(6).is_none() {
            return Err("a link message has no statistics");
        }
        // Those of IPv6: 38 and 7 numbers.
        let without = spec(&link).map(|len| len - 2 * 4 - (38 + 7) * 8);
        if stats(&brief) || spec(&brief).is_none() || spec(&brief) != without {
            return Err("a link message has statistics that the reader does not want");
        }
        let pio = ndp::RaPrefix {
            prefix: global(2, 0),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s: 86_400,
            preferred_lifetime_s: 3600,
        };
        let cfg = SlaacConfig::default();
        let _ = slaac::process_pio(name, MAC, &pio, cfg, monotonic_ns());
        let made = within(name, &pio.prefix[..8]);
        if !matches!(&made[..], [ifa] if ifa.addr.addr[8..] == token[8..]) {
            return Err("an address does not end with the token");
        }
        if set(&nest(7, &[0; 16])) != Some(0) || !within(name, &pio.prefix[..8]).is_empty() {
            return Err("an address outlived its token");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", link_messages_have_and_set_ipv6);

const NA: u8 = 136;
const RS: u8 = 133;
const NODAD: u32 = addrs::IFA_F_NODAD;
const SECOND_NS: u64 = 1_000_000_000;

fn link_local(last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..2].copy_from_slice(&LINK_LOCAL);
    a[15] = last;
    a
}

/// `addrconf_dad_completed`, `addrconf_rs_timer`: with its first link-local address a
/// device asks for routers, as often as `router_solicitations` says, less and less
/// often, until one has answered.
fn a_device_looks_for_a_router() -> TestResult {
    with_wire("v6conf-rs", |name| {
        iface::set_link_state(name, true);
        // The stack's own timer never gets to it: the first pause is an hour.
        sysctl::set_device(name, Key::RtrSolicitInterval, 3600);
        sysctl::set_device(name, Key::RtrSolicitMaxInterval, 5400);
        sysctl::set_device(name, Key::RtrSolicits, 3);
        let start = monotonic_ns();
        if configure(name, link_local(1), NODAD).is_err() || sent(RS).len() != 1 {
            return Err("the first solicitation did not go out with the address");
        }
        let asked = |after: u64| {
            let _ = conf::timer_pass(start + after * SECOND_NS);
            sent(RS).len()
        };
        // 0.9 to 1.1 of the interval.
        if asked(3200) != 0 || asked(4000) != 1 {
            return Err("the second one did not come after the interval");
        }
        // Twice that is above the maximum: 0.9 to 1.1 of it.
        if asked(4000 + 4800) != 0 || asked(4000 + 6000) != 1 {
            return Err("the third one did not come after the longest interval");
        }
        if asked(40_000) != 0 || asked(80_000) != 0 {
            return Err("more were sent than router_solicitations");
        }
        iface::set_link_state(name, false);
        sysctl::set_device(name, Key::RtrSolicits, 0);
        iface::set_link_state(name, true);
        let _ = configure(name, link_local(1), NODAD);
        if !sent(RS).is_empty() {
            return Err("a device that is to ask nobody did");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", a_device_looks_for_a_router);

/// `addrconf_dad_work` with `accept_dad` 2: a device whose hardware address another node
/// has too loses IPv6, but not for any other address.
fn a_duplicate_hardware_address_ends_ipv6() -> TestResult {
    with_iface("v6conf-dup", |name| {
        sysctl::set_device(name, Key::AcceptDad, 2);
        // Asked for long after the test.
        sysctl::set_device(name, Key::DadTransmits, 200);
        iface::set_link_state(name, true);
        let own = addrs::link_local_from_mac(MAC);
        if configure(name, link_local(2), 0).is_err() || configure(name, own, 0).is_err() {
            return Err("setup: the addresses were refused");
        }
        let after = |addr: [u8; 16]| {
            slaac::dad_failed(name, &addr);
            let _ = conf::timer_pass(monotonic_ns());
            sysctl::device(name, Key::DisableIpv6)
        };
        if after(link_local(2)) != 0 {
            return Err("another duplicate address ended IPv6");
        }
        // The stack's own timer may be at it.
        let _ = after(own);
        let ended = || {
            let disabled = sysctl::device(name, Key::DisableIpv6) == 1;
            (disabled && within(name, &[]).is_empty()).then_some(())
        };
        crate::rtnl::wait_for(5_000, ended)
            .ok_or("IPv6 did not end on a device with a duplicate hardware address")
    })
}
kernel_test_in!("net/ipv6_conf", a_duplicate_hardware_address_ends_ipv6);

/// RFC 4429, `ndisc_send_na`: an optimistic address is used while others are asked for
/// it, and overrides nothing that a neighbour knows. A solicitation to our own address
/// is answered with the hardware address only where `force_tllao` is set.
fn answers_to_solicitations_follow_the_sysctls() -> TestResult {
    with_iface("v6conf-na", |name| {
        sysctl::set_device(name, Key::OptimisticDad, 1);
        sysctl::set_device(name, Key::DadTransmits, 200);
        iface::set_link_state(name, true);
        let (sure, hopeful) = (global(3, 1), global(3, 2));
        let _ = configure(name, sure, NODAD);
        let _ = configure(name, hopeful, addrs::IFA_F_OPTIMISTIC);
        if within(name, &hopeful).first().map(|a| a.flags) != Some(0xc4)
            || !addrs::is_local(&hopeful)
        {
            return Err("an optimistic address is not used while it is asked for");
        }
        // The flags and whether the hardware address is there.
        let answer = |target: [u8; 16], to_group: bool| {
            let ask = ndp::build_ns(target, [2, 0, 0, 0, 0, 9]);
            match ndp::on_ns_in(0, name, link_local(9), None, to_group, &ask) {
                ndp::NdRxResult::SendBody { body, .. } => Some((body[4], body.len() > 24)),
                _ => None,
            }
        };
        const S: u8 = 0x40;
        const O: u8 = 0x20;
        const R: u8 = 0x80;
        if answer(sure, true) != Some((S | O, true)) || answer(sure, false) != Some((S, false)) {
            return Err("an answer has not the flags or the option that it should");
        }
        if answer(hopeful, true) != Some((S, true)) {
            return Err("the answer for an optimistic address overrides");
        }
        sysctl::set_device(name, Key::ForceTllao, 1);
        sysctl::set_device(name, Key::Forwarding, 1);
        if answer(sure, false) != Some((S | R, true)) {
            return Err("force_tllao or forwarding does not show in the answer");
        }
        let both = NODAD | addrs::IFA_F_OPTIMISTIC;
        sysctl::set_device(name, Key::OptimisticDad, 0);
        let _ = configure(name, global(3, 3), addrs::IFA_F_OPTIMISTIC);
        let _ = configure(name, global(3, 4), both);
        let flags = |addr: [u8; 16]| within(name, &addr).first().map(|a| a.flags);
        if flags(global(3, 3)) != Some(0xc0) || flags(global(3, 4)) != Some(0x82) {
            return Err("an address is optimistic although optimistic_dad is off");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", answers_to_solicitations_follow_the_sysctls);

/// `ndisc_recv_na`: what an advertisement that nobody asked for does, as
/// `drop_unsolicited_na` and `accept_untracked_na` say, and what becomes of neighbours
/// without carrier.
fn unasked_advertisements_follow_the_sysctls() -> TestResult {
    use crate::pkt_ipv6::{neighbor_advertisement, NA_FLAG_OVERRIDE};
    with_iface("v6conf-un", |name| {
        let carrier = |on: bool| {
            iface::set_link_metadata(name, on, None, None);
            iface::linkwatch_run_queue();
        };
        iface::set_link_state(name, true);
        carrier(true);
        let _ = configure(name, global(4, 1), NODAD);
        let says = |target: [u8; 16], last: u8| {
            let option = [2, 1, 2, 0, 0, 0, 0, last];
            let na = neighbor_advertisement(NA_FLAG_OVERRIDE, target, &option);
            let _ = ndp::on_na_in(0, name, target, &na);
            ndp::neigh_lookup(name, &target).map(|mac| mac[5])
        };
        let (near, far) = (global(4, 2), global(5, 2));
        if says(near, 1).is_some() {
            return Err("a host entered a neighbour that it did not ask for");
        }
        sysctl::set_device(name, Key::Forwarding, 1);
        sysctl::set_device(name, Key::AcceptUntrackedNa, 2);
        if says(near, 1) != Some(1) || says(far, 1).is_some() {
            return Err("a router did not enter the neighbours of its prefixes alone");
        }
        sysctl::set_device(name, Key::AcceptUntrackedNa, 1);
        sysctl::set_device(name, Key::DropUnsolicitedNa, 1);
        if says(far, 1).is_some() || says(near, 2) != Some(1) {
            return Err("an unasked advertisement was taken although they are dropped");
        }
        sysctl::set_device(name, Key::DropUnsolicitedNa, 0);
        if says(far, 1) != Some(1) || says(near, 2) != Some(2) {
            return Err("an unasked advertisement was not taken");
        }
        ndp::neigh_upsert(ndp::Neigh {
            iface: alloc::string::String::from(name),
            ip: global(4, 3),
            mac: Some(MAC),
            state: ndp::NeighState::Reachable,
            is_router: false,
            deadline_ns: 0,
        });
        sysctl::set_device(name, Key::NdiscEvictNocarrier, 0);
        carrier(false);
        if ndp::neigh_lookup(name, &near).is_none() {
            return Err("a neighbour was forgotten although ndisc_evict_nocarrier is 0");
        }
        carrier(true);
        sysctl::set_device(name, Key::NdiscEvictNocarrier, 1);
        carrier(false);
        if ndp::neigh_lookup(name, &near).is_some()
            || ndp::neigh_lookup(name, &global(4, 3)).is_none()
        {
            return Err("without carrier other neighbours stay than those for ever");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", unasked_advertisements_follow_the_sysctls);

/// `ndisc_send_unsol_na`: with `ndisc_notify` the link is told of the addresses of a
/// device that comes up or has another hardware address.
fn the_link_is_told_of_a_new_hardware_address() -> TestResult {
    with_wire("v6conf-ntf", |name| {
        iface::set_link_state(name, true);
        let _ = configure(name, global(6, 1), NODAD);
        let _ = sent(NA);
        let change = |last: u8| {
            let _ = iface::set_mac(name, [2, 0, 0, 0, 0x6e, last]);
            sent(NA)
        };
        if !change(1).is_empty() {
            return Err("the link was told although ndisc_notify is off");
        }
        sysctl::set_device(name, Key::NdiscNotify, 1);
        let told = change(2);
        if !matches!(&told[..], [na] if na.ends_with(&[2, 1, 2, 0, 0, 0, 0x6e, 2])) {
            return Err("the link was not told of the new hardware address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", the_link_is_told_of_a_new_hardware_address);

/// `ndisc_router_discovery`: a device takes from an advertisement what its `accept_ra_*`
/// let it, and no more.
fn advertisements_are_taken_as_the_sysctls_say() -> TestResult {
    use crate::ipv6::route;
    use crate::pkt_ipv6::router_advertisement;
    with_iface("v6conf-ra", |name| {
        iface::set_link_state(name, true);
        let (router, now) = (link_local(9), monotonic_ns());
        let hear = |hops: u8, flags: u8, lifetime: u16, options: &[u8]| {
            let body = router_advertisement(hops, flags, lifetime, 0, 0, options);
            ndp::on_ra_in(0, name, router, &body, now)
        };
        // The metric and the preference of the route through the router.
        let through = || {
            let all = route::list_all();
            let found = all.iter().find(|r| r.iface == name && r.prefix_len == 0);
            found.map(|r| (r.metric, r.pref))
        };
        let set = |key: Key, v: i32| {
            sysctl::set_device(name, key, v);
        };
        set(Key::AcceptRaDefrtr, 0);
        let _ = hear(33, 0, 1800, &[]);
        if through().is_some() || conf::hop_limit(0, name) != 64 {
            return Err("accept_ra_defrtr 0 did not leave the router alone");
        }
        set(Key::AcceptRaDefrtr, 1);
        set(Key::AcceptRaMinLft, 1801);
        let _ = hear(33, 0, 1800, &[]);
        if through().is_some() {
            return Err("a router was taken for less than accept_ra_min_lft");
        }
        set(Key::AcceptRaMinLft, 0);
        set(Key::AcceptRaMinHopLimit, 34);
        const HIGH: u8 = 1 << 3;
        let _ = hear(33, HIGH, 1800, &[]);
        if through() != Some((1024, route::PREF_HIGH)) || conf::hop_limit(0, name) != 64 {
            return Err("the router was not taken, or a hop limit below the least was");
        }
        set(Key::AcceptRaRtrPref, 0);
        set(Key::RaDefrtrMetric, 77);
        let _ = hear(34, HIGH, 1800, &[]);
        if through() != Some((77, route::PREF_MEDIUM)) || conf::hop_limit(0, name) != 34 {
            return Err("the metric, the preference or the hop limit did not follow");
        }
        let routes = route::list_all();
        if routes.iter().filter(|r| r.iface == name).count() != 1 {
            return Err("the route with the old metric stayed");
        }
        let _ = hear(0, 0, 0, &[]);
        if through().is_some() || conf::hop_limit(0, name) != 34 {
            return Err("the router did not go, or the hop limit 0 was taken");
        }
        // Its own address, as where the router is a program of this host.
        let _ = configure(name, router, NODAD);
        let _ = hear(64, 0, 1800, &[]);
        let own = through().is_some();
        set(Key::AcceptRaFromLocal, 1);
        let _ = hear(64, 0, 1800, &[]);
        if own || through().is_none() {
            return Err("accept_ra_from_local does not decide on the own advertisement");
        }

        // A prefix for ever, whose hosts may ask for one of their own.
        let mut prefix = alloc::vec![3, 4, 64, 0xd0];
        prefix.extend_from_slice(&[0xff; 8]);
        prefix.extend_from_slice(&[0; 4]);
        prefix.extend_from_slice(&global(7, 0));
        let count = |options: &[u8]| {
            let info = hear(64, 0, 1800, options);
            info.map(|info| info.prefixes.iter().filter(|p| p.autonomous).count())
        };
        set(Key::AcceptRaPinfo, 0);
        if count(&prefix) != Some(0) || !route::list_prefix_in(0, &global(7, 0), 64).is_empty() {
            return Err("a prefix was taken although accept_ra_pinfo is 0");
        }
        set(Key::AcceptRaPinfo, 1);
        let taken = count(&prefix);
        let on_link = route::list_prefix_in(0, &global(7, 0), 64);
        if taken != Some(1) || !matches!(&on_link[..], [r] if r.valid_deadline_ns == 0) {
            return Err("a prefix for ever is not on the link for ever");
        }
        set(Key::RaHonorPioPflag, 1);
        if count(&prefix) != Some(0) {
            return Err("ra_honor_pio_pflag did not keep the device from an address");
        }

        let mtu = |v: u32| {
            let mut option = alloc::vec![5, 1, 0, 0];
            option.extend_from_slice(&v.to_be_bytes());
            option
        };
        let sends = || iface::lookup(name).map(|dev| conf::mtu(&dev));
        let _ = hear(64, 0, 1800, &mtu(1400));
        if sends() != Some(1400) || conf::get(0, name).ra_mtu != 1400 {
            return Err("an advertised MTU is not that of IPv6 on the device");
        }
        let _ = hear(64, 0, 1800, &mtu(1501));
        let _ = hear(64, 0, 1800, &mtu(1279));
        set(Key::AcceptRaMtu, 0);
        let _ = hear(64, 0, 1800, &mtu(1300));
        if sends() != Some(1400) || conf::get(0, name).ra_mtu != 1279 {
            return Err("an MTU was taken that the device cannot have or is not to take");
        }
        set(Key::AcceptRa, 0);
        if hear(35, 0, 1800, &prefix).is_some() || conf::hop_limit(0, name) != 64 {
            return Err("a device that listens to no router took something");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", advertisements_are_taken_as_the_sysctls_say);

/// `inet6_ifinfo_notify`, `inet6_prefix_notify`, `NEIGH_VAR_SET`: programs hear of the
/// flags, the times and the prefixes of an advertisement, and neighbours are asked for
/// as often as it says.
fn advertisements_are_told_of() -> TestResult {
    use crate::pkt_ipv6::router_advertisement;
    /// `RTNLGRP_IPV6_IFINFO`, `RTNLGRP_IPV6_PREFIX`.
    const IFINFO: u32 = 1 << 11;
    const PREFIX: u32 = 1 << 17;
    with_wire("v6conf-rat", |name| {
        iface::set_link_state(name, true);
        let mut prefix = alloc::vec![3, 4, 64, 0xc0];
        prefix.extend_from_slice(&[0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0]);
        prefix.extend_from_slice(&global(8, 0));
        let hear = |group: u32, flags: u8, times: (u32, u32), options: &[u8]| {
            told(0, group, || {
                let body = router_advertisement(64, flags, 0, times.0, times.1, options);
                let _ = ndp::on_ra_in(0, name, link_local(9), &body, monotonic_ns());
            })
        };
        let first = hear(IFINFO, 0xc0, (0, 0), &[]);
        if first.len() != 1 || !hear(IFINFO, 0xc0, (0, 0), &[]).is_empty() {
            return Err("other flags are not told of once");
        }
        // Managed, other configuration.
        if conf::get(0, name).flags & 0xc0 != 0xc0 {
            return Err("the flags are not those of the device");
        }
        if hear(IFINFO, 0xc0, (60_000, 5), &[]).len() != 1 {
            return Err("the times of neighbours are not told of");
        }
        let time = |var| neigh6::get(0, name, var);
        if (time(Var::BaseReachableTime), time(Var::RetransTime)) != (60_000, 10)
            || time(Var::GcStaleTime) != 180_000
        {
            return Err("the times of neighbours are not those that were advertised");
        }
        let told_of = hear(PREFIX, 0, (0, 0), &prefix);
        let [message] = told_of.as_slice() else {
            return Err("a prefix is not told of once");
        };
        if message[4..6] != 52u16.to_ne_bytes()
            || message[24..28] != [3, 64, 3, 0]
            || attr(message, 12, 1) != Some(&global(8, 0)[..])
            || attr(message, 12, 2).map(<[u8]>::len) != Some(8)
        {
            return Err("the message has not the prefix");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", advertisements_are_told_of);

/// `addrconf_prefix_rcv`: programs hear of an advertised prefix after the address that the
/// device has in it, and not at all where it can make none.
fn a_prefix_is_told_of_after_its_address() -> TestResult {
    /// `RTNLGRP_IPV6_IFADDR`, `RTNLGRP_IPV6_ROUTE`, `RTNLGRP_IPV6_PREFIX`.
    const IFADDR: u32 = 1 << 8;
    const ROUTE: u32 = 1 << 10;
    const PREFIX: u32 = 1 << 17;
    with_wire("v6conf-pio", |name| {
        iface::set_link_state(name, true);
        sysctl::set_device(name, Key::AcceptDad, 0);
        let hear = |net: u8, len: u8| {
            let mut prefix = alloc::vec![3, 4, len, 0xc0];
            prefix.extend_from_slice(&[0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0]);
            prefix.extend_from_slice(&global(net, 0));
            let body = crate::pkt_ipv6::router_advertisement(64, 0, 0, 0, 0, &prefix);
            let told = told_to_any(0, || {
                crate::ipv6_stack::take_advertisement(0, name, link_local(9), &body);
            });
            let groups = told.into_iter().map(|(group, _)| group);
            let mut groups: Vec<u32> = groups
                .filter(|group| [IFADDR, ROUTE, PREFIX].contains(group))
                .collect();
            groups.dedup();
            groups
        };
        // A new address is told of once it is in use, one that lives on at once.
        let _ = hear(11, 64);
        let _ = addrs::dad_pass(monotonic_ns());
        if hear(11, 64) != [IFADDR, PREFIX] {
            return Err("a prefix is not told of after its address");
        }
        if hear(12, 80) != [ROUTE] {
            return Err("a prefix that is no good for an address is told of");
        }
        sysctl::set_device(name, Key::Autoconf, 0);
        if hear(13, 80) != [ROUTE, PREFIX] {
            return Err("a prefix is not told of where nobody makes addresses");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", a_prefix_is_told_of_after_its_address);

/// `ipv6_create_tempaddr`, `manage_tempaddrs`, `addrconf_verify_rtnl`: a public address
/// comes with a temporary one that has the lifetimes of the sysctls, another one takes
/// over before that is deprecated, and they end with the public one.
fn temporary_addresses_come_and_go() -> TestResult {
    with_iface("v6conf-tmp", |name| {
        let set = |key: Key, v: i32| {
            sysctl::set_device(name, key, v);
        };
        set(Key::UseTempaddr, 2);
        set(Key::AcceptDad, 0);
        set(Key::TempPreferedLft, 3600);
        set(Key::TempValidLft, 7200);
        set(Key::MaxDesyncFactor, 0);
        let start = monotonic_ns();
        let pio = ndp::RaPrefix {
            prefix: global(9, 0),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s: u32::MAX,
            preferred_lifetime_s: u32::MAX,
        };
        let advertise = |after: u64| {
            let cfg = SlaacConfig::default();
            slaac::process_pio(name, MAC, &pio, cfg, start + after * SECOND_NS)
        };
        let made = advertise(0);
        let Some(public) = made.first().map(|a| a.addr) else {
            return Err("a prefix gave no address");
        };
        // The temporary addresses, and how long they are preferred and valid.
        let temporary = || {
            let mut all = within(name, &pio.prefix[..8]);
            all.retain(|ifa| ifa.addr.temporary);
            let left = |at: u64| at.saturating_sub(start) / SECOND_NS;
            let show = |ifa: &addrs::Ifa| {
                let a = &ifa.addr;
                (left(a.preferred_deadline_ns), left(a.valid_deadline_ns))
            };
            all.iter().map(show).collect::<Vec<_>>()
        };
        if temporary() != [(3600, 7200)] {
            return Err("the first one has not the lifetimes of the sysctls");
        }
        let source = addrs::source_for(0, name, &global(9, 0xff));
        if source.is_none() || source == Some(public) {
            return Err("use_tempaddr 2 does not prefer the temporary address");
        }
        // Five seconds before it is deprecated: 2, and 3 attempts of a second each.
        let _ = addrs::age_tick(start + 3594 * SECOND_NS);
        if temporary().len() != 1 {
            return Err("the next one came too early");
        }
        let _ = addrs::age_tick(start + 3596 * SECOND_NS);
        if temporary() != [(7196, 10_796), (3600, 7200)] {
            return Err("the next one did not come before the first is deprecated");
        }
        let _ = addrs::age_tick(start + 3700 * SECOND_NS);
        let states: Vec<_> = within(name, &pio.prefix[..8])
            .iter()
            .map(|ifa| (ifa.addr.temporary, ifa.addr.state))
            .collect();
        let expected = [
            (true, AddrState::Preferred),
            (true, AddrState::Deprecated),
            (false, AddrState::Preferred),
        ];
        if states != expected {
            return Err("the first one alone is not deprecated");
        }
        // Advertisements prolong none beyond the sysctls.
        let _ = advertise(3700);
        if temporary() != [(7196, 10_796), (3600, 7200)] {
            return Err("an advertisement prolonged a temporary address");
        }
        if !addrs::remove(name, &public) || !temporary().is_empty() {
            return Err("temporary addresses outlived the public one");
        }

        let managed = addrs::IFA_F_MANAGETEMPADDR | NODAD;
        let config = Ifa6Config {
            flags: managed,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(0, name, global(10, 1), 80, config) != Err(22) {
            return Err("temporary addresses were promised outside a /64");
        }
        let _ = configure(name, global(10, 1), managed);
        let mut all = within(name, &global(10, 0)[..8]);
        all.retain(|ifa| ifa.addr.temporary);
        if all.len() != 1 {
            return Err("IFA_F_MANAGETEMPADDR made no temporary address");
        }
        let _ = configure(name, global(10, 1), NODAD);
        if within(name, &global(10, 0)[..8]).len() != 1 {
            return Err("the temporary address stayed without IFA_F_MANAGETEMPADDR");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", temporary_addresses_come_and_go);

/// `manage_tempaddrs`: a temporary address that got no successor, as the public one was
/// about to end, gets one once that lives on.
fn a_temporary_address_has_a_successor_after_all() -> TestResult {
    with_iface("v6conf-tmr", |name| {
        for (key, v) in [
            (Key::UseTempaddr, 2),
            (Key::AcceptDad, 0),
            (Key::TempPreferedLft, 3600),
            (Key::TempValidLft, 7200),
            (Key::MaxDesyncFactor, 0),
        ] {
            sysctl::set_device(name, key, v);
        }
        let start = monotonic_ns();
        let advertise = |lifetime_s: u32, after: u64| {
            let pio = ndp::RaPrefix {
                prefix: global(14, 0),
                prefix_len: 64,
                on_link: true,
                autonomous: true,
                valid_lifetime_s: lifetime_s,
                preferred_lifetime_s: lifetime_s,
            };
            let cfg = SlaacConfig::default();
            let _ = slaac::process_pio(name, MAC, &pio, cfg, start + after * SECOND_NS);
        };
        let temporary = || {
            let mut all = within(name, &global(14, 0)[..8]);
            all.retain(|ifa| ifa.addr.temporary);
            all.len()
        };
        advertise(3000, 0);
        // It would be preferred for 4 seconds, and has to be for more than 5.
        let _ = addrs::age_tick(start + 2996 * SECOND_NS);
        if temporary() != 1 {
            return Err("a successor was made that would be deprecated at once");
        }
        advertise(u32::MAX, 2997);
        let _ = addrs::age_tick(start + 3596 * SECOND_NS);
        if temporary() != 2 {
            return Err("the temporary address has no successor");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_conf",
    a_temporary_address_has_a_successor_after_all
);

/// `addrconf_verify_rtnl`: the listeners hear when an address is deprecated and when it
/// ends. `inet6_fill_ifaddr`: who made it, and when, is in the message.
fn the_end_of_an_address_is_told() -> TestResult {
    with_iface("v6conf-lft", |name| {
        iface::set_link_state(name, true);
        let start = monotonic_ns();
        let config = Ifa6Config {
            flags: NODAD,
            preferred_lft: 100,
            valid_lft: 200,
            proto: 7,
            ..Ifa6Config::default()
        };
        let _ = addrs::configure_in(0, name, global(11, 1), 64, config);
        // The kind of the message, IFA_FLAGS and IFA_PROTO.
        let hear = |after: u64| {
            let messages = told(0, 1 << 8, || {
                let _ = addrs::age_tick(start + after * SECOND_NS);
            });
            let about = |m: &Vec<u8>| {
                let proto = attr(m, 8, 11).map(<[u8]>::to_vec);
                (u16::from_ne_bytes([m[4], m[5]]), number(m, 8, 8), proto)
            };
            let ours = |m: &&Vec<u8>| attr(m, 8, 1) == Some(&global(11, 1)[..]);
            messages.iter().filter(ours).map(about).collect::<Vec<_>>()
        };
        let proto = Some(alloc::vec![7u8]);
        // `inet6_base_seq`: a dump that is under way says that they changed.
        let seq = || base_seq(0, Counted::Ipv6);
        let before = seq();
        if !hear(99).is_empty()
            || hear(101) != [(rt::RTM_NEWADDR, Some(0x22), proto.clone())]
            || hear(201) != [(rt::RTM_DELADDR, Some(0x22), proto)]
        {
            return Err("the end of an address was not told as it should be");
        }
        if seq().wrapping_sub(before) < 2 {
            return Err("the end of an address does not count as a change");
        }
        if !within(name, &[]).is_empty() {
            return Err("an address outlived its lifetime");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", the_end_of_an_address_is_told);

/// `ipv6_get_saddr_eval`: the rules by which one of several addresses is the source.
fn the_source_follows_the_rules() -> TestResult {
    const NET: u64 = 0x7636_0013;
    with_namespace(NET, |net| {
        let names = ["v6conf-sa", "v6conf-sb"];
        for name in names {
            iface::register(name, MAC, discard);
            iface::set_net_ns(name, net);
        }
        let give = |name: &str, addr: [u8; 16], preferred: u32| {
            let config = Ifa6Config {
                flags: NODAD,
                preferred_lft: preferred,
                valid_lft: 3600,
                ..Ifa6Config::default()
            };
            let _ = addrs::configure_in(net, name, addr, 64, config);
        };
        let [first, second] = names;
        let picks = |dst: [u8; 16]| addrs::source_for(net, first, &dst);
        let mut ula = global(12, 1);
        ula[0] = 0xfd;
        let run = || {
            give(second, global(13, 1), 3600);
            give(second, link_local(2), 3600);
            if picks(link_local(9)).is_some() {
                return Err("an address of another link is the source for a link-local one");
            }
            give(first, link_local(1), 3600);
            if picks(global(12, 9)) != Some(global(13, 1)) {
                return Err("the scope does not come before the device");
            }
            give(first, global(12, 1), 0);
            if picks(global(12, 9)) != Some(global(13, 1)) {
                return Err("a deprecated address comes before one that is not");
            }
            give(first, global(12, 2), 3600);
            give(first, ula, 3600);
            if picks(global(13, 9)) != Some(global(12, 2)) {
                return Err("the device or the label does not count");
            }
            let mut local = ula;
            local[7] = 0x77;
            if picks(local) != Some(ula) || picks(link_local(9)) != Some(link_local(1)) {
                return Err("the label or the smaller scope does not count");
            }
            give(first, global(14, 1), 3600);
            if picks(global(12, 9)) != Some(global(12, 2)) {
                return Err("the longest common prefix does not count");
            }
            if picks(global(13, 1)) != Some(global(13, 1)) {
                return Err("an own address is not the source for itself");
            }
            Ok(())
        };
        let outcome = run();
        for name in names {
            iface::unregister(name);
        }
        outcome
    })
}
kernel_test_in!("net/ipv6_conf", the_source_follows_the_rules);

/// `dev_forward_change`, `addrconf_join_solict`: a device is in the groups of its
/// addresses, and in those of all routers while it is one, for which it then filters.
fn a_router_joins_the_groups_of_all_routers() -> TestResult {
    use crate::ipv6::mcast;
    with_iface("v6conf-mc", |name| {
        let routers = |scope: u8| {
            let mut group = [0u8; 16];
            group[..2].copy_from_slice(&[0xff, scope]);
            group[15] = 2;
            group
        };
        let shown = |group: [u8; 16]| {
            let groups = mcast::shown(0, name);
            let found = groups.iter().find(|shown| shown.entry.addr == group);
            found.map_or((0, 0), |shown| (shown.users, shown.flags))
        };
        let users = |group: [u8; 16]| shown(group).0;
        let _ = configure(name, global(15, 0x77), NODAD);
        let _ = configure(name, global(16, 0x77), NODAD);
        let solicited = addrs::solicited_node_multicast(&global(15, 0x77));
        if users(addrs::ALL_NODES_MULTICAST) != 1 || users(solicited) != 2 {
            return Err("a device is not in the groups of its addresses");
        }
        // MAF_LOADED, and MAF_NOREPORT.
        if shown(solicited).1 != 4 || shown(addrs::ALL_NODES_MULTICAST).1 != 0xc {
            return Err("the flags of a group are not those of Linux");
        }
        let _ = write(name, Key::Forwarding, 1);
        if [1, 2, 5].map(|scope| users(routers(scope))) != [1; 3] {
            return Err("a router is not in the groups of all routers");
        }
        let _ = write(name, Key::Forwarding, 0);
        if users(routers(2)) != 0 {
            return Err("a host stayed in the group of all routers");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", a_router_joins_the_groups_of_all_routers);

/// `snmp6_seq_show`, `snmp6_dev_seq_show`: what came in on a device and what it sent are
/// counted for it and for its namespace.
fn packets_are_counted_for_their_device() -> TestResult {
    use crate::ipv6::mib;
    const NET: u64 = 0x7636_0014;
    const NAME: &str = "v6conf-mib";
    with_namespace(NET, |net| {
        iface::register(NAME, MAC, discard);
        iface::set_net_ns(NAME, net);
        let run = || {
            iface::set_link_state(NAME, true);
            let config = Ifa6Config {
                flags: NODAD,
                ..Ifa6Config::default()
            };
            let (own, peer) = (link_local(1), link_local(9));
            let _ = addrs::configure_in(net, NAME, own, 64, config);
            // A solicitation for our address, and one byte of it changed.
            let group = addrs::solicited_node_multicast(&own);
            let mut body = ndp::build_ns(own, [2, 0, 0, 0, 0, 9]);
            let sum = crate::ipv6_stack::icmp6_checksum(peer, group, &body);
            body[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = alloc::vec![0x60, 0, 0, 0, 0, body.len() as u8, 58, 255];
            packet.extend_from_slice(&peer);
            packet.extend_from_slice(&group);
            packet.extend_from_slice(&body);
            let _ = crate::ipv6_stack::rx_frame_csum(net, NAME, &packet, false);
            packet[60] ^= 1;
            let _ = crate::ipv6_stack::rx_frame_csum(net, NAME, &packet, false);
            for device in [Some(NAME), None] {
                let text = mib::render(net, device);
                let count = |name: &str| {
                    let mut lines = text.lines().map(str::split_whitespace);
                    lines.find_map(|mut words| {
                        (words.next() == Some(name)).then(|| words.next()?.parse::<u64>().ok())?
                    })
                };
                let expected = [
                    ("Ip6InReceives", 2),
                    ("Ip6InMcastPkts", 2),
                    ("Ip6InDelivers", 2),
                    ("Icmp6InMsgs", 2),
                    ("Icmp6InCsumErrors", 1),
                    ("Icmp6InNeighborSolicits", 1),
                    ("Icmp6InType135", 1),
                    ("Icmp6OutNeighborAdvertisements", 1),
                ];
                if expected.iter().any(|(name, n)| count(name) != Some(*n)) {
                    return Err("a packet was not counted, or not for its device");
                }
                // Messages are limited for the whole namespace, and there is no UDP-Lite.
                if count("Icmp6OutRateLimitHost").is_some() == device.is_some()
                    || text.contains("UdpLite6")
                    || text.contains("ReasmOverlaps")
                {
                    return Err("a file has a line that is not its own");
                }
                let has_index = count("ifIndex").is_some();
                if has_index != device.is_some() || count("Udp6NoPorts").is_some() == has_index {
                    return Err("a file has not the lines that it should have");
                }
            }
            Ok(())
        };
        let outcome = run();
        iface::unregister(NAME);
        outcome
    })
}
kernel_test_in!("net/ipv6_conf", packets_are_counted_for_their_device);

/// `__snmp6_fill_stats64`: a link message has the counters by `IPSTATS_MIB_*`, among them
/// one of overlapping fragments, which the files do not have.
fn link_messages_have_the_counters_in_order() -> TestResult {
    use crate::ipv6::mib::{self, Icmp6, Ip6};
    with_wire("v6conf-ord", |name| {
        iface::set_link_state(name, true);
        let counters = mib::of(0, name);
        // Each as often as its place says.
        for (place, what) in [
            (1, Ip6::InReceives),
            (4, Ip6::InNoECTPkts),
            (8, Ip6::OutRequests),
            (9, Ip6::OutTransmits),
            (11, Ip6::OutForwDatagrams),
            (12, Ip6::InHdrErrors),
            (20, Ip6::OutNoRoutes),
            (24, Ip6::ReasmFails),
            (29, Ip6::OutMcastPkts),
            (32, Ip6::InMcastOctets),
            (35, Ip6::OutBcastOctets),
        ] {
            counters.ip(what, 1000 + place);
        }
        counters.icmp(Icmp6::OutErrors);
        let piece = |offset: u16, more: u16, payload: &[u8]| {
            let mut packet = alloc::vec![0x60, 0, 0, 0, 0, 8 + payload.len() as u8, 44, 64];
            packet.extend_from_slice(&link_local(9));
            packet.extend_from_slice(&addrs::ALL_NODES_MULTICAST);
            packet.extend_from_slice(&[17, 0]);
            packet.extend_from_slice(&(offset | more).to_be_bytes());
            packet.extend_from_slice(&[0x76, 0x36, 0, 1]);
            packet.extend_from_slice(payload);
            packet
        };
        for packet in [piece(8, 1, &[0; 16]), piece(16, 1, &[0; 16])] {
            let _ = crate::ipv6_stack::rx_frame_csum(0, name, &packet, false);
        }
        let (ip, icmp) = mib::link_stats(0, name);
        if ip[0] != 38 || icmp[0] != 7 || icmp[4] != 1 || icmp[6] != 0 {
            return Err("the lengths, or the counters of ICMPv6, are not where they should be");
        }
        let own = [4, 8, 9, 11, 12, 20, 24, 29, 32, 35].map(|place| ip[place] / 1000);
        if own != [1; 10] || ip[11] != 1011 || ip[20] != 1020 {
            return Err("a counter is not in its place");
        }
        if ip[37] != 1 || ip[24] != 1025 {
            return Err("fragments that overlap are not counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", link_messages_have_the_counters_in_order);

/// `ip6_output`: a device that IPv6 is disabled on sends nothing and counts what it
/// discards, which the sender does not hear of.
fn a_device_without_ipv6_sends_nothing() -> TestResult {
    use crate::ipv6::mib;
    with_wire("v6conf-off", |name| {
        iface::set_link_state(name, true);
        let send = || {
            let body = ndp::build_rs(MAC);
            let to = addrs::ALL_NODES_MULTICAST;
            let result = crate::ipv6_stack::send_icmp6(name, link_local(1), to, &body, 255);
            let text = mib::render(0, Some(name));
            let discards = text.lines().find_map(|l| l.strip_prefix("Ip6OutDiscards"));
            let none = discards.map(str::trim) == Some("0");
            (result.is_ok(), sent(RS).len(), none)
        };
        if send() != (true, 1, true) {
            return Err("setup: a device with IPv6 did not send");
        }
        let _ = write(name, Key::DisableIpv6, 1);
        if send() != (true, 0, false) {
            return Err("a device without IPv6 sent, or did not count what it discarded");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", a_device_without_ipv6_sends_nothing);

/// `__ip6_append_data`, `ip6_send_skb`: a message that there is no memory for counts as
/// discarded, but for one of neighbour discovery (`ndisc_send_skb`).
fn a_lost_message_is_counted() -> TestResult {
    use crate::ipv6::mib;
    const ECHO_REQUEST: u8 = 128;
    const SOLICITATION: u8 = 135;
    with_wire("v6conf-lost", |name| {
        iface::set_link_state(name, true);
        let send = |kind: u8| {
            let mut body = [0; 77];
            body[0] = kind;
            let to = addrs::ALL_NODES_MULTICAST;
            let sent = crate::packet_memory::without_memory_for(body.len(), || {
                crate::ipv6_stack::send_icmp6(name, link_local(1), to, &body, 255)
            });
            let text = mib::render(0, Some(name));
            let discards = text.lines().find_map(|l| l.strip_prefix("Ip6OutDiscards"));
            let discards = discards.and_then(|n| n.trim().parse::<u32>().ok());
            (sent.is_err(), discards)
        };
        if send(SOLICITATION) != (true, Some(0)) {
            return Err("a lost message of neighbour discovery is counted, or is not lost");
        }
        if send(ECHO_REQUEST) != (true, Some(1)) {
            return Err("a lost message is not counted once");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_conf", a_lost_message_is_counted);
