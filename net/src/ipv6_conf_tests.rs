// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv6.conf.*` does to devices (net/ipv6/addrconf.c): each test has its own
//! device or network namespace and takes it away at the end.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::ipv6::addrs::{self, AddrState, Ifa6Config};
use crate::ipv6::slaac::{self, SlaacConfig};
use crate::ipv6::{conf, ndp};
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
fn told(net_ns_id: u64, group: u32, body: impl FnOnce()) -> Vec<Vec<u8>> {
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
        .filter(|(net, to, _)| *net == net_ns_id && *to == group)
        .map(|(_, _, message)| message)
        .collect()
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
        let body = crate::pkt_ipv6::router_advertisement(64, 0, 1800, 0, 0, &[]);
        let listens = || {
            let _ = ndp::on_ra_in(net, NAME, ROUTER, &body, monotonic_ns());
            !ndp::routers_in(net).is_empty()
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
            let _ = set(Target::Device(NAME), Key::ForceForwarding, 1);
            if !sysctl::forwards(net, NAME) {
                return Err("force_forwarding does not make the device forward");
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
/// default by their numbers, and every one of them in a dump.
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
        iface::set_mtu(name, 1500);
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
                (&STABLE[..], AddrState::Duplicate),
                (&SECOND[..], AddrState::Tentative),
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
        let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap();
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
        let pio = ndp::RaPrefix {
            prefix: global(2, 0),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s: 86_400,
            preferred_lifetime_s: 3600,
        };
        let cfg = SlaacConfig {
            privacy_extensions: false,
            ..SlaacConfig::default()
        };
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
