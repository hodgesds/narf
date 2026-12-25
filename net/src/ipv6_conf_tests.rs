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
