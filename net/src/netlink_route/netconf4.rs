// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_GETNETCONF` and `RTM_NEWNETCONF` for IPv4 (`inet_netconf_*`, net/ipv4/devinet.c of
//! v6.17): the `net.ipv4.conf` settings that routing daemons follow (`ip -4 monitor
//! netconf`).

use alloc::vec::Vec;

use narf_lib::sysctl::ipv4_conf::{self as conf, Key, Target};

use super::dump::{
    attr_u32, nlmsg_parse, ExtAck, Pol, Policy, NL_VALIDATE_DEPRECATED_STRICT, NL_VALIDATE_LIBERAL,
};
use super::netconf::{
    NETCONFA_IFINDEX_ALL, NETCONFA_IFINDEX_DEFAULT, RTM_DELNETCONF, RTM_NEWNETCONF,
};
use super::{
    build_newaddr, clear_multipart, frame_message, iface_name_for_index_in, ifindex_for_name_in,
    multicast, push_rtattr, AddrInfo, AF_INET, EINVAL, ENODEV, NLMSG_HDRLEN, NLM_F_MULTI,
    RTM_DELADDR,
};
use crate::iface::NetIfaceSnapshot;
use crate::ip_output::IPV4_MIN_MTU;
use crate::netdev_notifier as nn;

const NETCONFA_IFINDEX: u16 = 1;

/// `inet_netconf_fill_devconf`: the attributes of a message in their order
/// (NETCONFA_FORWARDING, _RP_FILTER, _MC_FORWARDING, _BC_FORWARDING, _PROXY_NEIGH and
/// _IGNORE_ROUTES_WITH_LINKDOWN).
const SHOWN: [(u16, Key); 6] = [
    (2, Key::Forwarding),
    (3, Key::RpFilter),
    (4, Key::McForwarding),
    (8, Key::BcForwarding),
    (5, Key::ProxyArp),
    (6, Key::IgnoreLinkdown),
];

/// `RTNLGRP_IPV4_NETCONF` as a legacy group mask.
const IPV4_NETCONF_GROUP: u32 = 1 << (24 - 1);

/// `devconf_ipv4_policy`.
const DEVCONF_IPV4_POLICY: Policy = Policy {
    maxtype: 9,
    strict_start: 0,
    entry: |ty| match ty {
        1..=3 | 5 | 6 => Pol::Unspec(4),
        _ => Pol::Unspec(0),
    },
};

/// `__in_dev_get_rtnl`: whether the device has IPv4.
pub(super) fn is_there(net_ns_id: u64, name: &str) -> bool {
    crate::iface::lookup_in(net_ns_id, name)
        .is_some_and(|dev| dev.name == "lo" || dev.mtu >= IPV4_MIN_MTU)
}

/// `inet_netconf_fill_devconf`: `only` one of the settings of `target`, or all.
fn fill(
    net_ns_id: u64,
    target: Target<'_>,
    ifindex: i32,
    only: Option<Key>,
    seq: u32,
    flags: u16,
) -> Vec<u8> {
    // `struct netconfmsg`, aligned.
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    push_rtattr(&mut body, NETCONFA_IFINDEX, &ifindex.to_ne_bytes());
    let shown = SHOWN
        .iter()
        .filter(|(_, key)| only.is_none_or(|only| only == *key));
    for (kind, key) in shown {
        let v = match target {
            Target::All => conf::all(*key),
            Target::Default => conf::default_value(*key),
            Target::Device(iface) => conf::device_in(net_ns_id, iface, *key),
        };
        push_rtattr(&mut body, *kind, &v.to_ne_bytes());
    }
    frame_message(RTM_NEWNETCONF, flags, seq, 0, &body)
}

/// `inet_netconf_notify_devconf`.
fn notify(net_ns_id: u64, target: Target<'_>, only: Option<Key>) {
    let ifindex = match target {
        Target::All => NETCONFA_IFINDEX_ALL,
        Target::Default => NETCONFA_IFINDEX_DEFAULT,
        Target::Device(iface) if is_there(net_ns_id, iface) => {
            match ifindex_for_name_in(net_ns_id, iface) {
                Some(ifindex) => ifindex as i32,
                None => return,
            }
        }
        Target::Device(_) => return,
    };
    let message = fill(net_ns_id, target, ifindex, only, 0, 0);
    multicast(net_ns_id, IPV4_NETCONF_GROUP, &message);
}

/// `__devinet_sysctl_unregister`: the device of number `ifindex` has no settings any more.
fn notify_gone(net_ns_id: u64, ifindex: u32) {
    let mut body = alloc::vec![AF_INET, 0, 0, 0];
    push_rtattr(&mut body, NETCONFA_IFINDEX, &ifindex.to_ne_bytes());
    let message = frame_message(RTM_DELNETCONF, 0, 0, 0, &body);
    multicast(net_ns_id, IPV4_NETCONF_GROUP, &message);
}

/// `devinet_conf_proc`, `devinet_sysctl_forward`: a write to a file has changed `key`.
fn setting_changed(target: Target<'_>, key: Key) {
    if !matches!(
        key,
        Key::Forwarding | Key::RpFilter | Key::ProxyArp | Key::IgnoreLinkdown
    ) {
        return;
    }
    let net_ns_id = match target {
        Target::Device(iface) => crate::iface::lookup(iface).map_or(0, |dev| dev.net_ns_id),
        // They hold for the machine, and the initial namespace alone changes them.
        Target::All | Target::Default => 0,
    };
    notify(net_ns_id, target, Some(key));
}

/// `inetdev_event`, as far as it is about the settings of a device.
fn netdevice_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    let (net_ns_id, target) = (dev.net_ns_id, Target::Device(&dev.name));
    match event {
        nn::NETDEV_REGISTER => notify(net_ns_id, target, None),
        // `devinet_sysctl_unregister`, `devinet_sysctl_register`.
        nn::NETDEV_CHANGENAME => {
            notify_gone(net_ns_id, dev.ifindex);
            notify(net_ns_id, target, None);
        }
        nn::NETDEV_CHANGEMTU => mtu_changed(dev, info.old_mtu),
        nn::NETDEV_UNREGISTER => notify_gone(net_ns_id, dev.ifindex),
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
}

/// IPv4 is over on a device whose MTU is too small for it (`inetdev_destroy`), and starts
/// anew where that was so before (`inetdev_init`).
fn mtu_changed(dev: &NetIfaceSnapshot, old: Option<u32>) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    let has_room = dev.name == "lo" || dev.mtu >= IPV4_MIN_MTU;
    let had_room = dev.name == "lo" || old.is_none_or(|old| old >= IPV4_MIN_MTU);
    if had_room && !has_room {
        for address in crate::ifaddr::iface_addrs(name) {
            let info = AddrInfo {
                ifindex: dev.ifindex,
                prefix_len: address.prefix_len,
                addr: address.addr.0,
                label: (*dev.ifname).into(),
            };
            let mut message = build_newaddr(&info, 0, 0);
            message[4..6].copy_from_slice(&RTM_DELADDR.to_ne_bytes());
            clear_multipart(&mut message);
            crate::iface::del_addr(name, address.addr.0, address.prefix_len);
            // `RTNLGRP_IPV4_IFADDR`.
            multicast(net_ns_id, 1 << (5 - 1), &message);
        }
        crate::iface::family_event(name, false, false);
        notify_gone(net_ns_id, dev.ifindex);
    } else if has_room && !had_room {
        crate::iface::family_event(name, false, true);
        notify(net_ns_id, Target::Device(name), None);
    }
}

static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: netdevice_event,
    // `ip_netdev_notifier`.
    priority: 0,
};

/// `devinet_init`: from now on listeners hear of writes to the files and of devices.
pub fn init() {
    conf::install_listener(setting_changed);
    let _ = nn::register_netdevice_notifier(&NOTIFIER);
}

/// `inet_netconf_get_devconf`: the settings that the request names.
pub(super) fn get(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    seq: u32,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    // `inet_netconf_valid_get_req`.
    if req.len() <= NLMSG_HDRLEN {
        *msg = Some("ipv4: Invalid header for netconf get request");
        return Err(EINVAL);
    }
    let validate = if strict {
        NL_VALIDATE_DEPRECATED_STRICT
    } else {
        NL_VALIDATE_LIBERAL
    };
    let mut extack = ExtAck::default();
    let tb = nlmsg_parse(req, 1, &DEVCONF_IPV4_POLICY, validate, &mut extack)
        .inspect_err(|_| *msg = extack.msg)?;
    let mut given = tb.iter().enumerate().filter(|(_, attr)| attr.is_some());
    if strict && given.any(|(kind, _)| kind != usize::from(NETCONFA_IFINDEX)) {
        *msg = Some("ipv4: Unsupported attribute in netconf get request");
        return Err(EINVAL);
    }
    let attr = tb[usize::from(NETCONFA_IFINDEX)].ok_or(EINVAL)?;
    let ifindex = attr_u32(req, attr) as i32;
    let of = |target| fill(net_ns_id, target, ifindex, None, seq, 0);
    match ifindex {
        NETCONFA_IFINDEX_ALL => Ok(of(Target::All)),
        NETCONFA_IFINDEX_DEFAULT => Ok(of(Target::Default)),
        _ => {
            let name = iface_name_for_index_in(net_ns_id, ifindex as u32)
                .filter(|name| is_there(net_ns_id, name))
                .ok_or(ENODEV)?;
            Ok(of(Target::Device(&name)))
        }
    }
}

/// `inet_netconf_dump_devconf`: the message of a dump about `target`, whose number is
/// `ifindex`.
pub(super) fn dumped(net_ns_id: u64, target: Target<'_>, ifindex: i32, seq: u32) -> Vec<u8> {
    fill(net_ns_id, target, ifindex, None, seq, NLM_F_MULTI)
}
