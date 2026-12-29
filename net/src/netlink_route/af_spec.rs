// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `IFLA_AF_SPEC` of a link: what each family says about the device, and sets
//! (`rtnl_fill_link_af`, `validate_linkmsg` and `do_setlink`, net/core/rtnetlink.c, and
//! `inet_af_ops`, net/ipv4/devinet.c of v7.4). The part of IPv6 is [`super::inet6_link`]'s.

use alloc::vec::Vec;

use narf_lib::sysctl::ipv4_conf::{self, Key, Settable, Target};

use super::dump::{AF_BRIDGE, ERANGE};
use super::{
    inet6_link, netconf4, push_rtattr, rta_align, LinkInfo, AF_INET, AF_INET6, EAFNOSUPPORT,
    EINVAL, EOPNOTSUPP,
};

const IFLA_INET_CONF: u16 = 1;

const INET: u16 = AF_INET as u16;
const INET6: u16 = AF_INET6 as u16;
const BRIDGE: u16 = AF_BRIDGE as u16;

/// `nla_for_each_nested`: the types and the payloads of the attributes in `raw`, up to one
/// that does not end in it.
fn nested(mut raw: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(*raw.first_chunk::<2>()?));
        let kind = u16::from_ne_bytes(raw.get(2..4)?.try_into().ok()?) & 0x3fff;
        let payload = raw.get(4..len)?;
        raw = raw.get(rta_align(len)..).unwrap_or(&[]);
        Some((kind, payload))
    })
}

/// `rtnl_fill_link_af`: the payload of `IFLA_AF_SPEC`, a nest for each family that the
/// device has. `ext_mask` is `IFLA_EXT_MASK` of the request.
pub(super) fn fill(link: &LinkInfo, ext_mask: u32) -> Vec<u8> {
    let (net_ns_id, name) = (link.nets.0, link.name.as_str());
    let mut out = Vec::new();
    // `inet_fill_link_af`.
    if netconf4::is_there(net_ns_id, name) {
        let values = ipv4_conf::devconf(net_ns_id, name);
        let values: Vec<u8> = values.iter().flat_map(|v| v.to_ne_bytes()).collect();
        let mut inet = Vec::new();
        push_rtattr(&mut inet, IFLA_INET_CONF, &values);
        push_rtattr(&mut out, INET, &inet);
    }
    let inet6 = inet6_link::fill_attrs(net_ns_id, name, ext_mask);
    if !inet6.is_empty() {
        push_rtattr(&mut out, INET6, &inet6);
    }
    out
}

/// `validate_linkmsg`: whether the families can do what `af_spec` asks of the device
/// `name`. Nothing is done before that. A new device (`None`) has no family yet
/// (`rtnl_create_link`).
pub(super) fn validate(net_ns_id: u64, name: Option<&str>, af_spec: &[u8]) -> Result<(), i32> {
    for (family, attrs) in nested(af_spec) {
        // `br_af_ops` has no `set_link_af`.
        if family == BRIDGE {
            return Err(EOPNOTSUPP);
        }
        let name = name.ok_or(EAFNOSUPPORT)?;
        match family {
            INET => validate_inet(net_ns_id, name, attrs)?,
            INET6 => inet6_link::validate(net_ns_id, name, attrs)?,
            _ => return Err(EAFNOSUPPORT),
        }
    }
    Ok(())
}

/// The settings in what a request has for IPv4: their numbers and their values.
fn inet_conf(attrs: &[u8]) -> Option<&[u8]> {
    let confs = nested(attrs).filter(|(kind, _)| *kind == IFLA_INET_CONF);
    confs.last().map(|(_, conf)| conf)
}

/// `inet_validate_link_af`.
fn validate_inet(net_ns_id: u64, name: &str, attrs: &[u8]) -> Result<(), i32> {
    if !netconf4::is_there(net_ns_id, name) {
        return Err(EAFNOSUPPORT);
    }
    let conf = inet_conf(attrs).unwrap_or(&[]);
    // `inet_af_policy`: NLA_NESTED.
    if (1..4).contains(&conf.len()) {
        return Err(ERANGE);
    }
    // `inet_devconf_policy`, with NL_VALIDATE_STRICT.
    let mut taken = 0;
    for (number, v) in nested(conf) {
        let key = Key::of_number(usize::from(number)).ok_or(EINVAL)?;
        let v = i32::from_ne_bytes(v.try_into().map_err(|_| EINVAL)?);
        match key.settable() {
            Settable::Nothing => return Err(EINVAL),
            Settable::Within(least, most) if !(least..=most).contains(&i64::from(v)) => {
                return Err(ERANGE);
            }
            Settable::Any | Settable::Within(..) => {}
        }
        taken += rta_align(4 + 4);
    }
    // Something is left behind the last one.
    if taken < conf.len() {
        return Err(EINVAL);
    }
    Ok(())
}

/// `do_setlink`: do what `af_spec` asks, which [`validate`] has seen, in its order. The
/// device is to be told of (`notify`) once a family has done its part.
pub(super) fn set(
    net_ns_id: u64,
    name: &str,
    af_spec: &[u8],
    notify: &mut bool,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    for (family, attrs) in nested(af_spec) {
        match family {
            // `inet_set_link_af`. A listener to RTNLGRP_IPV4_NETCONF is told as of a write to
            // the file.
            INET => {
                for (number, v) in nested(inet_conf(attrs).unwrap_or(&[])) {
                    let key = Key::of_number(usize::from(number));
                    if let Some((key, v)) = key.zip(v.first_chunk::<4>()) {
                        let v = u32::from_ne_bytes(*v);
                        let _ = ipv4_conf::write(net_ns_id, Target::Device(name), key, v);
                    }
                }
            }
            INET6 => inet6_link::set_link_af(net_ns_id, name, attrs, msg)?,
            _ => {}
        }
        *notify = true;
    }
    Ok(())
}
