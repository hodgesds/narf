// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_metrics.c (tcp_metrics_nl_family),
// include/uapi/linux/tcp_metrics.h of v6.17.
// Linux kernel credits: see LICENSES.md.

//! The generic netlink family `tcp_metrics`, with which `ip tcp_metrics` shows and
//! deletes the entries of [`super::metrics`] of the caller's network namespace. Anyone
//! may see them; a delete takes CAP_NET_ADMIN in the initial user namespace.

use alloc::vec::Vec;
use core::net::IpAddr;

use narf_lib::errno::{EAFNOSUPPORT, EINVAL, EOPNOTSUPP, EPERM, ESRCH};

use crate::netlink_generic::{
    register_context_handler, register_dump_handler, register_family, DumpSkb, GenlFamily,
    GenlOperation, GenlReply, NetlinkCallback, RequestContext, GENL_ADMIN_PERM,
};
use crate::netlink_route::push_rtattr;

use super::metrics::{self, Block, Value};

/// A number for the family. Linux gives it one at boot, and programs ask for it by
/// name.
pub const GENL_ID: u16 = 0x1C;

const CMD_GET: u8 = 1;
const CMD_DEL: u8 = 2;

/// `TCP_METRICS_ATTR_*`.
mod attr {
    pub const ADDR_IPV4: u16 = 1;
    pub const ADDR_IPV6: u16 = 2;
    pub const AGE: u16 = 3;
    pub const VALS: u16 = 6;
    pub const SADDR_IPV4: u16 = 11;
    pub const SADDR_IPV6: u16 = 12;
    /// `TCP_METRICS_ATTR_PAD`.
    pub const MAX: u16 = 13;
}

/// `GENL_CMD_CAP_DO`, `GENL_CMD_CAP_DUMP`.
const CAP_DO: u32 = 1 << 1;
const CAP_DUMP: u32 = 1 << 2;

static OPERATIONS: &[GenlOperation] = &[
    GenlOperation {
        command: CMD_GET,
        flags: CAP_DO | CAP_DUMP,
    },
    GenlOperation {
        command: CMD_DEL,
        flags: CAP_DO | GENL_ADMIN_PERM,
    },
];

fn no_context_handler(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
    Err(EOPNOTSUPP as i32)
}

/// `genl_register_family(&tcp_metrics_nl_family)`; more than once does nothing.
pub fn ensure_registered() {
    let registered = register_family(GenlFamily {
        id: GENL_ID,
        name: "tcp_metrics",
        version: 1,
        max_attr: u32::from(attr::MAX),
        operations: OPERATIONS,
        groups: &[],
        handler: no_context_handler,
    });
    if registered {
        let _ = register_context_handler(GENL_ID, handle);
        let _ = register_dump_handler(GENL_ID, CMD_GET, dump);
    }
}

/// `tcp_metrics_fill_info`.
fn describe(block: &Block) -> GenlReply {
    let mut attrs = Vec::new();
    match (block.ends.destination, block.ends.source) {
        (IpAddr::V4(destination), IpAddr::V4(source)) => {
            push_rtattr(&mut attrs, attr::ADDR_IPV4, &destination.octets());
            push_rtattr(&mut attrs, attr::SADDR_IPV4, &source.octets());
        }
        (destination, source) => {
            let octets = |addr: IpAddr| match addr {
                IpAddr::V4(addr) => addr.to_ipv6_mapped().octets(),
                IpAddr::V6(addr) => addr.octets(),
            };
            push_rtattr(&mut attrs, attr::ADDR_IPV6, &octets(destination));
            push_rtattr(&mut attrs, attr::SADDR_IPV6, &octets(source));
        }
    }
    let age_ms = block.age_ns() / 1_000_000;
    push_rtattr(&mut attrs, attr::AGE, &age_ms.to_ne_bytes());
    /// `TCP_METRIC_RTT_US`, `TCP_METRIC_RTTVAR_US`.
    const MICROSECONDS: [u16; 2] = [5, 6];
    let mut values = Vec::new();
    for value in [
        Value::Rtt,
        Value::RttVar,
        Value::SsThresh,
        Value::Cwnd,
        Value::Reordering,
    ] {
        let mut shown = block.get(value);
        if shown == 0 {
            continue;
        }
        if let Some(microseconds) = MICROSECONDS.get(value as usize) {
            push_rtattr(&mut values, microseconds + 1, &shown.to_ne_bytes());
            shown = (shown / 1000).max(1);
        }
        push_rtattr(&mut values, value as u16 + 1, &shown.to_ne_bytes());
    }
    if !values.is_empty() {
        push_rtattr(&mut attrs, attr::VALS, &values);
    }
    GenlReply {
        command: CMD_GET,
        attrs,
    }
}

/// The addresses of a request: that of the peer, and of this host.
#[derive(Default)]
struct Asked {
    destination: Option<IpAddr>,
    source: Option<IpAddr>,
}

/// `tcp_metrics_nl_policy` and `parse_nl_addr`. An IPv6 address that is shorter than one
/// is `EINVAL` as that of the peer, and none as that of this host. Of two addresses the
/// IPv4 one counts.
fn asked(raw: &[u8]) -> Result<Asked, i32> {
    let invalid = EINVAL as i32;
    let mut asked = Asked::default();
    let mut rest = raw;
    while let &[a, b, c, d, ..] = rest {
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let value = rest.get(4..len).ok_or(invalid)?;
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        let kind = u16::from_ne_bytes([c, d]) & 0x3fff;
        let slot = match kind {
            attr::ADDR_IPV4 | attr::ADDR_IPV6 => &mut asked.destination,
            attr::SADDR_IPV4 | attr::SADDR_IPV6 => &mut asked.source,
            _ => continue,
        };
        if matches!(kind, attr::ADDR_IPV4 | attr::SADDR_IPV4) {
            let octets = value.first_chunk::<4>().ok_or(invalid)?;
            *slot = Some(IpAddr::from(*octets));
        } else if value.len() > 16 {
            return Err(invalid);
        } else if let Some(octets) = value.first_chunk::<16>() {
            *slot = slot.or(Some(IpAddr::from(*octets)));
        } else if kind == attr::ADDR_IPV6 {
            return Err(invalid);
        }
    }
    Ok(asked)
}

/// `tcp_metrics_nl_cmd_get`, `tcp_metrics_nl_cmd_del`.
fn handle(
    command: u8,
    raw: &[u8],
    _dump: bool,
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let net_ns_id = context.net_ns_id;
    let asked = asked(raw)?;
    match (command, asked.destination) {
        // A handle for one interface covers no entry.
        (CMD_DEL, _) if !context.capable => Err(EPERM as i32),
        (CMD_GET, None) => Err(EAFNOSUPPORT as i32),
        (CMD_GET, Some(destination)) => {
            let found = metrics::find(net_ns_id, destination, asked.source);
            Ok(alloc::vec![describe(&found.ok_or(ESRCH as i32)?)])
        }
        (CMD_DEL, None) => {
            metrics::flush(net_ns_id);
            Ok(Vec::new())
        }
        (CMD_DEL, Some(destination)) => {
            match metrics::delete(net_ns_id, destination, asked.source) {
                true => Ok(Vec::new()),
                false => Err(ESRCH as i32),
            }
        }
        _ => Err(EOPNOTSUPP as i32),
    }
}

/// `tcp_metrics_nl_dump`.
fn dump(
    _command: u8,
    _raw: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    let kept = *cb;
    metrics::walk(context.net_ns_id, &mut cb.args[..2], |block| {
        skb.put(&kept, &describe(block), false)
    });
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::{Ipv4Addr, Ipv6Addr};

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::metrics::__remember;
    use super::*;
    use crate::netlink_generic::{build_replies_with_context, ReplyOptions, __dump};

    /// Not a namespace any test creates.
    const NET: u64 = u64::MAX - 12;
    const HERE: [u8; 4] = [10, 0, 0, 1];

    /// The answer to a request: the command and the attributes, or the errno.
    fn ask(command: u8, attrs: &[u8], admin: bool) -> Result<Vec<u8>, i32> {
        let mut message = Vec::new();
        let len = 20 + attrs.len() as u32;
        message.extend_from_slice(&len.to_ne_bytes());
        message.extend_from_slice(&GENL_ID.to_ne_bytes());
        // NLM_F_REQUEST | NLM_F_ACK.
        message.extend_from_slice(&5u16.to_ne_bytes());
        message.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, command, 1, 0, 0]);
        message.extend_from_slice(attrs);
        let context = RequestContext {
            net_ns_id: NET,
            init_net_admin: admin,
            net_admin: true,
            ..RequestContext::default()
        };
        let replies = build_replies_with_context(&message, ReplyOptions::default(), context);
        let first = replies.unwrap_or_default().into_iter().next();
        let first = first.unwrap_or_default();
        match first.get(16..20) {
            // NLMSG_ERROR.
            Some(errno) if first[4..6] == [2, 0] => {
                match i32::from_ne_bytes([errno[0], errno[1], errno[2], errno[3]]) {
                    0 => Ok(Vec::new()),
                    errno => Err(-errno),
                }
            }
            Some(_) => Ok(first[20..].to_vec()),
            None => Err(i32::MIN),
        }
    }

    fn address(kind: u16, octets: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        push_rtattr(&mut raw, kind, octets);
        raw
    }

    /// `ip tcp_metrics show`, `get`, `delete` and `flush`: who may, what is shown, and the
    /// errno where there is nothing.
    fn entries_are_shown_and_deleted() -> TestResult {
        ensure_registered();
        metrics::flush(NET);
        let near = [10, 0, 0, 2];
        let near6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets();
        let here6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets();
        __remember(
            NET,
            Ipv4Addr::from(HERE).into(),
            Ipv4Addr::from(near).into(),
        );
        __remember(NET, here6.into(), near6.into());
        let shown = ask(CMD_GET, &address(attr::ADDR_IPV4, &near), false).unwrap_or_default();
        let mut vals = Vec::new();
        // A round trip of 1.5 ms in eighths, half of that as its variation.
        for (kind, value) in [(6, 12_000u32), (1, 12), (7, 6000), (2, 6), (4, 20)] {
            push_rtattr(&mut vals, kind, &value.to_ne_bytes());
        }
        let expected = [
            address(attr::ADDR_IPV4, &near),
            address(attr::SADDR_IPV4, &HERE),
        ]
        .concat();
        let context = RequestContext {
            net_ns_id: NET,
            ..RequestContext::default()
        };
        let listed = __dump(GENL_ID, CMD_GET, &[], context).map(|list| list.len());
        let other = [
            address(attr::ADDR_IPV4, &near),
            address(attr::SADDR_IPV4, &[10, 0, 0, 9]),
        ]
        .concat();
        let results = [
            ask(CMD_GET, &[], false),
            ask(CMD_GET, &address(attr::ADDR_IPV6, &near6[..8]), false),
            ask(CMD_GET, &other, false),
            ask(CMD_DEL, &address(attr::ADDR_IPV4, &near), false),
            ask(CMD_DEL, &other, true),
            ask(CMD_DEL, &address(attr::ADDR_IPV4, &near), true),
            ask(CMD_DEL, &address(attr::ADDR_IPV4, &near), true),
            ask(CMD_GET, &address(attr::ADDR_IPV6, &near6), false).map(|_| Vec::new()),
            ask(CMD_DEL, &[], true),
            ask(CMD_GET, &address(attr::ADDR_IPV6, &near6), false),
        ];
        metrics::flush(NET);
        kt_assert!(
            shown.starts_with(&expected) && shown.ends_with(&address(attr::VALS, &vals)),
            "an entry is not shown as Linux shows it"
        );
        kt_assert_eq!(listed, Ok(2));
        let no_entry = Err(ESRCH as i32);
        kt_assert_eq!(
            results,
            [
                Err(EAFNOSUPPORT as i32),
                Err(EINVAL as i32),
                no_entry.clone(),
                Err(EPERM as i32),
                no_entry.clone(),
                Ok(Vec::new()),
                no_entry.clone(),
                Ok(Vec::new()),
                Ok(Vec::new()),
                no_entry,
            ]
        );
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/metrics", entries_are_shown_and_deleted);
}
