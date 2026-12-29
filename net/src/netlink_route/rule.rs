// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/core/fib_rules.c`,
// `net/ipv4/fib_rules.c`, `net/ipv6/fib6_rules.c`).

//! RTM_NEWRULE and RTM_DELRULE, and the message that shows a rule.

use alloc::string::String;
use alloc::vec::Vec;

use super::dump::{self, Tb};
use super::{
    frame_message, push_rtattr, table_byte, MutationAuthority, NlMsgHdr, AF_INET, AF_INET6, EINVAL,
    FRA_FWMARK, FRA_FWMASK, FRA_PRIORITY, FRA_TABLE, NLMSG_HDRLEN, NLM_F_EXCL, NLM_F_MULTI,
    RTM_NEWRULE,
};
use crate::fib_rules::{
    FibRule, Ports, RuleSet, ACT_GOTO, ACT_TO_TABLE, DSCP_MASK, RULE_IIF_DETACHED,
    RULE_OIF_DETACHED, RULE_UNRESOLVED,
};

/// `struct fib_rule_hdr`: family, dst_len, src_len, tos, table, two unused
/// bytes, action, flags.
const HDR_LEN: usize = 12;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_TUN_ID: u16 = 12;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub(super) const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_OIFNAME: u16 = 17;
const FRA_L3MDEV: u16 = 19;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;
const FRA_DSCP: u16 = 25;
const FRA_FLOWLABEL: u16 = 26;
const FRA_FLOWLABEL_MASK: u16 = 27;
const FRA_SPORT_MASK: u16 = 28;
const FRA_DPORT_MASK: u16 = 29;
const FRA_DSCP_MASK: u16 = 30;

/// `fib_rule_policy`.
const POLICY: dump::Policy = dump::Policy {
    maxtype: FRA_DSCP_MASK,
    strict_start: FRA_DPORT_RANGE + 1,
    entry: |ty| match ty {
        FRA_IIFNAME | FRA_OIFNAME => dump::Pol::Str(15),
        FRA_GOTO
        | FRA_PRIORITY
        | FRA_FWMARK
        | FRA_SUPPRESS_IFGROUP
        | FRA_SUPPRESS_PREFIXLEN
        | FRA_TABLE
        | FRA_FWMASK
        | FRA_FLOWLABEL
        | FRA_FLOWLABEL_MASK => dump::Pol::U32,
        FRA_TUN_ID | FRA_UID_RANGE => dump::Pol::Unspec(8),
        FRA_L3MDEV | FRA_PROTOCOL | FRA_IP_PROTO | FRA_DSCP | FRA_DSCP_MASK => dump::Pol::U8,
        FRA_SPORT_RANGE | FRA_DPORT_RANGE => dump::Pol::Unspec(4),
        FRA_SPORT_MASK | FRA_DPORT_MASK => dump::Pol::U16,
        _ => dump::Pol::Unspec(0),
    },
};

/// The attributes of a request.
pub(super) struct Attrs<'a> {
    pub(super) request: &'a [u8],
    pub(super) tb: Tb,
}

impl<'a> Attrs<'a> {
    pub(super) fn raw(&self, kind: u16) -> Option<&'a [u8]> {
        let (at, len) = self.tb.get(usize::from(kind)).copied().flatten()?;
        self.request.get(at..at + len)
    }

    fn bytes<const N: usize>(&self, kind: u16) -> Option<[u8; N]> {
        self.raw(kind)?.get(..N)?.try_into().ok()
    }

    fn u8(&self, kind: u16) -> Option<u8> {
        self.bytes(kind).map(|[byte]: [u8; 1]| byte)
    }

    pub(super) fn u16(&self, kind: u16) -> Option<u16> {
        self.bytes(kind).map(u16::from_ne_bytes)
    }

    pub(super) fn u32(&self, kind: u16) -> Option<u32> {
        self.bytes(kind).map(u32::from_ne_bytes)
    }

    fn name(&self, kind: u16) -> Result<String, i32> {
        let raw = self.raw(kind).unwrap_or(&[]);
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        let name = core::str::from_utf8(&raw[..end]).map_err(|_| EINVAL)?;
        Ok(String::from(name))
    }
}

/// Refuse a request with `text` as its extended ACK (`NL_SET_ERR_MSG`).
fn refuse<T>(msg: &mut Option<&'static str>, text: &'static str) -> Result<T, i32> {
    *msg = Some(text);
    Err(EINVAL)
}

/// `nla_get_port_range` and `fib_nl2rule_port_mask`.
fn ports(
    attrs: &Attrs<'_>,
    range: u16,
    mask: u16,
    msg: &mut Option<&'static str>,
) -> Result<Ports, i32> {
    let mut ports = Ports::default();
    if let Some([a, b, c, d]) = attrs.bytes::<4>(range) {
        ports.start = u16::from_ne_bytes([a, b]);
        ports.end = u16::from_ne_bytes([c, d]);
        // `fib_rule_port_range_valid`.
        if !ports.is_set() || ports.end == u16::MAX || ports.start > ports.end {
            return refuse(
                msg,
                if range == FRA_SPORT_RANGE {
                    "Invalid sport range"
                } else {
                    "Invalid dport range"
                },
            );
        }
        if ports.start == ports.end {
            ports.mask = u16::MAX;
        }
    }
    if let Some(mask) = attrs.u16(mask) {
        if !ports.is_set() {
            return refuse(msg, "Cannot specify port mask without port value");
        }
        if ports.start != ports.end {
            return refuse(msg, "Cannot specify port mask for port range");
        }
        if ports.start & !mask != 0 {
            return refuse(msg, "Invalid port mask");
        }
        ports.mask = mask;
    }
    Ok(ports)
}

/// The type of service of a rule: that of the header, or FRA_DSCP with its mask
/// (`fib4_nl2rule_dscp`, `fib6_nl2rule_dscp`).
fn dscp(
    attrs: &Attrs<'_>,
    family: u8,
    tos: u8,
    rule: &mut FibRule,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    /// `INET_DSCP_LEGACY_TOS_MASK`.
    const TOS_MASK: u8 = 0x1c;
    if tos & !DSCP_MASK != 0 {
        return refuse(msg, "Invalid dsfield (tos): ECN bits must be 0");
    }
    let whole = if family == AF_INET {
        TOS_MASK
    } else {
        DSCP_MASK
    };
    if tos & !whole != 0 {
        return refuse(msg, "Invalid tos");
    }
    rule.dscp = tos;
    rule.dscp_mask = if tos == 0 { 0 } else { whole };
    let (dscp, mask) = (attrs.u8(FRA_DSCP), attrs.u8(FRA_DSCP_MASK));
    if dscp
        .into_iter()
        .chain(mask)
        .any(|value| value > DSCP_MASK >> 2)
    {
        return refuse(msg, "reserved bit set");
    }
    if let Some(dscp) = dscp {
        if tos != 0 {
            return refuse(msg, "Cannot specify both TOS and DSCP");
        }
        rule.dscp = dscp << 2;
        rule.dscp_mask = DSCP_MASK;
        rule.dscp_full = true;
    }
    if let Some(mask) = mask {
        if !rule.dscp_full {
            return refuse(msg, "Cannot specify DSCP mask without DSCP value");
        }
        rule.dscp_mask = mask << 2;
        if rule.dscp & !rule.dscp_mask != 0 {
            return refuse(msg, "Invalid DSCP mask");
        }
    }
    Ok(())
}

/// The flow label of a rule for IPv6, which has a mask always
/// (`fib6_nl2rule_flowlabel`).
fn flow_label(
    attrs: &Attrs<'_>,
    family: u8,
    rule: &mut FibRule,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    /// `IPV6_FLOWLABEL_MASK`.
    const LABEL_MASK: u32 = 0x000f_ffff;
    let word = |kind: u16| attrs.bytes(kind).map(u32::from_be_bytes);
    let (label, mask) = match (word(FRA_FLOWLABEL), word(FRA_FLOWLABEL_MASK)) {
        (None, None) => return Ok(()),
        _ if family == AF_INET => {
            return refuse(msg, "Flow label cannot be specified for IPv4 FIB rules");
        }
        (Some(label), Some(mask)) => (label, mask),
        // `NL_REQ_ATTR_CHECK` says no more than which one is missing.
        _ => return Err(EINVAL),
    };
    if mask & !LABEL_MASK != 0 {
        return refuse(msg, "Invalid flow label mask");
    }
    if label & !mask != 0 {
        return refuse(msg, "Flow label and mask do not match");
    }
    rule.label = label;
    rule.label_mask = mask;
    Ok(())
}

/// `fib_nl2rule` with `fib4_rule_configure` or `fib6_rule_configure`: the rule
/// that a request describes, and the priority it names.
fn parse(
    request: &[u8],
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
) -> Result<(FibRule, Option<u32>), i32> {
    let mut extack = dump::ExtAck::default();
    let tb = dump::nlmsg_parse(
        request,
        HDR_LEN,
        &POLICY,
        dump::NL_VALIDATE_LIBERAL,
        &mut extack,
    )
    .inspect_err(|_| *msg = extack.msg.or(Some("Error parsing msg")))?;
    let attrs = Attrs { request, tb };
    let hdr = &request[NLMSG_HDRLEN..NLMSG_HDRLEN + HDR_LEN];
    let (dst_len, src_len, tos, table, action) = (hdr[1], hdr[2], hdr[3], hdr[4], hdr[7]);
    let family = hdr[0];

    // An address counts only with a length.
    let address = |kind: u16, len: u8| -> Option<u128> {
        if len == 0 {
            return Some(0);
        }
        let size = address_len(family);
        let raw = attrs
            .raw(kind)
            .filter(|raw| raw.len() == size && usize::from(len) <= size * 8)?;
        let mut addr = [0u8; 16];
        addr[..size].copy_from_slice(raw);
        Some(u128::from_be_bytes(addr))
    };
    let Some(src) = address(FRA_SRC, src_len) else {
        return refuse(msg, "Invalid source address");
    };
    let Some(dst) = address(FRA_DST, dst_len) else {
        return refuse(msg, "Invalid dst address");
    };
    if attrs.raw(FRA_L3MDEV).is_some() {
        return refuse(msg, "l3mdev support is not enabled in kernel");
    }
    let mark = attrs.u32(FRA_FWMARK).unwrap_or(0);
    // A mark without a mask is compared whole.
    let whole = if mark == 0 { 0 } else { u32::MAX };
    // -1, and all that is negative, is none.
    let limit = |kind: u16| attrs.u32(kind).filter(|value| *value < 1 << 31);
    let mut rule = FibRule {
        priority: attrs.u32(FRA_PRIORITY).unwrap_or(0),
        action,
        // `frh_get_table`.
        table: attrs.u32(FRA_TABLE).unwrap_or(u32::from(table)),
        target: attrs.u32(FRA_GOTO).unwrap_or(0),
        flags: u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]),
        mark,
        mask: attrs.u32(FRA_FWMASK).unwrap_or(whole),
        iif: attrs.name(FRA_IIFNAME)?,
        oif: attrs.name(FRA_OIFNAME)?,
        src,
        src_len,
        dst,
        dst_len,
        tun_id: attrs.bytes(FRA_TUN_ID).unwrap_or([0; 8]),
        ip_proto: attrs.u8(FRA_IP_PROTO).unwrap_or(0),
        suppress_prefixlen: limit(FRA_SUPPRESS_PREFIXLEN),
        suppress_ifgroup: attrs
            .u32(FRA_SUPPRESS_IFGROUP)
            .filter(|group| *group != u32::MAX),
        protocol: attrs.u8(FRA_PROTOCOL).unwrap_or(0),
        ..FibRule::default()
    };
    if attrs.raw(FRA_GOTO).is_some() != (action == ACT_GOTO) {
        return refuse(
            msg,
            if action == ACT_GOTO {
                "Missing goto target for action goto"
            } else {
                "Unexpected goto"
            },
        );
    }
    if let Some([a, b, c, d, e, f, g, h]) = attrs.bytes::<8>(FRA_UID_RANGE) {
        let first = u32::from_ne_bytes([a, b, c, d]);
        let last = u32::from_ne_bytes([e, f, g, h]);
        let user = |uid: u32| match authority.nets {
            Some(nets) => nets.uid_from_user(uid),
            None => Ok((uid != u32::MAX).then_some(uid)),
        };
        let users = user(first).and_then(|first| Ok((first, user(last)?)));
        let (first, last) = users.inspect_err(|_| *msg = Some("No permission to set uid"))?;
        match (first, last) {
            (Some(first), Some(last)) if first <= last => rule.uids = Some((first, last)),
            _ => return refuse(msg, "Invalid uid range"),
        }
    }
    rule.sport = ports(&attrs, FRA_SPORT_RANGE, FRA_SPORT_MASK, msg)?;
    rule.dport = ports(&attrs, FRA_DPORT_RANGE, FRA_DPORT_MASK, msg)?;
    flow_label(&attrs, family, &mut rule, msg)?;
    dscp(&attrs, family, tos, &mut rule, msg)?;
    Ok((rule, attrs.u32(FRA_PRIORITY)))
}

/// The bytes of an address of `family`.
fn address_len(family: u8) -> usize {
    if family == AF_INET6 {
        16
    } else {
        4
    }
}

/// Run `f` on the rules of `net_ns_id` for `family` (`lookup_rules_ops`).
fn with_rules<T>(net_ns_id: u64, family: u8, f: impl FnOnce(&mut RuleSet) -> T) -> T {
    if family == AF_INET6 {
        crate::ipv6::route::with_rules(net_ns_id, f)
    } else {
        crate::route::with_rules(net_ns_id, f)
    }
}

/// `fib_newrule`, `fib_delrule`.
#[inline(never)]
pub(super) fn apply(
    request: &[u8],
    hdr: &NlMsgHdr,
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
    events: &mut Vec<(u32, Vec<u8>)>,
) -> Result<(), i32> {
    // The rules lead packets of every device (`rtnetlink_rcv_msg`).
    if !authority.net_admin {
        return Err(super::EPERM);
    }
    if request.len() < NLMSG_HDRLEN + HDR_LEN {
        return refuse(msg, "Invalid msg length");
    }
    let family = request[NLMSG_HDRLEN];
    if !matches!(family, AF_INET | AF_INET6) {
        *msg = Some("Rule family not supported");
        return Err(super::EAFNOSUPPORT);
    }
    let net_ns_id = authority.net_ns_id;
    let (mut rule, priority) = parse(request, authority, msg)?;
    let rule = if hdr.msg_type == RTM_NEWRULE {
        let memory = crate::fib_rules::rule_memory()?;
        if rule.action == ACT_TO_TABLE {
            if family == AF_INET6 {
                if rule.table == 0 {
                    return refuse(msg, "Invalid table");
                }
                crate::ipv6::route::make_table_in(net_ns_id, rule.table);
            } else if rule.table == 0 {
                const ENOBUFS: i32 = 105;
                rule.table = crate::route::empty_table_in(net_ns_id).ok_or(ENOBUFS)?;
            }
        }
        let exclusive = hdr.flags & NLM_F_EXCL != 0;
        with_rules(net_ns_id, family, |rules| {
            rules.insert(rule, priority, exclusive, msg, memory)
        })?
    } else {
        with_rules(net_ns_id, family, |rules| {
            rules.remove(&rule, priority.is_some())
        })?
    };
    // `notify_rule_change`.
    let followed = with_rules(net_ns_id, family, |rules| rules.has_priority(rule.target));
    let shown = Shown {
        family,
        net_ns_id,
        followed,
        uid_to_user: &|uid: u32| authority.nets.map_or(uid, |nets| nets.uid_to_user(uid)),
    };
    let mut message = build_newrule(&rule, &shown, 0, 0);
    super::clear_multipart(&mut message);
    message[4..6].copy_from_slice(&hdr.msg_type.to_ne_bytes());
    /// RTNLGRP_IPV4_RULE and RTNLGRP_IPV6_RULE as legacy masks.
    const IPV4_RULE_GROUP: u32 = 1 << (8 - 1);
    const IPV6_RULE_GROUP: u32 = 1 << (19 - 1);
    let group = if family == AF_INET6 {
        IPV6_RULE_GROUP
    } else {
        IPV4_RULE_GROUP
    };
    events.push((group, message));
    Ok(())
}

/// What a message about a rule says besides the rule.
pub(super) struct Shown<'a> {
    pub(super) family: u8,
    pub(super) net_ns_id: u64,
    /// Whether there is a rule of the priority that a goto leads to.
    pub(super) followed: bool,
    /// `from_kuid_munged` for the reader.
    pub(super) uid_to_user: &'a dyn Fn(u32) -> u32,
}

/// `fib_nl_fill_rule` with `fib4_rule_fill` or `fib6_rule_fill`.
pub(super) fn build_newrule(rule: &FibRule, shown: &Shown<'_>, seq: u32, pid: u32) -> Vec<u8> {
    let is_there = |name: &str| crate::iface::dev_get_by_name(shown.net_ns_id, name).is_some();
    let mut flags = rule.flags;
    if rule.action == ACT_GOTO && !shown.followed {
        flags |= RULE_UNRESOLVED;
    }
    if !rule.iif.is_empty() && !is_there(&rule.iif) {
        flags |= RULE_IIF_DETACHED;
    }
    if !rule.oif.is_empty() && !is_there(&rule.oif) {
        flags |= RULE_OIF_DETACHED;
    }
    let mut body = Vec::new();
    body.push(shown.family);
    body.extend_from_slice(&[rule.dst_len, rule.src_len]);
    body.push(if rule.dscp_full { 0 } else { rule.dscp });
    body.push(table_byte(rule.table));
    body.extend_from_slice(&[0, 0]);
    body.push(rule.action);
    body.extend_from_slice(&flags.to_ne_bytes());

    let mut word = |kind: u16, value: u32| push_rtattr(&mut body, kind, &value.to_ne_bytes());
    word(FRA_TABLE, rule.table);
    word(
        FRA_SUPPRESS_PREFIXLEN,
        rule.suppress_prefixlen.unwrap_or(u32::MAX),
    );
    if rule.priority != 0 {
        word(FRA_PRIORITY, rule.priority);
    }
    if rule.mark != 0 {
        word(FRA_FWMARK, rule.mark);
    }
    if rule.mark != 0 || rule.mask != 0 {
        word(FRA_FWMASK, rule.mask);
    }
    if rule.target != 0 {
        word(FRA_GOTO, rule.target);
    }
    if let Some(group) = rule.suppress_ifgroup {
        word(FRA_SUPPRESS_IFGROUP, group);
    }
    push_rtattr(&mut body, FRA_PROTOCOL, &[rule.protocol]);
    for (kind, name) in [(FRA_IIFNAME, &rule.iif), (FRA_OIFNAME, &rule.oif)] {
        if !name.is_empty() {
            let mut name = name.as_bytes().to_vec();
            name.push(0);
            push_rtattr(&mut body, kind, &name);
        }
    }
    if rule.tun_id != [0; 8] {
        push_rtattr(&mut body, FRA_TUN_ID, &rule.tun_id);
    }
    if let Some((first, last)) = rule.uids {
        let mut range = (shown.uid_to_user)(first).to_ne_bytes().to_vec();
        range.extend_from_slice(&(shown.uid_to_user)(last).to_ne_bytes());
        push_rtattr(&mut body, FRA_UID_RANGE, &range);
    }
    for (range, mask, ports) in [
        (FRA_SPORT_RANGE, FRA_SPORT_MASK, &rule.sport),
        (FRA_DPORT_RANGE, FRA_DPORT_MASK, &rule.dport),
    ] {
        if ports.is_set() {
            let ([a, b], [c, d]) = (ports.start.to_ne_bytes(), ports.end.to_ne_bytes());
            push_rtattr(&mut body, range, &[a, b, c, d]);
        }
        if ports.mask != 0 {
            push_rtattr(&mut body, mask, &ports.mask.to_ne_bytes());
        }
    }
    if rule.ip_proto != 0 {
        push_rtattr(&mut body, FRA_IP_PROTO, &[rule.ip_proto]);
    }
    if rule.dscp_full {
        push_rtattr(&mut body, FRA_DSCP, &[rule.dscp >> 2]);
        push_rtattr(&mut body, FRA_DSCP_MASK, &[rule.dscp_mask >> 2]);
    }
    for (kind, addr, len) in [
        (FRA_DST, rule.dst, rule.dst_len),
        (FRA_SRC, rule.src, rule.src_len),
    ] {
        if len != 0 {
            let size = address_len(shown.family);
            push_rtattr(&mut body, kind, &addr.to_be_bytes()[..size]);
        }
    }
    if rule.label_mask != 0 {
        push_rtattr(&mut body, FRA_FLOWLABEL, &rule.label.to_be_bytes());
        push_rtattr(
            &mut body,
            FRA_FLOWLABEL_MASK,
            &rule.label_mask.to_be_bytes(),
        );
    }
    frame_message(RTM_NEWRULE, NLM_F_MULTI, seq, pid, &body)
}
