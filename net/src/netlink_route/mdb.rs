// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast groups of a bridge over rtnetlink: `bridge mdb` and `bridge monitor mdb`
//! (net/bridge/br_mdb.c of v7.4, with `rtnl_mdb_add`, `rtnl_mdb_del` and `rtnl_mdb_get` of
//! net/core/rtnetlink.c).

use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbArc;

use super::addr_groups::tell;
use super::dump::{
    attr_payload, attr_u32, nla_parse, nlmsg_parse, ExtAck, Pol, Policy, Tb, AF_BRIDGE,
    BR_PORT_MSG_LEN, ERANGE, NL_VALIDATE_LIBERAL, NL_VALIDATE_STRICT,
};
use super::{
    frame_message, push_rtattr, EINVAL, ENODEV, EOPNOTSUPP, NLMSG_HDRLEN, NLM_F_REPLACE,
    RTM_DELMDB, RTM_NEWMDB,
};
use crate::bridge::{
    self, Address, Config, Event, Failed, Flush, Group, Mdb, Mode, RouterPort, Shown, BLOCKED,
    FAST_LEAVE, PERMANENT, SOURCES_MAX, STAR_EXCL,
};
use crate::iface::{by_index_in, lookup, lookup_uid, DevUid, NetIfaceSnapshot};

pub(crate) const RTNLGRP_MDB: u32 = 26;
const NLM_F_BULK: u16 = 0x200;
const ENOENT: i32 = 2;
const NLA_F_NESTED: u16 = 1 << 15;
/// `RTPROT_STATIC`.
const RTPROT_STATIC: u8 = 4;

/// `sizeof(struct br_mdb_entry)`.
const ENTRY_LEN: usize = 28;

const MDBA_MDB: u16 = 1;
const MDBA_ROUTER: u16 = 2;
const MDBA_MDB_ENTRY: u16 = 1;
const MDBA_MDB_ENTRY_INFO: u16 = 1;
const MDBA_ROUTER_PORT: u16 = 1;

/// `MDBA_SET_ENTRY`, `MDBA_GET_ENTRY`, and the attributes of the entry.
const SET_ENTRY: usize = 1;
const SET_ENTRY_ATTRS: usize = 2;
const MDBE_ATTR_SOURCE: usize = 1;
const MDBE_ATTR_SRC_LIST: usize = 2;
const MDBE_ATTR_GROUP_MODE: usize = 3;
const MDBE_ATTR_RTPROT: usize = 4;
const MDBE_ATTR_STATE_MASK: usize = 10;

/// `mdba_policy`, `mdba_del_bulk_policy`, `mdba_get_policy`.
const REQUEST: Policy = Policy {
    maxtype: 2,
    strict_start: 3,
    entry: |ty| match ty {
        1 => Pol::Binary(ENTRY_LEN),
        2 => Pol::Nested,
        _ => Pol::Unspec(0),
    },
};
/// `br_mdbe_attrs_pol`, `br_mdbe_attrs_del_bulk_pol`, `br_mdbe_attrs_get_pol`.
const ATTRS_SET: Policy = Policy {
    maxtype: 10,
    strict_start: 0,
    entry: |ty| match ty {
        1 => Pol::Binary(16),
        2 => Pol::Nested,
        3 | 4 => Pol::U8,
        _ => Pol::Unspec(0),
    },
};
const ATTRS_FLUSH: Policy = Policy {
    maxtype: 10,
    strict_start: 0,
    entry: |ty| match ty {
        4 | 10 => Pol::U8,
        _ => Pol::Unspec(0),
    },
};
const ATTRS_GET: Policy = Policy {
    maxtype: 10,
    strict_start: 0,
    entry: |ty| match ty {
        1 => Pol::Binary(16),
        _ => Pol::Unspec(0),
    },
};
/// `br_mdbe_src_list_pol`, and `br_mdbe_src_list_entry_pol`.
const SOURCE: Policy = Policy {
    maxtype: 1,
    strict_start: 0,
    entry: |_| Pol::Binary(16),
};

// ── Messages ────────────────────────────────────────────────────────────

/// `br_timer_value`.
fn ticks(ms: u64) -> [u8; 4] {
    u32::try_from(ms / 10).unwrap_or(u32::MAX).to_ne_bytes()
}

/// `struct br_port_msg`.
fn header(family: u8, ifindex: u32) -> Vec<u8> {
    let mut body = alloc::vec![family, 0, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body
}

/// `__mdb_fill_info`: nothing for a port that is gone.
fn push_info(entry: &mut Vec<u8>, bridge: u32, shown: &Shown) {
    const MDB_FLAGS_FAST_LEAVE: u8 = 1 << 1;
    const MDB_FLAGS_STAR_EXCL: u8 = 1 << 2;
    const MDB_FLAGS_BLOCKED: u8 = 1 << 3;
    let is_host = shown.port == DevUid::NONE;
    let port = lookup_uid(shown.port).map(|dev| dev.ifindex);
    let Some(ifindex) = Some(bridge).filter(|_| is_host).or(port) else {
        return;
    };
    let group = &shown.group;
    let (proto, is_l2): (u16, bool) = match group.addr {
        Address::V4(_) => (0x0800, false),
        Address::V6(_) => (0x86dd, false),
        Address::Mac(_) => (0, true),
    };
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(&ifindex.to_ne_bytes());
    info.push(u8::from(shown.flags & PERMANENT != 0 || is_l2));
    let mut flags = 0;
    for (flag, shown_as) in [
        (FAST_LEAVE, MDB_FLAGS_FAST_LEAVE),
        (STAR_EXCL, MDB_FLAGS_STAR_EXCL),
        (BLOCKED, MDB_FLAGS_BLOCKED),
    ] {
        if shown.flags & flag != 0 {
            flags |= shown_as;
        }
    }
    info.push(flags);
    info.extend_from_slice(&group.vid.to_ne_bytes());
    info.extend_from_slice(group.addr.bytes());
    info.resize(24, 0);
    info.extend_from_slice(&proto.to_be_bytes());
    info.resize(ENTRY_LEN, 0);
    // MDBA_MDB_EATTR_TIMER, _SOURCE, _RTPROT, _SRC_LIST and _GROUP_MODE.
    push_rtattr(&mut info, 1, &ticks(shown.left_ms));
    if let Some(source) = &group.source {
        push_rtattr(&mut info, 4, source.bytes());
    }
    if !is_host {
        push_rtattr(&mut info, 5, &[shown.protocol]);
        if !shown.sources.is_empty() {
            let mut list = Vec::new();
            for (source, left_ms) in shown.sources.iter() {
                let mut one = Vec::with_capacity(28);
                push_rtattr(&mut one, 1, source.bytes());
                push_rtattr(&mut one, 2, &ticks(*left_ms));
                push_rtattr(&mut list, 1 | NLA_F_NESTED, &one);
            }
            push_rtattr(&mut info, 2 | NLA_F_NESTED, &list);
        }
        if let Some(mode) = shown.mode {
            // `MCAST_EXCLUDE`, `MCAST_INCLUDE`.
            push_rtattr(&mut info, 3, &[u8::from(mode == Mode::Include)]);
        }
    }
    push_rtattr(entry, MDBA_MDB_ENTRY_INFO, &info);
}

/// `br_rports_fill_info` for one port.
fn push_router(rports: &mut Vec<u8>, router: &RouterPort) {
    let Some(dev) = lookup_uid(router.port) else {
        return;
    };
    let mut info = Vec::from(dev.ifindex.to_ne_bytes());
    // MDBA_ROUTER_PATTR_TIMER, _TYPE, _INET_TIMER and _INET6_TIMER.
    push_rtattr(&mut info, 1, &ticks(router.most_ms));
    push_rtattr(&mut info, 2, &[router.kind]);
    for (kind, left_ms) in [(3, router.left_ms[0]), (4, router.left_ms[1])] {
        if let Some(left_ms) = left_ms {
            push_rtattr(&mut info, kind, &ticks(left_ms));
        }
    }
    push_rtattr(rports, MDBA_ROUTER_PORT, &info);
}

/// The groups `shown`, each of one entry.
fn with_entry(family: u8, bridge: u32, shown: &[Shown]) -> Vec<u8> {
    let (mut entry, mut nested) = (Vec::new(), Vec::new());
    for one in shown {
        push_info(&mut entry, bridge, one);
    }
    push_rtattr(&mut nested, MDBA_MDB_ENTRY, &entry);
    let mut body = header(family, bridge);
    push_rtattr(&mut body, MDBA_MDB, &nested);
    body
}

/// `br_mdb_notify`, `br_rtr_notify`: what happened to the groups of the bridge with this
/// number.
pub(crate) fn notify(bridge: u64, events: &[Event]) {
    let dev = bridge::name_of(bridge).and_then(|name| lookup(&name));
    let Some(dev) = dev else {
        return;
    };
    for event in events {
        tell(dev.net_ns_id, RTNLGRP_MDB, || {
            let (gone, body) = match event {
                Event::Group { gone, shown } => {
                    let shown = core::slice::from_ref(shown);
                    (*gone, with_entry(AF_BRIDGE, dev.ifindex, shown))
                }
                Event::Router { gone, port } => {
                    let port = lookup_uid(*port).map_or(0, |port| port.ifindex);
                    let mut nested = Vec::new();
                    push_rtattr(&mut nested, MDBA_ROUTER_PORT, &port.to_ne_bytes());
                    let mut body = header(AF_BRIDGE, dev.ifindex);
                    push_rtattr(&mut body, MDBA_ROUTER, &nested);
                    (*gone, body)
                }
            };
            let msg_type = if gone { RTM_DELMDB } else { RTM_NEWMDB };
            frame_message(msg_type, 0, 0, 0, &body)
        });
    }
}

/// How far a dump of a bridge is: the groups behind `after` are next, of the first of them
/// `done` members were shown, and of the ports with routers `routers`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Place {
    after: Option<Group>,
    done: usize,
    routers: usize,
}

/// `br_mdb_fill_info`, `br_rports_fill_info`: the body of the next message about a bridge, and
/// where the one behind it goes on.
pub(super) fn dumped(ifindex: u32, mdb: &Mdb, mut place: Place) -> (Vec<u8>, Option<Place>) {
    const ROOM: usize = 8192;
    let mut nested = Vec::new();
    let mut next = None;
    'groups: loop {
        let groups = mdb.dump(place.after.as_ref());
        if groups.is_empty() {
            break;
        }
        for shown in &groups {
            let Some(first) = shown.first() else {
                continue;
            };
            let mut entry = Vec::new();
            for (at, one) in shown.iter().enumerate().skip(place.done) {
                if nested.len() + entry.len() >= ROOM {
                    next = Some(Place { done: at, ..place });
                    break;
                }
                push_info(&mut entry, ifindex, one);
            }
            if !entry.is_empty() {
                push_rtattr(&mut nested, MDBA_MDB_ENTRY, &entry);
            }
            if next.is_some() {
                break 'groups;
            }
            place.after = Some(first.group);
            place.done = 0;
        }
    }
    // The family is not told in a dump.
    let mut body = header(0, ifindex);
    push_rtattr(&mut body, MDBA_MDB, &nested);
    let mut rports = Vec::new();
    if next.is_none() {
        for (at, router) in mdb.routers().iter().enumerate().skip(place.routers) {
            if nested.len() + rports.len() >= ROOM {
                next = Some(Place {
                    routers: at,
                    ..place
                });
                break;
            }
            push_router(&mut rports, router);
        }
    }
    if !rports.is_empty() {
        push_rtattr(&mut body, MDBA_ROUTER, &rports);
    }
    (body, next)
}

// ── Requests ────────────────────────────────────────────────────────────

/// `struct br_mdb_entry` of a request.
#[derive(Debug)]
struct Entry {
    ifindex: u32,
    state: u8,
    flags: u8,
    vid: u16,
    proto: u16,
    addr: Address,
}

impl Entry {
    fn of(raw: &[u8]) -> Result<Self, Failed> {
        let raw: &[u8; ENTRY_LEN] = raw
            .try_into()
            .map_err(|_| (EINVAL, "Invalid attribute length"))?;
        let proto = u16::from_be_bytes([raw[24], raw[25]]);
        let (mut v4, mut v6, mut mac) = ([0; 4], [0; 16], [0; 6]);
        v4.copy_from_slice(&raw[8..12]);
        v6.copy_from_slice(&raw[8..24]);
        mac.copy_from_slice(&raw[8..14]);
        Ok(Self {
            ifindex: u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]),
            state: raw[4],
            flags: raw[5],
            vid: u16::from_ne_bytes([raw[6], raw[7]]),
            proto,
            addr: match proto {
                0x0800 => Address::V4(v4),
                0 => Address::Mac(mac),
                _ => Address::V6(v6),
            },
        })
    }

    fn check_vid(&self) -> Result<(), Failed> {
        if self.vid >= 0x0fff {
            return Err((EINVAL, "Invalid entry VLAN id"));
        }
        Ok(())
    }

    /// `rtnl_validate_mdb_entry`.
    fn check_set(&self) -> Result<(), Failed> {
        let is_zero_net = |addr: &Address| addr.bytes()[0] == 0;
        let why = match self.addr {
            _ if self.ifindex == 0 => "Zero entry ifindex is not allowed",
            _ if !matches!(self.proto, 0 | 0x0800 | 0x86dd) => "Unknown entry protocol",
            Address::V4(_) if !self.addr.is_multicast() && !is_zero_net(&self.addr) => {
                "IPv4 entry group address is not multicast or 0.0.0.0"
            }
            Address::V4(_) if self.addr.is_for_all() => {
                "IPv4 entry group address is local multicast"
            }
            Address::V6(_) if self.addr.is_for_all() => {
                "IPv6 entry group address is link-local all nodes"
            }
            Address::Mac(_) if !self.addr.is_multicast() => "L2 entry group is not multicast",
            _ if self.state > 1 => "Unknown entry state",
            _ => return self.check_vid(),
        };
        Err((EINVAL, why))
    }

    /// `rtnl_validate_mdb_entry_del_bulk`.
    fn check_flush(&self, raw: &[u8]) -> Result<(), Failed> {
        if self.state > 1 {
            return Err((EINVAL, "Unknown entry state"));
        }
        if self.flags != 0 {
            return Err((EINVAL, "Entry flags cannot be set"));
        }
        self.check_vid()?;
        if raw[8..].iter().any(|byte| *byte != 0) {
            return Err((EINVAL, "Entry address cannot be set"));
        }
        Ok(())
    }

    /// `rtnl_validate_mdb_entry_get`.
    fn check_get(&self) -> Result<(), Failed> {
        let why = match self {
            _ if self.ifindex != 0 => "Entry ifindex cannot be specified",
            _ if self.state != 0 => "Entry state cannot be specified",
            _ if self.flags != 0 => "Entry flags cannot be specified",
            _ if self.vid >= 0x0fff => "Invalid entry VLAN id",
            _ if !matches!(self.proto, 0 | 0x0800 | 0x86dd) => "Unknown entry protocol",
            _ => return Ok(()),
        };
        Err((EINVAL, why))
    }
}

/// What a request is about.
#[derive(Debug)]
struct Asked {
    dev: NetIfaceSnapshot,
    mdb: TcbArc<Mdb>,
    entry: Entry,
    /// `MDBA_SET_ENTRY_ATTRS`, with where it is.
    attrs: Option<(usize, usize)>,
}

/// Which of the three requests it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    Set,
    Flush,
    Get,
}

fn failed(errno: i32, extack: &ExtAck) -> Failed {
    (errno, extack.msg.unwrap_or_default())
}

/// What `rtnl_mdb_add`, `rtnl_mdb_del` and `rtnl_mdb_get` begin with.
fn parse(net_ns_id: u64, request: &[u8], verb: Verb) -> Result<Asked, Failed> {
    let mut extack = ExtAck::default();
    let validate = match verb {
        Verb::Set => NL_VALIDATE_LIBERAL,
        Verb::Flush | Verb::Get => NL_VALIDATE_STRICT,
    };
    let tb = nlmsg_parse(request, BR_PORT_MSG_LEN, &REQUEST, validate, &mut extack)
        .map_err(|errno| failed(errno, &extack))?;
    let raw = tb[SET_ENTRY].map(|attr| attr_payload(request, attr));
    let entry = raw.map(Entry::of).transpose()?;
    if let (Some(entry), Some(raw)) = (&entry, raw) {
        match verb {
            Verb::Set => entry.check_set()?,
            Verb::Flush => entry.check_flush(raw)?,
            Verb::Get => entry.check_get()?,
        }
    }
    let ifindex = attr_u32(request, (NLMSG_HDRLEN + 4, 4));
    if ifindex == 0 {
        return Err((EINVAL, "Invalid ifindex"));
    }
    let dev = by_index_in(net_ns_id, ifindex).ok_or((ENODEV, "Device doesn't exist"))?;
    let missing = if verb == Verb::Get {
        "Missing MDBA_GET_ENTRY attribute"
    } else {
        "Missing MDBA_SET_ENTRY attribute"
    };
    let entry = entry.ok_or((EINVAL, missing))?;
    let without = "Device does not support MDB operations";
    let mdb = bridge::mdb_of(&dev.name).ok_or((EOPNOTSUPP, without))?;
    Ok(Asked {
        dev,
        mdb,
        entry,
        attrs: tb[SET_ENTRY_ATTRS],
    })
}

/// `nla_parse_nested`.
fn nested(request: &[u8], attr: (usize, usize), policy: &Policy) -> Result<Tb, Failed> {
    let (at, len) = attr;
    let kind = request.get(at - 2..at).unwrap_or_default();
    if !matches!(kind, [low, high] if u16::from_ne_bytes([*low, *high]) & NLA_F_NESTED != 0) {
        return Err((EINVAL, "NLA_F_NESTED is missing"));
    }
    let mut extack = ExtAck::default();
    let tb = nla_parse(
        request,
        at,
        len as isize,
        policy,
        NL_VALIDATE_STRICT,
        &mut extack,
    );
    tb.map_err(|errno| failed(errno, &extack))
}

/// `is_valid_mdb_source`; `None` for the address of zeros, which is no source.
fn source_of(raw: &[u8], group: &Address) -> Result<Option<Address>, Failed> {
    if raw.len() < 4 {
        return Err((ERANGE, "Attribute failed policy validation"));
    }
    let (len, why) = match group {
        Address::V4(_) => (4, "bridge: IPv4 invalid source address length"),
        Address::V6(_) => (16, "bridge: IPv6 invalid source address length"),
        Address::Mac(_) => (0, "bridge: Invalid protocol used with source address"),
    };
    let source = Address::of(raw).filter(|_| raw.len() == len);
    let source = source.ok_or((EINVAL, why))?;
    if source.is_multicast() {
        let why = match source {
            Address::V4(_) => "bridge: IPv4 multicast source address is not allowed",
            _ => "bridge: IPv6 multicast source address is not allowed",
        };
        return Err((EINVAL, why));
    }
    Ok(Some(source).filter(|source| !source.is_any()))
}

/// The port that the entry is about: [`DevUid::NONE`] for the bridge itself.
fn port_of(net_ns_id: u64, asked: &Asked) -> Result<DevUid, Failed> {
    if asked.entry.ifindex == asked.dev.ifindex {
        return Ok(DevUid::NONE);
    }
    let port = by_index_in(net_ns_id, asked.entry.ifindex);
    let port = port.ok_or((ENODEV, "bridge: Port net device doesn't exist"))?;
    let of = bridge::bridge_of_port(&port.name);
    let of = of.ok_or((EINVAL, "bridge: Net device is not a bridge port"))?;
    if of != asked.dev.name {
        let why = "bridge: Port belongs to a different bridge device";
        return Err((EINVAL, why));
    }
    Ok(port.uid)
}

/// The attributes of an entry (`br_mdb_config_attrs_init`).
#[derive(Debug)]
struct Attrs {
    source: Option<Address>,
    mode: Mode,
    protocol: u8,
    sources: Vec<Address>,
}

fn attrs_of(request: &[u8], asked: &Asked, is_host: bool) -> Result<Attrs, Failed> {
    let mut attrs = Attrs {
        source: None,
        mode: Mode::Exclude,
        protocol: RTPROT_STATIC,
        sources: Vec::new(),
    };
    let Some(at) = asked.attrs else {
        return Ok(attrs);
    };
    let tb = nested(request, at, &ATTRS_SET)?;
    let raw = |kind: usize| tb[kind].map(|attr| attr_payload(request, attr));
    let byte = |kind: usize| raw(kind).and_then(|raw| raw.first().copied());
    let (mode, protocol) = (byte(MDBE_ATTR_GROUP_MODE), byte(MDBE_ATTR_RTPROT));
    if mode.is_some_and(|mode| mode > 1) || protocol.is_some_and(|of| of < RTPROT_STATIC) {
        return Err((ERANGE, "integer out of range"));
    }
    let addr = asked.entry.addr;
    if let Some(raw) = raw(MDBE_ATTR_SOURCE) {
        attrs.source = source_of(raw, &addr)?;
    }
    let is_star = attrs.source.is_none() && !matches!(addr, Address::Mac(_));
    let refuse = |why| Err((EINVAL, why));
    if let Some(mode) = mode {
        if is_host {
            return refuse("bridge: Filter mode cannot be set for host groups");
        }
        if !is_star {
            return refuse("bridge: Filter mode can only be set for (*, G) entries");
        }
        if mode == 1 {
            attrs.mode = Mode::Include;
        }
    }
    if let Some(list) = tb[MDBE_ATTR_SRC_LIST] {
        if is_host {
            return refuse("bridge: Source list cannot be set for host groups");
        }
        if !is_star {
            return refuse("bridge: Source list can only be set for (*, G) entries");
        }
        if mode.is_none() {
            return refuse("bridge: Source list cannot be set without filter mode");
        }
        attrs.sources = listed(request, list, &addr)?;
    }
    if attrs.sources.is_empty() && attrs.mode == Mode::Include {
        return refuse("bridge: Cannot add (*, G) INCLUDE with an empty source list");
    }
    if let Some(protocol) = protocol {
        if is_host {
            return refuse("bridge: Protocol cannot be set for host groups");
        }
        attrs.protocol = protocol;
    }
    Ok(attrs)
}

/// `br_mdb_config_src_list_init`.
fn listed(request: &[u8], list: (usize, usize), group: &Address) -> Result<Vec<Address>, Failed> {
    let (mut at, end) = (list.0, list.0 + list.1);
    let mut sources = Vec::new();
    while let Some(head) = request.get(at..end).and_then(|raw| raw.first_chunk::<4>()) {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        if len < 4 || at + len > end {
            break;
        }
        if sources.len() + 1 >= SOURCES_MAX {
            let why = "bridge: Exceeded maximum number of source entries (31)";
            return Err((EINVAL, why));
        }
        let tb = nested(request, (at + 4, len - 4), &SOURCE)?;
        let raw = tb[1].map(|attr| attr_payload(request, attr));
        let source = source_of(raw.ok_or((EINVAL, ""))?, group)?;
        // The address of zeros is refused where a source is added.
        sources.push(source.unwrap_or(match group {
            Address::V6(_) => Address::V6([0; 16]),
            _ => Address::V4([0; 4]),
        }));
        at += len.next_multiple_of(4);
    }
    Ok(sources)
}

/// `br_mdb_add`, or without `replace` `br_mdb_del`.
fn configure(
    net_ns_id: u64,
    request: &[u8],
    asked: &Asked,
    replace: Option<bool>,
) -> Result<(), Failed> {
    let entry = &asked.entry;
    asked.mdb.is_ready()?;
    let port = port_of(net_ns_id, asked)?;
    let is_host = port == DevUid::NONE;
    if entry.proto == 0x0800 && entry.addr.bytes()[0] == 0 {
        let why = "bridge: IPv4 entry group address 0.0.0.0 is not allowed";
        return Err((EINVAL, why));
    }
    let attrs = attrs_of(request, asked, is_host)?;
    let not_there = (EINVAL, "bridge: Net device is not a bridge port");
    let (is_disabled, vlan) = bridge::mdb_port(&asked.dev.name, port).ok_or(not_there)?;
    let is_l2 = matches!(entry.addr, Address::Mac(_));
    let permanent = entry.state != 0;
    if replace.is_some() {
        let why = if is_host && !is_l2 && permanent {
            "bridge: Flags are not allowed for host groups"
        } else if is_host && !is_l2 && attrs.source.is_some() {
            "bridge: Groups with sources cannot be manually host joined"
        } else if is_l2 && !permanent {
            "bridge: Only permanent L2 entries allowed"
        } else if is_disabled && !permanent {
            "bridge: Port is in disabled state and entry is not permanent"
        } else {
            ""
        };
        if !why.is_empty() {
            return Err((EINVAL, why));
        }
    }
    let group = Group {
        // Where the bridge filters by VLANs, one of no VLAN is of each that the port has.
        vid: match (entry.vid, vlan) {
            (0, Some(0)) => return Err((EINVAL, "")),
            (0, Some(vlan)) => vlan,
            (vid, _) => vid,
        },
        addr: entry.addr,
        source: attrs.source,
    };
    match replace {
        Some(replace) => asked.mdb.configure(&Config {
            group,
            port,
            permanent,
            replace,
            mode: attrs.mode,
            protocol: attrs.protocol,
            sources: &attrs.sources,
        }),
        None if asked.mdb.remove(&group, port) => Ok(()),
        None => Err((EINVAL, "")),
    }
}

/// `br_mdb_del_bulk`.
fn flush(net_ns_id: u64, request: &[u8], asked: &Asked) -> Result<(), Failed> {
    let entry = &asked.entry;
    let port = if entry.ifindex == asked.dev.ifindex {
        Some(DevUid::NONE)
    } else {
        by_index_in(net_ns_id, entry.ifindex).map(|port| port.uid)
    };
    let mut flush = Flush {
        port,
        of_port: entry.ifindex != 0,
        vid: entry.vid,
        protocol: 0,
        permanent: entry.state != 0,
        by_state: false,
    };
    if let Some(at) = asked.attrs {
        let tb = nested(request, at, &ATTRS_FLUSH)?;
        let raw = |kind: usize| tb[kind].map(|attr| attr_payload(request, attr));
        let byte = |kind: usize| raw(kind).and_then(|raw| raw.first().copied());
        if let Some(protocol) = byte(MDBE_ATTR_RTPROT) {
            if protocol < RTPROT_STATIC {
                return Err((ERANGE, "integer out of range"));
            }
            flush.protocol = protocol;
        }
        if let Some(mask) = byte(MDBE_ATTR_STATE_MASK) {
            if mask & !1 != 0 {
                return Err((EINVAL, "reserved bit set"));
            }
            flush.by_state = mask != 0;
        }
    }
    asked.mdb.flush(&flush);
    Ok(())
}

/// The errno of `done`, with what is said of it left in `msg`.
fn answer<T>(done: Result<T, Failed>, msg: &mut Option<&'static str>) -> Result<T, i32> {
    done.map_err(|(errno, why)| {
        if !why.is_empty() {
            *msg = Some(why);
        }
        errno
    })
}

/// `rtnl_mdb_add`, or without `add` `rtnl_mdb_del`, for a request with `flags`.
#[inline(never)] // Keeps `apply_mutation`'s frame small.
pub(super) fn change(
    net_ns_id: u64,
    request: &[u8],
    add: bool,
    flags: u16,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let is_flush = !add && flags & NLM_F_BULK != 0;
    let verb = if is_flush { Verb::Flush } else { Verb::Set };
    let replace = add.then_some(flags & NLM_F_REPLACE != 0);
    let done = parse(net_ns_id, request, verb).and_then(|asked| match verb {
        Verb::Flush => flush(net_ns_id, request, &asked),
        _ => configure(net_ns_id, request, &asked, replace),
    });
    answer(done, msg)
}

/// `rtnl_mdb_get`, `br_mdb_get`: one group with all that are in it.
#[inline(never)]
pub(super) fn get(
    net_ns_id: u64,
    request: &[u8],
    seq: u32,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    let run = || {
        let asked = parse(net_ns_id, request, Verb::Get)?;
        let mut source = None;
        if let Some(at) = asked.attrs {
            let tb = nested(request, at, &ATTRS_GET)?;
            if let Some(attr) = tb[MDBE_ATTR_SOURCE] {
                source = source_of(attr_payload(request, attr), &asked.entry.addr)?;
            }
        }
        let group = Group {
            vid: asked.entry.vid,
            addr: asked.entry.addr,
            source,
        };
        let shown = asked.mdb.get(&group);
        let shown = shown.ok_or((ENOENT, "bridge: MDB entry not found"))?;
        let body = with_entry(AF_BRIDGE, asked.dev.ifindex, &shown);
        Ok(frame_message(RTM_NEWMDB, 0, seq, 0, &body))
    };
    answer(run(), msg)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use super::super::{addr_groups as ag, link_ops::LinkReq, NLM_F_REQUEST, RTM_GETMDB};
    use super::*;
    use crate::iface;
    use crate::ipv6_mcast_tests::{answer, request};

    const BRIDGE: &str = "mdbnlt0";
    const PORT: &str = "mdbnlt1";
    const S1: [u8; 4] = [10, 0, 0, 21];

    /// What the listeners of `RTNLGRP_MDB` heard: the types of the messages, and of their
    /// attributes behind `struct br_port_msg`.
    static TOLD: IrqSafeSpinLock<Vec<(u16, u16)>> = IrqSafeSpinLock::new(Vec::new());

    fn listen(_: u64, group: u32, message: &[u8]) {
        if group == RTNLGRP_MDB && message.len() >= 28 {
            let at = |at: usize| u16::from_ne_bytes([message[at], message[at + 1]]);
            let kind = at(26) & 0x3fff;
            // The bridge itself is in groups of its own.
            if kind != MDBA_MDB || message.get(44..46) == Some(&[239, 1][..]) {
                TOLD.lock().push((at(4), kind));
            }
        }
    }

    fn send(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    fn clean() {
        if let Some(dellink) = bridge::BRIDGE_LINK_OPS.dellink {
            let _ = dellink(BRIDGE);
        }
        iface::unregister(PORT);
    }

    /// The numbers of a bridge that is up, and of its port.
    fn setup() -> Result<(u32, u32), &'static str> {
        clean();
        let req = LinkReq {
            ifname: Some(BRIDGE),
            ..LinkReq::default()
        };
        (bridge::BRIDGE_LINK_OPS.newlink)(&req, None).map_err(|_| "no bridge")?;
        iface::register(PORT, [0x02, 0, 0, 0xfd, 0, 1], send);
        iface::set_link_state(PORT, true);
        bridge::add_port(BRIDGE, PORT).map_err(|_| "not a port")?;
        iface::set_link_state(BRIDGE, true);
        let number = |name| iface::ifindex_of(name).ok_or("no device");
        Ok((number(BRIDGE)?, number(PORT)?))
    }

    /// `struct br_mdb_entry` for 239.1.0.`last`.
    fn entry(ifindex: u32, state: u8, last: u8) -> Vec<u8> {
        let mut entry = Vec::from(ifindex.to_ne_bytes());
        entry.extend_from_slice(&[state, 0, 0, 0, 239, 1, 0, last]);
        entry.resize(24, 0);
        entry.extend_from_slice(&[0x08, 0, 0, 0]);
        entry
    }

    /// A request about the bridge `ifindex` for `entry`, with the attributes `attrs` of it.
    fn about(ifindex: u32, kind: u16, entry: &[u8], attrs: &[u8]) -> Vec<u8> {
        let mut request = request(kind, NLM_F_REQUEST, ifindex);
        request[16] = AF_BRIDGE;
        push_rtattr(&mut request, 1, entry);
        if !attrs.is_empty() {
            push_rtattr(&mut request, 2 | NLA_F_NESTED, attrs);
        }
        let len = request.len() as u32;
        request[..4].copy_from_slice(&len.to_ne_bytes());
        request
    }

    /// The entries of the groups in the messages of type `kind`: `struct br_mdb_entry` and
    /// what is behind it.
    fn entries(messages: &[Vec<u8>], kind: u16) -> Vec<Vec<u8>> {
        let nested = |raw: &[u8]| {
            let (mut found, mut at) = (Vec::new(), 0);
            while let Some(head) = raw.get(at..).and_then(|rest| rest.first_chunk::<4>()) {
                let len = usize::from(u16::from_ne_bytes([head[0], head[1]])).max(4);
                let of = u16::from_ne_bytes([head[2], head[3]]) & 0x3fff;
                let value = raw.get(at + 4..at + len).unwrap_or_default();
                found.push((of, value.to_vec()));
                at += len.next_multiple_of(4);
            }
            found
        };
        let ours = messages
            .iter()
            .filter(|m| m.get(4..6) == Some(&kind.to_ne_bytes()[..]));
        let mut out = Vec::new();
        for (of, groups) in ours.flat_map(|m| nested(m.get(24..).unwrap_or_default())) {
            if of == MDBA_MDB {
                let groups = nested(&groups).into_iter();
                out.extend(groups.flat_map(|(_, group)| nested(&group)).map(|(_, e)| e));
            }
        }
        out
    }

    fn run() -> Result<(), &'static str> {
        const EEXIST: i32 = 17;
        const IFLA_BRPORT_MULTICAST_ROUTER: u16 = 25;
        let (bridge, port) = setup()?;
        let set = |add: bool, flags: u16, entry: &[u8], attrs: &[u8]| {
            let kind = if add { RTM_NEWMDB } else { RTM_DELMDB };
            let request = about(bridge, kind, entry, attrs);
            change(0, &request, add, flags, &mut None)
                .err()
                .unwrap_or(0)
        };
        let permanent = entry(port, 1, 9);
        if set(true, 0, &permanent, &[]) != 0 || set(true, 0, &permanent, &[]) != EEXIST {
            return Err("a group is not added once");
        }
        if set(true, 0, &entry(bridge, 1, 9), &[]) != EINVAL
            || set(true, 0, &entry(0, 1, 9), &[]) != EINVAL
            || set(true, 0, &permanent[..20], &[]) == 0
        {
            return Err("an entry that is not allowed is taken");
        }
        // The group with a list: everything but what comes from S1.
        let (mut one, mut list, mut attrs) = (Vec::new(), Vec::new(), Vec::new());
        push_rtattr(&mut one, 1, &S1);
        push_rtattr(&mut list, 1 | NLA_F_NESTED, &one);
        push_rtattr(&mut attrs, MDBE_ATTR_GROUP_MODE as u16, &[0]);
        push_rtattr(&mut attrs, MDBE_ATTR_SRC_LIST as u16 | NLA_F_NESTED, &list);
        if set(true, NLM_F_REPLACE, &permanent, &attrs) != 0 {
            return Err("a group is not replaced");
        }
        let mut dump = request(RTM_GETMDB, 0x301, 0);
        dump[16] = AF_BRIDGE;
        let shown = entries(&answer(&dump), RTM_GETMDB);
        let ours = |e: &&Vec<u8>| e.get(..4) == Some(&port.to_ne_bytes()[..]);
        let ours: Vec<&Vec<u8>> = shown.iter().filter(ours).collect();
        // The state, and `MDB_FLAGS_BLOCKED` for the entry of the source.
        let is =
            |e: &&Vec<u8>, flags: u8| e.get(4..12) == Some(&[1, flags, 0, 0, 239, 1, 0, 9][..]);
        if ours.len() != 2 || !is(&ours[0], 0) || !is(&ours[1], 1 << 3) {
            return Err("a dump has not the group and the source that is kept from it");
        }
        let mut source = Vec::new();
        push_rtattr(&mut source, MDBE_ATTR_SOURCE as u16, &S1);
        let asked = about(bridge, RTM_GETMDB, &entry(0, 0, 9), &source);
        let one = get(0, &asked, 7, &mut None).map_err(|_| "a group is not found")?;
        if entries(&[one], RTM_NEWMDB).len() != 1 {
            return Err("one group is not answered with its one member");
        }
        let missing = about(bridge, RTM_GETMDB, &entry(0, 0, 10), &[]);
        if get(0, &missing, 7, &mut None) != Err(ENOENT) {
            return Err("a group that is not there is found");
        }
        // One of the protocol 4 goes, and what a flush leaves is nothing.
        if set(true, 0, &entry(port, 1, 11), &[]) != 0
            || set(false, 0, &permanent, &[]) != 0
            || set(false, 0, &permanent, &[]) != EINVAL
        {
            return Err("a group is not deleted once");
        }
        let all = [&[0; 24][..], &[0; 4]].concat();
        if set(false, NLM_F_BULK, &all, &[]) != 0 {
            return Err("the groups are not flushed");
        }
        let shown = entries(&answer(&dump), RTM_GETMDB);
        if shown
            .iter()
            .any(|e| e.get(..4) == Some(&port.to_ne_bytes()[..]))
        {
            return Err("a flush leaves a group");
        }
        let uid = lookup(PORT).ok_or("no port")?.uid;
        let mdb = bridge::mdb_of(BRIDGE).ok_or("no groups")?;
        let done = mdb.configure_port(uid, IFLA_BRPORT_MULTICAST_ROUTER, 2);
        mdb.get(&Group {
            vid: 0,
            addr: Address::V4([239, 1, 0, 9]),
            source: None,
        });
        done.map_err(|_| "a port cannot have a router")
    }

    /// `br_mdb_add`, `br_mdb_del`, `br_mdb_del_bulk`, `br_mdb_dump`, `br_mdb_get`,
    /// `br_mdb_notify`, `br_rtr_notify`: `bridge mdb` changes and shows the groups of a
    /// bridge, and `bridge monitor mdb` hears of each change.
    fn groups_are_changed_shown_and_told() -> TestResult {
        TOLD.lock().clear();
        let prior = ag::install_group_sink(listen);
        let result = run();
        clean();
        match prior {
            Some(prior) => {
                ag::install_group_sink(prior);
            }
            None => ag::clear_group_sink(),
        }
        let told = core::mem::take(&mut *TOLD.lock());
        let count = |what: (u16, u16)| told.iter().filter(|heard| **heard == what).count();
        // The group, its source, the group again, and the last one.
        let added = count((RTM_NEWMDB, MDBA_MDB));
        match result {
            Err(why) => TestResult::Fail(why),
            Ok(()) if added != 4 || count((RTM_DELMDB, MDBA_MDB)) != 3 => {
                TestResult::Fail("the listeners do not hear of each group that comes and goes")
            }
            Ok(()) if count((RTM_NEWMDB, MDBA_ROUTER)) != 1 => {
                TestResult::Fail("the listeners do not hear of a port with a router")
            }
            Ok(()) => TestResult::Pass,
        }
    }
    kernel_test_in!("net/bridge", groups_are_changed_shown_and_told);
}
