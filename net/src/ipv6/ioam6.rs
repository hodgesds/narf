// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-situ telemetry (IOAM, RFC 9197 and RFC 9486; `ipv6_hop_ioam`, net/ipv6/exthdrs.c, and
//! net/ipv6/ioam6.c of v6.17): a packet may have a hop-by-hop option with room for what the
//! nodes that it passes say of themselves. This host fills in what the option asks for, if
//! `net.ipv6.conf.<dev>.ioam6_enabled` of the device that the packet came in on is on, and
//! the option is of an IOAM namespace that it is in. The generic netlink family `IOAM6`
//! sets these namespaces and the schemas that go with them, and tells of the traces.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_lib::tcb_arena::TcbVec;

use super::addrs;
use super::exthdrs::{is_group, Chain};
use super::ndp;
use super::route::{self, Flow6, NextHop};
use super::seg6::push;
use crate::iface;
use crate::macsec::genl::{get_u32, get_u64, parse, Pol};
use crate::netlink_generic::{
    publish_event, register_context_handler, register_dump_handler, register_family, DumpSkb,
    GenlFamily, GenlMulticastGroup, GenlOperation, GenlReply, NetlinkCallback, RequestContext,
    GENL_ADMIN_PERM,
};
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

// ── The option ──────────────────────────────────────────────────────────

/// `IOAM6_TYPE_PREALLOC`: a trace whose room the sender has made.
const PREALLOCATED: u8 = 0;
/// `struct ioam6_hdr` is as long, and `struct ioam6_trace_hdr` twice that.
const OPTION_HEADER: usize = 4;
const TRACE_HEADER: usize = 8;
/// `struct ioam6_trace_hdr`: there was no room for a node.
const OVERFLOW: u8 = 1 << 2;

/// `IOAM6_MASK_SHORT_FIELDS` and `IOAM6_MASK_WIDE_FIELDS`: what a node says in 4 bytes,
/// and in 8.
const SHORT: u32 = 0xff1f_fc00;
const WIDE: u32 = 0x00e0_0000;

const U16_UNAVAILABLE: u16 = u16::MAX;
const U32_UNAVAILABLE: u32 = u32::MAX;
const U64_UNAVAILABLE: u64 = u64::MAX;

/// Whether `kinds`, the type of a trace, asks for the data of `bit`, of which the first is
/// the highest.
fn asks_for(kinds: u32, bit: u32) -> bool {
    kinds & (1 << (31 - bit)) != 0
}

/// `ipv6_hop_ioam`: look at the option at `at` in `chain`. Returns whether the packet goes
/// on.
pub(super) fn receive(chain: &mut Chain<'_>, at: usize) -> bool {
    if at & 3 != 0 {
        return false;
    }
    let (net_ns_id, iface) = (chain.net_ns_id, chain.iface);
    if sysctl::device_in(net_ns_id, iface, Key::Ioam6Enabled) == 0 {
        return true;
    }
    let len = usize::from(chain.packet[at + 1]) + 2;
    let option = &chain.packet[at..at + len];
    if len < OPTION_HEADER {
        return false;
    }
    if option[3] != PREALLOCATED {
        return true;
    }
    let Some(trace) = option[OPTION_HEADER..].first_chunk::<TRACE_HEADER>() else {
        return false;
    };
    let [id_high, id_low, flags, room, kinds @ ..] = *trace;
    let (room, kinds) = (usize::from(room & 0x7f), u32::from_be_bytes(kinds));
    if len < OPTION_HEADER + TRACE_HEADER + room * 4 || usize::from(flags >> 3) != words(kinds) {
        return false;
    }
    let id = u16::from_be_bytes([id_high, id_low]);
    let Some((namespace, schema)) = namespace(net_ns_id, id) else {
        return true;
    };
    let mut left = room;
    let trace_at = at + OPTION_HEADER;
    if flags & OVERFLOW == 0 {
        let data = node_data(chain, kinds, &namespace, schema.as_ref());
        let packet = chain.packet.to_mut();
        // The first node is the last in the trace.
        match room.checked_sub(data.len() / 4).filter(|_| room != 0) {
            Some(rest) => {
                left = rest;
                let place = trace_at + TRACE_HEADER + rest * 4;
                packet[place..place + data.len()].copy_from_slice(&data);
                packet[trace_at + 3] = (packet[trace_at + 3] & 0x80) | rest as u8;
            }
            None => packet[trace_at + 2] |= OVERFLOW,
        }
    }
    let filled = trace_at + TRACE_HEADER + left * 4..at + len;
    let mut attrs = Vec::new();
    push(&mut attrs, EVENT_ATTR_NAMESPACE, &id.to_ne_bytes());
    push(&mut attrs, EVENT_ATTR_NODELEN, &[flags >> 3]);
    push(&mut attrs, EVENT_ATTR_TYPE, &kinds.to_ne_bytes());
    push(&mut attrs, EVENT_ATTR_DATA, &chain.packet[filled]);
    let command = EVENT_TRACE;
    publish_event(FAMILY, GROUP, net_ns_id, GenlReply { command, attrs });
    true
}

/// `ioam6_trace_compute_nodelen`: how many times 4 bytes a node says for `kinds`, without
/// its schema.
fn words(kinds: u32) -> usize {
    (kinds & SHORT).count_ones() as usize + (kinds & WIDE).count_ones() as usize * 2
}

/// `__ioam6_fill_trace_data`: what this node says for `kinds`.
#[inline(never)]
fn node_data(
    chain: &Chain<'_>,
    kinds: u32,
    namespace: &Namespace,
    schema: Option<&Schema>,
) -> Vec<u8> {
    let net_ns_id = chain.net_ns_id;
    // As the packet leaves.
    let hops = chain.packet[7].wrapping_sub(1);
    let asked = |bit| asks_for(kinds, bit);
    let way_out = if asked(1) || asked(6) || asked(9) {
        way_out(chain)
    } else {
        None
    };
    // `DEVCONF_IOAM6_ID` and `DEVCONF_IOAM6_ID_WIDE` of the device it came in on, and of
    // the one it leaves by.
    let ids = |key| {
        let of = |iface: &str| sysctl::device_in(net_ns_id, iface, key) as u32;
        (of(chain.iface), way_out.as_deref().map(of))
    };
    let now = u64::try_from(crate::sock_tstamp::now_real_ns()).unwrap_or(0);
    let mut out = Vec::with_capacity(words(kinds) * 4);
    for bit in (0..=22).filter(|bit| asked(*bit)) {
        let word = match bit {
            0 => (u32::from(hops) << 24) | net6::get(net_ns_id, NetKey::Ioam6Id) as u32,
            1 => {
                let (ingress, egress) = ids(Key::Ioam6Id);
                let egress = egress.map_or(U16_UNAVAILABLE, |id| id as u16);
                (ingress << 16) | u32::from(egress)
            }
            2 => (now / 1_000_000_000) as u32,
            3 => (now % 1_000_000_000 / 1000) as u32,
            5 => namespace.data,
            6 => way_out
                .as_deref()
                .map_or(U32_UNAVAILABLE, |iface| queued(net_ns_id, iface)),
            8 => {
                let id = net6::get(net_ns_id, NetKey::Ioam6IdWide) as u64;
                out.extend_from_slice(&((u64::from(hops) << 56) | id).to_be_bytes());
                continue;
            }
            9 => {
                let (ingress, egress) = ids(Key::Ioam6IdWide);
                out.extend_from_slice(&ingress.to_be_bytes());
                egress.unwrap_or(U32_UNAVAILABLE)
            }
            10 => {
                out.extend_from_slice(&namespace.data_wide.to_be_bytes());
                continue;
            }
            22 => match schema {
                Some(schema) => {
                    out.extend_from_slice(&schema.header().to_be_bytes());
                    out.extend_from_slice(&schema.data);
                    continue;
                }
                None => U32_UNAVAILABLE >> 8,
            },
            // The transit delay, the checksum complement and the occupancy of buffers,
            // which nobody measures, and those that mean nothing yet.
            _ => U32_UNAVAILABLE,
        };
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

/// `skb_dst_dev`: the device that the packet leaves by, unless it stays here.
fn way_out(chain: &Chain<'_>) -> Option<String> {
    let (net_ns_id, iface, dst) = (chain.net_ns_id, chain.iface, chain.dst());
    if is_group(&dst) {
        return Some(String::from(iface));
    }
    if addrs::is_local_in(net_ns_id, &dst) {
        return None;
    }
    let scope = ndp::is_link_local(&dst).then_some(iface);
    let flow = Flow6::received(iface, &chain.packet);
    match route::find_in(net_ns_id, &dst, scope, &flow) {
        Ok(NextHop::Direct(iface) | NextHop::Gateway { iface, .. }) if iface != "lo" => Some(iface),
        _ => None,
    }
}

/// `qdisc_qstats_qlen_backlog`: how many bytes wait in the first queue of a device.
fn queued(net_ns_id: u64, iface: &str) -> u32 {
    let dev = iface::lookup_in(net_ns_id, iface);
    let queue = dev.and_then(|dev| dev.tx_backpressure()?.tx_queue(0));
    queue.map_or(0, |queue| queue.qdisc_stats().backlog as u32)
}

// ── Namespaces and schemas ──────────────────────────────────────────────

/// `struct ioam6_namespace`.
#[derive(Clone, Copy)]
struct Namespace {
    data: u32,
    data_wide: u64,
    schema: Option<u32>,
}

/// `struct ioam6_schema`: what a node says of itself in words that its operator chose.
#[derive(Clone)]
struct Schema {
    id: u32,
    data: TcbVec<u8>,
    namespace: Option<u16>,
}

impl Schema {
    /// Its length in units of 4 bytes, and its number.
    fn header(&self) -> u32 {
        ((self.data.len() as u32 / 4) << 24) | self.id
    }
}

/// `struct ioam6_pernet_data`: a namespace has one schema at most, and that one
/// namespace.
#[derive(Default)]
struct Known {
    namespaces: TcbMap<u16, Namespace>,
    schemas: TcbMap<u32, Schema>,
}

static KNOWN: PerNet<Known> = PerNet::new(Known {
    namespaces: TcbMap::new(),
    schemas: TcbMap::new(),
});

pub(super) fn remove_namespace(net_ns_id: u64) {
    KNOWN.remove(net_ns_id);
}

/// `ioam6_namespace`: the IOAM namespace `id` and its schema.
fn namespace(net_ns_id: u64, id: u16) -> Option<(Namespace, Option<Schema>)> {
    let known = KNOWN.of(net_ns_id);
    let known = known.lock();
    let namespace = *known.namespaces.get(&id)?;
    let schema = namespace.schema.and_then(|id| known.schemas.get(&id));
    Some((namespace, schema.cloned()))
}

impl Known {
    /// `ioam6_genl_addns`.
    fn add_namespace(&mut self, attrs: &Attrs<'_>) -> Result<(), i32> {
        let id = attrs[ATTR_NS_ID].map(get_u16).ok_or(EINVAL)?;
        if self.namespaces.contains_key(&id) {
            return Err(EEXIST);
        }
        let namespace = Namespace {
            data: attrs[ATTR_NS_DATA].map_or(U32_UNAVAILABLE, get_u32),
            data_wide: attrs[ATTR_NS_DATA_WIDE].map_or(U64_UNAVAILABLE, get_u64),
            schema: None,
        };
        self.namespaces.insert(id, namespace);
        Ok(())
    }

    /// `ioam6_genl_delns`.
    fn remove_namespace(&mut self, attrs: &Attrs<'_>) -> Result<(), i32> {
        let id = attrs[ATTR_NS_ID].map(get_u16).ok_or(EINVAL)?;
        let gone = self.namespaces.remove(&id).ok_or(ENOENT)?;
        if let Some(schema) = gone.schema.and_then(|id| self.schemas.get_mut(&id)) {
            schema.namespace = None;
        }
        Ok(())
    }

    /// `ioam6_genl_addsc`.
    fn add_schema(&mut self, attrs: &Attrs<'_>) -> Result<(), i32> {
        let id = attrs[ATTR_SC_ID].map(get_u32).ok_or(EINVAL)?;
        let data = attrs[ATTR_SC_DATA].ok_or(EINVAL)?;
        if self.schemas.contains_key(&id) {
            return Err(EEXIST);
        }
        let mut padded = data.to_vec();
        padded.resize(data.len().next_multiple_of(4), 0);
        let schema = Schema {
            id,
            data: padded.into(),
            namespace: None,
        };
        self.schemas.insert(id, schema);
        Ok(())
    }

    /// `ioam6_genl_delsc`.
    fn remove_schema(&mut self, attrs: &Attrs<'_>) -> Result<(), i32> {
        let id = attrs[ATTR_SC_ID].map(get_u32).ok_or(EINVAL)?;
        let gone = self.schemas.remove(&id).ok_or(ENOENT)?;
        let of = gone.namespace.and_then(|id| self.namespaces.get_mut(&id));
        if let Some(namespace) = of {
            namespace.schema = None;
        }
        Ok(())
    }

    /// `ioam6_genl_ns_set_schema`: the namespace has the schema, or none, from now on, and
    /// takes it from another that has it.
    fn set_schema(&mut self, attrs: &Attrs<'_>) -> Result<(), i32> {
        let id = attrs[ATTR_NS_ID].map(get_u16).ok_or(EINVAL)?;
        let schema = attrs[ATTR_SC_ID].map(get_u32);
        let none = attrs[ATTR_SC_NONE].is_some();
        if schema.is_none() && !none {
            return Err(EINVAL);
        }
        let namespace = self.namespaces.get_mut(&id).ok_or(ENOENT)?;
        let schema = schema.filter(|_| !none);
        if schema.is_some_and(|id| !self.schemas.contains_key(&id)) {
            return Err(ENOENT);
        }
        let before = core::mem::replace(&mut namespace.schema, schema);
        if let Some(before) = before.and_then(|id| self.schemas.get_mut(&id)) {
            before.namespace = None;
        }
        let Some(schema) = schema.and_then(|id| self.schemas.get_mut(&id)) else {
            return Ok(());
        };
        let other = schema.namespace.replace(id).filter(|other| *other != id);
        if let Some(other) = other.and_then(|id| self.namespaces.get_mut(&id)) {
            other.schema = None;
        }
        Ok(())
    }

    /// `__ioam6_genl_dumpns_element` for the first namespace from `from` on, with its
    /// number.
    fn show_namespace(&self, from: u64) -> Option<(u64, Vec<u8>)> {
        let from = u16::try_from(from).ok()?;
        let (id, namespace) = self.namespaces.range(from..).next()?;
        let mut attrs = Vec::new();
        push(&mut attrs, ATTR_NS_ID as u16, &id.to_ne_bytes());
        if namespace.data != U32_UNAVAILABLE {
            let data = namespace.data.to_ne_bytes();
            push(&mut attrs, ATTR_NS_DATA as u16, &data);
        }
        if namespace.data_wide != U64_UNAVAILABLE {
            let data = namespace.data_wide.to_ne_bytes();
            push(&mut attrs, ATTR_NS_DATA_WIDE as u16, &data);
        }
        if let Some(schema) = namespace.schema {
            push(&mut attrs, ATTR_SC_ID as u16, &schema.to_ne_bytes());
        }
        Some((u64::from(*id), attrs))
    }

    /// `__ioam6_genl_dumpsc_element`, as [`Self::show_namespace`].
    fn show_schema(&self, from: u64) -> Option<(u64, Vec<u8>)> {
        let from = u32::try_from(from).ok()?;
        let (id, schema) = self.schemas.range(from..).next()?;
        let mut attrs = Vec::new();
        push(&mut attrs, ATTR_SC_ID as u16, &id.to_ne_bytes());
        push(&mut attrs, ATTR_SC_DATA as u16, &schema.data);
        if let Some(namespace) = schema.namespace {
            push(&mut attrs, ATTR_NS_ID as u16, &namespace.to_ne_bytes());
        }
        Some((u64::from(*id), attrs))
    }
}

// ── The generic netlink family ──────────────────────────────────────────

const FAMILY: u16 = 0x22;
/// `IOAM6_GENL_EV_GRP_NAME`, and `IOAM6_EVENT_TRACE`, which goes to it.
const GROUP: u32 = 42;
const EVENT_TRACE: u8 = 1;
const EVENT_ATTR_NAMESPACE: u16 = 1;
const EVENT_ATTR_NODELEN: u16 = 2;
const EVENT_ATTR_TYPE: u16 = 3;
const EVENT_ATTR_DATA: u16 = 4;

const CMD_ADD_NAMESPACE: u8 = 1;
const CMD_DEL_NAMESPACE: u8 = 2;
const CMD_DUMP_NAMESPACES: u8 = 3;
const CMD_ADD_SCHEMA: u8 = 4;
const CMD_DEL_SCHEMA: u8 = 5;
const CMD_DUMP_SCHEMAS: u8 = 6;
const CMD_NS_SET_SCHEMA: u8 = 7;

const ATTR_NS_ID: usize = 1;
const ATTR_NS_DATA: usize = 2;
const ATTR_NS_DATA_WIDE: usize = 3;
const ATTR_SC_ID: usize = 4;
const ATTR_SC_DATA: usize = 5;
const ATTR_SC_NONE: usize = 6;
const ATTRS: usize = 7;
type Attrs<'a> = [Option<&'a [u8]>; ATTRS];

/// `IOAM6_MAX_SCHEMA_DATA_LEN`.
const MAX_SCHEMA: usize = 255 * 4;

/// `ioam6_genl_policy_addns` and those of the other commands.
const POLICY: [Pol; ATTRS] = [
    Pol::None,
    Pol::U16,
    Pol::U32,
    Pol::U64,
    Pol::U32,
    Pol::MaxLen(MAX_SCHEMA),
    Pol::MaxLen(0),
];

const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `GENL_CMD_CAP_DO` and `GENL_CMD_CAP_DUMP`, for administrators of the host alone.
const fn operation(command: u8, dump: bool) -> GenlOperation {
    let kind = if dump { 1 << 2 } else { 1 << 1 };
    GenlOperation {
        command,
        flags: kind | GENL_ADMIN_PERM,
    }
}

const OPERATIONS: &[GenlOperation] = &[
    operation(CMD_ADD_NAMESPACE, false),
    operation(CMD_DEL_NAMESPACE, false),
    operation(CMD_DUMP_NAMESPACES, true),
    operation(CMD_ADD_SCHEMA, false),
    operation(CMD_DEL_SCHEMA, false),
    operation(CMD_DUMP_SCHEMAS, true),
    operation(CMD_NS_SET_SCHEMA, false),
];

const GROUPS: &[GenlMulticastGroup] = &[GenlMulticastGroup {
    name: "ioam6_events",
    id: GROUP,
}];

/// `genl_register_family(&ioam6_genl_family)`.
pub(crate) fn ensure_registered() {
    let family = GenlFamily {
        id: FAMILY,
        name: "IOAM6",
        version: 1,
        // Each command has a policy of its own.
        max_attr: 0,
        operations: OPERATIONS,
        groups: GROUPS,
        handler: |_, _, _| Err(EOPNOTSUPP),
    };
    if register_family(family) {
        let _ = register_context_handler(FAMILY, handle);
        for command in [CMD_DUMP_NAMESPACES, CMD_DUMP_SCHEMAS] {
            let _ = register_dump_handler(FAMILY, command, dump);
        }
    }
}

fn get_u16(attr: &[u8]) -> u16 {
    u16::from_ne_bytes([attr[0], attr[1]])
}

fn handle(
    command: u8,
    attrs: &[u8],
    _dump: bool,
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    if !context.capable {
        return Err(EPERM);
    }
    let attrs = parse(attrs, &POLICY)?;
    let known = KNOWN.of_mut(context.net_ns_id);
    let mut known = known.lock();
    match command {
        CMD_ADD_NAMESPACE => known.add_namespace(&attrs)?,
        CMD_DEL_NAMESPACE => known.remove_namespace(&attrs)?,
        CMD_ADD_SCHEMA => known.add_schema(&attrs)?,
        CMD_DEL_SCHEMA => known.remove_schema(&attrs)?,
        CMD_NS_SET_SCHEMA => known.set_schema(&attrs)?,
        _ => return Err(EOPNOTSUPP),
    }
    Ok(Vec::new())
}

/// `ioam6_genl_dumpns`, `ioam6_genl_dumpsc`: `cb.args[0]` is one more than the number that
/// was listed last.
fn dump(
    command: u8,
    _attrs: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    loop {
        let from = cb.args[0];
        let next = {
            let known = KNOWN.of(context.net_ns_id);
            let known = known.lock();
            if command == CMD_DUMP_NAMESPACES {
                known.show_namespace(from)
            } else {
                known.show_schema(from)
            }
        };
        let Some((id, attrs)) = next else {
            return Ok(());
        };
        if !skb.put(cb, &GenlReply { command, attrs }, false) {
            return Ok(());
        }
        cb.args[0] = id + 1;
    }
}
