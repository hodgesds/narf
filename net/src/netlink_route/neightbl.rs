// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_GETNEIGHTBL` and `RTM_SETNEIGHTBL` (`ip ntable`): the neighbour tables of a network
//! namespace and the values that they have for each device (`neightbl_fill_info`,
//! `neightbl_set`, net/core/neighbour.c of Linux v7.4).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_lib::sysctl::neigh::{Gc, Stat, Table, Var, PACKET_BYTES, PROBE_MS};
use narf_lib::sysctl::{neigh4::ARP, neigh6::ND};
use narf_scheduler::narf_time::monotonic_ns;

use super::dump::{
    attr_u32, nla_parse, nlmsg_parse, ExtAck, Pol, Policy, ERANGE, NL_VALIDATE_LIBERAL,
};
use super::{
    frame_message, iface_name_for_index_in, netconf4, push_rtattr, AF_INET, AF_INET6, EINVAL,
    ENOENT, NLMSG_HDRLEN, NLM_F_MULTI,
};
use crate::ipv6::{conf, ndp, pneigh};
use crate::{arp_cache, arp_proxy};

pub(super) const RTM_NEWNEIGHTBL: u16 = 64;
pub(super) const RTM_GETNEIGHTBL: u16 = 66;
pub(super) const RTM_SETNEIGHTBL: u16 = 67;

/// `sizeof(struct ndtmsg)`.
pub(super) const NDTMSG_LEN: usize = 4;

// `NDTA_*`.
pub(super) const NDTA_NAME: u16 = 1;
pub(super) const NDTA_THRESH1: u16 = 2;
const NDTA_THRESH2: u16 = 3;
pub(super) const NDTA_THRESH3: u16 = 4;
pub(super) const NDTA_CONFIG: u16 = 5;
pub(super) const NDTA_PARMS: u16 = 6;
pub(super) const NDTA_STATS: u16 = 7;
pub(super) const NDTA_GC_INTERVAL: u16 = 8;

// `NDTPA_*`.
pub(super) const NDTPA_IFINDEX: u16 = 1;
const NDTPA_REFCNT: u16 = 2;
const NDTPA_REACHABLE_TIME: u16 = 3;
pub(super) const NDTPA_QUEUE_LEN: u16 = 8;
const NDTPA_QUEUE_LENBYTES: u16 = 16;
pub(super) const NDTPA_INTERVAL_PROBE_TIME_MS: u16 = 19;

/// The attributes that are a value of the table as it is, in the order of
/// `neightbl_fill_parms`: those with a number.
const NUMBERS: [(u16, Var); 5] = [
    (14, Var::ProxyQlen),
    (9, Var::AppSolicit),
    (10, Var::UcastSolicit),
    (11, Var::McastSolicit),
    (17, Var::McastResolicit),
];
/// And those with a time.
const TIMES: [(u16, Var); 8] = [
    (4, Var::BaseReachableTime),
    (6, Var::GcStaleTime),
    (7, Var::DelayFirstProbeTime),
    (5, Var::RetransTime),
    (12, Var::AnycastDelay),
    (13, Var::ProxyDelay),
    (15, Var::Locktime),
    (NDTPA_INTERVAL_PROBE_TIME_MS, Var::IntervalProbeTime),
];

/// `nl_neightbl_policy`.
const NEIGHTBL_POLICY: Policy = Policy {
    maxtype: 9, // NDTA_MAX
    strict_start: 0,
    entry: |ty| match ty {
        NDTA_NAME => Pol::Str(0),
        NDTA_THRESH1..=NDTA_THRESH3 => Pol::U32,
        NDTA_GC_INTERVAL => Pol::Unspec(8),
        NDTA_PARMS => Pol::Nested,
        _ => Pol::Unspec(0),
    },
};

/// `nl_ntbl_parm_policy`.
const PARMS_POLICY: Policy = Policy {
    maxtype: 19, // NDTPA_MAX
    strict_start: 0,
    entry: |ty| match ty {
        NDTPA_IFINDEX | 8..=11 | 14 | 16 | 17 => Pol::U32,
        4..=7 | 12 | 13 | 15 | NDTPA_INTERVAL_PROBE_TIME_MS => Pol::Unspec(8),
        _ => Pol::Unspec(0),
    },
};

/// `net->neigh_tables`: those of a family, or with `AF_UNSPEC` all.
pub(super) const FAMILIES: [u8; 2] = [AF_INET, AF_INET6];

fn table(family: u8) -> (&'static str, &'static Table) {
    if family == AF_INET {
        ("arp_cache", &ARP)
    } else {
        ("ndisc_cache", &ND)
    }
}

/// Whether the device has the family, and so values in its table.
pub(super) fn has_parms(net_ns_id: u64, family: u8, iface: &str) -> bool {
    if family == AF_INET {
        netconf4::is_there(net_ns_id, iface)
    } else {
        conf::is_there(net_ns_id, iface)
    }
}

fn push_u32(body: &mut Vec<u8>, kind: u16, v: u32) {
    push_rtattr(body, kind, &v.to_ne_bytes());
}

/// `nla_put_msecs`.
fn push_ms(body: &mut Vec<u8>, kind: u16, ms: i32) {
    push_rtattr(body, kind, &u64::try_from(ms).unwrap_or(0).to_ne_bytes());
}

/// `neightbl_fill_parms`: of the device `iface`, which has the number `ifindex`, or of the
/// table.
fn parms(net_ns_id: u64, family: u8, iface: Option<(&str, u32)>) -> Vec<u8> {
    let (_, table) = table(family);
    let name = iface.map(|(name, _)| name);
    let values = table.values(net_ns_id, name);
    let value = |var: Var| values[var as usize];
    let (neighbours, reachable_ms) = if family == AF_INET {
        (
            name.map_or(0, arp_cache::entry_count),
            arp_cache::reachable_ms(net_ns_id, name),
        )
    } else {
        (
            name.map_or(0, |name| ndp::count_on(net_ns_id, name)),
            ndp::table_reachable_ms(net_ns_id, name),
        )
    };
    let mut body = Vec::new();
    if let Some((_, ifindex)) = iface {
        push_u32(&mut body, NDTPA_IFINDEX, ifindex);
    }
    // Each neighbour holds it.
    push_u32(&mut body, NDTPA_REFCNT, 1 + neighbours as u32);
    let bytes = value(Var::UnresQlenBytes);
    push_u32(&mut body, NDTPA_QUEUE_LENBYTES, bytes as u32);
    push_u32(&mut body, NDTPA_QUEUE_LEN, (bytes / PACKET_BYTES) as u32);
    for (kind, var) in NUMBERS {
        push_u32(&mut body, kind, value(var) as u32);
    }
    let reachable = u64::from(reachable_ms).to_ne_bytes();
    push_rtattr(&mut body, NDTPA_REACHABLE_TIME, &reachable);
    for (kind, var) in TIMES {
        push_ms(&mut body, kind, value(var));
    }
    body
}

/// `struct ndt_config`. A table is a sorted list here, and has no hash.
fn config(net_ns_id: u64, family: u8) -> Vec<u8> {
    let now = monotonic_ns();
    let since = |then: u64| (now.saturating_sub(then) / 1_000_000) as u32;
    let (_, table) = table(family);
    let (key_len, size, entries, drawn_ns, waiting) = if family == AF_INET {
        (
            4u16,
            size_of::<arp_cache::ArpEntry>(),
            arp_cache::entries_in(net_ns_id),
            arp_cache::drawn_ns(),
            arp_proxy::waiting_in(net_ns_id),
        )
    } else {
        (
            16,
            size_of::<ndp::Neigh>(),
            ndp::entries_in(net_ns_id),
            ndp::drawn_ns(),
            pneigh::waiting_in(net_ns_id),
        )
    };
    let mut out = Vec::new();
    out.extend_from_slice(&key_len.to_ne_bytes());
    out.extend_from_slice(&(size as u16).to_ne_bytes());
    for v in [
        entries as u32,
        since(table.flushed_ns(net_ns_id)),
        since(drawn_ns),
        // `ndtc_hash_rnd`, `ndtc_hash_mask`, `ndtc_hash_chain_gc`.
        0,
        0,
        0,
        waiting as u32,
    ] {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out
}

/// `neigh_table_entries`.
fn entries_of(net_ns_id: u64, family: u8) -> u32 {
    let entries = if family == AF_INET {
        arp_cache::entries_in(net_ns_id)
    } else {
        ndp::entries_in(net_ns_id)
    };
    entries as u32
}

/// `/proc/net/stat/arp_cache` for AF_INET and `/proc/net/stat/ndisc_cache` for AF_INET6
/// (`neigh_stat_seq_show`): a line for each CPU, of which programs take the sum. What a
/// namespace has counted is in the first.
pub fn proc_stat(net_ns_id: u64, family: u8) -> String {
    let entries = entries_of(net_ns_id, family);
    let counted = table(family).1.stats(net_ns_id);
    let mut out = String::from(
        "entries  allocs   destroys hash_grows lookups  hits     res_failed rcv_probes_mcast \
         rcv_probes_ucast periodic_gc_runs forced_gc_runs unresolved_discards table_fulls\n",
    );
    for cpu in 0..crate::rps::nr_cpu_ids() {
        let count = |stat: Stat| if cpu == 0 { counted[stat as usize] } else { 0 };
        let allocs = count(Stat::Allocs);
        // Those that are no more.
        let destroys = allocs.saturating_sub(entries);
        // A table is a list here.
        let hash_grows = 0u32;
        let _ = writeln!(
            out,
            "{entries:08x} {allocs:08x} {destroys:08x} {hash_grows:08x}   {:08x} {:08x} {:08x}   \
             {:08x}         {:08x}         {:08x}         {:08x}       {:08x}            {:08x}",
            count(Stat::Lookups),
            count(Stat::Hits),
            count(Stat::ResFailed),
            count(Stat::RcvProbesMcast),
            count(Stat::RcvProbesUcast),
            count(Stat::PeriodicGcRuns),
            count(Stat::ForcedGcRuns),
            count(Stat::UnresDiscards),
            count(Stat::TableFulls),
        );
    }
    out
}

/// `struct ndt_stats`.
fn stats(net_ns_id: u64, family: u8) -> Vec<u8> {
    let counted = table(family).1.stats(net_ns_id);
    let count = |stat: Stat| counted[stat as usize];
    let entries = entries_of(net_ns_id, family);
    let mut out = Vec::new();
    for v in [
        count(Stat::Allocs),
        // Those that are no more.
        count(Stat::Allocs).saturating_sub(entries),
        // `ndts_hash_grows`.
        0,
        count(Stat::ResFailed),
        count(Stat::Lookups),
        count(Stat::Hits),
        count(Stat::RcvProbesMcast),
        count(Stat::RcvProbesUcast),
        count(Stat::PeriodicGcRuns),
        count(Stat::ForcedGcRuns),
        count(Stat::TableFulls),
    ] {
        out.extend_from_slice(&u64::from(v).to_ne_bytes());
    }
    out
}

/// `neightbl_fill_info`: the table of a family.
pub(super) fn of_table(net_ns_id: u64, family: u8, seq: u32) -> Vec<u8> {
    let (name, table) = table(family);
    let mut body = alloc::vec![family, 0, 0, 0];
    push_rtattr(&mut body, NDTA_NAME, &[name.as_bytes(), &[0]].concat());
    let gc = |gc| table.gc_value(net_ns_id, gc);
    push_ms(&mut body, NDTA_GC_INTERVAL, gc(Gc::Interval));
    for (kind, which) in [
        (NDTA_THRESH1, Gc::Thresh1),
        (NDTA_THRESH2, Gc::Thresh2),
        (NDTA_THRESH3, Gc::Thresh3),
    ] {
        push_u32(&mut body, kind, gc(which) as u32);
    }
    push_rtattr(&mut body, NDTA_CONFIG, &config(net_ns_id, family));
    push_rtattr(&mut body, NDTA_STATS, &stats(net_ns_id, family));
    push_rtattr(&mut body, NDTA_PARMS, &parms(net_ns_id, family, None));
    frame_message(RTM_NEWNEIGHTBL, NLM_F_MULTI, seq, 0, &body)
}

/// `neightbl_fill_param_info`: the values that the table has for a device.
pub(super) fn of_device(
    net_ns_id: u64,
    family: u8,
    iface: &str,
    ifindex: u32,
    seq: u32,
) -> Vec<u8> {
    let (name, _) = table(family);
    let mut body = alloc::vec![family, 0, 0, 0];
    push_rtattr(&mut body, NDTA_NAME, &[name.as_bytes(), &[0]].concat());
    let parms = parms(net_ns_id, family, Some((iface, ifindex)));
    push_rtattr(&mut body, NDTA_PARMS, &parms);
    frame_message(RTM_NEWNEIGHTBL, NLM_F_MULTI, seq, 0, &body)
}

/// `nla_get_msecs`, cut to an int.
fn get_ms(req: &[u8], attr: (usize, usize)) -> i32 {
    let raw = req.get(attr.0..attr.0 + 8);
    let raw = raw.and_then(|raw| <[u8; 8]>::try_from(raw).ok());
    raw.map_or(0, u64::from_ne_bytes) as u32 as i32
}

/// `neightbl_set`: change the values of a table, and of a device or of `default`, which
/// the devices do not follow.
pub(super) fn set(net_ns_id: u64, req: &[u8], msg: &mut Option<&'static str>) -> Result<(), i32> {
    let mut extack = ExtAck::default();
    let tb = nlmsg_parse(
        req,
        NDTMSG_LEN,
        &NEIGHTBL_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut extack,
    )
    .inspect_err(|_| *msg = extack.msg)?;
    let given = |kind: u16| tb[usize::from(kind)];
    let (at, len) = given(NDTA_NAME).ok_or(EINVAL)?;
    // `nla_strcmp`: with or without its end.
    let name = req.get(at..at + len).unwrap_or(&[]);
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let wanted = req[NLMSG_HDRLEN];
    let family = FAMILIES
        .into_iter()
        .find(|family| (wanted == 0 || wanted == *family) && table(*family).0.as_bytes() == name)
        .ok_or(ENOENT)?;
    let (_, table) = table(family);
    if let Some((at, len)) = given(NDTA_PARMS) {
        set_parms(net_ns_id, family, req, (at, len), msg)?;
    }
    for (kind, gc) in [
        (NDTA_THRESH1, Gc::Thresh1),
        (NDTA_THRESH2, Gc::Thresh2),
        (NDTA_THRESH3, Gc::Thresh3),
    ] {
        if let Some(attr) = given(kind) {
            table.set_gc(net_ns_id, gc, attr_u32(req, attr) as i32);
        }
    }
    if let Some(attr) = given(NDTA_GC_INTERVAL) {
        table.set_gc(net_ns_id, Gc::Interval, get_ms(req, attr));
    }
    Ok(())
}

/// The `NDTA_PARMS` of [`set`], which lie at `nest`.
fn set_parms(
    net_ns_id: u64,
    family: u8,
    req: &[u8],
    nest: (usize, usize),
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    let mut extack = ExtAck::default();
    let (at, len) = nest;
    let len = len as isize;
    let parsed = nla_parse(
        req,
        at,
        len,
        &PARMS_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut extack,
    );
    let tb = parsed.inspect_err(|_| *msg = extack.msg)?;
    let given = |kind: u16| tb[usize::from(kind)];
    let probe = given(NDTPA_INTERVAL_PROBE_TIME_MS).map(|attr| get_ms(req, attr));
    if probe.is_some_and(|ms| !PROBE_MS.contains(&i64::from(ms))) {
        *msg = Some("integer out of range");
        return Err(ERANGE);
    }
    let ifindex = given(NDTPA_IFINDEX).map_or(0, |attr| attr_u32(req, attr));
    // `lookup_neigh_parms`.
    let iface = match ifindex {
        0 => None,
        _ => {
            let iface = iface_name_for_index_in(net_ns_id, ifindex);
            let iface = iface.filter(|iface| has_parms(net_ns_id, family, iface));
            Some(iface.ok_or(ENOENT)?)
        }
    };
    let (_, table) = table(family);
    let set = |var: Var, v: i32| match &iface {
        Some(iface) => table.set(net_ns_id, iface, var, v),
        None => table.set_default(net_ns_id, var, v),
    };
    if let Some(attr) = given(NDTPA_QUEUE_LEN) {
        let packets = attr_u32(req, attr) as i32;
        set(Var::UnresQlenBytes, packets.wrapping_mul(PACKET_BYTES));
    }
    if let Some(attr) = given(NDTPA_QUEUE_LENBYTES) {
        set(Var::UnresQlenBytes, attr_u32(req, attr) as i32);
    }
    for (kind, var) in NUMBERS {
        if let Some(attr) = given(kind) {
            set(var, attr_u32(req, attr) as i32);
        }
    }
    for (kind, var) in TIMES {
        if let Some(attr) = given(kind) {
            set(var, get_ms(req, attr));
        }
    }
    Ok(())
}
