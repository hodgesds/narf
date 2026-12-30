// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The software qdiscs of a device with a transmit-queue contract
//! (`narf_net::txq`) over rtnetlink: `tc_fill_qdisc` / `tc_dump_qdisc` for
//! `RTM_GETQDISC` dumps, `__tc_modify_qdisc` / `__tc_get_qdisc` for
//! `RTM_NEWQDISC` / `RTM_DELQDISC` (net/sched/sch_api.c), with the kinds
//! `mq` (sch_mq.c), `pfifo_fast` and `noqueue` (sch_generic.c), `pfifo`,
//! `pfifo_head_drop` and `bfifo` (sch_fifo.c), `fq_codel`
//! (sch_fq_codel.c) and `fq` (sch_fq.c, EDT
//! pacing, `maxrate`/`orphan_mask`/`low_rate_threshold` shaping).
//! Only implemented options are advertised/accepted: `fq_codel`'s
//! `ce_threshold` and `fq`'s `refill_delay`, `ce_threshold` and band
//! weights are refused (`-EOPNOTSUPP`), never accepted-and-ignored.
//!
//! The tree is Linux's default one: a multi-queue device has a root `mq`
//! whose class `<mq>:<n + 1>` holds queue `n`'s qdisc; a single-queue device
//! has its queue's qdisc at the root. A root `noqueue` is grafted on every
//! queue. NARF keeps one qdisc per queue, so a root `pfifo` / `pfifo_fast`
//! shared by the queues of a multi-queue device is refused (`-EOPNOTSUPP`).

use super::*;
use crate::txq::{QdiscKind, QdiscStats, RootQdisc, TxBackpressure};
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

const TCA_STATS: u16 = 3;
const TCA_XSTATS: u16 = 4;
const TCA_STATS2: u16 = 7;
const TCA_HW_OFFLOAD: u16 = 12;
const TCA_STATS_BASIC: u16 = 1;
const TCA_STATS_QUEUE: u16 = 3;
const TCA_STATS_PAD: u16 = 6;
const TCA_STATS_PKT64: u16 = 8;
/// `TC_H_INGRESS` (`TC_H_CLSACT`).
const TC_H_INGRESS: u32 = 0xFFFF_FFF1;
const ENOSPC: i32 = 28;
const ELOOP: i32 = 40;

fn tc_h_maj(h: u32) -> u32 {
    h & 0xFFFF_0000
}
fn tc_h_min(h: u32) -> u32 {
    h & 0x0000_FFFF
}

/// `nla_put_64bit`: a pad attribute first when the payload would not be
/// 8-byte aligned in the message (`nla_need_padding_for_64bit`); `base` is
/// the offset of `body[0]` in the message.
fn push_rtattr_64bit(body: &mut Vec<u8>, base: usize, kind: u16, payload: &[u8], pad: u16) {
    if (base + body.len()) % 8 == 0 {
        push_rtattr(body, pad, &[]);
    }
    push_rtattr(body, kind, payload);
}

/// `TCA_FQ_CODEL_*` (`include/uapi/linux/pkt_sched.h`).
mod fq_attr {
    pub const TARGET: u16 = 1;
    pub const LIMIT: u16 = 2;
    pub const INTERVAL: u16 = 3;
    pub const ECN: u16 = 4;
    pub const FLOWS: u16 = 5;
    pub const QUANTUM: u16 = 6;
    pub const CE_THRESHOLD: u16 = 7;
    pub const DROP_BATCH_SIZE: u16 = 8;
    pub const MEMORY_LIMIT: u16 = 9;
    // Later additions, not implemented here.
    pub const CE_THRESHOLD_SELECTOR: u16 = 10;
    pub const CE_THRESHOLD_MASK: u16 = 11;
}

/// `fq_codel_dump`: the implemented `TCA_FQ_CODEL_*` options, nested
/// in `TCA_OPTIONS` as `nla_put_u32` each.
fn fq_codel_options(params: &crate::fq_codel::FqCodelParams) -> Vec<u8> {
    let mut opt = Vec::new();
    for (kind, value) in [
        (fq_attr::TARGET, params.target_us),
        (fq_attr::LIMIT, params.limit),
        (fq_attr::INTERVAL, params.interval_us),
        (fq_attr::ECN, u32::from(params.ecn)),
        (fq_attr::FLOWS, params.flows),
        (fq_attr::QUANTUM, params.quantum),
        (fq_attr::DROP_BATCH_SIZE, params.drop_batch),
        (fq_attr::MEMORY_LIMIT, params.memory_limit),
    ] {
        push_rtattr(&mut opt, kind, &value.to_ne_bytes());
    }
    opt
}

/// `fq_codel_dump_stats`: `struct tc_fq_codel_xstats` with
/// `type = TCA_FQ_CODEL_XSTATS_QDISC` (0) and the qdisc counters.
/// `ce_mark` is 0: `ce_threshold` is not implemented (and refused).
fn fq_codel_xstats(q: &crate::txq::TxQueue) -> Option<Vec<u8>> {
    let (stats, new_len, old_len, memory_usage) = q.qdisc_fq_codel_stats()?;
    let mut out = Vec::with_capacity(40);
    for v in [
        0,
        stats.maxpacket,
        stats.drop_overlimit,
        stats.ecn_mark,
        stats.new_flow_count,
        new_len,
        old_len,
        0,
        memory_usage,
        stats.drop_overmemory,
    ] {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    Some(out)
}

/// Parse nested `TCA_FQ_CODEL_*` options onto `base`
/// (`fq_codel_change`'s `nla_parse` + policy). Unimplemented
/// `ce_threshold*` is `-EOPNOTSUPP`; malformed/unknown is `-EINVAL`.
fn parse_fq_codel_options(
    options: Option<&[u8]>,
    mut params: crate::fq_codel::FqCodelParams,
) -> Result<crate::fq_codel::FqCodelParams, i32> {
    let Some(raw) = options else {
        return Ok(params);
    };
    let mut offset = 0usize;
    while offset + 4 <= raw.len() {
        let len =
            u16::from_ne_bytes(raw[offset..offset + 2].try_into().map_err(|_| EINVAL)?) as usize;
        let kind = u16::from_ne_bytes(raw[offset + 2..offset + 4].try_into().map_err(|_| EINVAL)?)
            & 0x3fff;
        if len < 4 || offset + len > raw.len() {
            return Err(EINVAL);
        }
        let payload = &raw[offset + 4..offset + len];
        let value = |payload: &[u8]| -> Result<u32, i32> {
            payload
                .get(..4)
                .map(|b| u32::from_ne_bytes(b.try_into().expect("4 bytes")))
                .ok_or(EINVAL)
        };
        match kind {
            fq_attr::TARGET => params.target_us = value(payload)?,
            fq_attr::LIMIT => params.limit = value(payload)?,
            fq_attr::INTERVAL => params.interval_us = value(payload)?,
            fq_attr::ECN => params.ecn = value(payload)? != 0,
            fq_attr::FLOWS => params.flows = value(payload)?,
            fq_attr::QUANTUM => params.quantum = value(payload)?,
            fq_attr::DROP_BATCH_SIZE => params.drop_batch = value(payload)?,
            fq_attr::MEMORY_LIMIT => params.memory_limit = value(payload)?,
            fq_attr::CE_THRESHOLD | fq_attr::CE_THRESHOLD_SELECTOR | fq_attr::CE_THRESHOLD_MASK => {
                return Err(EOPNOTSUPP);
            }
            _ => return Err(EINVAL),
        }
        offset += (len + 3) & !3;
    }
    params.validate().map_err(|_| EINVAL)?;
    Ok(params)
}

/// `TCA_FQ_*` (`include/uapi/linux/pkt_sched.h`).
mod fq_pacing_attr {
    pub const PLIMIT: u16 = 1;
    pub const FLOW_PLIMIT: u16 = 2;
    pub const QUANTUM: u16 = 3;
    pub const INITIAL_QUANTUM: u16 = 4;
    pub const RATE_ENABLE: u16 = 5;
    pub const FLOW_DEFAULT_RATE: u16 = 6;
    pub const FLOW_MAX_RATE: u16 = 7;
    pub const BUCKETS_LOG: u16 = 8;
    pub const FLOW_REFILL_DELAY: u16 = 9;
    pub const ORPHAN_MASK: u16 = 10;
    pub const LOW_RATE_THRESHOLD: u16 = 11;
    pub const CE_THRESHOLD: u16 = 12;
    pub const TIMER_SLACK: u16 = 13;
    pub const HORIZON: u16 = 14;
    pub const HORIZON_DROP: u16 = 15;
}

/// `fq_dump`: the implemented `TCA_FQ_*` options, nested in
/// `TCA_OPTIONS`. `timer_slack`/`horizon` are microseconds on the
/// wire (`fq_dump` divides its nanoseconds by `NSEC_PER_USEC`).
fn fq_options(params: &crate::fq::FqParams) -> Vec<u8> {
    let mut opt = Vec::new();
    for (kind, value) in [
        (fq_pacing_attr::PLIMIT, params.limit),
        (fq_pacing_attr::FLOW_PLIMIT, params.flow_limit),
        (fq_pacing_attr::QUANTUM, params.quantum),
        (fq_pacing_attr::INITIAL_QUANTUM, params.initial_quantum),
        (fq_pacing_attr::RATE_ENABLE, u32::from(params.pacing)),
        (fq_pacing_attr::FLOW_MAX_RATE, params.flow_max_rate),
        (fq_pacing_attr::ORPHAN_MASK, params.orphan_mask),
        (
            fq_pacing_attr::LOW_RATE_THRESHOLD,
            params.low_rate_threshold,
        ),
        (fq_pacing_attr::BUCKETS_LOG, params.buckets.trailing_zeros()),
        (fq_pacing_attr::TIMER_SLACK, params.timer_slack_ns / 1_000),
        (
            fq_pacing_attr::HORIZON,
            (params.horizon_ns / 1_000).min(u64::from(u32::MAX)) as u32,
        ),
    ] {
        push_rtattr(&mut opt, kind, &value.to_ne_bytes());
    }
    push_rtattr(
        &mut opt,
        fq_pacing_attr::HORIZON_DROP,
        &[u8::from(params.horizon_drop)],
    );
    opt
}

/// `fq_dump_stats`: `struct tc_fq_qd_stats` (the original layout;
/// `gc_flows`/`tcp_retrans`/`allocation_errors` have no counterpart
/// here and read 0).
fn fq_xstats(q: &crate::txq::TxQueue) -> Option<Vec<u8>> {
    let (stats, active, throttled, delay_ns) = q.qdisc_fq_stats()?;
    let mut out = Vec::with_capacity(80);
    for v in [
        0,
        stats.highprio_packets,
        0,
        stats.throttled,
        stats.flows_plimit,
        stats.pkts_too_long,
        0,
    ] {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out.extend_from_slice(&delay_ns.to_ne_bytes());
    for v in [active, 0, throttled, 0] {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    Some(out)
}

/// Parse nested `TCA_FQ_*` options onto `base` (`fq_change`'s
/// `nla_parse` + policy). Unimplemented options are `-EOPNOTSUPP`;
/// malformed/unknown is `-EINVAL`.
fn parse_fq_options(
    options: Option<&[u8]>,
    mut params: crate::fq::FqParams,
) -> Result<crate::fq::FqParams, i32> {
    let Some(raw) = options else {
        return Ok(params);
    };
    let mut offset = 0usize;
    while offset + 4 <= raw.len() {
        let len =
            u16::from_ne_bytes(raw[offset..offset + 2].try_into().map_err(|_| EINVAL)?) as usize;
        let kind = u16::from_ne_bytes(raw[offset + 2..offset + 4].try_into().map_err(|_| EINVAL)?)
            & 0x3fff;
        if len < 4 || offset + len > raw.len() {
            return Err(EINVAL);
        }
        let payload = &raw[offset + 4..offset + len];
        let value = |payload: &[u8]| -> Result<u32, i32> {
            payload
                .get(..4)
                .map(|b| u32::from_ne_bytes(b.try_into().expect("4 bytes")))
                .ok_or(EINVAL)
        };
        match kind {
            fq_pacing_attr::PLIMIT => params.limit = value(payload)?,
            fq_pacing_attr::FLOW_PLIMIT => params.flow_limit = value(payload)?,
            fq_pacing_attr::QUANTUM => params.quantum = value(payload)?,
            fq_pacing_attr::INITIAL_QUANTUM => params.initial_quantum = value(payload)?,
            fq_pacing_attr::RATE_ENABLE => params.pacing = value(payload)? != 0,
            fq_pacing_attr::BUCKETS_LOG => {
                let log = value(payload)?;
                if log > 16 {
                    return Err(EINVAL);
                }
                params.buckets = 1u32 << log;
            }
            fq_pacing_attr::TIMER_SLACK => {
                params.timer_slack_ns = value(payload)?.saturating_mul(1_000)
            }
            fq_pacing_attr::HORIZON => params.horizon_ns = u64::from(value(payload)?) * 1_000,
            fq_pacing_attr::HORIZON_DROP => {
                params.horizon_drop = *payload.first().ok_or(EINVAL)? != 0
            }
            fq_pacing_attr::FLOW_MAX_RATE => params.flow_max_rate = value(payload)?,
            fq_pacing_attr::ORPHAN_MASK => params.orphan_mask = value(payload)?,
            fq_pacing_attr::LOW_RATE_THRESHOLD => params.low_rate_threshold = value(payload)?,
            fq_pacing_attr::FLOW_DEFAULT_RATE
            | fq_pacing_attr::FLOW_REFILL_DELAY
            | fq_pacing_attr::CE_THRESHOLD => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        offset += (len + 3) & !3;
    }
    params.validate().map_err(|_| EINVAL)?;
    Ok(params)
}

/// `pfifo_fast_dump` / `fifo_dump`: `struct tc_prio_qopt` (bands and the
/// priomap) / `struct tc_fifo_qopt` (limit); `noqueue` and `mq` dump none.
fn qdisc_options(
    kind: QdiscKind,
    limit: u32,
    fq: Option<crate::fq_codel::FqCodelParams>,
    fq_pacing: Option<crate::fq::FqParams>,
) -> Option<Vec<u8>> {
    match kind {
        QdiscKind::PfifoFast => {
            let mut opt = Vec::with_capacity(20);
            opt.extend_from_slice(&(crate::txq::PFIFO_FAST_BANDS as i32).to_ne_bytes());
            opt.extend_from_slice(&crate::txq::PRIO2BAND);
            Some(opt)
        }
        QdiscKind::Pfifo | QdiscKind::PfifoHeadDrop | QdiscKind::Bfifo => {
            Some(limit.to_ne_bytes().to_vec())
        }
        QdiscKind::FqCodel => fq.as_ref().map(fq_codel_options),
        QdiscKind::Fq => fq_pacing.as_ref().map(fq_options),
        QdiscKind::Noqueue | QdiscKind::Noop => None,
    }
}

/// `tc_fill_qdisc`: the tcmsg, `TCA_KIND`, the kind's options,
/// `TCA_HW_OFFLOAD`, `TCA_STATS2` (`gnet_stats_copy_basic`, then
/// `gnet_stats_copy_queue`) and the legacy `TCA_STATS` (`struct tc_stats`,
/// `gnet_stats_finish_copy`).
#[allow(clippy::too_many_arguments)]
fn fill_qdisc(
    ifindex: u32,
    handle: u32,
    parent: u32,
    refcnt: u32,
    kind: &str,
    options: Option<&[u8]>,
    xstats: Option<&[u8]>,
    stats: &QdiscStats,
    event: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0); // AF_UNSPEC
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&handle.to_ne_bytes());
    body.extend_from_slice(&parent.to_ne_bytes());
    body.extend_from_slice(&refcnt.to_ne_bytes());
    let mut id = Vec::from(kind.as_bytes());
    id.push(0);
    push_rtattr(&mut body, TCA_KIND, &id);
    if let Some(opts) = options {
        // `fq_codel_dump` nests its options (`NLA_F_NESTED`).
        let nested = if kind == "fq_codel" || kind == "fq" {
            0x8000
        } else {
            0
        };
        push_rtattr(&mut body, TCA_OPTIONS | nested, opts);
    }
    if let Some(xstats) = xstats {
        push_rtattr(&mut body, TCA_XSTATS, xstats);
    }
    push_rtattr(&mut body, TCA_HW_OFFLOAD, &[0]);
    // TCA_STATS2 starts at NLMSG_HDRLEN + body.len(); its payload 4 later.
    let nest_base = NLMSG_HDRLEN + body.len() + 4;
    let mut nest = Vec::new();
    let mut basic = [0u8; 16];
    basic[..8].copy_from_slice(&stats.bytes.to_ne_bytes());
    basic[8..12].copy_from_slice(&(stats.packets as u32).to_ne_bytes());
    push_rtattr_64bit(&mut nest, nest_base, TCA_STATS_BASIC, &basic, TCA_STATS_PAD);
    if stats.packets > u64::from(u32::MAX) {
        push_rtattr_64bit(
            &mut nest,
            nest_base,
            TCA_STATS_PKT64,
            &stats.packets.to_ne_bytes(),
            TCA_STATS_PAD,
        );
    }
    let mut queue = Vec::with_capacity(20);
    for v in [
        stats.qlen,
        stats.backlog as u32,
        stats.drops as u32,
        stats.requeues as u32,
        stats.overlimits as u32,
    ] {
        queue.extend_from_slice(&v.to_ne_bytes());
    }
    push_rtattr(&mut nest, TCA_STATS_QUEUE, &queue);
    push_rtattr(&mut body, TCA_STATS2 | 0x8000, &nest);
    // `struct tc_stats`: bytes, packets, drops, overlimits, bps, pps, qlen,
    // backlog (40 bytes with the tail padding of its u64).
    let mut tc_stats = [0u8; 40];
    tc_stats[..8].copy_from_slice(&stats.bytes.to_ne_bytes());
    tc_stats[8..12].copy_from_slice(&(stats.packets as u32).to_ne_bytes());
    tc_stats[12..16].copy_from_slice(&(stats.drops as u32).to_ne_bytes());
    tc_stats[16..20].copy_from_slice(&(stats.overlimits as u32).to_ne_bytes());
    tc_stats[28..32].copy_from_slice(&stats.qlen.to_ne_bytes());
    tc_stats[32..36].copy_from_slice(&(stats.backlog as u32).to_ne_bytes());
    push_rtattr(&mut body, TCA_STATS, &tc_stats);
    frame_message(event, flags, seq, pid, &body)
}

fn queues(driver: &TcbArc<dyn TxBackpressure>) -> Vec<TcbArc<crate::txq::TxQueue>> {
    (0..driver.tx_queue_count())
        .filter_map(|q| driver.tx_queue(q))
        .collect()
}

/// `tc_dump_qdisc_root` for a device with a transmit-queue contract: the
/// root, then the qdiscs in the device's hash (`mq`'s children, which
/// Linux's hash walk returns newest first). `None` for a device without a
/// contract.
pub(super) fn dump_messages(
    net_ns_id: u64,
    ifindex: u32,
    seq: u32,
    pid: u32,
) -> Option<Vec<Vec<u8>>> {
    let dev = crate::iface::by_index_in(net_ns_id, ifindex)?;
    let reader = Sender {
        seq,
        portid: pid,
        ..Sender::default()
    };
    let t = tree(&dev, reader)?;
    let show = |node: &Node| {
        let (stats, holders) = (t.stats(node), t.holders(node));
        t.message(node, &stats, holders, RTM_NEWQDISC, NLM_F_MULTI)
    };
    let mut out = vec![show(&t.root_node()?)];
    let classes = (0..t.txqs.len() as u16).rev();
    let classes = classes.filter_map(|n| t.class_node(n));
    // `tc_qdisc_dump_ignore`: `noop_qdisc` is TCQ_F_BUILTIN.
    let classes = classes.filter(|class| class.kind != Some(QdiscKind::Noop));
    out.extend(classes.map(|class| show(&class)));
    Some(out)
}

/// `tc_dump_tclass` for a device with a transmit-queue contract: the
/// classes of its root `mq`, one a queue (`mq_dump_class`), each holding
/// that queue's qdisc. A root that is not classful has none. `None` for
/// a device without a contract.
pub(super) fn class_messages(
    net_ns_id: u64,
    ifindex: u32,
    seq: u32,
    pid: u32,
) -> Option<Vec<Vec<u8>>> {
    const RTM_NEWTCLASS: u16 = 40;
    let dev = crate::iface::by_index_in(net_ns_id, ifindex)?;
    let driver = dev.tx_backpressure()?.clone();
    let RootQdisc::Mq { handle } = crate::txq::root_qdisc(&driver) else {
        return Some(Vec::new());
    };
    let txqs = queues(&driver);
    let mut out = Vec::new();
    for (n, q) in txqs.iter().enumerate() {
        // `mq_dump_class`: the class, its leaf qdisc as `tcm_info`.
        let mut message = fill_qdisc(
            ifindex,
            tc_h_maj(handle) | (n as u32 + 1),
            TC_H_ROOT,
            1,
            "mq",
            None,
            None,
            &q.qdisc_stats(),
            RTM_NEWTCLASS,
            NLM_F_MULTI,
            seq,
            pid,
        );
        // tcm_info is the leaf's handle, at body offset 16.
        let info = NLMSG_HDRLEN + 16;
        message[info..info + 4].copy_from_slice(&q.qdisc_handle().to_ne_bytes());
        out.push(message);
    }
    Some(out)
}

/// Where a qdisc sits in the device's tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Root,
    /// Leaf of `mq`'s class for queue `n`.
    Class(u16),
}

/// A qdisc of the tree: its slot, kind, handle and `parent`.
#[derive(Clone, Copy, Debug)]
struct Node {
    slot: Slot,
    kind: Option<QdiscKind>,
    handle: u32,
    parent: u32,
}

impl Node {
    fn id(&self) -> &'static str {
        self.kind.map_or("mq", QdiscKind::id)
    }
}

struct Tree {
    dev: crate::iface::NetIfaceSnapshot,
    driver: TcbArc<dyn TxBackpressure>,
    txqs: Vec<TcbArc<crate::txq::TxQueue>>,
    root: RootQdisc,
    /// Who changes it or asks for it, whom the messages about it name.
    sender: Sender,
}

/// What the packets that wait add to `stats` is gone once the device is stopped for a
/// new qdisc (`dev_deactivate`, `qdisc_reset`).
fn emptied(stats: QdiscStats) -> QdiscStats {
    QdiscStats {
        qlen: 0,
        backlog: 0,
        ..stats
    }
}

impl Tree {
    /// The counters of `node`: `mq` has those of its children (`mq_dump`), and one qdisc
    /// at the root serves all queues.
    fn stats(&self, node: &Node) -> QdiscStats {
        if let Slot::Class(n) = node.slot {
            return self.txqs[usize::from(n)].qdisc_stats();
        }
        let mut sum = QdiscStats::default();
        for q in &self.txqs {
            if node.kind.is_some() || q.qdisc_kind() != QdiscKind::Noop {
                sum.add(&q.qdisc_stats());
            }
        }
        sum
    }

    /// `q->refcnt`: the device holds its root, and each queue the qdisc that it uses.
    fn holders(&self, node: &Node) -> u32 {
        match (node.slot, node.kind) {
            (Slot::Root, Some(_)) => self.txqs.len() as u32 + 1,
            _ => 1,
        }
    }

    /// `tc_fill_qdisc` for `node`, whose queues have it already.
    fn message(
        &self,
        node: &Node,
        stats: &QdiscStats,
        holders: u32,
        event: u16,
        flags: u16,
    ) -> Vec<u8> {
        let at = match node.slot {
            Slot::Root => 0,
            Slot::Class(n) => usize::from(n),
        };
        let own = node.kind.map(|kind| (kind, &self.txqs[at]));
        let options = own.and_then(|(kind, q)| {
            let (codel, pacing) = (q.qdisc_fq_codel_params(), q.qdisc_fq_params());
            qdisc_options(kind, q.qdisc_limit(), codel, pacing)
        });
        let xstats = own.and_then(|(_, q)| fq_codel_xstats(q).or_else(|| fq_xstats(q)));
        fill_qdisc(
            self.dev.ifindex,
            node.handle,
            node.parent,
            holders,
            node.id(),
            options.as_deref(),
            xstats.as_deref(),
            stats,
            event,
            flags,
            self.sender.seq,
            self.sender.portid,
        )
    }

    /// `qdisc_notify` with `old` alone, which goes from `clid` and which `holders` still
    /// have then: asked for before it goes. Nothing for `noop_qdisc`.
    fn gone(&self, old: &Node, clid: u32, holders: u32) -> Vec<u8> {
        if old.kind == Some(QdiscKind::Noop) {
            return Vec::new();
        }
        let stats = emptied(self.stats(old));
        let old = Node {
            parent: clid,
            ..*old
        };
        self.message(&old, &stats, holders, RTM_DELQDISC, 0)
    }
    fn root_node(&self) -> Option<Node> {
        Some(match self.root {
            RootQdisc::Mq { handle } => Node {
                slot: Slot::Root,
                kind: None,
                handle,
                parent: TC_H_ROOT,
            },
            RootQdisc::Queues => {
                let q = self.txqs.first()?;
                Node {
                    slot: Slot::Root,
                    kind: Some(q.qdisc_kind()),
                    handle: q.qdisc_handle(),
                    parent: TC_H_ROOT,
                }
            }
        })
    }
    fn class_node(&self, n: u16) -> Option<Node> {
        let RootQdisc::Mq { handle } = self.root else {
            return None;
        };
        let q = self.txqs.get(usize::from(n))?;
        Some(Node {
            slot: Slot::Class(n),
            kind: Some(q.qdisc_kind()),
            handle: q.qdisc_handle(),
            parent: tc_h_maj(handle) | (u32::from(n) + 1),
        })
    }
    /// `qdisc_lookup`: the root, or a qdisc in the hash (the classes'
    /// leaves; `noop_qdisc` is not in it).
    fn lookup(&self, handle: u32) -> Option<Node> {
        if let Some(root) = self.root_node().filter(|r| r.handle == handle) {
            return Some(root);
        }
        (0..self.txqs.len() as u16)
            .filter_map(|n| self.class_node(n))
            .find(|c| c.handle == handle && c.kind != Some(QdiscKind::Noop))
    }
    /// `qdisc_leaf` under `p`: only `mq` has classes (`mq_find`: minor
    /// `1..=num_tx_queues`).
    fn leaf(&self, p: &Node, clid: u32) -> Result<Node, i32> {
        if p.kind.is_some() {
            // "Parent qdisc is not classful".
            return Err(EOPNOTSUPP);
        }
        let n = tc_h_min(clid);
        if n == 0 || n as usize > self.txqs.len() {
            // "Specified class not found".
            return Err(ENOENT);
        }
        self.class_node((n - 1) as u16).ok_or(ENOENT)
    }
}

fn tree(dev: &crate::iface::NetIfaceSnapshot, sender: Sender) -> Option<Tree> {
    let driver = dev.tx_backpressure()?.clone();
    let txqs = queues(&driver);
    if txqs.is_empty() {
        return None;
    }
    let root = crate::txq::root_qdisc(&driver);
    Some(Tree {
        dev: dev.clone(),
        driver,
        txqs,
        root,
        sender,
    })
}

/// The kinds this surface creates.
pub(super) fn software_kind(kind: &[u8]) -> bool {
    matches!(
        kind,
        b"mq"
            | b"pfifo_fast"
            | b"pfifo"
            | b"pfifo_head_drop"
            | b"bfifo"
            | b"noqueue"
            | b"fq_codel"
            | b"fq"
    )
}

/// Whether `handle` names a software qdisc of the device: a kind-less
/// `RTM_DELQDISC` for it comes here.
pub(super) fn owns(dev: &crate::iface::NetIfaceSnapshot, parent: u32, handle: u32) -> bool {
    let Some(t) = tree(dev, Sender::default()) else {
        return false;
    };
    if parent == TC_H_ROOT {
        return true;
    }
    if parent != 0 {
        return t.lookup(tc_h_maj(parent)).is_some();
    }
    t.lookup(handle).is_some()
}

/// Graft a leaf qdisc on one queue, allocating `fq_codel`'s flow
/// table when that is the kind.
fn graft_leaf(
    q: &crate::txq::TxQueue,
    dev: &crate::iface::NetIfaceSnapshot,
    kind: QdiscKind,
    handle: u32,
    limit: u32,
    fq_params: Option<crate::fq_codel::FqCodelParams>,
    fq_pacing_params: Option<crate::fq::FqParams>,
) {
    match (kind, fq_params, fq_pacing_params) {
        (QdiscKind::FqCodel, Some(params), _) => q.qdisc_graft_fq_codel(Some(dev), handle, params),
        (QdiscKind::Fq, _, Some(params)) => q.qdisc_graft_fq(Some(dev), handle, params),
        _ => q.qdisc_graft(Some(dev), kind, handle, limit),
    }
}

/// `qdisc_create` + `qdisc_graft` of `kind` at `clid`. Returns the messages of
/// `qdisc_notify`.
fn create_and_graft(
    t: &Tree,
    p: Option<&Node>,
    clid: u32,
    handle: u32,
    kind: &[u8],
    options: Option<&[u8]>,
) -> Result<Vec<u8>, i32> {
    let handle = if handle != 0 {
        handle
    } else {
        crate::txq::qdisc_alloc_handle(|h| t.lookup(h).is_some()).ok_or(ENOSPC)?
    };
    let multiqueue = t.txqs.len() > 1;
    let (leaf, limit, fq_params, fq_pacing_params) = match kind {
        b"mq" => {
            // `mq_init_common`.
            if clid != TC_H_ROOT || !multiqueue {
                return Err(EOPNOTSUPP);
            }
            (None, 0, None, None)
        }
        b"pfifo_fast" => {
            // `pfifo_fast_init`: "guard against zero length rings".
            if t.dev.tx_queue_len == 0 {
                return Err(EINVAL);
            }
            (Some(QdiscKind::PfifoFast), 0, None, None)
        }
        b"pfifo" | b"pfifo_head_drop" | b"bfifo" => {
            // `__fifo_init`: no options means `tx_queue_len` frames, or
            // `tx_queue_len * psched_mtu(dev)` bytes for `bfifo`.
            let kind = match kind {
                b"pfifo" => QdiscKind::Pfifo,
                b"pfifo_head_drop" => QdiscKind::PfifoHeadDrop,
                _ => QdiscKind::Bfifo,
            };
            let limit = match options {
                None if kind == QdiscKind::Bfifo => t
                    .dev
                    .tx_queue_len
                    .saturating_mul(crate::txq::psched_mtu(&t.dev)),
                None => t.dev.tx_queue_len,
                Some(opt) if opt.len() < 4 => return Err(EINVAL),
                Some(opt) => u32::from_ne_bytes(opt[..4].try_into().map_err(|_| EINVAL)?),
            };
            (Some(kind), limit, None, None)
        }
        b"fq_codel" => {
            // `fq_codel_init`: Linux defaults under the given options.
            let params =
                parse_fq_codel_options(options, crate::fq_codel::FqCodelParams::default())?;
            (Some(QdiscKind::FqCodel), params.limit, Some(params), None)
        }
        b"fq" => {
            // `fq_init`: Linux defaults under the given options.
            let params = parse_fq_options(options, crate::fq::FqParams::default())?;
            (Some(QdiscKind::Fq), params.limit, None, Some(params))
        }
        b"noqueue" => (Some(QdiscKind::Noqueue), 0, None, None),
        _ => return Err(ENOENT),
    };
    match (p, leaf) {
        // `qdisc_graft` into a class: `mq_graft`.
        (Some(p), Some(kind)) => {
            if kind == QdiscKind::Noqueue {
                // "Cannot assign noqueue to a class".
                return Err(EINVAL);
            }
            let node = t.leaf(p, clid)?;
            let Slot::Class(n) = node.slot else {
                return Err(EINVAL);
            };
            let mut told = t.gone(&node, clid, 1);
            graft_leaf(
                &t.txqs[usize::from(n)],
                &t.dev,
                kind,
                handle,
                limit,
                fq_params,
                fq_pacing_params,
            );
            let new = Node {
                kind: Some(kind),
                handle,
                parent: clid,
                ..node
            };
            told.extend(t.message(&new, &t.stats(&new), 1, RTM_NEWQDISC, NLM_F_REPLACE));
            Ok(told)
        }
        (Some(_), None) => Err(EOPNOTSUPP),
        // The root: `dev_graft_qdisc` on every queue, or `mq`'s
        // `attach` of fresh default children.
        (None, None) => {
            // The listeners are told while the queues have what they had
            // (`mq_attach` comes behind `qdisc_notify`).
            let old = t.root_node().ok_or(EOPNOTSUPP)?;
            let mut told = t.gone(&old, clid, t.holders(&old));
            let new = Node {
                kind: None,
                handle,
                ..old
            };
            let stats = emptied(t.stats(&new));
            told.extend(t.message(&new, &stats, 1, RTM_NEWQDISC, NLM_F_REPLACE));
            // `mq`'s children are the default qdisc
            // (`attach_default_qdiscs` under `mq_init_common`).
            for q in &t.txqs {
                q.qdisc_graft_default_force(Some(&t.dev), t.dev.tx_queue_len);
            }
            crate::txq::set_root_qdisc(&t.driver, RootQdisc::Mq { handle });
            Ok(told)
        }
        (None, Some(kind)) => {
            if multiqueue && kind != QdiscKind::Noqueue {
                // One qdisc shared by every queue is not modelled.
                return Err(EOPNOTSUPP);
            }
            let old = t.root_node().ok_or(EOPNOTSUPP)?;
            // The queues have let go of it when it is told of.
            let mut told = t.gone(&old, clid, 1);
            for q in &t.txqs {
                graft_leaf(q, &t.dev, kind, handle, limit, fq_params, fq_pacing_params);
            }
            crate::txq::set_root_qdisc(&t.driver, RootQdisc::Queues);
            let new = Node {
                kind: Some(kind),
                handle,
                ..old
            };
            let (stats, holders) = (t.stats(&new), t.holders(&new));
            told.extend(t.message(&new, &stats, holders, RTM_NEWQDISC, NLM_F_REPLACE));
            Ok(told)
        }
    }
}

/// `qdisc_change`: the `sch_fifo` kinds (`fifo_init`), `fq` and `fq_codel`
/// (`fq_codel_change`, every option but `flows`, whose table is
/// allocated at init) have one; for the others options are "Change
/// operation not supported by specified qdisc".
fn change(t: &Tree, q: &Node, options: Option<&[u8]>) -> Result<(), i32> {
    let Some(opt) = options else {
        return Ok(());
    };
    if q.kind == Some(QdiscKind::Fq) {
        let queues: Vec<&crate::txq::TxQueue> = match q.slot {
            Slot::Root => t.txqs.iter().map(|x| &**x).collect(),
            Slot::Class(n) => vec![&t.txqs[usize::from(n)]],
        };
        for queue in queues {
            let current = queue.qdisc_fq_params().ok_or(EINVAL)?;
            let params = parse_fq_options(Some(opt), current)?;
            if params.buckets != current.buckets {
                // `buckets` is sized at load time (tc-fq(8)).
                return Err(EINVAL);
            }
            queue.qdisc_fq_set_params(params);
        }
        return Ok(());
    }
    if q.kind == Some(QdiscKind::FqCodel) {
        let queues: Vec<&crate::txq::TxQueue> = match q.slot {
            Slot::Root => t.txqs.iter().map(|x| &**x).collect(),
            Slot::Class(n) => vec![&t.txqs[usize::from(n)]],
        };
        for queue in queues {
            let current = queue.qdisc_fq_codel_params().ok_or(EINVAL)?;
            let params = parse_fq_codel_options(Some(opt), current)?;
            if params.flows != current.flows {
                // "flows" can only be set at load time (tc-fq_codel(8)).
                return Err(EINVAL);
            }
            queue.qdisc_fq_codel_set_params(params);
        }
        return Ok(());
    }
    if !matches!(
        q.kind,
        Some(QdiscKind::Pfifo | QdiscKind::PfifoHeadDrop | QdiscKind::Bfifo)
    ) {
        return Err(EINVAL);
    }
    if opt.len() < 4 {
        return Err(EINVAL);
    }
    let limit = u32::from_ne_bytes(opt[..4].try_into().map_err(|_| EINVAL)?);
    match q.slot {
        Slot::Root => t.txqs.iter().for_each(|x| x.qdisc_set_limit(&t.dev, limit)),
        Slot::Class(n) => t.txqs[usize::from(n)].qdisc_set_limit(&t.dev, limit),
    }
    Ok(())
}

/// `__tc_modify_qdisc` (`RTM_NEWQDISC`) and `__tc_get_qdisc` with
/// `RTM_DELQDISC` on the device's software qdiscs. Returns the messages for
/// the listeners (`qdisc_notify`), one datagram: what went, and what came.
#[allow(clippy::too_many_arguments)]
pub(super) fn modify(
    dev: &crate::iface::NetIfaceSnapshot,
    msg_type: u16,
    nl_flags: u16,
    handle: u32,
    clid: u32,
    kind: Option<&[u8]>,
    options: Option<&[u8]>,
    sender: Sender,
) -> Result<Vec<u8>, i32> {
    let t = tree(dev, sender).ok_or(EOPNOTSUPP)?;
    let kind_differs = |q: &Node| kind.is_some_and(|k| k != q.id().as_bytes());
    if msg_type == RTM_DELQDISC {
        let (p, q) = if clid != 0 {
            if clid == TC_H_ROOT {
                (None, t.root_node())
            } else if tc_h_maj(clid) == tc_h_maj(TC_H_INGRESS) {
                (None, None)
            } else {
                let p = t.lookup(tc_h_maj(clid)).ok_or(ENOENT)?;
                (Some(p), Some(t.leaf(&p, clid)?))
            }
        } else {
            (None, t.lookup(handle))
        };
        let q = q.ok_or(ENOENT)?;
        if clid != 0 && handle != 0 && q.handle != handle {
            return Err(EINVAL);
        }
        if kind_differs(&q) {
            return Err(EINVAL);
        }
        if clid == 0 {
            // "Classid cannot be zero".
            return Err(EINVAL);
        }
        if q.handle == 0 {
            // "Cannot delete qdisc with handle of zero".
            return Err(ENOENT);
        }
        // Nobody hears of the default ones that take its place (`dev_activate`).
        let told = t.gone(&q, clid, 1);
        match (p, q.slot) {
            // `mq_graft` with no qdisc: the class gets `noop_qdisc`.
            (Some(_), Slot::Class(n)) => {
                t.txqs[usize::from(n)].qdisc_graft(Some(&t.dev), QdiscKind::Noop, 0, 0);
            }
            // The root: `dev_activate` → `attach_default_qdiscs`.
            _ => {
                for q in &t.txqs {
                    q.qdisc_graft_default_force(Some(&t.dev), t.dev.tx_queue_len);
                }
                let root = if t.txqs.len() > 1 {
                    RootQdisc::Mq { handle: 0 }
                } else {
                    RootQdisc::Queues
                };
                crate::txq::set_root_qdisc(&t.driver, root);
            }
        }
        return Ok(told);
    }

    let create_or_replace = nl_flags & NLM_F_CREATE != 0 && nl_flags & NLM_F_REPLACE != 0;
    let create_exclusive = nl_flags & NLM_F_CREATE != 0 && nl_flags & NLM_F_EXCL != 0;
    let req_change = nl_flags & (NLM_F_CREATE | NLM_F_REPLACE | NLM_F_EXCL) == 0;
    let mut p = None;
    let q;
    let mut check_create = true;
    if clid != 0 {
        let mut cur = if clid == TC_H_ROOT {
            t.root_node()
        } else if clid == TC_H_INGRESS {
            // NARF has no ingress queue (`dev_ingress_queue_create`).
            return Err(EOPNOTSUPP);
        } else {
            let parent = t.lookup(tc_h_maj(clid)).ok_or(ENOENT)?;
            let leaf = t.leaf(&parent, clid)?;
            p = Some(parent);
            Some(leaf)
        };
        // "It may be default qdisc, ignore it".
        if cur.is_some_and(|c| c.handle == 0) {
            cur = None;
        }
        if cur.is_none() || handle == 0 || cur.is_some_and(|c| c.handle != handle) {
            if handle != 0 {
                if cur.is_some() && nl_flags & NLM_F_REPLACE == 0 {
                    // "NLM_F_REPLACE needed to override".
                    return Err(EEXIST);
                }
                if tc_h_min(handle) != 0 {
                    // "Invalid minor handle".
                    return Err(EINVAL);
                }
                let Some(existing) = t.lookup(handle) else {
                    return create_n_graft(
                        &t,
                        p.as_ref(),
                        clid,
                        handle,
                        kind,
                        options,
                        nl_flags,
                        true,
                    );
                };
                if existing.parent != clid {
                    // "Cannot move an existing qdisc to a different parent".
                    return Err(EINVAL);
                }
                if nl_flags & NLM_F_EXCL != 0 {
                    return Err(EEXIST);
                }
                if kind_differs(&existing) {
                    return Err(EINVAL);
                }
                if p.is_some_and(|p| p.handle == existing.handle) {
                    return Err(ELOOP);
                }
                // Grafting the qdisc where it already is.
                return Ok(Vec::new());
            }
            let Some(c) = cur else {
                return create_n_graft(&t, p.as_ref(), clid, handle, kind, options, nl_flags, true);
            };
            if kind_differs(&c) {
                if create_or_replace || create_exclusive {
                    return create_n_graft(
                        &t,
                        p.as_ref(),
                        clid,
                        handle,
                        kind,
                        options,
                        nl_flags,
                        true,
                    );
                } else if req_change {
                    check_create = false;
                }
            }
            if !check_create {
                return create_n_graft(
                    &t,
                    p.as_ref(),
                    clid,
                    handle,
                    kind,
                    options,
                    nl_flags,
                    false,
                );
            }
            q = Some(c);
        } else {
            q = cur;
        }
    } else {
        if handle == 0 {
            // "Handle cannot be zero".
            return Err(EINVAL);
        }
        q = t.lookup(handle);
    }
    // Change qdisc parameters.
    let q = q.ok_or(ENOENT)?;
    if nl_flags & NLM_F_EXCL != 0 {
        return Err(EEXIST);
    }
    if kind_differs(&q) {
        return Err(EINVAL);
    }
    change(&t, &q, options)?;
    let shown = Node { parent: clid, ..q };
    let (stats, holders) = (t.stats(&q), t.holders(&q));
    Ok(t.message(&shown, &stats, holders, RTM_NEWQDISC, 0))
}

/// `create_n_graft` (`NLM_F_CREATE` required unless `req_change` came
/// through `create_n_graft2`).
#[allow(clippy::too_many_arguments)]
fn create_n_graft(
    t: &Tree,
    p: Option<&Node>,
    clid: u32,
    handle: u32,
    kind: Option<&[u8]>,
    options: Option<&[u8]>,
    nl_flags: u16,
    need_create: bool,
) -> Result<Vec<u8>, i32> {
    if need_create && nl_flags & NLM_F_CREATE == 0 {
        // "Qdisc not found. To create specify NLM_F_CREATE flag".
        return Err(ENOENT);
    }
    // `qdisc_lookup_ops(NULL)`: no kind, no ops.
    let kind = kind.ok_or(ENOENT)?;
    create_and_graft(t, p, clid, handle, kind, options)
}

/// The qdiscs at one of `places` of the device with the number `ifindex`, as a dump
/// shows them, before and after a change of those that a device has in hardware.
pub(super) fn shown_at(
    net_ns_id: u64,
    ifindex: u32,
    places: [u32; 2],
    sender: &Sender,
) -> Vec<Vec<u8>> {
    let (links, _) = enumerate_in(net_ns_id);
    let Some(link) = links.iter().find(|link| link.ifindex == ifindex) else {
        return Vec::new();
    };
    let mut shown = build_qdisc_messages(net_ns_id, link, sender.seq, sender.portid);
    // `tcm_parent`.
    let is_there = |m: &Vec<u8>| places.iter().any(|place| m[28..32] == place.to_ne_bytes());
    shown.retain(is_there);
    shown
}

/// `qdisc_notify` for such a change: what is not there any more, and the qdisc of the
/// kind `new` that a request made or changed.
pub(super) fn told_of(before: &[Vec<u8>], after: &[Vec<u8>], new: Option<&[u8]>) -> Vec<u8> {
    fn kind_of(message: &[u8]) -> &[u8] {
        let kind = find_attr(message, 20, TCA_KIND).unwrap_or(&[]);
        kind.strip_suffix(&[0]).unwrap_or(kind)
    }
    let find = |list: &[Vec<u8>], kind: &[u8]| list.iter().position(|m| kind_of(m) == kind);
    let mut told = Vec::new();
    let mut tell = |message: &[u8], event: u16, flags: u16| {
        let at = told.len();
        told.extend_from_slice(message);
        told[at + 4..at + 6].copy_from_slice(&event.to_ne_bytes());
        told[at + 6..at + 8].copy_from_slice(&flags.to_ne_bytes());
    };
    for old in before {
        if find(after, kind_of(old)).is_none() {
            tell(old, RTM_DELQDISC, 0);
        }
    }
    if let Some(kind) = new {
        // One that was there before has changed (`qdisc_change`).
        let flags = find(before, kind).map_or(NLM_F_REPLACE, |_| 0);
        if let Some(at) = find(after, kind) {
            tell(&after[at], RTM_NEWQDISC, flags);
        }
    }
    told
}
