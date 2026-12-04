// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The software qdiscs of a device with a transmit-queue contract
//! (`narf_net::txq`) over rtnetlink: `tc_fill_qdisc` / `tc_dump_qdisc` for
//! `RTM_GETQDISC` dumps, `__tc_modify_qdisc` / `__tc_get_qdisc` for
//! `RTM_NEWQDISC` / `RTM_DELQDISC` (net/sched/sch_api.c), with the kinds
//! `mq` (sch_mq.c), `pfifo_fast` and `noqueue` (sch_generic.c) and `pfifo`
//! (sch_fifo.c).
//!
//! The tree is Linux's default one: a multi-queue device has a root `mq`
//! whose class `<mq>:<n + 1>` holds queue `n`'s qdisc; a single-queue device
//! has its queue's qdisc at the root. A root `noqueue` is grafted on every
//! queue. NARF keeps one qdisc per queue, so a root `pfifo` / `pfifo_fast`
//! shared by the queues of a multi-queue device is refused (`-EOPNOTSUPP`).

use super::*;
use crate::txq::{QdiscKind, QdiscStats, RootQdisc, TxBackpressure};
use alloc::sync::Arc;
use alloc::vec::Vec;

const TCA_STATS: u16 = 3;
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

/// `pfifo_fast_dump` / `fifo_dump`: `struct tc_prio_qopt` (bands and the
/// priomap) / `struct tc_fifo_qopt` (limit); `noqueue` and `mq` dump none.
fn qdisc_options(kind: QdiscKind, limit: u32) -> Option<Vec<u8>> {
    match kind {
        QdiscKind::PfifoFast => {
            let mut opt = Vec::with_capacity(20);
            opt.extend_from_slice(&(crate::txq::PFIFO_FAST_BANDS as i32).to_ne_bytes());
            opt.extend_from_slice(&crate::txq::PRIO2BAND);
            Some(opt)
        }
        QdiscKind::Pfifo => Some(limit.to_ne_bytes().to_vec()),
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
        push_rtattr(&mut body, TCA_OPTIONS, opts);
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

fn queues(driver: &Arc<dyn TxBackpressure>) -> Vec<Arc<crate::txq::TxQueue>> {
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
    let driver = dev.tx_backpressure()?.clone();
    let txqs = queues(&driver);
    let first = txqs.first()?;
    let mut out = Vec::new();
    match crate::txq::root_qdisc(&driver) {
        RootQdisc::Mq { handle } => {
            let mut sum = QdiscStats::default();
            for q in &txqs {
                if q.qdisc_kind() != QdiscKind::Noop {
                    sum.add(&q.qdisc_stats());
                }
            }
            out.push(fill_qdisc(
                ifindex,
                handle,
                TC_H_ROOT,
                1,
                "mq",
                None,
                &sum,
                RTM_NEWQDISC,
                NLM_F_MULTI,
                seq,
                pid,
            ));
            for (n, q) in txqs.iter().enumerate().rev() {
                let kind = q.qdisc_kind();
                // `tc_qdisc_dump_ignore`: `noop_qdisc` is TCQ_F_BUILTIN.
                if kind == QdiscKind::Noop {
                    continue;
                }
                out.push(fill_qdisc(
                    ifindex,
                    q.qdisc_handle(),
                    tc_h_maj(handle) | (n as u32 + 1),
                    1,
                    kind.id(),
                    qdisc_options(kind, q.qdisc_limit()).as_deref(),
                    &q.qdisc_stats(),
                    RTM_NEWQDISC,
                    NLM_F_MULTI,
                    seq,
                    pid,
                ));
            }
        }
        RootQdisc::Queues => {
            // One qdisc grafted on every queue: `dev->qdisc` and each
            // queue's `qdisc_sleeping` hold it.
            let kind = first.qdisc_kind();
            let mut sum = QdiscStats::default();
            for q in &txqs {
                sum.add(&q.qdisc_stats());
            }
            out.push(fill_qdisc(
                ifindex,
                first.qdisc_handle(),
                TC_H_ROOT,
                txqs.len() as u32 + 1,
                kind.id(),
                qdisc_options(kind, first.qdisc_limit()).as_deref(),
                &sum,
                RTM_NEWQDISC,
                NLM_F_MULTI,
                seq,
                pid,
            ));
        }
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
    driver: Arc<dyn TxBackpressure>,
    txqs: Vec<Arc<crate::txq::TxQueue>>,
    root: RootQdisc,
}

impl Tree {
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

fn tree(dev: &crate::iface::NetIfaceSnapshot) -> Option<Tree> {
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
    })
}

/// The kinds this surface creates.
pub(super) fn software_kind(kind: &[u8]) -> bool {
    matches!(kind, b"mq" | b"pfifo_fast" | b"pfifo" | b"noqueue")
}

/// Whether `handle` names a software qdisc of the device: a kind-less
/// `RTM_DELQDISC` for it comes here.
pub(super) fn owns(dev: &crate::iface::NetIfaceSnapshot, parent: u32, handle: u32) -> bool {
    let Some(t) = tree(dev) else {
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

/// `qdisc_create` + `qdisc_graft` of `kind` at `clid`.
fn create_and_graft(
    t: &Tree,
    p: Option<&Node>,
    clid: u32,
    handle: u32,
    kind: &[u8],
    options: Option<&[u8]>,
) -> Result<(), i32> {
    let handle = if handle != 0 {
        handle
    } else {
        crate::txq::qdisc_alloc_handle(|h| t.lookup(h).is_some()).ok_or(ENOSPC)?
    };
    let multiqueue = t.txqs.len() > 1;
    let (leaf, limit) = match kind {
        b"mq" => {
            // `mq_init_common`.
            if clid != TC_H_ROOT || !multiqueue {
                return Err(EOPNOTSUPP);
            }
            (None, 0)
        }
        b"pfifo_fast" => {
            // `pfifo_fast_init`: "guard against zero length rings".
            if t.dev.tx_queue_len == 0 {
                return Err(EINVAL);
            }
            (Some(QdiscKind::PfifoFast), 0)
        }
        b"pfifo" => {
            // `__fifo_init`.
            let limit = match options {
                None => t.dev.tx_queue_len,
                Some(opt) if opt.len() < 4 => return Err(EINVAL),
                Some(opt) => u32::from_ne_bytes(opt[..4].try_into().map_err(|_| EINVAL)?),
            };
            (Some(QdiscKind::Pfifo), limit)
        }
        b"noqueue" => (Some(QdiscKind::Noqueue), 0),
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
            t.txqs[usize::from(n)].qdisc_graft(Some(&t.dev), kind, handle, limit);
            Ok(())
        }
        (Some(_), None) => Err(EOPNOTSUPP),
        // The root: `dev_graft_qdisc` on every queue, or `mq`'s
        // `attach` of fresh default children.
        (None, None) => {
            for q in &t.txqs {
                q.qdisc_graft(Some(&t.dev), QdiscKind::PfifoFast, 0, 0);
            }
            crate::txq::set_root_qdisc(&t.driver, RootQdisc::Mq { handle });
            Ok(())
        }
        (None, Some(kind)) => {
            if multiqueue && kind != QdiscKind::Noqueue {
                // One qdisc shared by every queue is not modelled.
                return Err(EOPNOTSUPP);
            }
            for q in &t.txqs {
                q.qdisc_graft(Some(&t.dev), kind, handle, limit);
            }
            crate::txq::set_root_qdisc(&t.driver, RootQdisc::Queues);
            Ok(())
        }
    }
}

/// `qdisc_change`: only `pfifo` has a `change` (`fifo_init`); for the
/// others options are "Change operation not supported by specified
/// qdisc".
fn change(t: &Tree, q: &Node, options: Option<&[u8]>) -> Result<(), i32> {
    let Some(opt) = options else {
        return Ok(());
    };
    if q.kind != Some(QdiscKind::Pfifo) {
        return Err(EINVAL);
    }
    if opt.len() < 4 {
        return Err(EINVAL);
    }
    let limit = u32::from_ne_bytes(opt[..4].try_into().map_err(|_| EINVAL)?);
    match q.slot {
        Slot::Root => t.txqs.iter().for_each(|x| x.qdisc_set_limit(limit)),
        Slot::Class(n) => t.txqs[usize::from(n)].qdisc_set_limit(limit),
    }
    Ok(())
}

/// `__tc_modify_qdisc` (`RTM_NEWQDISC`) and `__tc_get_qdisc` with
/// `RTM_DELQDISC` on the device's software qdiscs.
pub(super) fn modify(
    dev: &crate::iface::NetIfaceSnapshot,
    msg_type: u16,
    nl_flags: u16,
    handle: u32,
    clid: u32,
    kind: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<(), i32> {
    let t = tree(dev).ok_or(EOPNOTSUPP)?;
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
        match (p, q.slot) {
            // `mq_graft` with no qdisc: the class gets `noop_qdisc`.
            (Some(_), Slot::Class(n)) => {
                t.txqs[usize::from(n)].qdisc_graft(Some(&t.dev), QdiscKind::Noop, 0, 0);
            }
            // The root: `dev_activate` → `attach_default_qdiscs`.
            _ => {
                for q in &t.txqs {
                    q.qdisc_graft(Some(&t.dev), QdiscKind::PfifoFast, 0, 0);
                }
                let root = if t.txqs.len() > 1 {
                    RootQdisc::Mq { handle: 0 }
                } else {
                    RootQdisc::Queues
                };
                crate::txq::set_root_qdisc(&t.driver, root);
            }
        }
        return Ok(());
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
                return Ok(());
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
    change(&t, &q, options)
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
) -> Result<(), i32> {
    if need_create && nl_flags & NLM_F_CREATE == 0 {
        // "Qdisc not found. To create specify NLM_F_CREATE flag".
        return Err(ENOENT);
    }
    // `qdisc_lookup_ops(NULL)`: no kind, no ops.
    let kind = kind.ok_or(ENOENT)?;
    create_and_graft(t, p, clid, handle, kind, options)
}
