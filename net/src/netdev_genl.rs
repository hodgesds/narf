// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `netdev` generic-netlink family — Linux `net/core/netdev-genl.c`
//! (`Documentation/netlink/specs/netdev.yaml`).
//!
//! `NETDEV_CMD_DEV_GET` (do and dump) reports each device's ifindex and
//! `xdp_features` (`NETDEV_XDP_ACT_*`, what a native-XDP driver advertises
//! through [`crate::bypass::classifier::XdpDevice::xdp_features`]), its XDP
//! RX-metadata kfunc set (`xdp_metadata_ops`), its XSK TX-metadata features
//! (none in NARF: no driver has `xsk_tx_metadata_ops`), and
//! `xdp_zc_max_segs` for a device with `NETDEV_XDP_ACT_XSK_ZEROCOPY`
//! (`netdev_nl_dev_fill`). `DEV_ADD_NTF` / `DEV_DEL_NTF` / `DEV_CHANGE_NTF`
//! go to the `mgmt` group from the netdev notifier
//! (`netdev_genl_netdevice_event`).
//!
//! `NETDEV_CMD_NAPI_GET` / `NAPI_SET` report and configure the NAPI
//! instances drivers register ([`napi_add`], `netif_napi_add`);
//! `NETDEV_CMD_QUEUE_GET` reports each running device's RX and TX queues
//! with their NAPI ([`netif_queue_set_napi`]) and a bound AF_XDP zero-copy
//! socket; `NETDEV_CMD_QSTATS_GET` and the page-pool commands answer for
//! NARF's drivers, which have no `netdev_stat_ops` and no page pools; the
//! devmem / queue-lease commands (`BIND_RX`, `BIND_TX`, `QUEUE_CREATE`) check
//! their attributes and device, then refuse (`-EOPNOTSUPP`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_lib::tcb_map::TcbChunks;

use crate::iface::walk::by_ifindex_from;
use crate::netlink_generic::{
    register_dump, DumpSkb, GenlFamily, GenlMulticastGroup, GenlOperation, GenlReply,
    NetlinkCallback, RequestContext,
};

/// The family id NARF assigns `netdev` (Linux allocates one dynamically;
/// userspace resolves it by name through `CTRL_CMD_GETFAMILY`).
pub const GENL_ID_NETDEV: u16 = 0x1A;
/// `NETDEV_FAMILY_NAME`.
pub const NETDEV_FAMILY_NAME: &str = "netdev";
/// `NETDEV_FAMILY_VERSION`.
pub const NETDEV_FAMILY_VERSION: u8 = 1;

/// `enum netdev_cmd` (`include/uapi/linux/netdev.h`).
pub const NETDEV_CMD_DEV_GET: u8 = 1;
pub const NETDEV_CMD_DEV_ADD_NTF: u8 = 2;
pub const NETDEV_CMD_DEV_DEL_NTF: u8 = 3;
pub const NETDEV_CMD_DEV_CHANGE_NTF: u8 = 4;
pub const NETDEV_CMD_PAGE_POOL_GET: u8 = 5;
pub const NETDEV_CMD_PAGE_POOL_ADD_NTF: u8 = 6;
pub const NETDEV_CMD_PAGE_POOL_DEL_NTF: u8 = 7;
pub const NETDEV_CMD_PAGE_POOL_CHANGE_NTF: u8 = 8;
pub const NETDEV_CMD_PAGE_POOL_STATS_GET: u8 = 9;
pub const NETDEV_CMD_QUEUE_GET: u8 = 10;
pub const NETDEV_CMD_NAPI_GET: u8 = 11;
pub const NETDEV_CMD_QSTATS_GET: u8 = 12;
pub const NETDEV_CMD_BIND_RX: u8 = 13;
pub const NETDEV_CMD_NAPI_SET: u8 = 14;
pub const NETDEV_CMD_BIND_TX: u8 = 15;
pub const NETDEV_CMD_QUEUE_CREATE: u8 = 16;

/// `enum netdev_a_page_pool` / `_page_pool_stats`.
pub const NETDEV_A_PAGE_POOL_ID: u16 = 1;
pub const NETDEV_A_PAGE_POOL_STATS_INFO: u16 = 1;

/// `enum netdev_a_napi`.
pub const NETDEV_A_NAPI_IFINDEX: u16 = 1;
pub const NETDEV_A_NAPI_ID: u16 = 2;
pub const NETDEV_A_NAPI_IRQ: u16 = 3;
pub const NETDEV_A_NAPI_PID: u16 = 4;
pub const NETDEV_A_NAPI_DEFER_HARD_IRQS: u16 = 5;
pub const NETDEV_A_NAPI_GRO_FLUSH_TIMEOUT: u16 = 6;
pub const NETDEV_A_NAPI_IRQ_SUSPEND_TIMEOUT: u16 = 7;
pub const NETDEV_A_NAPI_THREADED: u16 = 8;

/// `enum netdev_a_queue`.
pub const NETDEV_A_QUEUE_ID: u16 = 1;
pub const NETDEV_A_QUEUE_IFINDEX: u16 = 2;
pub const NETDEV_A_QUEUE_TYPE: u16 = 3;
pub const NETDEV_A_QUEUE_NAPI_ID: u16 = 4;
pub const NETDEV_A_QUEUE_DMABUF: u16 = 5;
pub const NETDEV_A_QUEUE_IO_URING: u16 = 6;
pub const NETDEV_A_QUEUE_XSK: u16 = 7;
pub const NETDEV_A_QUEUE_LEASE: u16 = 8;

/// `enum netdev_queue_type`.
pub const NETDEV_QUEUE_TYPE_RX: u32 = 0;
pub const NETDEV_QUEUE_TYPE_TX: u32 = 1;

/// `enum netdev_a_qstats` (the keys) and `NETDEV_QSTATS_SCOPE_QUEUE`.
pub const NETDEV_A_QSTATS_IFINDEX: u16 = 1;
pub const NETDEV_A_QSTATS_SCOPE: u16 = 4;
pub const NETDEV_QSTATS_SCOPE_QUEUE: u64 = 1;

/// `enum netdev_a_dmabuf`.
pub const NETDEV_A_DMABUF_IFINDEX: u16 = 1;
pub const NETDEV_A_DMABUF_QUEUES: u16 = 2;
pub const NETDEV_A_DMABUF_FD: u16 = 3;
pub const NETDEV_A_DMABUF_ID: u16 = 4;
pub const NETDEV_A_DMABUF_RX_PAGE_SIZE: u16 = 5;

/// `NLA_F_NESTED`.
const NLA_F_NESTED: u16 = 1 << 15;

/// `enum netdev_a_dev`.
pub const NETDEV_A_DEV_IFINDEX: u16 = 1;
pub const NETDEV_A_DEV_PAD: u16 = 2;
pub const NETDEV_A_DEV_XDP_FEATURES: u16 = 3;
pub const NETDEV_A_DEV_XDP_ZC_MAX_SEGS: u16 = 4;
pub const NETDEV_A_DEV_XDP_RX_METADATA_FEATURES: u16 = 5;
pub const NETDEV_A_DEV_XSK_FEATURES: u16 = 6;

/// `NETDEV_MCGRP_MGMT` / `NETDEV_MCGRP_PAGE_POOL` group ids (NARF's
/// numbering; Linux allocates them per family).
pub const NETDEV_NLGRP_MGMT: u32 = 40;
pub const NETDEV_NLGRP_PAGE_POOL: u32 = 41;

const GENL_CMD_CAP_DO: u32 = 1 << 1;
const GENL_CMD_CAP_DUMP: u32 = 1 << 2;

const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;

const ADMIN: u32 = crate::netlink_generic::GENL_ADMIN_PERM;

/// `netdev_nl_ops` (`netdev-genl-gen.c`): the do and dump split ops, as
/// `CTRL_CMD_GETFAMILY` reports them; `BIND_RX`, `NAPI_SET`, `BIND_TX` and
/// `QUEUE_CREATE` need `CAP_NET_ADMIN`.
static NETDEV_OPS: &[GenlOperation] = &[
    GenlOperation {
        command: NETDEV_CMD_DEV_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_PAGE_POOL_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_PAGE_POOL_STATS_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_QUEUE_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_NAPI_GET,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_QSTATS_GET,
        flags: GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: NETDEV_CMD_BIND_RX,
        flags: GENL_CMD_CAP_DO | ADMIN,
    },
    GenlOperation {
        command: NETDEV_CMD_NAPI_SET,
        flags: GENL_CMD_CAP_DO | ADMIN,
    },
    GenlOperation {
        command: NETDEV_CMD_BIND_TX,
        flags: GENL_CMD_CAP_DO,
    },
    GenlOperation {
        command: NETDEV_CMD_QUEUE_CREATE,
        flags: GENL_CMD_CAP_DO | ADMIN,
    },
];

/// `netdev_nl_mcgrps`.
static NETDEV_GROUPS: &[GenlMulticastGroup] = &[
    GenlMulticastGroup {
        name: "mgmt",
        id: NETDEV_NLGRP_MGMT,
    },
    GenlMulticastGroup {
        name: "page-pool",
        id: NETDEV_NLGRP_PAGE_POOL,
    },
];

fn unsupported(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
    Err(EOPNOTSUPP)
}

/// Register the family (idempotent).
pub fn ensure_registered() {
    if crate::netlink_generic::register_family(GenlFamily {
        id: GENL_ID_NETDEV,
        name: NETDEV_FAMILY_NAME,
        version: NETDEV_FAMILY_VERSION,
        max_attr: 0,
        operations: NETDEV_OPS,
        groups: NETDEV_GROUPS,
        handler: unsupported,
    }) {
        let _ = crate::netlink_generic::register_context_handler(GENL_ID_NETDEV, handle);
        register_dumps();
        // netdev_genl_init: register_netdevice_notifier(&netdev_genl_nb).
        let _ = crate::netdev_notifier::register_netdevice_notifier(&NETDEV_GENL_NB);
    }
}

fn push_nla(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize((body.len() + 3) & !3, 0);
}

/// One device's `xdp_features` and friends.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NetdevDevInfo {
    pub ifindex: u32,
    pub xdp_features: u64,
    pub xdp_rx_metadata_features: u64,
    pub xsk_features: u64,
    pub xdp_zc_max_segs: u32,
}

/// What `netdev_nl_dev_fill` reads off the device named `name`.
pub fn dev_info(name: &str, ifindex: u32) -> NetdevDevInfo {
    NetdevDevInfo {
        ifindex,
        xdp_features: crate::bypass::classifier::xdp_features(name),
        // dev->xdp_metadata_ops (`xmo_rx_*`).
        xdp_rx_metadata_features: crate::bypass::classifier::xdp_rx_metadata_features(name),
        // No NARF driver has xsk_tx_metadata_ops.
        xsk_features: 0,
        // dev->xdp_zc_max_segs (1 unless the driver set it, alloc_netdev_mqs).
        xdp_zc_max_segs: crate::bypass::classifier::xdp_zc_max_segs(name),
    }
}

/// `netdev_nl_dev_fill`: ifindex, `xdp_features`,
/// `xdp_rx_metadata_features` and `xsk_features` (u64, no pad attribute on
/// a 64-bit arch with efficient unaligned access), then `xdp_zc_max_segs`
/// only with `NETDEV_XDP_ACT_XSK_ZEROCOPY`.
pub fn dev_fill(info: &NetdevDevInfo) -> Vec<u8> {
    let mut a = Vec::new();
    push_nla(&mut a, NETDEV_A_DEV_IFINDEX, &info.ifindex.to_ne_bytes());
    push_nla(
        &mut a,
        NETDEV_A_DEV_XDP_FEATURES,
        &info.xdp_features.to_ne_bytes(),
    );
    push_nla(
        &mut a,
        NETDEV_A_DEV_XDP_RX_METADATA_FEATURES,
        &info.xdp_rx_metadata_features.to_ne_bytes(),
    );
    push_nla(
        &mut a,
        NETDEV_A_DEV_XSK_FEATURES,
        &info.xsk_features.to_ne_bytes(),
    );
    if info.xdp_features & crate::bypass::classifier::NETDEV_XDP_ACT_XSK_ZEROCOPY != 0 {
        push_nla(
            &mut a,
            NETDEV_A_DEV_XDP_ZC_MAX_SEGS,
            &info.xdp_zc_max_segs.to_ne_bytes(),
        );
    }
    a
}

/// The loopback of a namespace: ifindex 1, no XDP features.
fn loopback() -> NetdevDevInfo {
    NetdevDevInfo {
        ifindex: 1,
        xdp_zc_max_segs: 1,
        ..NetdevDevInfo::default()
    }
}

fn find_attr(attrs: &[u8], kind: u16) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let t = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3FFF;
        if len < 4 || off + len > attrs.len() {
            return None;
        }
        if t == kind {
            return Some(&attrs[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    None
}

/// The family's ops ([`NETDEV_OPS`]); a command without one is
/// `-EOPNOTSUPP`.
pub(crate) fn handle(
    command: u8,
    attrs: &[u8],
    _dump: bool,
    ctx: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    match command {
        NETDEV_CMD_DEV_GET => dev_get(attrs, ctx.net_ns_id),
        NETDEV_CMD_PAGE_POOL_GET | NETDEV_CMD_PAGE_POOL_STATS_GET => page_pool_get(command, attrs),
        NETDEV_CMD_QUEUE_GET => queue_get(attrs, ctx.net_ns_id),
        NETDEV_CMD_NAPI_GET => napi_get(attrs, ctx.net_ns_id),
        NETDEV_CMD_NAPI_SET => napi_set(attrs, ctx.net_ns_id),
        NETDEV_CMD_BIND_RX | NETDEV_CMD_BIND_TX | NETDEV_CMD_QUEUE_CREATE => {
            devmem(command, attrs, ctx.net_ns_id)
        }
        _ => Err(EOPNOTSUPP),
    }
}

// ── dumps ───────────────────────────────────────────────────────────

/// The dumps of [`NETDEV_OPS`]. What is wrong with the attributes of a request is
/// found before the first pass (`genl_start`).
fn register_dumps() {
    let _ = register_dump(GENL_ID_NETDEV, NETDEV_CMD_DEV_GET, None, dev_get_dumpit);
    for command in [NETDEV_CMD_PAGE_POOL_GET, NETDEV_CMD_PAGE_POOL_STATS_GET] {
        // There are no page pools.
        let _ = register_dump(GENL_ID_NETDEV, command, None, |_, _, _, _, _| Ok(()));
    }
    let _ = register_dump(
        GENL_ID_NETDEV,
        NETDEV_CMD_QUEUE_GET,
        Some(|_, attrs, _, _| attr_u32(attrs, NETDEV_A_QUEUE_IFINDEX).map(|_| ())),
        queue_get_dumpit,
    );
    let _ = register_dump(
        GENL_ID_NETDEV,
        NETDEV_CMD_NAPI_GET,
        Some(|_, attrs, _, _| attr_u32(attrs, NETDEV_A_NAPI_IFINDEX).map(|_| ())),
        napi_get_dumpit,
    );
    let _ = register_dump(
        GENL_ID_NETDEV,
        NETDEV_CMD_QSTATS_GET,
        Some(qstats_get_start),
        qstats_get_dumpit,
    );
}

/// `struct netdev_nl_dump_ctx` in `cb->args`: the number of the device that is
/// listed, and how far its queues or NAPI instances are.
const ARG_IFINDEX: usize = 0;
const ARG_WITHIN: usize = 1;

/// `for_each_netdev_lock_scoped`: `list` for each device of the namespace in the
/// order of their numbers, or for the one with number `only` (`-ENODEV` for none),
/// from the one that `cb` holds on. `list` is told how far the device is, moves
/// that, and says whether all of the device was listed.
fn each_device(
    cb: &mut NetlinkCallback,
    net_ns_id: u64,
    only: Option<u32>,
    mut list: impl FnMut(&crate::iface::NetIfaceSnapshot, &mut u64) -> bool,
) -> Result<(), i32> {
    let mut one = |cb: &mut NetlinkCallback, dev: &crate::iface::NetIfaceSnapshot| {
        let mut within = 0;
        if cb.args[ARG_IFINDEX] == u64::from(dev.ifindex) {
            within = cb.args[ARG_WITHIN];
        }
        let whole = list(dev, &mut within);
        cb.args[ARG_IFINDEX] = u64::from(dev.ifindex) + u64::from(whole);
        cb.args[ARG_WITHIN] = if whole { 0 } else { within };
        whole
    };
    if let Some(ifindex) = only {
        let dev = device(net_ns_id, ifindex).ok_or(ENODEV)?;
        if cb.args[ARG_IFINDEX] <= u64::from(ifindex) {
            one(cb, &dev);
        }
        return Ok(());
    }
    while let Ok(from) = u32::try_from(cb.args[ARG_IFINDEX]) {
        let devices = by_ifindex_from(net_ns_id, from);
        if devices.is_empty() {
            break;
        }
        for dev in &devices {
            if !one(cb, dev) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// `netdev_nl_dev_get_dumpit`: every device in the order of their numbers.
fn dev_get_dumpit(
    _: u8,
    _: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    ctx: RequestContext<'_>,
) -> Result<(), i32> {
    let none = NetlinkCallback::default();
    let mut put =
        |info: &NetdevDevInfo| skb.put(&none, &reply(NETDEV_CMD_DEV_GET, dev_fill(info)), false);
    if cb.args[ARG_IFINDEX] == 0 {
        if !put(&loopback()) {
            return Ok(());
        }
        cb.args[ARG_IFINDEX] = 2;
    }
    each_device(cb, ctx.net_ns_id, None, |dev, _| {
        put(&dev_info(&dev.name, dev.ifindex))
    })
}

/// `netdev_nl_queue_get_dumpit`: the RX and then the TX queues of each running
/// device, or of the one `NETDEV_A_QUEUE_IFINDEX` names.
fn queue_get_dumpit(
    _: u8,
    attrs: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    ctx: RequestContext<'_>,
) -> Result<(), i32> {
    let none = NetlinkCallback::default();
    let only = attr_u32(attrs, NETDEV_A_QUEUE_IFINDEX)?;
    each_device(cb, ctx.net_ns_id, only, |dev, within| {
        if !dev.link_up {
            return true;
        }
        let (rx, tx) = queue_counts(dev);
        // The type above, and the number of the queue below.
        for (qtype, count) in [(NETDEV_QUEUE_TYPE_RX, rx), (NETDEV_QUEUE_TYPE_TX, tx)] {
            let first = u64::from(qtype) << 32;
            for queue in 0..count {
                let at = first | u64::from(queue);
                if at < *within {
                    continue;
                }
                let filled = queue_fill(dev, queue, qtype);
                if !skb.put(&none, &reply(NETDEV_CMD_QUEUE_GET, filled), false) {
                    return false;
                }
                *within = at + 1;
            }
        }
        true
    })
}

/// `netdev_nl_napi_get_dumpit`: the instances of each device, or of the one
/// `NETDEV_A_NAPI_IFINDEX` names, newest first.
fn napi_get_dumpit(
    _: u8,
    attrs: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    ctx: RequestContext<'_>,
) -> Result<(), i32> {
    let none = NetlinkCallback::default();
    let only = attr_u32(attrs, NETDEV_A_NAPI_IFINDEX)?;
    each_device(cb, ctx.net_ns_id, only, |dev, within| loop {
        // The next one has a lower id.
        let next = NAPIS
            .lock()
            .iter()
            .find(|n| n.ifname == dev.name && (*within == 0 || u64::from(n.napi_id) < *within))
            .cloned();
        let Some(napi) = next else {
            return true;
        };
        if let Some(filled) = napi_fill(&napi) {
            if !skb.put(&none, &reply(NETDEV_CMD_NAPI_GET, filled), false) {
                return false;
            }
        }
        *within = u64::from(napi.napi_id);
    })
}

/// The policy of `NETDEV_CMD_QSTATS_GET`: `NETDEV_A_QSTATS_SCOPE` past
/// `NETDEV_QSTATS_SCOPE_QUEUE` is `-EINVAL` (`NLA_POLICY_MASK`).
fn qstats_get_start(
    _: u8,
    attrs: &[u8],
    _: &mut NetlinkCallback,
    _: RequestContext<'_>,
) -> Result<(), i32> {
    let scope = attr_uint(attrs, NETDEV_A_QSTATS_SCOPE)?;
    if scope.is_some_and(|scope| scope & !NETDEV_QSTATS_SCOPE_QUEUE != 0) {
        return Err(EINVAL);
    }
    attr_u32(attrs, NETDEV_A_QSTATS_IFINDEX).map(|_| ())
}

/// `netdev_nl_qstats_get_dumpit`: `-ENODEV` for an unknown
/// `NETDEV_A_QSTATS_IFINDEX`; a device without `netdev_stat_ops` contributes
/// nothing, and no NARF driver has them.
fn qstats_get_dumpit(
    _: u8,
    attrs: &[u8],
    _: &mut DumpSkb<'_>,
    _: &mut NetlinkCallback,
    ctx: RequestContext<'_>,
) -> Result<(), i32> {
    if let Some(ifindex) = attr_u32(attrs, NETDEV_A_QSTATS_IFINDEX)? {
        device(ctx.net_ns_id, ifindex).ok_or(ENODEV)?;
    }
    Ok(())
}

/// `netdev_nl_dev_get_doit`: it needs
/// `NETDEV_A_DEV_IFINDEX` (`GENL_REQ_ATTR_CHECK`: `-EINVAL`), a u32
/// (`-EINVAL` for another length under strict validation) of at least 1
/// (`NLA_POLICY_MIN`: `-ERANGE`), naming a device (`-ENODEV`).
fn dev_get(attrs: &[u8], net_ns_id: u64) -> Result<Vec<GenlReply>, i32> {
    let raw = find_attr(attrs, NETDEV_A_DEV_IFINDEX).ok_or(EINVAL)?;
    let info = match u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?) {
        0 => return Err(ERANGE),
        1 => loopback(),
        ifindex => {
            let dev = device(net_ns_id, ifindex).ok_or(ENODEV)?;
            dev_info(&dev.name, ifindex)
        }
    };
    Ok(alloc::vec![reply(NETDEV_CMD_DEV_GET, dev_fill(&info))])
}

/// `netdev_genl_dev_notify(netdev, NETDEV_CMD_DEV_CHANGE_NTF)` for a device
/// whose `xdp_features` changed (`xdp_set_features_flag` →
/// `NETDEV_XDP_FEAT_CHANGE`), to the `mgmt` group.
pub fn notify_xdp_feat_change(name: &str) {
    ensure_registered();
    let Some(nic) = crate::iface::lookup(name) else {
        return;
    };
    let info = dev_info(name, nic.ifindex);
    crate::netlink_generic::publish_event(
        GENL_ID_NETDEV,
        NETDEV_NLGRP_MGMT,
        nic.net_ns_id,
        GenlReply {
            command: NETDEV_CMD_DEV_CHANGE_NTF,
            attrs: dev_fill(&info),
        },
    );
}

// ── NAPI instances (`netif_napi_add`, `napi_hash_add`) ──────────────

/// `MIN_NAPI_ID`: ids below are sender-CPU hints (`NR_CPUS + 1`).
pub const MIN_NAPI_ID: u32 = narf_lib::percpu::MAX_CPUS as u32 + 1;

/// One NAPI instance as `netdev_nl_napi_fill_one` reports it, with its
/// `napi_config` (`NETDEV_CMD_NAPI_SET`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NapiInfo {
    pub napi_id: u32,
    pub ifname: String,
    /// `napi->irq` (`netif_napi_set_irq`); `None` is `-1`.
    pub irq: Option<u32>,
    /// `napi_get_threaded`.
    pub threaded: u8,
    pub defer_hard_irqs: u32,
    pub gro_flush_timeout: u64,
    pub irq_suspend_timeout: u64,
}

static NAPIS: IrqSafeSpinLock<TcbVec<NapiInfo>> = IrqSafeSpinLock::new(TcbVec::new());
/// Whether an instance has a setting that `napi_complete_done` goes by. Without one a
/// completion takes no lock.
static DEFERRING: AtomicBool = AtomicBool::new(false);
static NEXT_NAPI_ID: AtomicU32 = AtomicU32::new(MIN_NAPI_ID);

/// `netif_napi_add` + `napi_hash_add` for a NAPI instance of `ifname`: its
/// `napi_id` (from `MIN_NAPI_ID`, never reused while the counter lasts).
/// Instances list newest first, as `netdev->napi_list` without an index.
/// It has what `/sys/class/net/<dev>/` says of all instances of the device.
pub fn napi_add(ifname: &str) -> u32 {
    let (threaded, defer_hard_irqs, gro_flush_timeout) =
        crate::iface::with_features(ifname, |dev| {
            (
                u8::from(dev.threaded),
                dev.napi_defer_hard_irqs,
                dev.gro_flush_timeout_ns,
            )
        })
        .unwrap_or_default();
    let mut napis = lock_with_spare(|| NAPIS.lock(), 1);
    // With the lock held: the ids go down in the list.
    let id = NEXT_NAPI_ID.fetch_add(1, Ordering::Relaxed);
    napis.insert(
        0,
        NapiInfo {
            napi_id: id,
            ifname: String::from(ifname),
            irq: None,
            threaded,
            defer_hard_irqs,
            gro_flush_timeout,
            irq_suspend_timeout: 0,
        },
    );
    note_deferring(&napis);
    id
}

/// Call with the lock held after a change of [`NAPIS`].
fn note_deferring(napis: &TcbVec<NapiInfo>) {
    let any = napis
        .iter()
        .any(|napi| napi.defer_hard_irqs != 0 || napi.gro_flush_timeout != 0);
    DEFERRING.store(any, Ordering::Release);
}

/// `napi_get_defer_hard_irqs` and `napi_get_gro_flush_timeout` of an instance.
pub(crate) fn napi_deferral(napi_id: u32) -> (u32, u64) {
    if !DEFERRING.load(Ordering::Acquire) {
        return (0, 0);
    }
    let napis = NAPIS.lock();
    let napi = napis.iter().find(|napi| napi.napi_id == napi_id);
    napi.map_or((0, 0), |napi| {
        (napi.defer_hard_irqs, napi.gro_flush_timeout)
    })
}

/// Set what `/sys/class/net/<dev>/` has for all instances of the device `ifname`
/// (`netdev_set_gro_flush_timeout` and its like). `false` if there is none.
pub(crate) fn set_napis_of(ifname: &str, set: impl Fn(&mut NapiInfo)) -> bool {
    let mut napis = NAPIS.lock();
    let mut any = false;
    for napi in napis.iter_mut().filter(|napi| napi.ifname == ifname) {
        set(napi);
        any = true;
    }
    note_deferring(&napis);
    any
}

/// `napi_hash_del` / `__netif_napi_del`.
pub fn napi_del(napi_id: u32) {
    NAPIS.lock().retain(|n| n.napi_id != napi_id);
    QUEUE_NAPI.lock().retain(|q| q.3 != napi_id);
}

/// `netif_napi_set_irq`.
pub fn netif_napi_set_irq(napi_id: u32, irq: Option<u32>) {
    if let Some(n) = NAPIS.lock().iter_mut().find(|n| n.napi_id == napi_id) {
        n.irq = irq;
    }
}

/// A NAPI instance by id (`netdev_napi_by_id`).
pub fn napi_by_id(napi_id: u32) -> Option<NapiInfo> {
    NAPIS.lock().iter().find(|n| n.napi_id == napi_id).cloned()
}

/// `(ifname, queue type, queue index, napi id)` set by
/// `netif_queue_set_napi`.
static QUEUE_NAPI: IrqSafeSpinLock<TcbVec<(String, u32, u32, u32)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// `netif_queue_set_napi(dev, queue_index, type, napi)`; `None` clears it.
pub fn netif_queue_set_napi(ifname: &str, queue: u32, qtype: u32, napi_id: Option<u32>) {
    let mut g = lock_with_spare(|| QUEUE_NAPI.lock(), 1);
    g.retain(|q| !(q.0 == ifname && q.1 == qtype && q.2 == queue));
    if let Some(id) = napi_id {
        g.push((String::from(ifname), qtype, queue, id));
    }
}

fn queue_napi(ifname: &str, qtype: u32, queue: u32) -> Option<u32> {
    QUEUE_NAPI
        .lock()
        .iter()
        .find(|q| q.0 == ifname && q.1 == qtype && q.2 == queue)
        .map(|q| q.3)
}

// ── attributes ──────────────────────────────────────────────────────

fn put_u32(a: &mut Vec<u8>, t: u16, v: u32) {
    push_nla(a, t, &v.to_ne_bytes());
}

/// `nla_put_uint`: a u32 when the value fits, else a u64.
fn put_uint(a: &mut Vec<u8>, t: u16, v: u64) {
    match u32::try_from(v) {
        Ok(v) => push_nla(a, t, &v.to_ne_bytes()),
        Err(_) => push_nla(a, t, &v.to_ne_bytes()),
    }
}

/// An `NLA_U32` attribute: `-EINVAL` for another length.
fn attr_u32(attrs: &[u8], t: u16) -> Result<Option<u32>, i32> {
    match find_attr(attrs, t) {
        None => Ok(None),
        Some(raw) => Ok(Some(u32::from_ne_bytes(
            raw.try_into().map_err(|_| EINVAL)?,
        ))),
    }
}

/// An `NLA_UINT` attribute (4 or 8 bytes).
fn attr_uint(attrs: &[u8], t: u16) -> Result<Option<u64>, i32> {
    match find_attr(attrs, t) {
        None => Ok(None),
        Some(raw) => match raw.len() {
            4 => Ok(Some(u64::from(u32::from_ne_bytes(
                raw.try_into().unwrap_or([0; 4]),
            )))),
            8 => Ok(Some(u64::from_ne_bytes(raw.try_into().unwrap_or([0; 8])))),
            _ => Err(EINVAL),
        },
    }
}

fn reply(command: u8, attrs: Vec<u8>) -> GenlReply {
    GenlReply { command, attrs }
}

/// The device `ifindex` names in `net_ns_id` (`netdev_get_by_index`).
fn device(net_ns_id: u64, ifindex: u32) -> Option<crate::iface::NetIfaceSnapshot> {
    crate::iface::by_index_in(net_ns_id, ifindex)
}

// ── NETDEV_CMD_NAPI_GET / NAPI_SET ──────────────────────────────────

/// `netdev_nl_napi_fill_one`: nothing for a device that is not up
/// (`napi->dev->up`); else id, ifindex, the IRQ when set, threaded, the PID
/// of a threaded instance (none: NARF's NAPI threads are not tasks a PID
/// names), defer-hard-irqs, irq-suspend-timeout, gro-flush-timeout.
fn napi_fill(n: &NapiInfo) -> Option<Vec<u8>> {
    let dev = crate::iface::lookup(&n.ifname)?;
    if !dev.link_up {
        return None;
    }
    let mut a = Vec::new();
    put_u32(&mut a, NETDEV_A_NAPI_ID, n.napi_id);
    put_u32(&mut a, NETDEV_A_NAPI_IFINDEX, dev.ifindex);
    if let Some(irq) = n.irq {
        put_u32(&mut a, NETDEV_A_NAPI_IRQ, irq);
    }
    put_uint(&mut a, NETDEV_A_NAPI_THREADED, u64::from(n.threaded));
    push_nla(
        &mut a,
        NETDEV_A_NAPI_DEFER_HARD_IRQS,
        &(n.defer_hard_irqs as i32).to_ne_bytes(),
    );
    put_uint(
        &mut a,
        NETDEV_A_NAPI_IRQ_SUSPEND_TIMEOUT,
        n.irq_suspend_timeout,
    );
    put_uint(&mut a, NETDEV_A_NAPI_GRO_FLUSH_TIMEOUT, n.gro_flush_timeout);
    Some(a)
}

/// `netdev_nl_napi_get_doit`: it needs `NETDEV_A_NAPI_ID` (`-EINVAL`) naming an
/// instance in the namespace (`-ENOENT`).
fn napi_get(attrs: &[u8], net_ns_id: u64) -> Result<Vec<GenlReply>, i32> {
    let id = attr_u32(attrs, NETDEV_A_NAPI_ID)?.ok_or(EINVAL)?;
    let napi = napi_by_id(id).ok_or(ENOENT)?;
    if crate::iface::lookup(&napi.ifname).is_none_or(|dev| dev.net_ns_id != net_ns_id) {
        return Err(ENOENT);
    }
    // A NAPI of a device that is down fills nothing.
    Ok(napi_fill(&napi)
        .map(|filled| alloc::vec![reply(NETDEV_CMD_NAPI_GET, filled)])
        .unwrap_or_default())
}

/// `netdev_nl_napi_set_doit` → `netdev_nl_napi_set_config`: `-EINVAL`
/// without `NETDEV_A_NAPI_ID`, `-ENOENT` for no such instance; threaded
/// (`NLA_POLICY_MAX(NLA_UINT, 2)`), defer-hard-irqs (`0..=S32_MAX`),
/// irq-suspend-timeout and gro-flush-timeout are stored in the instance's
/// config.
fn napi_set(attrs: &[u8], net_ns_id: u64) -> Result<Vec<GenlReply>, i32> {
    let id = attr_u32(attrs, NETDEV_A_NAPI_ID)?.ok_or(EINVAL)?;
    let threaded = attr_uint(attrs, NETDEV_A_NAPI_THREADED)?;
    if threaded.is_some_and(|t| t > 2) {
        return Err(EINVAL);
    }
    let defer = attr_u32(attrs, NETDEV_A_NAPI_DEFER_HARD_IRQS)?;
    if defer.is_some_and(|d| d > i32::MAX as u32) {
        return Err(ERANGE);
    }
    let suspend = attr_uint(attrs, NETDEV_A_NAPI_IRQ_SUSPEND_TIMEOUT)?;
    let gro = attr_uint(attrs, NETDEV_A_NAPI_GRO_FLUSH_TIMEOUT)?;
    let mut g = NAPIS.lock();
    let n = g
        .iter_mut()
        .find(|n| {
            n.napi_id == id
                && crate::iface::lookup(&n.ifname).is_some_and(|d| d.net_ns_id == net_ns_id)
        })
        .ok_or(ENOENT)?;
    if let Some(t) = threaded {
        n.threaded = t as u8;
    }
    if let Some(d) = defer {
        n.defer_hard_irqs = d;
    }
    if let Some(s) = suspend {
        n.irq_suspend_timeout = s;
    }
    if let Some(t) = gro {
        n.gro_flush_timeout = t;
    }
    note_deferring(&g);
    Ok(Vec::new())
}

// ── NETDEV_CMD_QUEUE_GET ────────────────────────────────────────────

/// `netdev_nl_queue_fill_one`: id, type, ifindex, the queue's NAPI id
/// (`netif_queue_set_napi`), and an empty `NETDEV_A_QUEUE_XSK` nest for a
/// queue an AF_XDP zero-copy socket is bound to (`rxq->pool` / `txq->pool`).
fn queue_fill(d: &crate::iface::NetIfaceSnapshot, q: u32, qtype: u32) -> Vec<u8> {
    let mut a = Vec::new();
    put_u32(&mut a, NETDEV_A_QUEUE_ID, q);
    put_u32(&mut a, NETDEV_A_QUEUE_TYPE, qtype);
    put_u32(&mut a, NETDEV_A_QUEUE_IFINDEX, d.ifindex);
    if let Some(id) = queue_napi(&d.name, qtype, q) {
        put_u32(&mut a, NETDEV_A_QUEUE_NAPI_ID, id);
    }
    if crate::bypass::classifier::native_queue_bound(&d.name, q) {
        // nla_put_empty_nest.
        push_nla(&mut a, NETDEV_A_QUEUE_XSK | NLA_F_NESTED, &[]);
    }
    a
}

/// The device's queue counts (`real_num_rx_queues`, `real_num_tx_queues`:
/// NARF's NICs have combined channels).
fn queue_counts(d: &crate::iface::NetIfaceSnapshot) -> (u32, u32) {
    let n = u32::from(crate::rps::real_num_rx_queues(&d.name));
    (n, n)
}

/// `netdev_nl_queue_get_doit`: it needs the queue id, type
/// and ifindex (`-EINVAL`), a device (`-ENODEV`) that is running and a
/// queue below its real count (`netdev_nl_queue_validate`: `-EINVAL`).
fn queue_get(attrs: &[u8], net_ns_id: u64) -> Result<Vec<GenlReply>, i32> {
    let q = attr_u32(attrs, NETDEV_A_QUEUE_ID)?.ok_or(EINVAL)?;
    let qtype = attr_u32(attrs, NETDEV_A_QUEUE_TYPE)?.ok_or(EINVAL)?;
    let ifindex = attr_u32(attrs, NETDEV_A_QUEUE_IFINDEX)?.ok_or(EINVAL)?;
    if qtype > NETDEV_QUEUE_TYPE_TX {
        return Err(EINVAL);
    }
    let d = device(net_ns_id, ifindex).ok_or(ENODEV)?;
    if !d.link_up {
        return Err(ENOENT);
    }
    let (rx, tx) = queue_counts(&d);
    let max = if qtype == NETDEV_QUEUE_TYPE_RX {
        rx
    } else {
        tx
    };
    if q >= max {
        return Err(EINVAL);
    }
    Ok(alloc::vec![reply(
        NETDEV_CMD_QUEUE_GET,
        queue_fill(&d, q, qtype)
    )])
}

// ── page pools, devmem ──────────────────────────────────────────────

/// `netdev_nl_page_pool_get_doit` and the stats one: NARF's drivers keep no
/// page pools (`page_pool_create`), so one with an id is `-ENOENT` (`-EINVAL`
/// without one).
fn page_pool_get(command: u8, attrs: &[u8]) -> Result<Vec<GenlReply>, i32> {
    let key = if command == NETDEV_CMD_PAGE_POOL_GET {
        NETDEV_A_PAGE_POOL_ID
    } else {
        NETDEV_A_PAGE_POOL_STATS_INFO
    };
    find_attr(attrs, key).ok_or(EINVAL)?;
    Err(ENOENT)
}

/// `netdev_nl_bind_rx_doit` / `_bind_tx_doit` / `_queue_create_doit`: the
/// required attributes (`-EINVAL`), the device (`-ENODEV`), then devmem /
/// queue leasing, which needs `queue_mgmt_ops` / `netmem_tx` no NARF driver
/// has (`-EOPNOTSUPP`).
fn devmem(command: u8, attrs: &[u8], net_ns_id: u64) -> Result<Vec<GenlReply>, i32> {
    let ifindex = match command {
        NETDEV_CMD_BIND_RX => {
            let i = attr_u32(attrs, NETDEV_A_DEV_IFINDEX)?.ok_or(EINVAL)?;
            find_attr(attrs, NETDEV_A_DMABUF_FD).ok_or(EINVAL)?;
            find_attr(attrs, NETDEV_A_DMABUF_QUEUES).ok_or(EINVAL)?;
            if let Some(sz) = attr_u32(attrs, NETDEV_A_DMABUF_RX_PAGE_SIZE)? {
                if !sz.is_power_of_two() {
                    return Err(EINVAL);
                }
            }
            i
        }
        NETDEV_CMD_BIND_TX => {
            let i = attr_u32(attrs, NETDEV_A_DEV_IFINDEX)?.ok_or(EINVAL)?;
            find_attr(attrs, NETDEV_A_DMABUF_FD).ok_or(EINVAL)?;
            i
        }
        _ => {
            let i = attr_u32(attrs, NETDEV_A_QUEUE_IFINDEX)?.ok_or(EINVAL)?;
            let qtype = attr_u32(attrs, NETDEV_A_QUEUE_TYPE)?.ok_or(EINVAL)?;
            find_attr(attrs, NETDEV_A_QUEUE_LEASE).ok_or(EINVAL)?;
            if qtype != NETDEV_QUEUE_TYPE_RX {
                return Err(EINVAL);
            }
            i
        }
    };
    device(net_ns_id, ifindex).ok_or(ENODEV)?;
    Err(EOPNOTSUPP)
}

// ── DEV_ADD_NTF / DEV_DEL_NTF (`netdev_genl_netdevice_event`) ───────

fn notify(dev: &crate::iface::NetIfaceSnapshot, command: u8) {
    let info = dev_info(&dev.name, dev.ifindex);
    crate::netlink_generic::publish_event(
        GENL_ID_NETDEV,
        NETDEV_NLGRP_MGMT,
        dev.net_ns_id,
        GenlReply {
            command,
            attrs: dev_fill(&info),
        },
    );
}

/// `netdev_genl_netdevice_event`: `NETDEV_REGISTER` is `DEV_ADD_NTF`,
/// `NETDEV_UNREGISTER` `DEV_DEL_NTF` (and the device's NAPI instances go),
/// `NETDEV_XDP_FEAT_CHANGE` `DEV_CHANGE_NTF`, to the `mgmt` group.
fn netdevice_event(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    use crate::netdev_notifier::{NETDEV_REGISTER, NETDEV_UNREGISTER, NETDEV_XDP_FEAT_CHANGE};
    match event {
        NETDEV_REGISTER => notify(info.dev, NETDEV_CMD_DEV_ADD_NTF),
        NETDEV_UNREGISTER => {
            notify(info.dev, NETDEV_CMD_DEV_DEL_NTF);
            let name = info.dev.name.clone();
            let gone: TcbChunks<u32> = NAPIS
                .lock()
                .iter()
                .filter(|n| n.ifname == name)
                .map(|n| n.napi_id)
                .collect();
            for id in gone {
                napi_del(id);
            }
        }
        NETDEV_XDP_FEAT_CHANGE => notify(info.dev, NETDEV_CMD_DEV_CHANGE_NTF),
        _ => {}
    }
    crate::netdev_notifier::NOTIFY_OK
}

static NETDEV_GENL_NB: crate::netdev_notifier::NotifierBlock =
    crate::netdev_notifier::NotifierBlock {
        notifier_call: netdevice_event,
        priority: 0,
    };

/// Test-only: forget the NAPI instances and queue mappings.
#[doc(hidden)]
pub fn __reset_for_test() {
    NAPIS.lock().clear();
    QUEUE_NAPI.lock().clear();
}
