//! The `netdev` generic-netlink family — Linux `net/core/netdev-genl.c`
//! (`Documentation/netlink/specs/netdev.yaml`).
//!
//! `NETDEV_CMD_DEV_GET` (do and dump) reports each device's ifindex and
//! `xdp_features` (`NETDEV_XDP_ACT_*`, what a native-XDP driver advertises
//! through [`crate::bypass::classifier::XdpDevice::xdp_features`]), its XDP
//! RX-metadata kfunc set and its XSK TX-metadata features (none in NARF:
//! no driver has `xdp_metadata_ops` / `xsk_tx_metadata_ops`), and
//! `xdp_zc_max_segs` for a device with `NETDEV_XDP_ACT_XSK_ZEROCOPY`
//! (`netdev_nl_dev_fill`). The family's other commands (page pools,
//! queues, NAPI instances, qstats, devmem bindings) are not registered, so
//! generic netlink answers them `-EOPNOTSUPP`.

use alloc::vec::Vec;

use crate::netlink_generic::{
    GenlFamily, GenlMulticastGroup, GenlOperation, GenlReply, RequestContext,
};

/// The family id NARF assigns `netdev` (Linux allocates one dynamically;
/// userspace resolves it by name through `CTRL_CMD_GETFAMILY`).
pub const GENL_ID_NETDEV: u16 = 0x1A;
/// `NETDEV_FAMILY_NAME`.
pub const NETDEV_FAMILY_NAME: &str = "netdev";
/// `NETDEV_FAMILY_VERSION`.
pub const NETDEV_FAMILY_VERSION: u8 = 1;

/// `NETDEV_CMD_DEV_GET` .. `NETDEV_CMD_DEV_CHANGE_NTF`.
pub const NETDEV_CMD_DEV_GET: u8 = 1;
pub const NETDEV_CMD_DEV_ADD_NTF: u8 = 2;
pub const NETDEV_CMD_DEV_DEL_NTF: u8 = 3;
pub const NETDEV_CMD_DEV_CHANGE_NTF: u8 = 4;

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

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const ERANGE: i32 = 34;
const EOPNOTSUPP: i32 = 95;

/// `netdev_nl_ops`: `NETDEV_CMD_DEV_GET` has a do and a dump split op, which
/// `CTRL_CMD_GETFAMILY` reports as one op with both capability bits.
static NETDEV_OPS: &[GenlOperation] = &[GenlOperation {
    command: NETDEV_CMD_DEV_GET,
    flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
}];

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

/// The devices of `net_ns_id` in ifindex order: the loopback (ifindex 1,
/// no XDP features) and every registered interface.
fn devices(net_ns_id: u64) -> Vec<NetdevDevInfo> {
    let mut v = Vec::new();
    v.push(NetdevDevInfo {
        ifindex: 1,
        xdp_zc_max_segs: 1,
        ..NetdevDevInfo::default()
    });
    for nic in crate::iface::snapshot_all_in(net_ns_id) {
        if nic.ifindex > 1 {
            v.push(dev_info(&nic.name, nic.ifindex));
        }
    }
    v.sort_by_key(|d| d.ifindex);
    v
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

/// `netdev_nl_dev_get_doit` / `netdev_nl_dev_get_dumpit`. The do needs
/// `NETDEV_A_DEV_IFINDEX` (`GENL_REQ_ATTR_CHECK`: `-EINVAL`), a u32
/// (`-EINVAL` for another length under strict validation) of at least 1
/// (`NLA_POLICY_MIN`: `-ERANGE`), naming a device (`-ENODEV`).
pub(crate) fn handle(
    command: u8,
    attrs: &[u8],
    dump: bool,
    ctx: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    if command != NETDEV_CMD_DEV_GET {
        return Err(EOPNOTSUPP);
    }
    let devs = devices(ctx.net_ns_id);
    if dump {
        return Ok(devs
            .iter()
            .map(|d| GenlReply {
                command: NETDEV_CMD_DEV_GET,
                attrs: dev_fill(d),
            })
            .collect());
    }
    let raw = find_attr(attrs, NETDEV_A_DEV_IFINDEX).ok_or(EINVAL)?;
    let ifindex = u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?);
    if ifindex < 1 {
        return Err(ERANGE);
    }
    let dev = devs.iter().find(|d| d.ifindex == ifindex).ok_or(ENODEV)?;
    Ok(alloc::vec![GenlReply {
        command: NETDEV_CMD_DEV_GET,
        attrs: dev_fill(dev),
    }])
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
