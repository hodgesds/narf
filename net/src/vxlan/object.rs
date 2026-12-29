// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`drivers/net/vxlan/vxlan_core.c`).

//! Addresses that are behind a group of next hop objects (NDA_NH_ID,
//! `bridge fdb add ... nhid`): each flow to one goes to the tunnel's other end that the
//! group has for it. The entry has the number of the group, and goes with it.

use alloc::vec::Vec;

use narf_lib::errno;
use narf_lib::tcb_arena::TcbArc;

use super::{fdb_of, Remote, VxlanFdb, DEVS, ENODEV, ENOSPC, EOPNOTSUPP};
use crate::netlink_route::{
    vxlan_fdb_notify, FdbChange, NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE,
};
use crate::nexthop::{self, Gateway, Shape};

const EINVAL: i32 = errno::EINVAL as i32;
const EEXIST: i32 = errno::EEXIST as i32;
const ENOENT: i32 = errno::ENOENT as i32;
const EAFNOSUPPORT: i32 = errno::EAFNOSUPPORT as i32;

const NUD_NOARP: u16 = 0x40;
const NUD_PERMANENT: u16 = 0x80;

/// The entry for frames to addresses that no other one has.
const OTHERS: [u8; 6] = [0; 6];

/// `vxlan_fdb_nh_update`: whether the object `id` can have the ends of a tunnel over
/// IPv6, or over IPv4.
fn check(net_ns_id: u64, id: u32, v6: bool) -> Result<(), (i32, &'static str)> {
    let shown = nexthop::find(net_ns_id, id);
    let shown = shown.ok_or((EINVAL, "Nexthop id does not exist"))?;
    let is_fdb = match &shown.shape {
        Shape::Single(info) => info.fdb,
        Shape::Group(group) => group.fdb,
    };
    if !is_fdb {
        return Err((EINVAL, "Nexthop is not a fdb nexthop"));
    }
    if matches!(shown.shape, Shape::Single(_)) {
        return Err((EINVAL, "Nexthop is not a multipath group"));
    }
    if shown.shape.has_v4() == v6 {
        return Err((EAFNOSUPPORT, "Nexthop group family not supported"));
    }
    Ok(())
}

/// `vxlan_fdb_update` of the entry of device `name` for `mac` that leads to the object
/// `id`, with the state and the flags of the request.
pub(crate) fn add(
    name: &str,
    mac: [u8; 6],
    id: u32,
    state: u16,
    nlflags: u16,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    // The object stays until the entry is in.
    let _rtnl = crate::rtnl::rtnl_lock();
    let dev = DEVS.lock().iter().find(|d| d.name == name).cloned();
    let dev = dev.ok_or(ENODEV)?;
    let mut refuse = |(errno, text): (i32, &'static str)| {
        *msg = Some(text);
        errno
    };
    // The device's own remote is the entry for all others.
    let is_own = mac == OTHERS && (dev.remote.is_some() || dev.remote6.is_some());
    let held = dev.fdb.lookup(&mac);
    let is_one_address = mac[0] & 1 == 0 && mac != OTHERS;
    let replaces = nlflags & NLM_F_REPLACE != 0;
    if held.is_some() || is_own {
        if nlflags & NLM_F_EXCL != 0 {
            return Err(EEXIST);
        }
        if !matches!(held, Some(Remote::Object { .. })) {
            let text = "Cannot replace an existing non nexthop fdb with a nexthop";
            return Err(refuse((EOPNOTSUPP, text)));
        }
        if nlflags & NLM_F_APPEND != 0 {
            return Err(refuse((EOPNOTSUPP, "Cannot append to a nexthop fdb")));
        }
        if replaces && !is_one_address {
            let text = "Cannot replace non-unicast fdb entries";
            return Err(refuse((EOPNOTSUPP, text)));
        }
    } else if nlflags & NLM_F_CREATE == 0 {
        return Err(ENOENT);
    } else if replaces && !is_one_address {
        return Err(EOPNOTSUPP);
    }
    // Without NLM_F_REPLACE an entry that is there takes the state alone.
    let id = match held {
        Some(Remote::Object { id: own, .. }) if !replaces => own,
        _ => {
            check(dev.net_ns_id, id, dev.is_v6()).map_err(refuse)?;
            id
        }
    };
    let new = Remote::Object { id, state };
    if held == Some(new) {
        return Ok(());
    }
    // `vxlan_cleanup`, `vxlan_stop`: one that is not to stay goes when its address was not
    // seen for the ageing time, or with the device set down.
    let is_static = state & (NUD_PERMANENT | NUD_NOARP) != 0;
    if !dev.fdb.set(mac, new, is_static, super::limits(&dev.params)) {
        return Err(ENOSPC);
    }
    vxlan_fdb_notify(name, mac, new.into(), FdbChange::Set { is_static });
    Ok(())
}

/// What a request for a plain remote does where `mac` leads to an object: nothing
/// (`vxlan_fdb_update_existing`). `None` where it does not.
pub(crate) fn instead_of(name: &str, mac: &[u8; 6], nlflags: u16) -> Option<Result<(), i32>> {
    let (fdb, _) = fdb_of(name)?;
    let Some(Remote::Object { .. }) = fdb.lookup(mac) else {
        return None;
    };
    Some(if nlflags & NLM_F_EXCL != 0 {
        Err(EEXIST)
    } else {
        Ok(())
    })
}

/// The entries of device `name` that lead to objects: the address, the number of the
/// object and the state.
pub(crate) fn entries(name: &str) -> Vec<([u8; 6], u32, u16)> {
    let Some((fdb, _)) = fdb_of(name) else {
        return Vec::new();
    };
    let held = fdb.dump().into_iter();
    held.filter_map(|(mac, entry)| match entry.dst {
        Remote::Object { id, state } => Some((mac, id, state)),
        Remote::Ip(_) => None,
    })
    .collect()
}

/// `vxlan_find_mac_tx`: where frames to `mac` go. An entry for all others leads to an
/// object here, or is the device's own remote (`None`).
pub(super) fn lookup(fdb: &VxlanFdb, mac: &[u8; 6]) -> Option<Remote> {
    fdb.lookup(mac).or_else(|| {
        let others = fdb.lookup(&OTHERS);
        others.filter(|remote| matches!(remote, Remote::Object { .. }))
    })
}

/// `vxlan_fdb_nh_path_select`: the other end for the flow of `frame`, and the port if
/// the object has one of its own.
pub(crate) fn select(net_ns_id: u64, id: u32, frame: &[u8]) -> Option<(Gateway, Option<u16>)> {
    let shown = nexthop::find(net_ns_id, id)?;
    let hash = || {
        let protocol = u16::from_be_bytes([frame[12], frame[13]]);
        crate::rps::skb_get_hash_symmetric(frame, crate::pkt::ETH_HDR_LEN, protocol) >> 1
    };
    let info = shown.shape.select(None, false, hash)?;
    let port = Some(info.dst_port).filter(|port| *port != 0);
    Some((info.gateway?, port))
}

/// `vxlan_nexthop_event`: the group `id` of namespace `net_ns_id` is gone, and so are
/// the entries that lead to it.
pub(crate) fn forget(net_ns_id: u64, id: u32) {
    if !super::active() {
        return;
    }
    let tables: Vec<TcbArc<VxlanFdb>> = narf_lib::sync::snapshot_pre_reserved(
        || DEVS.lock(),
        |devs| devs.len(),
        |devs, tables| {
            let own = devs.iter().filter(|dev| dev.net_ns_id == net_ns_id);
            tables.extend(own.map(|dev| dev.fdb.clone()));
        },
    );
    for fdb in tables {
        // `vxlan_fdb_nh_flush` tells nobody of them.
        fdb.retain(
            |entry| !matches!(entry.dst, Remote::Object { id: of, .. } if of == id),
            |_, _| {},
        );
    }
}
