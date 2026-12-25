// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_GETSTATS` (`rtnl_stats_get`, `rtnl_stats_dump` and
//! `rtnl_fill_statsinfo`, net/core/rtnetlink.c): the statistics of devices
//! that the request's `filter_mask` selects, among them those of a link kind
//! (`ip link xstats type bond`).
//!
//! LINUX-GAP: `IFLA_STATS_LINK_OFFLOAD_XSTATS` (no NARF device forwards in
//! hardware) and so `IFLA_STATS_GET_FILTERS`, which only selects within it,
//! and `RTM_SETSTATS`.

use alloc::vec::Vec;

use super::{
    enumerate_in, frame_message, link_ops, link_stats64, push_rtattr, LinkInfo, EINVAL, ENODEV,
    NLMSG_HDRLEN,
};

pub const RTM_NEWSTATS: u16 = 92;
pub const RTM_GETSTATS: u16 = 94;

/// `IFLA_STATS_*` and `IFLA_STATS_FILTER_BIT`.
pub const IFLA_STATS_LINK_64: u16 = 1;
pub const IFLA_STATS_LINK_XSTATS: u16 = 2;
pub const IFLA_STATS_LINK_XSTATS_SLAVE: u16 = 3;
pub const IFLA_STATS_AF_SPEC: u16 = 5;
const IFLA_STATS_MAX: u16 = 5;

const fn filter_bit(attr: u16) -> u32 {
    1 << (attr - 1)
}

/// `struct if_stats_msg { family, pad1, pad2, ifindex, filter_mask }`.
const IF_STATS_MSG_LEN: usize = 12;

/// `rtnl_valid_stats_req` and the callers' check of the mask: the request's
/// `(ifindex, filter_mask)`.
pub(super) fn valid_req(
    req: &[u8],
    strict: bool,
    is_dump: bool,
) -> Result<(u32, u32), (i32, &'static str)> {
    let Some(ifsm) = req.get(NLMSG_HDRLEN..NLMSG_HDRLEN + IF_STATS_MSG_LEN) else {
        return Err((EINVAL, "Invalid header for stats dump"));
    };
    let ifindex = u32::from_ne_bytes([ifsm[4], ifsm[5], ifsm[6], ifsm[7]]);
    let filter = u32::from_ne_bytes([ifsm[8], ifsm[9], ifsm[10], ifsm[11]]);
    if strict {
        if ifsm[1..4] != [0; 3] || (is_dump && ifindex != 0) {
            let msg = "Invalid values in header for stats dump request";
            return Err((EINVAL, msg));
        }
        if filter >= filter_bit(IFLA_STATS_MAX + 1) {
            return Err((EINVAL, "Invalid stats requested through filter mask"));
        }
    }
    if is_dump && filter == 0 {
        return Err((EINVAL, "Filter mask must be set for stats dump"));
    }
    Ok((ifindex, filter))
}

/// `rtnl_stats_get`: the statistics of one device.
pub(super) fn get(net_ns_id: u64, req: &[u8], seq: u32, strict: bool) -> Result<Vec<u8>, i32> {
    let (ifindex, filter) = valid_req(req, strict, false).map_err(|(errno, _)| errno)?;
    if ifindex == 0 {
        return Err(EINVAL);
    }
    let links = enumerate_in(net_ns_id).0;
    let link = links.iter().find(|link| link.ifindex == ifindex);
    let link = link.ok_or(ENODEV)?;
    // "Filter mask must be set for stats get".
    if filter == 0 {
        return Err(EINVAL);
    }
    Ok(fill(link, filter, seq, 0))
}

/// `rtnl_fill_statsinfo`: one `RTM_NEWSTATS`.
pub(super) fn fill(link: &LinkInfo, filter: u32, seq: u32, flags: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0u8; 4]);
    body.extend_from_slice(&link.ifindex.to_ne_bytes());
    body.extend_from_slice(&filter.to_ne_bytes());
    let wanted = |attr: u16| filter & filter_bit(attr) != 0;
    if wanted(IFLA_STATS_LINK_64) {
        let stats = link_stats64(link.stats.as_ref());
        push_rtattr(&mut body, IFLA_STATS_LINK_64, &stats);
    }
    if wanted(IFLA_STATS_LINK_XSTATS) {
        if let Some(stats) = link_ops::linkxstats(&link.name) {
            push_rtattr(&mut body, IFLA_STATS_LINK_XSTATS, &stats);
        }
    }
    if wanted(IFLA_STATS_LINK_XSTATS_SLAVE) {
        if let Some(stats) = link_ops::linkxstats_slave(&link.name, link.ifindex) {
            push_rtattr(&mut body, IFLA_STATS_LINK_XSTATS_SLAVE, &stats);
        }
    }
    if wanted(IFLA_STATS_AF_SPEC) {
        // Only MPLS has `fill_stats_af`.
        push_rtattr(&mut body, IFLA_STATS_AF_SPEC, &[]);
    }
    frame_message(RTM_NEWSTATS, flags, seq, 0, &body)
}
