// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netlink/af_netlink.c (netlink_kernel_create,
// netlink_realloc_groups), net/core/rtnetlink.c (rtnetlink_net_init).
// Linux kernel credits: see LICENSES.md.

//! The multicast groups that an AF_NETLINK socket can be a member of.

use super::{SocketFile, NETLINK_GENERIC, NETLINK_ROUTE};
use core::sync::atomic::Ordering;

/// `RTNLGRP_MAX` (include/uapi/linux/rtnetlink.h).
const RTNLGRP_MAX: u32 = 39;

/// What `netlink_kernel_create` gives a protocol that has fewer.
const MIN_GROUPS: u32 = 32;

impl SocketFile {
    /// `netlink_realloc_groups`: the socket takes the number of groups that its
    /// protocol has now, and keeps it (`nlk->ngroups`). Asked by a bind to groups
    /// and by both membership options.
    pub(super) fn netlink_realloc_groups(&self) -> u32 {
        let groups = match self.protocol {
            NETLINK_ROUTE => RTNLGRP_MAX,
            NETLINK_GENERIC => narf_net::netlink_generic::multicast_groups(),
            _ => MIN_GROUPS,
        };
        self.netlink_ngroups
            .fetch_max(groups, Ordering::AcqRel)
            .max(groups)
    }

    /// The bytes of the bitmap that `NETLINK_LIST_MEMBERSHIPS` reports: a bit for
    /// each group that the socket can be a member of, in whole `u32`s. A socket
    /// that never asked for a group has none.
    pub fn netlink_list_memberships_len(&self) -> usize {
        self.netlink_ngroups.load(Ordering::Acquire).div_ceil(32) as usize * 4
    }
}
