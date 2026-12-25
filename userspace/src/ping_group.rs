// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/ping_group_range`: the groups that may open an ICMP
//! echo socket (`SOCK_DGRAM` / `IPPROTO_ICMP`) in a network namespace. Linux
//! `ipv4_ping_group_range` (net/ipv4/sysctl_net_ipv4.c) and `ping_init_sock`
//! (net/ipv4/ping.c).

use alloc::format;
use alloc::string::String;

use narf_filesystem::FsError;
use narf_net::icmp_sock::{ping_group_range, set_ping_group_range, NO_PING_GROUPS};

use crate::handlers::{current_groups, current_task_id, current_ucred, gid_from_user, gid_to_user};
use crate::socket::proc_sockets::current_net_ns_id;

/// `GID_T_MAX` (include/net/ping.h).
const GID_T_MAX: u32 = u32::MAX - 1;

/// The bounds in the network namespace `ns`, as the caller's user namespace
/// numbers them.
fn caller_range(ns: u64) -> [u32; 2] {
    let task = current_task_id();
    let (low, high) = ping_group_range(ns);
    [gid_to_user(task, low), gid_to_user(task, high)]
}

fn show(ns: u64) -> String {
    let [low, high] = caller_range(ns);
    format!("{low}\t{high}\n")
}

/// `ipv4_ping_group_range`: EINVAL for a number that is no group of the
/// caller's user namespace. An upper bound below the lower one, in that
/// namespace or outside, means no group at all.
fn store(ns: u64, text: &str) -> Result<(), FsError> {
    let mut bounds = caller_range(ns);
    let mut words = text.split_ascii_whitespace();
    for (i, bound) in bounds.iter_mut().enumerate() {
        let word = words.next();
        // `proc_doulongvec_minmax`: one number sets the lower bound alone.
        if word.is_none() && i > 0 {
            break;
        }
        *bound = word
            .and_then(|w| w.parse::<u32>().ok())
            .filter(|gid| *gid <= GID_T_MAX)
            .ok_or(FsError::InvalidData)?;
    }
    let task = current_task_id();
    let [first, last] = bounds;
    let low = gid_from_user(task, first).ok_or(FsError::InvalidData)?;
    let high = gid_from_user(task, last).ok_or(FsError::InvalidData)?;
    let range = if last < first || high < low {
        NO_PING_GROUPS
    } else {
        (low, high)
    };
    set_ping_group_range(ns, range);
    Ok(())
}

/// `ping_init_sock`: whether the calling task's effective group or one of its
/// supplementary groups is in the range. No capability takes its place.
pub(crate) fn may_open_ping_socket() -> bool {
    let (low, high) = ping_group_range(current_net_ns_id());
    let allowed = |gid: &u32| (low..=high).contains(gid);
    allowed(&current_ucred().gid) || current_groups().iter().any(allowed)
}

/// Install the file (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness).
pub(crate) fn install() {
    crate::net_sysctl::NetSysctl {
        path: "net/ipv4/ping_group_range",
        read: show,
        write: store,
        append: None,
    }
    .register();
}
