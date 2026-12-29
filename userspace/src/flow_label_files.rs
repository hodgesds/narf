// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/net/ip6_flowlabel` (`ip6fl_seq_show`, net/ipv6/ip6_flowlabel.c): the flow labels
//! that programs hold.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::handlers::{current_task_id, tid_seen_by, uid_to_user};

/// The table of namespace `net_ns_id`, with tasks and users as the reader sees them.
pub(crate) fn render(net_ns_id: u64) -> Vec<u8> {
    let reader = current_task_id();
    let mut text = String::from(
        "Label S Owner  Users  Linger Expires  Dst                              Opt\n",
    );
    for shown in narf_net::ipv6::flowlabel::list(net_ns_id) {
        let owner = match (shown.task, shown.user) {
            (Some(task), _) => tid_seen_by(reader, task),
            (None, Some(user)) => u64::from(uid_to_user(reader, user)),
            (None, None) => 0,
        };
        let _ = write!(
            text,
            "{:05X} {:<1} {:<6} {:<6} {:<6} {:<8} {:032x} {:<4}",
            shown.label,
            shown.share,
            owner,
            shown.users,
            shown.linger,
            shown.expires,
            u128::from_be_bytes(shown.dst),
            0
        );
        text.push('\n');
    }
    text.into_bytes()
}

pub(crate) fn install() {
    narf_filesystem::procfs::net::register_table("net/ip6_flowlabel", render);
}
