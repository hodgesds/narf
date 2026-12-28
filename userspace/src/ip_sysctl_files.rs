// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The files below `/proc/sys/net` of `narf_net::ip_sysctl`, each with a value
//! for each network namespace.

use narf_net::ip_sysctl::{self, Key};

use crate::net_sysctl::NetSysctl;
use crate::rps_files::sysctl_errno;

/// Install the files (from `init_per_task_state`, which runs at boot and in the
/// kernel-test harness).
pub(crate) fn install() {
    for key in [
        NetSysctl {
            path: "net/ipv6/bindv6only",
            read: |ns| ip_sysctl::show(ns, Key::BindV6Only),
            write: |ns, s| ip_sysctl::store(ns, Key::BindV6Only, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/tcp_reflect_tos",
            read: |ns| ip_sysctl::show(ns, Key::TcpReflectTos),
            write: |ns, s| ip_sysctl::store(ns, Key::TcpReflectTos, s).map_err(sysctl_errno),
            append: None,
        },
    ] {
        key.register();
    }
}
