// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/{ip_local_port_range, ip_local_reserved_ports,
//! ip_unprivileged_port_start, ip_autobind_reuse}` over
//! `narf_net::local_ports` (Linux `net/ipv4/sysctl_net_ipv4.c`), each with a
//! value for each network namespace.

use narf_net::local_ports;

use crate::net_sysctl::NetSysctl;
use crate::rps_files::sysctl_errno;

/// Install the files, and tell the TCP stack which ports are bound (from
/// `init_per_task_state`, which runs at boot and in the kernel-test harness).
pub(crate) fn install() {
    for key in [
        NetSysctl {
            path: "net/ipv4/ip_local_port_range",
            read: local_ports::show_range,
            write: |ns, s| local_ports::store_range(ns, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/ip_local_reserved_ports",
            read: local_ports::show_reserved,
            write: |ns, s| local_ports::store_reserved(ns, s).map_err(sysctl_errno),
            append: Some(|ns, s| local_ports::append_reserved(ns, s).map_err(sysctl_errno)),
        },
        NetSysctl {
            path: "net/ipv4/ip_unprivileged_port_start",
            read: local_ports::show_unprivileged_start,
            write: |ns, s| local_ports::store_unprivileged_start(ns, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/ip_autobind_reuse",
            read: local_ports::show_autobind_reuse,
            write: |ns, s| local_ports::store_autobind_reuse(ns, s).map_err(sysctl_errno),
            append: None,
        },
    ] {
        key.register();
    }
    narf_net::tcp::core::set_bound_ports(Some(crate::socket::tcp_port::bound_ports));
}
