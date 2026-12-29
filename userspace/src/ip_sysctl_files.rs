// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The files below `/proc/sys/net` of `narf_net::ip_sysctl` and
//! `narf_net::ip_pmtu`, each with a value for each network namespace.

use narf_net::ip_pmtu;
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
            path: "net/ipv6/auto_flowlabels",
            read: ip_sysctl::show_auto_flow_labels,
            write: |ns, s| ip_sysctl::store(ns, Key::AutoFlowLabels, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv6/flowlabel_state_ranges",
            read: |ns| ip_sysctl::show(ns, Key::FlowLabelStateRanges),
            write: |ns, s| ip_sysctl::store(ns, Key::FlowLabelStateRanges, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv6/flowlabel_reflect",
            read: |ns| ip_sysctl::show(ns, Key::FlowLabelReflect),
            write: |ns, s| ip_sysctl::store(ns, Key::FlowLabelReflect, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/tcp_reflect_tos",
            read: |ns| ip_sysctl::show(ns, Key::TcpReflectTos),
            write: |ns, s| ip_sysctl::store(ns, Key::TcpReflectTos, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/ip_default_ttl",
            read: ip_sysctl::show_default_ttl,
            write: |ns, s| ip_sysctl::store_default_ttl(ns, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/ip_no_pmtu_disc",
            read: |ns| ip_sysctl::show(ns, Key::NoPmtuDisc),
            write: |ns, s| ip_sysctl::store(ns, Key::NoPmtuDisc, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/route/min_pmtu",
            read: ip_pmtu::show_min_pmtu,
            write: |ns, s| ip_pmtu::store_min_pmtu(ns, s).map_err(sysctl_errno),
            append: None,
        },
        NetSysctl {
            path: "net/ipv4/route/mtu_expires",
            read: ip_pmtu::show_mtu_expires,
            write: |ns, s| ip_pmtu::store_mtu_expires(ns, s).map_err(sysctl_errno),
            append: None,
        },
    ] {
        key.register();
    }
}
