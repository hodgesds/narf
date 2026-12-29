// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/netfilter/nf_conntrack_*`: the switches and timeouts of
//! connection tracking, which each network namespace has its own of. Linux
//! `nf_ct_sysctl_table` (net/netfilter/nf_conntrack_standalone.c).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::FsError;
use narf_lib::sysctl::conntrack::{of, Tunables};

use crate::net_sysctl::NetSysctl;

/// `proc_dointvec_jiffies`: seconds that have to fit an int as jiffies
/// (`INT_MAX / HZ`).
const SECONDS: u32 = i32::MAX as u32 / narf_time::timer::HZ as u32;

/// Which of a namespace's numbers a file has.
type Number = fn(&Tunables) -> &AtomicU32;

fn show(ns: u64, number: Number) -> String {
    let own = of(ns);
    format!("{}\n", number(&own).load(Ordering::Relaxed))
}

fn store(ns: u64, text: &str, most: u32, number: Number) -> Result<(), FsError> {
    let value = text.parse::<u32>().map_err(|_| FsError::InvalidData)?;
    if value > most {
        return Err(FsError::InvalidData);
    }
    let own = of(ns);
    number(&own).store(value, Ordering::Relaxed);
    Ok(())
}

/// Install the files (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness).
pub(crate) fn install() {
    macro_rules! install {
        ($($name:literal, $field:ident, $most:expr;)*) => {
            $(NetSysctl {
                path: concat!("net/netfilter/nf_conntrack_", $name),
                read: |ns| show(ns, |own| &own.$field),
                write: |ns, text| store(ns, text, $most, |own| &own.$field),
                append: None,
            }
            .register();)*
        };
    }
    install! {
        "checksum", checksum, 1;
        "tcp_loose", tcp_loose, 1;
        "tcp_be_liberal", tcp_be_liberal, 1;
        "tcp_ignore_invalid_rst", tcp_ignore_invalid_rst, 1;
        "tcp_max_retrans", tcp_max_retrans, u32::from(u8::MAX);
        "generic_timeout", generic, SECONDS;
        "icmp_timeout", icmp, SECONDS;
        "icmpv6_timeout", icmpv6, SECONDS;
        "udp_timeout", udp, SECONDS;
        "udp_timeout_stream", udp_stream, SECONDS;
        "tcp_timeout_syn_sent", tcp_syn_sent, SECONDS;
        "tcp_timeout_syn_recv", tcp_syn_recv, SECONDS;
        "tcp_timeout_established", tcp_established, SECONDS;
        "tcp_timeout_fin_wait", tcp_fin_wait, SECONDS;
        "tcp_timeout_close_wait", tcp_close_wait, SECONDS;
        "tcp_timeout_last_ack", tcp_last_ack, SECONDS;
        "tcp_timeout_time_wait", tcp_time_wait, SECONDS;
        "tcp_timeout_close", tcp_close, SECONDS;
        "tcp_timeout_max_retrans", tcp_timeout_max_retrans, SECONDS;
        "tcp_timeout_unacknowledged", tcp_unacknowledged, SECONDS;
    }
}
