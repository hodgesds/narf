// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/sysctl_net_ipv4.c (ipv4_net_table) of v6.17.

//! `/proc/sys/net/ipv4/tcp_*` for the numbers in `narf_lib::sysctl::tcp_net`, of which
//! each network namespace has its own.

use alloc::format;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_filesystem::FsError;
use narf_lib::sysctl::tcp_net::{of, Tunables};

use crate::net_sysctl::NetSysctl;

/// `proc_dointvec`: any `int`, which is kept as its bits.
fn store_int(value: &AtomicU32, text: &str) -> Result<(), FsError> {
    let new = text.parse::<i32>().map_err(|_| FsError::InvalidData)?;
    value.store(new as u32, Ordering::Relaxed);
    Ok(())
}

/// `proc_dou8vec_minmax` and `proc_douintvec_minmax`: a number from `least` to `most`.
fn store(value: &AtomicU32, text: &str, least: u32, most: u32) -> Result<(), FsError> {
    match text.parse::<u32>() {
        Ok(new) if (least..=most).contains(&new) => {
            value.store(new, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(FsError::InvalidData),
    }
}

/// `proc_doulongvec_minmax`: any `unsigned long`.
fn store_long(value: &AtomicU64, text: &str) -> Result<(), FsError> {
    let new = text.parse::<u64>().map_err(|_| FsError::InvalidData)?;
    value.store(new, Ordering::Relaxed);
    Ok(())
}

/// Install the files (from `init_per_task_state`, which runs at boot and in the
/// kernel-test harness).
pub(crate) fn install() {
    macro_rules! install {
        ($($name:literal, $field:ident, $least:expr, $most:expr;)*) => {
            $(NetSysctl {
                path: concat!("net/ipv4/tcp_", $name),
                read: |ns| format!("{}\n", of(ns).$field.load(Ordering::Relaxed)),
                write: |ns, text| store(&of(ns).$field, text, $least, $most),
                append: None,
            }
            .register();)*
        };
    }
    install! {
        "shrink_window", shrink_window, 0, 1;
        "workaround_signed_windows", workaround_signed_windows, 0, u32::from(u8::MAX);
        "app_win", app_win, 0, 31;
        "rfc1337", rfc1337, 0, u32::from(u8::MAX);
        "tw_reuse", tw_reuse, 0, 2;
        // At most `TCP_PAWS_MSL`.
        "tw_reuse_delay", tw_reuse_delay, 1, 60_000;
        "pingpong_thresh", pingpong_thresh, 1, u32::from(u8::MAX);
        "comp_sack_nr", comp_sack_nr, 0, u32::from(u8::MAX);
    }
    NetSysctl {
        path: "net/ipv4/tcp_max_tw_buckets",
        read: |ns| format!("{}\n", of(ns).max_tw_buckets.load(Ordering::Relaxed) as i32),
        write: |ns, text| store_int(&of(ns).max_tw_buckets, text),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_comp_sack_delay_ns",
        read: |ns| format!("{}\n", of(ns).comp_sack_delay_ns.load(Ordering::Relaxed)),
        write: |ns, text| store_long(&of(ns).comp_sack_delay_ns, text),
        append: None,
    }
    .register();
    NetSysctl {
        path: "net/ipv4/tcp_comp_sack_slack_ns",
        read: |ns| format!("{}\n", of(ns).comp_sack_slack_ns.load(Ordering::Relaxed)),
        write: |ns, text| store_long(&of(ns).comp_sack_slack_ns, text),
        append: None,
    }
    .register();
}
