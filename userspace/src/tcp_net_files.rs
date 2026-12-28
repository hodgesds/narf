// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/sysctl_net_ipv4.c (ipv4_net_table) of v6.17.

//! `/proc/sys/net/ipv4/tcp_*` for the numbers in `narf_lib::sysctl::tcp_net`, of which
//! each network namespace has its own.

use alloc::format;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::FsError;
use narf_lib::sysctl::tcp_net::{of, Tunables};

use crate::net_sysctl::NetSysctl;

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
    }
}
